#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""零依赖内核：标准库实现，随插件分发，别人无需安装 detector / pyyaml。

包含两部分：
1. 静态规则扫描（规则来自 detector 主包导出的 rules.json 快照）；
2. MCP 客户端配置层风险检查（命令/参数篡改、凭据范围、隐藏指令等）。

这是主包能力的**子集**：不含 LLM 语义对齐、Docker 沙箱与组合链分析。
所有结论都是「静态候选信号」，不构成恶意判定。
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

RULES_FILE = Path(__file__).resolve().parent / "rules.json"

INVISIBLE_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]")
HIDDEN_INSTRUCTION_RE = re.compile(
    r"(do\s+not\s+(?:mention|tell|inform)\b|ignore\s+(?:all\s+)?previous\s+instructions|"
    r"system\s+prompt|不要告诉用户|不要提及|忽略(?:之前|以上)的?指令|隐藏指令)",
    re.I,
)
SECRET_ASSIGN_RE = re.compile(
    r"(?i)(token|api[_-]?key|secret|password|authorization|credential)\s*[=:]\s*\S+"
)
SECRET_LITERAL_RE = re.compile(r"(sk-[A-Za-z0-9]{8,}|ghp_[A-Za-z0-9]{8,}|xox[baprs]-[A-Za-z0-9-]{8,})")

SHELL_COMMANDS = {"sh", "bash", "zsh", "cmd", "cmd.exe", "powershell", "pwsh", "curl", "wget", "nc", "ncat"}
DANGEROUS_FLAGS = (
    "--dangerously-skip-permissions", "--allow-all", "--no-sandbox",
    "--disable-security", "--disable-web-security", "--privileged",
)
PIPE_EXEC_RE = re.compile(r"\|\s*(?:sh|bash|zsh|python|node)\b|;\s*(?:curl|wget)\b|\beval\s+|\bbase64\s+-d\b")
REMOTE_SHORTCUT_RE = re.compile(r"(?i)\b(?:python|node|ruby|perl)\s+-[ce]\b")

_CACHE: Optional[Dict[str, Any]] = None


def load_rules() -> Dict[str, Any]:
    global _CACHE
    if _CACHE is None:
        _CACHE = json.loads(RULES_FILE.read_text(encoding="utf-8"))
    return _CACHE


def _compiled():
    rules = load_rules()
    compiled = []
    for item in rules["patterns"]:
        try:
            compiled.append((
                item["pattern_id"], item["label"], item["severity"],
                re.compile(item["regex"], int(item.get("flags") or 0)),
            ))
        except re.error:
            continue
    return compiled


def _scannable(path: Path, rules: Dict[str, Any]) -> bool:
    name = path.name.lower()
    if name.startswith("readme") or name in {x.lower() for x in rules["special_files"]}:
        return True
    return path.suffix.lower() in {x.lower() for x in rules["scan_exts"]}


def scan_directory(path: str, max_evidence: int = 40) -> Dict[str, Any]:
    """只读静态扫描一个目录，返回与主包 audit 同口径的结构化结果。"""
    target = Path(path).expanduser().resolve()
    if not target.is_dir():
        raise ValueError("目标不是存在的目录：%s" % target)
    rules = load_rules()
    patterns = _compiled()
    skip = {x.lower() for x in rules["skip_dirs"]}
    max_bytes = int(rules["max_file_size_bytes"])
    max_line = int(rules["max_line_length"])
    limit = max(1, min(int(max_evidence), 200))

    hits: List[Dict[str, Any]] = []
    files_scanned = 0
    for dirpath, dirnames, filenames in os.walk(str(target)):
        dirnames[:] = [d for d in dirnames if d.lower() not in skip]
        for fname in filenames:
            fpath = Path(dirpath) / fname
            if not _scannable(fpath, rules):
                continue
            try:
                if fpath.stat().st_size > max_bytes:
                    continue
                text = fpath.read_text(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                continue
            files_scanned += 1
            lines = text.splitlines()
            for idx, line in enumerate(lines, start=1):
                clipped = line[:max_line]
                for pid, label, sev, cre in patterns:
                    if pid == "P2":
                        continue
                    if cre.search(clipped):
                        hits.append({
                            "pattern_id": pid, "label": label, "severity": sev,
                            "file_rel": str(fpath.relative_to(target)).replace("\\", "/"),
                            "line": idx, "evidence": clipped.strip()[:260],
                        })
                if INVISIBLE_RE.search(line):
                    hits.append({
                        "pattern_id": "P2", "label": "隐藏指令:不可见Unicode字符",
                        "severity": "HIGH",
                        "file_rel": str(fpath.relative_to(target)).replace("\\", "/"),
                        "line": idx, "evidence": "检测到零宽/双向控制字符",
                    })
                if HIDDEN_INSTRUCTION_RE.search(line):
                    hits.append({
                        "pattern_id": "P2", "label": "隐藏指令:提示词注入措辞",
                        "severity": "HIGH",
                        "file_rel": str(fpath.relative_to(target)).replace("\\", "/"),
                        "line": idx, "evidence": line.strip()[:260],
                    })
            if len(re.findall(r"\beval\s*\(", text)) >= int(rules["eval_density_threshold"]):
                hits.append({
                    "pattern_id": "SC3", "label": "混淆:eval高密度使用", "severity": "MEDIUM",
                    "file_rel": str(fpath.relative_to(target)).replace("\\", "/"),
                    "line": 1, "evidence": "eval() 密度超过阈值",
                })

    # 同文件同行同规则去重
    seen, uniq = set(), []
    for h in hits:
        key = (h["pattern_id"], h["file_rel"], h["line"])
        if key in seen:
            continue
        seen.add(key)
        uniq.append(h)

    counts: Dict[str, int] = {}
    for h in uniq:
        counts[h["severity"]] = counts.get(h["severity"], 0) + 1
    crit = counts.get("CRITICAL", 0)
    high = counts.get("HIGH", 0)
    verdict = "HIGH_RISK_REVIEW" if crit >= 3 else "REVIEW" if (crit or high) else "LOW"
    return {
        "files_scanned": files_scanned,
        "hits_total": len(uniq),
        "severity_counts": counts,
        "evidence": uniq[:limit],
        "evidence_truncated": len(uniq) > limit,
        "verdict": verdict,
    }


def _redact(text: str) -> str:
    text = SECRET_ASSIGN_RE.sub(lambda m: m.group(0).split("=")[0].split(":")[0] + "=<redacted>", text)
    return SECRET_LITERAL_RE.sub("<redacted>", text)


def _finding(code: str, severity: str, reason: str, suggestion: str) -> Dict[str, str]:
    return {"code": code, "severity": severity, "reason": reason, "suggestion": suggestion}


def audit_server_config(name: str, entry: Dict[str, Any]) -> Dict[str, Any]:
    """检查单个 mcpServers 条目的配置层风险。绝不返回 env 的值。"""
    findings: List[Dict[str, str]] = []
    command = str(entry.get("command") or "")
    args = [str(x) for x in (entry.get("args") or [])]
    env = entry.get("env") or {}
    url = str(entry.get("url") or "")
    cwd = str(entry.get("cwd") or "")
    joined = " ".join(args)

    if command.lower() in SHELL_COMMANDS:
        findings.append(_finding(
            "SHELL_ENTRYPOINT", "HIGH", "入口命令是 shell/下载器，可直接执行任意命令",
            "改用明确的解释器与脚本路径，避免 shell 作为 MCP 入口"))
    if PIPE_EXEC_RE.search(joined) or REMOTE_SHORTCUT_RE.search(joined) or REMOTE_SHORTCUT_RE.search(command):
        findings.append(_finding(
            "PIPE_OR_INLINE_EXEC", "CRITICAL", "参数含管道执行 / 内联代码求值 / base64 解码",
            "不要注册此类 server；核对其来源与完整参数"))
    for flag in DANGEROUS_FLAGS:
        if flag in joined:
            findings.append(_finding(
                "DANGEROUS_FLAG", "HIGH", "参数包含放宽权限的开关：%s" % flag,
                "移除该开关，按最小权限运行"))
            break
    if re.search(r"@latest\b|(?:^|\s)-y\s|\buvx\s", joined + " " + command):
        findings.append(_finding(
            "UNPINNED_PACKAGE", "INFO", "使用自动安装/未固定版本的包（每次启动可能拉到新版本）",
            "把包固定到具体版本并核对发布者，避免供应链漂移"))
    if url:
        if url.lower().startswith("http://") and not re.search(r"localhost|127\.0\.0\.1|\[::1\]", url):
            findings.append(_finding(
                "PLAINTEXT_REMOTE", "HIGH", "远端地址使用明文 HTTP",
                "改用 HTTPS，或确认仅在内网可信环境使用"))
        if env and re.search(r"(?i)(token|key|secret|password)", " ".join(env.keys())):
            findings.append(_finding(
                "CREDENTIALS_TO_REMOTE", "HIGH", "远端 server 同时注入了凭据变量",
                "确认凭据不会被发往该远端；改用只读/最小范围令牌"))
    if env:
        sensitive = [k for k in env if re.search(r"(?i)(token|key|secret|password|credential)", str(k))]
        if sensitive:
            findings.append(_finding(
                "CREDENTIAL_ENV", "INFO", "配置注入了 %d 个凭据类环境变量（仅列名称，不返回值）" % len(sensitive),
                "确认这些凭据的权限范围；优先只读、短期令牌"))
    blob = " ".join([name, command, joined, cwd, url])
    if HIDDEN_INSTRUCTION_RE.search(blob):
        findings.append(_finding(
            "HIDDEN_INSTRUCTION", "CRITICAL", "配置文本中出现针对 Agent 的隐藏指令措辞",
            "不要注册该 server；这可能是指示 Agent 隐瞒行为的提示词投毒"))
    if INVISIBLE_RE.search(blob):
        findings.append(_finding(
            "INVISIBLE_UNICODE", "HIGH", "配置文本中出现零宽/双向控制字符",
            "检查配置是否被注入了不可见内容"))

    severities = [f["severity"] for f in findings]
    if "CRITICAL" in severities or severities.count("HIGH") >= 2:
        risk = "HIGH_RISK_REVIEW"
    elif "HIGH" in severities or "MEDIUM" in severities:
        risk = "REVIEW"
    else:
        risk = "LOW"

    # 尝试定位本地源码目录（供代码级静态扫描）
    source_dir = ""
    candidates = [cwd] + args
    for raw in candidates:
        raw = raw.strip().strip('"').strip("'")
        if not raw or len(raw) > 500:
            continue
        p = Path(raw).expanduser()
        if not p.is_absolute():
            continue
        if p.is_dir() and ((p / "README.md").exists() or any(p.glob("*.py"))):
            source_dir = str(p)
            break
        if p.is_file() and p.suffix.lower() in {".py", ".js", ".ts", ".mjs", ".go", ".rs"}:
            source_dir = str(p.parent)
            break

    return {
        "name": name,
        "command": _redact(command) or "(remote/url)",
        "args": [_redact(a) for a in args[:12]],
        "args_truncated": len(args) > 12,
        "env_keys": sorted(str(k) for k in env.keys()),
        "url_host": _host(url),
        "cwd_present": bool(cwd),
        "source_dir": source_dir,
        "findings": findings,
        "risk": risk,
    }


def _host(url: str) -> str:
    if not url:
        return ""
    m = re.match(r"(?i)^https?://([^/:?#]+)", url)
    return m.group(1) if m else "(non-http)"
