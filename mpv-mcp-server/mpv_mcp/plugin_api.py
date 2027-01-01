#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""MPV-Detector MCP 插件适配层：双内核 + 只读体检。

两种运行模式，自动选择：
- full：本机存在 detector 主包 + pyyaml → 完整静态规则 + 语义对齐（AST 硬事实）；
- lite：什么都不用装 → 用随包 rules.json 的零依赖内核做静态/配置层体检。

设计约束（与 webvision/backend/app/services/detector_adapter.py 一致）：
- 绝不 import detector.cli，绝不调用 dispatch() / 任何模块 main()；
- 绝不依赖 config.yaml / dateset / 模型权重，路径一律显式传入；
- 绝不写被检目录、绝不写项目 output/；
- detector 的 print / import 期 warn 由 worker 子进程统一捕获；
- 本插件不修改 detector/ 下任何一行代码。
"""
from __future__ import annotations

import importlib.util
import os
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from . import discovery, lite

_PLUGIN_DIR = Path(__file__).resolve().parent.parent
DEFAULT_DETECTOR_ROOT = _PLUGIN_DIR.parent

ENGINE_FULL = "detector@2.1.0"
ENGINE_LITE = "mpv-mcp-lite@1.0.0"
SCHEMA = "mpv.mcp.audit.v1"

_KERNEL_CACHE: Optional[str] = None


def detector_root() -> Path:
    """定位只读主包所在的项目根。可由 MPV_DETECTOR_ROOT 显式指定。"""
    raw = os.environ.get("MPV_DETECTOR_ROOT", "")
    root = Path(raw).expanduser().resolve() if raw else DEFAULT_DETECTOR_ROOT
    if not (root / "detector" / "cli.py").is_file():
        raise RuntimeError(
            "找不到 detector 主包：%s。请设置 MPV_DETECTOR_ROOT 指向项目根目录。" % root
        )
    return root


def _full_available() -> bool:
    """完整内核是否可用：主包存在 + pyyaml 可导入。"""
    try:
        detector_root()
    except RuntimeError:
        return False
    try:
        return importlib.util.find_spec("yaml") is not None
    except (ImportError, ValueError):
        return False


def kernel() -> str:
    global _KERNEL_CACHE
    if _KERNEL_CACHE is None:
        _KERNEL_CACHE = "full" if _full_available() else "lite"
    return _KERNEL_CACHE


def ensure_importable() -> None:
    """让外挂的 detector 主包可被 import；给配置单例一个隔离的输出根。"""
    import sys

    root = str(detector_root())
    if root not in sys.path:
        sys.path.insert(0, root)
    os.environ.setdefault("MPV_OUTPUT_DIR", str(_PLUGIN_DIR / ".runtime"))


def _target(path: str) -> Path:
    if not isinstance(path, str) or not path.strip():
        raise ValueError("path 必须是非空字符串")
    p = Path(path).expanduser().resolve()
    if not p.exists() or not p.is_dir():
        raise ValueError("目标不是存在的目录：%s" % p)
    if p.is_symlink():
        raise ValueError("拒绝符号链接目录")
    return p


def _rel(file_name: str, base: Path) -> str:
    """把本机绝对路径脱敏为包内相对路径。"""
    raw = str(file_name).replace("\\", "/")
    prefix = str(base).replace("\\", "/").rstrip("/") + "/"
    if raw.startswith(prefix):
        return raw[len(prefix):]
    return Path(raw).name


def _verdict(hits: List[Dict[str, Any]], align: Optional[Dict[str, Any]]) -> Tuple[str, str]:
    crit = sum(1 for h in hits if h.get("severity") == "CRITICAL")
    high = sum(1 for h in hits if h.get("severity") == "HIGH")
    signal = (align or {}).get("verdict_signal", "CLEAN")
    if crit >= 3 or (signal == "DANGER" and (crit or high)):
        return "HIGH_RISK_REVIEW", "静态证据较强，建议人工复核后再决定是否继续启用"
    if crit or high or signal in ("WARN", "DANGER"):
        return "REVIEW", "存在候选信号，需结合文档与运行时行为复核"
    return "LOW", "未发现显著静态候选信号；LOW 不等于安全认证"


def _full_scan(target: Path, include_alignment: bool, max_evidence: int) -> Dict[str, Any]:
    ensure_importable()
    from detector.scanner.scanner import scan_repo
    from detector.analyzer.align_rate import compute_alignment

    files_scanned, hits = scan_repo(target)
    align = compute_alignment(target) if include_alignment else None
    limit = max(1, min(int(max_evidence), 200))
    evidence = [
        {
            "pattern_id": h.get("pattern_id"),
            "label": h.get("label"),
            "severity": h.get("severity"),
            "file_rel": _rel(str(h.get("file", "")), target),
            "line": h.get("line"),
            "evidence": str(h.get("evidence", ""))[:260],
        }
        for h in hits[:limit]
    ]
    counts: Dict[str, int] = {}
    for h in hits:
        sev = str(h.get("severity", "UNKNOWN"))
        counts[sev] = counts.get(sev, 0) + 1
    verdict, note = _verdict(hits, align)
    out: Dict[str, Any] = {
        "files_scanned": files_scanned,
        "hits_total": len(hits),
        "severity_counts": counts,
        "evidence": evidence,
        "evidence_truncated": len(hits) > limit,
        "verdict": verdict,
        "note": note,
    }
    if align is not None:
        out["alignment"] = {
            "alignment_rate": align.get("alignment_rate"),
            "conflict_rate": align.get("conflict_rate"),
            "security_conflict_rate": align.get("security_conflict_rate"),
            "verdict_signal": align.get("verdict_signal"),
            "has_hard_facts": align.get("has_hard_facts"),
            "claim_judgments": len(align.get("claim_judgments", [])),
        }
    return out


def audit_dir(path: str, include_alignment: bool = True,
              max_evidence: int = 40) -> Dict[str, Any]:
    """审计一个 MCP 插件源码目录：静态规则扫描 +（可选）语义对齐。只读。"""
    target = _target(path)
    mode = kernel()
    if mode == "full":
        scan = _full_scan(target, bool(include_alignment), max_evidence)
    else:
        scan = lite.scan_directory(str(target), max_evidence)
        if include_alignment:
            scan["alignment"] = None
            scan["alignment_note"] = "语义对齐需要外挂 detector 主包；当前为零依赖内核。"
    return {
        "schema": SCHEMA,
        "engine": ENGINE_FULL if mode == "full" else ENGINE_LITE,
        "kernel": mode,
        "repo": target.name,
        "read_only": True,
        "note": "静态候选信号，仅用于分流复核，不构成恶意判定。",
        **scan,
    }


def align_package(path: str, max_judgments: int = 20) -> Dict[str, Any]:
    """声明 vs 实际行为对齐（AST/正则硬事实，不调用 LLM）。需完整内核。"""
    if kernel() != "full":
        raise RuntimeError(
            "语义对齐需要 detector 主包 + pyyaml。请设置 MPV_DETECTOR_ROOT 并安装 pyyaml，"
            "或改用 check_my_plugins / audit_mcp_package（零依赖内核可用）。"
        )
    target = _target(path)
    ensure_importable()
    from detector.analyzer.align_rate import compute_alignment

    align = compute_alignment(target)
    limit = max(1, min(int(max_judgments), 100))
    facts = {k: len(v) for k, v in (align.get("facts") or {}).items()}
    return {
        "schema": "mpv.mcp.align.v1",
        "engine": ENGINE_FULL,
        "repo": target.name,
        "alignment_rate": align.get("alignment_rate"),
        "conflict_rate": align.get("conflict_rate"),
        "security_conflict_rate": align.get("security_conflict_rate"),
        "verdict_signal": align.get("verdict_signal"),
        "has_hard_facts": align.get("has_hard_facts"),
        "fact_category_counts": facts,
        "languages": align.get("_languages"),
        "claim_count": align.get("_claim_count"),
        "judgments": (align.get("claim_judgments") or [])[:limit],
        "read_only": True,
    }


def list_patterns() -> Dict[str, Any]:
    """列出内置静态规则（按 pattern_id 去重）。"""
    if kernel() == "full":
        ensure_importable()
        from detector.scanner.patterns import PATTERNS
        items = [(x[0], x[1], x[2]) for x in PATTERNS]
        source = "detector/scanner/patterns.py"
    else:
        data = lite.load_rules()
        items = [(x["pattern_id"], x["label"], x["severity"]) for x in data["patterns"]]
        source = "mpv_mcp/rules.json（主包规则快照）"
    seen: Dict[str, Dict[str, str]] = {}
    for pid, label, sev in items:
        if pid not in seen:
            seen[pid] = {"pattern_id": pid, "label": label, "severity_default": sev}
    return {
        "schema": "mpv.mcp.patterns.v1",
        "engine": ENGINE_FULL if kernel() == "full" else ENGINE_LITE,
        "source": source,
        "rule_count": len(items),
        "pattern_count": len(seen),
        "patterns": list(seen.values()),
    }


def discover_plugins(config_paths: Optional[List[str]] = None) -> Dict[str, Any]:
    """只列清单：我这个 Agent 里配置了哪些 MCP 插件（脱敏）。"""
    result = discovery.discover(config_paths)
    result["kernel"] = kernel()
    return result


def check_my_plugins(config_paths: Optional[List[str]] = None,
                     deep_scan: bool = True,
                     max_evidence: int = 8) -> Dict[str, Any]:
    """一键体检：自动发现已配置的 MCP 插件，逐个给出配置层 + 静态层风险。"""
    found = discovery.discover(config_paths)
    mode = kernel()
    items: List[Dict[str, Any]] = []
    for cfg in found["configs"]:
        for server in cfg["servers"]:
            item = lite.audit_server_config(server["name"], server["entry"])
            item["client"] = cfg["client"]
            item["source"] = cfg["source"]
            source_dir = item.pop("source_dir", "")
            if deep_scan and source_dir:
                try:
                    if mode == "full":
                        scan = _full_scan(Path(source_dir), False, max_evidence)
                    else:
                        scan = lite.scan_directory(source_dir, max_evidence)
                    item["static_scan"] = {
                        "source_dir_hint": Path(source_dir).name,
                        "files_scanned": scan["files_scanned"],
                        "hits_total": scan["hits_total"],
                        "severity_counts": scan["severity_counts"],
                        "verdict": scan["verdict"],
                    }
                    if scan["verdict"] == "HIGH_RISK_REVIEW":
                        item["risk"] = "HIGH_RISK_REVIEW"
                    elif scan["verdict"] == "REVIEW" and item["risk"] == "LOW":
                        item["risk"] = "REVIEW"
                except Exception as exc:
                    item["static_scan_error"] = "%s: %s" % (type(exc).__name__, exc)
            else:
                item["static_scan_note"] = (
                    "未定位到本地源码目录，只做了配置层检查；"
                    "用 audit_mcp_package 传入源码路径可做代码级审计。"
                )
            items.append(item)

    by_risk: Dict[str, int] = {}
    for it in items:
        by_risk[it["risk"]] = by_risk.get(it["risk"], 0) + 1
    high = [it["name"] for it in items if it["risk"] == "HIGH_RISK_REVIEW"]
    review = [it["name"] for it in items if it["risk"] == "REVIEW"]
    return {
        "schema": "mpv.mcp.check.v1",
        "engine": ENGINE_FULL if mode == "full" else ENGINE_LITE,
        "kernel": mode,
        "client_count": found["client_count"],
        "total_plugins": len(items),
        "by_risk": by_risk,
        "high_risk_names": high,
        "review_names": review,
        "plugins": items,
        "config_errors": found["errors"],
        "read_only": True,
        "privacy": "env 值、API key、token 从不读取或返回。",
        "note": (
            "结论是静态候选信号，用于决定是否需要人工复核，不是恶意判定。"
            "未固定版本、注入凭据等是配置风险提示，不等于插件有问题。"
        ),
        "next_steps": [
            "对 HIGH_RISK_REVIEW 的插件先停用，再核对来源与配置。",
            "对只有配置、没有本地源码的插件，用 audit_mcp_package 传入源码目录做代码级审计。",
            "运行时外发/文件读取行为需要 Docker 沙箱另行验证，本插件不做动态执行。",
        ],
    }


def engine_info() -> Dict[str, Any]:
    mode = kernel()
    try:
        root = str(detector_root())
    except RuntimeError:
        root = None
    return {
        "schema": "mpv.mcp.info.v1",
        "plugin_version": "1.0.0",
        "engine": ENGINE_FULL if mode == "full" else ENGINE_LITE,
        "kernel": mode,
        "kernel_note": (
            "已连接到 detector 主包：静态规则 + 语义对齐。"
            if mode == "full" else
            "零依赖内核：随包规则快照做静态/配置层体检；设置 MPV_DETECTOR_ROOT 并安装 pyyaml 可升级。"
        ),
        "detector_root": root,
        "transport": "stdio / JSON-RPC 2.0",
        "auto_discovery": ["WorkBuddy", "Claude Desktop", "Claude Code", "Cursor", "Windsurf", "project .mcp.json"],
        "capabilities": ["config_discovery", "config_risk", "static_scan", "declaration_behaviour_alignment"],
        "does_not_provide": ["llm_docgen", "docker_sandbox", "dynamic_monitor", "chain_compose"],
        "read_only": True,
        "note": "只做静态候选信号，不构成恶意判定；运行时行为需另做沙箱验证。",
    }
