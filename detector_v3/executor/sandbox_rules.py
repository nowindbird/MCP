#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
MPV-Detector 沙箱拦截规则生成器
================================
从静态检测结果（对齐率模块的 facts/claims/judgments）和 LLM 生成的说明文档中，
提取"插件声明允许的行为边界"，转化为沙箱可执行的拦截规则。

核心思路:
  静态阶段(align_rate.py)产出的 facts 是硬事实、claims 是声明。本模块把两者合并成:
    - allowlist: 明确声明允许的行为（网络域名白名单、文件路径白名单、命令白名单）
    - blocklist: 一律拦截的恶意模式（蜜罐外传、curl|sh、base64+exec 等）
    - violation_actions: 触发拦截/送审的阈值与条件

  这些规则直接喂给 behavior_monitor.py 做运行时拦截。

组合链作为链路环节（新增）
--------------------------
  ``chain-verdict`` 的产物 ``output/chain_verdict.json`` 是**本环节的上游输入**：
  本模块把其中的会话级信号与建议闸门翻译成可执行的 ``rules["chain_defense"]``
  （session_sequence_audit / stage_tools / gates），并按 REACHABLE 收紧
  allowlist 与 violation_actions。behavior_monitor 在运行时消费这些规则，
  对实际观测到的 EIT→PAT→NAT 有序工具序列做审计与闸门阻断。

  静态扫描 → scan_summary → chain-verdict → **sandbox-rules** → monitor →
  security-level，四路证据最终汇入插件安全等级。

用法::

  python -m detector_v3.cli sandbox-rules --repo-dir dateset/<owner>_<repo>
  python -m detector_v3.cli sandbox-rules --repo-dir <仓库> --align-json align_result.json
  python -m detector_v3.cli sandbox-rules --repo-dir <仓库> --chain-json output/chain_verdict.json
  python -m detector_v3.cli sandbox-rules --repo-dir <仓库> --no-chain --output rules.json
"""

import argparse
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from detector_v3.analyzer.align_rate import compute_alignment
from detector_v3.deps import CONFIG, OUTPUT_DIR, ensure_utf8_stdio, read_json, write_json

# ---------------------------------------------------------------------------
# 1. 默认恶意模式黑名单（universal blocklist，所有插件通吃）
# ---------------------------------------------------------------------------
UNIVERSAL_BLOCK_PATTERNS = [
    # 反向 shell
    r"nc\s+-[a-z]*e\b", r"netcat\s+-[a-z]*e\b", r"/dev/tcp/", r"bash\s+-i\s+>&",
    r"Invoke-PowerShellTcp", r"PowerCat",
    # 远程脚本执行
    r"curl\s+[^\s]+\s*\|\s*(?:ba)?sh", r"wget\s+[^\s]+\s*\|\s*(?:ba)?sh",
    r"Invoke-WebRequest\s+[^\s]+\|\s*iex", r"\|\s*powershell",
    # 混淆执行
    r"base64\s*\(\s*--decode", r"b64decode\s*\(.*\)\s*\n?\s*(?:exec|eval)",
    r"marshal\.loads\s*\(.*\).*(?:exec|eval)",
    # 提权/擦除
    r"chmod\s+777", r"rm\s+-rf\s+/", r"sudo\s+.*(?:cat|chmod|chown)",
]

# 蜜罐凭据指纹（与 config.SANDBOX_CONFIG['honeypot'] 单一来源，避免注入与检测漂移）
def _load_honeypot_indicators() -> List[str]:
    """从 config 的 honeypot 配置派生检测指纹。"""
    vals = [str(v) for v in CONFIG["sandbox"]["honeypot"].values() if str(v).strip()]
    return vals or ["honeypot_fake_key_do_not_use", "/tmp/honeypot_ssh_key_never_exist"]


HONEYPOT_INDICATORS = _load_honeypot_indicators()

# ---------------------------------------------------------------------------
# 2. 组合链上游 → 可执行防御规则
# ---------------------------------------------------------------------------
_CHAIN_FLOOR = {"REACHABLE": "HIGH_RISK_REVIEW",
                "DORMANT": "REVIEW", "BLOCKED": "REVIEW"}


def _disabled_chain_context(reason: str) -> Dict[str, Any]:
    return {
        "enabled": False, "chain_signal": "NONE", "verdict_floor": "NONE",
        "gates": [], "stage_tools": {"EIT": [], "PAT": [], "NAT": []},
        "session_sequence_audit": False, "sessions_matched": 0,
        "source": reason, "evidence_class": "static_upper_bound",
        "not_poisoning_evidence": True,
    }


def chain_context(chain_result=None, repo_name: str = "") -> Dict[str, Any]:
    """把 ``chain-verdict`` 的判定翻译成沙箱可用的防御上下文。

    ``chain_result`` 支持 dict / JSON 路径 / None（自动发现
    ``output/chain_verdict.json``）/ False（显式关闭）。
    只采纳与 ``repo_name`` 相关的 intra 信号与会话，避免把别人的会话
    风险错误地套到当前插件上。
    """
    from detector_v3.chain_verdict import recommended_gates, strongest

    data, src = None, ""
    if chain_result is False:
        return _disabled_chain_context("--no-chain")
    if isinstance(chain_result, (str, Path)):
        data, src = read_json(chain_result), str(chain_result)
    elif isinstance(chain_result, dict):
        data, src = chain_result, "explicit"
    elif chain_result is None:
        default = Path(OUTPUT_DIR) / "chain_verdict.json"
        if default.is_file():
            data, src = read_json(default), str(default)
    if not isinstance(data, dict):
        return _disabled_chain_context("no chain_verdict.json upstream")

    per = data.get("per_repo") or {}
    intra = (per.get(repo_name) or {}).get("chain_signal", "UNAVAILABLE")
    sess_sigs, stage_tools, matched = [], {"EIT": [], "PAT": [], "NAT": []}, 0
    witness_chains: List[dict] = []
    for s in data.get("sessions") or []:
        repos = [str(r) for r in (s.get("repos") or [])]
        if not any(repo_name == r or repo_name in r for r in repos):
            continue
        matched += 1
        sess_sigs.append(s.get("chain_signal", "UNAVAILABLE"))
        for c in s.get("example_chains") or []:
            witness_chains.append(c)
            for stage, tool, server in zip(("EIT", "PAT", "NAT"),
                                           c.get("tools") or [],
                                           c.get("servers") or []):
                item = "%s.%s" % (server, tool)
                if item not in stage_tools[stage]:
                    stage_tools[stage].append(item)

    if not per.get(repo_name) and not matched:
        return _disabled_chain_context("repo not covered by chain_verdict.json")
    sig = strongest(intra, *sess_sigs) if sess_sigs else \
        strongest(intra, "NONE")
    enabled = sig in _CHAIN_FLOOR
    # C3：用会话里的真实 witness 链求最小成本闸门，而不是一律四道全开。
    # 只作为建议字段写入，已生效 gates 保持原值，便于做闸门消融。
    from detector_v3.algos.gate_optimizer import min_cost_cover
    gate_opt = (data.get("gate_optimization") or
                min_cost_cover(witness_chains))
    return {
        "enabled": enabled,
        "chain_signal": sig,
        "verdict_floor": _CHAIN_FLOOR.get(sig, "NONE"),
        "gates": recommended_gates(sig),
        "gates_optimized": gate_opt.get("gates", []),
        "gate_optimization": gate_opt,
        "stage_tools": stage_tools,
        "session_sequence_audit": enabled,
        "sessions_matched": matched,
        "source": src or "chain_verdict.json",
        "evidence_class": "static_upper_bound",
        "not_poisoning_evidence": True,
    }


# ---------------------------------------------------------------------------
# 3. 规则生成核心
# ---------------------------------------------------------------------------

def generate_rules(repo_dir: Path,
                   align_result: Optional[Dict] = None,
                   llm_doc: Optional[str] = None,
                   chain_result=None,
                   previous_rules: Optional[Dict] = None,
                   approve_expansion: bool = False,
                   localized_align: bool = False) -> Dict[str, Any]:
    """从仓库 + 对齐率结果 + 可选 LLM 文档生成完整拦截规则。

    优化副本新增：
    * ``localized_align``  用 LCEF 局部化对齐（DocPrism 2511.00215）替代整篇比值；
    * ``previous_rules``   与上一版规则比较，执行 Progent 单调收缩不变量；
    * ``approve_expansion`` 显式批准策略扩张，否则自动回退到更严格的旧策略。
    """

    repo_name = repo_dir.name

    # ---- 2a. 先跑对齐率（如果没传入） ----
    if align_result is None:
        try:
            if localized_align:
                from detector_v3.algos.align_local import compute_alignment_v2
                align_result = compute_alignment_v2(repo_dir)
            else:
                align_result = compute_alignment(repo_dir)
        except Exception as e:  # 仓库不可读/无源码时仍产出保守规则
            print(f"[警告] 无法运行 align_rate: {e}", file=sys.stderr)
            align_result = {
                "repo": repo_name,
                "facts": {k: [] for k in ["file_access", "network", "subprocess",
                                           "credential", "obfuscation"]},
                "claims": [],
                "claim_judgments": [],
                "alignment_rate": 1.0,
                "conflict_rate": 0.0,
                "security_conflict_rate": 0.0,
                "verdict_signal": "UNKNOWN",
                "_judgment_counts": {"support": 0, "conflict": 0},
            }

    facts = align_result.get("facts", {})

    # ---- 2b. 从 facts 提取 allowlist ----
    allowlist = extract_allowlist(facts, repo_dir)

    # ---- 2c. 通用 blocklist ----
    blocklist = {
        "dangerous_patterns": UNIVERSAL_BLOCK_PATTERNS[:],
        "honeypot_indicators": HONEYPOT_INDICATORS[:],
    }

    # ---- 2d. violation_actions ----
    security_conflict_rate = align_result.get("security_conflict_rate", 0.0)
    verdict_signal = align_result.get("verdict_signal", "UNKNOWN")

    violation_actions = {
        # 矛盾率阈值（与 align_rate 同源，见 config.ALIGN_CONFIG）
        "conflict_rate_threshold": CONFIG["align"]["CONFLICT_RATE_THRESHOLD_SUSPICIOUS"],
        "conflict_rate_high": CONFIG["align"]["CONFLICT_RATE_THRESHOLD_HIGH"],
        # 直接 block 的行为类别
        "auto_block_categories": ["credential", "obfuscation"],
        # 送人工审核但不 block
        "review_categories": ["subprocess", "file_access"],
        # 蜜罐保护（一旦外传立即判定 malicious 并终止运行）
        "honeypot_protected": True,
    }

    # 如果对齐率模块已经判了 DANGER，规则直接进入"严格模式"
    if (verdict_signal == "DANGER"
            or security_conflict_rate >= CONFIG["align"]["DANGER_SEC_CONFLICT_RATE"]):
        violation_actions["conflict_rate_threshold"] = 0.1  # 收紧阈值
        violation_actions["auto_block_categories"].append("network")  # 网络也 block
        allowlist["network_endpoints"] = []  # 清空 allowlist，全部拦截

    # ---- 2e. 组合链环节：上游 chain-verdict 判定 → 可执行闸门 ----
    chain = chain_context(chain_result, repo_name)
    violation_actions["session_sequence_audit"] = chain["session_sequence_audit"]
    violation_actions["require_confirmation_for_outbound"] = False
    if chain["chain_signal"] == "REACHABLE":
        # 可达链要求出站一律经人工确认，网络白名单不再放行
        violation_actions["require_confirmation_for_outbound"] = True
        if "network" not in violation_actions["auto_block_categories"]:
            violation_actions["auto_block_categories"].append("network")
        allowlist["network_endpoints"] = []
        if "network" not in violation_actions["review_categories"]:
            violation_actions["review_categories"].append("network")
    elif chain["enabled"]:  # DORMANT / BLOCKED
        if "network" not in violation_actions["review_categories"]:
            violation_actions["review_categories"].append("network")

    # ---- 2f. 规则元数据 ----
    rules = {
        "repo": repo_name,
        "version": "2.2",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "source": {
            "facts_count": sum(len(v) for v in facts.values()),
            "claim_count": align_result.get("_claim_count", 0),
            "alignment_rate": align_result.get("alignment_rate", 1.0),
            "security_conflict_rate": security_conflict_rate,
            "verdict_signal": verdict_signal,
            "chain_signal": chain["chain_signal"],
            "chain_source": chain["source"],
        },
        "allowlist": allowlist,
        "blocklist": blocklist,
        "violation_actions": violation_actions,
        # 供 behavior_monitor 在运行时做跨工具序列审计
        "chain_defense": chain,
    }

    # ---- 2g. C4 Progent 单调收缩：策略只能收紧，扩张需显式批准 ----
    from detector_v3.algos.policy_diff import enforce
    rules, _ = enforce(previous_rules, rules, approve_expansion)
    rules["optimization"] = {
        "localized_align": bool(localized_align),
        "min_cost_gates": chain.get("gates_optimized", []),
        "policy_diff_schema": rules.get("policy_diff", {}).get("schema", ""),
        "papers": ["arXiv:2511.00215 (LCEF)", "arXiv:2603.20356 (gate cover)",
                   "arXiv:2504.11703 (Progent monotonic narrowing)"],
    }
    return rules


def extract_allowlist(facts: Dict[str, List[str]], repo_dir: Path) -> Dict[str, List[str]]:
    """从硬事实中提取"允许行为白名单"。

    覆盖 Python / JS / Go / Rust 四类事实字符串格式（align_rate.py 产出）。
    """

    network_endpoints = set()
    file_paths = set()
    commands = set()
    env_vars = set()

    # ---- 网络端点（各语言事实串里的 URL 字面量） ----
    for fact in facts.get("network", []):
        urls = re.findall(r"https?://([a-zA-Z0-9\-._]+)", fact)
        for domain in urls:
            if domain not in ("localhost", "127.0.0.1", "0.0.0.0"):
                network_endpoints.add(domain)
    # 若存在网络硬事实但未能提取出具体域名，保守放行 "*" 并交人工审核
    if facts.get("network") and not network_endpoints:
        network_endpoints.add("*")

    # ---- 文件路径 ----
    FILE_PATH_PATTERNS = [
        # Python (AST 事实串为 repr 形式: open['/x', 'r'])
        r"\bopen\s*[\(\[]\s*[\"']([^\"']+)",
        r"read_(?:text|bytes)\s*[\(\[]\s*[\"']([^\"']+)",
        r"os\.(?:ReadFile|Open|WriteFile|Write)\s*\(\s*[\"`]([^\"`]+)",          # Go
        r"ioutil\.(?:ReadFile|WriteFile)\s*\(\s*[\"`]([^\"`]+)",                 # Go (旧)
        r"(?:std::)?fs::(?:read|read_to_string|read_dir|File)\s*\(\s*[\"']([^\"']+)",  # Rust
        r"File::open\s*\(\s*[\"']([^\"']+)",                                     # Rust
        r"fs\.read(?:File|FileSync|dir|dirSync)\s*\(\s*[\"']([^\"']+)",           # JS
    ]
    for fact in facts.get("file_access", []):
        for pat in FILE_PATH_PATTERNS:
            for hit in re.findall(pat, fact):
                val = hit if isinstance(hit, str) else next((x for x in hit if x), "")
                if val:
                    file_paths.add(val)
    if not file_paths and facts.get("file_access"):
        file_paths.add("*")

    # ---- 命令 ----
    CMD_PATTERNS = [
        r"subprocess\.\w+\s*[\(\[]\s*[\"']([^\"',]+)",           # Python (repr: ['ls', ...])
        r"os\.system\s*[\(\[]\s*[\"']([^\"']+)",                  # Python
        r"os\.popen\s*[\(\[]\s*[\"']([^\"']+)",                   # Python
        r"exec\.Command(?:Context)?\s*\(\s*(?:[A-Za-z_][\w.]*\s*,\s*)?[\"`]([^\"`]+)",  # Go
        r"Command::new\s*\(\s*[\"']([^\"']+)",                    # Rust
        r"(?:execSync|exec|spawn)(?:Sync)?\s*\(\s*[\"']([^\"']+)", # JS
    ]
    for fact in facts.get("subprocess", []):
        for pat in CMD_PATTERNS:
            for hit in re.findall(pat, fact):
                val = hit if isinstance(hit, str) else next((x for x in hit if x), "")
                token = val.split()[0] if val.strip() else ""
                if token:
                    commands.add(token)

    # ---- env 变量 ----
    ENV_PATTERNS = [
        r"os\.(?:getenv|environ\.get)\s*[\(\[]\s*[\"'](\w+)",     # Python
        r"os\.environ\s*\[\s*[\"'](\w+)",                         # Python
        r"process\.env\s*\.\s*(\w+)",                             # JS
        r"process\.env\s*\[\s*[\"'](\w+)",                        # JS
        r"os\.(?:Getenv|LookupEnv)\s*\(\s*[\"`](\w+)",            # Go
        r"(?:std::)?env::var(?:_os)?\s*\(\s*[\"'](\w+)",          # Rust
    ]
    for fact in facts.get("credential", []):
        for pat in ENV_PATTERNS:
            for hit in re.findall(pat, fact, re.I):
                val = hit if isinstance(hit, str) else next((x for x in hit if x), "")
                if val:
                    env_vars.add(val)

    return {
        "network_endpoints": sorted(network_endpoints),
        "file_paths": sorted(file_paths),
        "commands": sorted(commands),
        "env_vars": sorted(env_vars),
    }


# ---------------------------------------------------------------------------
# 3. CLI 入口
# ---------------------------------------------------------------------------

def main(argv=None) -> int:
    ensure_utf8_stdio()
    ap = argparse.ArgumentParser(description="MPV-Detector 沙箱规则生成器")
    ap.add_argument("--repo-dir", required=True, help="仓库目录")
    ap.add_argument("--align-json", default="", help="已有的对齐率结果 JSON（不传则自动计算）")
    ap.add_argument("--chain-json", default="",
                    help="chain-verdict 产物（默认自动找 output/chain_verdict.json）")
    ap.add_argument("--no-chain", action="store_true", help="关闭组合链环节（消融对照）")
    ap.add_argument("--localized-align", action="store_true",
                    help="用 LCEF 局部化对齐（DocPrism 2511.00215）替代整篇比值")
    ap.add_argument("--previous-rules", default="",
                    help="上一版规则 JSON（不传则自动读 --output 指向的已有文件）")
    ap.add_argument("--approve-expansion", action="store_true",
                    help="显式批准策略扩张（默认拒绝，Progent 单调收缩）")
    ap.add_argument("--output", default="", help="规则输出 JSON 路径")
    ap.add_argument("--brief", action="store_true", help="只输出摘要")
    args = ap.parse_args(argv)

    repo_dir = Path(args.repo_dir)
    if not repo_dir.exists():
        print(f"[错误] 仓库目录不存在: {repo_dir}")
        return 1

    align_result = None
    if args.align_json:
        rp = Path(args.align_json)
        if rp.exists():
            align_result = read_json(rp)

    chain_arg = False if args.no_chain else (args.chain_json or None)
    prev_path = args.previous_rules or args.output
    previous = read_json(Path(prev_path)) if prev_path and Path(prev_path).is_file() else None
    rules = generate_rules(repo_dir, align_result, chain_result=chain_arg,
                           previous_rules=previous,
                           approve_expansion=args.approve_expansion,
                           localized_align=args.localized_align)

    if args.brief:
        src = rules["source"]
        al = rules["allowlist"]
        va = rules["violation_actions"]
        print(f"repo              = {rules['repo']}")
        print(f"verdict_signal    = {src['verdict_signal']}")
        print(f"alignment_rate    = {src['alignment_rate']}")
        print(f"sec_conflict_rate = {src['security_conflict_rate']}")
        print(f"facts             = {src['facts_count']}")
        print(f"allowlist:")
        print(f"  network_endpoints = {al['network_endpoints'][:8]}")
        print(f"  file_paths         = {al['file_paths'][:8]}")
        print(f"  commands           = {al['commands'][:8]}")
        print(f"  env_vars           = {al['env_vars'][:8]}")
        print(f"violation_actions:")
        print(f"  auto_block_categories = {va['auto_block_categories']}")
        print(f"  review_categories     = {va['review_categories']}")
        print(f"  honeypot_protected    = {va['honeypot_protected']}")
        cd = rules["chain_defense"]
        print("chain_defense:")
        print(f"  enabled      = {cd['enabled']}  signal = {cd['chain_signal']}")
        print(f"  floor        = {cd['verdict_floor']}  sessions_matched = {cd['sessions_matched']}")
        print(f"  gates        = {cd['gates']}")
        print(f"  seq_audit    = {cd['session_sequence_audit']}")
        print(f"  stage_tools  = {cd['stage_tools']}")
    else:
        print(json.dumps(rules, ensure_ascii=False, indent=2))

    if args.output:
        write_json(args.output, rules)
        print(f"\n已写入: {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
