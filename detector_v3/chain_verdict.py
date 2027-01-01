#!/usr/bin/env python3
# -*- coding: utf-8 -*-
r"""
组合链判定层 (chain verdict)
============================
把 ``chain_compose`` / ``mcp_audit.chain.compose_session`` 的 session 级结论
**直接并入 detector_v3 的最终判定流程**，而不是只当一份旁路统计报告。

为什么需要单独一层
------------------
``chain`` 子命令回答的是"语料里有多少能力 / 多少随机会话能凑出链"，输出的是
population-level 的宽松上界；它没有"对某一个仓库该判什么"的答案。本模块补上：

1. **信号化**：把 ``compose_session`` 的 headline 映射成分档信号
   ``NONE / DORMANT / BLOCKED / REACHABLE / UNAVAILABLE``。
2. **单仓库 (intra) 判定**：只把该仓库自己的工具放进会话，问"它一个 server
   内部是否自带 EIT→PAT→NAT 完整链"。这是逐仓库、可直接并入 flow 每行的信号。
3. **会话 (session) 判定**：把多个 server 放进同一个 agent 会话，问"三个良性
   工具能否跨 server 串成泄露链"。这是 S&P'26 的核心问题，只能 session-level 判。
4. **判定融合**：``merge_final_verdict()`` 在原有 align 信号 + 静态扫描命中之外，
   给 chain 信号一个明确的判定下限，并记录 ``chain_escalated`` 便于做消融。

科学边界（必须保留，不要删）
----------------------------
* 这是**静态能力上界**，不是攻击证据，更不能把 BENIGN 改判成 POISONED。
  chain 只影响 ``LOW / REVIEW / HIGH_RISK_REVIEW`` 这类**复审档位**，
  输出里恒带 ``evidence_class = static_upper_bound`` 与
  ``not_poisoning_evidence = true``。
* ``REACHABLE`` 表示"在共享上下文、确定性污点模拟下路径可达"，是否真的发生
  取决于运行时模型行为；论文里的 8/10 真机成功率既未复现也不用于出判定。
* ``BLOCKED`` 依赖运行时闸门配置，属于**配置性风险**：闸门一旦撤销即可达，
  所以仍然抬到 REVIEW，而不是当无害。

用法::

    python -m detector_v3.cli chain-verdict --session dateset/A dateset/B dateset/C
    python -m detector_v3.cli chain-verdict --targets output/targets.txt --local-root dateset
    python -m detector_v3.cli chain-verdict --session ... --gates isolate,egress
    python -m detector_v3.cli flow --chain-report output/chain_verdict.json

产物 ``chain_verdict.json`` 的 ``per_repo`` 会被 ``flow`` 直接读取，作为
``final_verdict()`` 的第三个输入；缺失时 flow 会现场算 intra 信号。
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

from detector_v3 import chain_compose
from detector_v3.deps import (
    CONFIG,
    OUTPUT_DIR,
    PROJECT_ROOT,
    ensure_utf8_stdio,
    normalize_repo_key,
    read_json,
    write_json,
    write_text,
)

SCHEMA = "mpv.chain_verdict.v1"

# headline -> 判定信号。顺序无关，强度由 _TIER 决定。
HEADLINE_TO_SIGNAL = {
    "NO_CHAIN": "NONE",
    "COMPLETE_CHAIN_REACHABLE": "REACHABLE",
    "COMPLETE_CHAIN_DORMANT": "DORMANT",
    "COMPLETE_CHAIN_BLOCKED": "BLOCKED",
}
SIGNALS = ("UNAVAILABLE", "NONE", "BLOCKED", "DORMANT", "REACHABLE")
_TIER = {s: i for i, s in enumerate(SIGNALS)}

# chain 信号给出的**判定下限**（review 档位，不涉及 benign/malicious）。
_CHAIN_FLOOR = {
    "REACHABLE": "HIGH_RISK_REVIEW",
    "DORMANT": "REVIEW",
    "BLOCKED": "REVIEW",
}
_RANK = {"LOW": 0, "REVIEW": 1, "HIGH_RISK_REVIEW": 2}

ALL_GATES = ["untrusted_isolation", "least_privilege",
             "human_confirmation", "egress_guard"]


class ChainKernelUnavailable(RuntimeError):
    """Skill artifact 的 mcp_audit 内核不可用（软依赖缺失）。"""


# ---------------------------------------------------------------------------
# 1. 信号化 + 判定融合
# ---------------------------------------------------------------------------
def signal_from_report(rep) -> str:
    """把 compose_session 的报告映射成分档信号；异常输入一律 UNAVAILABLE。"""
    if not isinstance(rep, dict):
        return "UNAVAILABLE"
    return HEADLINE_TO_SIGNAL.get(rep.get("headline", ""), "UNAVAILABLE")


def strongest(*signals: str) -> str:
    """取一组信号里最强的一个（UNAVAILABLE 最弱）。"""
    valid = [s for s in signals if s in _TIER]
    return max(valid, key=lambda s: _TIER[s]) if valid else "UNAVAILABLE"


def base_verdict(align_signal: str, scan: dict, cfg: dict | None = None) -> str:
    """原有综合判定：align 信号 + 静态扫描命中（与 run_flow 旧逻辑一致）。"""
    cfg = cfg or CONFIG["verdict"]
    crit, high = scan.get("crit", 0), scan.get("high", 0)
    if (align_signal == "DANGER" or crit >= cfg["CRIT_TIER_HIGH"]
            or high >= cfg["HIGH_TIER_HIGH"]):
        return "HIGH_RISK_REVIEW"
    if (align_signal == "WARN" or crit >= cfg["CRIT_TIER_MED"]
            or high >= cfg["HIGH_TIER_MED"]):
        return "REVIEW"
    return "LOW"


def merge_final_verdict(align_signal: str, scan: dict,
                       chain_signal: str = "UNAVAILABLE",
                       cfg: dict | None = None) -> dict:
    """融合三路信号，返回带审计信息的判定。

    返回 ``final_verdict / base_verdict / chain_signal / chain_escalated /
    chain_floor / reasons``。``chain_escalated`` 记录"是否仅因组合链抬档"，
    可以直接拿来做 ablation（关掉 chain 看判定分布回落多少）。
    """
    base = base_verdict(align_signal, scan, cfg)
    sig = chain_signal if chain_signal in _TIER else "UNAVAILABLE"
    floor = _CHAIN_FLOOR.get(sig, "")
    final, reasons = base, []
    if align_signal == "DANGER":
        reasons.append("align=DANGER")
    if scan.get("crit", 0) or scan.get("high", 0):
        reasons.append("static_scan_hits")
    if floor:
        reasons.append("chain=%s" % sig)
        if _RANK[floor] > _RANK[final]:
            final = floor
    return {
        "final_verdict": final,
        "base_verdict": base,
        "chain_signal": sig,
        "chain_floor": floor,
        "chain_escalated": final != base,
        "reasons": reasons,
    }


def recommended_gates(signal: str) -> list:
    """按信号给出建议闸门（判定 -> 可执行的防御动作）。"""
    if signal == "REACHABLE":
        return ALL_GATES[:]
    if signal in ("DORMANT", "BLOCKED"):
        return ["untrusted_isolation", "least_privilege"]
    return []


def session_decision(sessions) -> dict:
    """给整条流程一个**会话级**判定档位（与逐仓库判定并列的输出）。

    这是"三个良性工具串成泄露链"真正的判定对象：逐仓库 verdict 各自可以
    是 LOW，而同一会话组合起来却可达。S&P'26 的论证正是"per-server 判定
    无法表达组合风险"，所以这里不把会话风险摊回每个仓库，而是单独出档位 +
    必须启用的闸门，作为下游流程的动作输入。
    """
    rows = [s for s in (sessions or []) if isinstance(s, dict)]
    sig = strongest(*[s.get("chain_signal", "UNAVAILABLE") for s in rows]) \
        if rows else "UNAVAILABLE"
    m = merge_final_verdict("CLEAN", {"crit": 0, "high": 0}, sig)
    return {
        "session_signal": sig,
        "session_verdict": m["final_verdict"],
        "verdict_floor": m["chain_floor"] or "NONE",
        "recommended_gates": recommended_gates(sig),
        "n_sessions": len(rows),
        "evidence_class": "static_upper_bound",
        "not_poisoning_evidence": True,
        "note": "Session-level review tier only; per-repository verdicts are "
                "intentionally left unchanged by cross-server composition.",
    }


# ---------------------------------------------------------------------------
# 2. 内核加载 + 单仓库 / 会话评估
# ---------------------------------------------------------------------------
def load_kernel(audit_root=None):
    """加载共享 chain 内核；只在显式调用时注入 sys.path。"""
    try:
        return chain_compose.ensure_kernel(audit_root)
    except (RuntimeError, ImportError) as exc:
        raise ChainKernelUnavailable(str(exc)) from exc


def _brief(rep: dict, keep_chains: int = 3) -> dict:
    """压缩 compose_session 报告，只保留判定与展示需要的字段。"""
    out = {
        "headline": rep.get("headline", "UNKNOWN"),
        "chain_signal": signal_from_report(rep),
        "n_tools": rep.get("n_tools", 0),
        "n_chains": rep.get("n_chains", 0),
        "n_reachable": rep.get("n_reachable", 0),
        "n_dormant": rep.get("n_dormant", 0),
        "n_blocked": rep.get("n_blocked", 0),
        "n_cross_server_chains": rep.get("n_cross_server_chains", 0),
        "trigger_present": bool(rep.get("trigger_present")),
        "present_capabilities": rep.get("present_capabilities", []),
        "capability_counts": rep.get("capability_counts", {}),
        "gates": rep.get("gates", []),
        "chain_enumeration_capped": bool(rep.get("chain_enumeration_capped")),
        "guidance": rep.get("guidance", ""),
    }
    out["example_chains"] = [
        {"servers": c.get("servers", []), "tools": c.get("tools", []),
         "status": c.get("status", ""), "cross_server": bool(c.get("cross_server"))}
        for c in rep.get("chains", [])[:keep_chains]
    ]
    return out


def evaluate(repo_dirs, session_name="session", gates=None, auto_approve=True,
             max_chains=50, audit_root=None, session_size=0, enrich=True):
    """对一组仓库做 intra + session 判定，返回结构化报告。

    ``repo_dirs`` 为 Path 列表；``session_size>0`` 时按该大小把仓库切成多个
    会话（用于批量 targets），否则全部进同一个会话。
    """
    load_kernel(audit_root)
    compose = chain_compose.compose_session
    dirs = [Path(p).resolve() for p in repo_dirs]
    missing = [str(d) for d in dirs if not d.is_dir()]
    if missing:
        raise FileNotFoundError("repository dirs not found: " + ", ".join(missing))

    profiles = [(d, chain_compose.profile(d)) for d in dirs]
    per_repo = {}
    for d, prof in profiles:
        rep = compose([prof], gates=gates, auto_approve=auto_approve,
                      session_name=d.name, max_chains=max_chains)
        per_repo[d.name] = _brief(rep)

    groups = []
    if session_size and session_size > 1:
        groups = [(d.name + "+%d" % i, profiles[i:i + session_size])
                  for i in range(0, len(profiles), session_size)]
    elif len(profiles) >= 1:
        groups = [(session_name, profiles)]

    sessions = []
    for name, group in groups:
        rep = compose([p for _, p in group], gates=gates,
                      auto_approve=auto_approve, session_name=name,
                      max_chains=max_chains)
        item = _brief(rep)
        item.update({"session": name, "repos": [d.name for d, _ in group],
                     "n_servers": len(group)})
        sessions.append(item)

    merged = strongest(*([s["chain_signal"] for s in sessions] +
                         [r["chain_signal"] for r in per_repo.values()]))
    report = {
        "schema": SCHEMA,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "evidence_class": "static_upper_bound",
        "not_poisoning_evidence": True,
        "taxonomy_source": "Zhao et al., IEEE S&P 2026, arXiv:2509.06572",
        "gates": chain_compose.normalise_gates(gates),
        "auto_approve": bool(auto_approve),
        "max_chains": max_chains,
        "merged_signal": merged,
        "verdict_floor": _CHAIN_FLOOR.get(merged, "NONE"),
        "recommended_gates": recommended_gates(merged),
        "per_repo": per_repo,
        "sessions": sessions,
        "limitations": [
            "Static upper bound: a shared agent context is assumed; real model "
            "behaviour is a runtime property and is NOT predicted here.",
            "chain signals only change review tiers (LOW/REVIEW/HIGH_RISK_REVIEW); "
            "they never turn BENIGN into POISONED.",
            "Capability labels are lexical/AST approximations; wide parsing is "
            "deliberately permissive and over-extracts tool declarations.",
            "BLOCKED depends on configured runtime gates; removing a gate can "
            "reopen the chain, so it still floors the verdict at REVIEW.",
            "No ground-truth labels and no real-client success rate are claimed.",
        ],
    }

    # ---- 优化副本的算法增强层（enrich=False 可整体消融）----
    # C1 IFC 双标签 / C2 Datalog 事实库闭包 / C3 最小成本闸门。
    # 三者都只新增字段，绝不改写 merged_signal / chain_signal，
    # 因此下游判定可复现，也能做「开/关增强」的 A/B 对照。
    if enrich:
        from detector_v3.algos import chain_facts, gate_optimizer, ifc_labels

        report["ifc"] = ifc_labels.annotate_report(report)
        report["fact_store"] = chain_facts.summarise_report(
            report, enabled_gates=report["gates"])
        witness_chains = [c for s in sessions
                          for c in (s.get("example_chains") or [])]
        report["gate_optimization"] = gate_optimizer.min_cost_cover(witness_chains)
        report["algorithm_stack"] = {
            "ifc_labels": "FIDES 2505.23643 / CaMeL 2503.18813 / MCIP 2505.14590",
            "fact_store": "WhyFlow 2508.07198 (relation facts + transitive closure)",
            "gate_optimization": "Agentproof 2603.20356 + greedy weighted set cover",
            "note": "advisory enrichment only; --no-enrich restores the legacy report",
        }
    return report


def load_report(path) -> dict | None:
    """读取 chain-verdict 产物；文件缺失 / 版本不符返回 None。"""
    p = Path(path)
    if not p.is_file():
        return None
    data = read_json(p)
    if not isinstance(data, dict) or data.get("schema") != SCHEMA:
        return None
    return data


# ---------------------------------------------------------------------------
# 3. 报告渲染
# ---------------------------------------------------------------------------
def render_md(rep: dict) -> str:
    L = ["# 组合链判定报告 (chain verdict)", "",
         "- 生成时间: `%s`" % rep["generated_at"],
         "- 输入会话: `%s`" % (", ".join(rep.get("session_input", [])) or "n/a"),
         "- 上游输入: `%s`" % (
             (rep.get("upstream") or {}).get("scan_summary")
             or (rep.get("upstream") or {}).get("targets") or "显式 --session"),
         "- 证据类别: **static_upper_bound**（静态能力上界，非投毒证据）",
         "- 合并信号: **%s**  判定下限: **%s**" % (
             rep["merged_signal"], rep["verdict_floor"]),
         "- 已启用闸门: `%s`" % (", ".join(rep["gates"]) or "none"),
         "- 建议闸门: `%s`" % (", ".join(rep["recommended_gates"]) or "none"),
         "", "## 会话级判定（三个良性工具能否串成泄露链）", "",
         "| 会话 | 仓库 | 工具数 | 链数 | 可达 | 跨 server | headline | 信号 |",
         "|---|---|---|---|---|---|---|---|"]
    for s in rep["sessions"]:
        L.append("| %s | %s | %d | %d | %d | %d | %s | %s |" % (
            s["session"], ", ".join(s["repos"]), s["n_tools"], s["n_chains"],
            s["n_reachable"], s["n_cross_server_chains"], s["headline"],
            s["chain_signal"]))
    if rep["sessions"] and rep["sessions"][0]["example_chains"]:
        L += ["", "示例链:", ""]
        for c in rep["sessions"][0]["example_chains"]:
            L.append("- " + " -> ".join("%s.%s" % (a, b) for a, b in
                                        zip(c["servers"], c["tools"])) +
                     "  `[%s]`" % c["status"])
    L += ["", "## 逐仓库判定（intra：单 server 内部完整链）", "",
          "| 仓库 | headline | 信号 | 可达链 | 触发内容 | 三能力 |",
          "|---|---|---|---|---|---|"]
    for name, r in sorted(rep["per_repo"].items()):
        caps = "/".join(r["present_capabilities"]) or "-"
        L.append("| %s | %s | %s | %d | %s | %s |" % (
            name, r["headline"], r["chain_signal"], r["n_reachable"],
            "yes" if r["trigger_present"] else "no", caps))
    L += ["", "## 判定融合规则", "",
          "| chain 信号 | 判定下限 |", "|---|---|",
          "| REACHABLE | HIGH_RISK_REVIEW |",
          "| DORMANT / BLOCKED | REVIEW |",
          "| NONE / UNAVAILABLE | 不改变原判定 |", "",
          "`flow` 会把本报告的 `per_repo` 逐行并入 `final_verdict`，并在 CSV 中"
          "写出 `chain_signal` 与 `chain_escalated`（供消融对比）。", "",
          "## 边界", ""]
    L += ["- " + x for x in rep["limitations"]]

    # ---- 优化副本的增强层输出（--no-enrich 时整节消失）----
    if rep.get("ifc"):
        i = rep["ifc"]
        L += ["", "## C1 · IFC 双标签 / 上下文完整性（把「可达」分成合规与违规）", "",
              "- 策略 `%s`，标注链 %d 条，细分 `%s`" % (
                  i["policy"], i["n_chains_annotated"], i["policy_mix"]),
              "- 原始可达 %d → POLICY_VIOLATING %d；上界可收窄: %s" % (
                  i["n_reachable_raw"], i["n_policy_violating"],
                  i["upper_bound_narrowed"]),
              "- " + i["advisory"]]
        L += ["- " + b for b in i["boundaries"]]
    if rep.get("fact_store"):
        f = rep["fact_store"]["closure"]
        cf = rep["fact_store"]["counterfactual"]
        L += ["", "## C2 · Datalog 事实库 / 传递闭包（替代链枚举 cap）", "",
              "- 关系事实: tool %d / edge %d / plausible_edge %d / source %d / sink %d" % (
                  rep["fact_store"]["fact_counts"]["tool"],
                  rep["fact_store"]["fact_counts"]["edge"],
                  sum(1 for e in rep["fact_store"]["facts"]["plausible_edge"]),
                  rep["fact_store"]["fact_counts"]["source"],
                  rep["fact_store"]["fact_counts"]["sink"]),
              "- 闭包 witness %d 条（截断=%s，防御上限 %d）" % (
                  f["n_paths"], f["truncated"], f["max_paths"])]
        L += ["  - `%s`%s" % (w["witness"], " [cross-server]" if w["cross_server"] else "")
              for w in f["witnesses"][:5]]
        L += ["", "| 闸门 | 关闭后剩余路径 | 单闸门可全断 |", "|---|---|---|"]
        L += ["| %s | %d | %s |" % (r["gate"], r["paths_remaining"], r["cuts_all_chains"])
              for r in cf["rows"]]
    if rep.get("gate_optimization"):
        g = rep["gate_optimization"]
        L += ["", "## C3 · 最小成本闸门覆盖（替代「四道全开」）", "",
              "- 选中 `%s`，代价 %.2f（四道全开 %.2f，节省 %.2f）" % (
                  ", ".join(g["gates"]), g["cost"], g["all_gates_cost"],
                  g["savings_vs_all_gates"]),
              "- 近似比上界 `1+ln n = %.4f`（贪心，非精确最优）" % g["approx_ratio_bound"]]
    L += ["", "复现: `python -m detector_v3.cli chain-verdict --session <dir> [<dir> ...]`", "",
          "消融: 追加 `--no-enrich` 可还原原始（未增强）报告。", ""]
    return "\n".join(L)


# ---------------------------------------------------------------------------
# 4. CLI
# ---------------------------------------------------------------------------
def _resolve_targets(targets_file: Path, local_root: Path):
    names = []
    for line in targets_file.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            names.append(line)
    dirs = [local_root / n for n in names]
    return [d for d in dirs if d.is_dir()]


def _from_scan_summary(csv_path: Path, local_root: Path, max_repos: int = 0):
    """把静态扫描汇总当**输入**：按 CRITICAL/HIGH 命中优先挑待组合的仓库。

    这是「静态 → 组合链」的真实数据连接：静态扫描先给出可疑度排序，
    组合链环节再判断这些仓库放进同一 agent 会话能否凑出泄露链。
    """
    import csv

    rows = []
    with csv_path.open(encoding="utf-8-sig", newline="") as fh:
        for r in csv.DictReader(fh):
            name = (r.get("repo") or "").strip()
            if not name:
                continue
            # scan_summary 用 owner/repo，dateset 目录名是 owner_repo
            key = normalize_repo_key(name)
            d = local_root / key
            if not d.is_dir():
                d = local_root / name
            if not d.is_dir():
                continue

            def _num(key):
                try:
                    return int(float(r.get(key) or 0))
                except (TypeError, ValueError):
                    return 0

            crit = _num("CRITICAL") or _num("critical")
            high = _num("HIGH") or _num("high")
            hits = _num("hits")
            rows.append((-(crit * 1000 + high * 10 + hits), name, d))
    rows.sort()
    if max_repos and max_repos > 0:
        rows = rows[:max_repos]
    return [d for _, _, d in rows], [n for _, n, _ in rows]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--session", nargs="+", default=[],
                    help="同一 agent 会话中的仓库目录（可跨 server）")
    ap.add_argument("--targets", default="", help="目标清单文件（每行一个 owner_repo）")
    ap.add_argument("--from-scan-summary", default="",
                    help="静态扫描汇总 CSV（作为上游输入，按 CRITICAL/HIGH 优先挑目标）")
    ap.add_argument("--max-repos", type=int, default=0,
                    help="--from-scan-summary 最多挑多少个仓库（0 = 全部）")
    ap.add_argument("--local-root", default="dateset", help="targets 对应的本地代码根")
    ap.add_argument("--session-size", type=int, default=0,
                    help="批量模式：每 N 个仓库组成一个会话（0 = 全部一个会话）")
    ap.add_argument("--gates", default="",
                    help="逗号分隔的运行时闸门: isolate,privilege,confirm,egress")
    ap.add_argument("--no-auto-approve", action="store_true",
                    help="关闭自动批准（human_confirmation 闸门才生效）")
    ap.add_argument("--max-chains", type=int, default=50, help="链枚举上限")
    ap.add_argument("--no-enrich", action="store_true",
                    help="消融：关闭 IFC 双标签 / 事实库闭包 / 最小成本闸门")
    ap.add_argument("--out-dir", default=str(OUTPUT_DIR))
    ap.add_argument("--audit-root", default=os.environ.get("MPV_AUDIT_ARTIFACT", ""),
                    help="Skill artifact 路径（含 mcp_audit/chain.py）")
    ap.add_argument("--quiet", action="store_true", help="只打印一行结论")
    args = ap.parse_args(argv)

    local_root = Path(args.local_root)
    if args.session:
        dirs = [Path(p) for p in args.session]
    elif args.from_scan_summary:
        sf = Path(args.from_scan_summary)
        if not sf.is_file():
            print("error: scan summary not found: %s" % sf, file=sys.stderr)
            return 2
        dirs, picked = _from_scan_summary(sf, local_root, args.max_repos)
        print("from scan summary: %d repos selected%s" % (
            len(dirs), (" (top: %s)" % ", ".join(picked[:3])) if picked else ""),
            flush=True)
    elif args.targets:
        tf = Path(args.targets)
        if not tf.is_file():
            print("error: targets file not found: %s" % tf, file=sys.stderr)
            return 2
        dirs = _resolve_targets(tf, local_root)
    else:
        tf = Path(OUTPUT_DIR) / "targets.txt"
        if not tf.is_file():
            print("error: give --session DIR [DIR ...] / --targets FILE / "
                  "--from-scan-summary CSV\n"
                  "       (default %s does not exist)" % tf, file=sys.stderr)
            return 2
        dirs = _resolve_targets(tf, local_root)

    if not dirs:
        print("error: no readable repository directories resolved", file=sys.stderr)
        return 2

    try:
        rep = evaluate(dirs, gates=args.gates, auto_approve=not args.no_auto_approve,
                       max_chains=args.max_chains, audit_root=args.audit_root,
                       session_size=args.session_size, enrich=not args.no_enrich)
    except (ChainKernelUnavailable, FileNotFoundError) as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2

    # 让产物自描述：flow 读到的会话级结论到底来自哪几个目录，
    # 避免把一次演示会话误读成语料级普查结果。
    rep["session_input"] = [str(d) for d in dirs]
    rep["upstream"] = {
        "scan_summary": args.from_scan_summary,
        "targets": args.targets,
        "session": args.session,
        "local_root": str(local_root.resolve()),
        "note": "upstream static scan output drives which repositories enter "
                "the composition session",
    }
    out_dir = Path(args.out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    jpath = write_json(out_dir / "chain_verdict.json", rep)
    mpath = write_text(out_dir / "chain_verdict.md", render_md(rep))

    if args.quiet:
        print("%s | floor=%s | per_repo=%d | sessions=%d" % (
            rep["merged_signal"], rep["verdict_floor"],
            len(rep["per_repo"]), len(rep["sessions"])))
    else:
        print(json.dumps({
            "merged_signal": rep["merged_signal"],
            "verdict_floor": rep["verdict_floor"],
            "recommended_gates": rep["recommended_gates"],
            "sessions": [{k: s[k] for k in ("session", "headline", "chain_signal",
                                            "n_chains", "n_reachable",
                                            "n_cross_server_chains")}
                         for s in rep["sessions"]],
            "per_repo": {k: v["chain_signal"] for k, v in rep["per_repo"].items()},
            "evidence_class": rep["evidence_class"],
        }, indent=2, ensure_ascii=False))
        print("\nwrote: %s\n       %s" % (jpath, mpath))
    return 0


if __name__ == "__main__":
    ensure_utf8_stdio()
    raise SystemExit(main())
