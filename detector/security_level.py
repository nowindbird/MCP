#!/usr/bin/env python3
# -*- coding: utf-8 -*-
r"""
插件安全等级汇总（动静态链路的终点）
====================================
把四个环节的**产物**当成输入，汇出每个插件一个可追溯的安全等级：

    scan_summary.csv        （静态扫描 / 规范化汇总）
    flow_results.csv        （语义对齐 + 组合链信号的逐仓库三路判定）
    chain_verdict.json      （组合链：逐仓库 intra + 会话级判定）
    monitor_report.json     （沙箱动态：行为违规 / 跨工具序列 / 闸门阻断）
                │
                └──→ security_level.csv / .md / .json

组合链在这里**不是旁路报告**：它既通过 flow_results 的 ``chain_signal`` 参与
逐仓库判定，也通过 chain_verdict.json 的 ``sessions`` 提供会话级判定，还经由
sandbox_rules → monitor 在运行时产生 ``chain_paths`` / ``chain_blocks`` 作为
动态证据。四路证据在 ``compute_level()`` 里取最强裁定，并保留完整 evidence。

等级（由轻到重）: UNKNOWN < LOW_RISK < REVIEW < HIGH_RISK < MALICIOUS

* ``UNKNOWN``：四个环节都没给出该仓库的证据，不冒充 CLEAN；
* ``LOW_RISK``：有证据且各路均无异常；
* ``REVIEW``：任一环节要求人工复审；
* ``HIGH_RISK``：会话级可达链、或静态/语义高危叠加可达链、或运行时观测到
  有序 EIT→PAT→NAT 序列且动态判定 WARN；
* ``MALICIOUS``：静态判 malicious 或动态蜜罐外传等确证。

边界：组合链仍是静态能力上界；运行时「有序序列」也不等于数据确已外泄，
因此最高只到 HIGH_RISK，不把静态推断直接判成 MALICIOUS。

用法::

    python -m detector.cli security-level
    python -m detector.cli security-level --monitor-report output/monitor_report.json
    python -m detector.cli security-level --out-dir output --no-chain
"""
from __future__ import annotations

import argparse
import csv
import sys
from collections import Counter
from pathlib import Path

from detector.chain_verdict import load_report, session_decision
from detector.deps import (
    OUTPUT_DIR,
    ensure_utf8_stdio,
    normalize_repo_key,
    read_json,
    write_csv,
    write_json,
    write_text,
)

SCHEMA = "mpv.security_level.v1"
LEVELS = ("UNKNOWN", "LOW_RISK", "REVIEW", "HIGH_RISK", "MALICIOUS")
_RANK = {lv: i for i, lv in enumerate(LEVELS)}

FIELDS = [
    "repo", "security_level", "static_verdict", "static_crit", "static_high",
    "align_signal", "flow_verdict", "chain_signal", "chain_source",
    "session_signal", "session_verdict", "monitor_verdict",
    "chain_paths", "chain_blocks", "evidence", "sources",
]


# ---------------------------------------------------------------------------
# 1. 各路产物读取（统一 repo key）
# ---------------------------------------------------------------------------
def _rows_from_csv(path: Path) -> dict:
    if not path.is_file():
        return {}
    out = {}
    with path.open(encoding="utf-8-sig", newline="") as fh:
        for r in csv.DictReader(fh):
            name = (r.get("repo") or "").strip()
            if name:
                out[normalize_repo_key(name)] = r
    return out


def _num(v) -> int:
    try:
        return int(float(v or 0))
    except (TypeError, ValueError):
        return 0


def load_monitor_reports(paths) -> dict:
    """读一个或多个 monitor 报告；支持 dict / list / 目录。"""
    out = {}
    for p in paths or []:
        path = Path(p)
        candidates = sorted(path.glob("*.json")) if path.is_dir() else [path]
        for c in candidates:
            data = read_json(c)
            if isinstance(data, list):
                for item in data:
                    if isinstance(item, dict) and item.get("repo"):
                        out[normalize_repo_key(item["repo"])] = item
            elif isinstance(data, dict) and data.get("repo"):
                out[normalize_repo_key(data["repo"])] = data
    return out


# ---------------------------------------------------------------------------
# 2. 等级裁定（纯函数，可单测）
# ---------------------------------------------------------------------------
def compute_level(merged: dict) -> dict:
    """四路证据取最强裁定，返回 (level, evidence list)。"""
    ev: list = []
    level = "UNKNOWN"

    def bump(new: str, reason: str):
        nonlocal level
        if _RANK[new] > _RANK[level]:
            level = new
        ev.append(reason)

    static = (merged.get("static_verdict") or "").lower()
    align = (merged.get("align_signal") or "").upper()
    flow = (merged.get("flow_verdict") or "").upper()
    chain = (merged.get("chain_signal") or "").upper()
    sess = (merged.get("session_verdict") or "").upper()
    monitor = (merged.get("monitor_verdict") or "").upper()
    crit, high = _num(merged.get("static_crit")), _num(merged.get("static_high"))
    paths, blocks = _num(merged.get("chain_paths")), _num(merged.get("chain_blocks"))

    # ---- 确证级 ----
    if static == "malicious":
        bump("MALICIOUS", "static=malicious")
    if monitor == "MALICIOUS":
        bump("MALICIOUS", "monitor=MALICIOUS")

    # ---- 高危级：组合链与运行时 / 静态高危叠加 ----
    if monitor == "WARN" and (paths or blocks):
        bump("HIGH_RISK", "runtime EIT->PAT->NAT sequence (%d paths/%d gate-blocks)"
             % (paths, blocks))
    if sess == "HIGH_RISK_REVIEW":
        bump("HIGH_RISK", "session-level REACHABLE chain")
    if chain == "REACHABLE" and (align == "DANGER" or crit >= 1):
        bump("HIGH_RISK", "chain=REACHABLE + align/scan high")

    # ---- 复审级 ----
    if flow == "HIGH_RISK_REVIEW":
        bump("REVIEW", "flow=HIGH_RISK_REVIEW")
    if chain == "REACHABLE":
        bump("REVIEW", "chain=REACHABLE (intra)")
    if chain in ("DORMANT", "BLOCKED"):
        bump("REVIEW", "chain=%s" % chain)
    if flow == "REVIEW" or align in ("WARN", "DANGER"):
        bump("REVIEW", "align/flow review signal")
    if monitor == "WARN":
        bump("REVIEW", "monitor=WARN")
    if static == "suspicious" or crit >= 1 or high >= 5:
        bump("REVIEW", "static scan hits")

    # ---- 有证据且没有任何异常 → LOW_RISK；无证据 → UNKNOWN ----
    has_evidence = bool(merged.get("sources"))
    if level == "UNKNOWN":
        if has_evidence:
            level = "LOW_RISK"
            ev.append("all four stages report no anomaly")
        else:
            ev.append("no upstream evidence; not treated as CLEAN")
    return {"security_level": level, "evidence": ev}


# ---------------------------------------------------------------------------
# 3. 汇总
# ---------------------------------------------------------------------------
def aggregate(scan_csv: Path, flow_csv: Path, chain_json: Path,
              monitor_paths, no_chain: bool = False) -> dict:
    """读取四路产物并汇总，返回结构化结果（不写文件）。"""
    scan = _rows_from_csv(Path(scan_csv))
    flow = _rows_from_csv(Path(flow_csv))
    monitors = load_monitor_reports(monitor_paths)
    chain_rep = None if no_chain else load_report(chain_json)
    sdec = (session_decision(chain_rep.get("sessions", []))
            if chain_rep else {"session_signal": "UNAVAILABLE",
                               "session_verdict": "LOW", "n_sessions": 0})
    per_repo = (chain_rep or {}).get("per_repo") or {}
    # 会话级判定只作用于真正参与该会话的仓库，避免把一次会话的风险
    # 摊到语料里所有仓库上（组合风险属于会话，不属于每个包）。
    session_repos = set()
    for s in (chain_rep or {}).get("sessions", []):
        for r in s.get("repos", []):
            session_repos.add(normalize_repo_key(Path(str(r)).name))

    sources = [str(scan_csv), str(flow_csv)]
    if chain_rep:
        sources.append(str(chain_json))
    sources += [str(p) for p in (monitor_paths or [])]

    repos = sorted(set(scan) | set(flow) | set(monitors) | set(per_repo))
    rows = []
    for repo in repos:
        s, f, m = scan.get(repo, {}), flow.get(repo, {}), monitors.get(repo, {})
        intra = (per_repo.get(repo) or {}).get("chain_signal", "")
        used = [x for x, ok in ((str(scan_csv), bool(s)), (str(flow_csv), bool(f)),
                                (str(chain_json), chain_rep and repo in per_repo),
                                ("monitor", bool(m))) if ok]
        merged = {
            "repo": repo,
            "static_verdict": s.get("verdict", ""),
            "static_crit": _num(s.get("CRITICAL") or s.get("critical")),
            "static_high": _num(s.get("HIGH") or s.get("high")),
            "align_signal": f.get("align_signal", ""),
            "flow_verdict": f.get("final_verdict", ""),
            "chain_signal": f.get("chain_signal") or intra or "UNAVAILABLE",
            "chain_source": f.get("chain_source", "") or ("chain_verdict.json" if intra else ""),
            "session_signal": sdec["session_signal"] if repo in session_repos else "NONE",
            "session_verdict": sdec["session_verdict"] if repo in session_repos else "LOW",
            "monitor_verdict": m.get("final_verdict", ""),
            "chain_paths": len(m.get("chain_paths") or []),
            "chain_blocks": len(m.get("chain_blocks") or []),
            "sources": "|".join(used),
        }
        decided = compute_level(merged)
        merged["security_level"] = decided["security_level"]
        merged["evidence"] = "; ".join(decided["evidence"])
        merged["sources"] = "|".join(used)
        rows.append({k: merged.get(k, "") for k in FIELDS})

    return {
        "schema": SCHEMA,
        "sources": sources,
        "no_chain": no_chain,
        "session_decision": sdec,
        "n_repos": len(rows),
        "level_distribution": dict(Counter(r["security_level"] for r in rows)),
        "rows": rows,
        "boundaries": [
            "chain signals are a static capability upper bound, not leakage evidence.",
            "A runtime ordered sequence is not proof that private data left the session; "
            "it floors the level at HIGH_RISK at most, never MALICIOUS.",
            "UNKNOWN means no upstream evidence; it is deliberately not reported as CLEAN.",
        ],
    }


def render_md(rep: dict) -> str:
    dist = rep["level_distribution"]
    L = ["# 插件安全等级（动静态四路汇总）", "",
         "```",
         "scan_summary.csv  ─┐",
         "flow_results.csv  ─┼→ security-level → 插件安全等级",
         "chain_verdict.json ─┤   (静态 + 语义 + 组合链 + 动态)",
         "monitor_report.json ┘",
         "```", "",
         "- 仓库数: %d" % rep["n_repos"],
         "- 会话级判定: `%s` (信号 `%s`, %d 个会话)" % (
             rep["session_decision"]["session_verdict"],
             rep["session_decision"]["session_signal"],
             rep["session_decision"]["n_sessions"]),
         "- `--no-chain`: %s" % rep["no_chain"],
         "", "### 等级分布", "", "| 等级 | 数量 |", "|---|---|"]
    L += ["| %s | %d |" % (k, dist.get(k, 0)) for k in reversed(LEVELS)]
    L += ["", "### 输入产物", ""]
    L += ["- `%s`" % p for p in rep["sources"]]
    L += ["", "### 逐仓库明细", "",
          "| repo | 等级 | 静态 | 语义/flow | 链信号 | 会话判定 | 动态 | 运行时链 | 依据 |",
          "|---|---|---|---|---|---|---|---|---|"]
    for r in rep["rows"]:
        L.append("| %s | **%s** | %s | %s | %s | %s | %s | %s/%s | %s |" % (
            r["repo"], r["security_level"], r["static_verdict"] or "-",
            r["flow_verdict"] or "-", r["chain_signal"], r["session_verdict"],
            r["monitor_verdict"] or "-", r["chain_paths"], r["chain_blocks"],
            r["evidence"]))
    L += ["", "### 边界", ""]
    L += ["- " + x for x in rep["boundaries"]]
    L += ["", "复现: `python -m detector.cli security-level "
          "--monitor-report <monitor_report.json>`", ""]
    return "\n".join(L)


def main(argv=None) -> int:
    ensure_utf8_stdio()
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--scan-summary", default=str(Path(OUTPUT_DIR) / "scan_summary.csv"),
                    help="静态扫描汇总 CSV")
    ap.add_argument("--flow-results", default=str(Path(OUTPUT_DIR) / "gen_docs" / "flow_results.csv"),
                    help="flow 三路判定 CSV")
    ap.add_argument("--chain-report", default=str(Path(OUTPUT_DIR) / "chain_verdict.json"),
                    help="chain-verdict 产物 JSON")
    ap.add_argument("--monitor-report", action="append", default=[],
                    help="monitor 报告 JSON / 目录（可多次指定）")
    ap.add_argument("--out-dir", default=str(OUTPUT_DIR))
    ap.add_argument("--no-chain", action="store_true",
                    help="关闭组合链环节（消融对照）")
    ap.add_argument("--quiet", action="store_true", help="只打印一行分布")
    args = ap.parse_args(argv)

    rep = aggregate(Path(args.scan_summary), Path(args.flow_results),
                    Path(args.chain_report), args.monitor_report, args.no_chain)
    out = Path(args.out_dir).resolve()
    out.mkdir(parents=True, exist_ok=True)
    write_csv(out / "security_level.csv", rep["rows"], FIELDS)
    write_json(out / "security_level.json", rep)
    write_text(out / "security_level.md", render_md(rep))

    dist = ", ".join("%s=%d" % (k, rep["level_distribution"].get(k, 0))
                     for k in reversed(LEVELS)
                     if rep["level_distribution"].get(k, 0))
    if args.quiet:
        print("security-level: %d repos | %s" % (rep["n_repos"], dist or "no data"))
    else:
        print("插件安全等级汇总完成: %d 个仓库" % rep["n_repos"])
        print("  会话级判定: %s (%s)" % (rep["session_decision"]["session_verdict"],
                                      rep["session_decision"]["session_signal"]))
        print("  等级分布  : %s" % (dist or "no data"))
        print("  产物      : %s" % out)
        print("              security_level.csv / .md / .json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
