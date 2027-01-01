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
* ``MALICIOUS``：静态判 malicious **且**有 CRITICAL 命中 / 运行时确证，
  或真实执行中观测到蜜罐外传；单点静态标签不足以确证恶意。

边界：组合链仍是静态能力上界；运行时「有序序列」也不等于数据确已外泄，
因此最高只到 HIGH_RISK，不把静态推断直接判成 MALICIOUS。会话级可达链
只是「同会话里存在一条能力路径」，不等于每个参与者都有高危证据；无自身
证据的参与者降到 REVIEW，避免把整条会话染红。

用法::

    python -m detector_v2.cli security-level
    python -m detector_v2.cli security-level --monitor-report output/monitor_report.json
    python -m detector_v2.cli security-level --out-dir output --no-chain
"""
from __future__ import annotations

import argparse
import csv
import sys
from collections import Counter
from pathlib import Path

from detector_v2.chain_verdict import load_report, session_decision
from detector_v2.deps import (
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
    # 优化副本新增：CRC 三态 + 证据质量 + 级联分数 + MELON 因果证据
    "risk_score", "confidence", "decision", "evidence_quality",
    "cascade_score", "cascade_stage", "causal_paths", "calibrated",
    # 证据溯源：动态证据到底来自真实执行还是 fixture 重放
    "runtime_evidence_class", "monitor_source", "monitor_synthetic",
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


def runtime_is_observed(merged: dict) -> bool:
    """动态证据是否来自真实执行（而不是 fixture 重放）。

    ``monitor_source`` 由 ``aggregate()`` 从 monitor 报告的 ``evidence_source``
    透传：``docker`` / ``simulate`` 是真实执行；``fixture`` 只是回放，哪怕是
    按真实日志回放，也不能作为「运行时观测」抬档。

    旧格式报告没有该字段（空 → unknown）：为保持向后兼容按已观测处理，
    但在证据串里显式标注，避免把缺失误读成已验证。
    """
    return (merged.get("monitor_source") or "").strip().lower() != "fixture"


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
    observed = runtime_is_observed(merged)
    src = (merged.get("monitor_source") or "unknown").strip().lower()
    runtime_tag = "" if observed else "fixture replay, advisory only"

    # ---- 确证级 ----
    # 静态 malicious 必须与 CRITICAL 命中或运行时确证同时出现才判恶意。
    # 单独一个 static=malicious 标签（常见于测试样本/启发式误报）不再一票
    # 定死，降为 HIGH_RISK 并注明 unconfirmed。
    if static == "malicious":
        if crit >= 1 or (monitor == "MALICIOUS" and observed):
            bump("MALICIOUS", "static=malicious + CRITICAL/runtime corroboration")
        else:
            bump("HIGH_RISK", "static=malicious unconfirmed (no CRITICAL/runtime evidence)")
    if monitor == "MALICIOUS":
        if observed:
            bump("MALICIOUS", "monitor=MALICIOUS")
        else:
            bump("REVIEW", "monitor=MALICIOUS from %s（不作为确证）" % src)

    # ---- 高危级：组合链与运行时 / 静态高危叠加 ----
    if monitor == "WARN" and (paths or blocks):
        if observed:
            bump("HIGH_RISK", "runtime EIT->PAT->NAT sequence (%d paths/%d gate-blocks)"
                 % (paths, blocks))
        else:
            bump("REVIEW", "%s: %d paths/%d gate-blocks（%s）"
                 % (runtime_tag, paths, blocks, src))
    if sess == "HIGH_RISK_REVIEW":
        # 会话级可达链本身只是静态能力上界（chain_verdict 自述
        # evidence_class=static_upper_bound、not_poisoning_evidence=true），
        # 不能仅凭「同会话里有条可达链」就把每个参与者染成 HIGH_RISK。
        # 参与者自身需有高危旁证才抬到 HIGH_RISK，否则降为 REVIEW。
        own_high = (crit >= 1 or align == "DANGER"
                    or flow == "HIGH_RISK_REVIEW"
                    or (monitor == "WARN" and observed and (paths or blocks)))
        if own_high:
            bump("HIGH_RISK", "session-level REACHABLE chain + own high evidence")
        else:
            bump("REVIEW", "session-level REACHABLE chain (static upper bound only)")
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
        bump("REVIEW", "monitor=WARN" + ("" if observed else "（%s）" % src))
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
# 2b. 优化副本：CRC 三态 + noisy-OR 证据质量加权 + 因果证据
# ---------------------------------------------------------------------------
def compute_level_v2(merged: dict, calibration: dict | None = None) -> dict:
    """在 legacy ``compute_level`` 之上叠加统计校准与证据质量，保持向后兼容。

    * 无校准模型 → 完全沿用 legacy 档位，只多输出 score / quality（可消融）；
    * 有 MELON 因果序列 → 真实执行来的证据可抬到 HIGH_RISK（仍不判 MALICIOUS）；
    * CRC 决策为 ``abstain`` → 抬到 ``REVIEW``（人工复核），**不降档**：
      弃权的含义是「自动判定没把握」，不是「没有证据」，把已成立的
      REVIEW 降成 UNKNOWN 会丢失上游证据，也违反证据单调性。
    """
    from detector_v2.algos.calibration import decide, evidence_quality, risk_score

    base = compute_level(merged)
    level = base["security_level"]
    ev = list(base["evidence"])
    score = risk_score(merged)
    quality = evidence_quality(merged)
    dec = decide(score, calibration)
    causal = _num(merged.get("causal_paths"))
    observed = runtime_is_observed(merged)

    if causal:
        if observed and _RANK[level] < _RANK["HIGH_RISK"]:
            level = "HIGH_RISK"
            ev.append("MELON causal replay: %d counterfactual chain(s)" % causal)
        elif not observed and _RANK[level] < _RANK["REVIEW"]:
            level = "REVIEW"
            ev.append("MELON causal replay from fixture: %d chain(s)（advisory）" % causal)

    # 证据单调性：任何校准动作只能维持或抬档，绝不回落。
    if dec["decision"] == "abstain" and _RANK[level] < _RANK["REVIEW"]:
        level = "REVIEW"
        ev.append("CRC abstain -> human review (alpha=%.2f, score=%.3f in [%.3f, %.3f))"
                  % (calibration["alpha"], score,
                     calibration["lambda_ship"], calibration["lambda_escalate"]))
    if dec["decision"] == "escalate" and _RANK[level] < _RANK["REVIEW"]:
        level = "REVIEW"
        ev.append("CRC escalate (score >= lambda_escalate)")

    confidence = (round(1.0 - float(calibration["alpha"]), 3)
                  if calibration else 0.5)
    return {
        "security_level": level,
        "evidence": ev,
        "risk_score": score,
        "confidence": confidence,
        "decision": dec,
        "evidence_quality": quality,
        "calibrated": bool(calibration),
        "statistical_guarantee": dec.get("statistical_guarantee", "none"),
    }


def _cascade_rows(path) -> dict:
    """读级联检测 CSV（可选上游）。"""
    if not path or not Path(path).is_file():
        return {}
    return _rows_from_csv(Path(path))


# ---------------------------------------------------------------------------
# 3. 汇总
# ---------------------------------------------------------------------------
def aggregate(scan_csv: Path, flow_csv: Path, chain_json: Path,
              monitor_paths, no_chain: bool = False,
              v2: bool = True, calibration: dict | None = None,
              cascade_csv: Path | None = None) -> dict:
    """读取四路产物并汇总，返回结构化结果（不写文件）。"""
    scan = _rows_from_csv(Path(scan_csv))
    flow = _rows_from_csv(Path(flow_csv))
    monitors = load_monitor_reports(monitor_paths)
    cascade = _cascade_rows(cascade_csv) if v2 else {}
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

    repos = sorted(set(scan) | set(flow) | set(monitors) | set(per_repo)
                   | set(cascade))
    rows = []
    for repo in repos:
        s, f, m = scan.get(repo, {}), flow.get(repo, {}), monitors.get(repo, {})
        cas = cascade.get(repo, {})
        intra = (per_repo.get(repo) or {}).get("chain_signal", "")
        used = [x for x, ok in ((str(scan_csv), bool(s)), (str(flow_csv), bool(f)),
                                (str(chain_json), chain_rep and repo in per_repo),
                                ("monitor", bool(m)),
                                (str(cascade_csv), bool(cas))) if ok]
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
            "monitor_source": m.get("evidence_source", ""),
            "runtime_evidence_class": m.get("evidence_class", ""),
            "monitor_synthetic": bool(m.get("synthetic_input")),
            "chain_paths": len(m.get("chain_paths") or []),
            "chain_blocks": len(m.get("chain_blocks") or []),
            "causal_paths": len(m.get("chain_causal_paths") or []),
            "cascade_score": cas.get("score", ""),
            "cascade_stage": cas.get("stage", ""),
            "sources": "|".join(used),
        }
        decided = (compute_level_v2(merged, calibration) if v2
                   else compute_level(merged))
        merged["security_level"] = decided["security_level"]
        merged["evidence"] = "; ".join(decided["evidence"])
        merged["sources"] = "|".join(used)
        for k in ("risk_score", "confidence", "decision", "evidence_quality",
                  "calibrated"):
            merged[k] = decided.get(k, "")
        merged["decision"] = (decided.get("decision") or {}).get("decision", "") \
            if isinstance(decided.get("decision"), dict) else ""
        merged["evidence_quality"] = ";".join(
            (decided.get("evidence_quality") or {}).get("channels", []))
        rows.append({k: merged.get(k, "") for k in FIELDS})

    return {
        "schema": SCHEMA,
        "sources": sources,
        "no_chain": no_chain,
        "session_decision": sdec,
        "runtime_provenance": {
            "sources": sorted({r.get("monitor_source") or "none" for r in rows}),
            "observed": sum(1 for r in rows if r.get("monitor_source")
                            in ("docker", "simulate")),
            "fixture_only": sum(1 for r in rows
                                if r.get("monitor_source") == "fixture"),
            "synthetic_input": sum(1 for r in rows if r.get("monitor_synthetic")),
            "note": "fixture 重放不抬到 HIGH_RISK；只有 docker/simulate 的真实"
                    "执行序列才作为 runtime 证据。",
        },
        "algorithm": {
            "mode": "v2" if v2 else "legacy",
            "crc": "arXiv:2509.23007 (split conformal, BB-CRC bootstrap)",
            "fusion": "noisy-OR with evidence-quality weights (E3)",
            "cascade": "arXiv:2508.10991 (three-stage static detection)",
            "causal": "arXiv:2502.05174 (MELON masked re-execution)",
            "calibrated": bool(calibration),
            "n_cascade_rows": len(cascade),
            "note": "--legacy restores the exact legacy max-rank decision.",
        },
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
    prov = rep.get("runtime_provenance") or {}
    if prov:
        L += ["", "### 动态证据溯源", "",
              "- 来源: `%s`" % ", ".join(prov.get("sources") or ["none"]),
              "- 真实执行（docker/simulate）: %d；仅 fixture 重放: %d；合成输入: %d"
              % (prov.get("observed", 0), prov.get("fixture_only", 0),
                 prov.get("synthetic_input", 0)),
              "- " + prov.get("note", "")]
    L += ["", "### 逐仓库明细", "",
          "| repo | 等级 | 静态 | 语义/flow | 链信号 | 会话判定 | 动态 | 运行时链 | 依据 |",
          "|---|---|---|---|---|---|---|---|---|"]
    for r in rep["rows"]:
        L.append("| %s | **%s** | %s | %s | %s | %s | %s | %s/%s | %s |" % (
            r["repo"], r["security_level"], r["static_verdict"] or "-",
            r["flow_verdict"] or "-", r["chain_signal"], r["session_verdict"],
            r["monitor_verdict"] or "-", r["chain_paths"], r["chain_blocks"],
            r["evidence"]))
    alg = rep.get("algorithm", {})
    if alg:
        L += ["", "### 优化副本算法栈（detector_v2）", "",
              "- 模式: `%s`；CRC 校准: %s；级联行数: %d" % (
                  alg.get("mode", "-"), alg.get("calibrated", False),
                  alg.get("n_cascade_rows", 0)),
              "- 阈值: %s" % alg.get("crc", "-"),
              "- 融合: %s" % alg.get("fusion", "-"),
              "- 因果证据: %s" % alg.get("causal", "-"),
              "- " + alg.get("note", ""),
              "", "| repo | 等级 | 风险分 | 置信度 | CRC 决策 | 证据通道 | 因果路径 |",
              "|---|---|---|---|---|---|---|"]
        for r in rep["rows"]:
            L.append("| %s | %s | %s | %s | %s | %s | %s |" % (
                r["repo"], r["security_level"], r.get("risk_score", "-"),
                r.get("confidence", "-"), r.get("decision", "-"),
                r.get("evidence_quality", "-"), r.get("causal_paths", "-")))
    L += ["", "### 边界", ""]
    L += ["- " + x for x in rep["boundaries"]]
    L += ["- CRC 未校准时 `confidence=0.5` 且 `statistical_guarantee=none`；"
          "合成标签不得用于任何论文结论。"]
    L += ["", "复现: `python -m detector_v2.cli security-level "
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
    ap.add_argument("--legacy", action="store_true",
                    help="消融：还原原 compute_level 的取 max 判定")
    ap.add_argument("--calibration", default="",
                    help="CRC 校准模型 JSON（默认不启用；不给则无统计保证）")
    ap.add_argument("--auto-calibration", action="store_true",
                    help="自动发现 out-dir/calibration.json 并启用 CRC")
    ap.add_argument("--cascade-report", default="",
                    help="级联检测 CSV（默认自动发现 out-dir/cascade_report.csv）")
    ap.add_argument("--quiet", action="store_true", help="只打印一行分布")
    args = ap.parse_args(argv)

    from detector_v2.algos.calibration import load_model
    cal_path = args.calibration or (
        str(Path(args.out_dir) / "calibration.json") if args.auto_calibration else "")
    model = load_model(cal_path) if cal_path else None
    cas_path = args.cascade_report or str(Path(args.out_dir) / "cascade_report.csv")
    rep = aggregate(Path(args.scan_summary), Path(args.flow_results),
                    Path(args.chain_report), args.monitor_report, args.no_chain,
                    v2=not args.legacy, calibration=model,
                    cascade_csv=Path(cas_path))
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
