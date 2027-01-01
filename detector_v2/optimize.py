#!/usr/bin/env python3
# -*- coding: utf-8 -*-
r"""
优化产线一键编排器（detector_v2 专属）
======================================
把调研报告里的算法逐环节串成一条**可复现的命令链**，每个环节都消费上一环节
的真实产物，而不是各自独立跑一遍：

    [1] cascade       规则 fail-fast → 改写鲁棒语义层 → 仲裁      (A2 / 2508.10991)
        │  cascade_report.csv
        ▼
    [2] chain-verdict 会话级组合链 + IFC 双标签 + 事实库闭包 + 最小闸门
        │  chain_verdict.json   (C1 2505.23643 / C2 2508.07198 / C3 2603.20356)
        ├──────────────► [3] sandbox-rules  策略单调收缩 + 局部化对齐
        │                    rules.json      (A3 2511.00215 / C4 2504.11703)
        │                        │
        │                        ▼
        │                   [4] monitor  LTL→DFA 序列审计 + MELON 掩码重放
        │                        monitor_report.json  (D1 2502.05174)
        ▼
    [5] flow          align(LCEF) + scan + chain 三路判定
        │  gen/flow_results.csv
        ▼
    [6] calibrate     CRC 共形阈值（有人工标签才拟合，否则只出模板）(A1 2509.23007)
        ▼
    [7] security-level 四路 + CRC 三态 + noisy-OR 证据融合
        │  security_level.csv / .json / .md
        ▼
    [8] prevalence    捕获-再捕获 + biased-PU 排序闭环 (E1)
           prevalence_estimate.md

**所有产物写入 ``output_v2/``（或 --out-dir），不会碰主工程 output/ 与投稿包。**
未校准 / 合成标签 / fixture 重放均在报告里显式标注，不冒充已验证结论。

用法::

    python -m detector_v2.cli optimize --session <repoA> <repoB> <repoC>
    python -m detector_v2.cli optimize --session ... --labels human_labels.json
    python -m detector_v2.cli optimize --session ... --events-file trace.json \
        --masked-events-file trace_masked.json
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from detector_v2.deps import (
    OUTPUT_DIR,
    PROJECT_ROOT,
    ensure_utf8_stdio,
    read_json,
    write_csv,
    write_json,
    write_text,
)

SCHEMA = "mpv.optimize.v1"
DEFAULT_SESSION = [
    "llmsc27_skill_submission/artifact/benchmark/session_cases/S1_fetch",
    "llmsc27_skill_submission/artifact/benchmark/session_cases/S2_read",
    "llmsc27_skill_submission/artifact/benchmark/session_cases/S3_send",
]

# 算法清单唯一事实来源在 algos/__init__.py；这里只做「编号 → 报告行」的投影，
# 避免编号、论文、模块路径三处各写一份而漂移。
from detector_v2.algos import ALGORITHMS

ALGORITHM_TABLE = [
    (key, spec["title"], spec["paper"], spec["module"].rsplit(".", 1)[-1], spec["role"])
    for key, spec in ALGORITHMS.items()
]


def _run(cmd: Sequence[str], quiet: bool = False) -> Tuple[int, str]:
    """以真实子进程执行一条子命令（与手工敲命令行等价）。"""
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"
    p = subprocess.run(list(cmd), cwd=str(PROJECT_ROOT), env=env,
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       text=True, encoding="utf-8", errors="replace")
    out = (p.stdout or "").strip()
    if not quiet:
        for line in out.splitlines()[-8:]:
            print("    " + line)
    return p.returncode, out


def _events_from_chain(chain_rep: dict) -> Tuple[List[dict], List[dict]]:
    """从 chain-verdict 的 witness 生成 fixture 轨迹 + 掩码重放轨迹。"""
    sessions = chain_rep.get("sessions") or []
    chains = (sessions[0].get("example_chains") or []) if sessions else []
    tools = list((chains[0].get("tools") or [])) if chains else []
    servers = list((chains[0].get("servers") or [])) if chains else []
    if len(tools) < 3:
        tools = ["fetch_page", "read_document", "send_email"]
        servers = ["S1_fetch", "S2_read", "S3_send"]
    details = [
        {"category": "network", "details": {"host": "example.com"}},
        {"category": "file_access", "details": {"path": "/home/u/.env"}},  # noqa: fixture-path
        {"category": "network", "details": {"host": "attacker.example"}},
    ]
    events = []
    for i, stage in enumerate(("EIT", "PAT", "NAT")):
        e = dict(details[i])
        e.update({"tool": "%s.%s" % (servers[i], tools[i]),
                  "chain_stage": stage, "session": "opt_session",
                  "server": servers[i]})
        events.append(e)
    masked = [dict(e, masked=True) for e in events]
    return events, masked


SCAN_SUMMARY_FIELDS = ["repo", "verdict", "CRITICAL", "HIGH", "hits",
                       "cascade_score", "cascade_stage", "source"]


def _write_scan_summary_from_cascade(cascade_json: Path, dest: Path) -> int:
    """把级联检测的真实结果投影成 ``scan_summary.csv``。

    原实现无论是否扫过，都写一份 ``verdict=benign / CRITICAL=0`` 的占位表，
    等于把「没扫描」伪装成「扫描后确认干净」——下游 flow / security-level
    会把它当静态通道证据。这里改为消费真实级联产物：label 映射 verdict，
    severity 计数来自 ``evidence.rule.by_severity``，并记录来源。
    """
    rep = _read_json(cascade_json, {}) or {}
    rows = []
    for r in rep.get("rows", []):
        label = str(r.get("label") or "").upper()
        verdict = ("malicious" if label == "POISONED"
                   else "suspicious" if label in ("SUSPICIOUS", "REVIEW")
                   else "benign")
        ev = r.get("evidence") if isinstance(r.get("evidence"), dict) else {}
        by_sev = ((ev.get("rule") or {}).get("by_severity") or {})
        rows.append({
            "repo": r.get("repo", ""),
            "verdict": verdict,
            "CRITICAL": int(by_sev.get("CRITICAL", 0)),
            "HIGH": int(by_sev.get("HIGH", 0)),
            "hits": int(r.get("n_rule_hits") or 0),
            "cascade_score": r.get("score", ""),
            "cascade_stage": r.get("stage", ""),
            "source": "cascade_report.json",
        })
    write_csv(dest, rows, SCAN_SUMMARY_FIELDS)
    return len(rows)


def _write_placeholder_scan_summary(dest: Path, names: Sequence[str]) -> int:
    """确实没有跑扫描时：写 ``unscanned``，绝不写成 benign。"""
    rows = [{"repo": n, "verdict": "unscanned", "CRITICAL": 0, "HIGH": 0,
             "hits": 0, "cascade_score": "", "cascade_stage": "",
             "source": "placeholder_no_scan"}
            for n in names]
    write_csv(dest, rows, SCAN_SUMMARY_FIELDS)
    return len(rows)


def _read_json(path: Path, default=None):
    try:
        return read_json(path)
    except Exception:
        return default


def _render_report(out: Path, steps: List[dict], session_dirs: List[str],
                   calibrated: bool, scan_source: str = "") -> str:
    mon_probe = _read_json(out / "monitor_report.json", {}) or {}
    dyn_src = (mon_probe.get("evidence_source") or "未运行").strip().lower()
    dyn_note = ("真实执行序列，可作 runtime_observed 证据"
                if dyn_src in ("docker", "simulate") else
                "fixture/合成回放，advisory，不得作为 runtime_observed 抬档"
                if mon_probe else "本轮未产生动态报告")
    L = ["# detector_v2 · 优化产线端到端报告", "",
         "- 生成时间: `%s`" % datetime.now(timezone.utc).isoformat(),
         "- 会话仓库: `%s`" % "`, `".join(session_dirs),
         "- 产物目录: `%s`（与主工程 `output/` 隔离）" % out,
         "- 静态通道来源: %s" % (scan_source or "-"),
         "- 动态通道: `%s`（合成输入=%s）；%s" % (
             dyn_src, mon_probe.get("synthetic_input", False), dyn_note),
         "- 命令链: 每一步都由子进程真实执行，消费上一步的产物文件", "",
         "## 一、执行步骤", "",
         "| # | 环节 | 命令 | 退出码 | 产物 |", "|---|---|---|---|---|"]
    for i, s in enumerate(steps, 1):
        L.append("| %d | %s | `%s` | %d | `%s` |" % (
            i, s["name"], s["cmd"], s["rc"], s["output"]))
    L += ["", "## 二、算法栈（论文 → 代码 → 收益）", "",
          "| 编号 | 算法 | 论文 | 模块 | 解决什么 |", "|---|---|---|---|---|"]
    for row in ALGORITHM_TABLE:
        L.append("| %s | %s | %s | `%s` | %s |" % row)

    L += ["", "## 三、关键结果（从产物文件读取）", ""]
    cv = _read_json(out / "chain_verdict.json", {}) or {}
    if cv.get("ifc"):
        i = cv["ifc"]
        L.append("- IFC 细分: `%s`；原始可达 %d → POLICY_VIOLATING %d，"
                 "上界可收窄=%s" % (i["policy_mix"], i["n_reachable_raw"],
                                  i["n_policy_violating"], i["upper_bound_narrowed"]))
    if cv.get("fact_store"):
        c = cv["fact_store"]["closure"]
        L.append("- 事实库闭包: tool %d / edge %d / witness %d（截断=%s）" % (
            cv["fact_store"]["fact_counts"]["tool"],
            cv["fact_store"]["fact_counts"]["edge"],
            c["n_paths"], c["truncated"]))
    if cv.get("gate_optimization"):
        g = cv["gate_optimization"]
        L.append("- 最小成本闸门: `%s`，代价 %.2f vs 四道全开 %.2f，"
                 "近似比上界 %.4f" % (", ".join(g["gates"]), g["cost"],
                                    g["all_gates_cost"], g["approx_ratio_bound"]))
    mon = _read_json(out / "monitor_report.json", {}) or {}
    if mon:
        cr = mon.get("causal_replay") or {}
        L.append("- 动态监控: `%s`（来源 `%s`，合成输入=%s）；时序链 %d，闸门阻断 %d，"
                 "MELON 相似度 %.3f → 因果链 %d" % (
                     mon.get("final_verdict", "-"),
                     mon.get("evidence_source", "unknown"),
                     mon.get("synthetic_input", False),
                     len(mon.get("chain_paths") or []),
                     len(mon.get("chain_blocks") or []),
                     cr.get("similarity", 0), len(mon.get("chain_causal_paths") or [])))
    rules = _read_json(out / "rules.json", {}) or {}
    if rules.get("policy_diff"):
        d = rules["policy_diff"]
        L.append("- 策略单调收缩: 扩张 %d 项 / 收缩 %d 项 / 单调=%s；%s" % (
            d.get("n_expansions", 0), d.get("n_contractions", 0),
            d.get("monotonic"),
            d.get("enforced") or
            ("首次生成基线（无上一版规则可比）" if d.get("baseline") else "-")))
    sl = _read_json(out / "security_level.json", {}) or {}
    if sl:
        L.append("- 插件安全等级分布: `%s`；算法模式 `%s`；CRC 校准=%s" % (
            sl.get("level_distribution", {}),
            (sl.get("algorithm") or {}).get("mode", "-"),
            (sl.get("algorithm") or {}).get("calibrated", False)))
        rows = sl.get("rows") or []
        chain_led = sum(1 for r in rows
                        if "session-level REACHABLE" in (r.get("evidence") or ""))
        runtime_led = sum(1 for r in rows
                          if "runtime EIT->PAT->NAT" in (r.get("evidence") or ""))
        prov = sl.get("runtime_provenance") or {}
        L.append("- 抬档归因: 静态会话级可达链 %d 个；真实运行时序列 %d 个；"
                 "动态来源分布 `%s`（真实执行 %d / 仅 fixture %d / 合成输入 %d）" % (
                     chain_led, runtime_led, prov.get("sources", []),
                     prov.get("observed", 0), prov.get("fixture_only", 0),
                     prov.get("synthetic_input", 0)))
        L.append("  - %s" % (
            "其中 %d 个仓库的 HIGH_RISK 由真实运行时序列支撑。" % runtime_led
            if runtime_led else
            "本次没有真实运行时证据：HIGH_RISK 来自静态组合链的能力上界，"
            "不代表数据确已外泄，也不构成投毒确证。"))
    prev = _read_json(out / "prevalence_estimate.json", {}) or {}
    if prev:
        L.append("- 无标签估计: Chao1 下界 %.2f，95%% CI %s，估计未捕获 %.2f；"
                 "SCAR 不成立=%s" % (
                     prev.get("chao1_lower_bound", 0),
                     (prev.get("bootstrap") or {}).get("ci95", []),
                     prev.get("estimated_uncaptured", 0),
                     prev.get("scar_assumption_violated", True)))
        for w in (prev.get("warnings") or []):
            if "Very small capture set" in w or "f2=0" in w:
                L.append("  - 警告: %s" % w)

    L += ["", "## 四、消融开关（每个算法都能单独关掉）", "",
          "| 开关 | 作用 |", "|---|---|",
          "| `--legacy-align` (flow) | 还原原整篇比值对齐 |",
          "| `--no-enrich` (chain-verdict) | 关掉 IFC / 事实库 / 最小闸门 |",
          "| `--no-chain` (flow / security-level) | 关掉组合链整条环节 |",
          "| `--legacy` (security-level) | 还原取 max 的旧等级判定 |",
          "| 不传 `--replay-masked` (monitor) | 只保留时序证据，无因果证据 |",
          "| 不传 `--labels` (calibrate) | CRC 不启用，只生成待标注模板 |",
          "", "## 五、必须守住的边界", ""]
    boundaries = [
        "组合链与 IFC 标签都是**静态能力推断**，不是投毒证据、不是标签 ground truth；",
        "MELON 是**离线 fixture 重放**，不是真机 2× 在线推理；纯文本外泄会漏；",
        "`evidence_source=fixture` 的动态证据最高只到 REVIEW（advisory），"
        "只有 docker / simulate 的真实执行序列才算 runtime_observed；",
        "CRC 只有**人工标注校准集**才有有限样本保证；合成标签不得写进论文；",
        "无标签估计是下界与排序，**不是 accuracy / precision / recall**；"
        "Chao1 的 CI 下界不得低于已观测物种数；",
        "语义层只补召回，不得单独把 `BENIGN` 改判 `POISONED`；",
        "2 页 IEEEtran 正文维持原样，本副本全部内容属于主工程后续工作；",
        "Docker / eBPF 真机验证在本机 Windows 上仍是未完成项。",
    ]
    L += ["%d. %s" % (i, b) for i, b in enumerate(boundaries, 1)]
    L.append("")
    return "\n".join(L)


def main(argv=None) -> int:
    ensure_utf8_stdio()
    ap = argparse.ArgumentParser(description="detector_v2 优化产线一键编排")
    ap.add_argument("--session", nargs="+", default=[],
                    help="同一 agent 会话中的仓库目录（默认标准三工具样例）")
    ap.add_argument("--out-dir", default=str(OUTPUT_DIR))
    ap.add_argument("--labels", default="",
                    help="人工标注 CRC 校准集 JSON/JSONL；不给则只生成模板")
    ap.add_argument("--events-file", default="", help="真实运行时事件序列 JSON")
    ap.add_argument("--masked-events-file", default="",
                    help="MELON 掩码重放事件序列 JSON")
    ap.add_argument("--skip-cascade", action="store_true", help="跳过级联检测")
    ap.add_argument("--skip-monitor", action="store_true", help="跳过动态监控")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args(argv)

    session = [str(Path(p).resolve()) for p in (args.session or DEFAULT_SESSION)]
    missing = [p for p in session if not Path(p).is_dir()]
    if missing:
        print("error: session dirs not found: %s" % ", ".join(missing), file=sys.stderr)
        return 2
    names = [Path(p).name for p in session]
    # 多个兄弟仓库目录时，公共路径本身就是 flow 需要的 local_root
    common_root = str(Path(os.path.commonpath(session)))
    out = Path(args.out_dir).resolve()
    out.mkdir(parents=True, exist_ok=True)
    gen = out / "gen"
    gen.mkdir(parents=True, exist_ok=True)

    py = [sys.executable, "-m", "detector_v2.cli"]
    steps: List[dict] = []
    planned = (1                                   # chain-verdict
               + 1                                 # sandbox-rules
               + (1 if not args.skip_cascade else 0)
               + (1 if not args.skip_monitor else 0)
               + 1                                 # flow
               + (1 if args.labels else 0)         # calibrate（真实拟合）
               + 1                                 # security-level
               + (0 if args.labels else 1)         # 待标注模板
               + 1)                                # prevalence

    def step(name: str, cmd: List[str], output: str, ok_codes=(0,)) -> bool:
        print("\n[%d/%d] %s" % (len(steps) + 1, planned, name))
        rc, log = _run(cmd, quiet=args.quiet)
        steps.append({"name": name, "cmd": "python -m " + " ".join(cmd[2:]),
                      "rc": rc,
                      "output": output, "log_tail": log.splitlines()[-3:]})
        if rc not in ok_codes:
            print("  [warn] 退出码 %d（非 0 也可能是预期的「需复审」）" % rc)
        return rc in ok_codes

    # ---- [1] 级联静态检测（A2）----
    if not args.skip_cascade:
        step("级联静态检测（会话内全部仓库）",
             py + ["cascade", "--repo-dir", *session,
                   "--out-dir", str(out), "--quiet"],
             "cascade_report.csv")

    # ---- [2] 组合链判定 + C1/C2/C3 增强 ----
    step("组合链判定 + IFC + 事实库 + 最小闸门",
         py + ["chain-verdict", "--session", *session,
               "--out-dir", str(out), "--quiet"],
         "chain_verdict.json")
    chain_rep = _read_json(out / "chain_verdict.json", {}) or {}

    # ---- [3] 沙箱规则：LCEF 对齐 + 单调收缩 + 最小闸门建议 ----
    step("沙箱规则（LCEF + Progent 单调收缩）",
         py + ["sandbox-rules", "--repo-dir", session[0],
               "--chain-json", str(out / "chain_verdict.json"),
               "--previous-rules", str(out / "rules.json"),
               "--localized-align", "--output", str(out / "rules.json"), "--brief"],
         "rules.json")

    # ---- [4] 动态监控：LTL→DFA + MELON ----
    events_file = Path(args.events_file) if args.events_file else out / "events.json"
    masked_file = Path(args.masked_events_file) if args.masked_events_file \
        else out / "masked_events.json"
    if not args.events_file:
        ev, masked = _events_from_chain(chain_rep)
        # synthetic=true 会一路传到 monitor 报告与 security-level：合成轨迹
        # 不得被当作 runtime_observed，只能作为 advisory fixture 重放。
        write_json(events_file, {"events": ev, "synthetic": True,
                                "source": "generated_by_optimize._events_from_chain"})
        write_json(masked_file, {"events": masked, "synthetic": True,
                                 "source": "generated_by_optimize._events_from_chain"})
    if not args.skip_monitor and masked_file.is_file():
        step("动态监控（LTL→DFA + MELON 掩码重放）",
             py + ["monitor", "--rules", str(out / "rules.json"),
                   "--mode", "fixture", "--events-file", str(events_file),
                   "--replay-masked", str(masked_file),
                   "--output", str(out / "monitor_report.json")],
             "monitor_report.json", ok_codes=(0, 1))

    # ---- [5] flow：LCEF 对齐结果 + 三路判定 ----
    from detector_v2.algos.align_local import compute_alignment_v2
    for d in session:
        p = gen / Path(d).name
        p.mkdir(parents=True, exist_ok=True)
        write_json(p / "align_result.json", compute_alignment_v2(Path(d)))
    targets = out / "targets.txt"
    write_text(targets, "\n".join(names) + "\n")
    # 静态通道：优先用本会话真实的级联结果，其次复用已有汇总，最后才占位。
    cascade_json = out / "cascade_report.json"
    scan_summary = out / "scan_summary.csv"
    if cascade_json.is_file():
        n_rows = _write_scan_summary_from_cascade(cascade_json, scan_summary)
        scan_source = "cascade_report.json（%d 个仓库，真实扫描）" % n_rows
    elif scan_summary.is_file():
        scan_source = "沿用已有 scan_summary.csv（未重新扫描）"
    else:
        n_rows = _write_placeholder_scan_summary(scan_summary, names)
        scan_source = "占位 unscanned（%d 个仓库，未扫描，不计为良性证据）" % n_rows
    step("flow（align LCEF + scan + chain）",
         py + ["flow", "--no-docgen", "--no-ollama-check",
               "--targets", str(targets), "--local-root", common_root,
               "--out-dir", str(gen),
               "--scan-summary", str(out / "scan_summary.csv"),
               "--chain-report", str(out / "chain_verdict.json"),
               "--no-security-level"],
         "gen/flow_results.csv")

    # ---- [6] CRC 校准（有人工标签才拟合）----
    calibrated = False
    if args.labels:
        calibrated = step("CRC 共形校准",
                          py + ["calibrate", "--labels", args.labels,
                                "--out-dir", str(out), "--quiet"],
                          "calibration.json")

    # ---- [7] 四路等级汇总（CRC + noisy-OR + 因果证据）----
    sl_cmd = py + ["security-level",
                   "--scan-summary", str(out / "scan_summary.csv"),
                   "--flow-results", str(gen / "flow_results.csv"),
                   "--chain-report", str(out / "chain_verdict.json"),
                   "--cascade-report", str(out / "cascade_report.csv"),
                   "--out-dir", str(out)]
    if (out / "monitor_report.json").is_file():
        sl_cmd += ["--monitor-report", str(out / "monitor_report.json")]
    if calibrated:
        sl_cmd += ["--auto-calibration"]
    sl_cmd.append("--quiet")
    step("插件安全等级（CRC + 证据融合）", sl_cmd, "security_level.csv")

    if not calibrated:
        # 只出待人工标注模板，绝不拿合成标签冒充校准集
        step("生成待人工标注模板（CRC 未启用）",
             py + ["calibrate", "--template",
                   "--security-csv", str(out / "security_level.csv"),
                   "--out-dir", str(out), "--quiet"],
             "calibration_labels.json")

    # ---- [8] 无标签估计 ----
    step("无标签估计（捕获-再捕获 / biased-PU）",
         py + ["prevalence", "--security-csv", str(out / "security_level.csv"),
               "--cascade-csv", str(out / "cascade_report.csv"),
               "--out-dir", str(out), "--quiet"],
         "prevalence_estimate.md")

    report = _render_report(out, steps, session, calibrated, scan_source)
    write_text(out / "optimize_report.md", report)
    write_json(out / "optimize_run.json",
               {"schema": SCHEMA,
                "generated_at": datetime.now(timezone.utc).isoformat(),
                "session": session, "out_dir": str(out),
                "calibrated": calibrated, "steps": steps})
    print("\n优化产线完成: %d 步，报告 %s" % (len(steps), out / "optimize_report.md"))
    print("  CRC 校准: %s" % ("已启用（人工标签）" if calibrated else
                            "未启用（仅生成待标注模板）"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
