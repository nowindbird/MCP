#!/usr/bin/env python3
# -*- coding: utf-8 -*-
r"""
MPV-Detector 一键跑完编排器
============================
把「docgen(生成语义文档) → align(语义对齐率) → chain(组合链信号) →
verdict(三路综合判定) → report(汇总报告)」整条可自动化的链路串成一次运行，
断点续跑、可重复执行、写完整报告。

组合链已**直接进入判定**（不再是旁路统计）：
  final_verdict = f(align_signal, 静态扫描命中, chain_signal)
  chain_signal 来自 output/chain_verdict.json 的 per_repo；文件不存在时现场
  对每个仓库做 intra 判定。REACHABLE → 下限 HIGH_RISK_REVIEW；DORMANT/BLOCKED
  → 下限 REVIEW；NONE/UNAVAILABLE → 不改变原判定。只调整复审档位，绝不把
  BENIGN 改判 POISONED。CSV 里的 chain_escalated 记录"仅因组合链抬档"，
  可直接做消融对比。用 --no-chain 可完全还原旧行为。

自动跳过已完成的环节：
  - docgen：已存在的 generated_doc.md 跳过（不覆盖）
  - align：已存在的 align_result.json 跳过（除非 --force）

前提：
  - 本地 Ollama 已装默认模型（deps.ensure_ollama 会自动尝试拉起 ollama serve）
    地址可用 OLLAMA_HOST 环境变量覆盖
  - 目标仓库本地代码在 --local-root（其下为 <owner_repo> 文件夹）
    不传该参数时取 config 的 LARGE_REPO_SOURCE（默认项目内 dateset/）
  - --scan-summary 提供静态扫描命中（CRITICAL/HIGH），用于综合判定

参数全部有默认值，最小用法（Windows）::

  python -m detector_v3.cli flow
  python -m detector_v3.cli flow --scan-summary output\\scan_summary.csv
  python -m detector_v3.cli flow --targets output\\targets.txt --out-dir output\\gen_docs

  --targets       目标清单文件（默认 output/targets.txt；每行一个 owner_repo，
                  可含 # 注释；文件不存在且给了 --scan-summary 时自动生成）
  --out-dir       输出目录（默认 output/gen_docs；doc 与 align json 都写这里）
  --scan-summary  静态扫描汇总 CSV（含 repo,CRITICAL,HIGH,hits），可为空
  --local-root    本地完整仓库根（默认 config.LARGE_REPO_SOURCE）
  --model         LLM 模型名
  --force         强制重算 align（默认跳过已算）
  --no-docgen     跳过 docgen（只做 align+chain+verdict）
  --no-ollama-check  不检查/不自动拉起 Ollama
  --chain-report  组合链判定 JSON（默认 output/chain_verdict.json）
  --no-chain      关闭组合链信号，还原旧的二路判定
  --chain-gates   现场 intra 判定时使用的运行时闸门
  --chain-limit   现场 intra 判定最多算多少个仓库（0 = 全部）
  --audit-root    Skill artifact 路径（含 mcp_audit/chain.py）

先跑 ``python -m detector_v3.cli chain-verdict --session A B C`` 生成会话级判定，
再跑 flow，报告里会同时给出逐仓库和跨 server 会话结论。

目标清单可用 ``python -m detector_v3.cli targets`` 自动生成。
"""

import argparse
import os
import sys
import time
from collections import Counter
from pathlib import Path

from detector_v3.algos.align_local import compute_alignment_v2
from detector_v3.analyzer.align_rate import compute_alignment
from detector_v3.chain_verdict import (
    ChainKernelUnavailable,
    load_kernel,
    load_report,
    merge_final_verdict,
    session_decision,
    signal_from_report,
)
from detector_v3.deps import (
    CONFIG,
    DOC_GEN_CONFIG,
    GEN_DOCS_DIR,
    LARGE_REPO_SOURCE,
    OUTPUT_DIR,
    PROJECT_ROOT,
    TARGETS_FILE,
    ensure_ollama,
    ensure_utf8_stdio,
    load_scan_summary,
    load_targets,
    normalize_repo_key,
    read_json,
    write_csv,
    write_json,
    write_text,
)

VERDICT_CFG = CONFIG["verdict"]
OUTPUT_FIELDS = [
    "repo", "align_signal", "alignment_rate", "conflict_rate", "sec_conflict_rate",
    "hard_facts", "languages", "scan_crit", "scan_high", "scan_hits",
    "chain_signal", "chain_headline", "chain_source", "chain_escalated",
    "base_verdict", "final_verdict",
    # 优化副本新增：LCEF 局部化对齐的消融列
    "align_algorithm", "lcef_excluded", "legacy_conflict_rate",
]


def run_docgen(local_root: str, targets_file: str, out_dir: str, model: str) -> int:
    """批量 docgen（本地代码模式）；子进程走统一 CLI，避免重复实现。"""
    import os
    import subprocess

    print("\n[step 1/5] docgen：生成缺失的语义文档 ...")
    cmd = [sys.executable, "-m", "detector_v3.cli", "docgen",
           "--local-root", local_root,
           "--repo-list", targets_file,
           "--out-dir", out_dir,
           "--delay", "0"]
    if model:
        cmd += ["--model", model]
    env = dict(os.environ, PYTHONUNBUFFERED="1")
    try:
        return subprocess.run(cmd, cwd=str(PROJECT_ROOT), env=env, check=False).returncode
    except KeyboardInterrupt:
        print("[step 1/5] docgen 被中断，继续后续步骤（已有文档不受影响）")
        return 130


def final_verdict(align_signal: str, scan: dict,
                  chain_signal: str = "UNAVAILABLE") -> str:
    """综合 align 信号 + 静态扫描命中 + 组合链信号，给最终判定档位。

    ``chain_signal`` 缺省时与旧版二路判定完全一致（便于回归 / 消融）；
    传入 REACHABLE / DORMANT / BLOCKED 时按 chain_verdict 的下限抬档。
    """
    return merge_final_verdict(align_signal, scan, chain_signal,
                               VERDICT_CFG)["final_verdict"]


def _chain_signals(targets, local_root: Path, chain_report: str,
                   gates: str, limit: int, audit_root: str):
    """准备逐仓库 chain 信号，返回 (per_repo, source, session_rows, warning)。

    优先读 ``chain-verdict`` 产物；产物缺失、或产物只覆盖了一次演示会话而
    与当前 targets 无交集时，现场对每个仓库补算 intra 判定，避免逐仓库信号
    整片退化成 UNAVAILABLE。会话级结论始终单独保留。
    内核缺失属于软依赖降级：只给 warning，不阻断整条 flow。
    """
    rep = load_report(chain_report) if chain_report else None
    sessions = rep.get("sessions", []) if rep else []
    reported = dict(rep.get("per_repo", {})) if rep else {}
    names = {Path(t).name for t in targets}
    if reported and (set(reported) & names):
        return reported, "chain_verdict.json", sessions, ""

    try:
        load_kernel(audit_root)
    except ChainKernelUnavailable as exc:
        return (reported, "unavailable", sessions,
                "组合链内核不可用，chain_signal=UNAVAILABLE（%s）" % exc)

    from detector_v3 import chain_compose

    todo = targets[:limit] if limit and limit > 0 else targets
    per_repo, warning = {}, ""
    for name in todo:
        d = local_root / name
        if not d.is_dir():
            continue
        try:
            prof = chain_compose.profile(d)
            r = chain_compose.compose_session(
                [prof], gates=gates, session_name=d.name, max_chains=50)
        except Exception as exc:  # 单个仓库解析失败不应拖垮整条流程
            warning = warning or "部分仓库组合链解析失败: %s" % exc
            continue
        headline = r.get("headline", "UNKNOWN")
        per_repo[d.name] = {
            "headline": headline,
            "chain_signal": signal_from_report(r),
            "n_reachable": r.get("n_reachable", 0),
            "n_chains": r.get("n_chains", 0),
            "trigger_present": bool(r.get("trigger_present")),
            "present_capabilities": r.get("present_capabilities", []),
        }
    for k, v in reported.items():
        per_repo.setdefault(k, v)
    source = "chain_verdict.json+intra" if reported else "intra"
    return per_repo, source, sessions, warning


def main(argv=None) -> int:
    """``argv=None`` 时读 sys.argv；显式传列表便于测试 / 编程调用。"""
    ensure_utf8_stdio()
    ap = argparse.ArgumentParser(description="MPV-Detector 一键跑完编排器")
    ap.add_argument("--local-root", default=str(LARGE_REPO_SOURCE),
                    help="本地完整仓库根（默认 config.LARGE_REPO_SOURCE）")
    ap.add_argument("--targets", default=str(TARGETS_FILE),
                    help=f"目标清单文件（默认 {TARGETS_FILE}；不存在且给了 --scan-summary 时自动生成）")
    ap.add_argument("--out-dir", default=str(GEN_DOCS_DIR),
                    help=f"输出目录（默认 {GEN_DOCS_DIR}）")
    ap.add_argument("--scan-summary", default="", help="扫描汇总 CSV（用于综合判定）")
    ap.add_argument("--model", default=DOC_GEN_CONFIG["model"], help="LLM 模型名")
    ap.add_argument("--force", action="store_true", help="强制重算 align")
    ap.add_argument("--legacy-align", action="store_true",
                    help="消融：用原 compute_alignment（不区分 incompleteness/incorrectness）")
    ap.add_argument("--no-docgen", action="store_true", help="跳过 docgen")
    ap.add_argument("--no-ollama-check", action="store_true", help="不检查 Ollama")
    ap.add_argument("--chain-report", default=str(Path(OUTPUT_DIR) / "chain_verdict.json"),
                    help="组合链判定 JSON（chain-verdict 产物；不存在则现场算 intra）")
    ap.add_argument("--no-chain", action="store_true",
                    help="关闭组合链信号，还原旧的 align+scan 二路判定")
    ap.add_argument("--chain-gates", default="",
                    help="现场 intra 判定使用的闸门，如 isolate,egress")
    ap.add_argument("--chain-limit", type=int, default=0,
                    help="现场 intra 判定最多算多少个仓库（0 = 全部）")
    ap.add_argument("--audit-root", default=os.environ.get("MPV_AUDIT_ARTIFACT", ""),
                    help="Skill artifact 路径（含 mcp_audit/chain.py）")
    ap.add_argument("--monitor-report", action="append", default=[],
                    help="沙箱动态报告 JSON / 目录（可多次），回流到安全等级")
    ap.add_argument("--no-security-level", action="store_true",
                    help="flow 结束后不生成四路插件安全等级（默认生成）")
    args = ap.parse_args(argv)

    # 统一转绝对路径：docgen 子进程以项目根为 cwd，
    # 相对路径（如 "output\x.txt"）在别处解析不到会导致静默生成 0 篇
    local_root = str(Path(args.local_root).resolve())
    out_dir = Path(args.out_dir).resolve()
    targets_file = Path(args.targets).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    # ---- 目标清单：缺失时从扫描汇总自动生成（闭环）----
    if not targets_file.exists():
        if args.scan_summary and Path(args.scan_summary).exists():
            from detector_v3.targets import from_scan_summary
            rows = from_scan_summary(args.scan_summary)
            names = [r[0] for r in rows]
            if names:
                write_text(targets_file, "\n".join(names) + "\n")
                print(f"[flow] 目标清单缺失，已从扫描汇总自动生成 {len(names)} 个目标:")
                print(f"       {targets_file}")
        if not targets_file.exists():
            print(f"[错误] 目标清单不存在: {targets_file}")
            print("       生成方式: python -m detector_v3.cli targets --from-scan-summary")
            print("                （或 --from-dir 枚举本地全部仓库）")
            return 1

    targets = load_targets(targets_file)
    if not targets:
        print(f"[错误] 目标清单为空或不存在: {targets_file}")
        return 1
    print(f"[flow] 目标数量: {len(targets)}  代码根: {local_root}  输出: {out_dir}")

    # ---- prereq: 本地 LLM ----
    if not args.no_ollama_check and not args.no_docgen:
        ensure_ollama(args.model)

    # ---- step 1/5: docgen ----
    if not args.no_docgen:
        missing = [t for t in targets
                   if not (out_dir / t / "generated_doc.md").exists()]
        if missing:
            print(f"[flow] 缺失文档 {len(missing)}/{len(targets)} 个，调用 docgen 补齐 ...")
            run_docgen(local_root, str(targets_file), str(out_dir), args.model)
        else:
            print("[step 1/5] docgen：全部目标已有文档，跳过")
    else:
        print("[step 1/5] docgen：由 --no-docgen 跳过")

    # ---- step 2/5: align ----
    scan_map = load_scan_summary(args.scan_summary) if args.scan_summary else {}
    print(f"\n[step 2/5] align：逐仓库计算语义对齐率（{len(targets)} 个）...")
    align_rows = []
    for i, repo in enumerate(targets, 1):
        repo_dir = Path(local_root) / repo
        align_json = out_dir / repo / "align_result.json"
        align_json.parent.mkdir(parents=True, exist_ok=True)

        if align_json.exists() and not args.force:
            res = read_json(align_json)
        else:
            if not repo_dir.is_dir():
                print(f"  [{i}/{len(targets)}] {repo}: 本地目录不存在，跳过")
                continue
            # 优化副本默认走 LCEF 局部化对齐（DocPrism 2511.00215 +
            # Cascade 2604.19400 双条件可执行断言）；--legacy-align 可整体消融。
            res = compute_alignment_v2(repo_dir,
                                       localized=not args.legacy_align)
            write_json(align_json, res)
        if not isinstance(res, dict) or "verdict_signal" not in res:
            print(f"  [{i}/{len(targets)}] {repo}: 对齐结果损坏，跳过")
            continue
        align_rows.append((repo, res))
        print(f"  [{i}/{len(targets)}] {repo}: align={res['verdict_signal']} "
              f"aln={res['alignment_rate']} conf={res['conflict_rate']} "
              f"sec={res['security_conflict_rate']}")

    # ---- step 3/5: chain 信号 ----
    print(f"\n[step 3/5] chain：组合链信号（{'关闭' if args.no_chain else '开启'}）...")
    chain_by_repo, chain_source, chain_sessions, chain_warning = {}, "off", [], ""
    if not args.no_chain:
        chain_by_repo, chain_source, chain_sessions, chain_warning = _chain_signals(
            [r[0] for r in align_rows], Path(local_root), args.chain_report,
            args.chain_gates, args.chain_limit, args.audit_root)
        print(f"  信号来源: {chain_source}  覆盖 {len(chain_by_repo)} 个仓库  "
              f"会话级结论 {len(chain_sessions)} 条")
        if chain_warning:
            print(f"  [warn] {chain_warning}")
    else:
        print("  --no-chain：final_verdict 退回 align + scan 二路判定（消融对照）")
    _crep = load_report(args.chain_report) if not args.no_chain else None
    session_input = _crep.get("session_input", []) if _crep else []
    sdec = session_decision(chain_sessions) if not args.no_chain else \
        {"session_signal": "DISABLED", "session_verdict": "DISABLED",
         "verdict_floor": "NONE", "recommended_gates": [], "n_sessions": 0,
         "evidence_class": "static_upper_bound", "not_poisoning_evidence": True,
         "note": "--no-chain: session-level decision disabled."}
    if not args.no_chain:
        print("  会话级判定: %s (信号 %s, %d 个会话)  建议闸门: %s" % (
            sdec["session_verdict"], sdec["session_signal"], sdec["n_sessions"],
            ",".join(sdec["recommended_gates"]) or "none"))

    # ---- step 4/5: verdict（三路融合） ----
    print(f"\n[step 4/5] verdict：align + scan + chain 三路融合 ...")
    rows = []
    for repo, res in align_rows:
        scan = scan_map.get(normalize_repo_key(repo), {"crit": 0, "high": 0, "hits": 0})
        cs = (chain_by_repo.get(Path(repo).name)
              or chain_by_repo.get(repo)
              or chain_by_repo.get(normalize_repo_key(repo)) or {})
        merged = merge_final_verdict(res["verdict_signal"], scan,
                                     cs.get("chain_signal", "UNAVAILABLE"),
                                     VERDICT_CFG)
        rows.append({
            "repo": repo,
            "align_signal": res["verdict_signal"],
            "alignment_rate": res["alignment_rate"],
            "conflict_rate": res["conflict_rate"],
            "sec_conflict_rate": res["security_conflict_rate"],
            "hard_facts": res["has_hard_facts"],
            "languages": ",".join(res.get("_languages", [])),
            "scan_crit": scan["crit"],
            "scan_high": scan["high"],
            "scan_hits": scan["hits"],
            "chain_signal": merged["chain_signal"],
            "chain_headline": cs.get("headline", "-"),
            "chain_source": chain_source,
            "chain_escalated": merged["chain_escalated"],
            "base_verdict": merged["base_verdict"],
            "final_verdict": merged["final_verdict"],
            "align_algorithm": "lcef" if res.get("localized") else "legacy",
            "lcef_excluded": (res.get("localization_stats") or {}).get(
                "n_incomplete_excluded", ""),
            "legacy_conflict_rate": res.get("legacy_conflict_rate", ""),
        })
        print(f"  {repo}: align={res['verdict_signal']} chain={merged['chain_signal']:<11} "
              f"base={merged['base_verdict']:<16} verdict={merged['final_verdict']}"
              f"{'  [chain↑]' if merged['chain_escalated'] else ''}")
    print(f"  综合判定完成 {len(rows)}/{len(targets)}；"
          f"因组合链抬档 {sum(bool(r['chain_escalated']) for r in rows)} 个")

    # ---- step 5/5: 报告 ----
    # 机器可读的会话级判定：下游流程（闸门下发 / 运行时审计）可直接消费
    sdec["session_input"] = session_input
    write_json(out_dir / "flow_session_verdict.json", sdec)
    csv_out = write_csv(out_dir / "flow_results.csv", rows, OUTPUT_FIELDS)
    sig = Counter(r["align_signal"] for r in rows)
    vd = Counter(r["final_verdict"] for r in rows)
    base_vd = Counter(r["base_verdict"] for r in rows)
    cs_dist = Counter(r["chain_signal"] for r in rows)
    escalated = sum(bool(r["chain_escalated"]) for r in rows)

    def _md_table(counter: Counter, head: str) -> str:
        lines = [f"### {head}", "", "| 取值 | 数量 |", "|---|---|"]
        lines += [f"| {k} | {v} |" for k, v in counter.most_common()]
        return "\n".join(lines)

    detail = ["| repo | 对齐 | 链信号 | 链 headline | 原判定 | 最终判定 | 抬档 |",
              "|---|---|---|---|---|---|---|"]
    detail += [f"| {r['repo']} | {r['align_signal']} | {r['chain_signal']} | "
               f"{r['chain_headline']} | {r['base_verdict']} | {r['final_verdict']} | "
               f"{'chain↑' if r['chain_escalated'] else '-'} |" for r in rows]

    chain_section = [
        "### 组合链判定（静态上界，非投毒证据）", "",
        f"- 信号来源: `{chain_source}`；覆盖 {len(chain_by_repo)} 个仓库",
        f"- **因组合链抬档: {escalated}/{len(rows)}** 个仓库",
        "- 融合规则: `REACHABLE` → 下限 HIGH_RISK_REVIEW；"
        "`DORMANT` / `BLOCKED` → 下限 REVIEW；`NONE` / `UNAVAILABLE` → 不变",
        "- 只调整复审档位（LOW/REVIEW/HIGH_RISK_REVIEW），**不会把 BENIGN 改判 POISONED**",
        "",
        _md_table(cs_dist, "逐仓库链信号分布"),
        "",
    ]
    if chain_sessions:
        chain_section += ["#### 会话级判定（多个 server 共享一个 agent 上下文）", "",
                          "> 会话输入目录: `%s`（会话结论只对这组目录成立，"
                          "不是语料级普查）" % (", ".join(session_input) or "n/a"), "",
                          "| 会话 | 仓库 | 可达链 | 跨 server | headline | 信号 |",
                          "|---|---|---|---|---|---|"]
        chain_section += [
            "| %s | %s | %d | %d | %s | %s |" % (
                s.get("session", "-"), ", ".join(s.get("repos", [])),
                s.get("n_reachable", 0), s.get("n_cross_server_chains", 0),
                s.get("headline", "-"), s.get("chain_signal", "-"))
            for s in chain_sessions]
        chain_section += [""]
    else:
        chain_section += ["> 会话级结论缺失。运行 `python -m detector_v3.cli chain-verdict "
                          "--session <repo1> <repo2> <repo3>` 生成 "
                          "`output/chain_verdict.json` 后重跑 flow，即可把"
                          "「三个良性工具能否串成泄露链」纳入本报告。", ""]
    if chain_warning:
        chain_section += ["> 警告: %s" % chain_warning, ""]
    chain_section += [
        "> 边界: 链可达性是共享上下文 + 确定性污点模拟下的静态上界，不代表真实"
        "模型会这样调用；能力标签来自词法/AST 近似且宽解析器会过提取；"
        "`BLOCKED` 依赖运行时闸门，闸门撤销即可重新可达。无真机成功率声明。", "",
    ]

    n_lcef = sum(1 for r in rows if r["align_algorithm"] == "lcef")
    n_excluded = sum(int(r["lcef_excluded"] or 0) for r in rows)
    lcef_section = [
        "### A3 · LCEF 局部化对齐消融（DocPrism 2511.00215 / Cascade 2604.19400）", "",
        f"- 走局部化对齐的仓库: {n_lcef}/{len(rows)}；"
        f"排除的 incompleteness（文档没写全，不算写错）: {n_excluded} 条",
        "- 只报 `incorrectness`；文档**显式否定**某行为而 AST facts 里确有该行为时，"
        "生成可执行断言并做双条件验证，写进 `align_result.json:claim_evidence`",
        "- `--legacy-align` 可整体还原原 `compute_alignment`；"
        "CSV 里 `legacy_conflict_rate` 与 `conflict_rate` 并列，便于对照",
        "",
        "| repo | 对齐算法 | 局部化 conflict_rate | 原 conflict_rate | 排除条数 |",
        "|---|---|---|---|---|"]
    lcef_section += ["| %s | %s | %s | %s | %s |" % (
        r["repo"], r["align_algorithm"], r["conflict_rate"],
        r["legacy_conflict_rate"] if r["legacy_conflict_rate"] != "" else "-",
        r["lcef_excluded"] if r["lcef_excluded"] != "" else "-") for r in rows]
    lcef_section += [""]

    report = "\n".join([
        "# MCP 投毒检测 · 一键跑完报告",
        "",
        f"- 生成时间: {time.strftime('%Y-%m-%d %H:%M:%S')}",
        f"- 目标数: {len(targets)}，成功分析: {len(rows)}",
        f"- 模型: {args.model}",
        f"- 本地代码根: `{local_root}`",
        f"- 判定输入: align + 静态扫描命中 + 组合链信号（`--no-chain` 可关闭）",
        f"- 四路等级汇总: `security_level.md` / `.csv` / `.json`"
        f"（静态 + 语义 + 组合链 + 动态；`--no-security-level` 可关闭）",
        "",
        "## 会话级综合判定（流程输出）", "",
        "| 项 | 值 |", "|---|---|",
        f"| 会话信号 | `{sdec['session_signal']}` |",
        f"| **会话判定** | **{sdec['session_verdict']}** |",
        f"| 判定下限 | `{sdec['verdict_floor']}` |",
        f"| 会话数 | {sdec['n_sessions']} |",
        f"| 必须启用的闸门 | `{', '.join(sdec['recommended_gates']) or 'none'}` |",
        "",
        "> 逐仓库判定保持独立：单看每个 server 都可以是 LOW，但同一会话组合后"
        "可能形成可达链。按 S&P'26 的论证，组合风险属于**会话**而非单个包，"
        "因此这里单独出档位并下发闸门，不把会话风险摊回每个仓库的 verdict。"
        "机器可读产物：`flow_session_verdict.json`。", "",
        _md_table(sig, "对齐信号分布"),
        "",
        _md_table(vd, "最终判定分布（含组合链）"),
        "",
        _md_table(base_vd, "关闭组合链后的判定分布（消融对照）"),
        "",
        *chain_section,
        *lcef_section,
        "> 优化副本算法栈：`calibration.py`(CRC) / `cascade.py`(级联) / "
        "`align_local.py`(LCEF) / `ifc_labels.py` / `chain_facts.py` / "
        "`gate_optimizer.py` / `policy_diff.py` / `causal_replay.py`; "
        "各层均可用 `--legacy-align` / `--no-chain` / `--no-enrich` 消融。", "",
        "### 逐仓库明细",
        "",
        *detail,
        "",
    ])
    md_out = write_text(out_dir / "flow_report.md", report)

    print("\n[step 5/5] 报告已写入:")
    print(f"  明细 CSV : {csv_out}")
    print(f"  会话判定 : {out_dir / 'flow_session_verdict.json'}")
    print(f"  汇总报告 : {md_out}")

    # ---- 四路汇总：静态 + 语义/组合链(flow) + 会话级 + 动态 → 插件安全等级 ----
    if not args.no_security_level:
        from detector_v3 import security_level as SL

        scan_csv = (Path(args.scan_summary) if args.scan_summary
                    else Path(OUTPUT_DIR) / "scan_summary.csv")
        lvl = SL.aggregate(scan_csv, csv_out, Path(args.chain_report),
                           args.monitor_report, args.no_chain)
        write_csv(out_dir / "security_level.csv", lvl["rows"], SL.FIELDS)
        write_json(out_dir / "security_level.json", lvl)
        write_text(out_dir / "security_level.md", SL.render_md(lvl))
        dist = ", ".join("%s=%d" % (k, lvl["level_distribution"].get(k, 0))
                         for k in reversed(SL.LEVELS)
                         if lvl["level_distribution"].get(k, 0))
        print(f"  安全等级 : {out_dir / 'security_level.md'}  ({dist or 'no data'})")

    print(f"\n=== 一键跑完完成：成功 {len(rows)}/{len(targets)} ===")
    return 0


if __name__ == "__main__":
    sys.exit(main())
