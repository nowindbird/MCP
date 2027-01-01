#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
MPV-Detector 端到端流水线编排
=============================
把「抓取 → 落地 → 获取 → 扫描 → 规范化/汇总 → 组合链普查 → 组合链判定 →
语义文档 → 对齐率 → 三路综合判定 → 沙箱规则 → 行为监控」串成可复现的步骤流水线。
每个 step 唯一对应 ``detector_v2.cli`` 的一个子命令，打印出的单步命令可直接复制重跑。

常用链路
--------
* ``run`` / ``pipeline --all`` : scan → summary → report-html
  （本地静态链路，无需网络 / LLM / Docker；``--with-chain`` 可追加链判定）
* ``flow``                     : docgen → align → **chain** → verdict → report
  （语义链路，组合链信号直接进入 final_verdict；见 run_flow）
* ``chain → chain-verdict → flow`` : 组合链**完整判定链路**
  （群体普查 → 单仓库/会话级信号 → 三路融合判定；无需 LLM / Docker 的部分
  可用 ``flow --no-docgen``）
* ``sandbox-rules → monitor``  : 沙箱动态确认链路（需 Docker）
* ``security-level``           : **动静态四路汇总的终点**，输出插件安全等级

完整动静态串联（每个环节都消费上一环节的产物）::

    scan → summary → chain-verdict → sandbox-rules → monitor ─┐
             │            │                ↑                  │
             │            └── flow（align+scan+chain 三路） ────┤
             └────────────────────────────────────────────────┴→ security-level

组合链在链路上有三个真实接点：① ``--from-scan-summary`` 让静态汇总成为它的输入；
② ``chain_verdict.json`` 被 ``sandbox-rules`` 翻译成 ``rules.chain_defense``，
由 ``monitor`` 在运行时审计 EIT→PAT→NAT 有序工具序列；③ 产物进入
``flow`` 与 ``security-level`` 的等级裁定。三者都是静态能力上界 / 运行时序列，
只调整复审与风险等级，不把 BENIGN 改判 POISONED。

用法::

    python -m detector_v2.pipeline.pipeline                 # 打印步骤与命令
    python -m detector_v2.pipeline.pipeline --run scan      # 只执行 scan
    python -m detector_v2.pipeline.pipeline --run scan summary   # 按序执行多步
    python -m detector_v2.pipeline.pipeline --all           # 一键: scan → summary → report-html
    python -m detector_v2.pipeline.pipeline --run align --repo owner_repo   # 代入占位参数
"""

import argparse
import subprocess
import sys
from pathlib import Path

from detector_v2.deps import (
    DATA_DIR,
    PROJECT_ROOT,
    REPORT_HTML,
    SANDBOX_WORK_DIR,
    SCAN_OUTPUT_DIR,
    TARGETS_FILE,
    GEN_DOCS_DIR,
    OUTPUT_DIR,
    ensure_utf8_stdio,
)
from detector_v2.config import MANIFEST_SCAN, MANIFEST_SHARD1

# 每个 step: id / 说明 / 命令（相对项目根执行；{repo} 为占位参数）/ 前置条件
STEPS = [
    {
        "id": "crawl",
        "desc": "抓取 GitHub MCP 仓库元数据（JSON/CSV）",
        "cmd": ["python", "-m", "detector_v2.cli", "crawl", "--fetch-readme"],
        "needs": "网络 / 可选 GITHUB_TOKEN",
    },
    {
        "id": "fetch",
        "desc": "按清单获取仓库代码到缓存（tarball / tree+raw）",
        "cmd": ["python", "-m", "detector_v2.cli", "fetch",
                "--manifest", str(MANIFEST_SCAN)],
        "needs": "网络；清单需含 full_name 列",
    },
    {
        "id": "scan",
        "desc": "静态扫描全部本地仓库（自动扫 dateset/，结果直接落 scan_results/）",
        "cmd": ["python", "-m", "detector_v2.cli", "scan",
                "--no-timestamp", "--out-dir", str(SCAN_OUTPUT_DIR)],
        "needs": "dateset/ 下有仓库代码（或先跑 fetch）",
    },
    {
        "id": "summary",
        "desc": "规范化 + 汇总 + 报告（scan_summary.csv）",
        "cmd": ["python", "-m", "detector_v2.cli", "summary", "--stage", "all"],
        "needs": "scan 产物",
    },
    {
        "id": "report-html",
        "desc": "生成 HTML 可视化报告",
        "cmd": ["python", "-m", "detector_v2.cli", "report-html",
                "--results-dir", str(SCAN_OUTPUT_DIR), "--out", str(REPORT_HTML)],
        "needs": "scan + summary 产物",
    },
    {
        "id": "chain",
        "desc": "组合链普查：能力 prevalence + 随机会话（群体级只读上界）",
        "cmd": ["python", "-m", "detector_v2.cli", "chain",
                "--corpus", "dateset", "--sessions", "500",
                "--out-dir", str(OUTPUT_DIR)],
        "needs": "dateset/ 仓库 + Skill artifact 的 mcp_audit 内核"
                 "（--audit-root 可覆盖）；无需 LLM / Docker",
    },
    {
        "id": "chain-verdict",
        "desc": "组合链判定：逐仓库 intra + 跨 server 会话信号（flow 的第三路输入）",
        "cmd": ["python", "-m", "detector_v2.cli", "chain-verdict",
                "--targets", str(TARGETS_FILE), "--local-root", str(DATA_DIR),
                "--session-size", "3", "--out-dir", str(OUTPUT_DIR)],
        "needs": "dateset/ 仓库 + output/targets.txt + mcp_audit 内核；"
                 "产物 output/chain_verdict.json 由 flow 自动读取",
    },
    {
        "id": "docgen",
        "desc": "LLM 生成语义文档（对齐率输入）",
        "cmd": ["python", "-m", "detector_v2.cli", "docgen",
                "--repo-list", str(TARGETS_FILE), "--out-dir", str(GEN_DOCS_DIR)],
        "needs": "本地 Ollama 或 LLM 后端；目标清单 output/targets.txt",
    },
    {
        "id": "align",
        "desc": "语义对齐率：AST 硬事实 vs README 声明",
        "cmd": ["python", "-m", "detector_v2.cli", "align",
                "--repo-dir", f"{DATA_DIR}/{{repo}}",
                "--output", f"{SANDBOX_WORK_DIR}/{{repo}}.align.json"],
        "needs": "本地仓库代码；占位参数 {repo}（--repo owner_repo）",
    },
    {
        "id": "sandbox-rules",
        "desc": "由对齐率结果生成沙箱拦截规则",
        "cmd": ["python", "-m", "detector_v2.cli", "sandbox-rules",
                "--repo-dir", f"{DATA_DIR}/{{repo}}",
                "--output", f"{SANDBOX_WORK_DIR}/{{repo}}.rules.json"],
        "needs": "align 可运行；占位参数 {repo}",
    },
    {
        "id": "monitor",
        "desc": "沙箱运行时行为监控（T3 行为确认）",
        "cmd": ["python", "-m", "detector_v2.cli", "monitor",
                "--rules", f"{SANDBOX_WORK_DIR}/{{repo}}.rules.json",
                "--mode", "docker", "--repo-dir", f"{DATA_DIR}/{{repo}}"],
        "needs": "Docker + 沙箱镜像；占位参数 {repo}",
    },
    {
        "id": "flow",
        "desc": "三路综合判定：docgen → align → chain → verdict → report",
        "cmd": ["python", "-m", "detector_v2.cli", "flow"],
        "needs": "目标清单 + 本地 LLM（docgen，可用 flow --no-docgen 跳过）；"
                 "组合链信号来自 chain-verdict 产物或现场 intra",
    },
    {
        "id": "security-level",
        "desc": "四路汇总：静态 + 语义 + 组合链 + 动态 → 插件安全等级",
        "cmd": ["python", "-m", "detector_v2.cli", "security-level"],
        "needs": "scan_summary.csv / flow_results.csv / chain_verdict.json / "
                 "monitor 报告；缺失的上游自动跳过并标 UNKNOWN，不冒充 CLEAN",
    },
    {
        "id": "cascade",
        "desc": "[优化] 级联静态检测：规则 fail-fast → 改写鲁棒语义层 → 仲裁",
        "cmd": ["python", "-m", "detector_v2.cli", "cascade",
                "--corpus", str(DATA_DIR), "--max-repos", "40"],
        "needs": "dateset/ 语料；零依赖，无需 LLM / Docker",
    },
    {
        "id": "optimize",
        "desc": "[优化] 一键端到端：CRC / 级联 / LCEF / IFC / 事实库 / 闸门 / "
                "MELON / 单调收缩 / 无标签估计",
        "cmd": ["python", "-m", "detector_v2.cli", "optimize",
                "--out-dir", str(OUTPUT_DIR)],
        "needs": "会话仓库目录（默认标准三工具样例）；产物全部写 output_v2/；"
                 "CRC 需人工标签，未给则只出模板",
    },
    {
        "id": "prevalence",
        "desc": "[优化] 无标签估计：捕获-再捕获 + biased-PU 排序闭环",
        "cmd": ["python", "-m", "detector_v2.cli", "prevalence",
                "--out-dir", str(OUTPUT_DIR)],
        "needs": "security_level.csv（由 security-level 产出）+ cascade_report.csv",
    },
]

# 一键静态链路（python -m detector_v2.cli run / pipeline --all 都走这里）
AUTO_STEPS = ("scan", "summary", "report-html")
# 需要占位参数、未提供 --repo 时无法运行的步骤
PLACEHOLDER_STEPS = {"align", "sandbox-rules", "monitor"}

_BY_ID = {s["id"]: s for s in STEPS}


def _expand(step: dict, repo: str = "") -> list | None:
    """把 {repo} 占位参数代入命令；缺占位值时返回 None。"""
    raw = " ".join(step["cmd"])
    if "{repo}" in raw and not repo:
        return None
    return [a.replace("{repo}", repo) for a in step["cmd"]]


def run_cmd(args: list, label: str = "") -> int:
    """以子进程执行一个 detector_v2.cli 子命令（保持终端可复现）。"""
    cmd = [sys.executable, "-m", "detector_v2.cli", *args]
    if label:
        print(f"\n[流水线] {label}")
    print(f"  $ {' '.join(cmd)}")
    return subprocess.call(cmd, cwd=str(PROJECT_ROOT))


def run_steps(ids, repo: str = "") -> int:
    """按顺序执行步骤（子进程）；某步失败即中止，返回退出码。"""
    unknown = [s for s in ids if s not in _BY_ID]
    if unknown:
        print(f"[错误] 未知 step: {', '.join(unknown)}\n"
              f"可用: {', '.join(_BY_ID)}", file=sys.stderr)
        return 2
    for sid in ids:
        step = _BY_ID[sid]
        cmd = _expand(step, repo)
        if cmd is None:
            print(f"[流水线] 跳过 {sid}：需要 --repo <owner_repo> 占位参数", file=sys.stderr)
            return 2
        print(f"\n[流水线] 执行 {sid}: {step['desc']}")
        code = subprocess.call(cmd, cwd=str(PROJECT_ROOT))
        if code != 0:
            print(f"[流水线] {sid} 退出码 {code}，中止后续步骤", file=sys.stderr)
            return code
    print("\n[流水线] 全部选定步骤执行完成")
    return 0


def run_auto_chain(scan_out: str = "", report_out: str = "",
                   skip_scan: bool = False) -> int:
    """一键静态链路 scan → summary → report-html（run / pipeline --all 共用）。

    scan 固定带 ``--no-timestamp`` 直落结果目录，保证 summary / report-html
    能读到同一批产物（时间戳子目录会让后两步读空目录）。
    """
    scan_dir = Path(scan_out) if scan_out else SCAN_OUTPUT_DIR
    report = Path(report_out) if report_out else REPORT_HTML

    steps = []
    if not skip_scan:
        steps.append(("静态扫描全部本地仓库",
                      ["scan", "--no-timestamp", "--out-dir", str(scan_dir)]))
    steps.append(("汇总 + 规范化 + 报告",
                  ["summary", "--stage", "all", "--results-dir", str(scan_dir)]))
    steps.append(("生成 HTML 报告",
                  ["report-html", "--results-dir", str(scan_dir), "--out", str(report)]))

    for i, (label, argv) in enumerate(steps, 1):
        print(f"\n===== [{i}/{len(steps)}] {label} =====")
        code = run_cmd(argv, label="")
        if code != 0:
            print(f"\n[流水线] 第 {i} 步失败（退出码 {code}）。", file=sys.stderr)
            if i == 1:
                print("  建议: 检查 dateset/ 目录是否存在，或用 --skip-scan 跳过扫描", file=sys.stderr)
            elif i == 2:
                print("  建议: 检查扫描结果目录是否有 JSON 文件", file=sys.stderr)
            else:
                print("  建议: 检查 scan_results/ 目录是否有数据", file=sys.stderr)
            return code
    print(f"\n[流水线] 完成。HTML 报告: {report}")
    # 自动打开浏览器
    import webbrowser
    try:
        webbrowser.open(report.resolve().as_uri())
        print("  已在浏览器中打开")
    except Exception:
        pass
    return 0


def main() -> int:
    ensure_utf8_stdio()
    ap = argparse.ArgumentParser(description="MPV-Detector 流水线编排")
    ap.add_argument("--run", nargs="+", default=[], metavar="STEP",
                    help=f"要执行的 step（可多个，按给定顺序）：{', '.join(_BY_ID)}")
    ap.add_argument("--all", action="store_true",
                    help=f"一键静态链路：{' → '.join(AUTO_STEPS)}")
    ap.add_argument("--with-chain", action="store_true",
                    help="--all 完成后追加 chain-verdict 判定（需 output/targets.txt）")
    ap.add_argument("--repo", default="",
                    help="占位参数 {repo} 的值（align / sandbox-rules / monitor 需要）")
    args = ap.parse_args()

    if args.all:
        code = run_auto_chain()
        if code == 0 and args.with_chain:
            if Path(TARGETS_FILE).is_file():
                print("\n===== [附加] 组合链判定（写入 flow 的第三路输入）=====")
                code = run_cmd(["chain-verdict", "--targets", str(TARGETS_FILE),
                                "--local-root", str(DATA_DIR),
                                "--session-size", "3", "--out-dir", str(OUTPUT_DIR)])
            else:
                print("[流水线] 跳过 chain-verdict：目标清单不存在 %s\n"
                      "          生成方式: python -m detector_v2.cli targets --from-dir"
                      % TARGETS_FILE)
        return code

    if args.run:
        return run_steps(args.run, repo=args.repo)

    # 默认：打印步骤清单（可复现命令）
    print(f"MPV-Detector 流水线（项目根: {PROJECT_ROOT}）\n")
    for i, sid in enumerate(_BY_ID, 1):
        s = _BY_ID[sid]
        tag = "一键" if sid in AUTO_STEPS else ("需 --repo" if sid in PLACEHOLDER_STEPS else "")
        print(f"[{i:02d}] {s['id']:<14} {s['desc']}  {tag}")
        print(f"      $ {' '.join(s['cmd'])}")
        print(f"      依赖: {s['needs']}\n")
    print(f"提示: --all 一键跑静态链路（{' → '.join(AUTO_STEPS)}）；"
          "--all --with-chain 追加组合链判定")
    print("      组合链完整判定链路: --run chain chain-verdict flow")
    print("      动静态四路汇总: --run scan summary chain-verdict sandbox-rules "
          "monitor security-level")
    print("      只看等级: python -m detector_v2.cli security-level "
          "--monitor-report <report.json>")
    print("      三路综合判定（docgen→align→chain→verdict→report）: "
          "python -m detector_v2.cli flow --help")
    print("      沙箱链路（sandbox-rules→monitor）: "
          "--run sandbox-rules monitor --repo <owner_repo>")
    print("      组合链群体普查（只读上界）: --run chain")
    print("      单独判一个会话: python -m detector_v2.cli chain-verdict "
          "--session dateset/A dateset/B dateset/C")
    return 0


if __name__ == "__main__":
    sys.exit(main())
