#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
MPV-Detector 统一命令行入口
===========================
把分散在各层的检测模块收敛到一条命令下：

    python -m detector_v3.cli <子命令> [该模块自己的参数...]

设计约定
--------
* 本入口只做「子命令 → 模块」的分发，参数原样透传给目标模块的 ``main()``，
  因此各模块仍可独立运行：``python -m detector_v3.scanner.scanner --help``。
* 不做任何 ``sys.path`` 注入：项目以 ``detector_v3`` 包形式导入，请在**项目根**执行
  （``pip install -e .`` 后则在任意目录均可）。
* 依赖统一走 ``detector_v3.deps``，子命令清单只在这里维护。
* ``dispatch()`` 是可编程入口：tui / run_all / 测试都复用同一个分发逻辑，
  不再各自 hack ``sys.argv``。

示例::

    python -m detector_v3.cli --list          # 列出所有子命令
    python -m detector_v3.cli run             # 一键: scan → summary → report-html
    python -m detector_v3.cli flow            # 一键: docgen → align → chain → verdict → report
    python -m detector_v3.cli chain           # 组合链: 能力普查 + EIT→PAT→NAT 会话（群体统计）
    python -m detector_v3.cli chain-verdict   # 组合链判定: 单仓库/会话级信号，供 flow 直接用
    python -m detector_v3.cli security-level  # 四路汇总: 静态+语义+组合链+动态 → 插件安全等级
    python -m detector_v3.cli check           # 环境自检（路径 / 导入 / 可选依赖）
    python -m detector_v3.cli test            # 运行单元测试
"""

import importlib
import sys

# 子命令 → 模块路径（点分，便于 importlib）
COMMANDS = {
    # ---- 数据采集层 ----
    "crawl": "detector_v3.crawler.github_crawler",
    # ---- 代码获取层 ----
    "fetch": "detector_v3.fetcher.fetch_repo",
    # ---- 静态扫描层 ----
    "scan": "detector_v3.scanner.scanner",
    "summary": "detector_v3.scanner.summary",
    "targets": "detector_v3.targets",
    "report-html": "detector_v3.report_html",
    # ---- 语义分析层 ----
    "docgen": "detector_v3.analyzer.docgen",
    "align": "detector_v3.analyzer.align_rate",
    "finetune-build": "detector_v3.analyzer.finetune.build_dataset",
    "finetune-build2": "detector_v3.analyzer.finetune.build_dataset_v2",
    "finetune-train": "detector_v3.analyzer.finetune.train_lora",
    "finetune-infer": "detector_v3.analyzer.finetune.infer_mcp_doc",
    # ---- 沙箱执行层 ----
    "sandbox-rules": "detector_v3.executor.sandbox_rules",
    "monitor": "detector_v3.executor.behavior_monitor",
    # ---- 组合链分析层（MCP-UPD / EIT→PAT→NAT）----
    # chain = 群体级只读普查；chain-verdict = 逐仓库/会话级判定信号，
    # 产物 chain_verdict.json 会直接进入 flow.final_verdict（仅复审档位）。
    "chain": "detector_v3.chain_compose",
    "chain-verdict": "detector_v3.chain_verdict",
    # ---- 优化副本（detector_v3）新增算法环节 ----
    "cascade": "detector_v3.algos.cascade",
    "semantic-backend": "detector_v3.algos.semantic_backend",
    "melon-online": "detector_v3.algos.melon_online",
    "align-local": "detector_v3.algos.align_local",
    "calibrate": "detector_v3.algos.calibration",
    "triage": "detector_v3.algos.alert_triage",
    "evidence-audit": "detector_v3.algos.evidence_audit",
    "ifc": "detector_v3.algos.ifc_labels",
    "prevalence": "detector_v3.algos.prevalence_estimate",
    "optimize": "detector_v3.optimize",
    # ---- 安全等级汇总（静态+语义+组合链+动态四路终点）----
    "security-level": "detector_v3.security_level",
    # ---- 编排层 ----
    "flow": "detector_v3.pipeline.run_flow",
    "pipeline": "detector_v3.pipeline.pipeline",
    "run": "detector_v3.run_all",
    # ---- 可视化 ----
    "tui": "detector_v3.tui",
}

# 命令简写
ALIASES = {
    "s": "scan",
    "r": "report-html",
    "f": "flow",
    "sum": "summary",
    "rep": "report-html",
    "all": "run",
    "t": "test",
    "c": "chain",
    "cv": "chain-verdict",
    "level": "security-level",
    "opt": "optimize",
    "cal": "calibrate",
    "prev": "prevalence",
    "tri": "triage",
    "ea": "evidence-audit",
    "sb": "semantic-backend",
    "melon": "melon-online",
}

# usage 分组（决定展示顺序；check/test 是内建命令，不映射到模块）
_USAGE_GROUPS = [
    ("一键流程", ["run", "flow", "pipeline", "tui"]),
    ("数据采集", ["crawl", "fetch"]),
    ("静态扫描", ["scan", "summary", "targets", "report-html"]),
    ("语义分析", ["docgen", "align",
                  "finetune-build", "finetune-build2", "finetune-train", "finetune-infer"]),
    ("沙箱执行", ["sandbox-rules", "monitor"]),
    ("组合链分析", ["chain", "chain-verdict", "ifc"]),
    ("优化算法环节", ["cascade", "semantic-backend", "melon-online",
                      "align-local", "calibrate", "triage", "evidence-audit",
                      "prevalence", "optimize"]),
    ("安全等级汇总", ["security-level"]),
    ("开发辅助", ["check", "test"]),
]


def _usage() -> str:
    lines = [__doc__.strip(), "", "可用子命令:"]
    width = max(len(c) for c in COMMANDS) + 1
    for group, names in _USAGE_GROUPS:
        lines.append(f"\n  [{group}]")
        for name in names:
            if name in COMMANDS:
                lines.append(f"    {name:<{width}} → {COMMANDS[name]}")
            else:
                lines.append(f"    {name:<{width}} → 内建命令")
    lines += [
        "",
        "查看某子命令参数: python -m detector_v3.cli <子命令> --help",
        "",
        "常用示例:",
        "  python -m detector_v3.cli run                 # 一键全流程（scan→summary→report）",
        "  python -m detector_v3.cli scan --repo-dir dateset/xxx  # 扫单个仓库",
        "  python -m detector_v3.cli chain-verdict --session dateset/A dateset/B dateset/C",
        "  python -m detector_v3.cli flow                 # 三路综合判定（align+scan+chain）",
        "  python -m detector_v3.cli optimize --session A B C  # 优化产线一键端到端（output_v2/）",
        "  python -m detector_v3.cli tui                 # 交互式菜单",
        "  python -m detector_v3.cli check               # 环境自检",
        "  python -m detector_v3.cli test                # 跑单元测试",
    ]
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# 内建命令（不映射到模块 main）
# ---------------------------------------------------------------------------
def _cmd_check(args) -> int:
    """环境自检：路径解析 / 子包导入 / 可选依赖。"""
    from detector_v3.deps import _selfcheck

    return _selfcheck()


def _cmd_test(args) -> int:
    """运行单元测试（unittest discover tests/）。"""
    from detector_v3.selftest import run_tests

    return run_tests(verbosity=0 if "-q" in args else 2)


_SPECIAL = {"check": _cmd_check, "test": _cmd_test}


def dispatch(cmd: str, args=()) -> int:
    """可编程分发入口：以给定参数执行子命令，返回退出码。

    供 ``main()`` 与 tui / run_all 等复用；对 ``sys.argv`` 的修改只在
    目标模块 ``main()`` 执行期间生效，随后立即还原。
    """
    args = list(args or [])
    if cmd in ALIASES:
        cmd = ALIASES[cmd]
    if cmd in _SPECIAL:
        return int(_SPECIAL[cmd](args) or 0)
    if cmd not in COMMANDS:
        print(f"[错误] 未知子命令: {cmd}\n可用命令: {', '.join(COMMANDS)}", file=sys.stderr)
        return 2

    mod = importlib.import_module(COMMANDS[cmd])
    old = sys.argv
    # 目标模块的 argparse 解析 sys.argv[1:]，因此只透传参数本身（去掉子命令名）
    sys.argv = [old[0], *args]
    try:
        return int(mod.main() or 0)
    finally:
        sys.argv = old


def main() -> int:
    if len(sys.argv) < 2 or sys.argv[1] in ("-h", "--help", "help"):
        print(_usage())
        return 0

    cmd = sys.argv[1]
    if cmd in ("-l", "--list"):
        for name in COMMANDS:
            print(name)
        return 0
    return dispatch(cmd, sys.argv[2:])


if __name__ == "__main__":
    sys.exit(main())
