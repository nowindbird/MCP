#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""算法层（algos）：论文算法的唯一落点，与流水线骨架分离。

设计边界
--------
* 本子包只放**可独立调用、纯函数优先**的算法模块；采集/获取/扫描/编排等
  流水线骨架仍在包根与 ``crawler`` / ``fetcher`` / ``scanner`` / ``pipeline``。
* 子包内模块彼此只允许 ``from detector_v3.algos.xxx import ...``，
  跨层依赖一律走 ``detector_v3.deps``（见 ``tests/test_structure.py`` 的守卫）。
* ``ALGORITHMS`` 是「编号 → 模块 → 论文 → 作用 → 消融开关」的唯一事实来源：
  ``optimize.py`` 的报告表格、``cli --list`` 的分组、README 的模块表都从这里取，
  避免三处各写一份导致编号/路径漂移。

``import detector_v3.algos`` 本身不导入任何重模块（无 CUDA / torch / 网络副作用），
各算法模块按需导入；因此 ``cli check`` 与 ``--help`` 仍然轻量。
"""
from __future__ import annotations

from collections import OrderedDict

# 编号沿用调研报告：A=静态/阈值类，C=组合链类，D=动态因果，E=统计估计。
ALGORITHMS = OrderedDict([
    ("A1", {
        "module": "detector_v3.algos.calibration",
        "title": "共形风险控制 / BB-CRC",
        "paper": "arXiv:2509.23007",
        "role": "阈值从拍脑袋变成有限样本保证的三态决策",
        "ablation": "不传 --labels（只出待标注模板）",
    }),
    ("A2", {
        "module": "detector_v3.algos.cascade",
        "title": "三阶段级联静态检测",
        "paper": "arXiv:2508.10991",
        "role": "规则保精度、语义补召回、单调性禁止洗白",
        "ablation": "--skip-cascade（optimize）",
    }),
    ("A3", {
        "module": "detector_v3.algos.align_local",
        "title": "LCEF 局部化 + 可执行双条件",
        "paper": "arXiv:2511.00215 / 2604.19400",
        "role": "只报 incorrectness，排除 incompleteness 假阳性",
        "ablation": "--legacy-align（flow）",
    }),
    ("A4", {
        "module": "detector_v3.algos.semantic_backend",
        "title": "本地 Qwen Stage3 仲裁",
        "paper": "arXiv:2508.10991 / 2510.09023",
        "role": "只在歧义样本上仲裁，且只能升档",
        "ablation": "--arbiter none（cascade）",
    }),
    ("A5", {
        "module": "detector_v3.algos.alert_triage",
        "title": "代价敏感三路分诊",
        "paper": "arXiv:2601.04486 / 2609.12365",
        "role": "t*=C_FP/(C_FP+C_FN) + 误抑制预算的有限样本认证",
        "ablation": "不传校准集（自动禁止 suppress）",
    }),
    ("C1", {
        "module": "detector_v3.algos.ifc_labels",
        "title": "IFC 双标签 + 上下文完整性",
        "paper": "arXiv:2505.23643 / 2503.18813 / 2505.14590",
        "role": "REACHABLE 细分为违规/合规，收窄静态上界",
        "ablation": "--no-enrich（chain-verdict）",
    }),
    ("C2", {
        "module": "detector_v3.algos.chain_facts",
        "title": "Datalog 事实库 + 传递闭包",
        "paper": "arXiv:2508.07198",
        "role": "替代链枚举 cap，给 witness 与闸门反事实",
        "ablation": "--no-enrich（chain-verdict）",
    }),
    ("C3", {
        "module": "detector_v3.algos.gate_optimizer",
        "title": "最小成本闸门 + LTL→DFA",
        "paper": "arXiv:2603.20356",
        "role": "四道全开 → 有近似比的最小覆盖；序列审计状态机化",
        "ablation": "--no-enrich / 不传 --replay-masked",
    }),
    ("C4", {
        "module": "detector_v3.algos.policy_diff",
        "title": "策略单调收缩",
        "paper": "arXiv:2504.11703",
        "role": "allowlist 只能收紧，扩张需显式批准",
        "ablation": "不传 --previous-rules",
    }),
    ("D1", {
        "module": "detector_v3.algos.causal_replay",
        "title": "MELON 掩码重执行",
        "paper": "arXiv:2502.05174",
        "role": "有序序列 → 由注入驱动的因果证据",
        "ablation": "不传 --replay-masked（monitor）",
    }),
    ("D2", {
        "module": "detector_v3.algos.melon_online",
        "title": "真端点 2× 掩码重放",
        "paper": "arXiv:2502.05174",
        "role": "反事实归因（工具执行仍为本地模拟）",
        "ablation": "不运行 melon-online",
    }),
    ("E1", {
        "module": "detector_v3.algos.prevalence_estimate",
        "title": "捕获-再捕获 / biased-PU",
        "paper": "AISTATS 2025 / 2512.08969",
        "role": "无标签时给下界+区间+主动标注排序",
        "ablation": "不运行 prevalence",
    }),
    ("E3", {
        "module": "detector_v3.security_level",
        "title": "noisy-OR 证据质量融合",
        "paper": "arXiv:2508.06225",
        "role": "四路同源证据不再被当四次独立投票",
        "ablation": "--legacy（security-level）",
    }),
    ("E4", {
        "module": "detector_v3.algos.evidence_audit",
        "title": "证据引用核验 + dependent 归并",
        "paper": "VulnSAGE 2026 / arXiv:2607.09979",
        "role": "高危裁决须有可核验引用；同源下游归并不重复染红",
        "ablation": "不运行 evidence-audit（产物与 v2 一致）",
    }),
])


def module_names() -> list:
    """返回算法子包内应可导入的模块短名（用于自检与结构守卫）。"""
    return sorted({path.rsplit(".", 1)[-1] for path in
                   (spec["module"] for spec in ALGORITHMS.values())
                   if path.startswith("detector_v3.algos.")})
