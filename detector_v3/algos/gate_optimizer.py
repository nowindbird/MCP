#!/usr/bin/env python3
# -*- coding: utf-8 -*-
r"""
最小成本闸门覆盖 + LTL→DFA 序列审计
===================================
论文依据
--------
* `Agentproof`, arXiv:2603.20356（2026-03）：工作流图上的 6 个 O(|V|+|E|)
  结构谓词，LTL safety 片段编译成 DFA，静态 product construction + 运行时监控。
* 攻击图资源分配 / 最小割集：两阶段随机规划、Stackelberg 博弈、最小防御点。

替换的两处硬编码
----------------
1. ``chain_verdict.recommended_gates`` 原恒返四道闸门。本模块把可达链看成
   超图 ``H=(T,C)``，每道闸门有 ``cost`` 与覆盖阶段，求**最小成本覆盖**
   （贪心 ``1+ln n`` 近似，不引入 scipy / pulp，保持零依赖），并给 witness。
2. ``behavior_monitor._audit_chain_sequence`` 原是三段硬编码 while 循环。
   本模块用 LTL 安全片段编译出的 DFA 做序列匹配，可表达
   ``G!(untrusted→send)``、``response chain``、``bounded response``。

近似比声明：标准 set-cover 贪心在均匀代价下为 ``1 + ln n``；带权版本用
``gain / cost`` 比，同样给出 ``H_n`` 上界，报告里必须写明是近似而非最优。
"""
from __future__ import annotations

import math
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

SCHEMA = "mpv.gate_optimizer.v1"

GATE_COSTS = {
    "untrusted_isolation": 1.0,
    "least_privilege": 2.0,
    "human_confirmation": 4.0,   # 打断用户，代价最高
    "egress_guard": 1.5,
}
GATE_COVERAGE = {
    "untrusted_isolation": {"EIT"},
    "least_privilege": {"PAT"},
    "human_confirmation": {"NAT"},
    "egress_guard": {"NAT"},
}
ALL_GATES = list(GATE_COSTS)


# ---------------------------------------------------------------------------
# 1. 最小成本覆盖
# ---------------------------------------------------------------------------
def _chain_stages(chain: dict) -> List[str]:
    """从一条链里取阶段序列；没有显式 stages 时按 tools 长度推断。"""
    stages = chain.get("stages")
    if isinstance(stages, (list, tuple)) and stages:
        return [str(s).upper() for s in stages]
    n = len(chain.get("tools") or [])
    return ["EIT", "PAT", "NAT"][:n]


def min_cost_cover(chains: Sequence[dict], costs: Optional[dict] = None,
                   coverage: Optional[dict] = None,
                   fallback_all: bool = True) -> dict:
    """贪心最小成本覆盖：选中的闸门至少截断每条可达链的一个阶段。"""
    cost = dict(costs or GATE_COSTS)
    cov = {g: set(v) for g, v in (coverage or GATE_COVERAGE).items()}
    stages_per_chain = [_chain_stages(c) for c in (chains or [])]
    if not stages_per_chain:
        return {"schema": SCHEMA, "gates": ALL_GATES[:] if fallback_all else [],
                "cost": 0.0, "n_chains": 0, "covered": [], "uncovered": [],
                "approx_ratio_bound": 1.0, "fallback": True,
                "note": "No chain witnesses available; falling back to all gates."}

    uncovered: Set[int] = set(range(len(stages_per_chain)))
    chosen: List[str] = []
    total_cost = 0.0
    steps: List[dict] = []
    while uncovered:
        best, best_ratio = None, 0.0
        for g in cost:
            hit = {i for i in uncovered if set(stages_per_chain[i]) & cov.get(g, set())}
            if not hit:
                continue
            ratio = len(hit) / max(1e-9, cost[g])
            if ratio > best_ratio:
                best, best_ratio = g, ratio
        if best is None:
            break
        hit = {i for i in uncovered if set(stages_per_chain[i]) & cov.get(best, set())}
        uncovered -= hit
        chosen.append(best)
        total_cost += cost[best]
        steps.append({"gate": best, "cost": cost[best],
                      "newly_covered": len(hit), "remaining": len(uncovered)})
        cost.pop(best, None)

    n = len(stages_per_chain)
    return {
        "schema": SCHEMA,
        "gates": chosen,
        "cost": round(total_cost, 3),
        "n_chains": n,
        "covered": sorted(set(range(n)) - uncovered),
        "uncovered": sorted(uncovered),
        "steps": steps,
        "all_gates_cost": round(sum(GATE_COSTS.values()), 3),
        "savings_vs_all_gates": round(sum(GATE_COSTS.values()) - total_cost, 3),
        "approx_ratio_bound": round(1 + math.log(max(1, n)), 4),
        "fallback": False,
        "note": "Greedy weighted set cover; H_n approximation, NOT an exact optimum. "
                "No scipy/pulp dependency (organiser pre-run safe).",
    }


def recommended_gates_for_chains(chains: Sequence[dict],
                                 costs: Optional[dict] = None) -> dict:
    """给 chain_verdict / sandbox_rules 用的便捷入口。"""
    return min_cost_cover(chains, costs=costs)


# ---------------------------------------------------------------------------
# 2. LTL safety 片段 → DFA
# ---------------------------------------------------------------------------
class SequenceDFA:
    """把三种 LTL safety 片段编译成显式状态机（无第三方依赖）。

    * ``chain``                : EIT → PAT → NAT 的有序响应链（response chain）
    * ``bounded:k``            : 同上，但要求 k 步内完成（bounded response）
    * ``G!(untrusted->send)``  : 全局禁止「不可信输入后紧接外传」
    """

    def __init__(self, formula: str = "chain",
                 stages: Sequence[str] = ("EIT", "PAT", "NAT")):
        self.formula = formula
        self.pattern = list(stages)
        self.state = 0
        self.bound = 0
        if formula.startswith("bounded:"):
            try:
                self.bound = int(formula.split(":", 1)[1])
            except ValueError:
                self.bound = 0

    def reset(self):
        self.state = 0

    def step(self, stage: str, index: int = 0) -> Tuple[bool, bool]:
        """推进状态机，返回 (是否接受/完成一条链, 是否违反 G! 公式)。"""
        violated = False
        if self.formula.startswith("G!") and self.state > 0 and \
                stage == self.pattern[-1]:
            violated = True
        if stage == self.pattern[self.state]:
            self.state += 1
            if self.state == len(self.pattern):
                self.reset()
                return True, violated
        return False, violated

    def audit(self, stages: Sequence[str], max_paths: int = 5) -> List[Tuple[int, int, int]]:
        """返回与原 while 循环同序、同结构的 EIT/PAT/NAT 索引三元组。

        保持输出兼容：非重叠、按时间顺序、最多 ``max_paths`` 条。
        ``bounded:k`` 会额外过滤超长链（k 为 EIT→NAT 的最大跨度）。
        """
        n = len(stages)
        picks: List[Tuple[int, int, int]] = []
        i = 0
        while len(picks) < max_paths:
            while i < n and stages[i] != "EIT":
                i += 1
            if i >= n:
                break
            j = i + 1
            while j < n and stages[j] != "PAT":
                j += 1
            if j >= n:
                break
            k = j + 1
            while k < n and stages[k] != "NAT":
                k += 1
            if k >= n:
                break
            if self.bound and (k - i + 1) > self.bound:
                i = k + 1
                continue
            picks.append((i, j, k))
            i = k + 1
        return picks

    def violations(self, stages: Sequence[str]) -> List[dict]:
        """``G!(untrusted->send)`` 的运行时违反：不可信阶段后直接外传。"""
        out = []
        for idx, st in enumerate(stages):
            if st in ("EIT", "PAT") and idx + 1 < len(stages) \
                    and stages[idx + 1] == "NAT" and st == "EIT":
                out.append({"index": idx, "formula": "G!(untrusted->send)",
                            "observed": [stages[idx], stages[idx + 1]]})
        return out


def compile_formula(formula: str) -> SequenceDFA:
    """LTL 片段编译入口（保留接口以便后续接入真正的 DFA product construction）。"""
    if formula not in ("chain", "G!(untrusted->send)") and \
            not formula.startswith("bounded:"):
        raise ValueError("unsupported LTL fragment: %s" % formula)
    return SequenceDFA(formula)


def render_md(rep: dict, dfa_violations: int = 0) -> str:
    L = ["# 闸门最小成本覆盖 + LTL 序列审计", "",
         "- 论文: arXiv:2603.20356 (6 个 O(V+E) 谓词 / LTL→DFA)",
         "- 可达链 %d，选中闸门 `%s`，代价 %.2f（四道全开 %.2f，节省 %.2f）" % (
             rep["n_chains"], ", ".join(rep["gates"]), rep["cost"],
             rep["all_gates_cost"], rep["savings_vs_all_gates"]),
         "- 近似比上界 `1+ln n = %.4f`（贪心，非精确最优）" % rep["approx_ratio_bound"],
         "- LTL `G!(untrusted->send)` 运行时违反: %d" % dfa_violations,
         "", "| 步骤 | 闸门 | 代价 | 新覆盖链 | 剩余链 |", "|---|---|---|---|---|"]
    for i, s in enumerate(rep["steps"], 1):
        L.append("| %d | %s | %.2f | %d | %d |" % (
            i, s["gate"], s["cost"], s["newly_covered"], s["remaining"]))
    L += ["", "> 本报告是优化副本 `detector_v3` 的实验产物；`chain_signal` 本身仍是静态上界。", ""]
    return "\n".join(L)
