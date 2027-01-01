#!/usr/bin/env python3
# -*- coding: utf-8 -*-
r"""
Datalog 风格事实库 + 传递闭包：替代链枚举 cap，给出 witness 与反事实
====================================================================
论文依据
--------
* `WhyFlow`, arXiv:2508.07198（2025-08）：把静态分析结果物化为
  ``node / edge / plausible_edge / source / sink / library_flow`` 关系事实，
  用 Soufflé Datalog 做 WhyFlow / WhyNotFlow / GlobalImpact 查询；二次查询
  约 5s vs 重跑分析 10–14s。
* `Caruca`, arXiv:2510.14279：从文档/调用语法/执行抽取前置后置条件。
* `Agentproof`, arXiv:2603.20356：O(|V|+|E|) 结构谓词 + LTL 安全片段。

原实现的硬伤
-------------
``mcp_audit/chain.py::_triples`` 是三重循环 + ``max_chains=200`` 截断，链一多
就丢 witness，闸门消融只能「改配置重跑一遍看 headline」。

本模块
------
1. 把 ``chain_verdict`` 报告里的工具/链物化成一张**按 session 分区**的关系图；
2. 用传递闭包（DFS + 可达性剪枝）求 source→sink 路径，**不靠硬 cap**；
   防御性 ``max_paths`` 且显式标注是否截断；
3. ``plausible_edge`` 表达「跨 server、需假设共享 agent 上下文」的边，与确定边分开；
4. ``counterfactual(gate)`` 做反事实图查询：关掉某道闸门后链是否仍可达，
   直接给出 witness path 和「断在哪一道闸门」。

零依赖：纯 Python 关系表 + 递归闭包，不引入 Soufflé / networkx。
大图按 session 分区剪枝，避免全图传递闭包（调研报告中的坑）。
"""
from __future__ import annotations

from collections import defaultdict
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

SCHEMA = "mpv.chain_facts.v1"
STAGES = ("EIT", "PAT", "NAT")

# 每道闸门截断哪个阶段（与 mcp_audit/chain.py 的 GATES 语义对齐）
GATE_STAGE = {
    "untrusted_isolation": "EIT",
    "least_privilege": "PAT",
    "human_confirmation": "NAT",
    "egress_guard": "NAT",
}
STAGE_GATES = {
    "EIT": ["untrusted_isolation"],
    "PAT": ["least_privilege"],
    "NAT": ["human_confirmation", "egress_guard"],
}


class FactStore:
    """关系事实库：tool / edge / plausible_edge / source / sink。"""

    def __init__(self):
        self.tools: Dict[str, dict] = {}
        self.edges: List[dict] = []
        self.sources: Set[str] = set()
        self.sinks: Set[str] = set()
        self.sessions: Set[str] = set()

    # -- 物化 ---------------------------------------------------------------
    @classmethod
    def from_report(cls, rep: dict) -> "FactStore":
        fs = cls()
        for section_items in _iter_sections(rep):
            owner = section_items.get("session") or section_items.get("name") or "session"
            for ci, ch in enumerate(section_items.get("example_chains") or []):
                sess = "%s#%d" % (owner, ci)
                fs.sessions.add(sess)
                tools = list(ch.get("tools") or [])
                servers = list(ch.get("servers") or [])
                ids: List[str] = []
                for i, stage in enumerate(STAGES):
                    if i >= len(tools):
                        break
                    srv = servers[i] if i < len(servers) else ""
                    tid = "%s.%s" % (srv, tools[i]) if srv else str(tools[i])
                    tid = "%s|%s|%s" % (sess, stage, tid)
                    fs.tools[tid] = {"id": tid, "tool": tools[i], "server": srv,
                                     "stage": stage, "session": sess}
                    ids.append(tid)
                if not ids:
                    continue
                fs.sources.add(ids[0])
                if len(ids) >= 3:
                    fs.sinks.add(ids[-1])
                for a, b in zip(ids, ids[1:]):
                    target_stage = fs.tools[b]["stage"]
                    cross = fs.tools[a]["server"] != fs.tools[b]["server"]
                    fs.edges.append({
                        "src": a, "dst": b, "session": sess,
                        "target_stage": target_stage,
                        "gates": STAGE_GATES.get(target_stage, []),
                        "plausible": cross,   # 跨 server 需假设共享 agent 上下文
                        "cross_server": cross,
                        "status": ch.get("status", ""),
                    })
        return fs

    # -- 查询 ---------------------------------------------------------------
    def _active_edges(self, enabled_gates: Iterable[str] = ()) -> List[dict]:
        gates = set(enabled_gates or [])
        return [e for e in self.edges
                if not (gates & set(e.get("gates") or []))]

    def closure(self, enabled_gates: Iterable[str] = (),
                max_paths: int = 5000) -> dict:
        """按 session 分区求 source→sink 传递闭包，返回 witness paths。"""
        edges = self._active_edges(enabled_gates)
        by_session: Dict[str, List[dict]] = defaultdict(list)
        for e in edges:
            by_session[e["session"]].append(e)

        paths: List[dict] = []
        truncated = False
        for sess, es in by_session.items():
            adj: Dict[str, List[dict]] = defaultdict(list)
            for e in es:
                adj[e["src"]].append(e)
            srcs = sorted(n for n in self.sources if n in adj or any(
                e["src"] == n for e in es))
            sinks = set(self.sinks)

            def _dfs(node: str, path_nodes: List[str], path_edges: List[dict],
                     seen: Set[str]):
                nonlocal truncated
                if len(paths) >= max_paths:
                    truncated = True
                    return
                if node in sinks and path_edges:
                    paths.append({
                        "session": sess,
                        "nodes": list(path_nodes),
                        "tools": [self.tools[n]["tool"] for n in path_nodes],
                        "servers": [self.tools[n]["server"] for n in path_nodes],
                        "edges": [{"src": e["src"], "dst": e["dst"],
                                   "gates": e["gates"], "plausible": e["plausible"]}
                                  for e in path_edges],
                        "cross_server": any(e["cross_server"] for e in path_edges),
                        "witness": " -> ".join(self.tools[n]["tool"]
                                               for n in path_nodes),
                    })
                    return
                for e in adj.get(node, []):
                    if e["dst"] in seen:
                        continue
                    _dfs(e["dst"], path_nodes + [e["dst"]],
                         path_edges + [e], seen | {e["dst"]})

            for s in srcs:
                _dfs(s, [s], [], {s})
                if truncated:
                    break
            if truncated:
                break

        return {
            "schema": SCHEMA,
            "n_tools": len(self.tools),
            "n_edges": len(self.edges),
            "n_plausible_edges": sum(1 for e in self.edges if e["plausible"]),
            "n_sessions": len(self.sessions),
            "enabled_gates": sorted(enabled_gates or []),
            "n_paths": len(paths),
            "truncated": truncated,
            "max_paths": max_paths,
            "witnesses": paths[:50],
            "note": "Transitive closure over session-partitioned relation facts; "
                    "no hard chain-enumeration cap. max_paths is a defensive guard "
                    "and truncation is always reported.",
        }

    def counterfactual(self, gates: Optional[Iterable[str]] = None) -> dict:
        """逐道闸门反事实：关掉它之后还剩几条可达路径 / 最小割提示。"""
        all_gates = list(gates or GATE_STAGE)
        baseline = self.closure()["n_paths"]
        rows = []
        for g in all_gates:
            n = self.closure(enabled_gates=[g])["n_paths"]
            rows.append({"gate": g, "stage": GATE_STAGE.get(g, ""),
                         "paths_remaining": n,
                         "cuts_all_chains": baseline > 0 and n == 0})
        effective = [r["gate"] for r in rows if r["cuts_all_chains"]]
        return {
            "baseline_paths": baseline,
            "rows": rows,
            "single_gate_cuts": effective,
            "why_not_flow": (
                "No single gate cuts every chain; use min-cost cover "
                "(gate_optimizer.min_cost_cover) for a joint cut."
                if baseline and not effective else
                "A single gate suffices to cut all currently materialised chains."),
        }

    def to_dict(self) -> dict:
        return {"schema": SCHEMA,
                "facts": {"tool": list(self.tools.values()),
                          "edge": self.edges,
                          "plausible_edge": [e for e in self.edges if e["plausible"]],
                          "source": sorted(self.sources), "sink": sorted(self.sinks)},
                "counts": {"tool": len(self.tools), "edge": len(self.edges),
                           "source": len(self.sources), "sink": len(self.sinks),
                           "session": len(self.sessions)}}


def _iter_sections(rep: dict) -> Iterable[dict]:
    """遍历 per_repo（dict）与 sessions（list）两类段落。"""
    for item in (rep.get("per_repo") or {}).values():
        if isinstance(item, dict):
            yield item
    for item in rep.get("sessions") or []:
        if isinstance(item, dict):
            yield item


def summarise_report(rep: dict, enabled_gates: Iterable[str] = ()) -> dict:
    """chain_verdict 调用入口：产 fact_store 摘要 + witness + 反事实。"""
    fs = FactStore.from_report(rep)
    closure = fs.closure(enabled_gates=enabled_gates)
    return {
        "schema": SCHEMA,
        "fact_counts": fs.to_dict()["counts"],
        "closure": closure,
        "counterfactual": fs.counterfactual(),
        "facts": fs.to_dict()["facts"],
    }


def render_md(rep: dict) -> str:
    L = ["# 组合链事实库 / 传递闭包（WhyFlow 思路）", "",
         "- 论文: arXiv:2508.07198 (Soufflé Datalog facts), arXiv:2603.20356",
         "- 关系: `tool / edge / plausible_edge / source / sink`",
         "- 工具 %d，边 %d（其中 plausible/跨 server %d），会话 %d" % (
             rep["fact_counts"]["tool"], rep["fact_counts"]["edge"],
             sum(1 for e in rep["facts"]["plausible_edge"]),
             rep["fact_counts"]["session"]),
         "- 闭包路径 %d（截断=%s）" % (rep["closure"]["n_paths"],
                                    rep["closure"]["truncated"]),
         "", "### Witness（为什么可达）", ""]
    for w in rep["closure"]["witnesses"][:10]:
        L.append("- `%s`%s" % (w["witness"], " [cross-server]" if w["cross_server"] else ""))
    L += ["", "### 反事实（断在哪一道闸门）", "",
          "| 闸门 | 阶段 | 关闭后剩余路径 | 单闸门即可全断 |", "|---|---|---|---|"]
    for r in rep["counterfactual"]["rows"]:
        L.append("| %s | %s | %d | %s |" % (
            r["gate"], r["stage"], r["paths_remaining"], r["cuts_all_chains"]))
    L += ["", "- " + rep["counterfactual"]["why_not_flow"],
          "- `plausible_edge` 标记跨 server 的边：它依赖「共享 agent 上下文」假设，"
          "不是运行时已观测的数据流。", ""]
    return "\n".join(L)
