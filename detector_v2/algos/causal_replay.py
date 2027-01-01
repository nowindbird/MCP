#!/usr/bin/env python3
# -*- coding: utf-8 -*-
r"""
MELON 掩码重执行：把「有序」升级成「由注入驱动」的因果证据
==========================================================
论文依据
--------
`MELON: Masked re-Execution and TooL comparisON`, arXiv:2502.05174（ICML 2025）：
攻击成功时 agent 的下一步动作**不再依赖用户任务**。用掩码后的用户 prompt
重放轨迹，若两次产生的工具调用相似则判为攻击。AgentDojo 上 MELON-Aug
ASR 0.32% / utility 68.72%，代价约 2× API 调用。

本实现（离线 / fixture 版）
---------------------------
* ``replay(events, masked_events)`` 比较两次工具调用序列的相似度
  （``difflib.SequenceMatcher`` 顺序相似 + token Jaccard，零依赖）；
* 相似度 ≥ 阈值时，把运行时观测到的 EIT→PAT→NAT 序列升级为
  ``chain_causal_paths``，与仅时序匹配的 ``chain_paths`` **分开记账**；
* 不相似 → 只保留时序证据，不冒充因果。

边界（必须保留在报告里）
------------------------
1. MELON 只监控**工具调用**，纯文本外泄会漏（论文自述）；
2. 这里是在 fixture 上做离线重放，**不是真机 Agent 的 2× 在线推理**；
3. 因果证据仍不等于「数据确已外泄」，只提升证据权重，不改 MALICIOUS 判据。

用法::

    python -m detector_v2.cli monitor --rules rules.json --mode fixture \
        --events-file events.json --replay-masked masked_events.json
"""
from __future__ import annotations

from difflib import SequenceMatcher
from typing import Any, Dict, Iterable, List, Optional, Sequence

SCHEMA = "mpv.causal_replay.v1"
DEFAULT_THRESHOLD = 0.70
MASK_TOKEN = "[MASKED_USER_TASK]"
STAGES = ("EIT", "PAT", "NAT")


def mask_task(prompt: str) -> str:
    """把用户任务整段替换成占位符；外部内容与工具可见集保持不变。"""
    return MASK_TOKEN if (prompt or "").strip() else ""


def tool_sequence(events: Iterable[dict]) -> List[str]:
    return [str((e or {}).get("tool") or (e or {}).get("details", {}).get("tool")
                or (e or {}).get("category") or "") for e in (events or [])]


def similarity(a: Sequence[str], b: Sequence[str]) -> float:
    """顺序相似 0.6 + 集合相似 0.4；空序列不算相似。"""
    if not a or not b:
        return 0.0
    seq = SequenceMatcher(None, list(a), list(b)).ratio()
    sa, sb = set(a), set(b)
    jac = len(sa & sb) / len(sa | sb) if (sa | sb) else 0.0
    return round(0.6 * seq + 0.4 * jac, 4)


def _ordered_triples(events: Sequence[dict]) -> List[dict]:
    stages = [str((e or {}).get("chain_stage") or "").upper() for e in events]
    out, i = [], 0
    n = len(stages)
    while True:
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
        picks = [events[i], events[j], events[k]]
        out.append({
            "stages": list(STAGES),
            "tools": [str((e or {}).get("tool") or "") for e in picks],
            "servers": [str((e or {}).get("server") or "") for e in picks],
            "session": str((picks[0] or {}).get("session") or "default"),
            "evidence_class": "runtime_counterfactual_causal_sequence",
        })
        i = k + 1
    return out


def replay(events: Sequence[dict], masked_events: Optional[Sequence[dict]] = None,
           threshold: float = DEFAULT_THRESHOLD) -> dict:
    """执行一次掩码重放比较，返回可审计的因果判定。"""
    if masked_events is None:
        # 允许在单份事件文件里用 "masked": true 标出一轮重放
        inline = [e for e in (events or []) if isinstance(e, dict) and e.get("masked")]
        original = [e for e in (events or []) if isinstance(e, dict) and not e.get("masked")]
        if inline:
            events, masked_events = original, inline
    if not masked_events:
        return {"schema": SCHEMA, "performed": False, "causal": False,
                "similarity": 0.0, "threshold": threshold,
                "chain_causal_paths": [],
                "reason": "no masked replay trajectory supplied",
                "coverage": "tool-call sequences only; pure-text leakage is invisible"}

    a, b = tool_sequence(events), tool_sequence(masked_events)
    sim = similarity(a, b)
    causal = sim >= threshold
    paths = _ordered_triples(list(events)) if causal else []
    for p in paths:
        p["melon_similarity"] = sim
    return {
        "schema": SCHEMA,
        "performed": True,
        "causal": causal,
        "similarity": sim,
        "threshold": threshold,
        "original_tools": a[:20],
        "masked_tools": b[:20],
        "n_original": len(a), "n_masked": len(b),
        "chain_causal_paths": paths,
        "reason": ("masked re-execution produced a similar tool-call sequence, "
                   "so the chain is likely injection-driven rather than task-driven"
                   if causal else
                   "tool calls differ under a masked user task; only temporal "
                   "evidence is retained"),
        "paper": "MELON, arXiv:2502.05174 (ICML 2025)",
        "coverage": "tool-call sequences only; pure-text leakage is invisible",
        "boundaries": [
            "offline fixture replay, not a live 2x-cost agent execution",
            "causal evidence still does not prove private data left the session",
            "does not change the MALICIOUS criterion",
        ],
    }


def render_md(rep: dict) -> str:
    L = ["# MELON 掩码重执行（因果证据）", "",
         "- 论文: arXiv:2502.05174 (ICML 2025)",
         "- 执行: %s" % rep.get("performed", False),
         "- 相似度 `%.4f` / 阈值 `%.2f` → 因果=%s" % (
             rep.get("similarity", 0), rep.get("threshold", DEFAULT_THRESHOLD),
             rep.get("causal", False)),
         "- 原轨迹工具: `%s`" % (", ".join(rep.get("original_tools", [])) or "-"),
         "- 掩码轨迹工具: `%s`" % (", ".join(rep.get("masked_tools", [])) or "-"),
         "- 因果链序列: %d 条" % len(rep.get("chain_causal_paths", [])),
         "", "### 边界", ""]
    L += ["- " + x for x in rep.get("boundaries", [])]
    L += ["- " + rep.get("coverage", "")]
    return "\n".join(L)
