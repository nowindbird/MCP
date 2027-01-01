#!/usr/bin/env python3
# -*- coding: utf-8 -*-
r"""
策略更新的单调收缩（Progent 不变量）
====================================
论文依据
--------
`Progent: Securing AI Agents with Privilege Control`, arXiv:2504.11703
（2025-04，v3 2026-05）：符号规则表达最小权限，LLM 生成初始策略并在运行中
更新；每次更新由 SMT 判定是 narrowing（自动生效）还是 expansion（必须显式
批准），保证**有效动作空间单调收缩**，杜绝静默提权。
`Agentproof`, arXiv:2603.20356 也把「运行时工作流变更使部署期保证失效」列为威胁。

本实现
------
无 SMT、无第三方依赖：把 allowlist / blocklist 展平成集合，比较新旧包含
关系即可判定 narrowing / expansion。任何扩张（哪怕因为 chain 信号变弱）
默认**拒绝**，并把被拒绝的项写进 ``policy_diff``；只有显式
``--approve-expansion`` 才允许生效，且必须在产物里留审计记录。

接入点：``executor/sandbox_rules.generate_rules(..., previous_rules=..., 
approve_expansion=...)``；输出规则 JSON 增加 ``policy_diff`` / ``monotonic``。
"""
from __future__ import annotations

import copy
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

SCHEMA = "mpv.policy_diff.v1"

ALLOW_KEYS = ("network_endpoints", "file_paths", "commands", "tools")
BLOCK_KEYS = ("patterns", "honeypot_indicators", "commands")


def _as_set(v) -> Set[str]:
    if v is None:
        return set()
    if isinstance(v, dict):
        return {str(k) for k in v}
    if isinstance(v, (list, tuple, set)):
        return {str(x) for x in v}
    return {str(v)}


def flatten(rules: dict) -> Dict[str, Set[str]]:
    """把规则展平成可比较的集合（allowlist 允许集 / blocklist 禁止集 / 动作集）。"""
    allow = rules.get("allowlist") or {}
    block = rules.get("blocklist") or {}
    actions = rules.get("violation_actions") or {}
    out: Dict[str, Set[str]] = {}
    for k in ALLOW_KEYS:
        out["allow:" + k] = _as_set(allow.get(k))
    for k in BLOCK_KEYS:
        out["block:" + k] = _as_set(block.get(k))
    out["action:auto_block"] = _as_set(actions.get("auto_block_categories"))
    out["action:review"] = _as_set(actions.get("review_categories"))
    return out


def diff(old: dict, new: dict) -> dict:
    """比较两份规则；返回 expansions / contractions / monotonic 判定。"""
    a, b = flatten(old or {}), flatten(new or {})
    expansions: List[dict] = []
    contractions: List[dict] = []
    for key in sorted(set(a) | set(b)):
        old_s, new_s = a.get(key, set()), b.get(key, set())
        if key.startswith("allow:") or key.startswith("action:"):
            # 允许集变大 = 扩张；变小 = 收缩
            exp, con = new_s - old_s, old_s - new_s
        else:
            # 禁止集变小 = 扩张（少拦了）；变大 = 收缩
            exp, con = old_s - new_s, new_s - old_s
        for item in sorted(exp):
            expansions.append({"field": key, "item": item, "direction": "expansion"})
        for item in sorted(con):
            contractions.append({"field": key, "item": item, "direction": "contraction"})
    return {
        "schema": SCHEMA,
        "baseline": False,
        "expansions": expansions,
        "contractions": contractions,
        "n_expansions": len(expansions),
        "n_contractions": len(contractions),
        "monotonic": not expansions,
        "requires_approval": bool(expansions),
        "invariant": "effective action space may only shrink (Progent arXiv:2504.11703)",
    }


def enforce(old: Optional[dict], new: dict,
            approve_expansion: bool = False) -> Tuple[dict, dict]:
    """应用单调性不变量，返回 (生效规则, policy_diff)。

    未批准扩张时，把被扩张的允许项**回退**为旧集合（更严格），并在 diff 里
    记录 ``rejected``；禁止集的缩减同样回退。
    """
    if not old or not isinstance(old, dict):
        d = {"schema": SCHEMA, "baseline": True, "expansions": [],
             "contractions": [], "n_expansions": 0, "n_contractions": 0,
             "monotonic": True, "requires_approval": False,
             "invariant": "effective action space may only shrink",
             "note": "No previous rules found; this generation is the baseline."}
        out = copy.deepcopy(new)
        out["policy_diff"] = d
        out["monotonic"] = True
        return out, d

    d = diff(old, new)
    # 深拷贝：回退扩张时绝不能改动调用方持有的 new 规则对象，
    # 否则「先拒绝、再显式批准」会拿到一份已被改严格的规则而失效。
    out = copy.deepcopy(new)
    if d["expansions"] and not approve_expansion:
        a, b = flatten(old), flatten(out)
        # 只允许收缩：新允许集 = 旧∩新；新禁止集 = 旧∪新；动作集同理
        allow = out.setdefault("allowlist", {})
        for key in ALLOW_KEYS:
            if "allow:" + key in b:
                allow[key] = sorted(a["allow:" + key] & b["allow:" + key])
        block = out.setdefault("blocklist", {})
        for key in BLOCK_KEYS:
            if "block:" + key in b:
                block[key] = sorted(a["block:" + key] | b["block:" + key])
        actions = out.setdefault("violation_actions", {})
        for key, fld in (("action:auto_block", "auto_block_categories"),
                         ("action:review", "review_categories")):
            if fld in actions:
                actions[fld] = sorted(a[key] & b[key])
        d["rejected_expansions"] = d["expansions"]
        d["monotonic"] = True
        d["enforced"] = "auto-reverted to the stricter previous policy"
        d["requires_approval"] = False
    else:
        d["enforced"] = ("explicitly approved by --approve-expansion"
                         if d["expansions"] else "no expansion detected")
        d["approved"] = bool(d["expansions"])
    out["policy_diff"] = d
    out["monotonic"] = bool(d["monotonic"])
    return out, d


def render_md(d: dict) -> str:
    L = ["# 策略单调收缩检查（Progent）", "",
         "- 论文: arXiv:2504.11703",
         "- 不变量: `%s`" % d["invariant"],
         "- 基线生成: %s" % d.get("baseline", False),
         "- 扩张 %d 项 / 收缩 %d 项 / 单调=%s" % (
             d["n_expansions"], d["n_contractions"], d["monotonic"]),
         "- 处理: %s" % d.get("enforced", "-"), ""]
    if d.get("rejected_expansions"):
        L += ["### 被拒绝的扩张（需显式批准）", ""]
        L += ["- `%s` ← `%s`" % (e["field"], e["item"])
              for e in d["rejected_expansions"][:20]]
        L.append("")
    L += ["- 未引入 SMT；集合包含关系即可判定 narrowing / expansion，保持零依赖。", ""]
    return "\n".join(L)
