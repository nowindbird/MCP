#!/usr/bin/env python3
# -*- coding: utf-8 -*-
r"""
代价敏感三路分诊（cost-sensitive triage）
========================================
论文依据
--------
* `Decision-Aware Trust Signal Alignment`, arXiv:2601.04486：把校准后置信度、
  不确定性分档与**代价敏感阈值**合成决策层；阈值由代价不对称推出
  ``t* = C_FP / (C_FP + C_FN)``。
* `Certified AI Triage of ICU Alarms`, arXiv:2609.12365：把告警削减重构成
  三路分诊（保留 / 抑制 / 延迟），并对「被抑制告警中真实告警占比」给出
  有限样本保证（Learn-then-Test / Conformal Risk Control / Selective
  Classification）。该文同时警示：校正项对每个候选策略计费，网格越细
  可认证的越少；α=0.05 约需 4000 个校准事件。

与现有模块的关系
----------------
``calibration.py`` 的 ``decide()`` 是二值化的 ship / abstain / escalate，
不含代价参数，也没有「抑制」动作。本模块**不修改**它，而是新增一条
显式启用的路径，供 ``security-level --triage`` 等入口调用。未启用时
产物与 v2 完全一致。

算法
----
1. 代价阈值 ``t* = C_FP/(C_FP+C_FN)``：C_FN 越大（漏报越贵），t* 越小，
   越倾向保留告警；C_FP 越大（误报越贵），t* 越大，越倾向抑制。
2. 三路动作（对应论文的 keep / suppress / defer）：
   * ``escalate``：分数 ≥ t*，保留并升级；
   * ``suppress``：分数足够低，**且**通过误抑制预算认证；
   * ``review``：其余，交给人工（延迟）。
3. 误抑制预算认证：观测到 ``k`` 次误抑制 / ``n`` 次抑制时，用 Hoeffding
   单侧上界给出真实误抑制率的保守估计
   ``p_upper = k/n + sqrt(ln(1/delta) / (2n))``；若 ``p_upper <= budget``
   则认证通过，否则**禁止 suppress**（fail-safe 降级为 review）。
4. 最小样本量：观测误抑制为 0 时需 ``n >= ln(1/delta)/(2*budget^2)``
   次抑制事件才能认证——这条让「预算」从口号变成可审计的前置条件。

零依赖：仅用标准库。所有保证的前提是校准样本与未来样本 exchangeable、
标签人工标注、校准集不与测试集重叠；不满足时本模块拒绝给出保证。

用法::

    from detector_v3.algos.alert_triage import cost_threshold, triage
    t = cost_threshold(c_fp=1.0, c_fn=10.0)      # 0.0909
    r = triage(0.85, t, calibration_rows=rows)
"""
from __future__ import annotations

import math
from typing import Any, Dict, List, Optional, Sequence

SCHEMA = "mpv.alert_triage.v1"
ACTIONS = ("escalate", "review", "suppress")


def cost_threshold(c_fp: float = 1.0, c_fn: float = 10.0) -> float:
    """推导代价敏感阈值 ``t* = C_FP/(C_FP+C_FN)``。

    ``c_fp`` / ``c_fn`` 必须为正：两者都是「代价」，不是概率，也不能为 0
    （代价为 0 会让阈值退化到 0 或 1，等于关掉一路决策）。
    """
    fp, fn = float(c_fp), float(c_fn)
    if fp <= 0 or fn <= 0:
        raise ValueError("c_fp and c_fn must be positive costs, got %r / %r"
                         % (c_fp, c_fn))
    return fp / (fp + fn)


def min_suppressions_for_budget(budget: float = 0.05,
                                delta: float = 0.10) -> int:
    """给出「零误抑制」达到预算认证所需的最小抑制事件数（向上取整）。

    由 Hoeffding 单侧界 ``sqrt(ln(1/delta)/(2n)) <= budget`` 反解。
    论文测算 α=0.05 约需 4000 个校准事件；本函数算的是**抑制事件**
    子样本量，两者口径不同（若抑制率 10%，4000 总事件 ≈ 400 次抑制）。
    """
    b, d = float(budget), float(delta)
    if not 0 < b < 1 or not 0 < d < 1:
        raise ValueError("budget and delta must be in (0, 1)")
    return int(math.ceil(math.log(1.0 / d) / (2.0 * b * b)))


def _hoeffding_upper(k: int, n: int, delta: float) -> float:
    if n <= 0:
        return 1.0
    return min(1.0, k / n + math.sqrt(math.log(1.0 / delta) / (2.0 * n)))


def certify_suppression(suppressed_labels: Sequence[int],
                        budget: float = 0.05,
                        delta: float = 0.10) -> dict:
    """认证「被抑制告警中真恶意占比 ≤ budget」，返回可审计的保证对象。

    ``suppressed_labels`` 是校准集中被本策略抑制的样本标签（1 = 真恶意，
    0 = 良性）。样本不足或上界超预算时 ``certified=False``，调用方必须
    把 suppress 降级为 review。
    """
    labels = [int(x) for x in suppressed_labels]
    n = len(labels)
    k = sum(1 for x in labels if x == 1)
    p_upper = _hoeffding_upper(k, n, float(delta) if 0 < delta < 1 else 0.10)
    need = min_suppressions_for_budget(budget, delta)
    certified = n >= need and p_upper <= float(budget)
    return {
        "schema": SCHEMA,
        "n_suppressed": n,
        "n_false_suppressions": k,
        "observed_rate": round(k / n, 6) if n else None,
        "p_upper": round(p_upper, 6),
        "budget": float(budget),
        "delta": float(delta),
        "min_suppressions_required": need,
        "certified": bool(certified),
        "guarantee": (
            "P(true-malicious rate among suppressed <= budget) >= 1-delta"
            if certified else
            "NONE - insufficient samples or upper bound exceeds budget; "
            "suppress must be downgraded to review"
        ),
        "assumptions": [
            "calibration samples exchangeable with future traffic",
            "labels are human-annotated and disjoint from evaluation set",
            "delta is a confidence level, not a measured frequency",
        ],
    }


def triage(score: float,
           threshold: float,
           calibration_rows: Optional[Sequence[dict]] = None,
           budget: float = 0.05,
           delta: float = 0.10,
           score_key: str = "score",
           label_key: str = "label") -> dict:
    """三路分诊主入口。

    ``threshold`` 由 :func:`cost_threshold` 推导。``calibration_rows`` 为
    人工标注校准集；未提供或认证失败时不会输出 ``suppress``，而是降级到
    ``review``——这是 fail-safe，避免「拍脑袋抑制」被误读成有统计保证。
    """
    s = float(score)
    t = float(threshold)
    if not 0 <= t <= 1:
        raise ValueError("threshold must be in [0, 1]")

    result: Dict[str, Any] = {
        "schema": SCHEMA,
        "score": round(s, 6),
        "threshold": round(t, 6),
        "action": "review",
        "budget": float(budget),
        "delta": float(delta),
        "suppression_guarantee": None,
    }

    if s >= t:
        result["action"] = "escalate"
        result["reason"] = "score >= cost-sensitive threshold"
        return result

    # 低分：尝试认证抑制
    rows = list(calibration_rows or [])
    if not rows:
        result["reason"] = "no calibration set; suppress not permitted"
        return result

    suppressed = []
    for r in rows:
        if not isinstance(r, dict):
            continue
        try:
            rs = float(r.get(score_key))
        except (TypeError, ValueError):
            continue
        if rs < t:
            try:
                suppressed.append(int(r.get(label_key)))
            except (TypeError, ValueError):
                continue

    cert = certify_suppression(suppressed, budget=budget, delta=delta)
    result["suppression_guarantee"] = cert
    if cert["certified"]:
        result["action"] = "suppress"
        result["reason"] = "suppression budget certified at 1-delta confidence"
    else:
        result["reason"] = ("suppression certification failed (%s); "
                            "downgraded to review" % cert["guarantee"][:60])
    return result


def render_md(result: dict) -> str:
    """把三路分诊结果渲染成可贴报告的 Markdown 片段。"""
    g = result.get("suppression_guarantee") or {}
    lines = [
        "## 代价敏感三路分诊",
        "",
        "- 分数：%.6f，阈值：%.6f" % (result["score"], result["threshold"]),
        "- 动作：**%s**" % result["action"],
        "- 理由：%s" % result.get("reason", ""),
    ]
    if g:
        lines += [
            "- 误抑制预算：%.3f（δ=%.3f）" % (g["budget"], g["delta"]),
            "- 认证结论：%s" % ("通过" if g["certified"] else "未通过"),
            "- 校准抑制事件：%d，其中真恶意 %d，观测率 %s" % (
                g["n_suppressed"], g["n_false_suppressions"],
                g["observed_rate"]),
            "- 保守上界：%s（需 ≥%d 次抑制事件）" % (
                g["p_upper"], g["min_suppressions_required"]),
        ]
    return "\n".join(lines) + "\n"


def main(argv=None) -> int:
    """命令行入口：对一份 security_level.csv 跑代价敏感三路分诊。"""
    import argparse
    import csv
    import sys
    from pathlib import Path

    ap = argparse.ArgumentParser(
        description="代价敏感三路分诊（C_FP/C_FN + 误抑制预算认证）")
    ap.add_argument("--security-csv", default="")
    ap.add_argument("--labels", default="", help="人工标注校准集 JSON")
    ap.add_argument("--c-fp", type=float, default=1.0)
    ap.add_argument("--c-fn", type=float, default=10.0)
    ap.add_argument("--budget", type=float, default=0.05)
    ap.add_argument("--delta", type=float, default=0.10)
    ap.add_argument("--out", default="")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args(argv)

    try:
        t = cost_threshold(args.c_fp, args.c_fn)
    except ValueError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2

    rows = []
    if args.labels and Path(args.labels).is_file():
        try:
            import json
            raw = json.loads(Path(args.labels).read_text(encoding="utf-8-sig"))
            rows = raw if isinstance(raw, list) else []
        except (ValueError, OSError) as exc:
            print("error: %s" % exc, file=sys.stderr)
            return 2

    results = []
    if args.security_csv and Path(args.security_csv).is_file():
        with Path(args.security_csv).open(encoding="utf-8-sig", newline="") as fh:
            for r in csv.DictReader(fh):
                score = 0.0
                try:
                    score = float(r.get("risk_score") or 0)
                except (TypeError, ValueError):
                    pass
                res = triage(score, t, calibration_rows=rows,
                             budget=args.budget, delta=args.delta)
                res["repo"] = r.get("repo", "")
                results.append(res)

    md = "\n\n".join(
        "### %s\n%s" % (r.get("repo", "?"), render_md(r))
        for r in results) or render_md(triage(0.0, t, rows, args.budget, args.delta))
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(md, encoding="utf-8")
    if not args.quiet:
        print(md)
    else:
        from collections import Counter
        print("triage: %s" % dict(Counter(r["action"] for r in results)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
