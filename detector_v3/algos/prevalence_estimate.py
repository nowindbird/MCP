#!/usr/bin/env python3
# -*- coding: utf-8 -*-
r"""
无标签估计：捕获-再捕获 + biased-PU 排序（解决「不能报 accuracy」）
====================================================================
论文依据
--------
* 捕获-再捕获 / 多系统估计（生态学经典，用于估计未观测总量）；
* PU learning 与 class-prior 估计（AISTATS 2025 label mechanism 依赖特征；
  `UCF`, arXiv:2512.08969）；
* `WhyFlow` 之外的评估口径参考 `AgentDojo`(NeurIPS'24 D&B) / `InjecAgent`
  (ACL Findings'24)：在无 ground truth 时报告排序与覆盖率，而非硬 accuracy。

为什么不能用标准 PU
-------------------
调研报告第七节已明确：**SCAR 假设在这里不成立** —— 命中越明显的仓库越容易
被人工标注，label propensity ``e(x)`` 依赖特征。直接套 Elkanoto / 标准 PU 会
把「容易被看见」误学成「恶意」，审稿人一定会反打。因此本模块：

* **不报** PU accuracy / 不把无标签样本当负样本；
* 只用 4 个捕获器（static / align+flow / chain / monitor）的**重叠结构**做
  Chao1 下界估计与 Chapman 成对估计，给 bootstrap 置信区间；
* 只输出**排序分**（来自级联检测 score）供人工主动标注，形成闭环；
* 产物里写死 ``scar_assumption_violated=true`` 与 ``biased_pu_required=true``。

所有数字都是**估计量**，不是精度结论；无人工标签时不得写进论文实验表。

用法::

    python -m detector_v3.cli prevalence
    python -m detector_v3.cli prevalence --bootstrap 2000 --top-k 20
"""
from __future__ import annotations

import argparse
import csv
import json
import math
import random
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set

from detector_v3.deps import OUTPUT_DIR, ensure_utf8_stdio, write_json, write_text

SCHEMA = "mpv.prevalence.v1"
CHANNELS = ("static", "align", "chain", "runtime")


def _rows(path: Path) -> List[dict]:
    if not Path(path).is_file():
        return []
    with Path(path).open(encoding="utf-8-sig", newline="") as fh:
        return list(csv.DictReader(fh))


def _yes(v) -> bool:
    try:
        return float(v or 0) > 0
    except (TypeError, ValueError):
        return bool(v)


def capture_sets(rows: Sequence[dict]) -> Dict[str, Set[str]]:
    """把四路产物解释成 4 个捕获器（命中 = 该路认为需关注）。"""
    out: Dict[str, Set[str]] = {k: set() for k in CHANNELS}
    for r in rows:
        repo = (r.get("repo") or "").strip()
        if not repo:
            continue
        if (r.get("static_verdict") or "").lower() in ("malicious", "suspicious") \
                or _yes(r.get("static_crit")) or _yes(r.get("static_high")):
            out["static"].add(repo)
        if (r.get("align_signal") or "").upper() in ("WARN", "DANGER") \
                or (r.get("flow_verdict") or "").upper() in ("REVIEW", "HIGH_RISK_REVIEW"):
            out["align"].add(repo)
        if (r.get("chain_signal") or "").upper() in ("REACHABLE", "DORMANT", "BLOCKED") \
                or (r.get("session_verdict") or "").upper() != "LOW":
            out["chain"].add(repo)
        if (r.get("monitor_verdict") or "").upper() in ("WARN", "MALICIOUS") \
                or _yes(r.get("chain_paths")) or _yes(r.get("causal_paths")):
            out["runtime"].add(repo)
    return out


def _frequencies(sets: Dict[str, Set[str]]) -> Dict[str, int]:
    freq: Dict[str, int] = {}
    for s in sets.values():
        for repo in s:
            freq[repo] = freq.get(repo, 0) + 1
    return freq


def chao1_from_counts(n_distinct: int, f1: int, f2: int) -> float:
    """Chao1 下界估计，返回 ``S + U``（U = 估计的未见物种数）。

    * ``f2 > 0``：经典式 ``U = f1^2 / (2 f2)``；
    * ``f2 == 0``：经典式除零不可识别。旧实现直接退化为 ``U=0``，等于
      断言「一个都没漏」，在没有双捕个体时明显过于乐观。这里改用
      Chao (2005) 的偏差修正式 ``U = f1 (f1 - 1) / (2 (f2 + 1))``，
      f2=0 时仍可识别；f1 < 2 时没有可用于推断的单例，才退化为 U=0。
    """
    if f2 > 0:
        unseen = (f1 * f1) / (2.0 * f2)
    else:
        unseen = f1 * (f1 - 1) / (2.0 * (f2 + 1))
    return n_distinct + unseen


def chao1(freq: Dict[str, int]) -> float:
    """Chao1 下界：``S + U``；``f2=0`` 时用偏差修正式而非退化为 S。"""
    f1 = sum(1 for v in freq.values() if v == 1)
    f2 = sum(1 for v in freq.values() if v == 2)
    return chao1_from_counts(len(freq), f1, f2)


def chapman(a: Set[str], b: Set[str]) -> Optional[float]:
    """双捕获器 Chapman 估计：``(n1+1)(n2+1)/(m+1) - 1``。"""
    n1, n2, m = len(a), len(b), len(a & b)
    if m == 0 or n1 == 0 or n2 == 0:
        return None
    return (n1 + 1) * (n2 + 1) / (m + 1) - 1


def estimate(rows: Sequence[dict], cascade_rows: Sequence[dict] = (),
             bootstrap: int = 1000, seed: int = 20261109,
             top_k: int = 20) -> dict:
    sets = capture_sets(rows)
    freq = _frequencies(sets)
    n_observed = len({r.get("repo") for r in rows if r.get("repo")})
    n_captured = len(freq)
    f1 = sum(1 for v in freq.values() if v == 1)
    f2 = sum(1 for v in freq.values() if v == 2)
    point = chao1(freq)

    # bootstrap：对**个体（仓库）的捕获历史**有放回重采样。
    # 关键 1：抽样多重性计入频数分布（一个 f1 个体被抽到两次仍贡献两个 f1
    #   计数），否则 f1/f2 原样保留、CI 会退化成零宽而显得「很准」。
    # 关键 2：重采样的是**未见分量 U = Chao1 − S**，不是 Chao1 总量。
    #   直接对总量取百分位会让 CI 下界跌破已观测物种数 S（例如 S=3 却报
    #   CI [1, 3]），而 Chao1 是总丰富度的下界，逻辑上不可能小于 S。
    #   CI = S_obs + [q_.025(U*), q_.975(U*)]，再与点估计取并集包络，
    #   保证 lo <= point <= hi 且 lo >= S_obs。
    rng = random.Random(seed)
    samples = list(freq.items())
    boots: List[float] = []
    for _ in range(max(0, bootstrap)):
        draws = [rng.choice(samples) for _ in range(len(samples))] if samples else []
        distinct = len({repo for repo, _ in draws})
        f1_b = sum(1 for _, cnt in draws if cnt == 1)
        f2_b = sum(1 for _, cnt in draws if cnt == 2)
        boots.append(chao1_from_counts(distinct, f1_b, f2_b) - distinct)
    boots.sort()

    def _q(q):
        if not boots:
            return max(0.0, point - n_captured)
        return boots[max(0, min(len(boots) - 1, int(q * (len(boots) - 1))))]

    ci = [min(point, n_captured + _q(0.025)),
          max(point, n_captured + _q(0.975))]
    pairs = []
    zero_overlap = []
    keys = list(CHANNELS)
    for i in range(len(keys)):
        for j in range(i + 1, len(keys)):
            a, b = sets[keys[i]], sets[keys[j]]
            n = chapman(a, b)
            m = len(a & b)
            if m == 0 and a and b:
                zero_overlap.append("+".join((keys[i], keys[j])))
            pairs.append({
                "pair": [keys[i], keys[j]],
                "n1": len(a), "n2": len(b), "overlap": m,
                "chapman_estimate": round(n, 2) if n is not None else None,
                "identifiable": n is not None,
                "note": ("" if n is not None else
                         "no overlap in this sample: Chapman is undefined here; "
                         "do not extrapolate a point estimate"),
            })

    ranking = []
    for r in cascade_rows:
        try:
            ranking.append({"repo": r.get("repo", ""), "score": float(r.get("score") or 0),
                            "stage": r.get("stage", ""), "label": r.get("label", "")})
        except (TypeError, ValueError):
            continue
    ranking.sort(key=lambda x: -x["score"])

    warnings = [
        "SCAR (selected completely at random) does NOT hold: label propensity "
        "depends on how visible a hit is. Standard PU / Elkanoto would learn "
        "'easy to see' as 'malicious'.",
        "Chao1 is a LOWER BOUND on unobserved count, not a prevalence point estimate.",
        "channel_recall_proxy is NOT true recall: no ground truth labels exist.",
        "Do NOT report accuracy / precision / F1 from this file; report the "
        "ranking, the estimate and the uncertainty instead.",
        "Distribution drift or a new detector channel requires re-estimation.",
    ]
    if n_captured < 20:
        warnings.insert(0, "Very small capture set (%d < 20): the bootstrap CI is "
                        "unstable and must NOT be reported as a result." % n_captured)
    if zero_overlap:
        warnings.append("Chapman is undefined for pairs without overlap (%s); "
                        "no point estimate is reported for them." %
                        ", ".join(zero_overlap))
    if f2 == 0 and f1 >= 2:
        warnings.append("f2=0 (no doubletons): classic Chao1 is undefined; "
                        "bias-corrected Chao1-bc is used, with wide uncertainty.")
    return {
        "schema": SCHEMA,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "n_observed_repos": n_observed,
        "n_captured_by_any_channel": n_captured,
        "capture_counts": {k: len(v) for k, v in sets.items()},
        "frequency": {"f1": f1, "f2": f2, "f3plus": sum(1 for v in freq.values() if v >= 3)},
        "chao1_lower_bound": round(point, 2),
        "bootstrap": {"n": max(0, bootstrap), "ci95": [round(ci[0], 2), round(ci[1], 2)],
                      "method": "resample individual capture histories with "
                                "replacement; bootstrap the UNSEEN component "
                                "U = Chao1 - S, then CI = S_obs + percentile(U*) "
                                "with the point estimate as envelope",
                      "ci_floor": n_captured,
                      "note": "CI lower bound can never fall below the observed "
                              "species count (Chao1 is a lower bound on richness)."},
        "estimated_uncaptured": round(max(0.0, point - n_captured), 2),
        "chapman_pairwise": pairs,
        "channel_recall_proxy": {k: round(len(v) / n_captured, 4) if n_captured else 0.0
                                 for k, v in sets.items()},
        "pu_ranking_for_human_labeling": ranking[:top_k],
        "scar_assumption_violated": True,
        "biased_pu_required": True,
        "warnings": warnings,
    }


def render_md(rep: dict) -> str:
    L = ["# 无标签估计：捕获-再捕获 / biased-PU", "",
         "- 观测仓库 %d，被至少一路捕获 %d" % (
             rep["n_observed_repos"], rep["n_captured_by_any_channel"]),
         "- 捕获次数分布 f1=%d f2=%d f3+=%d" % (
             rep["frequency"]["f1"], rep["frequency"]["f2"], rep["frequency"]["f3plus"]),
         "- Chao1 下界 `%.2f`，bootstrap 95%% CI `[%.2f, %.2f]`（%d 次；"
         "CI 下界不低于已观测数 %d，因 Chao1 是下界估计量）" % (
             rep["chao1_lower_bound"], rep["bootstrap"]["ci95"][0],
             rep["bootstrap"]["ci95"][1], rep["bootstrap"]["n"],
             rep["bootstrap"]["ci_floor"]),
         "- 估计未捕获 `%.2f`" % rep["estimated_uncaptured"],
         "", "### 各路捕获数 / 召回代理（非真召回）", "",
         "| 捕获器 | 命中数 | 占已捕获比例 |", "|---|---|---|"]
    for k in CHANNELS:
        L.append("| %s | %d | %.3f |" % (
            k, rep["capture_counts"][k], rep["channel_recall_proxy"][k]))
    L += ["", "### 成对 Chapman 估计", "",
          "| 捕获器对 | n1 | n2 | 重叠 | N̂ |", "|---|---|---|---|---|"]
    L += ["| %s | %d | %d | %d | %s |" % (
        "+".join(p["pair"]), p["n1"], p["n2"], p["overlap"],
        p["chapman_estimate"] if p["chapman_estimate"] is not None
        else "不可识别(无重叠)") for p in rep["chapman_pairwise"]]
    L += ["", "### 待人工标注优先级（主动学习闭环）", "",
          "| repo | 级联分 | 阶段 | 标签 |", "|---|---|---|---|"]
    L += ["| %s | %.3f | %s | %s |" % (
        r["repo"], r["score"], r["stage"], r["label"])
        for r in rep["pu_ranking_for_human_labeling"]]
    L += ["", "### 必须保留的边界", ""]
    L += ["- " + w for w in rep["warnings"]]
    L += ["", "> 本文件是优化副本的实验估计，不进入投稿论文实验表。", ""]
    return "\n".join(L)


def main(argv=None) -> int:
    ensure_utf8_stdio()
    ap = argparse.ArgumentParser(description="无标签 prevalence 估计")
    ap.add_argument("--security-csv", default=str(Path(OUTPUT_DIR) / "security_level.csv"))
    ap.add_argument("--cascade-csv", default=str(Path(OUTPUT_DIR) / "cascade_report.csv"))
    ap.add_argument("--bootstrap", type=int, default=1000)
    ap.add_argument("--top-k", type=int, default=20)
    ap.add_argument("--out-dir", default=str(OUTPUT_DIR))
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args(argv)

    rows = _rows(Path(args.security_csv))
    if not rows:
        print("error: %s not found or empty (run security-level first)" % args.security_csv,
              file=sys.stderr)
        return 2
    rep = estimate(rows, _rows(Path(args.cascade_csv)),
                   bootstrap=args.bootstrap, top_k=args.top_k)
    out = Path(args.out_dir).resolve()
    out.mkdir(parents=True, exist_ok=True)
    write_json(out / "prevalence_estimate.json", rep)
    write_text(out / "prevalence_estimate.md", render_md(rep))
    if args.quiet:
        print("prevalence: chao1=%.2f ci=%s uncaptured=%.2f" % (
            rep["chao1_lower_bound"], rep["bootstrap"]["ci95"],
            rep["estimated_uncaptured"]))
    else:
        print("无标签估计完成: Chao1=%.2f, 95%% CI=%s, 估计未捕获=%.2f" % (
            rep["chao1_lower_bound"], rep["bootstrap"]["ci95"],
            rep["estimated_uncaptured"]))
        print("  产物: %s" % (out / "prevalence_estimate.md"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
