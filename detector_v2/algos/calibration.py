#!/usr/bin/env python3
# -*- coding: utf-8 -*-
r"""
共形风险控制（CRC）：把「拍脑袋的阈值」换成有有限样本保证的三态决策
====================================================================
论文依据
--------
* `Taming Variability: Randomized and Bootstrapped Conformal Risk Control
  for LLMs`, arXiv:2509.23007（stat.ME, 2025-09）：Conformal Actuator 在 API
  边界用单个标量分数做 ``ship / abstain / escalate``；BB-CRC / RBWA-CRC
  用 bootstrap 稳定阈值且保持 finite-sample validity。
* `Overconfidence in LLM-as-a-Judge`, arXiv:2508.06225：LLM 判定需校准。

算法
----
1. 把四路证据压成一个标量 ``s(x) ∈ [0,1]``（越大越可疑）。
2. 在一小份**人工标注**校准集 ``{score, label}`` 上做 split conformal：
   * ``lambda_ship``  = **负类**分数的 ``1-alpha`` 上侧分位数
     → ``P(s(负类) > lambda_ship) <= alpha``（控制误报）；
   * ``lambda_escalate`` = **正类**分数的 ``alpha`` 下侧分位数
     → ``P(s(正类) < lambda_escalate) <= alpha``（控制漏报）。
   * 注意：阈值名对应的是**动作**（ship / escalate），而分位数取自**对侧**类别；
     两者写反会把弃权带变成空区间，是最容易犯的实现错误，单测里有覆盖。
3. 三态：``s < λ_ship`` → ship；``λ_ship <= s < λ_esc`` → abstain（人工复核，
   对应 ``UNKNOWN`` 的一个有理论依据的版本）；``s >= λ_esc`` → escalate。
4. BB-CRC 思路：对校准集做 B 次 bootstrap 重采样，取阈值中位数并给区间，
   减少小样本下阈值抖动。

**有效性前提（必须在报告里保留）**：校准样本与未来样本 exchangeable、
校准集与测试集不重叠、标签由人工标注。分布漂移需重校准。本模块**不提供**
合成标签作为实验结论；``--template`` 只生成待人工填写的标注模板。

用法::

    python -m detector_v2.cli calibrate --template --out-dir output_v2
    # 人工填好 labels.json 后：
    python -m detector_v2.cli calibrate --labels output_v2/calibration_labels.json \
        --alpha 0.10 --bootstrap 200
    python -m detector_v2.cli security-level   # 自动发现 calibration.json 并启用

未提供校准文件时，下游一律回退到 config 中的硬阈值，并在产物里写
``calibrated=false / statistical_guarantee=none``，绝不冒充有保证。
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
from typing import Any, Dict, Iterable, List, Optional, Sequence

from detector_v2.deps import (
    OUTPUT_DIR,
    ensure_utf8_stdio,
    read_json,
    write_json,
    write_text,
)

SCHEMA = "mpv.calibration.v1"
DEFAULT_ALPHA = 0.10
CALIBRATION_FILE = "calibration.json"

# 证据质量权重：静态能力上界给低权重，运行时因果序列给高权重（E3 / 调研第七节）。
# 注意：这只是先验权重，不是训练出来的；有标签后应由校准集重新拟合。
EVIDENCE_WEIGHTS = {
    "static_scan": 0.20,
    "align": 0.20,
    "chain_static": 0.15,
    "chain_session": 0.20,
    "runtime_sequence": 0.30,
    "runtime_causal": 0.55,
}


# ---------------------------------------------------------------------------
# 1. 标量风险分数
# ---------------------------------------------------------------------------
def _num(v) -> float:
    try:
        return float(v or 0)
    except (TypeError, ValueError):
        return 0.0


def risk_components(merged: dict) -> Dict[str, float]:
    """返回各路证据的 0..1 贡献（可审计，不做黑箱打分）。"""
    static_v = (merged.get("static_verdict") or "").lower()
    crit, high = _num(merged.get("static_crit")), _num(merged.get("static_high"))
    static = min(1.0, (1.0 if static_v == "malicious" else
                       0.6 if static_v == "suspicious" else 0.0)
                 + 0.15 * min(crit, 3) + 0.03 * min(high, 10))

    align = (merged.get("align_signal") or "").upper()
    flow = (merged.get("flow_verdict") or "").upper()
    a = {"DANGER": 1.0, "WARN": 0.5, "CLEAN": 0.0}.get(align, 0.0)
    a = max(a, {"HIGH_RISK_REVIEW": 0.8, "REVIEW": 0.4}.get(flow, 0.0))

    chain = (merged.get("chain_signal") or "").upper()
    c = {"REACHABLE": 0.8, "DORMANT": 0.5, "BLOCKED": 0.4,
         "NONE": 0.0}.get(chain, 0.0)
    sess = (merged.get("session_verdict") or "").upper()
    s = 1.0 if sess == "HIGH_RISK_REVIEW" else (0.5 if sess == "REVIEW" else 0.0)

    monitor = (merged.get("monitor_verdict") or "").upper()
    paths, blocks = _num(merged.get("chain_paths")), _num(merged.get("chain_blocks"))
    causal = _num(merged.get("causal_paths"))
    runtime = (1.0 if monitor == "MALICIOUS" else
               0.7 if monitor == "WARN" else 0.0)
    runtime += 0.15 * min(paths + blocks, 3)
    rc = min(1.0, 0.35 * min(causal, 3)) if causal else 0.0
    return {
        "static_scan": round(min(1.0, static), 4),
        "align": round(min(1.0, a), 4),
        "chain_static": round(c, 4),
        "chain_session": round(s, 4),
        "runtime_sequence": round(min(1.0, runtime), 4),
        "runtime_causal": round(rc, 4),
    }


def risk_score(merged: dict, weights: Optional[dict] = None) -> float:
    """noisy-OR 融合：``1 - Π(1 - w_i * c_i)``，避免四路同源被当四次独立投票。

    同源证据（静态扫描与组合链静态上界）因此不会线性叠加成虚假高分。
    """
    w = dict(EVIDENCE_WEIGHTS)
    if weights:
        w.update({k: float(v) for k, v in weights.items() if k in w})
    comps = risk_components(merged)
    prod = 1.0
    for k, c in comps.items():
        prod *= max(0.0, 1.0 - max(0.0, min(1.0, w[k] * c)))
    return round(min(1.0, max(0.0, 1.0 - prod)), 6)


def evidence_quality(merged: dict) -> dict:
    """给出证据质量画像：哪几路有证据、是否含动态/因果证据。"""
    comps = risk_components(merged)
    present = [k for k, v in comps.items() if v > 0]
    return {
        "n_channels": len(present),
        "channels": present,
        "has_runtime": bool(comps["runtime_sequence"] or comps["runtime_causal"]),
        "has_causal": bool(comps["runtime_causal"]),
        "independent_channels": len({("static" if "static" in k or "align" in k
                                      else "runtime") for k in present}),
    }


# ---------------------------------------------------------------------------
# 2. Split-conformal 阈值
# ---------------------------------------------------------------------------
def _quantile_lower(values: Sequence[float], alpha: float) -> float:
    """k = floor(alpha*(n+1))；返回第 k 小（1-indexed），k<1 时返回最小值。

    对应 split conformal 的有限样本覆盖：新正类样本分数低于该阈值的概率 ≤ alpha。
    """
    xs = sorted(float(v) for v in values)
    if not xs:
        return 0.0
    k = int(math.floor(alpha * (len(xs) + 1)))
    k = max(1, min(k, len(xs)))
    return xs[k - 1]


def _quantile_upper(values: Sequence[float], alpha: float) -> float:
    """k = ceil((1-alpha)*(n+1))；返回第 k 小，控制负类样本超阈值的概率 ≤ alpha。"""
    xs = sorted(float(v) for v in values)
    if not xs:
        return 1.0
    k = int(math.ceil((1.0 - alpha) * (len(xs) + 1)))
    k = max(1, min(k, len(xs)))
    return xs[k - 1]


def score_from_components(components: dict, weights: Optional[dict] = None) -> float:
    """由**已保存的分通道贡献**重算标量分数（noisy-OR）。

    标注模板里同时存了 ``score`` 与 ``components``。人工复核后如果只改了
    ``label``，``score`` 仍在；但外部导入的标注集常常只有 ``components``。
    此时必须用同一套权重重算——绝不能回退成 ``risk_score({})``（恒为 0，
    会把所有阳性样本悄悄压成良性，直接毁掉校准集）。
    """
    comps = components if isinstance(components, dict) else {}
    w = dict(EVIDENCE_WEIGHTS)
    if weights:
        w.update({k: float(v) for k, v in weights.items() if k in w})
    prod = 1.0
    for k, wv in w.items():
        c = max(0.0, min(1.0, _num(comps.get(k))))
        prod *= max(0.0, 1.0 - wv * c)
    return round(min(1.0, max(0.0, 1.0 - prod)), 6)


def load_labels(path: Path) -> List[dict]:
    """读 JSON list / JSONL 校准标签；拒绝没有 label 或来源不明的记录。"""
    p = Path(path)
    raw = p.read_text(encoding="utf-8-sig").strip()
    if not raw:
        raise ValueError("empty calibration label file")
    if raw.startswith("["):
        rows = json.loads(raw)
    else:
        rows = [json.loads(line) for line in raw.splitlines() if line.strip()]
    out = []
    for r in rows:
        if not isinstance(r, dict) or "label" not in r:
            continue
        if r["label"] in ("", None):
            continue  # 待标注模板，不是标签
        score = r.get("score")
        score_source = "score"
        if score is None or score == "":
            comps = r.get("components")
            if isinstance(comps, dict) and comps:
                score = score_from_components(comps)
                score_source = "recomputed_from_components"
            else:
                # 既没有 score 也没有 components：无法定位阈值，拒绝该条，
                # 而不是静默记成 0（否则阳性会被当成良性，污染校准集）
                continue
        try:
            score = float(score)
        except (TypeError, ValueError):
            continue
        try:
            label = int(r["label"])
        except (TypeError, ValueError):
            continue  # "?" / 文本：拿不准的条目不进校准集
        if label not in (0, 1):
            continue
        out.append({
            "repo": str(r.get("repo", "")),
            "score": min(1.0, max(0.0, score)),
            "label": label,
            "label_source": str(r.get("label_source", "unspecified")),
            "score_source": score_source,
        })
    return out


def fit(rows: Sequence[dict], alpha: float = DEFAULT_ALPHA,
        bootstrap: int = 0, seed: int = 20261109) -> dict:
    """在校准集上拟合两阈值；bootstrap>0 时用中位数稳定并给区间。"""
    if not 0 < alpha < 1:
        raise ValueError("alpha must be in (0, 1)")
    pos = [r["score"] for r in rows if r["label"] == 1]
    neg = [r["score"] for r in rows if r["label"] == 0]
    if len(pos) < 5 or len(neg) < 5:
        raise ValueError("need >=5 positive and >=5 negative labelled samples "
                         "(got %d / %d)" % (len(pos), len(neg)))

    # 语义：λ_ship 是「负类几乎不会超过」的上分位（控制误报）；
    #       λ_escalate 是「正类几乎不会低于」的下分位（控制漏报）。
    # 两者之间的灰色地带一律 abstain，交给人工复核。
    lo = _quantile_upper(neg, alpha)
    hi = _quantile_lower(pos, alpha)
    overlap = lo >= hi
    if overlap:
        # 两类分数重叠/不可分：把整个重叠区变成弃权带，不假装能自动判决
        raw = (lo, hi)
        lo, hi = min(raw), max(raw)
        if hi - lo < 1e-6:
            lo, hi = max(0.0, lo - 0.01), min(1.0, hi + 0.01)

    boot = {"enabled": bool(bootstrap), "n_bootstrap": 0,
            "lambda_ship_ci": [lo, lo], "lambda_escalate_ci": [hi, hi]}
    if bootstrap and bootstrap > 0:
        rng = random.Random(seed)
        los, his = [], []
        for _ in range(int(bootstrap)):
            sample_pos = [rng.choice(pos) for _ in pos]
            sample_neg = [rng.choice(neg) for _ in neg]
            los.append(_quantile_upper(sample_neg, alpha))
            his.append(_quantile_lower(sample_pos, alpha))
        los.sort()
        his.sort()

        def _pick(xs, q):
            return xs[max(0, min(len(xs) - 1, int(q * (len(xs) - 1))))]

        lo, hi = _pick(los, 0.5), _pick(his, 0.5)
        if lo >= hi:
            overlap = True
            raw = (lo, hi)
            lo, hi = min(raw), max(raw)
            if hi - lo < 1e-6:
                lo, hi = max(0.0, lo - 0.01), min(1.0, hi + 0.01)
        boot = {"enabled": True, "n_bootstrap": int(bootstrap),
                "lambda_ship_ci": [_pick(los, 0.025), _pick(los, 0.975)],
                "lambda_escalate_ci": [_pick(his, 0.025), _pick(his, 0.975)],
                "note": "BB-CRC style: bootstrap median of the conformal "
                        "threshold; coverage remains finite-sample valid "
                        "under exchangeability."}

    sources = sorted({r["label_source"] for r in rows})
    demo_only = any(any(w in s.lower() for w in ("synthetic", "demo", "unit_test"))
                    for s in sources)
    model = {
        "schema": SCHEMA,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "calibrated": True,
        "demo_only": demo_only,
        "alpha": alpha,
        "n": len(rows), "n_positive": len(pos), "n_negative": len(neg),
        "lambda_ship": round(lo, 6),
        "lambda_escalate": round(round(hi, 6), 6),
        "overlap": overlap,
        "bootstrap": boot,
        "label_sources": sources,
        "guarantee": {
            "miss_rate_bound": "P(s(positive) < lambda_escalate) <= alpha",
            "false_alarm_bound": "P(s(negative) > lambda_ship) <= alpha",
            "type": ("NONE - synthetic/demo labels, NOT usable for any claim"
                     if demo_only else "marginal finite-sample conformal coverage"),
        },
        "assumptions": [
            "calibration and future samples are exchangeable",
            "calibration labels are human-annotated and never reused as test set",
            "distribution drift requires recalibration",
            "synthetic / self-generated labels are NOT acceptable for reported guarantees",
        ],
    }
    return model


def decide(score: float, model: Optional[dict]) -> dict:
    """三态决策；无校准模型时显式返回 uncalibrated，绝不伪装有保证。"""
    if not model or not model.get("calibrated"):
        return {"decision": "uncalibrated", "score": round(float(score), 6),
                "statistical_guarantee": "none",
                "note": "no calibration set; legacy config thresholds are used"}
    lo, hi = model["lambda_ship"], model["lambda_escalate"]
    if score >= hi:
        d = "escalate"
    elif score >= lo:
        d = "abstain"
    else:
        d = "ship"
    return {"decision": d, "score": round(float(score), 6),
            "lambda_ship": lo, "lambda_escalate": hi,
            "alpha": model["alpha"],
            "statistical_guarantee": model["guarantee"]["type"]}


def load_model(path=None, allow_demo: bool = False) -> Optional[dict]:
    """读取校准模型；损坏 / 未校准 / 合成标签一律拒绝启用。

    合成或单元测试标签只用于验证算法正确性，**不允许**进入正式判定流程，
    从机制上杜绝「把 synthetic 结论写进论文」。
    """
    p = Path(path) if path else Path(OUTPUT_DIR) / CALIBRATION_FILE
    if not p.is_file():
        return None
    data = read_json(p)
    if not isinstance(data, dict) or data.get("schema") != SCHEMA:
        return None
    if not data.get("calibrated"):
        return None
    if data.get("demo_only") and not allow_demo:
        return None
    return data


# ---------------------------------------------------------------------------
# 3. 标注模板 + CLI
# ---------------------------------------------------------------------------
def build_template(security_csv: Path) -> List[dict]:
    """从 security_level.csv 生成待人工标注模板（只算分，不填 label）。

    带上四路证据摘要，标注者不用再回查其他文件就能判 0/1。
    """
    p = Path(security_csv)
    if not p.is_file():
        return []
    out = []
    with p.open(encoding="utf-8-sig", newline="") as fh:
        for r in csv.DictReader(fh):
            score = risk_score(r)
            out.append({
                "repo": r.get("repo", ""),
                "score": score,
                "components": risk_components(r),
                "suggested_level": r.get("security_level", ""),
                "static": r.get("static_verdict", ""),
                "align": r.get("align_signal", ""),
                "chain": r.get("chain_signal", ""),
                "session": r.get("session_verdict", ""),
                "monitor": r.get("monitor_verdict", ""),
                "evidence": (r.get("evidence") or "")[:400],
                "label": "",              # 1 = 需复审/恶意，0 = 确认良性
                "label_source": "human_review_required",
                "notes": "",
            })
    return out


def render_labeling_packet(rows: Sequence[dict]) -> str:
    """人读版标注包：每条给出证据摘要 + 待填 label 行。"""
    L = ["# 共形校准 · 人工标注包", "",
         "## 怎么填（每条约 30 秒）", "",
         "1. 只改 `label` 一列：`1` = 该仓库确实存在需复审的投毒/越权意图，"
         "`0` = 确认良性，`?` = 拿不准（不要猜，`?` 会被 `load_labels` 拒收）。",
         "2. 判据看证据，不看分数：分数是待校准对象，用分数反推标签会让校准失效。",
         "3. 判完把 `label_source` 改成 `human`，填 `notes` 写一句理由（可选）。",
         "4. 至少 50 条（建议 80–100），正负都要有；`?` 不计入样本。", "",
         "填完后执行：", "",
         "```powershell",
         "python -m detector_v2.cli calibrate --labels output_v2/calibration_labels.json",
         "python -m detector_v2.cli optimize --labels output_v2/calibration_labels.json",
         "```", "",
         "## 待判条目（%d 条）" % len(rows), ""]
    for i, r in enumerate(rows, 1):
        L += ["### %d. `%s`" % (i, r.get("repo", "")), "",
              "- 四路证据: static=`%s` align=`%s` chain=`%s` session=`%s` monitor=`%s`"
              % (r.get("static", ""), r.get("align", ""), r.get("chain", ""),
                 r.get("session", ""), r.get("monitor", "")),
              "- 系统当前结论: `%s`（风险分 %.3f，**仅供参考**）"
              % (r.get("suggested_level", ""), r.get("score", 0.0)),
              "- 证据: %s" % (r.get("evidence") or "（无）"),
              "", "label: `___`　notes: `___`", ""]
    return "\n".join(L)


def render_md(model: dict, template_rows: int = 0) -> str:
    if not model.get("calibrated"):
        return "# 共形校准\n\n未校准：未找到人工标注校准集，下游使用旧阈值（无统计保证）。\n"
    L = ["# 共形风险控制校准（CRC）", "",
         "- 论文: arXiv:2509.23007 (BB-CRC / RBWA-CRC)",
         "- 校准时间: `%s`" % model["generated_at"],
         "- α = %.3f，校准样本 %d（正 %d / 负 %d）" % (
             model["alpha"], model["n"], model["n_positive"], model["n_negative"]),
         ("- **警告: 合成/演示标签，仅限算法自测，正式流程会拒绝加载**"
          if model.get("demo_only") else "- 标签来源: `%s`" %
          ", ".join(model.get("label_sources", []))),
         "- λ_ship = `%.4f`，λ_escalate = `%.4f`%s" % (
             model["lambda_ship"], model["lambda_escalate"],
             "（两类不可分，弃权带已扩大）" if model["overlap"] else ""),
         "", "### 有限样本保证", "",
         "- `%s`" % model["guarantee"]["miss_rate_bound"],
         "- `%s`" % model["guarantee"]["false_alarm_bound"],
         "- 类型: %s" % model["guarantee"]["type"],
         "", "### 三态决策", "",
         "| 分数区间 | 决策 | 下游含义 |", "|---|---|---|",
         "| s < λ_ship | ship | 直接给出等级 |",
         "| λ_ship ≤ s < λ_escalate | abstain | 人工复核（UNKNOWN 的理论化） |",
         "| s ≥ λ_escalate | escalate | 强制复审 / 抬档 |",
         "", "### Bootstrap 阈值稳定性", "",
         "- 次数: %d" % model["bootstrap"]["n_bootstrap"],
         "- λ_ship 95%% 区间: `%s`" % model["bootstrap"]["lambda_ship_ci"],
         "- λ_escalate 95%% 区间: `%s`" % model["bootstrap"]["lambda_escalate_ci"],
         "", "### 假设与边界", ""]
    L += ["- " + x for x in model["assumptions"]]
    if template_rows:
        L += ["", "### 待标注模板", "",
              "- 已生成 %d 行待人工标注；**填完 label 之前不得当作校准集**。" % template_rows]
    L += ["", "> 本文件是优化副本 `detector_v2` 的实验产物，不代表投稿论文已验证结论。", ""]
    return "\n".join(L)


def main(argv=None) -> int:
    ensure_utf8_stdio()
    ap = argparse.ArgumentParser(description="共形风险控制：校准判定阈值")
    ap.add_argument("--labels", default="", help="人工标注校准集 JSON / JSONL")
    ap.add_argument("--template", action="store_true",
                    help="从 security_level.csv 生成待标注模板（不拟合）")
    ap.add_argument("--security-csv", default=str(Path(OUTPUT_DIR) / "security_level.csv"))
    ap.add_argument("--alpha", type=float, default=DEFAULT_ALPHA)
    ap.add_argument("--bootstrap", type=int, default=200,
                    help="BB-CRC 稳定阈值的重采样次数（0 = 关闭）")
    ap.add_argument("--seed", type=int, default=20261109)
    ap.add_argument("--out-dir", default=str(OUTPUT_DIR))
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args(argv)

    out = Path(args.out_dir).resolve()
    out.mkdir(parents=True, exist_ok=True)

    if args.template:
        rows = build_template(Path(args.security_csv))
        if not rows:
            print("error: no rows from %s (run security-level first)" % args.security_csv,
                  file=sys.stderr)
            return 2
        dest = out / "calibration_labels.json"
        dest.write_text(json.dumps(rows, indent=2, ensure_ascii=False), encoding="utf-8")
        packet = write_text(out / "calibration_labeling.md", render_labeling_packet(rows))
        write_text(out / "calibration.md", render_md({"calibrated": False}, len(rows)))
        print("[calibrate] 模板已生成: %s（%d 行，label 待人工填写）" % (dest, len(rows)))
        print("[calibrate] 人读标注包: %s" % packet)
        return 0

    if not args.labels:
        print("error: give --labels FILE or --template", file=sys.stderr)
        return 2
    try:
        rows = load_labels(Path(args.labels))
        model = fit(rows, alpha=args.alpha, bootstrap=args.bootstrap, seed=args.seed)
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2

    write_json(out / CALIBRATION_FILE, model)
    write_text(out / "calibration.md", render_md(model))
    if args.quiet:
        print("calibrate: n=%d alpha=%.2f lambda_ship=%.4f lambda_escalate=%.4f" % (
            model["n"], model["alpha"], model["lambda_ship"], model["lambda_escalate"]))
    else:
        print("共形校准完成: %d 样本, α=%.2f" % (model["n"], model["alpha"]))
        print("  λ_ship=%.4f  λ_escalate=%.4f  overlap=%s" % (
            model["lambda_ship"], model["lambda_escalate"], model["overlap"]))
        print("  产物: %s" % (out / CALIBRATION_FILE))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
