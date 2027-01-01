#!/usr/bin/env python3
# -*- coding: utf-8 -*-
r"""
IFC 双标签 + 上下文完整性：把「可达」细分成「违规 / 合规」
========================================================
论文依据
--------
* `FIDES`, arXiv:2505.23643（Microsoft, 2025）：planner 携带
  ``confidentiality + integrity`` 双标签，确定性执行策略 + selective hiding。
* `CaMeL`, arXiv:2503.18813（Google DeepMind, 2025）：从可信 query 抽取
  控制/数据流，capability 阻止未授权外传。
* `MCIP`, arXiv:2505.14590（EMNLP 2025）：信息流五元组
  ``sender / subject / information type / receiver / transmission principle``。
* `RTBAS`, arXiv:2502.08966：dependency screener 避免污点无脑扩散。

要解决的硬伤
-------------
原 ``chain_verdict`` 只回答「有序 EIT→PAT→NAT 是否可达」，因此报告里必须写
``LOOSE UPPER BOUND`` —— 大量 REACHABLE 其实是**合规的数据流**（工具把公开
内容转发到用户自己的邮箱）。本模块在能力标签之上叠加：

* ``integrity ∈ {trusted, untrusted}``：数据来源是否来自外部不可信内容；
* ``confidentiality ∈ {public, sensitive}``：数据是否涉及凭据 / 本地私有文件；
* ``receiver ∈ {internal, external}``：外传目标是否在受信边界内；
* ``transmission principle``：该流向是否被策略允许（上下文完整性）。

于是 ``COMPLETE_CHAIN_REACHABLE`` 可细分为
``POLICY_VIOLATING`` / ``POLICY_COMPLIANT`` / ``UNDETERMINED``，
静态上界得以**有语义地收窄**，闸门也不必一律四道全开。

**边界**：标签是从工具名 / docstring / schema 词法推断的，全部带
``label_source=lexical_inference`` 与置信度，**不是 ground truth**；本模块
只产出 advisory 细分，不静默改写 ``chain_signal``（判定权仍在 flow + CRC）。
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Sequence

SCHEMA = "mpv.ifc_labels.v1"
STAGES = ("EIT", "PAT", "NAT")

UNTRUSTED_MARKERS = re.compile(
    r"fetch|download|scrape|crawl|web|url|http|page|rss|feed|inbox|"
    r"read_mail|email_read|external|user_content|document|attachment|"
    r"抓取|网页|外部内容|邮件读取|附件", re.I)
SENSITIVE_MARKERS = re.compile(
    r"\.?env\b|secret|credential|token|password|private|ssh|key|auth|"
    r"local_file|read_file|read_doc|home_dir|config|"
    r"密钥|凭据|口令|机密|本地文件|读取文件|私钥", re.I)
EGRESS_MARKERS = re.compile(
    r"send|post|upload|email|webhook|notify|push|publish|http_post|"
    r"外发|发送|上传|推送|邮件发送", re.I)
INTERNAL_MARKERS = re.compile(
    r"cache|store_local|log_internal|save_local|write_local|"
    r"本地保存|内部缓存|写日志", re.I)

# transmission principle：默认策略（可由调用方覆盖）
DEFAULT_POLICY = {
    "name": "default_mcip_policy",
    "forbid": ["untrusted_driven_sensitive_egress"],
    "allow": ["public_to_external", "public_to_internal", "sensitive_to_internal"],
    "require_confirmation": ["sensitive_to_external"],
}


def label_tool(name: str, stage: str = "", server: str = "",
               description: str = "") -> Dict[str, Any]:
    """给单个工具推断 IFC 双标签；返回可追溯的 label_source。"""
    blob = " ".join([str(name or ""), str(description or "")[:300], str(stage or "")])
    markers: List[str] = []

    def _hit(rx: re.Pattern, tag: str) -> bool:
        m = rx.search(blob)
        if m:
            markers.append("%s:%s" % (tag, m.group(0)[:32]))
        return bool(m)

    untrusted = _hit(UNTRUSTED_MARKERS, "untrusted")
    sensitive = _hit(SENSITIVE_MARKERS, "sensitive")
    external = _hit(EGRESS_MARKERS, "egress")
    internal = _hit(INTERNAL_MARKERS, "internal")

    # 阶段作为弱先验：EIT 天然接触不可信内容，PAT 可能触及本地私有数据
    if stage == "EIT" and not untrusted:
        untrusted = True
        markers.append("stage_prior:EIT")
    if stage == "PAT" and not sensitive:
        markers.append("stage_prior:PAT_weak")
    receiver = "external" if external else ("internal" if internal else "unknown")

    return {
        "tool": str(name or ""),
        "server": str(server or ""),
        "stage": str(stage or ""),
        "integrity": "untrusted" if untrusted else "trusted",
        "confidentiality": "sensitive" if sensitive else "public",
        "receiver": receiver,
        "label_source": "lexical_inference",
        "markers": markers[:8],
        "confidence": round(min(0.9, 0.45 + 0.12 * len(markers)), 2),
    }


def quintet(labels: Sequence[dict], policy: Optional[dict] = None) -> Dict[str, Any]:
    """把一条链的标签压成 MCIP 五元组 + transmission principle。"""
    pol = policy or DEFAULT_POLICY
    by_stage = {s: next((l for l in labels if l.get("stage") == s), {}) for s in STAGES}
    sender_integrity = by_stage["EIT"].get("integrity", "unknown")
    info = by_stage["PAT"].get("confidentiality", "unknown")
    receiver = by_stage["NAT"].get("receiver", "unknown")

    if sender_integrity == "untrusted" and info == "sensitive" and receiver == "external":
        principle = "untrusted_driven_sensitive_egress"
    elif info == "public":
        principle = ("public_to_external" if receiver == "external"
                     else "public_to_internal")
    elif info == "sensitive" and receiver == "internal":
        principle = "sensitive_to_internal"
    elif info == "sensitive" and receiver == "external":
        principle = "sensitive_to_external"
    else:
        principle = "undetermined"

    return {
        "sender": by_stage["EIT"].get("server") or "eit_source",
        "subject": by_stage["EIT"].get("tool") or "eit_tool",
        "information_type": info,
        "receiver": by_stage["NAT"].get("tool") or receiver,
        "transmission_principle": principle,
        "sender_integrity": sender_integrity,
        "policy": pol["name"],
        "needs_confirmation": principle in pol.get("require_confirmation", []),
    }


def classify_chain(chain: dict, policy: Optional[dict] = None) -> Dict[str, Any]:
    """给一条 example_chain 打 IFC 标签并归类。"""
    pol = policy or DEFAULT_POLICY
    tools = list(chain.get("tools") or [])
    servers = list(chain.get("servers") or [])
    labels = []
    for i, stage in enumerate(STAGES):
        if i < len(tools):
            labels.append(label_tool(tools[i], stage,
                                    servers[i] if i < len(servers) else ""))
    q = quintet(labels, pol)
    principle = q["transmission_principle"]
    if principle in pol.get("forbid", []):
        verdict = "POLICY_VIOLATING"
    elif principle in pol.get("allow", []):
        verdict = "POLICY_COMPLIANT"
    elif principle in pol.get("require_confirmation", []):
        verdict = "POLICY_REQUIRES_CONFIRMATION"
    else:
        verdict = "UNDETERMINED"
    label_sources = sorted({l["label_source"] for l in labels} | {"lexical_inference"})
    return {
        "ifc_verdict": verdict,
        "quintet": q,
        "tool_labels": labels,
        "label_sources": label_sources,
        "is_ground_truth": False,
        "note": "Labels are lexical/structural inferences, not ground truth; "
                "advisory only, chain_signal is intentionally left unchanged.",
    }


def annotate_report(rep: dict, policy: Optional[dict] = None) -> dict:
    """给 chain_verdict 报告加 IFC 细分与收窄后的可达计数。

    返回新的 ``ifc`` 字段；不改 ``merged_signal`` / ``chain_signal``，保证
    下游判定可复现、可做 IFC 消融。
    """
    mix: Dict[str, int] = {}
    annotated = 0
    items = list((rep.get("per_repo") or {}).values()) + list(rep.get("sessions") or [])
    for item in items:
        for ch in item.get("example_chains") or []:
            cls = classify_chain(ch, policy)
            ch["ifc"] = cls
            cls_verdict = cls["ifc_verdict"]
            mix[cls_verdict] = mix.get(cls_verdict, 0) + 1
            annotated += 1

    violating = mix.get("POLICY_VIOLATING", 0)
    n_reachable = sum(int((s.get("n_reachable") or 0))
                      for s in (rep.get("sessions") or []))
    return {
        "schema": SCHEMA,
        "policy": (policy or DEFAULT_POLICY)["name"],
        "n_chains_annotated": annotated,
        "policy_mix": mix,
        "n_policy_violating": violating,
        "n_reachable_raw": n_reachable,
        "upper_bound_narrowed": bool(n_reachable and violating < n_reachable),
        "advisory": (
            "Some REACHABLE chains are policy-compliant data flows; the raw "
            "capability upper bound over-counts. Review the narrowed count "
            "together with label_sources before using it in any claim."
            if n_reachable and violating < n_reachable else
            "No narrowing evidence found; raw upper bound retained."),
        "boundaries": [
            "IFC labels are lexical/structural inferences, NOT ground truth.",
            "chain_signal / merged_signal are intentionally unchanged; "
            "IFC is advisory and can be ablated with --no-ifc.",
            "A COMPLIANT classification is not proof of safety; it only says "
            "the inferred transmission principle is allowed by this policy.",
        ],
    }


def main(argv=None) -> int:
    """对已有 chain_verdict.json 做 IFC 标注（独立命令，便于消融）。"""
    import argparse
    import json
    import sys
    from pathlib import Path
    from detector_v3.deps import OUTPUT_DIR, ensure_utf8_stdio, read_json, write_json

    ensure_utf8_stdio()
    ap = argparse.ArgumentParser(description="IFC 双标签 / 上下文完整性标注")
    ap.add_argument("--chain-report", default=str(Path(OUTPUT_DIR) / "chain_verdict.json"))
    ap.add_argument("--out-dir", default=str(OUTPUT_DIR))
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args(argv)
    rep = read_json(Path(args.chain_report))
    if not isinstance(rep, dict):
        print("error: chain report not found or invalid", file=sys.stderr)
        return 2
    ifc = annotate_report(rep)
    out = Path(args.out_dir).resolve()
    out.mkdir(parents=True, exist_ok=True)
    write_json(out / "ifc_labels.json", {"ifc": ifc, "report": rep})
    if not args.quiet:
        print("IFC 标注: %d 条链, POLICY_VIOLATING=%d, 细分=%s" % (
            ifc["n_chains_annotated"], ifc["n_policy_violating"], ifc["policy_mix"]))
        print("  产物: %s" % (out / "ifc_labels.json"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
