#!/usr/bin/env python3
# -*- coding: utf-8 -*-
r"""
证据引用核验 + dependent 告警归并
==================================
论文依据
--------
* `VulnSAGE`（2026）：LLM 的每个判决必须引用程序结构图中的关系（CLAIM
  中间表示），由结构检查器逐条核验；实测拒掉 89/97 个误报、保留 85/90
  个真缺陷。核心思想——**没有可核验引用的判决不算证据**。
* `LASAA / Using LLMs to Adjudicate Static-Analysis Alerts with Error
  Reduction Techniques`, arXiv:2607.09979：四类裁决 true / false /
  **dependent** / uncertain；dependent 把下游症状型告警归并到上游单一
  需要修改的点，是一种结构化的去重 + 分级。

与现有模块的关系
----------------
``security_level.compute_level()`` 产出的 evidence 目前是自由文本串，
无法机器核验。本模块提供两个**显式调用**的纯函数：

* :func:`audit_evidence` —— 检查每条抬档理由是否带有可解析的上游引用；
  无引用的抬档不参与定级（降级为 REVIEW 并记录原因）。
* :func:`merge_dependent` —— 把同一会话/同一可达链派生的下游参与者归并
  到上游单点，避免「一条链染红一片」；归并只降低重复计数，不抹掉证据。

默认不启用：``security_level.aggregate(..., evidence_audit=False)`` 时
产物与 v2 完全一致。启用后产物多出 ``evidence_audit`` / ``decision_kind``
字段，不改变既有字段含义。

引用格式
--------
抬档理由中至少出现一种可解析引用（正则）才算「可核验」：

* ``rule:<ID>``            —— 静态规则 / 命中 ID，如 ``rule:M5``
* ``pattern:<ID>``         —— 模式 ID
* ``path:<相对路径>``       —— 文件路径
* ``chain:<a>-><b>``       —— 组合链边
* ``seq:<index>``          —— 运行时序列位置
* ``monitor:<verdict>``    —— 监控判定（须配合 observed 来源）
* ``repo:<name>``          —— 仓库名
* ``source:<name>``        —— 上游产物名（scan_summary.csv 等）

空泛的理由（如 ``"static scan hits"``）不算引用；这类理由在 v2 中照常
参与定级，在审计开启后会被标为 unverified 并从抬档中剔除。
"""
from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

SCHEMA = "mpv.evidence_audit.v1"

_REF_PATTERNS = {
    "rule": re.compile(r"\brule:([A-Za-z0-9_.\-]+)"),
    "pattern": re.compile(r"\bpattern:([A-Za-z0-9_.\-]+)"),
    "path": re.compile(r"\bpath:([^\s;，。]+)"),
    "chain": re.compile(r"\bchain:([A-Za-z0-9_\-]+->[A-Za-z0-9_\-]+)"),
    "seq": re.compile(r"\bseq:(\d+)"),
    "monitor": re.compile(r"\bmonitor:([A-Za-z_]+)"),
    "repo": re.compile(r"\brepo:([A-Za-z0-9_.\-]+)"),
    "source": re.compile(r"\bsource:([A-Za-z0-9_.\-]+)"),
}

# 字段值引用（弱于 rule:/path:，但可回溯到 merged 的具体字段，仍算可核验）。
# v2 的 evidence 是自由文本，大量形如 static=malicious / chain=REACHABLE /
# crit>=1 / 1 paths/1 gate-blocks；若一律判为无引用会让审计失去区分度。
_FIELD_REF = re.compile(
    r"\b(static|align|flow|chain|session|monitor|session-level)\s*=\s*"
    r"([A-Za-z0-9_.\-]+)|\b(crit|high|paths|blocks|causal)\s*(?:>=|=)\s*(\d+)",
    re.IGNORECASE)
_STRONG_KINDS = {"rule", "pattern", "path", "chain", "seq", "repo", "source"}


# 这些理由在 v2 中是自由文本，不含结构化引用；审计开启后视为 unverified。
# 列出是为了让「降级」可解释，而不是静默丢弃。
_KNOWN_GENERIC = (
    "static scan hits",
    "align/flow review signal",
    "chain=REACHABLE (intra)",
    "monitor=WARN",
)


def parse_refs(text: str) -> List[Tuple[str, str]]:
    """从一条理由中解析出所有可核验引用，返回 ``[(kind, value), ...]``。

    ``rule:/path:/chain:`` 等是强引用（指向具体上游对象）；
    ``static=malicious`` / ``crit>=1`` 等是字段值引用（可回溯到 merged
    字段）。两者都算可核验，但 ``evidence_strength`` 会标注差异。
    """
    out: List[Tuple[str, str]] = []
    for kind, rx in _REF_PATTERNS.items():
        for m in rx.finditer(str(text or "")):
            out.append((kind, m.group(1)))
    for m in _FIELD_REF.finditer(str(text or "")):
        key = (m.group(1) or m.group(3) or "field").lower()
        val = m.group(2) if m.group(2) is not None else m.group(4)
        out.append(("field", "%s=%s" % (key, val)))
    return sorted(set(out))


def audit_evidence(merged: dict, evidence: Sequence[str],
                   demote_to: str = "REVIEW") -> dict:
    """核验每条抬档理由的引用；无引用的高危抬档降级。

    参数 ``evidence`` 是 ``compute_level()`` 返回的 evidence 列表。返回
    对象含：``verified`` / ``unverified`` 理由表、``decision_kind``
    （``verified`` / ``dependent`` / ``unverified``）和最终可信等级。

    降级规则：任何 ``HIGH_RISK`` / ``MALICIOUS`` 理由若无引用，则从
    ``levels`` 中移除该理由对应的档位，最高只允许 ``demote_to``。
    ``REVIEW`` 及以下理由不拦截（它们本就是「需人工看」）。
    """
    verified: List[dict] = []
    unverified: List[dict] = []
    for reason in evidence:
        refs = parse_refs(reason)
        kinds = {k for k, _ in refs}
        strength = ("strong" if kinds & _STRONG_KINDS
                    else "field" if kinds else "none")
        item = {"reason": str(reason),
                "refs": [{"kind": k, "value": v} for k, v in refs],
                "strength": strength}
        if refs:
            verified.append(item)
        else:
            unverified.append(item)

    original = str(merged.get("security_level") or "UNKNOWN").upper()
    rank = {"UNKNOWN": 0, "LOW_RISK": 1, "REVIEW": 2,
            "HIGH_RISK": 3, "MALICIOUS": 4}

    # VulnSAGE 式核验：达到高危必须有**至少一条**可解析的上游引用支撑，
    # 与理由措辞无关。空泛理由即使写着 "static scan hits" 也不能独自撑起
    # HIGH_RISK；反之只要有一条带 rule:/path:/chain: 的理由即可成立。
    high_tier = rank.get(original, 0) >= rank["HIGH_RISK"]
    high_reasons = [e for e in unverified] if (high_tier and not verified) else []

    effective = original
    if high_reasons and rank.get(effective, 0) > rank.get(demote_to, 2):
        effective = demote_to

    kind = "verified" if not high_reasons else "unverified"
    return {
        "schema": SCHEMA,
        "decision_kind": kind,
        "level_before": original,
        "level_after": effective,
        "demoted": effective != original,
        "verified": verified,
        "unverified": unverified,
        "note": (
            "audited against structured upstream references; "
            "unreferenced high-tier claims cannot raise the level"
        ),
    }


def merge_dependent(rows: Sequence[dict],
                    session_key: str = "session_signal") -> List[dict]:
    """把同一会话派生的下游告警归并到上游单点。

    判定为 dependent 的条件（同时满足）：
    1. 两个仓库的 ``session_signal`` 相同且非 NONE/UNAVAILABLE；
    2. 等级相同且为 HIGH_RISK 或 MALICIOUS；
    3. 下游仓库自身没有独立高危旁证（``static_crit < 1``、
       ``align_signal`` 非 DANGER、``monitor_verdict`` 非 MALICIOUS、
       ``causal_paths == 0``）。

    归并结果：保留「上游」那条（静态命中数更高者，平手取字典序小者）的
    原等级；其余标 ``decision_kind=dependent``、``level_after=REVIEW``，
    并在 ``dependent_on`` 写明归并到谁。**不修改原字典**，返回新列表。
    """
    out = [dict(r) for r in rows]
    rank = {"UNKNOWN": 0, "LOW_RISK": 1, "REVIEW": 2,
            "HIGH_RISK": 3, "MALICIOUS": 4}
    groups: Dict[str, List[int]] = {}
    for i, r in enumerate(out):
        sig = str(r.get(session_key) or "").upper()
        lv = str(r.get("security_level") or "").upper()
        if sig in ("", "NONE", "UNAVAILABLE"):
            continue
        if rank.get(lv, 0) < rank["HIGH_RISK"]:
            continue
        groups.setdefault(sig, []).append(i)

    def _own_high(r: dict) -> bool:
        try:
            crit = int(float(r.get("static_crit") or 0))
        except (TypeError, ValueError):
            crit = 0
        try:
            causal = int(float(r.get("causal_paths") or 0))
        except (TypeError, ValueError):
            causal = 0
        return (crit >= 1
                or str(r.get("align_signal") or "").upper() == "DANGER"
                or str(r.get("monitor_verdict") or "").upper() == "MALICIOUS"
                or causal > 0)

    for sig, idxs in groups.items():
        if len(idxs) < 2:
            continue
        # 已有自身独立证据的仓库不参与归并（它是真上游）
        primaries = [i for i in idxs if _own_high(out[i])]
        dependents = [i for i in idxs if not _own_high(out[i])]
        if not primaries or not dependents:
            continue
        primary = max(primaries, key=lambda i: (
            int(float(out[i].get("static_crit") or 0) or 0),
            -idxs.index(i)))
        for i in dependents:
            out[i]["decision_kind"] = "dependent"
            out[i]["level_before"] = out[i].get("security_level")
            out[i]["level_after"] = "REVIEW"
            out[i]["security_level"] = "REVIEW"
            out[i]["dependent_on"] = out[primary].get("repo", "")
            out[i]["evidence"] = str(out[i].get("evidence", "")).rstrip(" ;") + \
                "; dependent on %s in session %s (deduplicated)" % (
                    out[primary].get("repo", ""), sig)
    return out


def render_md(audit: dict) -> str:
    """把核验结果渲染成可贴报告的 Markdown 片段。"""
    lines = [
        "## 证据引用核验",
        "",
        "- 裁决类型：**%s**" % audit["decision_kind"],
        "- 等级：%s → %s %s" % (
            audit["level_before"], audit["level_after"],
            "（已降级）" if audit["demoted"] else ""),
        "- 可核验引用：%d 条；不可核验：%d 条" % (
            len(audit["verified"]), len(audit["unverified"])),
    ]
    for item in audit["unverified"]:
        lines.append("  - 无引用：%s" % item["reason"][:90])
    return "\n".join(lines) + "\n"


def main(argv=None) -> int:
    """命令行入口：核验 security_level.csv 的证据引用并归并 dependent。"""
    import argparse
    import csv
    import sys
    from pathlib import Path

    ap = argparse.ArgumentParser(
        description="证据引用核验 + dependent 告警归并")
    ap.add_argument("--security-csv", default="")
    ap.add_argument("--out-dir", default="")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args(argv)

    if not args.security_csv or not Path(args.security_csv).is_file():
        print("error: --security-csv FILE required", file=sys.stderr)
        return 2

    out_rows = []
    with Path(args.security_csv).open(encoding="utf-8-sig", newline="") as fh:
        for r in csv.DictReader(fh):
            ev = [x for x in str(r.get("evidence") or "").split(";") if x.strip()]
            audit = audit_evidence(r, ev)
            r["decision_kind"] = audit["decision_kind"]
            r["audit_level_before"] = audit["level_before"]
            r["audit_demoted"] = audit["demoted"]
            if audit["demoted"]:
                r["security_level"] = audit["level_after"]
            r["evidence_audit"] = audit["decision_kind"]
            r["evidence_strength"] = ";".join(
                sorted({v["strength"] for v in audit["verified"]})) or "none"
            r["_audit_detail"] = audit
            out_rows.append(r)

    out_rows = merge_dependent(out_rows)

    if args.out_dir:
        out = Path(args.out_dir)
        out.mkdir(parents=True, exist_ok=True)
        import json
        clean_rows = [{k: v for k, v in r.items() if k != "_audit_detail"}
                      for r in out_rows]
        (out / "evidence_audit.json").write_text(
            json.dumps(clean_rows, ensure_ascii=False, indent=2), encoding="utf-8")
        (out / "evidence_audit.md").write_text(
            "\n\n".join("### %s\n%s" % (r.get("repo", "?"),
                                        render_md(r["_audit_detail"]))
                        for r in out_rows), encoding="utf-8")
    if not args.quiet:
        for r in out_rows:
            print("%s -> %s (%s)" % (r.get("repo", "?"),
                  r.get("security_level", ""), r.get("decision_kind", "")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
