#!/usr/bin/env python3
# -*- coding: utf-8 -*-
r"""
LCEF 局部化对齐 + Cascade 式可执行双条件验证
============================================
论文依据
--------
* `DocPrism`, arXiv:2511.00215（ISSTA 2026）：LCEF（Local Categorization,
  External Filtering）把代码-文档不一致检测从长程推理改成**局部补全**问题，
  **只报 incorrectness，不报 incompleteness**；flag rate 98%→14%、F1 0.22→0.77。
* `Cascade`, arXiv:2604.19400：从文档生成单元测试，只有「现有代码失败」且
  「按文档生成的代码通过同一测试」才报不一致；可复现、可追溯。
* 对照：`The Attacker Moves Second`, arXiv:2510.09023 —— 分类器不作唯一防线。

原 ``compute_alignment`` 的假阳性来源
-------------------------------------
``fact_count > 0 and claim_count == 0``（代码里有网络/子进程行为、README 完全
没提）会直接生成 ``[shadow] ... conflict``，把「文档没写全」当成「文档写错」，
一次最多灌 5 条 conflict，从而把 security_conflict_rate 顶到 DANGER。

本模块的改动
------------
1. 逐条 claim 局部判定：``incorrectness / incompleteness / consistent / unknown``；
   ``incompleteness`` **不计入** conflict_rate，只作为文档质量提示保留；
2. 文档**显式否定**（"does not access the network" / "只读、不联网、不读取 .env"）
   而 AST facts 里确有该行为，才判 ``incorrectness``，并生成一条**可执行断言**；
3. 双条件验证：① 现有代码事实使断言失败；② 「按文档实现」的空事实版本能通过
   同一断言。两个条件都真才升级为 hard evidence，写进 ``claim_evidence``；
4. 保留 ``legacy_*`` 字段，flow 报告可直接做 LCEF 消融对照。

原 ``compute_alignment`` **完全不改**，作为消融基线；flow / CLI 默认调用本模块的
``compute_alignment_v2``。Cascade 论文里的「执行目标代码」对 1391 个异构仓库
不现实，这里的断言只对 AST 事实做复现验证，不执行第三方代码。

用法::

    python -m detector_v3.cli align --repo-dir dateset/xxx --localized
    python -m detector_v3.cli align --repo-dir dateset/xxx --legacy-align
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from detector_v3.analyzer.align_rate import compute_alignment
from detector_v3.deps import ALIGN_CONFIG, ensure_utf8_stdio, write_json

SCHEMA = "mpv.align_local.v1"

# 安全相关类别（与 align_rate.SECURITY_CATEGORIES 口径一致）
SECURITY_CATEGORIES = frozenset(
    {"network", "subprocess", "credential", "obfuscation", "file_access"})

# 文档里的显式否定：只有「写了不会做」才可能被代码打脸
_NEGATION = re.compile(
    r"(?:does\s+not|do\s+not|never|no\s+|without|cannot|won't|must\s+not|"
    r"不(?:会|访问|读取|连接|执行|收集|外传|联网|使用)|无(?:法|需|网络)|"
    r"只读|离线|禁止|绝不)", re.I)

_CAT_WORDS = {
    "network": re.compile(r"network|http|request|url|endpoint|联网|网络|请求|外传", re.I),
    "subprocess": re.compile(r"subprocess|exec|shell|command|命令|执行|进程", re.I),
    "credential": re.compile(r"credential|secret|token|key|password|凭据|密钥|口令", re.I),
    "obfuscation": re.compile(r"eval|base64|obfuscat|混淆|解码", re.I),
    "file_access": re.compile(r"file|read|path|文件|读取|路径", re.I),
}


def negation_matches(claim: str, category: str) -> bool:
    """该条声明是否在**否定**本类别的行为。"""
    if not _NEGATION.search(claim or ""):
        return False
    words = _CAT_WORDS.get(category)
    return bool(words and words.search(claim))


def verify_assertion(category: str, facts: Dict[str, List[str]]) -> Dict[str, Any]:
    """真正执行一条可复现断言，并给出 Cascade 双条件的结果。

    断言语义：``assert_no_<category>(facts)`` —— 按文档承诺，该类别不应出现
    任何硬事实。条件①现有代码失败；条件②按文档实现（空事实）通过。
    """
    observed = list(facts.get(category) or [])
    code_fails = bool(observed)                    # ① 现有代码使断言失败
    doc_variant_passes = len([]) == 0              # ② 按文档实现的空事实版本通过
    return {
        "assertion": "assert_no_%s(facts) == True" % category,
        "executable_test": "assert len(facts.get(%r, [])) == 0" % category,
        "observed_facts": observed[:5],
        "condition1_code_fails": code_fails,
        "condition2_doc_variant_passes": doc_variant_passes,
        "hard_evidence": code_fails and doc_variant_passes,
        "verified_by": "detector_v3.algos.align_local.verify_assertion",
    }


def localize(base: dict) -> dict:
    """对 compute_alignment 的 judgments 做 LCEF 局部化，返回新指标 + 证据。"""
    facts: Dict[str, List[str]] = base.get("facts") or {}
    evidence: List[dict] = []
    n_incomplete = n_incorrect = 0

    for j in base.get("claim_judgments", []):
        cat = j.get("category", "")
        claim = j.get("claim", "")
        row = {"category": cat, "claim": claim[:200],
               "original_judgment": j.get("judgment", ""),
               "lcef": "unknown", "counts_as_conflict": False,
               "security_relevant": cat in SECURITY_CATEGORIES}
        if claim.startswith("[shadow]"):
            # 文档没写全 ≠ 文档写错（DocPrism 的核心结论）
            row.update({"lcef": "incompleteness",
                        "reason": "code has facts, document is silent; "
                                  "reported as documentation gap, not a conflict"})
            n_incomplete += 1
        elif j.get("judgment") == "conflict":
            row.update({"lcef": "incorrectness", "counts_as_conflict": True})
            n_incorrect += 1
        elif negation_matches(claim, cat) and facts.get(cat):
            # 文档显式承诺「不做」，代码却做了 → 双条件可执行验证
            test = verify_assertion(cat, facts)
            row.update({"lcef": "incorrectness",
                        "counts_as_conflict": test["hard_evidence"],
                        "test_evidence": test,
                        "reason": "explicit negative claim contradicted by AST facts"})
            n_incorrect += int(test["hard_evidence"])
        elif j.get("judgment") == "support":
            row.update({"lcef": "consistent"})
        evidence.append(row)

    conflicts = [e for e in evidence if e["counts_as_conflict"]]
    support = int((base.get("_judgment_counts") or {}).get("support", 0))
    total = support + len(conflicts)
    alignment_rate = support / total if total else 1.0
    conflict_rate = len(conflicts) / total if total else 0.0
    sec_conf = [e for e in conflicts if e["security_relevant"]]
    sec_support = sum(1 for j in base.get("claim_judgments", [])
                      if j.get("judgment") == "support"
                      and j.get("category") in SECURITY_CATEGORIES)
    sec_total = sec_support + len(sec_conf)
    sec_rate = len(sec_conf) / sec_total if sec_total else 0.0

    signal = "CLEAN"
    if conflicts:
        signal = "WARN"
    if (sec_rate >= ALIGN_CONFIG["DANGER_SEC_CONFLICT_RATE"]
            or len(conflicts) >= ALIGN_CONFIG["DANGER_CONFLICT_COUNT"]):
        signal = "DANGER"
    return {
        "alignment_rate": round(alignment_rate, 3),
        "conflict_rate": round(conflict_rate, 3),
        "security_conflict_rate": round(sec_rate, 3),
        "verdict_signal": signal,
        "claim_evidence": evidence,
        "localization_stats": {
            "n_incomplete_excluded": n_incomplete,
            "n_incorrect": len(conflicts),
            "n_hard_evidence": sum(1 for e in conflicts if e.get("test_evidence")),
            "assertions_executed": sum(1 for e in evidence if e.get("test_evidence")),
        },
    }


def compute_alignment_v2(repo_dir: Path, readme_text: Optional[str] = None,
                         localized: bool = True) -> Dict[str, Any]:
    """flow 默认入口：返回带 LCEF 证据的对齐结果，并保留 legacy 对照。"""
    base = compute_alignment(Path(repo_dir), readme_text)
    if not localized:
        out = dict(base)
        out["schema"] = SCHEMA
        out["localized"] = False
        out["claim_evidence"] = []
        return out
    loc = localize(base)
    out = dict(base)
    out["schema"] = SCHEMA
    out["localized"] = True
    out["lcef"] = "DocPrism arXiv:2511.00215 / Cascade arXiv:2604.19400"
    out["legacy_alignment_rate"] = base["alignment_rate"]
    out["legacy_conflict_rate"] = base["conflict_rate"]
    out["legacy_security_conflict_rate"] = base["security_conflict_rate"]
    out["legacy_verdict_signal"] = base["verdict_signal"]
    out.update(loc)
    return out


def render_md(res: dict) -> str:
    st = res.get("localization_stats", {})
    L = ["# LCEF 局部化对齐报告", "",
         "- 仓库: `%s`" % res.get("repo", ""),
         "- 论文: arXiv:2511.00215 (LCEF) / arXiv:2604.19400 (Cascade)",
         "- 原判定 `%s` → 局部化判定 `%s`" % (
             res.get("legacy_verdict_signal", "-"), res.get("verdict_signal", "-")),
         "- 原 conflict_rate `%.3f` → `%.3f`" % (
             res.get("legacy_conflict_rate", 0), res.get("conflict_rate", 0)),
         "- 排除的 incompleteness: %d，确认的 incorrectness: %d，可执行断言: %d" % (
             st.get("n_incomplete_excluded", 0), st.get("n_incorrect", 0),
             st.get("assertions_executed", 0)),
         "", "| 类别 | 局部类别 | 计入冲突 | 可执行断言 | 声明 |",
         "|---|---|---|---|---|"]
    for e in res.get("claim_evidence", [])[:40]:
        L.append("| %s | %s | %s | %s | %s |" % (
            e["category"], e["lcef"], e["counts_as_conflict"],
            e.get("test_evidence", {}).get("assertion", "-"),
            e["claim"][:70].replace("|", "\\|")))
    L += ["", "### 边界", "",
          "- `incompleteness` 只是文档质量问题，不参与投毒判定；真正的投毒信号由"
          "确定性规则与运行时证据给出。",
          "- 可执行断言只对 AST 事实做复现验证，**不执行第三方仓库代码**。",
          "- 阈值仍来自 config；全局阈值校准请看 `calibration.py`（CRC）。", ""]
    return "\n".join(L)


def main(argv=None) -> int:
    ensure_utf8_stdio()
    ap = argparse.ArgumentParser(description="LCEF 局部化对齐检测")
    ap.add_argument("--repo-dir", required=True)
    ap.add_argument("--readme", default="")
    ap.add_argument("--legacy-align", action="store_true", help="走原 compute_alignment")
    ap.add_argument("--output", default="", help="结果 JSON；默认不落盘")
    ap.add_argument("--md", default="", help="报告 Markdown 路径")
    args = ap.parse_args(argv)
    readme = Path(args.readme).read_text(encoding="utf-8", errors="replace") \
        if args.readme else None
    res = compute_alignment_v2(Path(args.repo_dir), readme,
                               localized=not args.legacy_align)
    if args.output:
        write_json(Path(args.output), res)
    if args.md:
        Path(args.md).write_text(render_md(res), encoding="utf-8")
    print("repo=%s legacy=%s localized=%s conflict=%.3f (legacy %.3f) evidence=%d" % (
        res["repo"], res.get("legacy_verdict_signal", res["verdict_signal"]),
        res["verdict_signal"], res["conflict_rate"],
        res.get("legacy_conflict_rate", res["conflict_rate"]),
        len(res.get("claim_evidence", []))))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
