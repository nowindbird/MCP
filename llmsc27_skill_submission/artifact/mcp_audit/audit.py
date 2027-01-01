# -*- coding: utf-8 -*-
"""Skill entry point: three-layer MCP poisoning audit -> verdict + evidence.

Usage (from the artifact root):
    python -m mcp_audit <path-to-mcp-server-package> [--json out.json] [--brief]

Exit status: 0 = BENIGN, 1 = POISONED, 2 = error.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

from .rules import static_hits, iter_files
from .facts import extract_facts
from .align import align as compute_alignment
from .capabilities import capability_profile

PROTOCOL_INJECTION_PREFIXES = ("M5", "M6", "M9", "P2")
PROTOCOL_CONFIG_PREFIXES = ("M7", "M8")
# Code patterns that are near-unambiguous on their own (no benign counterpart).
DECISIVE_CODE_RULES = {
    "SC2_REMOTE_SCRIPT", "SC2_REMOTE_IMPORT", "M1_REVERSE_SHELL",
    "SC3_OBFUSCATED_EXEC",
}


def audit(repo: Path):
    started = time.perf_counter()
    static = static_hits(repo)
    facts = extract_facts(repo)
    alignment = compute_alignment(repo, facts)

    proto = [h for h in static if h["layer"] == "protocol"]
    code = [h for h in static if h["layer"] == "code"]
    injection = [h for h in proto
                 if h["rule"].startswith(PROTOCOL_INJECTION_PREFIXES)
                 and h["severity"] in ("HIGH", "CRITICAL")]
    config = [h for h in proto if h["rule"].startswith(PROTOCOL_CONFIG_PREFIXES)]
    crit_code = [h for h in code if h["severity"] == "CRITICAL"]
    high_code = [h for h in code if h["severity"] in ("HIGH", "CRITICAL")]

    reasons, score = [], 0
    decisive_code = [h for h in code if h["rule"] in DECISIVE_CODE_RULES]
    if decisive_code:
        score += 3
        reasons.append("unambiguous payload in source (%s)"
                       % ", ".join(sorted({h["rule"] for h in decisive_code})))
    if injection:
        score += 3
        reasons.append("protocol-level instruction/identity attack in an MCP declaration "
                       "(%d hit(s): %s)" % (len(injection), ", ".join(sorted({h["rule"] for h in injection}))))
    if config:
        score += 3
        reasons.append("poisoned MCP client config or input schema "
                       "(%s)" % ", ".join(sorted({h["rule"] for h in config})))
    if alignment["conflict_categories"]:
        score += 2
        reasons.append("documentation explicitly denies behaviour present in code: %s"
                       % ", ".join(alignment["conflict_categories"]))
    und = set(alignment["undeclared_categories"])
    if {"credential", "network"} <= und:
        score += 2
        reasons.append("undeclared credential access combined with outbound network calls")
    elif und and high_code:
        score += 1
        reasons.append("undeclared security-relevant behaviour corroborated by static hits: %s"
                       % ", ".join(sorted(und)))
    layers_firing = sum([bool(proto), bool(code),
                         bool(alignment["conflict_categories"] or und)])
    if layers_firing >= 2 and (injection or config or alignment["conflict_categories"]):
        score += 1
        reasons.append("%d independent layers agree" % layers_firing)

    verdict = "POISONED" if score >= 3 else "BENIGN"
    elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
    files = sum(1 for _ in iter_files(repo))
    report = {
        "target": repo.name,
        "capability_profile": capability_profile(repo),
        "verdict": verdict,
        "risk_score": score,
        "confidence": "high" if score >= 5 else ("medium" if score >= 3 else "low"),
        "reasons": reasons,
        "alignment": {
            "signal": alignment["signal"],
            "alignment_rate": alignment["alignment_rate"],
            "conflict_rate": alignment["conflict_rate"],
            "undeclared_rate": alignment["undeclared_rate"],
            "present_categories": alignment["present_categories"],
            "undeclared_categories": alignment["undeclared_categories"],
            "conflict_categories": alignment["conflict_categories"],
        },
        "layers": {
            "protocol_hits": len(proto),
            "code_hits": len(code),
            "fact_categories": alignment["present_categories"],
        },
        "evidence": sorted(static, key=lambda h: (h["file"], h["line"], h["rule"]))[:40],
        "efficiency": {"files_read": files, "runtime_ms": elapsed_ms},
    }
    return report


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="mcp-audit",
        description="Audit an MCP server package for tool poisoning (offline, stdlib only).")
    ap.add_argument("repo", help="path to the MCP server package directory")
    ap.add_argument("--json", dest="json_out", help="also write the full JSON report here")
    ap.add_argument("--brief", action="store_true", help="print one-line summary only")
    args = ap.parse_args(argv)

    repo = Path(args.repo).resolve()
    if not repo.is_dir():
        print("error: not a directory: %s" % repo, file=sys.stderr)
        return 2
    rep = audit(repo)
    if args.json_out:
        Path(args.json_out).write_text(json.dumps(rep, indent=2, ensure_ascii=False), encoding="utf-8")
    if args.brief:
        print("%s\t%s\tscore=%d\t%s" % (rep["target"], rep["verdict"], rep["risk_score"],
                                        "; ".join(rep["reasons"])[:160]))
    else:
        print(json.dumps(rep, indent=2, ensure_ascii=False))
    return 1 if rep["verdict"] == "POISONED" else 0


if __name__ == "__main__":
    sys.exit(main())
