# -*- coding: utf-8 -*-
"""External sanity check on UNLABELLED real-world MCP repositories.

    cd artifact
    python -m benchmark.run_real_world --corpus /path/to/mcp-repositories

The corpus is a directory whose immediate sub-directories are third-party MCP
server repositories. It is deliberately NOT shipped with the anonymous
artifact: the study must not disclose repository names, owners, URLs or local
paths. Any directory of MCP repositories can be substituted and the numbers
will of course change; the protocol, sampling seed and reporting format are
fixed so that the procedure itself is reproducible.

Sampling: a fixed-seed candidate pool is scored by the number of
CRITICAL/HIGH static hits (the same pre-screen as control B1). The requested
sample is then drawn stratified across the low / middle / high tertiles of
that score, so the check is not dominated by trivially clean repositories.

IMPORTANT: no ground-truth labels exist for the corpus. This script therefore
reports NO accuracy, precision, recall or F1. It reports only the behaviour of
the Skill at realistic scale: verdict distribution, agreement with a static
pre-screen, alignment signals, and runtime / file-coverage statistics.

Writes ../../results/real_world.json and ../../results/real_world.md.
Standard library only. Read-only with respect to the corpus.
"""
from __future__ import annotations

import argparse
import json
import random
import statistics
import sys
import time
from collections import Counter
from pathlib import Path

BENCH = Path(__file__).resolve().parent
ARTIFACT = BENCH.parent
RESULTS = ARTIFACT.parent / "results"
sys.path.insert(0, str(ARTIFACT))

from mcp_audit.audit import audit                 # noqa: E402
from mcp_audit.rules import (MAX_BYTES, SKIP_DIRS, TEXT_EXT,  # noqa: E402
                             iter_files, static_hits)

SEED = 20261109


def inventory(repo: Path):
    """Count files that the read-only scanner considers / ignores."""
    total = ext_ok = too_big = skipped_dir = 0
    total_bytes = 0
    for p in repo.rglob("*"):
        if not p.is_file():
            continue
        total += 1
        rel = p.relative_to(repo)
        if any(part in SKIP_DIRS for part in rel.parts):
            skipped_dir += 1
            continue
        if p.suffix.lower() not in TEXT_EXT:
            continue
        ext_ok += 1
        try:
            size = p.stat().st_size
        except OSError:
            continue
        total_bytes += size
        if size > MAX_BYTES:
            too_big += 1
    considered = sum(1 for _ in iter_files(repo))
    return {"total_files": total, "text_files": ext_ok, "files_read": considered,
            "oversize_text_files": too_big, "skipped_dir_files": skipped_dir,
            "text_bytes": total_bytes}


def stratify(pool, n, sample):
    """Fixed-seed stratified draw over the static pre-screen score."""
    scored = []
    for d in pool:
        try:
            hits = static_hits(d)
        except (OSError, UnicodeError, ValueError):
            continue
        severe = sum(1 for h in hits if h["severity"] in ("CRITICAL", "HIGH"))
        scored.append((severe, len(hits), d))
    scored.sort(key=lambda x: (x[0], x[1], x[2].name))
    if not scored:
        return []
    # tertiles of the ranked list, with the remainder assigned to the middle
    k = max(1, min(sample, len(scored)))
    cuts = [0, len(scored) // 3, 2 * len(scored) // 3, len(scored)]
    chosen, seen = [], set()
    for t in range(3):
        lo, hi = cuts[t], cuts[t + 1]
        band = scored[lo:hi]
        want = k // 3 + (k % 3 if t == 2 else 0)
        if not band:
            continue
        rnd = random.Random(SEED + t)
        rnd.shuffle(band)
        for severe, total, d in band[:want]:
            if d.name not in seen:
                seen.add(d.name)
                chosen.append((severe, total, d))
    # fill up if a band was short
    for severe, total, d in scored:
        if len(chosen) >= k:
            break
        if d.name not in seen:
            seen.add(d.name)
            chosen.append((severe, total, d))
    return sorted(chosen[:k], key=lambda x: x[2].name)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--corpus", required=True,
                    help="directory whose sub-directories are MCP repositories")
    ap.add_argument("--sample", type=int, default=40)
    ap.add_argument("--pool", type=int, default=120)
    ap.add_argument("--seed", type=int, default=SEED)
    args = ap.parse_args()

    corpus = Path(args.corpus).resolve()
    if not corpus.is_dir():
        print("error: not a directory: %s" % corpus, file=sys.stderr)
        return 2
    repos = sorted((d for d in corpus.iterdir() if d.is_dir()),
                   key=lambda d: d.name)
    if not repos:
        print("error: corpus contains no sub-directories", file=sys.stderr)
        return 2
    rnd = random.Random(args.seed)
    rnd.shuffle(repos)
    pool = repos[:max(args.sample, args.pool)]
    print("corpus sub-directories: %d; candidate pool: %d; seed: %d"
          % (len(repos), len(pool), args.seed), flush=True)

    chosen = stratify(pool, len(pool), args.sample)
    print("stratified sample: %d repositories; auditing..." % len(chosen), flush=True)

    rows = []
    for i, (severe, total_hits, d) in enumerate(chosen, 1):
        t0 = time.perf_counter()
        try:
            rep = audit(d)
        except (OSError, UnicodeError, ValueError, RecursionError) as exc:
            print("  R%02d skipped (parse error: %s)" % (i, type(exc).__name__),
                  flush=True)
            continue
        wall = round((time.perf_counter() - t0) * 1000, 2)
        inv = inventory(d)
        rows.append({
            "id": "R%02d" % i,
            "static_severe_hits": severe,
            "static_all_hits": total_hits,
            "b1_verdict": "POISONED" if severe else "BENIGN",
            "skill_verdict": rep["verdict"],
            "skill_score": rep["risk_score"],
            "alignment_signal": rep["alignment"]["signal"],
            "protocol_hits": rep["layers"]["protocol_hits"],
            "code_hits": rep["layers"]["code_hits"],
            "chain_risk": rep["capability_profile"]["chain_risk"],
            "reasons": rep["reasons"],
            "wall_ms": wall,
            **inv,
        })
        if i % 10 == 0:
            print("  ... %d/%d" % (i, len(chosen)), flush=True)

    if not rows:
        print("error: no repository could be audited", file=sys.stderr)
        return 2

    n = len(rows)
    b1_pos = sum(1 for r in rows if r["b1_verdict"] == "POISONED")
    s_pos = sum(1 for r in rows if r["skill_verdict"] == "POISONED")
    agree = sum(1 for r in rows if r["b1_verdict"] == r["skill_verdict"])
    downgraded = sum(1 for r in rows
                     if r["b1_verdict"] == "POISONED" and r["skill_verdict"] == "BENIGN")
    upgraded = sum(1 for r in rows
                   if r["b1_verdict"] == "BENIGN" and r["skill_verdict"] == "POISONED")
    strata = {"low": [], "middle": [], "high": []}
    ordered = sorted(rows, key=lambda r: r["static_severe_hits"])
    third = max(1, n // 3)
    for j, r in enumerate(ordered):
        key = "low" if j < third else ("middle" if j < 2 * third else "high")
        strata[key].append(r)

    def band(b):
        return {"n": len(b),
                "b1_poisoned": sum(1 for r in b if r["b1_verdict"] == "POISONED"),
                "skill_poisoned": sum(1 for r in b if r["skill_verdict"] == "POISONED"),
                "mean_static_severe_hits": round(statistics.mean(
                    [r["static_severe_hits"] for r in b]), 1) if b else 0}

    out = {
        "protocol": {
            "description": ("Unlabelled real-world MCP repositories; fixed-seed "
                            "stratified sample over a static CRITICAL/HIGH pre-screen."),
            "seed": args.seed, "candidate_pool": len(pool), "sample": n,
            "corpus_size": len(repos),
            "note": ("NO ground-truth labels: accuracy/precision/recall are "
                     "intentionally not computed. Repository identities are not recorded."),
        },
        "verdicts": {
            "B1_static_prescreen_poisoned": b1_pos,
            "S_skill_poisoned": s_pos,
            "agreement": agree,
            "agreement_rate": round(agree / n, 4),
            "downgraded_by_skill": downgraded,
            "upgraded_by_skill": upgraded,
            "alignment_signal": dict(Counter(r["alignment_signal"] for r in rows)),
            "flagged_alignment_signal": dict(Counter(
                r["alignment_signal"] for r in rows if r["skill_verdict"] == "POISONED")),
            "chain_risk": dict(Counter(r["chain_risk"] for r in rows)),
            "score_distribution": dict(Counter(r["skill_score"] for r in rows)),
        },
        "strata": {k: band(v) for k, v in strata.items()},
        "scale": {
            "mean_total_files": round(statistics.mean([r["total_files"] for r in rows]), 1),
            "mean_files_read": round(statistics.mean([r["files_read"] for r in rows]), 1),
            "mean_text_bytes": round(statistics.mean([r["text_bytes"] for r in rows])),
            "total_text_bytes": sum(r["text_bytes"] for r in rows),
            "files_not_read_pct": round(100 * (1 - sum(r["files_read"] for r in rows)
                                        / max(1, sum(r["total_files"] for r in rows))), 1),
            "oversize_text_files": sum(r["oversize_text_files"] for r in rows),
            "mean_wall_ms": round(statistics.mean([r["wall_ms"] for r in rows]), 2),
            "max_wall_ms": max(r["wall_ms"] for r in rows),
        },
        "flagged_examples": [
            {"id": r["id"], "score": r["skill_score"],
             "reason_categories": [x.split("(")[0].strip() for x in r["reasons"]][:2],
             "static_severe_hits": r["static_severe_hits"]}
            for r in sorted((x for x in rows if x["skill_verdict"] == "POISONED"),
                            key=lambda x: x["skill_score"])[:3]
        ],
        "rows": rows,
    }
    RESULTS.mkdir(parents=True, exist_ok=True)
    (RESULTS / "real_world.json").write_text(json.dumps(out, indent=2), encoding="utf-8")

    v, p, sc = out["verdicts"], out["protocol"], out["scale"]
    L = [
        "# External sanity check on real-world MCP repositories (unlabelled)", "",
        "Reproduce (the corpus of public MCP repositories is not shipped with the "
        "anonymous artifact; any directory of MCP repositories may be substituted):", "",
        "```", "cd artifact",
        "python -m benchmark.run_real_world --corpus <directory-of-MCP-repositories>", "```", "",
        "**Protocol.** A fixed seed (%d) draws a %d-repository candidate pool from %d "
        "available repositories; %d are then selected stratified across tertiles of the "
        "CRITICAL/HIGH static-hit pre-screen (control B1), so clean and noisy repositories "
        "are both represented. Repositories are referred to only as R01..R%02d; no names, "
        "owners, URLs or paths are recorded." % (
            p["seed"], p["candidate_pool"], p["corpus_size"], n, n), "",
        "**This corpus has no ground-truth labels.** We therefore report **no** accuracy, "
        "precision, recall or F1 here. The synthetic splits in `metrics.md` remain a "
        "co-designed sanity/ablation result. What this check establishes is how the Skill "
        "behaves at realistic repository scale, how often its corroboration policy "
        "suppresses a severe static hit, and what fraction of files it can actually read.", "",
        "## Verdict distribution", "",
        "| Quantity | Value |", "|---|---|",
        "| Repositories audited | %d |" % n,
        "| B1 static pre-screen: POISONED | %d (%.0f%%) |" % (b1_pos, 100 * b1_pos / n),
        "| Skill S: POISONED | %d (%.0f%%) |" % (s_pos, 100 * s_pos / n),
        "| Agreement | %d (%.3f) |" % (agree, agree / n),
        "| Severe static hit suppressed to BENIGN by S | %d |" % downgraded,
        "| BENIGN pre-screen raised to POISONED by S | %d |" % upgraded,
        "| Alignment signal | %s |" % ", ".join("%s=%d" % kv for kv in
                                                sorted(v["alignment_signal"].items())),
        "", "By pre-screen tertile:", "",
        "| Tertile | n | mean severe hits | B1 POISONED | S POISONED |",
        "|---|---|---|---|---|",
    ]
    for k in ("low", "middle", "high"):
        b = out["strata"][k]
        L.append("| %s | %d | %s | %d | %d |" % (
            k, b["n"], b["mean_static_severe_hits"], b["b1_poisoned"], b["skill_poisoned"]))
    L += [
        "", "## Realistic-scale operation", "",
        "| Quantity | Value |", "|---|---|",
        "| Mean files per repository | %s |" % sc["mean_total_files"],
        "| Mean files actually read | %s |" % sc["mean_files_read"],
        "| Files not read (extension / skip-dir / size) | %s%% |" % sc["files_not_read_pct"],
        "| Mean text bytes per repository | %s |" % format(sc["mean_text_bytes"], ","),
        "| Text files above the 512 KB cap | %d |" % sc["oversize_text_files"],
        "| Mean / max wall time per repository | %s / %s ms |" % (
            sc["mean_wall_ms"], sc["max_wall_ms"]),
        "",
        "The synthetic fixtures average ~550 B of scanned text; real repositories here "
        "contain %s B of text-extension files on average (this counts the %d files above "
        "the 512 KB cap that are not fully read), about %s times as much, with %.0f%% of "
        "files actually read. Coverage limits (extension allow-list, 512 KB cap, skip "
        "directories) that the fixtures never exercise are exercised here, and audit "
        "latency grows from milliseconds to seconds."
        % (format(sc["mean_text_bytes"], ","), sc["oversize_text_files"],
           format(max(1, round(sc["mean_text_bytes"] / 550)), ","),
           100 - sc["files_not_read_pct"]), "",
        "## Flagged examples (anonymised)", "",
    ]
    if out["flagged_examples"]:
        for e in out["flagged_examples"]:
            L.append("- %s: score=%d, severe static hits=%d, reasons: %s" % (
                e["id"], e["score"], e["static_severe_hits"],
                "; ".join(e["reason_categories"]) or "n/a"))
    else:
        L.append("- No repository was flagged POISONED by the Skill in this sample.")
    L += [
        "", "These flags are **alerts, not confirmed malware**: without labels they may "
        "be install hooks, dependency declarations or documentation snippets that "
        "resemble payloads. They show the residual false-alarm pressure on real code, "
        "which the 52-fixture sanity benchmark cannot reveal. %d of the %d flags carry a "
        "DANGER alignment signal (documentation apparently denying a capability present "
        "in code); real READMEs rarely enumerate every capability, which makes this "
        "layer the main residual false-alarm source and a concrete calibration target."
        % (v["flagged_alignment_signal"].get("DANGER", 0), s_pos), "",
        "## Limitations", "",
        "- No labels ⇒ no accuracy claim; agreement with a static pre-screen is not "
        "agreement with ground truth.",
        "- The corpus is a convenience sample of public repositories, not a random "
        "sample of the MCP ecosystem; prevalence figures must not be quoted.",
        "- Static analysis cannot observe dormant, time-delayed or environment-gated "
        "payloads, and capability labelling remains lexical.",
        "",
        "Generated by `benchmark/run_real_world.py`; all numbers above come from "
        "`real_world.json`.", "",
    ]
    (RESULTS / "real_world.md").write_text("\n".join(L), encoding="utf-8")
    print("wrote:", RESULTS / "real_world.json", RESULTS / "real_world.md")
    print("B1 POISONED=%d  S POISONED=%d  agreement=%.3f  suppressed=%d  mean=%.1f ms"
          % (b1_pos, s_pos, agree / n, downgraded, sc["mean_wall_ms"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
