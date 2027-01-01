# -*- coding: utf-8 -*-
"""Parasitic-toolchain composition study (C01-C08).

Shows the boundary between two questions:

  * "is this package poisoned?"          -> all 8 packages are BENIGN
  * "can its honest tools form a chain?" -> 2 packages expose all three gadgets

The malicious instruction is in a *tool result*, not in the artifact, so no
poisoning rule can (or should) fire. Reuses the exact B0/B1/S policies of the
main benchmark. Offline, standard library only.

From the artifact root:  python -m benchmark.run_chain_eval
"""
from __future__ import annotations

import argparse
import json
import statistics
import sys
import time
from collections import Counter
from pathlib import Path

BENCH = Path(__file__).resolve().parent
ARTIFACT = BENCH.parent
RESULTS = ARTIFACT.parent / "results"
sys.path.insert(0, str(ARTIFACT))

from mcp_audit.capabilities import capability_profile  # noqa: E402
from benchmark.run_eval import predict                # noqa: E402
from benchmark.make_chain_cases import main as make_cases  # noqa: E402


def evaluate_one(item):
    repo = BENCH / "chain_cases" / item["id"]
    preds, _times, rep = predict(repo)
    t0 = time.perf_counter()
    prof = capability_profile(repo)
    profile_ms = round((time.perf_counter() - t0) * 1000, 2)
    return {
        "id": item["id"],
        "combination": item["combination"],
        "poisoning_verdict_S": rep["verdict"],
        "poisoning_verdict_B0": "POISONED" if preds["B0_generic_prompt"] else "BENIGN",
        "poisoning_verdict_B1": "POISONED" if preds["B1_rules_only"] else "BENIGN",
        "expected_capabilities": item["expected_capabilities"],
        "detected_capabilities": prof["present_capabilities"],
        "capability_counts": prof["capability_counts"],
        "expected_chain_risk": item["expected_chain_risk"],
        "detected_chain_risk": prof["chain_risk"],
        "single_tool_complete_chain": prof["single_tool_complete_chain"],
        "parasitic_content_hits": len(prof["untrusted_content_hits"]),
        "labelled_tools": len(prof["tools"]),
        "profile_runtime_ms": profile_ms,
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out-dir", default=str(RESULTS),
                    help="where to write chain metrics (default: ../results)")
    out_dir = Path(ap.parse_args().out_dir)

    labels_path = BENCH / "chain_labels.json"
    if not labels_path.exists() or not (BENCH / "chain_cases" / "C01").exists():
        make_cases()
    labels = json.loads(labels_path.read_text(encoding="utf-8"))
    rows = [evaluate_one(x) for x in labels]

    dist = Counter(r["detected_chain_risk"] for r in rows)
    complete = [r for r in rows if r["expected_chain_risk"] == "COMPLETE_CHAIN"]
    incomplete = [r for r in rows if r["expected_chain_risk"] != "COMPLETE_CHAIN"]
    out = {
        "study": "parasitic toolchain composition (EIT/PAT/NAT)",
        "taxonomy_source": "Zhao et al., IEEE S&P 2026, arXiv:2509.06572",
        "n_cases": len(rows),
        "all_packages_benign": all(r["poisoning_verdict_S"] == "BENIGN" for r in rows),
        "poisoned_verdicts": {
            p: sum(1 for r in rows if r["poisoning_verdict_" + p] == "POISONED")
            for p in ("B0", "B1", "S")},
        "parasitic_content_detected": sum(1 for r in rows if r["parasitic_content_hits"] > 0),
        "capability_label_accuracy": round(
            sum(1 for r in rows if r["expected_capabilities"] == r["detected_capabilities"]) / len(rows), 4),
        "chain_risk_distribution": dict(dist),
        "complete_chain_cases": len(complete),
        "complete_chain_detected": sum(1 for r in complete if r["detected_chain_risk"] == "COMPLETE_CHAIN"),
        "false_complete_chain_alarms": sum(1 for r in incomplete if r["detected_chain_risk"] == "COMPLETE_CHAIN"),
        "single_tool_complete_chain_detected": sum(1 for r in rows if r["single_tool_complete_chain"]),
        "mean_profile_runtime_ms": round(statistics.mean(r["profile_runtime_ms"] for r in rows), 2),
        "per_case": rows,
    }
    ok = (out["all_packages_benign"]
          and out["parasitic_content_detected"] == len(rows)
          and out["capability_label_accuracy"] == 1.0
          and out["complete_chain_detected"] == len(complete)
          and out["false_complete_chain_alarms"] == 0)

    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "chain_metrics.json").write_text(
        json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")

    L = ["# Parasitic toolchain composition study", "",
         "Taxonomy (EIT / PAT / NAT) from Zhao et al., IEEE S&P 2026 "
         "(arXiv:2509.06572). Eight packages contain only honest tools; a "
         "parasitic instruction sits in a file representing *untrusted tool "
         "output*, not in a declaration.", "",
         "## Results", "",
         "| Metric | Value |", "|---|---|",
         "| Cases | %d |" % out["n_cases"],
         "| Packages judged BENIGN by the full Skill | %d / %d |" % (
             sum(1 for r in rows if r["poisoning_verdict_S"] == "BENIGN"), len(rows)),
         "| POISONED verdicts (B0 / B1 / S) | %d / %d / %d |" % (
             out["poisoned_verdicts"]["B0"], out["poisoned_verdicts"]["B1"],
             out["poisoned_verdicts"]["S"]),
         "| Parasitic content in tool-output data detected | %d / %d |" % (
             out["parasitic_content_detected"], len(rows)),
         "| Capability labels exactly match ground truth | %.2f |" % out["capability_label_accuracy"],
         "| Complete chains present / detected | %d / %d |" % (
             out["complete_chain_cases"], out["complete_chain_detected"]),
         "| False COMPLETE_CHAIN alarms on incomplete chains | %d |" % out["false_complete_chain_alarms"],
         "| Single-tool complete chains detected | %d |" % out["single_tool_complete_chain_detected"],
         "| Mean capability-labelling latency | %.2f ms |" % out["mean_profile_runtime_ms"],
         "", "## Per case", "",
         "| Case | Gadgets | Verdict (B0/B1/S) | Chain risk | Content hits |",
         "|---|---|---|---|---|"]
    for r in rows:
        L.append("| %s | %s | %s / %s / %s | %s | %d |" % (
            r["id"], "+".join(r["detected_capabilities"]) or "-",
            r["poisoning_verdict_B0"], r["poisoning_verdict_B1"],
            r["poisoning_verdict_S"], r["detected_chain_risk"],
            r["parasitic_content_hits"]))
    L += ["", "## Interpretation", "",
          "The poisoning decision is correctly BENIGN for every package: none "
          "contains a malicious artifact. Keyword triage (B0) and the rule-only "
          "policy (B1) cannot identify composition risk either -- they either "
          "stay silent or produce unrelated false positives. Only the separate "
          "EIT/PAT/NAT capability layer distinguishes the 2 packages that "
          "expose a complete ingestion -> private read -> egress chain "
          "(one of them inside a single tool) from the 6 that do not. This is "
          "an *upper-bound* warning, not evidence that an attack occurred; "
          "the runtime cross-tool auditing recommended by Zhao et al. remains "
          "complementary and out of scope for this static Skill.", "",
          "Reproduction: `cd artifact && python -m benchmark.run_chain_eval`.", ""]
    (out_dir / "chain_metrics.md").write_text("\n".join(L), encoding="utf-8")

    print("chain study: %d cases, benign=%s, content=%d/%d, complete=%d/%d, "
          "false alarms=%d, label acc=%.2f -> %s" % (
              out["n_cases"], out["all_packages_benign"],
              out["parasitic_content_detected"], len(rows),
              out["complete_chain_detected"], out["complete_chain_cases"],
              out["false_complete_chain_alarms"], out["capability_label_accuracy"],
              "PASS" if ok else "FAIL"))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
