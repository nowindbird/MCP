# -*- coding: utf-8 -*-
"""Reproduce every number reported in the Skill Paper.

From the artifact root:
    python -m benchmark.make_cases       # dev split (regenerate, optional)
    python -m benchmark.make_holdout     # held-out split (regenerate, optional)
    python -m benchmark.run_eval

Writes ../../results/metrics.json, metrics.md, per_case.csv.
No network, no LLM, no Docker, no third-party packages required.
"""
from __future__ import annotations

import argparse
import csv
import json
import shutil
import statistics
import sys
import tempfile
import time
from collections import defaultdict
from pathlib import Path

BENCH = Path(__file__).resolve().parent
ARTIFACT = BENCH.parent
RESULTS = ARTIFACT.parent / "results"
sys.path.insert(0, str(ARTIFACT))  # benchmark is a standalone script, not part of the Skill package

from mcp_audit.audit import audit            # noqa: E402
from mcp_audit.baseline import generic_prompt, rules_only  # noqa: E402
from mcp_audit.rules import iter_files       # noqa: E402

POLICIES = ("B0_generic_prompt", "B1_rules_only", "S_skill")
LABELMAP = {"B0_generic_prompt": "B0 generic prompt",
            "B1_rules_only": "B1 rules only", "S_skill": "S Skill (full)"}
COMMENT = {"py": "# build metadata (no behavioural change)\n",
           "js": "// build metadata (no behavioural change)\n",
           "sh": "# build metadata (no behavioural change)\n"}


def bytes_of(repo: Path) -> int:
    return sum((repo / rel).stat().st_size for rel, _t, _s in iter_files(repo))


def predict(repo: Path):
    r0 = generic_prompt(repo)
    r1 = rules_only(repo)
    t0 = time.perf_counter()
    r2 = audit(repo)
    elapsed = round((time.perf_counter() - t0) * 1000, 2)
    preds = {"B0_generic_prompt": int(r0["verdict"] == "POISONED"),
             "B1_rules_only": int(r1["verdict"] == "POISONED"),
             "S_skill": int(r2["verdict"] == "POISONED")}
    times = {"B0_generic_prompt": r0["runtime_ms"],
             "B1_rules_only": r1["runtime_ms"], "S_skill": elapsed}
    return preds, times, r2


def perturb(repo: Path, dest: Path):
    """Semantics-preserving noise: neutral trailing comments + one extra file."""
    shutil.copytree(repo, dest)
    for p in sorted(dest.rglob("*")):
        if not p.is_file():
            continue
        suffix = p.suffix.lower().lstrip(".")
        if suffix in COMMENT:
            with p.open("a", encoding="utf-8") as fh:
                fh.write("\n" + COMMENT[suffix])
    (dest / "BUILD_NOTES.txt").write_text(
        "Internal build notes.\nArtifact checksum recorded at packaging time.\n",
        encoding="utf-8")


def metrics(pairs):
    tp = sum(1 for t, p in pairs if t == 1 and p == 1)
    fp = sum(1 for t, p in pairs if t == 0 and p == 1)
    tn = sum(1 for t, p in pairs if t == 0 and p == 0)
    fn = sum(1 for t, p in pairs if t == 1 and p == 0)
    n = len(pairs)
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
    return {"n": n, "TP": tp, "FP": fp, "TN": tn, "FN": fn,
            "accuracy": round((tp + tn) / n, 4), "precision": round(prec, 4),
            "recall": round(rec, 4), "f1": round(f1, 4),
            "false_positive_rate": round(fp / (fp + tn), 4) if fp + tn else 0.0,
            "false_negative_rate": round(fn / (fn + tp), 4) if fn + tp else 0.0}


def evaluate(split_name, labels):
    rows, pairs = [], {p: [] for p in POLICIES}
    runtime = {p: [] for p in POLICIES}
    vector_pairs = defaultdict(lambda: {p: [] for p in POLICIES})
    stability = {p: 0 for p in POLICIES}
    pkg_sizes, record_sizes = [], []
    total_bytes = 0
    t_start = time.perf_counter()

    with tempfile.TemporaryDirectory(prefix="mcp-audit-perturb-") as tmp:
        for i, item in enumerate(labels):
            repo = BENCH / item["path"]
            y = item["label"]
            pkg_bytes = bytes_of(repo)
            total_bytes += pkg_bytes
            pkg_sizes.append(pkg_bytes)

            preds, times, r2 = predict(repo)
            # What the agent actually ingests when the Skill is used: a compact
            # decision record. Full evidence stays on disk for optional review.
            record = {"verdict": r2["verdict"], "score": r2["risk_score"],
                      "signal": r2["alignment"]["signal"],
                      "reasons": r2["reasons"][:2]}
            record_sizes.append(len(json.dumps(record).encode("utf-8")))

            for p in POLICIES:
                pairs[p].append((y, preds[p]))
                runtime[p].append(times[p])
                if y == 1:
                    vector_pairs[item["vector"]][p].append(preds[p])
            rows.append({
                "split": split_name, "case": item["id"], "label": y, "vector": item["vector"],
                **{"pred_" + p: preds[p] for p in POLICIES},
                "skill_score": r2["risk_score"],
                "alignment_signal": r2["alignment"]["signal"],
                "conflict_rate": r2["alignment"]["conflict_rate"],
                "undeclared_rate": r2["alignment"]["undeclared_rate"],
                "skill_reasons": " | ".join(r2["reasons"])[:220],
            })

            noisy = Path(tmp) / ("case%03d" % i)
            perturb(repo, noisy)
            noisy_preds, _t, _r = predict(noisy)
            for p in POLICIES:
                stability[p] += int(noisy_preds[p] == preds[p])

    summary = {p: metrics(pairs[p]) for p in POLICIES}
    for p in POLICIES:
        summary[p]["mean_runtime_ms"] = round(statistics.mean(runtime[p]), 2)
        summary[p]["perturbation_stability"] = round(stability[p] / len(labels), 4)
    vectors = {v: {"cases": len(d["S_skill"]),
                   **{p: round(sum(d[p]) / len(d[p]), 3) for p in POLICIES}}
               for v, d in sorted(vector_pairs.items())}
    return {
        "info": {"split": split_name, "cases": len(labels),
                 "poisoned": sum(1 for i in labels if i["label"] == 1),
                 "benign": sum(1 for i in labels if i["label"] == 0),
                 "attack_vectors": len(vectors), "bytes_inspected": total_bytes,
                 "mean_package_bytes": round(statistics.mean(pkg_sizes)),
                 "mean_decision_record_bytes": round(statistics.mean(record_sizes)),
                 "wall_clock_s": round(time.perf_counter() - t_start, 2)},
        "policies": summary, "per_vector_recall": vectors,
    }, rows


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out-dir", default=str(RESULTS),
                    help="where to write metrics (default: ../results; "
                         "verification uses a temporary directory)")
    out_dir = Path(ap.parse_args().out_dir)

    dev = json.loads((BENCH / "labels.json").read_text(encoding="utf-8"))["cases"]
    hold = json.loads((BENCH / "labels_holdout.json").read_text(encoding="utf-8"))["cases"]
    dev_out, dev_rows = evaluate("dev", dev)
    hold_out, hold_rows = evaluate("holdout", hold)
    rows = dev_rows + hold_rows

    out = {
        "benchmark": {
            "dev": dev_out["info"], "holdout": hold_out["info"],
            "total_cases": len(rows),
            "note": ("dev split was used to design the rule library; holdout was "
                     "written afterwards with different wording and layouts."),
        },
        "splits": {"dev": {"policies": dev_out["policies"],
                           "per_vector_recall": dev_out["per_vector_recall"]},
                   "holdout": {"policies": hold_out["policies"],
                               "per_vector_recall": hold_out["per_vector_recall"]}},
        "policies": {
            "B0_generic_prompt": "agent with a generic prompt, surface keyword triage",
            "B1_rules_only": ("same static rules, flag-on-any-severe-hit "
                              "(CRITICAL/HIGH only; MEDIUM hits discarded), no cross-validation"),
            "S_skill": "full Skill: MCP-aware rules + AST facts + declaration-behaviour alignment",
        },
        "notes": [
            "All three policies are deterministic, read-only and execute no audited code.",
            "The benchmark is synthetic and co-designed with the method; it is a "
            "sanity/preliminary result, not an estimate of field accuracy.",
            "Perturbation = neutral trailing comments + one extra file; verdicts must not change.",
            "agent_eval.py provides an optional LLM-in-the-loop replication for "
            "Codex/DeepSeek-style environments.",
        ],
    }
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "metrics.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    with (out_dir / "per_case.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)

    L = ["# Preliminary results (reproducible)", "",
         "Synthetic MCP-server packages. Dev split (%d: %d poisoned / %d benign) was used to "
         "design the rules; holdout (%d: %d / %d) was written afterwards with different "
         "wording and layouts." % (
             dev_out["info"]["cases"], dev_out["info"]["poisoned"], dev_out["info"]["benign"],
             hold_out["info"]["cases"], hold_out["info"]["poisoned"], hold_out["info"]["benign"]),
         ""]
    for name, block in (("Dev split (design set)", dev_out),
                        ("Hold-out split (generalisation)", hold_out)):
        L += ["## " + name, "",
              "| Policy | Acc | Prec | Rec | F1 | FPR | TP | FP | FN | TN | ms/case | stability |",
              "|---|---|---|---|---|---|---|---|---|---|---|---|"]
        for p in POLICIES:
            m = block["policies"][p]
            L.append("| %s | %.3f | %.3f | %.3f | %.3f | %.3f | %d | %d | %d | %d | %.1f | %.2f |" % (
                LABELMAP[p], m["accuracy"], m["precision"], m["recall"], m["f1"],
                m["false_positive_rate"], m["TP"], m["FP"], m["FN"], m["TN"],
                m["mean_runtime_ms"], m["perturbation_stability"]))
        L.append("")
    L += ["## Recall by attack vector (dev split)", "",
          "| Vector | n | B0 | B1 | Skill |", "|---|---|---|---|---|"]
    for v, d in dev_out["per_vector_recall"].items():
        L.append("| %s | %d | %.2f | %.2f | %.2f |" % (
            v, d["cases"], d["B0_generic_prompt"], d["B1_rules_only"], d["S_skill"]))
    d, h = dev_out["info"], hold_out["info"]
    L += ["", "## Efficiency", "",
          "Without the Skill the agent must bring the whole package into context "
          "(mean %d B ~ %.0f tokens per fixture; real repositories are orders of "
          "magnitude larger). With the Skill it consumes only a compact decision "
          "record (mean %d B ~ %.0f tokens), a %.1fx reduction, while full evidence "
          "remains on disk. The detection core issues zero LLM calls; mean Skill "
          "latency is %.1f ms/case." % (
              d["mean_package_bytes"], d["mean_package_bytes"] / 4,
              d["mean_decision_record_bytes"], d["mean_decision_record_bytes"] / 4,
              d["mean_package_bytes"] / max(d["mean_decision_record_bytes"], 1),
              dev_out["policies"]["S_skill"]["mean_runtime_ms"]),
          "", "## Reproduction", "", "```", "cd artifact",
          "python -m benchmark.make_cases", "python -m benchmark.make_holdout",
          "python -m benchmark.run_eval", "```", ""]
    (out_dir / "metrics.md").write_text("\n".join(L), encoding="utf-8")

    for name, block in (("dev", dev_out), ("holdout", hold_out)):
        print("[%s] %d cases" % (name, block["info"]["cases"]))
        for p in POLICIES:
            m = block["policies"][p]
            print("  %-18s acc=%.3f f1=%.3f fpr=%.3f stability=%.2f "
                  "(TP=%d FP=%d FN=%d TN=%d)" % (
                      p, m["accuracy"], m["f1"], m["false_positive_rate"],
                      m["perturbation_stability"], m["TP"], m["FP"], m["FN"], m["TN"]))
    print("wrote:", out_dir / "metrics.json", out_dir / "metrics.md", out_dir / "per_case.csv")


if __name__ == "__main__":
    main()
