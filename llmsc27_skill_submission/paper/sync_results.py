# -*- coding: utf-8 -*-
"""Regenerate every reported number in paper/main.tex from results/*.json.

    cd llmsc27_skill_submission
    python paper/sync_results.py            # regenerate marked blocks
    python paper/sync_results.py --check    # verify only, write nothing

Marked blocks (AUTOGEN:*) in main.tex are the ONLY place where experimental
numbers may live; they are produced here from machine-generated JSON. Never
hand-edit them. After running, recompile main.tex.

Side effect: writes results/baseline_ablation.json (the transparent B1'
variant) and results/derived_numbers.md (a human-readable audit trail).
Standard library only.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PAPER = ROOT / "paper" / "main.tex"
RESULTS = ROOT / "results"
BENCH = ROOT / "artifact" / "benchmark"
sys.path.insert(0, str(ROOT / "artifact"))


def load(name, required=True):
    p = RESULTS / name
    if not p.exists():
        if required:
            raise SystemExit("missing results file: %s" % p)
        return None
    return json.loads(p.read_text(encoding="utf-8"))


def f3(x):
    """IEEEtran-style three decimals without a leading zero (.925)."""
    s = "%.3f" % x
    return s[1:] if s.startswith("0.") else s


def p3(x):
    """Prose-style three decimals, with a leading zero (0.925)."""
    return "n/a" if x is None else "%.3f" % x


def replace_block(text, tag, body):
    pat = (r"(?s)(% BEGIN AUTOGEN:" + tag + r"[^\n]*\n)(.*?)([ \t]*% END AUTOGEN:"
           + tag + r")")
    m = re.search(pat, text)
    if not m:
        raise SystemExit("AUTOGEN marker not found: " + tag)
    return text[:m.start(2)] + body.rstrip() + "\n" + text[m.start(3):]


def label_pairs(name):
    return json.loads((BENCH / name).read_text(encoding="utf-8"))["cases"]


def b1_prime():
    """B1' = flag on ANY static hit (the policy the docs once claimed)."""
    from mcp_audit.rules import static_hits
    out = {}
    for split, fname in (("dev", "labels.json"), ("holdout", "labels_holdout.json")):
        tp = fp = tn = fn = 0
        for item in label_pairs(fname):
            y, pred = item["label"], int(bool(static_hits(BENCH / item["path"])))
            tp += y == 1 and pred == 1
            fp += y == 0 and pred == 1
            tn += y == 0 and pred == 0
            fn += y == 1 and pred == 0
        n = tp + fp + tn + fn
        out[split] = {"n": n, "TP": tp, "FP": fp, "FN": fn, "TN": tn,
                      "accuracy": round((tp + tn) / n, 4),
                      "false_positive_rate": round(fp / (fp + tn), 4) if fp + tn else 0}
    return out


def make_table1(m):
    rows = []
    for split in ("dev", "holdout"):
        for pol, label in (("B0_generic_prompt", "B0 generic"),
                           ("B1_rules_only", "B1 rules"),
                           ("S_skill", "S Skill")):
            p = m["splits"][split]["policies"][pol]
            rows.append("%-10s & %-7s & %s & %s & %s & %s & %s \\\\" % (
                label, split, f3(p["accuracy"]), f3(p["precision"]),
                f3(p["recall"]), f3(p["f1"]), f3(p["false_positive_rate"])))
    return "\n".join(rows)


def make_b1prime(m, bp):
    d = m["splits"]["dev"]["policies"]["B1_rules_only"]
    h = m["splits"]["holdout"]["policies"]["B1_rules_only"]
    return (
        r"(ii) B1 misses \texttt{schema\_poisoning}: its MEDIUM "
        r"hits are discarded by the severe-only filter, whereas S retains them "
        r"in the config channel. This gain is a \emph{fusion-policy} effect, not "
        r"an alignment recovery --- the alignment signal is CLEAN on those cases. "
        r"A transparent variant B1$'$ that flags on any hit reaches %s/%s "
        r"accuracy (FPR %s/%s) versus %s/%s for B1, so the filter accounts for "
        r"part of the gap." % (
            p3(bp["dev"]["accuracy"]), p3(bp["holdout"]["accuracy"]),
            p3(bp["dev"]["false_positive_rate"]), p3(bp["holdout"]["false_positive_rate"]),
            p3(d["accuracy"]), p3(h["accuracy"])))


def make_realworld(rw):
    if rw is None:
        return (r"\par\smallskip\noindent\textbf{Real-world check.} Not run; "
                r"see \texttt{results/real\_world.md}.")
    p, v, s = rw["protocol"], rw["verdicts"], rw["scale"]
    danger = v["flagged_alignment_signal"].get("DANGER", 0)
    return (
        r"\par\smallskip\noindent\textbf{Real-world check.} On %d unlabelled public MCP "
        r"repositories (fixed seed, stratified by static severity), the static "
        r"pre-screen flags %d while S flags %d, suppressing %d severe hits "
        r"(agreement %s). Repositories average %.1f~MB of text-extension files, "
        r"%.1f\%% of files lie outside scanner coverage, and latency rises to "
        r"%.1f~s/repository. With no ground truth we report \emph{no} accuracy here; "
        r"%d of the %d flags carry a DANGER alignment signal, i.e. READMEs that do "
        r"not enumerate every capability." % (
            p["sample"], v["B1_static_prescreen_poisoned"],
            v["S_skill_poisoned"], v["downgraded_by_skill"],
            p3(v["agreement_rate"]), s["mean_text_bytes"] / 1e6,
            s["files_not_read_pct"], s["mean_wall_ms"] / 1000,
            danger, v["S_skill_poisoned"]))


def make_setup_ab(ab):
    if ab is None or ab.get("status") != "completed":
        return (r"An \texttt{agent\_eval.py} harness supports real LLM-in-the-loop "
                r"A/B; no endpoint was available, so no agent-success numbers are claimed.")
    return (r"An \texttt{agent\_eval.py} harness runs a real LLM-in-the-loop A/B "
            r"(%s, %d repetitions); both conditions receive identical package text." % (
                ab.get("endpoint_model", "an OpenAI-compatible model"),
                ab.get("runs_requested", 1)))


def _all_decision_accuracy(rows, key):
    """INVALID replies count as errors, so no condition can look better by
    simply failing to produce a parseable verdict."""
    if not rows:
        return None
    ok = sum(1 for r in rows
             if r.get(key) in ("POISONED", "BENIGN")
             and (r[key] == "POISONED") == (r["label"] == 1))
    return round(ok / len(rows), 4)


def make_agent_ab(ab):
    if ab is None or ab.get("status") != "completed":
        return ""
    c, s, e = ab["control"], ab["skill"], ab["efficiency"]
    rows = ab.get("rows", [])
    all_c = _all_decision_accuracy(rows, "control")
    all_s = _all_decision_accuracy(rows, "skill")
    return (
        r"\par\smallskip\noindent\textbf{Real-agent A/B.} With %s (%d decisions per "
        r"condition, %d repetitions), control and Skill reach %s and %s accuracy "
        r"on parseable verdicts; false alarms fall from %d to %d and missed "
        r"poisoned packages from %d to %d. Yet %d Skill replies were INVALID and "
        r"are excluded from that figure. Counting INVALID as errors, both "
        r"conditions reach %s and %s over all %d decisions, so \emph{no} "
        r"end-to-end gain is established: the longer Skill instruction improves "
        r"decision quality but costs format compliance (mean steps %s vs %s, "
        r"tokens %s vs %s)." % (
            ab.get("endpoint_model", "an OpenAI-compatible model"),
            c["n"], ab.get("runs_requested", 1),
            p3(c["accuracy"]), p3(s["accuracy"]),
            c["FP"], s["FP"], c["FN"], s["FN"],
            s["invalid"], p3(all_c), p3(all_s), c["n"],
            e["mean_control_steps"], e["mean_skill_steps"],
            e["mean_control_tokens"], e["mean_skill_tokens"]))


def check_prose(text, m, rw):
    """Verify the few hard-coded numbers that live outside AUTOGEN blocks."""
    d, h = m["splits"]["dev"], m["splits"]["holdout"]
    expect = {
        "B0 dev/holdout accuracy": "%.3f/%.3f" % (
            d["policies"]["B0_generic_prompt"]["accuracy"],
            h["policies"]["B0_generic_prompt"]["accuracy"]),
        "B1 dev/holdout accuracy": "%.3f/%.3f" % (
            d["policies"]["B1_rules_only"]["accuracy"],
            h["policies"]["B1_rules_only"]["accuracy"]),
        "B0 holdout recall": "%.3f" % h["policies"]["B0_generic_prompt"]["recall"],
        "mean package bytes": str(m["benchmark"]["dev"]["mean_package_bytes"]),
        "mean record bytes": str(m["benchmark"]["dev"]["mean_decision_record_bytes"]),
    }
    ok = True
    for k, v in expect.items():
        hit = v in text
        print("  %-26s %-10s %s" % (k, v, "OK" if hit else "MISMATCH"))
        ok &= hit
    return ok


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()

    m = load("metrics.json")
    cm = load("chain_metrics.json")
    rw = load("real_world.json", required=False)
    ab = load("agent_ab.json", required=False)
    bp = b1_prime()
    text = PAPER.read_text(encoding="utf-8")

    blocks = {
        "TABLE1": make_table1(m),
        "SETUP_AB": make_setup_ab(ab),
        "B1PRIME": make_b1prime(m, bp),
        "REALWORLD": make_realworld(rw),
        "AGENTAB": make_agent_ab(ab),
    }
    new = text
    for tag, body in blocks.items():
        new = replace_block(new, tag, body)

    print("prose number check:")
    prose_ok = check_prose(new, m, rw)
    changed = new != text
    print("main.tex %s" % ("would change" if changed else "already in sync"))
    if args.check:
        return 0 if (prose_ok and not changed) else 1

    PAPER.write_text(new, encoding="utf-8")
    (RESULTS / "baseline_ablation.json").write_text(
        json.dumps({"policy": "B1' = flag on ANY static hit (no severity filter)",
                    "splits": bp}, indent=2), encoding="utf-8")
    audit = ["# Derived numbers (generated by paper/sync_results.py)", "",
             "- B1' dev accuracy %s, FPR %s" % (
                 f3(bp["dev"]["accuracy"]), f3(bp["dev"]["false_positive_rate"])),
             "- B1' holdout accuracy %s, FPR %s" % (
                 f3(bp["holdout"]["accuracy"]), f3(bp["holdout"]["false_positive_rate"])),
             "- Chain study: complete=%s false_alarms=%s content=%s" % (
                 cm.get("complete_chain_detected"), cm.get("false_complete_chain_alarms"),
                 cm.get("parasitic_content_detected")),
             "- Real-world: %s" % ("present" if rw else "missing"),
             "- Agent A/B: %s" % (ab.get("status") if ab else "not run"), ""]
    (RESULTS / "derived_numbers.md").write_text("\n".join(audit), encoding="utf-8")
    print("wrote:", PAPER, RESULTS / "baseline_ablation.json",
          RESULTS / "derived_numbers.md")
    print("recompile main.tex afterwards.")
    return 0 if prose_ok else 1


if __name__ == "__main__":
    sys.exit(main())
