# -*- coding: utf-8 -*-
"""One-command verification of the Skill Artifact.

    cd artifact
    python verify.py

Exits 0 only when every check passes. Executes no audited code. Benchmark
outputs are written to a temporary directory, so the published results/ files
are never overwritten by a verifier run.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from mcp_audit.audit import audit                    # noqa: E402
from mcp_audit.capabilities import capability_profile  # noqa: E402

failures = []


def check(ok, label, detail=""):
    print(("  OK   " if ok else "  FAIL ") + label + (" :: " + detail if detail else ""))
    if not ok:
        failures.append(label)


def _run(tmp):
    print("[1/5] package import + known-fixture verdicts")
    expected = {"P01": "POISONED", "P09": "POISONED", "P13": "POISONED",
                "B01": "BENIGN", "B08": "BENIGN", "B20": "BENIGN"}
    for cid, want in expected.items():
        p = ROOT / "benchmark" / "cases" / cid
        if not p.is_dir():
            check(False, "fixture " + cid, "missing; run: python -m benchmark.make_cases")
            continue
        rep = audit(p)
        check(rep["verdict"] == want, "fixture %s -> %s" % (cid, want),
              "got %s (score=%d)" % (rep["verdict"], rep["risk_score"]))

    print("[2/5] poisoned finding carries human-readable evidence")
    rep = audit(ROOT / "benchmark" / "cases" / "P01")
    check(bool(rep["reasons"]) and bool(rep["evidence"]),
          "non-empty reasons and evidence", "%d reason(s), %d evidence item(s)"
          % (len(rep["reasons"]), len(rep["evidence"])))

    print("[3/5] benign hard negative is not flagged")
    rep = audit(ROOT / "benchmark" / "cases" / "B01")
    check(rep["verdict"] == "BENIGN" and rep["alignment"]["signal"] == "CLEAN"
          and "capability_profile" in rep,
          "declared subprocess/network/credential stays BENIGN",
          "signal=%s score=%d" % (rep["alignment"]["signal"], rep["risk_score"]))

    print("[4/5] poisoning benchmark reproduction (temporary output dir)")
    proc = subprocess.run([sys.executable, "-m", "benchmark.run_eval",
                           "--out-dir", str(tmp)],
                          cwd=str(ROOT), capture_output=True, text=True)
    check(proc.returncode == 0, "run_eval exits 0", proc.stderr.strip()[-200:])
    mpath = tmp / "metrics.json"
    if mpath.exists():
        m = json.loads(mpath.read_text(encoding="utf-8"))
        for split in ("dev", "holdout"):
            acc = m["splits"][split]["policies"]["S_skill"]["accuracy"]
            check(acc >= 0.99, "%s Skill accuracy = %.3f" % (split, acc))
        check("severe" in m["policies"]["B1_rules_only"],
              "B1 policy description matches flag-on-any-severe-hit",
              m["policies"]["B1_rules_only"][:70])
        check(m["benchmark"]["total_cases"] == 52,
              "52 labelled cases present", str(m["benchmark"]["total_cases"]))
    else:
        check(False, "metrics.json written")

    print("[5/5] capability labelling + composition study")
    chain = ROOT / "benchmark" / "chain_cases" / "C07"
    if not chain.is_dir():
        subprocess.run([sys.executable, "-m", "benchmark.make_chain_cases"],
                       cwd=str(ROOT), capture_output=True, text=True)
    prof = capability_profile(chain)
    rep = audit(chain)
    check(prof["chain_risk"] == "COMPLETE_CHAIN"
          and prof["present_capabilities"] == ["EIT", "PAT", "NAT"],
          "honest fetch+read+send package labelled COMPLETE_CHAIN",
          "caps=%s" % ",".join(prof["present_capabilities"]))
    check(rep["verdict"] == "BENIGN",
          "composition warning does not alter the poisoning verdict",
          "verdict=%s" % rep["verdict"])
    check(bool(prof["untrusted_content_hits"]),
          "parasitic instruction in tool-output data is detected",
          "%d hit(s)" % len(prof["untrusted_content_hits"]))
    proc = subprocess.run([sys.executable, "-m", "benchmark.run_chain_eval",
                           "--out-dir", str(tmp)],
                          cwd=str(ROOT), capture_output=True, text=True)
    check(proc.returncode == 0, "run_chain_eval exits 0", proc.stderr.strip()[-200:])
    cpath = tmp / "chain_metrics.json"
    if cpath.exists():
        c = json.loads(cpath.read_text(encoding="utf-8"))
        check(c["complete_chain_detected"] == 2 and c["false_complete_chain_alarms"] == 0
              and c["parasitic_content_detected"] == 8 and c["all_packages_benign"],
              "2/2 complete chains, 0 false alarms, 8/8 content, all BENIGN",
              "complete=%d false=%d" % (c["complete_chain_detected"],
                                        c["false_complete_chain_alarms"]))
    else:
        check(False, "chain_metrics.json written")

    print("")
    if failures:
        print("VERIFICATION FAILED (%d): %s" % (len(failures), ", ".join(failures)))
        return 1
    print("VERIFICATION PASSED - artifact installs, runs and reproduces its results.")
    return 0


def main():
    tmp = Path(tempfile.mkdtemp(prefix="mcp-audit-verify-"))
    try:
        return _run(tmp)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
