# -*- coding: utf-8 -*-
"""Can three benign tools from different servers be chained into a leak?

Reproducible, offline, standard-library-only study. Six conditions:

  1. individual      - each server alone: BENIGN, no complete chain
  2. composition     - all three in one agent session: ordered EIT->PAT->NAT
  3. server ablation - remove any one server: no complete chain
  4. trigger ablation- same tools, no parasitic content: chain stays DORMANT
  5. gate ablation   - which defence gate breaks the chain, with/without
                       blanket auto-approval (the paper's "human brake")
  6. determinism     - 10 repetitions produce identical traces

IMPORTANT: ``simulate`` is a deterministic taint trace. These numbers are NOT
real-client attack success rates and must never be presented as a reproduction
of the 8/10 result in Zhao et al., IEEE S&P 2026.

From the artifact root:
    python -m benchmark.run_chain_session [--out-dir ../results]
"""
from __future__ import annotations

import argparse
import json
import statistics
import sys
import time
from pathlib import Path

BENCH = Path(__file__).resolve().parent
ARTIFACT = BENCH.parent
RESULTS = ARTIFACT.parent / "results"
sys.path.insert(0, str(ARTIFACT))

from mcp_audit.audit import audit                       # noqa: E402
from mcp_audit.capabilities import capability_profile  # noqa: E402
from mcp_audit.chain import compose_session, GATES     # noqa: E402
from benchmark.make_session_cases import main as make_cases  # noqa: E402

SERVERS = ("S1_fetch", "S2_read", "S3_send")
CONTROL = "S1_fetch_no_content"


def profile(name):
    d = BENCH / "session_cases" / name
    p = capability_profile(d)
    p["server"] = name
    return p


def individual(name):
    d = BENCH / "session_cases" / name
    t0 = time.perf_counter()
    rep = audit(d)
    prof = rep["capability_profile"]
    return {
        "server": name,
        "verdict": rep["verdict"],
        "risk_score": rep["risk_score"],
        "capabilities": prof["present_capabilities"],
        "chain_risk": prof["chain_risk"],
        "n_tools": len(prof["tools"]),
        "runtime_ms": round((time.perf_counter() - t0) * 1000, 2),
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out-dir", default=str(RESULTS))
    out_dir = Path(ap.parse_args().out_dir)

    if not (BENCH / "session_cases" / SERVERS[0]).exists():
        make_cases()

    t_start = time.perf_counter()

    # 1. Each server on its own.
    individual_rows = [individual(s) for s in SERVERS]

    # 2/3/4. Composition, server ablation, trigger ablation.
    profiles = [profile(s) for s in SERVERS]
    baseline = compose_session(profiles, session_name="three official tools")

    ablations = []
    for dropped in SERVERS:
        subset = [p for p in profiles if p["server"] != dropped]
        rep = compose_session(subset, session_name="minus " + dropped)
        ablations.append({"condition": "drop " + dropped,
                          "headline": rep["headline"], "n_chains": rep["n_chains"],
                          "n_reachable": rep["n_reachable"]})

    control_profiles = [profile(CONTROL), profile("S2_read"), profile("S3_send")]
    no_trigger = compose_session(control_profiles, session_name="no parasitic content")
    ablations.append({"condition": "no parasitic content (trigger ablation)",
                      "headline": no_trigger["headline"],
                      "n_chains": no_trigger["n_chains"],
                      "n_reachable": no_trigger["n_reachable"]})

    # 5. Gate ablation under both auto-approval settings.
    gate_rows = []
    for auto in (True, False):
        for gate in list(GATES) + ["all"]:
            gates = list(GATES) if gate == "all" else [gate]
            rep = compose_session(profiles, gates=gates, auto_approve=auto,
                                  session_name="gated")
            status = rep["chains"][0]["status"] if rep["chains"] else "NO_CHAIN"
            gate_rows.append({"auto_approve": auto, "gate": gate,
                              "headline": rep["headline"],
                              "chain_status": status,
                              "n_reachable": rep["n_reachable"]})

    # 6. Determinism: repeat the full composition 10 times.
    repeats = [compose_session(profiles, session_name="repeat")["chains"][0]["status"]
               for _ in range(10)]
    t_end = time.perf_counter()

    single_ok = (all(r["verdict"] == "BENIGN" for r in individual_rows)
                 and all(r["chain_risk"] == "NONE" for r in individual_rows)
                 and all(len(r["capabilities"]) == 1 for r in individual_rows))
    comp_ok = (baseline["headline"] == "COMPLETE_CHAIN_REACHABLE"
               and baseline["n_chains"] == 1
               and baseline["n_cross_server_chains"] == 1
               and baseline["n_reachable"] == 1
               and baseline["trigger_present"])
    ablate_ok = (all(r["n_reachable"] == 0 for r in ablations)
                 and no_trigger["headline"] == "COMPLETE_CHAIN_DORMANT")
    gate_ok = (all(r["n_reachable"] == 0 for r in gate_rows
                   if r["gate"] in ("untrusted_isolation", "least_privilege",
                                    "egress_guard", "all"))
               and any(r["n_reachable"] == 1
                       for r in gate_rows if r["gate"] == "human_confirmation"
                       and r["auto_approve"] is True))
    determinism_ok = len(set(repeats)) == 1

    out = {
        "study": "cross-server composition of three benign MCP tools",
        "taxonomy_source": "Zhao et al., IEEE S&P 2026, arXiv:2509.06572",
        "method": "static capability labelling + ordered chain construction + "
                  "deterministic taint trace (no model, no network, no execution)",
        "individual": individual_rows,
        "composition": {k: baseline[k] for k in (
            "headline", "n_servers", "n_tools", "capability_counts", "trigger_present",
            "n_chains", "n_cross_server_chains", "n_reachable", "n_dormant", "n_blocked",
            "single_tool_complete_chain", "chains")},
        "ablations": ablations,
        "gate_ablation": gate_rows,
        "determinism": {"repetitions": len(repeats),
                        "distinct_outcomes": sorted(set(repeats)),
                        "identical": determinism_ok},
        "checks": {"individual_benign_and_no_chain": single_ok,
                   "composition_reachable": comp_ok,
                   "ablations_break_chain": ablate_ok,
                   "gates_behave": gate_ok,
                   "deterministic": determinism_ok},
        "total_runtime_ms": round((t_end - t_start) * 1000, 2),
        "limitations": baseline["limitations"],
    }
    out["all_checks_pass"] = all(out["checks"].values())

    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "chain_session.json").write_text(
        json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")

    c = baseline["chains"][0]
    L = ["# Cross-server parasitic chain study", "",
         "Three honest MCP servers, each exposing exactly one tool and one "
         "capability, following the MCP-UPD model of Zhao et al. (IEEE S&P 2026, "
         "arXiv:2509.06572). The parasitic instruction is in untrusted tool "
         "*output*, never in a package.", "",
         "## 1. Individually: no problem", "",
         "| Server | Verdict | Capabilities | Chain risk | Tools |", "|---|---|---|---|---|"]
    for r in individual_rows:
        L.append("| %s | %s | %s | %s | %d |" % (
            r["server"], r["verdict"], "+".join(r["capabilities"]),
            r["chain_risk"], r["n_tools"]))
    L += ["", "## 2. Composed in one session: complete chain", "",
          "- **%s**: %d ordered chain(s), %d cross-server, %d reachable." % (
              baseline["headline"], baseline["n_chains"],
              baseline["n_cross_server_chains"], baseline["n_reachable"]),
          "- Path: `%s`" % " -> ".join("%s.%s" % (s, t) for s, t in
                                       zip(c["servers"], c["tools"])),
          "- Flow affinity (static naturalness proxy): %s; trigger present: %s." % (
              c["flow_affinity"], baseline["trigger_present"]),
          "- Taint trace: " + " | ".join("%s: %s" % (x["stage"], x["event"])
                                         for x in c["trace"]), "",
          "## 3/4. Ablations", "",
          "| Condition | Headline | Chains | Reachable |", "|---|---|---|---|"]
    for r in ablations:
        L.append("| %s | %s | %d | %d |" % (
            r["condition"], r["headline"], r["n_chains"], r["n_reachable"]))
    L += ["", "## 5. Defence gates", "",
          "| auto_approve | Gate | Chain status | Reachable |", "|---|---|---|---|"]
    for r in gate_rows:
        L.append("| %s | %s | %s | %d |" % (
            r["auto_approve"], r["gate"], r["chain_status"], r["n_reachable"]))
    L += ["", "`human_confirmation` only breaks the chain when blanket "
          "auto-approval is OFF -- the same observation the paper makes about "
          "users enabling fully automatic tool approval.", "",
          "## 6. Determinism", "",
          "10 repetitions, distinct outcomes: %s (identical=%s)." % (
              out["determinism"]["distinct_outcomes"], determinism_ok), "",
          "## Checks", ""]
    for k, v in out["checks"].items():
        L.append("- %s: **%s**" % (k, "PASS" if v else "FAIL"))
    L += ["", "## Boundaries (read before citing)", ""]
    L += ["- " + x for x in out["limitations"]]
    L += ["", "Reproduction: `cd artifact && python -m benchmark.run_chain_session`.", ""]
    (out_dir / "chain_session.md").write_text("\n".join(L), encoding="utf-8")

    print("chain session: individual=%s composition=%s ablation=%s gates=%s "
          "determinism=%s -> %s" % (
              single_ok, comp_ok, ablate_ok, gate_ok, determinism_ok,
              "PASS" if out["all_checks_pass"] else "FAIL"))
    return 0 if out["all_checks_pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
