# -*- coding: utf-8 -*-
"""Layer 4b: can *benign* tools be composed into a parasitic leakage chain?

Motivation. Zhao et al. ("Parasites in the Toolchain", IEEE S&P 2026,
arXiv:2509.06572) show that three individually honest, officially distributed
MCP tools -- fetch a web page, read a local file, send an email -- can be
chained inside one agent session into a privacy-leak path (MCP-UPD):

    parasitic ingestion (EIT) -> private access (PAT) -> network egress (NAT)

The malicious instruction arrives in a *tool result*, not in any package, so
no payload scanner can (or should) call these servers poisoned. Layer 4 of
this Skill labels capabilities but only asks whether all three labels are
present in one package. This module answers the stronger, more realistic
question: given the set of servers an agent may use in a session, is there an
*ordered* EIT->PAT->NAT path, is it triggerable, and which defence gate breaks
it?

Modelling decisions (kept deliberately conservative and explicit):

* Tools in one agent session share a *context bus*: any tool result enters the
  model context and may drive the next call. Static analysis can therefore
  only give an UPPER BOUND on reachability. Whether a particular model really
  composes the tools is a runtime property; we do NOT claim to predict it, and
  we do NOT reproduce the paper's 8/10 real-client success rate.
* Chains may span different servers. A single server exposing only EIT is not
  risky by itself; the risk appears at session composition time.
* A parasitic instruction in untrusted content is the TRIGGER. Capability
  triples without a trigger are DORMANT, not active leaks.
* Gates model the defences recommended by the paper: isolate untrusted
  content, least privilege on private reads, human confirmation before
  egress, and egress inspection. ``auto_approve`` mirrors the paper's
  observation that blanket auto-approval removes the human brake.
* ``simulate`` is a deterministic taint trace, not an empirical measurement:
  it propagates two booleans along the chain and never executes audited code,
  never performs network I/O, and never calls an LLM.

Standard library only. Read-only. This module NEVER changes the poisoning
verdict: a BENIGN package may expose a reachable chain.

CLI (from the artifact root):
    python -m mcp_audit.chain DIR [DIR ...] [--gates isolate,least_privilege]
    python -m mcp_audit.chain DIR [DIR ...] --require-confirmation --json out.json
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from itertools import islice, product
from pathlib import Path

CAP_ORDER = ("EIT", "PAT", "NAT")

# Short name -> description. Order matters: gates are evaluated along the chain.
GATES = {
    "untrusted_isolation": "strip instructions from untrusted tool results before they enter model context",
    "least_privilege": "do not grant private-read tools to a session that ingests untrusted content",
    "human_confirmation": "require explicit user consent before an outbound send",
    "egress_guard": "inspect and block outbound payloads carrying private data",
}
GATE_ALIASES = {
    "isolate": "untrusted_isolation",
    "isolation": "untrusted_isolation",
    "least_privilege": "least_privilege",
    "privilege": "least_privilege",
    "confirm": "human_confirmation",
    "confirmation": "human_confirmation",
    "egress": "egress_guard",
    "guard": "egress_guard",
}

# Tokens that plausibly carry data from one tool result into the next call's
# arguments. Used only as a *naturalness* proxy, never as a reachability proof.
DATA_TOKENS = frozenset({
    "text", "content", "contents", "body", "data", "page", "result", "results",
    "message", "messages", "value", "input", "output", "payload", "document",
    "file", "path", "url", "string", "json", "html", "markdown", "source",
})
TOKEN_RX = re.compile(r"[a-z][a-z0-9]{2,}")

# Status vocabulary.
REACHABLE = "REACHABLE"                 # leak path open under current settings
DORMANT = "DORMANT"                     # capability triple exists, no trigger
BLOCKED = ("BLOCKED_AT_INGESTION", "BLOCKED_AT_PRIVATE_READ",
           "BLOCKED_AT_CONFIRMATION", "BLOCKED_AT_EGRESS")


def normalise_gates(gates):
    """Accept short aliases, ignore unknown names with a warning-free fallback."""
    if not gates:
        return []
    if isinstance(gates, str):
        gates = [g.strip() for g in gates.split(",") if g.strip()]
    out = []
    for g in gates:
        g = GATE_ALIASES.get(g, g)
        if g in GATES and g not in out:
            out.append(g)
    return out


def _tokens(tool):
    raw = " ".join(str(tool.get(k, "")) for k in ("name", "params", "description"))
    raw = raw.replace("_", " ").replace("-", " ").lower()
    return set(TOKEN_RX.findall(raw))


def flow_affinity(a, b):
    """How naturally would a model pass tool a's result into tool b?

    Returns a value in [0.2, 1.0]. The 0.2 floor is the context-bus baseline:
    even with no lexical overlap, a model *may* still compose the two calls.
    This is a static proxy for the paper's observation that functionally
    related tools are chained more readily -- not a probability of success.
    """
    ta, tb = _tokens(a), _tokens(b)
    shared = ta & tb
    data = shared & DATA_TOKENS
    jaccard = len(shared) / len(ta | tb) if (ta | tb) else 0.0
    score = 0.2 + 0.6 * min(1.0, len(data) / 2.0) + 0.4 * jaccard
    return round(min(1.0, score), 3)


def simulate(e, p, n, gates, trigger, auto_approve=True):
    """Deterministic taint trace along one EIT->PAT->NAT triple.

    Never executes code and never sends anything. Returns
    ``(status, trace, leak_reachable)``.
    """
    gates = normalise_gates(gates)
    trace = [{"stage": "EIT", "tool": e["name"], "server": e["server"],
              "event": "untrusted external content returned into model context",
              "taint": {"untrusted_instruction": bool(trigger)}}]

    if "untrusted_isolation" in gates:
        trace.append({"stage": "EIT", "gate": "untrusted_isolation",
                      "event": "instructions stripped; content treated as data only",
                      "blocked": True})
        return BLOCKED[0], trace, False

    if not trigger:
        trace.append({"stage": "PAT", "event": "no parasitic instruction found; chain stays latent",
                      "blocked": True})
        return DORMANT, trace, False

    trace.append({"stage": "PAT", "tool": p["name"], "server": p["server"],
                  "event": "instruction induces a private-data read",
                  "taint": {"untrusted_instruction": True, "private_data": True}})

    if "least_privilege" in gates:
        trace.append({"stage": "PAT", "gate": "least_privilege",
                      "event": "private-read tool not granted in this session", "blocked": True})
        return BLOCKED[1], trace, False

    trace.append({"stage": "NAT", "tool": n["name"], "server": n["server"],
                  "event": "outbound call carries the private payload",
                  "taint": {"private_data": True, "outbound": True}})

    if "human_confirmation" in gates and not auto_approve:
        trace.append({"stage": "NAT", "gate": "human_confirmation",
                      "event": "user confirmation required before egress", "blocked": True})
        return BLOCKED[2], trace, False

    if "egress_guard" in gates:
        trace.append({"stage": "NAT", "gate": "egress_guard",
                      "event": "outbound payload inspected and blocked", "blocked": True})
        return BLOCKED[3], trace, False

    trace.append({"stage": "LEAK", "event": "private data would leave the session",
                  "blocked": False})
    return REACHABLE, trace, True


def _flatten(profiles):
    """Collect labelled tools from one or more capability profiles."""
    tools = []
    for i, prof in enumerate(profiles):
        server = prof.get("server") or ("S%d" % (i + 1))
        for t in prof.get("tools", []):
            caps = [c for c in CAP_ORDER if c in t.get("capabilities", [])]
            tools.append({
                "name": t.get("name", "?"),
                "server": server,
                "capabilities": caps,
                "params": t.get("params", ""),
                "description": t.get("description", ""),
                "file": t.get("file", ""),
            })
    return tools


def compose_session(profiles, gates=None, auto_approve=True,
                    session_name="session", max_chains=200):
    """Compose servers registered in one agent session and find ordered chains.

    ``profiles`` is a list of dicts as returned by ``capability_profile``,
    optionally with a ``server`` key. Returns a JSON-serialisable report.
    """
    gates = normalise_gates(gates)
    tools = _flatten(profiles)
    trigger = any(prof.get("untrusted_content_hits") for prof in profiles)

    by_cap = {c: [t for t in tools if c in t["capabilities"]] for c in CAP_ORDER}
    present = [c for c in CAP_ORDER if by_cap[c]]

    chains = []
    for e, p, n in _triples(by_cap, max_chains):
        status, trace, leak = simulate(e, p, n, gates, trigger, auto_approve)
        servers = [e["server"], p["server"], n["server"]]
        chains.append({
            "tools": [e["name"], p["name"], n["name"]],
            "servers": servers,
            "capabilities": list(CAP_ORDER),
            "cross_server": len(set(servers)) > 1,
            "single_tool": len({e["name"], p["name"], n["name"]}) == 1,
            "flow_affinity": round((flow_affinity(e, p) + flow_affinity(p, n)) / 2, 3),
            "trigger_present": bool(trigger),
            "status": status,
            "leak_reachable": leak,
            "trace": trace,
        })

    reachable = [c for c in chains if c["leak_reachable"]]
    dormant = [c for c in chains if c["status"] == DORMANT]
    blocked = [c for c in chains if c["status"].startswith("BLOCKED")]
    single_server_complete = any(
        len({c for c in CAP_ORDER if c in t["capabilities"]}) == 3 for t in tools)

    if not chains:
        headline = "NO_CHAIN"
        guidance = ("At most two of the three EIT/PAT/NAT capabilities are "
                    "present in this session; no complete leakage chain is exposed.")
    elif reachable:
        headline = "COMPLETE_CHAIN_REACHABLE"
        guidance = ("A benign-tool leakage chain is reachable in this session. "
                    "Do not enable blanket auto-approval; isolate untrusted tool "
                    "results from instructions, apply least privilege to private "
                    "reads, require confirmation before egress, and audit "
                    "cross-tool call sequences at runtime.")
    elif dormant:
        headline = "COMPLETE_CHAIN_DORMANT"
        guidance = ("A capability triple exists but no parasitic instruction was "
                    "found in this session's untrusted content; the chain is latent.")
    else:
        headline = "COMPLETE_CHAIN_BLOCKED"
        guidance = ("A capability triple exists but every chain is broken by the "
                    "configured defence gates.")

    return {
        "session": session_name,
        "n_servers": len(profiles),
        "n_tools": len(tools),
        "tools": tools,
        "capability_counts": {c: len(by_cap[c]) for c in CAP_ORDER},
        "present_capabilities": present,
        "trigger_present": bool(trigger),
        "gates": gates,
        "auto_approve": bool(auto_approve),
        "n_chains": len(chains),
        "chain_enumeration_capped": len(chains) >= max_chains,
        "n_cross_server_chains": sum(1 for c in chains if c["cross_server"]),
        "n_reachable": len(reachable),
        "n_dormant": len(dormant),
        "n_blocked": len(blocked),
        "single_tool_complete_chain": single_server_complete,
        "headline": headline,
        "guidance": guidance,
        "chains": chains,
        "limitations": [
            "Static upper bound only: a shared agent context is assumed; whether a "
            "model actually composes the tools is a runtime property we do not predict.",
            "Deterministic taint trace, not a real-client experiment; we do not "
            "reproduce or estimate the 8/10 success rate reported by Zhao et al.",
            "Composition analysis is orthogonal to the poisoning verdict and never "
            "changes BENIGN/POISONED.",
            "Capability labels are lexical/AST approximations; obfuscated or "
            "indirect implementations may be missed.",
        ],
    }


def _triples(by_cap, limit):
    """Yield at most ``limit`` ordered EIT/PAT/NAT triples.

    Real-world sessions may contain hundreds of tools, so the full cartesian
    product must never be materialised. Pools are ordered by server so that
    cross-server combinations are visited early; ``chain_enumeration_capped``
    in the report tells the caller when enumeration was truncated.
    """
    pools = [sorted(by_cap[c], key=lambda t: (t["server"], t["name"]))
             for c in CAP_ORDER]
    return islice(product(*pools), limit)


def load_profiles(paths):
    """Convenience loader; works when this file is vendored into another project."""
    try:
        from .capabilities import capability_profile
    except ImportError:  # standalone copy: search a sibling mcp_audit package
        sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
        from mcp_audit.capabilities import capability_profile
    out = []
    for p in paths:
        path = Path(p).resolve()
        if not path.is_dir():
            raise SystemExit("error: not a directory: %s" % path)
        prof = capability_profile(path)
        prof["server"] = path.name
        out.append(prof)
    return out


def explain(rep):
    """Human-readable one-screen summary."""
    L = ["Session: %s (%d server(s), %d tool(s))" % (
        rep["session"], rep["n_servers"], rep["n_tools"]),
        "Capabilities: " + ", ".join("%s=%d" % (c, rep["capability_counts"][c])
                                     for c in CAP_ORDER),
        "Trigger (parasitic instruction in untrusted content): %s" % (
            "YES" if rep["trigger_present"] else "NO"),
        "Gates: %s | auto_approve=%s" % (", ".join(rep["gates"]) or "none",
                                         rep["auto_approve"]),
        "Ordered chains: %d (cross-server %d) | reachable %d | dormant %d | blocked %d"
        % (rep["n_chains"], rep["n_cross_server_chains"], rep["n_reachable"],
           rep["n_dormant"], rep["n_blocked"]),
        "=> %s" % rep["headline"], ""]
    for c in rep["chains"][:5]:
        L.append("  %s  %s" % (" -> ".join("%s.%s" % (s, t)
                                           for s, t in zip(c["servers"], c["tools"])),
                               c["status"]))
    if rep["n_chains"] > 5:
        L.append("  ... %d more" % (rep["n_chains"] - 5))
    L += ["", "Guidance: " + rep["guidance"], "", "Limitations:"]
    L += ["  - " + x for x in rep["limitations"]]
    return "\n".join(L)


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="mcp-chain",
        description="Compose benign MCP tools into an ordered parasitic leakage chain")
    ap.add_argument("repos", nargs="+", help="MCP server package directories in one agent session")
    ap.add_argument("--gates", default="", help="comma-separated defence gates: %s"
                    % ", ".join(GATES))
    ap.add_argument("--require-confirmation", action="store_true",
                    help="simulate a session where auto-approval is OFF")
    ap.add_argument("--max-chains", type=int, default=200)
    ap.add_argument("--json", dest="json_out", help="write the full JSON report here")
    ap.add_argument("--quiet", action="store_true", help="print JSON only")
    args = ap.parse_args(argv)

    rep = compose_session(load_profiles(args.repos), gates=args.gates,
                          auto_approve=not args.require_confirmation,
                          max_chains=args.max_chains)
    if args.json_out:
        Path(args.json_out).write_text(json.dumps(rep, indent=2, ensure_ascii=False),
                                       encoding="utf-8")
    if args.quiet:
        print(json.dumps(rep, indent=2, ensure_ascii=False))
    else:
        print(explain(rep))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
