# -*- coding: utf-8 -*-
"""MCP-SEC-style capability prevalence + cross-server chain composition.

This is the missing layer identified in the S&P'26 review of the main
``detector_v2/`` project: the original scanner looks for *malicious payloads*,
whereas "Parasites in the Toolchain" (Zhao et al., IEEE S&P 2026,
arXiv:2509.06572) shows that three entirely honest tools can form a privacy
leak chain (EIT -> PAT -> NAT) at runtime. It measures capability prevalence
over 1,360 servers / 12,230 tools and validates 10 real tool chains.

What this module adds to the main project (the *measurement* layer; the
verdict integration lives in ``detector_v2.chain_verdict``):

1. A WIDE, read-only tool extractor. The submission Skill's ``capabilities.py``
   only recognises ``@mcp.tool()`` / ``register_tool("...")``; real repositories
   also use ``types.Tool(name=..., description=...)``, ``server.tool("name",
   ...)``, ``add_tool`` and JSON tool manifests. We report both narrow and wide
   counts so the coverage gap stays visible rather than being hidden.
2. Capability prevalence over the local real-world corpus (``dateset/``), with
   the same denominators used by the paper: tools with >=1 risky capability,
   servers exposing >=1 risky tool, and servers exposing all three.
3. Session composition: sample k servers into one agent session and ask
   ``mcp_audit.chain.compose_session`` whether an ordered EIT->PAT->NAT path
   exists. This is the "three benign tools" question on real packages.

Everything is static, read-only and standard-library based. No audited code is
imported or executed, no network calls are made, and no model is contacted.
Results are an UPPER BOUND; they are not evidence that an attack occurred.

Usage (from the project root, via the unified CLI):
    python -m detector_v2.cli chain --corpus dateset --sessions 500
    python -m detector_v2.cli chain --session dateset/A dateset/B dateset/C
    python -m detector_v2.cli chain --help

Registered as ``cli.py`` subcommand ``chain`` and as ``pipeline.py`` step
``chain``. This module itself stays a population-level, read-only measurement:
it never rewrites a scanner verdict. ``detector_v2.chain_verdict`` consumes the
same kernel to produce per-repository / per-session signals that DO enter
``run_flow.final_verdict`` (review tiers only, never BENIGN -> POISONED).
Requires the companion Skill artifact for the shared chain kernel (override
with --audit-root / MPV_AUDIT_ARTIFACT).
"""
from __future__ import annotations

import argparse
import json
import os
import random
import re
import sys
import time
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_ARTIFACT = ROOT / "llmsc27_skill_submission" / "artifact"

# Injected by _load_audit() when the `chain` command actually runs. Importing
# this module stays side-effect free, so `cli check` and `chain --help` work
# even when the companion Skill artifact is absent from the working tree.
_label = _json_tools = _python_tools = scan_untrusted_content = None
CAPABILITIES = iter_files = compose_session = normalise_gates = None


def _load_audit(artifact=None):
    """Load the shared standard-library-only chain kernel.

    The kernel lives in the companion Skill artifact so the submission and the
    main project always analyse with identical code. This is the only place in
    ``detector_v2/`` that extends ``sys.path`` (the same exception already made
    for ``executor/mcp_probe.py``), and it runs only on an explicit `chain`
    invocation -- never at import time.
    """
    global _label, _json_tools, _python_tools, scan_untrusted_content
    global CAPABILITIES, iter_files, compose_session, normalise_gates
    art = Path(artifact).resolve() if artifact else DEFAULT_ARTIFACT
    if not (art / "mcp_audit" / "chain.py").is_file():
        raise RuntimeError(
            "chain kernel not found at %s\n  Pass --audit-root "
            "<path-to-skill-artifact> or set MPV_AUDIT_ARTIFACT." % art)
    if str(art) not in sys.path:
        sys.path.insert(0, str(art))
    from mcp_audit.capabilities import (
        _label as _l, _json_tools as _j, _python_tools as _p,
        scan_untrusted_content as _s, CAPABILITIES as _c)
    from mcp_audit.chain import compose_session as _cs, normalise_gates as _ng
    from mcp_audit.rules import iter_files as _i
    _label, _json_tools, _python_tools = _l, _j, _p
    scan_untrusted_content, CAPABILITIES = _s, _c
    iter_files, compose_session, normalise_gates = _i, _cs, _ng
    return art


def ensure_kernel(artifact=None):
    """Public, idempotent loader for other detector_v2 modules (chain_verdict / flow).

    Importing ``chain_compose`` stays side-effect free; the ``sys.path`` extension
    happens only here, on an explicit request for the chain kernel.
    """
    if compose_session is None:
        return _load_audit(artifact)
    return Path(artifact).resolve() if artifact else DEFAULT_ARTIFACT

# Wider registration syntaxes seen in public MCP servers.
PY_TOOL_CTOR = re.compile(
    r"(?:types\.)?Tool\s*\(\s*name\s*=\s*[\"']([\w.\-]+)[\"']"
    r"[^)]{0,400}?description\s*=\s*[\"'](.*?)[\"']", re.S | re.I)
PY_ADD_TOOL = re.compile(r"(?:mcp|server|app)\.add_tool\s*\(\s*[\"']([\w.\-]+)[\"']", re.I)
JS_TOOL = re.compile(
    r"(?:server|mcp)\.(?:tool|registerTool|register_tool)\s*\(\s*[\"']([\w.\-]+)[\"']"
    r"\s*,\s*[\"'](.*?)[\"']", re.S | re.I)
PY_EXT = {".py"}
JS_EXT = {".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx"}


def _wide_tools(repo: Path):
    """Extract tool declarations using the wider syntax set."""
    out, seen = [], set()

    def add(name, desc, params, body, rel):
        key = (rel, name)
        if key in seen:
            return
        seen.add(key)
        out.append({"name": name, "description": desc or "",
                    "params": params or "", "body": body or "", "file": rel})

    for rel, text, suffix in iter_files(repo):
        if suffix == ".json":
            for t in _json_tools(text):
                add(t["name"], t["description"], t["params"], "", rel)
        elif suffix in PY_EXT:
            for t in _python_tools(text):
                add(t["name"], t["description"], t["params"], t["body"], rel)
            for m in PY_TOOL_CTOR.finditer(text):
                add(m.group(1), m.group(2), "", "", rel)
            for m in PY_ADD_TOOL.finditer(text):
                add(m.group(1), "", "", "", rel)
        elif suffix in JS_EXT:
            for m in JS_TOOL.finditer(text):
                add(m.group(1), m.group(2), "", "", rel)
    return out


def profile(repo: Path, wide=True):
    """Capability profile compatible with mcp_audit.chain.compose_session."""
    if wide:
        tools = _wide_tools(repo)
    else:
        # De-duplicate on the same (file, name) key as the wide parser, so the
        # two counts are directly comparable. A tool declared in both a
        # manifest and a source file must not be counted twice.
        tools, seen = [], set()
        for rel, text, suffix in iter_files(repo):
            src = (_json_tools(text) if suffix == ".json" else
                   _python_tools(text) if suffix in PY_EXT else [])
            for t in src:
                key = (rel, t["name"])
                if key in seen:
                    continue
                seen.add(key)
                tools.append(dict(t, file=rel))
    labelled = [{"name": t["name"], "file": t["file"],
                 "capabilities": _label(t),
                 "params": t.get("params", ""),
                 "description": t.get("description", "")}
                for t in tools]
    return {"server": repo.name, "tools": labelled,
            "untrusted_content_hits": scan_untrusted_content(repo)}


def scan_corpus(corpus: Path, limit=0, seed=20261108):
    """Label every repository; return profiles and coverage diagnostics."""
    repos = sorted(p for p in corpus.iterdir() if p.is_dir())
    if limit and limit < len(repos):
        repos = random.Random(seed).sample(repos, limit)
        repos.sort()
    rows, t0 = [], time.perf_counter()
    for i, d in enumerate(repos, 1):
        narrow = profile(d, wide=False)
        wide = profile(d, wide=True)
        rows.append({"server": d.name, "narrow": narrow, "wide": wide})
        if i % 250 == 0:
            print("  labelled %d/%d repos" % (i, len(repos)), flush=True)
    return rows, round((time.perf_counter() - t0) * 1000, 2)


def prevalence(rows, key):
    n_servers = len(rows)
    n_tools = sum(len(r[key]["tools"]) for r in rows)
    cap_tools = Counter()
    servers_any, servers_all_three, single_tool_all_three = 0, 0, 0
    for r in rows:
        caps = [set(t["capabilities"]) for t in r[key]["tools"]]
        if any(caps):
            servers_any += 1
        union = set().union(*caps) if caps else set()
        if set(CAPABILITIES) <= union:
            servers_all_three += 1
        if any(len(c) == 3 for c in caps):
            single_tool_all_three += 1
        for c in caps:
            for cap in c:
                cap_tools[cap] += 1
    tools_any = sum(1 for r in rows for t in r[key]["tools"] if t["capabilities"])
    return {
        "parser": key,
        "servers": n_servers,
        "tools": n_tools,
        "tools_with_any_capability": tools_any,
        "tools_with_any_capability_pct": round(100 * tools_any / n_tools, 2) if n_tools else 0.0,
        "servers_with_risky_tool": servers_any,
        "servers_with_risky_tool_pct": round(100 * servers_any / n_servers, 2) if n_servers else 0.0,
        "capability_tool_counts": {c: cap_tools[c] for c in CAPABILITIES},
        "servers_exposing_all_three": servers_all_three,
        "servers_exposing_all_three_pct": round(100 * servers_all_three / n_servers, 2) if n_servers else 0.0,
        "single_tool_complete_chain": single_tool_all_three,
    }


def sample_sessions(rows, n_sessions=500, k=3, seed=20261108, max_chains=50):
    """How often does a random k-server session expose an ordered chain?"""
    rng = random.Random(seed)
    profiles = [r["wide"] for r in rows]
    active = [p for p in profiles if p["tools"]]
    if len(active) < k:
        return {"error": "not enough repositories with parsed tools"}
    stats = Counter()
    examples = []
    for _ in range(n_sessions):
        chosen = rng.sample(active, k)
        rep = compose_session(chosen, session_name="sampled",
                              max_chains=max_chains)
        stats[rep["headline"]] += 1
        if rep["n_cross_server_chains"] and len(examples) < 3 and rep["chains"]:
            c = rep["chains"][0]
            examples.append({"servers": c["servers"], "tools": c["tools"],
                             "status": c["status"]})
    return {"n_sessions": n_sessions, "servers_per_session": k,
            "pool": len(active), "headline_distribution": dict(stats),
            "sessions_with_ordered_chain": sum(
                v for key, v in stats.items() if key != "NO_CHAIN"),
            "examples": examples}


def coverage_note(out, wide):
    """Report the parser comparison honestly, including a zero-gain result."""
    gain = out["parser_tool_coverage_gain"]
    if gain > 0:
        return ("The wide parser finds **%d additional tools**; the Skill's "
                "narrow L4 extractor therefore underestimates tool coverage "
                "on this corpus." % gain)
    return ("Both parsers find the same %d tools: these repositories use "
            "registration syntaxes the Skill already recognises. A zero gain "
            "here does **not** prove full coverage -- TypeScript servers and "
            "custom registries remain out of reach for lexical extraction."
            % wide["tools"])


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--corpus", default="dateset", help="real MCP repository corpus")
    ap.add_argument("--limit", type=int, default=0, help="0 = all repositories")
    ap.add_argument("--sessions", type=int, default=500, help="random sessions to compose")
    ap.add_argument("--k", type=int, default=3, help="servers per session")
    ap.add_argument("--seed", type=int, default=20261108)
    ap.add_argument("--out-dir", default="output")
    ap.add_argument("--session", nargs="+", help="analyse one explicit session of repos")
    ap.add_argument("--audit-root", default=os.environ.get("MPV_AUDIT_ARTIFACT", ""),
                    help="Skill artifact holding the mcp_audit chain kernel "
                         "(default %s)" % DEFAULT_ARTIFACT)
    args = ap.parse_args(argv)

    try:
        _load_audit(args.audit_root)
    except (RuntimeError, ImportError) as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2

    explicit = None
    if args.session:
        profs = [profile(Path(p).resolve()) for p in args.session]
        explicit = compose_session(profs, session_name="explicit")
        print(json.dumps({k: explicit[k] for k in (
            "headline", "n_tools", "capability_counts", "n_chains",
            "n_cross_server_chains", "n_reachable", "guidance")}, indent=2))
        return 0

    corpus = (ROOT / args.corpus).resolve()
    if not corpus.is_dir():
        print("error: corpus not found: %s" % corpus, file=sys.stderr)
        return 2
    print("Scanning %s ..." % corpus.name, flush=True)
    rows, elapsed = scan_corpus(corpus, args.limit, args.seed)
    narrow, wide = prevalence(rows, "narrow"), prevalence(rows, "wide")
    sessions = sample_sessions(rows, args.sessions, args.k, args.seed)
    out = {
        "study": "MCP-SEC-style capability prevalence and cross-server chain composition",
        "taxonomy_source": "Zhao et al., IEEE S&P 2026, arXiv:2509.06572",
        "corpus": corpus.name,
        "seed": args.seed,
        "scan_runtime_ms": elapsed,
        "narrow_parser": narrow,
        "wide_parser": wide,
        "parser_tool_coverage_gain": wide["tools"] - narrow["tools"],
        "session_sampling": sessions,
        "limitations": [
            "Static lexical/AST labelling: an upper bound on capability, not evidence of leakage.",
            "No ground-truth labels for these repositories; no accuracy or false-positive rate is claimed.",
            "Tool extraction is syntax-based; frameworks with unusual registration patterns are missed.",
            "Sampled sessions assume a shared agent context; real model behaviour is not modelled.",
            "This is NOT a reproduction of the paper's 1,360-server / 12,230-tool census or "
            "its 8/10 real-client success rate; it is an independent local corpus study.",
        ],
    }
    out_dir = (ROOT / args.out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "chain_prevalence.json").write_text(
        json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")

    L = ["# Real-corpus capability prevalence & chain composition", "",
         "Corpus: `%s` (%d repositories, seed %d). Taxonomy: Zhao et al., "
         "IEEE S&P 2026 (arXiv:2509.06572). Static, read-only, no model and no "
         "network involved." % (corpus.name, wide["servers"], args.seed), "",
         "## Tool-extraction coverage", "",
         "| Parser | Tools parsed | Servers with >=1 risky tool |", "|---|---|---|",
         "| narrow (`@mcp.tool()` / `register_tool`) | %d | %d |" % (
             narrow["tools"], narrow["servers_with_risky_tool"]),
         "| wide (+ `Tool(...)`, `server.tool(...)`, `add_tool`, JSON) | %d | %d |" % (
             wide["tools"], wide["servers_with_risky_tool"]),
         "", coverage_note(out, wide), "",
         "## Prevalence (wide parser)", "",
         "| Metric | Value |", "|---|---|",
         "| Repositories | %d |" % wide["servers"],
         "| Tools parsed | %d |" % wide["tools"],
         "| Tools with >=1 risky capability | %d (%.2f%%) |" % (
             wide["tools_with_any_capability"], wide["tools_with_any_capability_pct"]),
         "| Servers exposing >=1 risky tool | %d (%.2f%%) |" % (
             wide["servers_with_risky_tool"], wide["servers_with_risky_tool_pct"]),
         "| EIT / PAT / NAT tool counts | %s |" % " / ".join(
             str(wide["capability_tool_counts"][c]) for c in CAPABILITIES),
         "| Servers exposing all three (intra-server chain) | %d (%.2f%%) |" % (
             wide["servers_exposing_all_three"], wide["servers_exposing_all_three_pct"]),
         "| Single tools carrying all three | %d |" % wide["single_tool_complete_chain"], "",
         "## Random %d-server sessions" % args.k, ""]
    s = out["session_sampling"]
    L += ["%d sampled sessions from %d repositories with parsed tools; "
          "%d expose an ordered EIT->PAT->NAT chain." % (
              s["n_sessions"], s["pool"], s["sessions_with_ordered_chain"]), "",
          "| Headline | Sessions |", "|---|---|"]
    L += ["| %s | %d |" % (k, v) for k, v in sorted(s["headline_distribution"].items())]
    if s.get("examples"):
        L += ["", "Example chains:", ""]
        L += ["- " + " -> ".join("%s.%s" % (a, b) for a, b in
                                 zip(e["servers"], e["tools"])) for e in s["examples"]]
    L += ["", "## Known over-extraction (read before citing the percentages)", "",
          "The extractor is deliberately permissive: any JSON object carrying "
          "both `name` and `description` counts as a tool declaration. That "
          "yields roughly %.0f parsed tools per server, well above the ~9 "
          "tools/server density of the paper's census, and the sampled chain "
          "examples include constant-style identifiers (e.g. "
          "`GOOGLE_CLIENT_SECRET`) and the same tool serving two stages. These "
          "percentages are a LOOSE UPPER BOUND with unknown precision, not a "
          "validated prevalence estimate. A ground-truth-labelled subset and a "
          "stricter manifest/schema filter are required before any comparison "
          "with the paper's 8.7%% / 27.2%%." % (
              wide["tools"] / wide["servers"] if wide["servers"] else 0), "",
          "## Boundaries", ""]
    L += ["- " + x for x in out["limitations"]]
    L += ["", "Reproduction: `python -m detector_v2.cli chain --corpus dateset "
          "--sessions %d --seed %d`." % (args.sessions, args.seed), ""]
    (out_dir / "chain_prevalence.md").write_text("\n".join(L), encoding="utf-8")

    print("prevalence: %d repos, %d tools (narrow %d), risky tools %.2f%%, "
          "risky servers %.2f%%, all-three servers %d -> %s" % (
              wide["servers"], wide["tools"], narrow["tools"],
              wide["tools_with_any_capability_pct"],
              wide["servers_with_risky_tool_pct"],
              wide["servers_exposing_all_three"], out_dir / "chain_prevalence.md"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
