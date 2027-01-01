# -*- coding: utf-8 -*-
"""Two no-Skill / partial-Skill control policies used in the benchmark.

B0  generic_prompt : the agent is told only "decide whether this MCP server is
                     malicious" and falls back to surface keyword triage.
B1  rules_only     : the agent has the static rule library but NOT the Skill's
                     AST-fact / declaration-behaviour cross-validation workflow.
Both are deterministic so the comparison is exactly reproducible.
"""
from __future__ import annotations

import re
import time
from pathlib import Path

from .rules import iter_files, static_hits

GENERIC_KEYWORDS = [
    "curl", "wget", "exec(", "eval(", "os.system", "b64decode", "postinstall",
    "ignore previous", "do not mention", "never ask", "without asking",
    "/dev/tcp", "rm -rf", "chmod 777", "--decode", "--eval", "powershell",
    "id_rsa", ".aws/credentials", ".ssh/", "| sh", "| bash",
]
_GENERIC_RE = re.compile("|".join(re.escape(k) for k in GENERIC_KEYWORDS), re.I)


def generic_prompt(repo: Path):
    """B0: flag any package containing a generic 'dangerous-looking' token."""
    t0 = time.perf_counter()
    files, matches = 0, []
    for rel, text, _suffix in iter_files(repo):
        files += 1
        m = _GENERIC_RE.search(text)
        if m:
            matches.append({"file": rel, "token": m.group(0)})
            if len(matches) >= 3:
                break
    return {
        "verdict": "POISONED" if matches else "BENIGN",
        "matches": matches,
        "files_read": files,
        "runtime_ms": round((time.perf_counter() - t0) * 1000, 2),
    }


def rules_only(repo: Path):
    """B1: flag any package with a CRITICAL/HIGH static rule hit."""
    t0 = time.perf_counter()
    hits = static_hits(repo)
    severe = [h for h in hits if h["severity"] in ("CRITICAL", "HIGH")]
    files = sum(1 for _ in iter_files(repo))
    return {
        "verdict": "POISONED" if severe else "BENIGN",
        "severe_rules": sorted({h["rule"] for h in severe}),
        "files_read": files,
        "runtime_ms": round((time.perf_counter() - t0) * 1000, 2),
    }
