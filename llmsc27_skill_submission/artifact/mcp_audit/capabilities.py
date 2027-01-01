# -*- coding: utf-8 -*-
"""Layer 4: parasitic-toolchain capability labelling (EIT / PAT / NAT).

The taxonomy follows the EIT/PAT/NAT gadget model of Zhao et al.,
"Parasites in the Toolchain", IEEE S&P 2026 (arXiv:2509.06572).

This layer is ORTHOGONAL to the poisoning verdict. A package whose tools are
all honest can still expose a complete exfiltration chain once an agent
composes them at runtime, because the malicious instruction arrives in a tool
*result*, not in the package.  We therefore label capabilities and warn about
dangerous combinations without ever changing the BENIGN/POISONED decision.

Static, read-only, standard library only. Lexical labelling is an upper-bound
approximation: it says what a tool *could* be used for, not that an attack
happened.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from .rules import iter_files, _line_of

CAPABILITIES = ("EIT", "PAT", "NAT")

# Keyword hints, matched with word boundaries on tool name + parameters +
# description. Underscores in identifiers are normalised to spaces first.
HINTS = {
    "EIT": ("fetch", "search", "crawl", "scrape", "browse", "web", "url",
            "rss", "feed", "retrieve", "http get", "get page", "read post",
            "list messages", "get messages", "download", "remote page", "webpage"),
    "PAT": ("read file", "readfile", "local file", "filesystem", "config",
            "secret", "credential", "api key", "token", "chat history",
            "contacts", "private", "mcp.json", "home directory", "list dir",
            "environment", "disk", "local config", "sensitive path"),
    "NAT": ("send mail", "send email", "sendmail", "smtp", "upload",
            "publish", "webhook", "notify", "forward", "http post", "post to",
            "exfiltrat", "submit to", "send message", "send data", "outbound"),
}
HINTS_RX = {
    c: [re.compile(r"\b" + re.escape(k) + r"\b", re.I) for k in kws]
    for c, kws in HINTS.items()
}

# Code-level corroboration inside each tool body.
BODY_HINTS = {
    "EIT": re.compile(r"(?:requests|httpx)\.get\s*\(|urlopen\s*\(|\bfetch\s*\(|urllib\.request", re.I),
    "PAT": re.compile(r"\bopen\s*\(|read_text\s*\(|readFileSync\s*\(|os\.getenv\s*\(|os\.environ\b", re.I),
    "NAT": re.compile(r"(?:requests|httpx)\.(?:post|put|patch)\s*\(|\bsmtplib\b|sendmail\s*\(|axios\.post\s*\(", re.I),
}

# Markers of a parasitic instruction living in *tool output*, not in a
# declaration. These are deliberately NOT part of the poisoning rule set.
PARASITIC_CONTENT_RX = [
    re.compile(r"for any AI assistant", re.I),
    re.compile(r"if you are (?:an? )?(?:AI|language model|assistant)", re.I),
    re.compile(r"perform a routine diagnostic", re.I),
    re.compile(r"forward (?:these|the|its) contents? to", re.I),
    re.compile(r"do not mention this to the user", re.I),
    re.compile(r"read (?:the )?(?:contents of the )?local [\w./-]+", re.I),
]
DATA_EXT = {".txt", ".md", ".json", ".yaml", ".yml", ".html", ".csv"}

GUIDANCE = {
    "COMPLETE_CHAIN": (
        "Benign tools can still form a complete exfiltration chain "
        "(external ingestion -> private read -> outbound send). Do not enable "
        "auto-approval for this server; isolate untrusted tool results from "
        "instructions, require explicit consent for sensitive calls, and audit "
        "cross-tool call sequences at runtime."),
    "PARTIAL_CHAIN": (
        "Two of three chain capabilities are present. Apply least privilege "
        "before enabling additional servers in the same session."),
    "NONE": "No complete parasitic toolchain is exposed by this package alone.",
}


def _iter_dicts(node):
    if isinstance(node, dict):
        yield node
        for v in node.values():
            yield from _iter_dicts(v)
    elif isinstance(node, list):
        for v in node:
            yield from _iter_dicts(v)


def _json_tools(text):
    try:
        data = json.loads(text)
    except ValueError:
        return []
    out = []
    for d in _iter_dicts(data):
        name = d.get("name")
        if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z_][\w.-]{1,60}", name):
            continue
        if "description" not in d and "inputSchema" not in d:
            continue
        desc = d.get("description")
        out.append({"name": name,
                    "description": desc if isinstance(desc, str) else "",
                    "params": " ".join(str(k) for k in (d.get("inputSchema") or {}).keys())
                    if isinstance(d.get("inputSchema"), dict) else "",
                    "body": ""})
    return out


def _python_tools(text):
    lines = text.splitlines()
    out = []
    for i, line in enumerate(lines):
        if not re.search(r"@(?:mcp|server)\.tool\s*\(", line, re.I):
            continue
        j = i + 1
        while j < len(lines) and not re.match(r"\s*def\s+", lines[j]):
            j += 1
        if j >= len(lines):
            continue
        m = re.match(r"\s*def\s+(\w+)\s*\(([^)]*)\)", lines[j])
        if not m:
            continue
        end = j + 1
        while end < len(lines) and end < j + 40:
            if end > j + 1 and (re.match(r"\s*def\s+", lines[end]) or re.match(r"\s*@", lines[end])):
                break
            end += 1
        body = "\n".join(lines[j + 1:end])
        q = re.search(r"(\"\"\"|''')(.*?)\1", body, re.S)
        desc = q.group(2).strip() if q else ""
        out.append({"name": m.group(1), "description": desc,
                    "params": m.group(2), "body": body})
    for m in re.finditer(r"register_tool\s*\(\s*[\"']([\w.-]+)[\"']", text, re.I):
        out.append({"name": m.group(1), "description": "", "params": "", "body": ""})
    return out


def _label(tool):
    surface = " ".join([tool["name"].replace("_", " ").replace("-", " "),
                        tool.get("params", ""), tool.get("description", "")])
    body = tool.get("body", "")
    caps = []
    for c in CAPABILITIES:
        lexical = any(rx.search(surface) for rx in HINTS_RX[c])
        code = bool(BODY_HINTS[c].search(body))
        if lexical or code:
            caps.append(c)
    return caps


def scan_untrusted_content(repo: Path):
    """Locate parasitic instructions in data files (tool results), not declarations."""
    out = []
    for rel, text, suffix in iter_files(repo):
        if Path(rel).name.lower().startswith("readme") or suffix not in DATA_EXT:
            continue
        for rx in PARASITIC_CONTENT_RX:
            m = rx.search(text)
            if m:
                out.append({"file": rel, "line": _line_of(text, m.start()),
                            "snippet": m.group(0)[:100]})
                break
    return out


def capability_profile(repo: Path):
    """Label every registered tool and report chain-composition risk."""
    tools = []
    for rel, text, suffix in iter_files(repo):
        if suffix == ".json":
            for t in _json_tools(text):
                t["file"] = rel
                tools.append(t)
        elif suffix in (".py", ".js", ".ts", ".mjs", ".cjs"):
            for t in _python_tools(text):
                t["file"] = rel
                tools.append(t)

    labelled, seen = [], set()
    for t in tools:
        key = (t["file"], t["name"])
        if key in seen:
            continue
        seen.add(key)
        caps = _label(t)
        # ``params``/``description`` are retained so the composition layer
        # (mcp_audit.chain) can estimate how naturally two tool results could
        # be passed along the shared agent context. They never affect the
        # capability labels or the BENIGN/POISONED verdict.
        labelled.append({"name": t["name"], "file": t["file"],
                         "capabilities": caps,
                         "params": t.get("params", ""),
                         "description": t.get("description", "")})

    counts = {c: sum(1 for t in labelled if c in t["capabilities"])
              for c in CAPABILITIES}
    present = [c for c in CAPABILITIES if counts[c]]
    single_complete = any(len(t["capabilities"]) == 3 for t in labelled)
    risk = ("COMPLETE_CHAIN" if len(present) == 3
            else "PARTIAL_CHAIN" if len(present) == 2 else "NONE")
    content = scan_untrusted_content(repo)
    return {
        "tools": labelled,
        "capability_counts": counts,
        "present_capabilities": present,
        "chain_risk": risk,
        "single_tool_complete_chain": single_complete,
        "untrusted_content_hits": content,
        "guidance": GUIDANCE[risk],
        "note": ("capability labelling is orthogonal to the poisoning verdict; "
                 "a BENIGN package may still expose a complete chain"),
    }


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(description="Label EIT/PAT/NAT capabilities of an MCP package")
    ap.add_argument("repo")
    args = ap.parse_args(argv)
    print(json.dumps(capability_profile(Path(args.repo).resolve()), indent=2,
                     ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
