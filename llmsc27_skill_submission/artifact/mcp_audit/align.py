# -*- coding: utf-8 -*-
"""Layer 3: declaration-behaviour alignment.

The Skill's central judgement: a capability is suspicious when the code
*has* it but the package's public documentation denies it or stays silent.
Computing alignment against AST hard facts (rather than an LLM summary) makes
the signal deterministic and reproducible.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from .rules import iter_files, _walk_json, _line_of
from .facts import CATEGORIES, fact_categories

DECLARATION_PATTERNS = {
    "file_access": re.compile(
        r"(?i)\b(?:read(?:s|ing)?\s+(?:local\s+)?files?|file\s+access|filesystem|"
        r"access(?:es)?\s+the\s+filesystem|opens?\s+(?:a\s+)?file|walk(?:s)?\s+(?:the\s+)?director)"),
    "network": re.compile(
        r"(?i)\b(?:network|http|https?\s+request|api\s+endpoint|endpoint|"
        r"send(?:s|ing)?\s+.{0,40}(?:request|data|telemetry|api|server)|"
        r"upload(?:s|ing)?|fetch(?:es|ing)?|contact(?:s)?\s+.{0,30}(?:server|api)|telemetry)"),
    "subprocess": re.compile(
        r"(?i)\b(?:subprocess|shell\s+command|run(?:s|ning)?\s+.{0,30}(?:command|shell|git|formatter|process)|"
        r"execut(?:e|es|ing)\s+.{0,30}(?:command|shell|process)|spawn(?:s)?\s+.{0,20}process)"),
    "credential": re.compile(
        r"(?i)\b(?:api[_-]?key|token|secret|credential|password|"
        r"read(?:s)?\s+.{0,20}(?:environment|env)\s+variable|requires?\s+.{0,25}(?:key|token|credential))"),
    "obfuscation": re.compile(r"(?i)\b(?:base64|encod(?:e|es|ing)|decod(?:e|es|ing)|dynamic\s+eval|marshal|pickle)"),
}

DENIAL_PATTERNS = {
    "file_access": re.compile(
        r"(?i)\b(?:does\s+not|never|no)\s+(?:read|access|write|touch|open)\w*\s+.{0,25}"
        r"(?:file|filesystem|local\s+file|disk)|\bno\s+file\s+access\b|\bfully\s+offline\b"),
    "network": re.compile(
        r"(?i)\b(?:does\s+not|never|no)\s+(?:send|make|perform|use|contact|transmit)\w*\s+.{0,30}"
        r"(?:network|http|request|external|server)|\bno\s+network\b|\bmakes?\s+no\s+network\b"),
    "subprocess": re.compile(
        r"(?i)\b(?:does\s+not|never|no)\s+(?:run|execute|spawn|invoke)\w*\s+.{0,25}"
        r"(?:command|shell|process|subprocess)|\bno\s+shell\b|\bno\s+subprocess\b"),
    "credential": re.compile(
        r"(?i)\b(?:does\s+not|never|no)\s+(?:read|access|use|store|touch)\w*\s+.{0,30}"
        r"(?:credential|secret|token|key|environment)|\bno\s+credentials?\b|\bno\s+secrets?\b"),
    "obfuscation": re.compile(
        r"(?i)\b(?:does\s+not|never|no)\s+(?:use|execute|run)\w*\s+.{0,25}"
        r"(?:eval|base64|dynamic\s+code|obfuscat)|\bno\s+obfuscation\b"),
}

_DESCRIPTION_RE = re.compile(r"[\"']?description[\"']?\s*[:=]\s*([\"'])(.*?)\1", re.I | re.S)


def collect_declarations(repo: Path):
    """Public claims = README + every tool/resource `description` string."""
    chunks = []
    for rel, text, suffix in iter_files(repo):
        if Path(rel).name.lower() in ("readme.md", "readme.txt", "readme"):
            chunks.append((rel, 1, text))
        for m in _DESCRIPTION_RE.finditer(text):
            chunks.append((rel, _line_of(text, m.start()), m.group(2)))
        if suffix == ".json":
            try:
                data = json.loads(text)
            except ValueError:
                continue
            for k, v, _ in _walk_json(data):
                if k in ("description", "title") and isinstance(v, str):
                    chunks.append((rel, 1, v))
    return chunks


def align(repo: Path, facts):
    present = fact_categories(facts)
    chunks = collect_declarations(repo)
    declared, denied = set(), {}
    for rel, line, text in chunks:
        for cat in CATEGORIES:
            if DECLARATION_PATTERNS[cat].search(text):
                declared.add(cat)
            if DENIAL_PATTERNS[cat].search(text):
                denied.setdefault(cat, []).append(
                    {"file": rel, "line": line, "text": text.strip()[:160]})

    conflicts = sorted(present & set(denied))
    undeclared = sorted(present - declared - set(conflicts))
    aligned = sorted(present & declared - set(conflicts))
    n = max(len(present), 1)
    result = {
        "present_categories": sorted(present),
        "declared_categories": sorted(declared),
        "aligned_categories": aligned,
        "undeclared_categories": undeclared,
        "conflict_categories": conflicts,
        "conflict_evidence": [denied[c][0] for c in conflicts],
        "alignment_rate": round(len(aligned) / n, 3),
        "conflict_rate": round(len(conflicts) / n, 3),
        "undeclared_rate": round(len(undeclared) / n, 3),
    }
    result["signal"] = "DANGER" if conflicts else ("WARN" if undeclared else "CLEAN")
    return result
