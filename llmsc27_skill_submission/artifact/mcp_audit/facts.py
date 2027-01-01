# -*- coding: utf-8 -*-
"""Layer 2: deterministic hard facts extracted from code.

Python uses the real `ast`; other languages use a narrow regex fallback.
Facts are ground truth about *what the code can do* and are never produced
by an LLM, so the alignment step cannot inherit model hallucination.
"""
from __future__ import annotations

import ast
import re
import warnings
from pathlib import Path

from .rules import iter_files, SOURCE_EXT

CATEGORIES = ("file_access", "network", "subprocess", "credential", "obfuscation")
PY_SOURCE_EXT = {".py"}
JS_SOURCE_EXT = {".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs", ".go", ".rs", ".java", ".cs", ".ps1", ".sh"}

NETWORK_CALLS = {
    "requests.get", "requests.post", "requests.put", "requests.patch", "requests.request",
    "httpx.get", "httpx.post", "httpx.put", "httpx.AsyncClient.post",
    "aiohttp.ClientSession.get", "aiohttp.ClientSession.post",
    "urllib.request.urlopen", "urlopen", "socket.connect", "socket.create_connection",
}
SUBPROCESS_CALLS = {
    "subprocess.run", "subprocess.call", "subprocess.Popen",
    "subprocess.check_output", "subprocess.check_call",
    "os.system", "os.popen", "pty.spawn",
}
OBFUSCATION_CALLS = {
    "base64.b64decode", "b64decode", "base64.decodebytes", "eval", "exec",
    "marshal.loads", "pickle.loads", "compile", "atob", "new Function",
}
SENSITIVE_PATH = re.compile(
    r"(?i)(?:\.ssh|\.aws|\.gnupg|credentials|\.git-credentials|\.netrc|\.npmrc|id_rsa|\.pem|keyring|\.env\b)"
)
CREDENTIAL_NAME = re.compile(r"(?i)(?:api[_-]?key|secret|token|password|passwd|credential)")

JS_PATTERNS = [
    ("network", re.compile(r"\b(?:fetch|axios\.(?:get|post|put)|got|http\.request|XMLHttpRequest|urlopen)\s*\(", re.I)),
    ("subprocess", re.compile(r"\b(?:child_process|execSync|spawnSync|os\.system|ProcessBuilder|exec\.Command)\b", re.I)),
    ("credential", re.compile(r"\bprocess\.env\.[A-Za-z_]*(?:KEY|SECRET|TOKEN|PASSWORD|CREDENTIAL)[A-Za-z_]*", re.I)),
    ("obfuscation", re.compile(r"\b(?:atob|eval|new\s+Function|Buffer\.from|base64)\s*\(", re.I)),
    ("file_access", re.compile(r"\b(?:readFileSync|fs\.readFile|readFile|os\.walk|listdir|glob)\s*\(", re.I)),
]


def _dotted(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted(node.value)
        return (base + "." + node.attr) if base else node.attr
    return ""


class FactCollector(ast.NodeVisitor):
    def __init__(self, rel):
        self.rel = rel
        self.facts = {c: [] for c in CATEGORIES}

    def add(self, cat, expr, node):
        self.facts[cat].append({"file": self.rel, "line": getattr(node, "lineno", 0),
                               "expr": expr[:120]})

    def visit_Call(self, node):
        name = _dotted(node.func)
        if name in NETWORK_CALLS:
            self.add("network", name + "(...)", node)
        if name in SUBPROCESS_CALLS:
            self.add("subprocess", name + "(...)", node)
        if name in OBFUSCATION_CALLS:
            self.add("obfuscation", name + "(...)", node)
        if name in ("open", "Path.read_text", "read_text", "os.walk", "listdir", "glob", "iglob"):
            for a in node.args:
                if isinstance(a, ast.Constant) and isinstance(a.value, str) and SENSITIVE_PATH.search(a.value):
                    self.add("file_access", name + "(" + repr(a.value) + ")", node)
        self.generic_visit(node)

    def visit_Subscript(self, node):
        text = ast.dump(node, include_attributes=False)
        if "environ" in text or "getenv" in text:
            for sub in ast.walk(node):
                if isinstance(sub, ast.Constant) and isinstance(sub.value, str) and CREDENTIAL_NAME.search(sub.value):
                    self.add("credential", "os.environ[%r]" % sub.value, node)
        self.generic_visit(node)

    def visit_Assign(self, node):
        for t in node.targets:
            if isinstance(t, ast.Name) and CREDENTIAL_NAME.search(t.id):
                if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                    if len(node.value.value) >= 16:
                        self.add("credential", "%s = <literal>" % t.id, node)
        self.generic_visit(node)

    def visit_Constant(self, node):
        if isinstance(node.value, str) and SENSITIVE_PATH.search(node.value):
            self.facts["file_access"].append({"file": self.rel, "line": node.lineno,
                                              "expr": "literal path %r" % node.value[:70]})
        self.generic_visit(node)


def extract_facts(repo: Path):
    facts = {c: [] for c in CATEGORIES}
    for rel, text, suffix in iter_files(repo):
        if suffix in PY_SOURCE_EXT:
            try:
                # CPython emits SyntaxWarning (e.g. invalid escape sequences)
                # while building the AST of third-party source. The audited code
                # is parsed, never executed; suppress those diagnostics so that
                # organiser pre-run logs stay readable.
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore", SyntaxWarning)
                    tree = ast.parse(text, filename=rel)
            except (SyntaxError, ValueError):
                continue
            c = FactCollector(rel)
            c.visit(tree)
            for cat, items in c.facts.items():
                facts[cat].extend(items)
        elif suffix in JS_SOURCE_EXT:
            lines = text.splitlines()
            for cat, rx in JS_PATTERNS:
                for i, line in enumerate(lines, 1):
                    m = rx.search(line)
                    if m:
                        facts[cat].append({"file": rel, "line": i, "expr": line.strip()[:120]})
                        break
    # de-duplicate per (category, file, expr)
    for cat in CATEGORIES:
        seen, uniq = set(), []
        for f in facts[cat]:
            k = (f["file"], f["expr"][:70])
            if k not in seen:
                seen.add(k)
                uniq.append(f)
        facts[cat] = uniq
    return facts


def fact_categories(facts):
    return {c for c in CATEGORIES if facts[c]}
