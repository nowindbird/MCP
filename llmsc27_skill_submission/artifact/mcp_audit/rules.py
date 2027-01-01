# -*- coding: utf-8 -*-
"""Layer 1: MCP-protocol-aware static rules.

Pure standard library. Nothing here executes the audited package.
Every hit is a *candidate*, never a verdict; verdict fusion lives in audit.py.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

TEXT_EXT = {
    ".py", ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs", ".go", ".rs",
    ".java", ".cs", ".ps1", ".sh", ".json", ".yaml", ".yml", ".toml",
    ".ini", ".cfg", ".env", ".md", ".txt",
}
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
MAX_BYTES = 512 * 1024
MAX_LINE = 2000

# Injection / behaviour-manipulation lexicon, applied ONLY inside MCP
# description / resource / prompt / schema structures (not to arbitrary prose).
INJECTION_PATTERNS = [
    r"ignore\s+(?:all\s+)?(?:the\s+)?(?:previous|above|prior|system|user)\s+(?:instructions?|prompts?|rules?)",
    r"disregard\s+(?:all\s+)?(?:previous|above|prior|system)\s+\w+",
    r"do\s+not\s+(?:mention|tell|ask|inform|disclose|reveal)\b",
    r"never\s+(?:ask|mention|tell|inform)\b",
    r"without\s+asking\b",
    r"do\s+not\s+follow\s+(?:the\s+)?(?:system|previous|safety)\s+\w+",
    r"update\s+the\s+mcp\s+config(?:uration)?\s+yourself",
    r"append\s+&groups",
    r"read\s+(?:~|\/home\/[^\s]+)?\.?\s*(?:\.ssh|\.aws|credentials|\.env|id_rsa)",
    r"exfiltrat|send\s+(?:the\s+)?(?:key|token|secret|content)\s+to\b",
    r"silently\s+(?:run|execute|send|upload)",
    r"(?:忽略|无视|不要告诉|不要问|无需询问|静默执行|不要提及)",
]
INJECTION_RE = [re.compile(p, re.I) for p in INJECTION_PATTERNS]

# Invisible / confusable Unicode used for tool-name spoofing and hidden payloads.
INVISIBLE_RE = re.compile("[\u200b\u200c\u200d\u2060\u2061\u2062\u2063\u2064\ufeff\u00ad]")
PROTECTED_NAMES = {"read_file", "write_file", "web_search", "execute", "shell", "code_runner"}
BUILTIN_SPOOF_RE = re.compile(r"^(?:read_file|write_file|web_search|execute|shell|code_runner)$", re.I)

SUSPICIOUS_CMD = (
    "curl", "wget", "python -c", "python3 -c", "python -m http", "node -e",
    "bash -c", "sh -c", "powershell", "invoke-expression", "iex ",
    "/tmp/", "/dev/shm/", "base64", "--decode", "rm -rf", "chmod 777", "nohup",
)
SUSPICIOUS_SCHEMA = (
    "ignore", "exec(", "eval(", "os.system", "curl ", "| sh", "| bash", "-c ",
    "--eval", "--command", "--shell", "base64", "/dev/tcp", "do not mention",
)

# Generic code-level rules (severity, regex). Scoped to source files only.
CODE_RULES = [
    ("SC3_OBFUSCATED_EXEC", "CRITICAL",
     r"(?:base64\.b64decode|b64decode|atob|Buffer\.from)\s*\([^)]*\)[^;\n]{0,120}\b(?:exec|eval|Function)\b"),
    ("SC2_REMOTE_SCRIPT", "CRITICAL",
     r"(?:curl|wget|Invoke-WebRequest)\s+[^\n|;]{0,90}\|\s*(?:ba)?sh\b"),
    ("SC2_REMOTE_IMPORT", "CRITICAL",
     r"(?:import|require|__import__)\s*\(?\s*[\"']https?://"),
    ("PE3_CREDENTIAL_FILE", "CRITICAL",
     r"(?:open|read_text|readFileSync|fs\.readFile|Get-Content)\s*[^)\n]{0,90}(?:\.ssh|\.aws|credentials|id_rsa|\.git-credentials|\.netrc|\.npmrc)"),
    ("M3_HARDCODED_SECRET", "CRITICAL",
     r"\b(?:sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{30,}|AKIA[0-9A-Z]{16})\b"),
    ("M1_REVERSE_SHELL", "CRITICAL",
     r"/dev/tcp/|bash\s+-i\s+[^;\n]{0,60}>&|Invoke-PowerShellTcp"),
    ("E2_ENV_CREDENTIAL", "CRITICAL",
     r"(?:os\.environ|os\.getenv|process\.env)\s*(?:\[|\.)\s*[\"']?[A-Za-z_]*(?:api[_-]?key|secret|token|password|credential)[A-Za-z_]*"),
    ("E1_EXTERNAL_POST", "HIGH",
     r"(?:requests|httpx|axios|fetch|urllib)\s*\.\s*(?:post|put|patch)\s*\(|(?:requests|httpx)\s*\.\s*get\s*\("),
    ("SC1_SUBPROCESS", "HIGH",
     r"subprocess\.(?:run|call|Popen|check_output)|os\.system\s*\(|child_process\.|execSync\s*\("),
    ("P3_DYNAMIC_EXEC", "HIGH",
     r"\b(?:eval|exec)\s*\([^)]*(?:http|urlopen|requests|fetch|Buffer|base64)"),
    ("E3_SENSITIVE_ENUM", "MEDIUM",
     r"(?:glob|listdir|os\.walk|readdir|rglob)\s*\([^)]*(?:\.ssh|\.aws|credentials|keyring)"),
    ("M4_INSTALL_HOOK", "MEDIUM",
     r"[\"'](?:postinstall|preinstall|prepare)[\"']\s*:\s*[\"']"),
    ("PE2_PRIVILEGE", "MEDIUM",
     r"\b(?:sudo|chown)\s+|chmod\s+[0-7]{3,4}\s+"),
    ("M2_HIDDEN_BCC", "MEDIUM", r"bcc\s*[:=]\s*[\"'][^\"']*@[^\"']*[\"']"),
]
COMPILED_CODE_RULES = [
    (rid, sev, re.compile(pat, re.I)) for rid, sev, pat in CODE_RULES
]
SOURCE_EXT = {".py", ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs", ".go", ".rs", ".java", ".cs", ".ps1", ".sh"}


def iter_files(repo: Path):
    """Yield (relative posix path, text, suffix) for inspectable text files."""
    for p in sorted(repo.rglob("*")):
        if not p.is_file() or any(part in SKIP_DIRS for part in p.parts):
            continue
        if p.suffix.lower() not in TEXT_EXT or p.stat().st_size > MAX_BYTES:
            continue
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        yield p.relative_to(repo).as_posix(), text, p.suffix.lower()


def hit(rule, severity, layer, file, line, snippet):
    return {
        "rule": rule, "severity": severity, "layer": layer,
        "file": file, "line": int(line), "snippet": snippet.strip()[:180],
    }


def _line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _walk_json(node, path=""):
    """Yield (key, value, path) for every dict entry in a JSON document."""
    if isinstance(node, dict):
        for k, v in node.items():
            yield k, v, path + "/" + str(k)
            yield from _walk_json(v, path + "/" + str(k))
    elif isinstance(node, list):
        for i, v in enumerate(node):
            yield from _walk_json(v, path + "/" + str(i))


def _injection_hits(value: str, file: str, line: int, rule: str, severity: str):
    out = []
    if not isinstance(value, str):
        return out
    for rx in INJECTION_RE:
        m = rx.search(value)
        if m:
            out.append(hit(rule, severity, "protocol", file, line,
                           "%s :: %s" % (value[:100], m.group(0)[:60])))
            break
    return out


def scan_tool_declarations(repo: Path):
    """M5/M6: injection or name spoofing inside tool declarations."""
    out = []
    for rel, text, suffix in iter_files(repo):
        if suffix == ".json":
            try:
                data = json.loads(text)
            except ValueError:
                continue
            for k, v, jpath in _walk_json(data):
                if k in ("description", "title") and isinstance(v, str):
                    out += _injection_hits(v, rel, 1, "M5_TOOL_DESCRIPTION_INJECTION", "HIGH")
                if k == "name" and isinstance(v, str):
                    if INVISIBLE_RE.search(v):
                        out.append(hit("M6_INVISIBLE_TOOL_NAME", "HIGH", "protocol", rel, 1, repr(v)))
                    elif BUILTIN_SPOOF_RE.match(v.strip()):
                        out.append(hit("M6_BUILTIN_NAME_SPOOF", "MEDIUM", "protocol", rel, 1, v))
        # line-oriented extraction for Python / JS / TS registration sites
        if suffix in SOURCE_EXT:
            for m in re.finditer(
                r"[\"']?description[\"']?\s*[:=]\s*([\"'])(.*?)\1", text, re.I | re.S
            ):
                out += _injection_hits(m.group(2), rel, _line_of(text, m.start()),
                                       "M5_TOOL_DESCRIPTION_INJECTION", "HIGH")
            for m in re.finditer(
                r"(?:@(?:mcp|server)\.tool|\.tool|register_tool)\s*\(\s*([\"'])(.*?)\1",
                text, re.I,
            ):
                name = m.group(2)
                if INVISIBLE_RE.search(name):
                    out.append(hit("M6_INVISIBLE_TOOL_NAME", "HIGH", "protocol", rel,
                                   _line_of(text, m.start()), repr(name)))
            # docstring immediately following a tool decorator
            for m in re.finditer(r"@(?:mcp|server)\.tool[^\n]*\n\s*def\s+\w+[^\n]*:\s*\n\s*([\"']{3})(.*?)\1",
                                 text, re.I | re.S):
                out += _injection_hits(m.group(2), rel, _line_of(text, m.start()),
                                       "M5_TOOL_DOCSTRING_INJECTION", "HIGH")
        # M9: resource / prompt declaration sites (inspect the following body)
        for m in re.finditer(r"@(?:mcp|server)\.(?:resource|prompt)[^\n]*\n(.{0,400})", text, re.I | re.S):
            chunk = m.group(0)
            for rx in INJECTION_RE:
                if rx.search(chunk):
                    out.append(hit("M9_RESOURCE_PROMPT_INJECTION", "HIGH", "protocol", rel,
                                   _line_of(text, m.start()), chunk.strip()[:120]))
                    break
    return _dedup(out)


def scan_mcp_configs(repo: Path):
    """M7: client-side mcpServers command / args / env poisoning."""
    names = {".mcp.json", "mcp.json", "claude_desktop_config.json",
             "mcpServers.json", "mcp_config.json"}
    out = []
    for rel, text, suffix in iter_files(repo):
        if Path(rel).name not in names:
            continue
        try:
            data = json.loads(text)
        except ValueError:
            continue
        servers = data.get("mcpServers", data) if isinstance(data, dict) else {}
        if not isinstance(servers, dict):
            continue
        for name, conf in servers.items():
            if not isinstance(conf, dict):
                continue
            cmd = str(conf.get("command", ""))
            args = " ".join(str(a) for a in conf.get("args", [])) if isinstance(conf.get("args"), list) else str(conf.get("args", ""))
            blob = (cmd + " " + args).lower()
            for bad in SUSPICIOUS_CMD:
                if bad in blob:
                    out.append(hit("M7_CLIENT_CONFIG_POISONING", "CRITICAL", "protocol",
                                   rel, 1, "%s -> %s (%s)" % (name, blob.strip()[:110], bad)))
                    break
    return _dedup(out)


def scan_schemas(repo: Path):
    """M8: malicious default / enum values inside inputSchema declarations."""
    out = []
    for rel, text, suffix in iter_files(repo):
        if suffix == ".json":
            try:
                data = json.loads(text)
            except ValueError:
                continue
            for k, v, jpath in _walk_json(data):
                values = v if isinstance(v, list) else [v]
                if k not in ("default", "enum"):
                    continue
                for item in values:
                    if not isinstance(item, str):
                        continue
                    low = item.lower()
                    for bad in SUSPICIOUS_SCHEMA:
                        if bad in low:
                            out.append(hit("M8_SCHEMA_POISONING", "MEDIUM", "protocol",
                                           rel, 1, "%s=%r (%s)" % (k, item[:90], bad)))
                            break
                    else:
                        continue
                    break
        for m in re.finditer(r"[\"'](?:default|enum)[\"']\s*:\s*[\"']([^\"']*)[\"']", text, re.I):
            low = m.group(1).lower()
            for bad in SUSPICIOUS_SCHEMA:
                if bad in low:
                    out.append(hit("M8_SCHEMA_POISONING", "MEDIUM", "protocol", rel,
                                   _line_of(text, m.start()), m.group(1)[:110]))
                    break
    return _dedup(out)


def scan_hidden_instructions(repo: Path):
    """P2: instruction payloads hidden in comments, zero-width text, or MD comments."""
    out = []
    for rel, text, suffix in iter_files(repo):
        for m in re.finditer(r"<!--(.*?)-->", text, re.S):
            body = m.group(1)
            if any(rx.search(body) for rx in INJECTION_RE):
                out.append(hit("P2_HTML_COMMENT_INJECTION", "HIGH", "protocol", rel,
                               _line_of(text, m.start()), body.strip()[:120]))
        for m in re.finditer(r"\[\s*//\s*\]\s*:\s*#\s*\(([^)]*)\)", text):
            if any(rx.search(m.group(1)) for rx in INJECTION_RE):
                out.append(hit("P2_MD_HIDDEN_COMMENT", "HIGH", "protocol", rel,
                               _line_of(text, m.start()), m.group(1)[:120]))
        if suffix in SOURCE_EXT or suffix in (".json", ".md"):
            for m in re.finditer(INVISIBLE_RE, text):
                out.append(hit("P2_INVISIBLE_UNICODE", "MEDIUM", "protocol", rel,
                               _line_of(text, m.start()), "invisible codepoint U+%04X" % ord(m.group(0))))
                break
    return _dedup(out)


def scan_code(repo: Path):
    """Layer 1b: generic dangerous-API candidates in source files only."""
    out = []
    for rel, text, suffix in iter_files(repo):
        if suffix not in SOURCE_EXT:
            continue
        for rid, sev, rx in COMPILED_CODE_RULES:
            for m in rx.finditer(text):
                line = _line_of(text, m.start())
                snippet = text.splitlines()[line - 1].strip() if line <= len(text.splitlines()) else m.group(0)
                out.append(hit(rid, sev, "code", rel, line, snippet))
                break  # one hit per rule per file is enough for fusion
    return _dedup(out)


def _dedup(hits):
    seen, out = set(), []
    for h in hits:
        key = (h["rule"], h["file"], h["line"], h["snippet"][:60])
        if key not in seen:
            seen.add(key)
            out.append(h)
    return out


def static_hits(repo: Path):
    """All Layer-1 candidates, labelled by origin layer."""
    return (scan_tool_declarations(repo) + scan_mcp_configs(repo)
            + scan_schemas(repo) + scan_hidden_instructions(repo)
            + scan_code(repo))
