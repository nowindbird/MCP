# -*- coding: utf-8 -*-
"""Build and REAL-verify the anonymous submission bundle (internal tooling).

    cd llmsc27_skill_submission
    python anonymization/build_anonymous_bundle.py

Produces dist/anonymous_submission.zip with fixed metadata and no identity
leaks. Unlike earlier versions, this script:

  * scans BOTH file contents AND file names (bytes + regex);
  * whitelists synthetic ``*.invalid`` addresses and third-party reference URLs
    that are part of the submission, not identity markers;
  * refuses to ship internal review/checklist notes, PDFs or VCS data;
  * RE-READS the finished zip and verifies every entry's name, content,
    timestamp, create_system and ASCII-only path before printing "clean";
  * optionally strips metadata from paper/main.pdf into dist/submission.pdf.

Only the standard library is required; pypdf is optional for PDF sanitising.
"""
from __future__ import annotations

import os
import re
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "dist"
OUT = DIST / "anonymous_submission.zip"

INCLUDE = ("paper", "artifact", "results")
PAPER_ALLOWED = {"main.tex", "sync_results.py"}
EXCLUDE_NAMES = {
    "ANONYMIZATION.md", "SUBMISSION_CHECKLIST.md", "SUBMISSION_NOTES.md",
    "build_anonymous_bundle.py", "main.pdf", "submission.pdf",
    "Thumbs.db", ".DS_Store",
}
EXCLUDE_PARTS = {"__pycache__", ".git", "dist", "anonymization"}
EXCLUDE_SUFFIX = {".pyc", ".pyo", ".zip", ".log", ".docx", ".pdf"}
REQUIRED = ("paper/main.tex", "artifact/SKILL.md", "artifact/README.md",
            "artifact/verify.py", "results/metrics.json",
            "results/chain_metrics.json", "results/real_world.md")

# Literal identity markers (bytes).
SECRETS = [
    "比企谷八幡", "Desktop", "mcp投毒安全检测", "MPV-Detector", "大创",
    "llmscworkshop", "C:\\Users", "D:\\mcp", "/Users/",
]
# Regex markers: (pattern, description). Deliberately conservative -- legitimate
# third-party references must not be treated as identity leaks.
IDENTITY_PATTERNS = [
    (re.compile(r"[A-Za-z]:\\Users\\[^\\\s\"'<>]+", re.I), "Windows home path"),
    (re.compile(r"/(?:Users|home)/[^/\s\"'<>/]+", re.I), "POSIX home path"),
]
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
GITHUB_RE = re.compile(r"https?://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")
# Public third-party references that must be allowed in the paper/bibliography.
URL_ALLOWLIST = ("github.com/invariantlabs-ai/mcp-scan",)
# Generic POSIX path inside synthetic attack fixtures is not an identity marker.
POSIX_ALLOW = ("/home/user", "/Users/name")
# A live credential is checked exactly (never hard-coded here); synthetic
# ``sk-...`` strings inside malicious fixtures are intentionally allowed.
LIVE_KEY = os.environ.get("OPENAI_API_KEY", "")
FIXED_TS = (2026, 1, 1, 0, 0, 0)


def collect():
    files = []
    for top in INCLUDE:
        base = ROOT / top
        for p in sorted(base.rglob("*")):
            if not p.is_file():
                continue
            if p.name in EXCLUDE_NAMES or p.suffix.lower() in EXCLUDE_SUFFIX:
                continue
            if any(part in EXCLUDE_PARTS for part in p.relative_to(ROOT).parts):
                continue
            if top == "paper" and p.name not in PAPER_ALLOWED:
                continue
            files.append(p)
    return files


def scan_bytes(name: str, data: bytes):
    """Return human-readable identity findings for one archive member."""
    hits = []
    for s in SECRETS:
        if s.encode("utf-8") in data or s in name:
            hits.append("literal %r" % s)
    text = data.decode("utf-8", "replace")
    if LIVE_KEY and LIVE_KEY.encode("utf-8") in data:
        hits.append("live API key present")
    for rx, label in IDENTITY_PATTERNS:
        for m in rx.finditer(text):
            if any(a in m.group(0) for a in POSIX_ALLOW):
                continue
            hits.append("regex %s: %s" % (label, m.group(0)))
            break
    for addr in EMAIL_RE.findall(text):
        # Synthetic fixtures use the reserved .invalid TLD by design.
        if not addr.lower().endswith(".invalid"):
            hits.append("real-looking email %s" % addr)
    for url in GITHUB_RE.findall(text):
        if not any(w in url for w in URL_ALLOWLIST):
            hits.append("non-whitelisted GitHub URL %s" % url)
    return hits


def sanitize_pdf():
    """Strip PDF metadata into dist/submission.pdf (best-effort, optional)."""
    src = ROOT / "paper" / "main.pdf"
    if not src.exists():
        print("PDF sanitise: no paper/main.pdf (skip)")
        return
    try:
        from pypdf import PdfReader, PdfWriter
    except ImportError:
        print("PDF sanitise: pypdf not installed (skip; install with pip install pypdf)")
        return
    reader = PdfReader(str(src))
    writer = PdfWriter(clone_from=reader)
    writer.add_metadata({"/Title": "", "/Author": "", "/Subject": "",
                         "/Keywords": "", "/Creator": "", "/Producer": "",
                         "/CreationDate": "", "/ModDate": "",
                         "/PTEX.Fullbanner": ""})
    dst = DIST / "submission.pdf"
    with dst.open("wb") as fh:
        writer.write(fh)
    check = PdfReader(str(dst))
    meta = {k: str(v) for k, v in (check.metadata or {}).items()
            if k in ("/Author", "/Creator", "/Producer", "/Title",
                     "/CreationDate", "/ModDate")}
    leaked = {k: v for k, v in meta.items() if v and "pdfTeX" not in v and "TeX" not in v}
    print("PDF sanitise: %s (%d pages), residual author/title metadata: %s"
          % (dst.name, len(check.pages), leaked or "none"))


def verify_zip():
    """Re-read the written archive and validate every entry for real."""
    problems = []
    with zipfile.ZipFile(OUT) as zf:
        if zf.comment:
            problems.append("zip comment is not empty")
        names = zf.namelist()
        for required in REQUIRED:
            if required not in names:
                problems.append("missing required file: " + required)
        for n in names:
            if n.startswith("/") or ".." in n.split("/") or "\\" in n:
                problems.append("unsafe path: " + n)
            if n.endswith("/"):
                continue
            if ".git/" in n or "/__pycache__/" in n:
                problems.append("VCS/cache entry: " + n)
            if n.lower().endswith(tuple(EXCLUDE_SUFFIX)):
                problems.append("excluded suffix in archive: " + n)
            base = n.rsplit("/", 1)[-1]
            if base.upper().startswith("REVIEW") or base in EXCLUDE_NAMES:
                problems.append("internal note leaked: " + n)
            try:
                n.encode("ascii")
            except UnicodeEncodeError:
                problems.append("non-ASCII file name (UTF-8 flag unverified): " + n)
            info = zf.getinfo(n)
            if tuple(info.date_time) != FIXED_TS:
                problems.append("timestamp not fixed: %s -> %s" % (n, info.date_time))
            if info.create_system != 3:
                problems.append("non-generic create_system: %s -> %d"
                                % (n, info.create_system))
            hits = scan_bytes(n, zf.read(n))
            for h in hits:
                problems.append("identity in %s: %s" % (n, h))
    return names, problems


def main():
    files = collect()
    for p in files:
        hits = scan_bytes(p.name, p.read_bytes())
        if hits:
            print("REFUSING TO BUILD - identity markers in %s:" % p.relative_to(ROOT))
            for h in hits:
                print("   ", h)
            return 1
    missing = [r for r in REQUIRED if not (ROOT / r).exists()]
    if missing:
        print("REFUSING TO BUILD - missing required files:", missing)
        return 1

    DIST.mkdir(exist_ok=True)
    with zipfile.ZipFile(OUT, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.comment = b""
        for p in files:
            rel = p.relative_to(ROOT).as_posix()
            info = zipfile.ZipInfo(rel, date_time=FIXED_TS)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.create_system = 3
            info.external_attr = (0o644 << 16)
            zf.writestr(info, p.read_bytes())

    names, problems = verify_zip()
    print("built:", OUT)
    print("files:", len(names), " compressed bytes:", OUT.stat().st_size)
    print("top-level:", sorted({n.split("/")[0] for n in names}))
    if problems:
        print("IDENTITY / INTEGRITY CHECK FAILED (%d):" % len(problems))
        for x in problems[:30]:
            print("   ", x)
        return 1
    print("identity + integrity check: clean (re-read from written zip)")
    sanitize_pdf()
    return 0


if __name__ == "__main__":
    sys.exit(main())
