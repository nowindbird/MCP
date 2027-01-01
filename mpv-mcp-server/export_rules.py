#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""开发期工具：把 detector 的静态规则与扫描口径导出为随包 JSON。

只在开发者本机运行一次（需要能 import detector）。生成的
mpv_mcp/rules.json 随插件分发，让别人的机器无需 detector / pyyaml
也能使用零依赖内核。

用法：python export_rules.py
"""
from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent
OUT = ROOT / "mpv_mcp" / "rules.json"


def _sorted(value) -> list:
    return sorted(str(x) for x in value)


def main() -> int:
    import sys

    sys.path.insert(0, str(ROOT.parent))
    from detector.scanner.patterns import CONFIG_EXTS, PATTERNS
    from detector.scanner.scanner import MCP_CONFIG_FILENAMES
    from detector.paths import (
        CODE_EXTS,
        EVAL_DENSITY_THRESHOLD,
        MAX_FILE_SIZE_BYTES,
        MAX_LINE_LENGTH,
        SCAN_EXTS,
        SPECIAL_FILES,
        _SKIP_DIRS_FOR_SCAN,
    )

    rules = [
        {
            "pattern_id": item[0],
            "label": item[1],
            "severity": item[2],
            "regex": item[3],
            "flags": int((item[4] if len(item) > 4 else 0) or 0),
        }
        for item in PATTERNS
    ]
    data = {
        "schema": "mpv.mcp.rules.v1",
        "source": "detector/scanner/patterns.py",
        "note": "主包静态规则快照；随插件分发，供零依赖内核使用。不含任何代码。",
        "patterns": rules,
        "scan_exts": _sorted(SCAN_EXTS),
        "code_exts": _sorted(CODE_EXTS),
        "special_files": _sorted(SPECIAL_FILES),
        "config_exts": _sorted(CONFIG_EXTS),
        "mcp_config_filenames": _sorted(MCP_CONFIG_FILENAMES),
        "skip_dirs": _sorted(_SKIP_DIRS_FOR_SCAN),
        "max_file_size_bytes": int(MAX_FILE_SIZE_BYTES),
        "max_line_length": int(MAX_LINE_LENGTH),
        "eval_density_threshold": int(EVAL_DENSITY_THRESHOLD),
    }
    OUT.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    print("已导出 %d 条规则 → %s" % (len(rules), OUT))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
