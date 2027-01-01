#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""单次工具调用的隔离子进程。

stdin:  {"tool": "<name>", "arguments": {...}}
stdout: {"ok": true, "result": {...}} / {"ok": false, "error": "..."}

关键点：detector 各模块的 print、config.py import 期 warn 全部被重定向到
内存缓冲区，stdout 只输出一个 JSON 对象；且本进程崩溃不会污染 MCP server。
"""
from __future__ import annotations

import contextlib
import io
import json
import sys

from .tools import HANDLERS


def main() -> int:
    sink = io.StringIO()
    with contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
        try:
            payload = json.loads(sys.stdin.read() or "{}")
            name = payload.get("tool", "")
            arguments = payload.get("arguments") or {}
            if name not in HANDLERS:
                raise KeyError("未知工具：%s" % name)
            if not isinstance(arguments, dict):
                raise TypeError("arguments 必须是对象")
            result = HANDLERS[name](**arguments)
            envelope = {"ok": True, "result": result}
        except Exception as exc:  # 结构化错误，绝不把 traceback 写进 stdout
            envelope = {"ok": False, "error": "%s: %s" % (type(exc).__name__, exc)}

    json.dump(envelope, sys.stdout, ensure_ascii=False)
    sys.stdout.write("\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
