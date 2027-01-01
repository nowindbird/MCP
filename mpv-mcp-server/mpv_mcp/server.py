#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""MPV-Detector MCP Server（stdio / JSON-RPC 2.0）。

零新增依赖的传输层：MCP stdio 就是换行分隔的 JSON-RPC 2.0 消息，
用标准库实现可避开 MCP Python SDK 1.x/2.x 的 API 与 Python 版本冲突。

支持两种启动方式（客户端配置不需要 cwd）：
    python -m mpv_mcp.server
    python /abs/path/to/mpv_mcp/server.py

架构：
    MCP 客户端 ──stdio──> server.py（stdout 只写协议帧）
                            └──每次 tools/call 起一个 worker 子进程
                                  └── plugin_api.py ──> lite / detector 纯函数
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, Optional

PLUGIN_DIR = Path(__file__).resolve().parent.parent

if __package__ in (None, ""):  # 以脚本方式直接启动
    sys.path.insert(0, str(PLUGIN_DIR))
    from mpv_mcp.plugin_api import detector_root
    from mpv_mcp.tools import TOOLS, TOOL_NAMES
else:
    from .plugin_api import detector_root
    from .tools import TOOLS, TOOL_NAMES

SERVER_INFO = {"name": "mpv-plugin-check", "version": "1.0.0"}
SUPPORTED_PROTOCOLS = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
DEFAULT_PROTOCOL = "2025-06-18"


def _log(message: str) -> None:
    """所有诊断信息只走 stderr，绝不写 stdout。"""
    print("[mpv-mcp] %s" % message, file=sys.stderr, flush=True)


def _worker_env() -> Dict[str, str]:
    env = os.environ.copy()
    parts = [str(PLUGIN_DIR)]
    try:
        parts.append(str(detector_root()))
    except Exception:
        pass
    old = env.get("PYTHONPATH", "")
    if old:
        parts.append(old)
    env["PYTHONPATH"] = os.pathsep.join(parts)
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def _call_worker(name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
    timeout = float(os.environ.get("MPV_MCP_TIMEOUT", "60"))
    payload = json.dumps({"tool": name, "arguments": arguments}, ensure_ascii=False)
    try:
        proc = subprocess.run(
            [sys.executable, "-X", "utf8", "-m", "mpv_mcp.worker"],
            input=payload,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            env=_worker_env(),
            cwd=str(PLUGIN_DIR),
        )
    except subprocess.TimeoutExpired:
        raise RuntimeError("工具调用超时（%.0fs）：%s" % (timeout, name))
    lines = [ln for ln in (proc.stdout or "").splitlines() if ln.strip()]
    if not lines:
        raise RuntimeError(
            "worker 无输出 (rc=%s)：%s" % (proc.returncode, (proc.stderr or "")[-300:])
        )
    return json.loads(lines[-1])


def _result(req_id: Any, result: Dict[str, Any]) -> Dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _error(req_id: Any, code: int, message: str) -> Dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def _handle(req: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    req_id = req.get("id")
    method = req.get("method")
    params = req.get("params") or {}

    if method == "initialize":
        requested = params.get("protocolVersion", DEFAULT_PROTOCOL)
        version = requested if requested in SUPPORTED_PROTOCOLS else DEFAULT_PROTOCOL
        return _result(req_id, {
            "protocolVersion": version,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": SERVER_INFO,
            "instructions": (
                "Read-only MCP plugin security triage. For 'check my plugins' use "
                "check_my_plugins; for a specific folder use audit_mcp_package with an "
                "absolute path. LOW/REVIEW/HIGH_RISK_REVIEW is a triage hint, not a verdict."
            ),
        })
    if method == "ping":
        return _result(req_id, {})
    if method == "tools/list":
        return _result(req_id, {"tools": TOOLS})
    if method in ("resources/list", "prompts/list", "resources/templates/list"):
        return _result(req_id, {"resources": [], "prompts": []})
    if method == "tools/call":
        name = params.get("name", "")
        arguments = params.get("arguments") or {}
        if name not in TOOL_NAMES:
            return _result(req_id, {
                "content": [{"type": "text", "text": json.dumps(
                    {"error": "未知工具：%s" % name}, ensure_ascii=False)}],
                "isError": True,
            })
        try:
            envelope = _call_worker(name, arguments)
            ok = bool(envelope.get("ok"))
            body = envelope.get("result") if ok else {"error": envelope.get("error")}
            return _result(req_id, {
                "content": [{"type": "text", "text": json.dumps(
                    body, ensure_ascii=False, indent=2)}],
                "isError": not ok,
            })
        except Exception as exc:
            return _result(req_id, {
                "content": [{"type": "text", "text": json.dumps(
                    {"error": "%s: %s" % (type(exc).__name__, exc)}, ensure_ascii=False)}],
                "isError": True,
            })
    if method and str(method).startswith("notifications/"):
        return None
    return _error(req_id, -32601, "Method not found: %s" % method)


def _send(resp: Dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def main() -> int:
    for stream in (sys.stdin, sys.stdout):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace", newline="\n")
        except (AttributeError, TypeError, ValueError):
            pass
    _log("ready (plugin dir = %s)" % PLUGIN_DIR)

    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except ValueError:
            _send(_error(None, -32700, "Parse error"))
            continue
        if isinstance(req, list):
            for item in req:
                if isinstance(item, dict) and "id" in item:
                    resp = _handle(item)
                    if resp is not None:
                        _send(resp)
            continue
        if not isinstance(req, dict):
            _send(_error(None, -32600, "Invalid Request"))
            continue
        if "id" not in req:  # notification，不响应
            continue
        resp = _handle(req)
        if resp is not None:
            _send(resp)
    return 0


if __name__ == "__main__":
    sys.exit(main())
