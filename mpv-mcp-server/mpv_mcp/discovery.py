#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""发现本机 AI 客户端里已配置的 MCP 插件。

只读。绝不返回 env 的值、API key、token 或任何凭据内容。
支持通过 extra_paths 显式指定额外配置文件。
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from .lite import _redact


def _home() -> Path:
    return Path.home()


def _client_paths() -> List[tuple]:
    home = _home()
    appdata = os.environ.get("APPDATA")
    out: List[tuple] = [
        ("WorkBuddy", home / ".workbuddy" / "mcp.json"),
        ("Claude Code", home / ".claude.json"),
        ("Cursor", home / ".cursor" / "mcp.json"),
        ("Windsurf", home / ".codeium" / "windsurf" / "mcp_config.json"),
    ]
    if os.name == "nt" and appdata:
        out.append(("Claude Desktop", Path(appdata) / "Claude" / "claude_desktop_config.json"))
    elif sys_platform() == "darwin":
        out.append(("Claude Desktop", home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json"))
    else:
        out.append(("Claude Desktop", home / ".config" / "Claude" / "claude_desktop_config.json"))

    cwd = Path.cwd()
    for rel in (".mcp.json", ".cursor/mcp.json", ".vscode/mcp.json", "mcp.json"):
        out.append(("project", cwd / rel))
    return out


def sys_platform() -> str:
    import sys
    return sys.platform


def _display_path(p: Path) -> str:
    """把 home 下的绝对路径显示成 ~/...，避免外泄本机用户名。"""
    try:
        return "~/" + str(p.relative_to(_home())).replace("\\", "/")
    except ValueError:
        return p.name


def _sanitize_entry(entry: Dict[str, Any]) -> Dict[str, Any]:
    args = [_redact(str(x)) for x in (entry.get("args") or [])]
    env = entry.get("env") or {}
    return {
        "command": _redact(str(entry.get("command") or "")),
        "args": args,
        "env_keys": sorted(str(k) for k in env.keys()),
        "url": _redact(str(entry.get("url") or "")),
        "cwd": str(entry.get("cwd") or ""),
        "type": str(entry.get("type") or ""),
    }


def discover(extra_paths: Optional[Iterable[str]] = None) -> Dict[str, Any]:
    """扫描常见客户端配置，返回脱敏后的 mcpServers 清单。"""
    candidates = _client_paths()
    for raw in extra_paths or []:
        if raw and str(raw).strip():
            candidates.append(("custom", Path(str(raw)).expanduser().resolve()))

    configs: List[Dict[str, Any]] = []
    errors: List[str] = []
    seen: set = set()
    for client, path in candidates:
        key = str(path).lower()
        if key in seen or not path.is_file():
            continue
        seen.add(key)
        try:
            data = json.loads(path.read_text(encoding="utf-8-sig"))
        except (OSError, ValueError) as exc:
            errors.append("%s: %s" % (_display_path(path), type(exc).__name__))
            continue
        if not isinstance(data, dict):
            continue
        servers = data.get("mcpServers") or data.get("servers") or {}
        if not isinstance(servers, dict) or not servers:
            continue
        entries = []
        for name, entry in servers.items():
            if isinstance(entry, dict):
                entries.append({"name": str(name), "entry": _sanitize_entry(entry)})
        configs.append({
            "client": client,
            "source": _display_path(path),
            "server_count": len(entries),
            "servers": entries,
        })

    return {
        "schema": "mpv.mcp.discovery.v1",
        "configs": configs,
        "client_count": len(configs),
        "total_servers": sum(c["server_count"] for c in configs),
        "errors": errors,
        "read_only": True,
        "privacy": "env 的值永不读取或返回；仅返回变量名与脱敏后的参数。",
    }
