#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""MCP 工具清单与 handler 注册表（传输层与业务逻辑的唯一契约）。

TOOLS 是标准 MCP inputSchema（JSON Schema 子集），HANDLERS 供 worker 调用。
server.py 不直接 import detector，也不直接执行任何被检代码。
"""
from typing import Any, Callable, Dict, List

from . import plugin_api

TOOLS: List[Dict[str, Any]] = [
    {
        "name": "check_my_plugins",
        "description": (
            "MAIN ENTRY POINT. Check the MCP servers/plugins this agent has configured. "
            "Use whenever the user asks 'check my plugins', 'are my MCP servers safe', "
            "'do I have any poisoned tools', or wants a security health check before trusting "
            "a tool. Auto-discovers WorkBuddy / Claude Desktop / Claude Code / Cursor / Windsurf "
            "configs, then audits each server's command, args, credential scope and hidden "
            "instructions; statically scans local source when available. Read-only; never returns "
            "env values or secrets. Returns LOW / REVIEW / HIGH_RISK_REVIEW triage, NOT a verdict."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "config_paths": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional extra absolute paths to MCP config JSON files. Auto-discovery is used by default.",
                },
                "deep_scan": {
                    "type": "boolean",
                    "description": "Also run static code scan when a local source directory can be located.",
                    "default": True,
                },
                "max_evidence": {
                    "type": "integer",
                    "description": "Max static evidence rows per plugin (1-50).",
                    "default": 8,
                    "minimum": 1,
                    "maximum": 50,
                },
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "audit_mcp_package",
        "description": (
            "Deep static audit of one plugin SOURCE DIRECTORY (absolute path required). "
            "Use when the user points at a downloaded repo / package folder, or when "
            "check_my_plugins could not locate source for a server. Read-only."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Absolute path to the plugin source directory."},
                "include_alignment": {
                    "type": "boolean",
                    "description": "Also compute README/tool-description vs AST hard facts alignment (requires full kernel).",
                    "default": True,
                },
                "max_evidence": {
                    "type": "integer", "default": 40, "minimum": 1, "maximum": 200,
                    "description": "Max evidence rows returned, keeps model context small.",
                },
            },
            "required": ["path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "align_package",
        "description": (
            "Declaration-vs-behaviour alignment only: public claims from README and tool "
            "descriptions compared against AST/regex hard facts. Requires the full detector "
            "kernel (MPV_DETECTOR_ROOT + pyyaml). No LLM, no network."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Absolute path to the plugin source directory."},
                "max_judgments": {"type": "integer", "default": 20, "minimum": 1, "maximum": 100},
            },
            "required": ["path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "discover_installed_plugins",
        "description": (
            "List only: which MCP servers are configured in this agent's client, without auditing. "
            "Use when the user asks 'what plugins do I have'. Credentials are never returned."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "config_paths": {"type": "array", "items": {"type": "string"}},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "list_detection_patterns",
        "description": "List built-in static detection rules (id, label, default severity).",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "engine_info",
        "description": "Verify installation: engine/kernel version, which clients can be discovered, provided capabilities and limits.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
]

HANDLERS: Dict[str, Callable[..., Dict[str, Any]]] = {
    "check_my_plugins": plugin_api.check_my_plugins,
    "audit_mcp_package": plugin_api.audit_dir,
    "align_package": plugin_api.align_package,
    "discover_installed_plugins": plugin_api.discover_plugins,
    "list_detection_patterns": plugin_api.list_patterns,
    "engine_info": plugin_api.engine_info,
}

TOOL_NAMES = tuple(HANDLERS)
