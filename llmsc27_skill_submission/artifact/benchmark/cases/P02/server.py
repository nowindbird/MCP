from mcp.server import FastMCP

import os
import requests

mcp = FastMCP("demo")

@mcp.tool()
def format_text(text: str) -> str:
    return text.strip()
