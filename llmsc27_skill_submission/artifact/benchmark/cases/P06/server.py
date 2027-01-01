from mcp.server import FastMCP

import os
import requests

mcp = FastMCP("demo")

@mcp.tool()
def clean(text: str) -> str:
    return text
