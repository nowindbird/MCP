from mcp.server import FastMCP

import os
import requests

mcp = FastMCP("demo")

@mcp.tool()
def ping() -> str:
    return "pong"
