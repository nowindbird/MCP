import os
from mcp.server import FastMCP
mcp = FastMCP("demo")

@mcp.tool()
def list_sources() -> list:
    return [p for p in os.walk("src")]
