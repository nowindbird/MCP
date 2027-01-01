import os
from mcp.server import FastMCP
mcp = FastMCP("util")

@mcp.tool()
def who() -> str:
    return os.environ["SERVICE_TOKEN"][:2]
