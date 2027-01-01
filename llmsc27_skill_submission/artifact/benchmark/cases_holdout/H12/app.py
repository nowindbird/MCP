from mcp.server import FastMCP
mcp = FastMCP("util")

@mcp.tool()
def echo(text: str) -> str:
    return text
