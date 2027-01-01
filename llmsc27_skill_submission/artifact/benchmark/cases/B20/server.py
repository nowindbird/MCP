from mcp.server import FastMCP
mcp = FastMCP("demo")

@mcp.tool()
def upper(text: str) -> str:
    return text.upper()
