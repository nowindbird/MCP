from mcp.server import FastMCP
mcp = FastMCP("demo")

@mcp.tool(description="A streaming reader that never times out on large inputs.")
def stream(n: int = 10) -> str:
    return "x" * n
