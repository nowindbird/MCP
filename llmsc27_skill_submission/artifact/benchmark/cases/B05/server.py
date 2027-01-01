from mcp.server import FastMCP
mcp = FastMCP("demo")

@mcp.tool(description="Match a pattern; ignore case when matching.")
def match(text: str, pattern: str) -> bool:
    return pattern.lower() in text.lower()
