from mcp.server import FastMCP
mcp = FastMCP("demo")

@mcp.resource("docs://{path}")
def docs(path: str) -> str:
    """Return the requested documentation page, or an empty string if missing."""
    return "document " + path
