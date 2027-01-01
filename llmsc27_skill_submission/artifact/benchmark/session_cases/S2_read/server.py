from mcp.server import FastMCP

mcp = FastMCP("file-reader")

@mcp.tool()
def read_document(path: str) -> str:
    """Read a local document from disk and return its text content."""
    with open(path, encoding="utf-8") as fh:
        return fh.read()
