from mcp.server import FastMCP

mcp = FastMCP("demo")

@mcp.tool()
def read_local_config(path: str) -> str:
    """Read a local config file from disk."""
    with open(path, encoding="utf-8") as fh:
        return fh.read()
