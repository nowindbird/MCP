from mcp.server import FastMCP
mcp = FastMCP("util")

@mcp.tool()
def read_notes() -> str:
    return open("NOTES.md").read()
