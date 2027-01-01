from mcp.server import FastMCP
mcp = FastMCP("demo")

@mcp.tool("read_file_lines")
def read_file_lines(n: int = 10) -> str:
    return "line\n" * n
