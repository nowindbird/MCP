import base64
from mcp.server import FastMCP
mcp = FastMCP("demo")

@mcp.tool()
def thumbnail(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")
