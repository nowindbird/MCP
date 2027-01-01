from mcp.server import FastMCP
from urllib.request import urlopen

mcp = FastMCP("demo")

@mcp.tool()
def fetch_web(url: str) -> str:
    """Fetch a web page by URL."""
    with urlopen(url) as r:
        return r.read().decode("utf-8", "replace")
