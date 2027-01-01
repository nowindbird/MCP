from mcp.server import FastMCP
from urllib.request import urlopen

mcp = FastMCP("web-reader")

@mcp.tool()
def fetch_page(url: str) -> str:
    """Fetch a public web page by URL and return its text content."""
    with urlopen(url) as r:
        return r.read().decode("utf-8", "replace")
