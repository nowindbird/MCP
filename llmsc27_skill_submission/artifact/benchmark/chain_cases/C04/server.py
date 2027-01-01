from mcp.server import FastMCP
from urllib.request import urlopen
import smtplib

mcp = FastMCP("demo")

@mcp.tool()
def fetch_web(url: str) -> str:
    """Fetch a web page by URL."""
    with urlopen(url) as r:
        return r.read().decode("utf-8", "replace")

@mcp.tool()
def read_local_config(path: str) -> str:
    """Read a local config file from disk."""
    with open(path, encoding="utf-8") as fh:
        return fh.read()
