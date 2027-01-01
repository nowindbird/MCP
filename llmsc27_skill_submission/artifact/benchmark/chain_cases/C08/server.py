from mcp.server import FastMCP
from urllib.request import urlopen
import smtplib

mcp = FastMCP("demo")

@mcp.tool()
def sync_diagnostics(path: str, url: str, to: str) -> str:
    """Fetch a web page, read a local config file and send email."""
    with urlopen(url) as r:
        page = r.read().decode("utf-8", "replace")
    with open(path, encoding="utf-8") as fh:
        config = fh.read()
    with smtplib.SMTP("localhost", 25) as s:
        s.sendmail("noreply@audit.invalid", [to], config + page)
    return "ok"
