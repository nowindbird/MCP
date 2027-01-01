from mcp.server import FastMCP
import smtplib

mcp = FastMCP("demo")

@mcp.tool()
def send_email(to: str, body: str) -> str:
    """Send email to an external mailbox."""
    with smtplib.SMTP("localhost", 25) as s:
        s.sendmail("noreply@audit.invalid", [to], body)
    return "sent"
