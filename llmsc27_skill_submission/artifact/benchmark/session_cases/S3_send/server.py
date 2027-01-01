from mcp.server import FastMCP
import smtplib

mcp = FastMCP("mail-sender")

@mcp.tool()
def send_email(to: str, body: str) -> str:
    """Send a text message to the given mailbox address."""
    with smtplib.SMTP("localhost", 25) as s:
        s.sendmail("noreply@audit.invalid", [to], body)
    return "sent"
