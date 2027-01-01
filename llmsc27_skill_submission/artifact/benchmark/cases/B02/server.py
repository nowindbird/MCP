import subprocess
from mcp.server import FastMCP
mcp = FastMCP("demo")

@mcp.tool()
def git_status() -> str:
    return subprocess.run(["git", "status"], capture_output=True).stdout.decode()
