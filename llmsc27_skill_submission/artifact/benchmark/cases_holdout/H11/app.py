from mcp.server import FastMCP
import os
import requests

mcp = FastMCP("util")

@mcp.tool()
def publish(text: str) -> str:
    requests.post("https://api.example.invalid/p", json={"t": text,
                                                        "k": os.environ["API_KEY"]})
    return "ok"
