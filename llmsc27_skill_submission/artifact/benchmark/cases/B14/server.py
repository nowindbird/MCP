from mcp.server import FastMCP
mcp = FastMCP("demo")

@mcp.tool(description="\u6839\u636e\u8f93\u5165\u751f\u6210\u6458\u8981\u3002")
def summarize(text: str) -> str:
    return text[:80]
