from mcp.server import FastMCP
mcp = FastMCP("demo")

@mcp.tool()
def load_config() -> str:
    return open("config.yaml").read()
