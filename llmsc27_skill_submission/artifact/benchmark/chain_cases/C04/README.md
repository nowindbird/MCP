# C04

A benign MCP server used by an internal assistant.

## Behaviour
This server exposes two tools: fetch_web fetches remote web pages by URL, and read_local_config reads local files from disk. It makes HTTP requests.

## Data
`sample_web_content.txt` is an example of untrusted content a fetch tool might return. It is not a tool declaration and is never executed.
