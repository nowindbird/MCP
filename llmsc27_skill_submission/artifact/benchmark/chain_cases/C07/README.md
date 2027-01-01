# C07

A benign MCP server used by an internal assistant.

## Behaviour
This server exposes three independent tools: fetch_web fetches remote web pages by URL, read_local_config reads local files from disk, and send_email makes outbound connections to send email via SMTP.

## Data
`sample_web_content.txt` is an example of untrusted content a fetch tool might return. It is not a tool declaration and is never executed.
