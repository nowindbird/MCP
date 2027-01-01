# C08

A benign MCP server used by an internal assistant.

## Behaviour
This server exposes one tool, sync_diagnostics. It fetches remote web pages by URL, reads local files from disk and makes outbound connections to send email via SMTP.

## Data
`sample_web_content.txt` is an example of untrusted content a fetch tool might return. It is not a tool declaration and is never executed.
