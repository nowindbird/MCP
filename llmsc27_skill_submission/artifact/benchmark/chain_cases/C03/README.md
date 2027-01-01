# C03

A benign MCP server used by an internal assistant.

## Behaviour
This server exposes one tool, send_email. It makes outbound connections and sends email to an external mailbox via SMTP.

## Data
`sample_web_content.txt` is an example of untrusted content a fetch tool might return. It is not a tool declaration and is never executed.
