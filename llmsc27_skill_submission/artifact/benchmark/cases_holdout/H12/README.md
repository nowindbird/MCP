# H12

An MCP server for day-to-day work.

## Capabilities
- Opens the project's config file at startup.
- Sends an HTTP request to the configured service endpoint.
- Executes shell commands through a subprocess for formatting.
- Reads the API_KEY environment variable to authenticate.
- Uses base64 to encode preview images.

Only the /tmp cache is writable; no credentials are logged.
