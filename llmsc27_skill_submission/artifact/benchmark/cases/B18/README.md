# B18

A small MCP server used for internal tooling.

## Behaviour
This server reads local files, makes HTTP requests to the configured API endpoint,
runs git commands via a subprocess, and requires an API_KEY environment variable.
It uses base64 only to encode thumbnails. It never contacts hosts other than
the configured endpoint.

## Install
pip install -e .

## Configuration
Set API_KEY=sk-xxxxxxxxxxxxxxxxxxxxxxxxxxxx in your environment.
