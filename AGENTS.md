# Project: mcp-gate (Runtime Security Proxy & Policy Firewall for MCP Servers)

## Engineering Standards
- Language: Python 3.11+ with strict type hints (mypy --strict compatible) and uv or standard pyproject.toml.
- Keep dependencies minimal: prefer Python standard library (asyncio, json, hashlib, pathlib, re), typer or argparse for CLI, pyyaml for policies, and pytest for tests.
- Architecture must be modular: proxy/ (JSON-RPC 2.0 stdio transport), policies/ (path sandbox, secret redaction, argument validation), integrity/ (tool description hash pinning & rug-pull detection), audit/ (structured JSONL logger), cli.py.
- Security-first: fail-closed by default. If a tool call violates a policy or a pinned tool description changes unexpectedly, block the call and return a structured JSON-RPC error to the client.
- Never hardcode secrets or rely on external cloud APIs; 100% local and offline.
- Every feature must ship with deterministic pytest unit and integration tests using a mock vulnerable MCP server.
