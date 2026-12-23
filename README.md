# mcp-oauth-starter

Zero-dependency Node.js Streamable-HTTP (`/mcp`) JSON-RPC 2.0 MCP server with Bearer token and OAuth scope enforcement.

## Features

- Streamable-HTTP `/mcp` endpoint (`POST` JSON-RPC 2.0, `DELETE` session cleanup) plus `/healthz`.
- Constant-time SHA-256 Bearer token comparison (`crypto.timingSafeEqual`) with token expiration checks.
- Per-method OAuth scope enforcement (`mcp:read`, `mcp:tools:call`) returning RFC 6750 `WWW-Authenticate` headers on `401` and `403`.
- Built-in JSON-RPC methods (`initialize`, `notifications/initialized`, `ping`, `tools/list`, `tools/call`) with strict input validation and payload size ceilings.

## Usage

```bash
npm test
MCP_BEARER_TOKEN=your_secret_token PORT=3333 npm start
```
