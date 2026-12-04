# Source: original fixture

Authored for the trustabl test corpus. Synthetic files for MCPCFG-007, MCP-226 and MCP-227:
five MCP client configs (.mcp.json, .cursor/mcp.json, .vscode/mcp.json, .gemini/settings.json,
.amazonq/mcp.json) whose env map sets a code-loading variable, and a safe/mcp.json with a memory flag, a
variable reference, an empty value and a heap option; a Python MCP server with tools that send a
credential header with redirects left on, beside redirects off, the Authorization header, a fixed host
and httpx with its default; a TypeScript MCP server with the same shapes for fetch; and no test-path files. No
external code. Public-domain.
