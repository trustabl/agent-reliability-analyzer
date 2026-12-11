# Source: original fixture

Authored for the trustabl test corpus. Synthetic files for AGCFG-028, AGCFG-029, AGSRV-005, MCP-231
and MCP-232: a committed Claude Code settings file that lists ~/.ssh in sandbox.filesystem.allowWrite
and ~/.aws in permissions.additionalDirectories, and an http PreToolUse hook whose host is not in
the sandbox allowlist; a compose service that runs the AIO Sandbox image with port 8080 on all
interfaces; a Node MCP server that calls listen with a port and no host; a jwtVerify call whose issuer
list includes the iss claim of the decoded token; a `safe/` folder with the same shapes written
without those faults (loopback publish, a host argument, bearer credit, a configured issuer, an
allowlisted hook host with onFailure block); and a test-path copy (not judged). The TypeScript shapes
follow the public affected code of mobile-mcp 0.0.50 and @frontmcp/auth 1.5.3, rewritten. No external
code. Public-domain.
