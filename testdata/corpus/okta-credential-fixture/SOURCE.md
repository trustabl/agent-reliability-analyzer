# Source: original fixture

Authored for the trustabl test corpus. Synthetic repo for AGCFG-024: MCP client configs (`.mcp.json`,
`.amazonq/mcp.json`, `.codex/config.toml`) with literal credential headers on remote servers beside
variable references, placeholders, an input reference and a stdio server; the YAML MCP client configs of
mcp-agent (config, a committed secrets file, a git-ignored one), fast-agent (`url` and `target`), Continue
(`.continue/`), LibreChat and docker cagent (`toolsets` and `mcps`) in the shape each project documents, with
the same literal, variable-reference, placeholder, stdio and non-MCP `headers` cases beside them; a Python module and a TypeScript
module that write a literal credential into a request header, a header assignment, fastmcp bearer options
and an Anthropic MCP server definition, beside environment reads, f-strings, concatenations and
placeholders; a `safe/` folder; and test-path files (a Python one that is not judged, a YAML config that is read and tagged as test). Every token is a made-up string
and every host is an `example.test` name. No external code. Public-domain.
