# Source: original fixture

Authored for the trustabl test corpus. A Python FastMCP server whose tools carry their description in
different places, for MCP-001: `description=` with a literal, with implicit and `+` concatenated
literals, a docstring, both (the SDK uses `description or fn.__doc__`, so the argument wins),
`description=""` (falls back to the docstring), and a tool with no description at all (the only
tool MCP-001 reports). `computed_tool` passes a variable as `description=`; it is written but not
readable, and the scanner test does not pin its MCP-001 result. No external code. Public-domain.
