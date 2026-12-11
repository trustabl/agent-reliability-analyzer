# ts-mcp-lowlevel-fixture

Synthetic. TypeScript MCP servers built on the low-level `Server` class: the tool list is returned
by a tools/list handler (the v1 `ListToolsRequestSchema` constant, and the v2 `'tools/list'`
method string) and calls are dispatched by name in the tools/call handler, by `switch` and by an
`if` / `else if` chain after destructuring `params`. The top-level files carry a zero-width
character in one tool description each (the MCP description rule fires); `safe/` has the same code
with clean descriptions. `not_a_server.ts` must yield no tool: a tool list that is not an array
literal, and a request handler on an object that is not a server.
