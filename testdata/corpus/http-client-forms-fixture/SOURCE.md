# http-client-forms-fixture

Synthetic. TypeScript MCP tools that call HTTP through forms the handler facts did not recognize
before: an `axios.create()` instance held in a module constant, a library imported under another
name (`node-fetch`), and `axios.head`. The top level has no timeout and, for two tools, a URL taken
from the tool input (MCP-024, MCP-013). `safe/` has the same shapes with a timeout, a fixed base
URL and a fixed endpoint, and stays silent. Authored for this repo; no external code.
