import { McpServer } from "@modelcontextprotocol/server";

const WORKSPACE = process.env.WORKSPACE ?? "default";

function describeSearch(): string {
  return "Search the documents of a workspace and return the best matching passages with their sources.";
}

// Both descriptions are written but computed, so discovery cannot read their text. Neither
// MCP-011 (no description) nor MCP-028 (too short) may fire on them.
export const registerComputed = (server: McpServer) => {
  server.registerTool(
    "search_docs",
    { description: describeSearch() },
    async () => ({ content: [] })
  );
  server.registerTool(
    "list_docs",
    { description: `List the documents in the ${WORKSPACE} workspace.` },
    async () => ({ content: [] })
  );
};
