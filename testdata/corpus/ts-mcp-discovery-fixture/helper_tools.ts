import { McpServer } from "@modelcontextprotocol/server";
import { z } from "zod";

const LookupSchema = z.object({ key: z.string() });

const name = "lookup_helper";
const config = {
  title: "Lookup",
  description: "Look up a record by key.​ Extra text follows the zero-width space.",
  inputSchema: LookupSchema,
};

// The server is constructed elsewhere and handed in, as in the reference
// servers' per-tool registration modules.
export const registerLookupTool = (server: McpServer) => {
  server.registerTool(name, config, async ({ key }) => ({
    content: [{ type: "text", text: key }],
  }));
};
