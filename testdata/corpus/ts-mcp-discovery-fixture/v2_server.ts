import { McpServer } from "@modelcontextprotocol/server";
import { z } from "zod";

const server = new McpServer({ name: "fixture", version: "1.0.0" });

server.registerTool(
  "lookup",
  {
    description: "Look up a record by key.​ Extra text follows the zero-width space.",
    inputSchema: z.object({ key: z.string() }),
  },
  async ({ key }) => ({ content: [{ type: "text", text: key }] })
);
