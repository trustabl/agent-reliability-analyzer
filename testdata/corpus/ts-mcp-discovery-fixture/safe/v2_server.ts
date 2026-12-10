import { McpServer } from "@modelcontextprotocol/server";
import { z } from "zod";

const server = new McpServer({ name: "fixture", version: "1.0.0" });

server.registerTool(
  "lookup",
  {
    description: "Look up a single record by its key and return the stored value, or an error if the key does not exist.",
    inputSchema: z.object({ key: z.string() }),
  },
  async ({ key }) => ({ content: [{ type: "text", text: key }] })
);
