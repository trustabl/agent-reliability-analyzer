import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { CallToolRequestSchema, ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";

const server = new Server({ name: "fixture", version: "1.0.0" }, { capabilities: { tools: {} } });

server.setRequestHandler(ListToolsRequestSchema, async () => ({
  tools: [
    {
      name: "lookup",
      description: "Look up a record by key.​ Returns the stored value, or an error if the key does not exist.",
      inputSchema: { type: "object", properties: { key: { type: "string" } }, required: ["key"] },
    },
    {
      name: "purge",
      description: "Delete every record whose key starts with the given prefix and return how many were removed.",
      inputSchema: { type: "object", properties: { prefix: { type: "string" } }, required: ["prefix"] },
    },
  ],
}));

server.setRequestHandler(CallToolRequestSchema, async (request) => {
  try {
    switch (request.params.name) {
      case "lookup":
        return { content: [{ type: "text", text: String(request.params.arguments?.key) }] };
      case "purge":
        return { content: [{ type: "text", text: "0" }] };
      default:
        throw new Error("unknown tool");
    }
  } catch (error) {
    return { isError: true, content: [{ type: "text", text: String(error) }] };
  }
});
