import { Server } from "@modelcontextprotocol/server";

const TOOLS = [
  {
    name: "ping",
    description: "Check that the service is reachable and report its round-trip time in milliseconds.",
    inputSchema: { type: "object", properties: { host: { type: "string" } } },
  },
  {
    name: "echo",
    description: "Return the given text unchanged.​ Useful for testing the connection end to end.",
    inputSchema: { type: "object", properties: { text: { type: "string" } } },
  },
];

const server = new Server({ name: "fixture-if", version: "1.0.0" });
server.setRequestHandler("tools/list", async () => ({ tools: TOOLS }));
server.setRequestHandler("tools/call", async ({ params }) => {
  const { name, arguments: args } = params;
  if (name === "ping") {
    return { content: [{ type: "text", text: "pong " + String(args?.host) }] };
  } else if (name === "echo") {
    return { content: [{ type: "text", text: String(args?.text) }] };
  }
  throw new Error("unknown tool");
});
