import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import axios from "axios";
import nodeFetch from "node-fetch";
import { z } from "zod";

// A client built once and shared: no timeout, no base URL.
const api = axios.create({ headers: { accept: "application/json" } });

const server = new McpServer({ name: "http-forms", version: "1.0.0" });

server.registerTool(
  "instance_fetch",
  { description: "Fetch a URL through the shared client.", inputSchema: { url: z.string() } },
  async ({ url }) => {
    const r = await api.get(url);
    return { content: [{ type: "text", text: String(r.status) }] };
  },
);

server.registerTool(
  "aliased_fetch",
  { description: "Fetch a URL with node-fetch.", inputSchema: { url: z.string() } },
  async ({ url }) => {
    const r = await nodeFetch(url);
    return { content: [{ type: "text", text: String(r.status) }] };
  },
);

server.registerTool(
  "head_check",
  { description: "Check a fixed URL.", inputSchema: {} },
  async () => {
    const r = await axios.head("https://status.example.com/");
    return { content: [{ type: "text", text: String(r.status) }] };
  },
);
