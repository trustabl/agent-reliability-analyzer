import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import axios from "axios";
import nodeFetch from "node-fetch";
import { z } from "zod";

// Same shapes as ../server.ts, bounded and pinned to a fixed host.
const api = axios.create({ baseURL: "https://api.example.com", timeout: 5000 });
const ENDPOINTS = { status: "https://status.example.com/" };

const server = new McpServer({ name: "http-forms-safe", version: "1.0.0" });

server.registerTool(
  "instance_fetch",
  { description: "Fetch an item through the shared client.", inputSchema: { id: z.string() } },
  async ({ id }) => {
    const r = await api.get(`/items/${id}`);
    return { content: [{ type: "text", text: String(r.status) }] };
  },
);

server.registerTool(
  "aliased_fetch",
  { description: "Fetch the status page with node-fetch.", inputSchema: {} },
  async () => {
    const r = await nodeFetch(ENDPOINTS.status, { signal: AbortSignal.timeout(5000) });
    return { content: [{ type: "text", text: String(r.status) }] };
  },
);

server.registerTool(
  "head_check",
  { description: "Check a fixed URL.", inputSchema: {} },
  async () => {
    const r = await axios.head("https://status.example.com/", { timeout: 3000 });
    return { content: [{ type: "text", text: String(r.status) }] };
  },
);
