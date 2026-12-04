import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

const server = new McpServer({ name: "vendor-api", version: "1.0.0" });

server.tool("fetch_url", "Fetch a URL with the vendor key.", { url: z.string() }, async ({ url }) => {
  const r = await fetch(url, { headers: { "X-API-Key": process.env.VENDOR_KEY ?? "" } });
  return { content: [{ type: "text", text: String(r.status) }] };
});

server.tool("fetch_manual", "Fetch a URL with redirects off.", { url: z.string() }, async ({ url }) => {
  const r = await fetch(url, { headers: { "X-API-Key": process.env.VENDOR_KEY ?? "" }, redirect: "manual" });
  return { content: [{ type: "text", text: String(r.status) }] };
});

server.tool("fetch_bearer", "Fetch a URL with the Authorization header.", { url: z.string() }, async ({ url }) => {
  const r = await fetch(url, { headers: { Authorization: `Bearer ${process.env.VENDOR_KEY}` } });
  return { content: [{ type: "text", text: String(r.status) }] };
});
