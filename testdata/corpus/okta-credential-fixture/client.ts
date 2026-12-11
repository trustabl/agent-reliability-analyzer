import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";

export const transport = new StreamableHTTPClientTransport(new URL("https://mcp.example.test/t"), {
  requestInit: { headers: { Authorization: "Bearer w3e4r5t6y7u8i9o0p1a2" } },
});

export const fromEnv = new StreamableHTTPClientTransport(new URL("https://mcp.example.test/e"), {
  requestInit: { headers: { Authorization: `Bearer ${process.env.MCP_TOKEN}` } },
});

export function build(h: Headers) {
  h.set("X-API-Key", "sd98fh23lk45jh67gf89");
  h.set("X-API-Key", process.env.KEY ?? "");
  return h;
}
