import { SSEServerTransport } from "@modelcontextprotocol/sdk/server/sse.js";
import express from "express";

export const startSseServer = async (host: string, port: number) => {
	const app = express();
	const authToken = process.env.MCP_AUTH;
	let transport: SSEServerTransport | null = null;

	app.use((req, res, next) => {
		if (authToken && req.headers.authorization !== `Bearer ${authToken}`) {
			res.status(401).end();
			return;
		}
		next();
	});
	app.get("/mcp", (req, res) => {
		transport = new SSEServerTransport("/mcp", res);
	});
	app.listen(port, host, () => {
		console.error("sse server listening");
	});
};
