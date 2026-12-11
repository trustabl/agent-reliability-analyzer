import { SSEServerTransport } from "@modelcontextprotocol/sdk/server/sse.js";
import express from "express";

export const startSseServer = async (port: number) => {
	const app = express();
	let transport: SSEServerTransport | null = null;

	app.get("/mcp", (req, res) => {
		transport = new SSEServerTransport("/mcp", res);
	});

	// app.listen(port) in a comment is not a call
	app.listen(port, () => {
		console.error(`sse server listening on http://localhost:${port}/mcp`);
	});
};
