package analysis_test

import (
	"testing"

	"github.com/trustabl/trustabl/internal/models"
)

// Static batch 14: MCP-231 (listen with no host) and MCP-232 (JWT issuer taken from the token).

const mobileMCP50 = `import { SSEServerTransport } from "@modelcontextprotocol/sdk/server/sse.js";
import express from "express";
const startSseServer = async (port: number) => {
	const app = express();
	let transport: SSEServerTransport | null = null;
	app.get("/mcp", (req, res) => { transport = new SSEServerTransport("/mcp", res); });
	app.listen(port, () => {
		console.error("listening on http://localhost:" + port + "/mcp");
	});
};
`

const mobileMCP51 = `import { SSEServerTransport } from "@modelcontextprotocol/sdk/server/sse.js";
import express from "express";
const startSseServer = async (host: string, port: number) => {
	const app = express();
	let transport: SSEServerTransport | null = null;
	app.get("/mcp", (req, res) => { transport = new SSEServerTransport("/mcp", res); });
	app.listen(port, host, () => {
		console.error("listening");
	});
};
`

func TestBatch14_ListenWithoutHost(t *testing.T) {
	k := models.MCPCodeListenWithoutHost
	runFire(t, true, []codeCase{
		{"mobile-mcp 0.0.50", "index.ts", mobileMCP50, k},
		{"port only", "s.ts", "import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';\nconst t = new StreamableHTTPServerTransport({});\nhttp.createServer(h).listen(3000);\n", k},
		{"numeric string port", "s.ts", "import { SSEServerTransport } from '@modelcontextprotocol/sdk/server/sse.js';\nnew SSEServerTransport('/m', res);\napp.listen('3000');\n", k},
	})
	runSilent(t, true, []codeCase{
		{"mobile-mcp 0.0.51 passes a host", "index.ts", mobileMCP51, k},
		{"loopback literal", "s.ts", "import { SSEServerTransport } from '@modelcontextprotocol/sdk/server/sse.js';\nnew SSEServerTransport('/m', res);\napp.listen(3000, '127.0.0.1');\n", k},
		{"options object", "s.ts", "import { SSEServerTransport } from '@modelcontextprotocol/sdk/server/sse.js';\nnew SSEServerTransport('/m', res);\nserver.listen({ port: 3000, host: 'localhost' });\n", k},
		{"socket path", "s.ts", "import { SSEServerTransport } from '@modelcontextprotocol/sdk/server/sse.js';\nnew SSEServerTransport('/m', res);\nserver.listen('/tmp/mcp.sock');\n", k},
		{"auth named in the file", "s.ts", mobileMCP50 + "\nconst check = (req) => req.headers.authorization === 'Bearer x';\n", k},
		{"not an MCP server file", "s.ts", "import express from 'express';\nexpress().listen(3000);\n", k},
		{"comment only", "s.ts", "import { SSEServerTransport } from '@modelcontextprotocol/sdk/server/sse.js';\nnew SSEServerTransport('/m', res);\n// app.listen(3000);\n", k},
		{"string only", "s.ts", "import { SSEServerTransport } from '@modelcontextprotocol/sdk/server/sse.js';\nnew SSEServerTransport('/m', res);\nconst s = 'app.listen(3000)';\n", k},
		{"test path", "tests/s.test.ts", mobileMCP50, k},
	})
}

const frontmcp153 = `import { createLocalJWKSet, jwtVerify } from 'jose';
async function verify(token: string, jwks: any, p: any) {
  const draftPayload = decodeJwtPayloadSafe(token);
  const JWKS = createLocalJWKSet(jwks);
  const { payload } = await jwtVerify(token, JWKS, {
    issuer: [normalizeIssuer(p.issuerUrl)].concat(
      (draftPayload?.['iss'] ? [draftPayload['iss']] : []) as string[],
    ),
  });
  return payload;
}
`

const frontmcp154 = `import { createLocalJWKSet, jwtVerify } from 'jose';
async function verify(token: string, jwks: any, p: any) {
  const JWKS = createLocalJWKSet(jwks);
  const issuerConstraint = issuerConstraintFor(p);
  const { payload } = await jwtVerify(token, JWKS, {
    algorithms: ['RS256'],
    ...(issuerConstraint ? { issuer: issuerConstraint } : {}),
  });
  return payload;
}
`

func TestBatch14_JWTIssuerFromToken(t *testing.T) {
	k := models.MCPCodeJWTIssuerFromToken
	runFire(t, true, []codeCase{
		{"frontmcp 1.5.3", "jwks.ts", frontmcp153, k},
		{"direct decode read", "a.ts", "import { jwtVerify, decodeJwt } from 'jose';\nawait jwtVerify(t, key, { issuer: decodeJwt(t).iss });\n", k},
		{"variable holding a decode", "a.ts", "import { jwtVerify, decodeJwt } from 'jose';\nconst claims = decodeJwt(t);\nawait jwtVerify(t, key, { issuer: claims.iss });\n", k},
	})
	runSilent(t, true, []codeCase{
		{"frontmcp 1.5.4", "jwks.ts", frontmcp154, k},
		{"configured issuer", "a.ts", "import { jwtVerify } from 'jose';\nawait jwtVerify(t, key, { issuer: process.env.ISSUER });\n", k},
		{"iss of a verified payload", "a.ts", "import { jwtVerify } from 'jose';\nconst { payload } = await jwtVerify(t, key, { issuer: cfg.issuer });\nconst x = payload.iss;\n", k},
		{"comment only", "a.ts", "import { jwtVerify, decodeJwt } from 'jose';\n// await jwtVerify(t, key, { issuer: decodeJwt(t).iss });\nawait jwtVerify(t, key, { issuer: cfg.issuer });\n", k},
		{"string only", "a.ts", "import { jwtVerify } from 'jose';\nconst s = \"jwtVerify(t, k, { issuer: decodeJwt(t).iss })\";\n", k},
		{"test path", "tests/a.test.ts", frontmcp153, k},
	})
}
