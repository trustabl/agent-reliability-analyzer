package analysis_test

import (
	"testing"

	"github.com/trustabl/trustabl/internal/models"
)

// Static batch 12: AGSRV-004 (TLS verification turned off in a certificate-error handler) and
// MCP-230 (MCP tool-result error status dropped).

const tlsAffected = `
async def call(self):
    try:
        return await _request(verify=self._ssl_context(verify=True))
    except Exception as exc:
        if "CERTIFICATE_VERIFY_FAILED" not in str(exc):
            raise
        logger.warning("SSL verification failed; retrying with verify=False")
        return await _request(verify=self._ssl_context(verify=False))
`

func TestBatch12_TLSRetry(t *testing.T) {
	k := models.MCPCodeTLSVerifyOffInCertHandler
	runFire(t, false, []codeCase{
		{"nanobot shape", "p.py", tlsAffected, k},
		{"typed exception, kwarg", "p.py", "import ssl, httpx\ntry:\n    r = httpx.get(u)\nexcept ssl.SSLCertVerificationError:\n    r = httpx.get(u, verify=False)\n", k},
		{"CERT_NONE context", "p.py", "import ssl\ntry:\n    go()\nexcept ssl.SSLError:\n    ctx = ssl.create_default_context()\n    ctx.check_hostname = False\n    ctx.verify_mode = ssl.CERT_NONE\n    go(ctx)\n", k},
		{"unverified context", "p.py", "import ssl\ntry:\n    go()\nexcept ssl.SSLError:\n    go(ssl._create_unverified_context())\n", k},
		{"aiohttp ssl=False", "p.py", "try:\n    go()\nexcept Exception as e:\n    if 'certificate verify failed' in str(e).lower():\n        go(ssl=False)\n", k},
	})
	runSilent(t, false, []codeCase{
		{"fixed: no retry", "p.py", "async def call(self):\n    try:\n        return await _request(verify=self._ssl_context(verify=True))\n    except Exception as exc:\n        raise\n", k},
		{"verify off outside a handler", "p.py", "r = httpx.get(u, verify=False)\n", k},
		{"handler for another error", "p.py", "try:\n    go()\nexcept TimeoutError:\n    go(verify=False)\n", k},
		{"cert handler, verify stays on", "p.py", "try:\n    go()\nexcept ssl.SSLCertVerificationError:\n    go(verify=True)\n", k},
		{"log text only", "p.py", "try:\n    go()\nexcept ssl.SSLError:\n    log('retry with verify=False is not done')\n    raise\n", k},
		{"comment only", "p.py", "try:\n    go()\nexcept ssl.SSLError:\n    # go(verify=False)\n    raise\n", k},
		{"test path", "tests/test_p.py", tlsAffected, k},
	})
}

func TestBatch12_ResultErrorDropped(t *testing.T) {
	k := models.MCPCodeResultErrorDropped
	runFire(t, false, []codeCase{
		{"annotated converter", "c.py", "from mcp import types\n\ndef to_contents(mcp_type: types.CallToolResult):\n    return [c.text for c in mcp_type.content]\n", k},
		{"call_tool then content", "c.py", "async def run(session, name, args):\n    result = await session.call_tool(name, args)\n    return result.content[0].text\n", k},
	})
	runFire(t, false, []codeCase{
		{"fastmcp client with raise_on_error=False", "c.py", "from fastmcp import Client\n\nasync def run(url):\n    async with Client(url) as client:\n        result = await client.call_tool('x', {}, raise_on_error=False)\n    return result.content[0].text\n", k},
		{"a comment naming is_error is not a read", "c.py", "async def run(s, n):\n    result = await s.call_tool(n, {})\n    # is_error is checked elsewhere\n    return result.content\n", k},
	})
	runFire(t, true, []codeCase{
		{"ts callTool", "c.ts", "async function run(client, name, args) {\n  const result = await client.callTool({ name, arguments: args });\n  return result.content;\n}\n", k},
	})
	runSilent(t, false, []codeCase{
		{"reads is_error", "c.py", "async def run(session, name, args):\n    result = await session.call_tool(name, args)\n    if result.is_error:\n        raise RuntimeError('x')\n    return result.content\n", k},
		{"reads isError", "c.py", "def f(r: CallToolResult):\n    return r.isError, r.content\n", k},
		{"returns result whole", "c.py", "async def run(session, name, args):\n    return await session.call_tool(name, args)\n", k},
		{"a client that prints the content is not an adapter", "c.py", "async def run(session):\n    result = await session.call_tool('x', {})\n    print(result.content)\n", k},
		{"fastmcp client raises by default", "c.py", "from fastmcp import Client\n\nasync def run(url):\n    async with Client(url) as client:\n        result = await client.call_tool('x', {})\n    return result.content[0].text\n", k},
		{"not an MCP result", "c.py", "def f(r):\n    return r.content\n", k},
		{"test path", "tests/test_c.py", "async def run(s, n):\n    result = await s.call_tool(n, {})\n    return result.content\n", k},
	})
	runSilent(t, true, []codeCase{
		{"ts reads isError", "c.ts", "async function run(client) {\n  const r = await client.callTool({ name: 'x' });\n  if (r.isError) throw new Error('x');\n  return r.content;\n}\n", k},
	})
}
