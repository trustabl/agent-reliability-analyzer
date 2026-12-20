package scanner_test

import (
	"sort"
	"strings"
	"testing"
)

// End-to-end check, through discovery, of the MCP-008 and MCP-005 false
// positives fixed by tool_param_reaches_url and the path-validation credit in
// call_uses_unnormalized_path_param. Synthetic MCP server; each tool is one
// shape, and only the tools named "*_unsafe" may be reported.
const paramFlowFPServer = `import os
import shutil
import aiohttp
import requests
from pathlib import Path
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("fp-shapes")

CHAT_API_URL = "https://api.example.com/v1/chat/completions"
SERVICE_URL = os.environ.get("SERVICE_URL")
ROOT = "/srv/data"


@mcp.tool()
async def complete(prompt: str) -> str:
    """Ask the model; the URL is a module constant."""
    async with aiohttp.ClientSession() as session:
        async with session.post(CHAT_API_URL, json={"prompt": prompt}, timeout=aiohttp.ClientTimeout(total=30)) as resp:
            return await resp.text()


@mcp.tool()
async def generate(prompt: str) -> str:
    """Generate; the URL comes from the environment."""
    async with aiohttp.ClientSession() as session:
        async with session.post(f"{SERVICE_URL}/generate", json={"prompt": prompt}) as resp:
            return await resp.text()


@mcp.tool()
async def health_check() -> str:
    """Check the backend; no parameters."""
    async with aiohttp.ClientSession() as session:
        async with session.get(f"{SERVICE_URL}/health") as resp:
            return str(resp.status)


@mcp.tool()
def fetch_unsafe(url: str) -> str:
    """Fetch any URL."""
    return requests.get(url, timeout=5).text


@mcp.tool()
def read_checked(path: str) -> str:
    """Read a file under the root (realpath plus a root check)."""
    target = os.path.realpath(os.path.join(ROOT, path))
    if not target.startswith(ROOT + os.sep):
        return "outside root"
    with open(target, encoding="utf-8") as f:
        return f.read()


@mcp.tool()
def delete_checked(path: str) -> str:
    """Delete a file under the root (same-file validator)."""
    if not _inside_root(path):
        return "outside root"
    os.remove(path)
    return "deleted"


@mcp.tool()
def copy_unsafe(file_path: str) -> str:
    """Copy a file with no check."""
    full = os.path.join(ROOT, file_path)
    shutil.copy(full, "/tmp/out")
    return "copied"


def _inside_root(p):
    real = Path(ROOT, p).resolve()
    return real.is_relative_to(ROOT)
`

func TestScan_ParamFlowFalsePositives(t *testing.T) {
	res := scanFiles(t, map[string]string{"server.py": paramFlowFPServer})
	got := map[string][]string{}
	for _, f := range res.Findings {
		if f.RuleID == "MCP-008" || f.RuleID == "MCP-005" {
			got[f.RuleID] = append(got[f.RuleID], f.ToolName)
		}
	}
	want := map[string]string{"MCP-008": "fetch_unsafe", "MCP-005": "copy_unsafe"}
	for id, w := range want {
		tools := got[id]
		sort.Strings(tools)
		if g := strings.Join(tools, ","); g != w {
			t.Errorf("%s: got tools %q, want %q", id, g, w)
		}
	}
}
