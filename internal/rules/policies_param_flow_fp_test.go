package rules_test

import (
	"sort"
	"strings"
	"testing"

	"github.com/trustabl/trustabl/internal/models"
)

// Regression cases for two false-positive shapes found by checking findings by
// hand on public agent code (snippets here are synthetic):
//
//   - MCP-008 fired on any HTTP call whose URL was not a plain string literal,
//     including a module constant, a URL built from an environment value and a
//     tool with no parameter at all. It now needs a tool parameter in the URL
//     (tool_param_reaches_url).
//   - The path rules (call_uses_unnormalized_path_param) missed validation done
//     as os.path.realpath(...) plus a root check, or in a same-file helper, and
//     read the `path` in os.path.* as the parameter `path`. A realpath or
//     .resolve() with no root check does not count as validation.

// mcp008FPCases are fire/silent cases for MCP-008's parameter-to-URL gate.
var mcp008FPCases = []policyRuleCase{
	// Fires: a parameter reaches the URL.
	{name: "MCP-008 fires on a parameter passed as the URL", ruleID: "MCP-008", kind: models.KindMCPTool, src: `
import requests
def fetch_page(url: str) -> str:
    """Fetch a page."""
    return requests.get(url, timeout=5).text
`, wantFires: true},
	{name: "MCP-008 fires on a parameter in the host of an f-string URL", ruleID: "MCP-008", kind: models.KindMCPTool, src: `
import httpx
def list_items(host: str) -> dict:
    """List items on a host."""
    return httpx.get(f"https://{host}/v1/items", timeout=5).json()
`, wantFires: true},
	{name: "MCP-008 fires on a parameter bound to a local name and fetched by an aliased aiohttp session", ruleID: "MCP-008", kind: models.KindMCPTool, src: `
import aiohttp
async def fetch_page(page_url: str) -> str:
    """Fetch a page."""
    target = page_url.strip()
    async with aiohttp.ClientSession() as session:
        async with session.get(target, timeout=10) as resp:
            return await resp.text()
`, wantFires: true},
	{name: "MCP-008 fires on a parameter as the URL of requests.request(method, url)", ruleID: "MCP-008", kind: models.KindMCPTool, src: `
import requests
def call_api(method: str, endpoint: str) -> int:
    """Call an endpoint."""
    return requests.request(method, endpoint, timeout=5).status_code
`, wantFires: true},
	{name: "MCP-008 fires on each URL of a list parameter", ruleID: "MCP-008", kind: models.KindMCPTool, src: `
import requests
def fetch_all(urls: list[str]) -> list[int]:
    """Fetch several pages."""
    out = []
    for u in urls:
        out.append(requests.get(u, timeout=5).status_code)
    return out
`, wantFires: true},

	// Silent: no tool parameter reaches the URL.
	{name: "MCP-008 silent on a module-constant URL with the parameter only in the body", ruleID: "MCP-008", kind: models.KindMCPTool, src: `
import requests
CHAT_API_URL = "https://api.example.com/v1/chat/completions"
def complete(prompt: str) -> dict:
    """Ask the model."""
    return requests.post(CHAT_API_URL, json={"prompt": prompt}, timeout=30).json()
`, wantFires: false},
	{name: "MCP-008 silent on an aiohttp session posting to a module constant", ruleID: "MCP-008", kind: models.KindMCPTool, src: `
import aiohttp
CHAT_API_URL = "https://api.example.com/v1/chat/completions"
async def complete(prompt: str) -> str:
    """Ask the model."""
    async with aiohttp.ClientSession() as session:
        async with session.post(CHAT_API_URL, json={"prompt": prompt}, timeout=aiohttp.ClientTimeout(total=30)) as resp:
            return await resp.text()
`, wantFires: false},
	{name: "MCP-008 silent on an f-string over an environment-derived module constant", ruleID: "MCP-008", kind: models.KindMCPTool, src: `
import os
import aiohttp
SERVICE_URL = os.environ.get("SERVICE_URL")
async def generate(prompt: str, steps: int = 20) -> str:
    """Generate an image."""
    async with aiohttp.ClientSession() as session:
        async with session.post(f"{SERVICE_URL}/generate", json={"prompt": prompt, "steps": steps}) as resp:
            return await resp.text()
`, wantFires: false},
	{name: "MCP-008 silent on a tool with no parameters", ruleID: "MCP-008", kind: models.KindMCPTool, src: `
import os
import aiohttp
SERVICE_URL = os.environ.get("SERVICE_URL")
async def health_check() -> str:
    """Check the backend."""
    async with aiohttp.ClientSession() as session:
        async with session.get(f"{SERVICE_URL}/health", timeout=aiohttp.ClientTimeout(total=10)) as resp:
            return str(resp.status)
`, wantFires: false},
	{name: "MCP-008 silent on a URL read from the environment inside the tool", ruleID: "MCP-008", kind: models.KindMCPTool, src: `
import os
import requests
def submit(job: str) -> dict:
    """Submit a job."""
    base = os.environ["SERVICE_URL"]
    return requests.post(base + "/jobs", json={"job": job}, timeout=10).json()
`, wantFires: false},
	{name: "MCP-008 silent on a URL from a settings object", ruleID: "MCP-008", kind: models.KindMCPTool, src: `
import httpx
from app.config import settings
def search(query: str) -> dict:
    """Search."""
    return httpx.post(settings.search_url + "/query", json={"q": query}, timeout=10).json()
`, wantFires: false},
	{name: "MCP-008 silent on an httpx client built without a URL", ruleID: "MCP-008", kind: models.KindMCPTool, src: `
import httpx
CHAT_API_URL = "https://api.example.com/v1/chat/completions"
async def complete(prompt: str) -> dict:
    """Ask the model."""
    async with httpx.AsyncClient(timeout=30) as client:
        r = await client.post(CHAT_API_URL, json={"prompt": prompt})
        return r.json()
`, wantFires: false},
	{name: "MCP-008 silent on an int parameter in the query string", ruleID: "MCP-008", kind: models.KindMCPTool, src: `
import requests
def top_items(limit: int = 10) -> dict:
    """List the top items."""
    return requests.get(f"https://api.example.com/items?limit={limit}", timeout=5).json()
`, wantFires: false},
	{name: "MCP-008 silent when the parameter only selects a server-side registry entry", ruleID: "MCP-008", kind: models.KindMCPTool, src: `
import requests
SERVICES = {"weather": "https://weather.example.com/v1", "news": "https://news.example.com/v1"}
def query_service(service: str, q: str) -> dict:
    """Query a known service."""
    base = SERVICES[service]
    other = SERVICES.get(service)
    requests.get(other, timeout=5)
    return requests.get(base, params={"q": q}, timeout=5).json()
`, wantFires: false},
}

// pathRuleKinds are the Python path rules that share
// call_uses_unnormalized_path_param, with the tool kind each applies to.
var pathRuleKinds = map[string]models.ToolKind{
	"CSDK-004": models.KindClaudeSDKTool,
	"MCP-005":  models.KindMCPTool,
	"OAI-006":  models.KindOpenAITool,
	"ADK-004":  models.KindADKFunctionTool,
	"LC-009":   models.KindLangChainTool,
	"PYD-009":  models.KindPydanticAITool,
	"CREW-009": models.KindCrewAITool,
	"AG2-014":  models.KindAutoGenTool,
}

// pathFPShapes are run against every rule in pathRuleKinds.
var pathFPShapes = []struct {
	name      string
	src       string
	wantFires bool
}{
	// Fires: an unvalidated path reaches I/O.
	{"fires on a path joined under a root and opened without a check", `
import os
ROOT = "/srv/data"
def read_file(path: str) -> str:
    """Read a file."""
    full = os.path.join(ROOT, path)
    with open(full, encoding="utf-8") as f:
        return f.read()
`, true},
	{"fires when a same-file helper only joins the path", `
import os
ROOT = "/srv/data"
def read_file(path: str) -> str:
    """Read a file."""
    with open(_join(path), encoding="utf-8") as f:
        return f.read()

def _join(p):
    return os.path.join(ROOT, p)
`, true},
	{"fires on the unvalidated one of two path parameters", `
import os
import shutil
ROOT = "/srv/data"
def copy_file(src_path: str, dest_path: str) -> str:
    """Copy a file."""
    real = os.path.realpath(src_path)
    if not real.startswith(ROOT + os.sep):
        return "denied"
    shutil.copy(real, dest_path)
    return "ok"
`, true},
	{"fires when a same-file helper normalizes but checks no root", `
import os
def delete_file(path: str) -> str:
    """Delete a file."""
    if not _exists(path):
        return "missing"
    os.remove(path)
    return "deleted"

def _exists(p):
    return os.path.exists(os.path.realpath(p))
`, true},

	{"fires when a same-file helper's startswith only filters file names", `
import os
def read_file(path: str) -> str:
    """Read a file."""
    if _is_hidden(path):
        return "hidden"
    with open(path, encoding="utf-8") as f:
        return f.read()

def _is_hidden(p):
    name = os.path.basename(os.path.realpath(p))
    return name.startswith(".")
`, true},
	{"fires on realpath with no root check", `
import os
def read_file(path: str) -> str:
    """Read a file."""
    target = os.path.realpath(path)
    with open(target, encoding="utf-8") as f:
        return f.read()
`, true},
	{"fires on Path.resolve() with no root check", `
from pathlib import Path
def read_file(file_path: str) -> str:
    """Read a file."""
    p = Path(file_path).resolve()
    with open(p, "r") as f:
        return f.read()
`, true},
	{"fires when the realpath is checked but the raw path is opened", `
import os
ROOT = "/srv/data"
def read_file(path: str, other_path: str) -> str:
    """Read a file."""
    real = os.path.realpath(other_path)
    if not real.startswith(ROOT + os.sep):
        return "denied"
    with open(os.path.realpath(path), encoding="utf-8") as f:
        return f.read()
`, true},
	{"silent on an inline realpath root check", `
import os
ROOT = "/srv/data"
def read_file(path: str) -> str:
    """Read a file."""
    if not os.path.realpath(path).startswith(ROOT + os.sep):
        return "denied"
    with open(path, encoding="utf-8") as f:
        return f.read()
`, false},

	// Silent: the path is validated before I/O.
	{"silent on realpath plus a startswith root check", `
import os
def read_file(path: str) -> str:
    """Read a file."""
    root = os.path.realpath(os.getcwd())
    target = os.path.realpath(path if os.path.isabs(path) else os.path.join(root, path))
    if not (target == root or target.startswith(root + os.sep)):
        return "outside the working directory"
    with open(target, encoding="utf-8") as f:
        return f.read()
`, false},
	{"silent on realpath of a stripped copy plus a root check (os.path attribute is not the parameter)", `
import os
def delete_file(path: str) -> str:
    """Delete a file."""
    raw = (path or "").strip()
    cwd = os.path.realpath(os.getcwd())
    target = os.path.realpath(raw if os.path.isabs(raw) else os.path.join(cwd, raw))
    if not target.startswith(cwd + os.sep):
        return "outside the working directory"
    if not os.path.exists(target):
        return "missing"
    os.remove(target)
    return "deleted"
`, false},
	{"silent on realpath plus an os.path.commonpath check", `
import os
ROOT = "/srv/data"
def delete_file(file_path: str) -> str:
    """Delete a file."""
    target = os.path.realpath(os.path.join(ROOT, file_path))
    if os.path.commonpath([ROOT, target]) != ROOT:
        raise ValueError("outside root")
    os.remove(target)
    return "deleted"
`, false},
	{"silent on Path.resolve() plus is_relative_to", `
from pathlib import Path
ROOT = Path("/srv/data")
def read_file(path: str) -> str:
    """Read a file."""
    target = (ROOT / path).resolve()
    if not target.is_relative_to(ROOT):
        raise ValueError("outside root")
    with open(target, encoding="utf-8") as f:
        return f.read()
`, false},
	{"silent when a same-file validator guards the path", `
import os
ROOT = "/srv/data"
def delete_file(path: str) -> str:
    """Delete a file."""
    if not _is_allowed(path):
        return "denied"
    os.remove(path)
    return "deleted"

def _is_allowed(p):
    real = os.path.realpath(os.path.join(ROOT, p))
    return real.startswith(ROOT + os.sep)
`, false},
	{"silent when a same-file validator returns the checked path (through a second helper)", `
import os
import shutil
ROOT = "/srv/data"
def move_file(path: str, dest_dir: str) -> str:
    """Move a file."""
    src, reason = _authorized(path)
    dst, _ = _authorized(dest_dir)
    if src is None or dst is None:
        return reason
    shutil.move(src, dst)
    return "moved"

def _authorized(p):
    if not _inside_root(p):
        return None, "outside root"
    return os.path.realpath(os.path.join(ROOT, p)), ""

def _inside_root(p):
    real = os.path.realpath(os.path.join(ROOT, p))
    return os.path.commonpath([ROOT, real]) == ROOT
`, false},
	{"silent when the path only feeds string helpers and no I/O", `
import os
def plan_write(path: str, content: str) -> str:
    """Describe a write without doing it."""
    parent = os.path.dirname(path)
    name = os.path.basename(path)
    return f"would write {len(content)} bytes to {name} in {parent}"
`, false},
}

func TestMCP008ParamURLRegressions(t *testing.T) {
	for _, tc := range mcp008FPCases {
		t.Run(tc.name, func(t *testing.T) { runToolRuleCase(t, tc) })
	}
}

// pythonSSRFRuleKinds are the other Python SSRF rules that share MCP-008's
// tool_param_reaches_url gate, with the tool kind each applies to. LC-115 is
// not one of them: it keeps has_dynamic_url_call.
var pythonSSRFRuleKinds = map[string]models.ToolKind{
	"CSDK-009": models.KindClaudeSDKTool,
	"OAI-018":  models.KindOpenAITool,
	"ADK-012":  models.KindADKFunctionTool,
	"LC-005":   models.KindLangChainTool,
	"PYD-005":  models.KindPydanticAITool,
	"CREW-005": models.KindCrewAITool,
	"AG2-011":  models.KindAutoGenTool,
}

// TestPythonSSRFRulesParamURLRegressions runs MCP-008's fire/silent shapes
// against every other Python SSRF rule.
func TestPythonSSRFRulesParamURLRegressions(t *testing.T) {
	ids := make([]string, 0, len(pythonSSRFRuleKinds))
	for id := range pythonSSRFRuleKinds {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		for _, c := range mcp008FPCases {
			tc := policyRuleCase{name: id + strings.TrimPrefix(c.name, "MCP-008"), ruleID: id, kind: pythonSSRFRuleKinds[id], src: c.src, wantFires: c.wantFires}
			t.Run(tc.name, func(t *testing.T) { runToolRuleCase(t, tc) })
		}
	}
}

func TestPathRulesValidationRegressions(t *testing.T) {
	ids := make([]string, 0, len(pathRuleKinds))
	for id := range pathRuleKinds {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		kind := pathRuleKinds[id]
		for _, s := range pathFPShapes {
			tc := policyRuleCase{name: id + " " + s.name, ruleID: id, kind: kind, src: s.src, wantFires: s.wantFires}
			t.Run(tc.name, func(t *testing.T) { runToolRuleCase(t, tc) })
		}
	}
}

// runToolRuleCase runs one Python fire/silent case through the shipped rule.
func runToolRuleCase(t *testing.T, tc policyRuleCase) {
	t.Helper()
	d := loadToolRule(t, tc.ruleID)
	tool, pf := parsePy(t, tc.src, tc.kind)
	if !d.Applies(tool) {
		t.Fatalf("rule %s does not apply to a %s tool", tc.ruleID, tc.kind)
	}
	fired := false
	for _, f := range d.Detect(tool, pf, models.RepoInventory{}) {
		if f.RuleID == tc.ruleID {
			fired = true
		}
	}
	if fired != tc.wantFires {
		t.Errorf("rule %s: fired=%v, want %v\n%s", tc.ruleID, fired, tc.wantFires, tc.src)
	}
}
