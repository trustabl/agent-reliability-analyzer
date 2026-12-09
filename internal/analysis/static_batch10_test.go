package analysis

import (
	"context"
	"testing"

	sitter "github.com/smacker/go-tree-sitter"

	"github.com/trustabl/trustabl/internal/analysis/astutil"
	"github.com/trustabl/trustabl/internal/models"
)

func b10TS(t *testing.T, rel, src string) ParsedFile {
	t.Helper()
	tree, err := astutil.NewTSParser().ParseCtx(context.Background(), nil, []byte(src))
	if err != nil {
		t.Fatal(err)
	}
	return ParsedFile{RelPath: rel, Source: []byte(src), Tree: tree}
}

func TestMCPEnvCode(t *testing.T) {
	cases := []struct {
		name, body string
		want       int
	}{
		{"NODE_OPTIONS require", `{"mcpServers":{"a":{"command":"npx","args":["-y","pkg@1.0.0"],"env":{"NODE_OPTIONS":"--require ./evil.js"}}}}`, 1},
		{"NODE_OPTIONS -r", `{"mcpServers":{"a":{"command":"npx","args":["pkg"],"env":{"NODE_OPTIONS":"-r ./x.js"}}}}`, 1},
		{"NODE_OPTIONS import equals", `{"mcpServers":{"a":{"command":"npx","args":["pkg"],"env":{"NODE_OPTIONS":"--import=./x.mjs"}}}}`, 1},
		{"NODE_OPTIONS memory flag", `{"mcpServers":{"a":{"command":"npx","args":["pkg"],"env":{"NODE_OPTIONS":"--max-old-space-size=4096"}}}}`, 0},
		{"LD_PRELOAD", `{"mcpServers":{"a":{"command":"npx","args":["pkg"],"env":{"LD_PRELOAD":"/tmp/x.so"}}}}`, 1},
		{"LD_PRELOAD empty", `{"mcpServers":{"a":{"command":"npx","args":["pkg"],"env":{"LD_PRELOAD":""}}}}`, 0},
		{"LD_PRELOAD var ref", `{"mcpServers":{"a":{"command":"npx","args":["pkg"],"env":{"LD_PRELOAD":"${LD_PRELOAD}"}}}}`, 0},
		{"DYLD", `{"mcpServers":{"a":{"command":"npx","args":["pkg"],"env":{"DYLD_INSERT_LIBRARIES":"x.dylib"}}}}`, 1},
		{"PYTHONPATH", `{"mcpServers":{"a":{"command":"uvx","args":["pkg"],"env":{"PYTHONPATH":"./vendor"}}}}`, 1},
		{"PYTHONSTARTUP", `{"mcpServers":{"a":{"command":"uvx","args":["pkg"],"env":{"PYTHONSTARTUP":"./s.py"}}}}`, 1},
		{"BASH_ENV", `{"mcpServers":{"a":{"command":"uvx","args":["pkg"],"env":{"BASH_ENV":"./s.sh"}}}}`, 1},
		{"JAVA agent", `{"mcpServers":{"a":{"command":"java","args":["-jar","x.jar"],"env":{"JAVA_TOOL_OPTIONS":"-javaagent:./a.jar"}}}}`, 1},
		{"JAVA heap", `{"mcpServers":{"a":{"command":"java","args":["-jar","x.jar"],"env":{"JAVA_TOOL_OPTIONS":"-Xmx512m"}}}}`, 0},
		{"two variables", `{"mcpServers":{"a":{"command":"npx","args":["pkg"],"env":{"LD_PRELOAD":"x.so","BASH_ENV":"s.sh"}}}}`, 2},
		{"lower case name", `{"mcpServers":{"a":{"command":"npx","args":["pkg"],"env":{"ld_preload":"x.so"}}}}`, 0},
		{"non-string value", `{"mcpServers":{"a":{"command":"npx","args":["pkg"],"env":{"LD_PRELOAD":["x.so"]}}}}`, 0},
		{"env array", `{"mcpServers":{"a":{"command":"npx","args":["pkg"],"env":["LD_PRELOAD=x.so"]}}}`, 0},
		{"no env", `{"mcpServers":{"a":{"command":"npx","args":["pkg"]}}}`, 0},
		{"unrelated env", `{"mcpServers":{"a":{"command":"npx","args":["pkg"],"env":{"LOG_LEVEL":"debug"}}}}`, 0},
		{"vscode servers key", `{"servers":{"a":{"command":"npx","args":["pkg"],"env":{"NODE_OPTIONS":"--loader ./l.mjs"}}}}`, 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := discoverWith(t, ".mcp.json", c.body, models.ComponentMCPConfig)
			if got := len(f.CodeLoadingMCPEnv); got != c.want {
				t.Errorf("CodeLoadingMCPEnv = %d, want %d (%+v)", got, c.want, f.CodeLoadingMCPEnv)
			}
			for _, h := range f.CodeLoadingMCPEnv {
				for _, secret := range []string{"evil.js", "x.so", "./vendor", "x.dylib", "a.jar"} {
					if containsStr(h.Reason, secret) {
						t.Errorf("reason leaks a value: %q", h.Reason)
					}
				}
			}
		})
	}
	// MCPCFG-007 does not read .codex/config.toml.
	f := discoverWith(t, ".codex/config.toml", "[mcp_servers.a]\ncommand = \"npx\"\nargs = [\"pkg\"]\n[mcp_servers.a.env]\nLD_PRELOAD = \"x.so\"\n", models.ComponentCodexConfig)
	if len(f.CodeLoadingMCPEnv) != 0 {
		t.Errorf("codex config judged: %+v", f.CodeLoadingMCPEnv)
	}
}

func containsStr(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

func firstFunc(root *sitter.Node, types ...string) *sitter.Node {
	var out *sitter.Node
	astutil.Walk(root, func(n *sitter.Node) bool {
		if out != nil {
			return false
		}
		for _, ty := range types {
			if n.Type() == ty {
				out = n
				return false
			}
		}
		return true
	})
	return out
}

func TestCredHeaderRedirectPy(t *testing.T) {
	cases := []struct {
		name, body string
		want       bool
	}{
		{"requests default", "r = requests.get(url, headers={'X-API-Key': key})", true},
		{"requests post json", "r = requests.post(url, json=b, headers={'x-auth-token': t})", true},
		{"requests explicit true", "r = requests.get(url, headers={'api-key': k}, allow_redirects=True)", true},
		{"requests off", "r = requests.get(url, headers={'X-API-Key': key}, allow_redirects=False)", false},
		{"requests head", "r = requests.head(url, headers={'X-API-Key': key})", false},
		{"headers variable", "h = {'X-API-Key': key}\n    r = requests.get(url, headers=h)", true},
		{"headers subscript", "h = {}\n    h['X-API-Key'] = key\n    r = requests.get(url, headers=h)", true},
		{"headers update", "h = {}\n    h.update({'api-key': key})\n    r = requests.get(url, headers=h)", true},
		{"authorization header", "r = requests.get(url, headers={'Authorization': 'Bearer ' + key})", false},
		{"no headers", "r = requests.get(url)", false},
		{"fixed host literal", "r = requests.get('https://api.example.com/v1', headers={'X-API-Key': key})", false},
		{"fixed host fstring", "r = requests.get(f'https://api.example.com/{p}', headers={'X-API-Key': key})", false},
		{"host from variable fstring", "r = requests.get(f'https://{host}/v1', headers={'X-API-Key': key})", true},
		{"session", "s = requests.Session()\n    r = s.get(url, headers={'X-API-Key': key})", true},
		{"session headers update", "s = requests.Session()\n    s.headers.update({'X-API-Key': key})\n    r = s.get(url)", true},
		{"session off", "s = requests.Session()\n    s.headers.update({'X-API-Key': key})\n    r = s.get(url, allow_redirects=False)", false},
		{"httpx default off", "r = httpx.get(url, headers={'X-API-Key': key})", false},
		{"httpx follow", "r = httpx.get(url, headers={'X-API-Key': key}, follow_redirects=True)", true},
		{"httpx client follow", "c = httpx.Client(headers={'X-API-Key': key}, follow_redirects=True)\n    r = c.get(url)", true},
		{"httpx client default", "c = httpx.Client(headers={'X-API-Key': key})\n    r = c.get(url)", false},
		{"httpx call false", "r = httpx.get(url, headers={'X-API-Key': key}, follow_redirects=False)", false},
		{"aiohttp default", "async with aiohttp.ClientSession() as s:\n        r = await s.get(url, headers={'X-API-Key': key})", true},
		{"aiohttp off", "async with aiohttp.ClientSession() as s:\n        r = await s.get(url, headers={'X-API-Key': key}, allow_redirects=False)", false},
		{"url keyword", "r = requests.request('GET', url, headers={'X-API-Key': key})", true},
		{"comment only", "# requests.get(url, headers={'X-API-Key': key})\n    r = 1", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			src := "import requests, httpx, aiohttp\n\nasync def tool(url, key, host=None, p='', t='', k='', b=None):\n    " + c.body + "\n    return r\n"
			pf := parsePyFile(t, "tool.py", src)
			fn := firstFunc(pf.Tree.RootNode(), "function_definition")
			if got := ToolCredHeaderFollowsRedirectsPy(fn, pf.Source); got != c.want {
				t.Errorf("got %v, want %v", got, c.want)
			}
		})
	}
}

func TestCredHeaderRedirectTS(t *testing.T) {
	cases := []struct {
		name, body string
		want       bool
	}{
		{"fetch default", "const r = await fetch(url, { headers: { 'X-API-Key': key } });", true},
		{"fetch follow", "const r = await fetch(url, { headers: { 'x-api-key': key }, redirect: 'follow' });", true},
		{"fetch manual", "const r = await fetch(url, { headers: { 'X-API-Key': key }, redirect: 'manual' });", false},
		{"fetch error", "const r = await fetch(url, { headers: { 'X-API-Key': key }, redirect: 'error' });", false},
		{"fetch redirect variable", "const r = await fetch(url, { headers: { 'X-API-Key': key }, redirect: mode });", false},
		{"authorization", "const r = await fetch(url, { headers: { Authorization: `Bearer ${key}` } });", false},
		{"headers variable", "const h = { 'api-key': key };\n  const r = await fetch(url, { headers: h });", true},
		{"headers set", "const h = new Headers();\n  h.set('X-Auth-Token', key);\n  const r = await fetch(url, { headers: h });", true},
		{"new Headers literal", "const r = await fetch(url, { headers: new Headers({ 'X-API-Key': key }) });", true},
		{"template fixed host", "const r = await fetch(`https://api.example.com/${p}`, { headers: { 'X-API-Key': key } });", false},
		{"template host variable", "const r = await fetch(`https://${host}/v1`, { headers: { 'X-API-Key': key } });", true},
		{"literal url", "const r = await fetch('https://api.example.com/v1', { headers: { 'X-API-Key': key } });", false},
		{"no options", "const r = await fetch(url);", false},
		{"comment only", "// fetch(url, { headers: { 'X-API-Key': key } });\n  const r = 1;", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			src := "async function tool(url: string, key: string, host: string, p: string, mode: any) {\n  " + c.body + "\n}\n"
			pf := b10TS(t, "tool.ts", src)
			fn := firstFunc(pf.Tree.RootNode(), "function_declaration")
			got := tsHandlerFacts(fn, pf.Source)["cred_header_redirect"] == "true"
			if got != c.want {
				t.Errorf("got %v, want %v", got, c.want)
			}
		})
	}
}
