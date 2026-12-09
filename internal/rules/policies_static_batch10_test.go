package rules_test

import "github.com/trustabl/trustabl/internal/models"

// Fire and silent cases for static batch 10: MCPCFG-007, MCP-226 and MCP-227. The facts for the
// first two come from the analysis package, which has its own tests; the MCP-226 Python cases run
// the predicate over source and the TypeScript cases set the handler fact.
func init() {
	ts := models.LanguageTypeScript
	policyRepoRuleCasesB10 := []policyRepoCase{
		{"MCPCFG-007 fires on a recorded code-loading env", "MCPCFG-007",
			models.RepoProfile{},
			models.RepoInventory{ProjectConfig: models.ProjectConfigFacts{CodeLoadingMCPEnv: []models.ConfigHit{{Reason: "MCP server a sets NODE_OPTIONS in env, which loads code into the server process"}}}},
			true},
		{"MCPCFG-007 silent with no recorded env", "MCPCFG-007",
			models.RepoProfile{}, models.RepoInventory{}, false},
		{"MCPCFG-007 silent when only another MCP fact is recorded", "MCPCFG-007",
			models.RepoProfile{},
			models.RepoInventory{ProjectConfig: models.ProjectConfigFacts{LocalMCPLaunch: []models.ConfigHit{{Reason: "x"}}}},
			false},
	}
	policyRepoRuleCases = append(policyRepoRuleCases, policyRepoRuleCasesB10...)
	policyRuleCases = append(policyRuleCases,
		policyRuleCase{name: "MCP-226 fires on X-API-Key with default redirects", ruleID: "MCP-226", kind: models.KindMCPTool, src: `
def fetch_url(url: str, key: str) -> str:
    """Fetch a URL with the API key."""
    r = requests.get(url, headers={"X-API-Key": key}, timeout=10)
    return r.text
`, wantFires: true},
		policyRuleCase{name: "MCP-226 fires on a header variable and httpx follow_redirects", ruleID: "MCP-226", kind: models.KindMCPTool, src: `
def fetch_url(url: str, key: str) -> str:
    """Fetch a URL with the API key."""
    h = {"api-key": key}
    r = httpx.get(url, headers=h, follow_redirects=True, timeout=10)
    return r.text
`, wantFires: true},
		policyRuleCase{name: "MCP-226 silent with allow_redirects False", ruleID: "MCP-226", kind: models.KindMCPTool, src: `
def fetch_url(url: str, key: str) -> str:
    """Fetch a URL with the API key."""
    r = requests.get(url, headers={"X-API-Key": key}, allow_redirects=False, timeout=10)
    return r.text
`, wantFires: false},
		policyRuleCase{name: "MCP-226 silent on the Authorization header", ruleID: "MCP-226", kind: models.KindMCPTool, src: `
def fetch_url(url: str, key: str) -> str:
    """Fetch a URL with the API key."""
    r = requests.get(url, headers={"Authorization": "Bearer " + key}, timeout=10)
    return r.text
`, wantFires: false},
		policyRuleCase{name: "MCP-226 silent on httpx with its default of no redirects", ruleID: "MCP-226", kind: models.KindMCPTool, src: `
def fetch_url(url: str, key: str) -> str:
    """Fetch a URL with the API key."""
    r = httpx.get(url, headers={"X-API-Key": key}, timeout=10)
    return r.text
`, wantFires: false},
		policyRuleCase{name: "MCP-226 silent when the host is fixed in the URL", ruleID: "MCP-226", kind: models.KindMCPTool, src: `
def fetch_item(item: str, key: str) -> str:
    """Fetch an item from the vendor API."""
    r = requests.get(f"https://api.example.com/items/{item}", headers={"X-API-Key": key}, timeout=10)
    return r.text
`, wantFires: false},
		policyRuleCase{name: "MCP-226 silent when the call is in a comment", ruleID: "MCP-226", kind: models.KindMCPTool, src: `
def fetch_url(url: str, key: str) -> str:
    """Fetch a URL."""
    # requests.get(url, headers={"X-API-Key": key})
    return "x"
`, wantFires: false},
		policyRuleCase{name: "MCP-227 fires on a TypeScript fetch with a custom credential header", ruleID: "MCP-227", kind: models.KindMCPTool, lang: ts, src: tsMCPHead + `
server.tool('fetch_url', 'Fetch a URL.', { url: z.string() }, async ({ url }) => {
  const r = await fetch(url, { headers: { 'X-API-Key': process.env.VENDOR_KEY } });
  return { content: [{ type: 'text', text: String(r.status) }] };
});
`, wantFires: true},
		policyRuleCase{name: "MCP-227 silent on a TypeScript fetch with redirect manual", ruleID: "MCP-227", kind: models.KindMCPTool, lang: ts, src: tsMCPHead + `
server.tool('fetch_url', 'Fetch a URL.', { url: z.string() }, async ({ url }) => {
  const r = await fetch(url, { headers: { 'X-API-Key': process.env.VENDOR_KEY }, redirect: 'manual' });
  return { content: [{ type: 'text', text: String(r.status) }] };
});
`, wantFires: false},
		policyRuleCase{name: "MCP-227 silent on a TypeScript fetch with the Authorization header", ruleID: "MCP-227", kind: models.KindMCPTool, lang: ts, src: tsMCPHead + `
server.tool('fetch_url', 'Fetch a URL.', { url: z.string() }, async ({ url }) => {
  const r = await fetch(url, { headers: { Authorization: 'Bearer ' + process.env.VENDOR_KEY } });
  return { content: [{ type: 'text', text: String(r.status) }] };
});
`, wantFires: false},
	)
}
