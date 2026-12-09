package analysis

import (
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/trustabl/trustabl/internal/models"
)

// yamlSites writes the files under a temp root and returns "path:line" for every hit.
func yamlSites(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	var m models.ScanManifest
	m.RepoRoot = root
	for rel, body := range files {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		if strings.HasSuffix(rel, ".yaml") || strings.HasSuffix(rel, ".yml") {
			m.YAMLFiles = append(m.YAMLFiles, rel)
		}
	}
	var out []string
	for _, h := range yamlMCPCredentialHits(m) {
		out = append(out, h.FilePath+":"+strconv.Itoa(h.Line))
	}
	sort.Strings(out)
	return strings.Join(out, ",")
}

func TestYAMLMCPCredential(t *testing.T) {
	const tok = "Bearer a8f3k2m9q7x1v5b4"
	cases := []struct {
		name  string
		files map[string]string
		want  string
	}{
		// mcp-agent
		{"mcp-agent fires", map[string]string{"mcp_agent.config.yaml": "mcp:\n  servers:\n    s:\n      url: https://h.test/mcp\n      headers:\n        Authorization: \"" + tok + "\"\n"}, "mcp_agent.config.yaml:3"},
		{"mcp-agent dashed name", map[string]string{"mcp-agent.config.yaml": "mcp:\n  servers:\n    s:\n      url: https://h.test/mcp\n      headers:\n        X-API-Key: " + "k9d82hf72nd8s0a1b3c4" + "\n"}, "mcp-agent.config.yaml:3"},
		{"mcp-agent env ref silent", map[string]string{"mcp_agent.config.yaml": "mcp:\n  servers:\n    s:\n      url: https://h.test/mcp\n      headers:\n        Authorization: \"Bearer ${API_TOKEN}\"\n"}, ""},
		{"mcp-agent placeholder silent", map[string]string{"mcp_agent.config.yaml": "mcp:\n  servers:\n    s:\n      url: https://h.test/mcp\n      headers:\n        Authorization: \"Bearer <enter your oauth access token>\"\n"}, ""},
		{"mcp-agent stdio silent", map[string]string{"mcp_agent.config.yaml": "mcp:\n  servers:\n    s:\n      command: uvx\n      headers:\n        Authorization: \"" + tok + "\"\n"}, ""},
		{"mcp-agent logger headers silent", map[string]string{"mcp_agent.config.yaml": "logger:\n  http_headers:\n    Authorization: \"" + tok + "\"\notel:\n  exporters:\n    - type: otlp\n      headers:\n        Authorization: \"" + tok + "\"\n"}, ""},
		{"mcp-agent other header silent", map[string]string{"mcp_agent.config.yaml": "mcp:\n  servers:\n    s:\n      url: https://h.test/mcp\n      headers:\n        X-Trace: abcdefghijklmnop\n"}, ""},
		{"mcp-agent non-string value silent", map[string]string{"mcp_agent.config.yaml": "mcp:\n  servers:\n    s:\n      url: https://h.test/mcp\n      headers:\n        Authorization: 123456789012\n"}, ""},
		{"mcp-agent test path is read (the scanner tags it test)", map[string]string{"tests/mcp_agent.config.yaml": "mcp:\n  servers:\n    s:\n      url: https://h.test/mcp\n      headers:\n        Authorization: \"" + tok + "\"\n"}, "tests/mcp_agent.config.yaml:3"},
		{"mcp-agent secrets committed fires", map[string]string{"mcp_agent.secrets.yaml": "mcp:\n  servers:\n    s:\n      url: https://h.test/mcp\n      headers:\n        Authorization: \"" + tok + "\"\n"}, "mcp_agent.secrets.yaml:3"},
		{"mcp-agent secrets git-ignored silent", map[string]string{".gitignore": "mcp_agent.secrets.yaml\n", "mcp_agent.secrets.yaml": "mcp:\n  servers:\n    s:\n      url: https://h.test/mcp\n      headers:\n        Authorization: \"" + tok + "\"\n"}, ""},
		{"mcp-agent secrets ignored by glob in parent silent", map[string]string{".gitignore": "**/*.secrets.yaml\n", "a/mcp_agent.secrets.yaml": "mcp:\n  servers:\n    s:\n      url: https://h.test/mcp\n      headers:\n        Authorization: \"" + tok + "\"\n"}, ""},
		{"malformed yaml silent", map[string]string{"mcp_agent.config.yaml": "mcp: [\n  headers: ::\n"}, ""},
		{"yaml alias headers fires", map[string]string{"mcp_agent.config.yaml": "h: &h\n  Authorization: \"" + tok + "\"\nmcp:\n  servers:\n    s:\n      url: https://h.test/mcp\n      headers: *h\n"}, "mcp_agent.config.yaml:5"},

		// fast-agent
		{"fast-agent url fires", map[string]string{"fast-agent.yaml": "mcp:\n  servers:\n    s:\n      transport: http\n      url: https://h.test/mcp\n      headers:\n        Authorization: \"" + tok + "\"\n"}, "fast-agent.yaml:3"},
		{"fast-agent target url fires", map[string]string{"fastagent.config.yaml": "mcp:\n  servers:\n    s:\n      target: https://h.test/mcp\n      headers:\n        X-API-Key: k9d82hf72nd8s0a1b3c4\n"}, "fastagent.config.yaml:3"},
		{"fast-agent target package silent", map[string]string{"fast-agent.yaml": "mcp:\n  servers:\n    s:\n      target: \"@modelcontextprotocol/server-filesystem /w\"\n      headers:\n        Authorization: \"" + tok + "\"\n"}, ""},
		{"fast-agent env ref silent", map[string]string{"fast-agent.yaml": "mcp:\n  servers:\n    s:\n      url: https://h.test/mcp\n      headers:\n        Authorization: \"Bearer ${EXAMPLE_TOKEN}\"\n"}, ""},
		{"fast-agent mcp_connect not read", map[string]string{"fast-agent.yaml": "mcp_connect:\n  demo:\n    target: https://h.test\n    headers:\n      Authorization: \"" + tok + "\"\n"}, ""},
		{"fast-agent secrets fires", map[string]string{"fast-agent.secrets.yaml": "mcp:\n  servers:\n    s:\n      url: https://h.test/mcp\n      headers:\n        Authorization: \"" + tok + "\"\n"}, "fast-agent.secrets.yaml:3"},

		// Continue
		{"continue fires", map[string]string{".continue/mcpServers/a.yaml": "mcpServers:\n  - name: A\n    url: https://h.test/mcp\n    requestOptions:\n      headers:\n        Authorization: \"" + tok + "\"\n"}, ".continue/mcpServers/a.yaml:2"},
		{"continue secrets template silent", map[string]string{".continue/mcpServers/a.yaml": "mcpServers:\n  - name: A\n    type: sse\n    url: https://h.test/sse\n    requestOptions:\n      headers:\n        Authorization: Bearer ${{ secrets.TOKEN }}\n"}, ""},
		{"continue stdio silent", map[string]string{".continue/mcpServers/a.yaml": "mcpServers:\n  - name: A\n    command: npx\n    requestOptions:\n      headers:\n        Authorization: \"" + tok + "\"\n"}, ""},
		{"continue model headers silent", map[string]string{".continue/config.yaml": "models:\n  - name: m\n    requestOptions:\n      headers:\n        Authorization: \"" + tok + "\"\n"}, ""},
		{"continue outside .continue silent", map[string]string{"config.yaml": "mcpServers:\n  - name: A\n    url: https://h.test/mcp\n    requestOptions:\n      headers:\n        Authorization: \"" + tok + "\"\n"}, ""},
		{"continue under tests is read", map[string]string{"tests/.continue/a.yaml": "mcpServers:\n  - name: A\n    url: https://h.test/mcp\n    requestOptions:\n      headers:\n        Authorization: \"" + tok + "\"\n"}, "tests/.continue/a.yaml:2"},

		// LibreChat
		{"librechat fires", map[string]string{"librechat.yaml": "mcpServers:\n  crm:\n    url: https://h.test/mcp\n    headers:\n      Authorization: \"" + tok + "\"\n"}, "librechat.yaml:2"},
		{"librechat placeholder silent", map[string]string{"librechat.yaml": "mcpServers:\n  crm:\n    url: https://h.test/mcp\n    headers:\n      Authorization: \"Bearer {{LIBRECHAT_OPENID_ACCESS_TOKEN}}\"\n"}, ""},
		{"librechat env ref silent", map[string]string{"librechat.yaml": "mcpServers:\n  crm:\n    url: https://h.test/mcp\n    headers:\n      X-API-Key: \"${CRM_KEY}\"\n"}, ""},
		{"librechat stdio silent", map[string]string{"librechat.yaml": "mcpServers:\n  p:\n    command: npx\n    headers:\n      Authorization: \"" + tok + "\"\n"}, ""},

		// docker cagent
		{"cagent toolset fires", map[string]string{"agent.yaml": "agents:\n  root:\n    toolsets:\n      - type: mcp\n        remote:\n          url: https://h.test/mcp\n          headers:\n            Authorization: \"" + tok + "\"\n"}, "agent.yaml:6"},
		{"cagent mcps fires", map[string]string{"team.yaml": "mcps:\n  gh:\n    remote:\n      url: https://h.test/mcp\n      headers:\n        Authorization: \"" + tok + "\"\n"}, "team.yaml:2"},
		{"cagent toolsets definition fires", map[string]string{"team.yaml": "toolsets:\n  gh:\n    type: mcp\n    remote:\n      url: https://h.test/mcp\n      headers:\n        Authorization: \"" + tok + "\"\n"}, "team.yaml:2"},
		{"cagent env ref silent", map[string]string{"agent.yaml": "agents:\n  root:\n    toolsets:\n      - type: mcp\n        remote:\n          url: https://h.test/mcp\n          headers:\n            Authorization: \"Bearer ${env.HA_TOKEN}\"\n"}, ""},
		{"cagent fetch toolset silent", map[string]string{"agent.yaml": "agents:\n  root:\n    toolsets:\n      - type: fetch\n        remote: {url: https://h.test}\n        headers:\n          Authorization: \"" + tok + "\"\n"}, ""},
		{"cagent under test/ is read", map[string]string{"test/agent.yaml": "mcps:\n  gh:\n    remote:\n      url: https://h.test/mcp\n      headers:\n        Authorization: \"" + tok + "\"\n"}, "test/agent.yaml:2"},

		// an unrelated YAML file with a headers map
		{"other yaml silent", map[string]string{"openapi.yaml": "servers:\n  - url: https://h.test\nheaders:\n  Authorization: \"" + tok + "\"\n"}, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := yamlSites(t, c.files); got != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}
}

func TestYAMLMCPCredentialNeverStoresValue(t *testing.T) {
	files := map[string]string{"librechat.yaml": "mcpServers:\n  crm:\n    url: https://h.test/mcp\n    headers:\n      Authorization: \"Bearer a8f3k2m9q7x1v5b4\"\n"}
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "librechat.yaml"), []byte(files["librechat.yaml"]), 0o644); err != nil {
		t.Fatal(err)
	}
	hits := yamlMCPCredentialHits(models.ScanManifest{RepoRoot: root, YAMLFiles: []string{"librechat.yaml"}})
	if len(hits) != 1 || strings.Contains(hits[0].Reason, "a8f3k2m9") {
		t.Fatalf("hits = %+v", hits)
	}
}
