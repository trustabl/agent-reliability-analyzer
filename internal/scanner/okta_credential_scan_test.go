package scanner_test

import (
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/trustabl/trustabl/internal/models"
)

func oktaFiles(t *testing.T) map[string]string {
	t.Helper()
	files := map[string]string{}
	root := "../../testdata/corpus/okta-credential-fixture"
	err := filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() || filepath.Base(p) == "SOURCE.md" {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		b, rerr := os.ReadFile(p)
		files[filepath.ToSlash(rel)] = string(b)
		return rerr
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

func oktaSites(res models.ScanResult) string {
	var out []string
	for _, f := range res.Findings {
		if f.RuleID == "AGCFG-024" {
			out = append(out, f.FilePath+":"+strconv.Itoa(f.StartLine))
		}
	}
	sort.Strings(out)
	return strings.Join(out, ",")
}

// AGCFG-024 over the corpus fixture: a literal credential header on a remote config entry, a request
// header, a header assignment, fastmcp bearer options and an Anthropic server definition each fire once;
// variable references, environment reads, placeholders, a stdio server's env and the test-path file add nothing.
// The YAML configs of mcp-agent (config and a committed secrets file), fast-agent (url and target), Continue,
// LibreChat and docker cagent (agent toolset and mcps) fire once each; a git-ignored secrets file, a logger
// http_headers map, a model requestOptions header, a non-mcp toolset, a target that is a package, a
// stdio entry add nothing. tests/mcp_agent.config.yaml fires like a JSON config under a test path would,
// and its finding carries the test origin.
func TestScan_OktaCredentialFixture(t *testing.T) {
	res := scanFiles(t, oktaFiles(t))
	const want = ".amazonq/mcp.json:3,.codex/config.toml:1,.continue/mcpServers/remote.yaml:5,.mcp.json:3,.mcp.json:7," +
		"agent.yaml:21,agent.yaml:7,client.ts:12,client.ts:4,fast/fast-agent.yaml:3,fast/fast-agent.yaml:8," +
		"librechat.yaml:3,mcp_agent.config.yaml:9,mcp_agent.secrets.yaml:3," +
		"server.py:10,server.py:15,server.py:32,server.py:36,server.py:37,server.py:39,tests/mcp_agent.config.yaml:9"
	if got := oktaSites(res); got != want {
		t.Errorf("AGCFG-024 sites: got %q, want %q", got, want)
	}
	for _, f := range res.Findings {
		if f.RuleID == "AGCFG-024" && strings.HasPrefix(f.FilePath, "tests/") != (f.Origin == models.OriginTest) {
			t.Errorf("%s: origin = %q", f.FilePath, f.Origin)
		}
		if f.RuleID == "AGCFG-024" && strings.Contains(f.Explanation+f.Title, "a8f3k2m9") {
			t.Errorf("finding repeats a credential value")
		}
	}
}
