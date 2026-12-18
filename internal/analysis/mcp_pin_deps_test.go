package analysis

import (
	"reflect"
	"testing"

	"github.com/trustabl/trustabl/internal/models"
)

func pinDeps(t *testing.T, rel, body string, kind models.ComponentKind) []models.DepRef {
	t.Helper()
	m := projectConfigFixture(t, map[string]string{rel: body}, map[string]models.ComponentKind{rel: kind})
	return DiscoverMCPPinDeps(m)
}

func TestDiscoverMCPPinDeps_Pinned(t *testing.T) {
	srv := func(body string) string { return `{"mcpServers":{"s":` + body + `}}` }
	cases := []struct {
		name, body string
		eco, pkg   string
		ver        string
	}{
		{"uvx at", `{"command":"uvx","args":["zotero-mcp-server@0.18.1"]}`, "pypi", "zotero-mcp-server", "0.18.1"},
		{"uvx from", `{"command":"uvx","args":["--from","zotero-mcp-server==0.18.1","zotero-mcp"]}`, "pypi", "zotero-mcp-server", "0.18.1"},
		{"uvx from with extras and marker", `{"command":"uvx","args":["--from","pkg[x]==1.2.3 ; python_version>'3.8'","pkg"]}`, "pypi", "pkg", "1.2.3"},
		{"uv tool run", `{"command":"uv","args":["tool","run","mcp-server-git==2026.1.1"]}`, "pypi", "mcp-server-git", "2026.1.1"},
		{"pipx spec", `{"command":"pipx","args":["run","--spec","pkg==2.0.0","pkg"]}`, "pypi", "pkg", "2.0.0"},
		{"pipx positional", `{"command":"pipx","args":["run","pkg==2.0.0"]}`, "pypi", "pkg", "2.0.0"},
		{"npx", `{"command":"npx","args":["-y","@example/mcp-fs@1.2.3","/tmp"]}`, "npm", "@example/mcp-fs", "1.2.3"},
		{"npx package flag", `{"command":"npx","args":["--package=pkg@4.5.6","-c","srv"]}`, "npm", "pkg", "4.5.6"},
		{"bunx", `{"command":"bunx","args":["pkg@1.0.0"]}`, "npm", "pkg", "1.0.0"},
		{"pnpm dlx", `{"command":"pnpm","args":["dlx","pkg@1.0.0-beta.1"]}`, "npm", "pkg", "1.0.0-beta.1"},
	}
	for _, c := range cases {
		got := pinDeps(t, ".mcp.json", srv(c.body), models.ComponentMCPConfig)
		want := []models.DepRef{{Name: c.pkg, Version: c.ver, Ecosystem: c.eco, Source: ".mcp.json", StartLine: 1, EndLine: 1}}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: got %+v, want %+v", c.name, got, want)
		}
	}
}

func TestDiscoverMCPPinDeps_NotReturned(t *testing.T) {
	srv := func(body string) string { return `{"mcpServers":{"s":` + body + `}}` }
	for _, body := range []string{
		`{"command":"uvx","args":["zotero-mcp-server"]}`,                                // unpinned: MCPCFG-003's
		`{"command":"uvx","args":["pkg@latest"]}`,                                       // a tag, not a version
		`{"command":"uvx","args":["--from","pkg>=1.0","pkg"]}`,                          // a range
		`{"command":"uvx","args":["--from","pkg==1.*","pkg"]}`,                          // a wildcard
		`{"command":"uvx","args":["--from","git+https://example.invalid/x@1.0.0","x"]}`, // a git source
		`{"command":"pipx","args":["run","pkg@1.0.0"]}`,                                 // @ is not an exact pin for pipx
		`{"command":"npx","args":["-y","pkg"]}`,
		`{"command":"npx","args":["pkg@^1.2.0"]}`,
		`{"command":"npx","args":["pkg@1.2"]}`,
		`{"command":"npx","args":["pkg@$VERSION"]}`,
		`{"command":"docker","args":["run","-i","--rm","ghcr.io/example/srv:1.2.3"]}`, // no OSV image ecosystem
		`{"command":"docker","args":["run","-i","--rm","img@sha256:` + "0000000000000000000000000000000000000000000000000000000000000000" + `"]}`,
		`{"command":"node","args":["./server.js"]}`,
		`{"command":"./bin/pkg@1.0.0"}`,
		`{"url":"https://example.invalid/mcp"}`,
	} {
		if got := pinDeps(t, ".mcp.json", srv(body), models.ComponentMCPConfig); len(got) != 0 {
			t.Errorf("%s: want no dependency, got %+v", body, got)
		}
	}
}

func TestDiscoverMCPPinDeps_LineSortAndCodex(t *testing.T) {
	body := "{\n  \"mcpServers\": {\n    \"b\": {\"command\":\"uvx\",\"args\":[\"b-pkg@2.0.0\"]},\n    \"a\": {\"command\":\"npx\",\"args\":[\"a-pkg@1.0.0\"]}\n  }\n}\n"
	got := pinDeps(t, ".cursor/mcp.json", body, models.ComponentMCPConfig)
	if len(got) != 2 || got[0].Name != "a-pkg" || got[0].StartLine != 4 || got[1].Name != "b-pkg" || got[1].StartLine != 3 {
		t.Errorf("want npm a-pkg line 4 then pypi b-pkg line 3 (sorted by ecosystem), got %+v", got)
	}
	toml := "[mcp_servers.zotero]\ncommand = \"uvx\"\nargs = [\"zotero-mcp-server@0.18.1\"]\n"
	got = pinDeps(t, ".codex/config.toml", toml, models.ComponentCodexConfig)
	if len(got) != 1 || got[0].Name != "zotero-mcp-server" || got[0].Source != ".codex/config.toml" || got[0].StartLine != 1 {
		t.Errorf("codex: got %+v", got)
	}
}
