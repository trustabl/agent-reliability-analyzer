package analysis

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/trustabl/trustabl/internal/models"
)

// b16Manifest writes files to a temp repo and files them under the manifest list the walk would use.
func b16Manifest(t *testing.T, files map[string]string) models.ScanManifest {
	t.Helper()
	dir := t.TempDir()
	m := models.ScanManifest{RepoRoot: dir}
	for rel, body := range files {
		p := filepath.Join(dir, rel)
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		base := filepath.Base(rel)
		switch {
		case base == "settings.json" && strings.Contains(rel, ".claude/"):
			m.Components = append(m.Components, models.AgentComponent{Kind: models.ComponentClaudeSettings, Path: rel})
			m.JSONFiles = append(m.JSONFiles, rel)
		case strings.HasPrefix(rel, ".github/workflows/"):
			m.Components = append(m.Components, models.AgentComponent{Kind: models.ComponentGitHubWorkflow, Path: rel})
			m.WorkflowFiles = append(m.WorkflowFiles, rel)
		case base == "devcontainer.json":
			m.DevcontainerFiles = append(m.DevcontainerFiles, rel)
		case base == "yarn.lock":
			m.LockfileFiles = append(m.LockfileFiles, rel)
		case strings.HasSuffix(rel, ".json"):
			m.JSONFiles = append(m.JSONFiles, rel)
		case strings.HasSuffix(rel, ".yaml") || strings.HasSuffix(rel, ".yml"):
			m.YAMLFiles = append(m.YAMLFiles, rel)
		case strings.HasSuffix(rel, ".toml"):
			m.ConfigFiles = append(m.ConfigFiles, rel)
		case strings.HasSuffix(rel, ".md"):
			m.MarkdownFiles = append(m.MarkdownFiles, rel)
		case strings.HasSuffix(rel, ".ts"):
			m.TypeScriptFiles = append(m.TypeScriptFiles, rel)
		case strings.HasSuffix(rel, ".js"):
			m.JavaScriptFiles = append(m.JavaScriptFiles, rel)
		case strings.HasSuffix(rel, ".py"):
			m.PythonFiles = append(m.PythonFiles, rel)
		default:
			m.ServerScriptFiles = append(m.ServerScriptFiles, rel)
		}
	}
	return m
}

func npmLock(pkg, ver string) string {
	return `{"lockfileVersion":3,"packages":{"":{},"node_modules/` + pkg + `":{"version":"` + ver + `"}}}`
}

func pkgJSON(script string) string {
	return `{"scripts":{"dev":"` + script + `"}}`
}

func TestBatch16_ViteVersionRanges(t *testing.T) {
	cases := []struct {
		v    string
		want bool
	}{
		{"3.9.9", false}, {"4.0.0", true}, {"5.4.0", true}, {"6.4.5", true}, {"6.4.6", false},
		{"7.0.0", true}, {"7.3.7", true}, {"7.3.8", false}, {"8.0.0", true}, {"8.1.6", true},
		{"8.1.7", false}, {"8.2.0", true}, {"8.2.4", true}, {"8.2.5", false}, {"8.3.0", true},
		{"8.3.6", true}, {"8.3.7", false}, {"8.4.0", false}, {"6.4.6-beta.1", true}, {"garbage", false},
	}
	for _, c := range cases {
		if got := inRanges(c.v, viteRanges); got != c.want {
			t.Errorf("vite %s: got %v, want %v", c.v, got, c.want)
		}
	}
	for v, want := range map[string]bool{"1.5.0": true, "1.4.9": true, "1.5.1": false} {
		if got := inRanges(v, vitePlusRanges); got != want {
			t.Errorf("vite-plus %s: got %v", v, got)
		}
	}
	for v, want := range map[string]bool{"0.6.2": false, "0.6.3": true, "1.15.4": true, "1.15.5": false, "1.15.5-rc.1": true, "2.0.0": false} {
		if got := inRanges(v, frontmcpRanges); got != want {
			t.Errorf("frontmcp %s: got %v", v, got)
		}
	}
}

func TestBatch16_LockfileParsers(t *testing.T) {
	want := map[string]bool{"vite": true, "vite-plus": true}
	pnpm := "lockfileVersion: '9.0'\n\nimporters:\n  .:\n    devDependencies:\n      vite:\n        specifier: ^5\n        version: 5.4.1(@types/node@20.0.0)\n\npackages:\n\n  vite@5.4.1:\n    resolution: {integrity: x}\n\n  '@scope/vitest@1.0.0':\n    resolution: {}\n\nsnapshots:\n\n  vite@5.4.1(@types/node@20.0.0):\n    dependencies: {}\n"
	got := pnpmLockPkgs(".", []byte(pnpm), want)
	if len(got) != 2 || got[0].Version != "5.4.1" || got[0].Name != "vite" {
		t.Errorf("pnpm v9: %+v", got)
	}
	old := "packages:\n\n  /vite/4.1.0:\n    resolution: {}\n  /vite-plus/1.5.0:\n    resolution: {}\n"
	if got := pnpmLockPkgs(".", []byte(old), want); len(got) != 2 || got[0].Version != "4.1.0" || got[1].Name != "vite-plus" {
		t.Errorf("pnpm old: %+v", got)
	}
	classic := "# yarn lockfile v1\n\n\"vite@^5.0.0\", vite@^5.4.0:\n  version \"5.4.2\"\n  resolved \"x\"\n\nvitest@^1.0.0:\n  version \"1.0.0\"\n"
	if got := yarnLockPkgs(".", []byte(classic), want); len(got) != 2 || got[0].Version != "5.4.2" {
		t.Errorf("yarn classic: %+v", got)
	}
	berry := "__metadata:\n  version: 8\n\n\"vite@npm:^5.0.0\":\n  version: 5.4.3\n  resolution: \"vite@npm:5.4.3\"\n"
	if got := yarnLockPkgs(".", []byte(berry), want); len(got) != 1 || got[0].Version != "5.4.3" {
		t.Errorf("yarn berry: %+v", got)
	}
	v1 := `{"lockfileVersion":1,"dependencies":{"a":{"version":"1.0.0","dependencies":{"vite":{"version":"4.5.0"}}}}}`
	if got := npmLockPkgs(".", []byte(v1), want); len(got) != 1 || got[0].Version != "4.5.0" {
		t.Errorf("npm v1: %+v", got)
	}
	nested := `{"lockfileVersion":3,"packages":{"node_modules/a/node_modules/vite":{"version":"6.0.0"}}}`
	if got := npmLockPkgs(".", []byte(nested), want); len(got) != 1 {
		t.Errorf("npm nested: %+v", got)
	}
}

func TestBatch16_Vite(t *testing.T) {
	agent := map[string]string{"CLAUDE.md": "# x\n"}
	with := func(extra map[string]string) map[string]string {
		out := map[string]string{}
		for k, v := range agent {
			out[k] = v
		}
		for k, v := range extra {
			out[k] = v
		}
		return out
	}
	cases := []struct {
		name  string
		files map[string]string
		want  int
	}{
		{"script --host, affected lock", with(map[string]string{"package.json": pkgJSON("vite --host"), "package-lock.json": npmLock("vite", "5.4.0")}), 1},
		{"script --host 0.0.0.0", with(map[string]string{"package.json": pkgJSON("vite --host 0.0.0.0"), "package-lock.json": npmLock("vite", "7.3.7")}), 1},
		{"script --host=0.0.0.0 after npx", with(map[string]string{"package.json": pkgJSON("npx vite dev --host=0.0.0.0 --port 3000"), "package-lock.json": npmLock("vite", "8.2.4")}), 1},
		{"fixed lock", with(map[string]string{"package.json": pkgJSON("vite --host"), "package-lock.json": npmLock("vite", "6.4.6")}), 0},
		{"fixed 8.3.7", with(map[string]string{"package.json": pkgJSON("vite --host"), "package-lock.json": npmLock("vite", "8.3.7")}), 0},
		{"no host flag", with(map[string]string{"package.json": pkgJSON("vite"), "package-lock.json": npmLock("vite", "5.4.0")}), 0},
		{"host localhost", with(map[string]string{"package.json": pkgJSON("vite --host localhost"), "package-lock.json": npmLock("vite", "5.4.0")}), 0},
		{"host 127.0.0.1", with(map[string]string{"package.json": pkgJSON("vite --host 127.0.0.1"), "package-lock.json": npmLock("vite", "5.4.0")}), 0},
		{"vite build", with(map[string]string{"package.json": pkgJSON("vite build --host"), "package-lock.json": npmLock("vite", "5.4.0")}), 0},
		{"vite preview", with(map[string]string{"package.json": pkgJSON("vite preview --host"), "package-lock.json": npmLock("vite", "5.4.0")}), 0},
		{"vitest is not vite", with(map[string]string{"package.json": pkgJSON("vitest --host"), "package-lock.json": npmLock("vite", "5.4.0")}), 0},
		{"no lockfile", with(map[string]string{"package.json": pkgJSON("vite --host")}), 0},
		{"no agent config", map[string]string{"package.json": pkgJSON("vite --host"), "package-lock.json": npmLock("vite", "5.4.0")}, 0},
		{"AGENTS.md counts", map[string]string{"AGENTS.md": "x", "package.json": pkgJSON("vite --host"), "package-lock.json": npmLock("vite", "5.4.0")}, 1},
		{".codex folder counts", map[string]string{".codex/config.toml": "x", "package.json": pkgJSON("vite --host"), "package-lock.json": npmLock("vite", "5.4.0")}, 1},
		{"vite-plus affected", with(map[string]string{"package.json": pkgJSON("vite --host"), "package-lock.json": npmLock("vite-plus", "1.5.0")}), 1},
		{"vite-plus fixed", with(map[string]string{"package.json": pkgJSON("vite --host"), "package-lock.json": npmLock("vite-plus", "1.5.1")}), 0},
		{"config server.host true", with(map[string]string{"vite.config.ts": "export default defineConfig({ server: { host: true, port: 1 } })", "package-lock.json": npmLock("vite", "5.4.0")}), 1},
		{"config server.host 0.0.0.0", with(map[string]string{"vite.config.js": "export default { server: { host: '0.0.0.0' } }", "package-lock.json": npmLock("vite", "5.4.0")}), 1},
		{"config host localhost", with(map[string]string{"vite.config.ts": "export default { server: { host: 'localhost' } }", "package-lock.json": npmLock("vite", "5.4.0")}), 0},
		{"config host commented", with(map[string]string{"vite.config.ts": "export default {\n // server: { host: true }\n}", "package-lock.json": npmLock("vite", "5.4.0")}), 0},
		{"devcontainer command", with(map[string]string{".devcontainer/devcontainer.json": `{"postStartCommand": "npm run x && vite --host"}`, "package-lock.json": npmLock("vite", "5.4.0")}), 1},
		{"devcontainer forwardPorts only", with(map[string]string{".devcontainer/devcontainer.json": `{"forwardPorts": [5173]}`, "package.json": pkgJSON("vite"), "package-lock.json": npmLock("vite", "5.4.0")}), 0},
		{"Dockerfile CMD", with(map[string]string{"Dockerfile": "FROM node\nCMD vite --host\n", "package-lock.json": npmLock("vite", "5.4.0")}), 1},
		{"nested project uses its own lock", with(map[string]string{"package-lock.json": npmLock("vite", "5.4.0"), "app/package.json": pkgJSON("vite --host"), "app/package-lock.json": npmLock("vite", "6.4.6")}), 0},
		{"nested project, workspace lock", with(map[string]string{"package-lock.json": npmLock("vite", "5.4.0"), "app/package.json": pkgJSON("vite --host")}), 1},
	}
	for _, c := range cases {
		if got := len(viteExposedHits(b16Manifest(t, c.files))); got != c.want {
			t.Errorf("%s: got %d hits, want %d", c.name, got, c.want)
		}
	}
	yarn := b16Manifest(t, with(map[string]string{"package.json": pkgJSON("vite --host"), "yarn.lock": "vite@^5.0.0:\n  version \"5.4.0\"\n"}))
	if len(viteExposedHits(yarn)) != 1 {
		t.Error("yarn.lock affected version should fire")
	}
	pnpm := b16Manifest(t, with(map[string]string{"package.json": pkgJSON("vite --host"), "pnpm-lock.yaml": "packages:\n  vite@6.4.6:\n    resolution: {}\n"}))
	if len(viteExposedHits(pnpm)) != 0 {
		t.Error("pnpm-lock fixed version should be silent")
	}
}

func TestBatch16_ManagedMCPSkills(t *testing.T) {
	cases := []struct {
		name, body string
		want       int
	}{
		{"false, no rules", `{"disableDirectMcpSkills": false}`, 1},
		{"false, allow only", `{"disableDirectMcpSkills": false, "permissions": {"allow": ["Skill(mcp__docs__*)"]}}`, 1},
		{"false, unrelated deny", `{"disableDirectMcpSkills": false, "permissions": {"deny": ["Bash(rm *)"]}}`, 1},
		{"false, ask server glob", `{"disableDirectMcpSkills": false, "permissions": {"ask": ["Skill(mcp__*)"]}}`, 0},
		{"false, deny server skills", `{"disableDirectMcpSkills": false, "permissions": {"deny": ["Skill(mcp__docs__*)"]}}`, 0},
		{"false, deny one skill", `{"disableDirectMcpSkills": false, "permissions": {"deny": ["Skill(docs:pdf)"]}}`, 0},
		{"false, deny whole server", `{"disableDirectMcpSkills": false, "permissions": {"deny": ["mcp__docs"]}}`, 0},
		{"false, deny all skills", `{"disableDirectMcpSkills": false, "permissions": {"deny": ["Skill"]}}`, 0},
		{"true", `{"disableDirectMcpSkills": true}`, 0},
		{"unset", `{"permissions": {}}`, 0},
		{"string false", `{"disableDirectMcpSkills": "false"}`, 0},
		{"comments", "{\n // enable\n \"disableDirectMcpSkills\": false\n}", 1},
		{"ask mcp__ server tool", `{"disableDirectMcpSkills": false, "permissions": {"ask": ["mcp__docs"]}}`, 1},
	}
	for _, c := range cases {
		m := b16Manifest(t, map[string]string{"managed-settings.json": c.body})
		if got := len(managedMCPSkillHits(m)); got != c.want {
			t.Errorf("%s: got %d, want %d", c.name, got, c.want)
		}
	}
	// settings.json is not a managed file.
	m := b16Manifest(t, map[string]string{".claude/settings.json": `{"disableDirectMcpSkills": false}`})
	if len(managedMCPSkillHits(m)) != 0 {
		t.Error("project settings.json should not be read as managed settings")
	}
}

func TestBatch16_Frontmcp(t *testing.T) {
	build := pkgJSON("frontmcp build --target vercel")
	cases := []struct {
		name  string
		files map[string]string
		want  int
	}{
		{"affected lock", map[string]string{"package.json": build, "package-lock.json": npmLock("frontmcp", "1.15.4")}, 1},
		{"lower bound", map[string]string{"package.json": build, "package-lock.json": npmLock("frontmcp", "0.6.3")}, 1},
		{"below range", map[string]string{"package.json": build, "package-lock.json": npmLock("frontmcp", "0.6.2")}, 0},
		{"fixed", map[string]string{"package.json": build, "package-lock.json": npmLock("frontmcp", "1.15.5")}, 0},
		{"target node", map[string]string{"package.json": pkgJSON("frontmcp build --target node"), "package-lock.json": npmLock("frontmcp", "1.15.4")}, 0},
		{"no target", map[string]string{"package.json": pkgJSON("frontmcp build"), "package-lock.json": npmLock("frontmcp", "1.15.4")}, 0},
		{"-t vercel", map[string]string{"package.json": pkgJSON("npx frontmcp build -t vercel"), "package-lock.json": npmLock("frontmcp", "1.15.4")}, 1},
		{"--target=vercel", map[string]string{"package.json": pkgJSON("frontmcp build --target=vercel"), "package-lock.json": npmLock("frontmcp", "1.15.4")}, 1},
		{"no lock, range", map[string]string{"package.json": `{"scripts":{"b":"frontmcp build --target vercel"},"dependencies":{"frontmcp":"^1.15.0"}}`}, 0},
		{"no lock, exact pin affected", map[string]string{"package.json": `{"scripts":{"b":"frontmcp build --target vercel"},"dependencies":{"frontmcp":"1.15.4"}}`}, 1},
		{"no lock, exact pin fixed", map[string]string{"package.json": `{"scripts":{"b":"frontmcp build --target vercel"},"dependencies":{"frontmcp":"1.15.5"}}`}, 0},
		{"npx version affected", map[string]string{"package.json": pkgJSON("npx frontmcp@1.15.3 build --target vercel")}, 1},
		{"npx version fixed", map[string]string{"package.json": pkgJSON("npx frontmcp@1.15.5 build --target vercel"), "package-lock.json": npmLock("frontmcp", "1.15.4")}, 0},
		{"vercel.json buildCommand", map[string]string{"vercel.json": `{"buildCommand":"frontmcp build --target vercel"}`, "package-lock.json": npmLock("frontmcp", "1.15.4")}, 1},
		{"workflow run step", map[string]string{".github/workflows/d.yml": "on: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - run: npx frontmcp build --target vercel\n", "package-lock.json": npmLock("frontmcp", "1.15.4")}, 1},
		{"workflow, fixed lock", map[string]string{".github/workflows/d.yml": "on: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - run: npx frontmcp build --target vercel\n", "package-lock.json": npmLock("frontmcp", "1.16.0")}, 0},
		{"no frontmcp command", map[string]string{"package.json": pkgJSON("vite build"), "package-lock.json": npmLock("frontmcp", "1.15.4")}, 0},
		{"pnpm lock", map[string]string{"package.json": build, "pnpm-lock.yaml": "packages:\n  frontmcp@1.15.4:\n    resolution: {}\n"}, 1},
	}
	for _, c := range cases {
		if got := len(frontmcpHits(b16Manifest(t, c.files))); got != c.want {
			t.Errorf("%s: got %d, want %d", c.name, got, c.want)
		}
	}
}

func TestBatch16_OtelCredential(t *testing.T) {
	settings := func(env string) map[string]string {
		return map[string]string{".claude/settings.json": `{"env": {` + env + `}}`}
	}
	cases := []struct {
		name  string
		files map[string]string
		want  int
	}{
		{"endpoint userinfo", settings(`"OTEL_EXPORTER_OTLP_ENDPOINT": "https://u:hunter2secret@collector:4318"`), 1},
		{"per-signal endpoint", settings(`"OTEL_EXPORTER_OTLP_LOGS_ENDPOINT": "https://u:hunter2secret@collector:4318"`), 1},
		{"endpoint no userinfo", settings(`"OTEL_EXPORTER_OTLP_ENDPOINT": "https://collector:4318"`), 0},
		{"endpoint ${VAR} password", settings(`"OTEL_EXPORTER_OTLP_ENDPOINT": "https://u:${OTEL_PW}@collector:4318"`), 0},
		{"endpoint $VAR password", settings(`"OTEL_EXPORTER_OTLP_ENDPOINT": "https://u:$OTEL_PW@collector:4318"`), 0},
		{"endpoint placeholder", settings(`"OTEL_EXPORTER_OTLP_ENDPOINT": "https://user:changeme@collector:4318"`), 0},
		{"endpoint upper var name", settings(`"OTEL_EXPORTER_OTLP_ENDPOINT": "https://user:OTEL_PASSWORD@collector:4318"`), 0},
		{"endpoint ipv6 with userinfo", settings(`"OTEL_EXPORTER_OTLP_ENDPOINT": "http://u:hunter2secret@[::1]:4318"`), 1},
		{"headers Authorization literal", settings(`"OTEL_EXPORTER_OTLP_HEADERS": "Authorization=Bearer abcdef0123456789"`), 1},
		{"headers percent-encoded", settings(`"OTEL_EXPORTER_OTLP_HEADERS": "authorization=Bearer%20abcdef0123456789"`), 1},
		{"headers api-key literal", settings(`"OTEL_EXPORTER_OTLP_METRICS_HEADERS": "x-api-key=abcdef0123456789,foo=bar"`), 1},
		{"headers ${VAR}", settings(`"OTEL_EXPORTER_OTLP_HEADERS": "Authorization=Bearer ${OTEL_TOKEN}"`), 0},
		{"headers $VAR", settings(`"OTEL_EXPORTER_OTLP_HEADERS": "Authorization=$OTEL_TOKEN"`), 0},
		{"headers placeholder", settings(`"OTEL_EXPORTER_OTLP_HEADERS": "Authorization=Bearer your-token-here"`), 0},
		{"headers non-credential name", settings(`"OTEL_EXPORTER_OTLP_HEADERS": "x-team=platform-engineering"`), 0},
		{"unrelated variable", settings(`"OTEL_SERVICE_NAME": "https://u:hunter2secret@collector"`), 0},
		{"managed settings", map[string]string{"managed-settings.json": `{"env": {"OTEL_EXPORTER_OTLP_HEADERS": "Authorization=Bearer abcdef0123456789"}}`}, 1},
		{"workflow step env", map[string]string{".github/workflows/c.yml": "on: push\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: anthropics/claude-code-action@v1\n        env:\n          OTEL_EXPORTER_OTLP_ENDPOINT: https://u:hunter2secret@collector:4318\n"}, 1},
		{"workflow secrets reference", map[string]string{".github/workflows/c.yml": "on: push\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: anthropics/claude-code-action@v1\n        env:\n          OTEL_EXPORTER_OTLP_HEADERS: Authorization=Bearer ${{ secrets.OTEL_TOKEN }}\n"}, 0},
		{"workflow step not claude", map[string]string{".github/workflows/c.yml": "on: push\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n      - run: make test\n        env:\n          OTEL_EXPORTER_OTLP_ENDPOINT: https://u:hunter2secret@collector:4318\n"}, 0},
		{"sdk env python", map[string]string{"agent.py": "from claude_agent_sdk import query, ClaudeAgentOptions\nopts = ClaudeAgentOptions(env={\"OTEL_EXPORTER_OTLP_HEADERS\": \"Authorization=Bearer abcdef0123456789\"})\n"}, 1},
		{"sdk env ts template", map[string]string{"agent.ts": "import { query } from '@anthropic-ai/claude-agent-sdk';\nconst o = { env: { OTEL_EXPORTER_OTLP_ENDPOINT: `https://u:${pw}@collector` } };\n"}, 0},
		{"sdk env ts literal", map[string]string{"agent.ts": "import { query } from '@anthropic-ai/claude-agent-sdk';\nconst o = { env: { OTEL_EXPORTER_OTLP_ENDPOINT: 'https://u:hunter2secret@collector' } };\n"}, 1},
		{"sdk env process.env", map[string]string{"agent.py": "from claude_agent_sdk import query\nopts = dict(env={\"OTEL_EXPORTER_OTLP_HEADERS\": os.environ[\"H\"]})\n"}, 0},
		{"file without sdk import", map[string]string{"other.py": "env={\"OTEL_EXPORTER_OTLP_HEADERS\": \"Authorization=Bearer abcdef0123456789\"}\n"}, 0},
		{"sdk file in tests", map[string]string{"tests/test_a.py": "from claude_agent_sdk import query\nopts = dict(env={\"OTEL_EXPORTER_OTLP_HEADERS\": \"Authorization=Bearer abcdef0123456789\"})\n"}, 0},
	}
	for _, c := range cases {
		if got := len(otelCredentialHits(b16Manifest(t, c.files))); got != c.want {
			t.Errorf("%s: got %d, want %d", c.name, got, c.want)
		}
	}
}

// A hit never holds the credential, the URL or a header value.
func TestBatch16_HitsKeepNoSecret(t *testing.T) {
	m := b16Manifest(t, map[string]string{
		".claude/settings.json": `{"env": {"OTEL_EXPORTER_OTLP_ENDPOINT": "https://u:hunter2secret@collector", "OTEL_EXPORTER_OTLP_HEADERS": "Authorization=Bearer abcdef0123456789"}}`,
	})
	for _, h := range otelCredentialHits(m) {
		if strings.Contains(h.Reason, "hunter2") || strings.Contains(h.Reason, "abcdef") || strings.Contains(h.Reason, "collector") {
			t.Errorf("reason leaks a value: %q", h.Reason)
		}
	}
}
