package analysis

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/trustabl/trustabl/internal/models"
)

func write18(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for rel, body := range files {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestWorkspaceTrustHits(t *testing.T) {
	cases := []struct {
		name, path, body string
		want             int
	}{
		{"enabled false", ".vscode/settings.json", `{"security.workspace.trust.enabled": false}`, 1},
		{"trusted folders", ".vscode/settings.json", `{"security.workspace.trust.trustedFolders": ["."]}`, 1},
		{"both, with comment and trailing comma", "app/.vscode/settings.json", "{\n// c\n\"security.workspace.trust.enabled\": false,\n\"security.workspace.trust.trustedFolders\": [\"/w\"],\n}", 2},
		{"enabled true", ".vscode/settings.json", `{"security.workspace.trust.enabled": true}`, 0},
		{"string false", ".vscode/settings.json", `{"security.workspace.trust.enabled": "false"}`, 0},
		{"empty folders", ".vscode/settings.json", `{"security.workspace.trust.trustedFolders": []}`, 0},
		{"other trust key", ".vscode/settings.json", `{"security.workspace.trust.untrustedFiles": "open"}`, 0},
		{"cursor settings", ".cursor/settings.json", `{"security.workspace.trust.enabled": false}`, 0},
		{"test path", "tests/fixtures/.vscode/settings.json", `{"security.workspace.trust.enabled": false}`, 0},
		{"not json", ".vscode/settings.json", `{`, 0},
	}
	for _, c := range cases {
		if got := len(workspaceTrustHits(c.path, []byte(c.body))); got != c.want {
			t.Errorf("%s: got %d hits, want %d", c.name, got, c.want)
		}
	}
}

func TestSkillShadowedCommands(t *testing.T) {
	cmd := func(p string) models.AgentComponent {
		return models.AgentComponent{Kind: models.ComponentSlashCommand, Path: p}
	}
	got := skillShadowedCommands(models.ScanManifest{
		MarkdownFiles: []string{".claude/skills/deploy/SKILL.md", "pkg/.claude/skills/lint/SKILL.md", "skills/build/SKILL.md"},
		Components: []models.AgentComponent{
			cmd(".claude/commands/deploy.md"),     // same folder, same name
			cmd("pkg/.claude/commands/lint.md"),   // nested .claude
			cmd(".claude/commands/lint.md"),       // the skill is in another .claude
			cmd(".claude/commands/build.md"),      // the skill is not under .claude
			cmd(".claude/commands/ops/deploy.md"), // a subfolder command
		},
	})
	if len(got) != 2 || !got[".claude/commands/deploy.md"] || !got["pkg/.claude/commands/lint.md"] {
		t.Errorf("got %v", got)
	}
}

func TestSDKSandboxDroppedHits(t *testing.T) {
	const deny = `{"sandbox": {"filesystem": {"denyRead": ["/s"]}}}`
	str := func(s string) *models.KwargTree {
		return &models.KwargTree{Value: &models.Expr{Kind: models.ExprLiteralString, Text: s}}
	}
	dict := &models.KwargTree{Value: &models.Expr{Kind: models.ExprUnknown, Text: `{"enabled": True}`}}
	call := func(settings, sandbox *models.KwargTree) models.ClaudeAgentOptionsDef {
		ch := map[string]*models.KwargTree{}
		if settings != nil {
			ch["settings"] = settings
		}
		if sandbox != nil {
			ch["sandbox"] = sandbox
		}
		return models.ClaudeAgentOptionsDef{
			Location: models.Location{FilePath: "app/a.py", Line: 3},
			Kwargs:   &models.KwargTree{Children: ch},
		}
	}
	old := map[string]string{"uv.lock": "[[package]]\nname = \"claude-agent-sdk\"\nversion = \"0.2.190\"\n"}
	with := func(extra map[string]string) map[string]string {
		out := map[string]string{}
		for k, v := range old {
			out[k] = v
		}
		for k, v := range extra {
			out[k] = v
		}
		return out
	}
	inline := str("'" + deny + "'")
	none := &models.KwargTree{Value: &models.Expr{Kind: models.ExprLiteralNone, Text: "None"}}
	cases := []struct {
		name  string
		files map[string]string
		opt   models.ClaudeAgentOptionsDef
		want  int
	}{
		{"inline JSON, locked old", old, call(inline, dict), 1},
		{"triple quoted credentials", old, call(str(`"""{"sandbox": {"credentials": {"files": [1]}}}"""`), dict), 1},
		{"file beside the caller", with(map[string]string{"app/s.json": deny}), call(str(`"s.json"`), dict), 1},
		{"file at the root", with(map[string]string{"cfg/s.json": deny}), call(str(`"cfg/s.json"`), dict), 1},
		{"file missing", old, call(str(`"s.json"`), dict), 0},
		{"no deny rules", old, call(str(`'{"sandbox": {"enabled": true}}'`), dict), 0},
		{"no sandbox option", old, call(inline, nil), 0},
		{"sandbox None", old, call(inline, none), 0},
		{"no settings", old, call(nil, dict), 0},
		{"f-string", old, call(str("f'"+deny+"'"), dict), 0},
		{"fixed lock", map[string]string{"uv.lock": "[[package]]\nname = \"claude-agent-sdk\"\nversion = \"0.2.191\"\n"}, call(inline, dict), 0},
		{"exact requirements pin", map[string]string{"requirements.txt": "claude_agent_sdk==0.2.100\n"}, call(inline, dict), 1},
		{"pin with hash continuation", map[string]string{"requirements.txt": "claude-agent-sdk==0.2.100 \\\n    --hash=sha256:aa\n"}, call(inline, dict), 1},
		{"range with no lockfile", map[string]string{"requirements.txt": "claude-agent-sdk>=0.1\n"}, call(inline, dict), 0},
		{"poetry bare version", map[string]string{"pyproject.toml": "[tool.poetry.dependencies]\nclaude-agent-sdk = \"0.2.0\"\n"}, call(inline, dict), 1},
		{"Pipfile.lock", map[string]string{"Pipfile.lock": `{"default": {"claude-agent-sdk": {"version": "==0.2.5"}}}`}, call(inline, dict), 1},
		{"member range, root lockfile", with(map[string]string{"app/pyproject.toml": "[project]\ndependencies = [\"claude-agent-sdk>=0.1\"]\n"}), call(inline, dict), 1},
		{"member lockfile wins over root", with(map[string]string{"app/uv.lock": "[[package]]\nname = \"claude-agent-sdk\"\nversion = \"0.2.195\"\n"}), call(inline, dict), 0},
		{"no version anywhere", map[string]string{}, call(inline, dict), 0},
	}
	for _, c := range cases {
		root := t.TempDir()
		write18(t, root, c.files)
		got := SDKSandboxDroppedHits(models.ScanManifest{RepoRoot: root}, []models.ClaudeAgentOptionsDef{c.opt})
		if len(got) != c.want {
			t.Errorf("%s: got %d hits, want %d", c.name, len(got), c.want)
		}
	}
	// A ** unpacked call is not judged, and a settings path may not leave the repo.
	root := t.TempDir()
	write18(t, root, map[string]string{"repo/uv.lock": old["uv.lock"], "out.json": deny})
	o := call(inline, dict)
	o.Opaque = true
	m := models.ScanManifest{RepoRoot: filepath.Join(root, "repo")}
	if len(SDKSandboxDroppedHits(m, []models.ClaudeAgentOptionsDef{o})) != 0 {
		t.Error("opaque call was judged")
	}
	if len(SDKSandboxDroppedHits(m, []models.ClaudeAgentOptionsDef{call(str(`"../out.json"`), dict)})) != 0 {
		t.Error("a path outside the repo was read")
	}
	if err := os.Symlink(filepath.Join(root, "out.json"), filepath.Join(root, "repo", "link.json")); err != nil {
		t.Skip("symlinks unavailable")
	}
	if len(SDKSandboxDroppedHits(m, []models.ClaudeAgentOptionsDef{call(str(`"link.json"`), dict)})) != 0 {
		t.Error("a symlink out of the repo was read")
	}
}
