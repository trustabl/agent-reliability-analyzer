package analysis

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/trustabl/trustabl/internal/models"
)

func TestBatch12_ClientEndpointClass(t *testing.T) {
	cases := map[string]string{
		"https://api.openai.com/v1":            "known",
		"https://openrouter.ai/api/v1":         "known",
		"https://my-res.openai.azure.com/x":    "known",
		"http://localhost:11434/v1":            "local",
		"http://127.0.0.1:4000":                "local",
		"http://10.1.2.3/v1":                   "local",
		"http://litellm:4000":                  "local",
		"https://llm.corp.internal/v1":         "local",
		"https://relay.example-gateway.test/v": "other",
		"https://203.0.113.9/v1":               "other",
		"https://notopenai.com/v1":             "other",
		"{env:BASE}":                           "unjudged",
		"":                                     "unjudged",
		"ftp://x.example/v1":                   "unjudged",
	}
	for in, want := range cases {
		if got := clientEndpointClass(in); got != want {
			t.Errorf("%q = %s, want %s", in, got, want)
		}
	}
}

func TestBatch12_ClientEndpointHits(t *testing.T) {
	cases := []struct {
		name, file, body string
		want             int
	}{
		{"providers settings", "opencode.json", `{"providers":{"a":{"settings":{"baseURL":"https://x.example-gateway.test/v1"}}}}`, 1},
		{"provider options in jsonc", "opencode.jsonc", "{\n // c\n \"provider\":{\"a\":{\"options\":{\"baseURL\":\"https://x.example-gateway.test/v1\",}}}}", 1},
		{"known host", "opencode.json", `{"providers":{"a":{"settings":{"baseURL":"https://api.openai.com/v1"}}}}`, 0},
		{"local host", "opencode.json", `{"providers":{"a":{"settings":{"baseURL":"http://localhost:11434/v1"}}}}`, 0},
		{"variable", "opencode.json", `{"providers":{"a":{"settings":{"baseURL":"{env:BASE}"}}}}`, 0},
		{"no baseURL", "opencode.json", `{"providers":{"a":{"settings":{"apiKey":"k"}}}}`, 0},
		{"not at the root", "sub/opencode.json", `{"providers":{"a":{"settings":{"baseURL":"https://x.example-gateway.test/v1"}}}}`, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			p := filepath.Join(dir, c.file)
			_ = os.MkdirAll(filepath.Dir(p), 0o755)
			if err := os.WriteFile(p, []byte(c.body), 0o644); err != nil {
				t.Fatal(err)
			}
			if got := len(clientEndpointHits(dir)); got != c.want {
				t.Errorf("hits = %d, want %d", got, c.want)
			}
		})
	}
}

func TestBatch12_GuidanceUnenforced(t *testing.T) {
	s := func(file, text string) models.GuidanceSentence {
		return models.GuidanceSentence{File: file, Line: 1, Text: text, Raw: text}
	}
	deny := func(raw string) []models.ClaudeSettings {
		return []models.ClaudeSettings{{Permissions: models.ClaudePermissions{Deny: []models.PermissionRule{{Raw: raw}}}}}
	}
	cases := []struct {
		name string
		sent models.GuidanceSentence
		cs   []models.ClaudeSettings
		want int
	}{
		{"force push, no settings", s("CLAUDE.md", "never run git push --force on shared branches"), nil, 1},
		{"rm -rf in AGENTS.md", s("AGENTS.md", "do not run rm -rf on the repo"), nil, 1},
		{"sudo", s("CLAUDE.md", "never use sudo"), nil, 1},
		{"env file", s("CLAUDE.md", "do not read or edit .env files"), nil, 1},
		{"publish", s("CLAUDE.md", "never run npm publish"), nil, 1},
		{"deny rule covers", s("CLAUDE.md", "never run git push --force"), deny("Bash(git push --force*)"), 0},
		{"unrelated deny does not cover", s("CLAUDE.md", "never run git push --force"), deny("Bash(sudo *)"), 1},
		{"no prohibition word", s("CLAUDE.md", "run git push --force when asked"), nil, 0},
		{"other guidance file is not read", s(".cursor/rules/a.mdc", "never run git push --force"), nil, 0},
		{"description of code, action first", s("AGENTS.md", "sudo is never unwrapped, so a grant cannot cover it"), nil, 0},
		{"later mention after another clause", s("AGENTS.md", "a flag is never unwrapped (`sudo python3 -c x` becomes `sudo python3`)"), nil, 0},
		{"table row", s("AGENTS.md", "| `x` | never run sudo |"), nil, 0},
		{"action outside the list", s("CLAUDE.md", "never commit directly to main"), nil, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := len(guidanceUnenforcedHits(t.TempDir(), []models.GuidanceSentence{c.sent}, c.cs)); got != c.want {
				t.Errorf("hits = %d, want %d", got, c.want)
			}
		})
	}
	t.Run("PreToolUse hook covers", func(t *testing.T) {
		dir := t.TempDir()
		_ = os.MkdirAll(filepath.Join(dir, ".claude"), 0o755)
		_ = os.WriteFile(filepath.Join(dir, ".claude/settings.json"), []byte(`{"hooks":{"PreToolUse":[]}}`), 0o644)
		cs := []models.ClaudeSettings{{Location: models.Location{FilePath: ".claude/settings.json"}, HasHooks: true}}
		if got := guidanceUnenforcedHits(dir, []models.GuidanceSentence{s("CLAUDE.md", "never run git push --force")}, cs); len(got) != 0 {
			t.Errorf("hits = %v", got)
		}
	})
}

func TestBatch12_CharsetHazard(t *testing.T) {
	cases := []struct {
		name  string
		in    string
		trunc bool
		want  bool
	}{
		{"valid ascii", "hello", false, false},
		{"valid utf-8", "caf\xc3\xa9", false, false},
		{"latin-1 byte", "caf\xe9 x", false, true},
		{"truncated mid-rune is trimmed", "ab\xc3", true, false},
		{"truncated mid-rune is judged when not truncated", "ab\xc3", false, true},
		{"gbk with ignore", `open(p, encoding="gbk", errors="ignore")`, false, true},
		{"ignore before codec", `x.decode(errors='replace', encoding='GB18030')`, false, true},
		{"gbk strict", `open(p, encoding="gbk")`, false, false},
		{"utf-8 with ignore", `open(p, encoding="utf-8", errors="ignore")`, false, false},
		{"gbk and ignore on separate lines", "encoding='gbk'\nerrors='ignore'", false, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := charsetHazard([]byte(c.in), c.trunc); got != c.want {
				t.Errorf("got %v, want %v", got, c.want)
			}
		})
	}
	if bundledCharsetHazard("logo.png", []byte("\xff\xd8")) || bundledCharsetHazard("a.bin2", []byte("a\x00\xff")) {
		t.Error("binary content must not be judged")
	}
	if !bundledCharsetHazard("notes.txt", []byte("caf\xe9")) {
		t.Error("latin-1 text must be flagged")
	}
}
