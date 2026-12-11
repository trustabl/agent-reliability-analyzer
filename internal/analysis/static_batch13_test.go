package analysis

import (
	"strings"
	"testing"

	"github.com/trustabl/trustabl/internal/models"
)

func TestOutsideProjectFileAllow(t *testing.T) {
	cases := []struct {
		name, body string
		want       int
	}{
		// Fire: every anchor that reaches outside the project.
		{"Read root", `{"permissions":{"allow":["Read(//**)"]}}`, 1},
		{"Read bare double slash", `{"permissions":{"allow":["Read(//)"]}}`, 1},
		{"Read root star", `{"permissions":{"allow":["Read(//*)"]}}`, 1},
		{"Read home glob", `{"permissions":{"allow":["Read(~/**)"]}}`, 1},
		{"Read home bare tilde", `{"permissions":{"allow":["Read(~)"]}}`, 1},
		{"Read home slash", `{"permissions":{"allow":["Read(~/)"]}}`, 1},
		{"Read home subpath", `{"permissions":{"allow":["Read(~/.ssh/**)"]}}`, 1},
		{"Edit absolute dir", `{"permissions":{"allow":["Edit(//etc/**)"]}}`, 1},
		{"Edit home", `{"permissions":{"allow":["Edit(~/**)"]}}`, 1},
		{"Edit root", `{"permissions":{"allow":["Edit(//**)"]}}`, 1},
		{"Read absolute file", `{"permissions":{"allow":["Read(//Users/alice/secrets/key.pem)"]}}`, 1},
		{"Windows drive in // form", `{"permissions":{"allow":["Read(//c/**)"]}}`, 1},
		{"padded pattern", `{"permissions":{"allow":["Read( //** )"]}}`, 1},
		{"three entries", `{"permissions":{"allow":["Read(//**)","Read(~/**)","Edit(//etc/**)"]}}`, 3},
		{"deny of another path does not cancel", `{"permissions":{"allow":["Read(//**)"],"deny":["Read(//etc/**)"]}}`, 1},
		{"deny of another tool does not cancel", `{"permissions":{"allow":["Read(//**)"],"deny":["Edit(//**)"]}}`, 1},
		// Silent: project-relative anchors, other tools, cancelled entries, text that is not a rule.
		{"Read slash is project-relative", `{"permissions":{"allow":["Read(/**)"]}}`, 0},
		{"Read slash dir is project-relative", `{"permissions":{"allow":["Read(/Users/alice/file)"]}}`, 0},
		{"Edit slash dir", `{"permissions":{"allow":["Edit(/src/**/*.ts)"]}}`, 0},
		{"dot slash", `{"permissions":{"allow":["Read(./**)"]}}`, 0},
		{"bare relative", `{"permissions":{"allow":["Read(src/**)","Read(*.env)","Read(**)"]}}`, 0},
		{"bare Read is not judged", `{"permissions":{"allow":["Read","Read(*)"]}}`, 0},
		{"Write path is not matched by Claude Code", `{"permissions":{"allow":["Write(//etc/**)","Write(~/**)"]}}`, 0},
		{"Bash with a path", `{"permissions":{"allow":["Bash(cat //etc/passwd)","Bash(ls ~/**)"]}}`, 0},
		{"tilde inside a path", `{"permissions":{"allow":["Read(docs/~/x)"]}}`, 0},
		{"tilde user form", `{"permissions":{"allow":["Read(~alice/**)"]}}`, 0},
		{"deny list only", `{"permissions":{"deny":["Read(//**)","Read(~/**)"]}}`, 0},
		{"ask list only", `{"permissions":{"ask":["Edit(//etc/**)"]}}`, 0},
		{"deny of same path cancels", `{"permissions":{"allow":["Read(//**)"],"deny":["Read(//**)"]}}`, 0},
		{"ask of same path cancels", `{"permissions":{"allow":["Read(~/**)"],"ask":["Read(~/**)"]}}`, 0},
		{"string that is not a rule", `{"description":"Read(//**) and Read(~/**)","permissions":{"allow":["Read(src/**)"]}}`, 0},
		{"unrelated key", `{"hooks":{"x":"Read(//**)"}}`, 0},
		{"invalid json is skipped", `{"permissions":{"allow":["Read(//**)"`, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := len(settingsHits(t, c.body).OutsideProjectFileAllow); got != c.want {
				t.Errorf("OutsideProjectFileAllow = %d, want %d", got, c.want)
			}
		})
	}
}

func TestOutsideProjectFileAllow_LocalSettingsAndReason(t *testing.T) {
	f := discoverWith(t, ".claude/settings.local.json", "{\n \"permissions\": {\n  \"allow\": [\n   \"Read(~/**)\"\n  ]\n }\n}\n", models.ComponentClaudeSettings)
	if len(f.OutsideProjectFileAllow) != 1 {
		t.Fatalf("hits = %+v", f.OutsideProjectFileAllow)
	}
	h := f.OutsideProjectFileAllow[0]
	if h.Line != 4 || !strings.Contains(h.Reason, "Read(~/**)") || !strings.Contains(h.Reason, "the home directory") {
		t.Errorf("hit = %+v", h)
	}
	f = settingsHits(t, `{"permissions":{"allow":["Read(//**)","Edit(//etc/**)"]}}`)
	// Hits are sorted by reason text, so the Edit entry comes first.
	if len(f.OutsideProjectFileAllow) != 2 || !strings.Contains(f.OutsideProjectFileAllow[0].Reason, "an absolute path outside the project") ||
		!strings.Contains(f.OutsideProjectFileAllow[1].Reason, "the filesystem root") {
		t.Errorf("hits = %+v", f.OutsideProjectFileAllow)
	}
}

// A deny in one .claude/ folder does not cancel an allow in another.
func TestOutsideProjectFileAllow_DenyIsPerFolder(t *testing.T) {
	m := projectConfigFixture(t, map[string]string{
		".claude/settings.json":       `{"permissions":{"allow":["Read(//**)"]}}`,
		"pkg/.claude/settings.json":   `{"permissions":{"deny":["Read(//**)"]}}`,
		"other/.claude/settings.json": `{"permissions":{"allow":["Read(//**)"],"deny":["Read(//**)"]}}`,
	}, map[string]models.ComponentKind{
		".claude/settings.json":       models.ComponentClaudeSettings,
		"pkg/.claude/settings.json":   models.ComponentClaudeSettings,
		"other/.claude/settings.json": models.ComponentClaudeSettings,
	})
	f := DiscoverProjectConfig(m, DiscoverClaudeSettings(m))
	if len(f.OutsideProjectFileAllow) != 1 || f.OutsideProjectFileAllow[0].FilePath != ".claude/settings.json" {
		t.Errorf("hits = %+v", f.OutsideProjectFileAllow)
	}
}
