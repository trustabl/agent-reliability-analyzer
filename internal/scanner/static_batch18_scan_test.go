package scanner_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func batch18Files(t *testing.T) map[string]string {
	t.Helper()
	files := map[string]string{}
	root := "../../testdata/corpus/static-batch18-fixture"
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

var batch18IDs = []string{"CSKILL-097", "CCMD-004", "CCMD-005", "CSDK-210", "AGCFG-035"}

// Static batch 18 over the corpus fixture. Each rule fires on the affected files and nothing under safe/
// is reported.
func TestScan_StaticBatch18Fixture(t *testing.T) {
	res := scanFiles(t, batch18Files(t))
	want := map[string]string{
		"CSKILL-097": ".claude/skills/log-search/SKILL.md",
		"CCMD-004":   ".claude/commands/show-commit.md",
		"CCMD-005":   ".claude/commands/deploy.md",
		"CSDK-210":   "agent.py",
		"AGCFG-035":  ".vscode/settings.json",
	}
	for id, w := range want {
		if got := strings.Join(findingsFor(res, id), ","); got != w {
			t.Errorf("%s: got %q, want %q", id, got, w)
		}
	}
}

// A repo with only the safe/ shapes yields none of the five rules.
func TestScan_StaticBatch18Safe(t *testing.T) {
	files := map[string]string{}
	for rel, body := range batch18Files(t) {
		if r, ok := strings.CutPrefix(rel, "safe/"); ok {
			files[r] = body
		}
	}
	res := scanFiles(t, files)
	for _, id := range batch18IDs {
		if got := findingsFor(res, id); len(got) != 0 {
			t.Errorf("%s fired on the safe shapes at %v", id, got)
		}
	}
}
