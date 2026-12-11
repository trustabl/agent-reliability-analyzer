package scanner_test

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/trustabl/trustabl/internal/models"
)

func batch12Files(t *testing.T) map[string]string {
	t.Helper()
	files := map[string]string{}
	root := "../../testdata/corpus/static-batch12-fixture"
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

func batch12Sites(res models.ScanResult, id string) string {
	var out []string
	for _, f := range res.Findings {
		if f.RuleID == id && f.Origin != models.OriginTest {
			out = append(out, f.FilePath)
		}
	}
	sort.Strings(out)
	return strings.Join(out, ",")
}

// Static batch 12 over the corpus fixture. The safe/ folder, the clean skill and the test-path copy
// add nothing.
func TestScan_StaticBatch12Fixture(t *testing.T) {
	res := scanFiles(t, batch12Files(t))
	want := map[string]string{
		"AGSRV-004":  "client.py",
		"MCP-230":    "adapter.py,adapter.py,adapter.ts",
		"MCP-229":    "server.py",
		"AGCFG-025":  "opencode.json",
		"AGCFG-026":  "CLAUDE.md",
		"CSKILL-096": ".claude/skills/gbk/SKILL.md,.claude/skills/legacy/SKILL.md",
	}
	for id, w := range want {
		if got := batch12Sites(res, id); got != w {
			t.Errorf("%s: got %q, want %q", id, got, w)
		}
	}
}
