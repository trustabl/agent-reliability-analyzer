package scanner_test

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/trustabl/trustabl/internal/models"
)

func batch15Files(t *testing.T) map[string]string {
	t.Helper()
	files := map[string]string{}
	root := "../../testdata/corpus/static-batch15-fixture"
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

func batch15Sites(res models.ScanResult, id string) string {
	var out []string
	for _, f := range res.Findings {
		if f.RuleID == id && f.Origin != models.OriginTest {
			out = append(out, f.FilePath)
		}
	}
	sort.Strings(out)
	return strings.Join(out, ",")
}

// Static batch 15 over the corpus fixture. Each rule fires once, at the first offending file; the safe/
// folder adds nothing.
func TestScan_StaticBatch15Fixture(t *testing.T) {
	res := scanFiles(t, batch15Files(t))
	want := map[string]string{
		"AGCFG-030": ".claude/settings.json",
		"AGCFG-031": ".claude/settings.json",
		"AGSRV-006": "docker-compose.yml",
		"OBS-018":   ".github/workflows/agent.yml",
	}
	for id, w := range want {
		if got := batch15Sites(res, id); got != w {
			t.Errorf("%s: got %q, want %q", id, got, w)
		}
	}
}

// A repo with only the safe/ shapes yields none of the four rules.
func TestScan_StaticBatch15Safe(t *testing.T) {
	files := map[string]string{}
	for rel, body := range batch15Files(t) {
		if r, ok := strings.CutPrefix(rel, "safe/"); ok {
			files[r] = body
		}
	}
	res := scanFiles(t, files)
	for _, id := range []string{"AGCFG-030", "AGCFG-031", "AGSRV-006", "OBS-018"} {
		if got := batch15Sites(res, id); got != "" {
			t.Errorf("%s fired on the safe shapes at %q", id, got)
		}
	}
}
