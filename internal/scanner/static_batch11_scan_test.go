package scanner_test

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/trustabl/trustabl/internal/models"
)

func batch11Files(t *testing.T) map[string]string {
	t.Helper()
	files := map[string]string{}
	root := "../../testdata/corpus/static-batch11-fixture"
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

func batch11Sites(res models.ScanResult, id string) string {
	var out []string
	for _, f := range res.Findings {
		if f.RuleID == id && f.Origin != models.OriginTest {
			out = append(out, f.FilePath)
		}
	}
	sort.Strings(out)
	return strings.Join(out, ",")
}

// Static batch 11 over the corpus fixture. The safe/ folder and the test-path copy add nothing.
func TestScan_StaticBatch11Fixture(t *testing.T) {
	res := scanFiles(t, batch11Files(t))
	want := map[string]string{
		"MCP-228":   "admin.ts,server.py",
		"AGSRV-003": "allowlist.py,allowlist.ts",
		"OBS-017":   "telemetry.py",
	}
	for id, w := range want {
		if got := batch11Sites(res, id); got != w {
			t.Errorf("%s: got %q, want %q", id, got, w)
		}
	}
}
