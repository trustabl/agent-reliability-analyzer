package scanner_test

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/trustabl/trustabl/internal/models"
)

func batch17Files(t *testing.T) map[string]string {
	t.Helper()
	files := map[string]string{}
	root := "../../testdata/corpus/static-batch17-fixture"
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

func batch17Sites(res models.ScanResult, id string) string {
	var out []string
	for _, f := range res.Findings {
		if f.RuleID == id && f.Origin != models.OriginTest {
			out = append(out, f.FilePath)
		}
	}
	sort.Strings(out)
	return strings.Join(out, ",")
}

// Static batch 17 over the corpus fixture. safe/ and tests/ add nothing.
func TestScan_StaticBatch17Fixture(t *testing.T) {
	res := scanFiles(t, batch17Files(t))
	want := map[string]string{
		"VAI-202": "components/chat.tsx,components/completion.tsx,components/markdown.tsx,components/message.tsx",
		"RAW-004": "agent.py",
		"RAW-005": "dags/ticket_operator.py",
		"MCP-234": "server.py",
		"LC-207":  "lc_tools.py",
	}
	for id, w := range want {
		if got := batch17Sites(res, id); got != w {
			t.Errorf("%s: got %q, want %q", id, got, w)
		}
	}
}
