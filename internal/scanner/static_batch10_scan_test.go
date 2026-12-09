package scanner_test

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/trustabl/trustabl/internal/models"
)

func batch10Files(t *testing.T) map[string]string {
	t.Helper()
	files := map[string]string{}
	root := "../../testdata/corpus/static-batch10-fixture"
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

func batch10Sites(res models.ScanResult, id string) string {
	var out []string
	for _, f := range res.Findings {
		if f.RuleID == id && f.Origin != models.OriginTest {
			site := f.ToolName
			if site == "" {
				site = f.FilePath
			}
			out = append(out, site)
		}
	}
	sort.Strings(out)
	return strings.Join(out, ",")
}

// Static batch 10 over the corpus fixture: MCPCFG-007 fires once, on the first config file with a
// code-loading variable; MCP-226 and
// MCP-227 fire on the tools that send a custom credential header with redirects on. The memory-flag,
// variable-reference, empty and heap env values, the
// redirects-off, Authorization-header, fixed-host and httpx-default tools, and the test-path copy add nothing.
func TestScan_StaticBatch10Fixture(t *testing.T) {
	res := scanFiles(t, batch10Files(t))
	want := map[string]string{
		"MCPCFG-007": ".amazonq/mcp.json",
		"MCP-226":    "fetch_json,fetch_url",
		"MCP-227":    "fetch_url",
	}
	for id, w := range want {
		if got := batch10Sites(res, id); got != w {
			t.Errorf("%s: got %q, want %q", id, got, w)
		}
	}
}

// Dropping the five configs with a code-loading variable leaves MCPCFG-007 silent: the safe config is
// not judged.
func TestScan_StaticBatch10SafeConfigSilent(t *testing.T) {
	files := batch10Files(t)
	for _, p := range []string{".mcp.json", ".cursor/mcp.json", ".vscode/mcp.json", ".gemini/settings.json", ".amazonq/mcp.json"} {
		delete(files, p)
	}
	if got := batch10Sites(scanFiles(t, files), "MCPCFG-007"); got != "" {
		t.Errorf("safe config judged: %q", got)
	}
}
