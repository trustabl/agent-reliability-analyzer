package scanner_test

import (
	"os"
	"path/filepath"
	"testing"
)

func httpFormsFiles(t *testing.T) map[string]string {
	t.Helper()
	files := map[string]string{}
	root := "../../testdata/corpus/http-client-forms-fixture"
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

// HTTP client forms in tool handlers: a shared axios.create() instance, a node-fetch import and
// axios.head are now HTTP calls, so the timeout rule fires on all three and the SSRF rule on the two
// that take the URL from the tool input. safe/ holds the same shapes with a timeout, a base URL and a
// fixed endpoint and adds nothing.
func TestScan_HTTPClientFormsFixture(t *testing.T) {
	res := scanFiles(t, httpFormsFiles(t))
	want := map[string]string{
		"MCP-024": "server.ts,server.ts,server.ts",
		"MCP-013": "server.ts,server.ts",
	}
	for id, w := range want {
		if got := batch12Sites(res, id); got != w {
			t.Errorf("%s: got %q want %q", id, got, w)
		}
	}
}
