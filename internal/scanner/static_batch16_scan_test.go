package scanner_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func batch16Files(t *testing.T) map[string]string {
	t.Helper()
	files := map[string]string{}
	root := "../../testdata/corpus/static-batch16-fixture"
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

var batch16IDs = []string{"AGSRV-007", "AGCFG-032", "MCP-233", "AGCFG-033"}

// Static batch 16 over the corpus fixture. Each rule fires once, at the first offending file; the safe/
// folder adds nothing, and its own lockfile is the one that judges its package.json.
func TestScan_StaticBatch16Fixture(t *testing.T) {
	res := scanFiles(t, batch16Files(t))
	want := map[string]string{
		"AGSRV-007": "package.json",
		"AGCFG-032": "managed-settings.json",
		"MCP-233":   "package.json",
		"AGCFG-033": ".claude/settings.json",
	}
	for id, w := range want {
		if got := strings.Join(findingsFor(res, id), ","); got != w {
			t.Errorf("%s: got %q, want %q", id, got, w)
		}
	}
}

// A repo with only the safe/ shapes yields none of the four rules.
func TestScan_StaticBatch16Safe(t *testing.T) {
	files := map[string]string{}
	for rel, body := range batch16Files(t) {
		if r, ok := strings.CutPrefix(rel, "safe/"); ok {
			files[r] = body
		}
	}
	res := scanFiles(t, files)
	for _, id := range batch16IDs {
		if got := findingsFor(res, id); len(got) != 0 {
			t.Errorf("%s fired on the safe shapes at %v", id, got)
		}
	}
}

// The walk reads devcontainer.json, and a yarn.lock, without letting the rest of .devcontainer/ into the
// other file lists.
func TestScan_StaticBatch16WalkDevcontainerAndYarn(t *testing.T) {
	files := map[string]string{
		"AGENTS.md":                       "x\n",
		".devcontainer/devcontainer.json": `{"postStartCommand": "vite --host"}`,
		"yarn.lock":                       "vite@^5.0.0:\n  version \"5.4.0\"\n",
	}
	res := scanFiles(t, files)
	if got := findingsFor(res, "AGSRV-007"); len(got) != 1 || got[0] != ".devcontainer/devcontainer.json" {
		t.Errorf("devcontainer + yarn.lock: got %v", got)
	}
	// A Dockerfile inside .devcontainer/ stays out of the server script list, as before.
	files = map[string]string{
		"AGENTS.md":                "x\n",
		".devcontainer/Dockerfile": "CMD vite --host\n",
		"yarn.lock":                "vite@^5.0.0:\n  version \"5.4.0\"\n",
	}
	if got := findingsFor(scanFiles(t, files), "AGSRV-007"); len(got) != 0 {
		t.Errorf(".devcontainer/Dockerfile was read: %v", got)
	}
}
