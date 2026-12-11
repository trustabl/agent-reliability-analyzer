package scanner_test

import (
	"os"
	"path/filepath"
	"testing"
)

func batch13Files(t *testing.T) map[string]string {
	t.Helper()
	files := map[string]string{}
	root := "../../testdata/corpus/static-batch13-fixture"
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

// Static batch 13 over the corpus fixture: AGCFG-027 fires once, on the root settings file. The
// safe/ settings add nothing, and AGCFG-017 stays silent because no entry is a pathless grant.
func TestScan_StaticBatch13Fixture(t *testing.T) {
	res := scanFiles(t, batch13Files(t))
	if got := batch12Sites(res, "AGCFG-027"); got != ".claude/settings.json" {
		t.Errorf("AGCFG-027: got %q", got)
	}
	if got := batch12Sites(res, "AGCFG-017"); got != "" {
		t.Errorf("AGCFG-017: got %q", got)
	}
}
