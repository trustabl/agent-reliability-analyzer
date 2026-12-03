package scanner_test

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/trustabl/trustabl/internal/models"
)

func batch9Files(t *testing.T) map[string]string {
	t.Helper()
	files := map[string]string{}
	root := "../../testdata/corpus/static-batch9-fixture"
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

func batch9Sites(res models.ScanResult, id string) string {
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

// Static batch 9 over the corpus fixture: each rule fires at the unverified download and the three tools that let a parameter pick the call; the checked download, the pipe, the commented and
// echoed copies, the test-path script and tool, the Literal, guarded, table and constant tools add nothing.
func TestScan_StaticBatch9Fixture(t *testing.T) {
	res := scanFiles(t, batch9Files(t))
	want := map[string]string{
		"CSKILL-095": "installer",
		"MCP-224":    "load_plugin,make_frame,run_operation",
	}
	for id, w := range want {
		if got := batch9Sites(res, id); got != w {
			t.Errorf("%s: got %q, want %q", id, got, w)
		}
	}
	for _, f := range res.Findings {
		if f.RuleID == "MCP-224" && f.ToolName == "make_frame" && f.StartLine != 15 {
			t.Errorf("MCP-224 make_frame is placed on line %d, want the getattr call at 15", f.StartLine)
		}
	}
}

// The bundled script and the SKILL.md block each make the skill fire; a script under a test path and the
// checked skill do not.
func TestScan_StaticBatch9SkillSources(t *testing.T) {
	const skillMD = ".claude/skills/installer/SKILL.md"
	const setup = ".claude/skills/installer/scripts/setup.sh"
	cleanBody := "---\nname: installer\ndescription: Install the vendor desktop tool.\n---\n\nRun scripts/setup.sh.\n"
	cases := []struct {
		name string
		set  map[string]string
		drop []string
		want string
	}{
		{"script alone", map[string]string{skillMD: cleanBody}, nil, "installer"},
		{"body alone", nil, []string{setup}, "installer"},
		{"test-path script and checked skill", map[string]string{skillMD: cleanBody}, []string{setup}, ""},
	}
	for _, c := range cases {
		files := map[string]string{}
		for k, v := range batch9Files(t) {
			files[k] = v
		}
		for k, v := range c.set {
			files[k] = v
		}
		for _, d := range c.drop {
			delete(files, d)
		}
		res := scanFiles(t, files)
		if got := batch9Sites(res, "CSKILL-095"); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}
