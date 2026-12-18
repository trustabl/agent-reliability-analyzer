package scanner_test

import (
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"

	"github.com/trustabl/trustabl/internal/scanner"
)

// TestScan_OtelInstrumentorFixtures runs the on-disk fixtures in
// testdata/otel-instrumentor through the full scanner and checks the OBS-006..014
// findings of each. It is the end-to-end proof that a user of
// agent-reliability-otel-instrumentation is not told they are unlabelled, while a
// repo the instrumentor does not cover still is.
func TestScan_OtelInstrumentorFixtures(t *testing.T) {
	_, thisFile, _, _ := runtime.Caller(0)
	root := filepath.Join(filepath.Dir(thisFile), "..", "..", "testdata", "otel-instrumentor")
	cases := []struct {
		fixture string
		want    []string
	}{
		// Hand-written labels: the existing behaviour, unchanged.
		{"manual-labels", nil},
		// The instrumentor in OpenAI Agents repos: quiet, whichever way it is declared.
		{"instrumentor-pyproject", nil},
		{"instrumentor-requirements", nil},
		// poetry.lock lists the labels package transitively, which used to give OBS-007.
		{"instrumentor-poetry-lock", nil},
		{"instrumentor-class-alias", nil},
		{"instrumentor-instance-var", nil},
		// Not a framework the instrumentor covers: still reported.
		{"unsupported-langchain", []string{"OBS-006"}},
		{"unsupported-framework-mismatch", []string{"OBS-006"}},
		// run_streamed is not wrapped: installed, but no run is started.
		{"instrumentor-streaming-only", []string{"OBS-007"}},
		// The instrumentor labels tool spans and runs, not reasoning.
		{"instrumentor-reasoning", []string{"OBS-014"}},
		// A tool that runs a shell command: OBS-016 reads the instrumentor's run_id.
		{"instrumentor-consequential-tool", nil},
		{"manual-consequential-tool", nil},
		// Streaming is not wrapped, so no run_id is written: OBS-007 and OBS-016.
		{"instrumentor-streaming-consequential-tool", []string{"OBS-007", "OBS-016"}},
	}
	for _, tc := range cases {
		t.Run(tc.fixture, func(t *testing.T) {
			res, err := scanner.Run(scanner.Config{Target: filepath.Join(root, tc.fixture), RulesFS: rulesFixture(t)})
			if err != nil {
				t.Fatalf("scanner.Run: %v", err)
			}
			var got []string
			for _, f := range res.Findings {
				if n := strings.TrimPrefix(f.RuleID, "OBS-"); n != f.RuleID && (n >= "006" && n <= "014" || n == "016") {
					got = append(got, f.RuleID)
				}
			}
			sort.Strings(got)
			if strings.Join(got, ",") != strings.Join(tc.want, ",") {
				t.Errorf("OBS-006..014 findings: got %v, want %v", got, tc.want)
			}
		})
	}
}

// A lock file that lists the labels package transitively used to be enough for
// OBS-007 on an instrumentor repo. For a repo the instrumentor does not cover
// it still is: the credit is the call, and the call earns nothing there.
func TestScan_OtelInstrumentorUnsupportedFrameworkWithLock(t *testing.T) {
	_, thisFile, _, _ := runtime.Caller(0)
	src := filepath.Join(filepath.Dir(thisFile), "..", "..", "testdata", "otel-instrumentor")
	dir := t.TempDir()
	for _, name := range []string{"app.py", "pyproject.toml"} {
		b, err := os.ReadFile(filepath.Join(src, "unsupported-langchain", name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	lock, err := os.ReadFile(filepath.Join(src, "instrumentor-poetry-lock", "poetry.lock"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "poetry.lock"), lock, 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := scanner.Run(scanner.Config{Target: dir, RulesFS: rulesFixture(t)})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range res.Findings {
		if f.RuleID == "OBS-006" || f.RuleID == "OBS-007" || f.RuleID == "OBS-008" {
			got = append(got, f.RuleID)
		}
	}
	if strings.Join(got, ",") != "OBS-007" {
		t.Errorf("got %v, want [OBS-007]", got)
	}
}
