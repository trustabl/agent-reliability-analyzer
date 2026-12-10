package scanner_test

import (
	"path/filepath"
	"runtime"
	"sort"
	"testing"

	"github.com/trustabl/trustabl/internal/scanner"
)

func precisionFixture(t *testing.T, rel string) string {
	t.Helper()
	_, thisFile, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(thisFile), "..", "..", "testdata", "corpus", rel)
}

// MCP-001 on a Python MCP server reads description=. Of the seven tools only the two with no
// description at all are reported; computed_tool (a variable as description=) is not pinned,
// because whether a written-but-unreadable description counts depends on has_docstring
// honouring the description_computed fact, which the TypeScript discovery change adds.
func TestScan_PyMCPDescriptionFixture(t *testing.T) {
	res, err := scanner.Run(scanner.Config{Target: precisionFixture(t, "py-mcp-description-fixture"), RulesFS: rulesFixture(t)})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	var lines []int
	for _, f := range res.Findings {
		if f.RuleID == "MCP-001" {
			lines = append(lines, f.StartLine)
		}
	}
	sort.Ints(lines)
	// computed_tool is at line 36 of server.py and undescribed_tool at line 41.
	for _, want := range []int{41} {
		found := false
		for _, l := range lines {
			found = found || l == want
		}
		if !found {
			t.Errorf("MCP-001 missing on the undescribed tool (line %d); got lines %v", want, lines)
		}
	}
	for _, l := range lines {
		if l != 36 && l != 41 {
			t.Errorf("MCP-001 fired on line %d, a tool that has a description; got lines %v", l, lines)
		}
	}
	for _, f := range res.Findings {
		if f.RuleID == "MCP-026" {
			t.Errorf("MCP-026 fired at line %d: every description in the fixture is long enough", f.StartLine)
		}
	}
}
