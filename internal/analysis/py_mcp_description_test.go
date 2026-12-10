package analysis_test

import (
	"testing"

	"github.com/trustabl/trustabl/internal/analysis"
	"github.com/trustabl/trustabl/internal/models"
)

// Python MCP registrations: description= is read with the SDK's precedence
// (`description or fn.__doc__`), and an unreadable one is recorded as computed.
func TestPyMCPDescription(t *testing.T) {
	src := `from mcp.server.fastmcp import FastMCP

mcp = FastMCP("svc")
server = mcp
DESC = "from a constant"

@mcp.tool(description="Search files")
def lit(q: str) -> str:
    return q

@mcp.tool(description="Search " "files by " + "name")
def concat(q: str) -> str:
    return q

@mcp.tool(description="Keyword wins")
def both(q: str) -> str:
    """Docstring loses."""
    return q

@mcp.tool(description="")
def empty_desc(q: str) -> str:
    """Docstring is used."""
    return q

@mcp.tool(description=None)
def none_desc(q: str) -> str:
    return q

@mcp.tool(description=DESC)
def by_name(q: str) -> str:
    return q

@mcp.tool(description=f"Search {DESC}")
def fstring(q: str) -> str:
    return q

@mcp.tool(description=build())
def by_call(q: str) -> str:
    return q

@mcp.tool(description=DESC)
def computed_plus_doc(q: str) -> str:
    """Has a docstring too."""
    return q

@server.tool(name="x", description="Via server")
def via_server(q: str) -> str:
    return q

@mcp.register_tool(description="Via register_tool")
def via_register(q: str) -> str:
    return q

@mcp.tool()
def nothing(q: str) -> str:
    return q

@mcp.tool(description=b"bytes")
def bytes_desc(q: str) -> str:
    return q
`
	pf := parsePyFile(t, "srv.py", src)
	byName := map[string]models.ToolDef{}
	for _, td := range analysis.DiscoverToolsFromParsed([]analysis.ParsedFile{pf}) {
		byName[td.Name] = td
	}
	cases := []struct {
		name, desc string
		computed   bool
	}{
		{"lit", "Search files", false},
		{"concat", "Search files by name", false},
		{"both", "Keyword wins", false},
		{"empty_desc", "Docstring is used.", false},
		{"none_desc", "", false},
		{"by_name", "", true},
		{"fstring", "", true},
		{"by_call", "", true},
		{"computed_plus_doc", "Has a docstring too.", true},
		{"via_server", "Via server", false},
		{"via_register", "Via register_tool", false},
		{"nothing", "", false},
		{"bytes_desc", "", true},
	}
	for _, c := range cases {
		td, ok := byName[c.name]
		if !ok {
			t.Errorf("%s: not discovered", c.name)
			continue
		}
		if td.Kind != models.KindMCPTool {
			t.Errorf("%s: kind %q", c.name, td.Kind)
		}
		if td.Description != c.desc {
			t.Errorf("%s: description %q, want %q", c.name, td.Description, c.desc)
		}
		if got := td.Facts["description_computed"] == "true"; got != c.computed {
			t.Errorf("%s: description_computed = %v, want %v", c.name, got, c.computed)
		}
	}
}

// Only MCP registrations read description=: another SDK's decorator keeps its
// own handling.
func TestPyMCPDescription_OtherSDKUntouched(t *testing.T) {
	src := `from claude_agent_sdk import tool

@tool("t", "Claude description", {"x": int})
def t(args):
    return args
`
	pf := parsePyFile(t, "c.py", src)
	for _, td := range analysis.DiscoverToolsFromParsed([]analysis.ParsedFile{pf}) {
		if td.Facts["description_computed"] != "" {
			t.Errorf("%s: unexpected description_computed on a non-MCP tool", td.Name)
		}
	}
}
