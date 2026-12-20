package analysis_test

import (
	"testing"

	"github.com/trustabl/trustabl/internal/analysis"
	"github.com/trustabl/trustabl/internal/models"
)

// A file importing BOTH pydantic_ai and an MCP server SDK must keep @server.tool
// / @mcp.tool routed to MCP — the Pydantic `.tool` suffix routing must not
// swallow the MCP-reserved decorator shapes (which have no other discovery path
// in Python).
func TestKindFromDecorators_PydanticDoesNotStealMCP(t *testing.T) {
	src := `from pydantic_ai import Agent
from mcp.server.fastmcp import FastMCP

server = FastMCP("svc")

@server.tool()
def srv_tool(x: int) -> int:
    return x
`
	pf := parsePyFile(t, "both.py", src)
	tools := analysis.DiscoverToolsFromParsed([]analysis.ParsedFile{pf})
	kind := map[string]models.ToolKind{}
	for _, td := range tools {
		kind[td.Name] = td.Kind
	}
	if kind["srv_tool"] != models.KindMCPTool {
		t.Errorf("srv_tool: got kind %q, want %q (pydantic must not steal @server.tool)", kind["srv_tool"], models.KindMCPTool)
	}
}

// @agent.tool_plain is Pydantic-only (the Claude SDK has @agent.tool but no
// tool_plain), so it must route to Pydantic even when the file also imports the
// Claude SDK — the !claudeImport guard applies only to the colliding `.tool`.
func TestKindFromDecorators_PydanticToolPlainWithClaudeImport(t *testing.T) {
	src := `from pydantic_ai import Agent
from claude_agent_sdk import tool

agent = Agent("openai:gpt-4o")

@agent.tool_plain
def calc(x: int) -> int:
    return x
`
	pf := parsePyFile(t, "tp.py", src)
	tools := analysis.DiscoverToolsFromParsed([]analysis.ParsedFile{pf})
	kind := map[string]models.ToolKind{}
	for _, td := range tools {
		kind[td.Name] = td.Kind
	}
	if kind["calc"] != models.KindPydanticAITool {
		t.Errorf("calc: got kind %q, want %q (tool_plain has no Claude collision)", kind["calc"], models.KindPydanticAITool)
	}
}

// TestKindFromDecorators_PreciseCalleeMatching guards against the substring-scan
// false positives: matching "@tool" as a substring classified unrelated user
// decorators (@tool_registry.register, @toolbar) as Claude-SDK tools, firing
// tool rules on code that is not a tool. Classification now matches the
// decorator's resolved callee path.
func TestKindFromDecorators_PreciseCalleeMatching(t *testing.T) {
	// The bare @tool is Claude because it is imported from the Claude SDK; with
	// no Claude import it would not be discovered (see GenericToolIsNotClaude).
	src := `from agents import function_tool
from claude_agent_sdk import tool

@function_tool
def oai():
    pass

@tool
def claude():
    pass

@server.tool
def mcp_srv():
    pass

@app.register_tool
def mcp_reg():
    pass

@tool_registry.register
def not_a_tool():
    pass

@toolbar
def also_not():
    pass
`
	pf := parsePyFile(t, "main.py", src)
	tools := analysis.DiscoverToolsFromParsed([]analysis.ParsedFile{pf})

	kind := map[string]models.ToolKind{}
	for _, td := range tools {
		kind[td.Name] = td.Kind
	}

	want := map[string]models.ToolKind{
		"oai":     models.KindOpenAITool,
		"claude":  models.KindClaudeSDKTool,
		"mcp_srv": models.KindMCPTool,
		"mcp_reg": models.KindMCPTool,
	}
	for name, wantKind := range want {
		if kind[name] != wantKind {
			t.Errorf("%s: got kind %q, want %q", name, kind[name], wantKind)
		}
	}

	// Unrelated user decorators must not be classified as tools at all — an
	// Unknown kind is skipped in discovery, so these names must be absent.
	for _, name := range []string{"not_a_tool", "also_not"} {
		if k, ok := kind[name]; ok {
			t.Errorf("%s must not be classified as a tool, got kind %q", name, k)
		}
	}
}

// smolagents exports its own `@tool`. A file that imports it (and not the Claude
// SDK) must not have its tools classified as Claude Agent SDK tools: that marked
// smolagents projects as claude_agent_sdk and fired Claude rules on them. Until
// smolagents is modelled, its `@tool` functions are not discovered at all.
func TestKindFromDecorators_SmolagentsToolIsNotClaude(t *testing.T) {
	src := `from smolagents import CodeAgent, HfApiModel, load_tool, tool

@tool
def get_current_time_in_timezone(timezone: str) -> str:
    """Fetch the current local time in a timezone.
    Args:
        timezone: A valid timezone.
    """
    return timezone

agent = CodeAgent(model=HfApiModel(), tools=[get_current_time_in_timezone])
`
	pf := parsePyFile(t, "app.py", src)
	for _, td := range analysis.DiscoverToolsFromParsed([]analysis.ParsedFile{pf}) {
		if td.Kind == models.KindClaudeSDKTool {
			t.Errorf("%s: classified as %q; a smolagents @tool is not a Claude SDK tool", td.Name, td.Kind)
		}
	}

	// The same name imported from the Claude SDK later in the file still wins
	// (last binding), so the guard does not hide real Claude tools.
	src2 := `from smolagents import tool
from claude_agent_sdk import tool

@tool
def real_claude(args):
    return args
`
	pf2 := parsePyFile(t, "both.py", src2)
	kind := map[string]models.ToolKind{}
	for _, td := range analysis.DiscoverToolsFromParsed([]analysis.ParsedFile{pf2}) {
		kind[td.Name] = td.Kind
	}
	if kind["real_claude"] != models.KindClaudeSDKTool {
		t.Errorf("real_claude: got kind %q, want %q", kind["real_claude"], models.KindClaudeSDKTool)
	}
}

// A `tool` decorator is a common name: a project's own agent runtime, or an
// agent library Trustabl does not model, often exports one, and such projects
// usually depend on the plain `anthropic` client too. Neither makes the code a
// Claude Agent SDK tool. A bare `@tool` is Claude only when the file imports
// `claude_agent_sdk` (or its predecessor `claude_code_sdk`) and the decorator
// resolves to that import.
func TestKindFromDecorators_GenericToolIsNotClaude(t *testing.T) {
	notClaude := map[string]string{
		"own framework, anthropic client": `import anthropic
from myframework.core.tool import tool

client = anthropic.Anthropic()

@tool
def read_file(path: str) -> str:
    """Read a file."""
    return open(path).read()
`,
		"relative import": `from .tool import tool

@tool
def read_file(path: str) -> str:
    return open(path).read()
`,
		"locally defined decorator": `import anthropic

def tool(fn):
    return fn

@tool
def read_file(path: str) -> str:
    return open(path).read()
`,
		"own framework shadows the Claude SDK": `from claude_agent_sdk import query
from myframework import tool

@tool
def read_file(path: str) -> str:
    return open(path).read()
`,
		"agent.tool without the Claude SDK": `import anthropic
from myframework import Agent

agent = Agent()

@agent.tool
def read_file(path: str) -> str:
    return open(path).read()
`,
	}
	for name, src := range notClaude {
		t.Run(name, func(t *testing.T) {
			pf := parsePyFile(t, "tools.py", src)
			for _, td := range analysis.DiscoverToolsFromParsed([]analysis.ParsedFile{pf}) {
				if td.Kind == models.KindClaudeSDKTool {
					t.Errorf("%s: classified as %q; the decorator does not come from the Claude SDK", td.Name, td.Kind)
				}
			}
		})
	}

	claude := map[string]string{
		"claude_agent_sdk": `from claude_agent_sdk import tool

@tool("read_file", "Read a file", {"path": str})
async def read_file(args):
    return {"content": []}
`,
		"claude_code_sdk": `from claude_code_sdk import tool

@tool("read_file", "Read a file", {"path": str})
async def read_file(args):
    return {"content": []}
`,
		"aliased import": `from claude_agent_sdk import tool as sdk_tool

@sdk_tool("read_file", "Read a file", {"path": str})
async def read_file(args):
    return {"content": []}
`,
		"star import": `from claude_agent_sdk import *

@tool("read_file", "Read a file", {"path": str})
async def read_file(args):
    return {"content": []}
`,
		"module-qualified": `import claude_agent_sdk

@claude_agent_sdk.tool("read_file", "Read a file", {"path": str})
async def read_file(args):
    return {"content": []}
`,
	}
	for name, src := range claude {
		t.Run(name, func(t *testing.T) {
			pf := parsePyFile(t, "tools.py", src)
			kind := map[string]models.ToolKind{}
			for _, td := range analysis.DiscoverToolsFromParsed([]analysis.ParsedFile{pf}) {
				kind[td.Name] = td.Kind
			}
			if kind["read_file"] != models.KindClaudeSDKTool {
				t.Errorf("read_file: got kind %q, want %q", kind["read_file"], models.KindClaudeSDKTool)
			}
		})
	}
}
