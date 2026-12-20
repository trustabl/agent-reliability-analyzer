package analysis_test

import (
	"testing"

	"github.com/trustabl/trustabl/internal/analysis"
	"github.com/trustabl/trustabl/internal/models"
)

const smolagentsApp = `from smolagents import CodeAgent, ToolCallingAgent, InferenceClientModel, Tool, tool, WebSearchTool
import smolagents as sa

@tool
def get_time(timezone: str) -> str:
    """Return the local time in a timezone.

    Args:
        timezone: An IANA timezone name.
    """
    return timezone

@sa.tool
def qualified(x: int) -> int:
    """Double a number.

    Args:
        x: The number.
    """
    return x * 2

class PageReader(Tool):
    name = "read_page"
    description = (
        "Fetch a web page "
        "and return its text."
    )
    inputs = {"url": {"type": "string", "description": "The page URL."}}
    output_type = "string"

    def forward(self, url: str) -> str:
        return url

class NoForward(Tool):
    name = "abstract"

class NotATool:
    def forward(self, url):
        return url

model = InferenceClientModel()
agent = CodeAgent(
    tools=[get_time, PageReader(), WebSearchTool()],
    model=model,
    additional_authorized_imports=["requests"],
    name="researcher",
)
helper = ToolCallingAgent(tools=[qualified], model=model)
`

func TestDiscoverSmolagentsTools(t *testing.T) {
	pf := parsePyFile(t, "app.py", smolagentsApp)
	got := map[string]models.ToolDef{}
	for _, td := range analysis.DiscoverSmolagentsTools([]analysis.ParsedFile{pf}) {
		if td.Kind != models.KindSmolagentsTool {
			t.Errorf("%s: kind %q, want %q", td.Name, td.Kind, models.KindSmolagentsTool)
		}
		got[td.Name] = td
	}
	if len(got) != 3 {
		t.Fatalf("got tools %v, want get_time, qualified, read_page", got)
	}
	if td := got["get_time"]; td.Description == "" || !td.HasTypedParams || td.Line != 5 {
		t.Errorf("get_time: %+v", td)
	}
	if _, ok := got["qualified"]; !ok {
		t.Errorf("module-qualified @sa.tool not discovered")
	}
	cls := got["read_page"]
	if cls.VarName != "PageReader" {
		t.Errorf("read_page VarName = %q, want PageReader", cls.VarName)
	}
	if cls.Description != "Fetch a web page and return its text." {
		t.Errorf("read_page Description = %q", cls.Description)
	}
	if len(cls.ParamNames) != 1 || cls.ParamNames[0] != "url" {
		t.Errorf("read_page params = %v, want [url] (self dropped)", cls.ParamNames)
	}
	// The ToolDef points at forward, so the body predicates find it.
	if fn := analysis.FindFunctionNode(cls, pf); fn == nil {
		t.Errorf("FindFunctionNode found no body for the class tool at line %d", cls.Line)
	}
}

// `from smolagents import *` binds `tool`: the bare @tool is a smolagents tool,
// and the generic discovery does not fall back to the Claude Agent SDK for it.
func TestDiscoverSmolagentsTools_StarImport(t *testing.T) {
	src := `from smolagents import *

@tool
def get_time(timezone: str) -> str:
    """Return the local time in a timezone.

    Args:
        timezone: An IANA timezone name.
    """
    return timezone

agent = CodeAgent(tools=[get_time], model=InferenceClientModel())
`
	pf := parsePyFile(t, "app.py", src)
	got := analysis.DiscoverSmolagentsTools([]analysis.ParsedFile{pf})
	if len(got) != 1 || got[0].Name != "get_time" || got[0].Kind != models.KindSmolagentsTool {
		t.Fatalf("got %+v, want get_time as %q", got, models.KindSmolagentsTool)
	}
	if agents := analysis.DiscoverSmolagentsAgents([]analysis.ParsedFile{pf}); len(agents) != 1 {
		t.Errorf("got %d agents, want the star-imported CodeAgent", len(agents))
	}
	for _, td := range analysis.DiscoverToolsFromParsed([]analysis.ParsedFile{pf}) {
		if td.Kind == models.KindClaudeSDKTool {
			t.Errorf("%s: classified as %q after `from smolagents import *`", td.Name, td.Kind)
		}
	}
}

func TestDiscoverSmolagentsTools_Silent(t *testing.T) {
	cases := map[string]string{
		"claude tool bound last": `from smolagents import tool
from claude_agent_sdk import tool

@tool
def real_claude(args):
    return args
`,
		"Tool from another package": `from smolagents import CodeAgent
from mylib import Tool, tool

@tool
def other(x):
    return x

class Mine(Tool):
    def forward(self, x):
        return x
`,
		"star import alongside the Claude SDK": `from smolagents import *
from claude_agent_sdk import tool

@tool
def real_claude(args):
    return args
`,
		"star import rebound by a later from-import": `from smolagents import *
from mylib import tool

@tool
def other(x):
    return x
`,
		"no smolagents import": `from langchain_core.tools import tool

@tool
def lc(x: str) -> str:
    """LangChain tool."""
    return x
`,
	}
	for name, src := range cases {
		t.Run(name, func(t *testing.T) {
			pf := parsePyFile(t, "app.py", src)
			if got := analysis.DiscoverSmolagentsTools([]analysis.ParsedFile{pf}); len(got) != 0 {
				t.Errorf("got %+v, want none", got)
			}
		})
	}
}

func TestDiscoverSmolagentsAgents(t *testing.T) {
	pf := parsePyFile(t, "app.py", smolagentsApp)
	agents := analysis.DiscoverSmolagentsAgents([]analysis.ParsedFile{pf})
	if len(agents) != 2 {
		t.Fatalf("got %d agents, want 2: %+v", len(agents), agents)
	}
	byClass := map[string]models.AgentDef{}
	for _, a := range agents {
		if a.SDK != models.SDKSmolagents {
			t.Errorf("%s: SDK %q, want smolagents", a.Class, a.SDK)
		}
		byClass[a.Class] = a
	}
	code := byClass["CodeAgent"]
	if code.Name != "researcher" || code.VarName != "agent" {
		t.Errorf("CodeAgent: name %q var %q", code.Name, code.VarName)
	}
	if code.Kwargs == nil || code.Kwargs.Children["additional_authorized_imports"] == nil {
		t.Errorf("CodeAgent kwargs not captured: %+v", code.Kwargs)
	}
	if byClass["ToolCallingAgent"].VarName != "helper" {
		t.Errorf("ToolCallingAgent not discovered: %+v", byClass)
	}

	// Edges: @tool by name and a Tool subclass instance resolve; WebSearchTool()
	// is smolagents' own tool, not an OpenAI hosted tool.
	inv := models.RepoInventory{
		Tools:  analysis.DiscoverSmolagentsTools([]analysis.ParsedFile{pf}),
		Agents: agents,
	}
	analysis.ResolveEdges(&inv, []analysis.ParsedFile{pf})
	if len(inv.HostedTools) != 0 {
		t.Errorf("hosted tools %+v, want none", inv.HostedTools)
	}
	for _, a := range inv.Agents {
		if a.Class != "CodeAgent" {
			continue
		}
		resolved := map[string]bool{}
		for _, r := range a.ToolRefs {
			if r.Resolved != nil {
				resolved[r.Resolved.Name] = true
			}
		}
		if !resolved["get_time"] || !resolved["read_page"] || len(a.ToolRefs) != 3 {
			t.Errorf("CodeAgent tool refs %+v, want get_time and read_page resolved and WebSearchTool external", a.ToolRefs)
		}
	}
}

func TestDiscoverSmolagentsAgents_OtherAgentClassesIgnored(t *testing.T) {
	src := `from agents import Agent
from mylib import CodeAgent

a = Agent(name="x")
b = CodeAgent(tools=[])
`
	pf := parsePyFile(t, "app.py", src)
	if got := analysis.DiscoverSmolagentsAgents([]analysis.ParsedFile{pf}); len(got) != 0 {
		t.Errorf("got %+v, want none", got)
	}
}
