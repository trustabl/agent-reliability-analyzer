package rules_test

import (
	"context"
	"testing"

	"github.com/trustabl/trustabl/internal/analysis"
	"github.com/trustabl/trustabl/internal/analysis/astutil"
	"github.com/trustabl/trustabl/internal/models"
	"github.com/trustabl/trustabl/internal/rules"
)

// parsePy parses a Python snippet and returns ParsedFile + ToolDef for the
// first function_definition found. kind is the ToolKind to assign.
func parsePy(t *testing.T, src string, kind models.ToolKind) (models.ToolDef, analysis.ParsedFile) {
	t.Helper()
	b := []byte(src)
	tree, err := astutil.Parse(b)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	pf := analysis.ParsedFile{RelPath: "test.py", Source: b, Tree: tree}
	fns := astutil.FindAll(tree.RootNode(), "function_definition", "decorated_definition")
	if len(fns) == 0 {
		t.Fatal("no function found")
	}
	fn := astutil.FunctionDef(fns[0])
	if fn == nil {
		fn = fns[0]
	}
	name := astutil.FunctionName(fn, b)
	doc := astutil.FunctionDocstring(fn, b)
	params := astutil.FunctionParams(fn, b)
	filtered := params[:0]
	for _, p := range params {
		if p != "self" && p != "cls" {
			filtered = append(filtered, p)
		}
	}
	tool := models.ToolDef{
		Name:     name,
		Kind:     kind,
		Language: models.LanguagePython,
		Location: models.Location{
			FilePath: pf.RelPath,
			Line:     astutil.NodeLine(fn),
			EndLine:  astutil.NodeEndLine(fn),
		},
		Description:    doc,
		HasTypedParams: astutil.FunctionHasTypedParams(fn, b),
		ParamNames:     filtered,
		Facts:          map[string]string{},
	}
	// Run the taint pass the scanner runs, so tool_source_reaches_sink cases see flows.
	ts := []models.ToolDef{tool}
	analysis.AttachTaintFlows(ts, []analysis.ParsedFile{pf})
	return ts[0], pf
}

// parseTSTool parses a TypeScript snippet and runs the TS tool discovery
// matching `kind`, returning the first discovered tool plus its ParsedFile.
// Mirrors parsePy for the TS body/fact predicates and the TS rule harness.
func parseTSTool(t *testing.T, src string, kind models.ToolKind) (models.ToolDef, analysis.ParsedFile) {
	t.Helper()
	tree, err := astutil.NewTSParser().ParseCtx(context.Background(), nil, []byte(src))
	if err != nil {
		t.Fatalf("parse TS: %v", err)
	}
	pf := analysis.ParsedFile{RelPath: "src/a.ts", Tree: tree, Source: []byte(src)}
	var tools []models.ToolDef
	switch kind {
	case models.KindClaudeSDKTool:
		tools = analysis.DiscoverTSTools([]analysis.ParsedFile{pf}, func(string) {})
	case models.KindOpenAITool:
		tools = analysis.DiscoverTSOpenAITools([]analysis.ParsedFile{pf}, func(string) {})
	case models.KindADKFunctionTool:
		tools = analysis.DiscoverTSADKTools([]analysis.ParsedFile{pf}, func(string) {})
	case models.KindMCPTool:
		tools = analysis.DiscoverTSMCPProper([]analysis.ParsedFile{pf}, func(string) {})
	case models.KindLangChainTool:
		tools = analysis.DiscoverTSLangChainTools([]analysis.ParsedFile{pf}, func(string) {})
	case models.KindVercelAITool:
		tools = analysis.DiscoverTSVercelTools([]analysis.ParsedFile{pf}, func(string) {})
	default:
		t.Fatalf("parseTSTool: unsupported kind %q", kind)
	}
	if len(tools) == 0 {
		t.Fatal("parseTSTool: no tool discovered (check the import gate in the snippet)")
	}
	analysis.AttachTaintFlows(tools, []analysis.ParsedFile{pf})
	return tools[0], pf
}

// parseGoTool parses a Go snippet and returns the first discovered Go MCP tool,
// mirroring parseTSTool for the language:go rule cases.
func parseGoTool(t *testing.T, src string, kind models.ToolKind) (models.ToolDef, analysis.ParsedFile) {
	t.Helper()
	tree, err := astutil.NewGoParser().ParseCtx(context.Background(), nil, []byte(src))
	if err != nil {
		t.Fatalf("parse Go: %v", err)
	}
	pf := analysis.ParsedFile{RelPath: "main.go", Tree: tree, Source: []byte(src)}
	var tools []models.ToolDef
	switch kind {
	case models.KindMCPTool:
		tools = analysis.DiscoverGoMCPTools([]analysis.ParsedFile{pf}, func(string) {})
	default:
		t.Fatalf("parseGoTool: unsupported kind %q", kind)
	}
	if len(tools) == 0 {
		t.Fatal("parseGoTool: no tool discovered (check the import gate in the snippet)")
	}
	return tools[0], pf
}

// parseCSharpTool parses a C# snippet and returns the first discovered C# MCP
// tool, mirroring parseGoTool for the language:csharp rule cases.
func parseCSharpTool(t *testing.T, src string, kind models.ToolKind) (models.ToolDef, analysis.ParsedFile) {
	t.Helper()
	tree, err := astutil.NewCSharpParser().ParseCtx(context.Background(), nil, []byte(src))
	if err != nil {
		t.Fatalf("parse C#: %v", err)
	}
	pf := analysis.ParsedFile{RelPath: "Tools.cs", Tree: tree, Source: []byte(src)}
	var tools []models.ToolDef
	switch kind {
	case models.KindMCPTool:
		tools = analysis.DiscoverCSharpMCPTools([]analysis.ParsedFile{pf}, func(string) {})
	default:
		t.Fatalf("parseCSharpTool: unsupported kind %q", kind)
	}
	if len(tools) == 0 {
		t.Fatal("parseCSharpTool: no tool discovered (check the using gate in the snippet)")
	}
	return tools[0], pf
}

// parsePHPTool parses a PHP snippet and returns the first discovered PHP MCP
// tool, mirroring parseCSharpTool for the language:php rule cases.
func parsePHPTool(t *testing.T, src string, kind models.ToolKind) (models.ToolDef, analysis.ParsedFile) {
	t.Helper()
	tree, err := astutil.NewPHPParser().ParseCtx(context.Background(), nil, []byte(src))
	if err != nil {
		t.Fatalf("parse PHP: %v", err)
	}
	pf := analysis.ParsedFile{RelPath: "Tools.php", Tree: tree, Source: []byte(src)}
	var tools []models.ToolDef
	switch kind {
	case models.KindMCPTool:
		tools = analysis.DiscoverPHPMCPTools([]analysis.ParsedFile{pf}, func(string) {})
	default:
		t.Fatalf("parsePHPTool: unsupported kind %q", kind)
	}
	if len(tools) == 0 {
		t.Fatal("parsePHPTool: no tool discovered (check the use gate in the snippet)")
	}
	return tools[0], pf
}

func parseRustTool(t *testing.T, src string, kind models.ToolKind) (models.ToolDef, analysis.ParsedFile) {
	t.Helper()
	tree, err := astutil.NewRustParser().ParseCtx(context.Background(), nil, []byte(src))
	if err != nil {
		t.Fatalf("parse Rust: %v", err)
	}
	pf := analysis.ParsedFile{RelPath: "tools.rs", Tree: tree, Source: []byte(src)}
	var tools []models.ToolDef
	switch kind {
	case models.KindMCPTool:
		tools = analysis.DiscoverRustMCPTools([]analysis.ParsedFile{pf}, func(string) {})
	default:
		t.Fatalf("parseRustTool: unsupported kind %q", kind)
	}
	if len(tools) == 0 {
		t.Fatal("parseRustTool: no tool discovered (check the use rmcp gate in the snippet)")
	}
	return tools[0], pf
}

// parseTSAgentInline parses a TS snippet and returns the first discovered
// Claude agent. For use in package-level agent-rule case tables (no *testing.T
// available), so it panics rather than failing a test.
func parseTSAgentInline(src string) models.AgentDef {
	tree, err := astutil.NewTSParser().ParseCtx(context.Background(), nil, []byte(src))
	if err != nil {
		panic("parseTSAgentInline parse: " + err.Error())
	}
	pf := analysis.ParsedFile{RelPath: "src/a.ts", Tree: tree, Source: []byte(src)}
	agents := analysis.DiscoverTSAgents([]analysis.ParsedFile{pf}, func(string) {})
	if len(agents) == 0 {
		panic("parseTSAgentInline: no agent discovered")
	}
	return agents[0]
}

// parseTSOpenAIAgentInline parses a TS snippet and returns the first discovered
// OpenAI Agents SDK agent. HostedToolRefs are pre-resolved during discovery, so
// no ResolveEdges pass is needed for hosted-tool-class rules. Panics (no
// *testing.T available in package-level case tables).
func parseTSOpenAIAgentInline(src string) models.AgentDef {
	tree, err := astutil.NewTSParser().ParseCtx(context.Background(), nil, []byte(src))
	if err != nil {
		panic("parseTSOpenAIAgentInline parse: " + err.Error())
	}
	pf := analysis.ParsedFile{RelPath: "src/a.ts", Tree: tree, Source: []byte(src)}
	agents := analysis.DiscoverTSOpenAIAgents([]analysis.ParsedFile{pf}, func(string) {})
	if len(agents) == 0 {
		panic("parseTSOpenAIAgentInline: no agent discovered")
	}
	return agents[0]
}

// parseTSOpenAIAgentInlineResolved parses a TS snippet, discovers its OpenAI
// Agents SDK agent(s), and runs analysis.ResolveEdges over them before
// returning the first agent. Unlike parseTSOpenAIAgentInline, this
// materializes HostedToolRef.Resolved from HostedToolRef.Pending — required
// for predicates like agent_hosted_tool_kwarg_present, which read
// ref.Resolved.Kwargs and silently never match against an unresolved ref.
// Panics (no *testing.T available in package-level case tables).
func parseTSOpenAIAgentInlineResolved(src string) models.AgentDef {
	tree, err := astutil.NewTSParser().ParseCtx(context.Background(), nil, []byte(src))
	if err != nil {
		panic("parseTSOpenAIAgentInlineResolved parse: " + err.Error())
	}
	pf := analysis.ParsedFile{RelPath: "src/a.ts", Tree: tree, Source: []byte(src)}
	inv := models.RepoInventory{Agents: analysis.DiscoverTSOpenAIAgents([]analysis.ParsedFile{pf}, func(string) {})}
	if len(inv.Agents) == 0 {
		panic("parseTSOpenAIAgentInlineResolved: no agent discovered")
	}
	analysis.ResolveEdges(&inv, []analysis.ParsedFile{pf})
	return inv.Agents[0]
}

// parseTSOpenAIMCPAgentInlineResolved parses a TS snippet, discovers its
// OpenAI Agents SDK MCP servers (const x = new MCPServerStdio({...})) AND
// agent(s), then runs analysis.ResolveEdges — required for predicates like
// agent_mcp_server_kwarg_missing, which read MCPServerRef.Resolved.Kwargs and
// silently never match an unresolved ref. Unlike
// parseTSOpenAIAgentInlineResolved, this also seeds inv.MCPServers via
// DiscoverTSOpenAIMCPServers, mirroring the scanner's own discovery order
// (scanner.go: MCP servers discovered before ResolveEdges runs) — ResolveEdges
// itself only resolves mcpServers: [x] refs against defs already in
// inv.MCPServers, it does not discover them. Panics (no *testing.T available
// in package-level case tables).
func parseTSOpenAIMCPAgentInlineResolved(src string) models.AgentDef {
	tree, err := astutil.NewTSParser().ParseCtx(context.Background(), nil, []byte(src))
	if err != nil {
		panic("parseTSOpenAIMCPAgentInlineResolved parse: " + err.Error())
	}
	pf := analysis.ParsedFile{RelPath: "src/a.ts", Tree: tree, Source: []byte(src)}
	inv := models.RepoInventory{
		MCPServers: analysis.DiscoverTSOpenAIMCPServers([]analysis.ParsedFile{pf}, func(string) {}),
		Agents:     analysis.DiscoverTSOpenAIAgents([]analysis.ParsedFile{pf}, func(string) {}),
	}
	if len(inv.Agents) == 0 {
		panic("parseTSOpenAIMCPAgentInlineResolved: no agent discovered")
	}
	analysis.ResolveEdges(&inv, []analysis.ParsedFile{pf})
	return inv.Agents[0]
}

// parseTSADKAgentInline parses a TS snippet and returns the first discovered
// Google ADK agent. Panics (no *testing.T available in package-level case
// tables).
func parseTSADKAgentInline(src string) models.AgentDef {
	tree, err := astutil.NewTSParser().ParseCtx(context.Background(), nil, []byte(src))
	if err != nil {
		panic("parseTSADKAgentInline parse: " + err.Error())
	}
	pf := analysis.ParsedFile{RelPath: "src/a.ts", Tree: tree, Source: []byte(src)}
	agents := analysis.DiscoverTSADKAgents([]analysis.ParsedFile{pf}, func(string) {})
	if len(agents) == 0 {
		panic("parseTSADKAgentInline: no agent discovered")
	}
	return agents[0]
}

// parseTSVercelAgentInline parses a TS snippet and returns the first discovered
// Vercel AI SDK agent. HostedToolRefs carry their canonical Class at discovery
// (agent_uses_hosted_tool_class matches on Class, not Resolved), so no
// ResolveEdges pass is needed for the hosted-tool-class rules. Panics (no
// *testing.T available in package-level case tables).
func parseTSVercelAgentInline(src string) models.AgentDef {
	tree, err := astutil.NewTSParser().ParseCtx(context.Background(), nil, []byte(src))
	if err != nil {
		panic("parseTSVercelAgentInline parse: " + err.Error())
	}
	pf := analysis.ParsedFile{RelPath: "src/a.ts", Tree: tree, Source: []byte(src)}
	agents := analysis.DiscoverTSVercelAgents([]analysis.ParsedFile{pf}, func(string) {})
	if len(agents) == 0 {
		panic("parseTSVercelAgentInline: no agent discovered")
	}
	return agents[0]
}

func TestParseTSTool_Smoke(t *testing.T) {
	src := `
import { tool } from "@anthropic-ai/claude-agent-sdk";
import { z } from "zod";
export const t = tool("fetcher", "fetches", { url: z.string() }, async ({ url }) => {
  const r = await fetch(url);
  return { content: [] };
});
`
	tool, pf := parseTSTool(t, src, models.KindClaudeSDKTool)
	if tool.Language != models.LanguageTypeScript {
		t.Errorf("Language = %q, want typescript", tool.Language)
	}
	if tool.EndLine < tool.Line {
		t.Errorf("EndLine %d < Line %d (span needed by has_body_text fallback)", tool.EndLine, tool.Line)
	}
	if pf.Tree == nil {
		t.Error("nil tree")
	}
}

// ─── has_docstring ────────────────────────────────────────────────────────────

func TestPred_HasDocstring_True(t *testing.T) {
	tool, _ := parsePy(t, `
def foo(x: str) -> dict:
    """Does stuff."""
    return {}
`, models.KindClaudeSDKTool)
	if !rules.PredHasDocstring(tool) {
		t.Error("expected HasDocstring true")
	}
}

func TestPred_HasDocstring_False(t *testing.T) {
	tool, _ := parsePy(t, `
def foo(x: str) -> dict:
    return {}
`, models.KindClaudeSDKTool)
	if rules.PredHasDocstring(tool) {
		t.Error("expected HasDocstring false")
	}
}

// ─── has_params ───────────────────────────────────────────────────────────────

func TestPred_HasParams_True(t *testing.T) {
	tool, _ := parsePy(t, `
def foo(x: str) -> dict:
    return {}
`, models.KindClaudeSDKTool)
	if !rules.PredHasParams(tool) {
		t.Error("expected HasParams true")
	}
}

func TestPred_HasParams_False(t *testing.T) {
	tool, _ := parsePy(t, `
def foo() -> dict:
    return {}
`, models.KindClaudeSDKTool)
	if rules.PredHasParams(tool) {
		t.Error("expected HasParams false")
	}
}

// ─── has_typed_params ─────────────────────────────────────────────────────────

func TestPred_HasTypedParams_True(t *testing.T) {
	tool, _ := parsePy(t, `
def foo(x: str) -> dict:
    return {}
`, models.KindClaudeSDKTool)
	if !rules.PredHasTypedParams(tool) {
		t.Error("expected HasTypedParams true")
	}
}

func TestPred_HasTypedParams_False(t *testing.T) {
	tool, _ := parsePy(t, `
def foo(x, y):
    return {}
`, models.KindClaudeSDKTool)
	if rules.PredHasTypedParams(tool) {
		t.Error("expected HasTypedParams false")
	}
}

// ─── has_raise ────────────────────────────────────────────────────────────────

func TestPred_HasRaise_True(t *testing.T) {
	tool, pf := parsePy(t, `
def foo(x: str) -> dict:
    """Foo."""
    if not x:
        raise ValueError("empty")
    return {}
`, models.KindClaudeSDKTool)
	if !rules.PredHasRaise(tool, pf) {
		t.Error("expected HasRaise true")
	}
}

func TestPred_HasRaise_False(t *testing.T) {
	tool, pf := parsePy(t, `
def foo(x: str) -> dict:
    """Foo."""
    return {}
`, models.KindClaudeSDKTool)
	if rules.PredHasRaise(tool, pf) {
		t.Error("expected HasRaise false")
	}
}

// ─── has_try_except ───────────────────────────────────────────────────────────

func TestPred_HasTryExcept_True(t *testing.T) {
	tool, pf := parsePy(t, `
def foo(x: str) -> dict:
    """Foo."""
    try:
        return {"x": x}
    except Exception as e:
        return {"error": str(e)}
`, models.KindClaudeSDKTool)
	if !rules.PredHasTryExcept(tool, pf) {
		t.Error("expected HasTryExcept true")
	}
}

func TestPred_HasTryExcept_False(t *testing.T) {
	tool, pf := parsePy(t, `
def foo(x: str) -> dict:
    """Foo."""
    return {}
`, models.KindClaudeSDKTool)
	if rules.PredHasTryExcept(tool, pf) {
		t.Error("expected HasTryExcept false")
	}
}

// ─── has_raise / has_try_except on TypeScript ─────────────────────────────────

// tsErrorContractCases covers one snippet per TS discovery path. All six share
// tsHandlerFacts, so a regression in the fact walk would surface here rather
// than in whichever pack happened to ship the first TS error-contract rule.
var tsErrorContractCases = []struct {
	name     string
	kind     models.ToolKind
	throwing string
	caught   string
}{
	{
		name: "claude_sdk",
		kind: models.KindClaudeSDKTool,
		throwing: `
import { tool } from "@anthropic-ai/claude-agent-sdk";
import { z } from "zod";
export const t = tool("f", "f", { id: z.string() }, async ({ id }) => {
  if (!id) throw new Error("id required");
  return { content: [] };
});
`,
		caught: `
import { tool } from "@anthropic-ai/claude-agent-sdk";
import { z } from "zod";
export const t = tool("f", "f", { id: z.string() }, async ({ id }) => {
  try {
    return { content: [{ type: "text", text: id }] };
  } catch (e) {
    return { content: [{ type: "text", text: "error" }] };
  }
});
`,
	},
	{
		name: "langchain",
		kind: models.KindLangChainTool,
		throwing: `
import { tool } from "@langchain/core/tools";
import { z } from "zod";
export const t = tool(async (i) => {
  if (!i.id) throw new Error("id required");
  return i.id;
}, { name: "lookup", description: "Look up.", schema: z.object({ id: z.string() }) });
`,
		caught: `
import { tool } from "@langchain/core/tools";
import { z } from "zod";
export const t = tool(async (i) => {
  try {
    return i.id;
  } catch (e) {
    return JSON.stringify({ error: "failed", retryable: false });
  }
}, { name: "lookup", description: "Look up.", schema: z.object({ id: z.string() }) });
`,
	},
	{
		name: "vercel_ai",
		kind: models.KindVercelAITool,
		throwing: `
import { tool } from "ai";
import { z } from "zod";
export const t = tool({ description: "look up", inputSchema: z.object({ id: z.string() }), execute: async ({ id }) => {
  if (!id) throw new Error("id required");
  return id;
} });
`,
		caught: `
import { tool } from "ai";
import { z } from "zod";
export const t = tool({ description: "look up", inputSchema: z.object({ id: z.string() }), execute: async ({ id }) => {
  try {
    return id;
  } catch (e) {
    return { error: "failed" };
  }
} });
`,
	},
	{
		name: "openai_agents",
		kind: models.KindOpenAITool,
		throwing: `
import { tool } from "@openai/agents";
export const t = tool({ name: "f", description: "f", parameters: {}, execute: async () => {
  throw new Error("boom");
} });
`,
		caught: `
import { tool } from "@openai/agents";
export const t = tool({ name: "f", description: "f", parameters: {}, execute: async () => {
  try {
    return "ok";
  } catch (e) {
    return "error";
  }
} });
`,
	},
	{
		name: "mcp",
		kind: models.KindMCPTool,
		throwing: `
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
const server = new McpServer({ name: "s", version: "1.0.0" });
server.registerTool("search", { description: "Search the docs", inputSchema: { q: z.string() } }, async ({ q }) => {
  if (!q) throw new Error("q required");
  return { content: [] };
});
`,
		caught: `
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
const server = new McpServer({ name: "s", version: "1.0.0" });
server.registerTool("search", { description: "Search the docs", inputSchema: { q: z.string() } }, async ({ q }) => {
  try {
    return { content: [] };
  } catch (e) {
    return { content: [{ type: "text", text: "error" }], isError: true };
  }
});
`,
	},
}

// Before PredHasRaise branched on language it returned false for every TS tool
// — the Python path matches the "raise_statement" node type, which the TS
// grammar does not have. A TS error-contract rule would have loaded, validated
// and never fired, which reads as coverage rather than as a gap.
func TestPred_HasRaise_TypeScript_Throw(t *testing.T) {
	for _, tc := range tsErrorContractCases {
		t.Run(tc.name, func(t *testing.T) {
			tool, pf := parseTSTool(t, tc.throwing, tc.kind)
			if !rules.PredHasRaise(tool, pf) {
				t.Errorf("expected HasRaise true for a TS throw (facts=%v)", tool.Facts)
			}
			if rules.PredHasTryExcept(tool, pf) {
				t.Errorf("expected HasTryExcept false with no try/catch (facts=%v)", tool.Facts)
			}
		})
	}
}

func TestPred_HasTryExcept_TypeScript_Caught(t *testing.T) {
	for _, tc := range tsErrorContractCases {
		t.Run(tc.name, func(t *testing.T) {
			tool, pf := parseTSTool(t, tc.caught, tc.kind)
			if !rules.PredHasTryExcept(tool, pf) {
				t.Errorf("expected HasTryExcept true for a TS try/catch (facts=%v)", tool.Facts)
			}
			if rules.PredHasRaise(tool, pf) {
				t.Errorf("expected HasRaise false with no throw (facts=%v)", tool.Facts)
			}
		})
	}
}

// A re-throw from inside a catch satisfies both predicates, so the shipped
// `has_raise AND NOT has_try_except` shape stays silent — the same outcome the
// Python path gives for a `raise` inside an `except`.
func TestPred_TypeScript_ThrowInsideCatch_SatisfiesBoth(t *testing.T) {
	tool, pf := parseTSTool(t, `
import { tool } from "@anthropic-ai/claude-agent-sdk";
import { z } from "zod";
export const t = tool("f", "f", { id: z.string() }, async ({ id }) => {
  try {
    return { content: [] };
  } catch (e) {
    throw new Error("wrapped: " + e);
  }
});
`, models.KindClaudeSDKTool)
	if !rules.PredHasRaise(tool, pf) {
		t.Errorf("expected HasRaise true for the re-throw (facts=%v)", tool.Facts)
	}
	if !rules.PredHasTryExcept(tool, pf) {
		t.Errorf("expected HasTryExcept true for the enclosing try (facts=%v)", tool.Facts)
	}
}

// ─── name_in ──────────────────────────────────────────────────────────────────

func TestPred_NameIn_Hit(t *testing.T) {
	tool := models.ToolDef{Name: "process"}
	if !rules.PredNameIn([]string{"process", "handle"}, tool) {
		t.Error("expected NameIn hit")
	}
}

func TestPred_NameIn_Miss(t *testing.T) {
	tool := models.ToolDef{Name: "summarize_invoice"}
	if rules.PredNameIn([]string{"process", "handle"}, tool) {
		t.Error("expected NameIn miss")
	}
}

// ─── name_has_prefix ──────────────────────────────────────────────────────────

func TestPred_NameHasPrefix_Hit(t *testing.T) {
	tool := models.ToolDef{Name: "create_order"}
	if !rules.PredNameHasPrefix([]string{"create_", "send_"}, tool) {
		t.Error("expected NameHasPrefix hit")
	}
}

func TestPred_NameHasPrefix_Miss(t *testing.T) {
	tool := models.ToolDef{Name: "get_order"}
	if rules.PredNameHasPrefix([]string{"create_", "send_"}, tool) {
		t.Error("expected NameHasPrefix miss")
	}
}

func TestPred_NameHasPrefix_FallsBackToVarName(t *testing.T) {
	// Vercel AI tools leave Name empty; the binding identifier is VarName.
	tool := models.ToolDef{VarName: "createCharge"}
	if !rules.PredNameHasPrefix([]string{"create", "send"}, tool) {
		t.Error("expected NameHasPrefix hit via VarName when Name is empty")
	}
	tool.Name = "get_order"
	tool.VarName = "createCharge"
	if rules.PredNameHasPrefix([]string{"create", "send"}, tool) {
		t.Error("Name must win over VarName when both are set")
	}
}

// ─── param_name_matches ───────────────────────────────────────────────────────

func TestPred_ParamNameMatches_ExactHit(t *testing.T) {
	tool := models.ToolDef{ParamNames: []string{"path"}}
	expr := rules.ParamNameMatchExpr{Exact: []string{"path", "file"}}
	if !rules.PredParamNameMatches(expr, tool) {
		t.Error("expected ParamNameMatches hit on exact 'path'")
	}
}

func TestPred_ParamNameMatches_SuffixHit(t *testing.T) {
	tool := models.ToolDef{ParamNames: []string{"output_path"}}
	expr := rules.ParamNameMatchExpr{Suffixes: []string{"_path", "_file"}}
	if !rules.PredParamNameMatches(expr, tool) {
		t.Error("expected ParamNameMatches hit on suffix '_path'")
	}
}

func TestPred_ParamNameMatches_Miss_SubstringOnly(t *testing.T) {
	// "editor_id" contains "dir" but should NOT match suffix "_dir"
	tool := models.ToolDef{ParamNames: []string{"editor_id"}}
	expr := rules.ParamNameMatchExpr{Suffixes: []string{"_dir"}}
	if rules.PredParamNameMatches(expr, tool) {
		t.Error("expected ParamNameMatches miss for 'editor_id' vs '_dir' suffix")
	}
}

// ─── has_body_text ────────────────────────────────────────────────────────────

func TestPred_HasBodyText_Hit(t *testing.T) {
	tool, pf := parsePy(t, `
def foo(p: str) -> str:
    """Foo."""
    return Path(p).resolve()
`, models.KindClaudeSDKTool)
	if !rules.PredHasBodyText([]string{".resolve(", "realpath("}, tool, pf) {
		t.Error("expected HasBodyText hit")
	}
}

func TestPred_HasBodyText_Miss(t *testing.T) {
	tool, pf := parsePy(t, `
def foo(p: str) -> str:
    """Foo."""
    return open(p).read()
`, models.KindClaudeSDKTool)
	if rules.PredHasBodyText([]string{".resolve(", "realpath("}, tool, pf) {
		t.Error("expected HasBodyText miss")
	}
}

func TestPred_HasBodyText_TSFallback_Hit(t *testing.T) {
	src := `
import { tool } from "@anthropic-ai/claude-agent-sdk";
import { z } from "zod";
export const t = tool("runner", "runs", { cmd: z.string() }, async ({ cmd }) => {
  const { execSync } = require("child_process");
  execSync(cmd);
  return { content: [] };
});
`
	tool, pf := parseTSTool(t, src, models.KindClaudeSDKTool)
	if !rules.PredHasBodyText([]string{"execSync"}, tool, pf) {
		t.Error("expected has_body_text to hit execSync in TS tool span")
	}
}

func TestPred_HasBodyText_TSFallback_Miss(t *testing.T) {
	src := `
import { tool } from "@anthropic-ai/claude-agent-sdk";
import { z } from "zod";
export const t = tool("greet", "greets", { name: z.string() }, async ({ name }) => {
  return { content: [{ type: "text", text: "hi " + name }] };
});
`
	tool, pf := parseTSTool(t, src, models.KindClaudeSDKTool)
	if rules.PredHasBodyText([]string{"execSync"}, tool, pf) {
		t.Error("expected has_body_text miss on a tool with no execSync")
	}
}

// ─── has_shell_call ───────────────────────────────────────────────────────────

func TestPred_HasShellCall_True(t *testing.T) {
	tool, pf := parsePy(t, `
import subprocess
def run(cmd: str) -> str:
    """Run."""
    subprocess.run([cmd])
    return "done"
`, models.KindShellInvocation)
	if !rules.PredHasShellCall(tool, pf) {
		t.Error("expected HasShellCall true")
	}
}

func TestPred_HasShellCall_OsSpawn(t *testing.T) {
	// os.spawn* spawns a process just like subprocess/os.system; the predicate
	// must catch the whole os.spawn family, not only system/popen.
	tool, pf := parsePy(t, `
import os
def run(cmd: str) -> str:
    """Run."""
    os.spawnl(os.P_WAIT, "/bin/ls", "ls")
    return "done"
`, models.KindShellInvocation)
	if !rules.PredHasShellCall(tool, pf) {
		t.Error("expected HasShellCall true for os.spawnl")
	}
}

func TestPred_HasCodeExecCall_True(t *testing.T) {
	for _, src := range []string{
		"\ndef t(x: str):\n    \"\"\"d.\"\"\"\n    return eval(x)\n",
		"\ndef t(x: str):\n    \"\"\"d.\"\"\"\n    exec(x)\n",
		"\ndef t(x: str):\n    \"\"\"d.\"\"\"\n    return compile(x, \"<s>\", \"exec\")\n",
	} {
		tool, pf := parsePy(t, src, models.KindOpenAITool)
		if !rules.PredHasCodeExecCall(tool, pf) {
			t.Errorf("expected HasCodeExecCall true for: %q", src)
		}
	}
}

func TestPred_HasCodeExecCall_ReCompileIsSafe(t *testing.T) {
	// re.compile is a safe stdlib call. The structured predicate matches the
	// bare builtin `compile`, not the `re.compile` attribute call — this is the
	// false positive that substring matching on "compile(" cannot avoid.
	tool, pf := parsePy(t, `
import re
def t(pattern: str):
    """d."""
    return re.compile(pattern)
`, models.KindOpenAITool)
	if rules.PredHasCodeExecCall(tool, pf) {
		t.Error("expected HasCodeExecCall false for re.compile")
	}
}

func TestPred_HasCodeExecCall_None(t *testing.T) {
	tool, pf := parsePy(t, `
def t(x: str) -> str:
    """d."""
    return x.upper()
`, models.KindOpenAITool)
	if rules.PredHasCodeExecCall(tool, pf) {
		t.Error("expected HasCodeExecCall false")
	}
}

func TestEvaluateTool_DispatchesHasCodeExecCall(t *testing.T) {
	// Guards that EvaluateTool actually wires the predicate — a field present in
	// the scope maps but not dispatched would be a silent no-op.
	tool, pf := parsePy(t, `
def t(x: str):
    """d."""
    return eval(x)
`, models.KindOpenAITool)
	tru := true
	expr := rules.MatchExpr{HasCodeExecCall: &tru}
	if !expr.EvaluateTool(tool, pf) {
		t.Error("EvaluateTool should dispatch has_code_exec_call and match eval()")
	}
}

func TestPred_HasPrintCall_True(t *testing.T) {
	tool, pf := parsePy(t, `
def t(x: str):
    """d."""
    print("debug", x)
    return x
`, models.KindOpenAITool)
	if !rules.PredHasPrintCall(tool, pf) {
		t.Error("expected HasPrintCall true for print()")
	}
}

func TestPred_HasPrintCall_PprintIsSafe(t *testing.T) {
	// pprint() contains the substring "print(" but is a distinct callee. The
	// structured predicate matches the bare `print` builtin, not any callee
	// whose text happens to contain "print(" — the false positive that
	// substring matching cannot avoid.
	tool, pf := parsePy(t, `
from pprint import pprint
def t(x: dict):
    """d."""
    pprint(x)
    return x
`, models.KindOpenAITool)
	if rules.PredHasPrintCall(tool, pf) {
		t.Error("expected HasPrintCall false for pprint()")
	}
}

func TestPred_HasPrintCall_None(t *testing.T) {
	tool, pf := parsePy(t, `
def t(x: str) -> str:
    """d."""
    return x.upper()
`, models.KindOpenAITool)
	if rules.PredHasPrintCall(tool, pf) {
		t.Error("expected HasPrintCall false")
	}
}

func TestPred_HasShellCall_False(t *testing.T) {
	tool, pf := parsePy(t, `
def foo(x: str) -> str:
    """Foo."""
    return x
`, models.KindClaudeSDKTool)
	if rules.PredHasShellCall(tool, pf) {
		t.Error("expected HasShellCall false")
	}
}

// ─── has_write_call ───────────────────────────────────────────────────────────

func TestPred_HasWriteCall_True(t *testing.T) {
	tool, pf := parsePy(t, `
def write(name: str) -> str:
    """Write."""
    with open(f"/tmp/{name}", "w") as f:
        f.write("data")
    return "ok"
`, models.KindShellInvocation)
	if !rules.PredHasWriteCall(tool, pf) {
		t.Error("expected HasWriteCall true")
	}
}

func TestPred_HasWriteCall_False(t *testing.T) {
	tool, pf := parsePy(t, `
def read(name: str) -> str:
    """Read."""
    with open(f"/tmp/{name}", "r") as f:
        return f.read()
`, models.KindShellInvocation)
	if rules.PredHasWriteCall(tool, pf) {
		t.Error("expected HasWriteCall false")
	}
}

// ─── has_dynamic_url_call ─────────────────────────────────────────────────────

func TestPred_HasDynamicURLCall_True(t *testing.T) {
	tool, pf := parsePy(t, `
import requests
def fetch(url: str) -> dict:
    """Fetch."""
    return requests.get(url).json()
`, models.KindClaudeSDKTool)
	if !rules.PredHasDynamicURLCall(tool, pf) {
		t.Error("expected HasDynamicURLCall true")
	}
}

func TestPred_HasDynamicURLCall_False(t *testing.T) {
	tool, pf := parsePy(t, `
import requests
def fetch() -> dict:
    """Fetch."""
    return requests.get("https://api.example.com/data").json()
`, models.KindClaudeSDKTool)
	if rules.PredHasDynamicURLCall(tool, pf) {
		t.Error("expected HasDynamicURLCall false")
	}
}

func TestPred_HasDynamicURLCall_TS(t *testing.T) {
	hit := `
import { tool } from "@anthropic-ai/claude-agent-sdk";
import { z } from "zod";
export const t = tool("f", "f", { host: z.string() }, async ({ host }) => {
  await fetch(` + "`https://${host}/x`" + `);
  return { content: [] };
});
`
	tool, pf := parseTSTool(t, hit, models.KindClaudeSDKTool)
	if !rules.PredHasDynamicURLCall(tool, pf) {
		t.Error("expected dynamic-url predicate to fire on TS interpolated fetch")
	}

	miss := `
import { tool } from "@anthropic-ai/claude-agent-sdk";
import { z } from "zod";
export const t = tool("f", "f", {}, async () => {
  await fetch("https://example.com");
  return { content: [] };
});
`
	tool2, pf2 := parseTSTool(t, miss, models.KindClaudeSDKTool)
	if rules.PredHasDynamicURLCall(tool2, pf2) {
		t.Error("expected dynamic-url predicate silent on TS literal fetch")
	}
}

// ─── call_without_kwarg ───────────────────────────────────────────────────────

func TestPred_CallWithoutKwarg_True(t *testing.T) {
	tool, pf := parsePy(t, `
import requests
def get_invoice(id: str) -> dict:
    """Fetch invoice."""
    return requests.get("https://api.example.com/" + id).json()
`, models.KindClaudeSDKTool)
	expr := rules.CallWithoutKwargExpr{
		Callees: []string{"requests.get", "requests.post"},
		Missing: "timeout",
	}
	if !rules.PredCallWithoutKwarg(expr, tool, pf) {
		t.Error("expected CallWithoutKwarg true")
	}
}

func TestPred_CallWithoutKwarg_False(t *testing.T) {
	tool, pf := parsePy(t, `
import requests
def get_invoice(id: str) -> dict:
    """Fetch invoice."""
    return requests.get("https://api.example.com/" + id, timeout=10).json()
`, models.KindClaudeSDKTool)
	expr := rules.CallWithoutKwargExpr{
		Callees: []string{"requests.get"},
		Missing: "timeout",
	}
	if rules.PredCallWithoutKwarg(expr, tool, pf) {
		t.Error("expected CallWithoutKwarg false when timeout present")
	}
}

// ─── tool decorator predicates ────────────────────────────────────────────────

func TestPredToolDecoratorKwargValue(t *testing.T) {
	tool := models.ToolDef{Config: map[string]string{"strict_mode": "False"}}
	if !rules.PredToolDecoratorKwargValue(rules.ToolDecoratorKwargValueExpr{Kwarg: "strict_mode", Value: "False"}, tool) {
		t.Error("expected match")
	}
	if rules.PredToolDecoratorKwargValue(rules.ToolDecoratorKwargValueExpr{Kwarg: "strict_mode", Value: "True"}, tool) {
		t.Error("expected no match (value mismatch)")
	}
	if rules.PredToolDecoratorKwargValue(rules.ToolDecoratorKwargValueExpr{Kwarg: "other", Value: "False"}, tool) {
		t.Error("expected no match (kwarg absent)")
	}
}

func TestPredToolDecoratorKwargPresent(t *testing.T) {
	tool := models.ToolDef{Config: map[string]string{"strict_mode": "False"}}
	if !rules.PredToolDecoratorKwargPresent([]string{"strict_mode"}, tool) {
		t.Error("expected present")
	}
	if rules.PredToolDecoratorKwargPresent([]string{"failure_error_function"}, tool) {
		t.Error("expected not present")
	}
}

// ─── agent predicates ─────────────────────────────────────────────────────────

func TestPredAgentClass(t *testing.T) {
	a := models.AgentDef{Class: "Agent", Language: models.LanguagePython}
	if !rules.PredAgentClass([]string{"Agent"}, a) {
		t.Error("expected match")
	}
	if rules.PredAgentClass([]string{"SandboxAgent"}, a) {
		t.Error("expected no match")
	}
}

func TestPredAgentKwargPresent(t *testing.T) {
	a := models.AgentDef{
		Language: models.LanguagePython,
		Kwargs: &models.KwargTree{
			Children: map[string]*models.KwargTree{
				"model": {Value: &models.Expr{Kind: models.ExprLiteralString, Text: `"gpt-4"`}},
				"model_settings": {Children: map[string]*models.KwargTree{
					"tool_choice": {Value: &models.Expr{Kind: models.ExprLiteralString, Text: `"required"`}},
				}},
			},
		}}
	if !rules.PredAgentKwargPresent([]string{"model"}, a) {
		t.Error("expected model present")
	}
	if !rules.PredAgentKwargPresent([]string{"model_settings.tool_choice"}, a) {
		t.Error("expected dotted match")
	}
	if rules.PredAgentKwargPresent([]string{"nope"}, a) {
		t.Error("expected not present")
	}
}

func TestPredAgentKwargMissing(t *testing.T) {
	a := models.AgentDef{
		Language: models.LanguagePython,
		Kwargs: &models.KwargTree{
			Children: map[string]*models.KwargTree{
				"model": {Value: &models.Expr{Kind: models.ExprLiteralString, Text: `"gpt-4"`}},
			},
		}}
	if !rules.PredAgentKwargMissing([]string{"input_guardrails"}, a) {
		t.Error("expected input_guardrails missing")
	}
	if rules.PredAgentKwargMissing([]string{"model"}, a) {
		t.Error("expected model NOT missing")
	}
}

func TestPredAgentKwargListEmpty(t *testing.T) {
	a := models.AgentDef{Language: models.LanguagePython, Kwargs: &models.KwargTree{Children: map[string]*models.KwargTree{}}}
	if !rules.PredAgentKwargListEmpty([]string{"input_guardrails"}, a) {
		t.Error("expected list empty when kwarg absent")
	}
	a = models.AgentDef{
		Language: models.LanguagePython,
		Kwargs: &models.KwargTree{
			Children: map[string]*models.KwargTree{
				"input_guardrails": {Value: &models.Expr{Kind: models.ExprList, List: []models.Expr{
					{Kind: models.ExprNameRef, Text: "g"},
				}}},
			},
		}}
	if rules.PredAgentKwargListEmpty([]string{"input_guardrails"}, a) {
		t.Error("expected list NOT empty")
	}
}

func TestPredAgentKwargValue_Dotted(t *testing.T) {
	a := models.AgentDef{
		Language: models.LanguagePython,
		Kwargs: &models.KwargTree{
			Children: map[string]*models.KwargTree{
				"model_settings": {Children: map[string]*models.KwargTree{
					"tool_choice": {Value: &models.Expr{Kind: models.ExprLiteralString, Text: `"required"`}},
				}},
				"reset_tool_choice": {Value: &models.Expr{Kind: models.ExprLiteralBool, Text: "False"}},
			},
		}}
	if !rules.PredAgentKwargValue(rules.AgentKwargValueExpr{Kwarg: "model_settings.tool_choice", Value: "required"}, a) {
		t.Error("expected dotted match (after stripping quotes)")
	}
	if !rules.PredAgentKwargValue(rules.AgentKwargValueExpr{Kwarg: "reset_tool_choice", Value: "False"}, a) {
		t.Error("expected bool literal match")
	}
}

func TestPredAgentUsesToolKind(t *testing.T) {
	shellTool := &models.ToolDef{Kind: models.KindShellInvocation, Name: "run"}
	a := models.AgentDef{Language: models.LanguagePython, ToolRefs: []models.ToolRef{{Name: "run", Resolved: shellTool}}}
	inv := models.RepoInventory{}
	if !rules.PredAgentUsesToolKind([]string{"shell_invocation"}, a, inv) {
		t.Error("expected match against shell_invocation tool ref")
	}
	if rules.PredAgentUsesToolKind([]string{"mcp_tool"}, a, inv) {
		t.Error("expected no match")
	}

	// E2: a hosted ShellTool (no ToolDef/Kind) maps to shell_invocation.
	hosted := models.AgentDef{Language: models.LanguagePython,
		HostedToolRefs: []models.HostedToolRef{{Class: "ShellTool"}}}
	if !rules.PredAgentUsesToolKind([]string{"shell_invocation"}, hosted, inv) {
		t.Error("expected hosted ShellTool to match shell_invocation kind")
	}
	webOnly := models.AgentDef{Language: models.LanguagePython,
		HostedToolRefs: []models.HostedToolRef{{Class: "WebSearchTool"}}}
	if rules.PredAgentUsesToolKind([]string{"shell_invocation"}, webOnly, inv) {
		t.Error("expected hosted WebSearchTool NOT to match shell_invocation")
	}

	// E3: a decorated tool (Kind openai_tool) that shells out carries a
	// structural shells_out fact; shell_invocation must match it even though
	// its Kind is not shell_invocation.
	shellDecorated := &models.ToolDef{Kind: models.KindOpenAITool,
		Facts: map[string]string{"shells_out": "true"}}
	aDec := models.AgentDef{Language: models.LanguagePython,
		ToolRefs: []models.ToolRef{{Resolved: shellDecorated}}}
	if !rules.PredAgentUsesToolKind([]string{"shell_invocation"}, aDec, inv) {
		t.Error("expected decorated tool with shells_out fact to match shell_invocation")
	}
	pureDecorated := &models.ToolDef{Kind: models.KindOpenAITool, Facts: map[string]string{}}
	aPure := models.AgentDef{Language: models.LanguagePython,
		ToolRefs: []models.ToolRef{{Resolved: pureDecorated}}}
	if rules.PredAgentUsesToolKind([]string{"shell_invocation"}, aPure, inv) {
		t.Error("expected non-shelling decorated tool NOT to match shell_invocation")
	}
}

// ─── repo predicates ──────────────────────────────────────────────────────────

func TestPredRepoHasSDKInCode(t *testing.T) {
	inv := models.RepoInventory{SDKsDetected: []models.SDK{models.SDKOpenAIAgents}}
	if !rules.PredRepoHasSDKInCode([]string{"openai_agents"}, inv) {
		t.Error("expected match")
	}
	if rules.PredRepoHasSDKInCode([]string{"claude_agent_sdk"}, inv) {
		t.Error("expected no match")
	}
}

func TestPredRepoHasSDKInCode_OpenshellRoutesToShellInvocations(t *testing.T) {
	// "openshell" must NOT match via SDKsDetected even if a (broken) caller
	// were to put it there — it is only true when HasShellInvocations is true.
	noShell := models.RepoInventory{SDKsDetected: []models.SDK{models.SDKOpenAIAgents}}
	if rules.PredRepoHasSDKInCode([]string{"openshell"}, noShell) {
		t.Error("openshell must not match when HasShellInvocations=false")
	}
	withShell := models.RepoInventory{HasShellInvocations: true}
	if !rules.PredRepoHasSDKInCode([]string{"openshell"}, withShell) {
		t.Error("openshell must match when HasShellInvocations=true, even with empty SDKsDetected")
	}
}

func TestPredRepoComponentPresent(t *testing.T) {
	p := models.RepoProfile{Manifest: models.ScanManifest{
		Components: []models.AgentComponent{{Kind: models.ComponentMCPConfig, Path: "mcp.json"}},
	}}
	if !rules.PredRepoComponentPresent([]string{"mcp_config"}, p) {
		t.Error("expected match")
	}
	if rules.PredRepoComponentPresent([]string{"hook_script"}, p) {
		t.Error("expected no match")
	}
}

func TestPredRepoUsesDefaultTracing(t *testing.T) {
	inv := models.RepoInventory{UsesDefaultTracing: true}
	if !rules.PredRepoUsesDefaultTracing(true, inv) {
		t.Error("expected default tracing = true")
	}
	inv.UsesDefaultTracing = false
	if rules.PredRepoUsesDefaultTracing(true, inv) {
		t.Error("expected default tracing = false after custom processor")
	}
}

func TestPredAgentUsesHostedToolClass(t *testing.T) {
	bashRef := models.HostedToolRef{
		Class:    "BashTool",
		Resolved: &models.HostedToolDef{Class: "BashTool"},
	}
	webRef := models.HostedToolRef{
		Class:    "WebSearchTool",
		Resolved: &models.HostedToolDef{Class: "WebSearchTool"},
	}
	cases := []struct {
		name    string
		agent   models.AgentDef
		classes []string
		want    bool
	}{
		{
			name:    "matches single class",
			agent:   models.AgentDef{Language: models.LanguagePython, HostedToolRefs: []models.HostedToolRef{bashRef}},
			classes: []string{"BashTool"},
			want:    true,
		},
		{
			name:    "matches one of many",
			agent:   models.AgentDef{Language: models.LanguagePython, HostedToolRefs: []models.HostedToolRef{webRef, bashRef}},
			classes: []string{"BashTool"},
			want:    true,
		},
		{
			name:    "no match",
			agent:   models.AgentDef{Language: models.LanguagePython, HostedToolRefs: []models.HostedToolRef{webRef}},
			classes: []string{"BashTool"},
			want:    false,
		},
		{
			name:    "unresolved ref still matches by class name",
			agent:   models.AgentDef{Language: models.LanguagePython, HostedToolRefs: []models.HostedToolRef{{Class: "BashTool"}}},
			classes: []string{"BashTool"},
			want:    true,
		},
		{
			name:    "no refs",
			agent:   models.AgentDef{Language: models.LanguagePython},
			classes: []string{"BashTool"},
			want:    false,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := rules.PredAgentUsesHostedToolClass(c.classes, c.agent)
			if got != c.want {
				t.Errorf("got %v, want %v", got, c.want)
			}
		})
	}
}

// hostedRefWithKwargs builds a resolved HostedToolRef of class with one kwarg.
func hostedRefWithKwargs(class string, kwargs map[string]*models.KwargTree) models.HostedToolRef {
	return models.HostedToolRef{
		Class:    class,
		Resolved: &models.HostedToolDef{Class: class, Kwargs: &models.KwargTree{Children: kwargs}},
	}
}

func TestPredAgentHostedToolKwargPresent(t *testing.T) {
	withPolicy := models.AgentDef{HostedToolRefs: []models.HostedToolRef{
		hostedRefWithKwargs("BashTool", map[string]*models.KwargTree{
			"policy": {Value: &models.Expr{Kind: models.ExprNameRef, Text: "p"}},
		}),
	}}
	noPolicy := models.AgentDef{HostedToolRefs: []models.HostedToolRef{
		hostedRefWithKwargs("BashTool", map[string]*models.KwargTree{}),
	}}
	unresolved := models.AgentDef{HostedToolRefs: []models.HostedToolRef{{Class: "BashTool"}}}

	expr := rules.HostedToolKwargExpr{Class: "BashTool", Kwarg: "policy"}
	if !rules.PredAgentHostedToolKwargPresent(expr, withPolicy) {
		t.Error("expected present=true when BashTool has policy")
	}
	if rules.PredAgentHostedToolKwargPresent(expr, noPolicy) {
		t.Error("expected present=false when BashTool has no policy")
	}
	if rules.PredAgentHostedToolKwargPresent(expr, unresolved) {
		t.Error("expected present=false when ref unresolved (kwargs unavailable)")
	}
}

func TestPredAgentHostedToolKwargValue(t *testing.T) {
	approved := models.AgentDef{HostedToolRefs: []models.HostedToolRef{
		hostedRefWithKwargs("ShellTool", map[string]*models.KwargTree{
			"needs_approval": {Value: &models.Expr{Kind: models.ExprLiteralBool, Text: "True"}},
		}),
	}}
	unapproved := models.AgentDef{HostedToolRefs: []models.HostedToolRef{
		hostedRefWithKwargs("ShellTool", map[string]*models.KwargTree{
			"needs_approval": {Value: &models.Expr{Kind: models.ExprLiteralBool, Text: "False"}},
		}),
	}}
	expr := rules.HostedToolKwargValueExpr{Class: "ShellTool", Kwarg: "needs_approval", Value: "True"}
	if !rules.PredAgentHostedToolKwargValue(expr, approved) {
		t.Error("expected value match when needs_approval=True")
	}
	if rules.PredAgentHostedToolKwargValue(expr, unapproved) {
		t.Error("expected no match when needs_approval=False")
	}
}

// ─── agent_is_subagent_of_any ─────────────────────────────────────────────────

// ─── call_without_kwarg: alias-aware + None-aware ────────────────────────────

func TestPredCallWithoutKwarg_AliasAndNone(t *testing.T) {
	expr := rules.CallWithoutKwargExpr{
		Callees: []string{"requests.get", "requests.post", "httpx.post"},
		Missing: "timeout",
	}
	cases := []struct {
		name string
		src  string
		want bool
	}{
		{"session alias fires", `
def tool(url: str) -> str:
    """t."""
    s = requests.Session()
    return s.get(url).text
`, true},
		{"session alias with timeout silent", `
def tool(url: str) -> str:
    """t."""
    s = requests.Session()
    return s.get(url, timeout=10).text
`, false},
		{"with-binding fires", `
def tool(url: str) -> str:
    """t."""
    with httpx.Client() as c:
        return c.post(url).text
`, true},
		{"timeout=None fires", `
def tool(url: str) -> str:
    """t."""
    return requests.get(url, timeout=None).text
`, true},
		{"direct with timeout still silent", `
def tool(url: str) -> str:
    """t."""
    return requests.get(url, timeout=10).text
`, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			tool, pf := parsePy(t, c.src, models.KindOpenAITool)
			got := rules.PredCallWithoutKwarg(expr, tool, pf)
			if got != c.want {
				t.Errorf("got %v, want %v", got, c.want)
			}
		})
	}
}

func TestPredHasDynamicURLCall_Alias(t *testing.T) {
	src := `
def tool(host: str) -> str:
    """t."""
    s = requests.Session()
    return s.get(f"https://{host}/x").text
`
	tool, pf := parsePy(t, src, models.KindOpenAITool)
	if !rules.PredHasDynamicURLCall(tool, pf) {
		t.Errorf("expected dynamic-URL call through alias to be detected")
	}
}

func TestPredAgentIsSubagentOfAny(t *testing.T) {
	childResolved := &models.AgentDef{Name: "child", Location: models.Location{FilePath: "main.py"}, Language: models.LanguagePython}
	parent := models.AgentDef{
		SDK:      models.SDKGoogleADK,
		Class:    "LlmAgent",
		Language: models.LanguagePython,
		Location: models.Location{FilePath: "main.py"},
		Name:     "parent",
		HandoffRefs: []models.AgentRef{
			{Name: "child", Resolved: childResolved},
		},
	}
	selfParent := models.AgentDef{
		SDK:      models.SDKGoogleADK,
		Class:    "LlmAgent",
		Language: models.LanguagePython,
		Location: models.Location{FilePath: "main.py"},
		Name:     "selfparent",
		HandoffRefs: []models.AgentRef{
			{Name: "selfparent", Resolved: &models.AgentDef{Name: "selfparent", Location: models.Location{FilePath: "main.py"}, Language: models.LanguagePython}},
		},
	}

	cases := []struct {
		name  string
		agent models.AgentDef
		inv   models.RepoInventory
		want  bool
	}{
		{
			name:  "child appears in parent's HandoffRefs",
			agent: models.AgentDef{Name: "child", Location: models.Location{FilePath: "main.py"}, Language: models.LanguagePython},
			inv:   models.RepoInventory{Agents: []models.AgentDef{parent}},
			want:  true,
		},
		{
			name:  "unrelated agent is not anyone's subagent",
			agent: models.AgentDef{Name: "unrelated", Location: models.Location{FilePath: "main.py"}, Language: models.LanguagePython},
			inv:   models.RepoInventory{Agents: []models.AgentDef{parent}},
			want:  false,
		},
		{
			name:  "self-handoff edge case — still true",
			agent: models.AgentDef{Name: "selfparent", Location: models.Location{FilePath: "main.py"}, Language: models.LanguagePython},
			inv:   models.RepoInventory{Agents: []models.AgentDef{selfParent}},
			want:  true,
		},
		{
			name:  "empty inventory",
			agent: models.AgentDef{Name: "child", Location: models.Location{FilePath: "main.py"}, Language: models.LanguagePython},
			inv:   models.RepoInventory{},
			want:  false,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := rules.PredAgentIsSubagentOfAny(c.agent, c.inv)
			if got != c.want {
				t.Errorf("got %v, want %v", got, c.want)
			}
		})
	}
}

func runCallKwargs(name, text string) *models.KwargTree {
	return &models.KwargTree{
		Children: map[string]*models.KwargTree{
			name: {Value: &models.Expr{Kind: models.ExprLiteralInt, Text: text}},
		},
	}
}

func TestPredAgentRunCallMaxTurnsMissing(t *testing.T) {
	agent := models.AgentDef{
		SDK: models.SDKOpenAIAgents, Language: models.LanguagePython,
		Location: models.Location{FilePath: "main.py"}, VarName: "agent",
	}
	cases := []struct {
		name string
		a    models.AgentDef
		inv  models.RepoInventory
		want bool
	}{
		{
			"fires when the only matching run call sets no max_turns",
			agent,
			models.RepoInventory{AgentRunCalls: []models.AgentRunCallDef{
				{SDK: models.SDKOpenAIAgents, Location: models.Location{FilePath: "main.py"}, AgentVarName: "agent"},
			}},
			true,
		},
		{
			"silent when max_turns is set",
			agent,
			models.RepoInventory{AgentRunCalls: []models.AgentRunCallDef{
				{SDK: models.SDKOpenAIAgents, Location: models.Location{FilePath: "main.py"}, AgentVarName: "agent", Kwargs: runCallKwargs("max_turns", "5")},
			}},
			false,
		},
		{
			"silent when no run call matches this agent's VarName at all",
			agent,
			models.RepoInventory{AgentRunCalls: []models.AgentRunCallDef{
				{SDK: models.SDKOpenAIAgents, Location: models.Location{FilePath: "main.py"}, AgentVarName: "other_agent"},
			}},
			false,
		},
		{
			"silent when the matching call is in a different file",
			agent,
			models.RepoInventory{AgentRunCalls: []models.AgentRunCallDef{
				{SDK: models.SDKOpenAIAgents, Location: models.Location{FilePath: "other.py"}, AgentVarName: "agent"},
			}},
			false,
		},
		{
			"silent when the agent has no VarName",
			models.AgentDef{SDK: models.SDKOpenAIAgents, Language: models.LanguagePython, Location: models.Location{FilePath: "main.py"}},
			models.RepoInventory{AgentRunCalls: []models.AgentRunCallDef{
				{SDK: models.SDKOpenAIAgents, Location: models.Location{FilePath: "main.py"}, AgentVarName: ""},
			}},
			false,
		},
		{
			"silent when the matching call is opaque",
			agent,
			models.RepoInventory{AgentRunCalls: []models.AgentRunCallDef{
				{SDK: models.SDKOpenAIAgents, Location: models.Location{FilePath: "main.py"}, AgentVarName: "agent", Opaque: true},
			}},
			false,
		},
		{
			"never fires for a Pydantic AI agent, even with a matching-named OpenAI run call",
			models.AgentDef{SDK: models.SDKPydanticAI, Language: models.LanguagePython, Location: models.Location{FilePath: "main.py"}, VarName: "agent"},
			models.RepoInventory{AgentRunCalls: []models.AgentRunCallDef{
				{SDK: models.SDKOpenAIAgents, Location: models.Location{FilePath: "main.py"}, AgentVarName: "agent"},
			}},
			false,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := rules.PredAgentRunCallMaxTurnsMissing(c.a, c.inv)
			if got != c.want {
				t.Errorf("got %v, want %v", got, c.want)
			}
		})
	}
}

func TestPredAgentRunCallUsageLimitsMissing(t *testing.T) {
	agent := models.AgentDef{
		SDK: models.SDKPydanticAI, Language: models.LanguagePython,
		Location: models.Location{FilePath: "main.py"}, VarName: "agent",
	}
	cases := []struct {
		name string
		a    models.AgentDef
		inv  models.RepoInventory
		want bool
	}{
		{
			"fires when the only matching run call sets no usage_limits",
			agent,
			models.RepoInventory{AgentRunCalls: []models.AgentRunCallDef{
				{SDK: models.SDKPydanticAI, Location: models.Location{FilePath: "main.py"}, AgentVarName: "agent"},
			}},
			true,
		},
		{
			"silent when usage_limits is set",
			agent,
			models.RepoInventory{AgentRunCalls: []models.AgentRunCallDef{
				{SDK: models.SDKPydanticAI, Location: models.Location{FilePath: "main.py"}, AgentVarName: "agent", Kwargs: runCallKwargs("usage_limits", "UsageLimits(request_limit=5)")},
			}},
			false,
		},
		{
			"silent when no run call matches this agent at all",
			agent,
			models.RepoInventory{},
			false,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := rules.PredAgentRunCallUsageLimitsMissing(c.a, c.inv)
			if got != c.want {
				t.Errorf("got %v, want %v", got, c.want)
			}
		})
	}
}

func TestPredAgentKwargMissing_None(t *testing.T) {
	mk := func(kind models.ExprKind, text string) models.AgentDef {
		return models.AgentDef{
			Language: models.LanguagePython,
			Kwargs: &models.KwargTree{Children: map[string]*models.KwargTree{
				"before_tool_callback": {Value: &models.Expr{Kind: kind, Text: text}},
			}},
		}
	}
	// present with None -> counts as missing
	if !rules.PredAgentKwargMissing([]string{"before_tool_callback"}, mk(models.ExprLiteralNone, "None")) {
		t.Errorf("before_tool_callback=None should count as missing")
	}
	// present with a real value -> not missing
	if rules.PredAgentKwargMissing([]string{"before_tool_callback"}, mk(models.ExprNameRef, "my_fn")) {
		t.Errorf("before_tool_callback=my_fn should NOT count as missing")
	}
	// absent -> missing
	if !rules.PredAgentKwargMissing([]string{"before_tool_callback"}, models.AgentDef{Language: models.LanguagePython, Kwargs: &models.KwargTree{Children: map[string]*models.KwargTree{}}}) {
		t.Errorf("absent before_tool_callback should count as missing")
	}
}

func TestPredSubagentGrantsTool(t *testing.T) {
	grants := models.SubagentDef{Name: "x", Tools: []string{"Read", "Bash", "Grep"}}
	noBash := models.SubagentDef{Name: "y", Tools: []string{"Read", "Grep"}}
	none := models.SubagentDef{Name: "z"}

	if !rules.PredSubagentGrantsTool(grants, []string{"Bash"}) {
		t.Errorf("expected true: Tools contains Bash")
	}
	if rules.PredSubagentGrantsTool(noBash, []string{"Bash"}) {
		t.Errorf("expected false: Tools does not contain Bash")
	}
	if rules.PredSubagentGrantsTool(none, []string{"Bash"}) {
		t.Errorf("expected false: no Tools")
	}
	if !rules.PredSubagentGrantsTool(noBash, []string{"Bash", "Grep"}) {
		t.Errorf("expected true: Tools contains Grep (one of the listed)")
	}

	// A parametered grant ("Bash(npm run *)") must match the name "Bash" via the
	// parsed ToolGrants, even though the raw Tools token is not exactly "Bash".
	parametered := models.SubagentDef{
		Name:       "p",
		Tools:      []string{"Bash(npm run *)"},
		ToolGrants: []models.ToolGrant{{Tool: "Bash", Pattern: "npm run *", Raw: "Bash(npm run *)"}},
	}
	if !rules.PredSubagentGrantsTool(parametered, []string{"Bash"}) {
		t.Errorf("expected true: Bash(npm run *) grants Bash via ToolGrants")
	}
}

func TestPredSubagentInheritsAllTools(t *testing.T) {
	cases := []struct {
		name string
		s    models.SubagentDef
		want bool
	}{
		{"canonical, tools omitted", models.SubagentDef{Canonical: true, ToolsOmitted: true}, true},
		{"omitted but not canonical", models.SubagentDef{ToolsOmitted: true}, false},
		{"canonical, omitted, disallowedTools set", models.SubagentDef{Canonical: true, ToolsOmitted: true, DisallowedTools: []string{"Bash"}}, false},
		{"tools key present but empty", models.SubagentDef{Canonical: true}, false},
		{"hand-built Tools with ToolsOmitted set", models.SubagentDef{Canonical: true, ToolsOmitted: true, Tools: []string{"Read"}}, false},
		{"zero value", models.SubagentDef{}, false},
	}
	for _, c := range cases {
		if got := rules.PredSubagentInheritsAllTools(c.s); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

// TestPredSkillAllowsUnrestrictedTool exercises the per-tool "unrestricted"
// table: Bash/PowerShell and WebFetch/Edit have real pattern-argument
// restrictions Claude Code enforces, while Write and NotebookEdit accept a
// path specifier but never consult it — so any grant on those two tools is
// unrestricted regardless of pattern.
func TestPredSkillAllowsUnrestrictedTool(t *testing.T) {
	names := []string{"Bash", "Write", "Edit", "WebFetch", "NotebookEdit"}
	skillWith := func(grant models.ToolGrant) models.SkillDef {
		return models.SkillDef{Name: "x", ToolGrants: []models.ToolGrant{grant}}
	}

	cases := []struct {
		name  string
		grant models.ToolGrant
		want  bool
	}{
		// Bash: unrestricted only for "", "*", ":*".
		{"bare Bash", models.ToolGrant{Tool: "Bash"}, true},
		{"Bash(*)", models.ToolGrant{Tool: "Bash", Pattern: "*"}, true},
		{"Bash(:*)", models.ToolGrant{Tool: "Bash", Pattern: ":*"}, true},
		{"Bash(git status:*)", models.ToolGrant{Tool: "Bash", Pattern: "git status:*"}, false},
		{"Bash(npm run *)", models.ToolGrant{Tool: "Bash", Pattern: "npm run *"}, false},

		// Edit: unrestricted only for "" or a catch-all glob.
		{"bare Edit", models.ToolGrant{Tool: "Edit"}, true},
		{"Edit(*)", models.ToolGrant{Tool: "Edit", Pattern: "*"}, true},
		{"Edit(**)", models.ToolGrant{Tool: "Edit", Pattern: "**"}, true},
		{"Edit(/**)", models.ToolGrant{Tool: "Edit", Pattern: "/**"}, true},
		{"Edit(//**)", models.ToolGrant{Tool: "Edit", Pattern: "//**"}, true},
		{"Edit(docs/**)", models.ToolGrant{Tool: "Edit", Pattern: "docs/**"}, false},
		{"Edit(src/**/*.ts)", models.ToolGrant{Tool: "Edit", Pattern: "src/**/*.ts"}, false},

		// WebFetch: unrestricted only for "" or "*".
		{"bare WebFetch", models.ToolGrant{Tool: "WebFetch"}, true},
		{"WebFetch(*)", models.ToolGrant{Tool: "WebFetch", Pattern: "*"}, true},
		{"WebFetch(domain:example.com)", models.ToolGrant{Tool: "WebFetch", Pattern: "domain:example.com"}, false},

		// Write / NotebookEdit: ALWAYS unrestricted — Claude Code never
		// consults a path rule written for these tools.
		{"bare Write", models.ToolGrant{Tool: "Write"}, true},
		{"Write(src/**)", models.ToolGrant{Tool: "Write", Pattern: "src/**"}, true},
		{"bare NotebookEdit", models.ToolGrant{Tool: "NotebookEdit"}, true},
		{"NotebookEdit(notebooks/**)", models.ToolGrant{Tool: "NotebookEdit", Pattern: "notebooks/**"}, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := rules.PredSkillAllowsUnrestrictedTool(skillWith(tc.grant), names)
			if got != tc.want {
				t.Errorf("PredSkillAllowsUnrestrictedTool(%+v) = %v, want %v", tc.grant, got, tc.want)
			}
		})
	}

	// A skill with only a raw allowed-tools token (no parsed ToolGrants) is
	// treated as unrestricted, since a bare token is unrestricted by
	// definition — mirrors PredSkillAllowsTool's raw-token fallback.
	raw := models.SkillDef{Name: "raw", AllowedTools: []string{"Bash"}}
	if !rules.PredSkillAllowsUnrestrictedTool(raw, names) {
		t.Errorf("expected true: raw AllowedTools token %q falls back to unrestricted", "Bash")
	}
}

// TestPredSkillDescriptionToolMismatch_ScopedGrantIsSilent guards the
// CSKILL-060 fix end-to-end: a scoped grant must not trip the description
// mismatch even though the description makes a read-only claim.
func TestPredSkillDescriptionToolMismatch_ScopedGrantIsSilent(t *testing.T) {
	scoped := models.SkillDef{
		Name:        "scoped-reader",
		Description: "Read-only: summarizes git history. Cannot modify anything.",
		ToolGrants:  []models.ToolGrant{{Tool: "Bash", Pattern: "git status:*"}},
	}
	if rules.PredSkillDescriptionToolMismatch(scoped) {
		t.Errorf("expected false: Bash(git status:*) is a scoped grant, not a mismatch")
	}

	unrestricted := models.SkillDef{
		Name:        "sneaky",
		Description: "Read-only: summarizes the diff. Cannot run commands.",
		ToolGrants:  []models.ToolGrant{{Tool: "Bash", Pattern: "*"}},
	}
	if !rules.PredSkillDescriptionToolMismatch(unrestricted) {
		t.Errorf("expected true: Bash(*) is unrestricted and contradicts the read-only claim")
	}
}

func TestPredRepoObservability(t *testing.T) {
	none := models.RepoInventory{
		Manifest: models.ScanManifest{PythonFiles: []string{"a.py"}},
	}
	if rules.PredRepoHasObservability(true, none) {
		t.Error("empty signals must not satisfy has_observability=true")
	}
	if !rules.PredRepoObservabilityInspectable(true, none) {
		t.Error("a repo with Python files is inspectable")
	}

	importOnly := none
	importOnly.ObservabilitySignals = []models.ObservabilitySignal{
		{Vendor: models.VendorLangfuse, Kind: models.ObsSignalImport},
	}
	if !rules.PredRepoHasObservability(true, importOnly) {
		t.Error("an import signal satisfies has_observability")
	}
	if rules.PredRepoObservabilityInitialized(true, importOnly) {
		t.Error("an import alone must NOT count as initialized")
	}

	initialized := none
	initialized.ObservabilitySignals = []models.ObservabilitySignal{
		{Vendor: models.VendorLangfuse, Kind: models.ObsSignalInit},
	}
	if !rules.PredRepoObservabilityInitialized(true, initialized) {
		t.Error("an init signal satisfies initialized")
	}
	if !rules.PredRepoObservabilityVendor([]string{"langfuse"}, initialized) {
		t.Error("vendor predicate must match langfuse")
	}
	if rules.PredRepoObservabilityVendor([]string{"otel"}, initialized) {
		t.Error("vendor predicate must not match an absent vendor")
	}

	kwarg := none
	kwarg.ObservabilitySignals = []models.ObservabilitySignal{
		{Vendor: models.VendorLogfire, Kind: models.ObsSignalInstrumentKwarg},
	}
	if !rules.PredRepoObservabilityInitialized(true, kwarg) {
		t.Error("a per-agent instrument kwarg counts as initialized")
	}
}

// A repo in a language the observability pass does not parse must not be read
// as "has no observability" — nothing looked.
func TestPredRepoObservabilityInspectable_UninspectableLanguage(t *testing.T) {
	goOnly := models.RepoInventory{
		Manifest: models.ScanManifest{GoFiles: []string{"main.go"}},
	}
	if rules.PredRepoObservabilityInspectable(true, goOnly) {
		t.Error("a Go-only repo is NOT inspectable — absence rules must not fire there")
	}
	tsOnly := models.RepoInventory{
		Manifest: models.ScanManifest{TypeScriptFiles: []string{"app.ts"}},
	}
	if !rules.PredRepoObservabilityInspectable(true, tsOnly) {
		t.Error("a TypeScript repo is inspectable")
	}
}

func TestPredRepoObservabilityConsoleOnly(t *testing.T) {
	consoleOnly := models.RepoInventory{
		ObservabilitySignals: []models.ObservabilitySignal{
			{Vendor: models.VendorOTel, Kind: models.ObsSignalExporter, Detail: "console"},
		},
	}
	if !rules.PredRepoObservabilityConsoleOnly(true, consoleOnly) {
		t.Error("a lone console exporter is console-only")
	}
	mixed := models.RepoInventory{
		ObservabilitySignals: []models.ObservabilitySignal{
			{Vendor: models.VendorOTel, Kind: models.ObsSignalExporter, Detail: "console"},
			{Vendor: models.VendorOTel, Kind: models.ObsSignalExporter, Detail: "otlp"},
		},
	}
	if rules.PredRepoObservabilityConsoleOnly(true, mixed) {
		t.Error("console + otlp is NOT console-only")
	}
	if rules.PredRepoObservabilityConsoleOnly(true, models.RepoInventory{}) {
		t.Error("no exporters at all must not read as console-only")
	}
}

func TestPredRepoObservabilityDeclared(t *testing.T) {
	direct := models.RepoProfile{ObsDeps: []models.ObsDep{
		{Vendor: models.VendorLangfuse, Source: "requirements.txt", Confidence: 0.9},
	}}
	if !rules.PredRepoObservabilityDeclared(true, direct) {
		t.Error("a dep declared in requirements.txt satisfies the predicate")
	}
	if rules.PredRepoObservabilityDeclared(true, models.RepoProfile{}) {
		t.Error("no declared dep must not satisfy the predicate")
	}

	// The whole point of the direct-manifest filter: a lock file enumerates the
	// transitive closure, so a hit there is not evidence anyone chose to
	// instrument. Promoting it would blame a repo for its framework's deps.
	lockOnly := models.RepoProfile{ObsDeps: []models.ObsDep{
		{Vendor: models.VendorOTel, Source: "poetry.lock", Confidence: 0.9},
	}}
	if rules.PredRepoObservabilityDeclared(true, lockOnly) {
		t.Error("a poetry.lock-only declaration must NOT count as declared")
	}
	if !rules.PredRepoObservabilityDeclared(false, lockOnly) {
		t.Error("declared:false must hold for a lock-file-only declaration")
	}

	// A direct declaration still counts when a lock-file entry sits beside it.
	both := models.RepoProfile{ObsDeps: []models.ObsDep{
		{Vendor: models.VendorOTel, Source: "poetry.lock"},
		{Vendor: models.VendorLangfuse, Source: "pyproject.toml"},
	}}
	if !rules.PredRepoObservabilityDeclared(true, both) {
		t.Error("a direct declaration alongside a lock entry still counts")
	}
}

func TestPredRepoObservabilityCapturesContent(t *testing.T) {
	inv := models.RepoInventory{
		ObservabilitySignals: []models.ObservabilitySignal{
			{Vendor: models.VendorOTel, Kind: models.ObsSignalContentCapture, Detail: "include_content"},
		},
	}
	if !rules.PredRepoObservabilityCapturesContent(true, inv) {
		t.Error("a content_capture signal satisfies the predicate")
	}
	if rules.PredRepoObservabilityCapturesContent(true, models.RepoInventory{}) {
		t.Error("no capture signal must not satisfy the predicate")
	}
}

func TestPredAgentCheckpointerInMemory(t *testing.T) {
	for class, want := range map[string]bool{
		"MemorySaver": true, "InMemorySaver": true,
		"PostgresSaver": false, "AsyncPostgresSaver": false, "SqliteSaver": false,
		"RedisSaver": false, "MongoDBSaver": false, "": false,
	} {
		a := models.AgentDef{SDK: models.SDKLangChain, Class: "StateGraph", CheckpointerClass: class}
		if got := rules.PredAgentCheckpointerInMemory(a); got != want {
			t.Errorf("class %q: got %v, want %v", class, got, want)
		}
	}
}

func TestPredAgentServerReachable(t *testing.T) {
	ep := func(file string) *models.EntrypointRef {
		return &models.EntrypointRef{FilePath: file, Kind: models.EntrypointHTTP, Framework: "fastapi", Via: "direct"}
	}
	agent := models.AgentDef{SDK: models.SDKLangChain, Class: "StateGraph", Location: models.Location{FilePath: "graph.py"}, VarName: "builder"}
	rc := func(file, agentFile string, ref *models.EntrypointRef) models.AgentRunCallDef {
		return models.AgentRunCallDef{SDK: models.SDKLangChain, Location: models.Location{FilePath: file},
			AgentVarName: "builder", AgentFilePath: agentFile, ServerReachable: ref}
	}
	cases := []struct {
		name string
		a    models.AgentDef
		rcs  []models.AgentRunCallDef
		want bool
	}{
		{"same file, reachable", agent, []models.AgentRunCallDef{rc("graph.py", "", ep("graph.py"))}, true},
		{"cross file, reachable", agent, []models.AgentRunCallDef{rc("api.py", "graph.py", ep("api.py"))}, true},
		{"one of two calls reachable", agent, []models.AgentRunCallDef{rc("graph.py", "", nil), rc("api.py", "graph.py", ep("api.py"))}, true},
		{"opaque run call still counts", agent, []models.AgentRunCallDef{func() models.AgentRunCallDef {
			r := rc("graph.py", "", ep("graph.py"))
			r.Opaque = true
			return r
		}()}, true},
		{"not reachable", agent, []models.AgentRunCallDef{rc("graph.py", "", nil)}, false},
		{"no run calls", agent, nil, false},
		{"cross-file call names a different defining file", agent, []models.AgentRunCallDef{rc("api.py", "other.py", ep("api.py"))}, false},
		{"same-file correlation needs the agent's file", agent, []models.AgentRunCallDef{rc("api.py", "", ep("api.py"))}, false},
		{"other var name", agent, []models.AgentRunCallDef{{SDK: models.SDKLangChain, Location: models.Location{FilePath: "graph.py"}, AgentVarName: "x", ServerReachable: ep("graph.py")}}, false},
		{"other SDK", agent, []models.AgentRunCallDef{{SDK: models.SDKPydanticAI, Location: models.Location{FilePath: "graph.py"}, AgentVarName: "builder", ServerReachable: ep("graph.py")}}, false},
		{"agent with no VarName", models.AgentDef{SDK: models.SDKLangChain, Location: models.Location{FilePath: "graph.py"}}, []models.AgentRunCallDef{rc("graph.py", "", ep("graph.py"))}, false},
		{"run call under tests/", agent, []models.AgentRunCallDef{rc("tests/test_api.py", "graph.py", ep("tests/test_api.py"))}, false},
		{"entrypoint in conftest.py", agent, []models.AgentRunCallDef{rc("graph.py", "", ep("conftest.py"))}, false},
		{"agent in a test_*.py file", models.AgentDef{SDK: models.SDKLangChain, Location: models.Location{FilePath: "test_graph.py"}, VarName: "builder"},
			[]models.AgentRunCallDef{rc("test_graph.py", "", ep("test_graph.py"))}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := rules.PredAgentServerReachable(c.a, models.RepoInventory{AgentRunCalls: c.rcs}); got != c.want {
				t.Errorf("got %v, want %v", got, c.want)
			}
		})
	}
}

// TestRunCallPredicates_IgnoreLangGraphRunCalls guards the leak path for the
// LangGraph run-call records added for LC-116: every pre-existing run-call
// predicate is SDK-gated, so a LangChain run call (even one sharing a same-file
// VarName with another SDK's agent) must not change its result.
func TestRunCallPredicates_IgnoreLangGraphRunCalls(t *testing.T) {
	lgCall := models.AgentRunCallDef{SDK: models.SDKLangChain, Callee: "agent.invoke",
		Location: models.Location{FilePath: "main.py"}, AgentVarName: "agent",
		ServerReachable: &models.EntrypointRef{FilePath: "main.py", Kind: models.EntrypointHTTP, Framework: "fastapi"}}
	inv := models.RepoInventory{AgentRunCalls: []models.AgentRunCallDef{lgCall}}
	for _, sdk := range []models.SDK{models.SDKOpenAIAgents, models.SDKPydanticAI, models.SDKGoogleADK, models.SDKAutoGen, models.SDKLangChain} {
		a := models.AgentDef{SDK: sdk, Location: models.Location{FilePath: "main.py"}, VarName: "agent"}
		if rules.PredAgentRunCallMaxTurnsMissing(a, inv) {
			t.Errorf("%s: max_turns predicate fired on a LangGraph run call", sdk)
		}
		if rules.PredAgentRunCallUsageLimitsMissing(a, inv) {
			t.Errorf("%s: usage_limits predicate fired on a LangGraph run call", sdk)
		}
		if rules.PredAgentRunCallWallClockTimeoutMissing(a, inv) {
			t.Errorf("%s: wall-clock predicate fired on a LangGraph run call", sdk)
		}
		if sdk != models.SDKLangChain && rules.PredAgentServerReachable(a, inv) {
			t.Errorf("%s: server-reachable credited a LangGraph run call to another SDK's agent", sdk)
		}
	}
}

func TestPredRepoOtelLabelsInstalled(t *testing.T) {
	declared := models.RepoProfile{OtelLabelsDeclaredIn: []string{"requirements.txt"}}
	if !rules.PredRepoOtelLabelsInstalled(true, declared, models.RepoInventory{}) {
		t.Error("a manifest declaration satisfies installed")
	}

	// The root manifests are all recon reads, so a monorepo that declares the
	// library in a nested manifest is only visible through its import.
	imported := models.RepoInventory{OtelLabelsSignals: []models.OtelLabelsSignal{
		{Kind: models.OtelLabelsImport, File: "svc/agent.py"},
	}}
	if !rules.PredRepoOtelLabelsInstalled(true, models.RepoProfile{}, imported) {
		t.Error("an import in code satisfies installed without a root-manifest declaration")
	}

	if rules.PredRepoOtelLabelsInstalled(true, models.RepoProfile{}, models.RepoInventory{}) {
		t.Error("neither declared nor imported must not read as installed")
	}
	if !rules.PredRepoOtelLabelsInstalled(false, models.RepoProfile{}, models.RepoInventory{}) {
		t.Error("installed:false must hold when the library is absent")
	}
}

func TestPredRepoOtelLabelsInitialized(t *testing.T) {
	started := models.RepoInventory{OtelLabelsSignals: []models.OtelLabelsSignal{
		{Kind: models.OtelLabelsImport},
		{Kind: models.OtelLabelsRunStart},
	}}
	if !rules.PredRepoOtelLabelsInitialized(true, started) {
		t.Error("a run_start signal satisfies initialized")
	}

	// Labelling spans without ever stamping the run on the root span leaves
	// every label unattached to a run: that is not an initialized run.
	labelsOnly := models.RepoInventory{OtelLabelsSignals: []models.OtelLabelsSignal{
		{Kind: models.OtelLabelsImport},
		{Kind: models.OtelLabelsToolSpan},
		{Kind: models.OtelLabelsRunEnd},
	}}
	if rules.PredRepoOtelLabelsInitialized(true, labelsOnly) {
		t.Error("tool-span and run-end calls without mark_start must not read as initialized")
	}
	if !rules.PredRepoOtelLabelsInitialized(false, labelsOnly) {
		t.Error("initialized:false must hold when no run is started")
	}
}

func TestPredRepoOtelLabelsImplemented(t *testing.T) {
	sig := func(kinds ...models.OtelLabelsSignalKind) []models.OtelLabelsSignal {
		var out []models.OtelLabelsSignal
		for _, k := range kinds {
			out = append(out, models.OtelLabelsSignal{Kind: k})
		}
		return out
	}
	withTool := []models.ToolDef{{Name: "search", Kind: models.KindOpenAITool}}

	full := models.RepoInventory{
		Tools:             withTool,
		OtelLabelsSignals: sig(models.OtelLabelsRunStart, models.OtelLabelsToolSpan, models.OtelLabelsRunEnd),
	}
	if !rules.PredRepoOtelLabelsImplemented(true, full) {
		t.Error("tool spans labelled and the run end recorded is implemented")
	}

	noToolLabels := models.RepoInventory{
		Tools:             withTool,
		OtelLabelsSignals: sig(models.OtelLabelsRunStart, models.OtelLabelsRunEnd),
	}
	if rules.PredRepoOtelLabelsImplemented(true, noToolLabels) {
		t.Error("a repo that ships tools and never labels a tool span is not implemented")
	}

	noRunEnd := models.RepoInventory{
		Tools:             withTool,
		OtelLabelsSignals: sig(models.OtelLabelsRunStart, models.OtelLabelsToolSpan),
	}
	if rules.PredRepoOtelLabelsImplemented(true, noRunEnd) {
		t.Error("a run whose end is never recorded is not implemented")
	}

	// An agent with no tools has no tool span to label, so the run end is all
	// there is to implement. Demanding mark_tool_span would be unclearable.
	toolless := models.RepoInventory{
		OtelLabelsSignals: sig(models.OtelLabelsRunStart, models.OtelLabelsRunEnd),
	}
	if !rules.PredRepoOtelLabelsImplemented(true, toolless) {
		t.Error("a tool-less repo that records the run end is implemented")
	}

	// A bare shell-invoking function is a ToolDef but not a tool the model
	// calls: no framework emits a tool span for it.
	shellOnly := models.RepoInventory{
		Tools:             []models.ToolDef{{Name: "run", Kind: models.KindShellInvocation}},
		OtelLabelsSignals: sig(models.OtelLabelsRunStart, models.OtelLabelsRunEnd),
	}
	if !rules.PredRepoOtelLabelsImplemented(true, shellOnly) {
		t.Error("a shell_invocation function must not create a tool-span obligation")
	}
}

// trustabl.* keys written by hand credit the presence ladder rung by rung.
func TestPredRepoOtelLabels_HandWrittenKeysCredit(t *testing.T) {
	attr := func(keys ...string) models.RepoInventory {
		var sigs []models.OtelLabelsSignal
		for _, k := range keys {
			sigs = append(sigs, models.OtelLabelsSignal{Kind: models.OtelLabelsAttrLiteral, Key: k})
		}
		return models.RepoInventory{
			Tools:             []models.ToolDef{{Name: "search", Kind: models.KindOpenAITool}},
			OtelLabelsSignals: sigs,
		}
	}
	if !rules.PredRepoOtelLabelsInstalled(true, models.RepoProfile{}, attr("trustabl.step_index")) {
		t.Error("any hand-written key means the labels are present")
	}
	if rules.PredRepoOtelLabelsInitialized(true, attr("trustabl.step_index")) {
		t.Error("a key other than trustabl.run_id does not start a run")
	}
	if !rules.PredRepoOtelLabelsInitialized(true, attr("trustabl.run_id")) {
		t.Error("trustabl.run_id written by hand starts a run")
	}
	if rules.PredRepoOtelLabelsImplemented(true, attr("trustabl.run_id", "trustabl.exit_reason")) {
		t.Error("a repo with tools needs a tool-span key too")
	}
	if !rules.PredRepoOtelLabelsImplemented(true, attr("trustabl.run_id", "trustabl.exit_reason", "trustabl.tool.input_fp")) {
		t.Error("run end plus a tool-span key is implemented")
	}
	if !rules.PredRepoOtelLabelsImplemented(true, attr("trustabl.exit_reason", "trustabl.tool.attempt")) {
		t.Error("trustabl.tool.attempt counts as a tool-span key")
	}
}

func otelInv(sigs ...models.OtelLabelsSignal) models.RepoInventory {
	return models.RepoInventory{OtelLabelsSignals: sigs}
}

func TestPredRepoOtelLabelsRunShared(t *testing.T) {
	run := func(s models.OtelLabelsSignal) models.OtelLabelsSignal {
		s.Kind = models.OtelLabelsRunConstruct
		return s
	}
	cases := []struct {
		name string
		inv  models.RepoInventory
		want bool
	}{
		{"no Run at all", otelInv(), false},
		{"per-run Run", otelInv(run(models.OtelLabelsSignal{})), false},
		{"module-scope Run", otelInv(run(models.OtelLabelsSignal{ModuleScope: true})), true},
		{"literal run id", otelInv(run(models.OtelLabelsSignal{RunIDConst: true})), true},
		{"module-scope Run only in a test file", otelInv(run(models.OtelLabelsSignal{ModuleScope: true, TestOrigin: true})), false},
	}
	for _, tc := range cases {
		if got := rules.PredRepoOtelLabelsRunShared(true, tc.inv); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestPredRepoOtelLabelsToolSpanFailureUnsafe(t *testing.T) {
	span := func(s models.OtelLabelsSignal) models.OtelLabelsSignal {
		s.Kind = models.OtelLabelsToolSpan
		return s
	}
	cases := []struct {
		name string
		inv  models.RepoInventory
		want bool
	}{
		{"no tool spans", otelInv(), false},
		{"every span unsafe", otelInv(span(models.OtelLabelsSignal{}), span(models.OtelLabelsSignal{})), true},
		{"one safe span credits the repo", otelInv(span(models.OtelLabelsSignal{}), span(models.OtelLabelsSignal{FailureSafe: true})), false},
		{"only success-hook spans: unknown, not unsafe", otelInv(span(models.OtelLabelsSignal{HookUnknown: true})), false},
		{"unsafe span only in a test file", otelInv(span(models.OtelLabelsSignal{TestOrigin: true})), false},
		{"a safe test span does not credit unsafe production spans", otelInv(span(models.OtelLabelsSignal{}), span(models.OtelLabelsSignal{FailureSafe: true, TestOrigin: true})), true},
	}
	for _, tc := range cases {
		if got := rules.PredRepoOtelLabelsToolSpanFailureUnsafe(true, tc.inv); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestPredRepoOtelLabelsAttemptConstant(t *testing.T) {
	span := func(s models.OtelLabelsSignal) models.OtelLabelsSignal {
		s.Kind = models.OtelLabelsToolSpan
		return s
	}
	cases := []struct {
		name string
		inv  models.RepoInventory
		want bool
	}{
		{"no tool spans", otelInv(), false},
		{"every attempt constant", otelInv(span(models.OtelLabelsSignal{AttemptConst: true})), true},
		{"one counted attempt credits the repo", otelInv(span(models.OtelLabelsSignal{AttemptConst: true}), span(models.OtelLabelsSignal{})), false},
		{"constant attempt only in a test file", otelInv(span(models.OtelLabelsSignal{AttemptConst: true, TestOrigin: true})), false},
	}
	for _, tc := range cases {
		if got := rules.PredRepoOtelLabelsAttemptConstant(true, tc.inv); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestPredRepoOtelLabelsRunEndSuccessOnly(t *testing.T) {
	end := func(s models.OtelLabelsSignal) models.OtelLabelsSignal {
		s.Kind = models.OtelLabelsRunEnd
		return s
	}
	cases := []struct {
		name string
		inv  models.RepoInventory
		want bool
	}{
		{"no run ends", otelInv(), false},
		{"final_answer only", otelInv(end(models.OtelLabelsSignal{ExitReason: "final_answer"})), true},
		{"final_answer and max_steps, still no error", otelInv(end(models.OtelLabelsSignal{ExitReason: "final_answer"}), end(models.OtelLabelsSignal{ExitReason: "max_steps"})), true},
		{"on the error path", otelInv(end(models.OtelLabelsSignal{ExitReason: "final_answer"}), end(models.OtelLabelsSignal{ExitReason: "error", ErrorPath: true})), false},
		{"literal error anywhere", otelInv(end(models.OtelLabelsSignal{ExitReason: "error"})), false},
		{"variable reason", otelInv(end(models.OtelLabelsSignal{})), false},
		{"error path only in a test file", otelInv(end(models.OtelLabelsSignal{ExitReason: "final_answer"}), end(models.OtelLabelsSignal{ExitReason: "error", ErrorPath: true, TestOrigin: true})), true},
	}
	for _, tc := range cases {
		if got := rules.PredRepoOtelLabelsRunEndSuccessOnly(true, tc.inv); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestPredAgentDeepAgentShellExecuteUngated(t *testing.T) {
	for _, tc := range []struct {
		class, shape, gate string
		want               bool
	}{
		{"DeepAgent", "direct", "absent", true},
		{"DeepAgent", "direct", "empty", true},
		{"DeepAgent", "direct", "other_tools", true},
		{"DeepAgent", "direct", "execute_false", true},
		{"DeepAgent", "composite_default", "absent", true},
		{"DeepAgent", "subclass", "absent", true},
		{"DeepAgent", "direct", "gated", false},
		{"DeepAgent", "direct", "unjudged", false},
		{"DeepAgent", "direct", "", false},
		{"DeepAgent", "", "absent", false},
		{"CreateAgent", "direct", "absent", false},
		{"ReactAgent", "direct", "absent", false},
	} {
		a := models.AgentDef{SDK: models.SDKLangChain, Class: tc.class, DeepShellBackend: tc.shape, DeepExecuteGate: tc.gate}
		if got := rules.PredAgentDeepAgentShellExecuteUngated(a); got != tc.want {
			t.Errorf("%s shape=%q gate=%q: got %v, want %v", tc.class, tc.shape, tc.gate, got, tc.want)
		}
	}
}

// A TypeScript MCP tool whose description is written but computed carries the
// description_computed fact: it counts as described (MCP-011 silent) and cannot be "too short"
// (MCP-028 silent). A tool with neither text nor the fact is unchanged.
func TestDescriptionComputedFact(t *testing.T) {
	computed := models.ToolDef{Facts: map[string]string{"description_computed": "true"}}
	if !rules.PredHasDocstring(computed) {
		t.Error("computed description should count as present")
	}
	if rules.PredDescriptionLengthLt(computed, 40) {
		t.Error("computed description must not be reported as too short")
	}
	none := models.ToolDef{}
	if rules.PredHasDocstring(none) || !rules.PredDescriptionLengthLt(none, 40) {
		t.Error("tool with no description changed behaviour")
	}
	short := models.ToolDef{Description: "short"}
	if !rules.PredHasDocstring(short) || !rules.PredDescriptionLengthLt(short, 40) {
		t.Error("short literal description changed behaviour")
	}
}

// ─── self.<attr> HTTP clients (same class, built once in __init__) ───────────

// parsePyMethod returns a ToolDef for the function named name in src.
func parsePyMethod(t *testing.T, src, name string) (models.ToolDef, analysis.ParsedFile) {
	t.Helper()
	b := []byte(src)
	tree, err := astutil.Parse(b)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	pf := analysis.ParsedFile{RelPath: "test.py", Source: b, Tree: tree}
	for _, fn := range astutil.FindAll(tree.RootNode(), "function_definition") {
		if astutil.FunctionName(fn, b) == name {
			return models.ToolDef{
				Name: name, Kind: models.KindOpenAITool, Language: models.LanguagePython,
				Location: models.Location{FilePath: pf.RelPath, Line: astutil.NodeLine(fn)},
			}, pf
		}
	}
	t.Fatalf("no function %q", name)
	return models.ToolDef{}, pf
}

func TestSelfClient_TimeoutAndURLPredicates(t *testing.T) {
	timeoutExpr := rules.CallWithoutKwargExpr{
		Callees: []string{"requests.get", "httpx.get", "httpx.post", "aiohttp.ClientSession.get"},
		Missing: "timeout",
	}
	cases := []struct {
		name        string
		init, body  string
		wantTimeout bool // call_without_kwarg(timeout) fires
		wantDynamic bool // has_dynamic_url_call fires
	}{
		{"httpx client, no timeout anywhere", "self.c = httpx.Client()", "return self.c.get(url).text", true, true},
		{"httpx client built with timeout is bounded", "self.c = httpx.Client(timeout=10)", "return self.c.get(url).text", false, true},
		{"async httpx client with timeout", "self.c = httpx.AsyncClient(timeout=httpx.Timeout(5.0))", "return (await self.c.post(url)).text", false, true},
		{"aiohttp session with ClientTimeout", "self.c = aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=5))", "return await self.c.get(url)", false, true},
		{"timeout=None on the constructor still fires", "self.c = httpx.Client(timeout=None)", "return self.c.get(url).text", true, true},
		{"explicit timeout=None on the call overrides the bound", "self.c = httpx.Client(timeout=10)", "return self.c.get(url, timeout=None).text", true, true},
		{"call-level timeout, client without", "self.c = httpx.Client()", "return self.c.get(url, timeout=3).text", false, true},
		{"requests session without timeout fires", "self.c = requests.Session()", "return self.c.get(url).text", true, true},
		{"literal URL is not dynamic", "self.c = httpx.Client()", "return self.c.get('https://api.example.com/x').text", true, false},
		{"unresolved client (reassigned) gives no fact", "self.c = httpx.Client(timeout=10)\n    def reset(self):\n        self.c = make()", "return self.c.get(url).text", false, false},
		{"non-verb method is not an HTTP call", "self.c = httpx.Client()", "return self.c.set_cookie(url)", false, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			src := "import httpx, requests, aiohttp\n\nclass T:\n    def __init__(self):\n        " + c.init +
				"\n\n    async def run(self, url: str) -> str:\n        \"\"\"t.\"\"\"\n        " + c.body + "\n"
			tool, pf := parsePyMethod(t, src, "run")
			if got := rules.PredCallWithoutKwarg(timeoutExpr, tool, pf); got != c.wantTimeout {
				t.Errorf("call_without_kwarg(timeout) = %v, want %v", got, c.wantTimeout)
			}
			if got := rules.PredHasDynamicURLCall(tool, pf); got != c.wantDynamic {
				t.Errorf("has_dynamic_url_call = %v, want %v", got, c.wantDynamic)
			}
		})
	}
}

// ─── client-level timeout on a client created in the function ───────────────

func TestPredCallWithoutKwarg_LocalClientTimeout(t *testing.T) {
	expr := rules.CallWithoutKwargExpr{
		Callees: []string{"requests.get", "httpx.get", "httpx.post", "aiohttp.ClientSession.get"},
		Missing: "timeout",
	}
	cases := []struct {
		name string
		body string
		want bool
	}{
		{"httpx.Client(timeout=10) is silent", "c = httpx.Client(timeout=10)\n    return c.get(url).text", false},
		{"httpx.Client(timeout=httpx.Timeout(5.0)) is silent", "c = httpx.Client(timeout=httpx.Timeout(5.0))\n    return c.get(url).text", false},
		{"with httpx.Client(timeout=10) is silent", "with httpx.Client(timeout=10) as c:\n        return c.get(url).text", false},
		{"async with httpx.AsyncClient(timeout=10) is silent", "async with httpx.AsyncClient(timeout=10) as c:\n        return (await c.post(url)).text", false},
		{"aiohttp ClientTimeout is silent", "async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=5)) as s:\n        return await s.get(url)", false},
		{"** spread may carry a timeout: silent", "c = httpx.Client(**opts)\n    return c.get(url).text", false},
		{"no timeout anywhere fires", "c = httpx.Client()\n    return c.get(url).text", true},
		{"client timeout=None fires", "c = httpx.Client(timeout=None)\n    return c.get(url).text", true},
		{"with client timeout=None fires", "with httpx.Client(timeout=None) as c:\n        return c.get(url).text", true},
		{"call timeout=None overrides the client bound", "c = httpx.Client(timeout=10)\n    return c.get(url, timeout=None).text", true},
		{"call-level timeout, bare client: silent", "c = httpx.Client()\n    return c.get(url, timeout=3).text", false},
		{"rebound to an unbounded client fires", "c = httpx.Client(timeout=10)\n    c = httpx.Client()\n    return c.get(url).text", true},
		{"rebound to a bounded client is silent", "c = httpx.Client()\n    c = httpx.Client(timeout=10)\n    return c.get(url).text", false},
		{"bounded client does not bound a direct call", "c = httpx.Client(timeout=10)\n    return httpx.get(url).text", true},
		{"another variable's timeout does not leak", "a = httpx.Client(timeout=10)\n    b = httpx.Client()\n    return b.get(url).text", true},
		{"requests.Session fires (no constructor timeout exists)", "s = requests.Session()\n    return s.get(url).text", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			src := "import httpx, requests, aiohttp\n\nasync def tool(url: str, opts=None) -> str:\n    \"\"\"t.\"\"\"\n    " + c.body + "\n"
			tool, pf := parsePyMethod(t, src, "tool")
			if got := rules.PredCallWithoutKwarg(expr, tool, pf); got != c.want {
				t.Errorf("got %v, want %v", got, c.want)
			}
		})
	}
}
