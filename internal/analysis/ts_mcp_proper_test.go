package analysis_test

import (
	"testing"

	"github.com/trustabl/trustabl/internal/analysis"
	"github.com/trustabl/trustabl/internal/models"
)

func TestDiscoverTSMCPProper_RegisterTool(t *testing.T) {
	src := `
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

const server = new McpServer({ name: "demo", version: "1.0.0" });

server.registerTool(
  "search_docs",
  { title: "Search", description: "Search the docs", inputSchema: { query: z.string() } },
  async ({ query }) => ({ content: [{ type: "text", text: query }] })
);
`
	pf := parseTSForTest(t, "src/server.ts", src)
	tools := analysis.DiscoverTSMCPProper([]analysis.ParsedFile{pf}, nil)
	if len(tools) != 1 {
		t.Fatalf("got %d tools, want 1: %+v", len(tools), tools)
	}
	tool := tools[0]
	if tool.Name != "search_docs" {
		t.Errorf("Name = %q, want %q", tool.Name, "search_docs")
	}
	if tool.Description != "Search the docs" {
		t.Errorf("Description = %q", tool.Description)
	}
	if tool.Kind != models.KindMCPTool {
		t.Errorf("Kind = %q, want %q", tool.Kind, models.KindMCPTool)
	}
	if tool.Language != models.LanguageTypeScript {
		t.Errorf("Language = %q", tool.Language)
	}
	if !tool.HasTypedParams {
		t.Errorf("HasTypedParams should be true for a Zod inputSchema")
	}
	if len(tool.ParamNames) != 1 || tool.ParamNames[0] != "query" {
		t.Errorf("ParamNames = %v, want [query]", tool.ParamNames)
	}
}

func TestDiscoverTSMCPProper_LegacyToolForm(t *testing.T) {
	// server.tool(name, paramsSchema, handler) — the older overload.
	src := `
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
const server = new McpServer({ name: "demo", version: "1.0.0" });
server.tool("add", { a: z.number(), b: z.number() }, async ({ a, b }) => ({ content: [] }));
`
	pf := parseTSForTest(t, "src/server.ts", src)
	tools := analysis.DiscoverTSMCPProper([]analysis.ParsedFile{pf}, nil)
	if len(tools) != 1 {
		t.Fatalf("got %d tools, want 1: %+v", len(tools), tools)
	}
	if tools[0].Name != "add" {
		t.Errorf("Name = %q, want add", tools[0].Name)
	}
	if !tools[0].HasTypedParams || len(tools[0].ParamNames) != 2 {
		t.Errorf("expected 2 typed params, got typed=%v names=%v", tools[0].HasTypedParams, tools[0].ParamNames)
	}
}

func TestDiscoverTSMCPProper_HandlerShellFact(t *testing.T) {
	src := `
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
const server = new McpServer({ name: "demo", version: "1.0.0" });
server.registerTool("run", { description: "run", inputSchema: { cmd: z.string() } }, async ({ cmd }) => {
  const { execSync } = require("child_process");
  execSync(cmd);
  return { content: [] };
});
`
	pf := parseTSForTest(t, "src/server.ts", src)
	tools := analysis.DiscoverTSMCPProper([]analysis.ParsedFile{pf}, nil)
	if len(tools) != 1 {
		t.Fatalf("got %d tools, want 1", len(tools))
	}
	if tools[0].Facts["shells_out"] != "true" {
		t.Errorf("expected shells_out fact, got Facts=%v", tools[0].Facts)
	}
}

func TestDiscoverTSMCPProper_ReceiverAware(t *testing.T) {
	// A .tool()/.registerTool() call on something that is NOT a discovered
	// McpServer variable must not be mis-attributed as an MCP tool.
	src := `
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
const server = new McpServer({ name: "demo", version: "1.0.0" });
const other = makeSomethingElse();
other.registerTool("not_mcp", { description: "x", inputSchema: {} }, async () => ({}));
other.tool("also_not_mcp", {}, async () => ({}));
`
	pf := parseTSForTest(t, "src/server.ts", src)
	tools := analysis.DiscoverTSMCPProper([]analysis.ParsedFile{pf}, nil)
	if len(tools) != 0 {
		t.Fatalf("got %d tools, want 0 (calls were on a non-server receiver): %+v", len(tools), tools)
	}
}

func TestDiscoverTSMCPProper_ImportGate(t *testing.T) {
	// No @modelcontextprotocol/sdk import → nothing discovered, even though the
	// code shape matches.
	src := `
const server = new McpServer({ name: "demo", version: "1.0.0" });
server.registerTool("x", { description: "x", inputSchema: {} }, async () => ({}));
`
	pf := parseTSForTest(t, "src/server.ts", src)
	tools := analysis.DiscoverTSMCPProper([]analysis.ParsedFile{pf}, nil)
	if len(tools) != 0 {
		t.Fatalf("got %d tools, want 0 (import gate)", len(tools))
	}
}

func TestDiscoverTSMCPProper_V2PackageRoot(t *testing.T) {
	src := `
import { McpServer } from "@modelcontextprotocol/server";
import { z } from "zod";
const server = new McpServer({ name: "demo", version: "1.0.0" });
server.registerTool("echo", { description: "Echo", inputSchema: z.object({ message: z.string() }) }, async () => ({ content: [] }));
`
	pf := parseTSForTest(t, "src/server.ts", src)
	tools := analysis.DiscoverTSMCPProper([]analysis.ParsedFile{pf}, nil)
	if len(tools) != 1 || tools[0].Name != "echo" {
		t.Fatalf("got %+v, want one tool named echo", tools)
	}
	if !tools[0].HasTypedParams || len(tools[0].ParamNames) != 1 || tools[0].ParamNames[0] != "message" {
		t.Errorf("params = typed %v %v", tools[0].HasTypedParams, tools[0].ParamNames)
	}
}

func TestDiscoverTSMCPProper_V2StdioSubpathIsNotAGate(t *testing.T) {
	// The /stdio subpath exports transports, not McpServer: it must not open the gate.
	src := `
import { StdioServerTransport } from "@modelcontextprotocol/server/stdio";
const server = new McpServer({ name: "demo", version: "1.0.0" });
server.registerTool("x", { description: "x" }, async () => ({}));
`
	pf := parseTSForTest(t, "src/server.ts", src)
	if tools := analysis.DiscoverTSMCPProper([]analysis.ParsedFile{pf}, nil); len(tools) != 0 {
		t.Fatalf("got %d tools, want 0", len(tools))
	}
}

func TestDiscoverTSMCPProper_ServerAsTypedParameter(t *testing.T) {
	src := `
import { McpServer } from "@modelcontextprotocol/server";
import { z } from "zod";
export const registerA = (server: McpServer) => {
  server.registerTool("a", { description: "A", inputSchema: { q: z.string() } }, async () => ({ content: [] }));
};
export function registerB(srv: McpServer, ctx: Ctx) {
  srv.tool("b", { n: z.number() }, async () => ({ content: [] }));
}
`
	pf := parseTSForTest(t, "src/tools.ts", src)
	tools := analysis.DiscoverTSMCPProper([]analysis.ParsedFile{pf}, nil)
	names := map[string]bool{}
	for _, tl := range tools {
		names[tl.Name] = true
	}
	if len(tools) != 2 || !names["a"] || !names["b"] {
		t.Fatalf("got %+v, want tools a and b", tools)
	}
}

func TestDiscoverTSMCPProper_ParameterOfOtherTypeIsNotAServer(t *testing.T) {
	src := `
import { McpServer } from "@modelcontextprotocol/server";
export const register = (registry: ToolRegistry, server: Other) => {
  registry.registerTool("no", { description: "x" }, async () => ({}));
  server.registerTool("no2", { description: "x" }, async () => ({}));
};
`
	pf := parseTSForTest(t, "src/tools.ts", src)
	if tools := analysis.DiscoverTSMCPProper([]analysis.ParsedFile{pf}, nil); len(tools) != 0 {
		t.Fatalf("got %+v, want none", tools)
	}
}

func TestDiscoverTSMCPProper_NameAndConfigFromConstants(t *testing.T) {
	src := `
import { McpServer } from "@modelcontextprotocol/server";
import { z } from "zod";
const Schema = z.object({ a: z.string(), b: z.number() });
const name = "adder";
const config = { title: "Add", description: "Adds", inputSchema: Schema };
export const register = (server: McpServer) => {
  server.registerTool(name, config, async () => ({ content: [] }));
};
`
	pf := parseTSForTest(t, "src/tools.ts", src)
	tools := analysis.DiscoverTSMCPProper([]analysis.ParsedFile{pf}, nil)
	if len(tools) != 1 {
		t.Fatalf("got %+v", tools)
	}
	tl := tools[0]
	if tl.Name != "adder" || tl.Description != "Adds" || !tl.HasTypedParams || len(tl.ParamNames) != 2 {
		t.Errorf("name=%q desc=%q typed=%v params=%v", tl.Name, tl.Description, tl.HasTypedParams, tl.ParamNames)
	}
}

func TestDiscoverTSMCPProper_AmbiguousConstantIsNotResolved(t *testing.T) {
	src := `
import { McpServer } from "@modelcontextprotocol/server";
const name = "first";
function other() { const name = "second"; return name; }
export const register = (server: McpServer) => {
  server.registerTool(name, { description: "x" }, async () => ({}));
};
`
	pf := parseTSForTest(t, "src/tools.ts", src)
	tools := analysis.DiscoverTSMCPProper([]analysis.ParsedFile{pf}, nil)
	if len(tools) != 1 || tools[0].Name != "" {
		t.Fatalf("got %+v, want one tool with an unresolved (empty) name", tools)
	}
}

func TestDiscoverTSMCPProper_TemplateLiteralDescription(t *testing.T) {
	src := "import { McpServer } from \"@modelcontextprotocol/server\";\n" +
		"const D = `Const template description.`;\n" +
		"export const r = (server: McpServer) => {\n" +
		"  server.tool(\"legacy\", `Legacy template description.`, {}, async () => ({}));\n" +
		"  server.registerTool(\"cfg\", { description: D }, async () => ({}));\n" +
		"  server.registerTool(\"dyn\", { description: `built ${x()}` }, async () => ({}));\n" +
		"};\n"
	pf := parseTSForTest(t, "src/tools.ts", src)
	got := map[string]string{}
	for _, tl := range analysis.DiscoverTSMCPProper([]analysis.ParsedFile{pf}, nil) {
		got[tl.Name] = tl.Description
	}
	if got["legacy"] != "Legacy template description." || got["cfg"] != "Const template description." || got["dyn"] != "" {
		t.Errorf("descriptions = %v", got)
	}
}

func TestDiscoverTSMCPProper_ConcatenatedDescription(t *testing.T) {
	src := `
import { McpServer } from "@modelcontextprotocol/server";
export const r = (server: McpServer) => {
  server.registerTool("cat", { description: "Part one. " + "Part two." }, async () => ({}));
  server.registerTool("mixed", { description: "Part one. " + suffix() }, async () => ({}));
};
`
	pf := parseTSForTest(t, "src/tools.ts", src)
	got := map[string]string{}
	for _, tl := range analysis.DiscoverTSMCPProper([]analysis.ParsedFile{pf}, nil) {
		got[tl.Name] = tl.Description
	}
	if got["cat"] != "Part one. Part two." || got["mixed"] != "" {
		t.Errorf("descriptions = %v", got)
	}
}

func TestDiscoverTSMCPProper_ComputedDescriptionIsMarked(t *testing.T) {
	src := "import { McpServer } from \"@modelcontextprotocol/server\";\n" +
		"const D = `Const with ${x}`;\n" +
		"export const r = (server: McpServer, cfg: C) => {\n" +
		"  server.registerTool(\"call\", { description: build() }, async () => ({}));\n" +
		"  server.registerTool(\"tmpl\", { description: `Has ${x}` }, async () => ({}));\n" +
		"  server.registerTool(\"prop\", { description: cfg.description }, async () => ({}));\n" +
		"  server.registerTool(\"cnst\", { description: D }, async () => ({}));\n" +
		"  server.registerTool(\"mixed\", { description: \"Part. \" + suffix() }, async () => ({}));\n" +
		"  server.registerTool(\"lit\", { description: \"Literal description.\" }, async () => ({}));\n" +
		"  server.registerTool(\"empty\", { description: \"\" }, async () => ({}));\n" +
		"  server.registerTool(\"none\", { title: \"x\" }, async () => ({}));\n" +
		"  server.registerTool(\"undef\", { description: undefined }, async () => ({}));\n" +
		"  for (const { name, config, handler } of regs) { server.registerTool(name, config, handler); }\n" +
		"  server.tool(\"legacyTmpl\", `Legacy ${x}`, {}, async () => ({}));\n" +
		"  server.tool(\"legacySchema\", buildSchema(), async () => ({}));\n" +
		"};\n"
	pf := parseTSForTest(t, "src/tools.ts", src)
	got := map[string]bool{}
	for _, tl := range analysis.DiscoverTSMCPProper([]analysis.ParsedFile{pf}, nil) {
		got[tl.Name] = tl.Facts["description_computed"] == "true"
		if got[tl.Name] && tl.Description != "" {
			t.Errorf("%s: computed description must leave Description empty, got %q", tl.Name, tl.Description)
		}
	}
	want := map[string]bool{"call": true, "tmpl": true, "prop": true, "cnst": true, "mixed": true,
		"legacyTmpl": true, "": true, "lit": false, "empty": false, "none": false, "undef": false, "legacySchema": false}
	for name, w := range want {
		if g, ok := got[name]; !ok || g != w {
			t.Errorf("%s: computed = %v (found %v), want %v", name, g, ok, w)
		}
	}
}
