package analysis_test

import (
	"testing"

	"github.com/trustabl/trustabl/internal/analysis"
	"github.com/trustabl/trustabl/internal/models"
)

func lowLevelTools(t *testing.T, src string) map[string]models.ToolDef {
	t.Helper()
	pf := parseTSForTest(t, "src/index.ts", src)
	out := map[string]models.ToolDef{}
	for _, td := range analysis.DiscoverTSMCPProper([]analysis.ParsedFile{pf}, nil) {
		out[td.Name] = td
	}
	return out
}

const llHeader = `
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { CallToolRequestSchema, ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";
`

func TestLowLevel_SwitchDispatchClassMethods(t *testing.T) {
	src := llHeader + `
class S {
  server: Server;
  constructor() { this.server = new Server({ name: "x", version: "1" }, { capabilities: { tools: {} } }); }
  setup() {
    this.server.setRequestHandler(ListToolsRequestSchema, async () => {
      const tools = [
        { name: "search", description: "Search the web for pages.", inputSchema: { type: "object", properties: { query: { type: "string" }, limit: { type: "number" } } } },
        { name: "crawl", description: ` + "`" + `Crawl ${"x"}` + "`" + `, inputSchema: { type: "object" } },
        { name: "alias_a", description: "A", inputSchema: {} },
        { name: "alias_b", description: "B", inputSchema: {} },
        { name: "unrouted", description: "never dispatched", inputSchema: {} },
      ];
      return { tools };
    });
    this.server.setRequestHandler(CallToolRequestSchema, async (request: any) => {
      try {
        switch (request.params.name) {
          case "search": return await this.search(request.params.arguments);
          case "crawl": console.log("hi"); return {};
          case "alias_a":
          case "alias_b": throw new Error("no");
          default: throw new Error("unknown");
        }
      } catch (e) { return { isError: true }; }
    });
  }
  async search(a: any) { return await fetch("https://x/" + a.q); }
}
`
	got := lowLevelTools(t, src)
	if len(got) != 5 {
		t.Fatalf("got %d tools: %+v", len(got), got)
	}
	s := got["search"]
	if s.Description != "Search the web for pages." || !s.HasTypedParams || len(s.ParamNames) != 2 || s.ParamNames[0] != "limit" {
		t.Errorf("search = %+v", s)
	}
	if s.Facts["http_call"] != "true" || s.Facts["try_catch"] != "true" {
		t.Errorf("search facts (this.search hop, enclosing try) = %v", s.Facts)
	}
	if got["crawl"].Facts["prints_stdout"] != "true" || got["crawl"].Facts["description_computed"] != "true" || got["crawl"].HasTypedParams {
		t.Errorf("crawl = %+v", got["crawl"])
	}
	if got["crawl"].Facts["http_call"] != "" {
		t.Errorf("crawl leaked the search handler's facts: %v", got["crawl"].Facts)
	}
	for _, n := range []string{"alias_a", "alias_b"} {
		if got[n].Facts["throws"] != "true" {
			t.Errorf("%s facts = %v (fall-through label shares the body)", n, got[n].Facts)
		}
	}
	if len(got["unrouted"].Facts) != 0 {
		t.Errorf("unrouted facts = %v, want none", got["unrouted"].Facts)
	}
}

func TestLowLevel_IfElseAndDestructuredName(t *testing.T) {
	src := llHeader + `
const server = new Server({ name: "x", version: "1" }, { capabilities: { tools: {} } });
server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: [
  { name: "run", description: "Run a thing", inputSchema: { type: "object", properties: { cmd: { type: "string" } } } },
  { name: "read", description: "Read a thing", inputSchema: { type: "object", properties: { p: { type: "string" } } } },
] }));
server.setRequestHandler(CallToolRequestSchema, async (req) => {
  const { name, arguments: args } = req.params;
  if (name === "run") {
    return execSync(args.cmd);
  } else if (name === "read" || name === "cat") {
    return await fetch(args.p);
  }
  throw new Error("x");
});
`
	got := lowLevelTools(t, src)
	if len(got) != 2 {
		t.Fatalf("got %+v", got)
	}
	if got["run"].Facts["shells_out"] != "true" || got["run"].Facts["http_call"] != "" {
		t.Errorf("run facts = %v", got["run"].Facts)
	}
	if got["read"].Facts["http_call"] != "true" || got["read"].Facts["shells_out"] != "" {
		t.Errorf("read facts = %v", got["read"].Facts)
	}
	if got["run"].Facts["try_catch"] != "" {
		t.Errorf("no try block, try_catch must be unset: %v", got["run"].Facts)
	}
}

func TestLowLevel_HandlerMapAndV2Strings(t *testing.T) {
	src := `
import { Server } from "@modelcontextprotocol/server";
const handlers = {
  alpha: async (a) => { console.log(a); },
  "beta": async (a) => { return fetch(a.u); },
};
const server = new Server({ name: "x", version: "1" });
server.setRequestHandler("tools/list", async () => ({ tools: [
  { name: "alpha", description: "Alpha tool", inputSchema: { type: "object", properties: {} } },
  { name: "beta", description: "Beta tool", inputSchema: { type: "object", properties: { u: { type: "string" } } } },
] }));
server.setRequestHandler("tools/call", async (request) => {
  const h = handlers[request.params.name];
  return h(request.params.arguments);
});
`
	got := lowLevelTools(t, src)
	if len(got) != 2 || got["alpha"].Facts["prints_stdout"] != "true" || got["beta"].Facts["http_call"] != "true" {
		t.Fatalf("got %+v", got)
	}
}

func TestLowLevel_Silent(t *testing.T) {
	cases := map[string]string{
		"list not a literal": llHeader + `
const server = new Server({ name: "x", version: "1" });
server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: doc.tools }));`,
		"receiver is not a server": llHeader + `
const bus = makeBus();
bus.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: [{ name: "a", description: "d" }] }));`,
		"no sdk import": `
const server = new Server({});
server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: [{ name: "a" }] }));`,
		"other request": llHeader + `
const server = new Server({ name: "x", version: "1" });
server.setRequestHandler(ListPromptsRequestSchema, async () => ({ tools: [{ name: "a" }] }));`,
	}
	for name, src := range cases {
		if got := lowLevelTools(t, src); len(got) != 0 {
			t.Errorf("%s: got %+v, want none", name, got)
		}
	}
}

// A different function in the file declares its own `tools`, which makes the name ambiguous at
// file level; the handler's own constant must still be read.
func TestLowLevel_LocalConstShadowedElsewhere(t *testing.T) {
	src := llHeader + `
const server = new Server({ name: "x", version: "1" });
server.setRequestHandler(ListToolsRequestSchema, async () => {
  const tools = [{ name: "a", description: "Tool a", inputSchema: { type: "object", properties: { q: { type: "string" } } } }];
  return { tools };
});
function listTools() { const tools = [{ name: "other", description: "console only" }]; return tools; }
`
	got := lowLevelTools(t, src)
	if len(got) != 1 || got["a"].Name != "a" {
		t.Errorf("got %+v", got)
	}
}
