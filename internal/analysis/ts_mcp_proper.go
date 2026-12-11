package analysis

import (
	"strings"

	sitter "github.com/smacker/go-tree-sitter"

	"github.com/trustabl/trustabl/internal/analysis/astutil"
	"github.com/trustabl/trustabl/internal/models"
)

// tsMCPSDKModules gates MCP-server-authoring discovery: only files importing
// the @modelcontextprotocol/sdk server entrypoints are processed: the v1.x
// subpath imports and the v2 package root (@modelcontextprotocol/server, which
// exports McpServer and Server; its /stdio subpath exports transports only).
var tsMCPSDKModules = []string{
	"@modelcontextprotocol/sdk/server/mcp.js",
	"@modelcontextprotocol/sdk/server/index.js",
	"@modelcontextprotocol/server",
}

// tsMCPServerClasses are the constructors whose instances expose the tool
// registration methods. McpServer is the high-level API; Server is the
// low-level one, whose tools are returned from a tools/list handler and are
// read by discoverTSMCPLowLevelInFile (ts_mcp_lowlevel.go).
var tsMCPServerClasses = map[string]bool{"McpServer": true, "Server": true}

// DiscoverTSMCPProper walks each parsed TS file and emits a ToolDef per MCP
// tool registered on a server authored with @modelcontextprotocol/sdk —
// `server.registerTool(name, config, handler)` (current) and the legacy
// `server.tool(name, ...)` overloads.
//
// This is distinct from DiscoverTSMCPServers (ts_mcp_servers.go), which
// recognizes Claude Agent SDK *client-side* server configs
// (createSdkMcpServer / options.mcpServers) and emits MCPServerDef connection
// records — never a ToolDef. The two never alias: different import gate
// (@anthropic-ai/claude-agent-sdk vs @modelcontextprotocol/sdk), different
// output slice (inv.MCPServers vs inv.Tools).
//
// Receiver-aware: discovery first collects the variables bound to
// `new McpServer(...)` / `new Server(...)`, then only attributes
// `.registerTool` / `.tool` calls whose receiver is one of those variables.
// This prevents an unrelated `.tool(...)` (or a Claude `createSdkMcpServer`
// result imported in the same file) from being mis-discovered.
func DiscoverTSMCPProper(files []ParsedFile, onFile func(string)) []models.ToolDef {
	var out []models.ToolDef
	for _, pf := range files {
		if onFile != nil {
			onFile(pf.RelPath)
		}
		out = append(out, discoverTSMCPProperInFile(pf)...)
	}
	return out
}

func discoverTSMCPProperInFile(pf ParsedFile) []models.ToolDef {
	if pf.Tree == nil {
		return nil
	}
	aliases := astutil.TSImportAliasesAny(pf.Tree.RootNode(), pf.Source, tsMCPSDKModules)
	if len(aliases) == 0 {
		return nil // import gate
	}

	// Pass 1: collect server variables bound to a server constructor.
	serverVars := map[string]bool{}
	astutil.Walk(pf.Tree.RootNode(), func(n *sitter.Node) bool {
		if n.Type() != "new_expression" {
			return true
		}
		ctor := n.ChildByFieldName("constructor")
		if ctor == nil || ctor.Type() != "identifier" {
			return true
		}
		if canon := aliases[astutil.NodeText(ctor, pf.Source)]; !tsMCPServerClasses[canon] {
			return true
		}
		if name := directAssignmentName(n, pf.Source); name != "" {
			serverVars[name] = true
		}
		return true
	})
	// Also collect receivers typed as a server class: a registration helper
	// `function registerX(server: McpServer)` receives the server from the file
	// that constructed it, so no `new McpServer(...)` appears in this file.
	astutil.Walk(pf.Tree.RootNode(), func(n *sitter.Node) bool {
		if n.Type() != "required_parameter" && n.Type() != "optional_parameter" {
			return true
		}
		pat := n.ChildByFieldName("pattern")
		typ := n.ChildByFieldName("type")
		if pat == nil || typ == nil || pat.Type() != "identifier" {
			return true
		}
		for i := 0; i < int(typ.NamedChildCount()); i++ {
			tn := typ.NamedChild(i)
			if tn.Type() != "type_identifier" {
				continue
			}
			if tsMCPServerClasses[aliases[astutil.NodeText(tn, pf.Source)]] {
				serverVars[astutil.NodeText(pat, pf.Source)] = true
			}
		}
		return true
	})
	consts := tsModuleConsts(pf)
	// Low-level Server: tools listed by a tools/list handler, dispatched by a tools/call handler.
	lowLevel := discoverTSMCPLowLevelInFile(pf, aliases, consts)
	if len(serverVars) == 0 {
		return lowLevel
	}

	// Pass 2: member calls <serverVar>.registerTool(...) / .tool(...).
	var out []models.ToolDef
	astutil.Walk(pf.Tree.RootNode(), func(n *sitter.Node) bool {
		if n.Type() != "call_expression" {
			return true
		}
		fn := n.ChildByFieldName("function")
		if fn == nil || fn.Type() != "member_expression" {
			return true
		}
		obj := fn.ChildByFieldName("object")
		prop := fn.ChildByFieldName("property")
		if obj == nil || prop == nil || obj.Type() != "identifier" {
			return true
		}
		if !serverVars[astutil.NodeText(obj, pf.Source)] {
			return true
		}
		method := astutil.NodeText(prop, pf.Source)
		if method != "registerTool" && method != "tool" {
			return true
		}
		if td, ok := extractTSMCPTool(n, method, pf, consts); ok {
			out = append(out, td)
		}
		return true
	})
	return append(out, lowLevel...)
}

func extractTSMCPTool(call *sitter.Node, method string, pf ParsedFile, consts map[string]*sitter.Node) (models.ToolDef, bool) {
	args := call.ChildByFieldName("arguments")
	if args == nil {
		return models.ToolDef{}, false
	}
	pos := positionalArgs(args)
	if len(pos) == 0 {
		return models.ToolDef{}, false
	}
	td := models.ToolDef{
		Name:     tsMCPLiteralText(pos[0], consts, pf.Source),
		Kind:     models.KindMCPTool,
		Language: models.LanguageTypeScript,
		Location: models.Location{
			FilePath: pf.RelPath,
			Line:     int(call.StartPoint().Row) + 1,
			EndLine:  int(call.EndPoint().Row) + 1,
		},
		VarName: directAssignmentName(call, pf.Source),
	}

	// Handler is always the last positional argument in both forms.
	if len(pos) >= 2 {
		if facts := tsHandlerFacts(pos[len(pos)-1], pf.Source); len(facts) > 0 {
			td.Facts = facts
		}
	}

	switch method {
	case "registerTool":
		// registerTool(name, {title, description, inputSchema}, handler)
		if len(pos) >= 2 {
			cfg := resolveTSConst(pos[1], consts, pf.Source)
			if cfg.Type() != "object" {
				// The config is built elsewhere (a loop variable, a parameter, a call):
				// whether it has a description is unknown, not absent.
				markComputedDescription(&td, cfg, consts, pf.Source)
				break
			}
			if d := getObjectProperty(cfg, "description", pf.Source); d != nil {
				td.Description = tsMCPLiteralText(d, consts, pf.Source)
				markComputedDescription(&td, d, consts, pf.Source)
			}
			if sch := getObjectProperty(cfg, "inputSchema", pf.Source); sch != nil {
				sch = resolveTSConst(sch, consts, pf.Source)
				if names, typed := tsZodParamNames(sch, pf.Source); typed {
					td.HasTypedParams = true
					td.ParamNames = names
				}
			}
		}
	case "tool":
		// Legacy overloads:
		//   tool(name, handler)
		//   tool(name, paramsSchema, handler)
		//   tool(name, description, paramsSchema, handler)
		//   tool(name, description, paramsSchema, annotations, handler)
		// description = first string-literal among the middle args;
		// schema = first object among the middle args (not the handler).
		for i := 1; i < len(pos)-1; i++ {
			a := pos[i]
			if lit := tsMCPLiteralText(a, consts, pf.Source); lit != "" && td.Description == "" {
				td.Description = lit
				continue
			}
			a = resolveTSConst(a, consts, pf.Source)
			// A template with `${}` or a `+` chain is unambiguously a string (a call or an
			// identifier could equally be the params schema, so those are not counted).
			if (a.Type() == "template_string" || a.Type() == "binary_expression") && td.Description == "" {
				markComputedDescription(&td, a, consts, pf.Source)
				continue
			}
			if a.Type() == "object" && !td.HasTypedParams {
				if names, typed := tsZodParamNames(a, pf.Source); typed {
					td.HasTypedParams = true
					td.ParamNames = names
				}
			}
		}
	}
	return td, true
}

// tsModuleConsts maps each identifier declared exactly once with
// `const X = <value>` in the file to its initializer, so a tool registered as
// `registerTool(name, config, handler)` can be read through the constants.
// A name declared more than once (shadowing) is dropped as ambiguous.
func tsModuleConsts(pf ParsedFile) map[string]*sitter.Node {
	out := map[string]*sitter.Node{}
	dup := map[string]bool{}
	astutil.Walk(pf.Tree.RootNode(), func(n *sitter.Node) bool {
		if n.Type() != "variable_declarator" {
			return true
		}
		nm, val := n.ChildByFieldName("name"), n.ChildByFieldName("value")
		if nm == nil || val == nil || nm.Type() != "identifier" {
			return true
		}
		key := astutil.NodeText(nm, pf.Source)
		if _, seen := out[key]; seen {
			dup[key] = true
		}
		out[key] = val
		return true
	})
	for k := range dup {
		delete(out, k)
	}
	return out
}

// resolveTSConst follows an identifier (and `as const` / `satisfies` wrappers)
// to its same-file initializer, at most a few hops. Anything else is returned
// unchanged.
func resolveTSConst(n *sitter.Node, consts map[string]*sitter.Node, src []byte) *sitter.Node {
	for hops := 0; n != nil && hops < 4; hops++ {
		switch n.Type() {
		case "identifier":
			v, ok := consts[astutil.NodeText(n, src)]
			if !ok {
				return n
			}
			n = v
		case "as_expression", "satisfies_expression", "parenthesized_expression":
			if n.NamedChildCount() == 0 {
				return n
			}
			n = n.NamedChild(0)
		default:
			return n
		}
	}
	return n
}

// descComputedFact marks a TS MCP tool whose description is present but built from an
// expression discovery cannot evaluate (a call, a template with `${}`, a property read). The
// description text stays empty; has_docstring reads the fact so MCP-011 does not report a
// description the author did write, and description_length_lt stays silent on it.
const descComputedFact = "description_computed"

func markComputedDescription(td *models.ToolDef, n *sitter.Node, consts map[string]*sitter.Node, src []byte) {
	if td.Description != "" {
		return
	}
	r := resolveTSConst(n, consts, src)
	if r == nil {
		return
	}
	switch r.Type() {
	case "string": // a literal, even an empty one, is a known description
		return
	case "null", "undefined":
		return
	case "template_string":
		if tsMCPLiteralText(r, consts, src) != "" || !strings.Contains(astutil.NodeText(r, src), "${") {
			return
		}
	case "identifier":
		if astutil.NodeText(r, src) == "undefined" {
			return
		}
	}
	if td.Facts == nil {
		td.Facts = map[string]string{}
	}
	td.Facts[descComputedFact] = "true"
}

// tsMCPLiteralText returns the text of a string literal, or of a template
// literal with no substitutions, after following same-file constants. A value
// built from any other expression yields "" (unknown), as before.
func tsMCPLiteralText(n *sitter.Node, consts map[string]*sitter.Node, src []byte) string {
	n = resolveTSConst(n, consts, src)
	if n == nil {
		return ""
	}
	switch n.Type() {
	case "binary_expression":
		// "a" + "b" + ...: every operand must itself be a literal, otherwise unknown.
		if op := n.ChildByFieldName("operator"); op == nil || astutil.NodeText(op, src) != "+" {
			return ""
		}
		l := tsMCPLiteralText(n.ChildByFieldName("left"), consts, src)
		r := tsMCPLiteralText(n.ChildByFieldName("right"), consts, src)
		if l == "" || r == "" {
			return ""
		}
		return l + r
	case "string":
		return tsStringLiteralText(n, src)
	case "template_string":
		for i := 0; i < int(n.NamedChildCount()); i++ {
			if n.NamedChild(i).Type() == "template_substitution" {
				return ""
			}
		}
		raw := astutil.NodeText(n, src)
		if len(raw) >= 2 {
			return raw[1 : len(raw)-1]
		}
	}
	return ""
}
