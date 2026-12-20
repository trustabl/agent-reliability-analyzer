package analysis

import (
	"sort"
	"strings"

	sitter "github.com/smacker/go-tree-sitter"

	"github.com/trustabl/trustabl/internal/analysis/astutil"
	"github.com/trustabl/trustabl/internal/models"
)

// Gradio MCP server discovery (Python).
//
// A Gradio app launched with `launch(mcp_server=True)` serves an MCP server
// beside its web UI: every API endpoint of the app becomes an MCP tool, named
// after the endpoint, described by the function's docstring, and typed by its
// parameter annotations. The functions behind those endpoints are therefore MCP
// tool handlers, and this pass emits each one as a ToolDef of Kind KindMCPTool,
// so the mcp/ pack's Python tool rules judge them the way they judge a
// `@mcp.tool` handler.
//
// The registration kwarg is recorded in ToolDef.Config as
// `mcp_server: True`. No FastMCP decorator takes that keyword, so a rule can
// tell a Gradio tool apart (MCP-023 does: Gradio serves MCP over HTTP, so a
// print in the handler cannot corrupt a stdio transport).
//
// What counts as an endpoint function, in a file that imports gradio and holds a
// `.launch(...)` call with a literal `mcp_server=True`:
//
//   - the fn of gr.Interface / gr.ChatInterface (first positional or fn=);
//   - the fn of gr.api(...);
//   - the fn of an event listener call `<component>.<event>(fn, ...)` or
//     `<component>.<event>(fn=...)` for the Gradio event names in
//     gradioEventNames, and of gr.on(triggers, fn) / gr.on(fn=...);
//   - a function decorated with `@<component>.<event>(...)` or `@gr.on(...)`.
//
// An endpoint marked `api_name=False`, `show_api=False` or
// `api_visibility="private"` / `"undocumented"` is not listed as a tool and is
// skipped. Only a bare name that resolves to a function defined at module level
// in the same file (including inside a `with gr.Blocks()` block) is emitted;
// lambdas, methods, imported functions and partials are not resolved.
//
// Limits: the launch call and the endpoint wiring must be in the same file; an
// app launched from another module, the GRADIO_MCP_SERVER environment variable,
// gr.TabbedInterface built from Interfaces defined in another file, and
// `gr.load(...)` of a remote Space are not judged. The pass does not tell two
// apps in one file apart: when any launch in the file turns the MCP server on,
// every endpoint in the file is treated as a tool.

// GradioMCPServerConfigKey is the ToolDef.Config key a Gradio MCP tool carries.
const GradioMCPServerConfigKey = "mcp_server"

// gradioEventNames are the Gradio event-listener methods that register an API
// endpoint. Matched on the attribute name of a call in a gradio-importing file
// that launches an MCP server, and only when the listener's fn resolves to a
// same-file function, so an unrelated `.select(...)` that passes a lambda or a
// value is never claimed.
var gradioEventNames = map[string]bool{
	"click": true, "double_click": true, "submit": true, "change": true,
	"input": true, "upload": true, "select": true, "release": true,
	"blur": true, "focus": true, "stream": true, "load": true,
	"clear": true, "then": true, "success": true, "like": true,
	"edit": true, "retry": true, "undo": true, "tick": true,
	"apply": true, "key_up": true, "play": true, "pause": true,
	"stop": true, "end": true, "start_recording": true,
	"stop_recording": true, "download": true, "copy": true,
	"expand": true, "collapse": true, "delete": true, "option_select": true,
}

// isGradioModule reports whether mod is the gradio package or a submodule.
func isGradioModule(mod string) bool {
	return mod == "gradio" || strings.HasPrefix(mod, "gradio.")
}

// pyResolvedName returns the name a callee text refers to in the module the
// aliases were built for: "gr.Interface" with gr bound to the module gives
// "Interface"; "Interface" bound by a from-import gives "Interface". It returns
// "" when the callee is not bound to that module.
func pyResolvedName(callee string, aliases map[string]string) string {
	if callee == "" {
		return ""
	}
	if dot := strings.LastIndexByte(callee, '.'); dot >= 0 {
		if aliases[callee[:dot]] == "*" {
			return callee[dot+1:]
		}
		return ""
	}
	if v, ok := aliases[callee]; ok && v != "*" {
		return v
	}
	return ""
}

// DiscoverGradioMCPTools emits one KindMCPTool ToolDef per distinct function a
// Gradio app exposes as an MCP tool (see the file comment).
func DiscoverGradioMCPTools(files []ParsedFile) []models.ToolDef {
	var out []models.ToolDef
	for _, pf := range files {
		if pf.Tree == nil {
			continue
		}
		aliases := pyImportAliases(pf, isGradioModule)
		if len(aliases) == 0 || !fileLaunchesGradioMCP(pf) {
			continue
		}
		out = append(out, gradioMCPToolsInFile(pf, aliases)...)
	}
	return out
}

// fileLaunchesGradioMCP reports whether pf holds a `<x>.launch(...)` call whose
// mcp_server keyword is the literal True.
func fileLaunchesGradioMCP(pf ParsedFile) bool {
	found := false
	astutil.Walk(pf.Tree.RootNode(), func(n *sitter.Node) bool {
		if found {
			return false
		}
		if n.Type() != "call" {
			return true
		}
		fn := n.ChildByFieldName("function")
		if fn == nil || fn.Type() != "attribute" ||
			astutil.NodeText(fn.ChildByFieldName("attribute"), pf.Source) != "launch" {
			return true
		}
		if v := kwargValueNode(n, "mcp_server", pf.Source); v != nil && v.Type() == "true" {
			found = true
			return false
		}
		return true
	})
	return found
}

// moduleLevelFunctions maps the names of functions defined at module level to
// their definition nodes, looking inside with / if / try blocks (a Gradio
// Blocks app often defines its handlers inside `with gr.Blocks() as demo:`) but
// not inside classes or other functions. A decorated function maps to its
// function_definition. The first definition of a name wins.
func moduleLevelFunctions(root *sitter.Node, src []byte) map[string]*sitter.Node {
	out := map[string]*sitter.Node{}
	var visit func(n *sitter.Node)
	visit = func(n *sitter.Node) {
		for i := 0; i < int(n.NamedChildCount()); i++ {
			c := n.NamedChild(i)
			switch c.Type() {
			case "function_definition":
				if name := astutil.FunctionName(c, src); name != "" {
					if _, ok := out[name]; !ok {
						out[name] = c
					}
				}
			case "decorated_definition":
				if fn := astutil.FunctionDef(c); fn != nil {
					if name := astutil.FunctionName(fn, src); name != "" {
						if _, ok := out[name]; !ok {
							out[name] = fn
						}
					}
				}
			case "class_definition":
				// Methods are not module-level functions.
			default:
				visit(c)
			}
		}
	}
	visit(root)
	return out
}

// gradioEndpointHidden reports whether an endpoint call opts out of the API
// listing that the MCP tool list is built from.
func gradioEndpointHidden(call *sitter.Node, src []byte) bool {
	if v := kwargValueNode(call, "api_name", src); v != nil && v.Type() == "false" {
		return true
	}
	if v := kwargValueNode(call, "show_api", src); v != nil && v.Type() == "false" {
		return true
	}
	if v := kwargValueNode(call, "api_visibility", src); v != nil {
		s := strings.Trim(astutil.NodeText(v, src), `"'`)
		if s == "private" || s == "undocumented" {
			return true
		}
	}
	return false
}

// gradioEndpointFn returns the node naming the endpoint function of a Gradio
// call, or nil when the call is not an endpoint registration. For gr.on the
// function is the second positional argument (the first is the trigger list).
func gradioEndpointFn(call *sitter.Node, src []byte, aliases map[string]string) *sitter.Node {
	fnNode := call.ChildByFieldName("function")
	if fnNode == nil {
		return nil
	}
	callee := astutil.NodeText(fnNode, src)
	pos := -1
	switch pyResolvedName(callee, aliases) {
	case "Interface", "ChatInterface", "api":
		pos = 0
	case "on":
		pos = 1
	default:
		if fnNode.Type() == "attribute" &&
			gradioEventNames[astutil.NodeText(fnNode.ChildByFieldName("attribute"), src)] {
			pos = 0
		}
	}
	if pos < 0 {
		return nil
	}
	if v := kwargValueNode(call, "fn", src); v != nil {
		return v
	}
	return positionalArgNode(call, pos)
}

// gradioDecoratorIsEndpoint reports whether a decorator registers the function
// it decorates as a Gradio endpoint: `@<component>.<event>(...)` or
// `@gr.on(...)`. A decorator with no call (`@btn.click`) is not Gradio's form
// and is not counted.
func gradioDecoratorIsEndpoint(d *sitter.Node, src []byte, aliases map[string]string) bool {
	expr := d.NamedChild(0)
	if expr == nil || expr.Type() != "call" {
		return false
	}
	if gradioEndpointHidden(expr, src) {
		return false
	}
	fnNode := expr.ChildByFieldName("function")
	if fnNode == nil {
		return false
	}
	if pyResolvedName(astutil.NodeText(fnNode, src), aliases) == "on" {
		return true
	}
	return fnNode.Type() == "attribute" &&
		gradioEventNames[astutil.NodeText(fnNode.ChildByFieldName("attribute"), src)]
}

func gradioMCPToolsInFile(pf ParsedFile, aliases map[string]string) []models.ToolDef {
	root := pf.Tree.RootNode()
	funcs := moduleLevelFunctions(root, pf.Source)
	if len(funcs) == 0 {
		return nil
	}
	exposed := map[*sitter.Node]bool{}
	astutil.Walk(root, func(n *sitter.Node) bool {
		switch n.Type() {
		case "call":
			ref := gradioEndpointFn(n, pf.Source, aliases)
			if ref == nil || ref.Type() != "identifier" || gradioEndpointHidden(n, pf.Source) {
				return true
			}
			if def := funcs[astutil.NodeText(ref, pf.Source)]; def != nil {
				exposed[def] = true
			}
		case "decorated_definition":
			fn := astutil.FunctionDef(n)
			if fn == nil || funcs[astutil.FunctionName(fn, pf.Source)] != fn {
				return true
			}
			for _, d := range astutil.Decorators(n) {
				if gradioDecoratorIsEndpoint(d, pf.Source, aliases) {
					exposed[fn] = true
					break
				}
			}
		}
		return true
	})
	var out []models.ToolDef
	for _, def := range funcs {
		if !exposed[def] {
			continue
		}
		tool := buildTool(def, pf, models.KindMCPTool)
		tool.Config = map[string]string{GradioMCPServerConfigKey: "True"}
		if use := pythonClaimUse(def, nil, pf.Source); use != "" {
			tool.Facts[models.FactClaimUse] = use
		}
		out = append(out, tool)
	}
	// Map iteration above is unordered; the scanner re-sorts every tool, but keep
	// this pass deterministic on its own for direct callers and tests.
	sort.Slice(out, func(i, j int) bool {
		if out[i].Line != out[j].Line {
			return out[i].Line < out[j].Line
		}
		return out[i].Name < out[j].Name
	})
	return out
}
