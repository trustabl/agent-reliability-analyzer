package analysis

import (
	"strings"

	sitter "github.com/smacker/go-tree-sitter"

	"github.com/trustabl/trustabl/internal/analysis/astutil"
	"github.com/trustabl/trustabl/internal/models"
)

// smolagents (Hugging Face) Python discovery.
//
// Tools come in two shapes, both emitted as ToolDefs of Kind
// KindSmolagentsTool:
//
//   - a function decorated with the `tool` the smolagents package exports
//     (`from smolagents import tool [as x]`, or `@smolagents.tool` after
//     `import smolagents [as alias]`, or a bare `@tool` after
//     `from smolagents import *` that no other from-import rebinds). The binding must be the last one of that
//     name in the file, so a later `from claude_agent_sdk import tool` still
//     wins (discovery.go resolves that case);
//   - a class that subclasses the smolagents `Tool` (`class X(Tool)` with Tool
//     bound from smolagents, or `smolagents.Tool`). The ToolDef points at the
//     class's `forward` method, the function smolagents runs; Name is the
//     string-literal `name` class attribute (the class name when there is none),
//     VarName the class name, and Description the string-literal `description`
//     class attribute.
//
// Agents are `CodeAgent(...)` and `ToolCallingAgent(...)` calls bound to
// smolagents, emitted as AgentDefs with SDK SDKSmolagents and Class set to the
// constructor's name. All kwargs are captured (`tools`, `model`,
// `additional_authorized_imports`, `executor_type`, `managed_agents`, ...), and
// ResolveEdges resolves tools=[...] to the tools above.
//
// No smolagents rule pack ships, so the scan reports META-001 for a repo that
// uses it. Not modeled: tools loaded at run time (load_tool, Tool.from_space,
// Tool.from_hub, ToolCollection), managed_agents as handoff edges, a tools list
// held in a variable, MultiStepAgent subclasses, and tools defined in another
// file and resolved by name (cross-file resolution follows the usual
// from-import rule in ResolveEdges).

// isSmolagentsModule reports whether mod is the smolagents package or a
// submodule.
func isSmolagentsModule(mod string) bool {
	return mod == "smolagents" || strings.HasPrefix(mod, "smolagents.")
}

// smolagentsAgentClasses are the agent constructors smolagents exports.
var smolagentsAgentClasses = map[string]bool{"CodeAgent": true, "ToolCallingAgent": true}

// smolagentsBinding reports what a callee or decorator name refers to in a file:
// the smolagents name it resolves to, or "" when it is not bound to smolagents.
// A bare name must be bound by the file's last from-import of that name; a
// dotted name must be `<module alias>.<name>`.
func smolagentsBinding(text string, modAliases map[string]string, lastFrom map[string]importBinding) string {
	if dot := strings.LastIndexByte(text, '.'); dot >= 0 {
		if modAliases[text[:dot]] == "*" {
			return text[dot+1:]
		}
		return ""
	}
	if b, ok := lastFrom[text]; ok {
		if isSmolagentsModule(b.module) {
			return b.name
		}
		return ""
	}
	// `from smolagents import *` binds every exported name that no explicit
	// from-import rebinds.
	if modAliases[smolagentsStarKey] != "" {
		return text
	}
	return ""
}

// smolagentsStarKey marks, in the module-alias map, a file that runs
// `from smolagents import *`. It is not a Python identifier, so it cannot
// collide with an alias.
const smolagentsStarKey = "*"

// smolagentsModuleAliases is pyImportAliases for smolagents plus the star-import
// marker. A file that also imports the Claude Agent SDK gets no marker: its bare
// `@tool` stays with the Claude discovery, so one function is not emitted twice.
func smolagentsModuleAliases(pf ParsedFile) map[string]string {
	out := pyImportAliases(pf, isSmolagentsModule)
	if fileImportsClaudeSDK(pf) {
		return out
	}
	astutil.Walk(pf.Tree.RootNode(), func(n *sitter.Node) bool {
		if n.Type() != "import_from_statement" || !isSmolagentsModule(astutil.NodeText(n.ChildByFieldName("module_name"), pf.Source)) {
			return true
		}
		for i := 0; i < int(n.NamedChildCount()); i++ {
			if n.NamedChild(i).Type() == "wildcard_import" {
				out[smolagentsStarKey] = "*"
			}
		}
		return true
	})
	return out
}

// DiscoverSmolagentsTools emits the smolagents tools of every file that imports
// smolagents.
func DiscoverSmolagentsTools(files []ParsedFile) []models.ToolDef {
	var out []models.ToolDef
	for _, pf := range files {
		if pf.Tree == nil {
			continue
		}
		modAliases := smolagentsModuleAliases(pf)
		if len(modAliases) == 0 {
			continue
		}
		lastFrom := buildImportsByFile([]ParsedFile{pf})[pf.RelPath]
		out = append(out, smolagentsToolsInFile(pf, modAliases, lastFrom)...)
	}
	return out
}

func smolagentsToolsInFile(pf ParsedFile, modAliases map[string]string, lastFrom map[string]importBinding) []models.ToolDef {
	var out []models.ToolDef
	astutil.Walk(pf.Tree.RootNode(), func(n *sitter.Node) bool {
		switch n.Type() {
		case "decorated_definition":
			fn := astutil.FunctionDef(n)
			if fn == nil {
				return true
			}
			for _, d := range astutil.Decorators(n) {
				if smolagentsBinding(decoratorCallee(d, pf.Source), modAliases, lastFrom) != "tool" {
					continue
				}
				tool := buildTool(fn, pf, models.KindSmolagentsTool)
				tool.Config = extractDecoratorKwargs(n, pf.Source)
				if use := pythonClaimUse(fn, n, pf.Source); use != "" {
					tool.Facts[models.FactClaimUse] = use
				}
				out = append(out, tool)
				break
			}
		case "class_definition":
			if tool, ok := smolagentsToolClass(n, pf, modAliases, lastFrom); ok {
				out = append(out, tool)
			}
		}
		return true
	})
	return out
}

// smolagentsToolClass builds the ToolDef of a `class X(Tool)` smolagents tool,
// pointing at its forward method. A subclass with no forward method of its own
// is not emitted: there is no body to judge.
func smolagentsToolClass(cls *sitter.Node, pf ParsedFile, modAliases map[string]string, lastFrom map[string]importBinding) (models.ToolDef, bool) {
	supers := cls.ChildByFieldName("superclasses")
	if supers == nil {
		return models.ToolDef{}, false
	}
	isTool := false
	for i := 0; i < int(supers.NamedChildCount()); i++ {
		c := supers.NamedChild(i)
		if c.Type() != "identifier" && c.Type() != "attribute" {
			continue
		}
		if smolagentsBinding(astutil.NodeText(c, pf.Source), modAliases, lastFrom) == "Tool" {
			isTool = true
			break
		}
	}
	if !isTool {
		return models.ToolDef{}, false
	}
	body := cls.ChildByFieldName("body")
	if body == nil {
		return models.ToolDef{}, false
	}
	var forward *sitter.Node
	attrs := map[string]string{}
	for i := 0; i < int(body.NamedChildCount()); i++ {
		c := body.NamedChild(i)
		switch c.Type() {
		case "function_definition", "decorated_definition":
			fn := c
			if c.Type() == "decorated_definition" {
				fn = astutil.FunctionDef(c)
			}
			if fn != nil && astutil.FunctionName(fn, pf.Source) == "forward" {
				forward = fn
			}
		case "expression_statement":
			a := c.NamedChild(0)
			if a == nil || a.Type() != "assignment" {
				continue
			}
			left, right := a.ChildByFieldName("left"), a.ChildByFieldName("right")
			if left == nil || right == nil || left.Type() != "identifier" {
				continue
			}
			if s, ok := pyStringLiteralText(right, pf.Source); ok {
				attrs[astutil.NodeText(left, pf.Source)] = s
			}
		}
	}
	if forward == nil {
		return models.ToolDef{}, false
	}
	className := astutil.NodeText(cls.ChildByFieldName("name"), pf.Source)
	tool := buildTool(forward, pf, models.KindSmolagentsTool)
	tool.Name = className
	if nm := attrs["name"]; nm != "" {
		tool.Name = nm
	}
	tool.VarName = className
	tool.Description = attrs["description"]
	if use := pythonClaimUse(forward, nil, pf.Source); use != "" {
		tool.Facts[models.FactClaimUse] = use
	}
	return tool, true
}

// pyStringLiteralText returns the text of a plain or implicitly concatenated
// string literal with its quotes and prefixes stripped, and false for anything
// else (an f-string with interpolation, a name, a call).
func pyStringLiteralText(n *sitter.Node, src []byte) (string, bool) {
	if n.Type() == "parenthesized_expression" && n.NamedChildCount() == 1 {
		n = n.NamedChild(0)
	}
	var parts []*sitter.Node
	switch n.Type() {
	case "string":
		parts = []*sitter.Node{n}
	case "concatenated_string":
		for i := 0; i < int(n.NamedChildCount()); i++ {
			parts = append(parts, n.NamedChild(i))
		}
	default:
		return "", false
	}
	texts := make([]string, 0, len(parts))
	for _, p := range parts {
		if p.Type() != "string" {
			return "", false
		}
		for i := 0; i < int(p.NamedChildCount()); i++ {
			if p.NamedChild(i).Type() == "interpolation" {
				return "", false
			}
		}
		texts = append(texts, astutil.StripPythonStringLiteral(astutil.NodeText(p, src)))
	}
	return strings.TrimSpace(strings.Join(texts, " ")), true
}

// DiscoverSmolagentsAgents emits one AgentDef per CodeAgent(...) /
// ToolCallingAgent(...) call bound to smolagents.
func DiscoverSmolagentsAgents(files []ParsedFile) []models.AgentDef {
	var out []models.AgentDef
	for _, pf := range files {
		if pf.Tree == nil {
			continue
		}
		modAliases := smolagentsModuleAliases(pf)
		if len(modAliases) == 0 {
			continue
		}
		lastFrom := buildImportsByFile([]ParsedFile{pf})[pf.RelPath]
		astutil.Walk(pf.Tree.RootNode(), func(n *sitter.Node) bool {
			if n.Type() != "call" {
				return true
			}
			class := smolagentsBinding(astutil.NodeText(n.ChildByFieldName("function"), pf.Source), modAliases, lastFrom)
			if !smolagentsAgentClasses[class] {
				return true
			}
			kwargs, opaque := extractCallKwargs(n, pf.Source)
			a := models.AgentDef{
				SDK:      models.SDKSmolagents,
				Class:    class,
				Language: models.LanguagePython,
				Location: models.Location{
					FilePath: pf.RelPath,
					Line:     int(n.StartPoint().Row) + 1,
					EndLine:  int(n.EndPoint().Row) + 1,
				},
				Kwargs: kwargs,
				Opaque: opaque,
			}
			if nm := kwargStringLiteral(kwargs, "name"); nm != "" {
				a.Name = nm
			}
			if p := n.Parent(); p != nil && p.Type() == "assignment" {
				if l := p.ChildByFieldName("left"); l != nil && l.Type() == "identifier" {
					a.VarName = astutil.NodeText(l, pf.Source)
				}
			}
			out = append(out, a)
			return true
		})
	}
	return out
}

// smolagentsToolRefName returns the symbol a smolagents tools=[...] item names:
// the name itself, or the class of a no-argument instantiation (`MyTool()`),
// which resolves to the class tool's VarName. Other calls return "".
func smolagentsToolRefName(item models.Expr) string {
	switch item.Kind {
	case models.ExprNameRef:
		return item.Text
	case models.ExprCall:
		if strings.HasSuffix(item.Text, "()") {
			callee := strings.TrimSuffix(item.Text, "()")
			if callee != "" && !strings.ContainsAny(callee, "(),[] \t\n") {
				return callee
			}
		}
	}
	return ""
}
