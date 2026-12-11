package analysis

import (
	"strings"

	sitter "github.com/smacker/go-tree-sitter"

	"github.com/trustabl/trustabl/internal/analysis/astutil"
	"github.com/trustabl/trustabl/internal/models"
)

// pyDescComputedFact is the same key the TypeScript MCP discovery uses
// (ts_mcp_proper.go): a description is written but cannot be read statically.
// The has_docstring and description_length_lt predicates read it; this file only
// sets it.
const pyDescComputedFact = "description_computed"

// applyPyMCPDescription reads the `description=` keyword of a Python MCP
// registration decorator (`@mcp.tool(description=...)`, `@server.tool(...)`,
// `@x.register_tool(...)`) into the tool.
//
// Precedence follows the MCP Python SDK (FastMCP Tool.from_function):
//
//	func_doc = description or fn.__doc__ or ""
//
// so a non-empty description= wins over the docstring, and an empty or absent one
// falls back to the docstring (already in tool.Description from buildTool).
//
//   - literal text (a string, implicit or `+` concatenation of strings): it replaces the
//     docstring text.
//   - None or an empty literal: the SDK falls back to the docstring; nothing changes.
//   - anything else (a name, a call, an f-string with substitutions): the description is
//     written but unknown. The fact is set; the docstring text is left as it was because
//     which one the SDK ends up using is not knowable.
func applyPyMCPDescription(tool *models.ToolDef, dec *sitter.Node, src []byte) {
	call := pyMCPRegistrationCall(dec, src)
	if call == nil {
		return
	}
	args := call.ChildByFieldName("arguments")
	if args == nil {
		return
	}
	var val *sitter.Node
	for i := 0; i < int(args.NamedChildCount()); i++ {
		a := args.NamedChild(i)
		if a.Type() != "keyword_argument" {
			continue
		}
		if k := a.ChildByFieldName("name"); k != nil && astutil.NodeText(k, src) == "description" {
			val = a.ChildByFieldName("value")
		}
	}
	if val == nil || val.Type() == "none" {
		return
	}
	if text, ok := pyLiteralString(val, src); ok {
		if strings.TrimSpace(text) != "" {
			tool.Description = strings.TrimSpace(text)
		}
		return
	}
	if tool.Facts == nil {
		tool.Facts = map[string]string{}
	}
	tool.Facts[pyDescComputedFact] = "true"
}

// pyMCPRegistrationCall returns the call node of the first decorator that
// kindFromDecorators classifies as an MCP registration, or nil when that decorator
// is not called (`@mcp.tool` bare).
func pyMCPRegistrationCall(dec *sitter.Node, src []byte) *sitter.Node {
	for _, d := range astutil.Decorators(dec) {
		callee := decoratorCallee(d, src)
		last := callee
		if i := strings.LastIndex(callee, "."); i >= 0 {
			last = callee[i+1:]
		}
		if callee != "server.tool" && callee != "mcp.tool" && last != "register_tool" {
			continue
		}
		if e := d.NamedChild(0); e != nil && e.Type() == "call" {
			return e
		}
		return nil
	}
	return nil
}

// pyLiteralString evaluates a Python expression made only of string literals:
// a plain string, adjacent literals (implicit concatenation), or literals joined
// with `+`. An f-string with substitutions, a bytes literal, a name or a call is
// not a literal.
func pyLiteralString(n *sitter.Node, src []byte) (string, bool) {
	if n == nil {
		return "", false
	}
	switch n.Type() {
	case "parenthesized_expression":
		if n.NamedChildCount() == 1 {
			return pyLiteralString(n.NamedChild(0), src)
		}
	case "string":
		// The grammar exposes no content node, so the quotes and prefix are stripped from
		// the raw text. A substitution child (f-string `{}`) means the text is not fixed.
		for i := 0; i < int(n.NamedChildCount()); i++ {
			if n.NamedChild(i).Type() == "interpolation" {
				return "", false
			}
		}
		raw := strings.TrimSpace(astutil.NodeText(n, src))
		cut := strings.IndexAny(raw, "\"'")
		if cut < 0 {
			return "", false
		}
		if strings.ContainsAny(raw[:cut], "bB") {
			return "", false
		}
		raw = raw[cut:]
		for _, q := range []string{`"""`, `'''`, `"`, `'`} {
			if strings.HasPrefix(raw, q) && strings.HasSuffix(raw, q) && len(raw) >= 2*len(q) {
				return raw[len(q) : len(raw)-len(q)], true
			}
		}
		return "", false
	case "concatenated_string":
		var sb strings.Builder
		for i := 0; i < int(n.NamedChildCount()); i++ {
			s, ok := pyLiteralString(n.NamedChild(i), src)
			if !ok {
				return "", false
			}
			sb.WriteString(s)
		}
		return sb.String(), true
	case "binary_operator":
		if op := n.ChildByFieldName("operator"); op == nil || astutil.NodeText(op, src) != "+" {
			return "", false
		}
		l, lok := pyLiteralString(n.ChildByFieldName("left"), src)
		r, rok := pyLiteralString(n.ChildByFieldName("right"), src)
		if lok && rok {
			return l + r, true
		}
	}
	return "", false
}
