package analysis

import (
	"strings"

	sitter "github.com/smacker/go-tree-sitter"

	"github.com/trustabl/trustabl/internal/analysis/astutil"
	"github.com/trustabl/trustabl/internal/models"
)

// FindFunctionNode locates the function_definition node for a tool inside its
// parsed file. Detectors and rule predicates carry only positions; storing
// nodes in ToolDef would couple JSON serialization to tree-sitter internals.
//
// Matching is primarily by START LINE, which uniquely identifies a
// function_definition (two defs cannot begin on the same line). The tool Name is
// used only as a tie-break/confirmation when it matches the def's name; when a
// tool was registered under a name= override that differs from the function name
// (e.g. AutoGen register_function(fn, name="x") or a LangChain factory name=),
// the line still resolves the body so the body-scan predicates (has_shell_call,
// has_code_exec_call, has_dynamic_url_call, call_without_kwarg) keep working. A
// line-only fallback cannot misfire: the line is unique, and a non-zero
// disagreement on name does not point at a different function.
func FindFunctionNode(t models.ToolDef, pf ParsedFile) *sitter.Node {
	if pf.Tree == nil {
		return nil
	}
	var lineMatch *sitter.Node
	astutil.Walk(pf.Tree.RootNode(), func(n *sitter.Node) bool {
		if n.Type() != "function_definition" {
			return true
		}
		if astutil.NodeLine(n) != t.Line {
			return true
		}
		// Same line: an exact name match is the confident hit; return it. A
		// name mismatch (name= override) still resolves via the line, recorded
		// as a fallback in case no exact-name def shares this line.
		if astutil.FunctionName(n, pf.Source) == t.Name {
			lineMatch = n
			return false
		}
		if lineMatch == nil {
			lineMatch = n
		}
		return true
	})
	return lineMatch
}

// IsHTTPCall returns true if the literal callee text matches a known HTTP
// client function. This is the direct-call check; aliased session calls
// (e.g. `s.get(...)` where `s = requests.Session()`) are resolved by
// IsHTTPCallNode, which delegates here for the direct case.
func IsHTTPCall(callee string) bool {
	switch callee {
	case "requests.get", "requests.post", "requests.put", "requests.delete",
		"requests.patch", "requests.head", "requests.request",
		"requests.Session.get", "requests.Session.post",
		"httpx.get", "httpx.post", "httpx.put", "httpx.delete",
		"httpx.patch", "httpx.head", "httpx.request",
		"httpx.AsyncClient", "httpx.Client",
		"urllib.request.urlopen", "aiohttp.ClientSession.get",
		"aiohttp.ClientSession.post":
		return true
	}
	return false
}

// clientConstructorModule returns the canonical receiver prefix for an HTTP
// client constructor callee text, or "" if the callee is not a recognized
// client constructor. Single source of truth for the recognized client set.
//
// The return value is the prefix that IsHTTPCallNode prepends to an aliased
// method call (alias.get -> "<prefix>.get"), so it MUST be the prefix the rule
// callee lists are written against. For requests/httpx the module name is the
// receiver prefix (requests.get, httpx.get). For aiohttp the call surface lives
// on ClientSession, so the prefix is "aiohttp.ClientSession" — yielding
// aiohttp.ClientSession.get, which is what IsHTTPCall recognizes. Returning a
// bare "aiohttp" would produce the unmatchable "aiohttp.get".
func clientConstructorModule(calleeText string) string {
	switch calleeText {
	// requests.session (lowercase) is the library's legacy factory function,
	// equivalent to requests.Session(); both are real and in use.
	case "requests.Session", "requests.session":
		return "requests"
	case "httpx.Client", "httpx.AsyncClient":
		return "httpx"
	case "aiohttp.ClientSession":
		return "aiohttp.ClientSession"
	}
	return ""
}

// ResolveClientAliases walks a function body and returns a map of
// local-variable name -> canonical receiver prefix ("requests", "httpx",
// "aiohttp.ClientSession") for variables bound to a recognized client
// constructor, via either assignment (s = requests.Session()) or a with-binding
// (with httpx.Client() as c:). Same-function scope only — instance attributes
// (self.client) and cross-function/module aliases are intentionally NOT
// resolved, with one exception: a self.<attr> client assigned once in __init__
// of the method's own class (ResolveSelfClients), returned under the key
// "self.<attr>". Best-effort heuristic: last write wins on reassignment.
func ResolveClientAliases(fn *sitter.Node, src []byte) map[string]string {
	out := map[string]string{}
	for k, c := range resolveLocalClients(fn, src) {
		out[k] = c.module
	}
	// self.<attr> clients built once in the enclosing class's __init__ (same
	// class only; see ResolveSelfClients). Keys carry the "self." prefix.
	for k, c := range ResolveSelfClients(fn, src) {
		out[k] = c.Module
	}
	return out
}

// localClient is a function-local variable bound to a client constructor call.
type localClient struct {
	module string
	ctor   *sitter.Node
}

// resolveLocalClients is the walk behind ResolveClientAliases: variable name ->
// canonical module and the constructor call node that bound it.
func resolveLocalClients(fn *sitter.Node, src []byte) map[string]localClient {
	out := map[string]localClient{}
	if fn == nil {
		return out
	}
	astutil.Walk(fn, func(n *sitter.Node) bool {
		switch n.Type() {
		case "assignment":
			left := n.ChildByFieldName("left")
			right := n.ChildByFieldName("right")
			if left == nil || left.Type() != "identifier" {
				return true
			}
			name := astutil.NodeText(left, src)
			if right == nil || right.Type() != "call" {
				delete(out, name) // rebound to a non-call: clear any prior alias
				return true
			}
			callee := right.ChildByFieldName("function")
			if callee == nil {
				delete(out, name)
				return true
			}
			if mod := clientConstructorModule(astutil.NodeText(callee, src)); mod != "" {
				out[name] = localClient{module: mod, ctor: right}
			} else {
				delete(out, name) // rebound to a non-client call
			}
		case "with_statement":
			resolveWithAliases(n, src, out)
		}
		return true
	})
	return out
}

// BoundedTimeoutClients returns the receivers (a local variable name, or
// "self.<attr>") whose constructor sets a client-level timeout: a timeout= other
// than None, or a ** spread that may carry one. A call through such a client
// that sets no timeout of its own is bounded by the client.
func BoundedTimeoutClients(fn *sitter.Node, src []byte) map[string]bool {
	out := map[string]bool{}
	for k, c := range resolveLocalClients(fn, src) {
		if ctorHasTimeout(c.ctor, src) {
			out[k] = true
		}
	}
	for k, c := range ResolveSelfClients(fn, src) {
		if c.TimeoutBounded {
			out[k] = true
		}
	}
	return out
}

// resolveWithAliases handles `with <client constructor>() as name:` bindings,
// mirroring the traversal in collectWithStatementMCPAliases (mcp_servers.go).
func resolveWithAliases(with *sitter.Node, src []byte, out map[string]localClient) {
	for i := 0; i < int(with.NamedChildCount()); i++ {
		clause := with.NamedChild(i)
		if clause.Type() != "with_clause" {
			continue
		}
		for j := 0; j < int(clause.NamedChildCount()); j++ {
			item := clause.NamedChild(j)
			if item.Type() != "with_item" {
				continue
			}
			value := item.ChildByFieldName("value")
			if value == nil || value.Type() != "as_pattern" {
				continue
			}
			callNode := value.NamedChild(0)
			aliasField := value.ChildByFieldName("alias")
			if callNode == nil || aliasField == nil || callNode.Type() != "call" {
				continue
			}
			aliasNode := aliasField
			if aliasField.NamedChildCount() > 0 {
				aliasNode = aliasField.NamedChild(0)
			}
			callee := callNode.ChildByFieldName("function")
			if callee == nil {
				continue
			}
			if mod := clientConstructorModule(astutil.NodeText(callee, src)); mod != "" {
				out[astutil.NodeText(aliasNode, src)] = localClient{module: mod, ctor: callNode}
			}
		}
	}
}

// IsHTTPCallNode resolves a call node to its canonical HTTP callee, handling
// both direct calls (requests.get -> "requests.get") and aliased attribute
// calls (s.get where aliases["s"]=="requests" -> "requests.get"). Returns the
// canonical callee text and true if it is a recognized HTTP call. The
// canonical string is what rule `callees` lists are written against
// (requests.get, httpx.post, ...).
func IsHTTPCallNode(call *sitter.Node, src []byte, aliases map[string]string) (string, bool) {
	if call == nil {
		return "", false
	}
	fn := call.ChildByFieldName("function")
	if fn == nil {
		return "", false
	}
	calleeText := astutil.NodeText(fn, src)

	// Direct call (requests.get, httpx.post, urllib.request.urlopen, ...).
	if IsHTTPCall(calleeText) {
		return calleeText, true
	}

	// Aliased attribute call: <ident>.<method> where <ident> is a known client
	// alias. Canonicalize to <module>.<method>.
	if fn.Type() == "attribute" {
		obj := fn.ChildByFieldName("object")
		attr := fn.ChildByFieldName("attribute")
		if obj != nil && (obj.Type() == "identifier" || obj.Type() == "attribute") && attr != nil {
			if mod, ok := aliases[astutil.NodeText(obj, src)]; ok {
				method := astutil.NodeText(attr, src)
				// A self.<attr> client resolves only for request verbs.
				if obj.Type() == "attribute" && !selfClientHTTPMethods[method] {
					return "", false
				}
				return mod + "." + method, true
			}
		}
	}
	return "", false
}

// IsPathishParam returns true if a parameter name is clearly path-like.
// Uses word-boundary logic to avoid matching names like "editor_id" or
// "directory_service_url" that merely contain the substring.
func IsPathishParam(name string) bool {
	lower := strings.ToLower(name)
	switch lower {
	case "path", "file", "filename", "filepath", "dir", "directory":
		return true
	}
	return strings.HasSuffix(lower, "_path") ||
		strings.HasSuffix(lower, "_file") ||
		strings.HasSuffix(lower, "_dir") ||
		strings.HasSuffix(lower, "_directory") ||
		strings.HasPrefix(lower, "file_") ||
		strings.HasPrefix(lower, "path_")
}

// URLArgSchemePinned reports whether a dynamic URL argument starts with a
// literal https:// prefix, so the scheme is fixed regardless of the value
// substituted after it. Recognized shapes (Python and TS/JS grammars):
// an f-string / template string whose text begins "https://", a
// concatenation or %-format whose leftmost operand does, and a
// "https://...{}".format(x) call. Anything else (identifier, attribute, call
// result, http:// prefix) is treated as unpinned. Heuristic: a prefix built on
// an earlier line and passed by identifier is not seen.
func URLArgSchemePinned(arg *sitter.Node, src []byte) bool {
	if arg == nil {
		return false
	}
	switch arg.Type() {
	case "string", "template_string", "concatenated_string":
		return literalStartsWithHTTPS(astutil.NodeText(arg, src))
	case "binary_operator", "binary_expression":
		return URLArgSchemePinned(arg.ChildByFieldName("left"), src)
	case "parenthesized_expression":
		if arg.NamedChildCount() > 0 {
			return URLArgSchemePinned(arg.NamedChild(0), src)
		}
	case "call":
		fn := arg.ChildByFieldName("function")
		if fn != nil && fn.Type() == "attribute" {
			if attr := fn.ChildByFieldName("attribute"); attr != nil && astutil.NodeText(attr, src) == "format" {
				return URLArgSchemePinned(fn.ChildByFieldName("object"), src)
			}
		}
	}
	return false
}

// literalStartsWithHTTPS strips a Python string prefix (f/r/b/u) and the
// opening quote(s) or backtick, then checks for a case-insensitive "https://".
func literalStartsWithHTTPS(text string) bool {
	text = strings.ToLower(text)
	i := 0
	for i < len(text) && strings.IndexByte("frbu", text[i]) >= 0 {
		i++
	}
	if i >= len(text) || strings.IndexByte("\"'`", text[i]) < 0 {
		return false
	}
	return strings.HasPrefix(strings.TrimLeft(text[i:], "\"'`"), "https://")
}
