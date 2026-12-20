package analysis

import (
	"strings"

	sitter "github.com/smacker/go-tree-sitter"

	"github.com/trustabl/trustabl/internal/analysis/astutil"
	"github.com/trustabl/trustabl/internal/models"
)

// Local name flow inside one Python function, for the tool-scope predicates
// that ask whether a parameter reaches an argument of a call
// (tool_param_reaches_url, call_uses_unnormalized_path_param). It is
// flow-insensitive: a name is followed when any write in the function binds it
// from a value that reads a followed name, wherever the write sits. It follows
// no call into another function except the same-file path validators of
// PathValidators. The taint pass (taint*.go) is stricter and drops a value on a
// guard; these predicates keep their own credit rules instead.

// LocalBinding is one write of plain local names: the names bound and the
// expression they take.
type LocalBinding struct {
	Targets []string
	Value   *sitter.Node
}

// LocalBindings lists the writes of plain names in fn: `x = v`, `a, b = v`,
// `x: T = v`, `x += v`, `(x := v)`, `for x in v` and a comprehension's
// `for x in v`. A write to an attribute or a subscript binds no local name.
func LocalBindings(fn *sitter.Node, src []byte) []LocalBinding {
	var out []LocalBinding
	if fn == nil {
		return out
	}
	astutil.Walk(fn, func(n *sitter.Node) bool {
		var left, right *sitter.Node
		switch n.Type() {
		case "assignment", "augmented_assignment", "for_statement", "for_in_clause":
			left, right = n.ChildByFieldName("left"), n.ChildByFieldName("right")
		case "named_expression":
			left, right = n.ChildByFieldName("name"), n.ChildByFieldName("value")
		default:
			return true
		}
		if left == nil || right == nil {
			return true
		}
		if names := boundNames(left, src); len(names) > 0 {
			out = append(out, LocalBinding{Targets: names, Value: right})
		}
		return true
	})
	return out
}

// boundNames returns the plain names a write target binds.
func boundNames(n *sitter.Node, src []byte) []string {
	switch n.Type() {
	case "identifier":
		return []string{astutil.NodeText(n, src)}
	case "attribute", "subscript":
		return nil
	}
	var out []string
	for i := 0; i < int(n.NamedChildCount()); i++ {
		out = append(out, boundNames(n.NamedChild(i), src)...)
	}
	return out
}

// ValueRefs returns the names n reads as values. These are not reads: the
// attribute name of x.attr (the `path` of os.path.join), the name of a keyword
// argument, the key of a subscript and the arguments of a .get(...) call (a
// lookup yields the table's value, not the key), and the body of a lambda.
func ValueRefs(n *sitter.Node, src []byte) []string {
	var out []string
	valueRefs(n, src, &out, 0)
	return out
}

func valueRefs(n *sitter.Node, src []byte, out *[]string, depth int) {
	if n == nil || depth > taintMaxExprDepth {
		return
	}
	d := depth + 1
	switch n.Type() {
	case "identifier":
		*out = append(*out, astutil.NodeText(n, src))
		return
	case "attribute":
		valueRefs(n.ChildByFieldName("object"), src, out, d)
		return
	case "keyword_argument":
		valueRefs(n.ChildByFieldName("value"), src, out, d)
		return
	case "subscript":
		valueRefs(n.ChildByFieldName("value"), src, out, d)
		return
	case "lambda", "function_definition", "class_definition", "decorated_definition":
		return
	case "call":
		if fn := n.ChildByFieldName("function"); fn != nil && fn.Type() == "attribute" &&
			astutil.NodeText(fn.ChildByFieldName("attribute"), src) == "get" {
			valueRefs(fn.ChildByFieldName("object"), src, out, d)
			return
		}
	}
	for i := 0; i < int(n.NamedChildCount()); i++ {
		valueRefs(n.NamedChild(i), src, out, d)
	}
}

// PropagateNames returns seeds plus every name bound by a binding whose value
// reads a followed name, to a fixed point. A name in blocked is not followed
// further (it was validated), and a binding for which skip returns true binds
// nothing (its value is a sanitizer).
func PropagateNames(bindings []LocalBinding, src []byte, seeds, blocked map[string]bool, skip func(LocalBinding) bool) map[string]bool {
	out := make(map[string]bool, len(seeds))
	for k, v := range seeds {
		if v {
			out[k] = true
		}
	}
	refs := make([][]string, len(bindings))
	for i, b := range bindings {
		if skip != nil && skip(b) {
			continue
		}
		refs[i] = ValueRefs(b.Value, src)
	}
	for changed := true; changed; {
		changed = false
		for i, b := range bindings {
			reads := false
			for _, r := range refs[i] {
				if out[r] && !blocked[r] {
					reads = true
					break
				}
			}
			if !reads {
				continue
			}
			for _, tgt := range b.Targets {
				if !out[tgt] {
					out[tgt] = true
					changed = true
				}
			}
		}
	}
	return out
}

// ToolSourceParams returns the parameters of a Python tool function that carry
// caller-chosen values: the declared parameters (t.ParamNames) minus self and
// cls and minus the parameters the taint pass excludes (context objects, and
// values typed int, float, bool, Literal or an Enum, which cannot carry a host
// or a path).
func ToolSourceParams(t models.ToolDef, fn *sitter.Node, pf ParsedFile) map[string]bool {
	out := map[string]bool{}
	if fn == nil || pf.Tree == nil {
		return out
	}
	declared := map[string]bool{}
	for _, p := range t.ParamNames {
		declared[p] = true
	}
	params := fn.ChildByFieldName("parameters")
	if params == nil {
		return out
	}
	fc := &taintFileCtx{enums: collectPyEnums(pf.Tree.RootNode(), pf.Source)}
	for i := 0; i < int(params.NamedChildCount()); i++ {
		name, ann, def := pyParam(params.NamedChild(i), pf.Source)
		if name == "" || name == "self" || name == "cls" || !declared[name] {
			continue
		}
		if pyParamExcluded(name, ann, def, fc) {
			continue
		}
		out[name] = true
	}
	return out
}

// ToolParamReachesHTTPURL reports whether a caller-chosen parameter of a Python
// tool (ToolSourceParams) reaches the URL of an HTTP call in the tool's own
// function, directly or through local names bound from it (LocalBindings). The
// URL is the first positional argument (the second for a .request(method, url)
// call), the url= keyword, or base_url= on an httpx client constructor. A URL
// built only from module constants, environment or settings values does not
// count, and neither does a tool with no such parameter.
func ToolParamReachesHTTPURL(t models.ToolDef, pf ParsedFile) bool {
	if t.Language != models.LanguagePython {
		return false
	}
	fn := FindFunctionNode(t, pf)
	if fn == nil {
		return false
	}
	seeds := ToolSourceParams(t, fn, pf)
	if len(seeds) == 0 {
		return false
	}
	followed := PropagateNames(LocalBindings(fn, pf.Source), pf.Source, seeds, nil, nil)
	aliases := ResolveClientAliases(fn, pf.Source)
	found := false
	astutil.Walk(fn, func(n *sitter.Node) bool {
		if found {
			return false
		}
		if n.Type() != "call" {
			return true
		}
		callee, ok := IsHTTPCallNode(n, pf.Source, aliases)
		if !ok {
			return true
		}
		for _, arg := range httpURLArgs(n, callee, pf.Source) {
			for _, r := range ValueRefs(arg, pf.Source) {
				if followed[r] {
					found = true
					return false
				}
			}
		}
		return true
	})
	return found
}

// httpURLArgs returns the argument nodes of an HTTP call that hold its URL.
func httpURLArgs(call *sitter.Node, callee string, src []byte) []*sitter.Node {
	pos, kw := pyCallArgs(call, src)
	var out []*sitter.Node
	switch {
	case callee == "httpx.Client" || callee == "httpx.AsyncClient":
		if v := kw["base_url"]; v != nil {
			out = append(out, v)
		}
	case lastSegment(callee) == "request":
		if len(pos) > 1 {
			out = append(out, pos[1])
		}
	default:
		if len(pos) > 0 {
			out = append(out, pos[0])
		}
	}
	if v := kw["url"]; v != nil {
		out = append(out, v)
	}
	return out
}

// pyPurePathFuncs compute a path string and do no file I/O. They are not path
// sinks for call_uses_unnormalized_path_param, even though they match its
// `os.` callee prefix: the value they return is followed instead.
var pyPurePathFuncs = map[string]bool{
	"os.path.join": true, "os.path.basename": true, "os.path.dirname": true, "os.path.split": true,
	"os.path.splitext": true, "os.path.splitdrive": true, "os.path.normpath": true, "os.path.normcase": true,
	"os.path.abspath": true, "os.path.realpath": true, "os.path.relpath": true, "os.path.commonpath": true,
	"os.path.commonprefix": true, "os.path.expanduser": true, "os.path.expandvars": true, "os.path.isabs": true,
	"os.fspath": true, "os.fsencode": true, "os.fsdecode": true,
}

// IsPurePathFunc reports whether a Python callee only computes a path string.
func IsPurePathFunc(callee string) bool { return pyPurePathFuncs[callee] }

// PathNormalizeSubject returns the expression a call normalizes: the first
// argument of realpath / os.path.realpath, or the receiver of <x>.resolve(...).
func PathNormalizeSubject(call *sitter.Node, src []byte) *sitter.Node {
	fn := call.ChildByFieldName("function")
	if fn == nil {
		return nil
	}
	c := astutil.NodeText(fn, src)
	if c == "realpath" || c == "os.path.realpath" {
		if pos, _ := pyCallArgs(call, src); len(pos) > 0 {
			return pos[0]
		}
		return nil
	}
	if fn.Type() == "attribute" && astutil.NodeText(fn.ChildByFieldName("attribute"), src) == "resolve" {
		return fn.ChildByFieldName("object")
	}
	return nil
}

// pathContainmentMethods and pathContainmentFuncs are the root-containment
// checks that, next to a normalization, make a function a path validator.
var (
	pathContainmentMethods = map[string]bool{"startswith": true, "is_relative_to": true, "relative_to": true}
	pathContainmentFuncs   = map[string]bool{"commonpath": true, "os.path.commonpath": true}
)

// SameFileCallee returns the name of the same-file function a call targets
// (helper(...), self.helper(...) or cls.helper(...)), or "".
func SameFileCallee(call *sitter.Node, src []byte) string {
	fn := call.ChildByFieldName("function")
	if fn == nil {
		return ""
	}
	switch fn.Type() {
	case "identifier":
		return astutil.NodeText(fn, src)
	case "attribute":
		obj := fn.ChildByFieldName("object")
		if obj != nil && obj.Type() == "identifier" {
			if o := astutil.NodeText(obj, src); o == "self" || o == "cls" {
				return astutil.NodeText(fn.ChildByFieldName("attribute"), src)
			}
		}
	}
	return ""
}

// PathValidators returns the names of the functions in the file that validate
// a path: the body checks a normalized value (a realpath or .resolve() call, or
// a name bound from one) against a root with startswith, is_relative_to,
// relative_to or commonpath (CheckedPathNames), or calls such a function of the
// same file. A normalization with no root check does not count, and a
// startswith on some other value (a file-name filter) does not count.
// Cross-file helpers are not followed.
func PathValidators(pf ParsedFile) map[string]bool {
	out := map[string]bool{}
	if pf.Tree == nil {
		return out
	}
	defs := map[string]*sitter.Node{}
	var names []string
	for _, fn := range astutil.FindAll(pf.Tree.RootNode(), "function_definition") {
		name := astutil.FunctionName(fn, pf.Source)
		if name == "" {
			continue
		}
		if _, dup := defs[name]; !dup {
			defs[name] = fn
			names = append(names, name)
		}
	}
	calls := map[string][]string{}
	for _, name := range names {
		def := defs[name]
		if _, checks := CheckedPathNames(def, pf.Source); checks {
			out[name] = true
		}
		astutil.Walk(def, func(n *sitter.Node) bool {
			if n.Type() == "call" {
				if h := SameFileCallee(n, pf.Source); h != "" && h != name && defs[h] != nil {
					calls[name] = append(calls[name], h)
				}
			}
			return true
		})
	}
	for changed := true; changed; {
		changed = false
		for _, name := range names {
			if out[name] {
				continue
			}
			for _, h := range calls[name] {
				if out[h] {
					out[name] = true
					changed = true
					break
				}
			}
		}
	}
	return out
}

// CheckedPathNames returns the names one function body validates in place: a
// name bound from a normalization (realpath / .resolve(), possibly wrapped in
// str(), os.fspath() or Path()) that a root-containment check reads
// (startswith, is_relative_to, relative_to, commonpath), and every name read
// inside the subject of a normalization that is checked, either through such a
// bound name or inline (`os.path.realpath(p).startswith(root)`). checks reports
// whether the body holds any such check. A normalization that no containment
// check reads validates nothing: realpath and .resolve() only canonicalize, so a
// `..` or an absolute path still escapes the root.
func CheckedPathNames(def *sitter.Node, src []byte) (names map[string]bool, checks bool) {
	names = map[string]bool{}
	if def == nil {
		return names, false
	}
	normSubject := map[string]*sitter.Node{}
	for _, b := range LocalBindings(def, src) {
		if call := PathNormalizingCall(b.Value, src); call != nil {
			for _, tgt := range b.Targets {
				normSubject[tgt] = PathNormalizeSubject(call, src)
			}
		}
	}
	addSubject := func(subj *sitter.Node) {
		if subj == nil {
			return
		}
		for _, r := range ValueRefs(subj, src) {
			names[r] = true
		}
	}
	// covers marks what a containment check over n validates.
	covers := func(n *sitter.Node) {
		if n == nil {
			return
		}
		for _, r := range ValueRefs(n, src) {
			if subj, ok := normSubject[r]; ok {
				names[r] = true
				addSubject(subj)
				checks = true
			}
		}
		astutil.Walk(n, func(c *sitter.Node) bool {
			if c.Type() == "call" {
				if subj := PathNormalizeSubject(c, src); subj != nil {
					addSubject(subj)
					checks = true
				}
			}
			return true
		})
	}
	astutil.Walk(def, func(n *sitter.Node) bool {
		if n.Type() != "call" {
			return true
		}
		fn := n.ChildByFieldName("function")
		if fn == nil {
			return true
		}
		c := astutil.NodeText(fn, src)
		switch {
		case pathContainmentFuncs[c]:
			covers(n.ChildByFieldName("arguments"))
		case fn.Type() == "attribute" && pathContainmentMethods[lastSegment(c)]:
			covers(fn.ChildByFieldName("object"))
		}
		return true
	})
	return names, checks
}

// pathWrapperFuncs return their single argument as a path or string; a
// normalization or validator call wrapped in one still yields a checked path.
var pathWrapperFuncs = map[string]bool{"str": true, "os.fspath": true, "Path": true, "pathlib.Path": true}

// unwrapPathCall strips await, parentheses and single-argument str() /
// os.fspath() / Path() wrappers from v and returns the call underneath, or nil.
func unwrapPathCall(v *sitter.Node, src []byte) *sitter.Node {
	for v != nil {
		switch v.Type() {
		case "await", "parenthesized_expression":
			if v.NamedChildCount() == 0 {
				return nil
			}
			v = v.NamedChild(int(v.NamedChildCount()) - 1)
			continue
		case "call":
			fn := v.ChildByFieldName("function")
			if fn == nil || !pathWrapperFuncs[strings.TrimSpace(astutil.NodeText(fn, src))] {
				return v
			}
			pos, _ := pyCallArgs(v, src)
			if len(pos) != 1 {
				return v
			}
			v = pos[0]
			continue
		}
		return nil
	}
	return nil
}

// PathNormalizingCall returns the realpath / .resolve() call an expression
// yields (possibly awaited, parenthesized or wrapped in str(), os.fspath() or
// Path()), or nil.
func PathNormalizingCall(v *sitter.Node, src []byte) *sitter.Node {
	if call := unwrapPathCall(v, src); call != nil && PathNormalizeSubject(call, src) != nil {
		return call
	}
	return nil
}

// IsPathValidatingValue reports whether an expression yields a validated path:
// a call to a same-file validator (PathValidators), possibly awaited,
// parenthesized or wrapped in str(), os.fspath() or Path(). A bare realpath or
// .resolve() is not validating; CheckedPathNames credits one only when a root
// check reads it.
func IsPathValidatingValue(v *sitter.Node, src []byte, validators map[string]bool) bool {
	call := unwrapPathCall(v, src)
	if call == nil {
		return false
	}
	h := SameFileCallee(call, src)
	return h != "" && validators[h]
}
