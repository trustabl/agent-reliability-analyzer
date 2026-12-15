package analysis

import (
	sitter "github.com/smacker/go-tree-sitter"

	"github.com/trustabl/trustabl/internal/analysis/astutil"
)

// SelfClient describes a `self.<attr>` HTTP client resolved from __init__.
type SelfClient struct {
	// Module is the canonical receiver prefix (see clientConstructorModule).
	Module string
	// Ctor is the constructor call node in __init__.
	Ctor *sitter.Node
	// Init is the __init__ function_definition that builds the client.
	Init *sitter.Node
	// TimeoutBounded is true when the constructor sets a client-level timeout
	// (a non-None timeout= kwarg, or a ** spread that may carry one).
	TimeoutBounded bool
}

// selfClientHTTPMethods are the methods resolved through a self.<attr> client.
// Narrower than the local-alias path on purpose: for a client held on the
// instance, only request verbs count, so helpers such as set_cookie(name, ...)
// or build_request(...) are not read as HTTP calls with a dynamic URL.
var selfClientHTTPMethods = map[string]bool{
	"get": true, "post": true, "put": true, "delete": true,
	"patch": true, "head": true, "options": true, "request": true,
}

// ResolveSelfClients resolves `self.<attr>` receivers to HTTP client types for a
// method fn. The result is keyed by the receiver text ("self.client").
//
// An attribute resolves only when ALL of these hold, so a guess never becomes a
// fact:
//   - fn is a method (first parameter `self`) directly inside a class;
//   - the class has exactly one __init__, and its direct body (not inside
//     if/try/for/while/with) assigns self.<attr> from a known client constructor
//     (same literal-callee match as clientConstructorModule);
//   - self.<attr> is bound nowhere else in the class: no other assignment,
//     augmented assignment, annotated assignment, tuple/for/with target, del, in
//     any method, and no setattr(self, ...) call anywhere in the class.
//
// Same class only: no inheritance, no other classes, no other files. Aliased
// imports (from httpx import Client as C) are not matched, as for local clients.
func ResolveSelfClients(fn *sitter.Node, src []byte) map[string]SelfClient {
	cls := methodClass(fn, src)
	if cls == nil {
		return nil
	}
	body := cls.ChildByFieldName("body")
	if body == nil {
		return nil
	}
	var inits []*sitter.Node
	for i := 0; i < int(body.NamedChildCount()); i++ {
		m := unwrapDecorated(body.NamedChild(i))
		if m != nil && m.Type() == "function_definition" && astutil.FunctionName(m, src) == "__init__" {
			inits = append(inits, m)
		}
	}
	if len(inits) != 1 || !firstParamIsSelf(inits[0], src) {
		return nil
	}
	init := inits[0]
	initBody := init.ChildByFieldName("body")
	if initBody == nil {
		return nil
	}

	type cand struct {
		ctor   *sitter.Node
		module string
	}
	cands := map[string]cand{}
	for i := 0; i < int(initBody.NamedChildCount()); i++ {
		stmt := initBody.NamedChild(i)
		if stmt.Type() != "expression_statement" || stmt.NamedChildCount() == 0 {
			continue
		}
		as := stmt.NamedChild(0)
		if as.Type() != "assignment" {
			continue
		}
		attr := selfAttrName(as.ChildByFieldName("left"), src)
		right := as.ChildByFieldName("right")
		if attr == "" || right == nil || right.Type() != "call" {
			continue
		}
		callee := right.ChildByFieldName("function")
		if callee == nil {
			continue
		}
		if mod := clientConstructorModule(astutil.NodeText(callee, src)); mod != "" {
			cands[attr] = cand{ctor: right, module: mod}
		}
	}
	if len(cands) == 0 {
		return nil
	}

	// Count every binding of self.<attr> in the class (not in nested classes).
	stores := map[string]int{}
	killAll := false
	add := func(a string) { stores[a]++ }
	astutil.Walk(cls, func(n *sitter.Node) bool {
		if n != cls && n.Type() == "class_definition" {
			return false
		}
		switch n.Type() {
		case "assignment", "augmented_assignment":
			selfTargets(n.ChildByFieldName("left"), src, add)
		case "for_statement", "for_in_clause":
			selfTargets(n.ChildByFieldName("left"), src, add)
		case "as_pattern":
			if c := n.NamedChildCount(); c >= 2 {
				al := n.NamedChild(int(c) - 1)
				if al.Type() == "as_pattern_target" && al.NamedChildCount() > 0 {
					al = al.NamedChild(0)
				}
				selfTargets(al, src, add)
			}
		case "delete_statement":
			for i := 0; i < int(n.NamedChildCount()); i++ {
				selfTargets(n.NamedChild(i), src, add)
			}
		case "call":
			if f := n.ChildByFieldName("function"); f != nil && astutil.NodeText(f, src) == "setattr" {
				killAll = true // setattr(self, name, v) can rebind any attribute
			}
		}
		return true
	})
	if killAll {
		return nil
	}

	out := map[string]SelfClient{}
	for attr, c := range cands {
		if stores[attr] != 1 {
			continue
		}
		out["self."+attr] = SelfClient{
			Module:         c.module,
			Ctor:           c.ctor,
			Init:           init,
			TimeoutBounded: ctorHasTimeout(c.ctor, src),
		}
	}
	return out
}

// ctorHasTimeout reports whether a client constructor call sets a timeout other
// than literal None. A ** spread counts as bounded: it may carry one, and "not
// sure" must not produce a timeout finding.
func ctorHasTimeout(call *sitter.Node, src []byte) bool {
	if v, ok := astutil.KwargValue(call, src, "timeout"); ok {
		return v != "None"
	}
	args := call.ChildByFieldName("arguments")
	for i := 0; args != nil && i < int(args.NamedChildCount()); i++ {
		if args.NamedChild(i).Type() == "dictionary_splat" {
			return true
		}
	}
	return false
}

// methodClass returns the class_definition that directly contains method fn,
// or nil if fn is not a direct method whose first parameter is `self`.
func methodClass(fn *sitter.Node, src []byte) *sitter.Node {
	if fn == nil || fn.Type() != "function_definition" || !firstParamIsSelf(fn, src) {
		return nil
	}
	p := fn.Parent()
	if p != nil && p.Type() == "decorated_definition" {
		p = p.Parent()
	}
	if p == nil || p.Type() != "block" {
		return nil
	}
	if c := p.Parent(); c != nil && c.Type() == "class_definition" {
		return c
	}
	return nil
}

func unwrapDecorated(n *sitter.Node) *sitter.Node {
	if n != nil && n.Type() == "decorated_definition" {
		return n.ChildByFieldName("definition")
	}
	return n
}

func firstParamIsSelf(fn *sitter.Node, src []byte) bool {
	params := fn.ChildByFieldName("parameters")
	if params == nil || params.NamedChildCount() == 0 {
		return false
	}
	p := params.NamedChild(0)
	return p.Type() == "identifier" && astutil.NodeText(p, src) == "self"
}

// selfAttrName returns attr for a `self.attr` node, else "".
func selfAttrName(n *sitter.Node, src []byte) string {
	if n == nil || n.Type() != "attribute" {
		return ""
	}
	obj := n.ChildByFieldName("object")
	attr := n.ChildByFieldName("attribute")
	if obj == nil || attr == nil || obj.Type() != "identifier" || astutil.NodeText(obj, src) != "self" {
		return ""
	}
	return astutil.NodeText(attr, src)
}

// selfTargets calls add for every self.<attr> inside an assignment target,
// descending through tuple / list / starred patterns.
func selfTargets(n *sitter.Node, src []byte, add func(string)) {
	if n == nil {
		return
	}
	switch n.Type() {
	case "attribute":
		if a := selfAttrName(n, src); a != "" {
			add(a)
		}
	case "pattern_list", "tuple_pattern", "list_pattern", "expression_list",
		"tuple", "list", "list_splat_pattern", "list_splat":
		for i := 0; i < int(n.NamedChildCount()); i++ {
			selfTargets(n.NamedChild(i), src, add)
		}
	}
}
