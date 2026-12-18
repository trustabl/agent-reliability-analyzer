package analysis

import (
	"strings"

	sitter "github.com/smacker/go-tree-sitter"

	"github.com/trustabl/trustabl/internal/analysis/astutil"
	"github.com/trustabl/trustabl/internal/models"
)

// VAI-202: a chat message value from the Vercel AI SDK reaches a raw-HTML sink.
//
// Files read: TypeScript and JavaScript files that import from ai, ai/react or @ai-sdk/react
// (DiscoverMCPCode has already skipped test paths). Tracking is file-local and
// flow-insensitive: once a name is tracked it is tracked anywhere in the file, and nothing follows
// an import from another project file.
//
// Tracked names:
//   - messages destructured from useChat(...) and completion from useCompletion(...), and the same
//     members of a name bound to the whole call result (chat.messages);
//   - a parameter, or a destructured prop, whose type annotation names UIMessage, Message,
//     UIMessagePart, TextUIPart or CoreMessage imported from the SDK;
//   - the first callback parameter of map, forEach, filter or flatMap called on a tracked value,
//     and the loop variable of for (... of <tracked>);
//   - a variable bound to an expression that holds a tracked name outside a sanitizer call.
//
// Sinks: dangerouslySetInnerHTML, an assignment (= or +=) to innerHTML or outerHTML,
// insertAdjacentHTML, document.write and writeln, and a JSX element whose rehypePlugins names
// rehype-raw with no rehype-sanitize after it and whose children or children= hold a tracked name. A
// tracked name inside the argument of sanitize, sanitizeHtml, xss or escapeHtml (bare callee or
// member name, so DOMPurify.sanitize counts) does not count. marked and other converters are not
// sanitizers. A .length read is a number and does not count. Comments and string literals are not
// code and never match.

var (
	b17SDKModules   = map[string]bool{"ai": true, "ai/react": true, "@ai-sdk/react": true}
	b17MessageTypes = map[string]bool{"UIMessage": true, "Message": true, "UIMessagePart": true, "TextUIPart": true, "CoreMessage": true}
	b17HookFields   = map[string]map[string]bool{"useChat": {"messages": true}, "useCompletion": {"completion": true}}
	b17IterMethods  = map[string]bool{"map": true, "forEach": true, "filter": true, "flatMap": true}
	b17Sanitizers   = map[string]bool{"sanitize": true, "sanitizeHtml": true, "xss": true, "escapeHtml": true}
	b17HTMLProps    = map[string]bool{"innerHTML": true, "outerHTML": true}
)

const b17MaxDepth = 64

type b17Render struct {
	src      []byte
	hooks    map[string]string // local name -> useChat | useCompletion
	types    map[string]bool   // local names of the SDK message types
	hookObjs map[string]string // name bound to a whole hook result -> hook
	tracked  map[string]bool
	raw      map[string]bool // rehype-raw local names
	clean    map[string]bool // rehype-sanitize local names
}

func discoverAIMessageRawHTML(pf ParsedFile) []models.MCPCodeFact {
	root := pf.Tree.RootNode()
	sdk := astutil.TSImportAliasesMatch(root, pf.Source, func(m string) bool { return b17SDKModules[m] })
	if len(sdk) == 0 {
		return nil
	}
	s := &b17Render{src: pf.Source, hooks: map[string]string{}, types: map[string]bool{}, hookObjs: map[string]string{},
		tracked: map[string]bool{}, raw: map[string]bool{"rehypeRaw": true}, clean: map[string]bool{"rehypeSanitize": true}}
	for local, exp := range sdk {
		if b17HookFields[exp] != nil {
			s.hooks[local] = exp
		}
		if b17MessageTypes[exp] {
			s.types[local] = true
		}
	}
	for local := range astutil.TSImportAliases(root, pf.Source, "rehype-raw") {
		s.raw[local] = true
	}
	for local := range astutil.TSImportAliases(root, pf.Source, "rehype-sanitize") {
		s.clean[local] = true
	}
	// Bindings can appear after their use in source order, so walk to a fixed point (bounded).
	for round := 0; round < 4; round++ {
		before := len(s.tracked) + len(s.hookObjs)
		astutil.Walk(root, func(n *sitter.Node) bool { s.bind(n); return true })
		if len(s.tracked)+len(s.hookObjs) == before {
			break
		}
	}
	var out []models.MCPCodeFact
	astutil.Walk(root, func(n *sitter.Node) bool {
		if s.isSink(n) {
			out = append(out, models.MCPCodeFact{Kind: models.MCPCodeAIMessageRawHTML, FilePath: pf.RelPath,
				Line: astutil.NodeLine(n), Language: models.LanguageTypeScript})
		}
		return true
	})
	return out
}

func (s *b17Render) text(n *sitter.Node) string { return astutil.NodeText(n, s.src) }

func (s *b17Render) bind(n *sitter.Node) {
	switch n.Type() {
	case "variable_declarator":
		name, val := n.ChildByFieldName("name"), n.ChildByFieldName("value")
		if name == nil || val == nil {
			return
		}
		if hook := s.hookCall(val); hook != "" {
			switch name.Type() {
			case "identifier":
				s.hookObjs[s.text(name)] = hook
			case "object_pattern":
				s.bindHookPattern(name, hook)
			}
			return
		}
		if s.tainted(val, 0) {
			s.trackPattern(name)
		}
	case "required_parameter", "optional_parameter":
		if pat, ty := n.ChildByFieldName("pattern"), n.ChildByFieldName("type"); pat != nil && ty != nil {
			s.bindTypedParam(pat, ty)
		}
	case "call_expression":
		fn := n.ChildByFieldName("function")
		if fn == nil || fn.Type() != "member_expression" || !b17IterMethods[s.text(fn.ChildByFieldName("property"))] {
			return
		}
		if !s.tainted(fn.ChildByFieldName("object"), 0) {
			return
		}
		if args := n.ChildByFieldName("arguments"); args != nil && args.NamedChildCount() > 0 {
			s.trackFirstParam(args.NamedChild(0))
		}
	case "for_in_statement":
		if left, right := n.ChildByFieldName("left"), n.ChildByFieldName("right"); left != nil && s.tainted(right, 0) {
			s.trackPattern(left)
		}
	}
}

// hookCall returns the hook a call node invokes (useChat or useCompletion, through its local name).
func (s *b17Render) hookCall(n *sitter.Node) string {
	if n.Type() != "call_expression" {
		return ""
	}
	if fn := n.ChildByFieldName("function"); fn != nil && fn.Type() == "identifier" {
		return s.hooks[s.text(fn)]
	}
	return ""
}

func (s *b17Render) bindHookPattern(pat *sitter.Node, hook string) {
	fields := b17HookFields[hook]
	for i := 0; i < int(pat.NamedChildCount()); i++ {
		c := pat.NamedChild(i)
		switch c.Type() {
		case "shorthand_property_identifier_pattern":
			if fields[s.text(c)] {
				s.tracked[s.text(c)] = true
			}
		case "pair_pattern":
			if fields[s.text(c.ChildByFieldName("key"))] {
				s.trackPattern(c.ChildByFieldName("value"))
			}
		}
	}
}

// trackPattern tracks every name a binding pattern introduces.
func (s *b17Render) trackPattern(p *sitter.Node) {
	if p == nil {
		return
	}
	astutil.Walk(p, func(n *sitter.Node) bool {
		switch n.Type() {
		case "identifier", "shorthand_property_identifier_pattern":
			s.tracked[s.text(n)] = true
		}
		return true
	})
}

func (s *b17Render) trackFirstParam(fn *sitter.Node) {
	switch fn.Type() {
	case "arrow_function", "function_expression", "function":
	default:
		return
	}
	if p := fn.ChildByFieldName("parameter"); p != nil { // m => ...
		s.trackPattern(p)
		return
	}
	if ps := fn.ChildByFieldName("parameters"); ps != nil && ps.NamedChildCount() > 0 {
		first := ps.NamedChild(0)
		if pat := first.ChildByFieldName("pattern"); pat != nil {
			first = pat
		}
		s.trackPattern(first)
	}
}

// namesType reports whether a type annotation names an SDK message type.
func (s *b17Render) namesType(ty *sitter.Node) bool {
	found := false
	astutil.Walk(ty, func(n *sitter.Node) bool {
		if n.Type() == "type_identifier" && s.types[s.text(n)] {
			found = true
		}
		return !found
	})
	return found
}

func (s *b17Render) bindTypedParam(pat, ty *sitter.Node) {
	if pat.Type() == "identifier" {
		if s.namesType(ty) {
			s.tracked[s.text(pat)] = true
		}
		return
	}
	if pat.Type() != "object_pattern" {
		return
	}
	// { message }: { message: UIMessage }: map each destructured key to its member type.
	keys := map[string]bool{}
	astutil.Walk(ty, func(n *sitter.Node) bool {
		if n.Type() == "property_signature" {
			if nm, t := n.ChildByFieldName("name"), n.ChildByFieldName("type"); nm != nil && t != nil && s.namesType(t) {
				keys[s.text(nm)] = true
			}
			return false
		}
		return true
	})
	for i := 0; i < int(pat.NamedChildCount()); i++ {
		c := pat.NamedChild(i)
		switch c.Type() {
		case "shorthand_property_identifier_pattern":
			if keys[s.text(c)] {
				s.tracked[s.text(c)] = true
			}
		case "pair_pattern":
			if keys[s.text(c.ChildByFieldName("key"))] {
				s.trackPattern(c.ChildByFieldName("value"))
			}
		}
	}
}

func (s *b17Render) isSanitizer(fn *sitter.Node) bool {
	if fn == nil {
		return false
	}
	switch fn.Type() {
	case "identifier":
		return b17Sanitizers[s.text(fn)]
	case "member_expression":
		return b17Sanitizers[s.text(fn.ChildByFieldName("property"))]
	}
	return false
}

// tainted reports whether an expression holds a tracked name outside a sanitizer call.
func (s *b17Render) tainted(n *sitter.Node, depth int) bool {
	if n == nil || depth > b17MaxDepth {
		return false
	}
	switch n.Type() {
	case "identifier", "shorthand_property_identifier":
		return s.tracked[s.text(n)]
	case "member_expression":
		// <name>.length is a number, not message text.
		if s.text(n.ChildByFieldName("property")) == "length" {
			return false
		}
		if obj := n.ChildByFieldName("object"); obj != nil && obj.Type() == "identifier" {
			if hook, ok := s.hookObjs[s.text(obj)]; ok {
				return b17HookFields[hook][s.text(n.ChildByFieldName("property"))]
			}
		}
	case "call_expression":
		if s.isSanitizer(n.ChildByFieldName("function")) {
			return false
		}
	case "string", "comment", "number", "regex":
		return false
	}
	for i := 0; i < int(n.NamedChildCount()); i++ {
		if s.tainted(n.NamedChild(i), depth+1) {
			return true
		}
	}
	return false
}

func (s *b17Render) attr(el *sitter.Node, name string) *sitter.Node {
	for i := 0; i < int(el.NamedChildCount()); i++ {
		if c := el.NamedChild(i); c.Type() == "jsx_attribute" && c.NamedChildCount() > 0 && s.text(c.NamedChild(0)) == name {
			return c
		}
	}
	return nil
}

func (s *b17Render) rawWithoutSanitize(el *sitter.Node) bool {
	a := s.attr(el, "rehypePlugins")
	if a == nil {
		return false
	}
	// Plugins run in list order, so rehype-sanitize protects only when it comes after rehype-raw.
	// The walk visits identifiers in source order; the raw output is left unsanitized when the last
	// rehype-raw has no rehype-sanitize after it.
	unsafe := false
	astutil.Walk(a, func(n *sitter.Node) bool {
		if n.Type() == "identifier" {
			if s.raw[s.text(n)] {
				unsafe = true
			} else if s.clean[s.text(n)] {
				unsafe = false
			}
		}
		return true
	})
	return unsafe
}

func (s *b17Render) isSink(n *sitter.Node) bool {
	switch n.Type() {
	case "jsx_attribute":
		return n.NamedChildCount() > 1 && s.text(n.NamedChild(0)) == "dangerouslySetInnerHTML" && s.tainted(n.NamedChild(1), 0)
	case "assignment_expression", "augmented_assignment_expression":
		l := n.ChildByFieldName("left")
		return l != nil && l.Type() == "member_expression" && b17HTMLProps[s.text(l.ChildByFieldName("property"))] &&
			s.tainted(n.ChildByFieldName("right"), 0)
	case "call_expression":
		fn, args := n.ChildByFieldName("function"), n.ChildByFieldName("arguments")
		if fn == nil || args == nil || fn.Type() != "member_expression" {
			return false
		}
		switch prop := s.text(fn.ChildByFieldName("property")); {
		case prop == "insertAdjacentHTML":
			return args.NamedChildCount() > 1 && s.tainted(args.NamedChild(1), 0)
		case prop == "write" || prop == "writeln":
			obj := s.text(fn.ChildByFieldName("object"))
			return (obj == "document" || strings.HasSuffix(obj, ".document")) && s.tainted(args, 0)
		}
	case "jsx_element":
		open := n.ChildByFieldName("open_tag")
		if open == nil || !s.rawWithoutSanitize(open) {
			return false
		}
		for i := 0; i < int(n.NamedChildCount()); i++ {
			if c := n.NamedChild(i); c.Type() == "jsx_expression" && s.tainted(c, 0) {
				return true
			}
		}
		ch := s.attr(open, "children")
		return ch != nil && s.tainted(ch, 0)
	case "jsx_self_closing_element":
		ch := s.attr(n, "children")
		return s.rawWithoutSanitize(n) && ch != nil && s.tainted(ch, 0)
	}
	return false
}
