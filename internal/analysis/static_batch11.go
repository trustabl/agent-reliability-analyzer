package analysis

import (
	"regexp"
	"strings"

	sitter "github.com/smacker/go-tree-sitter"

	"github.com/trustabl/trustabl/internal/analysis/astutil"
	"github.com/trustabl/trustabl/internal/models"
)

// Static batch 11 discovery: three passes that record an MCPCodeFact each. Unlike the passes in
// mcp_code.go they do not require the file to import an MCP SDK, because the code they read (a
// Starlette middleware, an allowlist helper, an openlit.init call) sits in files that need not
// import one. The rule's applies_to value decides whether the repo is judged at all. Comments are
// syntax nodes and never match; a pattern inside a string literal is not read as code.
//
//   - host-only local gate (MCP-228): a function that reads the request Host (Python
//     request.url.hostname, request.headers["host"], request.headers.get("host"); TypeScript
//     req.hostname, req.headers.host, req.headers["host"], req.get("host")) and tests it against
//     the loopback names, in a file that names no peer-address read. The advisory behind it
//     (GHSA-f8rf-rcrx-h6r9) moved the peer read into a helper called from the same function, so
//     the peer test is made on the file, not on the one function.
//   - allowlist helper skips a missing ID (MCP-229): a function named like assert*Allow*,
//     check*Allow* or is*Allowed* that returns without denying when an identifier is None,
//     undefined or null, with a membership test on that identifier later in the function.
//   - openlit guard fails open (OBS-017): an openlit.init call whose guards list holds a guard
//     with action "redact" or "warn", with guard_fail_open (guardFailOpen) absent or True.

var (
	b11LoopbackLit  = regexp.MustCompile(`["'](?:localhost|127\.0\.0\.1|::1|\[::1\])["']`)
	b11StringLit    = regexp.MustCompile(`["']([^"']*)["']`)
	b11IdentTok     = regexp.MustCompile(`[A-Za-z_$][A-Za-z0-9_$]*`)
	b11PeerPy       = regexp.MustCompile(`\b(?:request|req|websocket|ws|conn|connection)\.client\b|scope\[\s*["']client["']\s*\]|scope\.get\(\s*["']client["']`)
	b11PeerTS       = regexp.MustCompile(`remoteAddress|\breq(?:uest)?\.ips?\b|\.socket\.remote`)
	b11MgmtWord     = regexp.MustCompile(`(?i)admin|manag|internal|debug|shutdown|healthz|/api/`)
	b11PyPathRead   = regexp.MustCompile(`\.url\.path\b|scope\[\s*["']path["']\s*\]|scope\.get\(\s*["']path["']|\brequest\.path\b|\.path_info\b`)
	b11TSPathRead   = regexp.MustCompile(`\breq(?:uest)?\.(?:path|url|originalUrl|baseUrl)\b`)
	b11PyAdminRoute = regexp.MustCompile(`@\w+(?:\.\w+)*\.(?:route|get|post|put|patch|delete|api_route)\(\s*["'][^"']*(?:admin|manag|internal|debug|shutdown)`)
	b11TSAdminRoute = regexp.MustCompile("\\.(?:use|all|get|post|put|patch|delete)\\(\\s*[\"'`][^\"'`]*(?:admin|manag|internal|debug|shutdown)")
	b11PyWebImport  = regexp.MustCompile(`(?m)^\s*(?:from|import)\s+(?:starlette|fastapi)\b`)
	b11TSExpress    = regexp.MustCompile(`from\s+["']express["']|require\(\s*["']express["']\s*\)`)
	b11AllowName    = regexp.MustCompile(`(?i)^_*(?:assert|check)[a-z0-9_]*allow|^_*is[a-z0-9_]*allowed`)
	b11NoDenyName   = regexp.MustCompile(`(?i)^_*(?:assert|check)`)
	b11MemberCallee = regexp.MustCompile(`(?i)^(?:includes|has|indexof|some|find|every|contains|startswith|endswith|__contains__)$|allow|permit`)
	b11GuardClasses = map[string]bool{"PII": true, "PromptInjection": true, "SensitiveTopic": true, "TopicRestriction": true, "Moderation": true, "Schema": true, "Custom": true}
)

func b11Add(out *[]models.MCPCodeFact, k models.MCPCodeKind, pf ParsedFile, n *sitter.Node, lang models.Language) {
	*out = append(*out, models.MCPCodeFact{Kind: k, FilePath: pf.RelPath, Line: astutil.NodeLine(n), Language: lang})
}

func b11Unquote(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && (s[0] == '"' || s[0] == '\'' || s[0] == '`') && s[len(s)-1] == s[0] {
		return s[1 : len(s)-1]
	}
	return s
}

// b11OnlyLoopback reports whether every string literal in text is a loopback name and there is at
// least one: the value of a name such as LOCAL_HOSTNAMES = {"localhost", "127.0.0.1", "::1"}.
func b11OnlyLoopback(text string) bool {
	m := b11StringLit.FindAllStringSubmatch(text, -1)
	if len(m) == 0 {
		return false
	}
	for _, s := range m {
		switch s[1] {
		case "localhost", "127.0.0.1", "::1", "[::1]":
		default:
			return false
		}
	}
	return true
}

// b11Ctx is the per-file lookup the local-name test needs.
type b11Ctx struct {
	src      []byte
	bindings map[string]string // name bound outside any function -> value text
	funcs    map[string]*sitter.Node
}

func b11FuncName(fn *sitter.Node, src []byte) string {
	if fn == nil {
		return ""
	}
	if nm := fn.ChildByFieldName("name"); nm != nil {
		return astutil.NodeText(nm, src)
	}
	if p := fn.Parent(); p != nil && p.Type() == "variable_declarator" {
		return astutil.NodeText(p.ChildByFieldName("name"), src)
	}
	return ""
}

func newB11Ctx(pf ParsedFile) *b11Ctx {
	c := &b11Ctx{src: pf.Source, bindings: map[string]string{}, funcs: map[string]*sitter.Node{}}
	astutil.Walk(pf.Tree.RootNode(), func(n *sitter.Node) bool {
		switch n.Type() {
		case "assignment":
			if l, r := n.ChildByFieldName("left"), n.ChildByFieldName("right"); l != nil && r != nil && l.Type() == "identifier" && !insideFunction(n) {
				c.bindings[astutil.NodeText(l, pf.Source)] = astutil.NodeText(r, pf.Source)
			}
		case "variable_declarator":
			nm, v := n.ChildByFieldName("name"), n.ChildByFieldName("value")
			if nm != nil && v != nil && nm.Type() == "identifier" {
				if isFunctionNode(v.Type()) {
					if _, ok := c.funcs[astutil.NodeText(nm, pf.Source)]; !ok {
						c.funcs[astutil.NodeText(nm, pf.Source)] = v
					}
				} else if !insideFunction(n) {
					c.bindings[astutil.NodeText(nm, pf.Source)] = astutil.NodeText(v, pf.Source)
				}
			}
		case "function_definition", "function_declaration", "method_definition":
			if nm := b11FuncName(n, pf.Source); nm != "" {
				if _, ok := c.funcs[nm]; !ok {
					c.funcs[nm] = n
				}
			}
		}
		return true
	})
	return c
}

// refsLoopback reports whether text names a loopback literal, or a name bound to a collection of
// loopback names only.
func (c *b11Ctx) refsLoopback(text string) bool {
	if b11LoopbackLit.MatchString(text) {
		return true
	}
	for _, id := range b11IdentTok.FindAllString(text, -1) {
		if v, ok := c.bindings[id]; ok && b11OnlyLoopback(v) {
			return true
		}
	}
	return false
}

// localCheck reports whether a condition or statement tests a value against the loopback names:
// directly, or through a call to a same-file function whose body does.
func (c *b11Ctx) localCheck(n *sitter.Node, text string) bool {
	if c.refsLoopback(text) {
		return true
	}
	found := false
	astutil.Walk(n, func(x *sitter.Node) bool {
		if found {
			return false
		}
		if x.Type() != "call" && x.Type() != "call_expression" {
			return true
		}
		fn := x.ChildByFieldName("function")
		if fn == nil {
			return true
		}
		name := astutil.NodeText(fn, c.src)
		if i := strings.LastIndex(name, "."); i >= 0 {
			name = name[i+1:]
		}
		if h, ok := c.funcs[name]; ok && c.refsLoopback(astutil.NodeText(h, c.src)) {
			found = true
		}
		return !found
	})
	return found
}

var b11StmtTypes = map[string]bool{
	"return_statement": true, "assert_statement": true, "expression_statement": true,
	"lexical_declaration": true, "variable_declaration": true, "throw_statement": true,
}

// checkSite returns the condition or statement a node belongs to.
func b11CheckSite(n *sitter.Node) *sitter.Node {
	for p := n; p != nil; p = p.Parent() {
		if par := p.Parent(); par != nil && (par.Type() == "if_statement" || par.Type() == "while_statement") && par.ChildByFieldName("condition") == p {
			return p
		}
		if b11StmtTypes[p.Type()] {
			return p
		}
	}
	return nil
}

// assignedName returns the identifier a statement assigns its value to, or "".
func b11AssignedName(stmt *sitter.Node, src []byte) string {
	var name string
	astutil.Walk(stmt, func(n *sitter.Node) bool {
		if name != "" {
			return false
		}
		switch n.Type() {
		case "assignment":
			if l := n.ChildByFieldName("left"); l != nil && l.Type() == "identifier" {
				name = astutil.NodeText(l, src)
			}
		case "variable_declarator":
			if l := n.ChildByFieldName("name"); l != nil && l.Type() == "identifier" {
				name = astutil.NodeText(l, src)
			}
		}
		return name == ""
	})
	return name
}

// ─── MCP-228: Host-only local gate ────────────────────────────────────────────

func pyIsHostRead(n *sitter.Node, src []byte) bool {
	switch n.Type() {
	case "attribute":
		attr := n.ChildByFieldName("attribute")
		obj := n.ChildByFieldName("object")
		return attr != nil && obj != nil && astutil.NodeText(attr, src) == "hostname" && strings.HasSuffix(astutil.NodeText(obj, src), ".url")
	case "subscript":
		obj, idx := n.ChildByFieldName("value"), n.ChildByFieldName("subscript")
		return obj != nil && idx != nil && strings.HasSuffix(astutil.NodeText(obj, src), ".headers") && strings.EqualFold(b11Unquote(astutil.NodeText(idx, src)), "host")
	case "call":
		fn := n.ChildByFieldName("function")
		pos, _ := pyCallArgs(n, src)
		return fn != nil && len(pos) > 0 && strings.HasSuffix(astutil.NodeText(fn, src), ".headers.get") && strings.EqualFold(b11Unquote(astutil.NodeText(pos[0], src)), "host")
	}
	return false
}

var b11ReqName = regexp.MustCompile(`(?:^|\.)(?:req|request)$`)

func tsIsHostRead(n *sitter.Node, src []byte) bool {
	switch n.Type() {
	case "member_expression":
		prop, obj := n.ChildByFieldName("property"), n.ChildByFieldName("object")
		if prop == nil || obj == nil {
			return false
		}
		switch astutil.NodeText(prop, src) {
		case "hostname":
			return b11ReqName.MatchString(astutil.NodeText(obj, src))
		case "host":
			return strings.HasSuffix(astutil.NodeText(obj, src), ".headers")
		}
	case "subscript_expression":
		obj, idx := n.ChildByFieldName("object"), n.ChildByFieldName("index")
		return obj != nil && idx != nil && strings.HasSuffix(astutil.NodeText(obj, src), ".headers") && strings.EqualFold(b11Unquote(astutil.NodeText(idx, src)), "host")
	case "call_expression":
		fn, args := n.ChildByFieldName("function"), n.ChildByFieldName("arguments")
		if fn == nil || args == nil || args.NamedChildCount() == 0 {
			return false
		}
		t := astutil.NodeText(fn, src)
		return (strings.HasSuffix(t, "req.get") || strings.HasSuffix(t, "req.header") || strings.HasSuffix(t, "request.get") || strings.HasSuffix(t, "request.header")) &&
			strings.EqualFold(b11Unquote(astutil.NodeText(args.NamedChild(0), src)), "host")
	}
	return false
}

func discoverHostOnlyGate(pf ParsedFile, masked string, py bool) []models.MCPCodeFact {
	lang := models.LanguagePython
	peer, pathRead, adminRoute, web := b11PeerPy, b11PyPathRead, b11PyAdminRoute, b11PyWebImport
	isHost := pyIsHostRead
	if !py {
		lang = models.LanguageTypeScript
		peer, pathRead, adminRoute, web = b11PeerTS, b11TSPathRead, b11TSAdminRoute, b11TSExpress
		isHost = tsIsHostRead
	}
	if !web.MatchString(masked) || peer.MatchString(masked) || !b11MgmtWord.MatchString(masked) {
		return nil
	}
	routed := adminRoute.MatchString(masked)
	ctx := newB11Ctx(pf)
	var out []models.MCPCodeFact
	seen := map[int]bool{}
	astutil.Walk(pf.Tree.RootNode(), func(fn *sitter.Node) bool {
		if !isFunctionNode(fn.Type()) {
			return true
		}
		ftext := masked[fn.StartByte():fn.EndByte()]
		if !routed && !pathRead.MatchString(ftext) {
			return true
		}
		astutil.Walk(fn, func(e *sitter.Node) bool {
			if !isHost(e, pf.Source) {
				return true
			}
			site := b11CheckSite(e)
			if site == nil {
				return true
			}
			hit := ctx.localCheck(site, astutil.NodeText(site, pf.Source))
			if !hit {
				if v := b11AssignedName(site, pf.Source); v != "" {
					astutil.Walk(fn, func(u *sitter.Node) bool {
						if hit || u.Type() != "identifier" || astutil.NodeText(u, pf.Source) != v || u.StartByte() <= site.EndByte() {
							return true
						}
						if us := b11CheckSite(u); us != nil && ctx.localCheck(us, astutil.NodeText(us, pf.Source)) {
							hit = true
						}
						return !hit
					})
				}
			}
			if hit && !seen[astutil.NodeLine(e)] {
				seen[astutil.NodeLine(e)] = true
				b11Add(&out, models.MCPCodeHostOnlyLocalGate, pf, e, lang)
			}
			return true
		})
		return true
	})
	return out
}

// ─── MCP-229: allowlist helper skips a missing ID ─────────────────────────────

// b11Disjuncts flattens `a or b`, `a || b` and parentheses into their operands.
func b11Disjuncts(n *sitter.Node, src []byte) []*sitter.Node {
	if n == nil {
		return nil
	}
	switch n.Type() {
	case "parenthesized_expression":
		if n.NamedChildCount() == 1 {
			return b11Disjuncts(n.NamedChild(0), src)
		}
	case "boolean_operator", "binary_expression":
		op := n.ChildByFieldName("operator")
		if op != nil && (astutil.NodeText(op, src) == "or" || astutil.NodeText(op, src) == "||") {
			return append(b11Disjuncts(n.ChildByFieldName("left"), src), b11Disjuncts(n.ChildByFieldName("right"), src)...)
		}
	}
	return []*sitter.Node{n}
}

var (
	b11PyMissing = regexp.MustCompile(`^([A-Za-z_][\w.]*)\s*(?:is|==)\s*None$`)
	b11TSMissing = regexp.MustCompile(`^([A-Za-z_$][\w$.]*)\s*===?\s*(?:undefined|null)$|^(?:undefined|null)\s*===?\s*([A-Za-z_$][\w$.]*)$`)
)

// missingIDName returns the identifier a disjunct tests for None, undefined or null.
func b11MissingIDName(d *sitter.Node, src []byte, py bool) string {
	t := strings.TrimSpace(astutil.NodeText(d, src))
	if py {
		if m := b11PyMissing.FindStringSubmatch(t); m != nil {
			return m[1]
		}
		return ""
	}
	if m := b11TSMissing.FindStringSubmatch(t); m != nil {
		if m[1] != "" {
			return m[1]
		}
		return m[2]
	}
	return ""
}

// returnsWithoutDenying reports whether the if branch is a single return that lets the call pass:
// a bare return (or None, undefined) in an assert or check helper, or True in any helper.
func b11ReturnsWithoutDenying(branch *sitter.Node, src []byte, assertish bool) bool {
	if branch == nil {
		return false
	}
	stmt := branch
	if branch.Type() == "block" || branch.Type() == "statement_block" {
		var only *sitter.Node
		for i := 0; i < int(branch.NamedChildCount()); i++ {
			c := branch.NamedChild(i)
			if c.Type() == "comment" {
				continue
			}
			if only != nil {
				return false
			}
			only = c
		}
		stmt = only
	}
	if stmt == nil || stmt.Type() != "return_statement" {
		return false
	}
	val := ""
	if stmt.NamedChildCount() > 0 {
		val = strings.TrimSpace(astutil.NodeText(stmt.NamedChild(0), src))
	}
	switch val {
	case "True", "true":
		return true
	case "", "None", "undefined":
		return assertish
	}
	return false
}

func b11IsMembershipUse(n *sitter.Node, src []byte, idRe *regexp.Regexp) bool {
	switch n.Type() {
	case "comparison_operator":
		t := astutil.NodeText(n, src)
		if !strings.Contains(t, " in ") {
			return false
		}
		if l := n.NamedChild(0); l != nil {
			return idRe.MatchString(astutil.NodeText(l, src))
		}
	case "binary_expression":
		if op := n.ChildByFieldName("operator"); op != nil && astutil.NodeText(op, src) == "in" {
			return idRe.MatchString(astutil.NodeText(n.ChildByFieldName("left"), src))
		}
	case "call", "call_expression":
		fn, args := n.ChildByFieldName("function"), n.ChildByFieldName("arguments")
		if fn == nil || args == nil {
			return false
		}
		name := astutil.NodeText(fn, src)
		if i := strings.LastIndex(name, "."); i >= 0 {
			name = name[i+1:]
		}
		return b11MemberCallee.MatchString(name) && idRe.MatchString(astutil.NodeText(args, src))
	}
	return false
}

func discoverAllowlistSkip(pf ParsedFile, py bool) []models.MCPCodeFact {
	lang := models.LanguagePython
	if !py {
		lang = models.LanguageTypeScript
	}
	var out []models.MCPCodeFact
	astutil.Walk(pf.Tree.RootNode(), func(fn *sitter.Node) bool {
		if !isFunctionNode(fn.Type()) {
			return true
		}
		name := b11FuncName(fn, pf.Source)
		if name == "" || !b11AllowName.MatchString(name) {
			return true
		}
		assertish := b11NoDenyName.MatchString(name)
		astutil.Walk(fn, func(ifn *sitter.Node) bool {
			if ifn.Type() != "if_statement" {
				return true
			}
			var id string
			for _, d := range b11Disjuncts(ifn.ChildByFieldName("condition"), pf.Source) {
				if id = b11MissingIDName(d, pf.Source, py); id != "" {
					break
				}
			}
			if id == "" || !b11ReturnsWithoutDenying(ifn.ChildByFieldName("consequence"), pf.Source, assertish) {
				return true
			}
			idRe := regexp.MustCompile(`(?:^|[^\w$.])` + regexp.QuoteMeta(id) + `(?:[^\w$]|$)`)
			member := false
			astutil.Walk(fn, func(u *sitter.Node) bool {
				if member {
					return false
				}
				if u.StartByte() >= ifn.EndByte() && b11IsMembershipUse(u, pf.Source, idRe) {
					member = true
				}
				return !member
			})
			if member {
				b11Add(&out, models.MCPCodeAllowlistSkipsMissingID, pf, ifn, lang)
			}
			return true
		})
		return true
	})
	return out
}

// ─── OBS-017: openlit guard that fails open ───────────────────────────────────

func pyOpenlitGuardRedactOrWarn(listNode *sitter.Node, src []byte) bool {
	hit := false
	astutil.Walk(listNode, func(n *sitter.Node) bool {
		if hit || n.Type() != "call" {
			return !hit
		}
		fn := n.ChildByFieldName("function")
		if fn == nil {
			return true
		}
		callee := astutil.NodeText(fn, src)
		if i := strings.LastIndex(callee, "."); i >= 0 {
			callee = callee[i+1:]
		}
		if !b11GuardClasses[callee] || pyCallHasSplat(n) {
			return true
		}
		if v, ok := astutil.KwargValue(n, src, "action"); ok {
			if lit, isLit := pyPlainStringLiteral(v); isLit && (lit == "redact" || lit == "warn") {
				hit = true
			}
		}
		return !hit
	})
	return hit
}

func discoverPyOpenlitGuards(pf ParsedFile) []models.MCPCodeFact {
	names, mods := pyImportsFrom(pf, func(m string) bool { return pyModRoot(m, "openlit") })
	if len(names) == 0 && len(mods) == 0 {
		return nil
	}
	var out []models.MCPCodeFact
	astutil.Walk(pf.Tree.RootNode(), func(n *sitter.Node) bool {
		if n.Type() != "call" || !pyCalleeIs(n, pf.Source, "init", names, mods) || pyCallHasSplat(n) {
			return true
		}
		_, kw := pyCallArgs(n, pf.Source)
		g := kw["guards"]
		if g == nil || (g.Type() != "list" && g.Type() != "tuple") || !pyOpenlitGuardRedactOrWarn(g, pf.Source) {
			return true
		}
		if f, ok := kw["guard_fail_open"]; ok && strings.TrimSpace(astutil.NodeText(f, pf.Source)) != "True" {
			return true
		}
		b11Add(&out, models.MCPCodeOpenlitGuardFailsOpen, pf, n, models.LanguagePython)
		return true
	})
	return out
}

func tsObjectProp(obj *sitter.Node, src []byte, key string) (*sitter.Node, bool) {
	for i := 0; i < int(obj.NamedChildCount()); i++ {
		c := obj.NamedChild(i)
		if c.Type() == "spread_element" {
			return nil, true // a spread may set anything: not judged
		}
		if c.Type() == "pair" && b11Unquote(astutil.NodeText(c.ChildByFieldName("key"), src)) == key {
			return c.ChildByFieldName("value"), false
		}
		if c.Type() == "shorthand_property_identifier" && astutil.NodeText(c, src) == key {
			return c, false
		}
	}
	return nil, false
}

func discoverTSOpenlitGuards(pf ParsedFile) []models.MCPCodeFact {
	aliases := astutil.TSImportAliases(pf.Tree.RootNode(), pf.Source, "openlit")
	if len(aliases) == 0 {
		return nil
	}
	var out []models.MCPCodeFact
	astutil.Walk(pf.Tree.RootNode(), func(n *sitter.Node) bool {
		if n.Type() != "call_expression" {
			return true
		}
		fn, args := n.ChildByFieldName("function"), n.ChildByFieldName("arguments")
		if fn == nil || args == nil || args.NamedChildCount() == 0 || args.NamedChild(0).Type() != "object" {
			return true
		}
		ft := astutil.NodeText(fn, pf.Source)
		ok := false
		if i := strings.Index(ft, "."); i > 0 && ft[i+1:] == "init" {
			_, ok = aliases[ft[:i]]
		} else if aliases[ft] == "init" {
			ok = true
		}
		if !ok {
			return true
		}
		obj := args.NamedChild(0)
		guards, spread := tsObjectProp(obj, pf.Source, "guards")
		if spread || guards == nil || guards.Type() != "array" {
			return true
		}
		redactOrWarn := false
		astutil.Walk(guards, func(g *sitter.Node) bool {
			if redactOrWarn || g.Type() != "new_expression" {
				return !redactOrWarn
			}
			ctor := astutil.NodeText(g.ChildByFieldName("constructor"), pf.Source)
			if i := strings.LastIndex(ctor, "."); i >= 0 {
				ctor = ctor[i+1:]
			}
			ga := g.ChildByFieldName("arguments")
			if !b11GuardClasses[ctor] || ga == nil || ga.NamedChildCount() == 0 || ga.NamedChild(0).Type() != "object" {
				return true
			}
			if v, sp := tsObjectProp(ga.NamedChild(0), pf.Source, "action"); !sp && v != nil {
				if a := b11Unquote(astutil.NodeText(v, pf.Source)); (a == "redact" || a == "warn") && v.Type() == "string" {
					redactOrWarn = true
				}
			}
			return !redactOrWarn
		})
		if !redactOrWarn {
			return true
		}
		if f, sp := tsObjectProp(obj, pf.Source, "guardFailOpen"); sp || (f != nil && strings.TrimSpace(astutil.NodeText(f, pf.Source)) != "true") {
			return true
		}
		b11Add(&out, models.MCPCodeOpenlitGuardFailsOpen, pf, n, models.LanguageTypeScript)
		return true
	})
	return out
}

// discoverStaticBatch11 runs the three passes over one file.
func discoverStaticBatch11(pf ParsedFile, py bool) []models.MCPCodeFact {
	masked := maskedSource(pf)
	var out []models.MCPCodeFact
	out = append(out, discoverHostOnlyGate(pf, masked, py)...)
	out = append(out, discoverAllowlistSkip(pf, py)...)
	if py {
		out = append(out, discoverPyOpenlitGuards(pf)...)
	} else {
		out = append(out, discoverTSOpenlitGuards(pf)...)
	}
	return out
}
