package analysis

import (
	"strings"

	sitter "github.com/smacker/go-tree-sitter"

	"github.com/trustabl/trustabl/internal/analysis/astutil"
)

// MCP-226 / CVE-2026-137930 shape: a tool handler sends a credential in a request header other
// than Authorization on an HTTP call whose URL host is not fixed in the code, with redirects
// left on. HTTP clients strip Authorization when a redirect crosses hosts; they do not strip
// X-API-Key and similar headers.
//
// Header names judged (case-insensitive, _ read as -): x-api-key, api-key, apikey, x-auth-token,
// x-access-token, x-api-token. The key is found in a dict or object literal passed as headers, in
// a variable of the same function that holds such a literal or has the key assigned or set, and
// (Python) in the headers of a client built in the same function.
//
// Redirects count as on when: requests or aiohttp: allow_redirects is absent or True (requests.head
// is skipped, it does not follow by default); httpx: follow_redirects=True on the call, or on
// the client the call goes through (httpx does not follow by default); fetch: no redirect option
// or redirect "follow". The URL host counts as fixed when the URL is a literal, or a string whose
// text up to the first / or substitution names a host (https://api.example.com/...).
//
// Not judged: axios, got and other clients, a client or headers object built outside the
// handler function, a header name held in a variable, headers merged from a call result.

var credHeaderNames = map[string]bool{
	"x-api-key": true, "api-key": true, "apikey": true, "x-auth-token": true,
	"x-access-token": true, "x-api-token": true,
}

func isCredHeaderName(s string) bool {
	return credHeaderNames[strings.ReplaceAll(strings.ToLower(strings.TrimSpace(s)), "_", "-")]
}

// urlTextHostFixed reports whether the literal text of a URL names its host before any
// substitution: https://api.example.com/x, f"https://api.example.com{path}".
func urlTextHostFixed(text string) bool {
	text = strings.TrimSpace(text)
	for len(text) > 1 && strings.ContainsRune("rbufRBUF", rune(text[0])) {
		text = text[1:]
	}
	text = strings.Trim(text, "\"'`")
	low := strings.ToLower(text)
	var rest string
	switch {
	case strings.HasPrefix(low, "https://"):
		rest = text[8:]
	case strings.HasPrefix(low, "http://"):
		rest = text[7:]
	default:
		return false
	}
	end := strings.IndexAny(rest, "/{$%?#")
	host := rest
	if end >= 0 {
		host = rest[:end]
	}
	return host != "" && (strings.Contains(host, ".") || strings.EqualFold(host, "localhost"))
}

// urlArgHostFixed judges the URL argument node of an HTTP call.
func urlArgHostFixed(n *sitter.Node, src []byte) bool {
	if n == nil {
		return false
	}
	switch n.Type() {
	case "string", "template_string", "concatenated_string":
		return urlTextHostFixed(astutil.NodeText(n, src))
	case "binary_operator", "binary_expression":
		return urlArgHostFixed(n.ChildByFieldName("left"), src)
	case "parenthesized_expression":
		if n.NamedChildCount() > 0 {
			return urlArgHostFixed(n.NamedChild(0), src)
		}
	case "call":
		fn := n.ChildByFieldName("function")
		if fn != nil && fn.Type() == "attribute" && astutil.NodeText(fn.ChildByFieldName("attribute"), src) == "format" {
			return urlArgHostFixed(fn.ChildByFieldName("object"), src)
		}
	}
	return false
}

// ─── Python ───────────────────────────────────────────────────────────────

// pyDictHasCredKey reports whether a dict display (or dict(...) call) has a credential header key.
func pyDictHasCredKey(n *sitter.Node, src []byte) bool {
	if n == nil {
		return false
	}
	switch n.Type() {
	case "dictionary":
		for i := 0; i < int(n.NamedChildCount()); i++ {
			c := n.NamedChild(i)
			if c.Type() != "pair" {
				continue
			}
			if k, ok := trimStringQuotes(astutil.NodeText(c.ChildByFieldName("key"), src)); ok && isCredHeaderName(k) {
				return true
			}
		}
	case "call":
		if astutil.NodeText(n.ChildByFieldName("function"), src) == "dict" {
			for _, a := range firstArgs(n) {
				if a.Type() == "keyword_argument" && isCredHeaderName(astutil.NodeText(a.ChildByFieldName("name"), src)) {
					return true
				}
				if pyDictHasCredKey(a, src) {
					return true
				}
			}
		}
	}
	return false
}

// pyCredHeaderVars returns the identifiers of fn that hold a credential header: bound to a dict
// with the key, assigned the key by subscript, or updated with it.
func pyCredHeaderVars(fn *sitter.Node, src []byte) map[string]bool {
	out := map[string]bool{}
	astutil.Walk(fn, func(n *sitter.Node) bool {
		switch n.Type() {
		case "assignment":
			l, r := n.ChildByFieldName("left"), n.ChildByFieldName("right")
			if l == nil {
				return true
			}
			if l.Type() == "identifier" && pyDictHasCredKey(r, src) {
				out[astutil.NodeText(l, src)] = true
			}
			if l.Type() == "subscript" {
				if k, ok := trimStringQuotes(astutil.NodeText(l.ChildByFieldName("subscript"), src)); ok && isCredHeaderName(k) {
					out[astutil.NodeText(l.ChildByFieldName("value"), src)] = true
				}
			}
		case "call":
			f := n.ChildByFieldName("function")
			if f != nil && f.Type() == "attribute" && astutil.NodeText(f.ChildByFieldName("attribute"), src) == "update" {
				for _, a := range firstArgs(n) {
					if pyDictHasCredKey(a, src) || (a.Type() == "keyword_argument" && isCredHeaderName(astutil.NodeText(a.ChildByFieldName("name"), src))) {
						out[astutil.NodeText(f.ChildByFieldName("object"), src)] = true
					}
				}
			}
		}
		return true
	})
	return out
}

func pyKwarg(call *sitter.Node, src []byte, name string) (*sitter.Node, bool) {
	for _, a := range firstArgs(call) {
		if a.Type() == "keyword_argument" && astutil.NodeText(a.ChildByFieldName("name"), src) == name {
			return a.ChildByFieldName("value"), true
		}
	}
	return nil, false
}

// pyClientFacts reads the clients built in fn: which carry a credential header, and which
// were built with follow_redirects=True.
func pyClientFacts(fn *sitter.Node, src []byte, hdrVars map[string]bool) (credClient, followClient map[string]bool) {
	credClient, followClient = map[string]bool{}, map[string]bool{}
	bind := func(name string, call *sitter.Node) {
		if call == nil || call.Type() != "call" || clientConstructorModule(astutil.NodeText(call.ChildByFieldName("function"), src)) == "" {
			return
		}
		if v, ok := pyKwarg(call, src, "headers"); ok && (pyDictHasCredKey(v, src) || (v != nil && v.Type() == "identifier" && hdrVars[astutil.NodeText(v, src)])) {
			credClient[name] = true
		}
		if v, ok := pyKwarg(call, src, "follow_redirects"); ok && v != nil && astutil.NodeText(v, src) == "True" {
			followClient[name] = true
		}
	}
	astutil.Walk(fn, func(n *sitter.Node) bool {
		switch n.Type() {
		case "assignment":
			if l := n.ChildByFieldName("left"); l != nil && l.Type() == "identifier" {
				bind(astutil.NodeText(l, src), n.ChildByFieldName("right"))
			}
		case "as_pattern":
			// with httpx.Client(...) as c
			if n.NamedChildCount() >= 2 {
				if al := n.NamedChild(1); al != nil {
					id := al
					if al.Type() == "as_pattern_target" && al.NamedChildCount() > 0 {
						id = al.NamedChild(0)
					}
					bind(astutil.NodeText(id, src), n.NamedChild(0))
				}
			}
		case "call":
			// session.headers.update({...})  /  session.headers["X-API-Key"] = ...
			f := n.ChildByFieldName("function")
			if f != nil && f.Type() == "attribute" && astutil.NodeText(f.ChildByFieldName("attribute"), src) == "update" {
				if o := f.ChildByFieldName("object"); o != nil && o.Type() == "attribute" && astutil.NodeText(o.ChildByFieldName("attribute"), src) == "headers" {
					for _, a := range firstArgs(n) {
						if pyDictHasCredKey(a, src) {
							credClient[astutil.NodeText(o.ChildByFieldName("object"), src)] = true
						}
					}
				}
			}
		}
		return true
	})
	return
}

// ToolCredHeaderFollowsRedirectsPy reports whether the Python function node sends a credential
// header on an HTTP call to a host the code does not fix, with redirects left on.
func ToolCredHeaderFollowsRedirectsPy(fn *sitter.Node, src []byte) bool {
	if fn == nil {
		return false
	}
	aliases := ResolveClientAliases(fn, src)
	hdrVars := pyCredHeaderVars(fn, src)
	credClient, followClient := pyClientFacts(fn, src, hdrVars)
	selfClientFacts(fn, src, credClient, followClient)
	found := false
	astutil.Walk(fn, func(n *sitter.Node) bool {
		if found || n.Type() != "call" {
			return !found
		}
		canon, ok := IsHTTPCallNode(n, src, aliases)
		if !ok {
			return true
		}
		lib := strings.SplitN(canon, ".", 2)[0]
		method := canon[strings.LastIndex(canon, ".")+1:]
		if (lib != "requests" && lib != "httpx" && lib != "aiohttp") || method == "head" || method == "Client" || method == "AsyncClient" {
			return true
		}
		recv := ""
		if f := n.ChildByFieldName("function"); f != nil && f.Type() == "attribute" {
			recv = astutil.NodeText(f.ChildByFieldName("object"), src)
		}
		// credential header on the call or on the client
		cred := credClient[recv]
		if v, ok := pyKwarg(n, src, "headers"); ok && v != nil {
			if pyDictHasCredKey(v, src) || (v.Type() == "identifier" && hdrVars[astutil.NodeText(v, src)]) {
				cred = true
			}
		}
		if !cred {
			return true
		}
		// redirects on
		on := false
		switch lib {
		case "requests", "aiohttp":
			v, present := pyKwarg(n, src, "allow_redirects")
			on = !present || astutil.NodeText(v, src) == "True"
		case "httpx":
			if v, present := pyKwarg(n, src, "follow_redirects"); present {
				on = astutil.NodeText(v, src) == "True"
			} else {
				on = followClient[recv]
			}
		}
		if !on {
			return true
		}
		// URL host not fixed
		idx := 0
		if method == "request" {
			idx = 1
		}
		var url *sitter.Node
		pos := 0
		for _, a := range firstArgs(n) {
			if a.Type() == "keyword_argument" {
				if astutil.NodeText(a.ChildByFieldName("name"), src) == "url" {
					url = a.ChildByFieldName("value")
				}
				continue
			}
			if pos == idx {
				url = a
			}
			pos++
		}
		if url == nil || urlArgHostFixed(url, src) {
			return true
		}
		found = true
		return false
	})
	return found
}

// ─── TypeScript fetch ─────────────────────────────────────────────────────

func tsPropKey(n *sitter.Node, src []byte) string {
	if n == nil {
		return ""
	}
	t := astutil.NodeText(n, src)
	if s, ok := trimStringQuotes(t); ok {
		return s
	}
	return t
}

// tsObjectHasCredKey reports whether an object literal (or new Headers({...})) has a credential key.
func tsObjectHasCredKey(n *sitter.Node, src []byte) bool {
	if n == nil {
		return false
	}
	if n.Type() == "new_expression" && astutil.NodeText(n.ChildByFieldName("constructor"), src) == "Headers" {
		for _, a := range firstArgs(n) {
			if tsObjectHasCredKey(a, src) {
				return true
			}
		}
		return false
	}
	if n.Type() != "object" {
		return false
	}
	for i := 0; i < int(n.NamedChildCount()); i++ {
		c := n.NamedChild(i)
		switch c.Type() {
		case "pair":
			if isCredHeaderName(tsPropKey(c.ChildByFieldName("key"), src)) {
				return true
			}
		case "shorthand_property_identifier":
			if isCredHeaderName(astutil.NodeText(c, src)) {
				return true
			}
		}
	}
	return false
}

func tsCredHeaderVars(handler *sitter.Node, src []byte) map[string]bool {
	out := map[string]bool{}
	astutil.Walk(handler, func(n *sitter.Node) bool {
		switch n.Type() {
		case "variable_declarator":
			if id := n.ChildByFieldName("name"); id != nil && id.Type() == "identifier" && tsObjectHasCredKey(n.ChildByFieldName("value"), src) {
				out[astutil.NodeText(id, src)] = true
			}
		case "assignment_expression":
			l := n.ChildByFieldName("left")
			if l != nil && l.Type() == "subscript_expression" {
				if k, ok := trimStringQuotes(astutil.NodeText(l.ChildByFieldName("index"), src)); ok && isCredHeaderName(k) {
					out[astutil.NodeText(l.ChildByFieldName("object"), src)] = true
				}
			}
		case "call_expression":
			f := n.ChildByFieldName("function")
			if f != nil && f.Type() == "member_expression" {
				m := astutil.NodeText(f.ChildByFieldName("property"), src)
				if m == "set" || m == "append" {
					if a := firstArg(n); a != nil {
						if k, ok := trimStringQuotes(astutil.NodeText(a, src)); ok && isCredHeaderName(k) {
							out[astutil.NodeText(f.ChildByFieldName("object"), src)] = true
						}
					}
				}
			}
		}
		return true
	})
	return out
}

// tsFetchCredHeaderRedirect reports whether a fetch call node in a handler sends a credential
// header to a host the code does not fix, with the redirect option left at its default.
func tsFetchCredHeaderRedirect(call *sitter.Node, src []byte, hdrVars map[string]bool) bool {
	args := firstArgs(call)
	if len(args) < 2 || args[1].Type() != "object" || urlArgHostFixed(args[0], src) || !urlArgIsDynamic(call, src) {
		return false
	}
	cred, redirectOK := false, true
	for i := 0; i < int(args[1].NamedChildCount()); i++ {
		c := args[1].NamedChild(i)
		if c.Type() != "pair" {
			continue
		}
		switch tsPropKey(c.ChildByFieldName("key"), src) {
		case "headers":
			v := c.ChildByFieldName("value")
			cred = tsObjectHasCredKey(v, src) || (v != nil && v.Type() == "identifier" && hdrVars[astutil.NodeText(v, src)])
		case "redirect":
			// Only the literal "follow" keeps redirects on; any other value, literal or not, is not judged.
			s, ok := trimStringQuotes(astutil.NodeText(c.ChildByFieldName("value"), src))
			redirectOK = ok && s == "follow"
		}
	}
	return cred && redirectOK
}

// trimStringQuotes returns the text between the quotes of a string literal, dropping a Python
// prefix letter, and false when the text is not a quoted literal.
func trimStringQuotes(s string) (string, bool) {
	s = strings.TrimSpace(s)
	for len(s) > 1 && strings.ContainsRune("rbuRBUf", rune(s[0])) && (s[1] == '"' || s[1] == '\'') {
		s = s[1:]
	}
	if len(s) < 2 {
		return "", false
	}
	q := s[0]
	if (q != '"' && q != '\'' && q != '`') || s[len(s)-1] != q {
		return "", false
	}
	return s[1 : len(s)-1], true
}

// firstArgs returns the named children of a call's argument list, comments dropped.
func firstArgs(call *sitter.Node) []*sitter.Node {
	args := call.ChildByFieldName("arguments")
	if args == nil {
		return nil
	}
	var out []*sitter.Node
	for i := 0; i < int(args.NamedChildCount()); i++ {
		if c := args.NamedChild(i); c.Type() != "comment" {
			out = append(out, c)
		}
	}
	return out
}

// selfClientFacts adds, for each self.<attr> client resolved from __init__, the
// same two facts pyClientFacts reads for a local client: a credential header and
// follow_redirects=True on the constructor, plus a credential header set in
// __init__ after construction (self.<attr>.headers.update / subscript).
func selfClientFacts(fn *sitter.Node, src []byte, credClient, followClient map[string]bool) {
	for key, c := range ResolveSelfClients(fn, src) {
		initHdr := pyCredHeaderVars(c.Init, src)
		if v, ok := pyKwarg(c.Ctor, src, "headers"); ok && v != nil &&
			(pyDictHasCredKey(v, src) || (v.Type() == "identifier" && initHdr[astutil.NodeText(v, src)])) {
			credClient[key] = true
		}
		if v, ok := pyKwarg(c.Ctor, src, "follow_redirects"); ok && v != nil && astutil.NodeText(v, src) == "True" {
			followClient[key] = true
		}
		initCred, _ := pyClientFacts(c.Init, src, initHdr)
		if initCred[key] {
			credClient[key] = true
		}
	}
}
