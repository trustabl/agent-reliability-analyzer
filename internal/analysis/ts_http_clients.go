package analysis

import (
	"bytes"
	"strings"

	sitter "github.com/smacker/go-tree-sitter"

	"github.com/trustabl/trustabl/internal/analysis/astutil"
)

// HTTP client forms for TypeScript/JavaScript tool handlers beyond the literal callee list in
// tsHandlerFacts (fetch, axios.get, got, undici.request, ...). Three kinds of call are added:
//
//   - a library imported under another name (`import nodeFetch from "node-fetch"`,
//     `const { request } = require("undici")`, `import * as http from "axios"`);
//   - a verb the literal list lacks (axios.head, got.put, ky.post, superagent.get, ...);
//   - a call on a client instance created in the SAME FILE by axios.create(...), got.extend(...),
//     ky.create(...) / ky.extend(...), stored in a variable, a module constant, a class field or
//     `this.x = ...` in a constructor.
//
// An instance is tied to its client only by that same-file creation; nothing is guessed across
// files. The timeout and the base URL are read from both the create(...) config and the call, and
// `<client>.defaults.timeout = n` counts too.

// tsLegacyHTTPCallees are the callee texts tsHandlerFacts has always recognized. They keep the
// original option check (httpCallHasTimeout) and URL check (urlArgIsDynamic) byte for byte.
var tsLegacyHTTPCallees = map[string]bool{
	"fetch": true, "axios": true, "axios.get": true, "axios.post": true, "axios.put": true,
	"axios.delete": true, "axios.patch": true, "axios.request": true, "got": true, "got.get": true,
	"got.post": true, "undici.fetch": true, "undici.request": true,
}

type tsHTTPLib int

const (
	tsLibNone tsHTTPLib = iota
	tsLibAxios
	tsLibGot
	tsLibKy
	tsLibSuperagent
	tsLibFetch  // a fetch-shaped function: node-fetch, cross-fetch, isomorphic-fetch
	tsLibUndici // the undici namespace: request / fetch
)

// tsModuleLib maps an import specifier to the library it provides.
func tsModuleLib(mod string) tsHTTPLib {
	switch mod {
	case "axios":
		return tsLibAxios
	case "got":
		return tsLibGot
	case "ky", "ky-universal":
		return tsLibKy
	case "superagent":
		return tsLibSuperagent
	case "node-fetch", "cross-fetch", "isomorphic-fetch", "isomorphic-unfetch":
		return tsLibFetch
	case "undici", "node:undici":
		return tsLibUndici
	}
	return tsLibNone
}

var tsVerbs = map[tsHTTPLib]map[string]bool{
	tsLibAxios: {"get": true, "delete": true, "head": true, "options": true, "post": true, "put": true,
		"patch": true, "request": true, "postForm": true, "putForm": true, "patchForm": true},
	tsLibGot:        {"get": true, "post": true, "put": true, "patch": true, "head": true, "delete": true, "stream": true},
	tsLibKy:         {"get": true, "post": true, "put": true, "patch": true, "head": true, "delete": true},
	tsLibSuperagent: {"get": true, "post": true, "put": true, "patch": true, "head": true, "delete": true, "del": true, "options": true},
	tsLibUndici:     {"request": true, "fetch": true},
}

// tsHTTPClient is a client instance created in the file.
type tsHTTPClient struct {
	lib        tsHTTPLib
	timeout    bool // create config or `.defaults.timeout` bounds the call (or cannot be read)
	timeoutOff bool // `timeout: false` (ky): the default timeout is turned off
	base       bool // a base URL is configured (baseURL / prefixUrl)
}

// tsHTTPFile is what one file says about HTTP clients.
type tsHTTPFile struct {
	libs     map[string]tsHTTPLib // local name -> library (default, namespace or require binding)
	named    map[string]string    // local name -> "request" | "fetch" (named undici import)
	clients  map[string]*tsHTTPClient
	consts   map[string]*sitter.Node // NAME / this.field -> string or object literal value
	axiosDef bool                    // axios.defaults.timeout = ... somewhere in the file
}

// tsHTTPLazy builds the per-file view on first use: most handlers never need it.
type tsHTTPLazy struct {
	handler *sitter.Node
	src     []byte
	file    *tsHTTPFile
	done    bool
}

var tsHTTPGate = [][]byte{
	[]byte("axios"), []byte("fetch"), []byte("undici"), []byte("superagent"),
	[]byte("'got'"), []byte(`"got"`), []byte("'ky'"), []byte(`"ky"`), []byte("ky-universal"),
}

func (l *tsHTTPLazy) get() *tsHTTPFile {
	if l.done {
		return l.file
	}
	l.done = true
	gated := false
	for _, g := range tsHTTPGate {
		if bytes.Contains(l.src, g) {
			gated = true
			break
		}
	}
	if !gated || l.handler == nil {
		return nil
	}
	root := l.handler
	for root.Parent() != nil {
		root = root.Parent()
	}
	l.file = scanTSHTTPFile(root, l.src)
	return l.file
}

func tsUnwrap(n *sitter.Node) *sitter.Node {
	for n != nil {
		switch n.Type() {
		case "parenthesized_expression", "as_expression", "satisfies_expression", "non_null_expression", "await_expression":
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

func tsStringLit(n *sitter.Node, src []byte) (string, bool) {
	n = tsUnwrap(n)
	if n == nil {
		return "", false
	}
	switch n.Type() {
	case "string":
		t := astutil.NodeText(n, src)
		if len(t) >= 2 {
			return t[1 : len(t)-1], true
		}
	case "template_string":
		if n.NamedChildCount() == 0 {
			t := astutil.NodeText(n, src)
			if len(t) >= 2 {
				return t[1 : len(t)-1], true
			}
		}
	}
	return "", false
}

func tsPairKey(p *sitter.Node, src []byte) string {
	k := p.ChildByFieldName("key")
	if k == nil {
		return ""
	}
	switch k.Type() {
	case "property_identifier":
		return astutil.NodeText(k, src)
	case "string":
		if s, ok := tsStringLit(k, src); ok {
			return s
		}
	}
	return ""
}

// tsObjectProps returns an object literal's keyed values and whether it holds a spread (whose
// content is unknown).
func tsObjectProps(obj *sitter.Node, src []byte) (pairs map[string]*sitter.Node, spread bool) {
	pairs = map[string]*sitter.Node{}
	for i := 0; i < int(obj.NamedChildCount()); i++ {
		c := obj.NamedChild(i)
		switch c.Type() {
		case "pair":
			if k := tsPairKey(c, src); k != "" {
				pairs[k] = c.ChildByFieldName("value")
			}
		case "shorthand_property_identifier":
			pairs[astutil.NodeText(c, src)] = c
		case "spread_element":
			spread = true
		}
	}
	return pairs, spread
}

func tsFieldName(n *sitter.Node) *sitter.Node {
	if name := n.ChildByFieldName("name"); name != nil {
		return name
	}
	return n.ChildByFieldName("property") // the JavaScript grammar's field_definition
}

// scanTSHTTPFile reads imports, requires, client creations, defaults and constants from a file.
func scanTSHTTPFile(root *sitter.Node, src []byte) *tsHTTPFile {
	f := &tsHTTPFile{
		libs:    map[string]tsHTTPLib{"axios": tsLibAxios},
		named:   map[string]string{},
		clients: map[string]*tsHTTPClient{},
		consts:  map[string]*sitter.Node{},
	}
	// Pass 1: library bindings and constants.
	astutil.Walk(root, func(n *sitter.Node) bool {
		switch n.Type() {
		case "import_statement":
			f.readImport(n, src)
		case "variable_declarator":
			f.readDeclarator(n, src)
		case "public_field_definition", "field_definition":
			if name, v := tsFieldName(n), n.ChildByFieldName("value"); name != nil && v != nil {
				f.addConst("this."+astutil.NodeText(name, src), v)
			}
		}
		return true
	})
	// Pass 2: client creations and defaults (they need the library bindings from pass 1).
	astutil.Walk(root, func(n *sitter.Node) bool {
		switch n.Type() {
		case "variable_declarator":
			if name := n.ChildByFieldName("name"); name != nil && name.Type() == "identifier" {
				f.bindClient(astutil.NodeText(name, src), n.ChildByFieldName("value"), src)
			}
		case "public_field_definition", "field_definition":
			if name := tsFieldName(n); name != nil {
				f.bindClient("this."+astutil.NodeText(name, src), n.ChildByFieldName("value"), src)
			}
		case "assignment_expression":
			left, right := n.ChildByFieldName("left"), n.ChildByFieldName("right")
			if left == nil {
				return true
			}
			lt := astutil.NodeText(left, src)
			if left.Type() == "identifier" || strings.HasPrefix(lt, "this.") {
				f.bindClient(lt, right, src)
			}
			if recv, ok := strings.CutSuffix(lt, ".defaults.timeout"); ok {
				if f.libs[recv] == tsLibAxios {
					f.axiosDef = true
				}
				if c := f.clients[recv]; c != nil {
					c.timeout = true
				}
			}
			if recv, ok := strings.CutSuffix(lt, ".defaults.baseURL"); ok {
				if c := f.clients[recv]; c != nil {
					c.base = true
				}
			}
		}
		return true
	})
	return f
}

func (f *tsHTTPFile) addConst(key string, v *sitter.Node) {
	v = tsUnwrap(v)
	if v == nil {
		return
	}
	switch v.Type() {
	case "string", "template_string", "object", "member_expression", "identifier":
	default:
		return
	}
	// A name declared twice in the file (two methods each with their own `endpoint`) is ambiguous
	// without scopes: drop it rather than guess.
	if _, seen := f.consts[key]; seen {
		f.consts[key] = nil
		return
	}
	f.consts[key] = v
}

func (f *tsHTTPFile) readImport(n *sitter.Node, src []byte) {
	mod, ok := tsStringLit(n.ChildByFieldName("source"), src)
	if !ok {
		return
	}
	lib := tsModuleLib(mod)
	if lib == tsLibNone {
		return
	}
	for i := 0; i < int(n.NamedChildCount()); i++ {
		clause := n.NamedChild(i)
		if clause.Type() != "import_clause" {
			continue
		}
		for j := 0; j < int(clause.NamedChildCount()); j++ {
			c := clause.NamedChild(j)
			switch c.Type() {
			case "identifier":
				f.libs[astutil.NodeText(c, src)] = lib
			case "namespace_import":
				if c.NamedChildCount() > 0 {
					f.libs[astutil.NodeText(c.NamedChild(0), src)] = lib
				}
			case "named_imports":
				for k := 0; k < int(c.NamedChildCount()); k++ {
					spec := c.NamedChild(k)
					if spec.Type() != "import_specifier" {
						continue
					}
					name, local := spec.ChildByFieldName("name"), spec.ChildByFieldName("alias")
					if local == nil {
						local = name
					}
					if name != nil && local != nil {
						f.bindNamed(lib, astutil.NodeText(name, src), astutil.NodeText(local, src))
					}
				}
			}
		}
	}
}

// bindNamed handles `import { name as local } from <module>`.
func (f *tsHTTPFile) bindNamed(lib tsHTTPLib, name, local string) {
	switch {
	case lib == tsLibUndici && (name == "request" || name == "fetch"):
		f.named[local] = name
	case lib == tsLibGot && name == "got":
		f.libs[local] = tsLibGot
	case lib == tsLibAxios && name == "axios":
		f.libs[local] = tsLibAxios
	}
}

// readDeclarator handles `const x = require("m")` and `const { request } = require("undici")`, and
// records string / object constants.
func (f *tsHTTPFile) readDeclarator(n *sitter.Node, src []byte) {
	name, val := n.ChildByFieldName("name"), tsUnwrap(n.ChildByFieldName("value"))
	if name == nil || val == nil {
		return
	}
	if name.Type() == "identifier" {
		f.addConst(astutil.NodeText(name, src), val)
	}
	if val.Type() != "call_expression" {
		return
	}
	if fn := val.ChildByFieldName("function"); fn == nil || astutil.NodeText(fn, src) != "require" {
		return
	}
	mod, ok := tsStringLit(firstArg(val), src)
	if !ok {
		return
	}
	lib := tsModuleLib(mod)
	if lib == tsLibNone {
		return
	}
	switch name.Type() {
	case "identifier":
		f.libs[astutil.NodeText(name, src)] = lib
	case "object_pattern":
		for i := 0; i < int(name.NamedChildCount()); i++ {
			p := name.NamedChild(i)
			switch p.Type() {
			case "shorthand_property_identifier_pattern":
				t := astutil.NodeText(p, src)
				f.bindNamed(lib, t, t)
			case "pair_pattern":
				k, v := p.ChildByFieldName("key"), p.ChildByFieldName("value")
				if k != nil && v != nil {
					f.bindNamed(lib, astutil.NodeText(k, src), astutil.NodeText(v, src))
				}
			}
		}
	}
}

// bindClient records `key = <factory>(config)` when the right side creates a client.
func (f *tsHTTPFile) bindClient(key string, val *sitter.Node, src []byte) {
	val = tsUnwrap(val)
	if val == nil || val.Type() != "call_expression" {
		return
	}
	fn := val.ChildByFieldName("function")
	if fn == nil || fn.Type() != "member_expression" {
		return
	}
	obj, prop := fn.ChildByFieldName("object"), fn.ChildByFieldName("property")
	if obj == nil || prop == nil {
		return
	}
	lib := f.libs[astutil.NodeText(obj, src)]
	method := astutil.NodeText(prop, src)
	switch {
	case lib == tsLibAxios && method == "create",
		lib == tsLibGot && method == "extend",
		lib == tsLibKy && (method == "create" || method == "extend"):
	default:
		return
	}
	c := &tsHTTPClient{lib: lib}
	if cfg := tsUnwrap(firstArg(val)); cfg != nil && cfg.Type() == "object" {
		pairs, spread := tsObjectProps(cfg, src)
		for k := range timeoutOptionKeys {
			if _, ok := pairs[k]; ok {
				c.timeout = true
			}
		}
		if v, ok := pairs["timeout"]; ok && v != nil && astutil.NodeText(v, src) == "false" {
			c.timeout, c.timeoutOff = false, true
		}
		_, b1 := pairs["baseURL"]
		_, b2 := pairs["prefixUrl"]
		c.base = b1 || b2
		if spread {
			c.timeout = true // a spread may carry the timeout: unknown, so do not flag
		}
	} else if cfg != nil {
		c.timeout = true // config built elsewhere
	}
	f.clients[key] = c
}

// classify decides whether a call whose callee is not in the legacy list is an HTTP call on a
// recognized library or same-file client. It returns the library, the client (nil for a direct
// library call), the verb ("" for a callable) and ok.
func (f *tsHTTPFile) classify(fn *sitter.Node, text string) (lib tsHTTPLib, cl *tsHTTPClient, verb string, ok bool) {
	if f == nil {
		return
	}
	if fn.Type() == "identifier" {
		if c := f.clients[text]; c != nil {
			return c.lib, c, "", true
		}
		if l := f.libs[text]; l == tsLibAxios || l == tsLibGot || l == tsLibKy || l == tsLibFetch {
			return l, nil, "", true
		}
		if v, named := f.named[text]; named {
			return tsLibUndici, nil, v, true
		}
		return
	}
	if fn.Type() != "member_expression" {
		return
	}
	dot := strings.LastIndex(text, ".")
	if dot <= 0 {
		return
	}
	recv, m := text[:dot], text[dot+1:]
	if c := f.clients[recv]; c != nil {
		if tsVerbs[c.lib][m] {
			return c.lib, c, m, true
		}
		return
	}
	if l := f.libs[recv]; l != tsLibNone && tsVerbs[l][m] {
		return l, nil, m, true
	}
	return
}

// tsRecordLegacyHTTP is the original http_call handling for the literal callee list.
func tsRecordLegacyHTTP(out map[string]string, n *sitter.Node, src []byte, text string, credVars map[string]bool) {
	out["http_call"] = "true"
	if (text == "fetch" || text == "undici.fetch") && tsFetchCredHeaderRedirect(n, src, credVars) {
		out["cred_header_redirect"] = "true"
	}
	if urlArgIsDynamic(n, src) {
		out["dynamic_url"] = "true"
		if !URLArgSchemePinned(firstArg(n), src) {
			out["url_scheme_unpinned"] = "true"
		}
	}
	if !httpCallHasTimeout(n, src) {
		out["http_no_timeout"] = "true"
	}
}

// record sets the facts for a call found by classify.
func (f *tsHTTPFile) record(out map[string]string, n *sitter.Node, src []byte, lib tsHTTPLib, cl *tsHTTPClient, verb string, credVars map[string]bool) {
	out["http_call"] = "true"
	if (lib == tsLibFetch || (lib == tsLibUndici && verb == "fetch")) && tsFetchCredHeaderRedirect(n, src, credVars) {
		out["cred_header_redirect"] = "true"
	}
	if arg := f.urlArg(n, src); arg != nil && f.dynamicURL(arg, src, cl) {
		out["dynamic_url"] = "true"
		if !URLArgSchemePinned(arg, src) {
			out["url_scheme_unpinned"] = "true"
		}
	}
	if !f.hasTimeout(n, src, lib, cl, verb) {
		out["http_no_timeout"] = "true"
	}
}

// urlArg returns the node that carries the URL: the first argument, or the `url` of a config
// object (axios.request({url}) / instance({url})). nil when no URL is given.
func (f *tsHTTPFile) urlArg(call *sitter.Node, src []byte) *sitter.Node {
	a := tsUnwrap(firstArg(call))
	if a == nil {
		return nil
	}
	if a.Type() == "object" {
		pairs, _ := tsObjectProps(a, src)
		return pairs["url"]
	}
	return a
}

// dynamicURL mirrors urlArgIsDynamic for one argument, then clears what the same file proves
// fixed: a name or member path bound to a string literal, and a path under a configured base URL.
func (f *tsHTTPFile) dynamicURL(arg *sitter.Node, src []byte, cl *tsHTTPClient) bool {
	arg = tsUnwrap(arg)
	if arg == nil {
		return false
	}
	switch arg.Type() {
	case "string":
		return false
	case "template_string":
		if arg.NamedChildCount() == 0 {
			return false
		}
		return !(cl != nil && cl.base && tsStartsWithSlash(arg, src)) && !f.hostFixed(arg, src)
	case "binary_expression":
		return !(cl != nil && cl.base && tsStartsWithSlash(arg, src)) && !f.hostFixed(arg, src)
	case "identifier", "member_expression":
		return !f.resolvesToLiteral(arg, src)
	}
	return true
}

func tsStartsWithSlash(arg *sitter.Node, src []byte) bool {
	for arg != nil && arg.Type() == "binary_expression" {
		arg = arg.ChildByFieldName("left")
	}
	if arg == nil {
		return false
	}
	switch arg.Type() {
	case "string":
		s, _ := tsStringLit(arg, src)
		return strings.HasPrefix(s, "/")
	case "template_string":
		return strings.HasPrefix(astutil.NodeText(arg, src), "`/")
	}
	return false
}

// literalValue follows `NAME`, `this.field` and `OBJ.KEY` / `this.field.KEY` (through up to three
// aliases such as `const endpoint = this.urls.search`) to a string literal in this file.
func (f *tsHTTPFile) literalValue(arg *sitter.Node, src []byte, depth int) (string, bool) {
	arg = tsUnwrap(arg)
	if arg == nil || depth > 3 {
		return "", false
	}
	switch arg.Type() {
	case "string", "template_string":
		return tsStringLit(arg, src)
	case "identifier":
		if v := f.consts[astutil.NodeText(arg, src)]; v != nil {
			return f.literalValue(v, src, depth+1)
		}
	case "member_expression":
		obj, prop := arg.ChildByFieldName("object"), arg.ChildByFieldName("property")
		if obj == nil || prop == nil {
			return "", false
		}
		o := f.consts[astutil.NodeText(obj, src)]
		for i := 0; o != nil && o.Type() != "object" && i < 3; i++ {
			o = f.consts[astutil.NodeText(o, src)]
		}
		if o == nil || o.Type() != "object" {
			return "", false
		}
		pairs, _ := tsObjectProps(o, src)
		if v, ok := pairs[astutil.NodeText(prop, src)]; ok {
			return f.literalValue(v, src, depth+1)
		}
	}
	return "", false
}

func (f *tsHTTPFile) resolvesToLiteral(arg *sitter.Node, src []byte) bool {
	_, ok := f.literalValue(arg, src, 0)
	return ok
}

// hostFixed reports whether a template or concatenation starts with something that fixes scheme and
// host: a literal `scheme://host/`, or a `${...}` that resolves to a literal absolute URL. What
// follows is a path or query, which does not choose the host.
func (f *tsHTTPFile) hostFixed(arg *sitter.Node, src []byte) bool {
	for arg != nil && arg.Type() == "binary_expression" {
		arg = arg.ChildByFieldName("left")
	}
	if arg == nil {
		return false
	}
	var prefix string
	complete := false // prefix is a whole resolved value, not a cut-off template head
	switch arg.Type() {
	case "string":
		return false // a plain literal is not dynamic anyway
	case "template_string":
		t := astutil.NodeText(arg, src)
		if strings.HasPrefix(t, "`${") && arg.NamedChildCount() > 0 {
			first := arg.NamedChild(0)
			if first.Type() == "template_substitution" && first.NamedChildCount() > 0 {
				v, ok := f.literalValue(first.NamedChild(0), src, 0)
				if !ok {
					return false
				}
				prefix, complete = v, true
				break
			}
		}
		prefix = strings.TrimPrefix(t, "`")
		if i := strings.Index(prefix, "${"); i >= 0 {
			prefix = prefix[:i]
		}
	default:
		v, ok := f.literalValue(arg, src, 0)
		if !ok {
			return false
		}
		prefix, complete = v, true
	}
	i := strings.Index(prefix, "://")
	if i <= 0 {
		return false
	}
	rest := prefix[i+3:]
	return rest != "" && (strings.Contains(rest, "/") || complete)
}

// tsConfigArgs returns the argument nodes that can carry request options for the call shape.
func tsConfigArgs(call *sitter.Node, lib tsHTTPLib, verb string) []*sitter.Node {
	args := call.ChildByFieldName("arguments")
	if args == nil {
		return nil
	}
	at := func(i int) []*sitter.Node {
		if i < int(args.NamedChildCount()) {
			return []*sitter.Node{args.NamedChild(i)}
		}
		return nil
	}
	switch {
	case lib == tsLibAxios && (verb == "post" || verb == "put" || verb == "patch" || strings.HasSuffix(verb, "Form")):
		return at(2)
	case lib == tsLibAxios && (verb == "" || verb == "request"):
		return append(at(0), at(1)...)
	case lib == tsLibAxios:
		return at(1)
	case verb == "":
		return append(at(0), at(1)...)
	}
	return at(1)
}

// hasTimeout reports whether a call to a recognized client is bounded: by the client's create
// config or defaults, by ky's default timeout, by a superagent .timeout() in the chain, or by an
// option on the call. An option argument built elsewhere (an identifier, a call, an object with a
// spread) cannot be read and counts as bounded, so the new forms do not add noise.
func (f *tsHTTPFile) hasTimeout(call *sitter.Node, src []byte, lib tsHTTPLib, cl *tsHTTPClient, verb string) bool {
	if cl != nil && cl.timeout {
		return true
	}
	if lib == tsLibAxios && f.axiosDef {
		return true
	}
	switch lib {
	case tsLibFetch, tsLibUndici:
		return httpCallHasTimeout(call, src)
	case tsLibSuperagent:
		return tsChainHasTimeout(call, src)
	}
	for _, a := range tsConfigArgs(call, lib, verb) {
		a = tsUnwrap(a)
		if a == nil {
			continue
		}
		if a.Type() != "object" {
			if t := a.Type(); t == "identifier" || t == "call_expression" || t == "member_expression" {
				return true
			}
			continue
		}
		pairs, spread := tsObjectProps(a, src)
		if spread {
			return true
		}
		for k := range timeoutOptionKeys {
			if v, ok := pairs[k]; ok {
				if lib == tsLibKy && k == "timeout" && v != nil && astutil.NodeText(v, src) == "false" {
					return false
				}
				return true
			}
		}
	}
	// ky times out after 10 s by default unless the client or the call turned it off.
	return lib == tsLibKy && (cl == nil || !cl.timeoutOff)
}

// tsChainHasTimeout looks along the method chain that starts at a superagent call for `.timeout(...)`.
func tsChainHasTimeout(call *sitter.Node, src []byte) bool {
	cur := call
	for {
		p := cur.Parent()
		if p == nil {
			return false
		}
		if p.Type() == "await_expression" || p.Type() == "parenthesized_expression" {
			cur = p
			continue
		}
		if p.Type() != "member_expression" {
			return false
		}
		if o := p.ChildByFieldName("object"); o == nil || !o.Equal(cur) {
			return false
		}
		if prop := p.ChildByFieldName("property"); prop != nil && astutil.NodeText(prop, src) == "timeout" {
			return true
		}
		gp := p.Parent()
		if gp == nil || gp.Type() != "call_expression" {
			return false
		}
		cur = gp
	}
}
