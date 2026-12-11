package analysis

import (
	"strings"

	sitter "github.com/smacker/go-tree-sitter"

	"github.com/trustabl/trustabl/internal/analysis/astutil"
	"github.com/trustabl/trustabl/internal/models"
)

// Low-level MCP server tools: the tool list is returned from a handler for the tools/list
// request and calls are dispatched by name in a handler for tools/call:
//
//	const server = new Server(info, { capabilities: { tools: {} } });
//	server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: [ {name, description, inputSchema}, ... ] }));
//	server.setRequestHandler(CallToolRequestSchema, async (request) => {
//	  switch (request.params.name) { case "a": ...; case "b": ...; }
//	});
//
// The v1 SDK passes the request schema constants; the v2 SDK passes the method string
// ('tools/list', 'tools/call'). Both are recognized.
//
// Every entry of a tools array literal becomes a ToolDef (name, description, parameter names from
// inputSchema.properties). The handler of each tool is the code its name selects in the call
// handler: a `switch` case, an `if (name === "x")` branch, or an entry of an object literal of
// handlers indexed by the name. Handler facts come from that code plus, one hop, the same-file
// method (`this.search(...)`) or function it calls. A tool whose name matches no branch is still
// reported, without handler facts. A list that is not an array literal in the same file
// (`tools: doc.tools`, `tools.map(...)`, spreads) yields nothing for the unreadable part.

const (
	tsMCPListMethod = "tools/list"
	tsMCPCallMethod = "tools/call"
)

var tsMCPTypesModules = []string{
	"@modelcontextprotocol/sdk/types.js",
	"@modelcontextprotocol/sdk/types",
	"@modelcontextprotocol/server",
}

// discoverTSMCPLowLevelInFile finds the low-level tool list/call handler pairs in a file. The
// caller has already applied the SDK import gate.
func discoverTSMCPLowLevelInFile(pf ParsedFile, aliases map[string]string, consts map[string]*sitter.Node) []models.ToolDef {
	root := pf.Tree.RootNode()
	receivers := tsMCPReceivers(root, pf.Source, aliases)
	if len(receivers) == 0 {
		return nil
	}
	typeAliases := astutil.TSImportAliasesAny(root, pf.Source, tsMCPTypesModules)

	type pair struct{ list, call *sitter.Node }
	byRecv := map[string]*pair{}
	var order []string
	astutil.Walk(root, func(n *sitter.Node) bool {
		if n.Type() != "call_expression" {
			return true
		}
		fn := n.ChildByFieldName("function")
		if fn == nil || fn.Type() != "member_expression" {
			return true
		}
		prop := fn.ChildByFieldName("property")
		obj := fn.ChildByFieldName("object")
		if prop == nil || obj == nil || astutil.NodeText(prop, pf.Source) != "setRequestHandler" {
			return true
		}
		recv := astutil.NodeText(obj, pf.Source)
		if !receivers[recv] {
			// McpServer exposes its low-level Server as `.server`.
			if recv = strings.TrimSuffix(recv, ".server"); !receivers[recv] {
				return true
			}
		}
		args := n.ChildByFieldName("arguments")
		if args == nil {
			return true
		}
		pos := positionalArgs(args)
		if len(pos) < 2 {
			return true
		}
		var method string
		switch pos[0].Type() {
		case "string":
			method = tsStringLiteralText(pos[0], pf.Source)
		case "identifier", "member_expression":
			text := astutil.NodeText(pos[0], pf.Source)
			if pos[0].Type() == "member_expression" {
				text = astutil.NodeText(pos[0].ChildByFieldName("property"), pf.Source)
			}
			canon := text
			if c, ok := typeAliases[text]; ok {
				canon = c
			}
			switch canon {
			case "ListToolsRequestSchema":
				method = tsMCPListMethod
			case "CallToolRequestSchema":
				method = tsMCPCallMethod
			}
		}
		if method != tsMCPListMethod && method != tsMCPCallMethod {
			return true
		}
		p := byRecv[recv]
		if p == nil {
			p = &pair{}
			byRecv[recv] = p
			order = append(order, recv)
		}
		if method == tsMCPListMethod && p.list == nil {
			p.list = pos[1]
		}
		if method == tsMCPCallMethod && p.call == nil {
			p.call = pos[1]
		}
		return true
	})

	var out []models.ToolDef
	for _, recv := range order {
		p := byRecv[recv]
		if p.list == nil {
			continue
		}
		var disp map[string][]*sitter.Node
		var dispTry map[string]bool
		if p.call != nil {
			disp, dispTry = tsMCPDispatch(p.call, pf, tsScopedConsts(p.call, pf, consts))
		}
		listConsts := tsScopedConsts(p.list, pf, consts)
		for _, el := range tsMCPListedTools(p.list, listConsts, pf.Source) {
			td := tsMCPLowLevelTool(el, pf, listConsts)
			if nodes := disp[td.Name]; td.Name != "" && len(nodes) > 0 {
				facts := map[string]string{}
				for _, hn := range nodes {
					tsMergeFacts(facts, tsHandlerFacts(hn, pf.Source))
					for _, callee := range tsMCPSameFileCallees(hn, pf, consts) {
						tsMergeFacts(facts, tsHandlerFacts(callee, pf.Source))
					}
				}
				if dispTry[td.Name] {
					facts["try_catch"] = "true"
				}
				if len(facts) > 0 {
					if td.Facts == nil {
						td.Facts = map[string]string{}
					}
					tsMergeFacts(td.Facts, facts)
				}
			}
			out = append(out, td)
		}
	}
	return out
}

func tsMergeFacts(dst, src map[string]string) {
	for k, v := range src {
		if dst[k] != "true" {
			dst[k] = v
		}
	}
}

// tsMCPReceivers returns the source text of every expression bound to a server instance in the
// file: `const s = new Server(...)`, `this.server = new Server(...)`, and parameters typed as a
// server class. `.server` on a McpServer (its inner low-level Server) is stripped by the caller.
func tsMCPReceivers(root *sitter.Node, src []byte, aliases map[string]string) map[string]bool {
	out := map[string]bool{}
	astutil.Walk(root, func(n *sitter.Node) bool {
		switch n.Type() {
		case "new_expression":
			ctor := n.ChildByFieldName("constructor")
			if ctor == nil || ctor.Type() != "identifier" || !tsMCPServerClasses[aliases[astutil.NodeText(ctor, src)]] {
				return true
			}
			p := n.Parent()
			for p != nil && (p.Type() == "parenthesized_expression" || p.Type() == "as_expression") {
				p = p.Parent()
			}
			if p == nil {
				return true
			}
			switch p.Type() {
			case "variable_declarator":
				if nm := p.ChildByFieldName("name"); nm != nil && nm.Type() == "identifier" {
					out[astutil.NodeText(nm, src)] = true
				}
			case "assignment_expression":
				if l := p.ChildByFieldName("left"); l != nil {
					out[astutil.NodeText(l, src)] = true
				}
			}
		case "required_parameter", "optional_parameter":
			pat, typ := n.ChildByFieldName("pattern"), n.ChildByFieldName("type")
			if pat == nil || typ == nil || pat.Type() != "identifier" {
				return true
			}
			for i := 0; i < int(typ.NamedChildCount()); i++ {
				if tn := typ.NamedChild(i); tn.Type() == "type_identifier" && tsMCPServerClasses[aliases[astutil.NodeText(tn, src)]] {
					out[astutil.NodeText(pat, src)] = true
				}
			}
		}
		return true
	})
	return out
}

// tsMCPListedTools returns the object-literal entries of the array a tools/list handler returns.
func tsMCPListedTools(handler *sitter.Node, consts map[string]*sitter.Node, src []byte) []*sitter.Node {
	var returned []*sitter.Node
	body := handler.ChildByFieldName("body")
	if body == nil {
		return nil
	}
	if body.Type() == "statement_block" {
		astutil.Walk(body, func(n *sitter.Node) bool {
			switch n.Type() {
			case "arrow_function", "function_expression", "function_declaration", "method_definition":
				return false // a nested function's returns are not the handler's
			case "return_statement":
				if n.NamedChildCount() > 0 {
					returned = append(returned, n.NamedChild(0))
				}
			}
			return true
		})
	} else {
		returned = append(returned, body)
	}
	var out []*sitter.Node
	for _, r := range returned {
		r = tsUnwrapResolve(r, consts, src)
		// Promise.resolve({ tools: [...] })
		if r != nil && r.Type() == "call_expression" {
			if fn := r.ChildByFieldName("function"); fn != nil && astutil.NodeText(fn, src) == "Promise.resolve" {
				if a := firstArg(r); a != nil {
					r = tsUnwrapResolve(a, consts, src)
				}
			}
		}
		if r == nil || r.Type() != "object" {
			continue
		}
		var arr *sitter.Node
		if v := getObjectProperty(r, "tools", src); v != nil {
			arr = tsUnwrapResolve(v, consts, src)
		} else {
			for i := 0; i < int(r.NamedChildCount()); i++ { // { tools } shorthand
				c := r.NamedChild(i)
				if c.Type() == "shorthand_property_identifier" && astutil.NodeText(c, src) == "tools" {
					if v, ok := consts[astutil.NodeText(c, src)]; ok {
						arr = tsUnwrapResolve(v, consts, src)
					}
				}
			}
		}
		if arr == nil || arr.Type() != "array" {
			continue
		}
		for i := 0; i < int(arr.NamedChildCount()); i++ {
			el := tsUnwrapResolve(arr.NamedChild(i), consts, src)
			if el != nil && el.Type() == "object" {
				out = append(out, el)
			}
		}
	}
	return out
}

// tsUnwrapResolve strips parentheses/`as`/`satisfies` and follows same-file constants.
func tsUnwrapResolve(n *sitter.Node, consts map[string]*sitter.Node, src []byte) *sitter.Node {
	return resolveTSConst(n, consts, src)
}

func tsMCPLowLevelTool(obj *sitter.Node, pf ParsedFile, consts map[string]*sitter.Node) models.ToolDef {
	td := models.ToolDef{
		Kind:     models.KindMCPTool,
		Language: models.LanguageTypeScript,
		Location: models.Location{
			FilePath: pf.RelPath,
			Line:     int(obj.StartPoint().Row) + 1,
			EndLine:  int(obj.EndPoint().Row) + 1,
		},
	}
	if v := getObjectProperty(obj, "name", pf.Source); v != nil {
		td.Name = tsMCPLiteralText(v, consts, pf.Source)
	}
	if d := getObjectProperty(obj, "description", pf.Source); d != nil {
		td.Description = tsMCPLiteralText(d, consts, pf.Source)
		markComputedDescription(&td, d, consts, pf.Source)
	}
	if sch := getObjectProperty(obj, "inputSchema", pf.Source); sch != nil {
		sch = resolveTSConst(sch, consts, pf.Source)
		if sch.Type() == "object" {
			if props := getObjectProperty(sch, "properties", pf.Source); props != nil {
				if props = resolveTSConst(props, consts, pf.Source); props.Type() == "object" {
					if names := objectKeyNames(props, pf.Source); len(names) > 0 {
						td.HasTypedParams = true
						td.ParamNames = names
					}
				}
			}
		} else if names, typed := tsZodParamNames(sch, pf.Source); typed {
			td.HasTypedParams = true // a schema constructor such as zodToJsonSchema(...)
			td.ParamNames = names
		}
	}
	return td
}

// tsMCPDispatch locates, in a tools/call handler, the code each tool name selects. It returns the
// nodes per name and, per name, whether the dispatch sits inside a try block with a catch clause.
func tsMCPDispatch(handler *sitter.Node, pf ParsedFile, consts map[string]*sitter.Node) (map[string][]*sitter.Node, map[string]bool) {
	nodes := map[string][]*sitter.Node{}
	inTry := map[string]bool{}
	nameTexts := tsMCPNameExprs(handler, pf.Source)
	if len(nameTexts) == 0 {
		return nodes, inTry
	}
	add := func(name string, n *sitter.Node, dispatch *sitter.Node) {
		if name == "" || n == nil {
			return
		}
		nodes[name] = append(nodes[name], n)
		if tsInsideTryWithCatch(dispatch, handler) {
			inTry[name] = true
		}
	}
	isName := func(n *sitter.Node) bool {
		for n != nil && n.Type() == "parenthesized_expression" && n.NamedChildCount() == 1 {
			n = n.NamedChild(0)
		}
		return n != nil && nameTexts[strings.TrimSpace(astutil.NodeText(n, pf.Source))]
	}
	astutil.Walk(handler, func(n *sitter.Node) bool {
		switch n.Type() {
		case "switch_statement":
			if !isName(n.ChildByFieldName("value")) {
				return true
			}
			body := n.ChildByFieldName("body")
			if body == nil {
				return true
			}
			var pending []string
			for i := 0; i < int(body.NamedChildCount()); i++ {
				c := body.NamedChild(i)
				switch c.Type() {
				case "switch_case":
					v := c.ChildByFieldName("value")
					if v != nil {
						if name := tsMCPLiteralText(v, consts, pf.Source); name != "" {
							pending = append(pending, name)
						} else {
							pending = nil // unreadable label: do not attach what follows to earlier labels
						}
					}
					if tsSwitchCaseHasBody(c) {
						for _, name := range pending {
							add(name, c, n)
						}
						pending = nil
					}
				case "switch_default":
					pending = nil
				}
			}
		case "if_statement":
			// Only the head of a chain; else-if links are reached through it.
			if p := n.Parent(); p != nil && p.Type() == "else_clause" {
				return true
			}
			for cur := n; cur != nil && cur.Type() == "if_statement"; {
				cond := cur.ChildByFieldName("condition")
				if names, ok := tsMCPNameComparisons(cond, isName, consts, pf.Source); ok {
					for _, name := range names {
						add(name, cur.ChildByFieldName("consequence"), n)
					}
				}
				alt := cur.ChildByFieldName("alternative")
				if alt != nil && alt.Type() == "else_clause" && alt.NamedChildCount() > 0 {
					alt = alt.NamedChild(0)
				}
				cur = alt
			}
		case "subscript_expression":
			// handlers[name]: an object literal of handlers keyed by tool name.
			idx := n.ChildByFieldName("index")
			obj := n.ChildByFieldName("object")
			if idx == nil || obj == nil || !isName(idx) {
				return true
			}
			m := resolveTSConst(obj, consts, pf.Source)
			if m == nil || m.Type() != "object" {
				return true
			}
			for i := 0; i < int(m.NamedChildCount()); i++ {
				c := m.NamedChild(i)
				switch c.Type() {
				case "pair":
					k, v := c.ChildByFieldName("key"), c.ChildByFieldName("value")
					if k == nil || v == nil {
						continue
					}
					name := tsObjectKeyText(k, pf.Source)
					if name == "" {
						continue
					}
					v = resolveTSConst(v, consts, pf.Source)
					add(name, v, n)
				case "method_definition":
					if k := c.ChildByFieldName("name"); k != nil {
						add(tsObjectKeyText(k, pf.Source), c, n)
					}
				}
			}
		}
		return true
	})
	return nodes, inTry
}

func tsObjectKeyText(k *sitter.Node, src []byte) string {
	switch k.Type() {
	case "property_identifier":
		return astutil.NodeText(k, src)
	case "string":
		return tsStringLiteralText(k, src)
	}
	return ""
}

func tsSwitchCaseHasBody(c *sitter.Node) bool {
	// the first named child is the case value; anything after it is the body
	return c.NamedChildCount() > 1
}

// tsMCPNameComparisons reads a condition made only of `<name> === "lit"` / `==` comparisons joined
// by `||`, returning the literals. Any other shape (`&&`, calls, negation) is not a dispatch.
func tsMCPNameComparisons(cond *sitter.Node, isName func(*sitter.Node) bool, consts map[string]*sitter.Node, src []byte) ([]string, bool) {
	if cond == nil {
		return nil, false
	}
	switch cond.Type() {
	case "parenthesized_expression":
		if cond.NamedChildCount() != 1 {
			return nil, false
		}
		return tsMCPNameComparisons(cond.NamedChild(0), isName, consts, src)
	case "binary_expression":
		op := cond.ChildByFieldName("operator")
		l, r := cond.ChildByFieldName("left"), cond.ChildByFieldName("right")
		if op == nil || l == nil || r == nil {
			return nil, false
		}
		switch astutil.NodeText(op, src) {
		case "||":
			a, ok1 := tsMCPNameComparisons(l, isName, consts, src)
			b, ok2 := tsMCPNameComparisons(r, isName, consts, src)
			if !ok1 || !ok2 {
				return nil, false
			}
			return append(a, b...), true
		case "===", "==":
			if isName(r) {
				l, r = r, l
			}
			if !isName(l) {
				return nil, false
			}
			if name := tsMCPLiteralText(r, consts, src); name != "" {
				return []string{name}, true
			}
		}
	}
	return nil, false
}

// tsMCPNameExprs returns the expression texts that denote the requested tool name inside a
// tools/call handler: `<req>.params.name`, a destructured or assigned local, and `params.name`
// when the parameter is destructured.
func tsMCPNameExprs(handler *sitter.Node, src []byte) map[string]bool {
	out := map[string]bool{}
	var param *sitter.Node
	if p := handler.ChildByFieldName("parameter"); p != nil {
		param = p
	} else if ps := handler.ChildByFieldName("parameters"); ps != nil && ps.NamedChildCount() > 0 {
		first := ps.NamedChild(0)
		param = first
		if pat := first.ChildByFieldName("pattern"); pat != nil {
			param = pat
		}
	}
	paramsText := ""
	if param != nil {
		switch param.Type() {
		case "identifier":
			paramsText = astutil.NodeText(param, src) + ".params"
		case "object_pattern":
			for i := 0; i < int(param.NamedChildCount()); i++ {
				c := param.NamedChild(i)
				switch c.Type() {
				case "shorthand_property_identifier_pattern":
					if astutil.NodeText(c, src) == "params" {
						paramsText = "params"
					}
				case "pair_pattern": // ({ params: { name } })
					k, v := c.ChildByFieldName("key"), c.ChildByFieldName("value")
					if k != nil && v != nil && astutil.NodeText(k, src) == "params" && v.Type() == "object_pattern" {
						tsAddNameFromPattern(v, src, out)
					}
				}
			}
		}
	}
	if paramsText == "" && len(out) == 0 {
		return out
	}
	if paramsText != "" {
		out[paramsText+".name"] = true
	}
	// Locals: `const { name } = <req>.params;` and `const toolName = <req>.params.name;`.
	astutil.Walk(handler, func(n *sitter.Node) bool {
		if n.Type() != "variable_declarator" {
			return true
		}
		nm, val := n.ChildByFieldName("name"), n.ChildByFieldName("value")
		if nm == nil || val == nil {
			return true
		}
		vt := strings.TrimSpace(astutil.NodeText(val, src))
		switch nm.Type() {
		case "object_pattern":
			if paramsText != "" && vt == paramsText {
				tsAddNameFromPattern(nm, src, out)
			}
		case "identifier":
			if out[vt] {
				out[astutil.NodeText(nm, src)] = true
			}
		}
		return true
	})
	return out
}

// tsAddNameFromPattern records the local bound to the `name` key of an object pattern.
func tsAddNameFromPattern(pat *sitter.Node, src []byte, out map[string]bool) {
	for i := 0; i < int(pat.NamedChildCount()); i++ {
		c := pat.NamedChild(i)
		switch c.Type() {
		case "shorthand_property_identifier_pattern":
			if astutil.NodeText(c, src) == "name" {
				out["name"] = true
			}
		case "pair_pattern":
			k, v := c.ChildByFieldName("key"), c.ChildByFieldName("value")
			if k != nil && v != nil && astutil.NodeText(k, src) == "name" && v.Type() == "identifier" {
				out[astutil.NodeText(v, src)] = true
			}
		}
	}
}

// tsInsideTryWithCatch reports whether n sits in the body of a try statement that has a catch
// clause, below the handler.
func tsInsideTryWithCatch(n, handler *sitter.Node) bool {
	for cur := n.Parent(); cur != nil; cur = cur.Parent() {
		if cur.StartByte() == handler.StartByte() && cur.EndByte() == handler.EndByte() {
			return false
		}
		if cur.Type() == "try_statement" && cur.ChildByFieldName("handler") != nil {
			if body := cur.ChildByFieldName("body"); body != nil &&
				n.StartByte() >= body.StartByte() && n.EndByte() <= body.EndByte() {
				return true
			}
		}
	}
	return false
}

// tsMCPSameFileCallees returns the bodies of same-file functions the handler code calls directly,
// one hop: `this.method(...)` resolved in the enclosing class, and `fn(...)` for a function or an
// arrow-function constant declared once in the file. Nothing is followed further.
func tsMCPSameFileCallees(n *sitter.Node, pf ParsedFile, consts map[string]*sitter.Node) []*sitter.Node {
	var class *sitter.Node
	for cur := n.Parent(); cur != nil; cur = cur.Parent() {
		if cur.Type() == "class_body" {
			class = cur
			break
		}
	}
	seen := map[string]bool{}
	var out []*sitter.Node
	astutil.Walk(n, func(c *sitter.Node) bool {
		if c.Type() != "call_expression" {
			return true
		}
		fn := c.ChildByFieldName("function")
		if fn == nil {
			return true
		}
		var target *sitter.Node
		var key string
		switch fn.Type() {
		case "member_expression":
			obj, prop := fn.ChildByFieldName("object"), fn.ChildByFieldName("property")
			if class == nil || obj == nil || prop == nil || obj.Type() != "this" {
				return true
			}
			key = "this." + astutil.NodeText(prop, pf.Source)
			if seen[key] {
				return true
			}
			target = tsClassMethod(class, astutil.NodeText(prop, pf.Source), pf.Source)
		case "identifier":
			name := astutil.NodeText(fn, pf.Source)
			key = name
			if seen[key] {
				return true
			}
			if v, ok := consts[name]; ok && (v.Type() == "arrow_function" || v.Type() == "function_expression") {
				target = v
			} else {
				target = tsUniqueFunctionDecl(pf, name)
			}
		}
		if target != nil {
			seen[key] = true
			out = append(out, target)
		}
		return true
	})
	return out
}

func tsClassMethod(class *sitter.Node, name string, src []byte) *sitter.Node {
	var found *sitter.Node
	count := 0
	for i := 0; i < int(class.NamedChildCount()); i++ {
		c := class.NamedChild(i)
		if c.Type() != "method_definition" {
			continue
		}
		if nm := c.ChildByFieldName("name"); nm != nil && astutil.NodeText(nm, src) == name {
			found = c
			count++
		}
	}
	if count != 1 {
		return nil // overloads or none: ambiguous
	}
	return found
}

func tsUniqueFunctionDecl(pf ParsedFile, name string) *sitter.Node {
	var found *sitter.Node
	count := 0
	astutil.Walk(pf.Tree.RootNode(), func(n *sitter.Node) bool {
		if n.Type() == "function_declaration" {
			if nm := n.ChildByFieldName("name"); nm != nil && astutil.NodeText(nm, pf.Source) == name {
				found = n
				count++
			}
		}
		return true
	})
	if count != 1 {
		return nil
	}
	return found
}

// tsScopedConsts overlays the constants declared exactly once inside a handler on the file's
// constants, so a local `const tools = [...]` is read even when another function in the file
// declares a different `tools` (which makes the name ambiguous at file level).
func tsScopedConsts(handler *sitter.Node, pf ParsedFile, file map[string]*sitter.Node) map[string]*sitter.Node {
	local := map[string]*sitter.Node{}
	dup := map[string]bool{}
	astutil.Walk(handler, func(n *sitter.Node) bool {
		if n.Type() != "variable_declarator" {
			return true
		}
		nm, val := n.ChildByFieldName("name"), n.ChildByFieldName("value")
		if nm == nil || val == nil || nm.Type() != "identifier" {
			return true
		}
		key := astutil.NodeText(nm, pf.Source)
		if _, seen := local[key]; seen {
			dup[key] = true
		}
		local[key] = val
		return true
	})
	out := make(map[string]*sitter.Node, len(file)+len(local))
	for k, v := range file {
		out[k] = v
	}
	for k, v := range local {
		if dup[k] {
			delete(out, k)
		} else {
			out[k] = v
		}
	}
	return out
}
