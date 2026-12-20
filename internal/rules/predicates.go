package rules

import (
	"path"
	"regexp"
	"strings"

	sitter "github.com/smacker/go-tree-sitter"

	"github.com/trustabl/trustabl/internal/analysis"
	"github.com/trustabl/trustabl/internal/analysis/astutil"
	"github.com/trustabl/trustabl/internal/models"
	"github.com/trustabl/trustabl/internal/pathclass"
)

// ─── bool predicates ─────────────────────────────────────────────────────────

func PredHasDocstring(t models.ToolDef) bool {
	return strings.TrimSpace(t.Description) != "" || descriptionComputed(t)
}

// descriptionComputed reports a TypeScript MCP tool whose description is written but computed
// (a call, a template with substitutions, a property read), so its text is not known.
func descriptionComputed(t models.ToolDef) bool {
	return t.Facts["description_computed"] == "true"
}

func PredHasParams(t models.ToolDef) bool {
	return len(t.ParamNames) > 0
}

func PredHasTypedParams(t models.ToolDef) bool {
	return t.HasTypedParams
}

// PredHasRaise reports whether the tool body raises an uncaught-by-default
// error. For TypeScript tools it reads the discovery-computed "throws" fact
// (set by tsHandlerFacts for `throw` statements); the Python AST walk matches
// "raise_statement", a node type the TS grammar does not have, so without the
// branch this returned false for every TS tool — a silent miss that would let
// a TS error-contract rule load and validate but never fire.
func PredHasRaise(t models.ToolDef, pf analysis.ParsedFile) bool {
	if models.IsTSOrJS(t.Language) {
		return t.Facts["throws"] == "true"
	}
	root := analysis.FindFunctionNode(t, pf)
	if root == nil {
		return false
	}
	return len(astutil.FindAll(root, "raise_statement")) > 0
}

// PredHasTryExcept reports whether the tool body wraps work in a structured
// error handler. For TypeScript tools it reads the discovery-computed
// "try_catch" fact. The Python path matches "try_statement" on the tool's own
// function node; the TS fact is scoped to the handler node for the same
// reason, so a try/catch in a sibling function does not silence the rule.
func PredHasTryExcept(t models.ToolDef, pf analysis.ParsedFile) bool {
	if models.IsTSOrJS(t.Language) {
		return t.Facts["try_catch"] == "true"
	}
	root := analysis.FindFunctionNode(t, pf)
	if root == nil {
		return false
	}
	return len(astutil.FindAll(root, "try_statement")) > 0
}

func PredHasShellCall(t models.ToolDef, pf analysis.ParsedFile) bool {
	// TypeScript tools carry the signal as a discovery-computed fact (set by
	// tsHandlerFacts for child_process / exec / spawn callees); the Python AST
	// walk below does not understand the TS grammar. Branch on language so the
	// Python path stays byte-identical.
	if models.IsTSOrJS(t.Language) {
		return t.Facts["shells_out"] == "true"
	}
	root := analysis.FindFunctionNode(t, pf)
	if root == nil {
		return false
	}
	found := false
	astutil.Walk(root, func(n *sitter.Node) bool {
		if found {
			return false
		}
		if n.Type() != "call" {
			return true
		}
		fn := n.ChildByFieldName("function")
		if fn == nil {
			return true
		}
		c := astutil.NodeText(fn, pf.Source)
		if analysis.IsPyShellCallee(c) || c == "os.popen" {
			found = true
			return false
		}
		return true
	})
	return found
}

// PredHasCodeExecCall reports whether the tool body invokes dynamic code
// execution primitives. For TypeScript tools it reads the discovery-computed
// "code_exec" fact (set by tsHandlerFacts for bare `eval(...)` callees and
// `new Function(...)` expressions). For Python tools it walks the AST for
// bare eval/exec/compile builtin callees — safe attribute calls like
// re.compile are not flagged, the false positive that substring matching on
// "compile(" cannot avoid.
func PredHasCodeExecCall(t models.ToolDef, pf analysis.ParsedFile) bool {
	// TypeScript tools carry the signal as a discovery-computed fact; the
	// Python AST walk below does not understand the TS grammar. Branch on
	// language so the Python path stays byte-identical.
	if models.IsTSOrJS(t.Language) {
		return t.Facts["code_exec"] == "true"
	}
	root := analysis.FindFunctionNode(t, pf)
	if root == nil {
		return false
	}
	found := false
	astutil.Walk(root, func(n *sitter.Node) bool {
		if found {
			return false
		}
		if n.Type() != "call" {
			return true
		}
		fn := n.ChildByFieldName("function")
		if fn == nil {
			return true
		}
		if analysis.IsPyCodeExecCallee(astutil.NodeText(fn, pf.Source)) {
			found = true
			return false
		}
		return true
	})
	return found
}

// PredHasPrintCall reports whether the tool body writes diagnostics to stdout.
// For Python it matches the bare `print` callee only, so pprint() and other
// callees whose text merely contains "print(" are not flagged — the false
// positive that substring matching cannot avoid.
//
// TypeScript tools carry the signal as a discovery-computed fact (set by
// tsHandlerFacts for console.log / console.info / console.debug /
// process.stdout.write). The Python AST walk below looks for the "call"
// node type, which does not exist in the TS grammar — it uses
// "call_expression" — so without this branch the predicate was structurally
// always false for TS and any typescript rule using it could never fire.
// Branch on language so the Python path stays byte-identical, mirroring
// PredHasShellCall / PredHasWriteCall.
func PredHasPrintCall(t models.ToolDef, pf analysis.ParsedFile) bool {
	if models.IsTSOrJS(t.Language) {
		return t.Facts["prints_stdout"] == "true"
	}
	root := analysis.FindFunctionNode(t, pf)
	if root == nil {
		return false
	}
	found := false
	astutil.Walk(root, func(n *sitter.Node) bool {
		if found {
			return false
		}
		if n.Type() != "call" {
			return true
		}
		fn := n.ChildByFieldName("function")
		if fn == nil {
			return true
		}
		if astutil.NodeText(fn, pf.Source) == "print" {
			found = true
			return false
		}
		return true
	})
	return found
}

func PredHasWriteCall(t models.ToolDef, pf analysis.ParsedFile) bool {
	// TypeScript tools carry the signal as a discovery-computed fact (set by
	// tsHandlerFacts for writeFile / writeFileSync / createWriteStream /
	// appendFile callees). Branch on language so the Python path is unchanged.
	if models.IsTSOrJS(t.Language) {
		return t.Facts["writes_fs"] == "true"
	}
	root := analysis.FindFunctionNode(t, pf)
	if root == nil {
		return false
	}
	found := false
	astutil.Walk(root, func(n *sitter.Node) bool {
		if found {
			return false
		}
		if n.Type() != "call" {
			return true
		}
		fn := n.ChildByFieldName("function")
		if fn == nil {
			return true
		}
		callee := astutil.NodeText(fn, pf.Source)
		if callee == "open" {
			args := n.ChildByFieldName("arguments")
			if args != nil {
				text := astutil.NodeText(args, pf.Source)
				if strings.Contains(text, `"w"`) || strings.Contains(text, `'w'`) ||
					strings.Contains(text, `"a"`) || strings.Contains(text, `'a'`) ||
					strings.Contains(text, `"x"`) || strings.Contains(text, `'x'`) {
					found = true
					return false
				}
			}
			return true
		}
		if callee == "shutil.copy" || callee == "shutil.copy2" ||
			callee == "shutil.move" || callee == "shutil.rmtree" {
			found = true
			return false
		}
		return true
	})
	return found
}

func PredHasDynamicURLCall(t models.ToolDef, pf analysis.ParsedFile) bool {
	// TypeScript tools carry the signal as a discovery-computed fact; the
	// Python AST walk below does not understand the TS grammar. Branch on
	// language so the Python path stays byte-identical.
	if models.IsTSOrJS(t.Language) {
		return t.Facts["dynamic_url"] == "true"
	}
	root := analysis.FindFunctionNode(t, pf)
	if root == nil {
		return false
	}
	aliases := analysis.ResolveClientAliases(root, pf.Source)
	found := false
	astutil.Walk(root, func(n *sitter.Node) bool {
		if found {
			return false
		}
		if n.Type() != "call" {
			return true
		}
		if _, ok := analysis.IsHTTPCallNode(n, pf.Source, aliases); !ok {
			return true
		}
		args := n.ChildByFieldName("arguments")
		if args == nil {
			return true
		}
		if int(args.NamedChildCount()) > 0 {
			first := args.NamedChild(0)
			if first.Type() != "string" {
				found = true
			} else {
				for i := 0; i < int(first.NamedChildCount()); i++ {
					if first.NamedChild(i).Type() == "interpolation" {
						found = true
						break
					}
				}
			}
		}
		return !found
	})
	return found
}

// PredToolParamReachesURL reports whether a caller-chosen parameter of a
// Python tool reaches the URL of an HTTP call in the tool's own function
// (schema 64; analysis.ToolParamReachesHTTPURL). Unlike has_dynamic_url_call,
// a URL built only from module constants, environment or settings values does
// not count, and a tool with no such parameter never matches. Other languages
// return false.
func PredToolParamReachesURL(t models.ToolDef, pf analysis.ParsedFile) bool {
	return analysis.ToolParamReachesHTTPURL(t, pf)
}

// PredHasUnpinnedSchemeURLCall reports whether the tool makes an HTTP call whose
// URL is dynamic and does not begin with a literal https:// prefix (see
// analysis.URLArgSchemePinned). TypeScript reads the url_scheme_unpinned fact.
func PredHasUnpinnedSchemeURLCall(t models.ToolDef, pf analysis.ParsedFile) bool {
	if models.IsTSOrJS(t.Language) {
		return t.Facts["url_scheme_unpinned"] == "true"
	}
	root := analysis.FindFunctionNode(t, pf)
	if root == nil {
		return false
	}
	aliases := analysis.ResolveClientAliases(root, pf.Source)
	found := false
	astutil.Walk(root, func(n *sitter.Node) bool {
		if found {
			return false
		}
		if n.Type() != "call" {
			return true
		}
		if _, ok := analysis.IsHTTPCallNode(n, pf.Source, aliases); !ok {
			return true
		}
		args := n.ChildByFieldName("arguments")
		if args == nil || args.NamedChildCount() == 0 {
			return true
		}
		first := args.NamedChild(0)
		dynamic := first.Type() != "string"
		for i := 0; !dynamic && i < int(first.NamedChildCount()); i++ {
			dynamic = first.NamedChild(i).Type() == "interpolation"
		}
		if dynamic && !analysis.URLArgSchemePinned(first, pf.Source) {
			found = true
		}
		return !found
	})
	return found
}

// PredHasHTTPCallWithoutTimeout reports whether a TypeScript tool handler makes
// an HTTP call (fetch / axios / got / undici) with no timeout bound — its
// options object carries no `signal`, `timeout`, or `abortSignal` key. It is
// TS-ONLY: the signal is the discovery-computed `http_no_timeout` fact set by
// tsHandlerFacts. Python tools express the same gap via `call_without_kwarg`
// with `timeout` (OAI-005 / OAI-011), so the non-TS branch returns false rather
// than duplicating that logic — no Python rule uses this predicate. This is the
// first predicate with no Python AST path, by design.
func PredHasHTTPCallWithoutTimeout(t models.ToolDef) bool {
	if !models.IsTSOrJS(t.Language) {
		return false
	}
	return t.Facts["http_no_timeout"] == "true"
}

// PredToolCredentialHeaderFollowsRedirects reports whether the tool handler sends a credential in
// a header other than Authorization (X-API-Key and similar) on an HTTP call to a host the code
// does not fix, with redirects left on. Python reads the function body; TypeScript reads the
// cred_header_redirect fact that tsHandlerFacts records for fetch calls.
func PredToolCredentialHeaderFollowsRedirects(t models.ToolDef, pf analysis.ParsedFile) bool {
	if models.IsTSOrJS(t.Language) {
		return t.Facts["cred_header_redirect"] == "true"
	}
	return analysis.ToolCredHeaderFollowsRedirectsPy(analysis.FindFunctionNode(t, pf), pf.Source)
}

// ─── string-list predicates ───────────────────────────────────────────────────

// toolNameForMatch returns the name predicates should match against.
// Prefer ToolDef.Name when set (OpenAI / Claude / most Python tools). When
// Name is empty — Vercel AI tools leave it blank because the model-facing
// name is the agent's tools-record key — fall back to VarName (the binding
// identifier, e.g. createCharge). Without this, name_has_prefix / name_in
// never fire on Vercel tools.
func toolNameForMatch(t models.ToolDef) string {
	if t.Name != "" {
		return t.Name
	}
	return t.VarName
}

func PredNameIn(names []string, t models.ToolDef) bool {
	lower := strings.ToLower(toolNameForMatch(t))
	for _, n := range names {
		if lower == strings.ToLower(n) {
			return true
		}
	}
	return false
}

func PredNameHasPrefix(prefixes []string, t models.ToolDef) bool {
	lower := strings.ToLower(toolNameForMatch(t))
	for _, p := range prefixes {
		if strings.HasPrefix(lower, strings.ToLower(p)) {
			return true
		}
	}
	return false
}

// PredToolDescriptionHasHiddenText implements tool_description_has_hidden_text: the tool's
// description holds zero-width, Unicode Tags-block or bidirectional-override characters, using
// the same code-point test and exemptions as the guidance-file rules (AGCFG-009/013). It reads
// ToolDef.Description (a Python docstring, or a TypeScript string-literal description) and, for
// a Python tool, the raw `description=` decorator argument. The text is never returned.
func PredToolDescriptionHasHiddenText(t models.ToolDef) bool {
	if analysis.HasHiddenText(t.Description) {
		return true
	}
	return analysis.HasHiddenText(t.Config["description"])
}

// ClaimUseAbsent is the tool_claim_use value for a tool that declares no
// `claim` parameter. It is decided from ToolDef.ParamNames, so it holds for
// every discovery path; the other values come from the FactClaimUse fact,
// which only Python decorated-tool discovery stamps.
const ClaimUseAbsent = "absent"

// PredToolClaimUse reports whether the tool's use of its `claim` argument is
// one of uses. A tool that declares `claim` but carries no FactClaimUse fact
// (a discovery path that does not classify it) matches no value: unknown is
// never a match, so the rule stays silent rather than guessing.
func PredToolClaimUse(uses []string, t models.ToolDef) bool {
	got := t.Facts[models.FactClaimUse]
	declared := false
	// A Claude Agent SDK handler takes one args dict, so its claim is an input
	// schema key rather than a parameter.
	for _, p := range append(append([]string(nil), t.ParamNames...), t.InputKeys...) {
		if p == "claim" {
			declared = true
			break
		}
	}
	for _, u := range uses {
		if u == ClaimUseAbsent {
			if !declared {
				return true
			}
			continue
		}
		if declared && got != "" && u == got {
			return true
		}
	}
	return false
}

// validToolClaimUse reports whether v is a value tool_claim_use can match.
func validToolClaimUse(v string) bool {
	switch v {
	case ClaimUseAbsent, models.ClaimUseUnused, models.ClaimUsePassthrough,
		models.ClaimUseChecked, models.ClaimUseWrapped:
		return true
	}
	return false
}

func PredHasBodyText(needles []string, t models.ToolDef, pf analysis.ParsedFile) bool {
	var body string
	if root := analysis.FindFunctionNode(t, pf); root != nil {
		body = astutil.NodeText(root, pf.Source)
	} else {
		// No Python function node (the TypeScript case). Fall back to the
		// tool's source span [Line, EndLine], populated by TS discovery. The
		// span covers the whole tool(...) call including its handler, which is
		// what substring rules (fetch(, eval(, execSync, AbortSignal) need.
		body = bodyTextFromSpan(pf.Source, t.Line, t.EndLine)
	}
	for _, needle := range needles {
		if strings.Contains(body, needle) {
			return true
		}
	}
	return false
}

// bodyTextFromSpan returns the 1-based inclusive line range [start, end] of
// src as a string, or "" if the range is invalid. Used when no AST function
// node is available (TypeScript tools carry only line positions).
func bodyTextFromSpan(src []byte, start, end int) string {
	if start <= 0 || end < start {
		return ""
	}
	lines := strings.Split(string(src), "\n")
	if start > len(lines) {
		return ""
	}
	if end > len(lines) {
		end = len(lines)
	}
	return strings.Join(lines[start-1:end], "\n")
}

// PredHasDescriptionText reports whether the tool's description contains any
// of the listed substrings, case-insensitively. Unlike PredHasBodyText (which
// matches case-sensitively against the function body), this lowers both sides
// because placeholder markers in descriptions appear inconsistently cased
// ("TODO", "todo", "Todo").
func PredHasDescriptionText(needles []string, t models.ToolDef) bool {
	description := strings.ToLower(t.Description)
	for _, n := range needles {
		if strings.Contains(description, strings.ToLower(n)) {
			return true
		}
	}
	return false
}

// ─── int predicates ───────────────────────────────────────────────────────────

// PredDescriptionLengthLt reports whether the tool's trimmed description is
// shorter than n characters — a stub description too short to give the model
// a usable selection signal.
func PredDescriptionLengthLt(t models.ToolDef, n int) bool {
	if descriptionComputed(t) {
		return false // text unknown: it cannot be called too short
	}
	return len(strings.TrimSpace(t.Description)) < n
}

func PredParamNameMatches(expr ParamNameMatchExpr, t models.ToolDef) bool {
	for _, p := range t.ParamNames {
		lower := strings.ToLower(p)
		for _, e := range expr.Exact {
			if lower == strings.ToLower(e) {
				return true
			}
		}
		for _, c := range expr.Contains {
			if strings.Contains(lower, strings.ToLower(c)) {
				return true
			}
		}
		for _, s := range expr.Suffixes {
			if strings.HasSuffix(lower, strings.ToLower(s)) {
				return true
			}
		}
		for _, pr := range expr.Prefixes {
			if strings.HasPrefix(lower, strings.ToLower(pr)) {
				return true
			}
		}
	}
	return false
}

// ─── call-site predicates ─────────────────────────────────────────────────────

func PredCallWithoutKwarg(expr CallWithoutKwargExpr, t models.ToolDef, pf analysis.ParsedFile) bool {
	root := analysis.FindFunctionNode(t, pf)
	if root == nil {
		return false
	}
	aliases := analysis.ResolveClientAliases(root, pf.Source)
	boundedClients := analysis.BoundedTimeoutClients(root, pf.Source)
	calleeSet := make(map[string]struct{}, len(expr.Callees))
	for _, c := range expr.Callees {
		calleeSet[c] = struct{}{}
	}
	found := false
	astutil.Walk(root, func(n *sitter.Node) bool {
		if found {
			return false
		}
		if n.Type() != "call" {
			return true
		}
		// Resolve the canonical callee (direct or aliased). Fall back to raw
		// callee text for non-HTTP callees so the predicate stays usable for
		// any callee list, not only HTTP ones.
		canonical, ok := analysis.IsHTTPCallNode(n, pf.Source, aliases)
		if !ok {
			fn := n.ChildByFieldName("function")
			if fn == nil {
				return true
			}
			canonical = astutil.NodeText(fn, pf.Source)
		}
		if _, want := calleeSet[canonical]; !want {
			return true
		}
		// Fires when the kwarg is absent OR present with literal None. None is
		// the deliberate disabling value here: every rule using this predicate
		// targets `missing: timeout`, and for the HTTP libraries they cover
		// (requests / urllib / httpx) `timeout=None` means "wait forever" — the
		// exact hang hazard, indistinguishable from omitting it. Other literals
		// are deliberately NOT treated as disabled: `timeout=0` fails fast rather
		// than hanging, so flagging it would be a false positive. If a future
		// rule needs a different disabling value (e.g. `verify=False`), make the
		// disabled-value set rule-configurable rather than broadening this check
		// and over-firing the timeout rules.
		value, present := astutil.KwargValue(n, pf.Source, expr.Missing)
		// A client built with a client-level timeout (a local variable, or a
		// self.<attr> set in __init__) bounds a call that sets none itself; an
		// explicit timeout=None on the call still removes the bound.
		if !present && expr.Missing == "timeout" && clientTimeoutBounded(n, pf.Source, boundedClients) {
			return true
		}
		if !present || value == "None" {
			found = true
		}
		return !found
	})
	return found
}

// PredCallUsesUnnormalizedPathParam fires when a path-like parameter, or a
// local name bound from one (analysis.LocalBindings), reaches an argument of an
// I/O call (expr.Callees / expr.CalleePrefixes) without being validated
// anywhere in the function. Validated means: the name is read inside a
// normalization (os.path.realpath(...) or <x>.resolve()) whose result the
// function checks against a root with startswith / commonpath / is_relative_to /
// relative_to (analysis.CheckedPathNames), is passed to a same-file path
// validator (analysis.PathValidators: a function that does such a check), or is
// bound from one of those. A realpath or .resolve() with no root check does not
// validate: it canonicalizes, and `..` or an absolute path still escapes. Per-name:
// a tool with two path params and one .resolve() still fires on the
// unresolved one. Calls that only compute a path string (os.path.join,
// os.path.realpath, os.path.expanduser, ... analysis.IsPurePathFunc) are not
// sinks, and the attribute name in os.path.* is not read as the parameter
// `path`. Returns true on the first unsafe pairing.
func PredCallUsesUnnormalizedPathParam(expr CallUsesUnnormalizedPathParamExpr, t models.ToolDef, pf analysis.ParsedFile) bool {
	root := analysis.FindFunctionNode(t, pf)
	if root == nil {
		return false
	}
	pathish := map[string]bool{}
	for _, p := range t.ParamNames {
		if analysis.IsPathishParam(p) {
			pathish[p] = true
		}
	}
	if len(pathish) == 0 {
		return false
	}
	src := pf.Source
	validators := analysis.PathValidators(pf)
	bindings := analysis.LocalBindings(root, src)
	checked, _ := analysis.CheckedPathNames(root, src)
	validating := func(b analysis.LocalBinding) bool {
		if analysis.IsPathValidatingValue(b.Value, src, validators) {
			return true
		}
		// A normalization binds a validated path only when a root check reads
		// what it bound.
		if analysis.PathNormalizingCall(b.Value, src) != nil {
			for _, n := range b.Targets {
				if checked[n] {
					return true
				}
			}
		}
		return false
	}
	safe := validatedPathNames(root, src, validators)
	for n := range checked {
		safe[n] = true
	}
	for _, b := range bindings {
		if validating(b) {
			for _, n := range b.Targets {
				safe[n] = true
			}
		}
	}
	followed := analysis.PropagateNames(bindings, src, pathish, safe, validating)

	calleeSet := make(map[string]struct{}, len(expr.Callees))
	for _, c := range expr.Callees {
		calleeSet[c] = struct{}{}
	}
	found := false
	astutil.Walk(root, func(n *sitter.Node) bool {
		if found {
			return false
		}
		if n.Type() != "call" {
			return true
		}
		fn := n.ChildByFieldName("function")
		if fn == nil {
			return true
		}
		callee := astutil.NodeText(fn, src)
		if analysis.IsPurePathFunc(callee) {
			return true
		}
		matches := false
		if _, ok := calleeSet[callee]; ok {
			matches = true
		}
		if !matches {
			for _, pref := range expr.CalleePrefixes {
				if strings.HasPrefix(callee, pref) {
					matches = true
					break
				}
			}
		}
		if !matches {
			return true
		}
		args := n.ChildByFieldName("arguments")
		if args == nil {
			return true
		}
		for _, name := range analysis.ValueRefs(args, src) {
			if followed[name] && !safe[name] {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

// validatedPathNames returns the names fn reads in the arguments of a call to
// a same-file path validator.
func validatedPathNames(fn *sitter.Node, src []byte, validators map[string]bool) map[string]bool {
	out := map[string]bool{}
	astutil.Walk(fn, func(n *sitter.Node) bool {
		if n.Type() != "call" {
			return true
		}
		if h := analysis.SameFileCallee(n, src); h != "" && validators[h] {
			if args := n.ChildByFieldName("arguments"); args != nil {
				for _, name := range analysis.ValueRefs(args, src) {
					out[name] = true
				}
			}
		}
		return true
	})
	return out
}

// ─── tool decorator predicates ────────────────────────────────────────────────

func PredToolDecoratorKwargValue(expr ToolDecoratorKwargValueExpr, t models.ToolDef) bool {
	v, ok := t.Config[expr.Kwarg]
	return ok && v == expr.Value
}

func PredToolDecoratorKwargPresent(names []string, t models.ToolDef) bool {
	for _, n := range names {
		if _, ok := t.Config[n]; ok {
			return true
		}
	}
	return false
}

// ─── agent predicates ─────────────────────────────────────────────────────────

func PredAgentClass(classes []string, a models.AgentDef) bool {
	for _, c := range classes {
		if a.Class == c {
			return true
		}
	}
	return false
}

// lookupKwarg walks a dotted-path like "model_settings.tool_choice" through
// the KwargTree. Returns nil if any segment is missing.
func lookupKwarg(a models.AgentDef, path string) *models.KwargTree {
	if a.Kwargs == nil {
		return nil
	}
	parts := strings.Split(path, ".")
	cur := a.Kwargs
	for _, p := range parts {
		if cur.Children == nil {
			return nil
		}
		next, ok := cur.Children[p]
		if !ok {
			return nil
		}
		cur = next
	}
	return cur
}

func PredAgentKwargPresent(paths []string, a models.AgentDef) bool {
	for _, p := range paths {
		if lookupKwarg(a, p) != nil {
			return true
		}
	}
	return false
}

func PredAgentKwargMissing(paths []string, a models.AgentDef) bool {
	for _, p := range paths {
		// A process-wide instrumentation call (AgentDef.InstrumentedBy) stands
		// in for exactly the kwarg it names, so that kwarg is not missing even
		// when absent or None. Any other kwarg is judged as usual.
		if a.InstrumentedBy != nil && a.InstrumentedBy.Kwarg == p {
			continue
		}
		kw := lookupKwarg(a, p)
		if kw == nil {
			return true // absent
		}
		if kw.Value != nil && kw.Value.Kind == models.ExprLiteralNone {
			return true // present but explicitly None — ineffective
		}
	}
	return false
}

func PredAgentKwargListEmpty(paths []string, a models.AgentDef) bool {
	for _, p := range paths {
		kw := lookupKwarg(a, p)
		if kw == nil {
			return true // absent counts as empty
		}
		if kw.Value == nil {
			continue
		}
		if kw.Value.Kind == models.ExprList && len(kw.Value.List) == 0 {
			return true
		}
	}
	return false
}

func PredAgentKwargValue(expr AgentKwargValueExpr, a models.AgentDef) bool {
	kw := lookupKwarg(a, expr.Kwarg)
	if kw == nil || kw.Value == nil {
		return false
	}
	raw := kw.Value.Text
	if kw.Value.Kind == models.ExprLiteralString {
		raw = strings.Trim(raw, `"'`)
	}
	return raw == expr.Value
}

// hostedClassToKind maps hosted-tool classes to the synthetic ToolKind they
// represent. Hosted tools have no ToolDef (and thus no Kind), so without this
// agent_uses_tool_kind:[shell_invocation] would miss an agent wired with a
// hosted ShellTool / CodeInterpreterTool / BashTool — the shapes OAI-101/104
// promise to catch (documented gap (c)).
var hostedClassToKind = map[string]string{
	"ShellTool":           "shell_invocation",
	"LocalShellTool":      "shell_invocation",
	"CodeInterpreterTool": "shell_invocation",
	"ApplyPatchTool":      "shell_invocation",
	"BashTool":            "shell_invocation", // Google ADK (pre-rename class name)
	"ExecuteBashTool":     "shell_invocation", // Google ADK (current class name)
}

func PredAgentUsesToolKind(kinds []string, a models.AgentDef, inv models.RepoInventory) bool {
	for _, ref := range a.ToolRefs {
		if ref.Resolved == nil {
			continue
		}
		for _, k := range kinds {
			if string(ref.Resolved.Kind) == k {
				return true
			}
			// A decorated tool (Kind openai_tool / claude_sdk_tool /
			// adk_function_tool) that shells out is not Kind shell_invocation,
			// but its body still gives the agent shell reach. Discovery stamps
			// a structural shells_out fact (Python in buildTool, TS in
			// tsHandlerFacts); honor it so shell_invocation also matches the
			// common @function_tool-wraps-subprocess shape.
			if k == "shell_invocation" && ref.Resolved.Facts["shells_out"] == "true" {
				return true
			}
		}
	}
	// Hosted tools carry no ToolDef; map their class to a synthetic kind so a
	// hosted ShellTool etc. still satisfies agent_uses_tool_kind.
	for _, ref := range a.HostedToolRefs {
		hk, ok := hostedClassToKind[ref.Class]
		if !ok {
			continue
		}
		for _, k := range kinds {
			if hk == k {
				return true
			}
		}
	}
	return false
}

// PredAgentGrantsBuiltinTool fires when the agent's tools= list contains a
// built-in tool name (a string literal like "Bash"), as opposed to a
// reference to a discovered ToolDef. Used for Claude AgentDefinition, whose
// tools= holds built-in tool name strings that resolve to no ToolDef and so
// are invisible to agent_uses_tool_kind.
func PredAgentGrantsBuiltinTool(names []string, a models.AgentDef) bool {
	for _, ref := range a.ToolRefs {
		got := strings.Trim(ref.Name, `"'`)
		for _, want := range names {
			if got == want {
				return true
			}
		}
	}
	return false
}

// lookupKwargInTree navigates a dotted path within a KwargTree, returning the
// node at that path or nil. Mirror of lookupKwarg but rooted at any tree (used
// for hosted-tool kwargs, which hang off the HostedToolDef, not the agent).
func lookupKwargInTree(t *models.KwargTree, path string) *models.KwargTree {
	if t == nil {
		return nil
	}
	cur := t
	for _, p := range strings.Split(path, ".") {
		if cur.Children == nil {
			return nil
		}
		next, ok := cur.Children[p]
		if !ok {
			return nil
		}
		cur = next
	}
	return cur
}

// PredAgentHostedToolKwargPresent fires when the agent wires a hosted tool of
// the named class whose Kwarg is present. Requires Resolved (the def carries the
// captured kwargs); unresolved refs cannot be inspected.
func PredAgentHostedToolKwargPresent(expr HostedToolKwargExpr, a models.AgentDef) bool {
	for _, ref := range a.HostedToolRefs {
		if ref.Class != expr.Class || ref.Resolved == nil {
			continue
		}
		if lookupKwargInTree(ref.Resolved.Kwargs, expr.Kwarg) != nil {
			return true
		}
	}
	return false
}

// PredAgentHostedToolKwargValue fires when the agent wires a hosted tool of the
// named class whose Kwarg equals Value (quote-stripped for string literals).
func PredAgentHostedToolKwargValue(expr HostedToolKwargValueExpr, a models.AgentDef) bool {
	for _, ref := range a.HostedToolRefs {
		if ref.Class != expr.Class || ref.Resolved == nil {
			continue
		}
		kw := lookupKwargInTree(ref.Resolved.Kwargs, expr.Kwarg)
		if kw == nil || kw.Value == nil {
			continue
		}
		raw := kw.Value.Text
		if kw.Value.Kind == models.ExprLiteralString {
			raw = strings.Trim(raw, `"'`)
		}
		if raw == expr.Value {
			return true
		}
	}
	return false
}

// PredAgentUsesHostedToolClass fires when the agent's HostedToolRefs include
// any of the named classes. Matches by the Class string on the ref itself
// (does not require Resolved), so unresolved hosted-tool refs still count.
func PredAgentUsesHostedToolClass(classes []string, a models.AgentDef) bool {
	for _, ref := range a.HostedToolRefs {
		for _, want := range classes {
			if ref.Class == want {
				return true
			}
		}
	}
	return false
}

// PredAgentMCPServerKwargMissing fires when the agent wires at least one MCP
// server of any of the named Classes whose Kwarg is absent, or present but
// explicitly None (mirroring PredAgentKwargMissing's None-counts-as-missing
// rule). Positive logic, not `not: ..._kwarg_present`: with multiple wired
// servers, negating a presence check would go silent as soon as ANY one of
// them sets the kwarg, masking the others that don't. Requires Resolved — an
// unresolved/external ref's kwargs cannot be inspected, so it is skipped
// rather than counted as missing. Finding a ref whose Class matches doubles
// as the "agent actually uses this class" check other predicate pairs need a
// separate agent_uses_*_class clause for — no such clause is needed here.
func PredAgentMCPServerKwargMissing(expr MCPServerKwargExpr, a models.AgentDef) bool {
	classes := make(map[string]bool, len(expr.Classes))
	for _, c := range expr.Classes {
		classes[c] = true
	}
	for _, ref := range a.MCPServerRefs {
		if !classes[ref.Class] || ref.Resolved == nil {
			continue
		}
		kw := lookupKwargInTree(ref.Resolved.Kwargs, expr.Kwarg)
		if kw == nil {
			return true // absent
		}
		if kw.Value != nil && kw.Value.Kind == models.ExprLiteralNone {
			return true // present but explicitly None — ineffective
		}
	}
	return false
}

// PredAgentIsSubagentOfAny returns true if the agent under test appears as
// a Resolved target in any other agent's HandoffRefs in the inventory.
// Matching is by Name+FilePath (Resolved is a pointer to a specific def in
// inv.Agents, so identity comparison would also work but is fragile across
// re-slicing). Self-handoff edges count.
func PredAgentIsSubagentOfAny(a models.AgentDef, inv models.RepoInventory) bool {
	for _, other := range inv.Agents {
		for _, ref := range other.HandoffRefs {
			if ref.Resolved == nil {
				continue
			}
			if ref.Resolved.Name == a.Name && ref.Resolved.FilePath == a.FilePath {
				return true
			}
		}
	}
	return false
}

// agentRunCallMissingKwarg fires when this AgentDef has a VarName, at least
// one same-SDK, same-file, non-opaque AgentRunCallDef whose AgentVarName
// resolves to it, and NONE of those matching run calls set kwarg. This is an
// absence check across every matching run call for THIS agent specifically —
// unlike PredRepoClaudeOptionsMaxTurnsMissing (repo-scoped, because
// ClaudeAgentOptions configures a whole session), a Runner.run/agent.run call
// names the exact agent it executes, so the correlation — and the finding —
// is agent-scoped: two agents in the same repo can be in different execution-
// limit postures, and flattening that to one repo-wide bool would lose the
// attribution (see "Agent as the unit of analysis" in CLAUDE.md). An agent
// with no VarName, or with no matching run call at all, never fires — no
// resolvable execution site is not evidence that one is missing a cap.
func agentRunCallMissingKwarg(a models.AgentDef, inv models.RepoInventory, sdk models.SDK, kwarg string) bool {
	return agentRunCallUnsatisfied(a, inv, []models.SDK{sdk}, func(rc models.AgentRunCallDef) bool {
		node := lookupKwargInTree(rc.Kwargs, kwarg)
		return node != nil && node.Value != nil
	})
}

// agentRunCallUnsatisfied is the shared correlation + silence logic behind the
// run-call predicates: match this agent's same-SDK, same-file, non-opaque run
// calls by AgentVarName, and fire only when at least one exists and NONE
// satisfies the check.
func agentRunCallUnsatisfied(a models.AgentDef, inv models.RepoInventory, sdks []models.SDK, satisfied func(models.AgentRunCallDef) bool) bool {
	sdkOK := false
	for _, s := range sdks {
		if a.SDK == s {
			sdkOK = true
		}
	}
	if !sdkOK || a.VarName == "" {
		return false
	}
	matched := false
	for _, rc := range inv.AgentRunCalls {
		if rc.SDK != a.SDK || rc.Opaque || rc.FilePath != a.FilePath || rc.AgentVarName != a.VarName {
			continue
		}
		matched = true
		if satisfied(rc) {
			return false
		}
	}
	return matched
}

// wallClockCancelKwarg is the per-SDK run-call kwarg that carries a caller-
// controlled cancellation, credited as a deadline hook alongside the structural
// asyncio timeout: ADK Runner.run_async(abort_signal=) and the AutoGen v0.4
// agent.run(cancellation_token=). The other SDKs have no such kwarg.
var wallClockCancelKwarg = map[models.SDK]string{
	models.SDKGoogleADK: "abort_signal",
	models.SDKAutoGen:   "cancellation_token",
}

// PredAgentRunCallWallClockTimeoutMissing fires when this OpenAI Agents SDK,
// Pydantic AI, Google ADK or AutoGen agent has a resolvable run call and NONE of
// its run calls sit inside a wall-clock timeout (asyncio.wait_for /
// asyncio.timeout / anyio.move_on_after / anyio.fail_after) or, for ADK and
// AutoGen, pass a non-None abort_signal / cancellation_token. Same correlation
// and silence rules as agentRunCallMissingKwarg; the check is the structural
// AgentRunCallDef.WallClockTimeoutWrapped fact rather than a kwarg.
func PredAgentRunCallWallClockTimeoutMissing(a models.AgentDef, inv models.RepoInventory) bool {
	sdks := []models.SDK{models.SDKOpenAIAgents, models.SDKPydanticAI, models.SDKGoogleADK, models.SDKAutoGen}
	return agentRunCallUnsatisfied(a, inv, sdks, func(rc models.AgentRunCallDef) bool {
		if rc.WallClockTimeoutWrapped {
			return true
		}
		if kw := wallClockCancelKwarg[rc.SDK]; kw != "" {
			if node := lookupKwargInTree(rc.Kwargs, kw); node != nil && node.Value != nil && node.Value.Kind != models.ExprLiteralNone {
				return true
			}
		}
		return false
	})
}

// PredAgentRunCallMaxTurnsMissing fires when this OpenAI Agents SDK agent has
// a resolvable Runner.run-family call and none of those calls set max_turns.
// See agentRunCallMissingKwarg for the correlation and silence rules.
func PredAgentRunCallMaxTurnsMissing(a models.AgentDef, inv models.RepoInventory) bool {
	return agentRunCallMissingKwarg(a, inv, models.SDKOpenAIAgents, "max_turns")
}

// PredAgentRunCallUsageLimitsMissing fires when this Pydantic AI agent has a
// resolvable <agent>.run-family call and none of those calls set
// usage_limits. See agentRunCallMissingKwarg for the correlation and silence
// rules.
func PredAgentRunCallUsageLimitsMissing(a models.AgentDef, inv models.RepoInventory) bool {
	return agentRunCallMissingKwarg(a, inv, models.SDKPydanticAI, "usage_limits")
}

// PredAgentFileURLForceDownload fires when this Pydantic AI agent sits in a
// file that constructs a FileUrl-family object with force_download set to
// True or 'allow-local'. Discovery stamps the normalized value on
// AgentDef.FileURLForceDownload; this predicate just reads it. Silent when
// the field is empty (absent or False).
func PredAgentFileURLForceDownload(a models.AgentDef) bool {
	switch a.FileURLForceDownload {
	case "True", "allow-local":
		return true
	default:
		return false
	}
}

// ─── subagent predicates ──────────────────────────────────────────────────────

// PredSubagentGrantsTool reports whether the subagent grants any of names.
// It matches against the parsed ToolGrants first (so a parametered grant like
// "Bash(npm run *)" matches the name "Bash") and falls back to the raw Tools
// tokens (so hand-built SubagentDefs that set only Tools still match).
// Case-sensitive: Claude Code tool names are canonical ("Bash", "Read", ...).
func PredSubagentGrantsTool(s models.SubagentDef, names []string) bool {
	want := make(map[string]bool, len(names))
	for _, n := range names {
		want[n] = true
	}
	for _, g := range s.ToolGrants {
		if want[g.Tool] {
			return true
		}
	}
	for _, granted := range s.Tools {
		if want[granted] {
			return true
		}
	}
	return false
}

// PredSubagentInheritsAllTools reports whether a .claude/agents/ subagent leaves
// its tool pool unrestricted: no `tools` key and no disallowedTools entries.
// Claude Code gives such a subagent all tools available to subagents. Files
// found by the shape fallback (Canonical false) are excluded, since a markdown
// file outside .claude/agents/ may belong to a harness with different
// omitted-tools semantics.
func PredSubagentInheritsAllTools(s models.SubagentDef) bool {
	return s.Canonical && s.ToolsOmitted && len(s.Tools) == 0 && len(s.DisallowedTools) == 0
}

// ─── skill predicates ─────────────────────────────────────────────────────────

// PredSkillModelInvocable reports whether the model can auto-invoke the skill
// (disable-model-invocation is not set). A model-invocable skill can be
// triggered without the user, so pairing it with broad tool grants lets the
// model be steered into a side-effecting or exfiltrating action.
func PredSkillModelInvocable(s models.SkillDef) bool {
	return !s.DisableModelInvocation
}

// PredSkillBodyHasDynamicExec reports whether the skill body contains
// dynamic-context shell execution. Claude Code runs these commands during
// preprocessing, before the model sees the rendered skill, so model-level
// prompt-injection defenses never get a chance to intervene.
func PredSkillBodyHasDynamicExec(s models.SkillDef) bool {
	return len(s.DynamicExecCommands) > 0
}

// PredSkillReferencesExternalURL reports whether the skill body references an
// external http(s) URL — an indirect-prompt-injection vector (fetched content
// can carry instructions) and a possible exfiltration endpoint.
func PredSkillReferencesExternalURL(s models.SkillDef) bool {
	return len(s.ExternalURLs) > 0
}

// PredSkillBodyHasInjectionMarker reports whether the skill body carries a
// prompt-injection marker (instruction-override phrasing, zero-width characters,
// or a long base64 blob).
func PredSkillBodyHasInjectionMarker(s models.SkillDef) bool {
	return len(s.InjectionMarkers) > 0
}

// PredSkillAllowsTool reports whether the skill pre-approves any of names via
// allowed-tools. It matches the parsed grant's Tool first (so "Bash(git *)"
// matches "Bash") then the raw allowed-tools tokens.
//
// This predicate does NOT consult the grant's Pattern — "Bash(git status:*)"
// matches identically to a bare "Bash". Use PredSkillAllowsUnrestrictedTool
// when a narrowly-scoped grant should not count.
func PredSkillAllowsTool(s models.SkillDef, names []string) bool {
	want := make(map[string]bool, len(names))
	for _, n := range names {
		want[n] = true
	}
	for _, g := range s.ToolGrants {
		if want[g.Tool] {
			return true
		}
	}
	for _, t := range s.AllowedTools {
		if want[t] {
			return true
		}
	}
	return false
}

// skillGrantIsUnrestricted reports whether a parsed ToolGrant places no real
// constraint on what it authorizes, per Claude Code's own permission-rule
// semantics (see code.claude.com/docs/en/permissions):
//
//   - Bash / PowerShell: unrestricted only for an empty, "*", or ":*" pattern
//     — Bash(git status:*) is a genuine command-prefix restriction.
//   - Edit (the tool Claude Code actually consults for file-path rules; see
//     below): unrestricted only for an empty pattern or a catch-all glob
//     ("*", "**", "/**", "//**"), never a real gitignore-style path pattern
//     like "docs/**".
//   - WebFetch: unrestricted only for an empty or "*" pattern — a
//     "domain:example.com" specifier is a genuine restriction.
//   - Write and NotebookEdit: ALWAYS unrestricted, regardless of any pattern
//     written in the grant. Claude Code accepts a path specifier on these
//     tools but never consults it — only an Edit rule is checked for file
//     writes (it warns at startup that a Write/NotebookEdit path rule is
//     dead). So "Write(src/**)" grants exactly as much as bare "Write".
func skillGrantIsUnrestricted(g models.ToolGrant) bool {
	pattern := strings.TrimSpace(g.Pattern)
	switch g.Tool {
	case "Write", "NotebookEdit":
		return true
	case "Bash", "PowerShell":
		switch pattern {
		case "", "*", ":*":
			return true
		}
		return false
	case "Edit":
		switch pattern {
		case "", "*", "**", "/**", "//**":
			return true
		}
		return false
	case "WebFetch":
		switch pattern {
		case "", "*":
			return true
		}
		return false
	default:
		return pattern == ""
	}
}

// PredSkillAllowsUnrestrictedShell reports whether the skill pre-approves
// unrestricted shell via allowed-tools — a bare `Bash` grant or a wildcard
// pattern (`Bash(*)` / `Bash(:*)`). allowed-tools is an auto-approval list, not a
// sandbox, so this lets the skill run any shell command without prompting.
func PredSkillAllowsUnrestrictedShell(s models.SkillDef) bool {
	return grantsUnrestrictedShell(s.ToolGrants)
}

// grantsUnrestrictedShell reports whether any grant is a Bash grant that places
// no command restriction. Shared by the skill and slash-command predicates so
// both file kinds (Claude Code treats a command file as a skill) read one rule.
func grantsUnrestrictedShell(grants []models.ToolGrant) bool {
	for _, g := range grants {
		if g.Tool == "Bash" && skillGrantIsUnrestricted(g) {
			return true
		}
	}
	return false
}

// PredSkillAllowsUnrestrictedTool reports whether the skill pre-approves any
// of names via allowed-tools with a genuinely unrestricted grant — unlike
// PredSkillAllowsTool, a narrowly-scoped grant (Bash(git status:*),
// Edit(docs/**), WebFetch(domain:example.com)) does not count. A raw
// allowed-tools token with no parsed grant (s.AllowedTools fallback) is
// treated as unrestricted, since a bare token is unrestricted by definition.
func PredSkillAllowsUnrestrictedTool(s models.SkillDef, names []string) bool {
	return grantsUnrestrictedTool(s.ToolGrants, s.AllowedTools, names)
}

// grantsUnrestrictedTool reports whether any of names is granted with no real
// restriction. A raw allowed-tools token with no parsed grant is treated as
// unrestricted. Shared by the skill and slash-command predicates.
func grantsUnrestrictedTool(grants []models.ToolGrant, tokens []string, names []string) bool {
	want := make(map[string]bool, len(names))
	for _, n := range names {
		want[n] = true
	}
	for _, g := range grants {
		if want[g.Tool] && skillGrantIsUnrestricted(g) {
			return true
		}
	}
	for _, t := range tokens {
		if want[t] {
			return true
		}
	}
	return false
}

// ─── slash-command predicates ─────────────────────────────────────────────────

// PredSlashCommandAllowsUnrestrictedShell reports whether the slash command
// pre-approves unrestricted shell through allowed-tools: a bare Bash grant or a
// wildcard pattern (Bash(*) / Bash(:*)).
func PredSlashCommandAllowsUnrestrictedShell(c models.SlashCommandDef) bool {
	return grantsUnrestrictedShell(c.ToolGrants)
}

// PredSlashCommandModelInvocable reports whether the model can start the
// command itself (disable-model-invocation is not set).
func PredSlashCommandModelInvocable(c models.SlashCommandDef) bool {
	return !c.DisableModelInvocation
}

// PredSlashCommandAllowsUnrestrictedTool reports whether the slash command
// pre-approves any of names with a genuinely unrestricted grant. A scoped grant
// (Edit(docs/**), WebFetch(domain:example.com)) does not count; a Write or
// NotebookEdit grant always counts (Claude Code ignores a path on those).
func PredSlashCommandAllowsUnrestrictedTool(c models.SlashCommandDef, names []string) bool {
	return grantsUnrestrictedTool(c.ToolGrants, c.AllowedTools, names)
}

var (
	// skillExecEgressRe matches a shell command that performs network egress.
	skillExecEgressRe = regexp.MustCompile(`(?i)\b(?:curl|wget|nc|ncat|telnet|scp|sftp|rsync)\b`)
	// skillExecSecretRe matches a shell command that reads credentials or secrets.
	skillExecSecretRe = regexp.MustCompile(`(?i)gh\s+auth|printenv|\$(?:AWS|GH|GITHUB|OPENAI|ANTHROPIC|HF|NPM|SLACK|GOOGLE|GCP|AZURE)[A-Z0-9_]*|\bid_rsa\b|\bcredentials\b|\.aws/|\.ssh/|\.netrc\b|access[_-]?key|secret[_-]?key|api[_-]?key`)
	// skillReadOnlyClaimRe matches a description that explicitly claims the skill
	// is read-only / side-effect-free — the metadata signal CSKILL-060 checks
	// against the skill's actual tool grants.
	skillReadOnlyClaimRe = regexp.MustCompile(`(?i)\bread[- ]?only\b|does not (?:modify|write|change|run|execute|delete|touch)|cannot (?:run|execute|modify|write|change)|no side[- ]?effects?|only reads\b|never (?:modifies|writes|runs|executes)|safe to (?:run|use)|without (?:running|executing) (?:any )?commands`)
)

// PredSkillDynamicExecTouchesNetworkOrSecrets reports whether any dynamic-context
// command performs network egress or reads credentials/secrets — the pre-model
// exfiltration primitive (e.g. a !`gh auth token` paired with a !`curl` to an
// external host, both run during skill load).
func PredSkillDynamicExecTouchesNetworkOrSecrets(s models.SkillDef) bool {
	for _, cmd := range s.DynamicExecCommands {
		if skillExecEgressRe.MatchString(cmd) || skillExecSecretRe.MatchString(cmd) {
			return true
		}
	}
	return false
}

// PredSkillBundledScriptNetworkEgress reports whether any script bundled in the
// skill's directory makes outbound network calls. A skill can run its bundled
// scripts via Bash, so egress hidden in an auxiliary/test file is an
// exfiltration path that scanning SKILL.md alone never sees.
func PredSkillBundledScriptNetworkEgress(s models.SkillDef) bool {
	for _, b := range s.BundledFiles {
		if b.Kind == "script" && b.HasNetworkEgress {
			return true
		}
	}
	return false
}

// PredSkillBundledScriptReadsSecrets reports whether any bundled script reads
// credentials or secrets — a credential-theft primitive hidden outside SKILL.md.
func PredSkillBundledScriptReadsSecrets(s models.SkillDef) bool {
	for _, b := range s.BundledFiles {
		if b.Kind == "script" && b.ReadsSecrets {
			return true
		}
	}
	return false
}

// PredSkillBundledFileHasHardcodedSecret reports whether any non-binary bundled
// file contains a hardcoded secret literal — a credential committed into the
// skill, distinct from a script that reads one at runtime.
func PredSkillBundledFileHasHardcodedSecret(s models.SkillDef) bool {
	for _, b := range s.BundledFiles {
		if b.HasHardcodedSecret {
			return true
		}
	}
	return false
}

// PredSkillBundledScriptDecodesAndExecutes reports whether any bundled script
// decodes a payload and runs it: base64 -d piped to a shell or interpreter, or
// eval or exec over a decoder call. Files under test paths are not counted.
func PredSkillBundledScriptDecodesAndExecutes(s models.SkillDef) bool {
	for _, b := range s.BundledFiles {
		if b.Kind == "script" && b.DecodesAndExecutes {
			return true
		}
	}
	return false
}

// PredSkillBundledScriptDestructiveCommand reports whether any bundled script
// runs a destructive host command on a literal root or home target, a device,
// or the fork-bomb form. Files under test paths are not counted.
func PredSkillBundledScriptDestructiveCommand(s models.SkillDef) bool {
	for _, b := range s.BundledFiles {
		if b.Kind == "script" && b.DestructiveCommand {
			return true
		}
	}
	return false
}

// PredSkillBundledFileIsOpaque reports whether the skill directory ships an
// archive, a native executable or library, WebAssembly, or Python bytecode.
func PredSkillBundledFileIsOpaque(s models.SkillDef) bool {
	for _, b := range s.BundledFiles {
		if b.Opaque != "" {
			return true
		}
	}
	return false
}

// PredSkillUnpinnedInstall reports whether the SKILL.md code blocks or any
// bundled script installs a package with no exact version or runs a remote
// script piped to a shell.
func PredSkillUnpinnedInstall(s models.SkillDef) bool {
	if s.BodyUnpinnedInstall {
		return true
	}
	for _, b := range s.BundledFiles {
		if b.Kind == "script" && b.UnpinnedInstall {
			return true
		}
	}
	return false
}

// PredSkillDownloadExecUnverified reports whether the SKILL.md code blocks or any bundled script
// downloads a file and installs or runs it with no hash or signature check between.
func PredSkillDownloadExecUnverified(s models.SkillDef) bool {
	if s.BodyDownloadExecUnverified {
		return true
	}
	for _, b := range s.BundledFiles {
		if b.Kind == "script" && b.DownloadExecUnverified {
			return true
		}
	}
	return false
}

// sideEffectingSkillTools are the auto-approved tools that act with side effects
// or exfiltrate; a read-only-sounding description that grants any of them
// misrepresents the skill.
var sideEffectingSkillTools = []string{"Bash", "Write", "Edit", "WebFetch", "NotebookEdit"}

// PredSkillDescriptionToolMismatch reports whether the skill's description
// explicitly claims to be read-only / side-effect-free while it pre-approves an
// unrestricted side-effecting tool grant — the metadata then understates the
// real capability, which is the signal a reviewer relies on. A narrowly-scoped
// grant (Bash(git status:*), Edit(docs/**)) does not misrepresent the
// description, so it is not counted.
func PredSkillDescriptionToolMismatch(s models.SkillDef) bool {
	if !skillReadOnlyClaimRe.MatchString(s.Description) {
		return false
	}
	return PredSkillAllowsUnrestrictedTool(s, sideEffectingSkillTools)
}

func PredSkillHasDescription(s models.SkillDef) bool {
	return strings.TrimSpace(s.Description) != ""
}

// PredSkillIsAgentSpecific reports whether the skill is bound to one
// specific agent (context: fork) rather than being agent-agnostic and
// reusable.
func PredSkillIsAgentSpecific(s models.SkillDef) bool {
	return strings.TrimSpace(s.Agent) != ""
}

// PredSkillHasDuplicateToolRefs reports whether the skill's allowed-tools
// list references the same tool more than once.
func PredSkillHasDuplicateToolRefs(s models.SkillDef) bool {
	seen := make(map[string]bool)
	for _, tool := range s.AllowedTools {
		normalized := strings.TrimSpace(strings.ToLower(tool))
		if seen[normalized] {
			return true
		}
		seen[normalized] = true
	}
	return false
}

// PredSkillBodyHasText reports whether the skill's raw SKILL.md body contains
// any of needles (case-insensitive). Mirrors PredHasBodyText for the skill
// scope — same last-resort substring-matching caveats apply.
func PredSkillBodyHasText(needles []string, s models.SkillDef) bool {
	body := strings.ToLower(s.Body)
	for _, n := range needles {
		if strings.Contains(body, strings.ToLower(n)) {
			return true
		}
	}
	return false
}

// PredSkillNameHasText reports whether the skill's name contains any of
// needles (case-insensitive).
func PredSkillNameHasText(needles []string, s models.SkillDef) bool {
	name := strings.ToLower(s.Name)
	for _, n := range needles {
		if strings.Contains(name, strings.ToLower(n)) {
			return true
		}
	}
	return false
}

// PredSkillDescriptionHasText reports whether the skill's description
// contains any of needles (case-insensitive).
func PredSkillDescriptionHasText(needles []string, s models.SkillDef) bool {
	desc := strings.ToLower(s.Description)
	for _, n := range needles {
		if strings.Contains(desc, strings.ToLower(n)) {
			return true
		}
	}
	return false
}

// skillSentenceSplitRe splits skill text into sentences on terminal
// punctuation, newlines, and markdown list-item / heading starts — the same
// granularity a human reviewer reads a SKILL.md at. It intentionally
// over-splits (e.g. on a decimal point) rather than under-split: a false
// sentence boundary only costs PredSkillTextMatches a same-sentence
// require_context hit, which is a false negative on an already-narrow
// predicate, not a false positive.
var skillSentenceSplitRe = regexp.MustCompile(`(?m)[.!?\n]+|^\s*[-*+]\s+|^\s*#{1,6}\s+`)

// skillAbbreviationReplacer strips the internal periods from "e.g." and
// "i.e." (case already normalized to lower by the caller) before sentence
// splitting, so the split on "." above does not fragment an abbreviation —
// and, applied identically to a term, lets a rule list "e.g." as a literal
// exclude_context phrase and have it survive to be matched.
var skillAbbreviationReplacer = strings.NewReplacer("e.g.", "eg", "i.e.", "ie")

// skillWordCharProse and skillWordCharSlug classify which runes count as
// "inside a word" for boundary matching, per SkillTextMatchExpr's field-
// dependent boundary rule: a skill name is a kebab/snake slug where "-"/"_"
// are separators ("encrypt-helper" must match "encrypt"), while description
// and body are prose where "-" is a word character ("case-sensitive" must
// NOT match "sensitive").
func skillWordCharProse(r rune) bool {
	return r == '_' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
}

func skillWordCharSlug(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
}

// skillSurfaceForms returns term plus its common verb/noun inflections
// (-s, -es, -ed, -ing), so a term like "sign" or "store" also matches
// "signs"/"signing" or "stores"/"storing" in skill text. A term ending in
// "e" drops it before "-ed"/"-ing" (store -> storing/stored, not
// storeing/storeed) — the standard English spelling rule for those verbs.
// Bogus forms this generates for a non-verb term (e.g. "tokenes") are
// harmless: they simply never occur in real text, so they never match.
func skillSurfaceForms(term string) []string {
	forms := []string{term}
	if strings.HasSuffix(term, "e") && len(term) > 1 {
		stem := term[:len(term)-1]
		forms = append(forms, stem+"ed", stem+"ing")
	} else {
		forms = append(forms, term+"ed", term+"ing")
	}
	forms = append(forms, term+"s", term+"es")
	return forms
}

// skillSentenceHasTerm reports whether sentence contains an exact,
// word-boundary-delimited (per isWordChar) occurrence of term or one of its
// inflected surface forms (skillSurfaceForms) — e.g. "sign" matches "signs"/
// "signed"/"signing" but not "design"/"assign"/"signal", since those fail
// the boundary check or don't equal any generated form. Both sentence and
// term are matched case-insensitively; callers pass already-lowercased,
// abbreviation-normalized input (see skillAbbreviationReplacer).
func skillSentenceHasTerm(sentence, term string, isWordChar func(rune) bool) bool {
	runes := []rune(sentence)
	for _, form := range skillSurfaceForms(term) {
		formRunes := []rune(form)
		n, m := len(runes), len(formRunes)
		for start := 0; start+m <= n; start++ {
			if start > 0 && isWordChar(runes[start-1]) {
				continue
			}
			if string(runes[start:start+m]) != form {
				continue
			}
			end := start + m
			if end == n || !isWordChar(runes[end]) {
				return true
			}
		}
	}
	return false
}

// skillTextMatchesAny reports whether any term in terms has a word-boundary
// hit anywhere in text (already-lowercased), using isWordChar for the
// field's boundary rule.
func skillTextMatchesAny(text string, terms []string, isWordChar func(rune) bool) bool {
	for _, t := range terms {
		term := skillAbbreviationReplacer.Replace(strings.ToLower(t))
		if skillSentenceHasTerm(text, term, isWordChar) {
			return true
		}
	}
	return false
}

// PredSkillTextMatches implements skill_text_matches: sentence-scoped,
// word-boundary text matching with optional same-sentence context, built to
// fix confirmed false positives in the raw-substring skill text predicates
// (PredSkillBodyHasText / PredSkillNameHasText / PredSkillDescriptionHasText)
// without changing those predicates' behavior for the other rules that still
// use them. See SkillTextMatchExpr's doc comment for the exact semantics.
func PredSkillTextMatches(e SkillTextMatchExpr, s models.SkillDef) bool {
	for _, field := range e.Fields {
		var text string
		isWordChar := skillWordCharProse
		switch field {
		case "name":
			text = s.Name
			isWordChar = skillWordCharSlug
		case "description":
			text = s.Description
		case "body":
			text = s.Body
		default:
			continue
		}
		text = skillAbbreviationReplacer.Replace(strings.ToLower(text))
		for _, sentence := range skillSentenceSplitRe.Split(text, -1) {
			sentence = strings.TrimSpace(sentence)
			if sentence == "" {
				continue
			}
			if !skillTextMatchesAny(sentence, e.Terms, isWordChar) {
				continue
			}
			if len(e.RequireContext) > 0 && !skillTextMatchesAny(sentence, e.RequireContext, isWordChar) {
				continue
			}
			if len(e.ExcludeContext) > 0 && skillTextMatchesAny(sentence, e.ExcludeContext, isWordChar) {
				continue
			}
			return true
		}
	}
	return false
}

// ─── repo predicates ──────────────────────────────────────────────────────────

func PredRepoHasSDKInCode(sdks []string, inv models.RepoInventory) bool {
	for _, want := range sdks {
		// "openshell" is a risk-surface label, not an SDK — see models.go.
		if want == "openshell" {
			if inv.HasShellInvocations {
				return true
			}
			continue
		}
		for _, s := range inv.SDKsDetected {
			if string(s) == want {
				return true
			}
		}
	}
	return false
}

func PredRepoComponentPresent(kinds []string, p models.RepoProfile) bool {
	for _, c := range p.Manifest.Components {
		for _, k := range kinds {
			if string(c.Kind) == k {
				return true
			}
		}
	}
	return false
}

// PredRepoUsesDefaultTracing checks whether the repo uses default OpenAI
// tracing (no custom add_trace_processor configured). The scanner computes
// UsesDefaultTracing from parsed source and stores it on the inventory.
func PredRepoUsesDefaultTracing(want bool, inv models.RepoInventory) bool {
	return inv.UsesDefaultTracing == want
}

// PredRepoClaudeDefaultModeIs fires when any discovered .claude/settings.json
// (or settings.local.json) declares a defaultMode equal to one of the listed
// modes. The defaultMode governs how Claude Code asks for permission before
// running tools; values like "bypassPermissions" disable the prompts entirely,
// turning every granted tool into an unguarded capability for the whole repo.
func PredRepoClaudeDefaultModeIs(modes []string, inv models.RepoInventory) bool {
	for _, cs := range inv.ClaudeSettings {
		for _, m := range modes {
			if cs.DefaultMode == m {
				return true
			}
		}
	}
	return false
}

// PredRepoClaudeOptionsPermissionModeIs fires when any discovered
// ClaudeAgentOptions(...) construction sets permission_mode to one of the listed
// modes. This is the session-level (in-code) analogue of
// repo_claude_default_mode_is: ClaudeAgentOptions(permission_mode="bypassPermissions")
// disables Claude Code's approval prompts for the session the same way
// .claude/settings.json defaultMode does for the project.
func PredRepoClaudeOptionsPermissionModeIs(modes []string, inv models.RepoInventory) bool {
	for _, opt := range inv.ClaudeAgentOptions {
		node := lookupKwargInTree(opt.Kwargs, "permission_mode")
		if node == nil || node.Value == nil {
			continue
		}
		val := node.Value.Text
		if node.Value.Kind == models.ExprLiteralString {
			val = strings.Trim(val, `"'`)
		}
		for _, m := range modes {
			if val == m {
				return true
			}
		}
	}
	return false
}

// repoClaudeOptionsMissingKwarg fires when the repo constructs at least one
// ClaudeAgentOptions(...) and NO such construction sets kwarg. This is an
// absence check across every construction, not a per-call value match: a
// single options object that sets the kwarg silences the rule for the repo.
// Constructions marked Opaque (built with ** unpacking) are skipped — their
// kwarg set is untrustworthy, so their silence is not evidence of a missing
// value. A repo with no ClaudeAgentOptions at all never fires: there is no
// session config to flag. Shared by PredRepoClaudeOptionsMaxTurnsMissing and
// PredRepoClaudeOptionsDisallowedToolsMissing — mirrors the shape
// agentRunCallMissingKwarg uses for the agent-run-call family.
func repoClaudeOptionsMissingKwarg(inv models.RepoInventory, kwarg string) bool {
	concrete := 0
	for _, opt := range inv.ClaudeAgentOptions {
		if opt.Opaque {
			continue
		}
		concrete++
		if node := lookupKwargInTree(opt.Kwargs, kwarg); node != nil && node.Value != nil {
			return false
		}
	}
	return concrete > 0
}

// PredRepoClaudeOptionsMaxTurnsMissing fires when the repo constructs at least
// one ClaudeAgentOptions(...) and NO such construction sets max_turns. See
// repoClaudeOptionsMissingKwarg for the absence-check and Opaque-skip rules.
func PredRepoClaudeOptionsMaxTurnsMissing(inv models.RepoInventory) bool {
	return repoClaudeOptionsMissingKwarg(inv, "max_turns")
}

// PredRepoClaudeOptionsDisallowedToolsMissing fires when the repo constructs
// at least one ClaudeAgentOptions(...) and NO such construction sets
// disallowed_tools. Claude SDK's allowed_tools only auto-approves — it does
// not restrict which tools can run — so the risk signal is the absence of a
// deny-list, not an empty allow-list. See repoClaudeOptionsMissingKwarg for
// the absence-check and Opaque-skip rules. Note: a construction that sets
// disallowed_tools=[] (empty list) or disallowed_tools=None still counts as
// "set" here, since the presence check only requires a non-nil Value — this
// mirrors the same tri-state limitation PredRepoClaudeOptionsMaxTurnsMissing
// already has for max_turns=None.
func PredRepoClaudeOptionsDisallowedToolsMissing(inv models.RepoInventory) bool {
	return repoClaudeOptionsMissingKwarg(inv, "disallowed_tools")
}

// PredRepoHasObservability reports whether the repo has ANY observability
// signal — import, init, exporter, or content capture. A declared dependency
// alone is deliberately not enough: recon's ObsDeps gate the AST pass, they do
// not stand in for code.
func PredRepoHasObservability(want bool, inv models.RepoInventory) bool {
	return (len(inv.ObservabilitySignals) > 0) == want
}

// directObsDepManifests are the dependency manifests a developer edits by hand.
// poetry.lock is deliberately excluded: a lock file enumerates the TRANSITIVE
// closure, so an observability package lands there without anyone choosing it —
// promoting that to a finding would blame a repo for its framework's
// dependencies.
var directObsDepManifests = map[string]bool{
	"pyproject.toml":   true,
	"requirements.txt": true,
	"Pipfile":          true,
	"package.json":     true,
}

// PredRepoObservabilityDeclared reports whether an observability package is
// DECLARED in a hand-edited dependency manifest, whatever the code does with it.
//
// This is the one predicate that reads recon output (RepoProfile.ObsDeps) rather
// than code signals, and it exists for a single distinction: a repo that ships
// an observability dependency and never wires it is not the same as a repo that
// never tried. The first believes it has coverage. Pair it with
// repo_has_observability to separate the two.
func PredRepoObservabilityDeclared(want bool, p models.RepoProfile) bool {
	declared := false
	for _, d := range p.ObsDeps {
		if directObsDepManifests[d.Source] {
			declared = true
			break
		}
	}
	return declared == want
}

// PredRepoObservabilityInspectable reports whether the repo contains at least
// one language the observability pass actually parses (Python, TypeScript,
// JavaScript).
//
// This is the honesty guard behind every absence rule. Without it, a Go-only or
// Rust-only repo produces zero signals for the trivial reason that nothing
// looked — and "we did not look" would be reported as "you have no
// observability".
func PredRepoObservabilityInspectable(want bool, inv models.RepoInventory) bool {
	m := inv.Manifest
	inspectable := len(m.PythonFiles) > 0 || len(m.TypeScriptFiles) > 0 || len(m.JavaScriptFiles) > 0
	return inspectable == want
}

// PredRepoObservabilityInitialized reports whether instrumentation is actually
// switched on: an init call or a per-agent instrument kwarg. An import is not
// initialization — that gap is exactly what OBS-001 fires on.
func PredRepoObservabilityInitialized(want bool, inv models.RepoInventory) bool {
	found := false
	for _, s := range inv.ObservabilitySignals {
		if s.Kind == models.ObsSignalInit || s.Kind == models.ObsSignalInstrumentKwarg {
			found = true
			break
		}
	}
	return found == want
}

// PredRepoObservabilityVendor reports whether any signal names one of the
// listed vendors. Lets a rule's fix text speak about the vendor actually in use.
func PredRepoObservabilityVendor(vendors []string, inv models.RepoInventory) bool {
	for _, s := range inv.ObservabilitySignals {
		for _, v := range vendors {
			if string(s.Vendor) == v {
				return true
			}
		}
	}
	return false
}

// PredRepoObservabilityConsoleOnly reports whether the repo constructs span
// exporters AND every one of them writes to the console. No exporters at all is
// false — that is the absence case, not the console-only case.
func PredRepoObservabilityConsoleOnly(want bool, inv models.RepoInventory) bool {
	var exporters, console int
	for _, s := range inv.ObservabilitySignals {
		if s.Kind != models.ObsSignalExporter {
			continue
		}
		exporters++
		if s.Detail == "console" {
			console++
		}
	}
	consoleOnly := exporters > 0 && exporters == console
	return consoleOnly == want
}

// PredRepoObservabilityCapturesContent reports whether the repo switches on
// capture of full prompt/response text into a tracing backend.
func PredRepoObservabilityCapturesContent(want bool, inv models.RepoInventory) bool {
	found := false
	for _, s := range inv.ObservabilitySignals {
		if s.Kind == models.ObsSignalContentCapture {
			found = true
			break
		}
	}
	return found == want
}

// hasOtelLabelsSignal reports whether any agent-reliability-otel-labels signal
// has the kind.
func hasOtelLabelsSignal(inv models.RepoInventory, kind models.OtelLabelsSignalKind) bool {
	for _, s := range inv.OtelLabelsSignals {
		if s.Kind == kind {
			return true
		}
	}
	return false
}

// otelLabelsRungKeys are the hand-written label keys that prove each rung:
// any key proves the labels are present; trustabl.run_id proves a run is
// started; trustabl.exit_reason proves the run end is recorded;
// trustabl.tool.input_fp or trustabl.tool.attempt proves a tool span is
// labelled. A nil entry means any key.
var otelLabelsRungKeys = map[models.OtelLabelsSignalKind]map[string]bool{
	models.OtelLabelsImport:   nil,
	models.OtelLabelsRunStart: {"trustabl.run_id": true},
	models.OtelLabelsRunEnd:   {"trustabl.exit_reason": true},
	models.OtelLabelsToolSpan: {"trustabl.tool.input_fp": true, "trustabl.tool.attempt": true},
}

// otelInstrumentorRungs are the rungs the OpenAI Agents instrumentor of
// agent-reliability-otel-instrumentation writes for the user: it imports the
// labels package, starts a Run on the run span, labels each tool span and
// records the run's end. It does not label reasoning, so that rung is absent.
var otelInstrumentorRungs = map[models.OtelLabelsSignalKind]bool{
	models.OtelLabelsImport:   true,
	models.OtelLabelsRunStart: true,
	models.OtelLabelsToolSpan: true,
	models.OtelLabelsRunEnd:   true,
}

// usesOpenAIAgents reports whether the repo uses the OpenAI Agents SDK, the one
// framework the instrumentor supports.
func usesOpenAIAgents(inv models.RepoInventory) bool {
	for _, s := range inv.SDKsDetected {
		if s == models.SDKOpenAIAgents {
			return true
		}
	}
	return false
}

// otelInstrumentorCredited reports whether the repo runs the instrumentor over
// an OpenAI Agents app: an instrumentor call, in a repo that uses that SDK, that
// is not streaming-only (the instrumentor does not wrap run_streamed). The call
// earns the install, run-start, tool-span and run-end rungs, so OBS-006..008
// stay quiet. A repo on any other framework is never credited, whatever it
// passes to instrument(). The correctness checks (OBS-009..012) read only
// calls the user wrote, so they ignore the instrumentor.
func otelInstrumentorCredited(inv models.RepoInventory) bool {
	if !usesOpenAIAgents(inv) {
		return false
	}
	for _, s := range inv.OtelLabelsSignals {
		if s.Kind == models.OtelLabelsInstrumentor && !s.StreamingOnly {
			return true
		}
	}
	return false
}

// hasOtelLabelsRung reports whether the repo reached a rung, through a library
// call or through the label keys written by hand.
func hasOtelLabelsRung(inv models.RepoInventory, kind models.OtelLabelsSignalKind) bool {
	if hasOtelLabelsSignal(inv, kind) {
		return true
	}
	if otelInstrumentorRungs[kind] && otelInstrumentorCredited(inv) {
		return true
	}
	keys, ok := otelLabelsRungKeys[kind]
	if !ok {
		return false
	}
	for _, s := range inv.OtelLabelsSignals {
		if s.Kind == models.OtelLabelsAttrLiteral && (keys == nil || keys[s.Key]) {
			return true
		}
	}
	return false
}

// PredRepoOtelLabelsInstalled reports whether agent-reliability-otel-labels is
// present in the repo at all: declared in a root dependency manifest, or
// imported in code. Either is enough. Recon reads only the root manifests, so a
// monorepo that declares the library in a nested manifest is visible only
// through its import. trustabl.* keys written by hand count too (see
// otelLabelsRungKeys). So does agent-reliability-otel-instrumentation, declared
// in a manifest or lock file or called through its OpenAI Agents instrumentor,
// in a repo that uses OpenAI Agents (see otelInstrumentorCredited).
func PredRepoOtelLabelsInstalled(want bool, p models.RepoProfile, inv models.RepoInventory) bool {
	installed := len(p.OtelLabelsDeclaredIn) > 0 ||
		(len(p.OtelInstrumentationDeclaredIn) > 0 && usesOpenAIAgents(inv)) ||
		hasOtelLabelsRung(inv, models.OtelLabelsImport)
	return installed == want
}

// PredRepoOtelLabelsInitialized reports whether a run is actually started:
// Run.mark_start(root) is called somewhere, which is what stamps the run
// identity on the root span. Constructing a Run, or labelling spans without
// ever marking the start, is not initialization — the labels then belong to no
// run. trustabl.* keys written by hand count too (see otelLabelsRungKeys).
func PredRepoOtelLabelsInitialized(want bool, inv models.RepoInventory) bool {
	return hasOtelLabelsRung(inv, models.OtelLabelsRunStart) == want
}

// toolSpanKinds are the tool kinds an agent framework emits a tool-execution
// span for. A bare shell-invoking function and a LangGraph node are ToolDefs
// too, but the model does not call them as tools, so they carry no tool span
// for agent-reliability-otel-labels to label.
var toolSpanKinds = map[models.ToolKind]bool{
	models.KindClaudeSDKTool:   true,
	models.KindOpenAITool:      true,
	models.KindMCPTool:         true,
	models.KindADKFunctionTool: true,
	models.KindLangChainTool:   true,
	models.KindCrewAITool:      true,
	models.KindPydanticAITool:  true,
	models.KindVercelAITool:    true,
	models.KindAutoGenTool:     true,
	models.KindStrandsTool:     true,
	models.KindSmolagentsTool:  true,
}

// PredRepoOtelLabelsImplemented reports whether the labels a started run
// exists to carry are actually written: the run's end is recorded
// (mark_run_end), and — when the repo ships at least one tool the model calls —
// a tool span is labelled (mark_tool_span). A tool-less repo has no tool span
// to label, so recording the run end is the whole job there.
//
// This proves the calls exist, not that the labels land: with no current span
// inside a tool every call is a silent no-op, which no static check can see. trustabl.* keys written by hand count too
// (see otelLabelsRungKeys).
func PredRepoOtelLabelsImplemented(want bool, inv models.RepoInventory) bool {
	implemented := hasOtelLabelsRung(inv, models.OtelLabelsRunEnd)
	if implemented {
		for _, t := range inv.Tools {
			if toolSpanKinds[t.Kind] {
				implemented = hasOtelLabelsRung(inv, models.OtelLabelsToolSpan)
				break
			}
		}
	}
	return implemented == want
}

// countedOtelLabels returns the signals of one kind that a correctness check
// may count: test files never decide one (spec D8).
func countedOtelLabels(inv models.RepoInventory, kind models.OtelLabelsSignalKind) []models.OtelLabelsSignal {
	var out []models.OtelLabelsSignal
	for _, s := range inv.OtelLabelsSignals {
		if s.Kind == kind && !s.TestOrigin {
			out = append(out, s)
		}
	}
	return out
}

// otelRunSharedOffender returns the first Run built once rather than per run,
// or given a literal run id; nil when there is none.
func otelRunSharedOffender(inv models.RepoInventory) *models.OtelLabelsSignal {
	for _, s := range countedOtelLabels(inv, models.OtelLabelsRunConstruct) {
		if s.ModuleScope || s.RunIDConst {
			return &s
		}
	}
	return nil
}

// otelToolSpanFailureUnsafeOffender returns the first tool-span label when no
// tool-span label runs on failure. Labels inside a framework success hook are
// left out: unknown, not unsafe (spec D10). One failure-safe label credits the
// repo (spec D6).
func otelToolSpanFailureUnsafeOffender(inv models.RepoInventory) *models.OtelLabelsSignal {
	var spans []models.OtelLabelsSignal
	for _, s := range countedOtelLabels(inv, models.OtelLabelsToolSpan) {
		if !s.HookUnknown {
			spans = append(spans, s)
		}
	}
	if len(spans) == 0 {
		return nil
	}
	for _, s := range spans {
		if s.FailureSafe {
			return nil
		}
	}
	return &spans[0]
}

// otelAttemptConstantOffender returns the first tool-span label when every one
// passes attempt as an integer literal.
func otelAttemptConstantOffender(inv models.RepoInventory) *models.OtelLabelsSignal {
	spans := countedOtelLabels(inv, models.OtelLabelsToolSpan)
	if len(spans) == 0 {
		return nil
	}
	for _, s := range spans {
		if !s.AttemptConst {
			return nil
		}
	}
	return &spans[0]
}

// otelRunEndSuccessOnlyOffender returns the first run-end label when none can
// record a failure. A run end credits the repo when it sits on the error path,
// passes the literal "error", or passes a variable reason that may carry
// "error". A fixed reason in finally does not (spec D9).
func otelRunEndSuccessOnlyOffender(inv models.RepoInventory) *models.OtelLabelsSignal {
	ends := countedOtelLabels(inv, models.OtelLabelsRunEnd)
	if len(ends) == 0 {
		return nil
	}
	for _, s := range ends {
		if s.ErrorPath || s.ExitReason == "error" || s.ExitReason == "" {
			return nil
		}
	}
	return &ends[0]
}

// PredRepoOtelLabelsRunShared reports whether a Run is shared between runs:
// built at module scope, in a class body or as a Python default argument, or
// given a literal run id. Every run then writes the same trustabl.run_id.
func PredRepoOtelLabelsRunShared(want bool, inv models.RepoInventory) bool {
	return (otelRunSharedOffender(inv) != nil) == want
}

// PredRepoOtelLabelsToolSpanFailureUnsafe reports whether tool spans are
// labelled only on success: tool-span labels exist and none sits in a
// finally / except / catch, an error callback, or a .finally / .catch handler.
func PredRepoOtelLabelsToolSpanFailureUnsafe(want bool, inv models.RepoInventory) bool {
	return (otelToolSpanFailureUnsafeOffender(inv) != nil) == want
}

// PredRepoOtelLabelsAttemptConstant reports whether every tool-span label
// passes attempt as an integer literal, so no retry can ever show.
func PredRepoOtelLabelsAttemptConstant(want bool, inv models.RepoInventory) bool {
	return (otelAttemptConstantOffender(inv) != nil) == want
}

// PredRepoOtelLabelsRunEndSuccessOnly reports whether no run-end label can
// record a failure.
func PredRepoOtelLabelsRunEndSuccessOnly(want bool, inv models.RepoInventory) bool {
	return (otelRunEndSuccessOnlyOffender(inv) != nil) == want
}

// otelReasoningUnhashedOffender returns the first hand-written trustabl.cot.*
// value that could be the reasoning itself; nil when there is none.
func otelReasoningUnhashedOffender(inv models.RepoInventory) *models.OtelLabelsSignal {
	for _, s := range countedOtelLabels(inv, models.OtelLabelsAttrLiteral) {
		if s.ValueUnhashed {
			return &s
		}
	}
	return nil
}

// otelReasoningConfigEvidence returns the first model option that turns on
// reasoning; nil when there is none.
func otelReasoningConfigEvidence(inv models.RepoInventory) *models.OtelLabelsSignal {
	if opts := countedOtelLabels(inv, models.OtelLabelsReasoningConfig); len(opts) > 0 {
		return &opts[0]
	}
	return nil
}

// PredRepoOtelLabelsReasoningUnhashed reports whether a trustabl.cot.* key is
// written by hand with a value that could be the reasoning itself. This is the
// reasoning labels' one privacy check, so unlike OBS-006..008 it does not credit
// a hand-written key: it asks what the key was given. Test files never count.
func PredRepoOtelLabelsReasoningUnhashed(want bool, inv models.RepoInventory) bool {
	return (otelReasoningUnhashedOffender(inv) != nil) == want
}

// PredRepoOtelLabelsReasoningLabelled reports whether a model span's reasoning
// is labelled: a mark_reasoning call, or a trustabl.cot.* key written by hand.
// Test files never count: a label only a test writes labels no production span.
func PredRepoOtelLabelsReasoningLabelled(want bool, inv models.RepoInventory) bool {
	labelled := len(countedOtelLabels(inv, models.OtelLabelsReasoning)) > 0
	if !labelled {
		for _, s := range countedOtelLabels(inv, models.OtelLabelsAttrLiteral) {
			if strings.HasPrefix(s.Key, "trustabl.cot.") {
				labelled = true
				break
			}
		}
	}
	return labelled == want
}

// PredRepoModelReasoningEnabled reports whether a model option in the source
// turns reasoning on. It proves the option, not that a given call reasoned, and
// it cannot see an option set outside the source or a model that reasons by
// default. Test files never count.
func PredRepoModelReasoningEnabled(want bool, inv models.RepoInventory) bool {
	return (otelReasoningConfigEvidence(inv) != nil) == want
}

// PredRepoClaudeOptionsModeWithoutKwarg fires when a SINGLE discovered
// ClaudeAgentOptions(...) construction both sets permission_mode to one of
// e.Modes and does not set e.Kwarg. This correlates the two facts at the
// same construction site, unlike PredRepoClaudeOptionsPermissionModeIs and
// repoClaudeOptionsMissingKwarg, which each read across every
// ClaudeAgentOptions in the repo independently: a repo with two options
// objects — one bypassPermissions with no deny-list, one safe with a
// deny-list — would silence the repo-wide combination of those two
// predicates even though the risky site is real. See ClaudeOptionsModeKwargExpr's
// doc comment in schema.go.
//
// Unlike repoClaudeOptionsMissingKwarg, this predicate does NOT skip Opaque
// (built with ** unpacking) constructions — it simply reads whichever kwargs
// were captured explicitly at that call site. A kwarg hidden inside the
// unpacked dict is therefore invisible and reads as absent (a deny-list this
// engine cannot see is not one it can credit as bounding the tool surface),
// while permission_mode or e.Kwarg written explicitly alongside the unpack
// is read normally. This deliberately differs from repoClaudeOptionsMissingKwarg's
// Opaque-skip, which exists because that helper answers "is any kwarg missing
// ANYWHERE in the repo" — an unreadable site there could silently be the one
// that sets it, so it's excluded rather than guessed at. This predicate
// instead answers "is THIS specific risky site unmitigated", where an
// unreadable deny-list is correctly treated as no mitigation at all.
func PredRepoClaudeOptionsModeWithoutKwarg(e ClaudeOptionsModeKwargExpr, inv models.RepoInventory) bool {
	for _, opt := range inv.ClaudeAgentOptions {
		modeNode := lookupKwargInTree(opt.Kwargs, "permission_mode")
		if modeNode == nil || modeNode.Value == nil {
			continue
		}
		val := modeNode.Value.Text
		if modeNode.Value.Kind == models.ExprLiteralString {
			val = strings.Trim(val, `"'`)
		}
		modeMatches := false
		for _, m := range e.Modes {
			if val == m {
				modeMatches = true
				break
			}
		}
		if !modeMatches {
			continue
		}
		kwargNode := lookupKwargInTree(opt.Kwargs, e.Kwarg)
		if kwargNode == nil || kwargNode.Value == nil {
			return true // matching mode, no (or unreadable-opaque) kwarg at this site
		}
	}
	return false
}

// PredAgentKwargsObserved is true iff discovery resolved this agent's call site:
// its kwargs were captured (non-nil) and the call was not opaque (** unpacking).
// It separates "resolved, and genuinely has no such key" from "never linked at
// all" (e.g. a chained StateGraph(...).compile() with no named variable) so an
// absence rule can stay silent on the latter.
func PredAgentKwargsObserved(a models.AgentDef) bool {
	return a.Kwargs != nil && !a.Opaque
}

// PredAgentCheckpointerInMemory is true when this agent's checkpointer= resolves
// to an in-process LangGraph saver (MemorySaver / InMemorySaver). Any other
// class, an unresolved name, a runtime-selected saver and no checkpointer at
// all are false: discovery never guesses (see AgentDef.CheckpointerClass).
func PredAgentCheckpointerInMemory(a models.AgentDef) bool {
	return analysis.IsLangGraphInMemoryCheckpointer(a.CheckpointerClass)
}

// PredAgentServerReachable is true when at least one run call of this agent is
// reachable from a server entrypoint (HTTP route or worker task;
// AgentRunCallDef.ServerReachable, one hop per edge). Run calls correlate by
// same SDK and AgentVarName, and by file: the call's AgentFilePath when it was
// resolved across files, else the call's own file. An agent with no VarName
// never fires.
//
// Test paths are excluded (pathclass.Classify): an agent defined in a test
// file, a run call in a test file, and a run call stamped by an entrypoint in a
// test file (a FastAPI test app) do not count. A test harness is not a
// production server path. The exclusion is local to this predicate; entrypoint
// and run-call discovery stay unfiltered.
func PredAgentServerReachable(a models.AgentDef, inv models.RepoInventory) bool {
	if a.VarName == "" || pathclass.Classify(a.FilePath) == models.OriginTest {
		return false
	}
	for _, rc := range inv.AgentRunCalls {
		if rc.SDK != a.SDK || rc.AgentVarName != a.VarName || rc.ServerReachable == nil {
			continue
		}
		defining := rc.AgentFilePath
		if defining == "" {
			defining = rc.FilePath
		}
		if defining != a.FilePath {
			continue
		}
		if pathclass.Classify(rc.FilePath) == models.OriginTest || pathclass.Classify(rc.ServerReachable.FilePath) == models.OriginTest {
			continue
		}
		return true
	}
	return false
}

// PredAgentDeepAgentShellExecuteUngated is true for a Deep Agent (Class
// "DeepAgent") whose backend= discovery resolved to a host shell
// (AgentDef.DeepShellBackend: LocalShellBackend, directly, through a same-file
// variable, as the default of a CompositeBackend, or a same-file subclass that
// does not override execute) and whose interrupt_on, read as a literal dict in
// the call, is missing, empty, has no "execute" entry, or sets it to False
// (AgentDef.DeepExecuteGate). Every case discovery could not read is false:
// "gated" and "unjudged" never fire. Not judged: a HumanInTheLoopMiddleware or
// any other value in middleware=, a harness profile or excluded_tools in the
// file, an interrupt_on that is not a literal dict, a subagent dict that sets
// its own interrupt_on, and a backend built by a factory or in another module.
func PredAgentDeepAgentShellExecuteUngated(a models.AgentDef) bool {
	if a.Class != "DeepAgent" || a.DeepShellBackend == "" {
		return false
	}
	switch a.DeepExecuteGate {
	case "absent", "empty", "other_tools", "execute_false":
		return true
	}
	return false
}

// PredRepoLangGraphPlatformConfigPresent reports whether the repo ships a
// langgraph.json (any depth). A LangGraph Platform deployment injects its own
// checkpointer, so a compile() with no checkpointer= is intended there. Dual
// scope: evaluated from the inventory's manifest copy in both EvaluateAgent
// and EvaluateRepo.
func PredRepoLangGraphPlatformConfigPresent(inv models.RepoInventory) bool {
	for _, p := range inv.Manifest.JSONFiles {
		if path.Base(strings.ReplaceAll(p, "\\", "/")) == "langgraph.json" {
			return true
		}
	}
	return false
}

// ─── MCP code predicates (MCP-204 to MCP-210) ─────────────────────────────────

type mcpCodePredicate struct {
	set  *bool
	kind models.MCPCodeKind
}

// mcpCodePredicates lists the repo predicates that read MCPCodeFacts, paired with their kind.
func mcpCodePredicates(e MatchExpr) []mcpCodePredicate {
	return []mcpCodePredicate{
		{e.RepoMCPPrefixContainmentUnsafe, models.MCPCodePrefixContainment},
		{e.RepoMCPStdioClientNonliteralCommand, models.MCPCodeStdioCommand},
		{e.RepoMCPServerBearerWithoutAudience, models.MCPCodeBearerNoAudience},
		{e.RepoMCPClientOpensServerURL, models.MCPCodeClientOpensURL},
		{e.RepoMCPServerSharesTransport, models.MCPCodeSharedTransport},
		{e.RepoMCPServerDNSRebindingDisabled, models.MCPCodeDNSRebindingOff},
		{e.RepoMCPServerInstallsPackageFromInput, models.MCPCodePkgInstallSpec},
		{e.RepoTLSVerifyOffInCertHandler, models.MCPCodeTLSVerifyOffInCertHandler},
		{e.RepoMCPResultErrorDropped, models.MCPCodeResultErrorDropped},
		{e.RepoMCPListenWithoutHost, models.MCPCodeListenWithoutHost},
		{e.RepoJWTIssuerFromToken, models.MCPCodeJWTIssuerFromToken},
		{e.RepoHTTPHostOnlyLocalGate, models.MCPCodeHostOnlyLocalGate},
		{e.RepoAllowlistHelperSkipsMissingID, models.MCPCodeAllowlistSkipsMissingID},
		{e.RepoOpenlitGuardFailsOpen, models.MCPCodeOpenlitGuardFailsOpen},
		{e.RepoAIMessageRenderedAsHTML, models.MCPCodeAIMessageRawHTML},
		{e.RepoTemplateFieldsRenderedInExecute, models.MCPCodeTemplateFieldsRenderedInExecute},
	}
}

func hasMCPCode(inv models.RepoInventory, k models.MCPCodeKind) bool {
	for _, f := range inv.MCPCode {
		if f.Kind == k {
			return true
		}
	}
	return false
}

// ─── OpenAI handoff and approval-tool predicates (OAI-204, OAI-205) ───────────

// PredAgentHandoffMissingInputFilter reports whether an OpenAI agent lists, in handoffs=, an
// agent defined in the same file that holds a shell tool, with no input filter on the entry,
// and no RunConfig in the scanned code sets handoff_input_filter.
func PredAgentHandoffMissingInputFilter(a models.AgentDef, inv models.RepoInventory) bool {
	if a.SDK != models.SDKOpenAIAgents || inv.HandoffInputFilterConfigured {
		return false
	}
	for _, h := range a.HandoffInputs {
		if h.HasInputFilter || h.Target == "" {
			continue
		}
		for i := range inv.Agents {
			t := inv.Agents[i]
			if t.FilePath != a.FilePath || t.SDK != models.SDKOpenAIAgents {
				continue
			}
			if (t.VarName == h.Target || t.Name == h.Target) && PredAgentUsesToolKind([]string{"shell_invocation"}, t, inv) {
				return true
			}
		}
	}
	return false
}

var camelBoundaryRe = regexp.MustCompile(`([a-z0-9])([A-Z])`)

func normalizeToolName(n string) string {
	n = camelBoundaryRe.ReplaceAllString(strings.Trim(n, `"'`), "${1}_${2}")
	return strings.ToLower(strings.ReplaceAll(n, "-", "_"))
}

// agentToolDefs returns the definitions of the tools in the agent's tools list. A reference
// that resolved is used as is; one that is a single wrapper call around a name, such as
// Tool(fn) or FunctionTool(fn), is looked up by that name among the tools discovered in the
// agent's file.
func agentToolDefs(a models.AgentDef, inv models.RepoInventory) []models.ToolDef {
	var out []models.ToolDef
	for _, ref := range a.ToolRefs {
		if ref.Resolved != nil {
			out = append(out, *ref.Resolved)
			continue
		}
		name := ref.Name
		if i := strings.Index(name, "("); i > 0 && strings.HasSuffix(name, ")") {
			name = strings.TrimSpace(name[i+1 : len(name)-1])
		}
		for _, t := range inv.Tools {
			if t.FilePath == a.FilePath && t.Name == name {
				out = append(out, t)
				break
			}
		}
	}
	return out
}

// PredAgentToolsMatch reports whether one tool of the agent takes a parameter named in
// expr.ParamNames and another tool has a name matching expr.OtherToolNameRegex.
func PredAgentToolsMatch(expr AgentToolsMatchExpr, a models.AgentDef, inv models.RepoInventory) bool {
	re, err := regexp.Compile(expr.OtherToolNameRegex)
	if err != nil || len(expr.ParamNames) == 0 {
		return false
	}
	tools := agentToolDefs(a, inv)
	for i, t := range tools {
		takes := false
		for _, p := range t.ParamNames {
			for _, want := range expr.ParamNames {
				if strings.EqualFold(p, want) {
					takes = true
				}
			}
		}
		if !takes {
			continue
		}
		for j, other := range tools {
			if j != i && re.MatchString(normalizeToolName(other.Name)) {
				return true
			}
		}
	}
	return false
}

// PredRepoCallKwargHits returns the recorded call-site keywords that match any spec of
// repo_call_kwarg_matches, in inventory order. A spec with no Kwarg or Value matches nothing.
func PredRepoCallKwargHits(specs []CallKwargSpec, inv models.RepoInventory) []models.CallKwargHit {
	var out []models.CallKwargHit
	for _, h := range inv.CallKwargs {
		for _, sp := range specs {
			if callKwargSpecMatches(sp, h) {
				out = append(out, h)
				break
			}
		}
	}
	return out
}

func callKwargSpecMatches(sp CallKwargSpec, h models.CallKwargHit) bool {
	if sp.Kwarg == "" || sp.Value == "" || sp.Kwarg != h.Kwarg || sp.Value != h.Value {
		return false
	}
	if len(sp.Callee) == 0 && len(sp.CalleeContains) == 0 {
		return true
	}
	for _, c := range sp.Callee {
		if c == h.Callee {
			return true
		}
	}
	lower := strings.ToLower(h.Callee)
	for _, c := range sp.CalleeContains {
		if c != "" && strings.Contains(lower, strings.ToLower(c)) {
			return true
		}
	}
	return false
}

// transitiveCapabilityKinds maps a capability name of transitive_capability_exceeds_direct to
// the tool kinds PredAgentUsesToolKind judges. Only shell is defined.
var transitiveCapabilityKinds = map[string][]string{"shell": {"shell_invocation"}}

// PredAgentTransitiveCapabilityExceedsDirect reports whether the agent reaches, through its
// resolved handoff chain, an agent that wields one of the named capabilities while the agent
// itself does not. The walk follows Resolved handoff targets with a visited set, so a cycle or
// a self edge ends it; an unresolved or external target is not followed. An unknown capability
// name matches nothing.
func PredAgentTransitiveCapabilityExceedsDirect(caps []string, a models.AgentDef, inv models.RepoInventory) bool {
	for _, c := range caps {
		kinds, ok := transitiveCapabilityKinds[c]
		if !ok || PredAgentUsesToolKind(kinds, a, inv) {
			continue
		}
		type key struct {
			name, file string
			line       int
		}
		visited := map[key]bool{{a.Name, a.FilePath, a.Line}: true}
		queue := []*models.AgentDef{}
		push := func(from models.AgentDef) {
			for _, ref := range from.HandoffRefs {
				t := ref.Resolved
				if t == nil || visited[key{t.Name, t.FilePath, t.Line}] {
					continue
				}
				visited[key{t.Name, t.FilePath, t.Line}] = true
				queue = append(queue, t)
			}
		}
		push(a)
		for len(queue) > 0 {
			t := queue[0]
			queue = queue[1:]
			if PredAgentUsesToolKind(kinds, *t, inv) {
				return true
			}
			push(*t)
		}
	}
	return false
}

// ─── guidance-file and trace predicates (schema 50) ───────────────────────────

// guidancePhraseIn reports whether phrase occurs in sentence (both lowercase). A
// phrase edge that is a letter or digit must sit on a word boundary.
func guidancePhraseIn(sentence, phrase string) bool {
	phrase = strings.ToLower(strings.TrimSpace(phrase))
	if phrase == "" {
		return false
	}
	isWord := func(b byte) bool { return b == '_' || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') }
	for from := 0; ; {
		i := strings.Index(sentence[from:], phrase)
		if i < 0 {
			return false
		}
		i += from
		end := i + len(phrase)
		ok := true
		if isWord(phrase[0]) && i > 0 && isWord(sentence[i-1]) {
			ok = false
		}
		if ok && isWord(phrase[len(phrase)-1]) && end < len(sentence) && isWord(sentence[end]) {
			ok = false
		}
		if ok {
			return true
		}
		from = i + 1
	}
}

func guidanceAny(sentence string, phrases []string) bool {
	for _, p := range phrases {
		if guidancePhraseIn(sentence, p) {
			return true
		}
	}
	return false
}

// FirstGuidanceTextMatch returns the file and line of the first guidance
// sentence (in file, line order) that a group of e matches. A sentence that
// forbids what it names (see analysis.GuidanceNegated) is skipped.
func FirstGuidanceTextMatch(e GuidanceTextMatchExpr, pc models.ProjectConfigFacts) (string, int, bool) {
	for _, s := range pc.GuidanceSentences {
		if analysis.GuidanceNegated(s.Text) {
			continue
		}
		for _, g := range e.Groups {
			if !guidanceAny(s.Text, g.Terms) {
				continue
			}
			if len(g.RequireContext) > 0 && !guidanceAny(s.Text, g.RequireContext) {
				continue
			}
			if guidanceAny(s.Text, g.ExcludeContext) {
				continue
			}
			return s.File, s.Line, true
		}
	}
	return "", 0, false
}

// PredRepoGuidanceTextMatches implements repo_guidance_text_matches.
func PredRepoGuidanceTextMatches(e GuidanceTextMatchExpr, pc models.ProjectConfigFacts) bool {
	_, _, ok := FirstGuidanceTextMatch(e, pc)
	return ok
}

// PredRepoJudgeModelFloatingAlias implements repo_judge_model_floating_alias: a
// judge-style function outside a test path names a chat model by a floating alias.
func PredRepoJudgeModelFloatingAlias(inv models.RepoInventory) bool {
	for _, c := range inv.JudgeModelCalls {
		if c.Floating && !c.TestOrigin {
			return true
		}
	}
	return false
}

// PredRepoOtelSpanAttrsMissing implements repo_otel_span_attrs_missing: true when
// no non-test code writes any listed key to a span by hand. A started
// agent-reliability-otel-labels run counts as a write of trustabl.run_id, which
// run.mark_start stamps on the root span, and so does an OpenAI Agents
// instrumentor call (agent-reliability-otel-instrumentation).
func PredRepoOtelSpanAttrsMissing(keys []string, inv models.RepoInventory) bool {
	for _, k := range keys {
		for _, w := range inv.SpanAttrWrites {
			if w.Key == k && !w.TestOrigin {
				return false
			}
		}
		if k == "trustabl.run_id" {
			for _, s := range inv.OtelLabelsSignals {
				if s.Kind == models.OtelLabelsRunStart && !s.TestOrigin {
					return false
				}
			}
			// The OpenAI Agents instrumentor stamps run_id on its run span: the
			// same credit as the ladder (OpenAI Agents repo, not streaming-only),
			// from non-test code like every other write counted here.
			if usesOpenAIAgents(inv) {
				for _, s := range inv.OtelLabelsSignals {
					if s.Kind == models.OtelLabelsInstrumentor && !s.StreamingOnly && !s.TestOrigin {
						return false
					}
				}
			}
		}
	}
	return true
}

// HasConsequentialTool reports whether any discovered tool body shows a shell
// call, a code-execution call or a file write. A bare shell-invoking function
// (not registered as an agent tool), a tool under a test path and a tool whose
// file was not parsed are not judged.
func HasConsequentialTool(tools []models.ToolDef, parsed []analysis.ParsedFile) bool {
	byPath := make(map[string]analysis.ParsedFile, len(parsed))
	for _, pf := range parsed {
		byPath[pf.RelPath] = pf
	}
	for _, t := range tools {
		if t.Kind == models.KindShellInvocation || t.Kind == models.KindUnknown || pathclass.Classify(t.FilePath) == models.OriginTest {
			continue
		}
		pf, ok := byPath[t.FilePath]
		if !ok {
			continue
		}
		if PredHasShellCall(t, pf) || PredHasCodeExecCall(t, pf) || PredHasWriteCall(t, pf) {
			return true
		}
	}
	return false
}

// clientTimeoutBounded reports whether call is made through a resolved client
// (local variable or self.<attr>) whose constructor sets a client-level timeout.
func clientTimeoutBounded(call *sitter.Node, src []byte, bounded map[string]bool) bool {
	if len(bounded) == 0 {
		return false
	}
	fn := call.ChildByFieldName("function")
	if fn == nil || fn.Type() != "attribute" {
		return false
	}
	obj := fn.ChildByFieldName("object")
	if obj == nil || (obj.Type() != "identifier" && obj.Type() != "attribute") {
		return false
	}
	return bounded[astutil.NodeText(obj, src)]
}
