package analysis

import (
	"regexp"
	"strings"

	sitter "github.com/smacker/go-tree-sitter"

	"github.com/trustabl/trustabl/internal/analysis/astutil"
	"github.com/trustabl/trustabl/internal/models"
)

// Static batch 12 discovery: two passes that record an MCPCodeFact each. Like batch 11 they do not
// require the file to import an MCP SDK; the rule's applies_to value decides whether the repo is
// judged. Comments are syntax nodes and never match, and a pattern inside a string literal is not
// read as code.
//
//   - TLS verification turned off in a certificate-error handler (AGSRV-004): a Python except
//     clause that names a certificate failure (the exception type SSLCertVerificationError,
//     CertificateError or SSLError, or the text CERTIFICATE_VERIFY_FAILED or "certificate verify
//     failed") and, inside the clause, passes verify, verify_ssl, ssl_verify or ssl as False or
//     CERT_NONE, sets verify_mode to CERT_NONE or check_hostname to False, or names
//     ssl._create_unverified_context.
//   - MCP tool-result error status dropped (MCP-230): a function that holds an MCP CallToolResult
//     (a parameter annotated with that type, or the value of a call_tool or callTool call), reads
//     its content, and never names isError or is_error.

var (
	b12CertMarker   = regexp.MustCompile(`SSLCertVerificationError|CertificateError|CERTIFICATE_VERIFY_FAILED|SSLError|(?i:certificate verify failed)`)
	b12VerifyKwargs = map[string]bool{"verify": true, "verify_ssl": true, "ssl_verify": true, "ssl": true}
	b12ErrorRead    = regexp.MustCompile(`(?i)is_?error`)
	b12CallToolName = regexp.MustCompile(`^(?:call_tool|callTool)$`)
)

func b12Add(out *[]models.MCPCodeFact, k models.MCPCodeKind, pf ParsedFile, n *sitter.Node, lang models.Language) {
	*out = append(*out, models.MCPCodeFact{Kind: k, FilePath: pf.RelPath, Line: astutil.NodeLine(n), Language: lang})
}

// b12TurnsVerifyOff reports whether n is a node that turns certificate verification off.
func b12TurnsVerifyOff(n *sitter.Node, src []byte) bool {
	switch n.Type() {
	case "keyword_argument":
		name, val := n.ChildByFieldName("name"), n.ChildByFieldName("value")
		if name == nil || val == nil || !b12VerifyKwargs[astutil.NodeText(name, src)] {
			return false
		}
		v := astutil.NodeText(val, src)
		return v == "False" || strings.HasSuffix(v, "CERT_NONE")
	case "assignment":
		l, r := n.ChildByFieldName("left"), n.ChildByFieldName("right")
		if l == nil || r == nil || l.Type() != "attribute" {
			return false
		}
		attr := l.ChildByFieldName("attribute")
		if attr == nil {
			return false
		}
		switch astutil.NodeText(attr, src) {
		case "verify_mode":
			return strings.HasSuffix(astutil.NodeText(r, src), "CERT_NONE")
		case "check_hostname":
			return astutil.NodeText(r, src) == "False"
		}
	case "identifier":
		return astutil.NodeText(n, src) == "_create_unverified_context"
	case "attribute":
		if a := n.ChildByFieldName("attribute"); a != nil {
			return astutil.NodeText(a, src) == "_create_unverified_context"
		}
	}
	return false
}

func discoverTLSRetry(pf ParsedFile, masked string) []models.MCPCodeFact {
	var out []models.MCPCodeFact
	astutil.Walk(pf.Tree.RootNode(), func(clause *sitter.Node) bool {
		if clause.Type() != "except_clause" && clause.Type() != "except_group_clause" {
			return true
		}
		if !b12CertMarker.MatchString(masked[clause.StartByte():clause.EndByte()]) {
			return true
		}
		var site *sitter.Node
		astutil.Walk(clause, func(n *sitter.Node) bool {
			if site != nil || n.Type() == "string" || n.Type() == "comment" {
				return false
			}
			if b12TurnsVerifyOff(n, pf.Source) {
				site = n
				return false
			}
			return true
		})
		if site != nil {
			b12Add(&out, models.MCPCodeTLSVerifyOffInCertHandler, pf, site, models.LanguagePython)
		}
		return true
	})
	return out
}

// b12CallToolResultParams returns the parameter names of fn whose annotation names CallToolResult.
func b12CallToolResultParams(fn *sitter.Node, src []byte) []string {
	params := fn.ChildByFieldName("parameters")
	if params == nil {
		return nil
	}
	var out []string
	for i := 0; i < int(params.NamedChildCount()); i++ {
		p := params.NamedChild(i)
		var name string
		switch p.Type() {
		case "typed_parameter", "typed_default_parameter":
			ty := p.ChildByFieldName("type")
			if ty == nil || !strings.Contains(astutil.NodeText(ty, src), "CallToolResult") {
				continue
			}
			if nm := p.ChildByFieldName("name"); nm != nil {
				name = astutil.NodeText(nm, src)
			} else if p.NamedChildCount() > 0 && p.NamedChild(0).Type() == "identifier" {
				name = astutil.NodeText(p.NamedChild(0), src)
			}
		case "required_parameter", "optional_parameter":
			ty := p.ChildByFieldName("type")
			if ty == nil || !strings.Contains(astutil.NodeText(ty, src), "CallToolResult") {
				continue
			}
			if pat := p.ChildByFieldName("pattern"); pat != nil {
				name = astutil.NodeText(pat, src)
			}
		}
		if name != "" {
			out = append(out, name)
		}
	}
	return out
}

func b12IsCallToolCall(call *sitter.Node, src []byte) bool {
	if call == nil || call.Type() != "call" && call.Type() != "call_expression" {
		return false
	}
	fnNode := call.ChildByFieldName("function")
	if fnNode == nil {
		return false
	}
	switch fnNode.Type() {
	case "attribute":
		a := fnNode.ChildByFieldName("attribute")
		return a != nil && b12CallToolName.MatchString(astutil.NodeText(a, src))
	case "member_expression":
		a := fnNode.ChildByFieldName("property")
		return a != nil && b12CallToolName.MatchString(astutil.NodeText(a, src))
	}
	return false
}

// b12FastMCPImport matches a Python import of the fastmcp package.
var b12FastMCPImport = regexp.MustCompile(`(?m)^\s*(?:from|import)\s+fastmcp\b`)

// b12CallRaises reports whether a call_tool call raises on a failed tool by default: the fastmcp
// client's call_tool has raise_on_error=True, so a file that imports fastmcp and does not pass
// raise_on_error=False surfaces the error status as an exception (ToolError).
func b12CallRaises(call *sitter.Node, src []byte, fastmcp bool) bool {
	if !fastmcp {
		return false
	}
	v, present := astutil.KwargValue(call, src, "raise_on_error")
	return !present || v != "False"
}

// b12UnwrapAwait returns the operand of an await expression, or n itself.
func b12UnwrapAwait(n *sitter.Node) *sitter.Node {
	for n != nil && (n.Type() == "await" || n.Type() == "await_expression" || n.Type() == "parenthesized_expression") && n.NamedChildCount() > 0 {
		n = n.NamedChild(0)
	}
	return n
}

// b12ResultNames returns the names in fn that hold a CallToolResult: annotated parameters and
// identifiers assigned from a call_tool or callTool call.
func b12ResultNames(fn *sitter.Node, src []byte, py, raises bool) map[string]bool {
	names := map[string]bool{}
	if py {
		for _, n := range b12CallToolResultParams(fn, src) {
			names[n] = true
		}
	} else {
		for _, n := range b12CallToolResultParams(fn, src) {
			names[n] = true
		}
	}
	astutil.Walk(fn, func(n *sitter.Node) bool {
		switch n.Type() {
		case "assignment":
			l, r := n.ChildByFieldName("left"), n.ChildByFieldName("right")
			if l != nil && r != nil && l.Type() == "identifier" && b12IsCallToolCall(b12UnwrapAwait(r), src) && !b12CallRaises(b12UnwrapAwait(r), src, raises) {
				names[astutil.NodeText(l, src)] = true
			}
		case "variable_declarator":
			l, r := n.ChildByFieldName("name"), n.ChildByFieldName("value")
			if l != nil && r != nil && l.Type() == "identifier" && b12IsCallToolCall(b12UnwrapAwait(r), src) {
				names[astutil.NodeText(l, src)] = true
			}
		}
		return true
	})
	return names
}

// b12InReturn reports whether n sits inside a return statement of fn: the content leaves the
// function as its result, which is what an adapter does. A call that prints the content is a
// consumer, not an adapter, and is not judged.
func b12InReturn(n, fn *sitter.Node) bool {
	for p := n.Parent(); p != nil && p != fn; p = p.Parent() {
		if p.Type() == "return_statement" {
			return true
		}
	}
	return false
}

func discoverResultErrorDropped(pf ParsedFile, masked string, py bool) []models.MCPCodeFact {
	lang := models.LanguagePython
	if !py {
		lang = models.LanguageTypeScript
	}
	var out []models.MCPCodeFact
	astutil.Walk(pf.Tree.RootNode(), func(fn *sitter.Node) bool {
		if !isFunctionNode(fn.Type()) || fn.Type() == "lambda" {
			return true
		}
		if b12ErrorRead.MatchString(masked[fn.StartByte():fn.EndByte()]) {
			return true
		}
		names := b12ResultNames(fn, pf.Source, py, py && b12FastMCPImport.MatchString(masked))
		if len(names) == 0 {
			return true
		}
		var site *sitter.Node
		astutil.Walk(fn, func(n *sitter.Node) bool {
			if site != nil {
				return false
			}
			if n.Type() == "attribute" || n.Type() == "member_expression" {
				obj := n.ChildByFieldName("object")
				attr := n.ChildByFieldName("attribute")
				if attr == nil {
					attr = n.ChildByFieldName("property")
				}
				if obj != nil && attr != nil && obj.Type() == "identifier" && names[astutil.NodeText(obj, pf.Source)] &&
					astutil.NodeText(attr, pf.Source) == "content" && b12InReturn(n, fn) {
					site = n
					return false
				}
			}
			return true
		})
		if site != nil {
			b12Add(&out, models.MCPCodeResultErrorDropped, pf, site, lang)
		}
		return true
	})
	return out
}

// discoverStaticBatch12 runs the passes over one file.
func discoverStaticBatch12(pf ParsedFile, py bool) []models.MCPCodeFact {
	masked := maskedSource(pf)
	var out []models.MCPCodeFact
	if py {
		out = append(out, discoverTLSRetry(pf, masked)...)
	}
	out = append(out, discoverResultErrorDropped(pf, masked, py)...)
	return out
}
