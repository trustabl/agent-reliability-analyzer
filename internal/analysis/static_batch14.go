package analysis

import (
	"regexp"
	"strings"

	sitter "github.com/smacker/go-tree-sitter"

	"github.com/trustabl/trustabl/internal/analysis/astutil"
	"github.com/trustabl/trustabl/internal/models"
)

// Static batch 14 discovery for TypeScript and JavaScript: two passes that record an MCPCodeFact each.
// Like batches 11 and 12 they do not require an MCP import where the rule's own text says so; comments
// are syntax nodes and never match, and text inside a string literal is not read as code.
//
//   - listen with no host (MCP-231): a call whose callee ends in .listen, with a port as the first
//     argument and either no second argument or a function as the second (so no host), in a file that
//     imports an @modelcontextprotocol package and names SSEServerTransport or a Streamable HTTP server
//     transport, and whose text names no authentication or host allow-list. Node binds all interfaces
//     when listen gets no host.
//   - JWT issuer taken from the token (MCP-232): a jwtVerify call whose issuer option reads the iss
//     claim of a value that the file decoded without verification (a name holding the result of a call
//     whose name contains decode), or reads iss from such a call directly.

var (
	b14TransportRe = regexp.MustCompile(`\b(?:SSEServerTransport|StreamableHTTPServerTransport|NodeStreamableHTTPServerTransport)\b`)
	// b14AuthCreditRe lists the words whose presence in the file credits an authentication or host check.
	b14AuthCreditRe      = regexp.MustCompile(`(?i)authoriz|\bauth|bearer|allowedhosts|apikey|api_key|basicauth|passport`)
	b14IssClaimRe        = regexp.MustCompile(`\b(\w+)\s*(?:\?\.)?(?:\.iss\b|\[\s*['"]iss['"]\s*\])`)
	b14DecodeCallRe      = regexp.MustCompile(`(?i)decode`)
	b14DirectDecodeIssRe = regexp.MustCompile(`(?i)decode\w*\([^)]*\)\s*(?:\?\.)?(?:\.iss\b|\[\s*['"]iss['"]\s*\])`)
)

func discoverStaticBatch14(pf ParsedFile, python bool) []models.MCPCodeFact {
	if python || pf.Tree == nil {
		return nil
	}
	root := pf.Tree.RootNode()
	masked := maskedSource(pf)
	var out []models.MCPCodeFact
	add := func(k models.MCPCodeKind, n *sitter.Node) {
		out = append(out, models.MCPCodeFact{Kind: k, FilePath: pf.RelPath, Line: astutil.NodeLine(n), Language: models.LanguageTypeScript})
	}
	mcp := len(astutil.TSImportAliasesMatch(root, pf.Source, func(m string) bool { return strings.HasPrefix(m, "@modelcontextprotocol/") })) > 0
	listenCandidate := mcp && b14TransportRe.MatchString(masked) && !b14AuthCreditRe.MatchString(masked)
	hasJWT := strings.Contains(masked, "jwtVerify")
	if !listenCandidate && !hasJWT {
		return nil
	}
	astutil.Walk(root, func(n *sitter.Node) bool {
		if n.Type() != "call_expression" {
			return true
		}
		fn := n.ChildByFieldName("function")
		if fn == nil {
			return true
		}
		switch {
		case listenCandidate && fn.Type() == "member_expression" && b14IsListenWithoutHost(n, fn, pf.Source):
			add(models.MCPCodeListenWithoutHost, n)
		case hasJWT && b14IsJWTVerify(fn, pf.Source) && b14IssuerFromToken(n, pf, masked):
			add(models.MCPCodeJWTIssuerFromToken, n)
		}
		return true
	})
	return out
}

func b14IsListenWithoutHost(call, fn *sitter.Node, src []byte) bool {
	prop := fn.ChildByFieldName("property")
	if prop == nil || astutil.NodeText(prop, src) != "listen" {
		return false
	}
	args := call.ChildByFieldName("arguments")
	if args == nil {
		return false
	}
	switch args.NamedChildCount() {
	case 1:
	case 2:
		if t := args.NamedChild(1).Type(); t != "arrow_function" && t != "function_expression" && t != "function" {
			return false
		}
	default:
		return false
	}
	first := args.NamedChild(0)
	switch first.Type() {
	case "object", "template_string", "array", "spread_element":
		return false
	case "string":
		// A numeric string is a port; any other string is a socket path.
		return regexp.MustCompile(`^["']\d+["']$`).MatchString(astutil.NodeText(first, src))
	}
	return true
}

func b14IsJWTVerify(fn *sitter.Node, src []byte) bool {
	switch fn.Type() {
	case "identifier":
		return astutil.NodeText(fn, src) == "jwtVerify"
	case "member_expression":
		p := fn.ChildByFieldName("property")
		return p != nil && astutil.NodeText(p, src) == "jwtVerify"
	}
	return false
}

func b14IssuerFromToken(call *sitter.Node, pf ParsedFile, masked string) bool {
	args := call.ChildByFieldName("arguments")
	if args == nil || args.NamedChildCount() < 3 || args.NamedChild(2).Type() != "object" {
		return false
	}
	iss := getObjectProperty(args.NamedChild(2), "issuer", pf.Source)
	if iss == nil {
		return false
	}
	text := astutil.NodeText(iss, pf.Source)
	for _, m := range b14IssClaimRe.FindAllStringSubmatch(text, -1) {
		decl := regexp.MustCompile(`\b(?:const|let|var)\s+` + regexp.QuoteMeta(m[1]) + `\s*(?::[^=]+)?=\s*[^;\n]*`)
		for _, d := range decl.FindAllString(masked, -1) {
			if b14DecodeCallRe.MatchString(d) {
				return true
			}
		}
	}
	// A direct read from a decode call, such as decodeJwt(token).iss.
	return b14DirectDecodeIssRe.MatchString(text)
}
