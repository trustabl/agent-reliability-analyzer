package analysis

import (
	"regexp"
	"sort"
	"strings"

	sitter "github.com/smacker/go-tree-sitter"

	"github.com/trustabl/trustabl/internal/analysis/astutil"
	"github.com/trustabl/trustabl/internal/models"
	"github.com/trustabl/trustabl/internal/pathclass"
)

// Hardcoded credential on an outbound MCP or tool connection (AGCFG-024). Two sources feed one
// list (ProjectConfigFacts.HardcodedMCPCredential):
//
//   - A committed MCP client config (.mcp.json, .cursor/mcp.json, .vscode/mcp.json,
//     .gemini/settings.json, .amazonq/mcp.json, .codex/config.toml) whose server entry has a
//     remote url or httpUrl and a headers map (Codex: http_headers) with a credential header
//     whose value is a literal.
//   - Python and TypeScript source with a dict or object entry that is a credential header
//     (Authorization, X-API-Key, api-key, X-Auth-Token and the like), or the authorization_token
//     key of an MCP server definition, whose value is a string literal; a header written with
//     headers["Authorization"] = "..." or headers.set("Authorization", "..."); and the fastmcp
//     BearerAuth token and the auth option of its HTTP transports.
//
// A value is a literal credential when it is a plain string (no interpolation, no variable, no
// call) that, after an optional Bearer, Basic or Token scheme, is at least 8 characters with no
// whitespace and is not a variable reference or a placeholder. The value is never kept: a hit
// records the file, the line and the header or option name.

// credentialHeaders are the header names (lower case) that carry a credential. The rule's own
// choice; no standard lists them.
var credentialHeaders = map[string]bool{
	"authorization": true, "x-api-key": true, "api-key": true, "x-auth-token": true,
	"x-access-token": true, "x-api-token": true,
}

// credentialDictKeys are the dict and object keys judged in source code: the header names plus
// authorization_token, the key that Anthropic's MCP connector takes on a server definition.
func credentialKeyName(k string) (string, bool) {
	l := strings.ToLower(strings.TrimSpace(k))
	if credentialHeaders[l] || l == "authorization_token" {
		return k, true
	}
	return "", false
}

var (
	credSchemeRe = regexp.MustCompile(`(?i)^(bearer|basic|token)\s+`)
	// upperIdentRe is a bare environment-variable style name (API_KEY, MY_TOKEN), which names a
	// credential instead of being one.
	upperIdentRe = regexp.MustCompile(`^[A-Z][A-Z0-9]*(_[A-Z0-9]+)+$`)
)

// credPlaceholderWords are substrings (lower case) that mark a value as a stand-in.
var credPlaceholderWords = []string{
	"your", "xxx", "changeme", "change-me", "change_me", "placeholder", "example", "redacted",
	"replace", "insert", "invalid", "not-a", "_here", "-here", "todo", "dummy", "fake", "sample", "mock", "secret-key-goes",
}

// literalCredential reports whether a header or option value is a literal credential: not
// empty, not a variable reference (${VAR}, ${env:VAR}, $VAR, %VAR%, {{VAR}}, {env:VAR},
// <VAR>), not a placeholder, and not a bare variable name.
func literalCredential(v string) bool {
	v = strings.TrimSpace(v)
	if m := credSchemeRe.FindString(v); m != "" {
		v = strings.TrimSpace(v[len(m):])
	}
	if len(v) < 8 {
		return false
	}
	if strings.ContainsAny(v, " \t\r\n$<>{}") || strings.Contains(v, "%") {
		return false
	}
	l := strings.ToLower(v)
	if strings.HasPrefix(l, "env:") || strings.Contains(l, "process.env") || strings.Contains(l, "environ") ||
		strings.Contains(l, "getenv") {
		return false
	}
	for _, w := range credPlaceholderWords {
		if strings.Contains(l, w) {
			return false
		}
	}
	if upperIdentRe.MatchString(v) {
		return false
	}
	// A value made of one repeated character or of filler characters only (*****, ........).
	if strings.Trim(v, "*.-_x#") == "" || strings.Trim(v, string(v[0])) == "" {
		return false
	}
	return true
}

// ── MCP client config files ─────────────────────────────────────────────────

// headerMap reads a headers value from a decoded JSON or TOML document. A value that is not an
// object of strings (an array, a number) yields only the string entries it has.
func headerMap(v any) map[string]string {
	out := map[string]string{}
	switch m := v.(type) {
	case map[string]any:
		for k, x := range m {
			if s, ok := x.(string); ok {
				out[k] = s
			}
		}
	case map[string]string:
		for k, s := range m {
			out[k] = s
		}
	}
	return out
}

// classifyMCPHeaders returns one fixed-phrase reason for each credential header of a remote
// server entry whose value is a literal. A stdio server (no url or httpUrl) is not judged: the
// credential it takes in env is MCPCFG-004's and SECRET-LIT-001's.
func classifyMCPHeaders(s mcpServer) []string {
	if s.URL == "" && s.HTTPURL == "" {
		return nil
	}
	var names []string
	for _, src := range []any{s.Headers, s.HTTPHeaders} {
		for k, v := range headerMap(src) {
			if credentialHeaders[strings.ToLower(strings.TrimSpace(k))] && literalCredential(v) {
				names = append(names, k)
			}
		}
	}
	sort.Strings(names)
	out := make([]string, 0, len(names))
	for _, k := range names {
		out = append(out, "sends a literal credential in the "+k+" header")
	}
	return out
}

// ── Python and TypeScript source ────────────────────────────────────────────

// DiscoverHardcodedMCPCredentials returns the credential literals found in the given Python and
// TypeScript/JavaScript files, outside test paths, sorted by path and line. One hit per site.
func DiscoverHardcodedMCPCredentials(py, ts []ParsedFile) []models.ConfigHit {
	var out []models.ConfigHit
	for _, pf := range py {
		if pf.Tree == nil || pathclass.Classify(pf.RelPath) == models.OriginTest {
			continue
		}
		out = append(out, discoverPyCredentialLiterals(pf)...)
	}
	for _, pf := range ts {
		if pf.Tree == nil || pathclass.Classify(pf.RelPath) == models.OriginTest {
			continue
		}
		out = append(out, discoverTSCredentialLiterals(pf)...)
	}
	return sortHits(out)
}

// credentialSourceHint is a cheap pre-filter: a file with none of these substrings cannot hold a
// site the walk would record.
func credentialSourceHint(src string) bool {
	l := strings.ToLower(src)
	return strings.Contains(l, "authorization") || strings.Contains(l, "api-key") ||
		strings.Contains(l, "auth-token") || strings.Contains(l, "access-token") ||
		strings.Contains(l, "api-token") || strings.Contains(l, "bearerauth") ||
		strings.Contains(l, "fastmcp")
}

// fastmcpAuthCallees maps a fastmcp callee to the keyword that carries a literal token.
// BearerAuth also takes the token as its first positional argument.
var fastmcpAuthCallees = map[string]string{
	"BearerAuth": "token", "StreamableHttpTransport": "auth", "SSETransport": "auth",
}

func discoverPyCredentialLiterals(pf ParsedFile) []models.ConfigHit {
	src := string(pf.Source)
	if !credentialSourceHint(src) {
		return nil
	}
	fastmcp := strings.Contains(src, "fastmcp")
	var out []models.ConfigHit
	add := func(n *sitter.Node, name string) {
		out = append(out, hit(pf.RelPath, int(n.StartPoint().Row)+1,
			"literal credential in "+name+" of a request or MCP connection"))
	}
	astutil.Walk(pf.Tree.RootNode(), func(n *sitter.Node) bool {
		switch n.Type() {
		case "pair":
			k, v := n.ChildByFieldName("key"), n.ChildByFieldName("value")
			if k == nil || v == nil {
				return true
			}
			name, ok := pyStringLiteral(astutil.NodeText(k, pf.Source))
			if !ok {
				return true
			}
			if hdr, ok := credentialKeyName(name); ok {
				if val, ok := pyStringLiteral(astutil.NodeText(v, pf.Source)); ok && literalCredential(val) {
					add(n, "the "+hdr+" entry")
				}
			}
		case "assignment":
			l, r := n.ChildByFieldName("left"), n.ChildByFieldName("right")
			if l == nil || r == nil || l.Type() != "subscript" {
				return true
			}
			idx := l.ChildByFieldName("subscript")
			if idx == nil {
				return true
			}
			name, ok := pyStringLiteral(astutil.NodeText(idx, pf.Source))
			if !ok {
				return true
			}
			if hdr, ok := credentialKeyName(name); ok {
				if val, ok := pyStringLiteral(astutil.NodeText(r, pf.Source)); ok && literalCredential(val) {
					add(n, "the "+hdr+" entry")
				}
			}
		case "call":
			if !fastmcp {
				return true
			}
			callee := pyCalleeTail(n.ChildByFieldName("function"), pf.Source)
			kw, ok := fastmcpAuthCallees[callee]
			args := n.ChildByFieldName("arguments")
			if !ok || args == nil {
				return true
			}
			for i := 0; i < int(args.NamedChildCount()); i++ {
				a := args.NamedChild(i)
				var val *sitter.Node
				switch {
				case a.Type() == "keyword_argument":
					if nm := a.ChildByFieldName("name"); nm != nil && astutil.NodeText(nm, pf.Source) == kw {
						val = a.ChildByFieldName("value")
					}
				case callee == "BearerAuth" && i == 0 && a.Type() != "comment":
					val = a
				}
				if val == nil {
					continue
				}
				if s, ok := pyStringLiteral(astutil.NodeText(val, pf.Source)); ok && literalCredential(s) {
					add(n, callee+" "+kw)
				}
			}
		}
		return true
	})
	return out
}

func discoverTSCredentialLiterals(pf ParsedFile) []models.ConfigHit {
	src := string(pf.Source)
	if !credentialSourceHint(src) {
		return nil
	}
	var out []models.ConfigHit
	add := func(n *sitter.Node, name string) {
		out = append(out, hit(pf.RelPath, int(n.StartPoint().Row)+1,
			"literal credential in "+name+" of a request or MCP connection"))
	}
	astutil.Walk(pf.Tree.RootNode(), func(n *sitter.Node) bool {
		switch n.Type() {
		case "pair":
			k, v := n.ChildByFieldName("key"), n.ChildByFieldName("value")
			if k == nil || v == nil {
				return true
			}
			var name string
			switch k.Type() {
			case "property_identifier":
				name = astutil.NodeText(k, pf.Source)
			case "string":
				name = tsStringValue(k, pf.Source)
			}
			if hdr, ok := credentialKeyName(name); ok {
				if val, ok := tsPlainString(v, pf.Source); ok && literalCredential(val) {
					add(n, "the "+hdr+" entry")
				}
			}
		case "assignment_expression":
			l, r := n.ChildByFieldName("left"), n.ChildByFieldName("right")
			if l == nil || r == nil || l.Type() != "subscript_expression" {
				return true
			}
			idx := l.ChildByFieldName("index")
			if idx == nil {
				return true
			}
			if hdr, ok := credentialKeyName(tsStringValue(idx, pf.Source)); ok {
				if val, ok := tsPlainString(r, pf.Source); ok && literalCredential(val) {
					add(n, "the "+hdr+" entry")
				}
			}
		case "call_expression":
			fn, args := n.ChildByFieldName("function"), n.ChildByFieldName("arguments")
			if fn == nil || args == nil || fn.Type() != "member_expression" || args.NamedChildCount() < 2 {
				return true
			}
			prop := fn.ChildByFieldName("property")
			if prop == nil {
				return true
			}
			switch astutil.NodeText(prop, pf.Source) {
			case "set", "append", "setHeader":
			default:
				return true
			}
			hdr, ok := credentialKeyName(tsStringValue(args.NamedChild(0), pf.Source))
			if !ok {
				return true
			}
			if val, ok := tsPlainString(args.NamedChild(1), pf.Source); ok && literalCredential(val) {
				add(n, "the "+hdr+" header")
			}
		}
		return true
	})
	return out
}

// tsPlainString returns the content of a string literal or of a template string with no
// substitution. Anything else (an identifier, a concatenation, a call) is not a literal.
func tsPlainString(n *sitter.Node, src []byte) (string, bool) {
	if n == nil {
		return "", false
	}
	switch n.Type() {
	case "string":
		return tsStringValue(n, src), true
	case "template_string":
		t := astutil.NodeText(n, src)
		if len(t) < 2 || strings.Contains(t, "${") {
			return "", false
		}
		return t[1 : len(t)-1], true
	}
	return "", false
}
