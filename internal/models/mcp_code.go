package models

// MCPCodeKind names the code pattern behind one MCPCodeFact.
type MCPCodeKind string

const (
	// MCPCodePrefixContainment is a startsWith containment check on a path with a root that has
	// no separator appended (MCP-204).
	MCPCodePrefixContainment MCPCodeKind = "prefix_containment"
	// MCPCodeStdioCommand is an MCP stdio client built with a command that is not a literal, or
	// is a shell given -c (MCP-205).
	MCPCodeStdioCommand MCPCodeKind = "stdio_command"
	// MCPCodeBearerNoAudience is AuthSettings with a token_verifier and no audience check (MCP-206).
	MCPCodeBearerNoAudience MCPCodeKind = "bearer_no_audience"
	// MCPCodeClientOpensURL is an OAuth redirect handler that passes the server-supplied URL to an
	// OS opener with no scheme or origin check (MCP-207).
	MCPCodeClientOpensURL MCPCodeKind = "client_opens_url"
	// MCPCodeSharedTransport is a module-scope server or transport used inside a handler (MCP-208).
	MCPCodeSharedTransport MCPCodeKind = "shared_transport"
	// MCPCodeDNSRebindingOff is TransportSecuritySettings with the protection switched off and no
	// authentication in the file (MCP-209).
	MCPCodeDNSRebindingOff MCPCodeKind = "dns_rebinding_off"
	// MCPCodePkgInstallSpec is an npm or pnpm install whose specifier is built from a value, with
	// no validation in the file (MCP-210).
	MCPCodePkgInstallSpec MCPCodeKind = "pkg_install_spec"
	// MCPCodeTLSVerifyOffInCertHandler is a Python except clause that names a certificate failure
	// and turns TLS verification off inside the clause (AGSRV-004).
	MCPCodeTLSVerifyOffInCertHandler MCPCodeKind = "tls_verify_off_in_cert_handler"
	// MCPCodeResultErrorDropped is a function that reads the content of an MCP CallToolResult and
	// never names isError or is_error (MCP-230).
	MCPCodeResultErrorDropped MCPCodeKind = "result_error_dropped"
	// MCPCodeListenWithoutHost is a listen call with a port and no host in a file that mounts an MCP
	// SSE or Streamable HTTP server transport and names no authentication (MCP-231).
	MCPCodeListenWithoutHost MCPCodeKind = "listen_without_host"
	// MCPCodeJWTIssuerFromToken is a jwtVerify call whose issuer option reads the iss claim of a value
	// decoded from the same token without verification (MCP-232).
	MCPCodeJWTIssuerFromToken MCPCodeKind = "jwt_issuer_from_token"
	// MCPCodeHostOnlyLocalGate is a function that limits management routes to local callers by
	// testing the request Host against the loopback names, in a file that reads no peer address
	// (MCP-228).
	MCPCodeHostOnlyLocalGate MCPCodeKind = "host_only_local_gate"
	// MCPCodeAllowlistSkipsMissingID is an allowlist helper that returns without denying when its
	// extracted ID is None, undefined or null, before the membership test (AGSRV-003).
	MCPCodeAllowlistSkipsMissingID MCPCodeKind = "allowlist_skips_missing_id"
	// MCPCodeOpenlitGuardFailsOpen is an openlit.init call with a redact or warn guard and
	// guard_fail_open absent or True (OBS-017). The list is the repo code-fact list; the name is
	// historical and the kind is not MCP-specific.
	MCPCodeOpenlitGuardFailsOpen MCPCodeKind = "openlit_guard_fails_open"
	// MCPCodeAIMessageRawHTML is a chat message value from the Vercel AI SDK (ai, ai/react,
	// @ai-sdk/react) that reaches a raw-HTML sink in the same file with no sanitizer (VAI-202).
	MCPCodeAIMessageRawHTML MCPCodeKind = "ai_message_raw_html"
	// MCPCodeTemplateFieldsRenderedInExecute is a call of render_template_fields directly in the
	// execute method of a class, in a Python file that imports airflow: a second render (RAW-005).
	MCPCodeTemplateFieldsRenderedInExecute MCPCodeKind = "template_fields_rendered_in_execute"
)

// MCPCodeFact is one site in MCP server or client source code that matches an MCPCodeKind. Only
// the site is stored; the source text behind the judgment is not.
type MCPCodeFact struct {
	Kind     MCPCodeKind `json:"kind"`
	FilePath string      `json:"file_path"`
	Line     int         `json:"line"`
	Language Language    `json:"language"`
}
