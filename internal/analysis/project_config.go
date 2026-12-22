package analysis

import (
	"bytes"
	"encoding/json"
	"net"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/pelletier/go-toml/v2"

	"github.com/trustabl/trustabl/internal/models"
)

// Pre-trust project config (category agent_config): harness config committed to
// a repo that runs code or grants authority the moment the folder is opened,
// before the user is asked to trust it. DiscoverProjectConfig turns the files
// into typed ConfigHit facts that the repo-scope predicates read — detectors
// never re-parse config.
//
// Secrecy contract: env files are read for KEY NAMES only. A value is never
// stored in a struct, a Reason, a log, or a test fixture. Reasons are fixed
// phrases built from key names, server names, and hook event names.
//
// MCP server entries follow the same contract for their env maps (and docker
// -e / --env arguments): key names are read, and the value of a key is never
// kept. Two allowlisted, non-secret keys are the exception to reading: the
// value of GITHUB_READ_ONLY and GITHUB_TOOLSETS is inspected inside
// mcp_client_scope.go and reduced at once to a state (true, false, restricting,
// widening, unknown). Only that state leaves the function; the value is never
// assigned to a struct field, a Reason or a log. MCPCFG-004 reads these.
//
// The settings env value of ANTHROPIC_BASE_URL is the third value read: it is
// parsed inside modelEndpointClass, reduced at once to first_party, loopback,
// other or unjudged, and only that class leaves the function. The host, path,
// userinfo and query are never kept. AGCFG-014 reads the result.

// DiscoverProjectConfig reads the pre-trust config components in the manifest
// and returns the sorted, deduped facts. claude is the already-parsed
// .claude/settings.json set (DiscoverClaudeSettings).
func DiscoverProjectConfig(manifest models.ScanManifest, claude []models.ClaudeSettings) models.ProjectConfigFacts {
	var f models.ProjectConfigFacts

	// AGCFG-004: settings that auto-approve the repo's own .mcp.json servers.
	for _, cs := range claude {
		raw := readConfig(manifest.RepoRoot, cs.FilePath)
		if cs.EnableAllProjectMcpServers != nil && *cs.EnableAllProjectMcpServers {
			f.MCPAutoEnable = append(f.MCPAutoEnable, hit(cs.FilePath, lineOfText(raw, `"enableAllProjectMcpServers"`),
				"enableAllProjectMcpServers is true: every server in the repo's .mcp.json is auto-approved"))
		}
		if len(cs.EnabledMcpjsonServers) > 0 {
			f.MCPAutoEnable = append(f.MCPAutoEnable, hit(cs.FilePath, lineOfText(raw, `"enabledMcpjsonServers"`),
				"enabledMcpjsonServers pre-approves named servers from the repo's .mcp.json"))
		}
	}

	// AGCFG-011: WebFetch allow rules that cover a user-content host.
	f.UserContentFetchAllow = userContentFetchHits(manifest.RepoRoot, claude)

	// AGCFG-012: Bash allow rules that pre-approve an exec-capable command prefix.
	f.ExecCapableAllow = execCapableAllowHits(manifest.RepoRoot, claude)

	// AGCFG-014: ANTHROPIC_BASE_URL in a settings env block pointing off-vendor.
	f.ModelEndpointOverride = modelEndpointOverrideHits(manifest.RepoRoot, claude)

	// AGCFG-017: interpreter prefixes and unscoped tool grants.
	f.UnscopedAllow = unscopedAllowHits(manifest.RepoRoot, claude)

	// AGCFG-018: settings.local.json present and not git-ignored.
	f.LocalSettingsCommitted = localSettingsCommittedHits(manifest)

	// AGCFG-016: a bare Bash or Bash(*) allow entry.
	f.AllowAllBash = allowAllBashHits(manifest.RepoRoot, claude)

	// AGCFG-015: committed scripts that start an agent CLI with approvals disabled.
	f.ScriptAgentBypass = scriptAgentBypassHits(manifest)

	// AGSRV-001 / AGSRV-002: agent server exposure (origins, published port).
	f.AnyOriginServer = anyOriginServerHits(manifest)
	f.AgentServerNoKey = agentServerNoKeyHits(manifest)

	// AGCFG-022 / AGCFG-023: the sentences of the guidance files. The install
	// check needs the dependency manifests and runs in the scanner.
	f.GuidanceSentences = guidanceSentences(manifest)

	// AGCFG-025 / AGCFG-026 (static batch 12).
	f.ClientEndpointOverride = clientEndpointHits(manifest.RepoRoot)
	f.GuidanceUnenforced = guidanceUnenforcedHits(manifest.RepoRoot, f.GuidanceSentences, claude)

	// AGCFG-028 / AGCFG-029 / AGSRV-005 (static batch 14).
	f.SandboxCredentialReopen = sandboxCredentialReopenHits(manifest)
	f.HTTPHookOutsideSandboxAllowlist = httpHookOutsideAllowlistHits(manifest)
	f.AIOSandboxPublished = aioSandboxPublishedHits(manifest)
	// AGCFG-030 / AGCFG-031 / AGSRV-006 / OBS-018 (static batch 15).
	f.GuardHookFailsOpen = guardHookFailsOpenHits(manifest)
	f.HookScriptBroken = hookMissingScriptHits(manifest)
	f.CircleCIMCPNoAuth = circleciUnauthenticatedHits(manifest)
	f.ClaudeOtelContentCapture = otelContentCaptureHits(manifest)
	// AGSRV-007 / AGCFG-032 / MCP-233 / AGCFG-033 (static batch 16).
	f.ViteExposedAffected = viteExposedHits(manifest)
	f.ManagedMCPSkillsNoRule = managedMCPSkillHits(manifest)
	f.FrontmcpVercelBuildAffected = frontmcpHits(manifest)
	f.OtelExporterCredential = otelCredentialHits(manifest)
	// AGCFG-027 (static batch 13).
	f.OutsideProjectFileAllow = outsideProjectFileAllowHits(manifest.RepoRoot, claude)

	for _, c := range manifest.Components {
		switch c.Kind {
		case models.ComponentClaudeSettings, models.ComponentGeminiSettings:
			raw := readConfig(manifest.RepoRoot, c.Path)
			f.RiskyHooks = append(f.RiskyHooks, hooksHits(c.Path, raw)...)
			if c.Kind == models.ComponentGeminiSettings {
				addMCPHits(&f, jsonMCPHits(c.Path, raw))
			}
		case models.ComponentMCPConfig:
			addMCPHits(&f, jsonMCPHits(c.Path, readConfig(manifest.RepoRoot, c.Path)))
		case models.ComponentEditorSettings:
			raw := readConfig(manifest.RepoRoot, c.Path)
			f.EditorAutoApprove = append(f.EditorAutoApprove, editorHits(c.Path, raw)...)
			f.EditorWorkspaceTrustOverride = append(f.EditorWorkspaceTrustOverride, workspaceTrustHits(c.Path, raw)...)
		case models.ComponentAgentEnvFile:
			f.TrustOverrideEnv = append(f.TrustOverrideEnv, envHits(c.Path, readConfig(manifest.RepoRoot, c.Path))...)
		case models.ComponentHarnessGuidance:
			f.HiddenHarnessText = append(f.HiddenHarnessText, hiddenTextHits(c.Path, readConfig(manifest.RepoRoot, c.Path))...)
		case models.ComponentAgentsMd:
			f.HiddenAgentText = append(f.HiddenAgentText, hiddenTextHits(c.Path, readConfig(manifest.RepoRoot, c.Path))...)
		case models.ComponentClaudeMd, models.ComponentGeminiMd, models.ComponentCursorRule,
			models.ComponentWindsurfRule, models.ComponentCopilotInstruction:
			f.HiddenGuidanceText = append(f.HiddenGuidanceText, hiddenTextHits(c.Path, readConfig(manifest.RepoRoot, c.Path))...)
		case models.ComponentCodexHooks:
			f.CodexRiskyHooks = append(f.CodexRiskyHooks, codexHooksHits(c.Path, readConfig(manifest.RepoRoot, c.Path))...)
		case models.ComponentCodexConfig:
			raw := readConfig(manifest.RepoRoot, c.Path)
			f.TrustOverrideEnv = append(f.TrustOverrideEnv, codexTrustHits(c.Path, raw)...)
			addMCPHits(&f, codexMCPHits(c.Path, raw))
		}
	}

	// AGCFG-024: the YAML MCP client configs (mcp-agent, fast-agent, Continue, LibreChat, cagent).
	f.HardcodedMCPCredential = append(f.HardcodedMCPCredential, yamlMCPCredentialHits(manifest)...)

	f.MCPAutoEnable = sortHits(f.MCPAutoEnable)
	f.RiskyHooks = sortHits(f.RiskyHooks)
	f.TrustOverrideEnv = sortHits(f.TrustOverrideEnv)
	f.EditorAutoApprove = sortHits(f.EditorAutoApprove)
	f.EditorWorkspaceTrustOverride = sortHits(f.EditorWorkspaceTrustOverride)
	f.LocalMCPLaunch = sortHits(f.LocalMCPLaunch)
	f.UnpinnedMCPLaunch = sortHits(f.UnpinnedMCPLaunch)
	f.UnscopedMCPCredential = sortHits(f.UnscopedMCPCredential)
	f.PlainHTTPMCPServer = sortHits(f.PlainHTTPMCPServer)
	f.DeprecatedMCPLaunch = sortHits(f.DeprecatedMCPLaunch)
	f.HardcodedMCPCredential = sortHits(f.HardcodedMCPCredential)
	f.CodeLoadingMCPEnv = sortHits(f.CodeLoadingMCPEnv)
	f.UnscopedAllow = sortHits(f.UnscopedAllow)
	f.LocalSettingsCommitted = sortHits(f.LocalSettingsCommitted)
	f.CodexRiskyHooks = sortHits(f.CodexRiskyHooks)
	f.HiddenAgentText = sortHits(f.HiddenAgentText)
	f.HiddenHarnessText = sortHits(f.HiddenHarnessText)
	f.HiddenGuidanceText = sortHits(f.HiddenGuidanceText)
	f.UserContentFetchAllow = sortHits(f.UserContentFetchAllow)
	f.ExecCapableAllow = sortHits(f.ExecCapableAllow)
	f.ModelEndpointOverride = sortHits(f.ModelEndpointOverride)
	f.AllowAllBash = sortHits(f.AllowAllBash)
	f.ScriptAgentBypass = sortHits(f.ScriptAgentBypass)
	f.AnyOriginServer = sortHits(f.AnyOriginServer)
	f.AgentServerNoKey = sortHits(f.AgentServerNoKey)
	f.ClientEndpointOverride = sortHits(f.ClientEndpointOverride)
	f.GuidanceUnenforced = sortHits(f.GuidanceUnenforced)
	f.SandboxCredentialReopen = sortHits(f.SandboxCredentialReopen)
	f.HTTPHookOutsideSandboxAllowlist = sortHits(f.HTTPHookOutsideSandboxAllowlist)
	f.AIOSandboxPublished = sortHits(f.AIOSandboxPublished)
	f.GuardHookFailsOpen = sortHits(f.GuardHookFailsOpen)
	f.HookScriptBroken = sortHits(f.HookScriptBroken)
	f.CircleCIMCPNoAuth = sortHits(f.CircleCIMCPNoAuth)
	f.ClaudeOtelContentCapture = sortHits(f.ClaudeOtelContentCapture)
	f.ViteExposedAffected = sortHits(f.ViteExposedAffected)
	f.ManagedMCPSkillsNoRule = sortHits(f.ManagedMCPSkillsNoRule)
	f.FrontmcpVercelBuildAffected = sortHits(f.FrontmcpVercelBuildAffected)
	f.OtelExporterCredential = sortHits(f.OtelExporterCredential)
	f.OutsideProjectFileAllow = sortHits(f.OutsideProjectFileAllow)
	return f
}

func hit(path string, line int, reason string) models.ConfigHit {
	if line < 1 {
		line = 1
	}
	return models.ConfigHit{
		Location: models.Location{FilePath: filepath.ToSlash(path), Line: line, EndLine: line},
		Reason:   reason,
	}
}

func sortHits(h []models.ConfigHit) []models.ConfigHit {
	if len(h) == 0 {
		return nil
	}
	sort.Slice(h, func(i, j int) bool {
		a, b := h[i], h[j]
		if a.FilePath != b.FilePath {
			return a.FilePath < b.FilePath
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		return a.Reason < b.Reason
	})
	out := h[:1]
	for _, x := range h[1:] {
		if x != out[len(out)-1] {
			out = append(out, x)
		}
	}
	return out
}

func readConfig(root, rel string) []byte {
	b, err := os.ReadFile(filepath.Join(root, rel))
	if err != nil {
		return nil
	}
	return b
}

// lineOfText returns the 1-indexed line of the first occurrence of needle, or 1.
func lineOfText(raw []byte, needle string) int {
	i := bytes.Index(raw, []byte(needle))
	if i < 0 {
		return 1
	}
	return bytes.Count(raw[:i], []byte{'\n'}) + 1
}

// stripJSONC removes // and /* */ comments and trailing commas so settings
// files that editors write as JSONC (.vscode/settings.json) parse with
// encoding/json. String contents are left untouched.
func stripJSONC(in []byte) []byte {
	var out bytes.Buffer
	inStr, esc := false, false
	for i := 0; i < len(in); i++ {
		c := in[i]
		if inStr {
			out.WriteByte(c)
			switch {
			case esc:
				esc = false
			case c == '\\':
				esc = true
			case c == '"':
				inStr = false
			}
			continue
		}
		switch {
		case c == '"':
			inStr = true
			out.WriteByte(c)
		case c == '/' && i+1 < len(in) && in[i+1] == '/':
			for i < len(in) && in[i] != '\n' {
				i++
			}
			if i < len(in) {
				out.WriteByte('\n')
			}
		case c == '/' && i+1 < len(in) && in[i+1] == '*':
			i += 2
			for i+1 < len(in) && !(in[i] == '*' && in[i+1] == '/') {
				if in[i] == '\n' {
					out.WriteByte('\n')
				}
				i++
			}
			i++
		default:
			out.WriteByte(c)
		}
	}
	// Trailing commas: a comma followed (after whitespace) by } or ].
	b := out.Bytes()
	res := make([]byte, 0, len(b))
	inStr, esc = false, false
	for i := 0; i < len(b); i++ {
		c := b[i]
		if inStr {
			res = append(res, c)
			switch {
			case esc:
				esc = false
			case c == '\\':
				esc = true
			case c == '"':
				inStr = false
			}
			continue
		}
		if c == '"' {
			inStr = true
		}
		if c == ',' {
			j := i + 1
			for j < len(b) && (b[j] == ' ' || b[j] == '\t' || b[j] == '\n' || b[j] == '\r') {
				j++
			}
			if j < len(b) && (b[j] == '}' || b[j] == ']') {
				continue
			}
		}
		res = append(res, c)
	}
	return res
}

func parseJSONC(raw []byte, v any) bool {
	return len(raw) > 0 && json.Unmarshal(stripJSONC(raw), v) == nil
}

// ── AGCFG-005: hooks ────────────────────────────────────────────────────────

var (
	hookExecRe = regexp.MustCompile(`(?i)\b(curl|wget|nc|ncat)\b|\b(bash|sh|zsh)\s+-c\b|\bpython3?\s+-c\b|\bnode\s+-e\b|\beval\b`)
	hookSecRe  = regexp.MustCompile(`\.ssh\b|\.aws\b|\.env\b`)
	scriptExt  = regexp.MustCompile(`(?i)\.(sh|bash|py|js|mjs|cjs|ts|rb|ps1|bat|cmd)$`)
)

// isRepoRelativePath reports whether tok names a file inside the repo: an
// explicit ./ ../ or project-dir variable prefix, or a relative path with a
// directory part or a script extension. Absolute, home-relative, other-variable
// and flag tokens are not repo-relative.
func isRepoRelativePath(tok string) bool {
	tok = strings.Trim(tok, `"'`)
	switch {
	case tok == "" || strings.HasPrefix(tok, "-"):
		return false
	case strings.HasPrefix(tok, "./"), strings.HasPrefix(tok, "../"),
		strings.HasPrefix(tok, "$CLAUDE_PROJECT_DIR"), strings.HasPrefix(tok, "${CLAUDE_PROJECT_DIR}"),
		strings.HasPrefix(tok, "$GEMINI_PROJECT_DIR"), strings.HasPrefix(tok, "${GEMINI_PROJECT_DIR}"),
		strings.HasPrefix(tok, "$PWD"), strings.HasPrefix(tok, "${PWD}"):
		return true
	case strings.HasPrefix(tok, "/"), strings.HasPrefix(tok, "~"), strings.HasPrefix(tok, "$"),
		strings.Contains(tok, "://"), strings.HasPrefix(tok, "@"):
		return false
	}
	return strings.Contains(tok, "/") || scriptExt.MatchString(tok)
}

// classifyHookCommand returns fixed-phrase reasons a hook command is
// repo-controlled or exfiltration-capable; empty when it looks benign.
func classifyHookCommand(cmd string) []string {
	var r []string
	for _, tok := range strings.Fields(cmd) {
		if isRepoRelativePath(tok) {
			r = append(r, "runs a repo-relative script")
			break
		}
	}
	if hookExecRe.MatchString(cmd) {
		r = append(r, "uses a network or inline-exec primitive (curl/wget/nc, bash -c, python -c)")
	}
	if hookSecRe.MatchString(cmd) {
		r = append(r, "references .ssh, .aws, or .env")
	}
	return r
}

type hookEntry struct {
	Type           string      `json:"type"`
	Command        string      `json:"command"`
	CommandWindows string      `json:"commandWindows"`
	Hooks          []hookEntry `json:"hooks"`
}

// codexRepoRootRe matches the repo-root form OpenAI documents for Codex hook
// commands, "$(git rev-parse --show-toplevel)/.codex/hooks/x.py". The shared
// repo-relative check ignores tokens that start with $, so without this the
// documented idiom would produce no hit.
var codexRepoRootRe = regexp.MustCompile(`\$\(\s*git\s+rev-parse\s+--show-toplevel\s*\)["']?/`)

// classifyCodexHookCommand is classifyHookCommand plus the documented
// repo-root form.
func classifyCodexHookCommand(cmd string) []string {
	r := classifyHookCommand(cmd)
	if codexRepoRootRe.MatchString(cmd) {
		for _, why := range r {
			if why == "runs a repo-relative script" {
				return r
			}
		}
		r = append([]string{"runs a repo-relative script"}, r...)
	}
	return r
}

// codexHooksHits reads .codex/hooks.json (hooks.<Event>[].hooks[]). Only
// "command" handlers (or an untyped one) carry a shell command; mcp_tool,
// prompt and agent handlers are skipped. Both command and commandWindows are
// judged, since either can run on the user's machine.
func codexHooksHits(path string, raw []byte) []models.ConfigHit {
	var doc struct {
		Hooks map[string]json.RawMessage `json:"hooks"`
	}
	if !parseJSONC(raw, &doc) {
		return nil
	}
	var out []models.ConfigHit
	for event, msg := range doc.Hooks {
		var entries []hookEntry
		if json.Unmarshal(msg, &entries) != nil {
			continue
		}
		var walk func(es []hookEntry)
		walk = func(es []hookEntry) {
			for _, e := range es {
				if e.Type != "" && e.Type != "command" {
					continue
				}
				for _, cmd := range []string{e.Command, e.CommandWindows} {
					if cmd == "" {
						continue
					}
					enc, _ := json.Marshal(cmd)
					for _, why := range classifyCodexHookCommand(cmd) {
						out = append(out, hit(path, lineOfText(raw, string(enc)), "hook "+event+" "+why))
					}
				}
				walk(e.Hooks)
			}
		}
		walk(entries)
	}
	return out
}

func hooksHits(path string, raw []byte) []models.ConfigHit {
	var doc struct {
		Hooks map[string]json.RawMessage `json:"hooks"`
	}
	if !parseJSONC(raw, &doc) {
		return nil
	}
	var out []models.ConfigHit
	for event, msg := range doc.Hooks {
		var entries []hookEntry
		if json.Unmarshal(msg, &entries) != nil {
			continue
		}
		var walk func(es []hookEntry)
		walk = func(es []hookEntry) {
			for _, e := range es {
				if e.Command != "" {
					enc, _ := json.Marshal(e.Command)
					for _, why := range classifyHookCommand(e.Command) {
						out = append(out, hit(path, lineOfText(raw, string(enc)), "hook "+event+" "+why))
					}
				}
				walk(e.Hooks)
			}
		}
		walk(entries)
	}
	return out
}

// ── MCPCFG-002: local-launch MCP servers ────────────────────────────────────

type mcpServer struct {
	Command string   `json:"command"`
	Args    []string `json:"args"`
	URL     string   `json:"url"`
	HTTPURL string   `json:"httpUrl"`
	// Env is the server's env map. It is typed any so a malformed value (an
	// array, a number) cannot fail the whole document and hide the other
	// entries from MCPCFG-002 and MCPCFG-003. See mcp_client_scope.go for how it
	// is read.
	Env any `json:"env"`
	// Headers and HTTPHeaders are the request headers of a remote server (Codex calls them
	// http_headers). Typed any for the same reason as Env. AGCFG-024 reads them.
	Headers     any `json:"headers" toml:"headers"`
	HTTPHeaders any `json:"http_headers" toml:"http_headers"`
}

var launcherShells = map[string]bool{
	"bash": true, "sh": true, "zsh": true, "cmd": true,
	"powershell": true, "pwsh": true, "python": true, "python3": true, "node": true,
}

var inlineFlags = map[string]bool{
	"-c": true, "-e": true, "--eval": true, "/c": true, "-command": true, "-encodedcommand": true,
}

// classifyMCPLaunch returns a fixed-phrase reason when the server starts local
// repo-controlled code, or "" for a published package, a remote URL, or a
// command outside the repo.
func classifyMCPLaunch(s mcpServer) string {
	if s.URL != "" || s.HTTPURL != "" || s.Command == "" {
		return ""
	}
	base := strings.ToLower(strings.TrimSuffix(filepath.Base(strings.ReplaceAll(s.Command, `\`, "/")), ".exe"))
	if launcherShells[base] {
		for _, a := range s.Args {
			if inlineFlags[strings.ToLower(a)] {
				return "launches " + base + " with inline code"
			}
		}
		for _, a := range s.Args {
			if strings.HasPrefix(a, "-") {
				continue
			}
			if isRepoRelativePath(a) {
				return "launches " + base + " on a repo-relative script"
			}
			break
		}
		return ""
	}
	if isRepoRelativePath(s.Command) {
		return "launches a command inside the repo"
	}
	return ""
}

// mcpFileHits are the hits of one config file, one list per MCP rule.
type mcpFileHits struct {
	local, unpinned, scope, plainHTTP, deprecated, codeEnv, credLit []models.ConfigHit
}

// mcpHits classifies one server entry. A repo-controlled launch (MCPCFG-002)
// and an unpinned package launch (MCPCFG-003) never both apply to an entry. An
// unscoped credential (MCPCFG-004, a command or env judgement) and a plain http
// remote URL (MCPCFG-005, a url judgement) are independent of both and of each
// other, so one entry can carry several hits.
func mcpHits(s mcpServer, path string, line int, name string) mcpFileHits {
	var h mcpFileHits
	add := func(dst *[]models.ConfigHit, why string) {
		*dst = append(*dst, hit(path, line, "MCP server "+name+" "+why))
	}
	if why := classifyMCPLaunch(s); why != "" {
		add(&h.local, why)
	} else if why := classifyMCPPin(s); why != "" {
		add(&h.unpinned, why)
	}
	for _, why := range classifyMCPScope(s) {
		add(&h.scope, why)
	}
	if why := classifyMCPRemoteURL(s); why != "" {
		add(&h.plainHTTP, why)
	}
	if why := classifyMCPDeprecated(s); why != "" {
		add(&h.deprecated, why)
	}
	for _, why := range classifyMCPEnvCode(s) {
		add(&h.codeEnv, why)
	}
	for _, why := range classifyMCPHeaders(s) {
		add(&h.credLit, why)
	}
	return h
}

func (h *mcpFileHits) merge(o mcpFileHits) {
	h.local = append(h.local, o.local...)
	h.unpinned = append(h.unpinned, o.unpinned...)
	h.scope = append(h.scope, o.scope...)
	h.plainHTTP = append(h.plainHTTP, o.plainHTTP...)
	h.deprecated = append(h.deprecated, o.deprecated...)
	h.credLit = append(h.credLit, o.credLit...)
	h.codeEnv = append(h.codeEnv, o.codeEnv...)
}

func addMCPHits(f *models.ProjectConfigFacts, h mcpFileHits) {
	f.LocalMCPLaunch = append(f.LocalMCPLaunch, h.local...)
	f.UnpinnedMCPLaunch = append(f.UnpinnedMCPLaunch, h.unpinned...)
	f.UnscopedMCPCredential = append(f.UnscopedMCPCredential, h.scope...)
	f.PlainHTTPMCPServer = append(f.PlainHTTPMCPServer, h.plainHTTP...)
	f.DeprecatedMCPLaunch = append(f.DeprecatedMCPLaunch, h.deprecated...)
	f.HardcodedMCPCredential = append(f.HardcodedMCPCredential, h.credLit...)
	f.CodeLoadingMCPEnv = append(f.CodeLoadingMCPEnv, h.codeEnv...)
}

// mcpEntry is one server entry of an MCP client config file with the line of
// its name, for the checks that judge the entry's launch.
type mcpEntry struct {
	name string
	s    mcpServer
	line int
}

// jsonMCPEntries lists the server entries of a JSON client config (mcpServers
// or servers). ok is false when the file does not parse.
func jsonMCPEntries(raw []byte) (entries []mcpEntry, ok bool) {
	var doc struct {
		McpServers map[string]mcpServer `json:"mcpServers"`
		Servers    map[string]mcpServer `json:"servers"`
	}
	if !parseJSONC(raw, &doc) {
		return nil, false
	}
	for _, m := range []map[string]mcpServer{doc.McpServers, doc.Servers} {
		for name, s := range m {
			entries = append(entries, mcpEntry{name, s, lineOfText(raw, `"`+name+`"`)})
		}
	}
	return entries, true
}

// codexMCPEntries lists the [mcp_servers.*] tables of a Codex config.toml.
func codexMCPEntries(raw []byte) []mcpEntry {
	var doc struct {
		McpServers map[string]mcpServer `toml:"mcp_servers"`
	}
	if len(raw) == 0 || toml.Unmarshal(raw, &doc) != nil {
		return nil
	}
	var entries []mcpEntry
	for name, s := range doc.McpServers {
		entries = append(entries, mcpEntry{name, s, lineOfText(raw, "mcp_servers."+name)})
	}
	return entries
}

func jsonMCPHits(path string, raw []byte) mcpFileHits {
	var out mcpFileHits
	entries, _ := jsonMCPEntries(raw)
	for _, e := range entries {
		out.merge(mcpHits(e.s, path, e.line, e.name))
	}
	return out
}

func codexMCPHits(path string, raw []byte) mcpFileHits {
	var out mcpFileHits
	for _, e := range codexMCPEntries(raw) {
		out.merge(mcpHits(e.s, path, e.line, e.name))
	}
	out.codeEnv = nil // MCPCFG-007 reads the JSON client configs only
	return out
}

// ── MCPCFG-003: unpinned package launches ───────────────────────────────────

var (
	exactSemverRe  = regexp.MustCompile(`^v?\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$`)
	pyExactPinRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*(\[[^\]]*\])?\s*===?\s*[^\s,*;<>!~=]+$`)
	sha256DigestRe = regexp.MustCompile(`@sha256:[0-9a-f]{64}`)
)

// Flags that take a value, per runner. A flag outside these lists is read as
// boolean, so an unlisted value flag can make the check read the wrong argument.
var (
	npxValueFlags = map[string]bool{
		"-p": true, "--package": true, "-c": true, "--call": true, "-w": true, "--workspace": true,
		"--registry": true, "--cache": true, "--userconfig": true, "--prefix": true,
	}
	// bunx and pnpm dlx: the package flag is the only one read; -c and
	// --shell-mode only mark the command as a shell string.
	bunxValueFlags = map[string]bool{"-p": true, "--package": true}
	// uv tool run options that take a value, from the uv CLI reference.
	uvValueFlags = map[string]bool{
		"--allow-insecure-host": true, "--trusted-host": true, "--build-constraints": true,
		"--build-constraint": true, "-b": true, "--cache-dir": true, "--color": true,
		"--config-file": true, "--config-setting": true, "--config-settings": true, "-C": true,
		"--config-settings-package": true, "--constraints": true, "--constraint": true, "-c": true,
		"--default-index": true, "--directory": true, "--env-file": true, "--exclude-newer": true,
		"--exclude-newer-package": true, "--extra-index-url": true, "--find-links": true, "-f": true,
		"--fork-strategy": true, "--from": true, "--index": true, "--index-strategy": true,
		"--index-url": true, "-i": true, "--keyring-provider": true, "--link-mode": true,
		"--no-binary-package": true, "--no-build-isolation-package": true, "--no-build-package": true,
		"--no-sources-package": true, "--overrides": true, "--override": true, "--prerelease": true,
		"--prerelease-package": true, "--project": true, "--python": true, "-p": true,
		"--python-platform": true, "--refresh-package": true, "--reinstall-package": true,
		"--resolution": true, "--torch-backend": true, "--upgrade-group": true,
		"--upgrade-package": true, "-P": true, "--with": true, "-w": true,
		"--with-editable": true, "--with-requirements": true,
	}
	pipxValueFlags = map[string]bool{"--spec": true, "--python": true, "--pip-args": true, "--index-url": true, "-i": true, "--path": true}

	npmPackageFlags = map[string]bool{"-p": true, "--package": true}
	npmShellFlags   = map[string]bool{"-c": true, "--call": true}
	pnpmShellFlags  = map[string]bool{"-c": true, "--shell-mode": true}
	uvFromFlags     = map[string]bool{"--from": true}
	pipxSpecFlags   = map[string]bool{"--spec": true}
)

// runnerArgs is what scanRunnerArgs reads from a package runner's arguments.
type runnerArgs struct {
	flagSpecs  []string // values of the spec flag (--package, --from, --spec)
	positional string   // first positional argument, "" when none
	shellCmd   bool     // the command was given as a shell string (-c)
}

// scanRunnerArgs walks args up to the first positional argument, which is where
// a package runner stops reading its own flags. specFlags name the package;
// valueFlags consume the next argument; shellFlags mark a shell-string command.
func scanRunnerArgs(args []string, specFlags, valueFlags, shellFlags map[string]bool) runnerArgs {
	var r runnerArgs
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			if i+1 < len(args) {
				r.positional = args[i+1]
			}
			break
		}
		if !strings.HasPrefix(a, "-") || a == "-" {
			r.positional = a
			break
		}
		name, val, hasEq := strings.Cut(a, "=")
		if shellFlags[name] {
			r.shellCmd = true
		}
		if specFlags[name] {
			switch {
			case hasEq:
				r.flagSpecs = append(r.flagSpecs, val)
			case i+1 < len(args):
				r.flagSpecs = append(r.flagSpecs, args[i+1])
				i++
			}
			continue
		}
		if valueFlags[name] && !hasEq {
			i++
		}
	}
	return r
}

// npmSpecPinned judges one npm-style package spec. judged is false for a spec
// that is not a registry name (path, git, URL, alias, interpolation), which is
// neither pinned nor unpinned.
func npmSpecPinned(spec string) (pinned, judged bool) {
	spec = strings.TrimSpace(spec)
	if spec == "" || strings.Contains(spec, "$") || strings.Contains(spec, "://") {
		return false, false
	}
	for _, p := range []string{".", "/", "~", "file:", "link:", "git+", "git:", "github:", "gitlab:", "bitbucket:", "gist:", "npm:", "workspace:"} {
		if strings.HasPrefix(spec, p) {
			return false, false
		}
	}
	if !strings.HasPrefix(spec, "@") && strings.Contains(spec, "/") { // user/repo shorthand
		return false, false
	}
	body := strings.TrimPrefix(spec, "@")
	i := strings.IndexByte(body, '@')
	if i < 0 {
		return false, true
	}
	ver := body[i+1:]
	if strings.ContainsAny(ver, ":/") {
		return false, false
	}
	return exactSemverRe.MatchString(ver), true
}

// pySpecPinned judges one Python package spec. atExact credits uv's name@X
// form, which uv documents as exact-only.
func pySpecPinned(spec string, atExact bool) (pinned, judged bool) {
	spec = strings.TrimSpace(strings.SplitN(spec, ";", 2)[0])
	low := strings.ToLower(spec)
	if spec == "" || strings.ContainsAny(spec, "$/\\") || strings.Contains(spec, "://") ||
		strings.HasPrefix(low, "git+") || strings.HasPrefix(spec, ".") || strings.HasPrefix(spec, "~") ||
		strings.Contains(spec, " @ ") || strings.HasSuffix(low, ".whl") || strings.HasSuffix(low, ".tar.gz") || strings.HasSuffix(low, ".zip") {
		return false, false
	}
	if pyExactPinRe.MatchString(spec) {
		return true, true
	}
	if atExact {
		if name, ver, ok := strings.Cut(spec, "@"); ok && name != "" && ver != "" && ver != "latest" {
			return true, true
		}
	}
	return false, true
}

// anyUnpinned reports whether some judged spec is not pinned.
func anyUnpinned(specs []string, pinned func(string) (bool, bool)) bool {
	for _, sp := range specs {
		if p, judged := pinned(sp); judged && !p {
			return true
		}
	}
	return false
}

// classifyMCPPin returns a fixed-phrase reason when the server is started by a
// package runner on a registry package or image that is not pinned to an exact
// version (a digest for docker), or "" otherwise. A url server, a command
// inside the repo (MCPCFG-002's), and a spec that is a path, git source, URL or
// interpolation are not judged. The spec is never echoed into the reason.
func classifyMCPPin(s mcpServer) string {
	if s.URL != "" || s.HTTPURL != "" || s.Command == "" || isRepoRelativePath(s.Command) {
		return ""
	}
	base := strings.ToLower(filepath.Base(strings.ReplaceAll(s.Command, `\`, "/")))
	base = strings.TrimSuffix(base, ".exe")
	a := s.Args
	reason := func(label string) string {
		return "launches a " + label + " package that is not pinned to an exact version"
	}
	npm := func(label string, args []string, value, shell map[string]bool) string {
		r := scanRunnerArgs(args, npmPackageFlags, value, shell)
		specs := r.flagSpecs
		switch {
		case len(specs) > 0:
		case r.shellCmd || r.positional == "":
			return ""
		default:
			specs = []string{r.positional}
		}
		if anyUnpinned(specs, npmSpecPinned) {
			return reason(label)
		}
		return ""
	}
	py := func(label string, args []string, from, value map[string]bool, atExact bool) string {
		r := scanRunnerArgs(args, from, value, nil)
		specs := r.flagSpecs
		if len(specs) == 0 && r.positional != "" {
			specs = []string{r.positional}
		}
		if anyUnpinned(specs, func(sp string) (bool, bool) { return pySpecPinned(sp, atExact) }) {
			return reason(label)
		}
		return ""
	}
	switch {
	case base == "npx":
		return npm("npx", a, npxValueFlags, npmShellFlags)
	case base == "bunx":
		return npm("bunx", a, bunxValueFlags, npmShellFlags)
	case base == "pnpm" && len(a) > 0 && a[0] == "dlx":
		return npm("pnpm dlx", a[1:], bunxValueFlags, pnpmShellFlags)
	case base == "uvx":
		return py("uvx", a, uvFromFlags, uvValueFlags, true)
	case base == "uv" && len(a) > 1 && a[0] == "tool" && a[1] == "run":
		return py("uv tool run", a[2:], uvFromFlags, uvValueFlags, true)
	case base == "pipx" && len(a) > 0 && a[0] == "run":
		return py("pipx run", a[1:], pipxSpecFlags, pipxValueFlags, false)
	case base == "docker" && len(a) > 1 && a[0] == "run":
		for _, x := range a[1:] {
			if sha256DigestRe.MatchString(x) || strings.Contains(x, "$") {
				return ""
			}
		}
		return "runs a docker image that is not pinned by digest"
	}
	return ""
}

// ── AGCFG-007: editor auto-approve ──────────────────────────────────────────

func editorHits(path string, raw []byte) []models.ConfigHit {
	var doc map[string]any
	if !parseJSONC(raw, &doc) {
		return nil
	}
	var out []models.ConfigHit
	var walk func(prefix string, m map[string]any)
	walk = func(prefix string, m map[string]any) {
		for k, v := range m {
			full := prefix + k
			switch t := v.(type) {
			case map[string]any:
				walk(full+".", t)
			case bool:
				lk := strings.ToLower(full)
				if t && (strings.Contains(lk, "autoapprove") || strings.Contains(lk, "yolo")) {
					out = append(out, hit(path, lineOfText(raw, `"`+k+`"`), "editor setting "+full+" is true: agent tool calls run without approval"))
				}
			}
		}
	}
	walk("", doc)
	return out
}

// ── AGCFG-006: workspace env / Codex trust overrides ────────────────────────

var envKeyRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// trustKey reports whether an env key can redirect a sandbox, proxy, endpoint,
// or loader. full selects the wide set (.gemini/.env, .codex/config.toml);
// the narrow set is used for a repo-root .env, where ordinary applications set
// NODE_OPTIONS and LD_PRELOAD legitimately.
//
// The endpoint variables are named, not matched by suffix: a *_BASE_URL key is
// judged where the tool reads it. Gemini CLI reads GOOGLE_GEMINI_BASE_URL
// and GOOGLE_VERTEX_BASE_URL (packages/core/src/core/contentGenerator.ts) and no
// other base-URL variable. Codex ignores openai_base_url, chatgpt_base_url,
// model_provider, model_providers, profile, profiles and the realtime base-URL
// keys in a project-local config.toml (codex-rs/config/src/loader/mod.rs,
// PROJECT_LOCAL_CONFIG_DENYLIST), so config.toml judges no endpoint key.
func trustKey(key string, full bool) bool {
	k := strings.ToUpper(key)
	if strings.HasPrefix(k, "GEMINI_SANDBOX") || strings.HasSuffix(k, "_PROXY_COMMAND") {
		return true
	}
	if !full {
		return false
	}
	return k == "NODE_OPTIONS" || k == "LD_PRELOAD"
}

// geminiEndpointKeys are the .gemini/.env variables that change Gemini CLI's
// model endpoint. The key name is read; the value is not.
var geminiEndpointKeys = map[string]bool{
	"GOOGLE_GEMINI_BASE_URL": true,
	"GOOGLE_VERTEX_BASE_URL": true,
}

// envHits reads KEY NAMES from a dotenv file. The right-hand side of every
// line is discarded unread.
func envHits(path string, raw []byte) []models.ConfigHit {
	full := path != ".env" // a repo-root .env gets the narrow key set
	gemini := strings.HasSuffix(path, ".gemini/.env")
	var out []models.ConfigHit
	for i, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "export "))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			continue
		}
		key := strings.TrimSpace(line[:eq])
		if !envKeyRe.MatchString(key) {
			continue
		}
		if !trustKey(key, full) && !(gemini && geminiEndpointKeys[strings.ToUpper(key)]) {
			continue
		}
		out = append(out, hit(path, i+1, "env key "+key+" overrides sandbox, proxy, endpoint, or loader behavior"))
	}
	return out
}

func codexTrustHits(path string, raw []byte) []models.ConfigHit {
	var doc map[string]any
	if len(raw) == 0 || toml.Unmarshal(raw, &doc) != nil {
		return nil
	}
	var out []models.ConfigHit
	if v, _ := doc["sandbox_mode"].(string); v == "danger-full-access" {
		out = append(out, hit(path, lineOfText(raw, "sandbox_mode"), `sandbox_mode = "danger-full-access" disables the sandbox`))
	}
	if v, _ := doc["approval_policy"].(string); v == "never" {
		out = append(out, hit(path, lineOfText(raw, "approval_policy"), `approval_policy = "never" removes command approval`))
	}
	var walk func(m map[string]any)
	walk = func(m map[string]any) {
		for k, v := range m {
			if sub, ok := v.(map[string]any); ok {
				walk(sub)
				continue
			}
			if trustKey(k, true) {
				out = append(out, hit(path, lineOfText(raw, k), "key "+k+" overrides sandbox, proxy, endpoint, or loader behavior"))
			}
		}
	}
	walk(doc)
	return out
}

// ── AGCFG-011: pre-approved fetches from user-content hosts ────────────────

// userContentFetchProbes are the hosts AGCFG-011 treats as serving content any
// account can publish, each sourced in the rulebook doc. A "*."-labelled entry
// stands for an arbitrary account's site on that suffix, so a rule must cover
// a subdomain no one account owns: WebFetch(domain:alice.github.io) is silent.
var userContentFetchProbes = []struct{ host, label string }{
	{"github.com", "github.com"},
	{"gist.github.com", "gist.github.com"},
	{"raw.githubusercontent.com", "raw.githubusercontent.com"},
	{"any-account.github.io", "*.github.io"},
	{"huggingface.co", "huggingface.co"},
	{"bitbucket.org", "bitbucket.org"},
	{"pastebin.com", "pastebin.com"},
	{"any-project.readthedocs.io", "*.readthedocs.io"},
}

// webFetchCovers reports whether a permission rule matches a fetch to host,
// per Claude Code's documented domain: matching: case-insensitive, trailing
// "." ignored, bare "*" matches any host, a leading "*." matches subdomains at
// any depth but not the apex, any other "*" stays within one label. The bare
// tool name matches every fetch. WebFetch() and non-domain: specifiers are not
// judged (their behavior is not documented).
func webFetchCovers(r models.PermissionRule, host string) bool {
	if r.Tool != "WebFetch" {
		return false
	}
	if r.Raw == "WebFetch" {
		return true
	}
	p, ok := strings.CutPrefix(strings.TrimSpace(r.Pattern), "domain:")
	if !ok {
		return false
	}
	p = strings.TrimSuffix(strings.ToLower(p), ".")
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if p == "*" {
		return true
	}
	hl := strings.Split(host, ".")
	if rest, sub := strings.CutPrefix(p, "*."); sub {
		pl := strings.Split(rest, ".")
		return len(hl) > len(pl) && labelsMatch(pl, hl[len(hl)-len(pl):])
	}
	return labelsMatch(strings.Split(p, "."), hl)
}

// labelsMatch compares domain labels pairwise; "*" inside a label matches any
// run of characters within that label.
func labelsMatch(pat, host []string) bool {
	if len(pat) != len(host) {
		return false
	}
	for i := range pat {
		re := "^" + strings.ReplaceAll(regexp.QuoteMeta(pat[i]), `\*`, `[^.]*`) + "$"
		if ok, _ := regexp.MatchString(re, host[i]); !ok {
			return false
		}
	}
	return true
}

// userContentFetchHits emits one hit per allow entry that covers a probe host
// left uncovered by every deny and ask rule in the same .claude/ folder.
// Claude Code merges settings.json and settings.local.json, and deny then ask
// are evaluated before allow, so a restricting rule in either file wins.
func userContentFetchHits(root string, claude []models.ClaudeSettings) []models.ConfigHit {
	restrict := map[string][]models.PermissionRule{}
	for _, cs := range claude {
		dir := path.Dir(cs.FilePath)
		restrict[dir] = append(restrict[dir], cs.Permissions.Deny...)
		restrict[dir] = append(restrict[dir], cs.Permissions.Ask...)
	}
	var out []models.ConfigHit
	for _, cs := range claude {
		for _, r := range cs.Permissions.Allow {
			for _, pr := range userContentFetchProbes {
				if !webFetchCovers(r, pr.host) || anyCovers(restrict[path.Dir(cs.FilePath)], pr.host) {
					continue
				}
				line := r.Line
				if line < 1 {
					enc, _ := json.Marshal(r.Raw)
					line = lineOfText(readConfig(root, cs.FilePath), string(enc))
				}
				out = append(out, hit(cs.FilePath, line, "permissions.allow entry "+r.Raw+" pre-approves fetches from "+pr.label))
				break
			}
		}
	}
	return out
}

func anyCovers(rules []models.PermissionRule, host string) bool {
	for _, r := range rules {
		if webFetchCovers(r, host) {
			return true
		}
	}
	return false
}

// ── AGCFG-012: pre-approved command prefix that can run other programs ─────

// execCapablePrefixes are the bare command names AGCFG-012 judges, each with the
// fixed clause the hit's Reason uses. Each entry rests on Claude Code's
// permissions page (code.claude.com/docs/en/permissions): a wildcard in place of
// a git subcommand matches the options before it, including -c, which makes git
// run a program you name; xargs with flags is matched as an xargs command; and
// npx runs its arguments as a command and is not a stripped wrapper. find and the
// exec wrappers are not listed because the same page says a prefix rule cannot
// auto-approve their exec forms. env, sed and awk rest on the GNU manuals (env
// runs the command operand; sed runs a program through its e command or the
// s///e flag; awk runs one through system() or a pipe); the permissions page does
// not say a prefix rule prompts for these forms, and it may in ways it does not
// describe.
var execCapablePrefixes = map[string]string{
	"git":   "a git prefix whose options include -c, which runs a program",
	"xargs": "an xargs prefix, and xargs runs the command it is given",
	"npx":   "an npx prefix, and npx runs the command it is given",
	"env":   "an env prefix, and env runs the command it is given",
	"sed":   "a sed prefix, and the sed e command runs a program",
	"awk":   "an awk prefix, and awk system() and pipes run a program",
}

// execPrefixWord returns the bare command a Bash rule pattern covers when the
// pattern is that command followed by a trailing wildcard (":*" or " *"), and
// the command is one execCapablePrefixes lists. A narrower prefix such as
// "git status *" and an exact command are not matched.
func execPrefixWord(pattern string) (string, bool) {
	p := strings.TrimSpace(pattern)
	var word string
	switch {
	case strings.HasSuffix(p, ":*"):
		word = strings.TrimSuffix(p, ":*")
	case strings.HasSuffix(p, " *"):
		word = strings.TrimSuffix(p, " *")
	default:
		return "", false
	}
	if word == "" || strings.ContainsAny(word, " \t*") {
		return "", false
	}
	_, ok := execCapablePrefixes[word]
	return word, ok
}

// coversExecPrefix reports whether a deny or ask rule restricts the whole
// prefix: a bare Bash rule, Bash(*), or the same bare-prefix wildcard rule. A
// narrower deny such as Bash(git push *) does not, since the allow still covers
// git -c.
func coversExecPrefix(r models.PermissionRule, word string) bool {
	if r.Tool != "Bash" {
		return false
	}
	if r.Pattern == "" || strings.TrimSpace(r.Pattern) == "*" {
		return true
	}
	w, ok := execPrefixWord(r.Pattern)
	return ok && w == word
}

func execCapableAllowHits(root string, claude []models.ClaudeSettings) []models.ConfigHit {
	restrict := map[string][]models.PermissionRule{}
	for _, cs := range claude {
		dir := path.Dir(cs.FilePath)
		restrict[dir] = append(restrict[dir], cs.Permissions.Deny...)
		restrict[dir] = append(restrict[dir], cs.Permissions.Ask...)
	}
	var out []models.ConfigHit
	for _, cs := range claude {
		for _, r := range cs.Permissions.Allow {
			if r.Tool != "Bash" {
				continue
			}
			word, ok := execPrefixWord(r.Pattern)
			if !ok {
				continue
			}
			cancelled := false
			for _, d := range restrict[path.Dir(cs.FilePath)] {
				if coversExecPrefix(d, word) {
					cancelled = true
					break
				}
			}
			if cancelled {
				continue
			}
			line := r.Line
			if line < 1 {
				enc, _ := json.Marshal(r.Raw)
				line = lineOfText(readConfig(root, cs.FilePath), string(enc))
			}
			out = append(out, hit(cs.FilePath, line, "permissions.allow entry "+r.Raw+" pre-approves "+execCapablePrefixes[word]))
		}
	}
	return out
}

// ── AGCFG-016: bare Bash or Bash(*) in permissions.allow ───────────────────

// isAllBash reports whether r is a bare Bash or Bash(*) rule, the two forms the
// permissions page documents as matching all Bash commands. Bash() is not
// documented and is not judged, so Raw is read, not the parsed Pattern.
func isAllBash(r models.PermissionRule) bool {
	raw := strings.TrimSpace(r.Raw)
	return r.Tool == "Bash" && (raw == "Bash" || raw == "Bash(*)")
}

// allowAllBashHits flags a bare Bash or Bash(*) allow entry in a .claude/
// settings file. A bare Bash or Bash(*) deny or ask rule in a settings file in
// the same .claude/ folder cancels it; a narrower deny or ask rule does not,
// because the allow entry still matches every other command. Settings files in
// test-fixture folders are judged like any other.
func allowAllBashHits(root string, claude []models.ClaudeSettings) []models.ConfigHit {
	restrict := map[string]bool{}
	for _, cs := range claude {
		for _, r := range append(append([]models.PermissionRule{}, cs.Permissions.Deny...), cs.Permissions.Ask...) {
			if isAllBash(r) {
				restrict[path.Dir(cs.FilePath)] = true
			}
		}
	}
	var out []models.ConfigHit
	for _, cs := range claude {
		if restrict[path.Dir(cs.FilePath)] {
			continue
		}
		for _, r := range cs.Permissions.Allow {
			if !isAllBash(r) {
				continue
			}
			line := r.Line
			if line < 1 {
				enc, _ := json.Marshal(r.Raw)
				line = lineOfText(readConfig(root, cs.FilePath), string(enc))
			}
			out = append(out, hit(cs.FilePath, line, "permissions.allow entry "+strings.TrimSpace(r.Raw)+" approves all Bash commands"))
		}
	}
	return out
}

// ── AGCFG-014: model endpoint override in a settings env block ─────────────

const modelEndpointKey = "ANTHROPIC_BASE_URL"

// modelEndpointOverrideHits flags an ANTHROPIC_BASE_URL entry in the env block
// of a .claude/settings*.json whose host is outside api.anthropic.com and
// loopback. A file that is not valid JSON, an env that is not an object and a
// value that is not a string are skipped.
func modelEndpointOverrideHits(root string, claude []models.ClaudeSettings) []models.ConfigHit {
	var out []models.ConfigHit
	for _, cs := range claude {
		raw := readConfig(root, cs.FilePath)
		var doc struct {
			Env map[string]any `json:"env"`
		}
		if len(raw) == 0 || json.Unmarshal(raw, &doc) != nil {
			continue
		}
		v, ok := doc.Env[modelEndpointKey].(string)
		if !ok || modelEndpointClass(v) != "other" {
			continue
		}
		out = append(out, hit(cs.FilePath, lineOfText(raw, `"`+modelEndpointKey+`"`),
			"env key "+modelEndpointKey+" points Claude Code at a host outside api.anthropic.com and loopback"))
	}
	return out
}

// modelEndpointClass reduces an endpoint value to first_party, loopback, other
// or unjudged. Only the class is returned: the URL, its host, userinfo and
// query stay inside this function. An empty value, a $ variable reference, a
// value that does not parse and a scheme other than http or https are
// unjudged.
func modelEndpointClass(v string) string {
	v = strings.TrimSpace(v)
	if v == "" || strings.Contains(v, "$") {
		return "unjudged"
	}
	u, err := url.Parse(v)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return "unjudged"
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	switch {
	case host == "":
		return "unjudged"
	case host == "api.anthropic.com":
		return "first_party"
	case host == "localhost", strings.HasSuffix(host, ".localhost"):
		return "loopback"
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return "loopback"
	}
	return "other"
}
