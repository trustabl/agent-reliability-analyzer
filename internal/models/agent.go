package models

// Location is the file/line attribution for a discovered inventory entity.
// Line and EndLine are both 1-indexed and inclusive. Single-line entities
// set EndLine == Line; that is a valid state, not a placeholder.
//
// Location is intended to be embedded anonymously into entity structs so
// JSON serialization stays flat (entity.file_path, entity.start_line,
// entity.end_line).
type Location struct {
	FilePath string `json:"file_path"`
	Line     int    `json:"start_line"`
	EndLine  int    `json:"end_line"`
}

// KwargTree represents a kwarg value as either a leaf (Value) or a nested
// tree (Children, e.g. for model_settings.tool_choice).
type KwargTree struct {
	Value    *Expr                 `json:"value,omitempty"`
	Children map[string]*KwargTree `json:"children,omitempty"`
}

// Expr is a typed wrapper around a parsed AST node.
type Expr struct {
	Kind    ExprKind `json:"kind"`
	Text    string   `json:"text"`           // raw source text
	List    []Expr   `json:"list,omitempty"` // populated when Kind == ExprList
	Line    int      `json:"-"`              // 1-indexed start line; in-memory carrier, not serialized
	EndLine int      `json:"-"`              // 1-indexed end line; in-memory carrier, not serialized
	// CallKwargs holds the keyword arguments of a call expression (Kind ==
	// ExprCall), e.g. ShellTool(needs_approval=False) -> {"needs_approval": ...}.
	// In-memory carrier so hosted-tool discovery can attach a call's kwargs to
	// the HostedToolDef; not serialized.
	CallKwargs map[string]*KwargTree `json:"-"`
	// CallArgs holds positional arguments of a call expression, in source
	// order. Used to unwrap NativeTool(<inner>(...)) so the inner tool's
	// kwargs (e.g. force_download=True) land on HostedToolDef.Kwargs.
	// In-memory only; not serialized.
	CallArgs []Expr `json:"-"`
}

type ExprKind string

const (
	ExprLiteralString ExprKind = "literal_string"
	ExprLiteralInt    ExprKind = "literal_int"
	ExprLiteralFloat  ExprKind = "literal_float"
	ExprLiteralBool   ExprKind = "literal_bool"
	ExprLiteralNone   ExprKind = "literal_none"
	ExprNameRef       ExprKind = "name_ref"
	ExprList          ExprKind = "list"
	ExprCall          ExprKind = "call"
	ExprUnknown       ExprKind = "unknown"
)

type ToolRef struct {
	Name     string   `json:"name"`
	Resolved *ToolDef `json:"-"`
	External bool     `json:"external"`
}

// HandoffInput is one handoffs= entry of an OpenAI agent: the target agent's variable or name
// text and whether the entry sets an input filter.
type HandoffInput struct {
	Target         string
	HasInputFilter bool
}

type AgentRef struct {
	Name     string    `json:"name"`
	Resolved *AgentDef `json:"-"`
	External bool      `json:"external"`
}

type GuardrailRef struct {
	Name     string        `json:"name"`
	Resolved *GuardrailDef `json:"-"`
	External bool          `json:"external"`
}

// AgentDef is one discovered agent declaration in the repo.
type AgentDef struct {
	SDK            SDK             `json:"sdk"`
	Class          string          `json:"class"`    // "Agent", "SandboxAgent", "AgentDefinition", "QueryMainAgent" (TS: main thread of a query() call), or one of the ADK Class values
	Language       Language        `json:"language"` // populated by every discovery path
	Location                       // file_path / start_line / end_line (flat in JSON via anonymous embed)
	Name           string          `json:"name"` // from name= kwarg literal
	VarName        string          `json:"-"`    // assignment-target identifier (for in-file edge resolution; not serialized)
	Kwargs         *KwargTree      `json:"kwargs"`
	ToolRefs       []ToolRef       `json:"tool_refs"`
	HostedToolRefs []HostedToolRef `json:"hosted_tool_refs"`
	MCPServerRefs  []MCPServerRef  `json:"mcp_server_refs"`
	HandoffRefs    []AgentRef      `json:"handoff_refs"`
	InputGuards    []GuardrailRef  `json:"input_guards"`
	OutputGuards   []GuardrailRef  `json:"output_guards"`
	Opaque         bool            `json:"opaque"` // true if Agent(**config) or tools=non-literal
	// HandoffInputs records, for an OpenAI agent, each entry of handoffs= as the target agent's
	// name and whether the entry is a handoff(...) call that sets input_filter (inputFilter in
	// TypeScript). In-memory only; OAI-204 reads it. HandoffRefs is left as it was.
	HandoffInputs []HandoffInput `json:"-"`
	// FileURLForceDownload is the most-dangerous force_download value observed
	// on a FileUrl-family constructor (FileUrl / ImageUrl / AudioUrl /
	// VideoUrl / DocumentUrl) in this agent's file. Empty if none set a
	// non-default value. Normalized to "True" or "allow-local". In-memory
	// only — PYD-104 reads it; not serialized.
	FileURLForceDownload string `json:"-"`
	// InstrumentedBy records a process-wide instrumentation call in the repo
	// (e.g. logfire.instrument_pydantic_ai(), Agent.instrument_all()) that turns
	// on the tracing this agent's native instrumentation kwarg would. nil when
	// no such call covers this agent's SDK and language. agent_kwarg_missing
	// reads it: the kwarg it names is treated as set. Set by
	// analysis.ApplyGlobalInstrumentation.
	InstrumentedBy *GlobalInstrumentation `json:"instrumented_by,omitempty"`
	// CheckpointerClass is the class of the checkpointer= passed to a LangGraph
	// compile() / create_react_agent() / create_agent() call (e.g. "MemorySaver",
	// "PostgresSaver"), resolved through a langchain / langgraph import. Empty
	// when there is no checkpointer, or when it is a name or factory discovery
	// cannot resolve. In-memory only — LC-116 reads it; not serialized.
	CheckpointerClass string `json:"-"`
	// DeepShellBackend records how a Deep Agent's backend= resolves to a host
	// shell: "direct" (LocalShellBackend(...), or a same-file variable bound once
	// to it), "composite_default" (CompositeBackend whose default is one) or
	// "subclass" (a same-file subclass that does not override execute). Empty for
	// every other agent and for any backend discovery cannot resolve. In-memory
	// only — LC-118 reads it; not serialized.
	DeepShellBackend string `json:"-"`
	// DeepExecuteGate records what the call's interrupt_on says about the execute
	// tool: "absent" (missing or None), "empty" ({}), "other_tools" (a dict with
	// no "execute" key), "execute_false" ("execute": False), "gated" ("execute"
	// set to True or a config) or "unjudged" (a value, middleware or profile that
	// discovery cannot read). Empty for every other agent. In-memory only — LC-118
	// reads it; not serialized.
	DeepExecuteGate string `json:"-"`
}

// GlobalInstrumentation is the process-wide call that stands in for an
// agent's native instrumentation kwarg.
type GlobalInstrumentation struct {
	Kwarg string `json:"kwarg"` // the native kwarg it stands in for ("instrument", "callbacks")
	Call  string `json:"call"`  // the matched callee pattern, e.g. "logfire.instrument_pydantic_ai"
	File  string `json:"file"`
	Line  int    `json:"line"`
}

type GuardrailKind string

const (
	GuardrailInput      GuardrailKind = "input"
	GuardrailOutput     GuardrailKind = "output"
	GuardrailToolInput  GuardrailKind = "tool_input"
	GuardrailToolOutput GuardrailKind = "tool_output"
)

type GuardrailDef struct {
	Name     string        `json:"name"`
	VarName  string        `json:"var_name,omitempty"` // const-binding name (TS); empty for Python decorator-defined guardrails
	Kind     GuardrailKind `json:"kind"`
	Location               // file_path / start_line / end_line (flat in JSON via anonymous embed)
}

type SessionUse struct {
	Class    string `json:"class"` // "SQLiteSession", "EncryptedSession", ...
	Location        // file_path / start_line / end_line (flat in JSON via anonymous embed)
}

// HostedToolDef is one OpenAI Agents SDK hosted tool instance (WebSearchTool,
// FileSearchTool, ComputerTool, etc.) found inside an agent's tools=[...]
// list. Hosted tools have no function body — they are SDK-managed runtimes —
// so unlike ToolDef they carry no docstring, params, or facts.
type HostedToolDef struct {
	Class    string     `json:"class"` // "WebSearchTool", "FileSearchTool", "ComputerTool", ...
	SDK      SDK        `json:"sdk"`
	Location            // file_path / start_line / end_line (flat in JSON via anonymous embed)
	Kwargs   *KwargTree `json:"kwargs,omitempty"`
}

// HostedToolRef points from an AgentDef to a HostedToolDef. Parallels ToolRef.
type HostedToolRef struct {
	Class    string         `json:"class"`
	Resolved *HostedToolDef `json:"-"`
	DefIndex int            `json:"-"` // pre-sort index into inv.HostedTools; remapped after sort. -1 = not resolvable via inventory remap.
	// Pending is a fully-formed HostedToolDef captured at TS discovery time —
	// precise call-site Location and captured factory kwargs. ResolveEdges
	// materializes it into inv.HostedTools verbatim instead of synthesizing a
	// bare def from Class alone. nil for Python refs (which already carry a
	// valid DefIndex) and for TS SDKs that do not yet capture factory kwargs.
	Pending *HostedToolDef `json:"-"`
}

// MCPServerDef is one discovered MCP server. Source of truth for class
// names:
//   - Python: openai-agents-python/src/agents/mcp/server.py
//     ("MCPServerStdio" | "MCPServerSse" | "MCPServerStreamableHttp")
//   - TS:     @anthropic-ai/claude-agent-sdk type defs
//     ("McpStdioServerConfig" | "McpSSEServerConfig" |
//     "McpHttpServerConfig" | "McpSdkServerConfigWithInstance" |
//     "createSdkMcpServer")
type MCPServerDef struct {
	Class     string     `json:"class"`
	VarName   string     `json:"var_name,omitempty"` // const-binding name (TS); empty for Python
	Transport string     `json:"transport"`          // "stdio" | "sse" | "streamable_http" | "http" | "sdk" | "unknown" (a Strands MCPClient whose transport is built elsewhere)
	SDK       SDK        `json:"sdk"`
	Language  Language   `json:"language"` // populated by every discovery path
	Location             // file_path / start_line / end_line (flat in JSON via anonymous embed)
	Kwargs    *KwargTree `json:"kwargs,omitempty"`
}

// MCPServerRef points from an AgentDef to a discovered MCPServerDef.
type MCPServerRef struct {
	Class    string        `json:"class"`
	Resolved *MCPServerDef `json:"-"`
	External bool          `json:"external"`
	DefIndex int           `json:"-"` // pre-sort index into inv.MCPServers; remapped after sort. -1 = external / TS / not resolvable.
}

// SubagentDef is one parsed Claude Code subagent markdown definition (a
// `.claude/agents/*.md` file, or a flat-collection .md matched by frontmatter
// shape). Tools keeps the raw frontmatter tokens verbatim (both built-in names
// like "Read" and MCP refs like "mcp__server__tool"); ToolGrants carries the
// same tokens parsed through the permission grammar.
type SubagentDef struct {
	Name            string      `json:"name"`
	Description     string      `json:"description,omitempty"`
	Tools           []string    `json:"tools,omitempty"`
	ToolGrants      []ToolGrant `json:"tool_grants,omitempty"`
	DisallowedTools []string    `json:"disallowed_tools,omitempty"`
	Model           string      `json:"model,omitempty"`
	PermissionMode  string      `json:"permission_mode,omitempty"`
	MCPServers      []string    `json:"mcp_servers,omitempty"`
	Skills          []string    `json:"skills,omitempty"`
	HasHooks        bool        `json:"has_hooks,omitempty"`
	Isolation       string      `json:"isolation,omitempty"`
	Location                    // file_path / start_line / end_line (flat in JSON via anonymous embed)

	// ToolsOmitted is true when the frontmatter has no `tools` key. A `tools:`
	// key with an empty or null value is not omitted. In-memory only; read by
	// subagent_inherits_all_tools (CSDK-115).
	ToolsOmitted bool `json:"-"`
	// Canonical is true when the file was found in a .claude/agents/ directory
	// (DiscoverSubagents pass 1), false for the frontmatter-shape fallback.
	// In-memory only.
	Canonical bool `json:"-"`
}

// SkillDef is one parsed Claude Code skill (a SKILL.md file). allowed-tools and
// disallowed-tools may be space-separated or a YAML list; AllowedTools keeps the
// verbatim tokens and ToolGrants the parsed grammar. DisableModelInvocation and
// UserInvocable mirror the invocation-control frontmatter; Context/Agent capture
// the `context: fork` subagent-execution form; HasHooks records a `hooks:` block.
//
// The body-fact fields are parsed from the markdown body below the frontmatter —
// a skill's high-risk surface. DynamicExecCommands holds the shell payloads from
// dynamic-context injection (the inline !`cmd` form and ```! fenced blocks),
// which Claude Code runs during preprocessing, before the model sees the
// rendered skill — so model-level prompt-injection defenses never see them.
// HasShellExec flags ordinary shell-code patterns in the body (```bash/sh fences,
// $() subshell syntax, subprocess/os.system calls) that run at model-invocation
// time, not preprocessing time. ExternalURLs and InjectionMarkers carry the
// indirect- and direct-injection signals found in the body.
// HasCredentialLiteral flags a hardcoded secret VALUE in the body (AWS/GH/Slack
// tokens, private-key headers). HasDynamicArgs flags $ARGUMENTS or template
// interpolation ({{...}}) — user-controlled text embedded directly in the skill
// body. ReferencesSkills lists other skill names the body chains to.
// BundledFiles inventories the skill's other shipped files (scripts are the
// highest-risk bundled surface). BodyUnpinnedInstall flags a code block in the
// SKILL.md body that installs a package with no exact version or pipes a remote
// script to a shell (CSKILL-091).
type SkillDef struct {
	Name                       string        `json:"name"`
	Description                string        `json:"description,omitempty"`
	AllowedTools               []string      `json:"allowed_tools,omitempty"`
	ToolGrants                 []ToolGrant   `json:"tool_grants,omitempty"`
	DisallowedTools            []string      `json:"disallowed_tools,omitempty"`
	ArgumentHint               string        `json:"argument_hint,omitempty"`
	DisableModelInvocation     bool          `json:"disable_model_invocation,omitempty"`
	UserInvocable              *bool         `json:"user_invocable,omitempty"`
	Context                    string        `json:"context,omitempty"`
	Agent                      string        `json:"agent,omitempty"`
	HasHooks                   bool          `json:"has_hooks,omitempty"`
	DynamicExecCommands        []string      `json:"dynamic_exec_commands,omitempty"`
	HasShellExec               bool          `json:"has_shell_exec,omitempty"`
	ExternalURLs               []string      `json:"external_urls,omitempty"`
	InjectionMarkers           []string      `json:"injection_markers,omitempty"`
	HasCredentialLiteral       bool          `json:"has_credential_literal,omitempty"`
	HasDynamicArgs             bool          `json:"has_dynamic_args,omitempty"`
	ReferencesSkills           []string      `json:"references_skills,omitempty"`
	BundledFiles               []BundledFile `json:"bundled_files,omitempty"`
	BodyUnpinnedInstall        bool          `json:"body_unpinned_install,omitempty"`
	BodyDownloadExecUnverified bool          `json:"body_download_exec_unverified,omitempty"`
	// CharsetHazard is set when SKILL.md is not valid UTF-8 or names a non-UTF-8 charset with a lossy
	// error policy (CSKILL-096).
	CharsetHazard bool   `json:"charset_hazard,omitempty"`
	Body          string `json:"-"` // raw SKILL.md body text; in-memory only, never serialized
	Location             // file_path = SKILL.md path
}

// BundledFile is one non-SKILL.md file shipped in a skill's directory tree. Kind
// classifies it by extension for downstream analysis: "script" (executable code
// a skill runs via bash — the highest-risk bundled surface), "markdown"
// (additional instructions/reference), "binary" (precompiled/opaque), or
// "resource" (everything else: templates, data, assets).
//
// HasNetworkEgress and ReadsSecrets are content facts set only for Kind
// "script": discovery reads the script (size-capped) and records whether it
// makes outbound network calls or reads credentials/secrets — the
// payload-in-aux-file surface that scanning SKILL.md alone misses.
// HasHardcodedSecret is set for any non-binary bundled file whose content holds
// a high-signal secret literal (an AWS/GitHub/Slack/Google token, an
// OpenAI-style key, or a private-key header) — a credential committed into the
// skill, distinct from a script that *reads* one at runtime. The file text
// itself is never stored; the inventory stays an index of facts, not source.
type BundledFile struct {
	Path               string `json:"path"` // repo-relative, slash-separated
	Kind               string `json:"kind"`
	HasNetworkEgress   bool   `json:"has_network_egress,omitempty"`
	ReadsSecrets       bool   `json:"reads_secrets,omitempty"`
	HasHardcodedSecret bool   `json:"has_hardcoded_secret,omitempty"`
	// DecodesAndExecutes, DestructiveCommand and UnpinnedInstall are content
	// facts set only for Kind "script" outside test paths (CSKILL-088, 089, 091).
	// Opaque names the kind of opaque content a file holds ("archive", "native
	// binary", "webassembly" or "bytecode") and is set for any kind (CSKILL-090).
	DecodesAndExecutes bool `json:"decodes_and_executes,omitempty"`
	DestructiveCommand bool `json:"destructive_command,omitempty"`
	UnpinnedInstall    bool `json:"unpinned_install,omitempty"`
	// DownloadExecUnverified is set for a script that downloads a file and installs or runs it with no hash
	// or signature check between (CSKILL-095).
	DownloadExecUnverified bool   `json:"download_exec_unverified,omitempty"`
	Opaque                 string `json:"opaque,omitempty"`
	// CharsetHazard is set for a text file outside test paths that is not valid UTF-8 or names a
	// non-UTF-8 charset with a lossy error policy (CSKILL-096).
	CharsetHazard bool `json:"charset_hazard,omitempty"`
	// PrintsSecret is set for a Python script (outside test paths) in which a secret-named
	// environment value reaches print or a stdout write inside one function or the module body
	// (CSKILL-094); PrintsSecretLine is the 1-indexed line of that call.
	PrintsSecret     bool `json:"prints_secret,omitempty"`
	PrintsSecretLine int  `json:"prints_secret_line,omitempty"`
}

// SlashCommandDef is one parsed .claude/commands/*.md slash command. The command
// name is the file basename without extension (Claude Code derives the command
// from the path, not frontmatter). allowed-tools follows the skill grammar.
type SlashCommandDef struct {
	Name                   string      `json:"name"`
	Description            string      `json:"description,omitempty"`
	AllowedTools           []string    `json:"allowed_tools,omitempty"`
	ToolGrants             []ToolGrant `json:"tool_grants,omitempty"`
	Model                  string      `json:"model,omitempty"`
	ArgumentHint           string      `json:"argument_hint,omitempty"`
	DisableModelInvocation bool        `json:"disable_model_invocation,omitempty"`
	// DynamicExecCommands holds the shell payloads Claude Code runs while it renders the command: the
	// inline !`cmd` form and the lines of a ```! block, as on SkillDef.
	DynamicExecCommands []string `json:"dynamic_exec_commands,omitempty"`
	// ShadowedBySkill is true when a skill directory of the same name sits in the same .claude folder,
	// so /name runs the skill and not this file.
	ShadowedBySkill bool `json:"shadowed_by_skill,omitempty"`
	Location             // file_path = command .md path
}

// PluginManifest is one parsed .claude-plugin manifest: a plugin.json (single
// plugin) or a marketplace.json (a catalog of plugins each pointing at a source
// directory). Kind distinguishes the two. Plugins lists the catalog entries
// (empty for a plain plugin.json).
type PluginManifest struct {
	Kind     string        `json:"kind"` // "plugin" | "marketplace"
	Name     string        `json:"name,omitempty"`
	Plugins  []PluginEntry `json:"plugins,omitempty"`
	Location               // file_path = the .json path
}

// PluginEntry is one entry in a marketplace.json plugins[] array.
type PluginEntry struct {
	Name   string `json:"name"`
	Source string `json:"source,omitempty"`
}

// PermissionRule is one parsed entry from .claude/settings.json permissions
// lists. Raw preserves the original string for finding attribution; Tool and
// Pattern carry the parsed grammar.
type PermissionRule struct {
	Tool    string `json:"tool"`              // "Bash" | "Read" | "Edit" | "WebFetch" | "MCP" | "Agent"
	Pattern string `json:"pattern,omitempty"` // empty for bare "Bash", "npm run *" for "Bash(npm run *)"
	Raw     string `json:"raw"`
	Line    int    `json:"line"` // 1-indexed line of this rule's string literal in settings.json
}

// ToolGrant is one parsed entry from a markdown agent's `tools:` or
// `allowed-tools:` frontmatter list. It reuses the settings.json permission
// grammar (see ParsePermissionRule): a bare tool ("Read"), a parametered tool
// ("Bash(npm run *)", "Agent(worker, researcher)"), or an MCP tool reference
// ("mcp__server__tool", parsed as Tool="MCP"). Raw preserves the original
// token verbatim for attribution.
type ToolGrant struct {
	Tool    string `json:"tool"`
	Pattern string `json:"pattern,omitempty"`
	Raw     string `json:"raw"`
}

// ClaudePermissions is the parsed permissions block.
type ClaudePermissions struct {
	Allow []PermissionRule `json:"allow,omitempty"`
	Deny  []PermissionRule `json:"deny,omitempty"`
	Ask   []PermissionRule `json:"ask,omitempty"`
}

// ClaudeSettings is one parsed .claude/settings.json (or settings.local.json).
type ClaudeSettings struct {
	Location                          // file_path / start_line / end_line (flat in JSON via anonymous embed)
	Permissions     ClaudePermissions `json:"permissions"`
	DefaultMode     string            `json:"default_mode,omitempty"`
	AdditionalDirs  []string          `json:"additional_directories,omitempty"`
	HasEnvBlock     bool              `json:"has_env_block"`
	HasHooks        bool              `json:"has_hooks"`
	HasSandboxBlock bool              `json:"has_sandbox_block"`
	// EnableAllProjectMcpServers is the enableAllProjectMcpServers value (nil =
	// key absent); EnabledMcpjsonServers is enabledMcpjsonServers. Either one
	// auto-approves the repo's own .mcp.json servers without a trust prompt.
	EnableAllProjectMcpServers *bool    `json:"enable_all_project_mcp_servers,omitempty"`
	EnabledMcpjsonServers      []string `json:"enabled_mcpjson_servers,omitempty"`
}

// ConfigHit is one pre-trust config finding site. Reason is a short, fixed
// description built from key NAMES and command text only — never an env value.
type ConfigHit struct {
	Location
	Reason string `json:"reason"`
}

// ProjectConfigFacts are the typed facts behind the agent_config rules
// (AGCFG-004..007, 014, MCPCFG-002..005). Each slice is sorted by path, line, reason.
type ProjectConfigFacts struct {
	MCPAutoEnable     []ConfigHit `json:"mcp_auto_enable,omitempty"`     // AGCFG-004
	RiskyHooks        []ConfigHit `json:"risky_hooks,omitempty"`         // AGCFG-005
	TrustOverrideEnv  []ConfigHit `json:"trust_override_env,omitempty"`  // AGCFG-006
	EditorAutoApprove []ConfigHit `json:"editor_auto_approve,omitempty"` // AGCFG-007
	LocalMCPLaunch    []ConfigHit `json:"local_mcp_launch,omitempty"`    // MCPCFG-002
	// UnpinnedMCPLaunch is a server started by a package runner (npx, bunx,
	// pnpm dlx, uvx, uv tool run, pipx run, docker run) on a package or image
	// with no exact version or digest. Disjoint from LocalMCPLaunch. MCPCFG-003.
	UnpinnedMCPLaunch []ConfigHit `json:"unpinned_mcp_launch,omitempty"`
	// UnscopedMCPCredential is a server started with a credential and none of the
	// scope options its own documentation offers: the GitHub MCP server with a
	// personal access token and no read-only or toolset option, the deprecated
	// npm GitHub package (which has none) with a token, the Supabase server with
	// neither --read-only nor --project-ref, or an env key named for a
	// service_role credential. MCPCFG-004.
	UnscopedMCPCredential []ConfigHit `json:"unscoped_mcp_credential,omitempty"`
	// PlainHTTPMCPServer is a remote server URL (url or httpUrl) with the http
	// scheme and a host that is not loopback. MCPCFG-005.
	PlainHTTPMCPServer []ConfigHit `json:"plain_http_mcp_server,omitempty"`
	// HardcodedMCPCredential is a literal credential on an outbound MCP or tool connection: a
	// credential header with a literal value on a remote server entry of an MCP client config, or in
	// Python and TypeScript source (a header dict entry, a header assignment, fastmcp bearer
	// options). The value is never stored. AGCFG-024.
	HardcodedMCPCredential []ConfigHit `json:"hardcoded_mcp_credential,omitempty"`
	// CodexRiskyHooks is kept apart from RiskyHooks on purpose: Codex skips a
	// project hook until the user reviews and trusts it, so AGCFG-005's "runs
	// before trust" claim does not hold for it. AGCFG-008 reads this list.
	CodexRiskyHooks []ConfigHit `json:"codex_risky_hooks,omitempty"`
	// HiddenAgentText is invisible or direction-overriding text found in an
	// agent guidance file (AGENTS.md). AGCFG-009 reads this list.
	HiddenAgentText []ConfigHit `json:"hidden_agent_text,omitempty"`
	// HiddenHarnessText is the same check over the guidance files of a staged
	// OpenCode harness tree (systemprompt.md, guardrails.md, ...). AGCFG-010 reads
	// this list; AGCFG-009 keeps reading HiddenAgentText only.
	HiddenHarnessText []ConfigHit `json:"hidden_harness_text,omitempty"`
	// UserContentFetchAllow is a WebFetch allow rule in .claude/settings*.json
	// that covers a host serving user-published content, not cancelled by a
	// deny or ask rule in the same .claude/ folder. AGCFG-011 reads this list.
	UserContentFetchAllow []ConfigHit `json:"user_content_fetch_allow,omitempty"`
	// HiddenGuidanceText is the same check over the guidance files AGCFG-009 and
	// AGCFG-010 do not read: CLAUDE.md, GEMINI.md, Cursor .mdc rules, Windsurf and
	// Devin rules, and the GitHub Copilot instruction files (AGCFG-013).
	HiddenGuidanceText []ConfigHit `json:"hidden_guidance_text,omitempty"`
	// GuidanceSentences are the sentences of every guidance file AGCFG-022 reads
	// (AGENTS.md, CLAUDE.md, GEMINI.md, Cursor .mdc rules, Windsurf and Devin
	// rules, the GitHub Copilot instruction files), lowercased, with the line each
	// starts on. Kept off the JSON report: it is the matcher's input, not a finding.
	GuidanceSentences []GuidanceSentence `json:"-"`
	// GuidanceInstall is an install command or package-index setting in a guidance
	// file that names a package no dependency manifest declares, or a package index
	// other than the ecosystem default (AGCFG-023).
	GuidanceInstall []ConfigHit `json:"guidance_unverified_install,omitempty"`
	// ExecCapableAllow is a Bash allow rule in .claude/settings*.json that ends
	// in a trailing wildcard on a bare git, xargs or npx command, not cancelled by
	// a bare-prefix deny or ask rule in the same .claude/ folder. AGCFG-012 reads
	// this list.
	ExecCapableAllow []ConfigHit `json:"exec_capable_allow,omitempty"`
	// ModelEndpointOverride is an ANTHROPIC_BASE_URL entry in the env block of
	// .claude/settings*.json whose URL host is neither api.anthropic.com nor a
	// loopback address. The host is reduced to that class inside
	// modelEndpointClass and never stored. AGCFG-014 reads this list.
	ModelEndpointOverride []ConfigHit `json:"model_endpoint_override,omitempty"`
	// ClientEndpointOverride is a baseURL in a provider entry of the repo-root opencode.json or
	// opencode.jsonc whose host is outside the pack's known model providers and local addresses. The
	// host is reduced to that class inside clientEndpointClass and never stored. AGCFG-025 reads it.
	ClientEndpointOverride []ConfigHit `json:"client_endpoint_override,omitempty"`
	// GuidanceUnenforced is a sentence of CLAUDE.md or AGENTS.md that forbids an action from a fixed
	// list when no deny or ask rule and no PreToolUse hook in the committed Claude Code settings covers
	// it. AGCFG-026 reads it.
	GuidanceUnenforced []ConfigHit `json:"guidance_unenforced,omitempty"`
	// SandboxCredentialReopen is an entry of sandbox.filesystem.allowWrite or permissions.additionalDirectories
	// in a committed Claude Code settings file that is, or lies above or inside, a credential location the
	// sandbox hides by default. AGCFG-028 reads it.
	SandboxCredentialReopen []ConfigHit `json:"sandbox_credential_reopen,omitempty"`
	// HTTPHookOutsideSandboxAllowlist is an http hook on PreToolUse or PermissionRequest in a settings file
	// with sandbox.enabled true whose host is not in sandbox.network.allowedDomains and whose onFailure is
	// not "block". AGCFG-029 reads it.
	HTTPHookOutsideSandboxAllowlist []ConfigHit `json:"http_hook_outside_sandbox_allowlist,omitempty"`
	// AIOSandboxPublished is a Docker Compose service or docker run command that runs the AIO Sandbox image
	// and publishes its port 8080 on all host interfaces. AGSRV-005 reads it.
	AIOSandboxPublished []ConfigHit `json:"aio_sandbox_published,omitempty"`
	// GuardHookFailsOpen is a PreToolUse or PermissionRequest hook in a committed Claude Code settings file,
	// on a matcher that covers a shell, a file-write tool or an MCP tool, with no onFailure of block, that
	// AGCFG-029 does not report. AGCFG-030 reads it.
	GuardHookFailsOpen []ConfigHit `json:"guard_hook_fails_open,omitempty"`
	// HookScriptBroken is a guard hook that runs a repo-relative script that is not in the repo (Claude Code
	// settings with onFailure not block, or .codex/hooks.json) or a Codex matcher that holds a comma.
	// AGCFG-031 reads it.
	HookScriptBroken []ConfigHit `json:"hook_script_broken,omitempty"`
	// CircleCIMCPNoAuth is a compose service, Kubernetes container, Dockerfile, script or .env that runs the
	// CircleCI MCP server on the remote transport with REQUIRE_REQUEST_TOKEN false on a non-loopback bind.
	// AGSRV-006 reads it.
	CircleCIMCPNoAuth []ConfigHit `json:"circleci_mcp_no_auth,omitempty"`
	// ClaudeOtelContentCapture is a workflow step that runs Claude Code, or Agent SDK options env, that turns
	// on an OTEL_LOG_* content variable and names an OTLP exporter. OBS-018 reads it.
	ClaudeOtelContentCapture []ConfigHit `json:"claude_otel_content_capture,omitempty"`
	// ViteExposedAffected is a place that starts the Vite dev server on all interfaces in a repo that holds
	// coding-agent config, with a lockfile that resolves vite or vite-plus to an affected version.
	// AGSRV-007 reads it.
	ViteExposedAffected []ConfigHit `json:"vite_exposed_affected,omitempty"`
	// ManagedMCPSkillsNoRule is a committed managed-settings.json that sets disableDirectMcpSkills to false
	// with no ask or deny rule for MCP skills. AGCFG-032 reads it.
	ManagedMCPSkillsNoRule []ConfigHit `json:"managed_mcp_skills_no_rule,omitempty"`
	// FrontmcpVercelBuildAffected is a frontmcp build for the vercel target with frontmcp resolved to
	// 0.6.3 up to 1.15.4. MCP-233 reads it.
	FrontmcpVercelBuildAffected []ConfigHit `json:"frontmcp_vercel_build_affected,omitempty"`
	// OtelExporterCredential is a credential written into an OTLP exporter endpoint (user:password@) or
	// headers value in committed agent settings, a Claude Code workflow step or Agent SDK options env.
	// AGCFG-033 reads it.
	OtelExporterCredential []ConfigHit `json:"otel_exporter_credential,omitempty"`
	// EditorWorkspaceTrustOverride is a .vscode/settings.json that sets a workspace-trust preference
	// (AGCFG-035).
	EditorWorkspaceTrustOverride []ConfigHit `json:"editor_workspace_trust_override,omitempty"`
	// AgentSDKSandboxDropped is a ClaudeAgentOptions call whose settings sandbox rules the sandbox option
	// replaces on claude-agent-sdk before 0.2.191 (CSDK-210).
	AgentSDKSandboxDropped []ConfigHit `json:"agent_sdk_sandbox_dropped,omitempty"`
	// ScriptAgentBypass is a package.json lifecycle script, a .husky hook line or a
	// JS/TS process-spawn call that starts claude, gemini, codex, aider or "q chat"
	// with a flag its vendor documents as turning off approvals or the sandbox. The
	// Reason names the binary and flag only. AGCFG-015 reads this list.
	ScriptAgentBypass []ConfigHit `json:"script_agent_bypass,omitempty"`
	// AllowAllBash is a bare Bash or Bash(*) entry in permissions.allow of
	// .claude/settings*.json that no bare Bash or Bash(*) deny or ask rule in the
	// same .claude/ folder cancels. AGCFG-016 reads this list.
	AllowAllBash []ConfigHit `json:"allow_all_bash,omitempty"`
	// AnyOriginServer is a committed setting that lets any browser origin call a
	// Google ADK server: the adk.web.cors.origins key in Spring configuration, an
	// allow_origins argument of get_fast_api_app or allowOrigins option of
	// AdkApiServer, or an --allow_origins option of adk web / adk api_server, with
	// a * entry. AGSRV-001 reads this list.
	AnyOriginServer []ConfigHit `json:"any_origin_server,omitempty"`
	// AgentServerNoKey is a Docker Compose service or docker run command that runs
	// the OpenHands agent server image, publishes its port on all host interfaces
	// and sets no session API key name. AGSRV-002 reads this list.
	AgentServerNoKey []ConfigHit `json:"agent_server_no_key,omitempty"`
	// UnscopedAllow is a permissions.allow entry in .claude/settings*.json that
	// is a python, python3, node, bash, sh, curl or wget prefix with a trailing
	// wildcard, a bare WebFetch, a bare or (*) Edit or Write, or a whole-server
	// mcp__ entry, not cancelled by a deny or ask rule of the same shape in the
	// same .claude/ folder. AGCFG-017 reads this list.
	UnscopedAllow []ConfigHit `json:"unscoped_allow,omitempty"`
	// OutsideProjectFileAllow is a permissions.allow entry in .claude/settings*.json for Read or Edit
	// whose path is anchored outside the project: a "//" absolute path, "~" or a "~/" home path. A
	// deny or ask rule with the same tool and path in the same .claude/ folder cancels it. AGCFG-027
	// reads this list.
	OutsideProjectFileAllow []ConfigHit `json:"outside_project_file_allow,omitempty"`
	// LocalSettingsCommitted is a .claude/settings.local.json in the scanned tree
	// that no .gitignore in the tree ignores. AGCFG-018 reads this list.
	LocalSettingsCommitted []ConfigHit `json:"local_settings_committed,omitempty"`
	// DeprecatedMCPLaunch is a server started by a package runner on a package
	// that the modelcontextprotocol/servers README lists as archived. MCPCFG-006.
	DeprecatedMCPLaunch []ConfigHit `json:"deprecated_mcp_launch,omitempty"`
	// CodeLoadingMCPEnv is a server entry in a JSON MCP client config whose env map sets a variable
	// that loads code (NODE_OPTIONS with a loader option, LD_PRELOAD, PYTHONPATH and similar). The
	// Reason names the variable only, never its value. MCPCFG-007.
	CodeLoadingMCPEnv []ConfigHit `json:"code_loading_mcp_env,omitempty"`
	// AgentPRSelfApproval is a command line in agent-invocable code that runs gh pr review
	// with --approve (or -a), or gh pr merge with --admin: a skill's SKILL.md code block or
	// bundled script, a slash command's code block, a Claude Code hook command, or a shell
	// script under .claude/. The Reason names the surface and the command only. CI-006
	// reads this list.
	AgentPRSelfApproval []ConfigHit `json:"agent_pr_self_approval,omitempty"`
}

// ClaudeAgentOptionsDef is one ClaudeAgentOptions(...) construction discovered
// in code (claude-agent-sdk). It carries the constructor kwargs so repo-scope
// rules can inspect session-level configuration — notably permission_mode,
// which is the session-wide analogue of .claude/settings.json's defaultMode and
// the place most apps actually set a permission bypass. Kwargs is an in-memory
// carrier (not serialized); Opaque is true when the call used **unpacking that
// makes the kwarg set untrustworthy.
type ClaudeAgentOptionsDef struct {
	Location
	Kwargs *KwargTree `json:"-"`
	Opaque bool       `json:"opaque,omitempty"`
}

// AgentRunCallDef is one execution call discovered in code that actually runs
// an agent: a Runner.run/run_sync/run_streamed call (OpenAI Agents SDK) or an
// <agent>.run/run_sync/run_stream call (Pydantic AI), a Runner.run/run_async
// call resolved to its agent (Google ADK), or an initiate_chat/run-family call
// (AutoGen / AG2), or an invoke/stream-family call on a compiled LangGraph
// graph or prebuilt LangGraph agent (LangChain). Execution limits like
// max_turns or usage_limits are set at this call site, not at the agent's
// constructor — ClaudeAgentOptionsDef-style construction-site capture can't
// see them. AgentVarName is the resolved identifier naming the agent this
// call runs (the first positional arg for Runner.run, the method receiver for
// <agent>.run), so agent-scope rules can correlate a specific AgentDef (by
// same-file FilePath+VarName) against the call that executes it. Kwargs is an
// in-memory carrier (not serialized); Opaque is true when the call used **
// unpacking that makes the kwarg set untrustworthy.
type AgentRunCallDef struct {
	Location
	SDK          SDK        `json:"sdk"`
	Callee       string     `json:"callee"` // raw callee text, e.g. "Runner.run", "agent.run_sync"
	AgentVarName string     `json:"-"`
	Kwargs       *KwargTree `json:"-"`
	Opaque       bool       `json:"opaque,omitempty"`
	// WallClockTimeoutWrapped is true when the call sits structurally inside an
	// asyncio.wait_for(...) argument or an asyncio.timeout / anyio.move_on_after /
	// anyio.fail_after `with` block. max_turns / usage_limits bound step count
	// and token spend but not how long one step can block; this is the only
	// wall-clock bound discovery can see. In-memory only.
	WallClockTimeoutWrapped bool `json:"-"`
	// ServerReachable is non-nil when the call is reachable from a server
	// entrypoint (HTTP route / worker task) within the v1 one-hop-per-edge
	// limits documented on analysis.ApplyEntrypointReachability. In-memory
	// only; read by the agent_server_reachable predicate (LC-116).
	ServerReachable *EntrypointRef `json:"-"`
	// AgentFilePath is the file that defines the agent this call runs, when it
	// was resolved across files (LangGraph: `from graph import app` then
	// app.invoke(...)). Empty means the agent is defined in the call's own file.
	// In-memory only.
	AgentFilePath string `json:"-"`
}

// EntrypointKind classifies a server entrypoint.
type EntrypointKind string

const (
	EntrypointHTTP   EntrypointKind = "http"
	EntrypointWorker EntrypointKind = "worker"
)

// EntrypointDef is a function that a server framework invokes on behalf of an
// external request or job: a FastAPI / Flask route handler, a Celery task or a
// Dramatiq actor. It is a fact only; see analysis.DiscoverEntrypoints. Location
// is the function definition (not the decorator).
type EntrypointDef struct {
	Location
	Kind      EntrypointKind `json:"kind"`
	Framework string         `json:"framework"`       // fastapi | flask | celery | dramatiq
	Route     string         `json:"route,omitempty"` // first positional string literal of the decorator, else ""
	FuncName  string         `json:"func_name"`
}

// EntrypointRef records which entrypoint reaches an agent run call and how.
type EntrypointRef struct {
	FilePath  string         `json:"file_path"`
	Line      int            `json:"start_line"`
	FuncName  string         `json:"func_name"`
	Kind      EntrypointKind `json:"kind"`
	Framework string         `json:"framework"`
	Via       string         `json:"via"` // "direct" | "same_file" | "import"
}

// GuidanceSentence is one sentence of an agent guidance file. Text is lowercased;
// Raw keeps the original case for the install check.
type GuidanceSentence struct {
	File string
	Line int
	Text string
	Raw  string
}
