// Package models holds the typed values that cross module boundaries.
//
// Discipline: anything passed from ingestion → analysis → review
// lives here, not as ad-hoc maps. JSON tags are present because ScanResult is
// emitted for CI piping (--format json).
package models

// Scope classifies a rule by the kind of entity it fires against.
type Scope string

const (
	ScopeTool     Scope = "tool"
	ScopeAgent    Scope = "agent"
	ScopeRepo     Scope = "repo"
	ScopeSubagent Scope = "subagent"
	ScopeSkill    Scope = "skill"
	// ScopeSlashCommand fires per .claude/commands/*.md slash command.
	ScopeSlashCommand Scope = "slash_command"
)

// AllScopes is every rule scope this build recognizes, in a stable order. Single
// source of truth: ValidScope checks against it and the capability descriptor
// (trustabl capabilities) lists it. Mirrors AllLanguages / AllCategories.
var AllScopes = []Scope{ScopeTool, ScopeAgent, ScopeRepo, ScopeSubagent, ScopeSkill, ScopeSlashCommand}

// ValidScope reports whether s is a known scope value.
func ValidScope(s Scope) bool {
	for _, k := range AllScopes {
		if s == k {
			return true
		}
	}
	return false
}

type Severity string

const (
	SeverityInfo     Severity = "info"
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

// SeverityWeight maps a severity to a numeric weight for scoring. Tweak in
// scoring.go, not here, if the curve needs adjustment.
func SeverityWeight(s Severity) float64 {
	switch s {
	case SeverityCritical:
		return 1.0
	case SeverityHigh:
		return 0.7
	case SeverityMedium:
		return 0.4
	case SeverityLow:
		return 0.15
	default:
		return 0.05
	}
}

// DetectorCategory maps to the two AutoFix categories in architecture §0.
type DetectorCategory string

const (
	CategoryClaudeSDK  DetectorCategory = "claude_sdk"
	CategoryOpenAISDK  DetectorCategory = "openai_sdk"
	CategoryOpenShell  DetectorCategory = "openshell"
	CategoryGoogleADK  DetectorCategory = "google_adk"
	CategoryMCP        DetectorCategory = "mcp"
	CategoryLangChain  DetectorCategory = "langchain"
	CategoryCrewAI     DetectorCategory = "crewai"
	CategoryPydanticAI DetectorCategory = "pydantic_ai"
	CategoryVercelAI   DetectorCategory = "vercel_ai"
	CategoryAutoGen    DetectorCategory = "autogen"
	// CategoryClaudeSkill covers Claude Code Agent Skills (SKILL.md). Skills are
	// not an SDK import, so this category is loaded unconditionally (like
	// openshell) rather than gated on SDKsDetected.
	CategoryClaudeSkill DetectorCategory = "claude_skill"
	// CategoryObservability covers cross-SDK observability quality rules
	// (OBS-*). Unlike the SDK categories it is not gated on one SDK: its rules
	// list every SDK token in applies_to because their text is vendor-framed
	// (Langfuse, OpenTelemetry) rather than SDK-framed.
	CategoryObservability DetectorCategory = "observability"
	// CategoryRawLLMSDK covers rules about raw provider-client usage (the bare
	// `anthropic` / `openai` Python SDKs driving a hand-written tool loop), which
	// is NOT an agent-framework SDK and has no SDK enum entry. Like observability
	// it loads unconditionally; each rule's own predicate does the real gating.
	CategoryRawLLMSDK DetectorCategory = "raw_llm_sdk"
	// CategoryAgentConfig covers harness config committed to a repo that runs
	// code or grants authority before the user trusts the folder (AGCFG-*,
	// MCPCFG-*). Not an SDK; loads unconditionally, the rule predicate gates.
	CategoryAgentConfig DetectorCategory = "agent_config"
	// CategoryCI covers coding agents run from GitHub Actions workflows on
	// events any GitHub user can cause (CI-*). Not an SDK; loads
	// unconditionally, the rule predicate gates.
	CategoryCI DetectorCategory = "ci"
	// CategoryAgentServer covers how a server the repo runs for an agent is
	// exposed to browsers and networks (AGSRV-*). Not an SDK; loads
	// unconditionally, the rule predicate gates.
	CategoryAgentServer DetectorCategory = "agent_server"
)

// display order. It is the single source of truth for category membership:
// ValidCategory checks against it, the CLI's --detectors flag derives its help
// text and validation error from it, and the capability descriptor (trustabl
// capabilities) lists it (so none drift as coverage lands). New SDK categories
// are added here as coverage lands.
var AllCategories = []DetectorCategory{
	CategoryClaudeSDK, CategoryOpenAISDK, CategoryOpenShell, CategoryGoogleADK,
	CategoryMCP, CategoryLangChain, CategoryCrewAI, CategoryPydanticAI,
	CategoryVercelAI, CategoryAutoGen, CategoryClaudeSkill, CategoryObservability,
	CategoryRawLLMSDK, CategoryAgentConfig, CategoryCI, CategoryAgentServer,
}

// ValidCategory reports whether c is a category this build recognizes. The rule
// loader skips packs with an unrecognized category leniently at runtime
// (forward-compat: a newer rules release must not block an older binary from
// scanning the SDKs it knows) and rejects them in strict (authoring/CI) mode so
// a typo'd category is caught.
func ValidCategory(c DetectorCategory) bool {
	for _, k := range AllCategories {
		if c == k {
			return true
		}
	}
	return false
}

// ToolKind drives detector applicability.
type ToolKind string

const (
	KindClaudeSDKTool   ToolKind = "claude_sdk_tool"
	KindOpenAITool      ToolKind = "openai_tool" // OpenAI Agents SDK @function_tool
	KindMCPTool         ToolKind = "mcp_tool"
	KindShellInvocation ToolKind = "shell_invocation"
	KindUnknown         ToolKind = "unknown"
	KindADKFunctionTool ToolKind = "adk_function_tool"
	// KindLangChainTool is a LangChain / LangGraph tool: the @tool decorator,
	// a StructuredTool/Tool factory or constructor (Python), or the tool()
	// factory / DynamicStructuredTool / DynamicTool (TypeScript). Discovery is
	// import-gated so it does not collide with the Claude-SDK @tool / tool()
	// shapes that share the same callee name.
	KindLangChainTool  ToolKind = "langchain_tool"
	KindCrewAITool     ToolKind = "crewai_tool"
	KindPydanticAITool ToolKind = "pydantic_ai_tool"
	KindVercelAITool   ToolKind = "vercel_ai_tool"
	KindAutoGenTool    ToolKind = "autogen_tool"
	// KindStrandsTool is a Strands Agents SDK tool: a function decorated with
	// the `tool` the `strands` package exports. Import-gated like the other
	// `@tool` SDKs.
	KindStrandsTool ToolKind = "strands_tool"
	// KindSmolagentsTool is a Hugging Face smolagents tool: a function decorated
	// with the `tool` the smolagents package exports, or the forward method of a
	// class that subclasses its `Tool`. Import-gated. No rule pack targets it yet.
	KindSmolagentsTool ToolKind = "smolagents_tool"
	// KindLangGraphNode is a plain function registered as a LangGraph graph node
	// via <builder>.add_node(name, func) / add_node(func). It is not a @tool —
	// no tool-discovery pass sees it — but it runs automatically on every graph
	// visit with no tool-call boundary, so the tool-scope body predicates are
	// applied to it. Discovered by DiscoverLangGraphNodes.
	KindLangGraphNode ToolKind = "langgraph_node"
)

// Language identifies the source language of a discovered tool. Rules
// declare a language too, and a rule only applies to a tool of the matching
// language. Empty string is treated as "python" by the loader for
// backwards compatibility.
type Language string

const (
	LanguagePython     Language = "python"
	LanguageTypeScript Language = "typescript"
	LanguageJavaScript Language = "javascript"
	LanguageGo         Language = "go"
	LanguageCSharp     Language = "csharp"
	LanguagePHP        Language = "php"
	LanguageRust       Language = "rust"
)

// IsTSOrJS reports whether l is in the TypeScript/JavaScript family. The two
// share the tree-sitter grammar (the tsx parser parses plain JS), every
// discovery pass, and the discovery-computed body facts — so JavaScript
// tools/agents are audited by the same rule packs and predicates as TypeScript.
// The rule language-gate and the TS-branch predicates treat the two
// interchangeably; JS-sourced defs are re-tagged LanguageJavaScript for honest
// output after edge resolution (see scanner.retagJavaScriptDefs).
func IsTSOrJS(l Language) bool {
	return l == LanguageTypeScript || l == LanguageJavaScript
}

// AllLanguages is every source language this build recognizes, in a stable
// order. It is the single source of truth for language membership: ValidLanguage
// checks against it, the strict rule loader builds its allow-list error from it,
// and the lenient (runtime) loader uses it to decide whether a rule targets a
// language this build does not understand — a forward-incompatible rule it skips
// rather than hard-failing. New languages are added here as discovery lands.
var AllLanguages = []Language{
	LanguagePython, LanguageTypeScript, LanguageJavaScript, LanguageGo,
	LanguageCSharp, LanguagePHP, LanguageRust,
}

// ValidLanguage reports whether l is a source language this build recognizes.
// Empty is NOT valid here: the loader treats an empty rule language as the
// python default separately, so this answers only "is this an explicit, known
// language". Mirrors ValidScope / ValidCategory.
func ValidLanguage(l Language) bool {
	for _, k := range AllLanguages {
		if l == k {
			return true
		}
	}
	return false
}

// ToolDef is one discovered surface that an agent can invoke at runtime.
// Mirrors the Tool Discovery node in architecture §2.
type ToolDef struct {
	Name           string   `json:"name"`
	VarName        string   `json:"var_name,omitempty"` // const-binding name (TS); empty for Python where Name and binding name coincide
	Kind           ToolKind `json:"kind"`
	Language       Language `json:"language"`
	Location                // file_path / start_line / end_line (flat in JSON via anonymous embed)
	Description    string   `json:"description,omitempty"`
	HasTypedParams bool     `json:"has_typed_params"`
	ParamNames     []string `json:"param_names,omitempty"`
	// InputKeys are the keys of a Claude Agent SDK Python tool's input schema
	// (the third argument of @tool(name, description, schema)). The handler
	// takes one args dict, so these are the model-facing argument names; kept
	// apart from ParamNames, which the CSDK rules read as the signature.
	InputKeys []string          `json:"input_keys,omitempty"`
	Facts     map[string]string `json:"facts,omitempty"`
	Config    map[string]string `json:"config,omitempty"` // decorator kwargs
	// Effects lists why a tool is judged to have a consequential effect: "named" (its name
	// starts with a send, pay, delete or deploy verb), "shell", "code_exec" or "file_write"
	// (its body shows one). BodyGates lists the approval calls its body makes
	// ("interrupt", "request_confirmation", "ApprovalRequired"). Both are set by
	// rules.AttachToolEffects after discovery, are empty for a tool under a test path, and
	// stay off the JSON report. OAI-212, LC-206, ADK-204 and PYD-204 read them.
	Effects   []string `json:"-"`
	BodyGates []string `json:"-"`
	// TaintFlows are the one-function flows from a tool parameter to a sink
	// that the taint pass found in the handler body. Empty for a tool with no
	// flow, so scan output for such tools is unchanged.
	TaintFlows []TaintFlow `json:"taint_flows,omitempty"`
}

// SourceKind names where a tainted value came from. Batch 6 had one kind
// (param); batch 7 adds three. The enum exists so a source kind needs no
// redesign of TaintFlow.
type SourceKind string

// SourceParam is a parameter of the tool function (or an input-schema key
// read from a Claude Agent SDK handler's args dict).
const SourceParam SourceKind = "param"

// Source kinds added by batch 7 (schema 53). SourceSecretEnv is an environment
// variable whose literal name passes the secret-name test (analysis.IsSecretEnvName).
// SourceLLMOutput is the result of a fixed list of chat-model SDK calls.
// SourceHandlerParam is any parameter of a function, used by rules that name a
// kwarg sink (CSDK-209) rather than a tool.
const (
	SourceSecretEnv    SourceKind = "secret_env"
	SourceLLMOutput    SourceKind = "llm_output"
	SourceHandlerParam SourceKind = "handler_param"
)

// Sink classes a TaintFlow can end in.
const (
	SinkShell          = "shell"
	SinkCodeExec       = "code_exec"
	SinkFileWrite      = "file_write"
	SinkPathIO         = "path_io"
	SinkSQLExecute     = "sql_execute"
	SinkVectorFilter   = "vector_filter"
	SinkStoreNamespace = "store_namespace"
	SinkMemoryScopeKey = "memory_scope_key"
	// Sink classes added by batch 7. SinkReturnValue is a return statement of the
	// tool function, SinkLogPrint a print or stdout write, SinkMemoryWrite the
	// value argument of a memory or store write, SinkClaudeResume the resume
	// keyword of ClaudeAgentOptions.
	SinkReturnValue  = "return_value"
	SinkLogPrint     = "log_print"
	SinkMemoryWrite  = "memory_write"
	SinkClaudeResume = "claude_resume"
	// SinkReflectCall (batch 9) is a call whose target a parameter selects: getattr(obj, param)(...),
	// operator.methodcaller(param)(obj), globals()[param](...), or import_module(param).
	SinkReflectCall = "reflect_call"
	// SinkTemplateSource (static batch 17) is the template text of a Jinja-style engine:
	// jinja2.Template(src), <recv>.from_string(src) and flask.render_template_string(src).
	// from_string is matched on any receiver except a bare CamelCase name (a capitalized name with a
	// lowercase letter, such as Recipe) that is not imported from jinja2, which is taken to be a
	// class; an all-caps constant such as JINJA_ENV and a dotted receiver such as models.Recipe are
	// matched, so another object with a from_string method is still reported. Values passed to
	// .render() are not this sink.
	SinkTemplateSource = "template_source"
)

// TaintFlow is one flow from a tool parameter to a sink call inside the tool's
// own function. Via lists the source lines of the assignments the value passed
// through, in order, capped at eight.
type TaintFlow struct {
	Param      string     `json:"param"`
	SourceKind SourceKind `json:"source_kind"`
	SourceLine int        `json:"source_line"`
	SinkClass  string     `json:"sink_class"`
	SinkCallee string     `json:"sink_callee"`
	SinkLine   int        `json:"sink_line"`
	Via        []int      `json:"via,omitempty"`
}

// FactClaimUse is the ToolDef.Facts key for how a tool uses its EBTE-style
// `claim` argument (a typed ToolInvocationExplanation the model fills in with
// each call). It is stamped only on a tool that declares `claim` (a parameter,
// a Claude input-schema key, or a TypeScript parameters key) on a discovery
// path that classifies it; a tool with no claim carries no fact, so scan
// output for repos that do not use claims is unchanged.
const FactClaimUse = "claim_use"

// ClaimUse* are the values of FactClaimUse.
const (
	// ClaimUseUnused: the body never reads `claim`.
	ClaimUseUnused = "unused"
	// ClaimUsePassthrough: every read of `claim` is an argument to an output
	// call (print, a logger method, json.dumps, str, repr) or part of a return
	// value, so nothing decides on it.
	ClaimUsePassthrough = "passthrough"
	// ClaimUseChecked: at least one read of `claim` feeds something other than
	// an output call — a verifier call, a comparison, a condition.
	ClaimUseChecked = "checked"
	// ClaimUseWrapped: something outside the body may mediate the claim — a
	// decorator besides the one that registers the tool, or (OpenAI Agents SDK)
	// an attached tool input guardrail. Not verified.
	ClaimUseWrapped = "wrapped"
)

// ComponentKind labels the type of an agent component the normalizer found
// outside of the tool function itself. Components are surfaced for context
// and for future detection passes; today's rule engine only fires against
// ToolDef, not against AgentComponent.
type ComponentKind string

const (
	ComponentMCPConfig             ComponentKind = "mcp_config"
	ComponentClaudeMd              ComponentKind = "claude_md"
	ComponentAgentsMd              ComponentKind = "agents_md" // AGENTS.md — vendor-neutral agent-guidance doc
	ComponentClaudeSettings        ComponentKind = "claude_settings"
	ComponentSubagent              ComponentKind = "subagent"
	ComponentSlashCommand          ComponentKind = "slash_command"
	ComponentHookScript            ComponentKind = "hook_script"
	ComponentSandboxPolicy         ComponentKind = "sandbox_policy"
	ComponentSystemPrompt          ComponentKind = "system_prompt"
	ComponentDependencyManifest    ComponentKind = "dependency_manifest"
	ComponentClaudeAgentDefinition ComponentKind = "claude_agent_definition" // Python file using AgentDefinition
	ComponentSkill                 ComponentKind = "skill"
	ComponentPluginManifest        ComponentKind = "plugin_manifest"
	// Harness config files that can run code or grant authority before the user
	// trusts the folder (category agent_config). Surfaced as components so the
	// pre-auth surface is visible; the facts are parsed by DiscoverProjectConfig.
	ComponentGeminiSettings ComponentKind = "gemini_settings" // .gemini/settings.json
	ComponentEditorSettings ComponentKind = "editor_settings" // .vscode/settings.json, .cursor/*.json (not mcp.json)
	ComponentAgentEnvFile   ComponentKind = "agent_env_file"  // .gemini/.env, root .env (key names only are ever read)
	ComponentCodexConfig    ComponentKind = "codex_config"    // .codex/config.toml
	// Codex and OpenCode harness files: inventoried so a scan reports them, but no
	// rule judges their content yet (an empty findings list on them is not a pass).
	ComponentCodexHooks     ComponentKind = "codex_hooks"     // .codex/hooks.json
	ComponentOpencodePlugin ComponentKind = "opencode_plugin" // .opencode/plugin(s)/*.{ts,js,mjs}
	ComponentOpencodeAgent  ComponentKind = "opencode_agent"  // .opencode/agent(s)/*.md, sub_agents/<name>/AGENT.md in a staged tree
	// Guidance files of a staged OpenCode harness tree (systemprompt.md,
	// guardrails.md, LongTermMEMORY.md, tool_descriptions/*.md), recognised only
	// when systemprompt.md and guardrails.md sit side by side.
	ComponentHarnessGuidance ComponentKind = "harness_guidance"
	// ComponentGitHubWorkflow is a workflow file directly under the repo-root
	// .github/workflows/ (category ci); parsed by DiscoverCIWorkflows.
	ComponentGitHubWorkflow ComponentKind = "github_workflow"
	// Agent guidance files read by the hidden-text rule AGCFG-013 (category
	// agent_config). Each is a distinct kind; none reuses claude_md or agents_md.
	ComponentGeminiMd           ComponentKind = "gemini_md"           // GEMINI.md at any depth
	ComponentCursorRule         ComponentKind = "cursor_rule"         // .cursor/rules/**/*.mdc at the repo root
	ComponentWindsurfRule       ComponentKind = "windsurf_rule"       // .windsurfrules, .windsurf/rules/*.md, .devin/rules/*.md at the repo root
	ComponentCopilotInstruction ComponentKind = "copilot_instruction" // .github/copilot-instructions.md, .github/instructions/**/*.instructions.md
)

// AgentComponent is a non-tool agent-related artifact discovered during
// normalization: an MCP config, CLAUDE.md, hook script, sandbox policy,
// dependency manifest, etc. These are surfaced in ScanManifest.Components
// so users see the full agent surface, even though detection rules currently
// only run against tools.
type AgentComponent struct {
	Kind     ComponentKind `json:"kind"`
	Path     string        `json:"path"`               // relative to repo root
	Language Language      `json:"language,omitempty"` // for code components only; empty for configs / prompts
	Note     string        `json:"note,omitempty"`     // human-readable hint, e.g. "3 tools registered"
}

// SurfaceOrigin classifies where a finding's file lives on the
// production-vs-test axis. The zero value (empty string) is production code —
// the common case stays unmarked so existing JSON consumers see no change.
// Set by internal/pathclass.Classify from the finding's FilePath; see that
// package for the path-shape rules. Consumed by scanner.Run to exclude
// test-origin findings from Surfaces/OverallScore/ProjectedScores, and by
// cmd/trustabl's exitCode to exclude them from the CI gate, both only when
// --include-test-paths is not set. Findings are never dropped for this — the
// tag only changes whether a finding is scored/gated, never whether it is
// reported.
type SurfaceOrigin string

const (
	// OriginTest marks a finding whose file matched a test-path pattern
	// (a tests/ directory, a test_*.py / *_test.go / *.spec.ts filename, …).
	OriginTest SurfaceOrigin = "test"
)

// Finding is one detector hit on one surface (tool, agent, subagent, or repo).
type Finding struct {
	RuleID   string           `json:"rule_id"`
	Category DetectorCategory `json:"category"`
	Scope    Scope            `json:"scope"` // tool|agent|subagent|repo; empty for META findings
	Severity Severity         `json:"severity"`
	ToolName string           `json:"tool_name"`
	FilePath string           `json:"file_path"`
	// StartLine/EndLine are the 1-indexed inclusive line range of the entity the
	// finding fired on (a tool, agent, skill, subagent, or a declared dependency).
	// A single-line entity sets EndLine == StartLine. Both are 0 for repo-scope
	// findings that have no source location. Mirrors models.Location.
	StartLine    int     `json:"start_line"`
	EndLine      int     `json:"end_line"`
	Title        string  `json:"title"`
	Explanation  string  `json:"explanation"` // "show your work" per doc §7
	SuggestedFix string  `json:"suggested_fix"`
	Confidence   float64 `json:"confidence"` // 0..1
	// Origin is "" for production code and OriginTest for a finding whose
	// FilePath matched a test-path pattern. See SurfaceOrigin.
	Origin SurfaceOrigin `json:"origin,omitempty"`
}

// SurfaceReadiness is the readiness score for one analyzable surface — a single
// tool, agent, or subagent, or the repo as a whole. Kind names which; Name is
// empty for the repo surface. Identity is (Kind, FilePath, Name) so same-named
// surfaces across files stay distinct.
type SurfaceReadiness struct {
	Kind             Scope   `json:"kind"`      // tool|agent|subagent|repo
	Name             string  `json:"name"`      // "" for the repo surface
	FilePath         string  `json:"file_path"` // distinguishes same-named surfaces across files
	Score            float64 `json:"score"`     // 0..1
	FindingCount     int     `json:"finding_count"`
	WeightedSeverity float64 `json:"weighted_severity"`
}

// ProjectedScores are overall-score projections after resolving findings up to
// and including each severity tier, cumulatively. Each value is the real
// overall score (see analysis.Score) recomputed with the remaining findings —
// an ESTIMATE, not a re-scan: it assumes each resolved finding is removed
// cleanly and introduces nothing new. Values are in [0,1] and non-decreasing
// from FixCritical → FixAll. Single source of truth for the "headroom" ladder;
// consumers (e.g. the GitHub Action) must not recompute scoring.
type ProjectedScores struct {
	FixCritical float64 `json:"fix_critical"` // resolve all critical findings
	FixHigh     float64 `json:"fix_high"`     // + all high
	FixMedium   float64 `json:"fix_medium"`   // + all medium
	FixLow      float64 `json:"fix_low"`      // + all low
	FixAll      float64 `json:"fix_all"`      // + all info (everything resolved)
}

// ScanManifest is what the Normalizer produces.
type ScanManifest struct {
	RepoRoot        string   `json:"repo_root"`
	IsRemote        bool     `json:"is_remote"`
	RemoteURL       string   `json:"remote_url,omitempty"`
	PythonFiles     []string `json:"python_files"`
	TypeScriptFiles []string `json:"typescript_files,omitempty"`
	JavaScriptFiles []string `json:"javascript_files,omitempty"`
	GoFiles         []string `json:"go_files,omitempty"`
	CSharpFiles     []string `json:"csharp_files,omitempty"`
	PHPFiles        []string `json:"php_files,omitempty"`
	RustFiles       []string `json:"rust_files,omitempty"`
	YAMLFiles       []string `json:"yaml_files"`
	JSONFiles       []string `json:"json_files,omitempty"`
	MarkdownFiles   []string `json:"markdown_files,omitempty"`
	// ConfigFiles holds the non-source harness config files the walk keeps:
	// any file named .env and .codex/config.toml. Sorted.
	ConfigFiles []string `json:"config_files,omitempty"`
	// WorkflowFiles holds the GitHub Actions workflow files directly under the
	// repo-root .github/workflows/ (*.yml, *.yaml). Sorted. Kept apart from
	// YAMLFiles so no existing YAMLFiles consumer sees them.
	WorkflowFiles []string `json:"workflow_files,omitempty"`
	// HuskyFiles holds the hook files directly under a .husky/ directory (any
	// depth; the generated .husky/_ helper directory is left out). Sorted. Read by
	// AGCFG-015 only.
	HuskyFiles []string `json:"husky_files,omitempty"`
	// PropertiesFiles holds application*.properties files at any depth. Sorted.
	// Read by AGSRV-001 only.
	PropertiesFiles []string `json:"properties_files,omitempty"`
	// ServerScriptFiles holds Dockerfile*, *.dockerfile, Makefile and *.sh files at
	// any depth. Sorted. Read by AGSRV-001 and AGSRV-002 only.
	ServerScriptFiles []string `json:"server_script_files,omitempty"`
	// GuidanceFiles holds the agent guidance files the walk keeps beyond the
	// ordinary extension lists: .cursor/rules/**/*.mdc, .windsurfrules,
	// .windsurf/rules and .devin/rules *.md, .github/copilot-instructions.md and
	// .github/instructions/**/*.instructions.md, all at the repo root. Sorted.
	// Kept apart from MarkdownFiles so no existing consumer sees them.
	GuidanceFiles []string `json:"guidance_files,omitempty"`
	// CodeownersFiles holds the CODEOWNERS files GitHub reads: CODEOWNERS at the repo root,
	// .github/CODEOWNERS and docs/CODEOWNERS. Sorted. Read by CI-007 only.
	CodeownersFiles []string `json:"codeowners_files,omitempty"`
	// LockfileFiles holds yarn.lock files at any depth. Sorted. package-lock.json and pnpm-lock.yaml
	// already sit in JSONFiles and YAMLFiles. Read by AGSRV-007 and MCP-233 only.
	LockfileFiles []string `json:"lockfile_files,omitempty"`
	// DevcontainerFiles holds devcontainer.json files: .devcontainer.json, .devcontainer/devcontainer.json
	// and .devcontainer/<folder>/devcontainer.json at the repo root. Sorted. Nothing else under
	// .devcontainer/ enters the manifest. Read by AGSRV-007 only.
	DevcontainerFiles      []string         `json:"devcontainer_files,omitempty"`
	HasClaudeSDKDependency bool             `json:"has_claude_sdk_dependency"`
	HasOpenShellArtifact   bool             `json:"has_openshell_artifact"`
	Components             []AgentComponent `json:"components,omitempty"`
}

// SourceFileCount returns the number of source files across every language the
// inventory step parses (Python, TypeScript, JavaScript, Go, C#, PHP, Rust).
// This is the count that pairs with the detected-languages label — using a
// single language's bucket would undercount any multi-language repo. Data files
// (YAML/JSON/Markdown) are intentionally excluded: they are not AST-parsed.
func (m ScanManifest) SourceFileCount() int {
	return len(m.PythonFiles) + len(m.TypeScriptFiles) + len(m.JavaScriptFiles) +
		len(m.GoFiles) + len(m.CSharpFiles) + len(m.PHPFiles) + len(m.RustFiles)
}

// SDK identifies a tool/agent SDK we know about.
type SDK string

const (
	SDKClaudeAgentSDK SDK = "claude_agent_sdk"
	SDKOpenAIAgents   SDK = "openai_agents"
	SDKMCP            SDK = "mcp"
	SDKGoogleADK      SDK = "google_adk"
	SDKLangChain      SDK = "langchain" // LangChain + LangGraph (one ecosystem, one SDK row)
	SDKCrewAI         SDK = "crewai"
	SDKPydanticAI     SDK = "pydantic_ai"
	SDKVercelAI       SDK = "vercel_ai"
	SDKAutoGen        SDK = "autogen"
	SDKStrands        SDK = "strands"
	SDKSmolagents     SDK = "smolagents" // Hugging Face smolagents; discovered, no rule pack (META-001)
)

// "openshell" is intentionally NOT in the SDK enum: it is not a library
// you import. It is a synthesized risk-surface label for Python functions
// that call subprocess.* / os.system / os.popen. The surface is carried
// on RepoInventory.HasShellInvocations and on ScanResult.HasShellInvocations.
// Rule YAML still references the literal string "openshell" in
// `applies_to:` for repo-scope rules; repoRuleDetector.Applies and
// PredRepoHasSDKInCode route that string to HasShellInvocations.

type SDKDep struct {
	Name       string  `json:"name"`
	Source     string  `json:"source"`
	Confidence float64 `json:"confidence"`
}

// ObservabilityVendor identifies an agent-observability backend or
// instrumentation library. Closed enum. It is ALSO the Phase 2 emitter
// taxonomy — the runtime trace layer maps each emitter's dialect onto these
// values, so a new vendor is added here once and serves both phases.
type ObservabilityVendor string

const (
	VendorOTel          ObservabilityVendor = "otel"
	VendorOpenLLMetry   ObservabilityVendor = "openllmetry"
	VendorOpenInference ObservabilityVendor = "openinference"
	VendorLangfuse      ObservabilityVendor = "langfuse"
	VendorLangSmith     ObservabilityVendor = "langsmith"
	VendorLogfire       ObservabilityVendor = "logfire"
	VendorBraintrust    ObservabilityVendor = "braintrust"
	VendorWeave         ObservabilityVendor = "weave"
	VendorAgentOps      ObservabilityVendor = "agentops"
	VendorMLflow        ObservabilityVendor = "mlflow"
	VendorDatadogLLMObs ObservabilityVendor = "datadog_llmobs"
	VendorOpik          ObservabilityVendor = "opik"
	VendorLangWatch     ObservabilityVendor = "langwatch"
	VendorNative        ObservabilityVendor = "native"
)

// ObsSignalKind classifies the STRENGTH of an observability signal. The
// import-vs-init split is the point of the whole model: an import proves the
// package is present, only an init proves traces have somewhere to go.
type ObsSignalKind string

const (
	ObsSignalImport          ObsSignalKind = "import"
	ObsSignalInit            ObsSignalKind = "init"
	ObsSignalExporter        ObsSignalKind = "exporter"
	ObsSignalContentCapture  ObsSignalKind = "content_capture"
	ObsSignalInstrumentKwarg ObsSignalKind = "instrument_kwarg"
)

// ObsDep is one observability package DECLARED in a dependency manifest.
//
// It is deliberately NOT folded into RepoProfile.SDKDeps: SDKDeps drives the
// META-002 "declared but unused in code" drift finding, and an observability
// package legitimately appears in a manifest while its init lives in a file the
// pass does not parse. Merging the two would make META-002 fire forever on
// every repo that declares langfuse.
type ObsDep struct {
	Vendor     ObservabilityVendor `json:"vendor"`
	Source     string              `json:"source"`
	Confidence float64             `json:"confidence"`
}

// ObservabilitySignal is one observability fact OBSERVED IN CODE. Detail is a
// small discriminating token — the imported module, the callee name, the
// exporter sink, or the kwarg/env var that enables content capture.
type ObservabilitySignal struct {
	Vendor    ObservabilityVendor `json:"vendor"`
	Kind      ObsSignalKind       `json:"kind"`
	Detail    string              `json:"detail,omitempty"`
	File      string              `json:"file"`
	StartLine int                 `json:"start_line"`
	EndLine   int                 `json:"end_line"`
	Language  Language            `json:"language"`
}

// OtelLabelsSignalKind grades how far a repo has got with
// agent-reliability-otel-labels, the library that adds process-metadata labels
// to spans the agent already emits. The kinds are the rungs OBS-006..008 walk:
// present, run started, spans labelled, run end recorded.
type OtelLabelsSignalKind string

const (
	OtelLabelsImport   OtelLabelsSignalKind = "import"
	OtelLabelsRunStart OtelLabelsSignalKind = "run_start"
	OtelLabelsToolSpan OtelLabelsSignalKind = "tool_span"
	OtelLabelsRunEnd   OtelLabelsSignalKind = "run_end"
	// OtelLabelsRunConstruct is a Run() / new Run() resolved through the
	// file's import of the library.
	OtelLabelsRunConstruct OtelLabelsSignalKind = "run_construct"
	// OtelLabelsAttrLiteral is a trustabl.* label key written to a span by
	// hand (set_attribute / setAttribute), without the library.
	OtelLabelsAttrLiteral OtelLabelsSignalKind = "attr_literal"
	// OtelLabelsReasoning is a mark_reasoning / markReasoning call: a model
	// span's reasoning labels written through the library.
	OtelLabelsReasoning OtelLabelsSignalKind = "reasoning"
	// OtelLabelsReasoningConfig is a model option that turns on reasoning
	// (thinking, reasoning_effort and the like). Not a library fact: it is what
	// makes a missing reasoning label worth saying, so it is recorded only in a
	// repo already carrying labels.
	OtelLabelsReasoningConfig OtelLabelsSignalKind = "reasoning_config"
	// OtelLabelsInstrumentor is a call that turns on the OpenAI Agents
	// instrumentor of agent-reliability-otel-instrumentation:
	// instrument("openai_agents", ...) or OpenAIAgentsInstrumentor().instrument(...).
	// The instrumentor writes the run start, tool-span and run-end labels itself,
	// so the OBS-006..008 ladder reads one such call as all three rungs (see
	// rules.otelInstrumentorCredited). Key holds the framework.
	OtelLabelsInstrumentor OtelLabelsSignalKind = "instrumentor"
)

// OtelLabelsSignal is one agent-reliability-otel-labels fact OBSERVED IN CODE.
//
// It is deliberately NOT an ObservabilitySignal. The library never creates a
// span, so folding it into that slice would let an import of it satisfy
// repo_has_observability and a started Run satisfy
// repo_observability_initialized — the library would clear its own
// prerequisite and OBS-001 would misfire on it.
//
// The fact fields are zero when they do not apply to the Kind, or when the
// value is not a literal.
type OtelLabelsSignal struct {
	Kind      OtelLabelsSignalKind `json:"kind"`
	File      string               `json:"file"`
	StartLine int                  `json:"start_line"`
	EndLine   int                  `json:"end_line"`
	Language  Language             `json:"language"`

	TestOrigin   bool   `json:"test_origin,omitempty"`   // all kinds: File classifies as a test
	ModuleScope  bool   `json:"module_scope,omitempty"`  // run_construct: built once, not per run
	RunIDConst   bool   `json:"run_id_const,omitempty"`  // run_construct: the run id is a string literal
	FailureSafe  bool   `json:"failure_safe,omitempty"`  // tool_span: runs when the tool raises
	HookUnknown  bool   `json:"hook_unknown,omitempty"`  // tool_span: inside a framework success hook
	ErrorPath    bool   `json:"error_path,omitempty"`    // run_end: on the error path (not finally)
	AttemptConst bool   `json:"attempt_const,omitempty"` // tool_span: attempt is an integer literal
	SideEffect   string `json:"side_effect,omitempty"`   // tool_span: literal side_effect value
	ExitReason   string `json:"exit_reason,omitempty"`   // run_end: literal exit_reason value
	Key          string `json:"key,omitempty"`           // attr_literal: the trustabl.* key; reasoning_config: the option's name; instrumentor: the framework
	// StreamingOnly is set on an instrumentor signal when the repo streams its
	// runs (Runner.run_streamed) and never calls Runner.run / run_sync. The
	// instrumentor wraps only the non-streaming entry point, so nothing is
	// labelled and the call earns no credit.
	StreamingOnly bool `json:"streaming_only,omitempty"`
	// ValueUnhashed is set on an attr_literal under trustabl.cot.* whose value
	// could be the reasoning itself: a runtime value that is not visibly a hash.
	ValueUnhashed bool `json:"value_unhashed,omitempty"`
}

// DepRef is one dependency declared in a repo manifest — the agent-path
// supply-chain BOM (Story TR-278; supersedes the skill-only BOM of TR-221). It
// is pure inventory: Trustabl records what the repo DECLARES, then either hands
// off to a real SCA tool (OSV-Scanner, Dependabot) or matches it against a
// pinned OSV snapshot under the opt-in --vuln-scan (TR-271).
//
//   - Version is the declared spec verbatim — a pin ("1.2.3"), a range
//     ("^1.0", ">=2,<3"), or empty when the manifest names a dep with no
//     constraint. It is NOT a resolved/locked version.
//   - Ecosystem is the package registry: pypi / npm / golang / nuget /
//     composer / cargo.
//   - Source is the repo-relative path of the manifest the dep was read from
//     (a skill's bundled manifest, or a project-level one).
//
// Dependencies is deliberately NOT folded into ScanID: it is an additive
// inventory field, so emitting it must not perturb the byte-stable scan
// identity of an otherwise-unchanged repo.
type DepRef struct {
	Name      string `json:"name"`
	Version   string `json:"version,omitempty"`
	Ecosystem string `json:"ecosystem"`
	Source    string `json:"source"`
	// StartLine/EndLine are the 1-indexed line of the dependency's declaration in
	// Source. A declaration is a single manifest line, so EndLine == StartLine.
	// Mirrors models.Location so a dependency attributes like any other entity.
	StartLine int    `json:"start_line"`
	EndLine   int    `json:"end_line"`
	License   string `json:"license,omitempty"`
}

// SecretMatch is one potential secret detected by the opt-in --secret-scan
// layer: a hardcoded credential literal (SECRET-LIT-001) or a script that reads
// credentials from the environment at runtime (SECRET-ENV-001). No raw secret
// value is stored — only the file, 1-indexed line, and the rule ID that fired.
type SecretMatch struct {
	File   string `json:"file"`
	Line   int    `json:"line"`
	RuleID string `json:"rule_id"`
}

// DepVuln is one known vulnerability matched against a declared dependency by the
// opt-in --vuln-scan layer (TR-271): a BOM DepRef checked against a pinned OSV
// snapshot. ID is the primary OSV identifier (GHSA-… / PYSEC-… / CVE-…), Aliases
// the cross-references (the CVE), Severity is bucketed from the record's CVSS
// score, and FixedIn the first patched version when known. Emitted both as
// ScanResult.Vulnerabilities and as findings (so it affects exit codes + SARIF).
type DepVuln struct {
	Dep      DepRef   `json:"dep"`
	ID       string   `json:"id"`
	Aliases  []string `json:"aliases,omitempty"`
	Summary  string   `json:"summary,omitempty"`
	Severity Severity `json:"severity"`
	FixedIn  string   `json:"fixed_in,omitempty"`
}

// RepoProfile is the output of the recon step.
type RepoProfile struct {
	Languages []Language `json:"languages"`
	SDKDeps   []SDKDep   `json:"sdk_deps"`
	// ObsDeps are observability packages DECLARED in a dependency manifest.
	// Recon-only: they gate whether the AST observability pass runs, and never
	// stand in for an observed code signal. Kept out of SDKDeps on purpose —
	// see the ObsDep doc comment.
	ObsDeps []ObsDep `json:"obs_deps,omitempty"`
	// OtelLabelsDeclaredIn lists the root manifests that declare
	// agent-reliability-otel-labels, sorted. Separate from ObsDeps — see
	// OtelLabelsSignal.
	OtelLabelsDeclaredIn []string `json:"otel_labels_declared_in,omitempty"`
	// OtelInstrumentationDeclaredIn lists the root manifests and lock files that
	// name agent-reliability-otel-instrumentation, sorted. Kept apart from
	// OtelLabelsDeclaredIn because the package labels only OpenAI Agents runs,
	// so the ladder counts it only for a repo that uses that SDK.
	OtelInstrumentationDeclaredIn []string     `json:"otel_instrumentation_declared_in,omitempty"`
	Manifest                      ScanManifest `json:"manifest"`
}

// RepoInventory is the output of the inventory step.
// AgentDef, GuardrailDef, SessionUse, HostedToolDef, MCPServerDef are in agent.go.
type RepoInventory struct {
	Tools              []ToolDef               `json:"tools"`
	Agents             []AgentDef              `json:"agents"`
	Guardrails         []GuardrailDef          `json:"guardrails"`
	Sessions           []SessionUse            `json:"sessions"`
	HostedTools        []HostedToolDef         `json:"hosted_tools"`
	MCPServers         []MCPServerDef          `json:"mcp_servers"`
	Subagents          []SubagentDef           `json:"subagents"`
	Skills             []SkillDef              `json:"skills"`
	Dependencies       []DepRef                `json:"dependencies"`
	SlashCommands      []SlashCommandDef       `json:"slash_commands"`
	PluginManifests    []PluginManifest        `json:"plugin_manifests"`
	ClaudeSettings     []ClaudeSettings        `json:"claude_settings"`
	ClaudeAgentOptions []ClaudeAgentOptionsDef `json:"claude_agent_options,omitempty"`
	ProjectConfig      ProjectConfigFacts      `json:"project_config,omitempty"`
	CIWorkflows        CIWorkflowFacts         `json:"ci_workflows,omitempty"`
	AgentRunCalls      []AgentRunCallDef       `json:"agent_run_calls,omitempty"`
	Entrypoints        []EntrypointDef         `json:"entrypoints,omitempty"`
	MCPServerBinds     []MCPServerBind         `json:"mcp_server_binds,omitempty"`
	CallKwargs         []CallKwargHit          `json:"call_kwargs,omitempty"`
	RepoFlows          []RepoFlow              `json:"repo_flows,omitempty"`
	MCPCode            []MCPCodeFact           `json:"mcp_code,omitempty"`
	// HandoffInputFilterConfigured is true when a RunConfig sets handoff_input_filter
	// (handoffInputFilter in TypeScript) anywhere in the scanned code. OAI-204 reads it.
	HandoffInputFilterConfigured bool  `json:"handoff_input_filter_configured,omitempty"`
	SDKsDetected                 []SDK `json:"sdks_detected"`
	// HasShellInvocations is true if any discovered ToolDef is a
	// KindShellInvocation (a Python function whose body calls
	// subprocess.* / os.system / os.popen). This is the "openshell" risk
	// surface; it is deliberately not modeled as an SDK because there is
	// no library to import.
	HasShellInvocations bool         `json:"has_shell_invocations"`
	Manifest            ScanManifest `json:"manifest"` // convenience copy for repo-scope predicates
	UsesDefaultTracing  bool         `json:"uses_default_tracing"`
	// RawAnthropicToolOutputInSystemPrompt / RawOpenAIToolOutputInSystemMessage
	// are true when a raw-SDK tool loop in one function feeds a tool-call-derived
	// value into a dynamic system prompt (see DetectRawLLMToolOutputInSystem).
	RawAnthropicToolOutputInSystemPrompt bool `json:"raw_anthropic_tool_output_in_system_prompt,omitempty"`
	RawOpenAIToolOutputInSystemMessage   bool `json:"raw_openai_tool_output_in_system_message,omitempty"`
	// ObservabilitySignals are the observability facts OBSERVED IN CODE, sorted
	// by (File, StartLine, Vendor, Kind) for determinism.
	ObservabilitySignals []ObservabilitySignal `json:"observability_signals,omitempty"`
	// OtelLabelsSignals are the agent-reliability-otel-labels facts OBSERVED IN
	// CODE, sorted by (File, StartLine, Kind) for determinism.
	OtelLabelsSignals []OtelLabelsSignal `json:"otel_labels_signals,omitempty"`
	// SpanAttrWrites are the span attributes the code writes by hand under a key
	// OBS-015 and OBS-016 ask about (gen_ai.response.model, gen_ai.conversation.id,
	// gen_ai.tool.call.id and the trustabl.* keys of the labels spec), sorted by
	// (File, StartLine, Key).
	SpanAttrWrites []SpanAttrWrite `json:"span_attr_writes,omitempty"`
	// JudgeModelCalls are the chat-model calls inside a function named as a judge,
	// guardrail, monitor or moderator (OBS-015), sorted by (File, StartLine).
	JudgeModelCalls []JudgeModelCall `json:"judge_model_calls,omitempty"`
	// HasConsequentialTool is true when a discovered tool body shows a shell call,
	// a code-execution call or a file write (OBS-016). Computed by the scanner.
	HasConsequentialTool bool `json:"has_consequential_tool,omitempty"`
}

// SpanAttrWrite is one span attribute written by hand: the first argument of
// set_attribute / setAttribute, or a key of the dict or object passed to
// set_attributes / setAttributes. A test-path write never counts.
type SpanAttrWrite struct {
	Key        string   `json:"key"`
	File       string   `json:"file"`
	StartLine  int      `json:"start_line"`
	Language   Language `json:"language"`
	TestOrigin bool     `json:"test_origin,omitempty"`
}

// JudgeModelCall is a chat-model call with a literal model name inside a function
// whose name marks it as a judge, guardrail, monitor or moderator. Floating is
// set when the name ends in -latest.
type JudgeModelCall struct {
	Function   string   `json:"function"`
	Model      string   `json:"model"`
	Floating   bool     `json:"floating"`
	File       string   `json:"file"`
	StartLine  int      `json:"start_line"`
	Language   Language `json:"language"`
	TestOrigin bool     `json:"test_origin,omitempty"`
}

// Coverage records how thoroughly the scan actually parsed the repo's source.
// A scanner that silently skips files it cannot read or parse can report a
// near-empty, low-risk result that is indistinguishable from a genuinely clean
// repo — the worst failure mode for a security tool. Surfacing the skip count
// makes incomplete coverage an explicit, machine-readable signal.
type Coverage struct {
	FilesParsed  int `json:"files_parsed"`  // source files successfully read AND parsed
	FilesSkipped int `json:"files_skipped"` // source files attempted but skipped (read or parse error)
	// SkippedFiles names the relative paths that were attempted but could not be
	// read or parsed (the identities behind FilesSkipped). Sorted for
	// determinism; omitted from JSON when empty. Lets the report say *which*
	// files went unanalyzed, not just how many.
	SkippedFiles []string `json:"skipped_files,omitempty"`
}

// RulesOrigin classifies where a scan's rules came from and how far they can be
// trusted. It drives two things: a one-line report watermark for any scan that
// did NOT use blessed, signature-verified production rules, and an origin tag
// folded into ScanID so two scans of the same code with rules of different
// provenance get distinct IDs.
type RulesOrigin struct {
	// Signed is true when the rules were resolved through a verified signed
	// channel (releaseSource). Unsigned scans use the git path.
	Signed bool `json:"signed"`
	// Channel is the signed channel name ("production", "staging") when Signed.
	Channel string `json:"channel,omitempty"`
	// Custom is true when the operator overrode the default rules source
	// (--rules-repo / TRUSTABL_RULES_REPO) on the unsigned git path.
	Custom bool `json:"custom,omitempty"`
}

// Tag is the stable origin string folded into ScanID. It is always non-empty so
// the ID is honest about provenance for every scan.
func (o RulesOrigin) Tag() string {
	if o.Signed {
		ch := o.Channel
		if ch == "" {
			ch = "unknown"
		}
		// A signed channel fetched from a non-default repo is still
		// signature-verified, but it is NOT the official source — distinguish it so
		// its ScanID never collides with a blessed-source scan of the same channel.
		if o.Custom {
			return "signed:" + ch + ":custom"
		}
		return "signed:" + ch
	}
	if o.Custom {
		return "unsigned:custom"
	}
	return "unsigned:default"
}

// Watermark returns the report banner for a scan that deviated from blessed
// production rules, or "" for a clean, trusted scan. Signed production from the
// official source is clean; a signed pre-release channel, a signed channel from a
// custom repo, and any unsigned custom source are flagged. The plain unsigned
// default is not flagged — pre-cutover it is the normal source; after the
// signed-production cutover (ENG-6) the default becomes signed and the git path is
// reached only via --rules-repo, which is Custom and so flagged.
func (o RulesOrigin) Watermark() string {
	switch {
	case o.Signed && o.Custom:
		// Signature-verified, but not the official rules repository. The signature
		// protects integrity; it does NOT certify the source, and a fork can replay
		// an old validly-signed statement — so flag it as a deviation.
		ch := o.Channel
		if ch == "" {
			ch = "unknown"
		}
		return "Signed rules from a custom source (channel: " + ch + ") — not the official rules repository."
	case o.Signed && o.Channel != "" && o.Channel != "production":
		return "Rules channel: " + o.Channel + " — pre-release rules, not blessed for production."
	case !o.Signed && o.Custom:
		return "UNSIGNED rules from a custom source — these rules were not signature-verified."
	default:
		return ""
	}
}

// ScanResult is the top-level output. JSON-serializable for CI.
type ScanResult struct {
	ScanID              string          `json:"scan_id"`
	Repo                string          `json:"repo"`
	Languages           []Language      `json:"languages"` // detected by file extension (recon)
	SDKs                []SDK           `json:"sdks"`      // observed in code (inventory)
	HasShellInvocations bool            `json:"has_shell_invocations"`
	Manifest            ScanManifest    `json:"manifest"`
	Tools               []ToolDef       `json:"tools"`
	Agents              []AgentDef      `json:"agents"`
	HostedTools         []HostedToolDef `json:"hosted_tools"`
	MCPServers          []MCPServerDef  `json:"mcp_servers"`
	Subagents           []SubagentDef   `json:"subagents"`
	Skills              []SkillDef      `json:"skills"`
	Dependencies        []DepRef        `json:"dependencies"` // repo-wide declared-dependency BOM (TR-278); not folded into ScanID
	// Observability reports the instrumentation found in code — the positive
	// signal, not only the findings. Additive inventory, NOT folded into ScanID
	// (same treatment as Dependencies).
	Observability []ObservabilitySignal `json:"observability,omitempty"`
	// OtelLabels reports the agent-reliability-otel-labels calls and
	// hand-written label keys found in code, with the facts the OBS-006..012
	// rules read. Additive inventory, NOT folded into ScanID (same treatment
	// as Observability).
	OtelLabels         []OtelLabelsSignal `json:"otel_labels,omitempty"`
	Entrypoints        []EntrypointDef    `json:"entrypoints,omitempty"`     // server entrypoints (Python): a fact only, no rule consumes it yet
	Vulnerabilities    []DepVuln          `json:"vulnerabilities,omitempty"` // --vuln-scan OSV matches (TR-271); absent on the default path
	Secrets            []SecretMatch      `json:"secrets,omitempty"`         // --secret-scan hardcoded-credential matches; absent on the default path
	SlashCommands      []SlashCommandDef  `json:"slash_commands"`
	PluginManifests    []PluginManifest   `json:"plugin_manifests"`
	ClaudeSettings     []ClaudeSettings   `json:"claude_settings"`
	Findings           []Finding          `json:"findings"`
	Surfaces           []SurfaceReadiness `json:"surfaces"`
	OverallScore       float64            `json:"overall_score"`
	ProjectedScores    ProjectedScores    `json:"projected_scores"`
	RulesSource        string             `json:"rules_source"`                   // repo the rule pack came from
	RulesVersion       string             `json:"rules_version"`                  // resolved rules commit SHA
	RulesFromCache     bool               `json:"rules_from_cache"`               // true if rules came from cache (network skipped/unreachable)
	RulesStale         bool               `json:"rules_stale,omitempty"`          // true if the cached signed bundle's channel statement has expired
	RulesSchemaVersion int                `json:"rules_schema_version,omitempty"` // pack manifest's declared schema_version
	RulesSchemaNewer   bool               `json:"rules_schema_newer,omitempty"`   // pack targets a schema newer than this build supports
	RulesSkipped       []string           `json:"rules_skipped,omitempty"`        // rule IDs dropped as forward-incompatible (sorted, deduped)
	RulesOrigin        RulesOrigin        `json:"rules_origin"`                   // provenance of the rules (signed channel / unsigned / custom)
	Coverage           Coverage           `json:"coverage"`                       // how many source files parsed vs. were skipped
	// NoAgentSurfaces marks a scan that found nothing to evaluate: no tools,
	// agents, subagents or skills. Scoring an empty set yields 1.0, which reads
	// as a perfect result when in fact nothing was checked, so consumers must be
	// able to tell the two apart. OverallScore is left at 1.0 for compatibility.
	NoAgentSurfaces bool `json:"no_agent_surfaces,omitempty"`
}

// EnrichedFinding extends Finding with AI-generated context and an optional
// in-place code replacement produced by trustabl enrich.
type EnrichedFinding struct {
	Finding
	AIExplanation string `json:"ai_explanation,omitempty"`
	AIFix         string `json:"ai_fix,omitempty"`
	CodeSnippet   string `json:"code_snippet,omitempty"`
	LineStart     int    `json:"line_start,omitempty"`
	LineEnd       int    `json:"line_end,omitempty"`
	Replacement   string `json:"replacement,omitempty"`
	Diff          string `json:"diff,omitempty"` // unified diff of the proposed replacement (populated when --diff is set)
	FalsePositive bool   `json:"false_positive,omitempty"`
	Enriched      bool   `json:"enriched"`
	Applied       bool   `json:"applied,omitempty"`
	// TraceEvidence is a human-readable summary of recent runtime executions of
	// the flagged tool, fetched from a trace backend (LangSmith) when
	// `trustabl enrich --langsmith` is set. Set independently of the LLM call,
	// present even when LLM enrichment for the finding failed. Empty when trace
	// enrichment is off, the finding is not tool-scoped, or no traces exist.
	TraceEvidence string `json:"trace_evidence,omitempty"`
}

// ToolTraceStats summarizes recent runtime executions of one tool, sampled from
// a trace backend (LangSmith). Produced by internal/langsmith, consumed by the
// enrichment pipeline as grounding evidence for tool-scope findings.
type ToolTraceStats struct {
	ToolName     string   `json:"tool_name"`
	Project      string   `json:"project"`                  // trace project the sample came from
	Runs         int      `json:"runs"`                     // runs sampled (most recent first, capped)
	Errors       int      `json:"errors"`                   // runs with status "error"
	AvgLatencyMS int64    `json:"avg_latency_ms,omitempty"` // mean wall-clock latency; 0 if timestamps unavailable
	RecentErrors []string `json:"recent_errors,omitempty"`  // up to 3 distinct recent error messages, truncated
}

// EnrichmentResult is the top-level output of trustabl enrich.
type EnrichmentResult struct {
	ScanID       string            `json:"scan_id,omitempty"`
	Repo         string            `json:"repo,omitempty"`
	RulesVersion string            `json:"rules_version,omitempty"`
	Findings     []EnrichedFinding `json:"findings"`
	EnrichedAt   int64             `json:"enriched_at"` // Unix milliseconds
}
