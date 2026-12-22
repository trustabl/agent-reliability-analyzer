package rules

import (
	"errors"
	"fmt"
	"io/fs"

	"github.com/trustabl/trustabl/internal/analysis"
	"github.com/trustabl/trustabl/internal/analysis/detectors"
	"github.com/trustabl/trustabl/internal/models"
)

// ErrNoRulesInPack signals that the resolved, schema-compatible rule pack
// contains zero rules. The engine must never run rule-less — a clean report
// produced from no rules is worse than no report — so callers map this to a
// hard exit 2, the same outcome as no-pack / incompatible-pack.
var ErrNoRulesInPack = errors.New("rule pack contains no rules")

// ErrAllRulesIncompatible signals that the resolved pack contained rules but
// every one was dropped as forward-incompatible — each references a predicate
// this engine build does not understand (a rules repo wholly newer than the
// binary). Distinct from ErrNoRulesInPack (a genuinely empty/truncated pack):
// the remedy is to upgrade Trustabl, not to refresh the pack. Callers map it to
// a hard exit 2 with an upgrade hint.
var ErrAllRulesIncompatible = errors.New("all rules require a newer engine schema")

// languageGateOK reports whether a rule typed for ruleLang should run against a
// def whose language is defLang. An untyped rule (ruleLang == "") matches any
// language; otherwise it matches the same language OR any other member of the
// TypeScript/JavaScript family — JS-sourced defs are audited by the TypeScript
// rule packs because they share the grammar, discovery, and body facts (see
// models.IsTSOrJS). Used by the tool, agent, and repo language gates so all
// three stay consistent.
func languageGateOK(ruleLang, defLang models.Language) bool {
	if ruleLang == "" || ruleLang == defLang {
		return true
	}
	return models.IsTSOrJS(ruleLang) && models.IsTSOrJS(defLang)
}

// AppliesToLanguage reports whether the scanner's language gate lets r fire on
// code in lang. A rule with no language applies to every language.
func (r RuleDef) AppliesToLanguage(lang models.Language) bool {
	return languageGateOK(r.Language, lang)
}

// toolRuleDetector adapts a tool-scoped RuleDef into a ToolDetector.
type toolRuleDetector struct{ rule RuleDef }

func (d toolRuleDetector) RuleID() string                    { return d.rule.ID }
func (d toolRuleDetector) Category() models.DetectorCategory { return d.rule.Category }
func (d toolRuleDetector) Applies(t models.ToolDef) bool {
	if !languageGateOK(d.rule.Language, t.Language) {
		return false
	}
	for _, k := range d.rule.AppliesTo {
		if string(t.Kind) == k {
			return true
		}
	}
	return false
}
func (d toolRuleDetector) Detect(t models.ToolDef, pf analysis.ParsedFile, inv models.RepoInventory) []models.Finding {
	if !d.rule.Match.EvaluateTool(t, pf) {
		return nil
	}
	f := findingFromRule(d.rule, models.ScopeTool, t.FilePath, t.Line, t.EndLine, t.Name)
	if fl := taintEvidence(d.rule.Match, t); fl != nil {
		// The finding sits on the sink call; the explanation names the source.
		f.StartLine, f.EndLine = fl.SinkLine, fl.SinkLine
		f.Explanation += fmt.Sprintf("\n\nFlow found: parameter `%s` (line %d) reaches `%s` (%s) at line %d.", fl.Param, fl.SourceLine, fl.SinkCallee, fl.SinkClass, fl.SinkLine)
	}
	return []models.Finding{f}
}

// agentRuleDetector adapts an agent-scoped RuleDef into an AgentDetector.
type agentRuleDetector struct{ rule RuleDef }

func (d agentRuleDetector) RuleID() string                    { return d.rule.ID }
func (d agentRuleDetector) Category() models.DetectorCategory { return d.rule.Category }
func (d agentRuleDetector) Applies(a models.AgentDef) bool {
	if !languageGateOK(d.rule.Language, a.Language) {
		return false
	}
	for _, k := range d.rule.AppliesTo {
		if agentKindMatches(k, a) {
			return true
		}
	}
	return false
}
func (d agentRuleDetector) Detect(a models.AgentDef, inv models.RepoInventory) []models.Finding {
	if !d.rule.Match.EvaluateAgent(a, inv) {
		return nil
	}
	return []models.Finding{findingFromRule(d.rule, models.ScopeAgent, a.FilePath, a.Line, a.EndLine, a.Name)}
}

// repoRuleDetector adapts a repo-scoped RuleDef into a RepoDetector.
type repoRuleDetector struct{ rule RuleDef }

func (d repoRuleDetector) RuleID() string                    { return d.rule.ID }
func (d repoRuleDetector) Category() models.DetectorCategory { return d.rule.Category }
func (d repoRuleDetector) Applies(p models.RepoProfile, inv models.RepoInventory) bool {
	// Language gate at repo scope: a language-typed rule fires only when the
	// inventory observes that language. Matches the gate enforced by
	// toolRuleDetector and agentRuleDetector. Without this, a rule with
	// `language: python` would silently fire on a TS-only repo where the
	// rule's predicates have no Python code to evaluate against (e.g.
	// OAI-201's repo_uses_default_tracing trivially holds on a Python-free
	// repo since the tracing-config call never appears).
	if d.rule.Language != "" {
		var hasLang bool
		for _, l := range p.Languages {
			if languageGateOK(d.rule.Language, l) {
				hasLang = true
				break
			}
		}
		if !hasLang {
			return false
		}
	}
	for _, k := range d.rule.AppliesTo {
		// "openshell" is a risk-surface label, not an SDK — route it to
		// HasShellInvocations instead of looking it up in SDKsDetected.
		if k == "openshell" {
			if inv.HasShellInvocations {
				return true
			}
			continue
		}
		// "raw_llm_sdk" is likewise not an SDK; the rule's own predicate gates.
		if k == "raw_llm_sdk" || k == "agent_config" || k == "github_actions" || k == "agent_server" {
			return true
		}
		// The repo-scope applies_to tokens are category labels, which equal
		// their SDK enum string for every SDK EXCEPT Claude: the token is
		// `claude_sdk` while the enum is `claude_agent_sdk`. Bridge that one
		// mismatch so a Claude repo rule actually fires (it would otherwise
		// load but never match). See validAppliesToForScope (loader.go) and
		// LoadFor's pack-gate mapping for the two other places this bridge
		// is made.
		want := models.SDK(k)
		if k == "claude_sdk" {
			want = models.SDKClaudeAgentSDK
		}
		for _, sdk := range inv.SDKsDetected {
			if sdk == want {
				return true
			}
		}
	}
	return false
}
func (d repoRuleDetector) Detect(p models.RepoProfile, inv models.RepoInventory) []models.Finding {
	if !d.rule.Match.EvaluateRepo(p, inv) {
		return nil
	}
	// CI rules report one finding per step that runs an offending agent (per
	// checkout step for CI-003), so two agents in one repo keep their own site.
	if hits := ciHitsFor(d.rule.Match, inv.CIWorkflows); len(hits) > 0 {
		out := make([]models.Finding, 0, len(hits))
		for _, h := range hits {
			out = append(out, findingFromRule(d.rule, models.ScopeRepo, h.FilePath, h.Line, h.EndLine, h.Job))
		}
		return out
	}
	// MCP-203 reports one finding per unprotected bind, so two servers in one repo keep
	// their own site.
	if on := d.rule.Match.RepoMCPServerBindsAllInterfacesUnprotected; on != nil && *on && len(inv.MCPServerBinds) > 0 {
		out := make([]models.Finding, 0, len(inv.MCPServerBinds))
		for _, b := range inv.MCPServerBinds {
			out = append(out, findingFromRule(d.rule, models.ScopeRepo, b.FilePath, b.Line, b.Line, ""))
		}
		return out
	}
	// AGCFG-024 reports one finding per site, config entry or source line.
	if on := d.rule.Match.RepoMCPHardcodedCredential; on != nil && *on {
		hits := inv.ProjectConfig.HardcodedMCPCredential
		out := make([]models.Finding, 0, len(hits))
		for _, h := range hits {
			out = append(out, findingFromRule(d.rule, models.ScopeRepo, h.Location.FilePath, h.Location.Line, h.Location.Line, ""))
		}
		return out
	}
	// AGCFG-019..021 report one finding per matching call, so two sites keep their own location.
	if specs := d.rule.Match.RepoCallKwargMatches; len(specs) > 0 {
		hits := PredRepoCallKwargHits(specs, inv)
		out := make([]models.Finding, 0, len(hits))
		for _, h := range hits {
			out = append(out, findingFromRule(d.rule, models.ScopeRepo, h.FilePath, h.Line, h.Line, ""))
		}
		return out
	}
	// RAW-003 and CSDK-209 report one finding per flow, placed on the sink line.
	if x := d.rule.Match.RepoSourceReachesSink; x != nil {
		flows := x.RepoFlowsFor(inv)
		out := make([]models.Finding, 0, len(flows))
		for _, f := range flows {
			out = append(out, findingFromRule(d.rule, models.ScopeRepo, f.FilePath, f.SinkLine, f.SinkLine, ""))
		}
		return out
	}
	// RAW-004 reports one finding per template flow, placed on the template call.
	if on := d.rule.Match.RepoLLMOutputReachesTemplateSource; on != nil && *on {
		flows := repoTemplateFlows(inv)
		out := make([]models.Finding, 0, len(flows))
		for _, f := range flows {
			out = append(out, findingFromRule(d.rule, models.ScopeRepo, f.FilePath, f.SinkLine, f.SinkLine, ""))
		}
		return out
	}
	// MCP-204 to MCP-210 report one finding per site.
	for _, mc := range mcpCodePredicates(d.rule.Match) {
		if mc.set == nil || !*mc.set {
			continue
		}
		var out []models.Finding
		for _, f := range inv.MCPCode {
			if f.Kind == mc.kind {
				out = append(out, findingFromRule(d.rule, models.ScopeRepo, f.FilePath, f.Line, f.Line, ""))
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	if s := otelLabelsEvidence(d.rule.Match, inv); s != nil {
		return []models.Finding{findingFromRule(d.rule, models.ScopeRepo, s.File, s.StartLine, s.EndLine, "")}
	}
	if g := d.rule.Match.RepoGuidanceTextMatches; g != nil {
		if f, l, ok := FirstGuidanceTextMatch(*g, inv.ProjectConfig); ok {
			return []models.Finding{findingFromRule(d.rule, models.ScopeRepo, f, l, l, "")}
		}
	}
	if asksJudgeFloatingAlias(d.rule.Match) {
		for _, c := range inv.JudgeModelCalls {
			if c.Floating && !c.TestOrigin {
				return []models.Finding{findingFromRule(d.rule, models.ScopeRepo, c.File, c.StartLine, c.StartLine, "")}
			}
		}
	}
	file, line := configHitLocation(d.rule.Match, inv.ProjectConfig)
	return []models.Finding{findingFromRule(d.rule, models.ScopeRepo, file, line, line, "")}
}

// ciHitsFor returns the CI facts behind the CI predicate a rule asks for (set
// to true), or nil for any other repo rule.
func ciHitsFor(m MatchExpr, f models.CIWorkflowFacts) []models.CIHit {
	on := func(b *bool) bool { return b != nil && *b }
	switch {
	case on(m.RepoCIAgentUntrustedTriggerUngated):
		return f.UntrustedUngated
	case on(m.RepoCIAgentUntrustedTriggerPrivileged):
		return f.UntrustedPrivileged
	case on(m.RepoCIAgentCheckoutPersistsCredentials):
		return f.CheckoutPersists
	case on(m.RepoCIAgentUnrestrictedShell):
		return f.UnrestrictedShell
	case on(m.RepoCIAgentNoEgressRestriction):
		return f.NoEgressRestriction
	case on(m.RepoCodeownersGap):
		return f.CodeownersGap
	}
	return nil
}

// configHitLocation attributes an agent_config repo finding to the first
// (path-sorted) config file behind the predicate that matched, so the finding
// carries a file/line and pathclass can tag a vendored fixture as test-origin.
// Every other repo rule returns "", 0 — their facts have no single site.
func configHitLocation(m MatchExpr, pc models.ProjectConfigFacts) (string, int) {
	var hits []models.ConfigHit
	switch {
	case m.RepoProjectMCPAutoenable != nil:
		hits = pc.MCPAutoEnable
	case m.RepoProjectHookRunsUntrustedCmd != nil:
		hits = pc.RiskyHooks
	case m.RepoWorkspaceEnvOverridesTrust != nil:
		hits = pc.TrustOverrideEnv
	case m.RepoEditorAgentAutoApprove != nil:
		hits = pc.EditorAutoApprove
	case m.RepoMCPConfigLaunchesLocalCommand != nil:
		hits = pc.LocalMCPLaunch
	case m.RepoMCPConfigLaunchesUnpinnedPackage != nil:
		hits = pc.UnpinnedMCPLaunch
	case m.RepoMCPConfigUnscopedCredential != nil:
		hits = pc.UnscopedMCPCredential
	case m.RepoMCPConfigRemotePlainHTTP != nil:
		hits = pc.PlainHTTPMCPServer
	case m.RepoCodexHookRunsRepoCommand != nil:
		hits = pc.CodexRiskyHooks
	case m.RepoAgentsMdHasHiddenText != nil:
		hits = pc.HiddenAgentText
	case m.RepoHarnessGuidanceHasHiddenText != nil:
		hits = pc.HiddenHarnessText
	case m.RepoGuidanceFileHasHiddenText != nil:
		hits = pc.HiddenGuidanceText
	case m.RepoGuidanceDirectsUnverifiedInstall != nil:
		hits = pc.GuidanceInstall
	case m.RepoAgentCodeApprovesPRs != nil:
		hits = pc.AgentPRSelfApproval
	case m.RepoSettingsPreapproveUserContentFetch != nil:
		hits = pc.UserContentFetchAllow
	case m.RepoSettingsAllowExecCapablePrefix != nil:
		hits = pc.ExecCapableAllow
	case m.RepoSettingsEnvRedirectsModelEndpoint != nil:
		hits = pc.ModelEndpointOverride
	case m.RepoAgentConfigOverridesModelEndpoint != nil:
		hits = pc.ClientEndpointOverride
	case m.RepoGuidanceProhibitionUnenforced != nil:
		hits = pc.GuidanceUnenforced
	case m.RepoSettingsReopensCredentialLocation != nil:
		hits = pc.SandboxCredentialReopen
	case m.RepoSettingsHTTPHookOutsideSandbox != nil:
		hits = pc.HTTPHookOutsideSandboxAllowlist
	case m.RepoAIOSandboxPublishedOnAllHosts != nil:
		hits = pc.AIOSandboxPublished
	case m.RepoSettingsGuardHookFailsOpen != nil:
		hits = pc.GuardHookFailsOpen
	case m.RepoHookScriptMissingOrCommaMatch != nil:
		hits = pc.HookScriptBroken
	case m.RepoCircleCIMCPRemoteWithoutAuth != nil:
		hits = pc.CircleCIMCPNoAuth
	case m.RepoClaudeOtelContentCapture != nil:
		hits = pc.ClaudeOtelContentCapture
	case m.RepoViteDevServerExposedAffectedVersion != nil:
		hits = pc.ViteExposedAffected
	case m.RepoManagedMCPSkillsWithoutRule != nil:
		hits = pc.ManagedMCPSkillsNoRule
	case m.RepoFrontmcpVercelBuildAffectedVersion != nil:
		hits = pc.FrontmcpVercelBuildAffected
	case m.RepoOtelExporterLiteralCredential != nil:
		hits = pc.OtelExporterCredential
	case m.RepoEditorWorkspaceTrustOverride != nil:
		hits = pc.EditorWorkspaceTrustOverride
	case m.RepoClaudeAgentOptionsSettingsSandboxDropped != nil:
		hits = pc.AgentSDKSandboxDropped
	case m.RepoSettingsAllowAllBash != nil:
		hits = pc.AllowAllBash
	case m.RepoScriptRunsAgentCliWithBypassFlag != nil:
		hits = pc.ScriptAgentBypass
	case m.RepoAgentServerAllowsAnyOrigin != nil:
		hits = pc.AnyOriginServer
	case m.RepoAgentServerExposedWithoutKey != nil:
		hits = pc.AgentServerNoKey
	case m.RepoSettingsAllowUnscopedGrant != nil:
		hits = pc.UnscopedAllow
	case m.RepoSettingsAllowOutsideProjectPath != nil:
		hits = pc.OutsideProjectFileAllow
	case m.RepoClaudeSettingsLocalCommitted != nil:
		hits = pc.LocalSettingsCommitted
	case m.RepoMCPConfigLaunchesDeprecatedPackage != nil:
		hits = pc.DeprecatedMCPLaunch
	case m.RepoMCPConfigEnvLoadsCode != nil:
		hits = pc.CodeLoadingMCPEnv
	}
	if len(hits) == 0 {
		return "", 0
	}
	return hits[0].FilePath, hits[0].Line
}

// otelLabelsEvidence returns the offending call for a rule that asserts one of
// the agent-reliability-otel-labels correctness predicates (set to true), so
// the finding names the file and line instead of "somewhere in the repo" (spec
// D3). Test-file signals are never returned. A predicate under `not` is not
// evidence and is not searched.
func otelLabelsEvidence(e MatchExpr, inv models.RepoInventory) *models.OtelLabelsSignal {
	lookups := []struct {
		set      *bool
		offender func(models.RepoInventory) *models.OtelLabelsSignal
	}{
		{e.RepoOtelLabelsRunShared, otelRunSharedOffender},
		{e.RepoOtelLabelsToolSpanFailureUnsafe, otelToolSpanFailureUnsafeOffender},
		{e.RepoOtelLabelsAttemptConstant, otelAttemptConstantOffender},
		{e.RepoOtelLabelsRunEndSuccessOnly, otelRunEndSuccessOnlyOffender},
		{e.RepoOtelLabelsReasoningUnhashed, otelReasoningUnhashedOffender},
		{e.RepoModelReasoningEnabled, otelReasoningConfigEvidence},
	}
	for _, l := range lookups {
		if l.set != nil && *l.set {
			if s := l.offender(inv); s != nil {
				return s
			}
		}
	}
	for _, sub := range e.All {
		if s := otelLabelsEvidence(sub, inv); s != nil {
			return s
		}
	}
	for _, sub := range e.Any {
		if s := otelLabelsEvidence(sub, inv); s != nil {
			return s
		}
	}
	return nil
}

func agentKindMatches(kind string, a models.AgentDef) bool {
	switch kind {
	case "openai_agent":
		return a.SDK == models.SDKOpenAIAgents && a.Class == "Agent"
	case "openai_sandbox_agent":
		return a.SDK == models.SDKOpenAIAgents && a.Class == "SandboxAgent"
	case "claude_agent_definition":
		return a.SDK == models.SDKClaudeAgentSDK && a.Class == "AgentDefinition"
	case "claude_query_main":
		return a.SDK == models.SDKClaudeAgentSDK && a.Class == "QueryMainAgent"
	case "adk_llm_agent":
		return a.SDK == models.SDKGoogleADK && a.Class == "LlmAgent"
	case "adk_sequential_agent":
		return a.SDK == models.SDKGoogleADK && a.Class == "SequentialAgent"
	case "adk_parallel_agent":
		return a.SDK == models.SDKGoogleADK && a.Class == "ParallelAgent"
	case "adk_loop_agent":
		return a.SDK == models.SDKGoogleADK && a.Class == "LoopAgent"
	case "adk_langgraph_agent":
		return a.SDK == models.SDKGoogleADK && a.Class == "LanggraphAgent"
	// LangChain / LangGraph. Class values are normalized canonical names
	// (language-agnostic): "ReactAgent" (create_react_agent / createReactAgent),
	// "CreateAgent" (create_agent / createAgent), "AgentExecutor", "StateGraph".
	// The a.Language field distinguishes the Python vs TypeScript shapes.
	case "langchain_agent":
		return a.SDK == models.SDKLangChain && (a.Class == "ReactAgent" || a.Class == "CreateAgent")
	case "langchain_agent_executor":
		return a.SDK == models.SDKLangChain && a.Class == "AgentExecutor"
	case "langchain_state_graph":
		return a.SDK == models.SDKLangChain && a.Class == "StateGraph"
	// Deep Agents (create_deep_agent): a separate Class so the langchain_agent
	// rules, which read ReactAgent / CreateAgent, do not start matching it.
	case "langchain_deep_agent":
		return a.SDK == models.SDKLangChain && a.Class == "DeepAgent"
	// CrewAI: the single Agent(...) constructor, SDK-stamped at discovery to
	// disambiguate from the identically-named OpenAI and ADK Agent classes.
	case "crewai_agent":
		return a.SDK == models.SDKCrewAI && a.Class == "Agent"
	// Pydantic AI: the lone Agent(...) constructor, normalized Class "PydanticAgent".
	case "pydantic_ai_agent":
		return a.SDK == models.SDKPydanticAI && a.Class == "PydanticAgent"
	// Vercel AI SDK: one token spans every call/class agent shape
	// (generateText / streamText / generateObject / streamObject / ToolLoopAgent);
	// the SDK stamp is the disambiguator, so no per-Class gate is needed.
	case "vercel_ai_agent":
		return a.SDK == models.SDKVercelAI
	// AutoGen / AG2: distinct tokens per class so a rule can target the executor
	// presets (UserProxy/ConversableAgent/CodeExecutorAgent) without firing on the
	// LLM-only AssistantAgent, and vice-versa.
	case "autogen_conversable_agent":
		return a.SDK == models.SDKAutoGen && a.Class == "ConversableAgent"
	case "autogen_user_proxy_agent":
		return a.SDK == models.SDKAutoGen && a.Class == "UserProxyAgent"
	case "autogen_assistant_agent":
		return a.SDK == models.SDKAutoGen && a.Class == "AssistantAgent"
	case "autogen_group_chat_manager":
		return a.SDK == models.SDKAutoGen && (a.Class == "GroupChatManager" || a.Class == "GroupChat")
	case "autogen_code_executor_agent":
		return a.SDK == models.SDKAutoGen && a.Class == "CodeExecutorAgent"
	}
	return false
}

// subagentRuleDetector adapts a subagent-scoped RuleDef into a SubagentDetector.
type subagentRuleDetector struct{ rule RuleDef }

func (d subagentRuleDetector) RuleID() string                    { return d.rule.ID }
func (d subagentRuleDetector) Category() models.DetectorCategory { return d.rule.Category }
func (d subagentRuleDetector) Applies(s models.SubagentDef) bool {
	// No language gate: SubagentDef has no Language (markdown frontmatter is
	// not Python/TS). Subagents are inherently Claude Code artifacts.
	for _, k := range d.rule.AppliesTo {
		if k == "claude_subagent" {
			return true
		}
	}
	return false
}
func (d subagentRuleDetector) Detect(s models.SubagentDef, inv models.RepoInventory) []models.Finding {
	if !d.rule.Match.EvaluateSubagent(s, inv) {
		return nil
	}
	// SubagentDef embeds Location: Line = the opening "---" of the frontmatter
	// (usually 1), EndLine = the closing "---". Attribute to the opening so
	// the user lands at the start of the declaration when jumping from a
	// finding.
	return []models.Finding{findingFromRule(d.rule, models.ScopeSubagent, s.FilePath, s.Line, s.EndLine, s.Name)}
}

// skillRuleDetector adapts a skill-scoped RuleDef into a SkillDetector.
type skillRuleDetector struct{ rule RuleDef }

func (d skillRuleDetector) RuleID() string                    { return d.rule.ID }
func (d skillRuleDetector) Category() models.DetectorCategory { return d.rule.Category }
func (d skillRuleDetector) Applies(s models.SkillDef) bool {
	// No language gate: SkillDef has no Language (SKILL.md frontmatter is not
	// Python/TS). Skills are inherently Claude Code artifacts.
	for _, k := range d.rule.AppliesTo {
		if k == "claude_skill" {
			return true
		}
	}
	return false
}
func (d skillRuleDetector) Detect(s models.SkillDef, inv models.RepoInventory) []models.Finding {
	if !d.rule.Match.EvaluateSkill(s, inv) {
		return nil
	}
	// SkillDef embeds Location: Line = the opening "---" of the frontmatter.
	// Attribute to the opening so a finding jumps to the start of the skill.
	return []models.Finding{findingFromRule(d.rule, models.ScopeSkill, s.FilePath, s.Line, s.EndLine, s.Name)}
}

// slashCommandRuleDetector adapts a slash_command-scoped RuleDef into a
// SlashCommandDetector.
type slashCommandRuleDetector struct{ rule RuleDef }

func (d slashCommandRuleDetector) RuleID() string                    { return d.rule.ID }
func (d slashCommandRuleDetector) Category() models.DetectorCategory { return d.rule.Category }
func (d slashCommandRuleDetector) Applies(c models.SlashCommandDef) bool {
	// No language gate: a command file is markdown, so SlashCommandDef has no
	// Language. Slash commands are inherently Claude Code artifacts.
	for _, k := range d.rule.AppliesTo {
		if k == "claude_slash_command" {
			return true
		}
	}
	return false
}
func (d slashCommandRuleDetector) Detect(c models.SlashCommandDef, inv models.RepoInventory) []models.Finding {
	if !d.rule.Match.EvaluateSlashCommand(c, inv) {
		return nil
	}
	// A command file under a test path is classified by internal/pathclass from
	// the finding's FilePath like any other finding: reported, tagged test-origin,
	// and left out of scoring and the exit-code gate by default.
	// SlashCommandDef embeds Location: Line = the opening "---" of the
	// frontmatter (1 when the file has none).
	return []models.Finding{findingFromRule(d.rule, models.ScopeSlashCommand, c.FilePath, c.Line, c.EndLine, c.Name)}
}

// NewToolRuleDetector wraps a RuleDef as a ToolDetector. Exported for test packages.
func NewToolRuleDetector(r RuleDef) detectors.ToolDetector { return toolRuleDetector{r} }

// NewAgentRuleDetector wraps a RuleDef as an AgentDetector. Exported for test packages.
func NewAgentRuleDetector(r RuleDef) detectors.AgentDetector { return agentRuleDetector{r} }

// NewRepoRuleDetector wraps a RuleDef as a RepoDetector. Exported for test packages.
func NewRepoRuleDetector(r RuleDef) detectors.RepoDetector { return repoRuleDetector{r} }

// NewSubagentRuleDetector wraps a RuleDef as a SubagentDetector. Exported for test packages.
func NewSubagentRuleDetector(r RuleDef) detectors.SubagentDetector { return subagentRuleDetector{r} }

// NewSkillRuleDetector wraps a RuleDef as a SkillDetector. Exported for test packages.
func NewSkillRuleDetector(r RuleDef) detectors.SkillDetector { return skillRuleDetector{r} }

// NewSlashCommandRuleDetector wraps a RuleDef as a SlashCommandDetector. Exported for test packages.
func NewSlashCommandRuleDetector(r RuleDef) detectors.SlashCommandDetector {
	return slashCommandRuleDetector{r}
}

func findingFromRule(r RuleDef, scope models.Scope, filePath string, startLine, endLine int, toolName string) models.Finding {
	return models.Finding{
		RuleID:       r.ID,
		Category:     r.Category,
		Scope:        scope,
		Severity:     r.Severity,
		ToolName:     toolName,
		FilePath:     filePath,
		StartLine:    startLine,
		EndLine:      endLine,
		Title:        r.Title,
		Explanation:  r.Explanation,
		SuggestedFix: r.Fix,
		Confidence:   r.Confidence,
	}
}

// LoadFor returns a Registry containing only policy packs whose category matches
// one of the observed SDKs, plus the categories that are not SDK-gated at all.
// If sdks is empty, only those ungated categories are returned.
func LoadFor(fsys fs.FS, sdks []models.SDK) (*detectors.Registry, []string, error) {
	wanted := map[string]bool{
		"openshell": true,
		// Skills are a Claude Code artifact, not an SDK import, so the
		// claude_skill pack loads unconditionally (like openshell). Its rules
		// only fire when the repo actually declares skills.
		"claude_skill": true,
		// Observability is a cross-SDK category, not an SDK: its rules are
		// vendor-framed (Langfuse, OpenTelemetry) and list every SDK token in
		// applies_to. Gating it on SDKsDetected would drop the pack entirely and
		// OBS-001..003 could never fire. Loading it unconditionally is safe —
		// each rule still gates on its own applies_to and on observability
		// predicates that are false in a repo with no signals.
		"observability": true,
		// raw_llm_sdk has no SDK enum entry (bare anthropic/openai client usage is
		// not an agent framework); its rules gate on their own predicates.
		"raw_llm_sdk": true,
		// agent_config (pre-trust harness config) is not an SDK either: the files
		// it reads exist with no SDK code in the repo. Predicates do the gating.
		"agent_config": true,
		// ci (GitHub Actions workflows running coding agents) is not an SDK:
		// the workflow files exist with no SDK code in the repo. The rule
		// predicates do the gating.
		"ci": true,
		// agent_server (exposure of a server the repo runs for an agent) is not an
		// SDK either: the files it reads exist with no SDK import. Predicates gate.
		"agent_server": true,
	}
	for _, sdk := range sdks {
		switch sdk {
		case models.SDKClaudeAgentSDK:
			wanted["claude_sdk"] = true
		case models.SDKOpenAIAgents:
			wanted["openai_sdk"] = true
		case models.SDKMCP:
			wanted["mcp"] = true
		case models.SDKGoogleADK:
			wanted["google_adk"] = true
		case models.SDKLangChain:
			wanted["langchain"] = true
		case models.SDKCrewAI:
			wanted["crewai"] = true
		case models.SDKPydanticAI:
			wanted["pydantic_ai"] = true
		case models.SDKVercelAI:
			wanted["vercel_ai"] = true
		case models.SDKAutoGen:
			wanted["autogen"] = true
		}
	}
	all, skipped, err := LoadLenient(fsys)
	if err != nil {
		return nil, nil, err
	}
	// Guard the "engine never runs rule-less" contract at the pack level. A
	// pack that resolves and is schema-compatible but carries zero rules (an
	// empty or truncated checkout) must hard-fail rather than silently report a
	// clean bill of health. This counts the UNFILTERED rule total, so it stays
	// distinct from the legitimate "repo's SDKs have no matching pack" case
	// below — there `all` is non-empty and the SDK filter narrows it (possibly
	// to just openshell), which must still succeed.
	totalRules := 0
	for _, p := range all {
		totalRules += len(p.Rules)
	}
	if totalRules == 0 {
		// Distinguish a genuinely empty/truncated pack from one whose every rule
		// was dropped as forward-incompatible (a rules repo entirely newer than
		// this build). The latter is fixed by upgrading Trustabl, not by
		// refreshing the pack, so it carries a distinct error.
		if len(skipped) > 0 {
			return nil, skipped, ErrAllRulesIncompatible
		}
		return nil, skipped, ErrNoRulesInPack
	}
	var tool []detectors.ToolDetector
	var agent []detectors.AgentDetector
	var repo []detectors.RepoDetector
	var subagent []detectors.SubagentDetector
	var skill []detectors.SkillDetector
	var slashCommand []detectors.SlashCommandDetector
	for _, p := range all {
		if !wanted[string(p.Policy.Category)] {
			continue
		}
		for _, r := range p.Rules {
			switch r.Scope {
			case models.ScopeTool:
				tool = append(tool, toolRuleDetector{r})
			case models.ScopeAgent:
				agent = append(agent, agentRuleDetector{r})
			case models.ScopeRepo:
				repo = append(repo, repoRuleDetector{r})
			case models.ScopeSubagent:
				subagent = append(subagent, subagentRuleDetector{r})
			case models.ScopeSkill:
				skill = append(skill, skillRuleDetector{r})
			case models.ScopeSlashCommand:
				slashCommand = append(slashCommand, slashCommandRuleDetector{r})
			}
		}
	}
	return detectors.New(tool, agent, repo, subagent, skill).WithSlashCommand(slashCommand), skipped, nil
}

// LoadRegistry loads policies from fsys and returns a populated detector Registry.
func LoadRegistry(fsys fs.FS) (*detectors.Registry, error) {
	policies, err := Load(fsys)
	if err != nil {
		return nil, err
	}
	var tool []detectors.ToolDetector
	var agent []detectors.AgentDetector
	var repo []detectors.RepoDetector
	var subagent []detectors.SubagentDetector
	var skill []detectors.SkillDetector
	var slashCommand []detectors.SlashCommandDetector
	for _, p := range policies {
		for _, r := range p.Rules {
			switch r.Scope {
			case models.ScopeTool:
				tool = append(tool, toolRuleDetector{r})
			case models.ScopeAgent:
				agent = append(agent, agentRuleDetector{r})
			case models.ScopeRepo:
				repo = append(repo, repoRuleDetector{r})
			case models.ScopeSubagent:
				subagent = append(subagent, subagentRuleDetector{r})
			case models.ScopeSkill:
				skill = append(skill, skillRuleDetector{r})
			case models.ScopeSlashCommand:
				slashCommand = append(slashCommand, slashCommandRuleDetector{r})
			}
		}
	}
	return detectors.New(tool, agent, repo, subagent, skill).WithSlashCommand(slashCommand), nil
}

// asksJudgeFloatingAlias reports whether the match tree requires
// repo_judge_model_floating_alias: true outside a not: branch.
func asksJudgeFloatingAlias(e MatchExpr) bool {
	if on := e.RepoJudgeModelFloatingAlias; on != nil && *on {
		return true
	}
	for _, sub := range e.All {
		if asksJudgeFloatingAlias(sub) {
			return true
		}
	}
	for _, sub := range e.Any {
		if asksJudgeFloatingAlias(sub) {
			return true
		}
	}
	return false
}
