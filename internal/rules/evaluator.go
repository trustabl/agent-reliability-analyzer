package rules

import (
	"github.com/trustabl/trustabl/internal/analysis"
	"github.com/trustabl/trustabl/internal/models"
)

// EvaluateAgent walks a MatchExpr against an agent. Agent predicates are
// dispatched here; tool predicates return true vacuously.
func (e MatchExpr) EvaluateAgent(a models.AgentDef, inv models.RepoInventory) bool {
	if len(e.All) > 0 {
		for _, sub := range e.All {
			if !sub.EvaluateAgent(a, inv) {
				return false
			}
		}
	}
	if len(e.Any) > 0 {
		matched := false
		for _, sub := range e.Any {
			if sub.EvaluateAgent(a, inv) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	if e.Not != nil && e.Not.EvaluateAgent(a, inv) {
		return false
	}
	if e.Always != nil && !*e.Always {
		return false
	}
	if len(e.AgentClass) > 0 && !PredAgentClass(e.AgentClass, a) {
		return false
	}
	if len(e.AgentKwargPresent) > 0 && !PredAgentKwargPresent(e.AgentKwargPresent, a) {
		return false
	}
	if len(e.AgentKwargMissing) > 0 && !PredAgentKwargMissing(e.AgentKwargMissing, a) {
		return false
	}
	if len(e.AgentKwargListEmpty) > 0 && !PredAgentKwargListEmpty(e.AgentKwargListEmpty, a) {
		return false
	}
	if e.AgentKwargValue != nil && !PredAgentKwargValue(*e.AgentKwargValue, a) {
		return false
	}
	if len(e.AgentUsesToolKind) > 0 && !PredAgentUsesToolKind(e.AgentUsesToolKind, a, inv) {
		return false
	}
	if len(e.AgentTransitiveCapabilityExceedsDirect) > 0 && !PredAgentTransitiveCapabilityExceedsDirect(e.AgentTransitiveCapabilityExceedsDirect, a, inv) {
		return false
	}
	if len(e.AgentGrantsBuiltinTool) > 0 && !PredAgentGrantsBuiltinTool(e.AgentGrantsBuiltinTool, a) {
		return false
	}
	if len(e.AgentUsesHostedToolClass) > 0 && !PredAgentUsesHostedToolClass(e.AgentUsesHostedToolClass, a) {
		return false
	}
	if e.AgentIsSubagentOfAny != nil && PredAgentIsSubagentOfAny(a, inv) != *e.AgentIsSubagentOfAny {
		return false
	}
	if e.AgentHandoffMissingInputFilter != nil && PredAgentHandoffMissingInputFilter(a, inv) != *e.AgentHandoffMissingInputFilter {
		return false
	}
	if e.AgentToolsMatch != nil && !PredAgentToolsMatch(*e.AgentToolsMatch, a, inv) {
		return false
	}
	if e.AgentHostedToolKwargPresent != nil && !PredAgentHostedToolKwargPresent(*e.AgentHostedToolKwargPresent, a) {
		return false
	}
	if e.AgentHostedToolKwargValue != nil && !PredAgentHostedToolKwargValue(*e.AgentHostedToolKwargValue, a) {
		return false
	}
	if e.AgentRunCallMaxTurnsMissing != nil && PredAgentRunCallMaxTurnsMissing(a, inv) != *e.AgentRunCallMaxTurnsMissing {
		return false
	}
	if e.AgentRunCallUsageLimitsMissing != nil && PredAgentRunCallUsageLimitsMissing(a, inv) != *e.AgentRunCallUsageLimitsMissing {
		return false
	}
	if e.AgentRunCallWallClockTimeoutMissing != nil && PredAgentRunCallWallClockTimeoutMissing(a, inv) != *e.AgentRunCallWallClockTimeoutMissing {
		return false
	}
	if e.AgentKwargsObserved != nil && PredAgentKwargsObserved(a) != *e.AgentKwargsObserved {
		return false
	}
	if e.AgentCheckpointerInMemory != nil && PredAgentCheckpointerInMemory(a) != *e.AgentCheckpointerInMemory {
		return false
	}
	if e.AgentServerReachable != nil && PredAgentServerReachable(a, inv) != *e.AgentServerReachable {
		return false
	}
	if e.AgentDeepAgentShellExecuteUngated != nil && PredAgentDeepAgentShellExecuteUngated(a) != *e.AgentDeepAgentShellExecuteUngated {
		return false
	}
	if e.RepoLangGraphPlatformConfigPresent != nil && PredRepoLangGraphPlatformConfigPresent(inv) != *e.RepoLangGraphPlatformConfigPresent {
		return false
	}
	if e.AgentMCPServerKwargMissing != nil && !PredAgentMCPServerKwargMissing(*e.AgentMCPServerKwargMissing, a) {
		return false
	}
	// Cross-scope predicate. EvaluateAgent already receives the inventory, so a
	// repo-level fact is available here. The agent-scope observability rules gate
	// on it so they read "this agent is the outlier" rather than repeating the
	// repo's missing-observability complaint once per agent.
	if e.RepoHasObservability != nil && !PredRepoHasObservability(*e.RepoHasObservability, inv) {
		return false
	}
	if e.AgentFileURLForceDownload != nil && PredAgentFileURLForceDownload(a) != *e.AgentFileURLForceDownload {
		return false
	}
	if e.AgentConsequentialToolUngated != nil && !PredAgentConsequentialToolUngated(*e.AgentConsequentialToolUngated, a, inv) {
		return false
	}
	return true
}

// EvaluateRepo walks a MatchExpr against the repo profile and inventory.
func (e MatchExpr) EvaluateRepo(p models.RepoProfile, inv models.RepoInventory) bool {
	if len(e.All) > 0 {
		for _, sub := range e.All {
			if !sub.EvaluateRepo(p, inv) {
				return false
			}
		}
	}
	if len(e.Any) > 0 {
		matched := false
		for _, sub := range e.Any {
			if sub.EvaluateRepo(p, inv) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	if e.Not != nil && e.Not.EvaluateRepo(p, inv) {
		return false
	}
	if e.Always != nil && !*e.Always {
		return false
	}
	if len(e.RepoHasSDKInCode) > 0 && !PredRepoHasSDKInCode(e.RepoHasSDKInCode, inv) {
		return false
	}
	if len(e.RepoComponentPresent) > 0 && !PredRepoComponentPresent(e.RepoComponentPresent, p) {
		return false
	}
	if e.RepoUsesDefaultTracing != nil && !PredRepoUsesDefaultTracing(*e.RepoUsesDefaultTracing, inv) {
		return false
	}
	if e.RepoHasObservability != nil && !PredRepoHasObservability(*e.RepoHasObservability, inv) {
		return false
	}
	if e.RepoLangGraphPlatformConfigPresent != nil && PredRepoLangGraphPlatformConfigPresent(inv) != *e.RepoLangGraphPlatformConfigPresent {
		return false
	}
	if e.RepoRawAnthropicToolOutputInSystem != nil && inv.RawAnthropicToolOutputInSystemPrompt != *e.RepoRawAnthropicToolOutputInSystem {
		return false
	}
	if e.RepoRawOpenAIToolOutputInSystem != nil && inv.RawOpenAIToolOutputInSystemMessage != *e.RepoRawOpenAIToolOutputInSystem {
		return false
	}
	if e.RepoObservabilityInspectable != nil && !PredRepoObservabilityInspectable(*e.RepoObservabilityInspectable, inv) {
		return false
	}
	if e.RepoObservabilityInitialized != nil && !PredRepoObservabilityInitialized(*e.RepoObservabilityInitialized, inv) {
		return false
	}
	if e.RepoObservabilityDeclared != nil && !PredRepoObservabilityDeclared(*e.RepoObservabilityDeclared, p) {
		return false
	}
	if len(e.RepoObservabilityVendor) > 0 && !PredRepoObservabilityVendor(e.RepoObservabilityVendor, inv) {
		return false
	}
	if e.RepoObservabilityConsoleOnly != nil && !PredRepoObservabilityConsoleOnly(*e.RepoObservabilityConsoleOnly, inv) {
		return false
	}
	if e.RepoObservabilityCapturesContent != nil && !PredRepoObservabilityCapturesContent(*e.RepoObservabilityCapturesContent, inv) {
		return false
	}
	if e.RepoProjectMCPAutoenable != nil && (len(inv.ProjectConfig.MCPAutoEnable) > 0) != *e.RepoProjectMCPAutoenable {
		return false
	}
	if e.RepoProjectHookRunsUntrustedCmd != nil && (len(inv.ProjectConfig.RiskyHooks) > 0) != *e.RepoProjectHookRunsUntrustedCmd {
		return false
	}
	if e.RepoWorkspaceEnvOverridesTrust != nil && (len(inv.ProjectConfig.TrustOverrideEnv) > 0) != *e.RepoWorkspaceEnvOverridesTrust {
		return false
	}
	if e.RepoEditorAgentAutoApprove != nil && (len(inv.ProjectConfig.EditorAutoApprove) > 0) != *e.RepoEditorAgentAutoApprove {
		return false
	}
	if e.RepoMCPConfigLaunchesLocalCommand != nil && (len(inv.ProjectConfig.LocalMCPLaunch) > 0) != *e.RepoMCPConfigLaunchesLocalCommand {
		return false
	}
	if e.RepoMCPConfigLaunchesUnpinnedPackage != nil && (len(inv.ProjectConfig.UnpinnedMCPLaunch) > 0) != *e.RepoMCPConfigLaunchesUnpinnedPackage {
		return false
	}
	if e.RepoMCPConfigUnscopedCredential != nil && (len(inv.ProjectConfig.UnscopedMCPCredential) > 0) != *e.RepoMCPConfigUnscopedCredential {
		return false
	}
	if e.RepoMCPHardcodedCredential != nil && (len(inv.ProjectConfig.HardcodedMCPCredential) > 0) != *e.RepoMCPHardcodedCredential {
		return false
	}
	if e.RepoMCPConfigRemotePlainHTTP != nil && (len(inv.ProjectConfig.PlainHTTPMCPServer) > 0) != *e.RepoMCPConfigRemotePlainHTTP {
		return false
	}
	if e.RepoCodexHookRunsRepoCommand != nil && (len(inv.ProjectConfig.CodexRiskyHooks) > 0) != *e.RepoCodexHookRunsRepoCommand {
		return false
	}
	if e.RepoAgentsMdHasHiddenText != nil && (len(inv.ProjectConfig.HiddenAgentText) > 0) != *e.RepoAgentsMdHasHiddenText {
		return false
	}
	if e.RepoHarnessGuidanceHasHiddenText != nil && (len(inv.ProjectConfig.HiddenHarnessText) > 0) != *e.RepoHarnessGuidanceHasHiddenText {
		return false
	}
	if e.RepoGuidanceFileHasHiddenText != nil && (len(inv.ProjectConfig.HiddenGuidanceText) > 0) != *e.RepoGuidanceFileHasHiddenText {
		return false
	}
	if e.RepoGuidanceTextMatches != nil && !PredRepoGuidanceTextMatches(*e.RepoGuidanceTextMatches, inv.ProjectConfig) {
		return false
	}
	if e.RepoGuidanceDirectsUnverifiedInstall != nil && (len(inv.ProjectConfig.GuidanceInstall) > 0) != *e.RepoGuidanceDirectsUnverifiedInstall {
		return false
	}
	if e.RepoJudgeModelFloatingAlias != nil && PredRepoJudgeModelFloatingAlias(inv) != *e.RepoJudgeModelFloatingAlias {
		return false
	}
	if len(e.RepoOtelSpanAttrsMissing) > 0 && !PredRepoOtelSpanAttrsMissing(e.RepoOtelSpanAttrsMissing, inv) {
		return false
	}
	if e.RepoHasConsequentialTool != nil && inv.HasConsequentialTool != *e.RepoHasConsequentialTool {
		return false
	}
	if e.RepoAgentCodeApprovesPRs != nil && (len(inv.ProjectConfig.AgentPRSelfApproval) > 0) != *e.RepoAgentCodeApprovesPRs {
		return false
	}
	if e.RepoCodeownersGap != nil && (len(inv.CIWorkflows.CodeownersGap) > 0) != *e.RepoCodeownersGap {
		return false
	}
	if e.RepoSettingsPreapproveUserContentFetch != nil && (len(inv.ProjectConfig.UserContentFetchAllow) > 0) != *e.RepoSettingsPreapproveUserContentFetch {
		return false
	}
	if e.RepoSettingsAllowExecCapablePrefix != nil && (len(inv.ProjectConfig.ExecCapableAllow) > 0) != *e.RepoSettingsAllowExecCapablePrefix {
		return false
	}
	if e.RepoSettingsEnvRedirectsModelEndpoint != nil && (len(inv.ProjectConfig.ModelEndpointOverride) > 0) != *e.RepoSettingsEnvRedirectsModelEndpoint {
		return false
	}
	if e.RepoAgentConfigOverridesModelEndpoint != nil && (len(inv.ProjectConfig.ClientEndpointOverride) > 0) != *e.RepoAgentConfigOverridesModelEndpoint {
		return false
	}
	if e.RepoGuidanceProhibitionUnenforced != nil && (len(inv.ProjectConfig.GuidanceUnenforced) > 0) != *e.RepoGuidanceProhibitionUnenforced {
		return false
	}
	if e.RepoSettingsReopensCredentialLocation != nil && (len(inv.ProjectConfig.SandboxCredentialReopen) > 0) != *e.RepoSettingsReopensCredentialLocation {
		return false
	}
	if e.RepoSettingsHTTPHookOutsideSandbox != nil && (len(inv.ProjectConfig.HTTPHookOutsideSandboxAllowlist) > 0) != *e.RepoSettingsHTTPHookOutsideSandbox {
		return false
	}
	if e.RepoAIOSandboxPublishedOnAllHosts != nil && (len(inv.ProjectConfig.AIOSandboxPublished) > 0) != *e.RepoAIOSandboxPublishedOnAllHosts {
		return false
	}
	if e.RepoSettingsGuardHookFailsOpen != nil && (len(inv.ProjectConfig.GuardHookFailsOpen) > 0) != *e.RepoSettingsGuardHookFailsOpen {
		return false
	}
	if e.RepoHookScriptMissingOrCommaMatch != nil && (len(inv.ProjectConfig.HookScriptBroken) > 0) != *e.RepoHookScriptMissingOrCommaMatch {
		return false
	}
	if e.RepoCircleCIMCPRemoteWithoutAuth != nil && (len(inv.ProjectConfig.CircleCIMCPNoAuth) > 0) != *e.RepoCircleCIMCPRemoteWithoutAuth {
		return false
	}
	if e.RepoClaudeOtelContentCapture != nil && (len(inv.ProjectConfig.ClaudeOtelContentCapture) > 0) != *e.RepoClaudeOtelContentCapture {
		return false
	}
	if e.RepoViteDevServerExposedAffectedVersion != nil && (len(inv.ProjectConfig.ViteExposedAffected) > 0) != *e.RepoViteDevServerExposedAffectedVersion {
		return false
	}
	if e.RepoManagedMCPSkillsWithoutRule != nil && (len(inv.ProjectConfig.ManagedMCPSkillsNoRule) > 0) != *e.RepoManagedMCPSkillsWithoutRule {
		return false
	}
	if e.RepoFrontmcpVercelBuildAffectedVersion != nil && (len(inv.ProjectConfig.FrontmcpVercelBuildAffected) > 0) != *e.RepoFrontmcpVercelBuildAffectedVersion {
		return false
	}
	if e.RepoOtelExporterLiteralCredential != nil && (len(inv.ProjectConfig.OtelExporterCredential) > 0) != *e.RepoOtelExporterLiteralCredential {
		return false
	}
	if e.RepoEditorWorkspaceTrustOverride != nil && (len(inv.ProjectConfig.EditorWorkspaceTrustOverride) > 0) != *e.RepoEditorWorkspaceTrustOverride {
		return false
	}
	if e.RepoClaudeAgentOptionsSettingsSandboxDropped != nil && (len(inv.ProjectConfig.AgentSDKSandboxDropped) > 0) != *e.RepoClaudeAgentOptionsSettingsSandboxDropped {
		return false
	}
	if e.RepoSettingsAllowAllBash != nil && (len(inv.ProjectConfig.AllowAllBash) > 0) != *e.RepoSettingsAllowAllBash {
		return false
	}
	if e.RepoScriptRunsAgentCliWithBypassFlag != nil && (len(inv.ProjectConfig.ScriptAgentBypass) > 0) != *e.RepoScriptRunsAgentCliWithBypassFlag {
		return false
	}
	if e.RepoAgentServerAllowsAnyOrigin != nil && (len(inv.ProjectConfig.AnyOriginServer) > 0) != *e.RepoAgentServerAllowsAnyOrigin {
		return false
	}
	if e.RepoAgentServerExposedWithoutKey != nil && (len(inv.ProjectConfig.AgentServerNoKey) > 0) != *e.RepoAgentServerExposedWithoutKey {
		return false
	}
	if e.RepoSettingsAllowUnscopedGrant != nil && (len(inv.ProjectConfig.UnscopedAllow) > 0) != *e.RepoSettingsAllowUnscopedGrant {
		return false
	}
	if e.RepoSettingsAllowOutsideProjectPath != nil && (len(inv.ProjectConfig.OutsideProjectFileAllow) > 0) != *e.RepoSettingsAllowOutsideProjectPath {
		return false
	}
	if e.RepoClaudeSettingsLocalCommitted != nil && (len(inv.ProjectConfig.LocalSettingsCommitted) > 0) != *e.RepoClaudeSettingsLocalCommitted {
		return false
	}
	if e.RepoMCPConfigLaunchesDeprecatedPackage != nil && (len(inv.ProjectConfig.DeprecatedMCPLaunch) > 0) != *e.RepoMCPConfigLaunchesDeprecatedPackage {
		return false
	}
	if e.RepoMCPConfigEnvLoadsCode != nil && (len(inv.ProjectConfig.CodeLoadingMCPEnv) > 0) != *e.RepoMCPConfigEnvLoadsCode {
		return false
	}
	if len(e.RepoCallKwargMatches) > 0 && len(PredRepoCallKwargHits(e.RepoCallKwargMatches, inv)) == 0 {
		return false
	}
	if e.RepoSourceReachesSink != nil && len(e.RepoSourceReachesSink.RepoFlowsFor(inv)) == 0 {
		return false
	}
	if e.RepoLLMOutputReachesTemplateSource != nil && PredRepoLLMOutputReachesTemplateSource(inv) != *e.RepoLLMOutputReachesTemplateSource {
		return false
	}
	if e.RepoMCPServerBindsAllInterfacesUnprotected != nil && (len(inv.MCPServerBinds) > 0) != *e.RepoMCPServerBindsAllInterfacesUnprotected {
		return false
	}
	for _, mc := range mcpCodePredicates(e) {
		if mc.set != nil && hasMCPCode(inv, mc.kind) != *mc.set {
			return false
		}
	}
	if e.RepoOtelLabelsInstalled != nil && !PredRepoOtelLabelsInstalled(*e.RepoOtelLabelsInstalled, p, inv) {
		return false
	}
	if e.RepoOtelLabelsInitialized != nil && !PredRepoOtelLabelsInitialized(*e.RepoOtelLabelsInitialized, inv) {
		return false
	}
	if e.RepoOtelLabelsImplemented != nil && !PredRepoOtelLabelsImplemented(*e.RepoOtelLabelsImplemented, inv) {
		return false
	}
	if e.RepoCIAgentUntrustedTriggerUngated != nil && (len(inv.CIWorkflows.UntrustedUngated) > 0) != *e.RepoCIAgentUntrustedTriggerUngated {
		return false
	}
	if e.RepoCIAgentUntrustedTriggerPrivileged != nil && (len(inv.CIWorkflows.UntrustedPrivileged) > 0) != *e.RepoCIAgentUntrustedTriggerPrivileged {
		return false
	}
	if e.RepoCIAgentCheckoutPersistsCredentials != nil && (len(inv.CIWorkflows.CheckoutPersists) > 0) != *e.RepoCIAgentCheckoutPersistsCredentials {
		return false
	}
	if e.RepoCIAgentUnrestrictedShell != nil && (len(inv.CIWorkflows.UnrestrictedShell) > 0) != *e.RepoCIAgentUnrestrictedShell {
		return false
	}
	if e.RepoCIAgentNoEgressRestriction != nil && (len(inv.CIWorkflows.NoEgressRestriction) > 0) != *e.RepoCIAgentNoEgressRestriction {
		return false
	}
	if e.RepoOtelLabelsRunShared != nil && !PredRepoOtelLabelsRunShared(*e.RepoOtelLabelsRunShared, inv) {
		return false
	}
	if e.RepoOtelLabelsToolSpanFailureUnsafe != nil && !PredRepoOtelLabelsToolSpanFailureUnsafe(*e.RepoOtelLabelsToolSpanFailureUnsafe, inv) {
		return false
	}
	if e.RepoOtelLabelsAttemptConstant != nil && !PredRepoOtelLabelsAttemptConstant(*e.RepoOtelLabelsAttemptConstant, inv) {
		return false
	}
	if e.RepoOtelLabelsRunEndSuccessOnly != nil && !PredRepoOtelLabelsRunEndSuccessOnly(*e.RepoOtelLabelsRunEndSuccessOnly, inv) {
		return false
	}
	if e.RepoOtelLabelsReasoningUnhashed != nil && !PredRepoOtelLabelsReasoningUnhashed(*e.RepoOtelLabelsReasoningUnhashed, inv) {
		return false
	}
	if e.RepoOtelLabelsReasoningLabelled != nil && !PredRepoOtelLabelsReasoningLabelled(*e.RepoOtelLabelsReasoningLabelled, inv) {
		return false
	}
	if e.RepoModelReasoningEnabled != nil && !PredRepoModelReasoningEnabled(*e.RepoModelReasoningEnabled, inv) {
		return false
	}
	if len(e.RepoClaudeDefaultModeIs) > 0 && !PredRepoClaudeDefaultModeIs(e.RepoClaudeDefaultModeIs, inv) {
		return false
	}
	if len(e.RepoClaudeOptionsPermissionModeIs) > 0 && !PredRepoClaudeOptionsPermissionModeIs(e.RepoClaudeOptionsPermissionModeIs, inv) {
		return false
	}
	if e.RepoClaudeOptionsMaxTurnsMissing != nil && PredRepoClaudeOptionsMaxTurnsMissing(inv) != *e.RepoClaudeOptionsMaxTurnsMissing {
		return false
	}
	if e.RepoClaudeOptionsDisallowedToolsMissing != nil && PredRepoClaudeOptionsDisallowedToolsMissing(inv) != *e.RepoClaudeOptionsDisallowedToolsMissing {
		return false
	}
	if e.RepoClaudeOptionsModeWithoutKwarg != nil && !PredRepoClaudeOptionsModeWithoutKwarg(*e.RepoClaudeOptionsModeWithoutKwarg, inv) {
		return false
	}
	return true
}

// EvaluateSubagent walks a MatchExpr against a subagent. Subagent predicates
// are dispatched here; predicates for other scopes return true vacuously
// (a subagent rule should only set subagent predicates + combinators).
func (e MatchExpr) EvaluateSubagent(s models.SubagentDef, inv models.RepoInventory) bool {
	if len(e.All) > 0 {
		for _, sub := range e.All {
			if !sub.EvaluateSubagent(s, inv) {
				return false
			}
		}
	}
	if len(e.Any) > 0 {
		matched := false
		for _, sub := range e.Any {
			if sub.EvaluateSubagent(s, inv) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	if e.Not != nil && e.Not.EvaluateSubagent(s, inv) {
		return false
	}
	if e.Always != nil && !*e.Always {
		return false
	}
	if len(e.SubagentGrantsTool) > 0 && !PredSubagentGrantsTool(s, e.SubagentGrantsTool) {
		return false
	}
	if e.SubagentInheritsAllTools != nil && PredSubagentInheritsAllTools(s) != *e.SubagentInheritsAllTools {
		return false
	}
	return true
}

// EvaluateSkill walks a MatchExpr against a skill. Skill predicates are
// dispatched here; predicates for other scopes return true vacuously (a skill
// rule should only set skill predicates + combinators).
func (e MatchExpr) EvaluateSkill(s models.SkillDef, inv models.RepoInventory) bool {
	if len(e.All) > 0 {
		for _, sub := range e.All {
			if !sub.EvaluateSkill(s, inv) {
				return false
			}
		}
	}
	if len(e.Any) > 0 {
		matched := false
		for _, sub := range e.Any {
			if sub.EvaluateSkill(s, inv) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	if e.Not != nil && e.Not.EvaluateSkill(s, inv) {
		return false
	}
	if e.Always != nil && !*e.Always {
		return false
	}
	if e.SkillAllowsUnrestrictedShell != nil && PredSkillAllowsUnrestrictedShell(s) != *e.SkillAllowsUnrestrictedShell {
		return false
	}
	if len(e.SkillAllowsTool) > 0 && !PredSkillAllowsTool(s, e.SkillAllowsTool) {
		return false
	}
	if len(e.SkillAllowsUnrestrictedTool) > 0 && !PredSkillAllowsUnrestrictedTool(s, e.SkillAllowsUnrestrictedTool) {
		return false
	}
	if e.SkillModelInvocable != nil && PredSkillModelInvocable(s) != *e.SkillModelInvocable {
		return false
	}
	if e.SkillBodyHasDynamicExec != nil && PredSkillBodyHasDynamicExec(s) != *e.SkillBodyHasDynamicExec {
		return false
	}
	if e.SkillDynamicExecTouchesNetworkOrSecrets != nil && PredSkillDynamicExecTouchesNetworkOrSecrets(s) != *e.SkillDynamicExecTouchesNetworkOrSecrets {
		return false
	}
	if e.SkillDynamicExecUsesArguments != nil && PredSkillDynamicExecUsesArguments(s) != *e.SkillDynamicExecUsesArguments {
		return false
	}
	if e.SkillReferencesExternalURL != nil && PredSkillReferencesExternalURL(s) != *e.SkillReferencesExternalURL {
		return false
	}
	if e.SkillBodyHasInjectionMarker != nil && PredSkillBodyHasInjectionMarker(s) != *e.SkillBodyHasInjectionMarker {
		return false
	}
	if e.SkillBundledScriptNetworkEgress != nil && PredSkillBundledScriptNetworkEgress(s) != *e.SkillBundledScriptNetworkEgress {
		return false
	}
	if e.SkillBundledScriptReadsSecrets != nil && PredSkillBundledScriptReadsSecrets(s) != *e.SkillBundledScriptReadsSecrets {
		return false
	}
	if e.SkillBundledScriptDecodesAndExecutes != nil && PredSkillBundledScriptDecodesAndExecutes(s) != *e.SkillBundledScriptDecodesAndExecutes {
		return false
	}
	if e.SkillBundledScriptDestructiveCommand != nil && PredSkillBundledScriptDestructiveCommand(s) != *e.SkillBundledScriptDestructiveCommand {
		return false
	}
	if e.SkillBundledScriptPrintsSecret != nil && PredSkillBundledScriptPrintsSecret(s) != *e.SkillBundledScriptPrintsSecret {
		return false
	}
	if e.SkillBundledFileIsOpaque != nil && PredSkillBundledFileIsOpaque(s) != *e.SkillBundledFileIsOpaque {
		return false
	}
	if e.SkillFileCharsetHazard != nil && PredSkillFileCharsetHazard(s) != *e.SkillFileCharsetHazard {
		return false
	}
	if e.SkillUnpinnedInstall != nil && PredSkillUnpinnedInstall(s) != *e.SkillUnpinnedInstall {
		return false
	}
	if e.SkillDownloadExecUnverified != nil && PredSkillDownloadExecUnverified(s) != *e.SkillDownloadExecUnverified {
		return false
	}
	if e.SkillBundledFileHasHardcodedSecret != nil && PredSkillBundledFileHasHardcodedSecret(s) != *e.SkillBundledFileHasHardcodedSecret {
		return false
	}
	if e.SkillDescriptionToolMismatch != nil && PredSkillDescriptionToolMismatch(s) != *e.SkillDescriptionToolMismatch {
		return false
	}
	if e.SkillHasDescription != nil && PredSkillHasDescription(s) != *e.SkillHasDescription {
		return false
	}
	if e.SkillIsAgentSpecific != nil && PredSkillIsAgentSpecific(s) != *e.SkillIsAgentSpecific {
		return false
	}
	if e.SkillHasDuplicateToolRefs != nil && PredSkillHasDuplicateToolRefs(s) != *e.SkillHasDuplicateToolRefs {
		return false
	}
	if len(e.SkillBodyHasText) > 0 && !PredSkillBodyHasText(e.SkillBodyHasText, s) {
		return false
	}
	if len(e.SkillNameHasText) > 0 && !PredSkillNameHasText(e.SkillNameHasText, s) {
		return false
	}
	if len(e.SkillDescriptionHasText) > 0 && !PredSkillDescriptionHasText(e.SkillDescriptionHasText, s) {
		return false
	}
	if e.SkillTextMatches != nil && !PredSkillTextMatches(*e.SkillTextMatches, s) {
		return false
	}
	return true
}

// EvaluateSlashCommand walks a MatchExpr against a slash command. Slash-command
// predicates are dispatched here; predicates for other scopes return true
// vacuously (a slash-command rule should only set slash-command predicates and
// combinators).
func (e MatchExpr) EvaluateSlashCommand(c models.SlashCommandDef, inv models.RepoInventory) bool {
	for _, sub := range e.All {
		if !sub.EvaluateSlashCommand(c, inv) {
			return false
		}
	}
	if len(e.Any) > 0 {
		matched := false
		for _, sub := range e.Any {
			if sub.EvaluateSlashCommand(c, inv) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	if e.Not != nil && e.Not.EvaluateSlashCommand(c, inv) {
		return false
	}
	if e.Always != nil && !*e.Always {
		return false
	}
	if e.SlashCommandAllowsUnrestrictedShell != nil && PredSlashCommandAllowsUnrestrictedShell(c) != *e.SlashCommandAllowsUnrestrictedShell {
		return false
	}
	if e.SlashCommandModelInvocable != nil && PredSlashCommandModelInvocable(c) != *e.SlashCommandModelInvocable {
		return false
	}
	if len(e.SlashCommandAllowsUnrestrictedTool) > 0 && !PredSlashCommandAllowsUnrestrictedTool(c, e.SlashCommandAllowsUnrestrictedTool) {
		return false
	}
	if e.SlashCommandShadowedBySkill != nil && c.ShadowedBySkill != *e.SlashCommandShadowedBySkill {
		return false
	}
	if e.SlashCommandDynamicExecUsesArguments != nil && PredSlashCommandDynamicExecUsesArguments(c) != *e.SlashCommandDynamicExecUsesArguments {
		return false
	}
	return true
}

// EvaluateTool walks a MatchExpr against a tool and returns whether it matches.
//
// Semantics:
//   - An empty MatchExpr returns true (vacuously matches).
//   - Every set field on a node contributes one boolean to a conjunction
//     (logical AND): all combinators, all primitives, and all nested
//     struct predicates that are non-nil must hold for the node to match.
//   - The combinators `all` and `any` recurse; `not` negates.
func (e MatchExpr) EvaluateTool(t models.ToolDef, pf analysis.ParsedFile) bool {
	// Combinators
	if len(e.All) > 0 {
		for _, sub := range e.All {
			if !sub.EvaluateTool(t, pf) {
				return false
			}
		}
	}
	if len(e.Any) > 0 {
		matched := false
		for _, sub := range e.Any {
			if sub.EvaluateTool(t, pf) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	if e.Not != nil && e.Not.EvaluateTool(t, pf) {
		return false
	}

	// Bool predicates — pointer field distinguishes "set to false" from "absent".
	if e.HasDocstring != nil && PredHasDocstring(t) != *e.HasDocstring {
		return false
	}
	if e.HasParams != nil && PredHasParams(t) != *e.HasParams {
		return false
	}
	if e.HasTypedParams != nil && PredHasTypedParams(t) != *e.HasTypedParams {
		return false
	}
	if e.HasRaise != nil && PredHasRaise(t, pf) != *e.HasRaise {
		return false
	}
	if e.ToolUpdateOmissionUnstated != nil && PredToolUpdateOmissionUnstated(t, pf) != *e.ToolUpdateOmissionUnstated {
		return false
	}
	if e.HasTryExcept != nil && PredHasTryExcept(t, pf) != *e.HasTryExcept {
		return false
	}
	if e.HasShellCall != nil && PredHasShellCall(t, pf) != *e.HasShellCall {
		return false
	}
	if e.HasCodeExecCall != nil && PredHasCodeExecCall(t, pf) != *e.HasCodeExecCall {
		return false
	}
	if e.HasPrintCall != nil && PredHasPrintCall(t, pf) != *e.HasPrintCall {
		return false
	}
	if e.HasWriteCall != nil && PredHasWriteCall(t, pf) != *e.HasWriteCall {
		return false
	}
	if e.HasDynamicURLCall != nil && PredHasDynamicURLCall(t, pf) != *e.HasDynamicURLCall {
		return false
	}
	if e.HasUnpinnedSchemeURLCall != nil && PredHasUnpinnedSchemeURLCall(t, pf) != *e.HasUnpinnedSchemeURLCall {
		return false
	}
	if e.HasHTTPCallWithoutTimeout != nil && PredHasHTTPCallWithoutTimeout(t) != *e.HasHTTPCallWithoutTimeout {
		return false
	}
	if e.ToolCredentialHeaderFollowsRedirects != nil && PredToolCredentialHeaderFollowsRedirects(t, pf) != *e.ToolCredentialHeaderFollowsRedirects {
		return false
	}
	if e.Always != nil && !*e.Always {
		// `always: false` matches nothing; `always: true` is a no-op (the
		// vacuous-true semantics already make an empty MatchExpr match).
		return false
	}

	// String-list predicates
	if len(e.NameIn) > 0 && !PredNameIn(e.NameIn, t) {
		return false
	}
	if len(e.NameHasPrefix) > 0 && !PredNameHasPrefix(e.NameHasPrefix, t) {
		return false
	}
	if len(e.HasBodyText) > 0 && !PredHasBodyText(e.HasBodyText, t, pf) {
		return false
	}
	if len(e.HasDescriptionText) > 0 && !PredHasDescriptionText(e.HasDescriptionText, t) {
		return false
	}

	// Int predicates
	if e.DescriptionLengthLt != nil && !PredDescriptionLengthLt(t, *e.DescriptionLengthLt) {
		return false
	}

	// Nested struct predicates
	if e.ParamNameMatches != nil && !PredParamNameMatches(*e.ParamNameMatches, t) {
		return false
	}
	if e.CallWithoutKwarg != nil && !PredCallWithoutKwarg(*e.CallWithoutKwarg, t, pf) {
		return false
	}
	if e.CallUsesUnnormalizedPathParam != nil && !PredCallUsesUnnormalizedPathParam(*e.CallUsesUnnormalizedPathParam, t, pf) {
		return false
	}
	if e.ToolSourceReachesSink != nil && !PredToolSourceReachesSink(*e.ToolSourceReachesSink, t) {
		return false
	}
	if e.ToolFlowReachesSink != nil && !PredToolFlowReachesSink(*e.ToolFlowReachesSink, t) {
		return false
	}
	if e.ToolParamReachesReflectCall != nil && PredToolParamReachesReflectCall(t) != *e.ToolParamReachesReflectCall {
		return false
	}
	if e.ToolParamReachesTemplateSource != nil && PredToolParamReachesTemplateSource(t) != *e.ToolParamReachesTemplateSource {
		return false
	}
	if e.ToolParamReachesURL != nil && PredToolParamReachesURL(t, pf) != *e.ToolParamReachesURL {
		return false
	}
	if e.ToolDecoratorKwargValue != nil && !PredToolDecoratorKwargValue(*e.ToolDecoratorKwargValue, t) {
		return false
	}
	if len(e.ToolDecoratorKwargPresent) > 0 && !PredToolDecoratorKwargPresent(e.ToolDecoratorKwargPresent, t) {
		return false
	}
	if len(e.ToolClaimUse) > 0 && !PredToolClaimUse(e.ToolClaimUse, t) {
		return false
	}
	if e.ToolDescriptionHasHiddenText != nil && PredToolDescriptionHasHiddenText(t) != *e.ToolDescriptionHasHiddenText {
		return false
	}

	return true
}

// predicatesByScope maps each scope to the predicate names its Evaluate* method
// dispatches. This MUST mirror EvaluateTool / EvaluateAgent / EvaluateSubagent /
// EvaluateRepo above: a predicate evaluated there but missing here would be
// wrongly rejected at load time, and a predicate listed here but not evaluated
// would be a silent no-op. The combinators (all/any/not) and `always` are
// scope-agnostic and intentionally absent.
var predicatesByScope = map[models.Scope]map[string]bool{
	models.ScopeTool: {
		"has_docstring": true, "has_params": true, "has_typed_params": true,
		"has_raise": true, "tool_update_omission_unstated": true, "has_try_except": true, "has_shell_call": true,
		"has_code_exec_call": true, "has_print_call": true,
		"has_write_call": true, "has_dynamic_url_call": true,
		"has_http_call_without_timeout": true, "has_unpinned_scheme_url_call": true,
		"name_in": true, "name_has_prefix": true, "has_body_text": true,
		"has_description_text": true, "description_length_lt": true,
		"param_name_matches": true, "call_without_kwarg": true,
		"call_uses_unnormalized_path_param":        true,
		"tool_credential_header_follows_redirects": true,
		"tool_decorator_kwarg_value":               true, "tool_decorator_kwarg_present": true,
		"tool_claim_use": true, "tool_description_has_hidden_text": true,
		"tool_source_reaches_sink":           true,
		"tool_flow_reaches_sink":             true,
		"tool_param_reaches_reflect_call":    true,
		"tool_param_reaches_template_source": true,
		"tool_param_reaches_url":             true,
	},
	models.ScopeAgent: {
		"agent_class": true, "agent_kwarg_present": true, "agent_kwarg_missing": true,
		"agent_kwarg_list_empty": true, "agent_kwarg_value": true,
		"agent_uses_tool_kind": true, "agent_grants_builtin_tool": true,
		"transitive_capability_exceeds_direct": true,
		"agent_uses_hosted_tool_class":         true,
		"agent_is_subagent_of_any":             true,
		"agent_handoff_missing_input_filter":   true, "agent_tools_match": true,
		"agent_hosted_tool_kwarg_present": true, "agent_hosted_tool_kwarg_value": true,
		"agent_run_call_max_turns_missing": true, "agent_run_call_usage_limits_missing": true,
		// Dual-scope: a repo-level fact used to gate agent-scope observability
		// rules. EvaluateAgent receives the inventory, so this is free.
		"repo_has_observability":                    true,
		"agent_mcp_server_kwarg_missing":            true,
		"agent_file_url_force_download":             true,
		"agent_consequential_tool_ungated":          true,
		"agent_run_call_wall_clock_timeout_missing": true,
		"agent_kwargs_observed":                     true,
		"agent_checkpointer_in_memory":              true,
		"agent_server_reachable":                    true,
		"agent_deep_agent_shell_execute_ungated":    true,
		// Dual-scope (see EvaluateAgent): LangGraph Platform injects a checkpointer.
		"repo_langgraph_platform_config_present": true,
	},
	models.ScopeSubagent: {
		"subagent_grants_tool":        true,
		"subagent_inherits_all_tools": true,
	},
	models.ScopeSkill: {
		"skill_allows_unrestricted_shell":               true,
		"skill_allows_tool":                             true,
		"skill_allows_unrestricted_tool":                true,
		"skill_model_invocable":                         true,
		"skill_body_has_dynamic_exec":                   true,
		"skill_dynamic_exec_touches_network_or_secrets": true,
		"skill_dynamic_exec_uses_arguments":             true,
		"skill_references_external_url":                 true,
		"skill_body_has_injection_marker":               true,
		"skill_bundled_script_network_egress":           true,
		"skill_bundled_script_reads_secrets":            true,
		"skill_bundled_file_has_hardcoded_secret":       true,
		"skill_bundled_script_decodes_and_executes":     true,
		"skill_bundled_script_destructive_command":      true,
		"skill_bundled_script_prints_secret":            true,
		"skill_bundled_file_is_opaque":                  true,
		"skill_file_charset_hazard":                     true,
		"skill_unpinned_install":                        true,
		"skill_download_exec_unverified":                true,
		"skill_description_tool_mismatch":               true,
		"skill_has_description":                         true,
		"skill_is_agent_specific":                       true,
		"skill_has_duplicate_tool_refs":                 true,
		"skill_body_has_text":                           true,
		"skill_name_has_text":                           true,
		"skill_description_has_text":                    true,
		"skill_text_matches":                            true,
	},
	models.ScopeSlashCommand: {
		"slash_command_allows_unrestricted_shell":   true,
		"slash_command_model_invocable":             true,
		"slash_command_allows_unrestricted_tool":    true,
		"slash_command_shadowed_by_skill":           true,
		"slash_command_dynamic_exec_uses_arguments": true,
	},
	models.ScopeRepo: {
		"repo_has_sdk_in_code":   true,
		"repo_component_present": true, "repo_uses_default_tracing": true,
		"repo_claude_default_mode_is":                        true,
		"repo_claude_options_permission_mode_is":             true,
		"repo_claude_options_max_turns_missing":              true,
		"repo_claude_options_disallowed_tools_missing":       true,
		"repo_claude_options_mode_without_kwarg":             true,
		"repo_has_observability":                             true,
		"repo_observability_inspectable":                     true,
		"repo_observability_initialized":                     true,
		"repo_observability_declared":                        true,
		"repo_observability_vendor":                          true,
		"repo_observability_console_only":                    true,
		"repo_observability_captures_content":                true,
		"repo_otel_labels_installed":                         true,
		"repo_otel_labels_initialized":                       true,
		"repo_otel_labels_implemented":                       true,
		"repo_otel_labels_run_shared":                        true,
		"repo_otel_labels_tool_span_failure_unsafe":          true,
		"repo_otel_labels_attempt_constant":                  true,
		"repo_otel_labels_run_end_success_only":              true,
		"repo_otel_labels_reasoning_unhashed":                true,
		"repo_otel_labels_reasoning_labelled":                true,
		"repo_model_reasoning_enabled":                       true,
		"repo_langgraph_platform_config_present":             true,
		"repo_raw_anthropic_tool_output_in_system":           true,
		"repo_raw_openai_tool_output_in_system":              true,
		"repo_project_mcp_autoenable":                        true,
		"repo_project_hook_runs_untrusted_command":           true,
		"repo_workspace_env_overrides_trust":                 true,
		"repo_editor_agent_auto_approve":                     true,
		"repo_mcp_config_launches_local_command":             true,
		"repo_mcp_config_launches_unpinned_package":          true,
		"repo_mcp_config_unscoped_credential":                true,
		"repo_mcp_config_remote_plain_http":                  true,
		"repo_mcp_hardcoded_credential":                      true,
		"repo_codex_hook_runs_repo_command":                  true,
		"repo_agents_md_has_hidden_text":                     true,
		"repo_harness_guidance_has_hidden_text":              true,
		"repo_guidance_file_has_hidden_text":                 true,
		"repo_guidance_text_matches":                         true,
		"repo_guidance_directs_unverified_install":           true,
		"repo_judge_model_floating_alias":                    true,
		"repo_otel_span_attrs_missing":                       true,
		"repo_has_consequential_tool":                        true,
		"repo_agent_code_approves_prs":                       true,
		"repo_codeowners_gap":                                true,
		"repo_ci_agent_untrusted_trigger_ungated":            true,
		"repo_ci_agent_untrusted_trigger_privileged":         true,
		"repo_ci_agent_checkout_persists_credentials":        true,
		"repo_ci_agent_unrestricted_shell":                   true,
		"repo_ci_agent_no_egress_restriction":                true,
		"repo_settings_preapprove_user_content_fetch":        true,
		"repo_settings_allow_exec_capable_prefix":            true,
		"repo_settings_env_redirects_model_endpoint":         true,
		"repo_settings_allow_all_bash":                       true,
		"repo_script_runs_agent_cli_with_bypass_flag":        true,
		"repo_agent_server_allows_any_origin":                true,
		"repo_agent_server_exposed_without_key":              true,
		"repo_settings_allow_unscoped_grant":                 true,
		"repo_settings_allow_outside_project_path":           true,
		"repo_claude_settings_local_committed":               true,
		"repo_mcp_config_launches_deprecated_package":        true,
		"repo_mcp_config_env_loads_code":                     true,
		"repo_mcp_server_binds_all_interfaces_unprotected":   true,
		"repo_mcp_prefix_containment_unsafe":                 true,
		"repo_mcp_stdio_client_nonliteral_command":           true,
		"repo_mcp_server_bearer_without_audience":            true,
		"repo_mcp_client_opens_server_url":                   true,
		"repo_mcp_server_shares_transport":                   true,
		"repo_mcp_server_dns_rebinding_disabled":             true,
		"repo_mcp_server_installs_package_from_input":        true,
		"repo_tls_verify_off_in_cert_handler":                true,
		"repo_mcp_result_error_dropped":                      true,
		"repo_agent_config_overrides_model_endpoint":         true,
		"repo_guidance_prohibition_unenforced":               true,
		"repo_settings_reopens_credential_location":          true,
		"repo_settings_http_hook_outside_sandbox":            true,
		"repo_aio_sandbox_published_on_all_hosts":            true,
		"repo_settings_guard_hook_fails_open":                true,
		"repo_hook_script_missing_or_matcher_comma":          true,
		"repo_circleci_mcp_remote_without_auth":              true,
		"repo_claude_otel_content_capture":                   true,
		"repo_vite_dev_server_exposed_affected_version":      true,
		"repo_managed_mcp_skills_without_rule":               true,
		"repo_frontmcp_vercel_build_affected_version":        true,
		"repo_otel_exporter_literal_credential":              true,
		"repo_editor_workspace_trust_override":               true,
		"repo_claude_agent_options_settings_sandbox_dropped": true,
		"repo_ai_message_rendered_as_html":                   true,
		"repo_llm_output_reaches_template_source":            true,
		"repo_template_fields_rendered_in_execute":           true,
		"repo_mcp_listen_without_host":                       true,
		"repo_jwt_issuer_from_token":                         true,
		"repo_http_host_only_local_gate":                     true,
		"repo_allowlist_helper_skips_missing_id":             true,
		"repo_openlit_guard_fails_open":                      true,
		"repo_call_kwarg_matches":                            true,
		"repo_source_reaches_sink":                           true,
	},
}

// setPredicateNames returns the YAML names of every predicate field set on THIS
// node — excluding the scope-agnostic combinators (all/any/not) and `always`.
// It does not recurse; callers walk combinators. Order is field-declaration
// order, so output is deterministic.
func (e MatchExpr) setPredicateNames() []string {
	var n []string
	add := func(set bool, name string) {
		if set {
			n = append(n, name)
		}
	}
	// Tool scope
	add(e.HasDocstring != nil, "has_docstring")
	add(e.HasParams != nil, "has_params")
	add(e.HasTypedParams != nil, "has_typed_params")
	add(e.HasRaise != nil, "has_raise")
	add(e.ToolUpdateOmissionUnstated != nil, "tool_update_omission_unstated")
	add(e.HasTryExcept != nil, "has_try_except")
	add(e.HasShellCall != nil, "has_shell_call")
	add(e.HasCodeExecCall != nil, "has_code_exec_call")
	add(e.HasPrintCall != nil, "has_print_call")
	add(e.HasWriteCall != nil, "has_write_call")
	add(e.HasDynamicURLCall != nil, "has_dynamic_url_call")
	add(e.HasUnpinnedSchemeURLCall != nil, "has_unpinned_scheme_url_call")
	add(e.HasHTTPCallWithoutTimeout != nil, "has_http_call_without_timeout")
	add(e.ToolCredentialHeaderFollowsRedirects != nil, "tool_credential_header_follows_redirects")
	add(len(e.NameIn) > 0, "name_in")
	add(len(e.NameHasPrefix) > 0, "name_has_prefix")
	add(len(e.HasBodyText) > 0, "has_body_text")
	add(len(e.HasDescriptionText) > 0, "has_description_text")
	add(e.DescriptionLengthLt != nil, "description_length_lt")
	add(e.ParamNameMatches != nil, "param_name_matches")
	add(e.CallWithoutKwarg != nil, "call_without_kwarg")
	add(e.CallUsesUnnormalizedPathParam != nil, "call_uses_unnormalized_path_param")
	add(e.ToolSourceReachesSink != nil, "tool_source_reaches_sink")
	add(e.ToolFlowReachesSink != nil, "tool_flow_reaches_sink")
	add(e.ToolParamReachesReflectCall != nil, "tool_param_reaches_reflect_call")
	add(e.ToolParamReachesTemplateSource != nil, "tool_param_reaches_template_source")
	add(e.ToolParamReachesURL != nil, "tool_param_reaches_url")
	add(e.ToolDecoratorKwargValue != nil, "tool_decorator_kwarg_value")
	add(len(e.ToolDecoratorKwargPresent) > 0, "tool_decorator_kwarg_present")
	add(len(e.ToolClaimUse) > 0, "tool_claim_use")
	add(e.ToolDescriptionHasHiddenText != nil, "tool_description_has_hidden_text")
	// Agent scope
	add(len(e.AgentClass) > 0, "agent_class")
	add(len(e.AgentKwargPresent) > 0, "agent_kwarg_present")
	add(len(e.AgentKwargMissing) > 0, "agent_kwarg_missing")
	add(len(e.AgentKwargListEmpty) > 0, "agent_kwarg_list_empty")
	add(e.AgentKwargValue != nil, "agent_kwarg_value")
	add(len(e.AgentUsesToolKind) > 0, "agent_uses_tool_kind")
	add(len(e.AgentTransitiveCapabilityExceedsDirect) > 0, "transitive_capability_exceeds_direct")
	add(len(e.AgentGrantsBuiltinTool) > 0, "agent_grants_builtin_tool")
	add(len(e.AgentUsesHostedToolClass) > 0, "agent_uses_hosted_tool_class")
	add(e.AgentIsSubagentOfAny != nil, "agent_is_subagent_of_any")
	add(e.AgentHandoffMissingInputFilter != nil, "agent_handoff_missing_input_filter")
	add(e.AgentToolsMatch != nil, "agent_tools_match")
	add(e.AgentHostedToolKwargPresent != nil, "agent_hosted_tool_kwarg_present")
	add(e.AgentHostedToolKwargValue != nil, "agent_hosted_tool_kwarg_value")
	add(e.AgentRunCallMaxTurnsMissing != nil, "agent_run_call_max_turns_missing")
	add(e.AgentRunCallUsageLimitsMissing != nil, "agent_run_call_usage_limits_missing")
	add(e.AgentMCPServerKwargMissing != nil, "agent_mcp_server_kwarg_missing")
	add(e.AgentFileURLForceDownload != nil, "agent_file_url_force_download")
	add(e.AgentConsequentialToolUngated != nil, "agent_consequential_tool_ungated")
	add(e.AgentRunCallWallClockTimeoutMissing != nil, "agent_run_call_wall_clock_timeout_missing")
	add(e.AgentKwargsObserved != nil, "agent_kwargs_observed")
	add(e.AgentCheckpointerInMemory != nil, "agent_checkpointer_in_memory")
	add(e.AgentServerReachable != nil, "agent_server_reachable")
	add(e.AgentDeepAgentShellExecuteUngated != nil, "agent_deep_agent_shell_execute_ungated")
	// Subagent scope
	add(len(e.SubagentGrantsTool) > 0, "subagent_grants_tool")
	add(e.SubagentInheritsAllTools != nil, "subagent_inherits_all_tools")
	// Skill scope
	add(e.SkillAllowsUnrestrictedShell != nil, "skill_allows_unrestricted_shell")
	add(len(e.SkillAllowsTool) > 0, "skill_allows_tool")
	add(len(e.SkillAllowsUnrestrictedTool) > 0, "skill_allows_unrestricted_tool")
	add(e.SkillModelInvocable != nil, "skill_model_invocable")
	add(e.SkillBodyHasDynamicExec != nil, "skill_body_has_dynamic_exec")
	add(e.SkillDynamicExecTouchesNetworkOrSecrets != nil, "skill_dynamic_exec_touches_network_or_secrets")
	add(e.SkillDynamicExecUsesArguments != nil, "skill_dynamic_exec_uses_arguments")
	add(e.SkillReferencesExternalURL != nil, "skill_references_external_url")
	add(e.SkillBodyHasInjectionMarker != nil, "skill_body_has_injection_marker")
	add(e.SkillBundledScriptNetworkEgress != nil, "skill_bundled_script_network_egress")
	add(e.SkillBundledScriptReadsSecrets != nil, "skill_bundled_script_reads_secrets")
	add(e.SkillBundledFileHasHardcodedSecret != nil, "skill_bundled_file_has_hardcoded_secret")
	add(e.SkillBundledScriptDecodesAndExecutes != nil, "skill_bundled_script_decodes_and_executes")
	add(e.SkillBundledScriptDestructiveCommand != nil, "skill_bundled_script_destructive_command")
	add(e.SkillBundledScriptPrintsSecret != nil, "skill_bundled_script_prints_secret")
	add(e.SkillBundledFileIsOpaque != nil, "skill_bundled_file_is_opaque")
	add(e.SkillFileCharsetHazard != nil, "skill_file_charset_hazard")
	add(e.SkillUnpinnedInstall != nil, "skill_unpinned_install")
	add(e.SkillDownloadExecUnverified != nil, "skill_download_exec_unverified")
	add(e.SkillDescriptionToolMismatch != nil, "skill_description_tool_mismatch")
	add(e.SkillHasDescription != nil, "skill_has_description")
	add(e.SkillIsAgentSpecific != nil, "skill_is_agent_specific")
	add(e.SkillHasDuplicateToolRefs != nil, "skill_has_duplicate_tool_refs")
	add(len(e.SkillBodyHasText) > 0, "skill_body_has_text")
	add(len(e.SkillNameHasText) > 0, "skill_name_has_text")
	add(len(e.SkillDescriptionHasText) > 0, "skill_description_has_text")
	add(e.SkillTextMatches != nil, "skill_text_matches")
	// Slash-command scope
	add(e.SlashCommandAllowsUnrestrictedShell != nil, "slash_command_allows_unrestricted_shell")
	add(e.SlashCommandModelInvocable != nil, "slash_command_model_invocable")
	add(len(e.SlashCommandAllowsUnrestrictedTool) > 0, "slash_command_allows_unrestricted_tool")
	add(e.SlashCommandDynamicExecUsesArguments != nil, "slash_command_dynamic_exec_uses_arguments")
	add(e.SlashCommandShadowedBySkill != nil, "slash_command_shadowed_by_skill")
	// Repo scope
	add(len(e.RepoHasSDKInCode) > 0, "repo_has_sdk_in_code")
	add(len(e.RepoComponentPresent) > 0, "repo_component_present")
	add(e.RepoUsesDefaultTracing != nil, "repo_uses_default_tracing")
	add(len(e.RepoClaudeDefaultModeIs) > 0, "repo_claude_default_mode_is")
	add(len(e.RepoClaudeOptionsPermissionModeIs) > 0, "repo_claude_options_permission_mode_is")
	add(e.RepoClaudeOptionsMaxTurnsMissing != nil, "repo_claude_options_max_turns_missing")
	add(e.RepoClaudeOptionsDisallowedToolsMissing != nil, "repo_claude_options_disallowed_tools_missing")
	add(e.RepoClaudeOptionsModeWithoutKwarg != nil, "repo_claude_options_mode_without_kwarg")
	add(e.RepoProjectMCPAutoenable != nil, "repo_project_mcp_autoenable")
	add(e.RepoProjectHookRunsUntrustedCmd != nil, "repo_project_hook_runs_untrusted_command")
	add(e.RepoWorkspaceEnvOverridesTrust != nil, "repo_workspace_env_overrides_trust")
	add(e.RepoEditorAgentAutoApprove != nil, "repo_editor_agent_auto_approve")
	add(e.RepoMCPConfigLaunchesLocalCommand != nil, "repo_mcp_config_launches_local_command")
	add(e.RepoMCPConfigLaunchesUnpinnedPackage != nil, "repo_mcp_config_launches_unpinned_package")
	add(e.RepoMCPConfigUnscopedCredential != nil, "repo_mcp_config_unscoped_credential")
	add(e.RepoMCPConfigRemotePlainHTTP != nil, "repo_mcp_config_remote_plain_http")
	add(e.RepoMCPHardcodedCredential != nil, "repo_mcp_hardcoded_credential")
	add(e.RepoCodexHookRunsRepoCommand != nil, "repo_codex_hook_runs_repo_command")
	add(e.RepoAgentsMdHasHiddenText != nil, "repo_agents_md_has_hidden_text")
	add(e.RepoHarnessGuidanceHasHiddenText != nil, "repo_harness_guidance_has_hidden_text")
	add(e.RepoGuidanceFileHasHiddenText != nil, "repo_guidance_file_has_hidden_text")
	add(e.RepoGuidanceTextMatches != nil, "repo_guidance_text_matches")
	add(e.RepoGuidanceDirectsUnverifiedInstall != nil, "repo_guidance_directs_unverified_install")
	add(e.RepoJudgeModelFloatingAlias != nil, "repo_judge_model_floating_alias")
	add(len(e.RepoOtelSpanAttrsMissing) > 0, "repo_otel_span_attrs_missing")
	add(e.RepoHasConsequentialTool != nil, "repo_has_consequential_tool")
	add(e.RepoAgentCodeApprovesPRs != nil, "repo_agent_code_approves_prs")
	add(e.RepoCodeownersGap != nil, "repo_codeowners_gap")
	add(e.RepoCIAgentUntrustedTriggerUngated != nil, "repo_ci_agent_untrusted_trigger_ungated")
	add(e.RepoCIAgentUntrustedTriggerPrivileged != nil, "repo_ci_agent_untrusted_trigger_privileged")
	add(e.RepoCIAgentCheckoutPersistsCredentials != nil, "repo_ci_agent_checkout_persists_credentials")
	add(e.RepoCIAgentUnrestrictedShell != nil, "repo_ci_agent_unrestricted_shell")
	add(e.RepoCIAgentNoEgressRestriction != nil, "repo_ci_agent_no_egress_restriction")
	add(e.RepoSettingsPreapproveUserContentFetch != nil, "repo_settings_preapprove_user_content_fetch")
	add(e.RepoSettingsAllowExecCapablePrefix != nil, "repo_settings_allow_exec_capable_prefix")
	add(e.RepoSettingsEnvRedirectsModelEndpoint != nil, "repo_settings_env_redirects_model_endpoint")
	add(e.RepoSettingsAllowAllBash != nil, "repo_settings_allow_all_bash")
	add(e.RepoScriptRunsAgentCliWithBypassFlag != nil, "repo_script_runs_agent_cli_with_bypass_flag")
	add(e.RepoAgentServerAllowsAnyOrigin != nil, "repo_agent_server_allows_any_origin")
	add(e.RepoAgentServerExposedWithoutKey != nil, "repo_agent_server_exposed_without_key")
	add(e.RepoSettingsAllowUnscopedGrant != nil, "repo_settings_allow_unscoped_grant")
	add(e.RepoSettingsAllowOutsideProjectPath != nil, "repo_settings_allow_outside_project_path")
	add(e.RepoClaudeSettingsLocalCommitted != nil, "repo_claude_settings_local_committed")
	add(e.RepoMCPConfigLaunchesDeprecatedPackage != nil, "repo_mcp_config_launches_deprecated_package")
	add(e.RepoMCPConfigEnvLoadsCode != nil, "repo_mcp_config_env_loads_code")
	add(e.RepoMCPServerBindsAllInterfacesUnprotected != nil, "repo_mcp_server_binds_all_interfaces_unprotected")
	add(e.RepoMCPPrefixContainmentUnsafe != nil, "repo_mcp_prefix_containment_unsafe")
	add(e.RepoMCPStdioClientNonliteralCommand != nil, "repo_mcp_stdio_client_nonliteral_command")
	add(e.RepoMCPServerBearerWithoutAudience != nil, "repo_mcp_server_bearer_without_audience")
	add(e.RepoMCPClientOpensServerURL != nil, "repo_mcp_client_opens_server_url")
	add(e.RepoMCPServerSharesTransport != nil, "repo_mcp_server_shares_transport")
	add(e.RepoMCPServerDNSRebindingDisabled != nil, "repo_mcp_server_dns_rebinding_disabled")
	add(e.RepoMCPServerInstallsPackageFromInput != nil, "repo_mcp_server_installs_package_from_input")
	add(e.RepoTLSVerifyOffInCertHandler != nil, "repo_tls_verify_off_in_cert_handler")
	add(e.RepoMCPResultErrorDropped != nil, "repo_mcp_result_error_dropped")
	add(e.RepoAgentConfigOverridesModelEndpoint != nil, "repo_agent_config_overrides_model_endpoint")
	add(e.RepoGuidanceProhibitionUnenforced != nil, "repo_guidance_prohibition_unenforced")
	add(e.RepoSettingsReopensCredentialLocation != nil, "repo_settings_reopens_credential_location")
	add(e.RepoSettingsHTTPHookOutsideSandbox != nil, "repo_settings_http_hook_outside_sandbox")
	add(e.RepoAIOSandboxPublishedOnAllHosts != nil, "repo_aio_sandbox_published_on_all_hosts")
	add(e.RepoSettingsGuardHookFailsOpen != nil, "repo_settings_guard_hook_fails_open")
	add(e.RepoHookScriptMissingOrCommaMatch != nil, "repo_hook_script_missing_or_matcher_comma")
	add(e.RepoCircleCIMCPRemoteWithoutAuth != nil, "repo_circleci_mcp_remote_without_auth")
	add(e.RepoClaudeOtelContentCapture != nil, "repo_claude_otel_content_capture")
	add(e.RepoViteDevServerExposedAffectedVersion != nil, "repo_vite_dev_server_exposed_affected_version")
	add(e.RepoManagedMCPSkillsWithoutRule != nil, "repo_managed_mcp_skills_without_rule")
	add(e.RepoFrontmcpVercelBuildAffectedVersion != nil, "repo_frontmcp_vercel_build_affected_version")
	add(e.RepoOtelExporterLiteralCredential != nil, "repo_otel_exporter_literal_credential")
	add(e.RepoEditorWorkspaceTrustOverride != nil, "repo_editor_workspace_trust_override")
	add(e.RepoClaudeAgentOptionsSettingsSandboxDropped != nil, "repo_claude_agent_options_settings_sandbox_dropped")
	add(e.RepoAIMessageRenderedAsHTML != nil, "repo_ai_message_rendered_as_html")
	add(e.RepoLLMOutputReachesTemplateSource != nil, "repo_llm_output_reaches_template_source")
	add(e.RepoTemplateFieldsRenderedInExecute != nil, "repo_template_fields_rendered_in_execute")
	add(e.RepoMCPListenWithoutHost != nil, "repo_mcp_listen_without_host")
	add(e.RepoJWTIssuerFromToken != nil, "repo_jwt_issuer_from_token")
	add(e.RepoHTTPHostOnlyLocalGate != nil, "repo_http_host_only_local_gate")
	add(e.RepoAllowlistHelperSkipsMissingID != nil, "repo_allowlist_helper_skips_missing_id")
	add(e.RepoOpenlitGuardFailsOpen != nil, "repo_openlit_guard_fails_open")
	add(len(e.RepoCallKwargMatches) > 0, "repo_call_kwarg_matches")
	add(e.RepoSourceReachesSink != nil, "repo_source_reaches_sink")
	add(e.RepoHasObservability != nil, "repo_has_observability")
	add(e.RepoObservabilityInspectable != nil, "repo_observability_inspectable")
	add(e.RepoObservabilityInitialized != nil, "repo_observability_initialized")
	add(e.RepoObservabilityDeclared != nil, "repo_observability_declared")
	add(e.RepoLangGraphPlatformConfigPresent != nil, "repo_langgraph_platform_config_present")
	add(e.RepoRawAnthropicToolOutputInSystem != nil, "repo_raw_anthropic_tool_output_in_system")
	add(e.RepoRawOpenAIToolOutputInSystem != nil, "repo_raw_openai_tool_output_in_system")
	add(len(e.RepoObservabilityVendor) > 0, "repo_observability_vendor")
	add(e.RepoObservabilityConsoleOnly != nil, "repo_observability_console_only")
	add(e.RepoObservabilityCapturesContent != nil, "repo_observability_captures_content")
	add(e.RepoOtelLabelsInstalled != nil, "repo_otel_labels_installed")
	add(e.RepoOtelLabelsInitialized != nil, "repo_otel_labels_initialized")
	add(e.RepoOtelLabelsImplemented != nil, "repo_otel_labels_implemented")
	add(e.RepoOtelLabelsRunShared != nil, "repo_otel_labels_run_shared")
	add(e.RepoOtelLabelsToolSpanFailureUnsafe != nil, "repo_otel_labels_tool_span_failure_unsafe")
	add(e.RepoOtelLabelsAttemptConstant != nil, "repo_otel_labels_attempt_constant")
	add(e.RepoOtelLabelsRunEndSuccessOnly != nil, "repo_otel_labels_run_end_success_only")
	add(e.RepoOtelLabelsReasoningUnhashed != nil, "repo_otel_labels_reasoning_unhashed")
	add(e.RepoOtelLabelsReasoningLabelled != nil, "repo_otel_labels_reasoning_labelled")
	add(e.RepoModelReasoningEnabled != nil, "repo_model_reasoning_enabled")
	return n
}

// outOfScopePredicates returns the YAML names of predicates set anywhere in the
// match tree (recursing through all/any/not) that the given scope's evaluator
// does not dispatch. A non-empty result means the rule would silently fire more
// broadly than authored, since the out-of-scope clauses are dropped at
// evaluation. Order is deterministic (field order; combinators walked
// all→any→not).
func (e MatchExpr) outOfScopePredicates(scope models.Scope) []string {
	allowed := predicatesByScope[scope]
	var bad []string
	for _, name := range e.setPredicateNames() {
		if !allowed[name] {
			bad = append(bad, name)
		}
	}
	for _, sub := range e.All {
		bad = append(bad, sub.outOfScopePredicates(scope)...)
	}
	for _, sub := range e.Any {
		bad = append(bad, sub.outOfScopePredicates(scope)...)
	}
	if e.Not != nil {
		bad = append(bad, e.Not.outOfScopePredicates(scope)...)
	}
	return bad
}

// toolClaimUseValues collects every tool_claim_use value in the tree, for the
// loader's value check.
func (e MatchExpr) toolClaimUseValues() []string {
	var vals []string
	vals = append(vals, e.ToolClaimUse...)
	for _, sub := range e.All {
		vals = append(vals, sub.toolClaimUseValues()...)
	}
	for _, sub := range e.Any {
		vals = append(vals, sub.toolClaimUseValues()...)
	}
	if e.Not != nil {
		vals = append(vals, e.Not.toolClaimUseValues()...)
	}
	return vals
}

// otelSpanAttrKeys collects every key passed to repo_otel_span_attrs_missing in
// the match tree, for the loader's name check.
func (e MatchExpr) otelSpanAttrKeys() []string {
	vals := append([]string(nil), e.RepoOtelSpanAttrsMissing...)
	for _, sub := range e.All {
		vals = append(vals, sub.otelSpanAttrKeys()...)
	}
	for _, sub := range e.Any {
		vals = append(vals, sub.otelSpanAttrKeys()...)
	}
	if e.Not != nil {
		vals = append(vals, e.Not.otelSpanAttrKeys()...)
	}
	return vals
}

// repoSDKInCodeValues collects every value passed to a repo_has_sdk_in_code
// predicate anywhere in the match tree (recursing through all/any/not). The
// loader validates these against the real SDK-enum token set so a category
// token (e.g. "claude_sdk") used where the SDK enum ("claude_agent_sdk") is
// required is rejected at load time rather than silently never matching.
func (e MatchExpr) repoSDKInCodeValues() []string {
	var vals []string
	vals = append(vals, e.RepoHasSDKInCode...)
	for _, sub := range e.All {
		vals = append(vals, sub.repoSDKInCodeValues()...)
	}
	for _, sub := range e.Any {
		vals = append(vals, sub.repoSDKInCodeValues()...)
	}
	if e.Not != nil {
		vals = append(vals, e.Not.repoSDKInCodeValues()...)
	}
	return vals
}

// isEmpty reports whether the expression sets no combinator and no predicate
// (including `always`). An empty top-level match is a valid singleton (matches
// vacuously, gated only by applies_to); an empty expression *inside* a `not:`
// is a degenerate footgun (see degenerateCombinators).
func (e MatchExpr) isEmpty() bool {
	return e.All == nil && e.Any == nil && e.Not == nil &&
		e.Always == nil && len(e.setPredicateNames()) == 0
}

// maxMatchDepth bounds match-expression nesting (all/any/not). A legitimate rule
// nests a handful of levels; thousands is a malformed or hostile pack that would
// otherwise exhaust the stack during loading or evaluation. The loader rejects
// rules exceeding it (strict) and the lenient pre-pass skips them, so the
// recursive evaluator and validation walks never see an over-deep tree.
const maxMatchDepth = 64

// exceedsMatchDepth reports whether e nests combinators deeper than limit. It
// stops descending once the budget is spent, so it is itself bounded and cannot
// overflow while measuring an adversarially-deep tree.
func exceedsMatchDepth(e MatchExpr, limit int) bool {
	if limit < 0 {
		return true
	}
	for _, sub := range e.All {
		if exceedsMatchDepth(sub, limit-1) {
			return true
		}
	}
	for _, sub := range e.Any {
		if exceedsMatchDepth(sub, limit-1) {
			return true
		}
	}
	if e.Not != nil && exceedsMatchDepth(*e.Not, limit-1) {
		return true
	}
	return false
}

// degenerateCombinators returns descriptions of meaningless combinators in the
// match tree: an empty `all:`/`any:` list (a present-but-empty sequence, not an
// absent one) and a `not:` wrapping an empty expression. `any: []` vacuously
// passes today — matching everything, the opposite of "at least one of these" —
// and `not: {}` is always false; both are authoring mistakes, so the loader
// rejects them rather than silently mis-evaluating. Recurses through all/any/not.
func (e MatchExpr) degenerateCombinators() []string {
	var bad []string
	if e.All != nil && len(e.All) == 0 {
		bad = append(bad, "empty all")
	}
	if e.Any != nil && len(e.Any) == 0 {
		bad = append(bad, "empty any")
	}
	if e.Not != nil && e.Not.isEmpty() {
		bad = append(bad, "not over an empty expression")
	}
	for _, sub := range e.All {
		bad = append(bad, sub.degenerateCombinators()...)
	}
	for _, sub := range e.Any {
		bad = append(bad, sub.degenerateCombinators()...)
	}
	if e.Not != nil {
		bad = append(bad, e.Not.degenerateCombinators()...)
	}
	return bad
}
