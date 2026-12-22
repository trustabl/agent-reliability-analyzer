package rules

import "github.com/trustabl/trustabl/internal/models"

// PolicyFile is the top-level structure of a .yaml policy file.
type PolicyFile struct {
	Policy PolicyMeta `yaml:"policy"`
	Rules  []RuleDef  `yaml:"rules"`
}

// PolicyMeta holds the policy-level metadata.
type PolicyMeta struct {
	ID          string                  `yaml:"id"`
	Name        string                  `yaml:"name"`
	Category    models.DetectorCategory `yaml:"category"`
	Description string                  `yaml:"description"`
}

// RuleDef is one rule entry inside a policy file.
// Category is not in YAML — the loader copies it from PolicyMeta.Category.
// Language defaults to "python" for tool/agent scope if absent in YAML — the
// loader fills it in. Subagent, skill, and repo rules do not gate on language,
// so an omitted language stays empty for those scopes.
type RuleDef struct {
	ID          string                  `yaml:"id"`
	Title       string                  `yaml:"title"`
	Scope       models.Scope            `yaml:"scope"`
	Severity    models.Severity         `yaml:"severity"`
	Confidence  float64                 `yaml:"confidence"`
	Language    models.Language         `yaml:"language,omitempty"`
	AppliesTo   []string                `yaml:"applies_to"`
	Match       MatchExpr               `yaml:"match"`
	Explanation string                  `yaml:"explanation"`
	Fix         string                  `yaml:"fix"`
	Category    models.DetectorCategory `yaml:"-"` // populated by loader
}

// MatchExpr is a recursive predicate or combinator. All set fields are ANDed.
type MatchExpr struct {
	// Combinators
	All []MatchExpr `yaml:"all,omitempty"`
	Any []MatchExpr `yaml:"any,omitempty"`
	Not *MatchExpr  `yaml:"not,omitempty"`

	// Bool predicates — pointer distinguishes "set to false" from "absent"
	HasDocstring      *bool `yaml:"has_docstring,omitempty"`
	HasParams         *bool `yaml:"has_params,omitempty"`
	HasTypedParams    *bool `yaml:"has_typed_params,omitempty"`
	HasRaise          *bool `yaml:"has_raise,omitempty"`
	HasTryExcept      *bool `yaml:"has_try_except,omitempty"`
	HasShellCall      *bool `yaml:"has_shell_call,omitempty"`
	HasCodeExecCall   *bool `yaml:"has_code_exec_call,omitempty"`
	HasPrintCall      *bool `yaml:"has_print_call,omitempty"`
	HasWriteCall      *bool `yaml:"has_write_call,omitempty"`
	HasDynamicURLCall *bool `yaml:"has_dynamic_url_call,omitempty"`
	// HasUnpinnedSchemeURLCall: a dynamic-URL HTTP call whose URL does not start
	// with a literal https:// prefix (TS: url_scheme_unpinned fact).
	HasUnpinnedSchemeURLCall *bool `yaml:"has_unpinned_scheme_url_call,omitempty"`
	// HasHTTPCallWithoutTimeout is TypeScript-only (backed by the http_no_timeout
	// discovery fact); see PredHasHTTPCallWithoutTimeout.
	HasHTTPCallWithoutTimeout *bool `yaml:"has_http_call_without_timeout,omitempty"`
	// ToolCredentialHeaderFollowsRedirects: a credential header on an HTTP call to an unfixed host with redirects on (MCP-226).
	ToolCredentialHeaderFollowsRedirects *bool `yaml:"tool_credential_header_follows_redirects,omitempty"`
	Always                               *bool `yaml:"always,omitempty"`

	// String-list predicates
	NameIn             []string `yaml:"name_in,omitempty"`
	NameHasPrefix      []string `yaml:"name_has_prefix,omitempty"`
	HasBodyText        []string `yaml:"has_body_text,omitempty"`
	HasDescriptionText []string `yaml:"has_description_text,omitempty"`

	// Int predicates (tool scope) — pointer distinguishes "0" from "absent",
	// mirroring the *bool tri-state pattern above.
	DescriptionLengthLt *int `yaml:"description_length_lt,omitempty"`

	// Nested struct predicates (tool scope)
	ParamNameMatches              *ParamNameMatchExpr                `yaml:"param_name_matches,omitempty"`
	CallWithoutKwarg              *CallWithoutKwargExpr              `yaml:"call_without_kwarg,omitempty"`
	CallUsesUnnormalizedPathParam *CallUsesUnnormalizedPathParamExpr `yaml:"call_uses_unnormalized_path_param,omitempty"`
	// ToolSourceReachesSink: a one-function flow from a tool parameter to a sink; see ToolSourceReachesSinkExpr.
	ToolSourceReachesSink *ToolSourceReachesSinkExpr `yaml:"tool_source_reaches_sink,omitempty"`
	// ToolFlowReachesSink: a one-function flow with the batch 7 sources and sinks; see ToolFlowReachesSinkExpr.
	ToolFlowReachesSink *ToolFlowReachesSinkExpr `yaml:"tool_flow_reaches_sink,omitempty"`
	// ToolParamReachesReflectCall (schema 54): a parameter picks the attribute, method or module a call
	// resolves; the reflect_call sink of the same taint pass.
	ToolParamReachesReflectCall *bool `yaml:"tool_param_reaches_reflect_call,omitempty"`
	// ToolParamReachesTemplateSource (schema 63): a parameter reaches the template text of a
	// Jinja or Flask template call; the template_source sink of the same taint pass.
	ToolParamReachesTemplateSource *bool `yaml:"tool_param_reaches_template_source,omitempty"`
	// ToolParamReachesURL (schema 64): a caller-chosen tool parameter (Python) reaches the URL of
	// an HTTP call in the tool's own function; see analysis.ToolParamReachesHTTPURL.
	ToolParamReachesURL *bool `yaml:"tool_param_reaches_url,omitempty"`

	// Tool-scope decorator predicates
	ToolDecoratorKwargValue   *ToolDecoratorKwargValueExpr `yaml:"tool_decorator_kwarg_value,omitempty"`
	ToolDecoratorKwargPresent []string                     `yaml:"tool_decorator_kwarg_present,omitempty"`

	// ToolClaimUse: how the tool uses its EBTE-style `claim` argument; see
	// PredToolClaimUse and validToolClaimUse.
	ToolClaimUse []string `yaml:"tool_claim_use,omitempty"`

	// ToolDescriptionHasHiddenText: the tool description holds zero-width, Tags-block or
	// bidirectional-override characters; see PredToolDescriptionHasHiddenText.
	ToolDescriptionHasHiddenText *bool `yaml:"tool_description_has_hidden_text,omitempty"`

	// Agent-scope predicates
	AgentClass        []string `yaml:"agent_class,omitempty"`
	AgentKwargPresent []string `yaml:"agent_kwarg_present,omitempty"`
	// AgentKwargMissing treats a kwarg named by AgentDef.InstrumentedBy as set.
	AgentKwargMissing              []string                  `yaml:"agent_kwarg_missing,omitempty"`
	AgentKwargListEmpty            []string                  `yaml:"agent_kwarg_list_empty,omitempty"`
	AgentKwargValue                *AgentKwargValueExpr      `yaml:"agent_kwarg_value,omitempty"`
	AgentUsesToolKind              []string                  `yaml:"agent_uses_tool_kind,omitempty"`
	AgentGrantsBuiltinTool         []string                  `yaml:"agent_grants_builtin_tool,omitempty"`
	AgentUsesHostedToolClass       []string                  `yaml:"agent_uses_hosted_tool_class,omitempty"`
	AgentIsSubagentOfAny           *bool                     `yaml:"agent_is_subagent_of_any,omitempty"`
	AgentHandoffMissingInputFilter *bool                     `yaml:"agent_handoff_missing_input_filter,omitempty"`
	AgentToolsMatch                *AgentToolsMatchExpr      `yaml:"agent_tools_match,omitempty"`
	AgentHostedToolKwargPresent    *HostedToolKwargExpr      `yaml:"agent_hosted_tool_kwarg_present,omitempty"`
	AgentHostedToolKwargValue      *HostedToolKwargValueExpr `yaml:"agent_hosted_tool_kwarg_value,omitempty"`
	AgentRunCallMaxTurnsMissing    *bool                     `yaml:"agent_run_call_max_turns_missing,omitempty"`
	AgentRunCallUsageLimitsMissing *bool                     `yaml:"agent_run_call_usage_limits_missing,omitempty"`
	AgentMCPServerKwargMissing     *MCPServerKwargExpr       `yaml:"agent_mcp_server_kwarg_missing,omitempty"`
	AgentFileURLForceDownload      *bool                     `yaml:"agent_file_url_force_download,omitempty"`
	// AgentConsequentialToolUngated: the agent holds a tool with a listed effect and shows no
	// listed approval gate; see PredAgentConsequentialToolUngated.
	AgentConsequentialToolUngated *AgentConsequentialToolUngatedExpr `yaml:"agent_consequential_tool_ungated,omitempty"`
	// AgentTransitiveCapabilityExceedsDirect names capabilities (only "shell" is defined)
	// that an agent reaches through its resolved handoff chain and does not wield itself
	// (OAI-210, OAI-211).
	AgentTransitiveCapabilityExceedsDirect []string `yaml:"transitive_capability_exceeds_direct,omitempty"`
	// AgentRunCallWallClockTimeoutMissing: see PredAgentRunCallWallClockTimeoutMissing.
	AgentRunCallWallClockTimeoutMissing *bool `yaml:"agent_run_call_wall_clock_timeout_missing,omitempty"`
	// AgentKwargsObserved is true iff discovery resolved the agent's call site
	// (kwargs captured, not opaque) — see PredAgentKwargsObserved.
	AgentKwargsObserved *bool `yaml:"agent_kwargs_observed,omitempty"`
	// AgentCheckpointerInMemory: see PredAgentCheckpointerInMemory.
	AgentCheckpointerInMemory *bool `yaml:"agent_checkpointer_in_memory,omitempty"`
	// AgentServerReachable: see PredAgentServerReachable.
	AgentServerReachable *bool `yaml:"agent_server_reachable,omitempty"`
	// AgentDeepAgentShellExecuteUngated: see PredAgentDeepAgentShellExecuteUngated.
	AgentDeepAgentShellExecuteUngated *bool `yaml:"agent_deep_agent_shell_execute_ungated,omitempty"`

	// Subagent-scope predicates
	SubagentGrantsTool       []string `yaml:"subagent_grants_tool,omitempty"`
	SubagentInheritsAllTools *bool    `yaml:"subagent_inherits_all_tools,omitempty"`

	// Skill-scope predicates
	SkillAllowsUnrestrictedShell            *bool    `yaml:"skill_allows_unrestricted_shell,omitempty"`
	SkillAllowsTool                         []string `yaml:"skill_allows_tool,omitempty"`
	SkillAllowsUnrestrictedTool             []string `yaml:"skill_allows_unrestricted_tool,omitempty"`
	SkillModelInvocable                     *bool    `yaml:"skill_model_invocable,omitempty"`
	SkillBodyHasDynamicExec                 *bool    `yaml:"skill_body_has_dynamic_exec,omitempty"`
	SkillDynamicExecTouchesNetworkOrSecrets *bool    `yaml:"skill_dynamic_exec_touches_network_or_secrets,omitempty"`
	// Static batch 18 (schema 65): a dynamic-context command holds $ARGUMENTS or $0..$9 (CSKILL-097).
	SkillDynamicExecUsesArguments        *bool               `yaml:"skill_dynamic_exec_uses_arguments,omitempty"`
	SkillReferencesExternalURL           *bool               `yaml:"skill_references_external_url,omitempty"`
	SkillBodyHasInjectionMarker          *bool               `yaml:"skill_body_has_injection_marker,omitempty"`
	SkillBundledScriptNetworkEgress      *bool               `yaml:"skill_bundled_script_network_egress,omitempty"`
	SkillBundledScriptReadsSecrets       *bool               `yaml:"skill_bundled_script_reads_secrets,omitempty"`
	SkillBundledFileHasHardcodedSecret   *bool               `yaml:"skill_bundled_file_has_hardcoded_secret,omitempty"`
	SkillBundledScriptDecodesAndExecutes *bool               `yaml:"skill_bundled_script_decodes_and_executes,omitempty"`
	SkillBundledScriptDestructiveCommand *bool               `yaml:"skill_bundled_script_destructive_command,omitempty"`
	SkillBundledScriptPrintsSecret       *bool               `yaml:"skill_bundled_script_prints_secret,omitempty"`
	SkillBundledFileIsOpaque             *bool               `yaml:"skill_bundled_file_is_opaque,omitempty"`
	SkillUnpinnedInstall                 *bool               `yaml:"skill_unpinned_install,omitempty"`
	SkillDownloadExecUnverified          *bool               `yaml:"skill_download_exec_unverified,omitempty"`
	SkillDescriptionToolMismatch         *bool               `yaml:"skill_description_tool_mismatch,omitempty"`
	SkillHasDescription                  *bool               `yaml:"skill_has_description,omitempty"`
	SkillIsAgentSpecific                 *bool               `yaml:"skill_is_agent_specific,omitempty"`
	SkillHasDuplicateToolRefs            *bool               `yaml:"skill_has_duplicate_tool_refs,omitempty"`
	SkillBodyHasText                     []string            `yaml:"skill_body_has_text,omitempty"`
	SkillNameHasText                     []string            `yaml:"skill_name_has_text,omitempty"`
	SkillDescriptionHasText              []string            `yaml:"skill_description_has_text,omitempty"`
	SkillTextMatches                     *SkillTextMatchExpr `yaml:"skill_text_matches,omitempty"`

	// Slash-command-scope predicates
	SlashCommandAllowsUnrestrictedShell *bool    `yaml:"slash_command_allows_unrestricted_shell,omitempty"`
	SlashCommandModelInvocable          *bool    `yaml:"slash_command_model_invocable,omitempty"`
	SlashCommandAllowsUnrestrictedTool  []string `yaml:"slash_command_allows_unrestricted_tool,omitempty"`
	// Static batch 18 (schema 65, CCMD-004).
	SlashCommandDynamicExecUsesArguments *bool `yaml:"slash_command_dynamic_exec_uses_arguments,omitempty"`
	// Static batch 18 (schema 65, CCMD-005): a same-named skill directory runs in place of the file.
	SlashCommandShadowedBySkill *bool `yaml:"slash_command_shadowed_by_skill,omitempty"`

	// Repo-scope predicates
	RepoHasSDKInCode                        []string                    `yaml:"repo_has_sdk_in_code,omitempty"`
	RepoComponentPresent                    []string                    `yaml:"repo_component_present,omitempty"`
	RepoUsesDefaultTracing                  *bool                       `yaml:"repo_uses_default_tracing,omitempty"`
	RepoClaudeDefaultModeIs                 []string                    `yaml:"repo_claude_default_mode_is,omitempty"`
	RepoClaudeOptionsPermissionModeIs       []string                    `yaml:"repo_claude_options_permission_mode_is,omitempty"`
	RepoClaudeOptionsMaxTurnsMissing        *bool                       `yaml:"repo_claude_options_max_turns_missing,omitempty"`
	RepoClaudeOptionsDisallowedToolsMissing *bool                       `yaml:"repo_claude_options_disallowed_tools_missing,omitempty"`
	RepoClaudeOptionsModeWithoutKwarg       *ClaudeOptionsModeKwargExpr `yaml:"repo_claude_options_mode_without_kwarg,omitempty"`

	// Pre-trust project-config predicates (category agent_config). Each is true
	// when the corresponding ProjectConfigFacts slice is non-empty.
	RepoProjectMCPAutoenable             *bool `yaml:"repo_project_mcp_autoenable,omitempty"`
	RepoProjectHookRunsUntrustedCmd      *bool `yaml:"repo_project_hook_runs_untrusted_command,omitempty"`
	RepoWorkspaceEnvOverridesTrust       *bool `yaml:"repo_workspace_env_overrides_trust,omitempty"`
	RepoEditorAgentAutoApprove           *bool `yaml:"repo_editor_agent_auto_approve,omitempty"`
	RepoMCPConfigLaunchesLocalCommand    *bool `yaml:"repo_mcp_config_launches_local_command,omitempty"`
	RepoMCPConfigLaunchesUnpinnedPackage *bool `yaml:"repo_mcp_config_launches_unpinned_package,omitempty"`
	RepoMCPConfigUnscopedCredential      *bool `yaml:"repo_mcp_config_unscoped_credential,omitempty"`
	RepoMCPConfigRemotePlainHTTP         *bool `yaml:"repo_mcp_config_remote_plain_http,omitempty"`
	RepoCodexHookRunsRepoCommand         *bool `yaml:"repo_codex_hook_runs_repo_command,omitempty"`
	RepoAgentsMdHasHiddenText            *bool `yaml:"repo_agents_md_has_hidden_text,omitempty"`
	RepoHarnessGuidanceHasHiddenText     *bool `yaml:"repo_harness_guidance_has_hidden_text,omitempty"`
	RepoGuidanceFileHasHiddenText        *bool `yaml:"repo_guidance_file_has_hidden_text,omitempty"`
	// Guidance-file text predicates (AGCFG-022, AGCFG-023).
	RepoGuidanceTextMatches              *GuidanceTextMatchExpr `yaml:"repo_guidance_text_matches,omitempty"`
	RepoGuidanceDirectsUnverifiedInstall *bool                  `yaml:"repo_guidance_directs_unverified_install,omitempty"`
	// Trace predicates (OBS-015, OBS-016).
	RepoJudgeModelFloatingAlias *bool    `yaml:"repo_judge_model_floating_alias,omitempty"`
	RepoOtelSpanAttrsMissing    []string `yaml:"repo_otel_span_attrs_missing,omitempty"`
	RepoHasConsequentialTool    *bool    `yaml:"repo_has_consequential_tool,omitempty"`
	// Agent-config PR approval and CODEOWNERS predicates (CI-006, CI-007).
	RepoAgentCodeApprovesPRs *bool `yaml:"repo_agent_code_approves_prs,omitempty"`
	RepoCodeownersGap        *bool `yaml:"repo_codeowners_gap,omitempty"`

	// CI workflow predicates (category ci). Each is true when the corresponding
	// CIWorkflowFacts slice is non-empty (one hit per agent step; per checkout step for CI-003).
	RepoCIAgentUntrustedTriggerUngated     *bool `yaml:"repo_ci_agent_untrusted_trigger_ungated,omitempty"`
	RepoCIAgentUntrustedTriggerPrivileged  *bool `yaml:"repo_ci_agent_untrusted_trigger_privileged,omitempty"`
	RepoCIAgentCheckoutPersistsCredentials *bool `yaml:"repo_ci_agent_checkout_persists_credentials,omitempty"`
	RepoCIAgentUnrestrictedShell           *bool `yaml:"repo_ci_agent_unrestricted_shell,omitempty"`
	RepoCIAgentNoEgressRestriction         *bool `yaml:"repo_ci_agent_no_egress_restriction,omitempty"`

	RepoSettingsPreapproveUserContentFetch *bool `yaml:"repo_settings_preapprove_user_content_fetch,omitempty"`
	RepoSettingsAllowExecCapablePrefix     *bool `yaml:"repo_settings_allow_exec_capable_prefix,omitempty"`
	RepoSettingsEnvRedirectsModelEndpoint  *bool `yaml:"repo_settings_env_redirects_model_endpoint,omitempty"`
	RepoSettingsAllowAllBash               *bool `yaml:"repo_settings_allow_all_bash,omitempty"`
	RepoScriptRunsAgentCliWithBypassFlag   *bool `yaml:"repo_script_runs_agent_cli_with_bypass_flag,omitempty"`
	RepoAgentServerAllowsAnyOrigin         *bool `yaml:"repo_agent_server_allows_any_origin,omitempty"`
	RepoAgentServerExposedWithoutKey       *bool `yaml:"repo_agent_server_exposed_without_key,omitempty"`
	RepoSettingsAllowUnscopedGrant         *bool `yaml:"repo_settings_allow_unscoped_grant,omitempty"`
	// RepoSettingsAllowOutsideProjectPath: static batch 13 (schema 59), AGCFG-027.
	RepoSettingsAllowOutsideProjectPath    *bool `yaml:"repo_settings_allow_outside_project_path,omitempty"`
	RepoClaudeSettingsLocalCommitted       *bool `yaml:"repo_claude_settings_local_committed,omitempty"`
	RepoMCPConfigLaunchesDeprecatedPackage *bool `yaml:"repo_mcp_config_launches_deprecated_package,omitempty"`
	RepoMCPHardcodedCredential             *bool `yaml:"repo_mcp_hardcoded_credential,omitempty"`
	// RepoMCPConfigEnvLoadsCode: a JSON MCP client config server entry whose env sets a code-loading variable (MCPCFG-007).
	RepoMCPConfigEnvLoadsCode *bool `yaml:"repo_mcp_config_env_loads_code,omitempty"`

	// RepoCallKwargMatches is a list of call-site specs; the predicate holds when repo code
	// has a call that matches any one of them (AGCFG-019, 020, 021). It reads
	// RepoInventory.CallKwargs.
	RepoCallKwargMatches []CallKwargSpec `yaml:"repo_call_kwarg_matches,omitempty"`

	// RepoSourceReachesSink: a one-function flow from model output or a function parameter to a
	// shell, code-execution or resume sink in repo code (RAW-003, CSDK-209); see RepoSourceReachesSinkExpr.
	RepoSourceReachesSink *RepoSourceReachesSinkExpr `yaml:"repo_source_reaches_sink,omitempty"`

	// RepoMCPServerBindsAllInterfacesUnprotected is true when MCP server code starts an HTTP
	// transport on a literal wildcard host with no auth or allow-list in the file (MCP-203).
	RepoMCPServerBindsAllInterfacesUnprotected *bool `yaml:"repo_mcp_server_binds_all_interfaces_unprotected,omitempty"`

	// MCP code predicates (MCP-204 to MCP-210). Each is true when the matching MCPCodeFact kind
	// is present in the inventory.
	RepoMCPPrefixContainmentUnsafe        *bool `yaml:"repo_mcp_prefix_containment_unsafe,omitempty"`
	RepoMCPStdioClientNonliteralCommand   *bool `yaml:"repo_mcp_stdio_client_nonliteral_command,omitempty"`
	RepoMCPServerBearerWithoutAudience    *bool `yaml:"repo_mcp_server_bearer_without_audience,omitempty"`
	RepoMCPClientOpensServerURL           *bool `yaml:"repo_mcp_client_opens_server_url,omitempty"`
	RepoMCPServerSharesTransport          *bool `yaml:"repo_mcp_server_shares_transport,omitempty"`
	RepoMCPServerDNSRebindingDisabled     *bool `yaml:"repo_mcp_server_dns_rebinding_disabled,omitempty"`
	RepoMCPServerInstallsPackageFromInput *bool `yaml:"repo_mcp_server_installs_package_from_input,omitempty"`

	// Static batch 12 (schema 58). The first two read the MCPCodeFact kind of the same meaning.
	RepoTLSVerifyOffInCertHandler         *bool `yaml:"repo_tls_verify_off_in_cert_handler,omitempty"`
	RepoMCPResultErrorDropped             *bool `yaml:"repo_mcp_result_error_dropped,omitempty"`
	RepoAgentConfigOverridesModelEndpoint *bool `yaml:"repo_agent_config_overrides_model_endpoint,omitempty"`
	RepoGuidanceProhibitionUnenforced     *bool `yaml:"repo_guidance_prohibition_unenforced,omitempty"`

	// Static batch 14 (schema 60). The last two read the MCPCodeFact kind of the same meaning.
	RepoSettingsReopensCredentialLocation *bool `yaml:"repo_settings_reopens_credential_location,omitempty"`
	RepoSettingsHTTPHookOutsideSandbox    *bool `yaml:"repo_settings_http_hook_outside_sandbox,omitempty"`
	RepoAIOSandboxPublishedOnAllHosts     *bool `yaml:"repo_aio_sandbox_published_on_all_hosts,omitempty"`
	RepoMCPListenWithoutHost              *bool `yaml:"repo_mcp_listen_without_host,omitempty"`
	RepoJWTIssuerFromToken                *bool `yaml:"repo_jwt_issuer_from_token,omitempty"`

	// Static batch 15 (schema 61).
	RepoSettingsGuardHookFailsOpen    *bool `yaml:"repo_settings_guard_hook_fails_open,omitempty"`
	RepoHookScriptMissingOrCommaMatch *bool `yaml:"repo_hook_script_missing_or_matcher_comma,omitempty"`
	RepoCircleCIMCPRemoteWithoutAuth  *bool `yaml:"repo_circleci_mcp_remote_without_auth,omitempty"`
	RepoClaudeOtelContentCapture      *bool `yaml:"repo_claude_otel_content_capture,omitempty"`

	// Static batch 16 (schema 62).
	RepoViteDevServerExposedAffectedVersion *bool `yaml:"repo_vite_dev_server_exposed_affected_version,omitempty"`
	RepoManagedMCPSkillsWithoutRule         *bool `yaml:"repo_managed_mcp_skills_without_rule,omitempty"`
	RepoFrontmcpVercelBuildAffectedVersion  *bool `yaml:"repo_frontmcp_vercel_build_affected_version,omitempty"`
	RepoOtelExporterLiteralCredential       *bool `yaml:"repo_otel_exporter_literal_credential,omitempty"`
	// Static batch 18 (schema 65): AGCFG-035 and CSDK-210.
	RepoEditorWorkspaceTrustOverride             *bool `yaml:"repo_editor_workspace_trust_override,omitempty"`
	RepoClaudeAgentOptionsSettingsSandboxDropped *bool `yaml:"repo_claude_agent_options_settings_sandbox_dropped,omitempty"`
	SkillFileCharsetHazard                       *bool `yaml:"skill_file_charset_hazard,omitempty"`
	ToolUpdateOmissionUnstated                   *bool `yaml:"tool_update_omission_unstated,omitempty"`
	// Static batch 17 (schema 63). repo_ai_message_rendered_as_html reads the MCPCodeFact kind
	// ai_message_raw_html (VAI-202); repo_template_fields_rendered_in_execute reads the kind
	// template_fields_rendered_in_execute (RAW-005); repo_llm_output_reaches_template_source reads
	// RepoInventory.RepoFlows with source llm_output and sink template_source (RAW-004).
	RepoAIMessageRenderedAsHTML         *bool `yaml:"repo_ai_message_rendered_as_html,omitempty"`
	RepoLLMOutputReachesTemplateSource  *bool `yaml:"repo_llm_output_reaches_template_source,omitempty"`
	RepoTemplateFieldsRenderedInExecute *bool `yaml:"repo_template_fields_rendered_in_execute,omitempty"`
	// Static batch 11 (schema 57). Each reads the MCPCodeFact kind of the same meaning.
	RepoHTTPHostOnlyLocalGate         *bool `yaml:"repo_http_host_only_local_gate,omitempty"`
	RepoAllowlistHelperSkipsMissingID *bool `yaml:"repo_allowlist_helper_skips_missing_id,omitempty"`
	RepoOpenlitGuardFailsOpen         *bool `yaml:"repo_openlit_guard_fails_open,omitempty"`

	// Observability predicates. repo_has_observability is ALSO valid at agent
	// scope (the first dual-scope predicate in the catalog) — see EvaluateAgent.
	RepoHasObservability             *bool    `yaml:"repo_has_observability,omitempty"`
	RepoObservabilityInspectable     *bool    `yaml:"repo_observability_inspectable,omitempty"`
	RepoObservabilityInitialized     *bool    `yaml:"repo_observability_initialized,omitempty"`
	RepoObservabilityVendor          []string `yaml:"repo_observability_vendor,omitempty"`
	RepoObservabilityConsoleOnly     *bool    `yaml:"repo_observability_console_only,omitempty"`
	RepoObservabilityCapturesContent *bool    `yaml:"repo_observability_captures_content,omitempty"`
	RepoObservabilityDeclared        *bool    `yaml:"repo_observability_declared,omitempty"`

	// agent-reliability-otel-labels predicates: the three rungs OBS-006..008
	// walk. They read RepoInventory.OtelLabelsSignals, which is kept apart from
	// the observability signals above — see models.OtelLabelsSignal.
	RepoOtelLabelsInstalled   *bool `yaml:"repo_otel_labels_installed,omitempty"`
	RepoOtelLabelsInitialized *bool `yaml:"repo_otel_labels_initialized,omitempty"`
	RepoOtelLabelsImplemented *bool `yaml:"repo_otel_labels_implemented,omitempty"`

	// agent-reliability-otel-labels correctness predicates (OBS-009..012).
	// Test-file signals never count (spec D8).
	RepoOtelLabelsRunShared             *bool `yaml:"repo_otel_labels_run_shared,omitempty"`
	RepoOtelLabelsToolSpanFailureUnsafe *bool `yaml:"repo_otel_labels_tool_span_failure_unsafe,omitempty"`
	RepoOtelLabelsAttemptConstant       *bool `yaml:"repo_otel_labels_attempt_constant,omitempty"`
	RepoOtelLabelsRunEndSuccessOnly     *bool `yaml:"repo_otel_labels_run_end_success_only,omitempty"`

	// Reasoning-label predicates (OBS-013..014). Test-file signals never count.
	RepoOtelLabelsReasoningUnhashed *bool `yaml:"repo_otel_labels_reasoning_unhashed,omitempty"`
	RepoOtelLabelsReasoningLabelled *bool `yaml:"repo_otel_labels_reasoning_labelled,omitempty"`
	RepoModelReasoningEnabled       *bool `yaml:"repo_model_reasoning_enabled,omitempty"`

	// RepoLangGraphPlatformConfigPresent is ALSO valid at agent scope (dual-scope,
	// like repo_has_observability): a langgraph.json means LangGraph Platform
	// injects its own checkpointer.
	RepoLangGraphPlatformConfigPresent *bool `yaml:"repo_langgraph_platform_config_present,omitempty"`

	// Raw provider-SDK tool-loop predicates (category raw_llm_sdk).
	RepoRawAnthropicToolOutputInSystem *bool `yaml:"repo_raw_anthropic_tool_output_in_system,omitempty"`
	RepoRawOpenAIToolOutputInSystem    *bool `yaml:"repo_raw_openai_tool_output_in_system,omitempty"`
}

// SkillTextMatchExpr matches skill text (name/description/body) at
// sentence granularity, with word-boundary term matching and optional
// same-sentence context requirements. This is the sentence-scoped
// alternative to the raw substring predicates (skill_body_has_text,
// skill_name_has_text, skill_description_has_text) for rules where a bare
// substring match produces confirmed false positives — CSKILL-080/081.
//
// Fields lists which of name/description/body to scan. Terms are matched
// case-insensitively at word boundaries, allowing the inflection suffixes
// s/es/ed/ing (so "sign" also matches "signs"/"signed"/"signing" but not
// "design" or "assign"). For the name field, "-" and "_" count as word
// separators (name is a kebab/snake slug); for description and body, "-"
// is a word character, so "case-sensitive" does not match "sensitive".
//
// A sentence (split on . ! ? / newline / markdown list-item or heading
// starts) matches when it contains a Terms hit, AND — if RequireContext is
// non-empty — also contains a RequireContext hit in the same sentence, AND
// contains no ExcludeContext hit. RequireContext and ExcludeContext use the
// same word-boundary/inflection matching as Terms.
type SkillTextMatchExpr struct {
	Fields         []string `yaml:"fields"`
	Terms          []string `yaml:"terms"`
	RequireContext []string `yaml:"require_context,omitempty"`
	ExcludeContext []string `yaml:"exclude_context,omitempty"`
}

// GuidanceTextMatchExpr matches the sentences of the agent guidance files
// (repo_guidance_text_matches). A sentence ends at a line break or at ".", "!"
// or "?" followed by white space. A group matches a sentence that contains one of
// its Terms, one of its RequireContext phrases when that list is non-empty, and
// none of its ExcludeContext phrases. Phrases are fixed text, matched
// case-insensitively; a phrase that starts or ends with a letter or digit must
// sit on a word boundary there. The predicate is true when any group matches any
// sentence.
type GuidanceTextMatchExpr struct {
	Groups []GuidanceTextGroup `yaml:"groups"`
}

// GuidanceTextGroup is one set of phrases for GuidanceTextMatchExpr.
type GuidanceTextGroup struct {
	Terms          []string `yaml:"terms"`
	RequireContext []string `yaml:"require_context,omitempty"`
	ExcludeContext []string `yaml:"exclude_context,omitempty"`
}

// ClaudeOptionsModeKwargExpr matches a single ClaudeAgentOptions(...)
// construction site whose permission_mode is one of Modes AND which does not
// set Kwarg. Unlike the separate repo_claude_options_permission_mode_is /
// repo_claude_options_*_missing predicates — both of which read across every
// ClaudeAgentOptions in the repo independently — this correlates both facts
// at the SAME construction site, so a repo with two options objects (one
// bypassPermissions with no deny-list, one safe with a deny-list) still
// fires: the repo-wide combination of the two separate predicates would
// silently go quiet because *some* construction sets the kwarg.
//
// Opaque (built with ** unpacking) construction sites are NOT skipped here,
// unlike repoClaudeOptionsMissingKwarg — a kwarg hidden inside the unpacked
// dict simply reads as absent, so an unreadable deny-list is correctly
// treated as no mitigation for this specific site. See predicates.go.
type ClaudeOptionsModeKwargExpr struct {
	Modes []string `yaml:"modes"`
	Kwarg string   `yaml:"kwarg"`
}

// ToolDecoratorKwargValueExpr matches a decorator kwarg to a specific value.
type ToolDecoratorKwargValueExpr struct {
	Kwarg string `yaml:"kwarg"`
	Value string `yaml:"value"`
}

// AgentKwargValueExpr matches an agent constructor kwarg (dotted-path) to a value.
type AgentKwargValueExpr struct {
	Kwarg string `yaml:"kwarg"`
	Value string `yaml:"value"` // compared after quote-stripping for string literals
}

// HostedToolKwargExpr matches the presence of a kwarg on a hosted-tool instance
// of the named class wired to the agent (e.g. BashTool's `policy`).
type HostedToolKwargExpr struct {
	Class string `yaml:"class"`
	Kwarg string `yaml:"kwarg"` // dotted-path supported
}

// HostedToolKwargValueExpr matches a hosted-tool instance's kwarg to a value
// (e.g. ShellTool's needs_approval == "True").
type HostedToolKwargValueExpr struct {
	Class string `yaml:"class"`
	Kwarg string `yaml:"kwarg"`
	Value string `yaml:"value"` // compared after quote-stripping for string literals
}

// CallKwargSpec is one alternative of repo_call_kwarg_matches. Callee lists exact callee
// names (the last name of the call, so `mcp.StdioServerParameters(...)` is
// StdioServerParameters); CalleeContains lists substrings of the callee name, compared in lower
// case; with both empty any callee matches. Kwarg is the keyword or object-property name and
// Value is the judged value: environ (the whole parent environment), true or false.
type CallKwargSpec struct {
	Callee         []string `yaml:"callee,omitempty"`
	CalleeContains []string `yaml:"callee_contains,omitempty"`
	Kwarg          string   `yaml:"kwarg"`
	Value          string   `yaml:"value"`
}

// MCPServerKwargExpr matches the absence of a kwarg on an MCP server instance
// of any of the named classes wired to the agent via mcp_servers=/mcpServers:
// (e.g. MCPServerStdio's tool_filter). Classes is a list, not a single string
// like HostedToolKwargExpr.Class: unlike a hosted-tool rule (one rule, one
// tool class), MCPServerStdio/Sse/StreamableHttp all share tool_filter as the
// same allow-list mechanism, so one rule must check all three without a
// separate agent_uses_mcp_server_class clause — the class check is already
// implied by finding a matching ref in the loop.
type MCPServerKwargExpr struct {
	Classes []string `yaml:"classes"`
	Kwarg   string   `yaml:"kwarg"` // dotted-path supported
}

// ParamNameMatchExpr matches parameter names against exact/contains/suffix/prefix patterns.
type ParamNameMatchExpr struct {
	Exact    []string `yaml:"exact,omitempty"`
	Contains []string `yaml:"contains,omitempty"`
	Suffixes []string `yaml:"suffixes,omitempty"`
	Prefixes []string `yaml:"prefixes,omitempty"`
}

// CallWithoutKwargExpr fires when a matching call is missing the named keyword argument.
type CallWithoutKwargExpr struct {
	Callees []string `yaml:"callees"`
	Missing string   `yaml:"missing"`
}

// CallUsesUnnormalizedPathParamExpr fires when a path-like param (or a local
// name bound from it) flows to an I/O call AND that name has not been
// validated in the function: normalized (.resolve()/realpath()) or passed to a
// same-file path validator. Per-name: a tool with two path params and one
// .resolve() still fires on the unresolved one. See
// PredCallUsesUnnormalizedPathParam.
type CallUsesUnnormalizedPathParamExpr struct {
	Callees        []string `yaml:"callees,omitempty"`
	CalleePrefixes []string `yaml:"callee_prefixes,omitempty"`
}

// AgentToolsMatchExpr fires when one tool the agent holds takes a parameter named in ParamNames
// (case-insensitive, exact) and a different tool the agent holds has a name that matches
// OtherToolNameRegex. The tool name is split at lower-to-upper case changes and at hyphens
// into underscore form and lowercased before the match.
type AgentToolsMatchExpr struct {
	ParamNames         []string `yaml:"param_names"`
	OtherToolNameRegex string   `yaml:"other_tool_name_regex"`
}

// AgentConsequentialToolUngatedExpr fires when an agent holds a tool whose ToolDef.Effects
// include one of Effects (named, shell, code_exec, file_write) and no gate is shown. A gate
// is a tool decorator or wrapper kwarg in ToolGateKwargs (present, value not False or None),
// a body call in ToolGateCalls (interrupt, request_confirmation, ApprovalRequired), an agent
// kwarg in AgentGateKwargs (present, not None), or a name from AgentGateText in the text of
// any agent kwarg.
type AgentConsequentialToolUngatedExpr struct {
	Effects         []string `yaml:"effects"`
	ToolGateKwargs  []string `yaml:"tool_gate_kwargs,omitempty"`
	ToolGateCalls   []string `yaml:"tool_gate_calls,omitempty"`
	AgentGateKwargs []string `yaml:"agent_gate_kwargs,omitempty"`
	AgentGateText   []string `yaml:"agent_gate_text,omitempty"`
}
