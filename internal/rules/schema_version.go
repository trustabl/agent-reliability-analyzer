package rules

// SupportedSchemaVersion is the highest rule-schema version this engine build
// understands. A rule pack declares the schema version it targets in its
// manifest.yaml.
//
// Forward-compatible loading (see rules.LoadLenient): the engine NO LONGER
// rejects a pack just because its schema_version exceeds this constant. It
// loads the pack leniently — a rule that references a scope, applies_to value,
// language, or predicate this build lacks is skipped (surfaced as a stderr
// warning, the META-005 info finding, and ScanResult.RulesSkipped), and the scan
// proceeds with the rules it does understand. A pack is refused only when it has no usable manifest
// (ErrNoCompatibleRules) or when NO rule is evaluable at all
// (ErrAllRulesIncompatible). This decouples additive rule updates from binary
// upgrades: shipping a new predicate no longer locks every older binary out of
// the entire pack — older binaries skip the rules they can't evaluate and keep
// running the rest.
//
// Bumping this constant is therefore an informational signal — it advertises
// this build's support level, drives the "rules are newer than this build"
// warning, and is folded into ScanID so the ID stays honest about the effective
// ruleset — NOT a fleet-wide gate. Bump it when this build gains a new predicate
// or schema field.
//
// Make BREAKING changes by RENAMING the predicate (or field), never by silently
// redefining an existing one: an old binary then sees an unknown key and skips
// that rule (safe) instead of mis-evaluating a predicate whose meaning changed.
// That rename discipline is what keeps lenient loading safe without a hard
// version gate.
//
// Schema 28 adds the CI workflow predicates (repo_ci_agent_*), the `ci`
// category and the `github_actions` repo applies_to token.
//
// Schema 29 adds the subagent_inherits_all_tools predicate (subagent scope).
//
// Schema 30 adds the repo_mcp_config_launches_unpinned_package predicate
// (repo scope).
//
// Schema 31 adds the repo_settings_preapprove_user_content_fetch predicate
// (repo scope).
//
// Schema 32 adds the tool_claim_use predicate (tool scope) and the claim_use
// discovery fact.
//
// Schema 33 adds the claim_use fact on CrewAI and Pydantic AI tools and the
// repo-level claim mediator pass (analysis.ApplyClaimMediators).
//
// Schema 34 adds ToolDef.InputKeys, so tool_claim_use sees a claim declared in a
// Claude Agent SDK tool's input schema.
//
// Schema 35 adds the claim_use fact on TypeScript OpenAI Agents tools.
//
// Schema 36 adds the claim_use fact on Google ADK FunctionTool and AutoGen tools.
//
// Schema 37 adds the repo_settings_allow_exec_capable_prefix predicate (repo
// scope).
//
// Schema 38 adds the repo_mcp_config_unscoped_credential and
// repo_mcp_config_remote_plain_http predicates (repo scope).
//
// Schema 39 adds the repo_guidance_file_has_hidden_text predicate (repo scope).
//
// Schema 40 adds the repo_settings_env_redirects_model_endpoint predicate (repo
// scope).
//
// Schema 41 adds the repo_settings_allow_all_bash and
// repo_script_runs_agent_cli_with_bypass_flag predicates (repo scope).
//
// Schema 42 adds the repo_otel_labels_reasoning_unhashed,
// repo_otel_labels_reasoning_labelled and repo_model_reasoning_enabled predicates
// (repo scope), read by the reasoning-label rules OBS-013..014.
//
// Schema 43 adds the repo_agent_server_allows_any_origin and
// repo_agent_server_exposed_without_key predicates (repo scope, category
// agent_server).
//
// Schema 44 adds the agent_deep_agent_shell_execute_ungated predicate (agent
// scope) and the langchain_deep_agent applies_to token.
//
// Schema 45 adds the slash_command scope (applies_to claude_slash_command) and its three
// predicates, slash_command_allows_unrestricted_shell, slash_command_model_invocable and
// slash_command_allows_unrestricted_tool. A binary without the scope skips those
// rules with META-005.
//
// Schema 46 adds the tool_description_has_hidden_text predicate (tool scope) and the
// repo_mcp_server_binds_all_interfaces_unprotected predicate (repo scope). Provisional: this branch
// numbers it after main's 45.
//
// Schema 47 adds seven predicates: repo_settings_allow_unscoped_grant,
// repo_claude_settings_local_committed and repo_mcp_config_launches_deprecated_package (repo
// scope), and skill_bundled_script_decodes_and_executes,
// skill_bundled_script_destructive_command, skill_bundled_file_is_opaque and
// skill_unpinned_install (skill scope). A binary below 47 skips the rules that use them with
// META-005.
//
// Schema 48 adds nine predicates: repo_mcp_prefix_containment_unsafe,
// repo_mcp_stdio_client_nonliteral_command, repo_mcp_server_bearer_without_audience,
// repo_mcp_client_opens_server_url, repo_mcp_server_shares_transport,
// repo_mcp_server_dns_rebinding_disabled and repo_mcp_server_installs_package_from_input (repo
// scope), and agent_handoff_missing_input_filter and agent_tools_match (agent scope). A binary
// below 48 skips the rules that use them with META-005.
//
// Schema 49 adds the repo_call_kwarg_matches predicate (repo scope) and the
// transitive_capability_exceeds_direct predicate (agent scope). Batch 2 holds 48.
//
// Schema 50 adds repo_guidance_text_matches, repo_guidance_directs_unverified_install (guidance
// files), repo_judge_model_floating_alias, repo_otel_span_attrs_missing and
// repo_has_consequential_tool (repo scope). 48 is held by static batch 2 and 49 by static
// batch 4, both merged; 50 is provisional. A binary below 50 skips the rules that use them
// with META-005.
//
// Schema 51 adds the tool_source_reaches_sink predicate (tool scope) over
// ToolDef.TaintFlows, the one-function taint pass in analysis/taint*.go. A binary below 51 skips
// the rules that use it with META-005.
//
// Schema 52 adds agent_consequential_tool_ungated (agent scope), repo_agent_code_approves_prs and
// repo_codeowners_gap (repo scope). Static batch 8 holds 52 on top of batch 6's 51 (merged).
// A binary below 52 skips the rules that use them with META-005.
//
// Schema 53 adds three predicates: tool_flow_reaches_sink (tool scope), repo_source_reaches_sink
// (repo scope) and skill_bundled_script_prints_secret (skill scope). They read the secret_env,
// llm_output and handler_param sources the taint pass gained in static batch 7, and tool_flow_reaches_sink
// also reads the memory_write sink. tool_source_reaches_sink is unchanged. A binary below 53 skips
// the rules that use them with META-005.
//
// Schema 54 adds two predicates: skill_download_exec_unverified (skill scope) and
// tool_param_reaches_reflect_call (tool scope). The last reads the reflect_call sink the taint pass
// gained in static batch 9. tool_source_reaches_sink keeps its closed sink set: a build below 54
// rejects a sink value it does not know, so the new sink has its own predicate and a binary below 54
// skips the rules that use it with META-005.
//
// Schema 55 adds two predicates: repo_mcp_config_env_loads_code (repo scope, reads
// ProjectConfigFacts.CodeLoadingMCPEnv) and tool_credential_header_follows_redirects (tool
// scope). A binary below 55 skips the rules that use them with META-005.
//
// Schema 56 adds the repo_mcp_hardcoded_credential predicate (repo scope): a literal credential in a
// request header or MCP client option, read from MCP client configs with a remote URL and from
// Python and TypeScript source (AGCFG-024). A binary below 56 skips the rule with META-005.
//
// Schema 57 adds three predicates read from MCPCodeFact kinds: repo_http_host_only_local_gate,
// repo_allowlist_helper_skips_missing_id and repo_openlit_guard_fails_open (static batch 11). A
// binary below 57 skips the rules that use them with META-005.
//
// Schema 58 adds six predicates: tool_update_omission_unstated (tool scope),
// skill_file_charset_hazard (skill scope), repo_agent_config_overrides_model_endpoint and
// repo_guidance_prohibition_unenforced (repo scope, ProjectConfigFacts) and
// repo_tls_verify_off_in_cert_handler and repo_mcp_result_error_dropped (repo scope, MCPCodeFact
// kinds). Schemas 55 (static batch 10), 56 (AGCFG-024) and 57 (static batch 11) are merged from main.
// A binary below 58 skips the rules that use them with META-005.
//
// Schema 59 adds the repo_settings_allow_outside_project_path predicate (repo scope, reads
// ProjectConfigFacts.OutsideProjectFileAllow): a committed Read or Edit allow entry anchored at "//"
// or "~" (AGCFG-027, static batch 13). A binary below 59 skips the rule with META-005.
//
// Schema 60 adds five predicates (static batch 14): repo_settings_reopens_credential_location,
// repo_settings_http_hook_outside_sandbox and repo_aio_sandbox_published_on_all_hosts (repo scope,
// ProjectConfigFacts) and repo_mcp_listen_without_host and repo_jwt_issuer_from_token (repo scope,
// MCPCodeFact kinds). Schema 59 (static batch 13) comes first. A binary below 60 skips the
// rules that use them with META-005.
//
// Schema 61 adds four predicates (static batch 15, repo scope, ProjectConfigFacts):
// repo_settings_guard_hook_fails_open, repo_hook_script_missing_or_matcher_comma,
// repo_circleci_mcp_remote_without_auth and repo_claude_otel_content_capture. A binary below 61 skips
// the rules that use them with META-005.
//
// Schema 62 adds four predicates (static batch 16, repo scope, ProjectConfigFacts):
// repo_vite_dev_server_exposed_affected_version, repo_managed_mcp_skills_without_rule,
// repo_frontmcp_vercel_build_affected_version and repo_otel_exporter_literal_credential. A binary below
// 62 skips the rules that use them with META-005.
//
// Schema 63 (static batch 17) adds four predicates: repo_ai_message_rendered_as_html and
// repo_template_fields_rendered_in_execute (repo scope, MCPCodeFact kinds ai_message_raw_html and
// template_fields_rendered_in_execute), repo_llm_output_reaches_template_source (repo scope,
// RepoFlows) and tool_param_reaches_template_source (tool scope, TaintFlows). The last two read the
// new template_source sink. The closed sink sets of tool_source_reaches_sink and
// repo_source_reaches_sink do not gain it, so a binary below 63 skips the rules that use these
// predicates with META-005 instead of rejecting the files that hold them.
//
// Schema 64 adds tool_param_reaches_url (tool scope, Python): a caller-chosen tool parameter
// reaches the URL of an HTTP call in the tool's own function. MCP-008 and the other Python
// SSRF rules (CSDK-009, OAI-018, ADK-012, LC-005, PYD-005, CREW-005, AG2-011) move to it
// from has_dynamic_url_call, which also matched URLs built from module constants and
// environment values. A binary below 64 skips those rules with META-005.
//
// Schema 65 (static batch 18) adds five predicates: skill_dynamic_exec_uses_arguments (skill scope),
// slash_command_dynamic_exec_uses_arguments and slash_command_shadowed_by_skill (slash_command
// scope), and repo_editor_workspace_trust_override and
// repo_claude_agent_options_settings_sandbox_dropped (repo scope, ProjectConfigFacts). A binary below 65 skips the rules that use them with META-005.
const SupportedSchemaVersion = 65
