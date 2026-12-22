# Instructions for Claude — Trustabl

This file captures durable architectural commitments that span the whole
codebase. Per-area conventions live in nested CLAUDE.md files (see
[`testdata/rules-fixture/CLAUDE.md`](testdata/rules-fixture/CLAUDE.md)
for rule authoring). The detection rule packs do **not** live in this repo:
they live in the external **`agent-reliability-rules`** repository
(`https://github.com/trustabl/agent-reliability-rules`), which the engine pulls at
scan time. `testdata/rules-fixture/` is an in-engine **test mirror** of those
packs — see [Two-repo rule model](#two-repo-rule-model-rules-vs-engine) below,
which is required reading before touching any rule.

For the current implementation, see [`ARCHITECTURE.md`](ARCHITECTURE.md).
This file is for principles; ARCHITECTURE.md is for facts.

## Project naming

The product is named **Trustabl** (capital T). Use this spelling in all
human-facing prose: docs, status reports, finding messages shown in scan
reports, and CLI help text.

The lowercase `trustabl` is reserved for machine identifiers that must
**not** be capitalized: the binary name, the CLI command (`trustabl scan`,
`trustabl version`), the Go module path (`github.com/trustabl/trustabl`),
and internal prefixes (e.g. the clone temp-dir `trustabl-clone-*`). When in
doubt: if a human reads it as a sentence, it's "Trustabl"; if a machine
parses it as a token, it's `trustabl`.

## Detection model: six scopes

Every rule is classified into exactly one of six scopes. The `scope:`
field is REQUIRED on every rule — the loader rejects a rule with no
`scope:` (there is no longer a default-to-`tool` fallback; that historical
behavior was removed when the loader adopted strict decoding).

- **`tool`** — fires per tool definition.
  - **Input**: a `ToolDef` — discovery produces these from a
    `@function_tool`-decorated function (`openai_tool`), a `@tool` bound to
    `claude_agent_sdk` / `claude_code_sdk` (`claude_sdk_tool`; a `@tool` from
    any other module, or in a file that does not import the Claude SDK, is not
    one), the
    Claude TS SDK `tool(...)` factory call (also `claude_sdk_tool`), a
    `@server.tool` / `@mcp.tool` / `.register_tool` MCP registration
    (`mcp_tool`), or a bare shell-invoking function (`shell_invocation`) —
    plus its parsed file. (Hosted-tool instances like `WebSearchTool()` are
    captured as `HostedToolDef`, not `ToolDef`, and are agent-scope edge data,
    not tool-scope inputs.)
  - **Examples**: missing docstring, network call without timeout, untyped
    params, unnormalized path in `open()`.

- **`agent`** — fires per agent declaration.
  - **Input**: an `AgentDef` — a single `Agent(...)` /
    `SandboxAgent(...)` / Claude Python `AgentDefinition(...)` call, a
    Claude TS typed-const `AgentDefinition`, a Claude TS sub-agent inline
    in `options.agents`, or the TS `query(...)` main-thread agent
    (`QueryMainAgent`) — with all its kwargs captured and edges to its
    tools / handoffs / guardrails resolved.
  - **Examples**: agent has no `input_guardrails`,
    `tool_use_behavior="stop_on_first_tool"` paired with
    filesystem-touching tools, handoff to subagent that has fewer
    guardrails than the parent.

- **`subagent`** — fires per `.claude/agents/*.md` declaration.
  - **Input**: a `SubagentDef` parsed from markdown frontmatter (`name`,
    `description`, `tools[]`, `model`). Matched at any path depth
    (monorepo-safe). Carries no `Language` field — markdown frontmatter is
    language-agnostic, so subagent rules carry no `language:` field either
    and the detector does not gate on language.
  - **Examples**: subagent granted `Bash` despite a read-only description
    (CSDK-110), description-vs-tools mismatch, no `name`.

- **`skill`** — fires per `SKILL.md` declaration.
  - **Input**: a `SkillDef` parsed from `SKILL.md` frontmatter (`name`,
    `description`, `allowed-tools[]` → `ToolGrants`,
    `disable-model-invocation`) plus body facts (dynamic-context exec
    commands, external URLs, prompt-injection markers) and a bundled-file
    inventory. Matched at any path depth (monorepo-safe). Frontmatter
    booleans and `argument-hint` are decoded tolerantly (`lenient_bool.go`,
    `lenient_hint.go`): a spelling Claude Code accepts, such as a quoted
    `"true"` or `1`, must never drop the skill, because a dropped skill is
    never judged. Add a new typed frontmatter field with a tolerant type, not
    a bare `bool` or `string`. Carries no
    `Language` field — `SKILL.md` is markdown, so skill rules carry no
    `language:` field either and the detector does not gate on language.
  - **Examples**: skill auto-approves unrestricted `Bash` (CSKILL-001), a
    dynamic-context command performs network egress or reads secrets
    (CSKILL-003), model-invocable skill grants side-effecting tools
    (CSKILL-050).

- **`slash_command`** — fires per `.claude/commands/*.md` declaration.
  - **Input**: a `SlashCommandDef` parsed from markdown frontmatter
    (`allowed-tools[]` → `ToolGrants`, `disable-model-invocation`). Matched at
    any path depth. No `Language` field, so slash command rules carry no
    `language:` field. Claude Code treats a command file as a skill, so the
    predicates share the skill grant logic.
  - **Examples**: command pre-approves unrestricted `Bash` (CCMD-001),
    model-invocable command pre-approves file writes (CCMD-002), command
    pre-approves `WebSearch` or an unrestricted `WebFetch` (CCMD-003).

- **`repo`** — fires once per scan against the whole repo.
  - **Input**: `RepoProfile` + `RepoInventory` (languages, declared SDK
    deps, the `ScanManifest` file inventory and discovered components, plus
    the discovered tools/agents and `SDKsDetected`).
  - **Examples**: project-wide tracing config has no custom processor;
    no `SandboxAgent` anywhere in a project that ships FS-touching tools.

What older code called `singleton: true` is `repo` scope. The `singleton`
field no longer exists in the schema, and the loader uses strict decoding
(`KnownFields(true)`), so a `singleton:` key is now a hard load error — use
`scope: repo` instead.

## Scanning pipeline

The scan is a flat sequence of steps; the output of each is the typed
input to the next. The boundary between the cheap recon step and the
AST-driven steps that follow is load-bearing: recon stays cheap so it can
gate whether the expensive AST work runs at all, and the inventory those
steps build is what makes policy selection data-driven rather than
statically configured.

Before the pipeline runs, the CLI resolves detection rules from the
external `agent-reliability-rules` git repository (`rulesource.DefaultRepoURL`,
currently `https://github.com/trustabl/agent-reliability-rules`; the engine embeds
none — see `internal/rulesource/`) and hands them to `scanner.Run` as an
`fs.FS`. The
resolution path fetches the configured ref, caches the clone under
`os.UserCacheDir()/trustabl/rules/<sha>/`, and falls back to the cache when
the network is unreachable. Rule loading is **forward-compatible**: a pack
whose `manifest.yaml` `schema_version` exceeds the engine's
`rules.SupportedSchemaVersion` is loaded leniently rather than refused — a rule
referencing a `scope`, an `applies_to` value, a `language`, or a predicate this
build lacks is
skipped (recorded on `ScanResult.RulesSkipped`, warned on stderr, and summarized
in a `META-005` info finding) and the scan runs the rest. A malformed *known*
rule — empty/missing required field, out-of-range confidence, duplicate ID — is
**not** forward-incompatible and still hard-fails, in both strict and lenient
loading. A
hard exit 2 happens only when *nothing* is usable: no pack cached or fetchable
(`ErrNoRules`), an unreadable manifest (`ErrNoCompatibleRules`), a genuinely
empty pack (`ErrNoRulesInPack`), or one whose every rule is forward-incompatible
(`ErrAllRulesIncompatible`). The engine never runs rule-less. The resolved rules
SHA is recorded on `ScanResult` and folded into `ScanID` (with the engine's
`SupportedSchemaVersion`). See `internal/rules/schema_version.go` for the
bump/rename discipline this enables.

### Step 1 — Recon (cheap, no AST)

Walk the repo and answer "what's in here" without parsing any source
language. Produces a `RepoProfile`:

- Languages present (by file extension).
- **SDK dependencies declared** — by text scan of `pyproject.toml` /
  `requirements.txt` / `Pipfile` / `poetry.lock` / `package.json` /
  `go.mod`. Each declaration becomes a typed `SDKDep{Name, Source,
  Confidence}` (`Source` is the manifest file the declaration came from).
- File inventory (the existing `ScanManifest` work).
- Component discovery (MCP configs, hook scripts, CLAUDE.md, sandbox
  policies, etc.).
- A per-language "should we attempt the AST steps here" decision.

Recon must remain cheap. No tree-sitter parses here — those belong in the
inventory step.

### Step 2 — Inventory (per-language AST)

For each language recon cleared, do the AST work and extract a
`RepoInventory`:

- `ToolDef`s with **their config captured** — decorator kwargs
  (`strict_mode`, `failure_error_function`, hosted-tool args), function
  signature, docstring presence, body facts (touches FS, shells out,
  makes HTTP calls).
- `AgentDef`s with **all constructor kwargs captured as typed records**
  — instructions, model, model_settings, tools, handoffs,
  input_guardrails, output_guardrails, tool_use_behavior, mcp_servers,
  etc.
- `GuardrailDef`s (functions decorated `@input_guardrail` /
  `@output_guardrail`).
- `SessionUse` sites (where `SQLiteSession` / `RedisSession` / etc. are
  constructed).
- Edges: agent → tools, agent → handoffs, agent → guardrails. Resolved
  best-effort by in-file symbol lookup; unresolved references are
  flagged `external` rather than dropped.
- `SDKsDetected` — the set of SDKs *observed in code*, not just
  declared as deps.

The inventory is typed. Detectors read fields off Go structs — never
re-parse, never substring-match against raw source from inside a
detector.

### Step 3 — Policy selection (data-driven)

Based on `inventory.SDKsDetected`, decide which policy packs to load.

Rules:

- Load **only** the policy packs for SDKs that are observed in the
  inventory. Do not eagerly load every embedded YAML.
- For each SDK in `inventory.SDKsDetected` that has **no policy pack
  shipped**, emit one `info`-level finding: *"this repo uses SDK X,
  which Trustabl does not currently audit."* This is the honest
  unaudited signal — silence on an unknown SDK is wrong.
- For each SDK declared as a dep but with no observed code use, emit
  a different `info`-level finding noting the dep is unused (low
  priority — surfaces drift between deps and code).

### Step 4 — Analysis

Run the selected policy packs against the inventory. Detectors are
scope-aware (see the six-scope model above) and receive typed inputs:

- `tool`-scoped detectors receive a `ToolDef`.
- `agent`-scoped detectors receive an `AgentDef` with its resolved
  edges to tools, guardrails, and handoffs.
- `subagent`-scoped detectors receive a `SubagentDef` parsed from
  `.claude/agents/*.md` frontmatter.
- `repo`-scoped detectors receive `RepoProfile` + `RepoInventory`.

Findings carry the scope they fired at, and attribute to the right
location: tool file/line, agent constructor call site, or the manifest.

### Why this staging matters

- **Performance.** Repos with no Python skip Python AST work. Repos
  with only Claude agents skip OpenAI policy loading.
- **Honest coverage.** An "unaudited SDK" info finding is louder than a
  zero-findings clean bill of health on an SDK we don't know about.
- **Determinism.** Each step's output is a structured artifact (Go
  struct, JSON-serializable) that can be logged, diffed, and tested in
  isolation.
- **Future SDKs slot in cleanly.** Adding a new SDK means: extend the
  recon dep-scan needles, extend the inventory-step discovery patterns for
  that SDK's tool/agent shapes, add a policy pack under `<sdk>/` in the
  external `agent-reliability-rules` repository. No engine changes, no rebuild.

## Agent as the unit of analysis (not the repo)

A repo can declare zero, one, or many agents — across one or more SDKs in
the same repo. **Two agents in the same repo can be in completely
different security postures**: one wired with input/output guardrails, the
other not. Detection MUST attribute agent-scoped findings to a specific
agent. Flattening agent-scoped facts to a repo-level finding loses the
attribution and is incorrect.

Discovery therefore builds a small graph per repo:

1. **ToolDefs** — every tool definition in the repo.
2. **AgentDefs** — every agent declaration, with all kwargs captured as
   a structured record.
3. **Edges**:
   - `Agent.tools=[...]` → resolves to `ToolDef`s by best-effort
     in-file symbol lookup. Cross-module resolution is best-effort and
     cheap; unresolvable references are flagged `external` rather than
     dropped.
   - `Agent.handoffs=[...]` → resolves to other `AgentDef`s.
   - `Agent.input_guardrails` / `output_guardrails` → resolves to
     guardrail functions in the repo.

Agent-scoped rules query this graph; tool-scoped rules do not need it.

## SDK-scoped rules

Rules are scoped to a specific SDK AND language. Never widen `applies_to`
across SDKs casually — a rule's `explanation` and `fix` text is usually
SDK-specific. A Claude-SDK rule and an OpenAI-Agents-SDK rule that detect
the same conceptual problem (e.g. missing timeout) are TWO separate rules
in different policy files, each with framing that matches the target SDK.

This holds at all six scopes:
- Tool scope: `applies_to: [claude_sdk_tool]` vs `[openai_tool]`.
- Agent scope: `applies_to: [openai_agent]` vs `[claude_agent_definition]`.
- Repo scope: rules are organized by the SDK they target.
- Slash command scope: `applies_to: [claude_slash_command]` — Claude-only.
- Skill scope: `applies_to: [claude_skill]` — Claude-only, no cross-SDK
  equivalent, and skills carry no `language:`.

When a repo declares agents from multiple SDKs side by side, each agent
is checked against the rules for the SDK that declared it. No
cross-SDK casting.

## Three-repo rule model (engine vs rules vs rulebook)

Trustabl is split across **three repositories**. Internalize this before
touching rules — getting it wrong silently ships untested rules, test-passes
rules users never receive, or ships rules with no defensible grounding behind
them.

- **Engine repo** (this one, `github.com/trustabl/agent-reliability-analyzer`): the scanner
  binary. Owns discovery, the rule **schema** (`internal/rules/schema.go` +
  `schema.yaml`), predicates, the evaluator, the loader, scoring, and the
  per-rule test harness. Ships with **no rules embedded**.
- **Rules repo** (`https://github.com/trustabl/agent-reliability-rules`, set as
  `rulesource.DefaultRepoURL`): the `.yaml` rule packs + `manifest.yaml`.
  This is what `trustabl scan` clones and runs at scan time. It is the
  **production source of rules**.
- **Rulebook repo** (`https://github.com/trustabl/trustabl-rulebook`):
  **documentation only, ships no YAML rules.** This is the **home for every
  rule's defensible grounding** — one rationale doc per YAML pack at
  `docs/Policy/<category>/<topic>.md`, each carrying the threat model,
  citations, severity/confidence defense, and known gaps. See
  [Rule grounding lives in the rulebook, not the schema](#rule-grounding-lives-in-the-rulebook-not-the-schema)
  below. Local sibling checkout: `../trustabl-rulebook`.

### Rule grounding lives in the rulebook, not the schema

**Do NOT add a `references` / `cwe` / `owasp` / citation field to `RuleDef`.**
The rule schema is intentionally lean — `RuleDef` carries only ID, Title,
Scope, Severity, Confidence, Language, AppliesTo, Match, Explanation, Fix.
Detection rules answer *"does this pattern exist"* (proven mechanically by the
AST predicate); they deliberately do not carry the evidence for *"why this
pattern is dangerous."* That evidence — the citations and threat model that
defend a finding against a skeptical researcher — lives entirely in the
**rulebook rationale doc**, which has the room and structure for it that a YAML
field never would.

Each rationale doc has machine-checked YAML front-matter (`policy_id`,
`category`, `topic`, and a `rules:` list whose `severity`/`confidence`/`scope`
**must equal the shipped YAML** — `tools/check_rulebook.py` fails CI on
divergence, on a shipped rule with no doc, and on a documented rule that no
longer exists). It then defends each rule in prose: what we detect (mapped to
the actual predicate), why it is flaggable (mechanism, not assertion), the
real-world consequence, a severity defense, a confidence-gap analysis, an
adversarial "what this does not cover" (FP/evasion scenarios), and a full
safe-code recommendation. `references` are **OWASP LLM Top 10:2025 IDs**
(`LLM01`–`LLM10`, a closed set) plus an editorial `fix_type` (`config` |
`code`); both are editorial-only — the engine does not model them, so the gate
validates their shape but cannot cross-check them. The authoring contract is
[`docs/policy-rationale-doc-template-guide.md`](https://github.com/trustabl/trustabl-rulebook)
in that repo.

Inside the engine repo, **`testdata/rules-fixture/`** is a copy of the rules
repo's packs, injected via `os.DirFS` so `go test` can validate rules without
network access. It is the **test mirror**, not the source of truth for what
users get — production pulls the live rules repo, not the fixture.

### The sync obligation

Because the fixture and the live rules repo are two copies, **they drift unless
deliberately kept in sync.** A rule that exists only in the fixture is tested
but never shipped; a rule that exists only in the rules repo ships but is
untested (the engine's `TestPolicyRules_AllRulesCovered` guard only sees the
fixture). Both are defects.

This drift is now caught automatically: the `rules-sync` CI job
(`.github/workflows/test.yml`) checks out `agent-reliability-rules` and runs
[`scripts/check-rules-sync.sh`](scripts/check-rules-sync.sh), which fails the
build on any fixture↔production divergence (a fixture-only file, a
production-only file, or content drift — line endings ignored). Run it locally
with `RULES_REPO=../agent-reliability-rules scripts/check-rules-sync.sh` before pushing a
rule change to either repo.

When changing a rule (add / remove / edit severity, confidence, match, text):

1. Make the change in the **rules repo** (`../agent-reliability-rules/`) — that is what
   users pull.
2. Mirror the identical change into **`testdata/rules-fixture/`** in this repo.
3. Add/update the rule's fire + silent cases in
   `internal/rules/policies_test.go` (the `TestPolicyRules_AllRulesCovered`
   guard fails the build if a fixture rule has no case).
4. **Update the paired rulebook rationale doc** in `../trustabl-rulebook/`
   (`docs/Policy/<category>/<topic>.md`) — its front-matter
   `severity`/`confidence`/`scope` must match the new YAML, and a *new* rule
   needs a full rule-by-rule defense block with its OWASP `references`. The
   rulebook's `tools/check_rulebook.py` gate fails on a shipped rule with no
   doc. A rule shipped without grounding is the defect this whole model exists
   to prevent.
5. `go test ./...` here must pass.
6. Commit and push the rules repo **and** the rulebook (the user pushes engine
   commits manually; confirm before pushing any of the three).

> **Okta rule 1, AGCFG-024 (2026-12-07, `schema_version` 54 -> 56, 55 is static batch 10; +1 rule):** high, 0.75, `agent_config/mcp_credential_literal.yaml`, predicate `repo_mcp_hardcoded_credential` over `ProjectConfigFacts.HardcodedMCPCredential` (config entries from `mcpHits`, source sites from `analysis.DiscoverHardcodedMCPCredentials`, appended in the scanner). Literal credential headers only; no claim about what an identity gateway does with static credentials. `.amazonq/` is now walked. YAML MCP client configs (mcp-agent, fast-agent, Continue, LibreChat, docker cagent) are read by `analysis/mcp_credential_yaml.go` into the same list, no schema change (2026-12-07; `.continue/` is now walked; secrets files read only when not git-ignored; test-path configs are read and tagged, as JSON and TOML are). The fixture holds **464** rules (463 on `main` + 1). Rulebook doc: `docs/Policy/agent_config/mcp_credential_literal.md`.
> **Static batch 10 (2026-12-04, `schema_version` 54 -> 55; +3 rules):** repo scope **MCPCFG-007** (high, 0.7, `agent_config/mcp_client_config.yaml`, `repo_mcp_config_env_loads_code`, `ProjectConfigFacts.CodeLoadingMCPEnv`; the walk now enters `.amazonq/`); tool scope **MCP-226** (Python) and **MCP-227** (TypeScript) (high, 0.5, `mcp/credential_header_redirect.yaml`, `tool_credential_header_follows_redirects`; a tool rule with no `language` defaults to python, so TypeScript is its own rule). The fixture holds **463** rules (re-derive). Not built: the docker/mcp-gateway rule and MCP-225 (see CHANGELOG). Rulebook docs extend `docs/Policy/{agent_config/mcp_client_config,mcp/credential_header_redirect}.md`.
>
> **Static batch 11 (2026-12-07, `schema_version` 54 -> 57; +3 rules):** repo scope **MCP-228** (high, 0.5, `mcp/host_header_gate.yaml`, `repo_http_host_only_local_gate`), **AGSRV-003** (medium, 0.5, `agent_server/allowlist_helper.yaml`, `repo_allowlist_helper_skips_missing_id`) and **OBS-017** (medium, 0.4, `observability/guard_failure_mode.yaml`, `repo_openlit_guard_fails_open`), all over new `MCPCodeFact` kinds (`analysis/static_batch11.go`). 55 is static batch 10 and 56 is AGCFG-024, both on main, so this is 57. AGSRV-003 sits in the `agent_server` pack, which loads on each scan; the affected repo has no discoverable MCP tool. Not built: the process-argument credential rule (affected code spans two files), and the AG2 and OpenLIT version-check rows. The fixture holds **467** rules. Rulebook docs: `docs/Policy/mcp/host_header_gate.md`, `docs/Policy/agent_server/allowlist_helper.md`, `docs/Policy/observability/guard_failure_mode.md`.
>
> **MCP-008 and path-validation false positives (2026-12-21, `schema_version` 63 -> 64; no rule added):** MCP-008 (`mcp/ssrf.yaml`) and the other Python SSRF rules (CSDK-009, OAI-018, ADK-012, LC-005, PYD-005, CREW-005, AG2-011; not LC-115) move from `has_dynamic_url_call` to the new tool predicate `tool_param_reaches_url` (`analysis.ToolParamReachesHTTPURL`, `analysis/local_flow.go`): a caller-chosen parameter must reach the URL, so constant, environment and settings URLs and parameterless tools are silent. `call_uses_unnormalized_path_param` (all eight Python path rules) follows local names, credits realpath / `.resolve()` only when the value is checked against a root (`analysis.CheckedPathNames`) in the tool or in a same-file validator (`analysis.PathValidators`), and skips string-only `os.path.*` calls. The fixture rule count is unchanged. The rulebook docs for these SSRF rules and the path rules should describe the new detection; severity, confidence and scope are unchanged.
> **Static batch 18 (2026-12-22, `schema_version` 64 -> 65; +5 rules, 497 in the fixture; re-derive):** **CSKILL-097** (high, 0.6, `claude_skill/skill_safety.yaml`), **CCMD-004** (high, 0.6) and **CCMD-005** (low, 0.8) in `claude_skill/slash_command_safety.yaml`, **CSDK-210** (high, 0.6, `claude_sdk/sandbox_settings.yaml`), **AGCFG-035** (medium, 0.5, `agent_config/workspace_trust.yaml`); five predicates (see `schema_version.go`). AGCFG-034 is held for a hook-script row. Rulebook docs under `docs/Policy/` with the same file names.
> **Static batch 17 (2026-12-16, `schema_version` 62 -> 63; +5 rules, 492 in the fixture; re-derive):** **VAI-202** (high, 0.5, `vercel_ai/render.yaml`, `repo_ai_message_rendered_as_html`, `MCPCodeFact` kind `ai_message_raw_html`), **RAW-004** (high, 0.4, `raw_llm_sdk/template_eval.yaml`, `repo_llm_output_reaches_template_source`, `RepoFlows` in the separate taint mode `modeRepoTemplate`), **RAW-005** (high, 0.6, `raw_llm_sdk/template_eval.yaml`, `repo_template_fields_rendered_in_execute`, kind `template_fields_rendered_in_execute`), **MCP-234** (high, 0.5, `mcp/param_flow_sinks.yaml`) and **LC-207** (high, 0.5, `langchain/param_flow_sinks.yaml`) over `tool_param_reaches_template_source`. New Python taint sink class `template_source`, read only through the two new taint predicates (the `tool_source_reaches_sink` / `repo_source_reaches_sink` sink sets are closed, so an older binary skips rather than rejects). Rulebook docs under `docs/Policy/` with the same file names.
> **Static batch 16 (2026-12-15, `schema_version` 61 -> 62; +4 rules, 487 in the fixture; re-derive):** **AGSRV-007** (critical, 0.6, `agent_server/vite_dev_server_exposed.yaml`), **AGCFG-032** (medium, 0.4, `agent_config/managed_mcp_skills.yaml`), **MCP-233** (high, 0.4, `agent_server/frontmcp_vercel_build.yaml`), **AGCFG-033** (medium, 0.5, `agent_config/otel_exporter_credential.yaml`); four predicates over `ProjectConfigFacts` (`analysis/static_batch16.go`, `static_batch16_versions.go`), two new manifest lists (`LockfileFiles`, `DevcontainerFiles`). Rulebook docs under `docs/Policy/` with the same file names.
> **Static batch 15 (2026-12-14, `schema_version` 60 -> 61; +4 rules, 483 in the fixture; re-derive):** **AGCFG-030** (medium, 0.35, `agent_config/guard_hook_fails_open.yaml`), **AGCFG-031** (high, 0.4, `agent_config/hook_script_missing.yaml`), **AGSRV-006** (critical, 0.6, `agent_server/circleci_mcp_no_auth.yaml`), **OBS-018** (medium, 0.5, `observability/claude_otel_content.yaml`); four predicates over `ProjectConfigFacts` (`analysis/static_batch15_hooks.go`, `static_batch15_misc.go`). Rulebook docs under `docs/Policy/` with the same file names.
> **Static batch 14 (2026-12-11, `schema_version` 58 -> 60, 59 is held by static batch 13; +5 rules, 478 in the fixture; re-derive):** **AGCFG-028** (high, 0.5, `agent_config/sandbox_credential_reopen.yaml`), **AGCFG-029** (medium, 0.4, `agent_config/http_hook_sandbox_allowlist.yaml`), **AGSRV-005** (high, 0.5, `agent_server/aio_sandbox_published.yaml`), **MCP-231** (high, 0.5, `agent_server/mcp_listen_without_host.yaml`), **MCP-232** (high, 0.6, `agent_server/jwt_issuer_from_token.yaml`); five new predicates (see `schema_version.go`). Rulebook docs under `docs/Policy/` with the same file names.
> **Static batch 13 (2026-12-11, `schema_version` 58 -> 59; +1 rule, 474 in the fixture; re-derive):** **AGCFG-027** (high, 0.4, `agent_config/outside_project_allow.yaml`, predicate `repo_settings_allow_outside_project_path`, `analysis/static_batch13.go`). Rulebook doc `docs/Policy/agent_config/outside_project_allow.md`.
> **Static batch 12 (2026-12-09, `schema_version` 57 -> 58; +6 rules, 473 in the fixture; re-derive):** **AGSRV-004** (high, 0.6, `agent_server/tls_retry.yaml`), **MCP-230** (medium, 0.4, `agent_server/mcp_result_status.yaml`), **MCP-229** (medium, 0.4, `mcp/update_tool_omission.yaml`), **AGCFG-025** / **AGCFG-026** (medium, 0.4, `agent_config/client_endpoint_override.yaml`, `guidance_enforcement.yaml`), **CSKILL-096** (medium, 0.4, `claude_skill/skill_charset.yaml`); six new predicates (see `schema_version.go`). Rulebook docs under `docs/Policy/` with the same file names.
> **Static batch 9 (2026-12-02, `schema_version` 53 -> 54; +2 rules):** skill scope **CSKILL-095** (medium, 0.5, `claude_skill/skill_bundled_content.yaml`, `skill_download_exec_unverified`; facts `SkillDef.BodyDownloadExecUnverified` and `BundledFile.DownloadExecUnverified` in `analysis/skills_content.go`; a curl or wget piped to a shell stays with CSKILL-091); tool scope **MCP-224** (high, 0.4, `mcp/param_flow_sinks.yaml`, Python, `tool_param_reaches_reflect_call`). The `reflect_call` sink is read through its own predicate, not `tool_source_reaches_sink`: an old build rejects an unknown sink value and fails to load the pack, while an unknown predicate is skipped with META-005. The fixture holds **460** rules (re-derive). CI-008 is not built (see CHANGELOG). Rulebook docs extend `docs/Policy/{claude_skill/skill_bundled_content,mcp/param_flow_sinks}.md`.
> **Static batch 7 (2026-11-27, `schema_version` 51 -> 53, provisional; +7 rules):** taint sources `secret_env`, `llm_output`, `handler_param` and sinks `return_value`, `log_print`, `memory_write`, `claude_resume` on the batch 6 pass (`analysis/taint*.go`, `taint_repo.go`); `tool_source_reaches_sink` is unchanged. Predicates `tool_flow_reaches_sink`, `repo_source_reaches_sink` (`RepoInventory.RepoFlows`), `skill_bundled_script_prints_secret` (`BundledFile.PrintsSecret`). **MCP-218** (high, held in batch 6; receiver names sandbox, interpreter, kernel, executor, runner are not SQL), **MCP-221** / **MCP-222** (medium), **MCP-223** (medium) in `mcp/param_flow_sinks.yaml` and `mcp/secret_and_memory_flows.yaml`, **RAW-003** (`raw_llm_sdk/model_output_sinks.yaml`), **CSDK-209** (`claude_sdk/session_resume.yaml`), **CSKILL-094** (`claude_skill/skill_script_output.yaml`). 52 is held by static batch 8. Not built: SCOPE-007 (one paper). The fixture holds **458** rules (445 + 7 + the 6 of static batch 8; re-derive). Rulebook docs under `docs/Policy/` with the same file names.
>
> **Static batch 8 (2026-11-27, `schema_version` 51 -> 52, provisional; +6 rules):** agent scope **OAI-212**, **ADK-204**, **LC-206**, **PYD-204** (high, 0.4, `<pack>/consequential_tool_gate.yaml`) over `agent_consequential_tool_ungated`, which reads `ToolDef.Effects` and `ToolDef.BodyGates` stamped by `rules.AttachToolEffects`; repo scope **CI-006** (high, 0.5, `repo_agent_code_approves_prs`, `ProjectConfigFacts.AgentPRSelfApproval`) and **CI-007** (high, 0.4, `repo_codeowners_gap`, `CIWorkflowFacts.CodeownersGap`, `ScanManifest.CodeownersFiles`) in `ci/agent_pr_controls.yaml`. 51 is held by static batch 6 on its own branch; whichever merges second renumbers. CI-007 changes the claim of planning rows CI-009/CI-010 (repo files only) and its wording needs the owners' approval. Not built: MCP-222, CREW-204, SCOPE-023, SCOPE-012, SCOPE-005. The fixture holds **444** rules (438 + 6; re-derive). Rulebook docs: `docs/Policy/{openai_sdk,google_adk,langchain,pydantic_ai}/consequential_tool_gate.md`, `docs/Policy/ci/agent_pr_controls.md`.
> **Static batch 6 (2026-11-27, `schema_version` 50 -> 51; +7 rules):** the one-function taint pass (`analysis/taint*.go`, `ToolDef.TaintFlows`, predicate `tool_source_reaches_sink`) and **MCP-215** / **MCP-219** (high), **MCP-216** / **MCP-220** (critical), **MCP-217** (high) in `mcp/param_flow_sinks.yaml`, **LC-204** (high) and **LC-205** (medium) in `langchain/param_flow_sinks.yaml`. The source is a tool parameter; no cross-function, class-state or container-element flow. MCP-218 (SQL) is held. The fixture holds **445** rules (438 + 7; re-derive). Rulebook docs: `docs/Policy/mcp/param_flow_sinks.md`, `docs/Policy/langchain/param_flow_sinks.md`.
>
> **Static batch 5 (2026-11-26, `schema_version` 49 -> 50, provisional; +4 rules):** **AGCFG-022** (high, 0.4, `repo_guidance_text_matches`) and **AGCFG-023** (high, 0.4, `repo_guidance_directs_unverified_install`) in `agent_config/guidance_instructions.yaml` and `guidance_install.yaml`; **OBS-015** (medium, 0.45) and **OBS-016** (medium, 0.4) in `observability/trace_identity.yaml` over `repo_judge_model_floating_alias`, `repo_otel_span_attrs_missing` and `repo_has_consequential_tool`. The OBS rules fire only when OpenTelemetry is the one tracing setup the scan sees. `repo_otel_span_attrs_missing` accepts only names in `analysis.SpanAttrKeys` (the OpenTelemetry GenAI names plus the `trustabl.*` keys of the labels spec); an approval identifier has no defined name and is not checked. 48 is static batch 2 and 49 is static batch 4, both merged. Not built: OBS-017 (waits on the `trustabl.authz.*` decision). The fixture holds **438** rules (434 + 4; re-derive). Rulebook docs: `docs/Policy/agent_config/guidance_instructions.md`, `guidance_install.md`, `docs/Policy/observability/trace_identity.md`.
> **Static batch 2 (2026-11-26, `schema_version` 47 -> 48, provisional; +13 rules):** repo-scope **MCP-204** / **205** / **206** / **207** / **208** / **209** / **210** over `repo_mcp_prefix_containment_unsafe`,
> `repo_mcp_stdio_client_nonliteral_command`, `repo_mcp_server_bearer_without_audience`, `repo_mcp_client_opens_server_url`, `repo_mcp_server_shares_transport`, `repo_mcp_server_dns_rebinding_disabled` and
> `repo_mcp_server_installs_package_from_input`, all reading `RepoInventory.MCPCode` (`models.MCPCodeFact`, built by `analysis.DiscoverMCPCode` in `analysis/mcp_code.go`; test paths are skipped and comments are blanked
> before any credit search). Agent scope: **OAI-204** over `agent_handoff_missing_input_filter` (`AgentDef.HandoffInputs`, `RepoInventory.HandoffInputFilterConfigured`, `analysis/handoff_inputs.go`) and
> **OAI-205** / **LC-203** / **CREW-203** / **ADK-203** / **PYD-203** over `agent_tools_match` (`approval_token_tools.yaml` in each pack). Pack files: `mcp/path_prefix_containment.yaml`, `client_launch.yaml`,
> `server_auth_transport.yaml`, `package_install.yaml`, `openai_sdk/handoff_input_filter.yaml`. The fixture holds **429** rules (416 + 13; re-derive). Rulebook docs under `docs/Policy/` with the same file names.
> Source checks narrowed three rules (Python part of MCP-036, pip and uv part of MCP-057, parameter names other than `authorized_by` for SCOPE-035). Public run: 24 repositories, five rules with hits, MCP-205 narrowed after eight
> configuration-driven client hits; zero hits for MCP-206, 208, 210, OAI-204/205, LC-203, CREW-203, ADK-203 and PYD-203, so their precision is not measured.
>
> **Static batch 1 (2026-11-25, `schema_version` 46 -> 47, provisional; +7 rules):** **AGCFG-017** (high, 0.6) over `repo_settings_allow_unscoped_grant`
> (`ProjectConfigFacts.UnscopedAllow`), **AGCFG-018** (low, 0.5) over `repo_claude_settings_local_committed` (`LocalSettingsCommitted`), **MCPCFG-006** (high, 0.7)
> over `repo_mcp_config_launches_deprecated_package` (`DeprecatedMCPLaunch`, package list `archivedMCPPackages` from the `modelcontextprotocol/servers` README),
> and skill-scope **CSKILL-088** / **089** / **090** / **091** over `skill_bundled_script_decodes_and_executes`, `skill_bundled_script_destructive_command`,
> `skill_bundled_file_is_opaque` and `skill_unpinned_install` (facts in `analysis/skills_content.go`; test-path files are not judged). Pack files:
> `agent_config/unscoped_allow.yaml`, `settings_local_committed.yaml`, `mcp_client_config.yaml` (appended), `claude_skill/skill_bundled_content.yaml`,
> `skill_unpinned_install.yaml`. The fixture holds **416** rules (409 + 7; re-derive). Rulebook docs: `docs/Policy/agent_config/unscoped_allow.md`,
> `settings_local_committed.md`, `mcp_client_config.md`, `docs/Policy/claude_skill/skill_bundled_content.md`, `skill_unpinned_install.md`.
> Dropped from the batch plan with reasons: CSDK-113, AGCFG-011, AGCFG-015.
>
> **Static batch 4 (2026-11-26, `schema_version` 48 -> 49, provisional; +5 rules, 434 in the fixture; re-derive):** **AGCFG-019** (medium, 0.4, `agent_config/mcp_client_env.yaml`; `env` hits are recorded only when the launch command is not a literal), **AGCFG-020** (medium, 0.5, `guard_warn_only.yaml`) and **AGCFG-021** (medium, 0.5, `trust_remote_code.yaml`) over the repo predicate `repo_call_kwarg_matches` (facts in `analysis/repo_call_kwargs.go`: a closed keyword table, `RepoInventory.CallKwargs`; a spec names callee or callee substring, keyword and value `environ` / `true` / `false`); **OAI-210** (medium) and **OAI-211** (low) in `openai_sdk/handoff_shell_chain.yaml` over the agent predicate `transitive_capability_exceeds_direct`. Rulebook docs: `docs/Policy/agent_config/{mcp_client_env,guard_warn_only,trust_remote_code}.md`, `docs/Policy/openai_sdk/handoff_shell_chain.md`. Dropped: CSDK-209. A new keyword for the call-site predicate needs a row in `repo_call_kwargs.go`, because only the table is recorded.
>
> **Static batch 3 (2026-11-25, no schema change; +9 rules, 409 in the fixture):** **CSKILL-092/093** (`claude_skill/skill_selection_and_decoding.yaml`), **MCP-211/213** (`mcp/tool_description_directives.yaml`), **MCP-212/214** (`mcp/elicitation.yaml`; needs a shell, code or write fact and no `accept` in the body), **OAI-206** (`openai_sdk/agent_tool_wiring.yaml`), **OAI-208/209** (`openai_sdk/tool_safety_overrides.yaml`). All reuse existing predicates (`skill_text_matches`, `has_description_text`, `has_body_text`, `agent_is_subagent_of_any`, `param_name_matches`). OAI-208/209 exist for the OpenAI pack and no other. The fixture holds **409** rules (re-derive). Rulebook docs under `docs/Policy/` for the five pack files.
>
> **MCP tool description hidden text and MCP server bind (2026-11-12, `schema_version` 45 -> 46, provisional; +3 rules):** **MCP-036** (Python) /
> **MCP-037** (TypeScript) (medium, 0.5, pack file `mcp/tool_description_hidden_text.yaml`) over the new tool-scope predicate
> `tool_description_has_hidden_text`, which runs `analysis.HasHiddenText` (the AGCFG-009/013 code-point test and exemptions) on `ToolDef.Description` and
> the Python `description=` decorator kwarg; no phrase or HTML-comment marker. **MCP-203** (high, 0.6, repo scope, pack file `mcp/server_exposure.yaml`)
> over `repo_mcp_server_binds_all_interfaces_unprotected`, backed by `RepoInventory.MCPServerBinds` (`analysis.DiscoverMCPServerBinds`): a literal wildcard host on an
> SSE / HTTP run call of a same-file `FastMCP` / `MCPServer` variable, constructor call or one-hop same-file factory result (or the SDK v1 constructor), or on `createMcpExpressApp`, with no auth, `transport_security`,
> `allowedHosts` or SDK auth import in the file. Variables, env lookups, default and loopback hosts, `**kwargs` and test paths are not judged; the host is never
> stored. 46 follows main's 45 and is provisional. Not built: the `readOnlyHint` contradiction rule (backlog), "HTTP without auth",
> uvicorn launches, TypeScript SDK v2. The fixture holds **400** rules (397 + 3; re-derive). Rulebook docs: `docs/Policy/mcp/tool_description_hidden_text.md`,
> `server_exposure.md`.
>
> **Deep Agent host shell without approval (2026-11-09, `schema_version` 43 -> 44, provisional; +1 rule):** **LC-118** (high, 0.6, agent
> scope, `langchain/deep_agent_shell.yaml`) over the new predicate `agent_deep_agent_shell_execute_ungated` and the new `applies_to` token
> `langchain_deep_agent`. Discovery (`analysis/deepagents_agents.go`) emits one `AgentDef` (SDK `langchain`, Class `DeepAgent`) per
> `create_deep_agent(...)` bound to `deepagents`, stamping `DeepShellBackend` and `DeepExecuteGate`. Same-file only: a factory, a lambda, a
> backend from another module, a `HumanInTheLoopMiddleware` in `middleware=` and a subagent dict's own `interrupt_on` are not judged. No
> Critical tier: the engine cannot link this agent to a server entrypoint. 44 follows main's 43 and is provisional. The fixture holds **394** rules (393 + 1; re-derive). Primary source: CVE-2026-77926; the grounding is in the rulebook doc
> `docs/Policy/langchain/deep_agent_shell.md`.
>
> **Reasoning labels (2026-11-05, `schema_version` 41 -> 42; +2 rules):** **OBS-013** (medium, 0.6: a hand-written
> `trustabl.cot.*` value that could be the reasoning itself) and **OBS-014** (low, 0.6: a labelled repo sets a reasoning option and no
> span records it), new pack file `observability/reasoning.yaml`, over `repo_otel_labels_reasoning_unhashed`,
> `repo_otel_labels_reasoning_labelled` and `repo_model_reasoning_enabled`. `OtelLabelsSignal` gains the `reasoning` and `reasoning_config`
> kinds and `ValueUnhashed`. OBS-014 sits one rung below OBS-008 and is deliberately not gated on `repo_observability_initialized`. The key
> names live in `trustabl-guard/docs/trustabl-otel-attributes.md` v1.5; the vendored manifest and forge's recipe stay at profile 1.0.0 until
> the library release that has `mark_reasoning`. Paired with `agent-reliability-rules` on the branch of the same name. The fixture holds **391** rules (389 + 2; re-derive).
> **Agent server exposure (2026-11-09, `schema_version` 42 -> 43, provisional; +2 rules):** new unconditionally-loaded
> category `agent_server` (pack dir `agent_server/`, prefix `AGSRV-`, outside the NNN/1NN/2NN convention; registered in
> `models.ValidCategory`, `loader.go` repo-scope applies_to, `rule_detector.go`). **AGSRV-001** (high, 0.6, `any_origin.yaml`)
> over `repo_agent_server_allows_any_origin` (`ProjectConfigFacts.AnyOriginServer`) and **AGSRV-002** (critical, 0.7,
> `unauthenticated_publish.yaml`) over `repo_agent_server_exposed_without_key` (`AgentServerNoKey`; needs a non-loopback `--host`, a port published on all interfaces and no session key name). Sources: CVE-2026-107858
> (ADK Java dev server) and the VulnCheck advisory for CVE-2026-112346 (OpenHands). Spring config files only for Java; Java source
> is not parsed (follow-up). Key names are read, values never stored. The fixture holds **393** rules (391 + 2; re-derive). Rulebook docs: `docs/Policy/agent_server/`.
>
> **Slash command rules, CCMD-001..003 (2026-11-11, `schema_version` 44 -> 45, provisional; +3 rules):** new `slash_command` scope
> (`applies_to: [claude_slash_command]`, evaluator `EvaluateSlashCommand`, detectors attached with `Registry.WithSlashCommand`) and predicates
> `slash_command_allows_unrestricted_shell`, `slash_command_model_invocable`, `slash_command_allows_unrestricted_tool`, backed by the existing
> `SlashCommandDef` discovery and sharing grant logic with the skill predicates. **CCMD-001** (high, 0.9), **CCMD-002** (high, 0.8),
> **CCMD-003** (medium, 0.7), pack file `claude_skill/slash_command_safety.yaml`. A scoped grant (`Bash(git status *)`,
> `Edit(docs/**)`, `WebFetch(domain:...)`) is silent. The rules first shipped in rules #138 and were reverted in #139 with the rest of that
> bulk reconcile (the engine had no scope then). Not scored: command findings are not a surface, so no score changes (follow-up). A
> command under a test path is tagged test-origin by `internal/pathclass`. The fixture holds **397** rules (394 + 3; re-derive).
> Rulebook doc: `docs/Policy/claude_skill/slash_command_safety.md`.
>
> **AGCFG-006 / AGCFG-012 corrections (2026-11-11, no schema change; no rule added or
> removed):** AGCFG-006 (critical, 0.8) no longer matches `*_BASE_URL` by suffix. `.gemini/.env` judges
> `GOOGLE_GEMINI_BASE_URL` and `GOOGLE_VERTEX_BASE_URL` (the endpoint variables Gemini CLI reads, per
> `contentGenerator.ts`) and `.codex/config.toml` judges no endpoint key (Codex's
> `PROJECT_LOCAL_CONFIG_DENYLIST` drops `openai_base_url`, `chatgpt_base_url`, `model_provider`,
> `model_providers`, `profiles` and others from a project file). Secrecy contract unchanged: key names are read, values are not.
> Follow-up: verify which tool reads `*_PROXY_COMMAND` and `GEMINI_SANDBOX*` in a Codex `config.toml`.
> AGCFG-012 adds `env`, `sed` and `awk` prefixes (GNU manuals; the permissions page is silent on them).
> `.gemini/.env` was not sampled in public repos. Rulebook: `docs/Policy/agent_config/preauth_execution.md`
> and `exec_capable_allow.md`.
>
> **Permission bypass committed in the repo (2026-11-04, `schema_version` 40 -> 41, provisional; +2 rules):** **AGCFG-015** (high, 0.6, repo
> scope, category `agent_config`, pack file `agent_config/script_agent_bypass.yaml`) over `repo_script_runs_agent_cli_with_bypass_flag`, backed by
> `ProjectConfigFacts.ScriptAgentBypass`, and **AGCFG-016** (high, 0.7, pack file `agent_config/allow_all_bash.yaml`) over
> `repo_settings_allow_all_bash`, backed by `ProjectConfigFacts.AllowAllBash`. 015 reads package.json preinstall/install/postinstall/prepare, `.husky`
> hook files (new `ScanManifest.HuskyFiles`) and JS/TS spawn calls outside test paths (binary and flag both string literals in one call); claude, gemini,
> codex, aider and the exact form `q chat --trust-all-tools`. **Secrecy:** the Reason names the surface, binary and flag only. Not read: named
> scripts, Makefiles, `*.sh`, workflow run steps (CI-004 reads those on untrusted triggers only; a trusted-trigger run step is a known gap). 016 fires on bare `Bash` or `Bash(*)`
> only, cancelled by a same-folder bare deny or ask, and judges settings files in test-fixture folders. The fixture holds **389** rules (387 + 2; re-derive).
> Rulebook docs: `docs/Policy/agent_config/script_agent_bypass.md`, `allow_all_bash.md`.
>
> **Model endpoint override in project settings (2026-10-29, `schema_version` 39 -> 40, provisional; +1 rule):** **AGCFG-014** (medium, 0.5, repo
> scope, category `agent_config`, new pack file `agent_config/model_endpoint_override.yaml`) over the new predicate
> `repo_settings_env_redirects_model_endpoint`, backed by `ProjectConfigFacts.ModelEndpointOverride`. It flags `ANTHROPIC_BASE_URL` in the `env`
> block of `.claude/settings.json` / `settings.local.json` whose URL host is neither api.anthropic.com nor loopback. **Secrecy:** the value is
> parsed inside `modelEndpointClass` and reduced at once to `first_party` / `loopback` / `other` / `unjudged`; the host, userinfo and query are
> never stored, and the Reason names the key. Disjoint from AGCFG-006 by file: 006 reads `.gemini/.env`, root `.env` and `config.toml`, none of
> the `.claude` settings. There is no approved-gateway list in the engine. The fixture holds **387** rules (386 + 1; re-derive). Rulebook doc:
> `docs/Policy/agent_config/model_endpoint_override.md`.
>
> **Hidden text in agent guidance files (2026-10-29, `schema_version` 38 -> 39, provisional; +1 rule):** **AGCFG-013** (medium, 0.6, repo
> scope, category `agent_config`, new pack file `agent_config/guidance_hidden_text.yaml`) over the new predicate
> `repo_guidance_file_has_hidden_text`, backed by `ProjectConfigFacts.HiddenGuidanceText`. It reuses `hiddenTextHits` (the AGCFG-009 test and
> exemptions) over CLAUDE.md, GEMINI.md, repo-root `.cursor/rules/**/*.mdc`, `.windsurfrules`, `.windsurf/rules/*.md`, `.devin/rules/*.md`,
> `.github/copilot-instructions.md` and `.github/instructions/**/*.instructions.md`. New component kinds `gemini_md`, `cursor_rule`,
> `windsurf_rule`, `copilot_instruction` and `ScanManifest.GuidanceFiles`; the nine `repo_component_present` hygiene rules match only
> `agents_md` and `claude_md`, so none changes. Not tested: HTML comments (Claude Code strips them from CLAUDE.md outside code blocks),
> instruction phrases, encoded text, `.cursorrules`. The fixture holds **386** rules (385 + 1; re-derive). Rulebook doc:
> `docs/Policy/agent_config/guidance_hidden_text.md`.
>
> **MCP client config: unscoped credential and plain http remote (2026-10-28, `schema_version` 37 -> 38, provisional; +2 rules):** **MCPCFG-004**
> (high, 0.6) over `repo_mcp_config_unscoped_credential` (`ProjectConfigFacts.UnscopedMCPCredential`) and **MCPCFG-005** (medium, 0.6) over
> `repo_mcp_config_remote_plain_http` (`PlainHTTPMCPServer`), both in `agent_config/mcp_client_config.yaml`; classifiers in
> `internal/analysis/mcp_client_scope.go`. 004 judges a `github-mcp-server` launch with `GITHUB_PERSONAL_ACCESS_TOKEN` and no read-only or
> toolset option, the deprecated npm GitHub package with that token, the Supabase server with neither `--read-only` nor `--project-ref`, and
> any env key containing `SERVICE_ROLE` (ADMIN, ROOT, _SUPERUSER and GITHUB_TOKEN have no vendor source and are not judged). **Secrecy:** env
> keys are read by name; the value of `GITHUB_READ_ONLY` / `GITHUB_TOOLSETS` is reduced to a state in the same function and never stored.
> 005 does not judge a missing credential (four clients document OAuth with nothing in the file). Schema 37 is AGCFG-012 on main; 38 is provisional. The fixture holds **385** rules (383 + 2; re-derive). Rulebook doc: `docs/Policy/agent_config/mcp_client_config.md`.
>
> **Exec-capable pre-approved command prefix (2026-10-28, `schema_version` 36 → 37, provisional; +1 rule):** **AGCFG-012** (medium, 0.6, repo
> scope, category `agent_config`, new pack file `agent_config/exec_capable_allow.yaml`) over the new predicate
> `repo_settings_allow_exec_capable_prefix`, backed by `ProjectConfigFacts.ExecCapableAllow`. It flags a `Bash` rule in `permissions.allow`
> of `.claude/settings.json` / `settings.local.json` that is a bare `git`, `xargs` or `npx` followed by a trailing wildcard, using the
> permissions page's wildcard matching; a narrower prefix and an exact command are silent, and a bare `Bash`, `Bash(*)` or same-prefix deny or
> ask rule in the same `.claude/` folder cancels. `find` and the exec wrappers are not listed (the vendor page says a prefix rule cannot
> auto-approve their exec forms). Gap: no rule flags a committed `Bash(*)` or bare `Bash` allow entry. The fixture holds **383** rules (382 + 1; re-derive).
>
> **Tool-call claims, EBTE (2026-10-19, `schema_version` 31 → 32; +9 rules; main took 27 for OBS-009..012, 28 for CI-001..005, 29 for CSDK-115, 30 for MCPCFG-003, 31 for AGCFG-011):** new tool-scope predicate `tool_claim_use` over the
> `claim_use` fact that Python decorated-tool discovery stamps on a tool declaring a `claim` parameter (`internal/analysis/claim_use.go`;
> `absent` is decided from `ParamNames`). A three-rung ladder per SDK: **OAI-034 / MCP-033 / LC-028** (info, 0.5; the pack's first info rules) side-effecting tool with
> no claim, **OAI-035 / MCP-034 / LC-029** (medium, 0.6) claim never read, **OAI-036 / MCP-035 / LC-030** (medium, 0.55) claim only
> printed / logged / serialized / returned. A second decorator, or an OpenAI tool input guardrail, makes the fact `wrapped` (silent). Rules
> live in `<sdk>/tool_call_claims.yaml`; rulebook docs in `docs/Policy/<sdk>/tool_call_claims.md`. Python only; TypeScript, Claude SDK,
> ADK, AutoGen and Vercel AI are follow-ups. The fixture holds **364** rules (355 + 9; re-derive).
>
> **Tool-call claims for CrewAI and Pydantic AI (2026-10-22, `schema_version` 32 → 33; +6 rules):** **CREW-016..018** and
> **PYD-016..018**, same rungs, in `crewai/` and `pydantic_ai/tool_call_claims.yaml`. `analysis.ApplyClaimMediators`
> (`claim_mediators.go`, run in the scanner after tool discovery) upgrades `unused` / `passthrough` to `wrapped` when the repo has the
> SDK's pre-tool hook (CrewAI `@before_tool_call` / `register_before_tool_call_hook` / `@on(InterceptionPoint.PRE_TOOL_CALL)`;
> Pydantic AI `.on.before_tool_execute` / `.on.tool_execute` / `Hooks(before_tool_execute=|tool_execute=)` / the tool's
> `args_validator=`). Repo-wide per SDK by design. LangChain factory tools get the fact from the wrapped function
> (`stampFactoryClaim`). The fixture holds **370** rules (re-derive).
>
> **Pre-approved fetch from a user-content host (2026-10-21, `schema_version` 30 -> 31, provisional; +1 rule):** **AGCFG-011** (high, 0.7, repo
> scope, category `agent_config`, new pack file `agent_config/fetch_permissions.yaml`) over the new predicate
> `repo_settings_preapprove_user_content_fetch`, backed by `ProjectConfigFacts.UserContentFetchAllow`. It flags a WebFetch rule in
> `permissions.allow` of `.claude/settings.json` / `settings.local.json` that covers a fixed list of hosts where any account can publish
> (github.com, gist.github.com, raw.githubusercontent.com, an arbitrary `*.github.io`, huggingface.co, bitbucket.org, pastebin.com, an
> arbitrary `*.readthedocs.io`), using Claude Code's documented `domain:` matching; a bare `WebFetch` and `domain:*` count; a deny or ask
> rule in the same `.claude/` folder cancels. The Reason names the entry; the finding text is static. Schema 30 is held by MCPCFG-003 on main, so 31 is provisional and a later merge may renumber. The fixture holds
> **355** rules (354 + 1; re-derive). Rulebook doc: `docs/Policy/agent_config/fetch_permissions.md`. Not judged: user and managed settings, `WebFetch()`, WebSearch, Bash `curl`, MCP fetch tools.
> **Unpinned MCP package launch (2026-10-21, `schema_version` 29 → 30, provisional; +1 rule):** **MCPCFG-003** (high, 0.7, repo scope,
> category `agent_config`) over the new predicate `repo_mcp_config_launches_unpinned_package`, backed by
> `ProjectConfigFacts.UnpinnedMCPLaunch`. It flags an MCP client config entry started by `npx` / `bunx` / `pnpm dlx` / `uvx` /
> `uv tool run` / `pipx run` / `docker run` on a package or image with no exact version (docker: an `@sha256:` digest). Git, URL,
> local-path and `$VAR` specs are not judged; a command inside the repo stays with MCPCFG-002, so the two never judge one entry.
> Schema 29 is held by CSDK-115 on main, so this number is provisional and a later merge may renumber. The fixture holds
> **354** rules (353 + 1; re-derive). Rulebook doc landed: `docs/Policy/agent_config/mcp_client_config.md` in `../trustabl-rulebook`.
> Not judged and not built: git refs, `deno` / `podman` / `yarn dlx` / `npm exec` launchers, lockfile pins.
> **CI workflows (2026-10-19, `schema_version` 27 → 28, provisional; +5 rules):** new unconditionally-loaded category `ci` (**CI-001..005**, repo
> scope, `applies_to: [github_actions]`) over five `repo_ci_agent_*` predicates backed by `RepoInventory.CIWorkflows`
> (`analysis.DiscoverCIWorkflows`). The walk reads only the repo-root `.github/workflows/*.yml|yaml` (into `ScanManifest.WorkflowFiles`, not
> `YAMLFiles`). The IDs sit outside the SDK-prefix `NNN`/`1NN`/`2NN` convention, like AGCFG. A CI rule emits one finding per step that runs an
> offending agent, and for CI-003 one per `actions/checkout` step in that job (not one per scan). Hits carry event, action and secret names only, never a `with` / `env` / `run` value. Rulebook docs landed in `../trustabl-rulebook`
> (`docs/Policy/ci/agent_hardening.md`, `docs/Policy/ci/untrusted_triggers.md`). Built in parallel with the otel-labels correctness batch, which merged first and took 26 → 27, so this batch takes 28. The fixture holds **352** rules (347 + 5; re-derive, do not trust this figure).
>
> **Tool-call claims for the Claude Agent SDK (2026-10-22, `schema_version` 33 → 34; +3 rules):** **CSDK-026..028** in
> `claude_sdk/tool_call_claims.yaml`. Claude handlers take one `args` dict, so the claim is an input-schema key: discovery fills
> `ToolDef.InputKeys` (`claude_claim.go`: `claudeInputKeys`, `claudeClaimUse`), and `tool_claim_use` treats `claim` in `InputKeys` as
> declared. Mediator arm: a `"PreToolUse"` dict key, or `can_use_tool=` on a `ClaudeAgentOptions(...)` call with no `allowed_tools=`
> and no `bypassPermissions` (the callback does not run for auto-approved calls). Settings-file hooks are not credited. The fixture
> holds **373** rules (re-derive).
>
> **Tool-call claims for TypeScript OpenAI Agents (2026-10-22, `schema_version` 34 → 35; +3 rules):** **OAI-037..039**
> (`language: typescript`) appended to `openai_sdk/tool_call_claims.yaml`. `ts_claim_use.go`: `stampTSOpenAIClaim` (called from
> `extractTSOpenAITool`) stamps `claim_use` when `claim` is a `parameters` key and `execute` is inline; `tsClaimUse` follows the
> destructured local or `input.claim` / `input["claim"]`. Mediator: the tool's own `inputGuardrails` property (confirmed in the JS
> SDK guardrails guide). The fixture holds **376** rules (re-derive).
>
> **Tool-call claims for Google ADK and AutoGen (2026-10-22, `schema_version` 35 → 36; +6 rules):** **ADK-024..026**
> (`google_adk/tool_call_claims.yaml`) and **AG2-023..025** (`autogen/tool_call_claims.yaml`). ADK `FunctionTool(fn)` and AutoGen
> `register_function(fn)` stamp via `wrappedFuncClaimUse`; AutoGen decorator tools via `autoGenClaimUse`, which skips the
> registering decorators. Mediator arm: an ADK `before_tool_callback=` kwarg or plugin method (`fileHasADKToolHook`). AutoGen has no
> arm. ADK bare functions in `tools=[...]` stay undiscovered. The fixture holds **382** rules (re-derive).
>
> **Pre-trust agent config (2026-10-12, `schema_version` 22 → 23; +5 rules):** new unconditionally-loaded category `agent_config`
> (**AGCFG-004..007**, **MCPCFG-002**, repo scope) over five new repo predicates backed by `RepoInventory.ProjectConfig`
> (`analysis.DiscoverProjectConfig`). The walk now enters `.gemini/`, `.vscode/`, `.cursor/`, `.codex/`. Env files are read for **key
> names only** — never store, log or print a value. The IDs deliberately sit outside the SDK-prefix `NNN`/`1NN`/`2NN` convention (they
> are cross-harness config rules; AGCFG-001..003 and MCPCFG-001 are unused). Rulebook docs live under `docs/Policy/agent_config/`. Built in parallel with LC-116, which took
> 21 → 22, so this batch takes 23. The fixture holds **339** rules (334 + 5; re-derive, do not trust this figure).
>
> **In-memory LangGraph checkpointer on a server path (2026-10-08, `schema_version` 21 → 22):** one rule, **LC-116** (high, 0.6, agent
> scope, Python; `applies_to: [langchain_state_graph, langchain_agent]`): a graph whose `checkpointer=` is `MemorySaver` / `InMemorySaver`
> and that is run from a FastAPI / Flask / Celery / Dramatiq entrypoint, silent when the repo ships a `langgraph.json`. New predicates
> `agent_checkpointer_in_memory` and `agent_server_reachable` (the first consumer of #244's `ServerReachable` stamp); new in-memory
> fields `AgentDef.CheckpointerClass` and `AgentRunCallDef.AgentFilePath`; run-call discovery gained a LangGraph (`models.SDKLangChain`)
> anchor on compiled-graph variables, `builder.compile(...).invoke(...)` and prebuilt-agent variables, cross-file via the entrypoint import
> resolver. `buildImportsByFile` no longer drops `from graph import graph` (a name equal to its module). The fixture holds **331** rules
> (330 + 1; re-derive). **Test paths:** `agent_server_reachable` ignores an agent, run call or entrypoint under a `pathclass` test path
> (`tests/`, `test_*.py`, `conftest.py`, ...) — entrypoint and run-call discovery stay unfiltered, so the exclusion is local to LC-116.
> **Limits:** one hop per edge (a helper of a helper is silent); a graph built or compiled in a factory function is not tracked; a saver
> chosen at runtime is silent; subgraphs and the Platform exemption are inherited from LC-114; recall on real server repos is
> **unmeasured** — the corpus has 40 run calls, none LangGraph, none server-reachable, and its findings are byte-identical before and after.
> Rulebook rationale doc for LC-116 landed in `../trustabl-rulebook`: `docs/Policy/langchain/agent_safety.md`.
>
> **Server-entrypoint fact (2026-10-05, no schema change, stays 20; no rules, no predicates):** `RepoInventory.Entrypoints`
> (`models.EntrypointDef`; also `ScanResult.entrypoints`) records Python FastAPI / Flask routes (`http`) and Celery / Dramatiq
> tasks (`worker`), and `analysis.ApplyEntrypointReachability` stamps `AgentRunCallDef.ServerReachable` (in-memory) on run calls
> reachable from one (direct, same-file helper, or imported helper; one hop each). It is a **fact only** — nothing reads the
> stamp. Ranks 4 and 6 (a LangGraph run-call anchor, rules) build on it in follow-up PRs; do not add a rule or predicate here.
> See `internal/analysis/entrypoints.go` for the v1 limits.
>
> **Observability instrumentor credit (2026-10-05, no schema change, stays 20; no new rules):** process-wide instrumentation calls
> (`logfire.instrument_pydantic_ai()`, `Agent.instrument_all()`, `LangChainInstrumentor().instrument()`) now credit the agents they cover via
> `AgentDef.InstrumentedBy`, which `agent_kwarg_missing` reads, so PYD-107 / LC-112 stop firing on a user who followed their own fix text.
> Opik was added as a vendor. Deliberately **not** built: **rank 3** (tool result not recorded on a span — frameworks span every tool call once
> tracing is on and enablement is often env/CLI-only, so a repo-level gate cannot say which tool is spanned; not same-body evidence),
> **rank 2** (required span attributes — the SDK or instrumentor writes them, so a well-instrumented repo has no literals to find, and the
> OTel GenAI semconv is still Development with renamed keys), and **rank 4** (run-level correlation id — session / `group_id` — needs a
> run-call kwarg predicate, tracked with the HTTP-entrypoint design ticket). See `COVERAGE.md`.
>
> **agent-reliability-otel-labels correctness, Batch 1 (2026-10-08, `schema_version` 26 → 27):** the fixture now holds **347** rules
> (343 + 4; re-derive, do not trust this figure). Built in parallel with LC-116 (21 → 22) and the `agent_config` pack (22 → 26), which merged first, so this batch takes 27. **OBS-009** (shared `Run`) / **OBS-010** (tool span labelled only on success) /
> **OBS-011** (constant `attempt`) / **OBS-012** (run end only on success) read new facts on `OtelLabelsSignal`; test-file
> signals never count and findings point at the offending call. Hand-written `trustabl.*` keys now credit OBS-006..008.
> Spec: `.superpowers/specs/2026-10-04-otel-labels-correctness-rules-design.md`. Not built: the handoff rule (spec O7),
> the `side_effect` rules (Batch 2). OBS-009..012 must not reach production before library 0.1.1 is published (spec O1): the 0.1.0 README example trips all four.
>
> **agent-reliability-otel-labels batch (2026-10-04, `schema_version` 20 → 21):** the fixture now holds **333** rules
> (330 + 3; re-derive, do not trust this figure). Built in parallel with the HTTPS-only batch, which had already taken
> 19 → 20, so this batch takes 21. **OBS-006** / **OBS-007** / **OBS-008** are a mutually exclusive
> ladder over `agent-reliability-otel-labels` (not installed → installed but no `mark_start` → run started but no labels), each gated on
> `repo_observability_initialized: true`. They read a new `OtelLabelsSignal` inventory slice and
> `RepoProfile.OtelLabelsDeclaredIn`, kept apart from `ObservabilitySignals` / `ObsDeps` so the library cannot satisfy
> its own prerequisite. Deliberately **not** built: the correctness checks (a `Run` at module scope, `mark_tool_span`
> outside `finally`, a constant `attempt`, a `side_effect` that contradicts the tool body, handoffs with no
> `mark_handoff`, run end on the success path only) and Go-binding inspection. `OBS-004` is reserved by the observability
> design for the first runtime rule, so these start at `OBS-006`.
>
> **P0 fetch HTTPS-only batch (2026-10-02, `schema_version` 19 → 20):** new tool-scope predicate `has_unpinned_scheme_url_call` and 14 rules (**CSDK-024/025**, **OAI-032/033**, **MCP-031/032**, **ADK-022/023**, **LC-026/027**, **CREW-015**, **PYD-015**, **AG2-022**, **VAI-021**), one per SSRF rule, each firing only once the SSRF sibling's allow-list credit applies and the URL scheme is neither pinned to a literal `https://` nor checked. The fixture now holds **330** rules (316 + 14; re-derive, do not trust this figure). Not built: LangGraph nodes, `raw_llm_sdk`, a Pydantic `WebFetchTool` `allowed_domains` rule (Anthropic-only option). PYD-103's fix text gained an `allowed_domains` caveat. Rulebook docs live in the nine `docs/Policy/*/ssrf.md` files plus `openai_sdk/network.md`.
>
> **P0 partial-gaps batch (2026-10-01, no schema change, stays 19):** the fixture now holds **316** rules
> (314 + 2; re-derive, do not trust this figure). **ADK-113** / **AG2-021** extend the wall-clock-timeout check to Google
> ADK and AutoGen by widening `agent_run_call_wall_clock_timeout_missing` and `DiscoverAgentRunCalls` (ADK runner → agent
> resolved via a same-file pre-pass; AutoGen `initiate_chat` yields receiver and recipient); the predicate also credits
> `abort_signal` / `cancellation_token`. **VAI-020** now credits the Vercel AI native `timeout` option. Deliberately **not**
> built: a per-run token/cost-cap rule (no enforced run-level token/cost parameter exists in OpenAI Agents, LangChain,
> ADK, Vercel AI, or CrewAI — `Agent.max_tokens` is declared but never read; AutoGen v0.4 `TokenUsageTermination` needs team
> discovery) and a general untrusted-tool-output rule (needs inter-procedural taint; see `COVERAGE.md`).
>
> **P0 engine batch (2026-10-01, `schema_version` 18 → 19):** built the gaps the batch below deferred, so the fixture
> now holds **314** rules (308 + 6; re-derive, do not trust this figure): **LC-114** (StateGraph with no
> checkpointer; `agent_kwargs_observed` + dual-scope `repo_langgraph_platform_config_present`), **LC-115**
> (`add_node` function with a side effect and no `interrupt(`; new `langgraph_node` ToolKind), **OAI-120** /
> **PYD-108** (no wall-clock timeout on the run call; `AgentRunCallDef.WallClockTimeoutWrapped`), and
> **RAW-001** / **RAW-002** (new unconditionally-loaded `raw_llm_sdk` category; narrow same-function heuristic for
> tool output fed into a dynamic system prompt in a raw `anthropic` / `openai` tool loop). Still **not** built:
> Python `max_budget_usd`, LangChain.js `maxExecutionTime`, and the broader LangGraph mutating-node-without-HITL case.
> The rulebook docs for these six live in `../trustabl-rulebook` (new `raw_llm_sdk/tool_output_trust.md` and
> `langchain/side_effect_bounds.md`).
>
> **P0 remaining-gaps batch (2026-09-30, rules-layer only, `schema_version` was 18):** +4 rules
> (**CSDK-114**, **CREW-111**, **LC-113**, **VAI-020**) and an allow-list credit on the 14 SSRF rules,
> layered on top of Batch 2 (already on `main`), so the fixture now holds **308** rules
> (302 + Batch 2's 6; re-derive, do not trust this figure). Deliberately
> **not** built, because each needs a new predicate or discovery the batch was barred from adding:
> OAI/PYD whole-run deadline (a run-call deadline-wrapper fact), Python `max_budget_usd` (a repo-scope
> predicate like `repo_claude_options_max_turns_missing`), LangGraph no-checkpointer and
> mutating-node-without-HITL (a `langgraph.json` exemption reachable from agent scope, opaque/empty
> `compile()` handling, an `interrupt()` fact, and user `@tool` edges on `StateGraph`), LangChain.js
> `maxExecutionTime` (option unverified), and untrusted-tool-output concat (no raw `anthropic`/`openai`
> loop discovery). Shipping the first two LangGraph rules on existing predicates alone would
> false-positive on every LangGraph Platform repo, so they were held back rather than degraded.
>
> **Rulebook status (2026-09-29):** the fixture carries **304** rules across
> **eleven** categories — the ten SDK categories (`autogen`, `claude_sdk`,
> `claude_skill`, `crewai`, `google_adk`, `langchain`, `mcp`, `openai_sdk`,
> `pydantic_ai`, `vercel_ai`) plus the cross-SDK **`observability`** category —
> at `schema_version` **18**. This note combines two workstreams merged
> together: the 16 agent-observability rules from main and Batch 1 of the
> side-effect-bounds rule. Re-derive the count, never trust the figure in this
> note: `grep -rhoE '^\s*-\s*id:\s*\S+' testdata/rules-fixture/*/*.yaml | wc -l`
> and the same over `../agent-reliability-rules/*/*.yaml`. Earlier notes were
> repeatedly stale when checked: **210** (claimed in sync while production had
> run ahead to 228 and `LC-103` was shipped but untested), **243**, **277**,
> and **292** (main's figure at the time of the observability merge; the merged
> tree measures 298 = 293 on main + the 5 Batch 1 rules, and the 293-vs-292
> difference is a recount, not a rule change).
>
> **Side-effect bounds (Batch 1, competitive-analysis backlog rank 12, P0):**
> **OAI-030/031**, **PYD-014**, **MCP-030**, **LC-025** — a side-effecting tool
> (send/notify/refund/charge/pay/payout/transfer/issue) with a free-form
> recipient or amount parameter, no visible bound in the body, and no
> SDK-native approval gate.
>
> **Batch 2 (done):** **CREW-014**, **ADK-020/021**, **AG2-020**, **VAI-019**,
> **CSDK-023** (304 rules = 298 + 6). CrewAI, AutoGen, and Claude TS have no
> tool-level approval gate to check, and ADK TypeScript has no declarative
> confirmation option (its gate is a `requestConfirmation(` call in the
> handler); each is stated in the rule's explanation and in COVERAGE.md.
>
> **Agent observability:** nine repo-scope absence rules, three agent-scope
> outlier rules, `OBS-001..003`, and `OBS-005`. `OBS-005` and its backing
> `repo_observability_declared` predicate are a deliberate 16th-rule /
> 7th-predicate addition beyond the 15 rules / 6 predicates the design doc
> originally scoped — confirmed intentional, not drift.
>
> **Fixture ↔ production sync:** clean as of Batch 2 —
> `RULES_REPO=../trustabl-rules scripts/check-rules-sync.sh` passes (304 rules
> in both trees, both branches cut from the rules repo's main). Re-run it before
> pushing rather than trusting this note.
>
> **Rulebook gate status (2026-11-06):** `check_rulebook.py --strict` against
> rules `origin/main` (`87547a4`) reports **0 errors, 0 warnings**: 389 rules
> in the pack, 148 rationale docs, and every shipped rule has one. Besides
> COVERAGE / CONSISTENCY / PLACEMENT the gate now checks STRUCTURE: the
> required template sections, each rule heading (severity and confidence), and
> the `**Rules:**` header line. The gate runs only in the rulebook repo's CI,
> so re-run it against the merged pack rather than trusting this number. The
> next free rule ID must be derived from the union of the packs **and** the
> rulebook: `CSDK-206` is now shipped, and the rulebook no longer documents
> `CSDK-207`.
>
> **Run the gate from the rulebook repo:**
> `python3 tools/check_rulebook.py --rules-repo <path-to-rules-checkout> --strict`.
> Its default is still `../trustabl-rules` (or `$TRUSTABL_RULES_REPO`), which
> is where the checkout lives on most machines.

The rule-authoring contract (required fields, ID conventions, per-scope
`applies_to` values, framing discipline) lives in
[`testdata/rules-fixture/CLAUDE.md`](testdata/rules-fixture/CLAUDE.md) and the
mirror copy in the rules repo. Schema changes (a new predicate or match field)
are **engine-repo** changes (schema.go + predicates.go + evaluator.go +
schema.yaml in one commit) and bump `SupportedSchemaVersion` + `manifest.yaml`'s
`schema_version` in both the fixture and the rules repo. With forward-compatible
loading that bump *advertises* this build's support level (and drives the "rules
newer than this build" warning) — it is **not** a fleet-wide gate: an older
binary loads a newer pack leniently, skipping only the rules it cannot evaluate.
Make **breaking** changes by *renaming* a predicate, never by silently
redefining one — an old binary then skips the unknown-key rule rather than
mis-evaluating it. See
[`internal/rules/schema_version.go`](internal/rules/schema_version.go).

> **Future direction (not yet done):** the duplication between the fixture and
> the live rules repo is a known cost. The intended end state points the test
> harness directly at a vendored/submoduled rules checkout so there is one
> source of truth. Until that lands, the manual sync above is the contract.

## Doc precedence

When facts disagree across documentation:

1. **Code** is authoritative for *what the engine actually does today*.
2. **`internal/rules/schema.go`** is authoritative for the YAML schema
   (Go struct tags are the source of truth).
3. **`internal/rules/schema.yaml`** is the human reference for the schema
   — if it disagrees with `schema.go`, schema.go wins and schema.yaml is
   wrong, fix it.
4. **`ARCHITECTURE.md`** describes the current implementation.
5. **`README.md`** is the external-facing intro.
6. **`COVERAGE.md`** is the at-a-glance SDK/language coverage matrix.
7. **`.superpowers/specs/`** holds per-feature design docs (forward-
   looking; may not match current code). Local-only — `.superpowers/` is
   gitignored, so these won't exist in a fresh clone.
8. **`.superpowers/plans/`** holds in-flight implementation plans
   (ephemeral, may be stale). Local-only, same as the specs above.

When updating any of the above, check whether the change requires
updates to the others — especially `ARCHITECTURE.md` after a wiring
change, and `schema.yaml` after a schema change.

## Keeping documentation current

Documentation is part of the change, not a follow-up. Any change that
alters observable behavior MUST update the affected docs in the same
commit — stale docs are a defect, not a TODO. The three living docs and
their update triggers:

- **`ARCHITECTURE.md`** — update after any wiring change: a new or removed
  pipeline step, a new discovery shape, a changed data-model struct, or a
  moved package. It must always describe what the engine does *today*.
- **`README.md`** — update when the user-facing surface changes: CLI flags,
  exit codes, build steps, output formats, or the supported-SDK summary.
  Keep it honest — do not advertise capabilities that are not wired (e.g.
  LLM enrichment is opt-in and makes no call without a key).
- **`COVERAGE.md`** — update whenever SDK or language support changes: a new
  dep needle, a new discovery pattern, or a new rule pack. Re-derive the
  coverage matrix from the actual code, and bump the `_Last reviewed_` line
  to the current date and HEAD.

After any such edit, re-scan the precedence list above and reconcile any
downstream doc that now disagrees, in the same commit.

## Hard rules

For rule-authoring hard rules (rule IDs, severity, `applies_to`, schema
extension, test coverage), see
[`testdata/rules-fixture/CLAUDE.md`](testdata/rules-fixture/CLAUDE.md).
That file is the source of truth for the rule-authoring contract; do not
duplicate its rules here.

Repo-wide hard rules that span the whole codebase:

- **Determinism is a contract.** Same inputs → same `ScanID`, and a
  byte-stable report. `ScanID` folds the resolved rules version, so the ID
  is honest about which rule pack produced the scan — a different pack
  yields a distinct ID. Any ordered output (findings, inventory slices,
  components) MUST be sorted and deduped deterministically before
  emitting — no timestamps, map iteration order, or scheduling may leak in.
  Real-time progress output (the `internal/progress` package) is **stderr-only**
  and must never write to stdout or influence `ScanResult` — the report stays
  byte-stable regardless of progress mode.
- **Never commit secrets, credentials, or example repos under
  `testdata/corpus/`** without confirming the source is public and
  unencumbered. The corpus is part of the test contract — it
  is read by `scanner_test.go` on every test run.
- **Don't bypass discovery.** Detectors operate on `ToolDef` /
  `AgentDef` produced by `internal/analysis/discovery.go`. Do not
  re-walk the AST inside a detector to invent a new tool kind on the
  fly; extend discovery instead.

## Where to put planning artifacts

Per the global CLAUDE.md:
- Plans: `.superpowers/plans/<date>-<slug>.md`
- Specs: `.superpowers/specs/<date>-<slug>-design.md`

These are local-only — the `.superpowers/` directory is gitignored.
Status reports go to `docs/status-report-YYYY-MM-DD.txt` and are also
local-only (not committed).
