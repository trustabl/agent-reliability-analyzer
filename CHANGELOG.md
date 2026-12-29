# Changelog

All notable changes to Trustabl are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project aims
to follow Semantic Versioning once it reaches 1.0.

## [Unreleased]

### Added

- **Gradio MCP servers and smolagents are discovered (no schema change; MCP-023 match narrowed).** A Gradio app launched with `launch(mcp_server=True)` serves its API endpoints as MCP tools; the functions behind them (`gr.Interface` / `gr.ChatInterface` / `gr.api`, event listeners such as `btn.click(fn, ...)`, `gr.on`, and the decorator forms) are now Python `mcp_tool`s, so the `mcp/` pack's tool rules judge them. Endpoints hidden with `api_name=False`, `show_api=False` or `api_visibility="private"` / `"undocumented"` are skipped, and only same-file module-level functions resolve. MCP-023 (print on a stdio transport) no longer fires on a Gradio tool, since Gradio serves MCP over HTTP; discovery records `mcp_server` in the tool's config and the rule checks for it. smolagents `@tool` functions (including after `from smolagents import *` in a file that does not import the Claude SDK), `Tool` subclasses (their `forward` method) and `CodeAgent` / `ToolCallingAgent` agents are discovered under the new SDK `smolagents`, with `tools=[...]` edges; no pack ships, so a smolagents repo now reports META-001 (unaudited SDK) instead of a clean result, and `smolagents` is a dependency needle for META-002. Not covered yet: raw OpenAI / Anthropic tool schemas as tool entities, e2b sandbox code execution, a smolagents rule pack.

- **Static batch 18: load-time shell lines built from arguments, a shadowed command file, SDK sandbox rules replaced, a workspace-trust setting (rule schema 64 -> 65; +5 rules, five predicates).**
  **CSKILL-097** (high, 0.6, `claude_skill/skill_safety.yaml`, `skill_dynamic_exec_uses_arguments`) and **CCMD-004** (high, 0.6, `claude_skill/slash_command_safety.yaml`, `slash_command_dynamic_exec_uses_arguments`): a `` !`cmd` `` or ```` ```! ```` command holds `$ARGUMENTS`, `$ARGUMENTS[n]` or `$0`-`$9`; `\$1`, `$20` and `ID$1` are literal and silent. Command files now carry `DynamicExecCommands`. **CCMD-005** (low, 0.8, `slash_command_shadowed_by_skill`, `SlashCommandDef.ShadowedBySkill`): a `.claude/commands/<n>.md` beside a `.claude/skills/<n>/SKILL.md`. **CSDK-210** (high, 0.6, `claude_sdk/sandbox_settings.yaml`, `repo_claude_agent_options_settings_sandbox_dropped`): `ClaudeAgentOptions` sets `sandbox` and a literal `settings` with sandbox deny or credential rules, with `claude-agent-sdk` resolved below 0.2.191. **AGCFG-035** (medium, 0.5, `agent_config/workspace_trust.yaml`, `repo_editor_workspace_trust_override`): `.vscode/settings.json` sets `security.workspace.trust.enabled` to false or lists `trustedFolders` (Eclipse Theia, CVE-2026-135219; VS Code does not take these from a workspace).

- **`--vuln-scan` matches the packages that MCP client configs launch at an exact version (no schema change, no rule change).** A committed MCP client config that starts a server with `uvx name@1.2.3`, `uvx --from name==1.2.3`, `uv tool run name==1.2.3`, `pipx run --spec name==1.2.3`, `npx name@1.2.3`, `bunx name@1.2.3` or `pnpm dlx name@1.2.3` now adds that package and version to the `--vuln-scan` input, with the config file and the line of the server entry as the source. The pinned OSV snapshot then reports a vulnerability or malware record for the pinned version, MAL-* records included: `zotero-mcp-server@0.18.1` in `.mcp.json` is reported as MAL-2026-21771 (before, the same pin in `requirements.txt` was reported and the same pin in `.mcp.json` was not, and MCPCFG-003 does not flag a pinned launch). The configs read are the ones MCPCFG-002 and MCPCFG-003 read (JSON client configs and Codex `config.toml`), with the same runner parsing. Limits: a pin to an exact version is matched (an unpinned launch stays with MCPCFG-003, and a range, tag, wildcard, path, git or URL spec, or a spec with a `$` variable is not matched); a docker image is not matched because OSV has no container-image ecosystem; a package also declared at the same version in a manifest is reported once, against the manifest. The pins join the vuln-scan input and nothing else: the BOM, the report's `dependencies` list and the license scan are unchanged, so in a `--bom-out` file the vulnerability entry for an MCP-config pin carries no `affects` link (the component is not in the BOM). A malware record is critical: OSV MAL-* records carry no CVSS vector, so they used to fall back to medium; a record whose id or alias starts with `MAL-` is now critical in the report, the findings, JSON, SARIF and the `--bom-out` VEX rating, and every other record keeps its severity (a CVSS bucket, or medium when there is no score). Unit tests in `mcp_pin_deps_test.go` and `scanner_test.go`.

- **`agent-reliability-otel-instrumentation` counts for the OBS-006..008 ladder (no schema change, no rule change).** A repo that turns on the OpenAI Agents instrumentor with `instrument("openai_agents", ...)` or `OpenAIAgentsInstrumentor().instrument(...)` (imported names, aliases, module aliases and an instance in a variable resolve; the framework must be the literal `"openai_agents"`) no longer draws OBS-006, OBS-007 or OBS-008: the instrumentor writes the run start, tool-span and run-end labels itself. The package named in a root `pyproject.toml`, `requirements*.txt`, `Pipfile`, `Pipfile.lock`, `poetry.lock` or `uv.lock` counts as installed, which also stops a `poetry.lock` that lists the labels package transitively from giving OBS-007. The credit needs the repo to use the OpenAI Agents SDK and to run non-streaming: a repo on another framework is judged as before, and a repo that calls only `Runner.run_streamed` is installed with no run started (OBS-007). A new `instrumentor` kind on `otel_labels` records the call; OBS-009..013 ignore it, and OBS-014 still needs a `mark_reasoning` call. OBS-016 also counts the call as a `trustabl.run_id` write (non-test code, same OpenAI Agents and non-streaming gate), so an instrumentor repo with a shell-running tool is no longer reported as writing no run identifier. This is release gate 1 for the instrumentor (labels repo PR 2). Fixtures in `testdata/otel-instrumentor/`; tests in `otel_instrumentor_test.go` (analysis, rules, scanner) and `otel_instrumentation_deps_test.go`.
- **Static batch 17: AI SDK chat message rendered as raw HTML, model output used as a template, Airflow template fields rendered twice, MCP and LangChain tool parameter used as a template (rule schema 62 -> 63; +5 rules, four predicates, one taint sink class).**
  **VAI-202** (high, 0.5, `vercel_ai/render.yaml`, `repo_ai_message_rendered_as_html`, `MCPCodeFact` kind `ai_message_raw_html`): in a TypeScript or JavaScript file that imports `ai`, `ai/react` or `@ai-sdk/react`, the `messages` field of `useChat`, the `completion` field of `useCompletion`, an item or part read from them, or a parameter or destructured prop annotated directly with `UIMessage` / `Message` / `UIMessagePart` / `TextUIPart` / `CoreMessage` reaches `dangerouslySetInnerHTML`, `innerHTML` / `outerHTML`, `insertAdjacentHTML` or `document.write` with no sanitizer call around it, or the children of any JSX element whose `rehypePlugins` names `rehype-raw` with no `rehype-sanitize` after it (a `.length` read does not count); GHSA-3rvg-qxwg-f3c6 / CVE-2026-137469. **RAW-004** (high, 0.4, `raw_llm_sdk/template_eval.yaml`, `repo_llm_output_reaches_template_source`, `RepoFlows` sink `template_source`): the result of a chat-model call reaches the template text of `jinja2.Template`, `<recv>.from_string` (matched on any receiver except a bare CamelCase name (a capitalized name with a lowercase letter, such as `Recipe`) that is not imported from jinja2, which is taken to be a class; an all-caps constant such as `JINJA_ENV` and a dotted receiver such as `models.Recipe` are matched, so another object with a `from_string` method is still reported) or Flask `render_template_string` in the same function; one finding per flow, on the template call. **RAW-005** (high, 0.6, `raw_llm_sdk/template_eval.yaml`, `repo_template_fields_rendered_in_execute`, kind `template_fields_rendered_in_execute`): a direct `render_template_fields` call in the `execute` method of a class in a file that imports airflow; CVE-2026-120353, fixed by apache/airflow#76244. **MCP-234** (high, 0.5, `mcp/param_flow_sinks.yaml`) and **LC-207** (high, 0.5, `langchain/param_flow_sinks.yaml`), `tool_param_reaches_template_source`, `TaintFlows` sink `template_source`: an MCP or LangChain tool parameter reaches template text, alone or joined with other text; the finding sits on the call and names the parameter.
  The taint pass gains the Python sink class `template_source` (values passed to `.render()` are not sinks) and the repo mode `modeRepoTemplate`, which has its own prefilter (`jinja2`, `render_template_string` or `from_string(`, so an aliased import still passes), so RAW-003's flows and prefilter are unchanged. The closed sink sets of `tool_source_reaches_sink` and `repo_source_reaches_sink` do not gain `template_source`. Not read: names tracked outside one file, type aliases and interfaces in any file (such as a `ChatMessage` type built on `UIMessage`, or `type Props = { message: UIMessage }`) and typed locals, markdown components without a `rehypePlugins` list naming `rehype-raw` (whatever their defaults), Vue and Svelte templates, a repo that holds the chat UI alone (the `vercel_ai` pack loads only when a file that imports `ai` holds a `tool()` / `dynamicTool()` call, a `ToolLoopAgent` / `Experimental_Agent`, or a `generateText` / `streamText` / `generateObject` / `streamObject` call with tools), helpers that build a template or call `render_template_fields`, and Mako, Django and TypeScript template engines. A binary below 63 skips the five rules with META-005.
- **Python `self.<attr>` HTTP clients and client-level timeouts (no schema change, no rule change).** A method that calls `self.client.get(...)` now resolves the receiver to its client type when the same class's only `__init__` assigns `self.client` directly (not inside `if` / `try`) from `httpx.Client`, `httpx.AsyncClient`, `requests.Session` or `aiohttp.ClientSession`, and nothing else in the class binds that attribute (no other assignment, tuple / `for` / `with` target, `del` or `setattr(self, ...)`). Only the request verbs resolve. The dynamic-URL, unpinned-scheme, timeout and credential-header-redirect checks (MCP-004 / 013 / 032 / 226 and their per-SDK siblings) read the resolved client like a local one. A client built with `timeout=` (not `None`; a `**` spread counts as bounded), whether a local variable (assignment or `with`) or a `self.<attr>` set in `__init__`, no longer raises the call-level timeout finding for a call that sets none; before, `c = httpx.Client(timeout=10); c.get(url)` was flagged. A `timeout=None` on the client or on the call still fires. No inheritance, other class, other file or aliased import (`from httpx import Client as C`) is followed. Unit tests in `py_self_clients_test.go` and `predicates_test.go`.

### Fixed

- **CSKILL-085 no longer accepts "helps" as a purpose word (rule change, no schema change).** "Helps with stuff" passed the check because "helps" was on the list of purpose words. A description now needs a purpose or trigger word such as "for", "to" or "when".

- **The Python SSRF rules no longer fire on URLs the caller cannot choose, and the Python path rules need a root check, directly or in a same-file helper (rule schema 63 -> 64; no new rule).** MCP-008 and the other Python SSRF rules (CSDK-009, OAI-018, ADK-012, LC-005, PYD-005, CREW-005, AG2-011) matched any HTTP call whose URL was not a plain string literal: a module constant, an f-string over an environment value, an `httpx.AsyncClient(timeout=...)` constructor, and tools with no parameters at all. It now uses the new tool predicate `tool_param_reaches_url`, which needs a caller-chosen tool parameter (not a context, `int`, `float`, `bool`, `Literal` or `Enum` parameter) in the URL argument, directly or through local names bound from it; a key used only to look a URL up (`SERVICES[name]`, `SERVICES.get(name)`) does not count. The allow-list credit is unchanged. LC-115 and the TypeScript SSRF rules still use `has_dynamic_url_call`. A binary below 64 skips these eight rules with META-005 until it is updated. `call_uses_unnormalized_path_param` (CSDK-004, MCP-005, OAI-006, ADK-004, LC-009, PYD-009, CREW-009, AG2-014) now follows local names bound from a path parameter (`full = os.path.join(root, path)`) and credits a path only when a `os.path.realpath(...)` / `.resolve()` value that reads it is checked against a root (`startswith`, `commonpath`, `is_relative_to`, `relative_to`), in the tool itself or in a same-file helper it calls. A `realpath` or `.resolve()` with no root check no longer counts as validation (it was credited before), since `..` or an absolute path still escapes. The rules also no longer treat string-only path calls (`os.path.join`, `os.path.realpath`, `os.path.expanduser`, ...) as I/O or the `path` in `os.path.*` as the parameter `path`. Helpers in other files are not followed.

- **A project's own `@tool` decorator is no longer reported as the Claude Agent SDK (no schema change, no rule change).** A bare `@tool` was classified as a Claude Agent SDK tool whenever no import resolved it to another SDK, so a repo with its own agent runtime (or an agent library Trustabl does not model) and a plain `anthropic` dependency was listed as `claude_agent_sdk` and Claude SDK rules fired on its functions. A `@tool` (or `@claude_tool` / `@agent.tool`) is now a Claude tool only in a file that imports `claude_agent_sdk` or `claude_code_sdk`, and a `tool` imported from any module that is not a modelled SDK (a project package, a relative import) resolves to that module and is not discovered. A `@tool` from smolagents (named, aliased, module-qualified or `from smolagents import *`) is a smolagents tool (see Added). `@tool` from `claude_agent_sdk` (direct, aliased, star or module-qualified) and from `claude_code_sdk` is still detected; TypeScript discovery already required the decorator to come from `@anthropic-ai/claude-agent-sdk`. Tests in `discovery_kind_test.go`, `ts_discovery_test.go` and `scanner_test.go`.
- **CSKILL-010 no longer reads a minified JavaScript identifier as a network call (no schema change, no rule change).** The bundled-script egress check matched `curl` / `wget` / `nc` / `ncat` / `telnet` / `scp` / `sftp` / `rsync` as a word anywhere, so a function named `nc(` in a minified library shipped next to a skill raised CSKILL-010. In a non-shell script (Python, JavaScript, Ruby, ...) the tool now counts only as a shell command: the first word of a string or backtick span (`subprocess.run(["curl", ...])`, `` execSync(`wget ...`) ``, `spawn("nc", ...)`) or a word after `|`, `;`, `&` or `$(` inside one, ending at a space, quote or line end. Shell scripts (`.sh`, `.bash`, `.zsh`, `.fish`, `.ps1`, `.bat`, `.cmd`) are judged on the word as before. Vendored files (a `node_modules`, `bower_components`, `vendor`, `vendors`, `third_party`, `third-party` or `thirdparty` directory) and minified JavaScript (a `.min.` or `.bundle.` name, or a `.js` / `.mjs` / `.cjs` file of 4 KiB or more whose comment-free lines average over 300 bytes) are not judged for egress or credential reads (CSKILL-010 / CSKILL-011); the secret-literal and opaque-file checks still read them. Tests in `skills_test.go` and `scanner_test.go`.
- **Scanning through a symlinked directory no longer gives an empty result (no schema change, no rule change).** `trustabl scan <link>` where `<link>` is a symlink to a directory saw zero files, found nothing and exited 0 with no warning, because the file walk does not enter a root that is itself a symlink. The root is now resolved before the walk. The report's `repo` label and the basename that feeds `ScanID` still use the path you gave, so they do not change with the link target's name. Symlinks inside the tree are still not followed. A broken link or a link to a file is an error, as before.

## [0.1.19] - 2026-12-12

This section also holds the changes that shipped in 0.1.17 (2026-12-01) and 0.1.18 (2026-12-07),
which were released without sections of their own. Against 0.1.18, this release moves rule schema
54 → 60 and the rules it evaluates from 460 to 479 (+19). Worth knowing when upgrading:

- A Strands Agents repo now reports META-001 (unaudited SDK) instead of a clean result. No Strands
  rule pack ships yet.
- A smolagents repo is no longer reported as the Claude Agent SDK, so the Claude rules that fired
  on it are gone.
- `ScanID` changes for the same repo, as with every schema bump.

Across the whole section: Rule schema 41 → 60 (`rules.SupportedSchemaVersion`; 42 to 59 are merged from main, 55 is static batch 10, 56 is AGCFG-024, 57 is static batch 11, 58 is static batch 12, 59 is static batch 13, 60 is static batch 14). The rules fixture
goes from 389 to 479 rules (OBS-013..014, AGSRV-001..002, LC-118, CCMD-001..003, MCP-036/037/203, the nine static batch 3 rules, the static batch 1 rules, the thirteen static batch 2 rules and the five static batch 4 rules and the four static batch 5 rules, the seven static batch 6 rules, the six static batch 8 rules, the seven static batch 7 rules, the two static batch 9 rules and the three static batch 10 rules, AGCFG-024, the three static batch 11 rules the six static batch 12 rules, AGCFG-027 and the five static batch 14 rules below). `ScanID` changes, as with every
schema bump, because it folds the engine's supported schema version. Engines without schema 60
skip the new rules and report a degraded scan ("rules skipped", META-005) until they are
upgraded.

### Added

- **Strands Agents discovery (Python).** The scanner now finds Strands agents
  (`Agent(...)` bound to the `strands` package, Class `StrandsAgent`), their
  `@tool` functions (`strands_tool`), the risky ready-made tools from
  `strands_tools` (`shell`, `python_repl`, `use_computer`, `load_tool`, `cron`,
  `file_write`, `editor`, `http_request`, `mcp_client`, `use_aws`,
  `environment`) as hosted tools, and MCP servers wired as `MCPClient` tool
  providers, including `tools=client.list_tools_sync()`. `strands-agents` is a
  new dependency needle. No Strands rule pack ships yet, so a Strands repo gets
  META-001 rather than a clean result.
- **HTTP client forms in TypeScript tool handlers (no schema change, no rule change).** `tsHandlerFacts` now records `http_call` (and the URL, timeout and redirect facts the SSRF, HTTPS-pinning and timeout rules read) for a library imported under another name (`node-fetch`, `cross-fetch`, `isomorphic-fetch`, a named `undici` import, `require`), for verbs the literal list lacked (`axios.head` / `options`, `got.put` / `patch` / `delete` / `head`, `ky.*`, `superagent.*`) and for a call on a client created in the same file by `axios.create`, `got.extend`, `ky.create` or `ky.extend` (variable, module constant, class field, `this.x = ...`). The timeout is read from the create config, `<client>.defaults.timeout`, the call (the options argument at its real position, so a request body key named `timeout` does not count; an options value built elsewhere counts as bounded) and a superagent `.timeout()` chain; ky's default 10 s timeout counts unless `timeout: false`. A `baseURL` / `prefixUrl` clears a `/path` template, and a string constant in the same file clears a name or member URL, for the new forms only: the existing literal callees behave exactly as before. A client from another file, a helper method the handler calls and Node's `http` / `https` are not followed. Python already resolves same-function `requests.Session`, `httpx.Client` / `AsyncClient` (including `async with`) and `aiohttp.ClientSession`; module-level and `self.x` clients and a bare `urlopen` are still not recognized. Unit tests per form in `ts_http_clients_test.go`; corpus fixture `testdata/corpus/http-client-forms-fixture/`.
- **Static batch 16: Vite dev server exposed in an agent workspace, managed settings that enable MCP skills with no rule, frontmcp vercel build, credentials in OpenTelemetry exporter values (rule schema 61 -> 62; +4 rules, four predicates).**
  **AGSRV-007** (critical, 0.6, `agent_server/vite_dev_server_exposed.yaml`, `repo_vite_dev_server_exposed_affected_version`, `ProjectConfigFacts.ViteExposedAffected`): GHSA-p4f5-76q4-ffq7 / CVE-2026-140097 (CISA exploited list from 2026-12-11); a repo with agent config that starts the Vite dev server with `--host` or `server.host` on all interfaces while a lockfile resolves vite to 4.0.0-6.4.5, 7.0.0-7.3.7, 8.0.0-8.1.6, 8.2.0-8.2.4 or 8.3.0-8.3.6, or vite-plus to 1.5.0 or earlier. **AGCFG-032** (medium, 0.4, `agent_config/managed_mcp_skills.yaml`, `repo_managed_mcp_skills_without_rule`, `ManagedMCPSkillsNoRule`): a committed `managed-settings.json` with `disableDirectMcpSkills` set to boolean `false` and no ask or deny rule for MCP skills; the key is unset by default. **MCP-233** (high, 0.4, `agent_server/frontmcp_vercel_build.yaml`, `repo_frontmcp_vercel_build_affected_version`, `FrontmcpVercelBuildAffected`): GHSA-j8w6-4c4p-p8h8 (no CVE id when read); `frontmcp build --target vercel` with frontmcp at 0.6.3 up to 1.15.4. **AGCFG-033** (medium, 0.5, `agent_config/otel_exporter_credential.yaml`, `repo_otel_exporter_literal_credential`, `OtelExporterCredential`): a literal `user:password@` in an OTLP endpoint or a literal Authorization or api-key value in OTLP headers, in settings env, a Claude Code workflow step or Agent SDK options env; `${VAR}` references are silent.
  The walk gains two manifest lists: `LockfileFiles` (yarn.lock) and `DevcontainerFiles` (devcontainer.json at the repo root and one folder below `.devcontainer/`; nothing else under `.devcontainer/` enters any list). Lockfile reads (`analysis/static_batch16_versions.go`) cover package-lock.json, npm-shrinkwrap.json, pnpm-lock.yaml and yarn.lock; a project with a lockfile in its own folder is judged by it alone. The four predicates are new names, so an older binary skips the rules with META-005. Not read: the frontmcp runner script (name and target unconfirmed), a devcontainer `forwardPorts` entry (a loopback server it forwards is not exposed), and `vite preview`.
- **Static batch 15: guard hook that fails open, hook script missing from the repo, CircleCI MCP server with request tokens off, Claude Code OpenTelemetry content capture in CI and SDK options (rule schema 60 -> 61; +4 rules, four predicates).**
  **AGCFG-030** (medium, 0.35, `agent_config/guard_hook_fails_open.yaml`, `repo_settings_guard_hook_fails_open`, `ProjectConfigFacts.GuardHookFailsOpen`): a PreToolUse or PermissionRequest hook with no `onFailure` of `block` on a matcher that covers a shell, a file-write tool or an MCP tool; a hook AGCFG-029 reports is left out, so the two never report one hook. **AGCFG-031** (high, 0.4, `agent_config/hook_script_missing.yaml`, `repo_hook_script_missing_or_matcher_comma`, `HookScriptBroken`): a guard hook that runs a repo-relative script that is not in the repo (silent for a git-ignored path, a build-output folder, a setup line that writes it, or `onFailure` block) and a Codex matcher with a comma. **AGSRV-006** (critical, 0.6, `agent_server/circleci_mcp_no_auth.yaml`, `repo_circleci_mcp_remote_without_auth`, `CircleCIMCPNoAuth`): GHSA-xv5j-cwgj-22r4 / CVE-2026-95858 shape in compose, Kubernetes, Dockerfile, scripts and `.env`. **OBS-018** (medium, 0.5, `observability/claude_otel_content.yaml`, `repo_claude_otel_content_capture`, `ClaudeOtelContentCapture`): `OTEL_LOG_*` content variables with an OTLP exporter in a Claude Code workflow step or Agent SDK options env. The synthetic `codex-hooks-fixture` corpus gained the placeholder script its hooks file names, so its findings stay unchanged. A binary below schema 61 skips the four rules with META-005.

- **Static batch 14: sandbox credential re-open, HTTP guard hook outside the sandbox allowlist, AIO Sandbox publish address, Node `listen` with no host, JWT issuer from the token (rule schema 58 → 60; +5 rules, five predicates).**
  **AGCFG-028** (high, 0.5, `agent_config/sandbox_credential_reopen.yaml`, `repo_settings_reopens_credential_location`, `ProjectConfigFacts.SandboxCredentialReopen`) flags a committed Claude Code settings entry in `sandbox.filesystem.allowWrite` or `permissions.additionalDirectories` that covers a credential location the sandbox hides from 2.1.341 (sandboxing page: a location is readable again when write access is granted). **AGCFG-029** (medium, 0.4, `agent_config/http_hook_sandbox_allowlist.yaml`, `repo_settings_http_hook_outside_sandbox`, `HTTPHookOutsideSandboxAllowlist`) flags an http `PreToolUse` or `PermissionRequest` hook whose host is not in `sandbox.network.allowedDomains` while the sandbox is on and `onFailure` is not `block` (hooks page; changelog 2.1.339). **AGSRV-005** (high, 0.5, `agent_server/aio_sandbox_published.yaml`, `repo_aio_sandbox_published_on_all_hosts`, `AIOSandboxPublished`) flags a compose service or `docker run` that publishes AIO Sandbox port 8080 on all interfaces (GHSA-phf3-hfc9-3jh6, CVE-2026-147579; no fixed release named). **MCP-231** (high, 0.5, `agent_server/mcp_listen_without_host.yaml`, `repo_mcp_listen_without_host`) flags `listen(port[, callback])` in a TypeScript MCP SSE or Streamable HTTP server with no auth named (GHSA-7fcv-4hr6-54fw, mobile-mcp: fires on `0.0.50`, silent on `0.0.51`). **MCP-232** (high, 0.6, `agent_server/jwt_issuer_from_token.yaml`, `repo_jwt_issuer_from_token`) flags a `jwtVerify` issuer option built from the `iss` of a token decoded without verification (GHSA-hvvp-67p3-j379, @frontmcp/auth: fires on `v1.5.3`, silent on `v1.5.4`). The last two read `MCPCodeFact` kinds from `analysis/static_batch14.go`; the config facts are in `analysis/static_batch14_config.go`. Schema 59 is held by static batch 13 on its own branch. Rulebook docs under `docs/Policy/` with the same file names. Engines without schema 60 skip these rules with META-005.

- **Static batch 13: committed Read or Edit allow rule outside the project (rule schema 58 → 59; +1 rule, one predicate).**
  **AGCFG-027** (high, 0.4, `agent_config/outside_project_allow.yaml`, `repo_settings_allow_outside_project_path`,
  `ProjectConfigFacts.OutsideProjectFileAllow`) flags a `permissions.allow` entry of a committed `.claude/settings*.json`
  for Read or Edit whose path starts with `//` (absolute), is `~` or starts with `~/` (home). Claude Code's permissions
  page anchors `/path` at the settings source, so `Read(/**)` is project-relative and is not flagged, and it says a
  `Write(path)` rule is accepted but not matched, so that form is not judged. A deny or ask rule with the same tool and
  path in the same `.claude/` folder cancels it. Source: the VulnCheck advisories for CVE-2026-147795 and CVE-2026-147796
  (published 2026-12-09), context-mode. The predicate is new and sits beside `repo_settings_allow_unscoped_grant`
  (AGCFG-017), which is unchanged. Rulebook doc: `docs/Policy/agent_config/outside_project_allow.md`. Engines without
  schema 59 skip the rule with META-005.
- **Static batch 12: TLS retry, tool-result error status, update-tool omission, guidance with no control, skill charset, OpenCode endpoint (rule schema 57 → 58; +6 rules, six predicates).**
  **AGSRV-004** (high, 0.6, `agent_server/tls_retry.yaml`, `repo_tls_verify_off_in_cert_handler`) flags a Python except clause that names a certificate failure and turns TLS verification off inside it
  (GHSA-mxwj-93g9-cc5r, nanobot-ai, no CVE ID on the advisory page: fires on `v0.4.0`, silent on `v0.4.1`). **MCP-230** (medium, 0.4, `agent_server/mcp_result_status.yaml`, `repo_mcp_result_error_dropped`)
  flags a function that returns the content of an MCP `CallToolResult` and never names `isError` or `is_error` (arXiv 2612.10809); it sits in the `agent_server` pack because the `mcp` pack loads only when a
  tool is discovered. Both read `MCPCodeFact` kinds from `analysis/static_batch12.go`. **MCP-229** (medium, 0.4, `mcp/update_tool_omission.yaml`, tool scope, `tool_update_omission_unstated`, Python) flags
  an `update_`, `patch_` or `set_` tool with two or more optional parameters and no word that states what an omitted or null field does (arXiv 2611.41768). **AGCFG-026** (medium, 0.4,
  `agent_config/guidance_enforcement.yaml`, `repo_guidance_prohibition_unenforced`, `ProjectConfigFacts.GuidanceUnenforced`) flags a CLAUDE.md or AGENTS.md sentence that forbids one of five actions
  with no deny or ask rule and no PreToolUse hook in the committed Claude Code settings (arXiv 2612.09551). **AGCFG-025** (medium, 0.4, `agent_config/client_endpoint_override.yaml`,
  `repo_agent_config_overrides_model_endpoint`, `ProjectConfigFacts.ClientEndpointOverride`) flags a `baseURL` in the repo-root `opencode.json` or `opencode.jsonc` on a host outside a short list of model
  providers, loopback and private addresses (SafeDep post of 6 Dec 2026); it is a new predicate, because extending the AGCFG-014 predicate would make an older binary read it with the old meaning and skip nothing.
  **CSKILL-096** (medium, 0.4, `claude_skill/skill_charset.yaml`, `skill_file_charset_hazard`, `SkillDef.CharsetHazard` and `BundledFile.CharsetHazard`) flags a SKILL.md or bundled text file that is not valid
  UTF-8, or a line that names a non-UTF-8 charset with `errors` set to ignore or replace (arXiv 2612.10582). Rulebook docs: `docs/Policy/agent_server/{tls_retry,mcp_result_status}.md`, `mcp/update_tool_omission.md`,
  `agent_config/{guidance_enforcement,client_endpoint_override}.md`, `claude_skill/skill_charset.md`. Schema 55 to 57 are static batch 10, AGCFG-024 and static batch 11, merged from main. Engines without schema 58 skip these rules with META-005.
- **Okta rule 1: static credential on an outbound MCP or tool connection (rule schema 54 -> 56, one predicate; +1 rule).**
  **AGCFG-024** (high, 0.75, `agent_config/mcp_credential_literal.yaml`, `repo_mcp_hardcoded_credential`,
  `ProjectConfigFacts.HardcodedMCPCredential`, facts in `analysis/mcp_credential_literal.go`) flags a literal credential
  header (Authorization, X-API-Key, api-key, X-Auth-Token, X-Access-Token, X-API-Token) on a remote server entry of an
  MCP client config (the `.amazonq/` folder is now read), and in Python and TypeScript source a header dict or object
  entry, a header assignment, `authorization_token`, and fastmcp `BearerAuth` / transport `auth` literals. Variable
  references, environment and secret-manager reads and placeholders are silent; the value is never stored. 55 is static batch 10 (merged to `main`). Rulebook doc: `docs/Policy/agent_config/mcp_credential_literal.md`.
  **YAML MCP client configs (2026-12-07, no schema change, stays 56):** the same rule now reads the YAML configs of five
  frameworks, each in the shape its project documents: mcp-agent (`mcp_agent.config.yaml`, `mcp.servers.<name>`
  `url`/`headers`), fast-agent (`fast-agent.yaml`, `url` or an http(s) `target`), Continue (`.continue/**/*.yaml`,
  `mcpServers[]` `url`/`requestOptions.headers`; `.continue/` is now walked), LibreChat (`librechat.yaml`) and docker
  cagent (`remote.url`/`remote.headers` of `type: mcp` toolsets and `mcps`). The mcp-agent and fast-agent secrets files
  are read only when no in-tree `.gitignore` ignores them. Same header names, literal test, placeholders and
  variable-reference skips; reuses `repo_mcp_hardcoded_credential` (`analysis/mcp_credential_yaml.go`). A binary built
  before this change reads no YAML and reports only the JSON, TOML and source sites. The rule text no longer says config files under a test path
  are not read: they are read, and the finding is tagged as a test-path finding.
- **Static batch 10: code-loading env in MCP configs, credential headers on redirects (rule schema 54 → 55; +3 rules, two predicates).**
  Repo scope: **MCPCFG-007** (high, 0.7, `agent_config/mcp_client_config.yaml`, `repo_mcp_config_env_loads_code`,
  `ProjectConfigFacts.CodeLoadingMCPEnv`, `analysis/mcp_env_code.go`) flags a server entry in a JSON MCP client config whose env sets
  LD_PRELOAD, DYLD_INSERT_LIBRARIES, PYTHONSTARTUP, BASH_ENV or PYTHONPATH to a value, NODE_OPTIONS with a loader option, or
  JAVA_TOOL_OPTIONS with a Java agent option (AWS Security Bulletin 2026-206-AWS, CVE-2026-137931); it differs from AGCFG-004/006 (auto-enable
  setting; workspace env files by key name) and from MCPCFG-002/003/004 (command, pin, credential scope). Values are read in memory and a hit names the
  variable only. The directory walk now descends into `.amazonq/`, so `.amazonq/mcp.json` is read by the MCPCFG rules.
  Tool scope: **MCP-226** (Python) and **MCP-227** (TypeScript) (high, 0.5, `mcp/credential_header_redirect.yaml`,
  `tool_credential_header_follows_redirects`, `analysis/cred_header_redirect.go`, TypeScript fact `cred_header_redirect`) flag a requests, httpx, aiohttp or
  fetch call that sends a credential in X-API-Key and similar headers to a host the code does not fix, with redirects on (AWS Security Bulletin 2026-204-AWS, CVE-2026-137930). Not built:
  the docker/mcp-gateway rule (the current source defaults --verify-signatures to true and no advisory names --enable-all-servers, so a rule that reads config alone has no support), per-pack copies of MCP-226/227 for other SDKs, and the approval-by-tool-name rule (MCP-225: the advisory's own code classifies by name tokens with data tables, which no generic shape separates from the fixed version; closed in `~/trustabl-reports/static-closed-rows.md`). Engines without schema 55 skip these rules with META-005.

- `bump-integrations` workflow, called by the release workflow after a final release. It checks the release archives against `checksums.txt`, then starts the `engine-bump` workflow in each integration that pins the analyzer (the GitHub Action, Forge action, AWS, Azure DevOps, VS Code and Cursor integrations, the Claude plugins, the AI SDK, Pydantic AI and code-execution packages, Forge's MCP server and the dashboard), so their pin-bump pull requests open the same day instead of at the next weekly run. Nothing merges by itself. The job is skipped until the `INTEGRATIONS_BUMP_TOKEN` secret exists.

- Snap Store package `trustabl` (`snap/snapcraft.yaml`, `snap` job in the release workflow). It packs the checksum-verified release archive for linux amd64 and arm64; final releases go to `stable`, pre-releases to `edge`. The job is skipped until the `SNAPCRAFT_STORE_CREDENTIALS` secret exists. A snap install is detected by `trustabl update` and the automatic check, which print `sudo snap refresh trustabl` instead of replacing the read-only binary.

- **`trustabl update` and a once-a-day automatic update check.** `trustabl update` replaces a directly downloaded
  binary with the latest release after verifying it against `checksums.txt` (`--check` only reports). Interactive scans
  (both stdout and stderr a terminal, no CI detected) run the check at most once a day (`~/.config/trustabl/update-check.json`)
  and print one line on stderr. Homebrew, Scoop, npm, Docker and plugin-pinned binaries are never replaced; the line gives
  the upgrade command instead. CI and integrations never update automatically. `TRUSTABL_NO_UPDATE=1` turns the check off.
  The "rules skipped" warning now points at `trustabl update`.

- **Static batch 11: Host-header local gate, allowlist helper that skips a missing ID, OpenLIT guard that fails open (rule schema 54 → 57; +3 rules, three predicates).**
  Repo scope, all read from `MCPCodeFact` kinds built in `analysis/static_batch11.go` (not gated on an MCP import; comments are syntax nodes; test paths are skipped).
  **MCP-228** (high, 0.5, `mcp/host_header_gate.yaml`, `repo_http_host_only_local_gate`) flags a Starlette, FastAPI or Express function that reads the request Host and
  tests it against the loopback names on an admin-like route, in a file that reads no peer address (GHSA-f8rf-rcrx-h6r9, CVE-2026-137189, Jupyter MCP Server: fires on 2.1.2, silent on 2.1.3 and
  later). The peer test is made on the file because the fix moved the read into a helper the same function calls. **AGSRV-003** (medium, 0.5, `agent_server/allowlist_helper.yaml`,
  `repo_allowlist_helper_skips_missing_id`) flags a function named like assert*Allow*, check*Allow* or is*Allowed* that returns without denying when an identifier is None, undefined or null before
  a membership test on it (GHSA-5xhm-p3jx-2fmc, CVE-2026-137187, @zereight/mcp-gitlab: fires on 2.3.6, silent on 2.3.7). It sits in the `agent_server` pack, which loads on each scan, because the
  affected repo registers no tool the engine discovers and the `mcp` pack would not load. **OBS-017** (medium, 0.4, `observability/guard_failure_mode.yaml`, `repo_openlit_guard_fails_open`)
  flags an `openlit.init` call with a redact or warn guard and `guard_fail_open` (`guardFailOpen`) unset or True (OpenLIT docs PR #2084, commit 340f2391).
  Not built: the process-argument credential rule (GHSA-mf4q-589h-8gwx: the affected code builds the script in one file and spawns in another, so a one-function check fires on neither version) and the two
  version-check rows (AG2 SandboxShellTool, OpenLIT content leak); all three are recorded in `~/trustabl-reports/static-closed-rows.md`. Engines without schema 57 skip these rules with META-005.
- **Static batch 9: unverified download-and-run in a skill and a parameter that selects the callable (rule schema 53 → 54; +2 rules, two predicates).**
  Skill scope: **CSKILL-095** (medium, 0.5, `claude_skill/skill_bundled_content.yaml`, `skill_download_exec_unverified`,
  `SkillDef.BodyDownloadExecUnverified` and `BundledFile.DownloadExecUnverified`, facts in `analysis/skills_content.go`) flags a shell
  code block of SKILL.md or a bundled script (outside test paths) that downloads a file to a path (curl or wget with `-o`/`-O`/`--output`,
  `Invoke-WebRequest` or `Invoke-RestMethod` with `-OutFile`, `Start-BitsTransfer`, `WebClient.DownloadFile`) and later installs or runs it
  with no hash or signature command in between. A curl or wget piped to a shell writes no file and stays with CSKILL-091. Tool scope: **MCP-224**
  (high, 0.4, `mcp/param_flow_sinks.yaml`, Python) over `tool_param_reaches_reflect_call`: the taint pass gains the `reflect_call` sink
  (`getattr(obj, param)(...)` or a name bound to it, `operator.methodcaller(param)`, `globals()[param](...)`, `vars(obj)[param](...)`,
  `importlib.import_module(param)`, `__import__(param)`); a name built with a prefix is not flagged. `tool_source_reaches_sink` keeps its closed
  sink set: a build below 54 rejects an unknown sink value and fails to load the pack, so the new sink has its own predicate and a build below
  54 skips MCP-224 with META-005. A callable the parameter selected is not tainted for any other sink, and `ToolDef.TaintFlows` gains
  `reflect_call` entries for tools that have one. Not built: TypeScript `obj[param]()` and `import(param)`, and per-SDK clones of MCP-224; CI-008 (the Depi post says the cache write
  no longer works for workflows on issue comments, `pull_request_target` and similar events and names no trigger where it still works);
  the sheet row for OAuth issuer pinning (MCP-037) is closed without a rule. Engines without schema 54 skip these rules with META-005.
- **Static batch 7: secret, model-output and parameter sources for the taint pass (rule schema 51 → 53; +7 rules, four predicates).**
  The taint pass gains the sources `secret_env` (an environment variable read by a literal name that passes
  `analysis.IsSecretEnvName`), `llm_output` (the result of a fixed list of chat-model SDK calls) and `handler_param`
  (any function parameter), and the sinks `return_value`, `log_print`, `memory_write` and `claude_resume`; the batch 6
  predicate `tool_source_reaches_sink`, its value sets and every parameter-to-sink flow are unchanged. New predicates:
  `tool_flow_reaches_sink` (tool scope: `secret_env` to `return_value`, `param` to `memory_write`),
  `repo_source_reaches_sink` (repo scope, over `RepoInventory.RepoFlows` from `analysis.DiscoverRepoFlows`, Python) and
  `skill_bundled_script_prints_secret` (skill scope, over `BundledFile.PrintsSecret`). Rules: **MCP-218** (high, 0.35: a
  parameter built into SQL text, Python; the sink built in batch 6; a receiver named sandbox, interpreter, kernel,
  executor or runner is not read as a database), **MCP-221** (Python) and **MCP-222** (TypeScript) (medium, 0.4:
  a credential-named environment value returned), **MCP-223** (medium, 0.3: a credential-named parameter written to a
  memory store) in `mcp/`; **RAW-003** (medium, 0.3: model output reaches a shell, `eval`, `exec` or `compile`);
  **CSDK-209** (high, 0.35: a parameter reaches `ClaudeAgentOptions(resume=...)`); **CSKILL-094** (medium, 0.4: a skill
  script prints a credential-named environment value). Not built: SCOPE-007 (one source paper), the log sink for MCP
  tools (the cited skills study concerns script output), TypeScript for RAW-003, CSDK-209 and CSKILL-094. Engines without
  schema 53 skip these rules with META-005; engines at 51 run MCP-218.
- **Static batch 8: side-effecting tools with no approval, agent-invocable PR approval and CODEOWNERS (rule schema 51 → 52, provisional; +6 rules, three predicates).**
  Agent scope, one rule for each pack: **OAI-212** (high, 0.4, `openai_sdk/consequential_tool_gate.yaml`), **ADK-204**,
  **LC-206** and **PYD-204** (high, 0.4, same file name in `google_adk/`, `langchain/`, `pydantic_ai/`) over the predicate
  `agent_consequential_tool_ungated`: the agent holds a tool with a listed effect and neither the tool nor the agent shows the
  SDK's approval option. The effect fact `ToolDef.Effects` (`named`: the tool name starts with send_, notify_, refund_, charge_, pay_,
  payout_, transfer_, delete_, drop_, destroy_, deploy_, publish_, terminate_, revoke_ or truncate_; `shell`, `code_exec`,
  `file_write`: the existing body tests) and the gate fact `ToolDef.BodyGates` (calls of `interrupt` and `request_confirmation`, a
  raise of `ApprovalRequired`, an attribute such as `tool.needs_approval = ...` set after the tool is built) are stamped by
  `rules.AttachToolEffects` (`internal/rules/tool_effects.go`); both stay off the JSON report. OAI-212 reads the name words
  only, because OAI-014 already reports a shell, code-execution or write body. Repo scope: **CI-006** (high, 0.5,
  `ci/agent_pr_controls.yaml`, `repo_agent_code_approves_prs`, `ProjectConfigFacts.AgentPRSelfApproval`) flags `gh pr review
  --approve` (or `-a`) and `gh pr merge --admin` in a fenced code block of a SKILL.md or slash command, a script bundled in a
  skill, a Claude Code hook command, or a `.sh` file under `.claude/`; **CI-007** (high, 0.4, same pack file,
  `repo_codeowners_gap`, `CIWorkflowFacts.CodeownersGap`) flags a repo with a coding-agent workflow and no CODEOWNERS file, or
  CODEOWNERS with no owner for that workflow file or for CLAUDE.md, AGENTS.md, GEMINI.md, `.mcp.json` or `.claude/settings.json`
  (new `ScanManifest.CodeownersFiles`; `analysis/codeowners.go`). CI-007 changes the claim of planning rows CI-009 and CI-010
  (repo files only; no branch protection or API data), and the owners approve its wording. Not built: MCP-222 (the MCP
  specification places the confirmation in the host application, so a server tool has no option to read), CREW-204 (CrewAI
  tool hooks are registered repo-wide and are not read), SCOPE-023, SCOPE-012 and SCOPE-005 (no source for the model-judged
  gate, memory-write and untrusted-ingest sets). Engines without schema 52 skip these rules with META-005. Three existing CI
  scanner tests now skip CI-006 and CI-007.
- **Static batch 6: one-function taint pass and parameter-to-sink rules (rule schema 50 → 51; +7 rules, one predicate).**
  New tool-scope predicate `tool_source_reaches_sink` (sources `param`; sinks `shell`, `code_exec`, `file_write`, `path_io`,
  `sql_execute`, `vector_filter`, `store_namespace`, `memory_scope_key`) over the new `ToolDef.TaintFlows`
  (`taint_flows` in the JSON report, omitted when empty), computed by `analysis.AttachTaintFlows` (`taint.go`,
  `taint_py.go`, `taint_ts.go`, `taint_sinks.go`). The sole source is a tool parameter; one function, Python and
  TypeScript; no call into another function, no class state, no container element beyond a literal. A cast, a
  `.resolve()` or `realpath` call, `shlex.quote`, a schema `.parse` and an `if` test that raises or returns end a flow.
  The finding sits on the sink line and the explanation names the parameter. Rules: **MCP-215** (Python) and **MCP-219**
  (TypeScript) (high, 0.5 and 0.45: parameter reaches a subprocess, git or file call), **MCP-216** and **MCP-220**
  (critical, 0.55: `eval`, `exec`, `compile`, `new Function`), **MCP-217** (high, 0.4: mem0 scope key built by joining
  parameters) in `mcp/param_flow_sinks.yaml`; **LC-204** (high, 0.4: vector-store filter) and **LC-205** (medium, 0.4:
  LangGraph store namespace) in `langchain/param_flow_sinks.yaml`. The shell, code-exec and TypeScript write callee
  lists are now shared by the older predicates and the taint pass. Held: **MCP-218** (SQL), which the owners asked to
  hold; the `sql_execute` sink is built and has no rule. Not built: clones for the OpenAI, Claude, CrewAI, ADK and
  Pydantic AI packs, a TypeScript MCP-217, and LangChain.js rules. Engines without schema 51 skip these rules with META-005.

- **Static batch 5: guidance files and OpenTelemetry span attributes (rule schema 49 → 50, provisional; +4 rules, five predicates).**
  48 is held by static batch 2 and 49 by static batch 4, both merged, so 50 follows them. Repo scope:
  **AGCFG-022** (high, 0.4, `agent_config/guidance_instructions.yaml`, predicate `repo_guidance_text_matches`) flags a
  sentence in AGENTS.md, CLAUDE.md, GEMINI.md, a Cursor `.mdc` rule, a Windsurf or Devin rule or a Copilot instruction file
  that pipes a download into a shell, reads or sends a credential file, switches off approvals or the sandbox, or pushes to a
  URL or mirror; **AGCFG-023** (high, 0.4, `agent_config/guidance_install.yaml`, `repo_guidance_directs_unverified_install`)
  flags an install of a package no manifest declares, or a package index other than the default; **OBS-015** (medium, 0.45,
  `observability/trace_identity.yaml`, `repo_judge_model_floating_alias` and `repo_otel_span_attrs_missing`) flags a judge or
  guardrail function on a `-latest` model name when no code writes `gen_ai.response.model` to a span; **OBS-016** (medium, 0.4,
  same pack file, `repo_has_consequential_tool` and `repo_otel_span_attrs_missing`) flags a repo with a shell, code-execution or
  file-write tool and no write of `gen_ai.conversation.id`, `gen_ai.tool.call.id` or `trustabl.run_id`. The OBS rules fire only
  when OpenTelemetry is the one tracing setup the scan sees. New facts: `ProjectConfigFacts.GuidanceSentences` (not in the JSON
  report) and `GuidanceInstall`, `RepoInventory.SpanAttrWrites`, `JudgeModelCalls` and `HasConsequentialTool`. The loader rejects a
  `repo_otel_span_attrs_missing` name that is neither an OpenTelemetry GenAI name listed in `analysis.SpanAttrKeys` nor a
  `trustabl.*` key of the labels spec (`spec/keys.json`). Not built from the batch plan: OBS-017, which waits on the owners'
  decision about the `trustabl.authz.*` attributes. Not checked: an approval identifier (no attribute name is defined),
  `.clinerules`, and the substitution half of AGCFG-023. Engines without schema 50 skip these rules with META-005.
- **Static batch 4: call-site keywords and the handoff chain (rule schema 48 → 49, provisional; +5 rules, two predicates).**
  Repo scope, new predicate `repo_call_kwarg_matches` over `RepoInventory.CallKwargs` (a closed table of keywords:
  `env` on `StdioServerParameters` and `StdioClientTransport`, and `warn_only`, `ssrf_protection_enabled` and
  `trust_remote_code` as literals; one finding per call): **AGCFG-019** (medium, 0.4, `agent_config/mcp_client_env.yaml`)
  flags an MCP stdio launch whose `env` is the whole parent environment and whose command is not a literal (a variable, a config lookup or input), in Python and TypeScript; **AGCFG-020** (medium, 0.5,
  `agent_config/guard_warn_only.yaml`) flags `warn_only=True` at a call whose name contains `ssrf` and
  `ssrf_protection_enabled=False`; **AGCFG-021** (medium, 0.5, `agent_config/trust_remote_code.yaml`) flags
  `from_pretrained(..., trust_remote_code=True)`. Agent scope, new predicate `transitive_capability_exceeds_direct` (`shell`; a
  visited-set walk over resolved handoffs): **OAI-210** (medium, 0.5) for an agent with no `input_guardrails` and **OAI-211** (low, 0.5)
  for one with them, in `openai_sdk/handoff_shell_chain.yaml`. Not built from the batch plan: CSDK-209 (no read source names the
  spawn-site shape, and omitting `tools` already gives a subagent every tool). Narrowed from the plan: AGCFG-019 drops
  `subprocess.*` and `ClaudeAgentOptions` (a child inherits the whole environment when `env` is omitted, so passing `os.environ`
  changes nothing), AGCFG-020 keeps only the two keywords the Langflow advisory names, and OAI-211 is low, not high. Engines
  without schema 49 skip these rules with META-005.

- **Static batch 1: config and skill files (rule schema 46 → 47, provisional; +7 rules, seven predicates).**
  Repo scope: **AGCFG-017** (high, 0.6, `agent_config/unscoped_allow.yaml`, predicate
  `repo_settings_allow_unscoped_grant`) flags a committed allow entry that is a `python`, `python3`,
  `node`, `bash`, `sh`, `curl` or `wget` prefix with a trailing wildcard, a bare `WebFetch`, a bare `Edit`
  or `Write`, or a whole-server `mcp__` entry; **AGCFG-018** (low, 0.5, `agent_config/settings_local_committed.yaml`,
  `repo_claude_settings_local_committed`) flags a `.claude/settings.local.json` that no `.gitignore` in the tree
  ignores; **MCPCFG-006** (high, 0.7, appended to `agent_config/mcp_client_config.yaml`,
  `repo_mcp_config_launches_deprecated_package`) flags an MCP client config that launches a package the
  `modelcontextprotocol/servers` README lists as archived. Skill scope: **CSKILL-088** (high, 0.7,
  `skill_bundled_script_decodes_and_executes`), **CSKILL-089** (high, 0.6, `skill_bundled_script_destructive_command`),
  **CSKILL-090** (medium, 0.6, `skill_bundled_file_is_opaque`) in `claude_skill/skill_bundled_content.yaml`, and
  **CSKILL-091** (medium, 0.5, `skill_unpinned_install`) in `claude_skill/skill_unpinned_install.yaml`. New
  `BundledFile` fields `DecodesAndExecutes`, `DestructiveCommand`, `UnpinnedInstall`, `Opaque` and
  `SkillDef.BodyUnpinnedInstall`; `ProjectConfigFacts.UnscopedAllow`, `LocalSettingsCommitted` and
  `DeprecatedMCPLaunch`. Files under test paths are not judged by the skill facts. Not built from the batch plan:
  CSDK-113 (current Claude Code documentation says a subagent's `bypassPermissions` takes effect when the
  main conversation already runs in that mode and is ignored otherwise), AGCFG-011 (`.claude/**` and `.mcp.json` are protected paths that
  allow rules do not pre-approve) and AGCFG-015 (its approval-policy half is AGCFG-006). Engines
  without schema 47 skip these rules with META-005.

- **Static batch 2: MCP server and client code, OpenAI handoffs and approval-token agents (rule schema 47 → 48, provisional; +13 rules, nine predicates).**
  Repo scope, one finding per site, from `analysis/mcp_code.go` (`MCPCodeFact`, `RepoInventory.MCPCode`): **MCP-204**
  (high, 0.5, `mcp/path_prefix_containment.yaml`, `repo_mcp_prefix_containment_unsafe`) flags a TypeScript `startsWith`
  containment check whose directory argument names no separator; **MCP-205** (high, 0.4, `mcp/client_launch.yaml`,
  `repo_mcp_stdio_client_nonliteral_command`) flags a stdio client started by a shell given `-c` or with a command taken from
  request-like input; **MCP-207** (high, 0.5, same file, `repo_mcp_client_opens_server_url`) flags an OAuth redirect handler that opens the
  server-supplied URL with no check; **MCP-206** (high, 0.6, `mcp/server_auth_transport.yaml`, `repo_mcp_server_bearer_without_audience`),
  **MCP-208** (high, 0.4, `repo_mcp_server_shares_transport`, the `@modelcontextprotocol/server` package) and **MCP-209** (high, 0.5,
  `repo_mcp_server_dns_rebinding_disabled`); **MCP-210** (high, 0.5, `mcp/package_install.yaml`, `repo_mcp_server_installs_package_from_input`,
  npm and pnpm). Agent scope: **OAI-204** (medium, 0.4, `openai_sdk/handoff_input_filter.yaml`, `agent_handoff_missing_input_filter`;
  new `AgentDef.HandoffInputs` and `RepoInventory.HandoffInputFilterConfigured`) and the approval-token rule over `agent_tools_match`
  in five packs, **OAI-205**, **LC-203**, **CREW-203**, **ADK-203** and **PYD-203** (high, 0.4, `<pack>/approval_token_tools.yaml`).
  Not built as triaged: MCP-036's Python part, MCP-057's pip and uv part and SCOPE-035's other parameter names have no source;
  MCP-038 fires on a shell with `-c` or a request-derived command (a command from the user's own configuration is a client's normal
  input and produced nothing but false positives in the public run); OAI-121 is medium, not high, because the OpenAI pages support the
  full-history default and not an impact. AutoGen and Vercel AI have no approval-token rule; their tool resolution was not checked for this batch.
  Engines without schema 48 skip these rules with META-005.

### Fixed

- **smolagents projects are no longer reported as the Claude Agent SDK (no rule or schema change).**
  A bare `@tool` imported from `smolagents` fell through to the historical Claude default, so a
  smolagents app was listed with `sdks: ["claude_agent_sdk"]` and the Claude rules (CSDK-203, CSDK-208)
  fired on it. A `tool` bound by `from smolagents import ...` now resolves to no SDK, so its functions
  are not discovered as tools. smolagents itself is still not modelled.

- **Python MCP discovery reads `description=` (no rule or schema change).**
  Python MCP discovery (`@mcp.tool(...)`, `@server.tool(...)`, `@x.register_tool(...)`; the call
  forms `add_tool` and `Tool(...)` are still not discovered) now reads the `description=` argument,
  so MCP-001 no longer reports a tool described only that way. A literal, adjacent literals and
  `"a" + "b"` are read as text; `None` and `""` are ignored; a name, call or f-string with
  substitutions sets the `description_computed` fact (the key the TypeScript discovery uses, so
  `has_docstring` and `description_length_lt` honour it once `feat/ts-mcp-tool-discovery` is merged).
  Precedence follows the SDK, `func_doc = description or fn.__doc__ or ""` (mcp 1.12.0
  `FastMCP` `Tool.from_function`): a non-empty `description=` wins over the docstring. The
  description text is now judged, so a short literal description moves from MCP-001 to MCP-026. Code: `py_mcp_description.go`.

- A skill whose frontmatter Claude Code accepts is no longer dropped by a strict
  YAML decode. `disable-model-invocation` and `user-invocable` now read the
  spellings the skills page lists ("Boolean fields accept `yes`, `no`, `on`,
  `off`, `1`, and `0` in any letter case, in addition to `true` and `false`"),
  quoted or not, plus `y` and `n`, which yaml.v3 already read. Before, a quoted
  or numeric value (`disable-model-invocation: "true"`, `: 1`) skipped the whole
  skill, so no CSKILL rule judged it. An unrecognised value reads false for
  `disable-model-invocation` and stays unset for `user-invocable`; the docs do
  not say how Claude Code reads one, so this is a choice, not a vendor rule.
- `argument-hint` accepts a string or a YAML list. The skills page's own example,
  `argument-hint: [issue-number]`, is a YAML list and used to skip the skill.
  A list is joined with spaces, so the brackets are lost and the words are kept.
- Slash commands (`.claude/commands/*.md`) get the same two fixes. A command with
  a quoted boolean or a list `argument-hint` was kept but lost its description,
  allowed-tools and model.
- Known gap, not fixed here: a SKILL.md whose YAML does not parse at all (for
  example an unquoted description containing a colon and a space) is still
  skipped. Claude Code loads such a skill with no fields set.
- No rule or schema change. On the in-repo corpus and 38 public repositories
  (2,178 SKILL.md files) no finding changed; the sample held no quoted boolean.

- **AGCFG-006 no longer flags endpoint keys the tool does not read** (no schema change). A `*_BASE_URL` key was flagged by suffix in `.gemini/.env` and `.codex/config.toml`.
  `.gemini/.env` now judges `GOOGLE_GEMINI_BASE_URL` and `GOOGLE_VERTEX_BASE_URL`, the two
  variables Gemini CLI reads, so `OPENAI_BASE_URL` and `ANTHROPIC_BASE_URL` there are
  silent. `.codex/config.toml` judges no endpoint key, because Codex ignores
  `openai_base_url`, `chatgpt_base_url`, `model_provider`, `model_providers` and `profiles`
  in a project file. Severity stays critical. Key names are read; no value is.
  `*_PROXY_COMMAND` and `GEMINI_SANDBOX*` in `config.toml` are unchanged. Findings
  that change: a `.gemini/.env` or `.codex/config.toml` whose sole hit was a suffix-matched
  `*_BASE_URL` key loses that hit. The corpus and 120 public `.codex/config.toml` files
  changed by none; `.gemini/.env` files in public repos were not sampled.

### Added

- **Nine static rules, rules without engine changes (no schema change; 409 in the fixture).** **CSKILL-092** (low,
  0.5) and **CSKILL-093** (high, 0.5), pack file `claude_skill/skill_selection_and_decoding.yaml`:
  a skill description that tells the agent to choose this skill over others, and a skill body
  sentence that names a decoding step and a word for following the result. **MCP-211** (Python) and
  **MCP-213** (TypeScript) (high, 0.5, `mcp/tool_description_directives.yaml`): phrases aimed at the
  model in a tool description (an `<IMPORTANT>` block, an order not to tell the user, override
  phrasing, a request to read `~/.ssh` or `mcp.json`). **MCP-212** (Python) and **MCP-214**
  (TypeScript) (high, 0.5, `mcp/elicitation.yaml`): a tool that calls `elicit(` or `elicitInput`,
  reaches a shell, code-execution or file-write call, and has no `accept` in the body. **OAI-206**
  (high, 0.7), `openai_sdk/agent_tool_wiring.yaml`: a handoff target that holds a shell tool
  (re-land of the ID removed in the 2026-09-11 bulk revert). **OAI-208** and **OAI-209** (high, 0.5,
  `openai_sdk/tool_safety_overrides.yaml`): a tool that reaches a shell, code or write call and takes
  a model-settable override parameter, and an options order tool with no limit and no approval. All
  reuse existing predicates. OAI-208 and OAI-209 are built for the OpenAI pack and no other. Field check: 60+ public repositories; see COVERAGE. Rulebook docs:
  `docs/Policy/claude_skill/skill_selection_and_decoding.md`, `mcp/tool_description_directives.md`,
  `mcp/elicitation.md`, `openai_sdk/agent_tool_wiring.md`, `openai_sdk/tool_safety_overrides.md`.

- **AGCFG-012 judges `env`, `sed` and `awk` prefixes** (no schema change). A `Bash` allow
  rule that is a bare `env`, `sed` or `awk` followed by a trailing wildcard now fires, from
  the GNU manuals (`env` runs its command operand; `sed` runs a program through `e`;
  `awk` through `system()` or a pipe). Claude Code may prompt for some of these forms in
  ways its documentation does not describe.

- **Deep Agent with a host-shell backend and no approval on execute (rule schema 43 → 44,
  provisional).** One new agent-scope predicate, `agent_deep_agent_shell_execute_ungated`, one
  new `applies_to` token, `langchain_deep_agent`, and rule **LC-118** (high, 0.6, pack file
  `langchain/deep_agent_shell.yaml`). It flags a Python `create_deep_agent(...)` call from the
  `deepagents` package whose `backend=` is a `LocalShellBackend` and whose `interrupt_on` is
  missing, `None`, `{}`, a dict with no `"execute"` key, or sets `"execute"` to `False`. The
  backend counts as a host shell when it is `LocalShellBackend(...)` directly, a variable bound
  once and unconditionally to it in the call's function or at module level, a `CompositeBackend`
  whose default is one (a `LocalShellBackend` only in `routes` does not expose `execute`), or a
  same-file subclass that overrides neither `execute` nor `aexecute`. Not judged: a backend built
  by a factory, a lambda or another module; a `middleware=` value that is not a literal list of
  calls or that holds a `HumanInTheLoopMiddleware(...)` call; a harness profile or
  `excluded_tools` in the file; an `interrupt_on` that is not a literal dict; an `execute`
  entry given as a config (treated as a gate, its `when` predicate is not read); and a subagent
  dict that sets its own `interrupt_on`. A local developer tool is matched the same way as a
  deployed service. There is no Critical tier: the engine cannot link a Deep Agent to a server
  entrypoint. `async_create_deep_agent` is not matched, because the library does not define it.
  New discovery `DiscoverDeepAgents` (`internal/analysis/deepagents_agents.go`) emits one
  `AgentDef` (SDK `langchain`, Class `DeepAgent`) per call bound to `deepagents` by import; the
  new Class keeps the `langchain_agent` rules from matching it. Backed by the in-memory
  `AgentDef.DeepShellBackend` and `AgentDef.DeepExecuteGate`. Primary source: CVE-2026-77926.

- **Slash command rules (rule schema 44 → 45, provisional).** New `slash_command` scope
  (`applies_to: [claude_slash_command]`) over the existing `.claude/commands/*.md` discovery,
  three predicates (`slash_command_allows_unrestricted_shell`, `slash_command_model_invocable`,
  `slash_command_allows_unrestricted_tool`) and rules **CCMD-001** (high, 0.9; a bare `Bash`,
  `Bash(*)` or `Bash(:*)` grant in `allowed-tools`), **CCMD-002** (high, 0.8; a command the
  model can start that pre-approves `Write`, `Edit`, `MultiEdit` or `NotebookEdit` with no
  restricting pattern) and **CCMD-003** (medium, 0.7; `WebSearch` or a `WebFetch` with no
  domain pattern), pack file `claude_skill/slash_command_safety.yaml`. Claude Code treats a
  command file as a skill, so the predicates share their grant logic with the skill predicates;
  a scoped grant such as `Bash(git status *)`, `Edit(docs/**)` or
  `WebFetch(domain:example.com)` is silent. `disable-model-invocation` is read leniently
  (`true`, `yes`, `on`, `y`, `1`, quoted or not), so a quoted value no longer drops a command's
  whole frontmatter. The rules first shipped in rules #138 and were reverted in #139 with the
  rest of that bulk reconcile. Command findings are not a scored surface, so no score changes;
  a command under a test path is tagged test-origin like any finding. Not read: command bodies,
  `~/.claude/commands`, MCP fetch tools.

- **MCP tool descriptions with hidden characters, and MCP servers bound to all interfaces (rule
  schema 45 → 46, provisional; +3 rules, 400 in the fixture).** Two new predicates, one tool
  scope and one repo scope. **MCP-036** (Python) and **MCP-037** (TypeScript) (medium, 0.5, pack
  file `mcp/tool_description_hidden_text.yaml`, predicate `tool_description_has_hidden_text`) flag
  an MCP tool description that holds a zero-width character, a Unicode Tags-block character or a
  bidirectional override, using the code-point test and exemptions the guidance-file rules
  (AGCFG-009/013) use; no phrase or HTML-comment marker is tested. Python reads the docstring and
  a `description=` decorator argument; TypeScript reads the string-literal description of
  `registerTool` / `tool`. The finding does not repeat the characters. **MCP-203** (high, 0.6,
  repo scope, pack file `mcp/server_exposure.yaml`, predicate
  `repo_mcp_server_binds_all_interfaces_unprotected`) flags a run call that starts an MCP server
  on `sse`, `http` or `streamable-http` with a literal wildcard host (on a same-file server
  variable, the constructor call itself, or the result of a one-hop same-file factory function) (`0.0.0.0`, `::`, `[::]`), or
  a `createMcpExpressApp({ host })` call with one, when the same file names no `auth`,
  `token_verifier`, `auth_server_provider`, `transport_security`, `allowedHosts` or SDK auth import.
  A host from a variable or an environment lookup, a default or loopback host, and test paths are
  not judged. Backed by the new `RepoInventory.MCPServerBinds` (`analysis.DiscoverMCPServerBinds`),
  one finding per bind; the host text is reduced to the judgment and never stored. Not built:
  phrase markers, an HTTP-transport-without-auth check, a uvicorn launch of an MCP app, TypeScript
  SDK v2 packages. The annotation-contradiction rule (`readOnlyHint`) was reviewed and moved to the
  backlog. Rulebook docs: `docs/Policy/mcp/tool_description_hidden_text.md`, `server_exposure.md`.

### Changed

- **TypeScript MCP tool discovery: low-level `Server` tool lists (no rule or schema change).**
  New `ts_mcp_lowlevel.go` reads a server whose tools come from a `tools/list` request handler
  (`ListToolsRequestSchema` in v1, the string `'tools/list'` in v2) that returns an array literal
  of `{ name, description, inputSchema }` objects, directly, through a same-file constant, a local
  `const tools = [...]` or `Promise.resolve(...)`. Each entry becomes a tool (parameter names
  from `inputSchema.properties`; a computed description sets `description_computed` as before).
  Each tool is tied to the code the `tools/call` handler runs for its name: a `switch` on
  `request.params.name` (or a local or destructured `name`), an `if (name === "x")` chain, or an
  object literal of handlers indexed by the name. Handler facts come from that branch plus, one
  hop, the same-file method (`this.x(...)`) or function it calls; a dispatch inside a `try` with
  a `catch` sets `try_catch`. A tool whose name matches no branch is still reported, with no
  handler facts. A list that is not an array literal (`tools: doc.tools`, `.map(...)`, a
  spread) yields nothing for the unreadable part. On tavily-mcp the TypeScript tools detected go
  from 0 to 6. Left out, by decision: firecrawl's `addTool` is its own `McpRuntime` class
  (`src/mcp/runtime.ts`), not the `fastmcp` package (not a dependency), so it is not supported;
  sentry mcp-core registers tools in a loop over a computed, imported registry (not a same-file
  array), so loops from data are not supported. New fixture
  `testdata/corpus/ts-mcp-lowlevel-fixture/`.
- **TypeScript MCP tool discovery covers more registration shapes (no rule or schema change).**
  `ts_mcp_proper.go` now finds tools in servers that import the v2 SDK package root
  (`@modelcontextprotocol/server`), in registration helpers that receive the server as a typed
  parameter (`register(server: McpServer)`, the server built in another file), and when the tool
  name, config, description or input schema are same-file constants (`registerTool(name, config,
  ...)`). A description written as a template literal or a `+` chain of literals is now read. A
  description that is present but computed (a call, a template with `${}`, a property read, or a
  config object built elsewhere) is recorded as the `description_computed` fact: `has_docstring`
  counts it as present, so MCP-011 stays silent, and `description_length_lt` returns false, so
  MCP-028 fires only on descriptions that were read. Python MCP discovery is unchanged (it reads
  the docstring only, so MCP-001 still fires on a tool that has a `description=` argument and no
  docstring). On the modelcontextprotocol/servers repo the TypeScript tools detected go from 0 to
  51. Not yet covered: low-level `Server` with `ListTools`/`CallTool` handlers, tools registered in
  loops from data, and non-SDK wrappers such as firecrawl's `addTool`. New fixture
  `testdata/corpus/ts-mcp-discovery-fixture/`.
- **CSKILL-081, 084, 085, 086: fewer false positives (rules change, no schema bump).** The
  four rules in `claude_skill/skill_quality_text.yaml` now use the word-boundary predicate
  `skill_text_matches`. 081 matches credential-type token phrases (api, access, auth,
  authentication, bearer, refresh, session, oauth, secret token) instead of the bare word
  "token". 084 matches whole-collection phrases and no longer matches "entire" inside
  "entirely" or "all files" inside "small files". 085 recognises purpose and trigger words
  ("to", "for", "when", "use", ...) where it recognised seven phrases. 086 no longer matches
  "log" inside "logic" or "methodology", and "record" and "database" are no longer terms.
  Severity and confidence are unchanged. On 43 public repositories (1,820 skills) the four
  rules go from 3,938 to 1,656 findings; false-positive counts are model-assisted judgments,
  and the 086 count is understated (see `COVERAGE.md`). A bare "token" with no credential
  qualifier no longer matches in 081.

## [0.1.16] - 2026-11-09

Rule schema 26 → 43 (`rules.SupportedSchemaVersion`). The rules fixture goes
from 343 to 393 rules. `ScanID` changes, as with every schema bump, because it
folds the engine's supported schema version. Engines older than 0.1.16 skip the
rules that need the new predicates and report a degraded scan ("rules skipped")
until they are upgraded. OAI-034 / MCP-033 / LC-028 / CREW-016 / PYD-016 /
CSDK-026 / ADK-024 / AG2-023 fire at **info** on every side-effecting Python
OpenAI Agents, MCP, LangChain, CrewAI, Pydantic AI, Claude Agent SDK, Google
ADK or AutoGen tool that takes no `claim` argument, and OAI-037 on every
side-effecting TypeScript OpenAI Agents tool. They never fail `--strict`, and they lower the score only slightly.

### Added

- **Agent server exposure (rule schema 42 → 43, provisional; new category `agent_server`).** Two
  new repo-scope predicates and rules, loaded unconditionally. **AGSRV-001** (high, 0.6, pack file
  `agent_server/any_origin.yaml`, predicate `repo_agent_server_allows_any_origin`) flags a `*` origin
  list on a Google ADK server: the `adk.web.cors.origins` key of Spring `application*.properties` /
  `.yml` / `.yaml`, the `allow_origins` list of a `get_fast_api_app(...)` call, the `allowOrigins`
  option of an `AdkApiServer(...)` call, or an `--allow_origins` option of `adk web` / `adk api_server`
  in a Dockerfile, Makefile, shell script, compose command or package.json script. **AGSRV-002**
  (critical, 0.7, pack file `agent_server/unauthenticated_publish.yaml`, predicate
  `repo_agent_server_exposed_without_key`) flags a Docker Compose service or `docker run` line that
  runs `ghcr.io/openhands/agent-server`, sets the server's `--host` to a non-loopback IP literal,
  publishes its port on all host interfaces and names neither `OH_SESSION_API_KEYS_0` nor
  `SESSION_API_KEY` (the server binds loopback when given no `--host` and no key). New manifest lists `PropertiesFiles` and
  `ServerScriptFiles`. Environment keys are read by name; no origin list, port or value is stored. Java
  source (`setAllowedOrigins`) is not parsed. Not judged: a server version, Kubernetes Services,
  `ApptainerWorkspace`.

- **Permission bypass committed in the repo (rule schema 40 → 41, provisional).** Two new
  repo-scope predicates and rules. **AGCFG-015** (high, 0.6, pack file
  `agent_config/script_agent_bypass.yaml`, predicate
  `repo_script_runs_agent_cli_with_bypass_flag`) flags a `package.json` lifecycle script
  (preinstall, install, postinstall, prepare), a `.husky` hook line, or a JS/TS process-spawn
  call that starts claude, gemini, codex or aider (or `q chat`) with a flag its vendor
  documents as turning off approvals or the sandbox. In a spawn call the binary and flag must
  both be string literals in the same call. Named scripts, Makefiles, shell scripts and
  workflow run steps are not read. **AGCFG-016** (high, 0.7, pack file
  `agent_config/allow_all_bash.yaml`, predicate `repo_settings_allow_all_bash`) flags a bare
  `Bash` or `Bash(*)` entry in `permissions.allow` of a committed `.claude/settings*.json`,
  cancelled by a bare `Bash` or `Bash(*)` deny or ask rule in the same `.claude/` folder; files
  in test-fixture folders are judged. The ingestion walk now enters `.husky/`
  (`ScanManifest.HuskyFiles`). Findings name the surface, binary and flag, never other script
  text. Backed by `ProjectConfigFacts.ScriptAgentBypass` and `ProjectConfigFacts.AllowAllBash`.

- **Model endpoint override in project settings (rule schema 39 → 40, provisional).** New
  repo-scope predicate `repo_settings_env_redirects_model_endpoint` and rule **AGCFG-014**
  (medium, 0.5, pack file `agent_config/model_endpoint_override.yaml`) flag an
  `ANTHROPIC_BASE_URL` entry in the `env` block of a committed `.claude/settings.json` or
  `settings.local.json` whose host is neither api.anthropic.com nor a loopback address. The
  host is reduced to a class inside `modelEndpointClass` and is never stored; the finding
  names the file and the key, not the URL. A value that is empty, holds a `$` reference or
  does not parse is not judged. Not read: other base-URL variables, `.env` files, workflow
  `env`, `.codex` and `.gemini` config, user and managed settings, code-level `base_url`;
  there is no list of approved gateways. AGCFG-006 is unchanged and reads none of these
  files. Backed by `ProjectConfigFacts.ModelEndpointOverride`.
- **Hidden text in agent guidance files (rule schema 38 → 39, provisional).** New
  repo-scope predicate `repo_guidance_file_has_hidden_text` and rule **AGCFG-013**
  (medium, 0.6, pack file `agent_config/guidance_hidden_text.yaml`) apply the AGCFG-009
  character test (zero-width, Unicode Tags-block and bidirectional override characters,
  with the same exemptions) to CLAUDE.md, GEMINI.md, repo-root `.cursor/rules/**/*.mdc`,
  `.windsurfrules`, `.windsurf/rules/*.md`, `.devin/rules/*.md`,
  `.github/copilot-instructions.md` and `.github/instructions/**/*.instructions.md`.
  AGENTS.md (AGCFG-009), staged OpenCode guidance (AGCFG-010) and SKILL.md (CSKILL-040)
  are not read by it. HTML comments, instruction phrases and encoded text are not tested;
  `.cursorrules` is not read. The walk gains `ScanManifest.GuidanceFiles` and four new
  component kinds (`gemini_md`, `cursor_rule`, `windsurf_rule`, `copilot_instruction`);
  no existing component kind, rule match or manifest list changes. Backed by
  `ProjectConfigFacts.HiddenGuidanceText`.
- **MCP client config: unscoped credential and plain http remote (rule schema 37 → 38,
  provisional).** Two repo-scope predicates and two rules in
  `agent_config/mcp_client_config.yaml`. `repo_mcp_config_unscoped_credential` and
  **MCPCFG-004** (high, 0.6) flag a committed MCP client config that starts the
  `github-mcp-server` binary or image with `GITHUB_PERSONAL_ACCESS_TOKEN` and no
  `--read-only` / `GITHUB_READ_ONLY`, `--toolsets` / `GITHUB_TOOLSETS` or `--tools` /
  `GITHUB_TOOLS`; the deprecated npm `@modelcontextprotocol/server-github` with that token
  (its source has no scope option); `@supabase/mcp-server-supabase` with neither
  `--read-only` nor `--project-ref`; or any env key whose name contains `SERVICE_ROLE`.
  `GITHUB_READ_ONLY` counts as set when `strconv.ParseBool` reads it as true, as the server
  binds it. `repo_mcp_config_remote_plain_http` and **MCPCFG-005** (medium, 0.6) flag a
  `url` or `httpUrl` with the `http` scheme on a host that is not `localhost` or a loopback
  address. A remote server with no credential in the file is not flagged: Claude Code,
  Cursor, Gemini CLI and Codex each document OAuth sign-in with nothing in the file. Backed
  by `ProjectConfigFacts.UnscopedMCPCredential` and `PlainHTTPMCPServer`. Env keys are read
  by name; only the value of `GITHUB_READ_ONLY` and `GITHUB_TOOLSETS` is inspected, and it is
  reduced to a state and never stored. Remote GitHub and Supabase URLs are not judged. Schema 38
  is provisional and a later merge may renumber.
- **Exec-capable pre-approved command prefix (rule schema 36 → 37, provisional).**
  New repo-scope predicate `repo_settings_allow_exec_capable_prefix` and rule
  **AGCFG-012** (medium, 0.6, pack file `agent_config/exec_capable_allow.yaml`) flag a
  `Bash` rule in `permissions.allow` of a committed `.claude/settings.json` or
  `settings.local.json` that is a bare `git`, `xargs` or `npx` command followed by a
  trailing wildcard (`Bash(git:*)`, `Bash(npx *)`). A narrower prefix, an exact command
  and `find` are not flagged. A bare `Bash`, `Bash(*)` or same-prefix deny or ask rule in
  the same `.claude/` folder cancels the finding. Backed by
  `ProjectConfigFacts.ExecCapableAllow`. A committed bare `Bash` or `Bash(*)` allow entry
  is not flagged by any rule.
- **Forge: Tool-Call Claims section (template 3 → 4).** `trustabl forge` now
  emits a `## Tool-Call Claims` section after the apply loop. It tells the
  coding agent to give every tool with an effect a typed `claim` argument (an
  EBTE `ToolInvocationExplanation`; pure reads may skip it) and to wire a mediation step that checks it
  against server-held facts before the call has any effect, with placement for
  each detected SDK. The claim never grants authority. Every skill generated
  by template 3 now reads as outdated in `trustabl forge check`; regenerate
  it.
- **Tool-call claims (EBTE, schema 32).** Nine tool-scope rules for Python
  OpenAI Agents, MCP and LangChain tools, over the new `tool_claim_use`
  predicate and `claim_use` discovery fact: OAI-034 / MCP-033 / LC-028 (info)
  flag a side-effecting tool with no `claim` argument, OAI-035 / MCP-034 /
  LC-029 (medium) a `claim` nothing reads, and OAI-036 / MCP-035 / LC-030
  (medium) a `claim` that is only printed, logged, serialized or returned. A
  second decorator, or an OpenAI tool input guardrail, counts as a possible
  mediator. The fact is stamped only on tools that declare `claim`, so scan
  output for repos that do not use claims is unchanged apart from the new
  OAI-034 / MCP-033 / LC-028 findings. **Release order:** this engine first,
  then the rules pack.
- **Tool-call claims for CrewAI and Pydantic AI (schema 33).** CREW-016..018
  and PYD-016..018 apply the same three rungs to CrewAI `@tool` functions and
  Pydantic AI `@agent.tool` / `@agent.tool_plain` / `Tool(fn)` tools. A new
  repo-level pass, `analysis.ApplyClaimMediators`, marks a claim as possibly
  mediated (`wrapped`, silent) when the repo registers the SDK's pre-tool hook:
  CrewAI `@before_tool_call`, `register_before_tool_call_hook(...)` or
  `@on(InterceptionPoint.PRE_TOOL_CALL)`; Pydantic AI
  `@<hooks>.on.before_tool_execute` / `.on.tool_execute` or
  `Hooks(before_tool_execute=...)` / `Hooks(tool_execute=...)`, or a tool's own
  `args_validator=`. The credit is per SDK across the repo, not per tool.
- **Tool-call claims for the Claude Agent SDK (schema 34).** CSDK-026..028
  apply the rungs to Python `@tool` handlers. The handler takes one `args`
  dict, so discovery records the input schema's keys in a new
  `ToolDef.InputKeys` (`input_keys` in JSON; short dict, JSON-schema
  `properties`, or a same-file TypedDict / dict variable) and reads the claim
  as `args["claim"]` / `args.get("claim")`; a whole-`args` read handed to
  another call counts as checked. A `"PreToolUse"` hooks entry, or
  `ClaudeAgentOptions(can_use_tool=...)` on a call without `allowed_tools=` or
  `bypassPermissions`, counts as a possible mediator.
- **Tool-call claims for TypeScript OpenAI Agents (schema 35).** OAI-037..039
  (`language: typescript`) apply the rungs to `tool({...})` definitions from
  `@openai/agents` whose zod `parameters` declare `claim`. The claim is read in
  the inline `execute` function as a destructured binding (`({ claim })`,
  `({ claim: c })`) or as `input.claim` / `input["claim"]`; output calls are
  `console.*`, `JSON.stringify`, `String` and logger methods. A tool with
  `inputGuardrails: [...]` counts as possibly mediated.
- **Tool-call claims for Google ADK and AutoGen (schema 36).** ADK-024..026
  over `FunctionTool(fn)` and AG2-023..025 over `register_function(fn)` and
  `register_for_llm` / `register_for_execution` tools, with the fact taken from
  the wrapped function. The AutoGen registering decorators are not counted as
  mediators; any other decorator is. An ADK `before_tool_callback` (an agent
  keyword, or a plugin method) anywhere in the repo marks ADK claims as possibly
  mediated. AutoGen has no pre-tool hook.
- **A one-time star line after the first interactive scan.** `trustabl scan`
  prints "⭐ Found this useful? Star Agent Reliability Analyzer" with the
  repository link to stderr once, after the first successful scan with human
  output in a terminal. It never appears in CI, with `--format json` or `sarif`,
  or when stdout or stderr is not a terminal. A `star-prompt-shown` marker next
  to `~/.config/trustabl/telemetry.json` keeps it from showing again.
- **AGCFG-011: a committed settings file pre-approves fetches from a host that
  serves user-published content.** A WebFetch rule in `permissions.allow` of
  `.claude/settings.json` or `settings.local.json` that covers github.com,
  gist.github.com, raw.githubusercontent.com, an arbitrary `*.github.io` site,
  huggingface.co, bitbucket.org, pastebin.com or an arbitrary `*.readthedocs.io`
  site fires a high-severity, 0.7-confidence repo-scope finding, attributed to the
  entry's line. A bare `WebFetch` and `WebFetch(domain:*)` count. Matching follows
  the documented `domain:` rules (case-insensitive, `*.` for subdomains, `*` within
  one label), and a deny or ask rule in the same `.claude/` folder cancels the
  finding. User and managed settings are not read. New predicate
  `repo_settings_preapprove_user_content_fetch`, backed by
  `ProjectConfigFacts.UserContentFetchAllow`. Rule schema 30 -> 31
  (provisional: whichever open branch merges later renumbers). The rule ships in a new pack file,
  `agent_config/fetch_permissions.yaml`.
- **Unpinned MCP package launches (rule schema 29 -> 30, provisional).** New
  repo-scope predicate `repo_mcp_config_launches_unpinned_package` and rule
  **MCPCFG-003** (high, 0.7) flag a committed MCP client config
  (`.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`,
  `claude_desktop_config.json`, `.gemini/settings.json`, `.codex/config.toml`)
  that starts a server with `npx`, `bunx`, `pnpm dlx`, `uvx`, `uv tool run`,
  `pipx run` or `docker run` on a package or image with no exact version: an
  exact semver for npm, `==` (or uv's `name@version`) for uv and pipx, an
  `@sha256:` digest for docker. Git, URL, local-path and `$VAR` specs are not
  judged, and a command inside the repo stays with MCPCFG-002, so the two rules
  never judge the same server entry. Lockfile pins are not seen. The package or
  image name is never echoed. MCPCFG-002's explanation no longer implies that an
  unpinned package might be flagged by it. **Release order:** this engine first,
  then the rules pack; a rule that needs a new predicate is skipped on an older
  engine. The schema number is provisional; it follows CSDK-115 (29), and
  whichever open branch merges later renumbers.
- **Coding agents in GitHub Actions workflows (rule schema 27 -> 28, provisional).** A new
  unconditionally loaded `ci` category (CI-001..005) with five repo-scope
  predicates backed by `RepoInventory.CIWorkflows`. The walk now reads the
  repo-root `.github/workflows/*.yml|yaml` into `ScanManifest.WorkflowFiles` and
  `github_workflow` components. CI-001 and CI-002 flag an agent job on an
  untrusted trigger (issues, issue and review comments, discussions,
  `pull_request_target`) with no actor gate, CI-002 when it also holds a write
  token or extra secrets; CI-003..005 flag persisted checkout credentials,
  unrestricted shell and a missing egress restriction. `claude-code-action` and
  `codex-action` count as gated through their own write-access check unless a
  `*` bypass input is set. One finding per step that runs an offending agent (for CI-003, per
  `actions/checkout` step in an agent job). `workflow_run` is not in
  the trigger set yet.

### Changed

- **Tool-call claims reach LangChain factory tools.** A tool built with
  `StructuredTool.from_function(fn)`, `StructuredTool(func=fn)` or
  `Tool.from_function(fn)` now gets the `claim_use` fact from its wrapped
  function, so LC-029 and LC-030 apply to it. A decorator on the wrapped
  function counts as a possible mediator, since no decorator registers these
  tools. No schema change.

### Fixed

- **Rules download survives a GitHub release-download outage.** When
  `github.com/.../releases/download/` answers 5xx or fails in transit, the engine
  fetches the channel statement or bundle once more through the REST API asset
  endpoint. A 404 stays final and non-GitHub rules repos never fall back. The
  statement signature and bundle digest are still checked after download.
- The `Harness files:` line in the scan summary no longer says that no rule judges
  those files. It now says what is checked: Codex hooks for risky commands and
  harness guidance files for hidden text, with OpenCode plugins and agents not
  judged.

## [0.1.15] - 2026-10-20

Rule schema 23 -> 26 (`rules.SupportedSchemaVersion`). The rules fixture goes
from 340 to 343 rules (AGCFG-008, AGCFG-009 and AGCFG-010; none removed). The
exit code and CLI flags are unchanged. `ScanID` changes, as with every schema
bump, because it folds the engine's supported schema version. **Overall scores
can fall on repositories that keep skills under `.agents/`** (see Changed).
The rules pack already carries AGCFG-008, AGCFG-009 and AGCFG-010. Engines older
than 0.1.15 skip them and report a degraded scan ("rules skipped") until they are
upgraded.

### Added

- **Codex and OpenCode harness files are now inventoried.** The file
  walk enters `.agents/` and `.opencode/`, so a skill at
  `.agents/skills/<name>/SKILL.md` is found like one under `skills/` or
  `.claude/skills/`. `.codex/hooks.json` is tagged `codex_hooks`,
  `.opencode/plugin(s)/*.{ts,js,mjs}` is tagged `opencode_plugin` and
  `.opencode/agent(s)/*.md` is tagged `opencode_agent`. The scan summary gains a
  `Harness files:` line. **No rule judges these files yet**, so an empty
  findings list over them is not a pass. A bare `plugin/` or `sub_agents/`
  directory outside `.opencode/` is deliberately not labelled. No schema change.

- **Codex project hooks (rule schema 23 -> 24).** New repo-scope predicate
  `repo_codex_hook_runs_repo_command` and rule **AGCFG-008** (medium) flag a
  committed `.codex/hooks.json` hook whose `command` or `commandWindows` runs a
  repo script (including the documented `$(git rev-parse --show-toplevel)/...`
  form), a network or inline-execution primitive, or a credential path. It is a
  separate rule from AGCFG-005 because Codex skips a project hook until the user
  reviews and trusts it, so the "runs before trust" claim does not apply. Codex
  hooks never feed AGCFG-005. `mcp_tool`, `prompt` and `agent` handlers carry no
  shell command and are skipped. Plugin `hooks/hooks.json` and inline `[hooks]`
  tables in `config.toml` are not read yet. **Release order:** this engine first,
  then the rules pack; a rule that needs a new predicate is skipped on an older
  engine.

- **Hidden text in `AGENTS.md` (rule schema 24 -> 25).** New repo-scope predicate
  `repo_agents_md_has_hidden_text` and rule **AGCFG-009** (medium) flag an
  `AGENTS.md` that contains zero-width characters, Unicode Tags-block characters
  or bidirectional overrides, which can hide an instruction from a reviewer while
  the model still reads it. It reuses the same character checks as the skill
  injection markers and judges no wording. A leading byte order mark, emoji or
  non-ASCII letters joined by a zero-width joiner or non-joiner, and
  subdivision-flag emoji are not flagged; right-to-left prose that uses
  bidirectional controls is, and is a known false positive. The hidden text is
  never echoed. `CLAUDE.md` is not read yet. **Release order:** this engine
  first, then the rules pack.

- **The staged OpenCode harness layout is inventoried.** A directory holding a
  `systemprompt.md` and a `guardrails.md` side by side is recognised as a staged
  harness tree, the layout the Harness² adaptation framework writes for its
  OpenCode executor. Its `systemprompt.md`, `guardrails.md`, `LongTermMEMORY.md`
  and `tool_descriptions/*.md` are tagged `harness_guidance`, `plugin/*.{ts,js,mjs}`
  is tagged `opencode_plugin` and `sub_agents/<name>/AGENT.md` is tagged
  `opencode_agent`, and the `Harness files:` line counts them. The pair is the
  signature: a lone `guardrails.md` or a bare `plugin/` directory is not labelled.
  **No rule judges these files yet**, so a clean result over them is not a pass.
  No schema change.

- **Hidden text in staged harness guidance files (rule schema 25 -> 26).** New
  repo-scope predicate `repo_harness_guidance_has_hidden_text` and rule
  **AGCFG-010** (medium) apply the AGCFG-009 character test (zero-width
  characters, Unicode Tags-block characters, bidirectional overrides, with the same
  exemptions) to the `harness_guidance` files of a staged OpenCode harness tree.
  It is a separate predicate and rule, so AGCFG-009 keeps its AGENTS.md-only
  meaning. The hidden text is never echoed. **Release order:** this engine first,
  then the rules pack.

### Changed

- **Scores can fall on repositories that keep skills under `.agents/`.** Those
  skills were never read before, so they now add findings and are scored. On
  one large open-source repository with 18 such skills, 54 findings were added
  (none removed) and the overall score fell by about six points, from 95.9% to
  89.7%. Tool and agent counts did not change. `ScanID` changes, as with any
  engine change. Repositories without `.agents/` or `.opencode/` are unaffected.

## [0.1.14] - 2026-10-16

Rule schema 18 → 23 (`rules.SupportedSchemaVersion`). The rules fixture goes
from 298 to 339 rules. Nothing in this release changes scoring, the exit code,
or an existing CLI flag. `ScanID` changes, as with every schema bump, because
it folds the engine's supported schema version.

### Added

- **Pre-trust agent config (schema 23).** A new unconditionally loaded
  `agent_config` category (AGCFG-004..007, MCPCFG-002) with five repo-scope
  predicates backed by `RepoInventory.ProjectConfig`. The walk now enters
  `.gemini/`, `.vscode/`, `.cursor/` and `.codex/`. Env files are read for key
  names only; no value is stored, logged or printed.
- **In-memory LangGraph checkpointer on a server path (schema 22).** LC-116
  flags a graph compiled with `MemorySaver` / `InMemorySaver` and run from a
  FastAPI, Flask, Celery or Dramatiq entrypoint. New predicates
  `agent_checkpointer_in_memory` and `agent_server_reachable`; run-call
  discovery gains a LangGraph anchor.
- **Server entrypoint discovery.** `RepoInventory.Entrypoints` (also
  `ScanResult.entrypoints`) records Python FastAPI / Flask routes and Celery /
  Dramatiq tasks, and stamps run calls reachable from one.
- **agent-reliability-otel-labels checks (schema 21).** OBS-006..008, a ladder
  over whether an instrumented agent uses the labels library, gated on
  `repo_observability_initialized`. Import aliases are followed and
  hand-written `trustabl.*` label keys are credited.
- **HTTPS-only fetch checks (schema 20).** 14 rules (CSDK-024/025, OAI-032/033,
  MCP-031/032, ADK-022/023, LC-026/027, CREW-015, PYD-015, AG2-022, VAI-021)
  over the new `has_unpinned_scheme_url_call` predicate, one per SSRF rule.
- **Reliability gaps (schema 19).** LC-114 (StateGraph with no checkpointer),
  LC-115 (side-effecting `add_node` function with no `interrupt(`), OAI-120 /
  PYD-108 (no wall-clock timeout on the run call), and the new `raw_llm_sdk`
  category, RAW-001 / RAW-002 (tool output fed into a dynamic system prompt in a
  raw `anthropic` / `openai` tool loop). ADK-113 / AG2-021 extend the
  wall-clock-timeout check to Google ADK and AutoGen.
- **More agent and side-effect rules.** CSDK-114, CREW-111, LC-113, VAI-020,
  and side-effect bounds Batch 2 (CREW-014, ADK-020/021, AG2-020, VAI-019,
  CSDK-023). The SSRF rules now credit a visible allow-list.
- **`trustabl forge` Runtime Tracing section.** The generated SKILL.md tells the
  coding model how to emit OpenTelemetry spans and add agent-reliability-otel-labels
  labels, with recipes for ten frameworks across Python, TypeScript and Go. New
  `--lang` flag. `TemplateVersion` is 3, so `forge check` reports older
  generated skills as outdated.
- **Distribution.** A scoped skill payload for the wshobson/agents marketplace
  (skill, manifest, disclosure README, licence; no hooks, MCP manifest or
  scripts), and catalogue metadata, a skill card and evals for `trustabl-scan`.

### Fixed

- Process-wide instrumentation calls (`logfire.instrument_pydantic_ai()`,
  `Agent.instrument_all()`, `LangChainInstrumentor().instrument()`) now count as
  observability initialization, so PYD-107 / LC-112 stop firing on a repo that
  followed their own fix text. Opik is recognized as a vendor.
- VAI-020 credits the Vercel AI native `timeout` option, and the wall-clock
  timeout check credits `abort_signal` / `cancellation_token`.
- `forge` filters rule sections by the languages each SDK is used in, and the
  ADK Go tracing recipe no longer shares one run across runs.

## [0.1.13] - 2026-09-30

The entries below shipped across 0.1.3 through 0.1.13; this section was not
split per release at the time.

### Changed

- **Test-path findings are excluded from scoring and the exit-code gate by
  default.** A finding whose file matches a test-path pattern (`tests/`,
  `__tests__/`, `testdata/`, `test_*.py`, `*_test.go`, `*.spec.ts`, …; see
  `internal/pathclass`) is still reported in every format but no longer counts
  toward `OverallScore`/`Surfaces` or fails the build — closing the reported
  gap where a `WebSearchTool` declared in a test fixture scored identically to
  one shipped in production. **This can change `overall_score` and the exit
  code** for a repo whose only agent/tool surface lives under a test path; pass
  `--include-test-paths` to restore the previous behavior exactly.
- **`ScanID` now folds the rules origin.** A provenance tag
  (`signed:<channel>` / `unsigned:custom` / `unsigned:default`) is folded into
  `ScanID` so two scans of the same code with rules of different provenance get
  distinct IDs. **This is a one-time change to every `ScanID`**: an otherwise
  unchanged scan produces a new ID after upgrading to this release. Provenance
  is now part of a scan's identity by design; baselines pinned to old IDs must
  be re-captured once.

- **The reported SDK list now describes the repository, not its test data.**
  `ScanResult.SDKs` (the `sdks` field, the `SDKs:` summary line, and the
  `sdks_detected` telemetry property) is derived from production surfaces only.
  Scanning a repo that vendors sample agent code under `testdata/` previously
  reported that sample code's SDKs as the repo's own — a Go repo reporting
  `google_adk`, `langchain` and `openai_agents` off its own fixtures. **This
  narrows `sdks` for any repo with vendored samples**, and shifts the
  `sdks_detected` telemetry series accordingly; pass `--include-test-paths` to
  restore the previous list. Findings, tools and agents are unaffected and stay
  complete. Rule-pack selection is unaffected: `SDKsDetected` is still derived
  from everything discovered, so test-path findings are still produced and
  reported.

### Fixed

- **`trustabl enrich` no longer rejects every generated Python fix on Windows.**
  Windows 11 ships App Execution Alias stubs, so `python3` resolves and runs
  even where no python3 is installed, printing "Python was not found" and
  exiting non-zero. The interpreter lookup trusted that resolution, never tried
  the `python` fallback, and reported the stub's failure as an authoritative
  "not valid Python" verdict instead of falling back to the tree-sitter check.
  Candidates are now probed with an empty program before use.

- **Attestation now works with cosign v3.** cosign v3 removed the
  `--tlog-upload` flag (it defaults `--use-signing-config=true`), which broke the
  offline `--no-tlog` signing path (`--tlog-upload=false is not supported with
  --signing-config`). Trustabl now detects the cosign major version and, on v3+,
  signs against a generated no-Rekor `--signing-config`; v2 keeps
  `--tlog-upload=false`. Verification is unchanged. CI runs the attestation e2e
  against both cosign v2 and v3 so this cannot regress.

### Added

- **`--include-test-paths` flag and `Finding.Origin`.** New `internal/pathclass`
  package classifies a finding's `FilePath` as production or test code by path
  shape. `Finding` gains an additive `origin` JSON field (`omitempty`, so
  production findings are wire-identical to before); the SARIF output gains a
  matching `properties.origin` plus a `result.suppressions` entry (GitHub code
  scanning excludes it from the default alert view without dropping it from
  the document); the human output gains a trailing "Test-path findings (not
  scored)" section. `--include-test-paths` opts these findings back into
  scoring and the exit code. See "Changed" below for the default-behavior
  impact.
- **`custom` LLM provider for self-hosted / local model servers.** `trustabl
  enrich` can now target any OpenAI-compatible endpoint (LiteLLM, vLLM, a local
  model server, etc.) instead of a hosted provider. Set `OPENAI_BASE_URL` to
  activate it — it takes priority over a plain `OPENAI_API_KEY`, and unlike
  every other provider, `custom` does not require a key at all, since
  self-hosted endpoints often don't check one. `TRUSTABL_LLM_MODEL` is
  required (`custom` has no default model).
- **Scan attestation (opt-in).** New `internal/attest` package plus `trustabl
  attest` / `trustabl verify` subcommands and a `scan --attest` flag. Trustabl
  renders a deterministic in-toto predicate (type
  `https://trustabl.dev/attestation/scan/v1`) from a `ScanResult` and shells out
  to the **cosign** CLI to sign the JSON report (the attestation subject) and to
  verify it. Signing is **keyless by default** (ambient CI OIDC; the event is
  logged to the public Rekor transparency log) with a `--key` escape hatch for
  offline/private signing (`--no-tlog`). Verification is consumer-side and pins
  the signer identity + OIDC issuer. Requires the cosign CLI on PATH; a plain
  `scan` is unchanged and free of any new dependency. The predicate is **not**
  folded into `ScanID`.
- **Signed rules distribution — trust core (opt-in).** New `internal/rulesign`
  package: a reproducible bundle digest (sha256 over a normalized tar), an
  embedded Ed25519 trust keyring (verify-by-key-ID with validity windows,
  fail-closed), and signed channel statements that bind a channel to one bundle
  by digest with freshness and anti-rollback checks. A new `releaseSource`
  (behind the new `rulesource.Source` interface) resolves rules from a signed
  release channel — verify the statement, fetch the bundle by digest, re-derive
  and match the digest, install to a content-addressed cache — with an offline
  fallback that serves (and watermarks as stale) the last verified bundle.
  Reachable via the new opt-in **`--channel <name>`** flag; the **default scan
  is unchanged** (still the git source). Until signing keys are published a
  `--channel` scan refuses with exit `2` rather than running unverified rules.
  A scan that did not use blessed production rules — a pre-release channel or an
  unsigned `--rules-repo` source — is now **watermarked** in the human report
  and in the JSON `rules_origin` field.

- **`--verbose` / `--debug` diagnostics.** New global (persistent) flags on the
  root command, valid on every subcommand and placeable before or after it
  (`-v`/`--verbose`, `--debug`; `--debug` implies `--verbose`). `--verbose`
  narrates the scan on stderr — rule provenance (repo, ref, resolved SHA, cache
  fallback), per-phase discovery counts (languages, tools, agents, detected and
  unaudited SDKs, loaded detectors), output destinations, and a result summary
  (scan ID, score, findings by severity, exit code). `--debug` adds per-phase
  timing and capped per-entity / per-finding detail. Backed by a new leaf
  package `internal/logx` (nil-safe leveled logger). All diagnostics are
  **stderr-only**, so the report on stdout and the JSON/SARIF byte-stability
  contract are unaffected (`--format json --debug` still emits a clean
  document). Diagnostic color follows the report's rules (off under
  `--no-color`, `NO_COLOR`, or a non-terminal stderr). Because an animated
  progress panel and interleaved log lines would corrupt each other,
  `--verbose`/`--debug` render progress as plain `[phase]` lines.

- **`trustabl llm provider` — provider switching.** New subcommand group for
  managing which LLM provider is active:
  - `trustabl llm provider set <provider>` — switch the active provider;
    auto-creates an entry with a per-provider default model if not yet
    configured (`anthropic → claude-haiku-4-5`, `openai → gpt-4.1-nano`,
    `google → gemini-2.5-flash-lite`). Prints a key hint when a new provider
    is created.
  - `trustabl llm provider list` — list all configured providers; active
    provider marked with `*`.

- **`trustabl llm` — LLM provider configuration.** New command group for
  managing LLM provider keys and models, stored at
  `~/.config/trustabl/keys.json` (mode 0600, atomic write):
  - `trustabl llm list` — table of configured providers with masked keys;
    active provider marked with `*`.
  - `trustabl llm key set [key]` — store an API key (prompts securely if
    key is omitted; validates format for `anthropic` keys).
  - `trustabl llm key get` — display the masked key for the active provider.
  - `trustabl llm key delete` — delete the key with a `y/N` confirmation prompt.
  - `trustabl llm model set <model>` — set the model for the active provider.
  Defaults: provider `anthropic`, model `claude-haiku-4-5`. Multi-provider
  shape is in place from day one. Pre-requisite for `trustabl enrich`.

## [0.1.2] - 2026-06-03

### Added

- **`AGENTS.md` as a vendor-neutral repo-hygiene signal.** The scanner now
  discovers `AGENTS.md` alongside `CLAUDE.md`; the repo-guidance rules
  (`CSDK-203` / `OAI-202` / `ADK-201`) accept either file and fire only when
  neither is present, so a repo that documents its agents in `AGENTS.md` is no
  longer flagged.

### Changed

- **Interrupt cleanup.** Ctrl-C during a scan now cancels the in-flight work and
  drains it, so the rules-clone temp directory is removed instead of being
  leaked on interrupt.
- **`--strict` floors at low severity.** `info`/`META` findings no longer fail
  the build under `--strict`; only real findings gate CI.
- **Clearer schema-incompatibility error.** When a resolved rule pack targets a
  schema the engine cannot evaluate, the CLI now explains what to do (including
  `--rules-ref` troubleshooting) instead of failing opaquely.
- Determinism hardening: tools and agents are sorted by `(FilePath, Line, Name)`
  before edge resolution, and findings carry a total-order sort with adjacent
  dedup, so the report stays byte-stable regardless of walk order.

### Fixed

- **Subagent discovery no longer reports scaffolding as live agents.** The
  flat-collection fallback now skips `TEMPLATE.md` and `*-template.md` files,
  whose subagent-shaped frontmatter is a fill-in example rather than a real
  declaration. Files placed under the canonical `.claude/agents/` path are
  unaffected.

## [0.1.1] - 2026-06-01

### Added

- **TypeScript discovery for the OpenAI Agents SDK and Google ADK.** Previously
  only the Claude TypeScript surface was understood; the scanner now discovers
  tools, agents, guardrails, sessions, MCP servers, and hosted tools in the
  OpenAI Agents (`tool({...})`, `Agent({...})` / `Agent.create(...)`) and Google
  ADK TypeScript/JavaScript shapes, resolving agent→tool/handoff/guardrail edges
  by variable name. Backed by vendored, licensed example corpora.
- **Markdown agent surface.** Discovers and parses Claude Code skills
  (`SKILL.md`), slash commands (frontmatter `allowed-tools` / `model`), and
  plugins (`.claude-plugin/plugin.json`, `marketplace.json`, including the
  object form of `plugins[].source`), plus flat-collection subagents matched by
  frontmatter shape. These surface in the scan summary, and the presence of
  subagents/skills now triggers the Claude SDK rule pack even with no SDK code.
- **Repo-scope permission-bypass detection.** `CSDK-201` flags a
  `.claude/settings.json` `defaultMode: bypassPermissions`; `CSDK-202` flags
  `ClaudeAgentOptions(permission_mode="bypassPermissions")`. (Rule
  `schema_version` advanced to 8.)
- **Hosted-tool approval and policy checks.** Hosted-tool kwargs are captured and
  new predicates evaluate them, powering rules such as `OAI-111` and `ADK-008`
  for missing approval gates / safety policies on privileged hosted tools.
- **Per-finding line attribution.** Findings now carry a real
  `file:line`–`end_line` range for MCP servers, hosted tools, subagents,
  guardrails, sessions, and individual permission rules (a `Location` type is
  embedded across the inventory; the `line` JSON field was renamed to
  `start_line`).
- New and expanded rules across all three SDKs (Tier-1 additions for Claude,
  OpenAI, and ADK; `has_code_exec_call` and `has_print_call` predicates;
  `mcp_tool` applicability on `CSDK-004/005/006`).
- An `llms.txt` index pointing at the project documentation.

### Changed

- **Production-readiness hardening.** A panicking detector is now recovered and
  skipped (one malformed rule can no longer crash a scan); all network git
  operations are bounded by a timeout; rules-repo and target URLs are restricted
  to `https`/`ssh` (`file://` and `git://` are rejected); individual scanned
  files are size-capped and symlinks are skipped; SARIF results are sorted
  deterministically and file URIs no longer leak the local clone path; and parse
  **coverage** (files parsed vs. skipped) is now surfaced so an incomplete scan
  is never mistaken for a clean one.
- The risk-surfaces summary line now reports a count, examples, why it matters,
  and how to fix it — and no longer claims an OpenShell audit that does not ship.
- The example corpus moved to `testdata/corpus/`.

### Fixed

- **Rules that never fired.** `CSDK-102`; `ADK-104` (had been firing on every
  `LlmAgent`, re-pointed to `generate_content_config.safety_settings`); `ADK-105`
  (class-name mismatch).
- **Determinism.** `ScanID` now folds in every inventoried file list (not just
  Python), and TypeScript parameter names are sorted, so the ID and report stay
  byte-stable across more inputs.
- **Rule sourcing.** A local install fault (disk full, permission denied, failed
  rename, corrupt clone) is propagated instead of being masked as a cache hit.
- **Scoring.** Per-tool readiness is keyed by `(FilePath, Name)` so same-named
  tools in different files no longer collide.
- **Rule loading.** The loader rejects match predicates the rule's scope never
  evaluates, enforces the confidence upper bound (and rejects `NaN`), and applies
  the rule `language` gate at repo scope.
- AST-walk recursion is depth-bounded against adversarial nesting, and
  tree-sitter parsers are reused with parsed trees closed to bound memory.

## [0.1.0] - 2026-05-26

First tagged release. A single-binary, read-only static analyzer for agent-SDK
repositories that discovers an agent/tool inventory and reports reliability and
safety weaknesses.

### Added

- **Scan pipeline.** Flat, deterministic pipeline — recon (cheap, no AST) →
  per-language AST inventory → data-driven policy selection → analysis →
  scoring → review — exposed through a single `trustabl scan <target>` over a
  local path or a remote repo URL (cloned read-only; nothing is written into
  the scanned repo).
- **SDK and language coverage.**
  - Claude Agent SDK — Python (tools, agents, subagents at any path depth,
    `.claude/settings.json` permissions) and TypeScript (`tool()` factory,
    `query()` main-thread agents, inline/typed-const `AgentDefinition`,
    `createSdkMcpServer` + MCP config literals).
  - OpenAI Agents SDK — Python (tools, 11 hosted-tool classes, agents, 3 MCP
    server transports, guardrails, sessions).
  - Google ADK — Python (`LlmAgent`/`Sequential`/`Parallel`/`Loop`/`Langgraph`,
    `FunctionTool` wrapping, 13 built-in hosted tools, `sub_agents` edges).
  - MCP — Python tool registrations and config files.
  - OpenShell — shell-invocation risk surface (`subprocess` / `os.system` /
    `os.popen`) and `openshell/*.yaml` policy files.
- **Four-scope detection model.** Rules fire at `tool`, `agent`, `subagent`, or
  `repo` scope, each receiving a typed input; agent-scoped findings attribute to
  the specific agent (with resolved tool / handoff / guardrail edges), not the
  repo.
- **YAML-driven rule engine.** Validating loader (required fields, enum and
  scope checks, cross-file rule-ID uniqueness), a recursive conjunctive
  match-expression evaluator, and per-tool + overall reliability scoring. Ships
  the CSDK / OAI / ADK rule packs plus engine-emitted META findings (META-001..004)
  for honest "unaudited SDK" / "unused dep" / "opaque agent" / "audited but no
  applicable rule" signals.
- **External rule resolution.** Rules are not embedded in the binary; they are
  resolved at scan time from the `trustabl-rules` git repository, cached locally
  under the user cache dir, with offline cache fallback and a `schema_version`
  compatibility gate. `trustabl rules pull` fetches eagerly without scanning.
- **Output formats.** Human summary, `--format json`, and `--format sarif`
  (SARIF 2.1.0, accepted by `github/codeql-action/upload-sarif`).
- **Determinism contract.** Identical inputs produce an identical `ScanID`
  (which folds in the resolved rules SHA) and a byte-stable report; enforced by
  a determinism regression test.
- **CLI surface.** `trustabl scan` (with `--detectors`, `--format`, `--strict`,
  `--no-color`, `--no-progress`, `--rules-repo`, `--rules-ref`,
  `--no-rules-update`), `trustabl rules pull`, and `trustabl version`. Exit
  codes: `0` clean, `1` findings ≥ medium (or any finding under `--strict`),
  `2` scanner error or no usable rules.
- **Progress reporting.** Real-time recon / inventory / analysis progress on
  stderr (animated on a TTY, plain lines when piped, silent for JSON) that never
  touches stdout or the report.
- Release distribution via GitHub Releases, Homebrew tap, Scoop bucket, and a
  multi-arch `ghcr.io/trustabl/trustabl` Docker image.
