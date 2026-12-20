# Provenance and licensing — `testdata/corpus/`

These subdirectories are the corpus Trustabl scans during testing (see
`internal/scanner/scanner_test.go::TestScanExamples_NoCrash`). The corpus
mixes (a) fixtures we wrote ourselves, (b) third-party demos vendored
under their original license, and (c) full third-party projects that ship
with their own `LICENSE` file in-tree.

This file documents the source and license of every entry so a public
release does not silently redistribute third-party work without
attribution. The third-party LICENSE texts that are NOT inlined per-example
live in [`LICENSES/`](LICENSES/).

## Our own (covered by the repo's top-level Apache-2.0 LICENSE)

These were authored in this repository as test fixtures.

| Directory | Purpose |
| --- | --- |
| `claude-settings-fixture/` | Minimal `.claude/settings.json` fixture for the settings discovery + permission-parser tests |
| `google-adk-demo/` | Hand-written Google ADK demo exercising `LlmAgent` / `SequentialAgent` / `ParallelAgent` / `LoopAgent` / `LanggraphAgent` shapes for the ADK-* rule tests |
| `ts-claude-sdk-min/` | Minimal TypeScript Claude Agent SDK fixture exercising `tool()` / inline-`query()` agents / typed-const `AgentDefinition` / `createSdkMcpServer` for the TS discovery tests |
| `langchain-demo/` | Hand-written LangChain / LangGraph demo exercising the `@tool` decorator, a `StructuredTool` shell-out, and `create_react_agent` wiring `PythonREPLTool` for the LC-* rule tests |
| `skill-vuln-fixtures/` | Synthetic Claude Code Agent Skills (a deliberately-vulnerable `leak-helper` + a benign `safe-reader`) exercising enriched skill discovery and the CSKILL-* rule tests. No real payload; all hosts are `example.*` placeholders |
| `preauth-config-fixture/` | Synthetic pre-trust harness config (`.claude/settings.json`, `.mcp.json`, `.gemini/.env`, `.vscode/settings.json`, `.codex/config.toml`) exercising the agent_config rules (AGCFG-004..007, MCPCFG-002). All values are fake placeholders |
| `codex-hooks-fixture/` | Synthetic `.codex/hooks.json` in the shape OpenAI documents for Codex hooks (a repo script via the documented `$(git rev-parse --show-toplevel)` form, and a network call) exercising AGCFG-008. All values are fake placeholders |
| `ci-agent-workflow-fixture/` | Synthetic GitHub Actions workflows (`.github/workflows/issue-triage.yml`, `gated-comment.yml`) exercising the CI-001..CI-005 rules. Shapes follow the AGS-07 rule table; secret names are placeholders |
| `skill-frontmatter-tolerant-fixture/` | Synthetic Claude Code Agent Skills whose frontmatter is valid for Claude Code but a strict YAML decode rejects: a quoted `disable-model-invocation: "true"`, a numeric `disable-model-invocation: 1`, and `argument-hint: [issue-number]` (a YAML list) with `user-invocable: maybe`. Exercises tolerant frontmatter decoding and CSKILL-001. Authored here; no third-party content |
| `subagent-tools-inherit/` | Synthetic `.claude/agents/*.md` subagents (no `tools`, a listed `tools`, an empty `tools: []`, a `disallowedTools` denylist), a non-canonical `agents/planner.md`, and an in-code `AgentDefinition` with no `tools`, exercising CSDK-115. All values are fake placeholders |
| `mcp-unpinned-launch-fixture/` | Synthetic MCP client configs (`.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `.codex/config.toml`) pairing unpinned and pinned package launches (npx, bunx, uvx, pipx, docker) for MCPCFG-003. All package and image names are fake placeholders |
| `mcp-credential-scope-fixture/` | Synthetic MCP client configs (`.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `.gemini/settings.json`, `.codex/config.toml`, `claude_desktop_config.json`) pairing unscoped and scoped credentials for MCPCFG-004 and plain http and https or loopback remote URLs for MCPCFG-005. All host, package and project names are fake placeholders; tokens appear only as `${VAR}` references |
| `deepagents-local-shell/` | Synthetic Deep Agents (`create_deep_agent`) module with a `LocalShellBackend` agent that has no `interrupt_on`, a twin gated with `interrupt_on={"execute": True}`, and a `StateBackend` agent, exercising LC-118. Authored here; all paths and prompts are placeholders |
| `fetch-permissions-fixture/` | Synthetic `.claude/settings.json` and `settings.local.json` pairing WebFetch allow rules for user-content hosts with a non-listed host, a single-account site and a same-folder deny, for AGCFG-011. All values are placeholders |
| `exec-allow-fixture/` | Synthetic `.claude/settings.json` files pairing Bash allow rules on a bare git, xargs and npx prefix with exact commands, a narrower git prefix, a find prefix and a same-folder deny, for AGCFG-012. All values are placeholders |
| `model-endpoint-override-fixture/` | Synthetic `.claude/settings*.json` files whose env block sets ANTHROPIC_BASE_URL to an off-vendor placeholder host, the vendor host, a loopback host and a variable reference, for AGCFG-014. All values are placeholders |
| `strands-demo/` | Hand-written Strands Agents demo: two agents whose `tools=[...]` lists mix `@tool` functions, `strands_tools` tools and an `MCPClient`, for the Strands discovery scan test. All hosts are `example.*` placeholders |
| `gradio-mcp-demo/` | Hand-written Gradio Blocks app launched with `mcp_server=True`: two listed endpoints (one documented and printing, one undocumented and shelling out) and one hidden with `show_api=False`, for the Gradio MCP discovery scan test |
| `smolagents-demo/` | Hand-written smolagents demo: a `CodeAgent` wired to a `@tool` function and a `Tool` subclass, for the smolagents discovery scan test. Hosts are `example.*` placeholders |
| `agcfg-bypass-fixture/` | Synthetic repo for AGCFG-015 and AGCFG-016: a postinstall script that runs a JS file starting `claude` with a bypass flag in a `spawnSync` call, a named script with the same flag, a husky hook and nested package.json that use an allow-list, a `.claude/settings.json` that allows `Bash(*)`, and a nested settings file with an exact Bash command. Authored for this repo; no external code. See `SOURCE.md`. |
| `slash-command-fixture/` | Synthetic `.claude/commands/*.md` files pairing a bare Bash grant, a Write grant on a model-invocable command and a WebSearch grant with scoped grants and `disable-model-invocation` commands (the boolean, a quoted "true" and a quoted "Yes"), plus one bare-Bash command under a `tests/fixtures/` path, for CCMD-001..003. All content is placeholder text, no real repo content |
| `langwatch-fixture/` | Synthetic LangChain (Python, TypeScript) and OpenAI Agents projects wired to LangWatch, one sub-repo per case: SDK setup, aliased imports, trace decorators, a plain OTLP exporter to the LangWatch endpoint, a dep-only repo, and two LangChain callback wirings (the callback in the run call's config, and `langwatch.setup(instrumentors=[LangChainInstrumentor()])`). Written against langwatch 1.4.0 (PyPI) and 2.2.0 (npm). No keys: the key is read from `LANGWATCH_API_KEY` |
| `guidance-hidden-fixture/` | Synthetic CLAUDE.md, GEMINI.md, Cursor `.mdc` rule, `.windsurfrules` and Copilot instructions file, each with a Unicode Tags-block run spelling a placeholder word, for AGCFG-013. No external code |
| `mcp-server-tools-fixture/` | Synthetic MCP servers (Python and TypeScript) pairing tool descriptions that hold invisible characters and HTTP servers (a variable, and a one-hop factory result) bound to 0.0.0.0 with clean descriptions, credited authentication or an allow-list, a loopback host, and the unsafe shapes under a test path (MCP-036, MCP-037, MCP-203); invisible characters written by a generator command |
| `py-mcp-description-fixture/` | Synthetic Python FastMCP server for MCP-001 and MCP-026: tools described by `description=` (a literal, adjacent and `+` concatenated literals, both a docstring and `description=`, an empty `description=` that falls back to the docstring, a variable), and a tool with no description at all; no external code |

## Vendored from `openai/openai-agents-python` (MIT)

These are demo programs shipped under the OpenAI Agents SDK's MIT license.
The license text lives at [`LICENSES/openai-agents-python-MIT.txt`](LICENSES/openai-agents-python-MIT.txt).

| Directory | Upstream path |
| --- | --- |
| `basic-openai-agent/` | `examples/basic/` |
| `financial_research_agent/` | `examples/financial_research_agent/` |
| `openai-hosted-mcp/` | `examples/mcp/hosted_mcp/` (approx.) |
| `openai-mcp-filesystem/` | `examples/mcp/filesystem_example/` (approx.) |
| `research_bot/` | `examples/research_bot/` |

## Vendored from `anthropics/email-agent` (ISC)

| Directory | License source |
| --- | --- |
| `email-agent/` | ISC, per the upstream `package.json` `"license": "ISC"`. License text inlined at [`LICENSES/anthropics-email-agent-ISC.txt`](LICENSES/anthropics-email-agent-ISC.txt) |

The vendored README at `email-agent/README.md` preserves the upstream's
"demo by Anthropic — local development only" notice verbatim.

## Vendored with their own in-tree `LICENSE` file

These ship a top-level `LICENSE` file inside the example directory, so the
license travels with the example.

| Directory | License (from in-tree `LICENSE`) |
| --- | --- |
| `deep-research/` | MIT |
| `excel-demo/` | MIT |
| `ToolBench/` | Apache-2.0 |

## Unverified provenance — needs confirmation before public reuse

These were added to the corpus in the initial scaffolding commit
(`ba34b99`) without a recorded upstream URL. Their READMEs reference
`ANTHROPIC_API_KEY` and `@anthropic-ai/claude-agent-sdk`, suggesting they
were copied from an Anthropic-published demo. Treat them as
**unverified-provenance third-party material** until the upstream is
confirmed and the appropriate license recorded.

| Directory | Notes |
| --- | --- |
| `research-agent/` | "Multi-Agent Research System" — references `ANTHROPIC_API_KEY`; likely an anthropics demo |
| `simple-chatapp/` | "Simple Chat App" — declares `@anthropic-ai/claude-agent-sdk` dep; likely an anthropics demo |

If you can identify the upstream for either, add a license file in
`LICENSES/` and move the directory to the appropriate section above. If
the upstream cannot be located, remove the vendored copy rather than
ship it under uncertain terms.

## Modification policy

We do not modify vendored examples. The corpus exists to scan
real-world-shape code; editing it would defeat that purpose. The single
exception is removing transitively-installed `node_modules/` and other
build artefacts (covered by `.gitignore`), which are not redistribution.
| `agent-server-exposure-fixture/` | Synthetic repo for AGSRV-001 and AGSRV-002: a Spring `application.properties` and a Python `get_fast_api_app` call with a `*` origin list, a compose service running the OpenHands agent server image with `--host 0.0.0.0`, a short port mapping and no session key name, a test-path file (skipped), and a `safe/` folder with a named origin, a loopback mapping, a keyed service and a service with no `--host`. Authored for this repo; no external code. See `SOURCE.md`. |
| `static-batch-1-fixture/` | Synthetic repo for AGCFG-017, AGCFG-018, MCPCFG-006 and CSKILL-088..091: a settings file with interpreter, unscoped-tool and whole-server allow entries beside narrow ones, a settings.local.json that no .gitignore ignores, an MCP config launching an archived reference server, a skill with a decode-and-run script, a destructive script, an archive and an unpinned install in its body, the same patterns under a tests/ folder (not judged), and a safe/ folder with narrow rules and clean files. Authored for this repo; no external code. See `SOURCE.md`. |
| `static-batch3-fixture/` | Synthetic files for CSKILL-092/093, MCP-211 to MCP-214, OAI-206, OAI-208 and OAI-209: two skills (a description that argues for the skill, a body that tells the agent to decode text and follow it), an MCP server in Python and TypeScript (a tool description with an instruction block aimed at the model, a tool that elicits and does not check the answer), an OpenAI Agents SDK file (a handoff target with a shell tool, a shell tool with a model-settable confirm flag, an options order tool with no limit), a test-path file, and a `safe/` folder with the same shapes written without the flaw. Authored for this repo; no external code. See `SOURCE.md`. |
| `static-batch5-fixture/` | Synthetic repo for AGCFG-022, AGCFG-023, OBS-015 and OBS-016: an AGENTS.md with a curl-to-shell sentence, a credential-file read, an approval bypass flag, an undeclared install and an extra package index beside forbidding and declared-package sentences, a Python file with OpenTelemetry tracing, a shell tool and a judge on a `-latest` alias, a test-path judge (not judged), and a `safe/` folder with a pinned judge. Authored for this repo; no external code. See `SOURCE.md`. |
| `static-batch2-fixture/` | Synthetic files for MCP-204 to MCP-210, OAI-204, OAI-205, LC-203, CREW-203, ADK-203 and PYD-203: a TypeScript file-server helper that tests containment with startsWith and a root with no separator, a Python client that builds a stdio launch from a configuration value and opens an authorization URL with webbrowser, a Python server with bearer settings and no audience check, a Python server with DNS-rebinding protection off, a TypeScript HTTP server with a module-scope server connected in a handler, a TypeScript tool that runs pnpm add with a built specifier, an OpenAI Agents SDK file (a shell-tool handoff target with no input filter, and an approval-requesting tool beside a tool taking authorized_by), the same approval pair for LangChain, CrewAI, Google ADK and Pydantic AI, a test-path file, and a `safe/` folder with the same shapes written without the flaw. Authored for this repo; no external code. See `SOURCE.md`. |
| `static-batch-4-fixture/` | Synthetic repo for AGCFG-019, AGCFG-020, AGCFG-021, OAI-210 and OAI-211: an MCP client that launches a stdio server (command from a variable) with the whole parent environment in Python and TypeScript, a literal-command launch under safe/, an SSRF guard called with warn_only=True and a settings call with ssrf_protection_enabled=False, a model loaded with trust_remote_code=True, an OpenAI Agents SDK file with an unguarded and a guarded agent that reach a shell-executing agent through a handoff chain (and a cycle with no shell), the same patterns under a tests/ folder (not judged), and a `safe/` folder with the same shapes written without the flaw. Authored for this repo; no external code. See `SOURCE.md`. |
| `static-batch8-fixture/` | Synthetic repo for OAI-212, ADK-204, LC-206, PYD-204, CI-006 and CI-007: an agent file for each SDK with agents whose side-effecting tool sets no gate beside agents with the SDK's approval option, an approval call or a neutral tool name, a test-path agent (not judged), a workflow with a coding-agent step and no CODEOWNERS file, and a skill code block and hook script that run `gh pr review --approve` and `gh pr merge --admin` beside a slash command and hook script that name the commands in prose or a comment. Authored for this repo; no external code. See `SOURCE.md`. |
| `static-batch6-fixture/` | Synthetic repo for MCP-215, MCP-216, MCP-217, MCP-219, MCP-220, LC-204 and LC-205: a Python MCP server with tools that pass a parameter to a git subprocess, a file path, `eval` and a mem0 scope key built by joining two parameters, a TypeScript MCP server with `execSync` and `eval` tools, two LangChain tools that put a parameter in a vector-store filter and in a store namespace, a test-path `eval` tool (not judged), and a `safe/` folder with the same tools written with an allowlist, a resolved root, a cast and a single-identifier scope. Authored for this repo; no external code. See `SOURCE.md`. |
| `static-batch7-fixture/` | Synthetic repo for MCP-218, MCP-221, MCP-222, MCP-223, RAW-003, CSDK-209 and CSKILL-094: a Python MCP server with tools that put a table name into a PRAGMA statement, return a credential-named environment value and write a password parameter to a mem0 client, a TypeScript MCP tool that returns `process.env` token text, a Python module in which a chat-completion result reaches `subprocess.run` and a parameter reaches `ClaudeAgentOptions(resume=...)`, a skill whose script prints a module-level credential value, test-path files (not judged), and a `safe/` folder with the same shapes written with a table allowlist, a bound value, a set-or-missing answer, a masked slice, a key-file path, an operation allowlist and a parsed UUID. Authored for this repo; no external code. See `SOURCE.md`. |
| `static-batch12-fixture/` | Synthetic repo for AGSRV-004, MCP-230, MCP-229, AGCFG-025, AGCFG-026 and CSKILL-096: a Python client that retries with TLS verification off inside the handler of a certificate error, Python and TypeScript adapters that return MCP tool-result content with no error read, an MCP server with an update tool that does not say what omitted fields do, an OpenCode config with a provider `baseURL` on an unlisted host, a CLAUDE.md that forbids a force push with no deny rule or hook, a skill that decodes with gbk and `errors="ignore"` and a skill with a Latin-1 asset, a `safe/` folder and a clean skill with the same shapes written without those faults, and a test-path copy (not judged). Authored for this repo; no external code. See `SOURCE.md`. |
| `static-batch14-fixture/` | Synthetic repo for AGCFG-028, AGCFG-029, AGSRV-005, MCP-231 and MCP-232: a Claude Code settings file that lists ~/.ssh in allowWrite and ~/.aws in additionalDirectories and has an http PreToolUse hook outside the sandbox allowlist, a compose service that publishes the AIO Sandbox port on all interfaces, a Node MCP server that calls listen with no host, a jwtVerify call whose issuer list includes the token's own iss, a `safe/` folder with the same shapes written without those faults, and a test-path copy (not judged). Authored for this corpus; no external code. |
| `static-batch15-fixture/` | Synthetic repo for AGCFG-030, AGCFG-031, AGSRV-006 and OBS-018: a Claude Code settings file with Bash and Write or Edit guard hooks that have no onFailure (one names a script that is not in the folder), a Codex hooks file with a comma matcher and a missing script, a compose service that runs the CircleCI MCP server on the remote transport with request tokens off and the port on all interfaces, a workflow step that runs claude-code-action with OpenTelemetry prompt and tool capture on and an OTLP exporter, and a `safe/` folder with the same shapes written without those faults. Authored for this corpus; no external code. |
| `static-batch16-fixture/` | Synthetic repo for AGSRV-007, AGCFG-032, MCP-233 and AGCFG-033: a CLAUDE.md, a package.json that starts vite with --host and runs frontmcp build for the vercel target, a lockfile that resolves vite 5.4.0 and frontmcp 1.15.4, a Claude Code settings file with literal OpenTelemetry exporter credentials, a managed-settings.json that enables MCP skills with an allow rule and no ask rule, and a `safe/` folder with the same shapes on fixed versions, `${VAR}` references and an ask rule. Authored for this corpus; no external code. |
| `static-batch17-fixture/` | Synthetic repo for VAI-202: a Next.js chat route that passes a tool to streamText, React components that put useChat messages, a UIMessage prop through marked and a useCompletion value into raw-HTML sinks and react-markdown with rehype-raw, a `safe/` folder with the same shapes sanitized or rendered as text, and a test-path copy (not judged); and for RAW-004, RAW-005, MCP-234 and LC-207: a Python function that passes an OpenAI reply to `jinja2.Template`, an Airflow operator that calls `render_template_fields` in `execute`, an MCP tool and a LangChain tool whose parameter becomes template text, safe variants with constant templates, and a test-path copy. Authored for this corpus; no external code. Real-code checks (not vendored) are listed in `SOURCE.md`, including the RAW-005 real-code gate on apache/airflow d7b8300 (fires) and bbe441e (silent). See `SOURCE.md`. |
| `static-batch9-fixture/` | Synthetic repo for CSKILL-095 and MCP-224: a skill with a SKILL.md code block and a bundled script that download a package to a file and install it with no hash or signature check, a test-path script that does the same (not judged), commented and echoed copies, a skill that checks a pinned SHA-256 first, and a curl piped to a shell; a Python MCP server with tools that pass a parameter to getattr, to a name bound to getattr and to import_module, beside a Literal parameter, an allowlist guard, a fixed table and a constant name, and a test-path tool (not judged). Authored for this repo; no external code. See `SOURCE.md`. |
| `okta-credential-fixture/` | Synthetic repo for AGCFG-024: MCP client configs (`.mcp.json`, `.amazonq/mcp.json`, `.codex/config.toml`, and YAML configs in the shape of mcp-agent, fast-agent, Continue, LibreChat and docker cagent, including a committed and a git-ignored secrets file) with made-up literal credential headers on remote servers beside variable references, placeholders, non-MCP `headers` maps and a stdio server; Python and TypeScript modules with literal credential headers, a header assignment, fastmcp bearer options and an Anthropic MCP server definition beside environment reads; a `safe/` folder; and test-path files (a Python one that is not judged, a YAML config that is read and tagged as test). All tokens are invented strings and all hosts are `example.test`. Authored for this repo; no external code. See `SOURCE.md`. |
| `static-batch10-fixture/` | Synthetic repo for MCPCFG-007, MCP-226 and MCP-227: five MCP client configs (`.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `.gemini/settings.json`, `.amazonq/mcp.json`) whose env sets NODE_OPTIONS with a loader option, LD_PRELOAD, PYTHONPATH, BASH_ENV and JAVA_TOOL_OPTIONS with a javaagent, beside a `safe/mcp.json` with a memory flag, a variable reference, an empty value and a heap option; a Python and a TypeScript MCP server whose tools send a credential header with redirects left on, beside redirects off, the Authorization header, a fixed host and httpx's default; and no test-path files. Authored for this repo; no external code. See `SOURCE.md`. |
| `static-batch11-fixture/` | Synthetic repo for MCP-228, AGSRV-003 and OBS-017: a Python MCP server with a Starlette middleware that limits management routes to local callers by the Host header, and an Express middleware that does the same; a TypeScript and a Python allowlist helper that return when the identifier is missing; an `openlit.init` call with a redact guard and the default fail-open setting; a `safe/` folder with the same shapes written with a peer-address check, a throw or False on a missing identifier and `guard_fail_open=False`; and a test-path copy (not judged). Authored for this repo; no external code. See `SOURCE.md`. |
| `ts-mcp-lowlevel-fixture/` | Synthetic TypeScript MCP servers on the low-level `Server` class: a tools/list handler returning an array (v1 `ListToolsRequestSchema` and v2 `'tools/list'`), calls dispatched by `switch` and by an `if` chain after destructuring `params`. The top level carries a zero-width character in one description per file (MCP-037 fires); `safe/` has clean descriptions; `not_a_server.ts` (a non-literal tool list, a handler on a non-server object) must yield no tool |
| `ts-mcp-discovery-fixture/` | Synthetic TypeScript MCP servers for tool discovery: the v2 package-root import (`@modelcontextprotocol/server`), a registration helper that takes the server as a typed parameter and reads name, config and schema from constants, and two tools whose descriptions are computed (a call, a template with `${}`). The top level carries a zero-width character in two descriptions (MCP-037 fires); `safe/` has the same code with clean descriptions; the computed descriptions must not trigger MCP-011 or MCP-028 |
| `static-batch13-fixture/` | Synthetic repo for AGCFG-027: a committed `.claude/settings.json` that allows Read on `//**` and `~/**` and Edit on `//etc/**`, beside a `safe/.claude/settings.json` with project-relative Read and Edit paths (`/**`, `/docs/**`, `./**`, `src/**`, `/src/**`), a Write rule with an absolute path, and an absolute Read allow cancelled by a deny of the same path. |
| `http-client-forms-fixture/` | Synthetic TypeScript MCP server for the HTTP client forms of tool handlers: a shared `axios.create()` instance, a `node-fetch` import and `axios.head`, with no timeout and a URL from the tool input; `safe/` has the same shapes with a timeout, a base URL and a fixed endpoint. Authored for this repo; no external code. See `SOURCE.md`. |
