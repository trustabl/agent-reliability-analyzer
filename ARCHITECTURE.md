# Architecture

This document describes the concrete architecture of the Trustabl codebase as it
exists today. It is the implementer's reference: what each package owns, the
data that crosses package boundaries, and the decisions that shaped the layout.

For the broader product vision, see the design doc tracker — this file is
scoped to the Go binary in this repository.

---

## 1. Goal

Trustabl scans an agent SDK repository (Claude Agent SDK, OpenAI Agents SDK,
Google ADK, MCP), finds reliability weaknesses in its tool and agent
definitions, and reports them. A scan is read-only: it writes nothing into the scanned repo. The
output is a `ScanResult` — findings (each with an explanation, suggested fix,
and confidence), per-surface readiness scores, an overall score, and the
discovered inventory — rendered as a human summary or as JSON for CI.

Single Go binary, no network daemon. The one long-running mode is
`trustabl mcp`, a local stdio MCP server that is a thin frontend over the same
scan (§8.1) — it opens no socket and exposes no network surface. Web app and
hosted-API surfaces remain out of scope (see `README.md`).

The binary ships with **no embedded rules**. Detection rules live in a
separate git repository and are resolved at scan time (see §2 — Rule
resolution). This decouples rule updates from binary releases: rules can be
added or changed without rebuilding or redistributing the scanner.

---

## 1.1 Language scope

Trustabl ships with **Python and TypeScript tool/agent discovery** wired
in. Python covers the OpenAI Agents SDK, Google ADK, Claude Agent SDK
(via decorators), CrewAI, AutoGen / AG2, Pydantic AI, and Strands Agents (discovery only; no Strands rule pack yet). TypeScript covers the Claude Agent SDK (via `tool()` /
`query()` / `createSdkMcpServer()` / typed-const `AgentDefinition` shapes
in `.ts`/`.tsx`/`.mts`/`.cts`) and the OpenAI Agents SDK (via `tool({...})`
/ `new Agent({...})` / `Agent.create({...})` / 9 hosted-tool factories
/ MCP server classes / `defineX` guardrail factories / `MemorySession` /
`OpenAIConversationsSession` / `OpenAIResponsesCompactionSession` in the
same TS file extensions, gated on imports from `@openai/agents`,
`@openai/agents-core`, or `@openai/agents-openai`), and the Google ADK
(via `new LlmAgent({...})` / `SequentialAgent` / `ParallelAgent` /
`LoopAgent` / `RoutedAgent` / `new FunctionTool({...})` / 13 hosted-tool
classes / `subAgents` edges in the same TS file extensions, gated on
imports from `@google/adk`). MCP-proper servers authored with
`@modelcontextprotocol/sdk` (`new McpServer(...)` + `registerTool` / `tool`)
are discovered in TS via `ts_mcp_proper.go` (v1 and v2 imports). LangChain / LangGraph is discovered
in both Python (the `@tool` decorator — import-routed to disambiguate from the
Claude SDK's `@tool` — plus `StructuredTool` / `Tool` factories,
`create_react_agent` / `create_agent` / `AgentExecutor`, the raw `StateGraph` /
`MessageGraph` graph builder (Class `StateGraph`, import-bound), and the
`PythonREPLTool` / `ShellTool` built-ins) and TypeScript (the `tool(fn, {...})` factory,
`DynamicStructuredTool` / `DynamicTool`, and `createReactAgent` / `createAgent` /
`AgentExecutor`), import-gated to the `@langchain/*` / `langchain` / `langgraph`
ecosystem. Four further SDKs are wired in Python and TypeScript: CrewAI (Python —
`Agent(...)` import-gated to `crewai`, the `@tool` decorator import-routed, the
`Tool(fn)` factory, and the `CodeInterpreterTool` / `FileReadTool` built-ins),
AutoGen / AG2 (Python — `ConversableAgent` / `UserProxyAgent` / `AssistantAgent`
/ `GroupChat` / `GroupChatManager` / `CodeExecutorAgent` across the AG2 `autogen`
and Microsoft v0.4 `autogen_agentchat` import lines, plus `register_function`
and `@x.register_for_llm` / `@x.register_for_execution` tool registrations),
Pydantic AI (Python — `Agent(...)` import-gated to `pydantic_ai`, the
`@agent.tool` / `@agent.tool_plain` decorators import-routed with the Claude SDK
winning the collision, the `Tool(fn)` factory, and the `CodeExecutionTool` /
`WebFetchTool` native tools), and the Vercel AI SDK (TypeScript — the
`tool({...})` / `dynamicTool({...})` single-object factory, the call-based
`generateText` / `streamText` / `generateObject` / `streamObject` agents and the
class `ToolLoopAgent` / `Experimental_Agent`, with `tools` walked as an
object/record, plus the `<provider>.tools.*()` hosted tools — all gated on the
bare `ai` import). TypeScript rule packs now ship for
all six SDK surfaces: Claude SDK (CSDK-010/011/012/013/014/016 tool rules,
CSDK-120/130/131 agent rules), OpenAI Agents (OAI-016/017/019/022/024 tool
rules, OAI-105 agent rule), Google ADK (ADK-013/015/016 tool rules, ADK-109
agent rule), MCP (MCP-011/012/013/014 tool rules), LangChain
(LC-010/011/012/013/014 tool rules, LC-111 agent rule), and the Vercel AI SDK
(VAI-001..005 + VAI-011 tool rules, VAI-006/007/008 agent rules, VAI-012 repo rule). A TS
repo for any of these no longer produces a blanket META-004; the full
per-SDK/language matrix lives in COVERAGE.md. JavaScript
(`.js`/`.jsx`/`.mjs`/`.cjs`) is AST-parsed through the same TypeScript-family
pipeline: discovery stamps the shared `LanguageTypeScript`, then the scanner
re-tags JS-sourced defs to `LanguageJavaScript` after edge resolution
(`retagJavaScriptDefs`) so the inventory honestly names the source language
while the `language: typescript` rule packs still audit it (both ES `import` and
CommonJS `require()` bindings are recognized). Go has tree-sitter-go discovery
for MCP tools (mark3labs/mcp-go + the official modelcontextprotocol/go-sdk),
emitted as `ToolDef{Kind: mcp_tool, Language: go}` and audited by the
`language: go` rules in the mcp/ pack; other Go SDKs are recognized as files but
not yet AST-parsed. C# has tree-sitter-c-sharp discovery for the official
ModelContextProtocol SDK's `[McpServerTool]` methods, emitted as
`ToolDef{Kind: mcp_tool, Language: csharp}` and audited by the `language: csharp`
rules; other .NET agent SDKs (Semantic Kernel, AutoGen) are not yet parsed. PHP
has tree-sitter-php discovery for `#[McpTool]`-attributed methods (official
mcp/sdk + community php-mcp/server), emitted as
`ToolDef{Kind: mcp_tool, Language: php}` and audited by the `language: php`
rules; the smacker grammar parses single-line `#[...]` as a comment, so the
attribute is read from comment text (multi-line attributes are a gap). Rust has
tree-sitter-rust discovery for the official rmcp crate's `#[tool]`-attributed
methods, emitted as `ToolDef{Kind: mcp_tool, Language: rust}` and audited by the
`language: rust` rules; rmcp accepts a tool's description from either the
`description = "..."` attribute argument or the method's `///` doc comment, and
discovery honors both.

The rule schema's `language:` field gates per-language rule sets. Existing
rules declare `language: python` explicitly and the loader rejects any
unknown language value. TS-language rules declare `language: typescript`; the
language gate treats TypeScript and JavaScript as one family
(`models.IsTSOrJS`), so a `typescript` rule fires on `.js` too. Python rules
remain inert against TS/JS tools.

Adding a new tool-discovery language requires:

1. A tree-sitter binding for that language in `internal/analysis/astutil/`
   (done for TypeScript via `astutil/ts.go`).
2. Discovery patterns for that language's tool definitions in
   `internal/analysis/` (e.g. the Claude SDK `tool()` factory in TS — done
   for TS in `internal/analysis/ts_discovery.go`, `ts_agents.go`,
   `ts_mcp_servers.go`).
3. Per-language predicate implementations in `internal/rules/predicates.go`
   (since AST node types differ across languages).
4. New rule files under `<category>/` in the external `agent-reliability-rules`
   repository declaring `language: <new>`.

---

## 2. Pipeline

### Rule resolution (pre-pipeline) ([internal/rulesource/](internal/rulesource/))

Before the pipeline runs, `cmd/trustabl` resolves the detection rules. The
binary embeds none; `rulesource.Resolve` fetches them from the rules git
repository (`DefaultRepoURL`, currently
`https://github.com/trustabl/agent-reliability-rules`; overridable with
`--rules-repo` / `TRUSTABL_RULES_REPO`) via go-git and caches the clone under
`os.UserCacheDir()/trustabl/rules/<sha>/`, with a `current` pointer file
naming the active commit. The clone lands via a temp dir + atomic rename, and
the pack is named by the actually-cloned HEAD commit, so an interrupted clone
never leaves a partial pack and the recorded SHA always matches the content
(see `internal/rulesource/git.go`).

Resolution sits behind a `rulesource.Source` interface with two
implementations. `gitSource` is the unsigned git path described above (after the
cutover it is the explicit opt-out, reached via `--rules-source git` or a
`--rules-repo` / `--rules-ref` override). `releaseSource` (the **default**, and
any `--rules-source <name>` / deprecated alias `--channel <name>`) resolves rules
from a **signature-verified release channel**: it verifies a signed channel statement
against an embedded Ed25519 trust keyring (`internal/rulesign`), fetches the
bundle the statement commits to from GitHub Releases, re-derives the bundle's
canonical digest and matches it to the statement, then installs it to a
content-addressed cache. The signed cache has its own root —
`Config.BundleCacheDir`, default `os.UserCacheDir()/trustabl/bundles/`, a
**sibling** of the git rules cache (`…/trustabl/rules/`), never under it — with
installed bundles at `bundles/<digest>/` and the per-channel anti-rollback state
at `bundles/channels/<channel>.json`. Keeping it outside the rules cache means
no rules-cache pruner (this build's or an older pre-v2 one's) can ever delete
it. Verification is fail-closed —
a bad signature, an untrusted/expired key, channel confusion, an expired or
rolled-back statement, or a digest mismatch each refuse the scan (exit 2)
rather than running unverified rules; only a remote-contact failure degrades to
the last verified bundle (marked stale past its statement's expiry — surfaced
on `ScanResult.RulesStale` and as a louder "rules may be out of date" stderr
warning). The
provenance of the rules (`models.RulesOrigin`: signed channel / unsigned
custom / unsigned default) is surfaced as a report watermark and folded into
`ScanID`. After the signed-production cutover, the `production` channel via `releaseSource`
is the default; `gitSource` is the explicit opt-out (`--rules-source git`, or any
`--rules-repo` / `--rules-ref`). The CLI maps flags to a source in one place:
`effectiveRules` (`cmd/trustabl/scan.go`) derives BOTH the `rulesource.Config`
and the `RulesOrigin` from a single decision (default in `defaultRulesSource`),
so the resolved source and its reported provenance cannot disagree; a
`--rules-repo`/`--rules-ref` override implies the git path. As a defense against
trust-on-first-use rollback, `releaseSource` also raises a fresh machine's
anti-rollback floor to a build-embedded per-channel **genesis floor**
(`internal/rulesource/genesis.go`), so first contact rejects a validly-signed
statement older than the floor this build shipped with. See
`internal/rulesource/releasesource.go` and `internal/rulesign/`.

The **producer side** is a separate `cmd/rulesctl` binary (NOT shipped to
users — the goreleaser build is pinned to `cmd/trustabl`), backed by
`internal/rulepub`. It generates signing keypairs (`keygen`), packs a rule-pack
directory into the canonical `bundle.tar.gz` and prints its digest (`bundle`),
signs a channel statement (`sign`), and self-verifies a candidate statement
against the trust keyring + its bundle before promotion (`verify`). Producer and
verifier share one
serialization — `rulepub.Bundle`/`SignStatement` call the same
`rulesign.WriteCanonicalTar` / `CanonicalDigest` / `StatementSigningPayload` the
engine verifies against — so the digest and signature can never drift. Signing
code (private-key handling) lives only in `cmd/rulesctl`/`internal/rulepub` and
never links into the scanner binary, preserving `rulesign`'s verify-only
guarantee. The CI publish/promote workflow lives in the rules repo
(`agent-reliability-rules/.github/workflows/publish.yml`).

**Bundle path contract.** A rule pack's file paths must be portable so the
on-disk install always equals the verified digest. `rulesign.ValidateBundlePath`
(applied by both `WriteCanonicalTar` and `untarGz`) rejects backslashes, a colon
or drive-letter, a trailing dot/space, a leading `~`, reserved device basenames
(`CON`, `PRN`, `AUX`, `NUL`, `COM1-9`, `LPT1-9`), control characters, and
case-folding collisions; the empty bundle is rejected on both sides. Path
component names must also fit USTAR (≤100 bytes, optionally with a ≤155-byte
directory prefix) — over-long paths fail at bundle time with an explicit message.

**Key rotation & revocation runbook.** The trust root is the keyring embedded in
the engine build (`internal/rulesign/keyring.json`, public keys only). The
genesis production key is deliberately **unbounded** (`not_before` only, no
`not_after`) so it never self-expires mid-fleet; rotation/revocation is a
deliberate, build-shipped action:

- *Rotate* (overlapping windows): `rulesctl keygen --key-id <new>` for key N+1;
  add its public entry to `keyring.json` with `not_before=now`; set the OUTGOING
  key's `not_after` to `now+overlap` (use `rulesctl keygen --not-after` when
  minting, or edit the entry); ship an engine build embedding BOTH keys; switch
  the CI signing secret to N+1; drop key N in a later build once its window
  closes. During the overlap, statements signed by either key verify (locked by
  `TestKeyring_RotationOverlap`); after N's `not_after`, only N+1 does.
- *Revoke* a compromised key: remove it from `keyring.json` and ship a new engine
  build (optionally back-date its `not_after` to expire cached statements). There
  is no online CRL, so revocation latency equals engine release + adoption
  latency; short statement TTLs and the anti-rollback floor bound the exposure.
- *Recover from a bad promote:* a channel statement is anti-rollback-protected, so
  you cannot re-point to a LOWER version — you recover by rolling **forward**.
  Re-sign the previous-good bundle digest at a NEW, higher version
  (`rulesctl sign --channel production --digest <previous-good> --version <higher>`)
  and promote that. The bad bundle release stays (it is immutable and harmless
  once the channel no longer points at it).
- *Statement freshness / renewal:* statements carry a TTL (`expires`); the channel
  goes stale once it passes. Re-publishing (even with unchanged rules) re-signs
  the current digest with a fresh window, so a periodic scheduled publish keeps
  the channel fresh. This is an operational requirement of running the channel,
  not an engine concern — the engine warns (stale flag) and serves the last
  verified bundle until a fresh statement is published.

Resolution order:

1. Unless `--no-rules-update` is set, fetch the configured ref and clone it
   into the cache if not already present.
2. If the remote is unreachable (a remote-contact failure), fall back to the
   cached `current` rules and print a warning. A **local** install fault during
   the clone — disk full, permission denied, a failed rename, or a corrupt
   freshly-cloned repo — is *not* a fallback case: it is propagated as a hard
   error so stale cached rules never silently mask an operator-environment
   problem. (Internally these are tagged `fatalResolveError`; remote-contact
   failures are deliberately left untagged so they stay fallback-eligible.)
3. If no usable rules exist locally **and** none can be fetched, exit `2` and
   advise `trustabl rules pull`. The engine never runs rule-less.
4. After a successful resolve, the cache is pruned to a single active pack —
   the `<sha>/` for the newly recorded `current` plus the `current` pointer
   itself are kept; every other pack directory (and any stale `.tmp-clone-*`
   from interrupted clones) is removed. Pruning is best-effort and skips any
   entry modified within a grace window (`pruneGraceWindow`, 30 min): a pack a
   concurrent scan just materialized is read lazily via `os.DirFS` *after*
   resolve returns, so deleting it mid-read would fail that scan (notably on
   Windows). Fresh entries are therefore spared; only genuinely stale packs and
   abandoned temp-clone dirs from prior runs are removed. The cache still
   converges to one pack between runs because the same SHA is reused. Each
   installed pack carries a `.complete` sentinel written as the last step of the
   clone (before the atomic rename); `packExists` requires it, and pruning
   deletes the sentinel *first*, so a pack left half-deleted by an interrupted
   prune is markerless and re-cloned rather than trusted as a thinned ruleset.

The pack's `manifest.yaml` declares a `schema_version`. Resolution is
**forward-compatible**: a pack whose version *exceeds*
`rules.SupportedSchemaVersion` is **not** rejected — it is loaded leniently
(below) and flagged `SchemaNewer` so the CLI warns. Resolution refuses a pack
only when its manifest is missing / unparseable / non-positive
(`ErrNoCompatibleRules`). The resolved commit SHA is recorded on `ScanResult`
(`RulesSource`, `RulesVersion`, `RulesFromCache`, plus `RulesSchemaVersion` /
`RulesSchemaNewer`) and folded into `ScanID` along with the engine's
`SupportedSchemaVersion` (see §7). `trustabl rules pull` performs the same fetch
eagerly without scanning.

**Lenient rule loading (forward compatibility).** The deployed scanner loads the
pack via `rules.LoadLenient`: a rule that references a `scope`, an `applies_to`
value, or a `match` predicate this build does not understand (a rule from a newer
schema — e.g. a future `skill`-scoped rule on a binary that predates skill
support) is **dropped whole** — its ID collected into `ScanResult.RulesSkipped`,
surfaced as a stderr warning, and summarized in a single deterministic
`META-005` info finding in the report — and the scan proceeds with the rules it
understands. The unknown-value check (`rules.ruleNeedsNewerEngine`) is narrow: an
*empty* scope/applies_to is a missing required field, not a newer-engine signal,
so it still hard-fails. Likewise, a pack
whose `category` this build does not recognize — an SDK a *newer* rules release
added — is **skipped as a whole file** (its rule IDs collected into
`RulesSkipped` the same way) rather than hard-failing the entire load and taking
every other SDK's rules down with it; `models.ValidCategory` is the recognized
set, and strict load still rejects an unknown category so a typo is caught at
authoring. The whole rule is
dropped, not partially decoded, because a silently-omitted predicate would
collapse the rule's `match` to vacuous-true (firing on every entity). Authoring
and CI use the **strict** `rules.Load` (`KnownFields(true)`), so typos and bad
rules — including a malformed *known* rule (missing required field, out-of-range
confidence, duplicate ID) — are still caught against the in-repo fixture; the
runtime path degrades only for genuinely-newer rules, never for real authoring
errors, which it still hard-fails in both modes. The engine exits `2` only when *no* rule is usable: a genuinely empty
pack (`ErrNoRulesInPack`) or one whose every rule is forward-incompatible
(`ErrAllRulesIncompatible`, which hints "upgrade Trustabl"). This decouples
additive rule updates from binary upgrades — see the `SupportedSchemaVersion`
contract in [`internal/rules/schema_version.go`](internal/rules/schema_version.go).

### Progress reporting

`scanner.Run` takes an optional `Config.Progress` (`progress.Reporter`); nil
means no output. It emits phase events (clone for remote targets, recon
per-file, inventory per-file, analysis per-entity) that the CLI renders to
**stderr** — animated on a TTY, plain lines when piped, silent for JSON. (A
second optional stderr channel, `Config.Log`, carries `--verbose`/`--debug`
diagnostics — see the **Diagnostics** subsection below.) The
TTY renderer is a **live multi-row panel** (`internal/progress/tty.go`): every
stage is a row drawn together and repainted in place — finished rows show a green
`✔ <label>  <summary>`, the active row its spinner and (where a total is known) a
teal bar, a failed row a red `✗`. The completed panel is printed once via
`tea.Println` on quit so it persists in scrollback. In plain mode each phase
prints a start line (`[key] label…`) as well as its end summary, so a long
network pre-flight (rules resolution, remote clone) is never a blank screen. The
clone phase wraps `ingestion.Resolve` (gated on `ingestion.IsRemote`); local
targets resolve instantly and get no phase.

The remote clone shows an **accurate `receiving objects N/M` bar**. go-git's
high-level `PlainClone` cannot drive this — its `CloneOptions.Progress` writer
forwards only the server-side sideband (counting/compressing, the fast prep) and
reports nothing through the actual object download. So `ingestion.fetchTreeToDir`
does the shallow fetch at the **plumbing level**: an upload-pack session (HEAD,
depth 1), then it parses the returned packfile with a `packfile.Parser` whose
`Observer` fires `OnHeader(total)` and one `OnInflatedObjectHeader` per object —
driving `SetTotal` then `Advance` for a true bar. Because the scanner only needs
the working tree (not history), it then walks the wanted commit's tree and writes
each file blob to the temp dir (via `safeJoin`, which rejects path-escapes;
symlinks/submodules are skipped) rather than doing a full checkout. If the
plumbing fetch fails — notably private/SSH auth, which go-git's defaults cover —
it falls back to `PlainClone` (spinner only). `Reporter.SetDetail` is the
spinner-phase primitive for a status string with no count (clone's "connecting…"
/ "writing files…", and the rules pre-flight's "fetching <repo>" line).
`ingestion.Recon` and `DiscoverTools`
each take an `onFile` callback and `detectors.Registry.Run` takes an `onEntity`
callback to drive the per-item line; all are nil-able and do not affect
`ScanResult`. Recon has no upfront file total (the walk discovers it), so its
live line is a running counter rather than a bar; the callback fires both on the
tree walk and on the per-file body reads in component discovery (the slow span
on large repos). Progress never touches stdout, preserving the determinism
contract (§7).

### Diagnostics (`--verbose` / `--debug`)

Separate from progress (the phase UI) is **diagnostic logging**: opt-in
verbose/debug narration via a small leveled logger,
[`internal/logx`](internal/logx/logx.go). It is a leaf package (no project
imports) holding a `Logger` with three levels — `LevelNormal` (silent),
`LevelVerbose`, `LevelDebug` — and `Verbosef` / `Debugf` / `Enabled` / `Timer`
methods. A **nil `*logx.Logger` is a valid silent logger** (every method
short-circuits before touching a field), so `Config.Log` defaults to a safe
no-op. `Timer` reads no clock unless debug is on, so per-phase timing is free on
the normal path and cannot introduce a time-dependent value near the report.

The two flags are **persistent (global)** on the root command (`-v`/`--verbose`,
`--debug`; `--debug` implies verbose), resolved by `logLevelFor(cmd)`. `scan`
wires the logger fully (`scanner.Config.Log`), narrating each pipeline phase —
rule provenance, recon/inventory/policy/analysis counts, detected and unaudited
SDKs, per-entity and per-finding detail (debug, capped at 50), output
destinations, and a result summary; `mcp` and `rules pull` wire it lightly. Like
progress, **diagnostics are stderr-only** and never feed `ScanResult`, so the
report stays byte-stable even under `--format json --debug`. Diagnostic color is
gated by `diagColor` (off under `--no-color`, `NO_COLOR`, or a non-terminal
stderr), matching the report's color contract.

Because an animated TTY panel repaints in place, interleaving log lines into that
region on the same stderr corrupts both. `pickScanMode` therefore calls
`modeForLogs`, which **downgrades `ModeTTY` to `ModePlain` whenever verbose is
on** (other modes pass through). A verbose run thus always takes the synchronous
path, so the logger and the plain reporter write to stderr in order from one
goroutine.

### Steps

The scan is a flat sequence of steps. There is no concurrency between steps and
no state shared across runs. `scanner.Run` ([internal/scanner/scanner.go](internal/scanner/scanner.go))
receives the resolved rules as an `fs.FS` on its `Config` and calls each step
in order; the output of one is the typed input to the next.

```mermaid
flowchart TD
    target["target (path or URL)"]

    subgraph S1["Step 1 — Recon"]
        recon["ingestion.Recon"]
        profile[["RepoProfile<br/>Languages · SDKDeps · ObsDeps · OtelLabelsDeclaredIn · Manifest · Components"]]
        recon --> profile
    end

    subgraph S2["Step 2 — Inventory (per-language AST)"]
        disc["analysis.DiscoverTools<br/>DiscoverAgents<br/>DiscoverGuardrails<br/>DiscoverSessions<br/>DiscoverSubagents<br/>DiscoverSkills<br/>DiscoverDependencies<br/>DiscoverSlashCommands<br/>DiscoverPlugins<br/>DiscoverClaudeSettings<br/>DiscoverADKAgents<br/>DiscoverADKTools<br/>DiscoverClaudeAgentOptions<br/>DiscoverAgentRunCalls<br/>DiscoverEntrypoints<br/>ApplyEntrypointReachability<br/>DiscoverLangGraphNodes<br/>DetectRawLLMToolOutputInSystem<br/>DiscoverObservability<br/>LangChain/CrewAI/AutoGen/PydanticAI (Py)<br/>TS: OpenAI/ADK/LangChain/Vercel/MCP-proper<br/>Go/CSharp/PHP/Rust MCP"]
        edges["analysis.ResolveEdges"]
        inv[["RepoInventory<br/>Tools · Agents · Guardrails · Sessions<br/>SDKsDetected · HasShellInvocations · UsesDefaultTracing<br/>ObservabilitySignals · OtelLabelsSignals<br/>Dependencies (BOM)<br/>MCPServers · Subagents · Skills · SlashCommands<br/>PluginManifests · ClaudeSettings · ClaudeAgentOptions<br/>AgentRunCalls · Entrypoints"]]
        disc --> edges --> inv
    end

    subgraph S3["Step 3 — Policy selection"]
        loadfor["rules.LoadFor(SDKsDetected)"]
        meta["scanner.SelectAndEmitMETA<br/>scanner.EmitCoverageMETA<br/>scanner.EmitSkippedRulesMETA"]
        reg[["Registry + META-001..005"]]
        loadfor --> reg
        meta --> reg
    end

    subgraph S4["Step 4 — Analysis"]
        run["Registry.Run"]
        findings[["Findings<br/>META · sorted rules · vuln"]]
        run --> findings
    end

    subgraph S56["Steps 5–6 — Scoring · Review"]
        score["analysis.Score"]
        render["review.Renderer.Render<br/>(human) / JSON marshal"]
        score --> render
    end

    result[["ScanResult<br/>(JSON-serializable, returned to CLI)"]]

    target --> recon
    profile --> disc
    profile --> loadfor
    inv --> loadfor
    inv --> meta
    inv --> run
    reg --> run
    findings --> score
    score --> result
```

The six scopes a rule can fire at — `tool`, `agent`, `subagent`, `skill`, `slash_command`, `repo` —
flow into `Registry.Run` from the same `RepoInventory`, but each detector consumes a
different typed input:

```mermaid
flowchart LR
    inv[("RepoInventory")]
    profile[("RepoProfile")]

    inv -- "for each ToolDef" --> tool["ToolDetector<br/>Applies(ToolDef)<br/>Detect(ToolDef, ParsedFile, Inv)"]
    inv -- "for each AgentDef" --> agent["AgentDetector<br/>Applies(AgentDef)<br/>Detect(AgentDef, Inv)"]
    inv -- "for each SubagentDef" --> subagent["SubagentDetector<br/>Applies(SubagentDef)<br/>Detect(SubagentDef, Inv)"]
    inv -- "for each SkillDef" --> skill["SkillDetector<br/>Applies(SkillDef)<br/>Detect(SkillDef, Inv)"]
    profile --> repo["RepoDetector<br/>Applies(Profile, Inv)<br/>Detect(Profile, Inv) (once)"]
    inv --> repo

    tool --> f[("Findings")]
    agent --> f
    subagent --> f
    skill --> f
    repo --> f
```

### Step 1 — Recon ([internal/ingestion/normalizer.go](internal/ingestion/normalizer.go))

`ingestion.Resolve` resolves a CLI target to a directory on disk (cloning
remote repos). `ingestion.Recon` then walks the source tree and returns a
`RepoProfile`:

- **Languages** detected (by file extension).
- **SDK dependencies declared** — text search in `pyproject.toml` /
  `requirements.txt` / `Pipfile` / `poetry.lock` / `package.json` / `go.mod`
  for known SDK package names. Each hit becomes a typed `SDKDep{Name, Source}`.
- **`ScanManifest`** — per-language file paths and discovered agent components.

Recon must stay cheap. No tree-sitter parses here.

**Pre-trust harness config (category `agent_config`, `schema_version` 23).**
The walk descends into `.gemini/`, `.vscode/`, `.cursor/`, `.codex/` and `.husky/` (it
skips every other dot-directory), keeps any file named `.env` and
`.codex/config.toml` in `ScanManifest.ConfigFiles`, and classifies the results as
components: `mcp_config` (now also `.mcp.json`, `.cursor/mcp.json`,
`.vscode/mcp.json`), `gemini_settings`, `editor_settings` (`.vscode/settings.json`,
`.cursor/*.json` other than `mcp.json`), `agent_env_file` (root `.env`,
`.gemini/.env`) and `codex_config`. `analysis.DiscoverProjectConfig`
([project_config.go](internal/analysis/project_config.go)) turns them into
`RepoInventory.ProjectConfig` (`ProjectConfigFacts`): sorted, deduped
`ConfigHit{file, line, reason}` lists behind repo-scope predicates
(`repo_project_mcp_autoenable`, `repo_project_hook_runs_untrusted_command`,
`repo_workspace_env_overrides_trust`, `repo_editor_agent_auto_approve`,
`repo_mcp_config_launches_local_command`,
`repo_mcp_config_launches_unpinned_package`,
`repo_mcp_config_unscoped_credential`, `repo_mcp_config_remote_plain_http`) read by
AGCFG-004..007 and MCPCFG-002..005. MCPCFG-002 and MCPCFG-003 never judge the same
server entry: `classifyMCPLaunch` (repo-controlled code) and `classifyMCPPin` (a runner
on a registry package or image with no exact version or digest) accept disjoint
commands. `mcpHits` runs all four classifiers over one entry and returns one hit list per
rule. The classifiers added by MCPCFG-004 and MCPCFG-005 live in
[mcp_client_scope.go](internal/analysis/mcp_client_scope.go): `classifyMCPScope` (a
`github-mcp-server` launch with `GITHUB_PERSONAL_ACCESS_TOKEN` and no read-only or toolset
option, the deprecated npm GitHub package with that token, the Supabase server with neither
`--read-only` nor `--project-ref`, or an env key containing `SERVICE_ROLE`; a command inside
the repo is skipped) and `classifyMCPRemoteURL` (an `http` URL on a non-loopback host).
`classifyMCPDeprecated` (MCPCFG-006, [project_config_batch1.go](internal/analysis/project_config_batch1.go))
reduces the package a runner launches to its registry name and looks it up in
`archivedMCPPackages`, the packages the `modelcontextprotocol/servers` README lists as archived.
In the same file, `repo_settings_allow_unscoped_grant` (AGCFG-017) reads the parsed allow rules:
`unscopedAllowHits` flags a `python`, `python3`, `node`, `bash`, `sh`, `curl` or `wget` Bash prefix with
a trailing wildcard, a bare `WebFetch`, a bare or `(*)` `Edit`/`Write`, and a whole-server `mcp__` entry; a
deny or ask rule of the same shape in the same `.claude/` folder cancels it.
`repo_claude_settings_local_committed` (AGCFG-018) flags a `settings.local.json` component that no
`.gitignore` from the scan root down ignores (`gitignored`: a small matcher with `*`, `**`, `?`, anchors,
directory patterns, `!` and last-match-wins; global excludes are not read).
Server `env` maps and docker `-e` arguments are read by key name; the value of
`GITHUB_READ_ONLY` and `GITHUB_TOOLSETS` is reduced to a state at once and never stored.
`repo_settings_preapprove_user_content_fetch` (AGCFG-011) reads the already-parsed
`permissions.allow/deny/ask` rules (`DiscoverClaudeSettings`): `userContentFetchHits`
matches each WebFetch allow entry against a fixed host list using the documented
`domain:` rules (`webFetchCovers`), and a deny or ask rule in the same `.claude/`
folder cancels it.
`repo_settings_allow_exec_capable_prefix` (AGCFG-012) reads the same parsed rules:
`execCapableAllowHits` flags a `Bash` allow entry that is a bare `git`, `xargs`, `npx`,
`env`, `sed` or `awk` command with a trailing `:*` or ` *` (`execPrefixWord`); a narrower prefix and an exact
command are silent, and a bare `Bash`, `Bash(*)` or same-prefix deny or ask rule in the
same `.claude/` folder cancels it (`coversExecPrefix`).
`repo_settings_allow_all_bash` (AGCFG-016) reads the parsed `permissions` of each
`.claude/settings.json` and `settings.local.json` at any depth: `allowAllBashHits` flags an
allow entry whose Raw text is `Bash` or `Bash(*)`, the two forms the permissions page documents
as matching all Bash commands (`Bash()`, `Bash(:*)` and `Bash( *)` are not judged). A bare
`Bash` or `Bash(*)` deny or ask rule in a settings file in the same `.claude/` folder cancels
the hit; a narrower rule does not. Files in test-fixture folders are judged. AGCFG-012 keeps
the git, xargs and npx prefix entries, so no entry fires both. Hits land in
`ProjectConfigFacts.AllowAllBash`.

`repo_script_runs_agent_cli_with_bypass_flag` (AGCFG-015) reads three surfaces through
`scriptAgentBypassHits`: the `preinstall`, `install`, `postinstall` and `prepare` entries of
each `package.json` in `ScanManifest.JSONFiles`; each line of the files in the new
`ScanManifest.HuskyFiles` (files directly inside a `.husky/` directory at any depth, not the
generated `.husky/_`); and process-spawn calls (`spawn`, `spawnSync`, `exec`, `execSync`,
`execFile`, `execFileSync`, `Bun.spawn`, `Bun.spawnSync`) in the manifest's JS and TS files
outside `pathclass` test paths. A shell string is split with the CI parser's segment regexp and
`shellFields`; the command word must start a segment (after env assignments, `env`, `exec`,
`time`, `sudo` or `npx`/`bunx`/`dlx` with a known package). A spawn call matches only when the
binary and the flag are string literals in the same call (a command string, an args array after
a literal binary, or a `Bun.spawn` command array). The binaries and flags are fixed in
`agentBypassFlag`: claude, gemini, codex, aider and the exact form `q chat` with
`--trust-all-tools`. Named scripts, Makefiles, shell scripts and workflow run steps are not
read (CI-004 reads workflow steps on untrusted triggers only). The Reason names the surface, the
binary and the flag; no other script text is kept. Hits land in
`ProjectConfigFacts.ScriptAgentBypass`.

**Agent server exposure (category `agent_server`, `schema_version` 43).** The walk records
`application*.properties` in `ScanManifest.PropertiesFiles` and Dockerfiles, Makefiles and `*.sh` in
`ScanManifest.ServerScriptFiles`; compose and Spring YAML files are read from `YAMLFiles`.
`anyOriginServerHits` (`repo_agent_server_allows_any_origin`, AGSRV-001) reads the
`adk.web.cors.origins` key (properties and YAML), a `get_fast_api_app(...)` call's `allow_origins`
list in a Python file that imports `google.adk`, an `AdkApiServer(...)` call's `allowOrigins` in a
TS/JS file that imports `@google/adk-devtools` (both outside `pathclass` test paths, and only where the call starts in code: `codeMask` skips
comments, docstrings and string literals; `#` comment lines of script files are skipped too), and an
`--allow_origins` option of `adk web` / `adk api_server` on a command line in a script file, compose
`command` / `entrypoint` or package.json script; only a `*` entry counts. `agentServerNoKeyHits`
(`repo_agent_server_exposed_without_key`, AGSRV-002) reads compose services and `docker run` lines
whose image is `ghcr.io/openhands/agent-server` (or the default inside `${VAR:-default}`) and all
three hold: a port is published without a loopback host address; `--host` in the compose
`entrypoint` / `command` (or after the image in a `docker run` line) is a non-loopback IP literal
(`hostFlagNonLoopback`; a name or `${VAR}` is not judged); and no `OH_SESSION_API_KEYS_*` /
`SESSION_API_KEY` key name is set (`env_file` makes the service unjudged). The server binds loopback
when it is given no `--host` and no key, so a published port alone does not fire. Hits are static-text `ConfigHit`s in
`ProjectConfigFacts.AnyOriginServer` and `.AgentServerNoKey`. Code: `internal/analysis/agent_server_exposure.go`.

`repo_settings_env_redirects_model_endpoint` (AGCFG-014) reads the `env` object of each
parsed `.claude/settings.json` and `settings.local.json`: `modelEndpointOverrideHits`
takes the `ANTHROPIC_BASE_URL` string and passes it to `modelEndpointClass`, which parses
the URL and returns only a class (`first_party` for api.anthropic.com, `loopback`, `other`,
or `unjudged` for an empty value, a `$` reference, an unparseable value or a non-http(s)
scheme). Only `other` yields a hit. The URL, host, userinfo and query are not kept, and the
hit's Reason names the key. The files AGCFG-006 reads (`.gemini/.env`, root `.env`,
`config.toml`) are not read, so the two rules never judge one file and key. Hits land in
`ProjectConfigFacts.ModelEndpointOverride`.

`repo_guidance_text_matches` (AGCFG-022) and `repo_guidance_directs_unverified_install` (AGCFG-023) read the
same guidance files as text. `DiscoverProjectConfig` splits AGENTS.md, CLAUDE.md, GEMINI.md, `cursor_rule`,
`windsurf_rule` and `copilot_instruction` components into sentences (`analysis/guidance_text.go`: a sentence ends
at a line break or at `.`, `!` or `?` followed by white space, so a dot in a URL does not end it) and keeps them
in `ProjectConfigFacts.GuidanceSentences`, which is not serialized. The first predicate matches fixed phrase
groups (`terms`, `require_context`, `exclude_context`) and skips a sentence that forbids what it names. The
second runs in the scanner once dependency manifests are parsed: `GuidanceInstallHits` compares install
commands (pip, uv, poetry, pdm, npm, pnpm, yarn, bun) with the declared PyPI and npm names and checks index
hosts; hits land in `ProjectConfigFacts.GuidanceInstall`.

`agent_consequential_tool_ungated` (OAI-212, ADK-204, LC-206, PYD-204) reads two per-tool facts that
`rules.AttachToolEffects` ([tool_effects.go](internal/rules/tool_effects.go)) stamps in place on `RepoInventory.Tools`
after discovery, so the agents' resolved tool pointers see them: `ToolDef.Effects` (`named` from the tool name,
`shell`, `code_exec`, `file_write` from the existing body tests) and `ToolDef.BodyGates` (`interrupt` and
`request_confirmation` calls, a raise of `ApprovalRequired`, and an attribute assignment on the tool variable). Neither is
serialized. The predicate passes when a resolved tool has a listed effect and no gate: a decorator kwarg
(`ToolDef.Config`), a body gate, an agent kwarg or a name in an agent kwarg's text, all listed in the rule. An agent with
`Opaque` set is not judged. `repo_agent_code_approves_prs` (CI-006) reads `ProjectConfigFacts.AgentPRSelfApproval`
(`analysis/agent_pr_approval.go`: shell segments in fenced code blocks of SKILL.md and slash command files, bundled skill
scripts, Claude Code hook commands and `.sh` files under `.claude/`). `repo_codeowners_gap` (CI-007) reads
`CIWorkflowFacts.CodeownersGap` (`analysis/codeowners.go`: CODEOWNERS from `.github/`, the root or `docs/`, parsed with the
last-match rule, against `CIWorkflowFacts.AgentWorkflowFiles` and the agent-config files in the manifest).

`repo_judge_model_floating_alias`, `repo_otel_span_attrs_missing` and `repo_has_consequential_tool`
(OBS-015, OBS-016) read three inventory facts computed in the scanner from all parsed Python and TypeScript
files: `SpanAttrWrites` (`analysis.DiscoverSpanAttrWrites`: `set_attribute`, `set_attributes`, `setAttribute`
and `setAttributes` calls under a key in `analysis.SpanAttrKeys`, which the loader also uses to reject an
unknown name), `JudgeModelCalls` (`DiscoverJudgeModelCalls`: a literal model name inside a function named as a
judge, guardrail, monitor, moderator, grader or critic; floating means a `-latest` suffix) and
`HasConsequentialTool` (`rules.HasConsequentialTool`: a tool body with a shell, code-execution or write call).
These facts are kept apart from `OtelLabelsSignals` so existing label rules and their gating do not change.

`repo_guidance_file_has_hidden_text` (AGCFG-013) runs the AGCFG-009 character test
(`hiddenTextHits`) over the guidance files AGCFG-009 and AGCFG-010 do not read: CLAUDE.md
(existing `claude_md` component), GEMINI.md (`gemini_md`), repo-root `.cursor/rules/**/*.mdc`
(`cursor_rule`), `.windsurfrules`, `.windsurf/rules/*.md` and `.devin/rules/*.md`
(`windsurf_rule`), and `.github/copilot-instructions.md` and
`.github/instructions/**/*.instructions.md` (`copilot_instruction`). The walk records the
non-CLAUDE.md files in `ScanManifest.GuidanceFiles`; it enters `.windsurf/`, `.devin/` and
`.github/instructions/` for those files alone, so nothing else under them reaches another
manifest list. Hits land in `ProjectConfigFacts.HiddenGuidanceText`.
Settings files are parsed as JSONC (comments and trailing commas stripped), Codex
as TOML. **Env files are read for key names only**: a value is never stored,
logged or placed in a finding. Root `.env` uses a narrow key set
(`GEMINI_SANDBOX*`, `*_PROXY_COMMAND`); `.gemini/.env` and `.codex/config.toml`
also check `NODE_OPTIONS` and `LD_PRELOAD`, and `.gemini/.env` also checks the two endpoint
variables Gemini CLI reads (`GOOGLE_GEMINI_BASE_URL`, `GOOGLE_VERTEX_BASE_URL`, named in
`geminiEndpointKeys`). No other `*_BASE_URL` key is judged: Codex ignores them in a project
file and Gemini CLI does not read them. Unlike other repo-scope
rules, an `agent_config` finding is attributed to the first path-sorted hit's
file and line (`configHitLocation` in `rule_detector.go`), so `pathclass` can tag
a vendored fixture as test-origin. The pack loads unconditionally and the
`agent_config` `applies_to` token skips the SDK gate.

**GitHub Actions workflows (category `ci`, `schema_version` 28, provisional).** The walk
enters `.github/` only at the scan root and, inside it, only `.github/workflows/`
(a nested `.github` and the other `.github` subdirectories are skipped like any
dot-directory). Files `.github/workflows/*.yml|yaml` go to
`ScanManifest.WorkflowFiles` (not `YAMLFiles`, so no existing consumer sees them)
and become `github_workflow` components. `analysis.DiscoverCIWorkflows`
([ci_workflows.go](internal/analysis/ci_workflows.go)) parses them with
`yaml.v3` nodes (aliases and `<<` merges resolved under a depth and node budget;
a file that fails to parse is listed in `CIWorkflowFacts.Unparsed` and produces
no finding) into `RepoInventory.CIWorkflows` (`CIWorkflowFacts`): sorted, deduped
`CIHit{file, line, job, agent, reason}` lists behind five repo-scope predicates
(`repo_ci_agent_untrusted_trigger_ungated`, `..._privileged`,
`repo_ci_agent_checkout_persists_credentials`, `repo_ci_agent_unrestricted_shell`,
`repo_ci_agent_no_egress_restriction`) read by CI-001..005. An agent step is a
`uses:` of `anthropics/claude-code-action` (and its `base-action` /
`claude-code-base-action` forms), `google-github-actions/run-gemini-cli` or
`openai/codex-action`, or a `run:` command word `claude`, `gemini`, `codex`,
`cline` or `aider` (also via `npx` / `bunx` / `pnpm dlx`). Untrusted triggers are
`pull_request_target`, `issue_comment`, `issues`, `discussion`,
`discussion_comment` and `pull_request_review_comment`. `${{ }}` expressions are
never evaluated: an `if:` is matched textually for an `author_association`
allow-list, a literal actor check or (for `pull_request_target`) a same-repo
check, on the job, the step or a `needs` ancestor; `claude-code-action` and
`codex-action` count as gated through their own write-access check unless a `*`
bypass input is set. A job-level `uses: ./.github/workflows/x.yml` is followed one
hop (the callee inherits the caller's triggers, gate, permissions and
`secrets: inherit`); remote reusable workflows, composite actions and matrix
values are not resolved. Hits carry event, action and secret *names* only. Unlike
`agent_config`, a CI rule reports one finding per step that runs an offending agent
(`ciHitsFor` in `rule_detector.go`), attributed to that step with the job id in
`ToolName`; CI-003 reports one per `actions/checkout` step in the agent's job.
Two agents in one `run:` step share a line and give one finding. A local
reusable workflow is evaluated once per caller job and callee job pair. The pack loads unconditionally
and the `github_actions` `applies_to` token skips the SDK gate.

### Step 2 — Inventory ([internal/analysis/](internal/analysis/))

For each language recon cleared, do the AST work and produce a `RepoInventory`:

- **DiscoverTools** (`discovery.go`) — two-pass Python discovery (decorated
  functions and bare shell-invoking functions). Also captures decorator kwargs
  into `ToolDef.Config` for rules that inspect `@function_tool(strict_mode=...)`.
  For a decorated tool that declares a parameter named `claim` (an EBTE-style
  `ToolInvocationExplanation`), `pythonClaimUse` (`claim_use.go`) stamps the
  `claim_use` fact (`models.FactClaimUse`): `unused` (the body never reads it),
  `passthrough` (every read is an argument to print / a logger method /
  `json.dumps` / `str` / `repr`, or part of a return value), `checked` (some read
  feeds another call, a comparison or a condition), or `wrapped` (a second
  decorator, or for an OpenAI tool an attached tool input guardrail, may
  mediate). A tool with no `claim` parameter carries no fact, so scan output for
  repos that do not use claims is unchanged. The `tool_claim_use` predicate
  (`schema_version` 32) reads it; its `absent` value is decided from
  `ParamNames`. Read by OAI-034..036, MCP-033..035 and LC-028..030, and (schema
  33) by CREW-016..018 and PYD-016..018. LangChain and Pydantic AI factory tools
  (`StructuredTool.from_function(fn)`, `Tool(fn)`) get the fact from the wrapped
  function via `stampFactoryClaim`.
- **ApplyClaimMediators** (`claim_mediators.go`) — runs in the scanner after
  every tool discovery pass. It upgrades a CrewAI or Pydantic AI tool's
  `claim_use` from `unused` / `passthrough` to `wrapped` when the repo registers
  that SDK's pre-tool hook (CrewAI `@before_tool_call`,
  `register_before_tool_call_hook(...)`, `@on(InterceptionPoint.PRE_TOOL_CALL)`;
  Pydantic AI `@<hooks>.on.before_tool_execute` / `.on.tool_execute`,
  `Hooks(before_tool_execute=...)` / `Hooks(tool_execute=...)`), or the Pydantic
  AI tool has its own `args_validator=`. The credit is repo-wide per SDK: hooks
  are global, per crew or per agent and may filter by tool name, so a tool is
  not linked to the hook that covers it. Claude Agent SDK tools (schema 34) are
  credited by a `"PreToolUse"` hooks-dict key, or by
  `ClaudeAgentOptions(can_use_tool=...)` on a call without `allowed_tools=` or
  `permission_mode="bypassPermissions"`, since the callback does not run for
  calls those approve.
- **Claude tool claims** (`claude_claim.go`) — a Claude Agent SDK handler takes
  one `args` dict, so `claudeInputKeys` records the `@tool` input schema's keys
  in `ToolDef.InputKeys` (short dict, JSON-schema `properties`, or a same-file
  TypedDict class or dict variable), and `claudeClaimUse` classifies
  `args["claim"]` / `args.get("claim")` reads the way `pythonClaimUse`
  classifies a `claim` parameter; a whole-`args` read counts as a claim read.
  `tool_claim_use` treats `claim` in `InputKeys` as declared.
- **Taint flows** (`analysis/taint.go`, `taint_py.go`, `taint_ts.go`, `taint_sinks.go`, schema 51) —
  `AttachTaintFlows` runs in the scanner after tool order is fixed and before `ResolveEdges`. For each tool it
  resolves the function (Python: `FindFunctionNode`; TypeScript: the handler function, arrow function or method
  reached from the tool's call node, through an inline argument, an object key such as `execute`, or a same-file
  name) and walks the body in source order with a set of tainted names. The sole source is a tool parameter
  (a Claude Agent SDK handler's declared input keys when it reads one `args` dict); parameters annotated `int`,
  `float`, `bool`, `Literal` or an `Enum`, and Zod `number`, `boolean` or `enum` schema keys, are not sources.
  Propagation: assignment, tuple unpack, augmented assignment, f-strings and template literals, `+`, `%`,
  `format`, `join`, a fixed wrapper list, and dict, list and tuple literals (a literal's element reads are not
  followed); branches union, loops are walked twice up to three levels deep. A cast, a result-returning
  sanitizer, a `.resolve()` / `realpath` / schema `.parse` call on the name, and an `if` test that raises or
  returns end a flow. Sink tables live in `taint_sinks.go`; `IsPyShellCallee`, `IsPyCodeExecCallee`,
  `TSShellCallees` and `TSWriteCallees` are shared with `has_shell_call`, `has_code_exec_call` and the TS handler
  facts. Flows land in `ToolDef.TaintFlows`; the predicate `tool_source_reaches_sink` reads them and the rule
  detector places the finding on the sink line. Not followed: another function, class state, module globals,
  closures over outer variables, container element reads, attribute mutation.
- **Local name flow for two tool predicates** (`analysis/local_flow.go`, schema 64) — a flow-insensitive,
  one-function pass apart from the taint pass, so neither changes the other's flows. `LocalBindings` lists the
  writes of plain names (assignment, tuple unpack, augmented assignment, walrus, `for` and comprehension targets);
  `ValueRefs` lists the names an expression reads (not the attribute name of `x.attr`, a keyword name, a subscript
  key or the arguments of `.get(...)`); `PropagateNames` follows them to a fixed point. `tool_param_reaches_url`
  (`ToolParamReachesHTTPURL`; MCP-008 and the other Python SSRF rules, not LC-115) seeds it with the tool's caller-chosen parameters (`ToolSourceParams`: the
  taint pass's exclusions of context, `int`, `float`, `bool`, `Literal` and `Enum` parameters) and looks for one in
  the URL argument of an `IsHTTPCallNode` call; no guard ends the flow, so the allow-list credit stays in the rule's
  `has_body_text`. `call_uses_unnormalized_path_param` seeds it with the path-like parameters and does not follow a
  name once it is validated: read inside a `realpath` / `.resolve()` (`PathNormalizeSubject`) whose value the
  function checks against a root with `startswith`, `commonpath`, `is_relative_to` or `relative_to`
  (`CheckedPathNames`), passed to a same-file validator (`PathValidators`: a function that does such a check, or
  calls one), or bound from one of those. A `realpath` / `.resolve()` with no root check does not validate. Calls that only
  compute a path string (`IsPurePathFunc`: `os.path.join`, `os.path.realpath`, `os.path.expanduser`, ...) are not
  path sinks.
- **Taint sources of static batch 7** (`analysis/taint.go`, `taint_repo.go`, schema 53) — the pass has four modes
  (`taintMode`), each with its own source and sink pairs (`taintMode.allowed`); the tool mode keeps every batch 6 flow
  and adds `secret_env` to `return_value` (a `return` statement, or the expression body of a TypeScript arrow
  function) and `param` to `memory_write`. `secret_env` is an `os.environ[...]`, `os.environ.get`, `os.getenv` or
  `process.env` read by a literal name that passes `IsSecretEnvName` (`secrets.go`); a slice of the value ends the flow.
  `DiscoverRepoFlows` walks every function of Python files outside test paths that pass a text prefilter and records
  `RepoInventory.RepoFlows`: `llm_output` (a fixed list of chat-model calls) to `shell` or `code_exec`, and
  `handler_param` to the `resume` keyword of `ClaudeAgentOptions`. `SkillScriptPrintsSecret` runs the pass over a Python
  skill script (module-level assignments visible inside functions) and stamps `BundledFile.PrintsSecret`. Predicates:
  `tool_flow_reaches_sink`, `repo_source_reaches_sink`, `skill_bundled_script_prints_secret`.
- **Static batch 11 facts (schema 57).** `analysis/static_batch11.go` adds three `MCPCodeFact` kinds, run from `DiscoverMCPCode` on each Python and TypeScript file with no MCP import gate.
  `host_only_local_gate` (`repo_http_host_only_local_gate`): a function that reads the request Host and tests it against the loopback names, in a Starlette, FastAPI or Express file with no
  peer-address read anywhere in it. `allowlist_skips_missing_id` (`repo_allowlist_helper_skips_missing_id`): an assert, check or is-allowed helper that returns on a missing identifier and later
  tests it for membership. `openlit_guard_fails_open` (`repo_openlit_guard_fails_open`): an `openlit.init` call with a redact or warn guard and the fail-open flag unset or True. The kind list keeps its
  MCP name; the third kind is not MCP-specific.
- **Static batch 15 facts (schema 61).** `analysis/static_batch15_hooks.go` walks the settings hook block with `walkSettingsHooks` (the walker AGCFG-029 uses, now carrying matcher, command, args and async) for `GuardHookFailsOpen` (AGCFG-030) and `HookScriptBroken` (AGCFG-031, which also reads `.codex/hooks.json`). `analysis/static_batch15_misc.go` fills `CircleCIMCPNoAuth` (AGSRV-006; compose, Kubernetes containers, Dockerfile and script lines, `.env`) and `ClaudeOtelContentCapture` (OBS-018; workflow steps through the CI parser, and Agent SDK options env by text). All four are `ConfigHit` lists on `ProjectConfigFacts` and a hit stores a fixed phrase only.
- **Static batch 16 facts (schema 62).** `analysis/static_batch16.go` fills four `ConfigHit` lists on `ProjectConfigFacts`: `ViteExposedAffected` (AGSRV-007), `ManagedMCPSkillsNoRule` (AGCFG-032), `FrontmcpVercelBuildAffected` (MCP-233) and `OtelExporterCredential` (AGCFG-033). `analysis/static_batch16_versions.go` reads resolved versions from package-lock.json, npm-shrinkwrap.json, pnpm-lock.yaml and yarn.lock and compares them to the advisory ranges (a pre-release sorts below its release); `applicableLocks` gives a project its own folder's lockfile first and a workspace root lockfile otherwise. The walk records `ScanManifest.LockfileFiles` (yarn.lock) and `ScanManifest.DevcontainerFiles` (devcontainer.json), descending into the repo-root `.devcontainer/` folder (and one folder below it) without adding other files from it to any list. The literal-credential test is `literalCredential` from AGCFG-024. A hit stores a fixed phrase and no value.
- **Static batch 17 facts (schema 63).** `analysis/static_batch17.go` and `static_batch17_render.go` add two `MCPCodeFact` kinds, run from `DiscoverMCPCode` (test paths skipped). `ai_message_raw_html` (`repo_ai_message_rendered_as_html`, VAI-202): a file-local, flow-insensitive pass over TypeScript and JavaScript files that import `ai`, `ai/react` or `@ai-sdk/react`; it tracks `messages` from `useChat`, `completion` from `useCompletion`, parameters and destructured props annotated directly with an SDK message type (type aliases, interfaces and typed locals are not followed), iteration callbacks over a tracked value and variables bound to one, and records a tracked name (not a `.length` read) that reaches a raw-HTML sink (`dangerouslySetInnerHTML`, `innerHTML` / `outerHTML`, `insertAdjacentHTML`, `document.write`, or a JSX element whose `rehypePlugins` names `rehype-raw` with no `rehype-sanitize` after it) outside a sanitizer call matched by name. `template_fields_rendered_in_execute` (`repo_template_fields_rendered_in_execute`, RAW-005): a direct `render_template_fields` call in the `execute` method of a class, in a Python file that imports airflow; nested scopes and helpers are not read. The taint pass gains the Python sink class `template_source` (`models.SinkTemplateSource`: the template text of `jinja2.Template`, `<recv>.from_string`, matched on any receiver except a bare CamelCase name (a capitalized name with a lowercase letter, such as `Recipe`) that is not imported from jinja2, which is taken to be a class; an all-caps constant such as `JINJA_ENV` and a dotted receiver such as `models.Recipe` are matched, so another object with a `from_string` method is still reported, and `flask.render_template_string`) and the repo mode `modeRepoTemplate` (`llm_output` to `template_source` only, with its own prefilter on `jinja2`, `render_template_string` or `from_string(`, so `modeRepoLLM` and RAW-003 are unchanged). `rules/predicates_batch17.go` holds `tool_param_reaches_template_source` (MCP-234, LC-207; `taintEvidence` places the finding on the template call) and the flow reader for `repo_llm_output_reaches_template_source` (RAW-004); `repoRuleDetector.Detect` emits one finding per template flow. `tool_source_reaches_sink` and `repo_source_reaches_sink` keep their closed sink sets, so an older binary skips these rules with META-005.
- **Static batch 18 facts (schema 65).** `analysis/static_batch18.go` fills `ProjectConfigFacts.EditorWorkspaceTrustOverride` (AGCFG-035, `.vscode/settings.json` outside test paths) and, from the scanner after `DiscoverClaudeAgentOptions`, `ProjectConfigFacts.AgentSDKSandboxDropped` (CSDK-210; reads uv, Poetry and Pipenv lockfiles and exact pins, and a `settings` JSON file inside the repo). `DiscoverSlashCommands` now sets `SlashCommandDef.DynamicExecCommands` (CCMD-004) and `ShadowedBySkill` (CCMD-005). The argument-placeholder test for CSKILL-097 and CCMD-004 is in `rules/predicates_batch18.go`.
- **Static batch 14 facts (schema 60).** `analysis/static_batch14.go` adds two `MCPCodeFact` kinds for TypeScript and JavaScript, `listen_without_host` (a `.listen(port[, callback])` call in a file that imports an `@modelcontextprotocol/` package, names an SSE or Streamable HTTP server transport and names no authentication) and `jwt_issuer_from_token` (a `jwtVerify` call whose `issuer` option reads the `iss` of a decoded, unverified token). `analysis/static_batch14_config.go` fills `ProjectConfigFacts.SandboxCredentialReopen` and `HTTPHookOutsideSandboxAllowlist` from the committed Claude Code settings files, and `AIOSandboxPublished` from compose services and `docker run` lines.
- **Static batch 13 fact (schema 59).** `analysis/static_batch13.go` fills `ProjectConfigFacts.OutsideProjectFileAllow` from the parsed `permissions.allow` rules (the same `ClaudeSettings` fact AGCFG-017 reads): a Read or Edit rule whose path starts with `//`, is `~` or starts with `~/`, minus an entry a deny or ask rule of the same tool and path in the same `.claude/` folder cancels. The predicate `repo_settings_allow_outside_project_path` (AGCFG-027) reads it.
- **Static batch 12 facts (schema 58).** `analysis/static_batch12.go` adds two `MCPCodeFact` kinds, `tls_verify_off_in_cert_handler` (an except clause that names a certificate failure and turns verification off, read from
  the syntax tree outside strings and comments) and `result_error_dropped` (a function that returns the content of a `CallToolResult` and never names `isError`); `analysis/static_batch12_config.go` fills
  `ProjectConfigFacts.ClientEndpointOverride` (repo-root `opencode.json`/`opencode.jsonc`, host reduced to a class) and `GuidanceUnenforced` (CLAUDE.md and AGENTS.md sentences against the committed Claude Code
  deny, ask and PreToolUse facts); `analysis/static_batch12_skills.go` sets `SkillDef.CharsetHazard` and `BundledFile.CharsetHazard`. `rules/predicates_batch12.go` holds the tool-scope
  `tool_update_omission_unstated` and the skill-scope `skill_file_charset_hazard`.
- **Static batch 9 facts (schema 54).** `skill_download_exec_unverified` reads `SkillDef.BodyDownloadExecUnverified` and
  `BundledFile.DownloadExecUnverified` (`analysis/skills_content.go`): statements are split at `&&`, `||`, `;` and pipes, a download
  statement records the file name it writes, a later statement that installs or runs that name sets the fact, and a hash or signature
  word in any statement between the two clears the pending names. `tool_param_reaches_reflect_call` reads `reflect_call` flows from the
  taint pass: `getattr` with a second argument, `operator.methodcaller` with a first argument, and a subscript of `globals()`, `locals()`,
  `vars(x)` or `sys.modules` give the parameter's origins a `sel` mark (a callable the parameter selected); a call whose callee carries the
  mark, and `import_module` or `__import__` of a parameter, are recorded as `reflect_call`. `record` drops a `sel` origin for each other sink
  class, and an origin built by joining the parameter with other text is not recorded, so the batch 6 and 7 flows are unchanged.
  `reflect_call` is not a value of `tool_source_reaches_sink`, because a build below 54 rejects an unknown value there.
- **Static batch 10 facts (schema 55).** `repo_mcp_config_env_loads_code` reads `ProjectConfigFacts.CodeLoadingMCPEnv` from the env map of each
  server entry in a JSON MCP config (`analysis/mcp_env_code.go`, called from `mcpHits`; the Codex TOML path drops it).  `tool_credential_header_follows_redirects` runs `ToolCredHeaderFollowsRedirectsPy` over the tool's function node (Python) or reads the
  `cred_header_redirect` handler fact set in `tsHandlerFacts` (fetch); httpx counts as following redirects when `follow_redirects=True` is set.
  `ingestion.shouldSkipDir` no longer skips `.amazonq`.
- **TypeScript OpenAI tool claims** (`ts_claim_use.go`, schema 35) —
  `extractTSOpenAITool` calls `stampTSOpenAIClaim`, which stamps `claim_use`
  when the zod `parameters` declare `claim` and `execute` is an inline function
  (or method shorthand). `tsClaimUse` reads the first parameter: a destructured
  binding (`({ claim: c })` binds `c`) or `input.claim` / `input["claim"]`,
  with a whole-`input` read counting as a claim read. A tool with
  `inputGuardrails: [...]` is `wrapped` unless the claim is checked. Read by
  OAI-037..039.
- **ADK and AutoGen tool claims** (schema 36) — `discoverADKToolsInFile`
  (`FunctionTool(fn)`) and AutoGen's `register_function(fn)` path stamp
  `claim_use` with `wrappedFuncClaimUse`; AutoGen's decorator path uses
  `autoGenClaimUse` (`autogen_tools.go`), which does not count
  `register_for_llm` / `register_for_execution` as mediators.
  `ApplyClaimMediators` credits ADK tools when the repo sets a
  `before_tool_callback` (agent keyword or plugin method). Read by ADK-024..026
  and AG2-023..025.
- **DiscoverAgents** (`agents.go`) — finds `Agent(...)` / `SandboxAgent(...)` /
  `AgentDefinition(...)` constructor calls; captures all constructor kwargs into
  a typed `KwargTree`; sets `Opaque=true` for `Agent(**config)` or
  `tools=<non-literal>`.
- **DiscoverGuardrails** — finds `@input_guardrail` / `@output_guardrail`
  decorated functions.
- **DiscoverSessions** — finds construction sites for `*Session` classes from
  the agents SDK.
- **DiscoverObservability** (`observability.go`) — one pass over the parsed
  Python and TS/JS files emitting a typed `ObservabilitySignal` per
  observability fact found: the vendor (`otel`, `langfuse`, `logfire`,
  `openinference`, `openllmetry`, `braintrust`, `weave`, `agentops`, `mlflow`,
  `datadog_llmobs`, `langsmith`, `opik`, `langwatch`, `native`) and a `Kind` grading the
  evidence — `import` (module imported), `init` (provider set or vendor client
  constructed), `exporter` (span exporter, normalized to its sink: `console`,
  `otlp`, `jaeger`, `zipkin`, `memory`), `content_capture` (a switch sending
  full prompt/response text to the backend), `instrument_kwarg` (a per-agent
  opt-in). The import-vs-init split is load-bearing: an import alone proves the
  package is present, only an init proves traces have somewhere to go, and
  `OBS-001` fires on exactly that gap. TS init matching is import-gated (names
  like `NodeSDK` are too generic to match ungated); the Python side gates its
  own generic bare (receiver-less) callee names the same way — `init_logger`
  and `autolog` only count as evidence when the file also imports `braintrust`
  / `mlflow` respectively, since an ungated match would fire on any same-named
  local helper function. Language dispatch is by extension, so Go/C#/PHP/Rust
  files in `allParsed` contribute nothing rather than being run through the
  Python matcher. Exporter and content-capture detection (`obsExporterNames`,
  `obsContentCaptureKwargs`/`obsContentCaptureEnvVars`) is Python-only today —
  `tsObservabilitySignals` has no equivalent walk — which is why `OBS-002` and
  `OBS-003` are the only observability rules that set `language: python`
  explicitly rather than firing across every SDK in their `applies_to`.
  Wired in `scanner.go` after `ResolveEdges` because it reads `allParsed`
  (Python + TS/JS), unlike `computeUsesDefaultTracing`, which is Python-only.

  `DiscoverAgentObservabilitySignals` (same file) is the AgentDef-level
  counterpart, called separately in `scanner.go` and combined with the
  file-level pass via `analysis.MergeObservabilitySignals` (which re-sorts the
  union — concatenating two independently-sorted slices does not itself
  produce a sorted one). It covers the three SDKs whose native "traces are on"
  evidence lives on the agent constructor kwargs rather than a standalone init
  call anywhere in the file: Pydantic AI `instrument=True` (bool-literal
  gated — `instrument=False` is an explicit opt-out, not evidence), Vercel
  `experimental_telemetry`, and LangChain `callbacks=` (both gated only on
  present-and-not-`None`, matching the missing-kwarg contract their paired
  agent-scope outlier rules PYD-107/VAI-101/LC-112 already use). Without this,
  `repo_observability_initialized`'s `instrument_kwarg` half was unreachable —
  a Pydantic AI project instrumented only via `instrument=True` would
  misclassify as "imported but never initialized" and misfire `OBS-001`.
  Mirrored to `ScanResult.Observability` so a scan can report the positive
  signal (e.g. `langfuse · init · app/tracing.py:12`), not only findings.
  Additive inventory — like `Dependencies`, it is **not** folded into `ScanID`.

  **Process-wide instrumentors.** Besides explicit init calls, the Python pass
  recognizes `logfire.instrument_pydantic_ai` / `instrument_openai_agents` /
  `instrument_mcp`, `<receiver>.instrument_all()` (Pydantic AI's
  `Agent.instrument_all()`, counted only in a file importing `pydantic_ai` or
  `logfire`) and `<X>Instrumentor(...).instrument(...)` (counted only in a file
  importing `openinference`, `opentelemetry` or `traceloop`; the two-step
  `i = XInstrumentor(); i.instrument()` is not matched) as init signals. Init
  evidence alone cannot silence the agent-scope outlier rules, because
  `agent_kwarg_missing` never reads it, so `analysis.ApplyGlobalInstrumentation`
  (called in `scanner.go` right after the signals are merged) stamps
  `AgentDef.InstrumentedBy` on every agent whose SDK and language the call
  covers — `logfire.instrument_pydantic_ai` and `agent.instrument_all` credit
  Pydantic AI's `instrument`, `LangChainInstrumentor().instrument()` credits
  LangChain's `callbacks` — and `PredAgentKwargMissing` treats exactly that
  kwarg as set. Vercel AI has no process-wide switch (`experimental_telemetry`
  is per call), so VAI-101 is unaffected. `opik` is a vendor on both the Python
  and TS sides (and a recon dep needle).

  Two more shapes credit LangChain's `callbacks`. `langwatch.setup(instrumentors=
  [LangChainInstrumentor()])` adds a second init signal,
  `langwatch.setup.langchaininstrumentor`, which `globalInstrumentors` maps to
  LangChain (LangWatch calls `.instrument()` on each instrumentor it is given; a
  list passed by name is not read). And `analysis.ApplyRunCallInstrumentation`
  (`run_call_instrumentation.go`, called in `scanner.go` right after
  `DiscoverAgentRunCalls`) credits a LangChain agent whose run call passes
  callbacks at run time — `agent.invoke(..., config={"callbacks": [...]})` or
  `config=RunnableConfig(callbacks=[...])`, the wiring LangWatch, Langfuse and
  LangSmith document. The run call is matched to its agent as
  `agent_server_reachable` does (SDK, variable name, defining file); a config
  passed by name, an empty list and `None` are not evidence, and an agent
  already credited by a process-wide call keeps that credit. `Call` reads
  `<callee> config callbacks`, e.g. `agent.invoke config callbacks`.

  **LangWatch** is a vendor on both sides and a recon dep needle. In Python,
  `langwatch.setup()` and `@langwatch.trace()` / `@langwatch.span()` (call,
  bare-decorator and context-manager forms) are init signals: the decorators
  call the SDK's `ensure_setup()`, which builds a client from
  `LANGWATCH_API_KEY` when `setup()` was never called. Those names are generic,
  so they count only when they resolve through the file's `langwatch` import
  bindings (`import langwatch as lw`, `from langwatch import trace as t`),
  collected by `pyImportAliases` (`py_import_aliases.go`, shared with the
  otel-labels pass). In TS, `setupObservability` (`langwatch/observability/node`)
  and `LangWatchTraceExporter` are init; `getLangWatchTracer` is not. TS init
  matching follows a renamed import for every vendor (`import { NodeSDK as SDK }`
  then `new SDK()`), and `trace.setGlobalTracerProvider` counts as an OTel init,
  the twin of Python's `set_tracer_provider`. A provider used directly and never
  registered is still not recognized. Both LangWatch SDKs emit OpenTelemetry
  spans (Python builds an SDK `TracerProvider` with an HTTP OTLP exporter; TS
  starts a `NodeSDK`). Its dep needle matches only the whole package name
  (`obsDepWholeNames`): LangWatch's agent-testing library, `langwatch-scenario`
  (PyPI) and `@langwatch/scenario` (npm), is not its tracing SDK, so a repo
  declaring only that library gets neither `OBS-005` nor Forge's LangWatch
  setup.

  The **declared** half of the picture comes from recon, not this pass:
  `detectObsDeps` (`internal/ingestion/normalizer.go`) needle-scans the root
  dependency manifests into `RepoProfile.ObsDeps`, kept separate from `SDKDeps`
  so `META-002` cannot fire on a tracing dep. A declared dep never satisfies
  `repo_has_observability` — that needs a code signal — but
  `repo_observability_declared` reads it directly, which is what lets `OBS-005`
  separate "ships a tracing dependency and never wired it" (medium) from "never
  tried" (the absence rules, low). That predicate counts only hand-edited
  manifests (`pyproject.toml`, `requirements.txt`, `Pipfile`, `package.json`);
  `poetry.lock` is excluded because a lock file carries the transitive closure,
  where a match proves nobody's intent.

- **DiscoverOtelLabels** (`otel_labels.go`) — one pass over the parsed
  Python and TS/JS files emitting a typed `OtelLabelsSignal` per use of
  `agent-reliability-otel-labels`, the library that adds process-metadata labels to spans the
  agent already emits. `Kind` is the rung reached: `import` (`agent_reliability_otel_labels` /
  `@trustabl/agent-reliability-otel-labels` is imported), `run_start` (`<run>.mark_start(...)` /
  `<run>.markStart(...)` — receiver required, since it is a method on `Run`),
  `tool_span` (`mark_tool_span` / `markToolSpan`) and `run_end` (`mark_run_end`
  / `markRunEnd`). `run_construct` records a `Run()` / `new Run()` resolved through
  the file's own import (never repo-wide: `Run` is too generic a name), with
  `ModuleScope` (built once: no enclosing function, a Python class body, a
  TypeScript/JavaScript `static` class field, or a Python default parameter; a
  non-static TypeScript/JavaScript class field initializer runs per instance and
  is exempt, as is a Python `__main__` guard, parenthesized or not) and `RunIDConst`
  (a string-literal run id). The call names are plausible names for a project's own
  helpers, so they count only when the library is imported somewhere in the
  repo; each file's own imports are followed, so a renamed import
  (`mark_tool_span as mts`, `markToolSpan as label`) still resolves. That gate
  is repo-wide, not per-file: a `Run` is routinely built in one module and
  started in another that imports nothing. Every signal carries `TestOrigin`
  when its file classifies as a test (`pathclass.Classify`).
  `tool_span` signals carry `FailureSafe` (inside `finally` / `except` /
  `catch` before the enclosing function, in a named error callback, or in a
  function passed to `.finally(` / `.catch(`), `HookUnknown` (an `on_tool_end`
  method of a `RunHooks` / `AgentHooks` subclass, whose failure behaviour is
  unverified), `AttemptConst` (an integer-literal `attempt`) and the literal
  `SideEffect`. `run_end` signals carry `ErrorPath` (except / catch / error
  callback / `.catch(`, never `finally`) and the literal `ExitReason`.
  `attr_literal` records a label key written to a span by hand
  (`set_attribute` / `setAttribute` first argument, or a key of the literal
  passed to `set_attributes` / `setAttributes`), collected whether or not the
  library is imported; a bare string elsewhere is not a label. The key table
  (`otel_labels_keys.go`) is tested against
  `testdata/forge/otel/otel-spec-keys.json`. The ladder predicates credit
  these keys rung by rung: any key → installed, `trustabl.run_id` → initialized,
  `trustabl.exit_reason` → run end, `trustabl.tool.input_fp` /
  `trustabl.tool.attempt` → tool span.
  The Go binding is not inspected. Output is sorted (stably) by (File,
  StartLine, Kind, Key); like `ObservabilitySignals` it is additive inventory
  and is **not** folded into `ScanID`.

  `instrumentor` is a different kind of signal: one call that turns on the
  runtime instrumentor of `agent-reliability-otel-instrumentation`, which writes
  the labels itself (`otel_instrumentor.go`, `DiscoverOtelInstrumentors`). The
  forms are `instrument("openai_agents", ...)` (positional or `framework=`),
  `OpenAIAgentsInstrumentor().instrument(...)` and an instance held in a
  variable; each name must be imported from `agent_reliability_otel_instrumentation`
  in the file (aliases and module aliases resolve), and the framework must be the
  literal `"openai_agents"`. A call is not a `run_start`, `tool_span` or `run_end`
  signal, so nothing in the report claims a hand-written call. The ladder
  predicates read it as all of the install, run-start, tool-span and run-end rungs
  (`otelInstrumentorCredited`), and only when the repo's `SDKsDetected` holds
  `openai_agents` and the signal is not `StreamingOnly` (the repo calls
  `Runner.run_streamed` and no `run` / `run_sync`; the instrumentor wraps the
  non-streaming entry point). The package named in a root `pyproject.toml`,
  `requirements*.txt`, `Pipfile`, `Pipfile.lock`, `poetry.lock` or `uv.lock`
  (`RepoProfile.OtelInstrumentationDeclaredIn`) credits the install rung under the
  same SDK gate. A non-test instrumentor call also counts as a `trustabl.run_id` write for `repo_otel_span_attrs_missing` (OBS-016), under the same gate. `OBS-009..012` and `OBS-013` ignore the signal, `OBS-014` still
  needs a `mark_reasoning` call, and no rule or schema change is involved.
  A lock file for a repo that uses the instrumentor lists the labels package
  transitively, which is why the call, not the lock entry, carries the credit.

  These signals are deliberately **not** `ObservabilitySignal`s.
  `agent-reliability-otel-labels` never creates a span, so folding it in would let an import
  satisfy `repo_has_observability` and a started `Run` satisfy
  `repo_observability_initialized` — the library would clear its own
  prerequisite and `OBS-001` would misfire on it. The declared half comes from
  recon: `detectOtelLabelsDeps` (`internal/ingestion/normalizer.go`) records
  the root manifests that name the package in
  `RepoProfile.OtelLabelsDeclaredIn`, separate from `ObsDeps` for the same
  reason. A lock file counts here, unlike `ObsDeps`, because no observability package
  depends on `agent-reliability-otel-labels` transitively (the instrumentation
  package does; see the `instrumentor` signal below).

  Three repo-scope predicates read these facts and back the `OBS-006..008`
  ladder, each rule gated on `repo_observability_initialized: true` and firing
  at the first missing rung: `repo_otel_labels_installed` (declared **or**
  imported), `repo_otel_labels_initialized` (a `run_start` signal), and
  `repo_otel_labels_implemented` (a `run_end` signal, plus a `tool_span`
  signal when the inventory holds at least one tool of a kind a framework emits
  a tool span for — a bare `shell_invocation` function and a `langgraph_node`
  do not count). The predicates prove the calls exist, not that labels land:
  with no current span each call is a silent no-op.

  Four more repo-scope predicates back `OBS-009..012`, which check that the
  labels written are right, not only present: `repo_otel_labels_run_shared`
  (a `run_construct` with `ModuleScope` or `RunIDConst`),
  `repo_otel_labels_tool_span_failure_unsafe` (tool-span labels exist, none is
  `FailureSafe`; `HookUnknown` labels are left out),
  `repo_otel_labels_attempt_constant` (every tool-span label has
  `AttemptConst`) and `repo_otel_labels_run_end_success_only` (no run end has
  `ErrorPath`, a literal `"error"`, or a variable reason). All four drop
  test-file signals, and one correct call credits the repo. A repo finding
  whose rule asserts one of them carries the offending call's file and line
  (`otelLabelsEvidence` in `rule_detector.go`); every other repo finding keeps
  an empty location. Hand-written `trustabl.*` keys credit the `OBS-006..008`
  ladder but are not read by these four.

  Three more back `OBS-013..014`, for the reasoning labels
  (`internal/analysis/otel_labels_reasoning.go`).
  `repo_otel_labels_reasoning_unhashed` reads a hand-written `trustabl.cot.*`
  key, known to the library or not, whose value could be the reasoning itself
  (`ValueUnhashed`: a runtime value that is not visibly a hash). It does not
  credit a hand-written key the way the ladder does, because it asks what the
  key was given, not whether it exists. `repo_otel_labels_reasoning_labelled`
  reads a `reasoning` signal (`mark_reasoning` / `markReasoning`) or any
  hand-written `trustabl.cot.*` key. `repo_model_reasoning_enabled` reads a
  `reasoning_config` signal, a model option such as `thinking` or
  `reasoning_effort`, recorded only in a repo that already carries labels so a
  repo without them keeps its report as it was. All three drop test-file signals,
  and findings carry the file and line. The vendored
  `testdata/forge/otel/otel-spec-keys.json` and `otelLabelsKeys` stay at profile
  1.0.0 until the library release that has `mark_reasoning`, because forge's
  recipe must not name a call the published package lacks; the `trustabl.cot.`
  prefix check does not need that table.

- **DiscoverSubagents** (`subagents.go`) — **hybrid** discovery in two passes.
  Pass 1 reads every `.claude/agents/*.md` component (matched at any path depth
  — monorepos that nest agent projects under `agent/.claude/agents/` or
  `packages/x/.claude/agents/` are handled). Pass 2 is a **frontmatter-shape
  fallback** over every `manifest.MarkdownFiles` entry not already emitted: a
  markdown file that is not a `SKILL.md`, not under `.claude/commands/`, and not
  template scaffolding (`TEMPLATE.md` / `*-template.md`, whose subagent-shaped
  frontmatter is a fill-in example, not a live declaration), with frontmatter
  carrying a `name` and at least one of `tools`/`model`, is treated as a
  subagent. This catches flat collections (e.g.
  `VoltAgent/awesome-claude-code-subagents` stores 150+ subagents under
  `categories/<NN>/*.md`, never `.claude/agents/`). The shape gate is
  deliberately tight to avoid mislabelling generic docs; canonical-path files
  (pass 1) skip the gate, since a `.claude/agents/` file with no tools/model
  still inherits the parent's grants. Each emitted `SubagentDef` captures the
  security-relevant frontmatter: `tools` (verbatim) + `ToolGrants` (parsed via
  the permission grammar — bare, parametered `Bash(...)`, or `mcp__server__tool`
  forms), `disallowedTools`, `permissionMode` (incl. `bypassPermissions`),
  `mcpServers`, `skills`, `isolation`, and `HasHooks` (true only when `hooks:`
  is a non-empty mapping). Two in-memory fields (`json:"-"`) record `ToolsOmitted` (the `tools` key is absent; `tools: []` and `tools:` count as declared) and `Canonical` (found in pass 1, a `.claude/agents/` path) for `subagent_inherits_all_tools` (CSDK-115). Files without frontmatter, with malformed YAML, or
  with no `name` are skipped silently. The `tools:` field accepts both the
  comma/space-separated scalar form and the YAML-list form.
- **DiscoverSkills** (`skills.go`) — emits one `SkillDef` per `SKILL.md`
  (identified by basename at any depth: `.claude/skills/<name>/SKILL.md`,
  plugin `skills/`, nested monorepo skills). Captures `name`, `description`,
  `allowed-tools` / `disallowed-tools` (parsed into `ToolGrants`),
  `argument-hint`, `disable-model-invocation`, and the invocation/fork
  frontmatter (the boolean fields and `argument-hint` use tolerant decoders in
  `lenient_bool.go` / `lenient_hint.go`: yes/no/on/off/1/0 and true/false in any
  case, quoted or not, and a string or list hint, so a spelling Claude Code
  accepts never drops the skill; an unrecognised `user-invocable` stays nil);
  plus **body facts** from the markdown (dynamic-context exec
  commands, external URLs, prompt-injection markers — including hidden-Unicode:
  zero-width characters, the Tags block U+E0000–E007F, and bidi overrides) and a
  **bundled-file inventory** (script/markdown/binary/resource by extension).
  Non-binary bundled files are additionally content-scanned (size-capped),
  stamped onto the `BundledFile`: scripts for network egress and credential
  reads, and any file for a committed secret literal (an AWS/GitHub/Slack/Google
  token or a private-key header) — the payload-in-aux-file surface that scanning
  `SKILL.md` alone misses. Egress in a shell script is any `curl` / `wget` / `nc` /
  ... word; in any other script the tool must be a shell command (the first word
  of a string or backtick span, or after `|` / `;` / `&` / `$(`), so an identifier
  such as a minified `nc(` is not egress. A vendored file (under `node_modules/`,
  `vendor/`, `third_party/`, ...) or a minified JavaScript file (`.min.` /
  `.bundle.` name, or an average comment-free line over 300 bytes in a file of
  4 KiB or more) is not judged for egress or credential reads. `analysis/skills_content.go` adds four more facts, all skipped
  for files under a `pathclass` test path: for scripts (comments removed first),
  `DecodesAndExecutes` (`base64 -d` piped to a shell or interpreter, or `eval`/`exec` over a
  decoder call; CSKILL-088), `DestructiveCommand` (recursive `rm` on exactly `/`, `~` or
  `$HOME`, `mkfs`, `dd`/`shred` to a block device, the fork-bomb form;
  CSKILL-089) and `UnpinnedInstall` (CSKILL-091); for any file, `Opaque`, from the extension
  or the first 512 bytes (archive, native binary, WebAssembly, bytecode; zip-based document
  containers skipped; CSKILL-090). `SkillDef.BodyUnpinnedInstall` applies the install check
  to the fenced shell blocks of the `SKILL.md` body; the check reuses `npmSpecPinned`,
  `pySpecPinned` and `classifyMCPPin` from MCPCFG-003. No frontmatter or no `name` → skipped.
  CSKILL-080/081/084/085/086 use `skill_text_matches`, not the raw-substring
  `skill_*_has_text` family: a sentence-scoped, word-boundary predicate added to fix
  confirmed false positives a bare substring match produces (a term inside an unrelated
  word, or a data class merely being *named* rather than actually handled). CSKILL-082,
  083 and 087 still use the raw-substring predicates unmodified. See
  `PredSkillTextMatches` in `internal/rules/predicates.go`.
- **DiscoverDependencies** (`deps.go`) — walks the repo (skipping vendored /
  installed trees: `node_modules`, `vendor`, `.venv`, `target`, …) for the
  primary dependency manifest of each supported language and parses the DECLARED
  direct deps into a flat, sorted, de-duplicated `[]DepRef` on
  `RepoInventory.Dependencies`, mirrored to `ScanResult.Dependencies`. Manifests:
  `requirements.txt` / `pyproject.toml` / `Pipfile` (pypi), `package.json` (npm),
  `go.mod` (golang), `composer.json` (composer), `*.csproj` (nuget), `Cargo.toml`
  (cargo). This is the agent-path supply-chain **BOM** (TR-278; supersedes the
  skill-only TR-221): pure inventory, no network, no CVE matching — a
  deterministic hand-off to a real SCA tool (OSV-Scanner, Dependabot, syft) or to
  Trustabl's own opt-in pinned-OSV `--vuln-scan` layer (TR-271, below). The BOM
  itself is deliberately **not** folded into `ScanID`. The optional `--bom-out`
  flag renders it as a byte-stable CycloneDX 1.5 document via
  [`internal/cyclonedx`](internal/cyclonedx/render.go); each component carries a
  `bom-ref`, and when `--vuln-scan` also ran the matched advisories ride along as
  a CycloneDX **VEX** `vulnerabilities[]` array (advisory id, OSV source,
  severity rating, upgrade recommendation) linked to the affected component by
  `affects[].ref` → `bom-ref`.
- **Vulnerability matching** ([`internal/vulndb`](internal/vulndb), opt-in via
  `--vuln-scan`) — the CVE layer on top of the BOM (TR-271). After analysis the
  scanner resolves a **pinned** OSV snapshot — each ecosystem's published OSV
  export fetched from osv.dev and cached under the user cache dir, **cache-first**:
  a cached export younger than `DefaultMaxAge` (24h) is reused without
  re-downloading (so repeated scans don't re-pull tens of MB), a missing or stale
  one is fetched, `trustabl vulndb pull` forces a refresh, and `--no-rules-update`
  pins to the cache at any age (offline) — and matches every
  concretely-pinned `DepRef` against it: per-ecosystem version semantics (PEP 440
  for pypi, semver for the rest), the OSV introduced/fixed/last_affected range
  algorithm, and a CVSS 3.x base-score → severity bucketing (a malware record, whose
  id or alias starts with `MAL-`, is always critical: it carries no CVSS score). Each hit becomes a
  `models.DepVuln` on `ScanResult.Vulnerabilities` **and** a synthesized
  `models.Finding` (the advisory ID as the rule id, the first fixed version in the
  suggested-fix text) so vulnerabilities flow through the normal severity gate,
  exit codes, and JSON / SARIF output. Matching is purely local against the cached
  snapshot — the scan itself makes **no** OSV API call — so determinism holds; the
  snapshot version is folded into `ScanID` **only** when `--vuln-scan` is on,
  leaving default scans byte-identical. Coverage is honest about its bound: a
  declared range (no lockfile to pin it) is skipped, not guessed. Besides the
  manifest BOM, the match input holds the packages that committed MCP client
  configs launch at an exact version (`analysis.DiscoverMCPPinDeps`: `uvx`,
  `uv tool run`, `pipx run`, `npx`, `bunx`, `pnpm dlx`, read with the MCPCFG-003
  runner parser), each sourced to the config file and server line. They are
  added by `withMCPPinDeps` in the scanner, which skips a package already
  declared at the same version in a manifest, and are not part of
  `ScanResult.Dependencies`, the BOM or the license scan. Docker images are not
  matched (OSV has no image ecosystem).
- **Slash command rules (CCMD-*)** — `slash_command` scope. `Registry.Run`
  visits each `SlashCommandDef` in `RepoInventory.SlashCommands` with the
  `SlashCommandDetector`s attached through `Registry.WithSlashCommand`;
  `applies_to` is `claude_slash_command`. The three predicates
  (`slash_command_allows_unrestricted_shell`, `slash_command_model_invocable`,
  `slash_command_allows_unrestricted_tool`) share `grantsUnrestrictedShell` /
  `grantsUnrestrictedTool` with the skill predicates, so a command file and a
  `SKILL.md` read one grant rule. Findings carry `scope: slash_command`, the
  command's file and frontmatter line, and the command name as `ToolName`. A
  command under a test path is tagged test-origin by `internal/pathclass` like
  any finding. Command findings are NOT a scored surface: `analysis.Score`
  ignores the scope, so command findings change no score (scoring is a
  follow-up).
- **DiscoverSlashCommands** (`slash_commands.go`) — emits one
  `SlashCommandDef` per `ComponentSlashCommand` component. Recon tags those
  at two path shapes: the canonical `.claude/commands/*.md` (any depth) AND
  `<plugin-root>/commands/*.md` whenever `<plugin-root>` has a sibling
  `.claude-plugin/plugin.json` (the layout used by plugin-distribution repos
  such as `wshobson/agents`). The candidate-plugin-root set is derived once
  in `discoverComponents` via `pluginRootSet`; `isPluginSlashCommand` gates
  on it so a `commands/` directory without a sibling plugin manifest is NOT
  swept up. The command name is the file basename without extension (Claude
  Code derives the command from the path, not frontmatter). Frontmatter
  (`description`, `allowed-tools`, `model`, `argument-hint`,
  `disable-model-invocation`) is parsed when present, with the same tolerant
  boolean and `argument-hint` decoders as skills; a command **without**
  frontmatter is still emitted (its body is the prompt — only name + location
  populated).
- **DiscoverPlugins** (`plugins.go`) — JSON-parses `.claude-plugin/plugin.json`
  and `marketplace.json` into `PluginManifest` records. A file with a non-empty
  `plugins[]` array is a `marketplace` (its entries carry `name` + `source`);
  otherwise a plain `plugin`. Each plugin entry's `source` field is captured
  as `json.RawMessage` because real-world marketplaces use *both* the string
  form (`"./local-path"`) and an object form
  (`{"source":"git-subdir","url":"…","path":"…"}` for external git refs).
  `normalizePluginSource` collapses each value into a single human-readable
  string preserved on `PluginEntry.Source`: a plain string stays as-is; a
  recognized object becomes `<source>:<url>#<path>` (so the trust category
  survives the round-trip); any other shape falls back to raw JSON so nothing
  is silently dropped. A typed `string` field here previously failed
  `json.Unmarshal` on the object form and silently dropped the entire
  manifest. Malformed JSON is still skipped silently. (The recon walk descends
  into `.claude-plugin/` — it is whitelisted alongside `.claude/` against the
  dot-prefixed-dir skip.)
- **DiscoverClaudeSettings** (`claude_settings.go`) — JSON-parses every
  `.claude/settings.json` (and `settings.local.json`) component into a typed
  `ClaudeSettings`. The `permissions` block's allow/deny/ask lists are
  decomposed via `ParsePermissionRule` into typed `PermissionRule` records
  (`Tool`, `Pattern`, `Raw`) using the grammar `<Tool>` | `<Tool>(<pattern>)`
  plus the literal MCP-tool form `mcp__<server>__<tool>`. Malformed JSON is
  skipped silently.
- **DiscoverClaudeAgentOptions** (`claude_agent_options.go`) — finds every
  `ClaudeAgentOptions(...)` construction in parsed Python and captures its
  constructor kwargs into a `ClaudeAgentOptionsDef` (carried on
  `RepoInventory.ClaudeAgentOptions`). This is the claude-agent-sdk session
  config object. `max_turns` absence is read via the shared
  `repoClaudeOptionsMissingKwarg` helper — `repo_claude_options_max_turns_missing`
  (CSDK-204). `repo_claude_options_disallowed_tools_missing` is the same
  helper's `disallowed_tools` reader, combined with a permissive
  `permission_mode` for CSDK-205. All kwargs are captured generically onto
  `Kwargs`, so no discovery change was needed to add the `disallowed_tools`
  reader. Its presence also marks the repo `claude_agent_sdk` so the pack
  loads for options-only repos.
  `permission_mode` set to `bypassPermissions` is read at the SAME
  construction site as `disallowed_tools` by
  `repo_claude_options_mode_without_kwarg` (`PredRepoClaudeOptionsModeWithoutKwarg`)
  — CSDK-202 fires when a `bypassPermissions` site has no deny-list at that
  site, CSDK-206 fires (lower severity) when it does. This per-site
  correlation exists because `allowed_tools` does NOT restrict which tools
  can run (it only auto-approves — see the Agent SDK reference), so an
  empty/narrow `allowed_tools` alongside `bypassPermissions` is the
  maximally dangerous shape, not a mitigated one; only an explicit
  `disallowed_tools` deny-list (which denies in every permission mode,
  including `bypassPermissions`) genuinely bounds the surface. See
  `docs/decisions/tool-allowlist-scope.md`. The bare repo-wide
  `repo_claude_options_permission_mode_is` predicate (reading `permission_mode`
  across every construction independently, with no per-site kwarg
  correlation) is still used, combined with the new correlated predicate
  under a `not:`, inside CSDK-206's `match:`.
- **DiscoverAgentRunCalls** (`agent_run_calls.go`) — captures execution-limit
  kwargs that live on the *run call*, not the agent constructor. OpenAI
  Agents SDK: `Runner.run` / `run_sync` / `run_streamed` (object segment
  must be exactly `Runner`, first positional arg is the agent ident).
  Pydantic AI: `<agent>.run` / `run_sync` / `run_stream` (receiver is the
  agent ident; import-gated to `pydantic_ai`). Google ADK: `<runner>.run` /
  `run_async` where the agent is two hops away — a same-file pre-pass binds each
  `X = Runner(agent=a, ...)` / `InMemoryRunner(a)` target to its agent ident
  (the inline `Runner(agent=a).run_async(...)` receiver also resolves; `app=`
  runners and `run_live` stay unresolved/ignored; import-gated to `google.adk`).
  AutoGen / AG2: `<agent>.initiate_chat` / `a_initiate_chat` (a record for the
  receiver *and* the recipient ident) and `<agent>.run` / `a_run` /
  `run_stream` (import-gated to either AutoGen line). Each hit is an
  `AgentRunCallDef` on `RepoInventory.AgentRunCalls`. OAI-112
  (`agent_run_call_max_turns_missing`) and PYD-106
  (`agent_run_call_usage_limits_missing`) correlate those calls to a
  same-file `AgentDef.VarName`. Opaque receivers / non-ident agents are
  skipped, same limitation as other call-capture discoverers. Each
  `AgentRunCallDef` also carries `WallClockTimeoutWrapped`, set by a structural
  ancestor walk (`wallclock_timeout.go`, `nodeHasWallClockTimeoutAncestor`): true
  when the call sits inside an `asyncio.wait_for(...)` argument or the body of an
  `asyncio.timeout` / `anyio.move_on_after` / `anyio.fail_after` `with` block in
  the same function — never a same-file text search. OAI-120 / PYD-108 /
  ADK-113 / AG2-021 (`agent_run_call_wall_clock_timeout_missing`) share the
  correlation helper `agentRunCallUnsatisfied` with OAI-112 / PYD-106; for ADK
  and AutoGen the predicate additionally credits a non-None `abort_signal` /
  `cancellation_token` kwarg on the run call (`wallClockCancelKwarg`). The
  Vercel AI analogue (VAI-020) is a plain agent-kwarg rule over `abortSignal` /
  `timeout` and needs no run-call record.
- **DiscoverEntrypoints / ApplyEntrypointReachability** (`entrypoints.go`) —
  a **fact only**: no predicate, no rule, no schema change. Python,
  import-gated: FastAPI (`@<recv>.get/post/put/patch/delete/head/options/
  websocket/api_route`; recv bound in-file to `FastAPI(...)` / `APIRouter(...)`,
  or unbound-but-imported in a file that imports fastapi — a small documented
  FP), Flask (`@<recv>.route/get/...`), Celery (`@app.task`, `@shared_task`) and
  Dramatiq (`@dramatiq.actor`). Each becomes an `EntrypointDef` on
  `RepoInventory.Entrypoints` (and `ScanResult.entrypoints` in the JSON report),
  sorted by (file, line, route, framework). Directories named `examples`, `demo`,
  `docs`, `samples`, `cookbook`, `tutorial(s)` are skipped by a list local to the
  detector (`pathclass` is untouched). `__main__` / CLI markers are not recorded.
  `ApplyEntrypointReachability` runs after `DiscoverAgentRunCalls` and stamps
  `AgentRunCallDef.ServerReachable` (in-memory, `json:"-"`) when the run call is
  in the entrypoint (`direct`), in a same-file top-level function it calls
  (`same_file`), or in a top-level function it calls that was imported by name,
  absolute or relative (`import`). One hop per edge kind, no call graph, no
  `m.f()` / method calls / DI; relative imports resolve only to files in the scan
  set (see the doc comment). The stamp is read by the `agent_server_reachable`
  predicate (LC-116); the resolver was generalized to `resolveImportedName` so
  run-call discovery reuses it for cross-file graphs.
- **LangGraph run calls** (`agent_run_calls.go`, `discoverLangGraphRunCalls`) —
  SDK `langchain` `AgentRunCallDef`s for `invoke` / `ainvoke` / `stream` /
  `astream` / `astream_events` / `batch` / `abatch`. The receiver is never an
  arbitrary identifier: it must be a compiled-graph variable
  (`app = builder.compile(...)`, from `discoverLangGraphGraphsInFile`'s compile
  map), the direct chain `builder.compile(...).invoke(...)`, or the variable of a
  prebuilt `create_react_agent` / `create_agent` or an `AgentExecutor`.
  `AgentVarName` is the builder variable. A module-level graph imported into another file (`from graph import
  app`) is recorded with `AgentFilePath` (in-memory) set to the defining file.
  `AgentDef.CheckpointerClass` (in-memory) carries the `checkpointer=` class of
  `compile()` / the prebuilt helpers, resolved through its langgraph import;
  unresolved names, local classes and conflicting bindings leave it empty.
  `agent_checkpointer_in_memory` (`MemorySaver` / `InMemorySaver`) and
  `agent_server_reachable` (a correlated run call with a `ServerReachable`
  stamp; test paths ignored) back LC-116; `ApplyRunCallInstrumentation` reads
  their `config` kwarg. Run calls are not in the JSON report.
- **DiscoverLangGraphNodes** (`langgraph_nodes.go`) — a function registered via
  `<builder>.add_node("name", func)` / `add_node(func)` is not a `@tool` but runs
  on every graph visit. Same-file, undecorated, top-level functions are emitted
  as `ToolDef`s of Kind `langgraph_node` (SDK `langchain`) pointing at the
  `function_definition`, so the existing body predicates (`has_shell_call`,
  `has_write_call`, …) work unchanged; lambdas / methods / imports are skipped.
  LC-115 targets this kind. The raw-`StateGraph` pass (`langgraph_graph.go`) now
  leaves a resolved `compile()` with a non-nil (possibly empty) `Kwargs` tree and
  marks `compile(**cfg)` `Opaque`; a compiled graph passed to `add_node` (a
  subgraph) is left unlinked. `agent_kwargs_observed` (`Kwargs != nil && !Opaque`)
  lets LC-114 tell "resolved, no checkpointer" from "never linked", and
  `repo_langgraph_platform_config_present` (a `langgraph.json` in
  `Manifest.JSONFiles`, dual-scope) silences it on LangGraph Platform repos.
- **DetectRawLLMToolOutputInSystem** (`raw_llm_tool_loops.go`) — per Python file
  and per function: the bare `anthropic` / `openai` client in a manual tool loop
  (`.messages.create(…, tools=…)` / `.chat.completions.create(…, tools=…)`) whose
  runtime-built system prompt (`system=` for Anthropic; a `{"role": "system" |
  "developer"}` dict for OpenAI) references a name tainted by the model's
  tool-call arguments (`.input` / `.arguments`) via same-function name-level
  assignment propagation. Stamped onto `RepoInventory.RawAnthropicToolOutputInSystemPrompt`
  / `RawOpenAIToolOutputInSystemMessage` and read by RAW-001 / RAW-002. Bare
  client usage has no SDK enum entry, so these rules live in the
  `raw_llm_sdk` category, which `rules.LoadFor` loads unconditionally (like
  `observability`); the predicates do the gating. Narrow by design — no
  cross-function/file flow, no Responses API.
- **DiscoverADKAgents** (`adk_agents.go`) — finds `LlmAgent(...)`,
  `SequentialAgent(...)`, `ParallelAgent(...)`, `LoopAgent(...)`,
  `LanggraphAgent(...)`, and the `Agent(...)` alias (normalized to `LlmAgent`
  in the emitted `AgentDef.Class`) in files that import from `google.adk`.
  The import gate is AST-based — it walks `import` / `from … import` nodes, so
  a comment or string literal that merely mentions `google.adk` does not trip
  it — and prevents the bare `Agent` class name from colliding with OpenAI's
  identically-named class. All constructor kwargs are captured into a
  typed `KwargTree`; `Agent(**config)` or `sub_agents=<non-literal>` sets
  `Opaque=true`.
- **DiscoverADKTools** (`adk_agents.go`) — finds `FunctionTool(symbol)` calls
  and resolves the argument to a same-file top-level function definition. Each
  resolved match emits a `ToolDef` with `Kind=adk_function_tool`. The call's
  keyword arguments (e.g. `require_confirmation=True`) are captured as raw text
  into `ToolDef.Config`, so `tool_decorator_kwarg_*` predicates can read ADK's
  per-tool options (ADK-020). Cross-module resolution is out of scope.
- **DiscoverTSTools** (`ts_discovery.go`) — TS Claude SDK `tool(name,
  description, zodSchema, handler, extras?)` factory calls. Captures `Name`
  (arg 0), `Description` (arg 1), `ParamNames` from the Zod schema top-level
  keys, handler body facts via shared `tsHandlerFacts` (`shells_out`,
  `http_call`, `dynamic_url`, `url_scheme_unpinned`, `http_no_timeout`, `writes_fs`, `code_exec`,
  `throws`, `try_catch`), and extras flattened into `Config`. Sets
  `VarName` from the enclosing `const x = tool(...)` binding. The HTTP facts come from
  `tsHandlerFacts` for the literal callees (`fetch`, `axios.get`, `got`, `undici.request`, ...) and,
  in `ts_http_clients.go`, for a library imported under another name (`node-fetch`, `cross-fetch`,
  `undici` named imports, `require`), further verbs (`axios.head`, `got.put`, `ky.*`, `superagent.*`)
  and a call on a client created in the same file by `axios.create` / `got.extend` / `ky.create` /
  `ky.extend` (variable, module constant, class field, `this.x = ...`). The timeout is read from the
  create config, `.defaults.timeout`, the call and (superagent) the `.timeout()` chain; ky's default
  10 s timeout counts; a base URL clears a `/path` template and a same-file string constant clears a
  name or member URL. Instances from another file are not resolved.
- **DiscoverTSAgents** (`ts_agents.go`) — TS Claude SDK agent shapes:
  one `AgentDef` per `query({...})` call (`Class="QueryMainAgent"`), each
  property under `options.agents` (`Class="AgentDefinition"`), and each
  typed-const `const x: AgentDefinition = {...}` binding. Captures kwargs
  into `KwargTree`; sets `Opaque=true` when `options` is a computed
  identifier.
- **DiscoverTSMCPServers** (`ts_mcp_servers.go`) — TS Claude SDK MCP
  servers: `createSdkMcpServer({...})` calls plus object literals in
  `options.mcpServers` discriminated by `type:` into
  `McpStdioServerConfig` / `McpSSEServerConfig` / `McpHttpServerConfig` /
  `McpSdkServerConfigWithInstance`. This is the Claude *client-side* server
  config (emits `MCPServerDef`), NOT MCP-proper server authoring.
- **DiscoverTSMCPProper** (`ts_mcp_proper.go`) — MCP *server authoring* with
  `@modelcontextprotocol/sdk` (v1) or `@modelcontextprotocol/server` (v2): tracks variables bound to
  `new McpServer(...)` / `new Server(...)` and parameters typed `McpServer` / `Server` (import-gated to
  `.../server/{mcp,index}.js` and the v2 package root), then emits a
  `ToolDef{Kind: mcp_tool, Language: typescript}` per `registerTool(name,
  config, handler)` and legacy `tool(...)` call on a tracked server var.
  Reuses `tsZodParamNames` (from `inputSchema`) and `tsHandlerFacts` (handler
  body facts). Receiver-aware so a non-server `.tool(...)` is not
  mis-attributed. Emitting `KindMCPTool` routes through the existing
  `SDKMCP` → `mcp` pack plumbing. Name, config, description and schema are read through
  same-file `const`s (`tsModuleConsts` / `resolveTSConst`) and string, substitution-free template and
  `+`-chained literals (`tsMCPLiteralText`). A description that is present but computed sets the
  `description_computed` fact (`has_docstring` true, `description_length_lt` false). Not extracted
  (gaps): registrations built in loops from data and non-SDK wrappers such as `addTool`.
  Low-level `Server` tools (`ts_mcp_lowlevel.go`, called from the same per-file pass): a
  `setRequestHandler` for tools/list (`ListToolsRequestSchema` or `'tools/list'`) on a receiver
  bound by `new Server(...)` (`const s`, `this.server`, typed parameter, or `.server` of an
  `McpServer`) yields a `ToolDef` per object in the returned `tools` array (handler-local
  constants first, then file constants). The tools/call handler is searched for the name
  dispatch (`switch`, `if (name === "x") ... else if`, or `handlers[name]` on an object literal);
  the matching branch plus, one hop, the same-file `this.method` / function it calls feed
  `tsHandlerFacts`, and a dispatch inside a `try` with `catch` sets `try_catch`. An unmatched
  name gets no handler facts; a non-literal list yields no tools.
- **DiscoverMCPCode** (`mcp_code.go`) — the facts behind MCP-204 to MCP-210, over the Python and TS/JS parsed
  files (test paths skipped via `pathclass`; comments blanked before any credit search). Each pass reads one file
  that imports an MCP package and records a site as an `MCPCodeFact` of one kind: `startsWith` containment with a
  directory argument that names no separator (TS), a stdio client built with a shell and `-c` or a request-derived
  command (Python, TS), `AuthSettings` with a `token_verifier` and no audience text (Python), an OAuth redirect handler
  that opens its URL parameter with no check (Python, TS), a module-scope server or HTTP transport used in a handler
  (TS, `@modelcontextprotocol/server`), `TransportSecuritySettings` with protection off and no auth name (Python), and an
  `npm`/`pnpm` install with a built specifier (TS). `repo_mcp_*` predicates test for one kind; `rule_detector.go` emits one
  finding per site.
- **handoff_inputs.go** — `AgentDef.HandoffInputs` (OpenAI `handoffs` entries: target and whether `input_filter` / `inputFilter`
  is set; `HandoffRefs` is untouched) and `DiscoverHandoffInputFilterConfigured` (a `handoff_input_filter` /
  `handoffInputFilter` argument in non-test code), read by `agent_handoff_missing_input_filter` (OAI-204).
- **DiscoverCallKwargs** (`repo_call_kwargs.go`) — the fact behind `repo_call_kwarg_matches` (AGCFG-019, 020,
  021), over the Python and TS/JS parsed files (test paths skipped via `pathclass`). It records a call that
  passes one keyword from a closed table with a judged value: `env` on `StdioServerParameters` (Python, file imports from `mcp`)
  or `StdioClientTransport` (TS, imported from `@modelcontextprotocol/sdk/client/stdio.js`), recorded when the launch command is not a literal, with value `environ`
  (`os.environ`, a name imported from `os`, `.copy()`, `dict(...)`, a dict display with `**os.environ`; `process.env` or an object
  spreading it, through a type cast), and `warn_only`, `ssrf_protection_enabled` and `trust_remote_code` with the literal `True` or
  `False` (Python). Each hit is a `models.CallKwargHit` in `RepoInventory.CallKwargs`; a spec of the predicate matches it by exact callee,
  callee substring, keyword and value. `transitive_capability_exceeds_direct` (OAI-210, OAI-211,
  `PredAgentTransitiveCapabilityExceedsDirect`) walks `AgentDef.HandoffRefs.Resolved` breadth first with a visited set and asks
  `PredAgentUsesToolKind` for `shell_invocation` on each target.
- **DiscoverMCPServerBinds** (`mcp_server_binds.go`) — the fact behind MCP-203, over the
  Python and TS/JS parsed files (test paths skipped via `pathclass`). Python: a variable bound in
  the same file to `FastMCP(...)` / `MCPServer(...)` imported from `mcp.server.fastmcp`,
  `mcp.server.mcpserver`, `mcp.server` or `fastmcp`, whose `.run(transport=<sse|http|streamable-http>,
  host=<literal>)` (or, SDK v1, a constructor `host=`) names a literal `0.0.0.0` / `::` / `[::]`,
  with no `auth` / `token_verifier` / `auth_server_provider` / `transport_security` argument and no
  `**kwargs` splat. TypeScript: `createMcpExpressApp({ host })` imported from
  `@modelcontextprotocol/sdk/server/express.js` with a literal wildcard host, no `allowedHosts`
  key or spread, and no import from `@modelcontextprotocol/sdk/server/auth/`. Each hit is a
  `models.MCPServerBind` in `RepoInventory.MCPServerBinds` (sorted by path and line); the host text
  is reduced to the judgment and not stored. The Python receiver of `.run(...)` (also
  `run_sse_async` / `run_streamable_http_async`) is a variable bound in the file to the constructor,
  the constructor call itself, or a call to a one-hop same-file factory (a top-level, undecorated
  function with a single `return` of the constructor or of a variable assigned once to it). TypeScript SDK v2 packages and ASGI launches
  (`uvicorn.run(mcp.http_app(), host=...)`) are not read.
- **MCP tool description hidden text** (`hidden_text.go`, `rules.PredToolDescriptionHasHiddenText`)
  — `tool_description_has_hidden_text` runs `analysis.HasHiddenText` (the AGCFG-009/013 zero-width
  U+200B/200C/200D/FEFF, Tags-block and bidi test, with the same exemptions) over `ToolDef.Description`
  and the Python `description=` decorator kwarg held in `ToolDef.Config` (MCP-036 / MCP-037).
- **Static batch 3 rules** (`testdata/rules-fixture/{claude_skill,mcp,openai_sdk}/`) — nine rules with no
  engine change. They read existing facts: `SkillDef.Description` / `Body` (`skill_text_matches`),
  `ToolDef.Description` (`has_description_text`), the tool body text and the shell, code-execution
  and write facts (`has_body_text`, `has_shell_call`, `has_code_exec_call`, `has_write_call`), the
  handoff graph (`agent_is_subagent_of_any`), .
- **DiscoverTSOpenAITools** (`ts_openai_tools.go`) — `tool({...})` factory calls
  from `@openai/agents` / `-core` / `-openai`. Captures `name`/`description`
  (registered name), `parameters` top-level keys as `ParamNames`, handler body
  facts via shared `tsHandlerFacts`, and option fields (`strict`, `needsApproval`,
  `timeoutMs`, etc.) into `Config`. Sets `VarName` from the enclosing
  `const x = tool({...})` binding.
- **DiscoverTSOpenAIAgents** (`ts_openai_agents.go`) — `new Agent({...})` and
  `Agent.create({...})`. Captures all option-object kwargs into a typed
  `KwargTree`; sets `Opaque=true` for non-object arg or `...spread` inside
  options. Walks `tools: [...]` at discovery to pre-resolve hosted-tool
  factory calls (the alias map is local to this pass); leaves identifier-valued
  refs in `tools`/`handoffs`/`inputGuardrails`/`outputGuardrails`/`mcpServers`
  for `ResolveEdges` to wire by binding name.
- **DiscoverTSOpenAIMCPServers** (`ts_openai_mcp_servers.go`) —
  `new MCPServerStdio({...})` / `MCPServerSSE` / `MCPServerStreamableHttp` /
  `MCPServers`. Emits `MCPServerDef` with `Transport` ∈ `stdio`/`sse`/
  `streamable_http`/`multi` and `VarName` from the enclosing `const`.
- **DiscoverTSOpenAIGuardrails** (`ts_openai_guardrails.go`) —
  `defineInputGuardrail` / `defineOutputGuardrail` / `defineToolInputGuardrail`
  / `defineToolOutputGuardrail` factory calls. Emits `GuardrailDef` with
  `Kind` ∈ `input`/`output`/`tool_input`/`tool_output` and `VarName` from
  the enclosing `const`.
- **DiscoverTSOpenAISessions** (`ts_openai_sessions.go`) — `new MemorySession()`
  / `new OpenAIConversationsSession()` / `new OpenAIResponsesCompactionSession()`
  / `startOpenAIConversationsSession()`. Emits `SessionUse` with `Class` set
  to the canonical name.
- **DiscoverTSADKTools** (`ts_adk_tools.go`) — `new FunctionTool({...})` constructor
  calls from `@google/adk`. Captures `name`/`description` from options string
  literals, `parameters` top-level keys as `ParamNames`, handler body facts
  via shared `tsHandlerFacts`, and other leaf option fields (`isLongRunning`,
  etc.) into `Config`. Sets `VarName` from the enclosing
  `const x = new FunctionTool({...})` binding. Reuses the existing
  `KindADKFunctionTool` kind — language field distinguishes the JS
  options-object shape from Python's function-wrapper shape.
- **DiscoverTSADKAgents** (`ts_adk_agents.go`) — `new LlmAgent({...})` /
  `SequentialAgent` / `ParallelAgent` / `LoopAgent` / `RoutedAgent` (5
  classes; no `Agent` alias unlike Python ADK). Captures option-object
  kwargs into a typed `KwargTree`; sets `Opaque=true` for non-object arg or
  `...spread` inside options. Walks `tools: [...]` at discovery to
  pre-resolve hosted-tool class instantiations against
  `TSADKHostedToolClasses` (13 entries); leaves identifier-valued refs in
  `tools` / `subAgents` for `ResolveEdges` to wire by binding name.
- **DiscoverLangChainTools / DiscoverLangChainAgents** (`langchain_tools.go`,
  `langchain_agents.go`) — Python LangChain / LangGraph. The `@tool` decorator
  (shared with the Claude SDK) is routed in `discovery.go`'s `kindFromDecorators`
  by the **import binding** of the `tool` symbol (`collectToolImports`): `tool`
  bound from a langchain module → `KindLangChainTool`, from `claude_agent_sdk` →
  Claude, last-binding-wins on shadowing — correct for any mix of the two SDKs. A
  file-level import-presence check is the fallback for the unresolvable case (a
  star-import or a locally defined `tool`). `StructuredTool` / `Tool` factories
  (and `.from_function`) are recognized here, with the wrapped function resolved so
  body predicates scan the implementation. Agents: `create_react_agent` /
  `create_agent` / `AgentExecutor` → normalized Class `ReactAgent` / `CreateAgent`
  / `AgentExecutor`; the positional `tools` argument (index 1) is captured as a
  synthetic kwarg. `langchain_hosted_tools.go` classifies the `PythonREPLTool` /
  `PythonAstREPLTool` / `ShellTool` / `Requests*` built-ins in an agent's tool list
  as `HostedToolDef`s (SDK `langchain`).
- **DiscoverDeepAgents** (`deepagents_agents.go`) — Python Deep Agents. One
  `create_deep_agent(...)` call bound to the `deepagents` package by import
  (`from deepagents import create_deep_agent [as X]`, `deepagents.create_deep_agent`)
  → `AgentDef` SDK `langchain`, Class `DeepAgent`. The Class is separate from
  `ReactAgent` / `CreateAgent` so the `langchain_agent` rules do not match it; rules
  target it with `applies_to: langchain_deep_agent`. Two in-memory facts are stamped
  for LC-118: `DeepShellBackend` (`backend=` resolves in the same file to a host
  shell: `LocalShellBackend(...)`, a variable bound once and unconditionally to it, a
  `CompositeBackend` whose default is one — a LocalShellBackend only inside `routes`
  does not expose `execute` — or a same-file subclass that does not override
  `execute` / `aexecute`) and `DeepExecuteGate` (what a literal `interrupt_on` dict
  says about `"execute"`; `unjudged` when middleware, a harness profile, a splat or a
  non-literal value could change it). Factories, lambdas, other-module backends and
  subagent `interrupt_on` overrides are not resolved. `async_create_deep_agent` is not
  matched (the library does not define it). `PredAgentDeepAgentShellExecuteUngated`
  reads the two facts.
- **DiscoverLangGraphGraphs** (`langgraph_graph.go`) — Python raw LangGraph
  graphs. The imperative `StateGraph(...)` → `.add_node` / `.add_edge` →
  `.compile()` builder is emergent across many call sites, so the single-call
  `create_*_agent` discovery above misses it. This pass anchors on the
  `StateGraph(...)` (or legacy `MessageGraph(...)`) constructor, bound to its
  langgraph import origin (`collectLangChainImports`) so a same-named class from
  an unrelated package — `networkx.Graph`, a local `StateGraph` — is not matched,
  and emits one `AgentDef` per graph with Class `StateGraph` (matched by the
  `langchain_state_graph` rule token — agent rule LC-101 fires on it), capturing
  the builder `VarName` and linking the multi-call-site `builder.compile(...)`
  kwargs (`checkpointer`, `interrupt_before` / `interrupt_after`, `store`) back
  onto the agent. The graph's tools are resolved in `ResolveEdges` from its
  `ToolNode([...])` / `llm.bind_tools([...])` call sites (inline list literals and
  the same-file `tools = [...]` variable form); the dangerous built-ins among them
  attach as `HostedToolRefs`, so LC-101 flags a graph that wires a
  code-exec / shell tool. The TypeScript equivalent and cross-function tool-list
  resolution are fast-follows.
- **DiscoverTSLangChainTools / DiscoverTSLangChainAgents** (`ts_langchain_tools.go`,
  `ts_langchain_agents.go`) — TS LangChain. Tools: `tool(fn, {...})` (config at
  arg 1, unlike OpenAI's arg-0), `new DynamicStructuredTool({...})`,
  `new DynamicTool({...})`; the import gate is prefix-matched via
  `astutil.TSImportAliasesMatch` to cover the many `@langchain/*` subpaths. Agents:
  `createReactAgent` / `createAgent` / `new AgentExecutor`. Reuses
  `tsZodParamNames` / `tsHandlerFacts`.
- **DiscoverCrewAIAgents** (`crewai_agents.go`) — Python CrewAI `Agent(...)`
  constructor calls, import-gated (AST-based) to the `crewai` / `crewai_tools`
  ecosystem so the bare `Agent` name does not collide with the OpenAI Agents SDK
  or Google ADK classes (`agentKindMatches("crewai_agent")` keys on both SDK and
  Class). All kwargs captured into a typed `KwargTree`; the label falls back from
  `name=` to `role=` to the assignment-target variable. CrewAI `@tool` tools are
  routed in `discovery.go`'s `kindFromDecorators` (import-routed, below); the
  `Tool(fn)` factory and the `CodeInterpreterTool` / `FileReadTool` built-ins are
  resolved in `crewai_hosted_tools.go` during `ResolveEdges`. `class X(BaseTool)`
  and `Crew(...)` are v1 gaps.
- **DiscoverAutoGenAgents / DiscoverAutoGenTools** (`autogen_agents.go`,
  `autogen_tools.go`) — Python AutoGen / AG2, import-gated to **either** upstream
  line (AG2 `autogen` / `autogen.*`; Microsoft v0.4 `autogen_agentchat` /
  `autogen_core` / `autogen_ext`); `agentKindMatches` keys on both SDK and Class
  so the colliding `AssistantAgent` / `GroupChat` never cross-match. Agents: the
  6 constructors `ConversableAgent` / `UserProxyAgent` / `AssistantAgent` /
  `GroupChat` / `GroupChatManager` / `CodeExecutorAgent`, with the nested
  `code_execution_config={...}` dict descended so dotted-path lookups reach
  `code_execution_config.use_docker`. Tools: `register_function(fn, ...)` (a call,
  not a decorator — resolves the first positional ident to a same-file function)
  and the stacked attribute decorators `@<x>.register_for_llm` /
  `@<x>.register_for_execution` (an attribute callee, so `kindFromDecorators` does
  not classify it — this pass walks `decorated_definition` nodes itself). The
  v0.4 executor-class surface (AG2-003), the `register_function` caller/executor
  edge, and an AG2 bare-name `@tool` arm are v1 gaps.
- **DiscoverPydanticAIAgents / DiscoverPydanticAITools** (`pydantic_ai_agents.go`,
  `pydantic_ai_tools.go`) — Python Pydantic AI, import-gated to `pydantic_ai` so
  the bare `Agent` name (normalized to Class `PydanticAgent`) does not collide
  with OpenAI / ADK / CrewAI. Agents: `Agent(...)` with all kwargs captured;
  `VarName` captured so the `@agent.tool` owner and `tools=[...]` references
  resolve. Tools: the `@agent.tool` / `@agent.tool_plain` attribute decorators
  (routed in `discovery.go`'s `kindFromDecorators`, import-gated and
  Claude-disambiguated, below) and the `Tool(fn)` factory (gated on `pydantic_ai`
  AND NOT LangChain, since LangChain ships an identically-named `Tool(...)`). The
  `CodeExecutionTool` / `WebFetchTool` / `UrlContextTool` / `WebSearchTool` native
  tools under `capabilities=` / `builtin_tools=` (the modern `NativeTool(...)`
  wrapper unwrapped one level) are classified in `pydantic_ai_hosted_tools.go`
  during `ResolveEdges`, with inner-constructor kwargs (e.g. `force_download`)
  captured on the `HostedToolDef`. A file-level FileUrl-family walk stamps
  `AgentDef.FileURLForceDownload` for PYD-104. PYD-106
  (`agent_run_call_usage_limits_missing`) reads `RepoInventory.AgentRunCalls`
  for this agent's `usage_limits`, not the constructor. The bare-`tools=[fn]` ToolDef
  shape and the `RunContext` param-strip for PYD-002 remain v1 gaps.
- **DiscoverStrandsAgents** (`strands_agents.go`) — Python Strands Agents.
  Import-bound rather than import-gated: only a callee bound to the `Agent` the
  `strands` package exports (`from strands import Agent [as X]`, or
  `strands.Agent` / `<alias>.Agent` after `import strands [as alias]`) is an
  agent, normalized to Class `StrandsAgent`, so a Pydantic or OpenAI `Agent` in
  the same file is never claimed. Tools: `@tool` bound to `strands` (or
  `@strands.tool`) routes to `KindStrandsTool` in `kindFromDecorators`. Strands
  takes everything else through the one `tools=[...]` list, which `ResolveEdges`
  reads for Strands agents before the generic handling: a name bound to the
  `strands_tools` package in `StrandsHostedToolClasses` (11 risky tools) becomes a
  `HostedToolDef`, and an inline `MCPClient(...)`, a same-file `MCPClient`
  variable, or a `tools=<client>.list_tools_sync()` value becomes an
  `MCPServerDef` (transport from the transport factory or `url=`). Strands has no
  rule pack, so `SDKStrands` is not in `shippedPolicySDKs` and a Strands repo
  gets META-001. `strands-agents` is a dep needle for META-002.
- **DiscoverSmolagentsTools / DiscoverSmolagentsAgents** (`smolagents.go`) —
  Python Hugging Face smolagents. Import-bound: a `@tool` whose last binding in
  the file is the `tool` smolagents exports (or `@smolagents.tool` /
  `@<alias>.tool`), and a `class X(Tool)` whose `Tool` is bound to smolagents,
  become `KindSmolagentsTool`. A class tool points at its `forward` method;
  `Name` is the string-literal `name` attribute (else the class name), `VarName`
  the class name, `Description` the `description` attribute. Agents are
  `CodeAgent(...)` / `ToolCallingAgent(...)` bound to smolagents, SDK
  `SDKSmolagents`, Class the constructor name, all kwargs captured. In
  `ResolveEdges` a smolagents agent's `tools=[...]` skips hosted-tool
  classification (smolagents' `WebSearchTool` is not OpenAI's) and resolves
  `MyTool()` to the class tool by name. No pack ships, so `SDKSmolagents` is not
  in `shippedPolicySDKs` and a smolagents repo gets META-001. `smolagents` is a
  dep needle for META-002. discovery.go still maps a smolagents-bound `@tool` to
  `KindUnknown`, so the decorator pass does not emit it as a Claude tool.
- **DiscoverGradioMCPTools** (`gradio_mcp.go`) — Python Gradio apps that serve
  an MCP server. In a file that imports gradio and holds a `.launch(...)` call
  with a literal `mcp_server=True`, the endpoint functions (the `fn` of
  `gr.Interface` / `gr.ChatInterface` / `gr.api`, of an event listener such as
  `btn.click(fn, ...)`, of `gr.on(triggers, fn)`, and a function decorated with
  `@<component>.<event>(...)` / `@gr.on(...)`) become `KindMCPTool` ToolDefs, so
  deriveSDKsDetected stamps `SDKMCP` and the mcp pack's Python tool rules judge
  them. Only a bare name naming a same-file module-level function (inside a
  `with gr.Blocks()` block too) resolves; endpoints with `api_name=False`,
  `show_api=False` or `api_visibility="private"` / `"undocumented"` are skipped.
  Each tool carries `Config["mcp_server"] = "True"`; MCP-023 reads that key to
  stay silent, since Gradio serves MCP over HTTP.
- **DiscoverTSVercelTools / DiscoverTSVercelAgents** (`ts_vercel_tools.go`,
  `ts_vercel_agents.go`, `ts_vercel_hosted_tools.go`) — TS Vercel AI SDK,
  import-gated to the bare `ai` core module (the disambiguator from the
  identically-named Claude / OpenAI / LangChain `tool()` factories). Tools: the
  `tool({...})` / `dynamicTool({...})` single-object factory (arg 0 is the options
  object, unlike LangChain's arg-1 config); the tool NAME comes from the agent's
  tools-record key, so `ToolDef.Name` is empty and `VarName` carries the binding.
  Agents: the call-based `generateText` / `streamText` / `generateObject` /
  `streamObject` (emitted only when the options object carries a `tools` property)
  and the class `ToolLoopAgent` / `Experimental_Agent` (often imported `as Agent`).
  In both forms `tools` is an OBJECT / RECORD walked by property value (not a
  `[...]` array like every other TS pass): bare identifier → `ToolRef`; inline
  `tool({...})` / spread / other → agent `Opaque`; `<provider>.tools.<name>()` →
  `HostedToolRef` (canonicalized in `ts_vercel_hosted_tools.go`). `.js` / `.mjs`
  / `.cjs` apps are now AST-parsed via the shared TS-family pipeline (ES `import`
  and CommonJS require() bindings); VAI-009/010 (name
  rules) are v1 gaps.
  VAI-011 (HTTP-call-without-timeout) ships via the structural
  `has_http_call_without_timeout` predicate.
- **DiscoverGoMCPTools** (`go_mcp.go`) — Go MCP tools parsed with tree-sitter-go
  (a dedicated parse pass, `parseGoFiles`), import-gated to the mcp-go modules
  (mark3labs/mcp-go + the official modelcontextprotocol/go-sdk). Two shapes:
  mark3labs `mcp.NewTool("name", mcp.WithDescription(...), mcp.WithString(...))`
  (name + description + typed params from the `WithX` builders) and the official
  `mcp.AddTool(server, &mcp.Tool{Name, Description}, fn)` (name + description from
  the composite literal). Emits `ToolDef{Kind: mcp_tool, Language: go}`, so
  deriveSDKsDetected stamps SDKMCP and the mcp/ pack's `language: go` rules
  (MCP-015/016) audit them. metoro-io/mcp-golang's reflection-based
  `RegisterTool`, the official SDK's handler-struct param schema, and Go
  body-fact predicates are v1 gaps.
- **DiscoverCSharpMCPTools** (`csharp_mcp.go`) — C# MCP tools parsed with
  tree-sitter-c-sharp (a dedicated parse pass, `parseCSharpFiles`), gated to
  files that `using` a ModelContextProtocol namespace. Recognizes the official
  SDK's `[McpServerTool]`-attributed methods: name = the method name, description
  from a co-located `[Description("...")]` attribute, params from the method
  signature (typed — C# is statically typed). Emits
  `ToolDef{Kind: mcp_tool, Language: csharp}`, so deriveSDKsDetected stamps
  SDKMCP and the mcp/ pack's `language: csharp` rules (MCP-017/018) audit them.
  The `[McpServerTool(Name=...)]` override and the Semantic Kernel
  `[KernelFunction]` / AutoGen `[Function]` shapes are v1 gaps.
- **DiscoverPHPMCPTools** (`php_mcp.go`) — PHP MCP tools parsed with
  tree-sitter-php (a dedicated parse pass, `parsePHPFiles`), gated to files whose
  `use` statements reference an `Mcp` namespace (covers the official `Mcp\...`
  and community `PhpMcp\...` roots). Recognizes `#[McpTool]`-attributed methods:
  name from the attribute's `name:` argument (falling back to the method name),
  description from its `description:` argument, params + typed-params from the
  method signature (PHP type hints are optional, so `HasTypedParams` is real
  signal). The smacker grammar does not model PHP 8 attributes — a single-line
  `#[...]` is parsed as a `comment` node — so the attribute is read from the
  comment text immediately preceding the method via regex. Emits
  `ToolDef{Kind: mcp_tool, Language: php}`, so deriveSDKsDetected stamps SDKMCP
  and the mcp/ pack's `language: php` rules (MCP-019/020) audit them. Multi-line
  `#[...]` attributes, `#[McpResource]` / `#[McpPrompt]`, and PHP body-fact
  predicates are v1 gaps.
- **DiscoverRustMCPTools** (`rust_mcp.go`) — Rust MCP tools parsed with
  tree-sitter-rust (a dedicated parse pass, `parseRustFiles`), gated to files that
  `use` the rmcp crate. Recognizes the official rmcp SDK's `#[tool]`-attributed
  methods: name = the `name = "..."` arg (or the method name), description = the
  `description = "..."` arg **or** the method's `///` doc comment (rmcp derives it
  from either), params from the signature (typed — Rust is statically typed).
  Unlike PHP, tree-sitter-rust models `#[tool]` as a real `attribute_item`
  preceding-sibling node, so no comment-text hack is needed. Emits
  `ToolDef{Kind: mcp_tool, Language: rust}`, so deriveSDKsDetected stamps SDKMCP
  and the mcp/ pack's `language: rust` rules (MCP-021/022) audit them. Raw-string
  descriptions, `#[prompt]` / resource shapes, and Rust body-fact predicates are
  v1 gaps.
- **ResolveEdges** — links agent `tools=`, `handoffs=`, `input_guardrails=`
  references to discovered definitions in the same repo; cross-module resolution
  uses import statements; unresolvable references are flagged `External=true`.
  Hosted-tool dispatch is SDK-aware: OpenAI agents are matched against
  `HostedToolClasses` (11 classes); Google ADK agents against
  `ADKHostedToolClasses` (15 classes, `adk_hosted_tools.go`); CrewAI agents
  against `CrewAIHostedToolClasses` (13 classes, `crewai_hosted_tools.go`); and
  Pydantic AI agents against `PydanticAIHostedToolClasses` (4 classes,
  `pydantic_ai_hosted_tools.go`) — but Pydantic native tools live under the
  `capabilities=` / `builtin_tools=` kwargs, NOT the generic `tools=` list, so
  `ResolveEdges` scans those two kwargs for Pydantic agents (unwrapping the modern
  `NativeTool(...)` wrapper one level). Each match emits a `HostedToolDef` record
  and a parallel `HostedToolRefs` edge on the owning agent. For Google ADK agents, `FunctionTool(symbol)` references
  inside `tools=[...]` are unwrapped and resolved to same-file `ToolDef`s before
  the hosted-tool check. `sub_agents=[...]` kwargs on ADK agents are resolved
  into `HandoffRefs` pointing to same-file `AgentDef`s. `mcp_servers=[...]` is
  processed for MCP server constructors (`MCPServerStdio`, `MCPServerSse`,
  `MCPServerStreamableHttp`) — both inline calls and aliases bound by
  `async with X() as srv:`. Each match becomes an `MCPServerDef` and an entry in
  `MCPServerRefs`; the constructor's kwargs (e.g. `tool_filter=`) are captured
  onto `MCPServerDef.Kwargs` the same way hosted-tool kwargs are (OAI-118 reads
  this). After all agents are processed, `inv.HostedTools` and
  `inv.MCPServers` are sorted by `(FilePath, Line, Class)` and
  `HostedToolRefs`/`MCPServerRefs.Resolved` pointers are re-resolved to the
  post-sort positions. TS OpenAI tool/MCP/guardrail refs use a Name+VarName
  double-indexed lookup so `tools: [computeSum]` resolves when
  `const computeSum = tool({name: "sum", ...})`. The same block recognizes
  TS ADK `subAgents` (camelCase) when the agent's Language is TypeScript,
  and the TS HostedTool-materialization step stamps `SDKGoogleADK` for
  classes in `TSADKHostedToolClasses`. HandoffRefs are resolved by a
  language-agnostic pass (mirrors the existing ToolRefs/MCP/guards passes).
  TS OpenAI hosted-tool refs are the one TS SDK where the materialization step
  does not synthesize a bare def: `classifyTSOpenAIHostedFactoryCall`
  (`ts_openai_hosted_tools.go`) captures the factory call's options-object
  argument into `Kwargs` (via `TSObjectKwargs`) and its own precise call-site
  `Location` at discovery time, carries it on `HostedToolRef.Pending`, and
  `ResolveEdges` appends that def to `inv.HostedTools` verbatim instead of
  building a new one from `Class` + the agent's `Location`. TS ADK and Vercel
  AI hosted-tool refs still go through the synthesized-def path (agent-line
  Location, no kwargs) — `Pending` is currently populated only by the OpenAI
  factory-call discoverer.

**Discovered agent components** (`Components []AgentComponent`).

The normalizer enumerates non-tool agent artifacts so users see the full
agent surface, even though detection rules currently only run against
tools. Component kinds:

| Kind                  | What it matches                                                |
| --------------------- | -------------------------------------------------------------- |
| `mcp_config`          | `mcp.json`, `mcp_servers.json`, `claude_desktop_config.json`   |
| `claude_md`           | `CLAUDE.md` / `claude.md` at any depth                         |
| `agents_md`           | `AGENTS.md` / `agents.md` at any depth (vendor-neutral)        |
| `claude_settings`     | `.claude/settings.json`, `.claude/settings.local.json`         |
| `subagent`            | `.claude/agents/*.md` at any path depth                        |
| `skill`               | `SKILL.md` at any depth (`.claude/skills/`, plugin `skills/`, nested) |
| `slash_command`       | `.claude/commands/*.md`, plus `<plugin-root>/commands/*.md` when `<plugin-root>` has a sibling `.claude-plugin/plugin.json` |
| `plugin_manifest`     | `.claude-plugin/plugin.json`, `.claude-plugin/marketplace.json` |
| `hook_script`         | `hooks/*.{py,ts,tsx,mts,cts,js,jsx,mjs,cjs}`                                   |
| `sandbox_policy`      | `openshell/*.yaml` / `openshell/*.yml`                         |
| `system_prompt`       | `prompts/*.md`, `system_prompt.md`, `system_prompt.txt` (root) |
| `dependency_manifest` | `pyproject.toml`, `requirements.txt`, `Pipfile`, `poetry.lock`, `package.json`, `go.mod` |
| `claude_agent_definition` | Python file importing `claude_agent_sdk` AND containing an `AgentDefinition(` call |

Each `AgentComponent` carries `Path` (relative to repo root, normalized to
forward slashes) and `Language` (set for code components, empty for
configs / prompts).

**Directory skip rules.** Skips `.git`, `.venv`, `venv`, `node_modules`,
`__pycache__`, `dist`, `build`, `.tox`, `.mypy_cache`, `.pytest_cache`, and
any other dot-prefixed directory — **except `.claude/` and `.claude-plugin/`**,
both deliberately-included agent-config directories (`.claude/` holds
agents/skills/commands/settings; `.claude-plugin/` holds plugin/marketplace
manifests). See `shouldSkipDir` in `normalizer.go`.

Manifest fields are emitted as JSON in `ScanResult.manifest` for CI consumers;
the Go pipeline does not currently branch on them.

#### Discovery detail ([internal/analysis/discovery.go](internal/analysis/discovery.go))

Two-pass discovery over each Python file. tree-sitter is used because we need
structural recognition (decorator nodes, function bodies, call shapes) rather
than just text matching.

1. **Decorated functions.** A `decorated_definition` is classified in
   `kindFromDecorators` by each decorator's *resolved callee path* (the
   identifier or dotted attribute after `@`, with any call arguments stripped),
   not by a substring of the raw decorator text:

   | Decorator callee                  | ToolKind              | Notes                       |
   | --------------------------------- | --------------------- | --------------------------- |
   | `function_tool` (any args)        | `KindOpenAITool`      | OpenAI Agents SDK           |
   | bare `tool` / `claude_tool` bound by import | resolved SDK | The unqualified `@tool` is shared by the Claude SDK, LangChain, and CrewAI; `collectToolImports` resolves it to `KindClaudeSDKTool` / `KindLangChainTool` / `KindCrewAITool` / `KindStrandsTool` by the **import binding** of the `tool` symbol (last-binding-wins), with a file-level import-presence fallback for a star-import / locally defined `tool`. A `tool` bound from smolagents resolves to `KindUnknown` here (not emitted); `DiscoverSmolagentsTools` emits it as `KindSmolagentsTool` |
   | `<agentvar>.tool`, `<agentvar>.tool_plain` (attribute) | `KindPydanticAITool` | Pydantic AI context tools — routed ONLY when the file imports `pydantic_ai` AND does NOT import the Claude SDK (the `&& !claudeImport` guard is load-bearing: the Claude SDK also exposes `@agent.tool`, so a Claude-only file and a both-importing file fall through to the `agent.tool` → Claude case below) |
   | `agent.tool`, or a callee containing `claude_agent_sdk` | `KindClaudeSDKTool` | Claude Agent SDK (pre-1.0 — names still in flux); wins the `@agent.tool` collision with Pydantic |
   | `server.tool`, `mcp.tool`, `*.register_tool` | `KindMCPTool`  | MCP server registrations    |
   | (none of the above)               | `KindUnknown`         | Falls through to shell pass |

   Matching the exact callee rather than a substring is what keeps unrelated
   user decorators (`@tool_registry.register`, `@toolbar`) from being
   misclassified as Claude-SDK tools and firing tool rules on non-tool code.
   Discovery is conservative — when in doubt, return `KindUnknown` and let the
   function be considered for shell discovery.

2. **Bare functions that shell out.** Any `function_definition` not already
   captured above whose body calls `subprocess.*`, `os.system`, or `os.popen`
   is a `KindShellInvocation`. These set `RepoInventory.HasShellInvocations`
   (and the mirror field on `ScanResult`); they do **not** appear in
   `SDKsDetected`, because "openshell" is a risk-surface label, not a library
   you import. Repo-scope rules with `applies_to: [openshell]` are gated on
   `HasShellInvocations`; the `repo_has_sdk_in_code` predicate routes the
   string `"openshell"` to the same field. The OpenShell detection rules
   that previously consumed these tools moved to a closed-source companion
   project.

Each `ToolDef` carries a `Language`. Tools discovered by the Python pass in
`discovery.go` carry `Language: python`; the TypeScript discovery in `ts_*.go`
(`ts_discovery.go`, `ts_openai_tools.go`, `ts_adk_tools.go`) sets
`Language: typescript`. The docstring/param extraction described below is the
Python path; the TS paths populate the same fields from their own AST shapes.

The function's docstring is extracted via `astutil.FunctionDocstring`, which
calls `stripPythonStringLiteral` to handle prefixes (r/b/u/f and 2-char
combinations) and triple-vs-single quote markers. Parameter names come from
`astutil.FunctionParams`; `self`/`cls` are dropped. `HasTypedParams` is set if
any parameter is type-annotated (`typed_parameter` or `typed_default_parameter`
in tree-sitter terms).

For a Python MCP registration decorator (`@mcp.tool(...)`, `@server.tool(...)`,
`@x.register_tool(...)`), `py_mcp_description.go` then reads the `description=` argument
with the SDK's precedence (`description or fn.__doc__`): literal text replaces the docstring
text, `None` and `""` fall back to it, and any other expression sets the
`description_computed` fact (a name, a call, an f-string with substitutions).

### Steps 3–4 — Policy selection and analysis ([internal/rules/](internal/rules/) + [internal/analysis/detectors/](internal/analysis/detectors/))

Detection is **YAML-driven**. The `internal/analysis/detectors` package owns
six typed interfaces and the `Registry` runtime; concrete detectors are
produced by `internal/rules` from the YAML policy files resolved out of the
external rules repository (see §2 — Rule resolution).

```go
// ToolDetector fires against one ToolDef at a time.
type ToolDetector interface {
    RuleID() string
    Category() models.DetectorCategory
    Applies(models.ToolDef) bool
    Detect(models.ToolDef, analysis.ParsedFile, models.RepoInventory) []models.Finding
}

// AgentDetector fires against one AgentDef at a time.
type AgentDetector interface {
    RuleID() string
    Category() models.DetectorCategory
    Applies(models.AgentDef) bool
    Detect(models.AgentDef, models.RepoInventory) []models.Finding
}

// RepoDetector fires once per scan against the profile + inventory.
type RepoDetector interface {
    RuleID() string
    Category() models.DetectorCategory
    Applies(models.RepoProfile, models.RepoInventory) bool
    Detect(models.RepoProfile, models.RepoInventory) []models.Finding
}

// SubagentDetector fires against one SubagentDef at a time. Subagents are
// .claude/agents/*.md frontmatter declarations — no function body or AST
// (markdown frontmatter, not code), so Detect takes no ParsedFile.
type SubagentDetector interface {
    RuleID() string
    Category() models.DetectorCategory
    Applies(models.SubagentDef) bool
    Detect(models.SubagentDef, models.RepoInventory) []models.Finding
}

// SkillDetector fires against one SkillDef at a time. Skills are SKILL.md
// frontmatter + body declarations — no AST — so Detect takes no ParsedFile.
type SkillDetector interface {
    RuleID() string
    Category() models.DetectorCategory
    Applies(models.SkillDef) bool
    Detect(models.SkillDef, models.RepoInventory) []models.Finding
}
```

`Registry.Run(profile, inv, parsed, onEntity)` iterates all five slices:
ToolDetectors fire per `inv.Tools`, AgentDetectors per `inv.Agents`,
SubagentDetectors per `inv.Subagents`, SkillDetectors per `inv.Skills`,
RepoDetectors once. The optional `onEntity` callback is invoked once per
tool/agent/subagent/skill visited (used by the CLI to drive the per-entity
progress bar); passing `nil` is fine. Findings are sorted deterministically by
`(RuleID, FilePath, StartLine, EndLine, ToolName, Title)`.

Pipeline at startup:

1. `cmd/trustabl` resolves the rules repository into an `fs.FS` (see §2 —
   Rule resolution) and hands it to `scanner.Run` via `Config.RulesFS`.
2. `rules.LoadFor(fsys, inv.SDKsDetected)` walks recursively, decodes every
   `.yaml` file, validates required fields / enums / cross-file rule-ID
   uniqueness, then wraps each `RuleDef` whose category matches an SDK in
   `SDKsDetected` as a `ToolRuleDetector`, `AgentRuleDetector`,
   `RepoRuleDetector`, `SubagentRuleDetector`, or `SkillRuleDetector` based on
   the rule's `scope:` field. If the pack decodes cleanly but carries **zero rules total**
   (unfiltered — an empty or truncated checkout), `LoadFor` returns
   `ErrNoRulesInPack`, which `main` maps to exit 2; the engine never runs
   rule-less. This is distinct from "the repo's SDKs have no matching pack",
   where the unfiltered pack is non-empty and the SDK filter legitimately
   narrows it (possibly to just openshell). (Tests that want every shipped rule
   loaded unconditionally use `rules.LoadRegistry(fsys)` instead — same loader,
   no SDK filter, no zero-rules guard.)
3. Each detector's `Detect` evaluates the rule's `MatchExpr` against the
   typed input; on a match it emits one `Finding` populated from the rule's
   metadata.

Discipline: rule evaluation is pure (no I/O, no clocks); predicates may walk
the AST. Every `Finding` MUST carry an `Explanation`, `SuggestedFix`, and
`Confidence` — the YAML schema requires those fields, so the loader rejects a
rule that omits them.

The `Registry` supports `Subset(...categories)` for `--detectors` filtering.
Output is reproducible: detectors run in stable order, findings are sorted by
the total order `(RuleID, FilePath, StartLine, EndLine, ToolName, Title)` and
then adjacent-deduped, so neither entity-iteration order nor a doubly-reported hit
can leak into the byte-stable report.

Shipped rules (one row per YAML rule entry):

| Rule     | Scope    | Category   | Severity | Source file                        | Notes                                                                                 |
| -------- | -------- | ---------- | -------- | ---------------------------------- | ------------------------------------------------------------------------------------- |
| CSDK-001 | tool     | claude_sdk | low      | `claude_sdk/tool_definition.yaml`  | Tool has no description                                                               |
| CSDK-002 | tool     | claude_sdk | medium   | `claude_sdk/tool_definition.yaml`  | Tool parameters are not type-annotated                                                |
| CSDK-003 | tool     | claude_sdk | high     | `claude_sdk/network.yaml`          | Network call has no timeout                                                           |
| CSDK-004 | tool     | claude_sdk | high     | `claude_sdk/path_safety.yaml`      | Path parameter used in I/O without validation                                         |
| CSDK-005 | tool     | claude_sdk | medium   | `claude_sdk/error_handling.yaml`   | Tool raises exceptions without a structured error contract                            |
| CSDK-006 | tool     | claude_sdk | medium   | `claude_sdk/idempotency.yaml`      | Mutating tool has no idempotency key                                                  |
| CSDK-007 | tool     | claude_sdk | low      | `claude_sdk/tool_definition.yaml`  | Ambiguous tool name                                                                   |
| CSDK-008 | tool     | claude_sdk | medium   | `claude_sdk/tool_definition.yaml`  | Tool exposes **kwargs without explicit input_schema                                   |
| CSDK-009 | tool     | claude_sdk | high     | `claude_sdk/ssrf.yaml`             | Tool fetches a caller-controlled URL (SSRF)                                           |
| CSDK-101 | agent    | claude_sdk | high     | `claude_sdk/agent_safety.yaml`     | Claude subagent is granted the Bash tool                                              |
| CSDK-102 | agent    | claude_sdk | high     | `claude_sdk/agent_safety.yaml`     | Claude subagent is granted the WebSearch tool                                         |
| CSDK-103 | agent    | claude_sdk | high     | `claude_sdk/agent_safety.yaml`     | AgentDefinition sets permissionMode to bypassPermissions with a broad tool set |
| CSDK-104 | agent    | claude_sdk | high     | `claude_sdk/agent_safety.yaml`     | Claude subagent is granted filesystem-write built-ins                                 |
| CSDK-105 | agent    | claude_sdk | high     | `claude_sdk/agent_safety.yaml`     | Claude subagent is granted the WebFetch tool                                          |
| CSDK-107 | tool     | claude_sdk | high     | `claude_sdk/code_execution.yaml`   | Tool body calls eval/exec/compile on dynamic input                                    |
| CSDK-108 | tool     | claude_sdk | high     | `claude_sdk/shell_safety.yaml`     | Tool body spawns a subprocess                                                         |
| CSDK-110 | subagent | claude_sdk | high     | `claude_sdk/subagent_safety.yaml`  | Subagent granted the built-in Bash tool                                               |
| CSDK-111 | subagent | claude_sdk | high     | `claude_sdk/subagent_safety.yaml`  | Subagent granted filesystem-write or web-fetch built-ins                              |
| CSDK-115 | subagent | claude_sdk | high     | `claude_sdk/subagent_safety.yaml`  | Subagent omits tools and inherits the full subagent tool pool                         |
| CSDK-201 | repo     | claude_sdk | high     | `claude_sdk/repo.yaml`             | Project default permission mode bypasses approvals                                    |
| CSDK-202 | repo     | claude_sdk | high     | `claude_sdk/repo.yaml`             | Session permission mode bypasses approvals with no tool deny-list |
| CSDK-203 | repo     | claude_sdk | low      | `claude_sdk/repo_hygiene.yaml`     | Claude Agent SDK code with no agent-guidance doc (AGENTS.md/CLAUDE.md)                |
| CSDK-204 | repo     | claude_sdk | low      | `claude_sdk/repo.yaml`             | Claude Agent SDK session sets no explicit max_turns limit                             |
| CSDK-205 | repo     | claude_sdk | medium   | `claude_sdk/repo.yaml`             | Claude Agent SDK session auto-approves edits with no tool deny-list                   |
| CSDK-206 | repo     | claude_sdk | medium   | `claude_sdk/repo.yaml`             | Session bypasses approvals with a deny-list that still leaves a broad surface         |
| CSDK-010 | tool     | claude_sdk | high     | `claude_sdk/shell_safety.yaml`     | TypeScript tool body spawns a subprocess (`language: typescript`)                     |
| CSDK-011 | tool     | claude_sdk | high     | `claude_sdk/code_execution.yaml`   | TypeScript tool body calls eval / new Function on dynamic input                       |
| CSDK-012 | tool     | claude_sdk | high     | `claude_sdk/path_safety.yaml`      | TypeScript tool writes to the filesystem                                               |
| CSDK-013 | tool     | claude_sdk | high     | `claude_sdk/ssrf.yaml`             | TypeScript tool fetches a caller-controlled URL (SSRF / dynamic URL)                  |
| CSDK-120 | agent    | claude_sdk | high     | `claude_sdk/agent_safety.yaml`     | TypeScript AgentDefinition sets permissionMode to bypassPermissions with a broad tool set |
| CSDK-014 | tool     | claude_sdk | low      | `claude_sdk/tool_definition.yaml`  | TypeScript Claude SDK tool has no description                                         |
| CSDK-016 | tool     | claude_sdk | medium   | `claude_sdk/idempotency.yaml`      | TypeScript Claude SDK mutating tool has no idempotency key                            |
| CSDK-023 | tool     | claude_sdk | high     | `claude_sdk/side_effect_bounds.yaml` | TypeScript side-effecting tool lets the model choose the recipient or amount with no visible bound |
| CSDK-130 | agent    | claude_sdk | high     | `claude_sdk/agent_safety.yaml`     | TypeScript query() main agent is granted the Bash tool                                |
| CSDK-131 | agent    | claude_sdk | high     | `claude_sdk/agent_safety.yaml`     | TypeScript query() main agent is granted filesystem-write or web-fetch built-ins      |
| OAI-001  | tool     | openai_sdk | low      | `openai_sdk/tool_definition.yaml`  | Tool function has no docstring                                                        |
| OAI-002  | tool     | openai_sdk | medium   | `openai_sdk/tool_definition.yaml`  | Tool function has no type-annotated parameters                                        |
| OAI-003  | tool     | openai_sdk | medium   | `openai_sdk/decorator_config.yaml` | Tool sets strict_mode=False                                                           |
| OAI-004  | tool     | openai_sdk | medium   | `openai_sdk/decorator_config.yaml` | Tool has no failure_error_function                                                    |
| OAI-005  | tool     | openai_sdk | high     | `openai_sdk/network.yaml`          | Network call has no timeout                                                           |
| OAI-006  | tool     | openai_sdk | high     | `openai_sdk/path_safety.yaml`      | Tool accepts path without normalization                                               |
| OAI-007  | tool     | openai_sdk | low      | `openai_sdk/tool_definition.yaml`  | Ambiguous tool name                                                                   |
| OAI-008  | tool     | openai_sdk | medium   | `openai_sdk/error_handling.yaml`   | Tool raises exceptions without a structured error contract                            |
| OAI-009  | tool     | openai_sdk | medium   | `openai_sdk/idempotency.yaml`      | Mutating tool has no idempotency key                                                  |
| OAI-010  | tool     | openai_sdk | low      | `openai_sdk/observability.yaml`    | Tool function prints to stdout for diagnostics                                        |
| OAI-011  | tool     | openai_sdk | high     | `openai_sdk/network.yaml`          | urllib network call has no timeout                                                    |
| OAI-012  | tool     | openai_sdk | high     | `openai_sdk/shell_safety.yaml`     | Tool body spawns a subprocess                                                         |
| OAI-013  | tool     | openai_sdk | high     | `openai_sdk/code_execution.yaml`   | Tool body calls eval/exec/compile on dynamic input                                    |
| OAI-014  | tool     | openai_sdk | high     | `openai_sdk/approvals.yaml`        | Privileged tool has no needs_approval gate                                            |
| OAI-015  | tool     | openai_sdk | high     | `openai_sdk/decorator_config.yaml` | Tool sets failure_error_function=None                                                 |
| OAI-016  | tool     | openai_sdk | high     | `openai_sdk/network.yaml`          | TypeScript tool fetch call has no AbortSignal timeout                                 |
| OAI-017  | tool     | openai_sdk | high     | `openai_sdk/code_execution.yaml`   | TypeScript tool body calls eval / new Function on dynamic input                       |
| OAI-018  | tool     | openai_sdk | medium   | `openai_sdk/network.yaml`          | Tool builds outbound URL from non-literal value                                       |
| OAI-019  | tool     | openai_sdk | medium   | `openai_sdk/idempotency.yaml`      | TypeScript mutating tool has no idempotency key                                       |
| OAI-022  | tool     | openai_sdk | low      | `openai_sdk/tool_definition.yaml`  | TypeScript tool has no description                                                    |
| OAI-024  | tool     | openai_sdk | medium   | `openai_sdk/network.yaml`          | TypeScript tool builds outbound URL from a non-literal value                          |
| OAI-030  | tool     | openai_sdk | high     | `openai_sdk/side_effect_bounds.yaml` | Side-effecting tool lets the model choose the recipient or amount with no visible bound |
| OAI-031  | tool     | openai_sdk | high     | `openai_sdk/side_effect_bounds.yaml` | TypeScript side-effecting tool lets the model choose the recipient or amount with no visible bound |
| OAI-101  | agent    | openai_sdk | high     | `openai_sdk/agent_safety.yaml`     | Agent has no input_guardrails AND wires shell or filesystem-touching tools            |
| OAI-102  | agent    | openai_sdk | high     | `openai_sdk/agent_safety.yaml`     | Agent uses tool_use_behavior="stop_on_first_tool"                                     |
| OAI-103  | agent    | openai_sdk | high     | `openai_sdk/agent_safety.yaml`     | tool_choice="required" combined with reset_tool_choice=False                          |
| OAI-104  | agent    | openai_sdk | medium   | `openai_sdk/agent_safety.yaml`     | Raw Agent (not SandboxAgent) wires shell or filesystem-touching tools                 |
| OAI-105  | agent    | openai_sdk | high     | `openai_sdk/agent_safety.yaml`     | TypeScript agent wires a content-fetching hosted tool without inputGuardrails         |
| OAI-106  | agent    | openai_sdk | high     | `openai_sdk/mcp_safety.yaml`       | Agent wires MCP servers without input_guardrails                                      |
| OAI-109  | agent    | openai_sdk | high     | `openai_sdk/agent_safety.yaml`     | Agent uses WebSearchTool without input_guardrails                                     |
| OAI-110  | agent    | openai_sdk | high     | `openai_sdk/agent_safety.yaml`     | Agent wires a content-fetching tool without output_guardrails                         |
| OAI-111  | agent    | openai_sdk | high     | `openai_sdk/approvals.yaml`        | Agent wires a privileged hosted tool without needs_approval                           |
| OAI-112  | agent    | openai_sdk | low      | `openai_sdk/agent_safety.yaml`     | OpenAI Agents SDK agent has no explicit max_turns limit (`Runner.run` family)         |
| OAI-201  | repo     | openai_sdk | medium   | `openai_sdk/tracing.yaml`          | Project uses default OpenAI tracing                                                   |
| OAI-202  | repo     | openai_sdk | low      | `openai_sdk/repo_hygiene.yaml`     | OpenAI Agents project with no agent-guidance doc (AGENTS.md/CLAUDE.md)                |
| ADK-001  | tool     | google_adk | low      | `google_adk/tool_definition.yaml`  | FunctionTool-wrapped function has no docstring                                        |
| ADK-002  | tool     | google_adk | medium   | `google_adk/tool_definition.yaml`  | FunctionTool-wrapped function has no type-annotated parameters                        |
| ADK-003  | tool     | google_adk | high     | `google_adk/network.yaml`          | Network call has no timeout                                                           |
| ADK-004  | tool     | google_adk | high     | `google_adk/path_safety.yaml`      | Path parameter used in I/O without normalization                                      |
| ADK-005  | tool     | google_adk | medium   | `google_adk/error_handling.yaml`   | Tool raises exceptions without a structured error contract                            |
| ADK-006  | tool     | google_adk | medium   | `google_adk/idempotency.yaml`      | Mutating tool has no idempotency key                                                  |
| ADK-007  | tool     | google_adk | low      | `google_adk/tool_definition.yaml`  | Ambiguous tool name                                                                   |
| ADK-008  | agent    | google_adk | high     | `google_adk/builtin_tools.yaml`    | Agent grants BashTool with no restrictive command policy                              |
| ADK-009  | tool     | google_adk | low      | `google_adk/tool_definition.yaml`  | FunctionTool body prints to stdout                                                    |
| ADK-010  | tool     | google_adk | high     | `google_adk/shell_safety.yaml`     | Tool body spawns a subprocess                                                         |
| ADK-011  | tool     | google_adk | high     | `google_adk/code_execution.yaml`   | Tool body calls eval/exec/compile on dynamic input                                    |
| ADK-012  | tool     | google_adk | high     | `google_adk/ssrf.yaml`             | Tool fetches a caller-controlled URL (SSRF)                                           |
| ADK-013  | tool     | google_adk | low      | `google_adk/tool_definition.yaml`  | TypeScript FunctionTool has no description                                            |
| ADK-015  | tool     | google_adk | high     | `google_adk/code_execution.yaml`   | TypeScript FunctionTool body evaluates dynamic code                                   |
| ADK-016  | tool     | google_adk | high     | `google_adk/ssrf.yaml`             | TypeScript FunctionTool fetches a caller-controlled URL (SSRF)                        |
| ADK-020  | tool     | google_adk | high     | `google_adk/side_effect_bounds.yaml` | Side-effecting tool lets the model choose the recipient or amount with no visible bound |
| ADK-021  | tool     | google_adk | high     | `google_adk/side_effect_bounds.yaml` | TypeScript side-effecting tool lets the model choose the recipient or amount with no visible bound |
| ADK-101  | agent    | google_adk | medium   | `google_adk/agent_safety.yaml`     | LlmAgent has no description                                                           |
| ADK-102  | agent    | google_adk | high     | `google_adk/agent_safety.yaml`     | Agent with BashTool has no before_tool_callback                                       |
| ADK-103  | agent    | google_adk | high     | `google_adk/agent_safety.yaml`     | Sub-agent is granted BashTool                                                         |
| ADK-104  | agent    | google_adk | medium   | `google_adk/agent_safety.yaml`     | Agent has no safety_settings                                                          |
| ADK-105  | agent    | google_adk | high     | `google_adk/agent_safety.yaml`     | Agent uses web search built-in without before_tool_callback                           |
| ADK-106  | agent    | google_adk | high     | `google_adk/agent_safety.yaml`     | Agent has a code_executor but no before_model_callback                                |
| ADK-107  | agent    | google_adk | high     | `google_adk/agent_safety.yaml`     | Agent grants AgentTool but has no before_tool_callback                                |
| ADK-108  | agent    | google_adk | medium   | `google_adk/agent_safety.yaml`     | LoopAgent has no max_iterations                                                       |
| ADK-109  | agent    | google_adk | medium   | `google_adk/agent_safety.yaml`     | TypeScript LlmAgent has no description                                                |
| ADK-110  | agent    | google_adk | medium   | `google_adk/agent_safety.yaml`     | Agent fetches web content via UrlContextTool/LoadWebPage without before_tool_callback |
| ADK-201  | repo     | google_adk | low      | `google_adk/repo_hygiene.yaml`     | Google ADK project with no agent-guidance doc (AGENTS.md/CLAUDE.md)                   |
| MCP-001  | tool     | mcp        | low      | `mcp/tool_definition.yaml`         | MCP tool has no description                                                           |
| MCP-002  | tool     | mcp        | medium   | `mcp/tool_definition.yaml`         | MCP tool parameters are not type-annotated                                            |
| MCP-003  | tool     | mcp        | low      | `mcp/tool_definition.yaml`         | Ambiguous MCP tool name                                                               |
| MCP-004  | tool     | mcp        | high     | `mcp/network.yaml`                 | Network call in MCP tool handler has no timeout                                       |
| MCP-005  | tool     | mcp        | high     | `mcp/path_safety.yaml`             | Path parameter used in I/O without validation                                         |
| MCP-006  | tool     | mcp        | medium   | `mcp/error_handling.yaml`          | MCP tool raises exceptions without a structured error contract                        |
| MCP-007  | tool     | mcp        | medium   | `mcp/idempotency.yaml`             | Mutating MCP tool has no idempotency key                                              |
| MCP-008  | tool     | mcp        | high     | `mcp/ssrf.yaml`                    | MCP tool fetches a caller-controlled URL (SSRF)                                       |
| MCP-009  | tool     | mcp        | high     | `mcp/code_execution.yaml`          | MCP tool body calls eval/exec/compile on dynamic input                               |
| MCP-010  | tool     | mcp        | high     | `mcp/shell_safety.yaml`            | MCP tool body spawns a subprocess                                                     |
| MCP-011  | tool     | mcp        | low      | `mcp/tool_definition.yaml`         | TypeScript MCP tool has no description (`language: typescript`)                       |
| MCP-012  | tool     | mcp        | high     | `mcp/shell_safety.yaml`            | TypeScript MCP tool spawns a subprocess                                               |
| MCP-013  | tool     | mcp        | high     | `mcp/ssrf.yaml`                    | TypeScript MCP tool fetches a caller-controlled URL (SSRF)                            |
| MCP-014  | tool     | mcp        | high     | `mcp/code_execution.yaml`          | TypeScript MCP tool evaluates dynamic code (eval / new Function)                      |
| MCP-030  | tool     | mcp        | high     | `mcp/side_effect_bounds.yaml`      | Side-effecting tool lets the model choose the recipient or amount with no visible bound |
| LC-001   | tool     | langchain  | low      | `langchain/tool_definition.yaml`   | LangChain tool has no description                                                     |
| LC-002   | tool     | langchain  | medium   | `langchain/tool_definition.yaml`   | LangChain tool parameters are not type-annotated                                      |
| LC-003   | tool     | langchain  | high     | `langchain/shell_safety.yaml`      | LangChain tool body spawns a subprocess                                               |
| LC-004   | tool     | langchain  | high     | `langchain/code_execution.yaml`    | LangChain tool body evaluates dynamic code                                            |
| LC-005   | tool     | langchain  | high     | `langchain/ssrf.yaml`              | LangChain tool fetches a caller-controlled URL (SSRF)                                 |
| LC-006   | tool     | langchain  | medium   | `langchain/tool_behavior.yaml`     | LangChain tool returns output directly (`return_direct`)                              |
| LC-010   | tool     | langchain  | low      | `langchain/tool_definition.yaml`   | TypeScript LangChain tool has no description                                          |
| LC-011   | tool     | langchain  | high     | `langchain/shell_safety.yaml`      | TypeScript LangChain tool body spawns a subprocess                                    |
| LC-012   | tool     | langchain  | high     | `langchain/code_execution.yaml`    | TypeScript LangChain tool evaluates dynamic code                                      |
| LC-013   | tool     | langchain  | high     | `langchain/ssrf.yaml`              | TypeScript LangChain tool fetches a caller-controlled URL (SSRF)                      |
| LC-014   | tool     | langchain  | medium   | `langchain/tool_behavior.yaml`     | TypeScript LangChain tool returns output directly (`returnDirect`)                    |
| LC-025   | tool     | langchain  | high     | `langchain/side_effect_bounds.yaml` | Side-effecting tool lets the model choose the recipient or amount with no visible bound |
| LC-101   | agent    | langchain  | high     | `langchain/agent_safety.yaml`      | LangChain agent wires a code-execution or shell built-in tool                         |
| LC-102   | agent    | langchain  | medium   | `langchain/agent_safety.yaml`      | LangChain AgentExecutor has no max_iterations limit                                   |
| LC-111   | agent    | langchain  | medium   | `langchain/agent_safety.yaml`      | TypeScript LangChain AgentExecutor has no maxIterations limit                         |
| LC-201   | repo     | langchain  | low      | `langchain/repo_hygiene.yaml`      | LangChain project with no agent-guidance doc (AGENTS.md/CLAUDE.md)                     |

> **MCP-tool coverage moved to a dedicated `mcp` category (2026-06-03).** The
> Python CSDK rules CSDK-001/002/003/004/005/006/007/009/107/108 previously
> listed `mcp_tool` in `applies_to`; that token was stripped from all ten so MCP
> tools are audited only by the `mcp` pack (which loads whenever any MCP tool is
> discovered, so pure-MCP repos are now covered and mixed Claude+MCP repos no
> longer double-fire). The `mcp` category is accepted by the loader's
> category allow-list (`internal/rules/loader.go`); `SDKMCP` already routed to
> the `mcp` category via `LoadFor`, so no other wiring changed.

> **This table is a known-incomplete index, not the enumeration of shipped
> rules.** It predates several rule packs (Pydantic AI has none listed here,
> and the OpenAI/MCP/LangChain sections above are missing dozens of rules
> shipped since this table was last fully reconciled) — re-derive the true
> count with `grep -rhoE '^\s*-\s*id:\s*\S+' testdata/rules-fixture/*/*.yaml
> | wc -l` rather than counting rows here, and treat
> [`COVERAGE.md`](COVERAGE.md)'s per-SDK rule-ID lists as the more current
> reference. PYD-014 (added alongside OAI-030/031, MCP-030, and LC-025 — see
> `openai_sdk/side_effect_bounds.yaml` and siblings) is intentionally not
> added as an isolated row here, since no other Pydantic AI row exists to
> anchor it. Backfilling this table fully is tracked as separate cleanup, not
> part of any single rule change.

### Step 4c — Origin classification ([internal/pathclass/](internal/pathclass/))

After every finding is assembled (rule findings, META, and — when opted in —
vuln/license/secret findings), one pass over `findings` sets
`Finding.Origin = pathclass.Classify(finding.FilePath)`. `Classify` is a pure
function of the already-normalized, forward-slash repo-relative path (dir
segments like `tests/`, `__tests__/`, `fixtures/`; filename patterns like
`test_*.py`, `*_test.go`, `*.spec.ts`) — no AST, no I/O, so it never touches
`ScanManifest` and `ScanID` is unaffected. The zero value (`""`) is production;
`models.OriginTest` marks a test-path finding. This closes the "a `WebSearchTool`
in `tests/test_adapter.py` reads identically to one shipped in production"
gap: the finding is still reported (never dropped), but is excluded from
scoring by default (Step 5) and from the CLI exit-code gate
(`cmd/trustabl`'s `exitCode`), unless `--include-test-paths` is set.

### Step 5 — Scoring ([internal/analysis/scoring.go](internal/analysis/scoring.go))

Scoring works per **surface**, where a surface is a single discovered tool,
agent, subagent, or skill, or the repo as a whole. A surface's identity is
`(Kind, FilePath, Name)` — repos reuse names across modules, and findings carry
the surface's `FilePath`, so they attribute to the right row. Each finding
carries its `Scope` (stamped at emit time), which routes it to its surface; all
repo-scoped findings pool into one repo surface, created only when at least one
repo finding exists. Findings with an empty scope (META) are not scored.

By default (`--include-test-paths` not set), `scanner.Run` partitions the
discovered tools/agents/subagents/skills and the findings list before calling
`Score`/`Project`, dropping anything whose `FilePath` classifies as
`models.OriginTest` (Step 4c). `Score`'s signature is unchanged — it still
takes the four slices explicitly (architecture principle: stay honest about
what scoring depends on) — the filtering happens at the call site. A
test-fixture agent therefore creates no surface row and its findings do not
move `OverallScore`; `ScanResult.Tools`/`.Agents`/`.Findings` stay complete
regardless — for those, the classification changes what is *scored*, never what
is *reported*.

`ScanResult.SDKs` is the one reported field that does follow the
production-only view, because it is a claim about the repository rather than a
list of what was found. Scanning this repo — a Go repo — reported `sdks:
[claude_agent_sdk, google_adk, langchain, openai_agents]`, the last three
entirely on the strength of the Python and TypeScript sample code vendored under
`testdata/`. `RepoInventory.SDKsDetected` is deliberately NOT narrowed the same
way: it selects which rule packs load, so filtering it would drop the packs that
produce test-path findings altogether, deleting findings that are meant to be
reported and de-weighted. `--include-test-paths` reproduces the previous list
exactly. `NoAgentSurfaces` is computed from the same production-filtered
`surfaces` slice as before (`len(surfaces) == 0`) — note that a repo-scoped
finding (e.g. "uses default tracing") still seeds the repo surface even when
the SDK usage that triggered it lives only in a test path, since a repo-scoped
finding's `FilePath` is empty and classifies as production; that repo-level
risk is genuinely about the whole project, not a specific file.

Per-surface:

```
weighted = Σ severityWeight(finding) * finding.confidence
score    = max(0, 1 - weighted / saturation)        # saturation = 3.0
```

The overall score is a **badness-weighted mean** across all surfaces: surface
weight `wᵢ = 1 + k·(1 - scoreᵢ)` (k = 3), so weak surfaces pull the number down
harder while clean surfaces still count. This responds to both severity and
breadth — 20 rough surfaces read worse than one — without the min-cliff (a
single 0-scoring surface dents but does not zero the overall) and without the
dilution-blindness of a plain mean. The overall score is a **triage signal**,
not a gate: the CI pass/fail decision is `exitCode` (severity-based), which does
not read the score.

Both `saturation` and the severity weights in [models.SeverityWeight](internal/models/models.go)
are initial values pending corpus calibration (architecture § 8). They live in one
place so the curve can be tuned without touching detectors.

`ScanResult.projected_scores` ([analysis.Project](internal/analysis/scoring.go))
carries five overall-score projections — `fix_critical`, `fix_high`,
`fix_medium`, `fix_low`, `fix_all` — each the real `Score` overall recomputed
with findings at or above that severity tier treated as resolved (dropped),
cumulatively. It is an estimate, **not a re-scan**: it assumes a fixed finding
vanishes cleanly and introduces nothing new. Values are non-decreasing
`fix_critical → fix_all` and each is ≥ the unprojected `overall_score`. Consumers
(e.g. the GitHub Action's "headroom ladder") read these instead of recomputing
scoring, keeping the formula in one place.

### Step 6 — Review ([internal/review/](internal/review/))

The scan is read-only: review renders the `ScanResult`, it does not write
anything into the scanned repo.

- `Renderer.Render` ([diff.go](internal/review/diff.go)) — produces the human
  scan summary printed to stdout for `--format human`: per-surface readiness, the
  overall score, the discovered inventory, and the findings list. A finding
  whose `Origin` is `models.OriginTest` (Step 4c) is excluded from the scored
  "Findings" groups — those mirror `result.Surfaces`, already production-only
  — and rendered instead under a trailing "Test-path findings (not scored)"
  section, so it stays visible without looking equivalent to a production
  finding. Color via
  lipgloss, disabled with `--no-color`. When `ScanResult.HasShellInvocations`
  is true the summary prints a `Risk surfaces: openshell` block: the count of
  shell-invoking functions, the first three file:line locations
  (deterministically sorted), a `why:` line stating the threat model
  (prompt-injected agent → arbitrary commands), and a `fix:` line with
  concrete remediations (sandbox, allowlist, drop `shell=True`, keep shell
  logic out of agent-callable code). The renderer deliberately does NOT
  claim an audit happened — no openshell rule pack ships today (OSH-* moved
  to a closed-source project), and the renderer has no signal for "was an
  openshell rule loaded."
- `--format json` marshals the `ScanResult` directly (in `cmd/trustabl`), for
  CI consumers. `--json-out <file>` / `--sarif-out <file>` additionally persist
  the JSON / SARIF document to a file independent of `--format`, so a single scan
  can print the human panel to stdout while writing both machine artifacts
  (byte-identical to the matching `--format` stdout output).

### SARIF output (`--format sarif`)

`internal/sarif.Render(ScanResult)` emits a SARIF 2.1.0 JSON document that
GitHub Code Scanning (`github/codeql-action/upload-sarif`) and other SARIF
consumers accept. The field-mapping rules — severity bucketing, the META finding
split between results and notifications, the `partialFingerprints` scheme,
and rule-catalog inclusion — are recorded in the spec at
`.superpowers/specs/2026-05-24-sarif-output-design.md`. A rule's suggested fix is
carried once at the rule level as `help.text`; Trustabl deliberately emits **no
per-result `fixes[]`**, because the SARIF spec requires a `fix` to carry
`artifactChanges` (a concrete patch) while Trustabl's fixes are prose advice — a
described-but-patchless result is both honest and accepted by the Code Scanning
schema validator, which rejects a `fixes[]` entry lacking `artifactChanges`. Like
JSON, SARIF is a pure function of `ScanResult`: no clocks, no map-iteration
leakage, byte-stable per `ScanID`. A finding with `Origin == models.OriginTest`
additionally carries `properties.origin: "test"` and a `result.suppressions`
entry (`kind: "external"`) so GitHub code scanning and other SARIF 2.1.0-aware
consumers exclude it from the default alert view without the document ever
dropping the result.

### Scan attestation (`internal/attest`)

`internal/attest` turns a `ScanResult` into a signed, verifiable claim about the
**scanned repo** (not the Trustabl binary — that is attested separately by the
release workflow's build-provenance). It holds **no keys and no crypto of its
own**: `BuildPredicate` renders a deterministic in-toto predicate (predicateType
`https://trustabl.dev/attestation/scan/v1`) derived only from `ScanResult` — so it
is byte-stable and is **not** folded into `ScanID` — and the package shells out to
the **cosign** CLI (`attest-blob` / `verify-blob-attestation`) for all signing and
verification. The attestation **subject** is the canonical JSON report itself
(cosign signs its sha256); a repo has no single artifact digest, and the report
already pins the scanned state, so signing the report is simpler and more
reproducible than signing a source archive. Signing is **keyless by default**
(ambient CI OIDC via Fulcio/Rekor) with a `--key` escape hatch for offline/private
signing; the **signer is whoever runs the scan**, never trustabl.dev. `cmd/trustabl`
exposes it two ways sharing one `doAttest` core — a standalone `trustabl attest
<report.json>` and a `scan --attest` flag — while `trustabl verify` is a separate
consumer-side command that pins the signer identity and OIDC issuer. cosign is an
**optional runtime dependency**: a plain `scan` never touches it.

**Report destination (`--output` / `-o`).** `cmd/trustabl` renders the chosen
format to bytes (`renderReport`) and then writes them either to stdout or, when
`--output <path>` is set, to that file (`writeReport`). Rendering is decoupled
from the destination so the file receives exactly the bytes stdout would, and
the report is fully materialized before the file is opened so a render error
never leaves a half-written file. The write happens before the findings-based
exit code is applied, which is what lets a CI job run the scan step with
`continue-on-error` and still upload the SARIF on `if: always()` even when the
scan exits 1 on findings. On GitHub Actions, `trustabl/trustabl-action` wraps
this sequence and uploads the SARIF to Code Scanning.

An earlier version of Trustabl also generated committable artifacts
(Pre/PostToolUse hook scripts, an OpenShell sandbox-policy starter) and could
apply or export them. That generation path has been removed — Trustabl now
detects and reports only.

---

## 3. Data model

All cross-package values live in [internal/models/](internal/models/). Anything
that crosses ingestion → analysis → review is a typed struct with JSON tags,
because `ScanResult` is the contract for `--format json` CI output.

```mermaid
classDiagram
    class ScanResult {
        ScanID
        Repo
        Languages
        SDKs
        OverallScore
    }
    class RepoProfile {
        Languages
        SDKDeps
        Manifest
    }
    class RepoInventory {
        Tools
        Agents
        Guardrails
        Sessions
        SDKsDetected
        HasShellInvocations
        UsesDefaultTracing
        AgentRunCalls
        Entrypoints
    }
    class ToolDef {
        Name
        Kind
        Language
        Description
        HasTypedParams
        Config
        Facts
    }
    class AgentDef {
        SDK
        Class
        Name
        Kwargs : KwargTree
        ToolRefs
        HandoffRefs
        InputGuards
        OutputGuards
        Opaque
        InstrumentedBy
    }
    class Finding {
        RuleID
        Category
        Severity
        Confidence
        Explanation
        SuggestedFix
        Origin : SurfaceOrigin
    }
    class ScanManifest {
        RepoRoot
        PythonFiles
        Components
    }

    ScanResult o-- RepoInventory : embeds Tools/Agents
    ScanResult *-- "many" Finding
    ScanResult *-- ScanManifest
    RepoProfile *-- ScanManifest
    RepoInventory *-- "many" ToolDef
    RepoInventory *-- "many" AgentDef
    AgentDef o-- "many" ToolDef : ToolRefs resolve
    AgentDef o-- "many" AgentDef : HandoffRefs resolve
```

```go
// Recon output
RepoProfile {
    Languages []Language   // detected by file extension
    SDKDeps   []SDKDep     // declared deps (from manifests)
    ObsDeps   []ObsDep     // declared observability deps (from manifests)
    OtelLabelsDeclaredIn []string // root manifests that declare agent-reliability-otel-labels, sorted
    Manifest  ScanManifest // file inventory + discovered components
}

SDKDep { Name, Source string; Confidence float64 }
ObsDep { Vendor ObservabilityVendor; Source string; Confidence float64 }
SDK = "claude_agent_sdk" | "openai_agents" | "mcp" | "openshell" | "google_adk"

// Inventory output
RepoInventory {
    Tools              []ToolDef
    Agents             []AgentDef
    Guardrails         []GuardrailDef
    Sessions           []SessionUse
    HostedTools        []HostedToolDef
    MCPServers         []MCPServerDef
    Subagents          []SubagentDef
    Skills             []SkillDef
    SlashCommands      []SlashCommandDef
    PluginManifests    []PluginManifest
    ClaudeSettings     []ClaudeSettings
    ClaudeAgentOptions []ClaudeAgentOptionsDef  // ClaudeAgentOptions(...) session configs (permission_mode, max_turns, etc.)
    AgentRunCalls      []AgentRunCallDef        // Runner.run / agent.run / ADK Runner.run_async / AutoGen initiate_chat call sites (max_turns, usage_limits, WallClockTimeoutWrapped, in-memory ServerReachable stamp)
    Entrypoints        []EntrypointDef          // Python FastAPI/Flask routes, Celery tasks, Dramatiq actors (fact only; also ScanResult.entrypoints)
    SDKsDetected        []SDK     // observed in code, PLUS claude_agent_sdk when any markdown subagent OR ClaudeAgentOptions(...) is present (drives the policy-selection step)
    HasShellInvocations bool      // any Python function calling subprocess.* / os.system / os.popen ("openshell" risk surface, not an SDK)
    Manifest            ScanManifest
    UsesDefaultTracing  bool
    RawAnthropicToolOutputInSystemPrompt bool // raw_llm_sdk: RAW-001
    RawOpenAIToolOutputInSystemMessage   bool // raw_llm_sdk: RAW-002
    ObservabilitySignals []ObservabilitySignal // vendor + Kind (import/init/exporter/content_capture/instrument_kwarg), sorted by (File, StartLine, Vendor, Kind)
    OtelLabelsSignals  []OtelLabelsSignal  // agent-reliability-otel-labels use: Kind (import/run_start/tool_span/run_end), sorted by (File, StartLine, Kind)
}

// deriveSDKsDetected (internal/scanner/scanner.go) folds markdown subagent
// presence into SDKsDetected: a repo that ships .claude/agents/*.md (or a flat
// collection) with NO Claude SDK code still reports SDKClaudeAgentSDK, so
// rules.LoadFor loads the claude_sdk pack and subagent-scope rules (CSDK-110)
// fire. Without this, a pure-markdown subagent repo would scan as a false
// "clean" — no SDK in code meant no pack loaded.

// Location is embedded anonymously into every inventory entity so JSON
// stays flat (entity.file_path, entity.start_line, entity.end_line). Line
// and EndLine are 1-indexed inclusive; single-line entities set EndLine == Line.
Location { FilePath string; Line, EndLine int }

AgentDef {
    SDK, Class string
    Location               // file_path, start_line, end_line (flat in JSON)
    // Class values: "Agent" / "SandboxAgent" (OpenAI),
    //   "AgentDefinition" (Claude Python constructor + Claude TS sub-agents),
    //   "QueryMainAgent" (Claude TS: main thread of a query() call — the TS
    //     SDK has no AgentDefinition constructor for the main thread, so the
    //     query() call site IS the declaration),
    //   "LlmAgent" / "SequentialAgent" / "ParallelAgent" / "LoopAgent" /
    //     "LanggraphAgent" (ADK).
    Language       Language       // python | typescript
    Name           string         // from name= kwarg literal; for TS QueryMainAgent: the `const X = query(...)` binding name if present, else ""
    Kwargs         *KwargTree     // all constructor kwargs, typed; for TS QueryMainAgent: the full root arg of query() (prompt at top level, options.* nested)
    ToolRefs       []ToolRef      // resolved to ToolDef or flagged External
    HostedToolRefs []HostedToolRef
    MCPServerRefs  []MCPServerRef
    HandoffRefs    []AgentRef
    InputGuards    []GuardrailRef
    OutputGuards   []GuardrailRef
    Opaque         bool           // Agent(**config) or tools=non-literal
    InstrumentedBy *GlobalInstrumentation // process-wide instrumentation call covering this agent (json instrumented_by, omitted when nil); read by agent_kwarg_missing
}

// GlobalInstrumentation: the kwarg it stands in for ("instrument" / "callbacks"),
// the matched call, and its file/line.
GlobalInstrumentation { Kwarg, Call, File string; Line int }

// KwargTree holds a kwarg value as either a leaf or a nested map
// (e.g. model_settings.tool_choice parses as Children["model_settings"].Children["tool_choice"]).
// exprFromNode descends into a nested constructor call's kwargs AND into a dict
// literal passed as a kwarg value (dictChildren keys by each string-literal pair
// key), so a dotted-path lookup reaches e.g. AutoGen's
// code_execution_config.use_docker the same way it reaches a nested call's kwarg.
KwargTree { Value *Expr; Children map[string]*KwargTree }

ToolDef {
    Name           string
    Kind           ToolKind   // claude_sdk_tool | openai_tool | mcp_tool | shell_invocation | unknown | adk_function_tool
    Language       Language   // python | typescript | javascript | go
    Location                   // file_path, start_line, end_line (flat in JSON)
    Description    string
    HasTypedParams bool
    ParamNames     []string
    Facts          map[string]string // detector-injected body facts
    Config         map[string]string // decorator kwargs (e.g. strict_mode, failure_error_function)
}

ScanManifest {
    RepoRoot, IsRemote, RemoteURL string
    PythonFiles, TypeScriptFiles, JavaScriptFiles []string
    YAMLFiles, JSONFiles, MarkdownFiles []string
    HasClaudeSDKDependency, HasOpenShellArtifact bool // legacy convenience flags; prefer RepoProfile.SDKDeps
    Components []AgentComponent
}

AgentComponent {
    Kind     ComponentKind  // mcp_config | claude_md | agents_md | claude_settings | subagent | ...
    Path     string         // forward-slash relative to repo root
    Language Language       // set for code components, empty for configs/prompts
    Note     string
}

HostedToolDef {
    Class    string     // "WebSearchTool" | "FileSearchTool" | "ComputerTool" | ...
    SDK      SDK
    Location              // file_path, start_line, end_line (flat in JSON)
    Kwargs   *KwargTree
}

HostedToolRef {
    Class    string         // matches HostedToolDef.Class
    Resolved *HostedToolDef // nil if not resolved
    DefIndex int            // pre-sort index into inv.HostedTools; remapped by sort permutation. -1 = not resolvable.
}

MCPServerDef {
    Class     string     // Python: "MCPServerStdio" | "MCPServerSse" | "MCPServerStreamableHttp"
                         // TS (Claude SDK): "McpStdioServerConfig" | "McpSSEServerConfig" | "McpHttpServerConfig" | "McpSdkServerConfigWithInstance" | "createSdkMcpServer"
                         // TS (OpenAI):     "MCPServerStdio" | "MCPServerSSE" | "MCPServerStreamableHttp" | "MCPServers"
    Transport string     // "stdio" | "sse" | "streamable_http" | "sdk" | "multi"
    Language  Language   // python | typescript
    SDK       SDK
    Location              // file_path, start_line, end_line (flat in JSON)
    Kwargs    *KwargTree
}

MCPServerRef {
    Class    string        // matches MCPServerDef.Class
    Resolved *MCPServerDef // nil if not resolved
    External bool
    DefIndex int           // pre-sort index into inv.MCPServers; remapped by sort permutation. -1 = external / TS / not resolvable.
}

SubagentDef {
    Name            string
    Description     string
    Tools           []string    // verbatim tokens from frontmatter tools: field (incl. mcp__ refs)
    ToolGrants      []ToolGrant  // Tools parsed via the permission grammar
    DisallowedTools []string
    Model           string
    PermissionMode  string      // "default" | "acceptEdits" | "bypassPermissions" | "plan" | ...
    MCPServers      []string
    Skills          []string
    HasHooks        bool        // true only when hooks: is a non-empty mapping
    Isolation       string      // "" | "worktree"
    Location                    // file_path = path to .md; Line = opening "---"; EndLine = closing "---"
    ToolsOmitted    bool        // in-memory (json:"-"): frontmatter has no `tools` key
    Canonical       bool        // in-memory (json:"-"): found under .claude/agents/ (discovery pass 1)
}

// ToolGrant is one parsed entry from a markdown agent's tools: / allowed-tools:
// list, reusing the settings.json permission grammar (see ParsePermissionRule).
ToolGrant { Tool, Pattern, Raw string }

SkillDef {
    Name                   string
    Description            string
    AllowedTools           []string    // verbatim (space-separated or YAML-list)
    ToolGrants             []ToolGrant
    ArgumentHint           string
    DisableModelInvocation bool
    Location                           // file_path = SKILL.md path
}

SlashCommandDef {
    Name                   string      // file basename without .md (Claude Code derives the command from the path)
    Description            string
    AllowedTools           []string
    ToolGrants             []ToolGrant
    Model                  string
    ArgumentHint           string
    DisableModelInvocation bool
    Location                           // file_path = command .md path
}

PluginManifest {
    Kind     string         // "plugin" | "marketplace"
    Name     string
    Plugins  []PluginEntry  // catalog entries (marketplace.json); empty for a plain plugin.json
    Location                // file_path = the .json path
}
// PluginEntry.Source is a normalized human-readable string. A plain string
// source in the JSON ("./local-path") survives verbatim; a recognized object
// source ({"source":"git-subdir","url":"…","path":"…"}) is formatted as
// "<source>:<url>#<path>"; any unrecognized object shape falls back to its
// raw JSON. See normalizePluginSource in internal/analysis/plugins.go.
PluginEntry { Name, Source string }

PermissionRule {
    Tool    string  // "Bash" | "Read" | "Edit" | "WebFetch" | "MCP" | "Agent" | ...
    Pattern string  // empty for bare tool; "npm run *" for "Bash(npm run *)"
    Raw     string  // original string from JSON for attribution
    Line    int     // 1-indexed line of this rule's string literal in settings.json
}

ClaudePermissions {
    Allow []PermissionRule
    Deny  []PermissionRule
    Ask   []PermissionRule
}

ClaudeSettings {
    Location                          // whole-file: Line = 1, EndLine = line count
    Permissions     ClaudePermissions
    DefaultMode     string
    AdditionalDirs  []string
    HasEnvBlock     bool
    HasHooks        bool
    HasSandboxBlock bool
}

ClaudeAgentOptionsDef {
    Location                          // file_path = .py path of the ClaudeAgentOptions(...) call
    Kwargs *KwargTree                 // captured constructor kwargs (in-memory; not serialized).
                                      //   permission_mode read by repo_claude_options_permission_mode_is;
                                      //   max_turns / disallowed_tools absence read by
                                      //   repo_claude_options_max_turns_missing /
                                      //   repo_claude_options_disallowed_tools_missing
    Opaque bool                       // true when the call used **unpacking
}

// Top-level output
ScanResult {
    ScanID             string
    Repo               string
    Languages          []Language          // recon, by file extension
    SDKs               []SDK               // inventory, observed in code
    Manifest           ScanManifest
    Tools              []ToolDef
    Agents             []AgentDef
    HostedTools        []HostedToolDef
    MCPServers         []MCPServerDef
    Subagents          []SubagentDef
    Skills             []SkillDef
    SlashCommands      []SlashCommandDef
    PluginManifests    []PluginManifest
    ClaudeSettings     []ClaudeSettings
    Findings           []Finding
    Surfaces           []SurfaceReadiness
    OverallScore       float64
    RulesSource        string              // repo the rule pack came from
    RulesVersion       string              // resolved rules SHA / signed-bundle digest (folded into ScanID)
    RulesFromCache     bool                // true if rules came from cache (network skipped/unreachable)
    RulesStale         bool                // cached signed bundle whose channel statement has expired
    RulesSchemaVersion int                 // pack manifest schema_version
    RulesSchemaNewer   bool                // pack targets a newer schema than this build (rules skipped)
    RulesSkipped       []string            // rule IDs skipped (forward-incompatible)
    RulesOrigin        RulesOrigin         // provenance: signed channel / unsigned custom / unsigned default
    // (representative — see internal/models/models.go for the full set, incl.
    //  Dependencies, Vulnerabilities, ProjectedScores)
}
```

`scanner.Run` returns `(ScanResult, error)` — the whole result is the
record, and both output formats render from it (the human summary lists
findings and readiness; `--format json` marshals the struct directly).

`ScanID` is derived deterministically from a stable identity label (the
`RemoteURL` for a remote scan, or the target's **basename** for a local scan —
never the absolute mount point, so the same repo checked out at different paths
yields the same ID), every inventoried
file list (Python, TypeScript, JavaScript, YAML, JSON, Markdown — each sorted
independently and folded in with a label so OS-walk order never leaks and a
TS-only or markdown-only repo gets an honest ID), the resolved rules
version, the engine's supported schema version, and the rules-origin tag
(`signed:<channel>` / `unsigned:custom` / `unsigned:default`), so identical
inputs produce diff-comparable JSON across runs — and a different rule pack, a
different engine schema, or a different rules provenance each yields a distinct,
honest ID.

**Language-field discipline**: `ToolDef`, `AgentDef`, and `MCPServerDef`
carry a `Language` field populated by every discovery path and consulted
by the rule detector's language gate (so a `language: python` rule does
not fire against a TS agent). `HostedToolDef`, `GuardrailDef`,
`SessionUse`, and `SubagentDef` do not carry a `Language` field — none
are consumed by language-gated rule detectors today. A future rule that
needs to gate on hosted-tool language would require adding the field to
`HostedToolDef` and a corresponding gate.

Discipline rules:

- **`Location` embed.** `ToolDef`, `AgentDef`, `HostedToolDef`, `MCPServerDef`,
  `SubagentDef`, `GuardrailDef`, `SessionUse`, and `ClaudeSettings` all embed
  a shared `Location{FilePath, Line, EndLine}` struct anonymously, so JSON
  stays flat (`entity.file_path`, `entity.start_line`, `entity.end_line`).
  `Line` and `EndLine` are both 1-indexed and inclusive. Single-line entities
  set `EndLine == Line` — that is a valid state, not a placeholder. The
  contract is `EndLine >= Line >= 1` for any populated entity; `EndLine == 0`
  is legacy/uninitialized and the human renderer collapses such records to
  `file:N` form. Rule detectors that emit a `Finding` MUST propagate the
  entity's `Line` to `Finding.Line` so jump-to-source works from a finding —
  this is currently done for all six scopes (tool, agent, subagent, skill, slash_command, repo).
- **No source-text storage.** The inventory is a structured *index of
  locations*; consumers fetch source by reading the file at
  `(FilePath, Line, EndLine)`. `RawSource` is deliberately **not** included
  on `ToolDef` — carrying full function bodies in memory and then in JSON is
  wasteful, and the LLM enrichment path that would consume them is not yet
  wired.
- `ToolDef.Config` carries decorator kwargs (`strict_mode`, `failure_error_function`,
  hosted-tool args) captured at discovery time. Detectors read these fields
  instead of re-parsing the decorator from inside a rule.
- `ToolDef.Facts map[string]string` is reserved for detector-injected body
  facts (e.g., "this function shells out") that downstream steps can read
  without re-walking the AST.
- `AgentComponent.Path` always uses forward slashes (`filepath.ToSlash`),
  even on Windows. This keeps manifest output platform-stable so JSON
  consumers and snapshot tests don't see `/` vs `\` differences.
- `Components` is sorted by `(Kind, Path)` for byte-stable JSON output.

---

## 4. Package layout

```
cmd/trustabl/                    CLI entry point (cobra).
│                                main.go (scan/rules/version) + mcp.go (mcp).
cmd/rulesctl/                    Rules PUBLISHER tool (keygen/bundle/sign/verify). NOT shipped to users
│                                (goreleaser builds only cmd/trustabl); used by agent-reliability-rules CI.
internal/
├── models/                      Cross-boundary types. JSON-tagged. Zero deps.
├── ingestion/                   Importer + Normalizer.
├── progress/                    Real-time scan progress (stderr-only).
│   ├── reporter.go              Reporter iface, Mode, PickMode, nop.
│   ├── plain.go                 Static-line reporter (piped human).
│   └── tty.go                   bubbletea model + TTYReporter (interactive).
├── logx/                        Leveled --verbose/--debug diagnostics (stderr-only,
│                                nil-safe, leaf package).
├── pathclass/                   Test-path classification (Classify(relPath) →
│                                models.SurfaceOrigin). Pure function, no AST, no
│                                I/O, leaf package. See architecture §2 Step 4c.
├── analysis/
│   ├── astutil/                 Tiny tree-sitter ergonomic layer (NodeText,
│   │                            Walk, FindAll, FunctionName, FunctionParams,
│   │                            FunctionDocstring, FunctionHasTypedParams,
│   │                            KwargValue). TS helpers: NewTSParser,
│   │                            NewTSXParser, ParserKindForExtension,
│   │                            TSImportAliases, TSImportAliasesAny,
│   │                            TSObjectKwargs, TSCalleeText.
│   ├── discovery.go             Python tool discovery passes (DiscoverTools,
│   │                            kindFromDecorators, decorator-kwarg capture;
│   │                            stamps a structural shells_out fact via
│   │                            pythonBodyShellsOut so agent rules can see a
│   │                            decorated tool that shells out).
│   ├── claim_use.go             pythonClaimUse: the claim_use fact on a decorated
│   │                            tool with a `claim` parameter (unused /
│   │                            passthrough / checked / wrapped), plus
│   │                            openAIToolHasInputGuardrail, stampFactoryClaim.
│   ├── claim_mediators.go       ApplyClaimMediators: repo-level CrewAI / Pydantic AI /
│   │                            Claude / ADK pre-tool hooks mark a claim as wrapped.
│   ├── claude_claim.go          claudeInputKeys / claudeClaimUse: the claim as a
│   │                            Claude @tool input-schema key read from args.
│   ├── ts_claim_use.go          stampTSOpenAIClaim / tsClaimUse: claim_use on a
│   │                            TS OpenAI Agents tool({...}) execute function.
│   ├── agents.go                Python agent / guardrail / session discovery and
│   │                            edge resolution (DiscoverAgents, DiscoverGuardrails,
│   │                            DiscoverSessions, ResolveEdges, SessionClasses).
│   ├── claude_agent_accessors.go Typed Claude AgentDef kwarg accessors
│   │                            (ClaudeBuiltinTools, ClaudeDisallowedTools,
│   │                            ClaudePermissionMode, etc.).
│   ├── claude_settings.go       .claude/settings.json parser (DiscoverClaudeSettings,
│   │                            ParsePermissionRule).
│   ├── subagents.go             .claude/agents/*.md frontmatter parser + flat-collection
│   │                            shape fallback (DiscoverSubagents, parseSubagentFile).
│   ├── markdown_agents.go       Shared tool-grant parser (splitToolGrants, parseToolGrants)
│   │                            reused by subagent/skill/command discovery.
│   ├── skills.go                SKILL.md frontmatter parser (DiscoverSkills).
│   ├── slash_commands.go        .claude/commands/*.md AND <plugin-root>/commands/*.md
│   │                            frontmatter parser (DiscoverSlashCommands).
│   ├── plugins.go               .claude-plugin/{plugin,marketplace}.json parser (DiscoverPlugins).
│   ├── hosted_tools.go          OpenAI hosted-tool class set (HostedToolClasses, 11 classes).
│   ├── mcp_servers.go           OpenAI MCP server class set (MCPServerClasses, 3 transports)
│   │                            + with-statement alias resolver.
│   ├── adk_agents.go            ADK agent + FunctionTool discovery (DiscoverADKAgents, DiscoverADKTools).
│   ├── adk_hosted_tools.go      ADK built-in hosted-tool class set + classifier (ADKHostedToolClasses).
│   ├── ts_discovery.go         TS Claude SDK tool() factory discovery (DiscoverTSTools).
│   ├── ts_agents.go            TS AgentDef discovery (inline-in-query + typed-const).
│   ├── ts_handler_facts.go      tsHandlerFacts (shared by all TS tool discovery): shells_out, writes_fs, http_call, dynamic_url (non-literal HTTP URL arg: the SSRF signal), url_scheme_unpinned (dynamic URL with no literal `https://` prefix: the HTTPS-pinning signal).
│   ├── ts_http_clients.go       HTTP client forms for tsHandlerFacts: imported-under-another-name libraries, extra verbs, same-file axios.create / got.extend / ky.create instances (timeout, base URL, constant URL).
│   ├── ts_mcp_servers.go       TS MCP server discovery (createSdkMcpServer + 4 config literals).
│   ├── ts_adk_agents.go         Google ADK TS agent discovery (5 constructors).
│   ├── ts_adk_hosted_tools.go   Google ADK TS hosted-tool class set (13 classes) + classifier.
│   ├── ts_adk_tools.go          Google ADK TS tool discovery (new FunctionTool({...})).
│   ├── ts_openai_agents.go      OpenAI TS agent discovery (new Agent + Agent.create).
│   ├── ts_openai_guardrails.go  OpenAI TS guardrail factory discovery (4 defineX factories).
│   ├── ts_openai_hosted_tools.go OpenAI TS hosted-tool factory set (9 factories) + classifier.
│   ├── ts_openai_mcp_servers.go OpenAI TS MCP server discovery (3 transports + MCPServers wrapper).
│   ├── ts_openai_sessions.go    OpenAI TS session discovery (3 classes + 1 factory).
│   ├── ts_openai_tools.go       OpenAI TS tool discovery (tool({...}) factory).
│   ├── heuristics.go            Domain helpers shared by every detector path:
│   │                            FindFunctionNode, IsHTTPCall, ResolveClientAliases,
│   │                            IsHTTPCallNode, IsPathishParam.
│   ├── local_flow.go            One-function local name flow for tool_param_reaches_url and call_uses_unnormalized_path_param (LocalBindings, ValueRefs, PropagateNames, PathValidators).
│   ├── py_self_clients.go       ResolveSelfClients: self.<attr> HTTP clients built once in the same class's __init__.
│   ├── scoring.go               Per-surface + overall scoring.
│   └── detectors/               Detector interface + Registry runtime only.
│       └── detector.go          Detector iface, Registry, New(ds), Subset, Run.
├── rules/                       YAML-driven detection engine. Authoritative.
│   ├── schema.go                PolicyFile / RuleDef / MatchExpr types.
│   ├── schema_version.go        SupportedSchemaVersion const (engine ↔ pack gate).
│   ├── loader.go                Validating YAML loader (recursive walk; skips manifest.yaml). Rejects repo_has_sdk_in_code values that are not SDK-enum tokens (catches the claude_sdk-vs-claude_agent_sdk silent never-fire), and tool_claim_use values outside absent / unused / passthrough / checked / wrapped.
│   ├── predicates.go            One Pred* per detection primitive. TS-aware: PredHasShellCall/PredHasWriteCall/PredHasCodeExecCall/PredHasDynamicURLCall / PredHasUnpinnedSchemeURLCall read the shells_out/writes_fs/code_exec/dynamic_url/url_scheme_unpinned facts for TypeScript and walk the AST for Python; PredHasBodyText uses a [Line, EndLine] span substring fallback (bodyTextFromSpan), kept for textual-absence checks only.
│   ├── evaluator.go             MatchExpr.Evaluate — recursive walker.
│   └── rule_detector.go         RuleDetector adapter + LoadRegistry.
│                                (No embed.go: rules are not embedded — see rulesource.)
├── rulesign/                    Trust core (verify-only — no signing in the binary).
│   ├── digest.go                CanonicalDigest + WriteCanonicalTar (reproducible sha256 / artifact over a normalized tar; shared by the publisher).
│   ├── keyring.go               Embedded Ed25519 trust keyring; verify-by-key-ID + validity windows.
│   ├── keyring.json             Embedded trust keyring (the signing public key[s]; non-empty in a release build).
│   ├── statement.go             Signed channel statement: parse + VerifyStatement (sig/channel/freshness/anti-rollback/digest).
│   └── channelstate.go          Per-channel anti-rollback floor + offline pointer in the cache dir.
├── rulepub/                     Publisher-side counterpart to rulesign (imported only by cmd/rulesctl, never the scanner).
│   └── rulepub.go               GenerateKeypair / Bundle / SignStatement — share rulesign's digest + signing-payload encoding.
├── rulesource/                  External-rules resolution (Source interface: gitSource + releaseSource).
│   ├── git.go                   resolveRef / cloneInto via go-git (gitSource).
│   ├── releasesource.go         Signed-channel resolve: verify → fetch → digest-bind → install (releaseSource).
│   ├── githubtransport.go       GitHub Releases transport (statement + bundle by digest).
│   ├── genesis.go               Build-embedded per-channel genesis version floor (trust-on-first-use rollback guard).
│   ├── cache.go                 Cache layout + current-pointer helpers.
│   ├── manifest.go              manifest.yaml read + schema-compatibility gate.
│   └── rulesource.go            Source interface; Resolve / Pull; SourceFor; Config; Resolved; DefaultRepoURL.
├── sarif/                       SARIF 2.1.0 output renderer (`--format sarif`).
│   ├── types.go                 SARIF struct definitions.
│   └── render.go                Render(ScanResult) + helpers (severity, locations, fingerprints).
├── mcpserver/                   Stdio MCP server frontend over scanner.Run.
│   ├── jsonrpc.go               JSON-RPC 2.0 stdio framing (no third-party SDK).
│   └── server.go                MCP methods (initialize/tools-list/tools-call) + scan tool.
├── forge/                       Pre-coding SKILL.md generator (trustabl forge).
│   ├── detect.go                Detect (dep-manifest recon → categories + (category, language) pairs),
│   │                            DetectCategories, MergeCategories (dedup + sort two category slices),
│   │                            SelectTracing (languages + pairs + backends for the Runtime Tracing section).
│   ├── tracing.go               emitRuntimeTracing + the languageBlocks / frameworkRecipes / backendBlocks tables.
│   ├── tracingtext/             Embedded markdown text of the Runtime Tracing section.
│   ├── claims.go                emitToolCallClaims + the claimPlacements table.
│   ├── claimtext/               Embedded markdown text of the Tool-Call Claims section.
│   └── gen.go                   Generate (single-pack skill-scope, kept for compat),
│                                GenerateCombined (multi-SDK all-scope output),
│                                matchConditionForScope, Stamp.
├── review/                      Human renderer (read-only; no file writes).
└── inference/                   BYOK inference router (interface + cache).

The YAML rule packs themselves live in the **separate** `agent-reliability-rules`
repository (`https://github.com/trustabl/agent-reliability-rules`), not in this
tree — that is what `trustabl scan` pulls and runs. `testdata/rules-fixture/`
(with a `manifest.yaml` declaring `schema_version`) is an in-engine **test
mirror** of those packs, injected via `os.DirFS` so `go test` validates rules
without network access. The mirror and the live repo must be kept in sync — see
the "Two-repo rule model" section in [`CLAUDE.md`](CLAUDE.md).
```

### `internal/analysis/heuristics.go` — the shared-helper boundary

Domain-level utilities the rules package and any future Go-native detector
need:

- `FindFunctionNode(t, pf)` — relocate a tool's `function_definition` node. The
  line is the primary key (an exact name match on the same line is the confident
  hit; a name mismatch from a `name=` override — e.g. AutoGen `register_function`
  or a Pydantic / LangChain factory — still resolves via the line), so the
  body-scan predicates keep working when the tool's `Name` differs from the
  wrapped function's.
- `IsHTTPCall(callee)` — exact-text match against the known HTTP client API
  surface (the direct-call check).
- `ResolveClientAliases(fn, src)` — walks a function body and maps local
  variables bound to a client constructor (`requests.Session()`,
  `httpx.Client()/AsyncClient()`, `aiohttp.ClientSession()`, including
  `with ... as c:`) to their canonical module. Same-function scope, plus one
  exception: a `self.<attr>` client resolved by `ResolveSelfClients`
  (`py_self_clients.go`), returned under the key `"self.<attr>"`. Cross-module
  aliases and aliased constructor imports are not resolved.
- `ResolveSelfClients(fn, src)` — for a method of a class, maps `self.<attr>` to a
  client type when `__init__` (the class's only one) assigns it directly in its body
  (not inside `if` / `try` / loops) from a known constructor and nothing else in
  the class binds that attribute (no other assignment, augmented / tuple / `for` /
  `with` target, `del`, or `setattr(self, ...)`). Same class only: no inheritance,
  no other class, no other file. Resolved through `self.<attr>` only for request
  verbs (`get`, `post`, `put`, `delete`, `patch`, `head`, `options`, `request`). A
  constructor's `headers=` / `follow_redirects=` feed MCP-226 / MCP-227.
- `BoundedTimeoutClients(fn, src)` — the receivers (local variable or `self.<attr>`) whose
  constructor sets a client-level `timeout` (not `None`; a `**` spread counts). The
  `call_without_kwarg` predicate treats a call through such a client that sets no
  timeout itself as bounded; an explicit `timeout=None` on the call still fires.
- `IsHTTPCallNode(call, src, aliases)` — resolves a call node to its canonical
  HTTP callee, handling both direct calls and aliased session/client calls
  (`s.get(...)` → `requests.get`). The timeout and dynamic-URL predicates use
  it so a reused session/client is no longer invisible.
- `IsPathishParam(name)` — word-boundary check against path/file/dir names so
  `editor_id` does not match `_dir`.

`KwargValue(call, src, name)` is in `astutil` because it is pure tree-sitter and
has no domain knowledge. It returns a keyword argument's value text plus a
presence flag, so callers can distinguish absent from present-but-`None`.

---

## 5. The rules engine: schema, evaluator, loader

YAML rule files live in the external `agent-reliability-rules` repository (and, for
tests, the interim `testdata/rules-fixture/` copy), grouped first by detector
category and then by topic. Each file is a single `policy:` block with one or
more rules:

```yaml
policy:
  id: claude_sdk_network
  name: Network call hygiene
  category: claude_sdk
  description: >
    Rules covering outbound network calls made from inside agent tools.
rules:
  - id: CSDK-003
    title: Network call has no timeout
    scope: tool
    severity: high
    confidence: 0.85
    applies_to: [claude_sdk_tool, mcp_tool]
    match:
      call_without_kwarg:
        callees: [requests.get, requests.post, ...]
        missing: timeout
    explanation: >
      An agent tool that makes a network request without a timeout ...
    fix: Pass `timeout=` (typically 5–30s) to the request.
```

### Adding a rule

1. Pick the right category subdirectory (`claude_sdk/`, `openai_sdk/`,
   `google_adk/`, or `mcp/`) in the rules repository.
2. Either append to an existing topic file or create a new `<topic>.yaml`
   file — the loader walks the rules FS recursively, so new files are picked
   up automatically with no engine change.
3. Use a fresh rule ID that does not collide with any existing ID across all
   policy files (the loader rejects duplicates).
4. If your rule needs a primitive the schema does not yet expose, extend
   `MatchExpr` in `schema.go` and add a corresponding `Pred*` function in
   `predicates.go`. The evaluator wires them together by name.
5. Add at least one fire case and one silent case for the new rule to
   `policyRuleCases` in
   [internal/rules/policies_test.go](internal/rules/policies_test.go). The
   `TestPolicyRules_AllRulesCovered` guard fails at build time if a shipped
   rule has no test coverage — this is contract, not best practice.

### §5.1 META findings (engine-emitted, not YAML-driven)

The policy-selection step emits up to five engine-level META findings before any rule runs. These
are not backed by YAML policy files: META-001..003 come from `SelectAndEmitMETA`,
META-004 from `EmitCoverageMETA`, and META-005 from `EmitSkippedRulesMETA`, all in the scanner.

| ID       | Trigger                                                    | Severity | Intent                                               |
| -------- | ---------------------------------------------------------- | -------- | ---------------------------------------------------- |
| META-001 | An SDK is observed in code (`SDKsDetected`) but Trustabl has no policy pack for it | info | Honest "unaudited SDK" signal — silence on an unknown SDK is wrong |
| META-002 | An SDK appears in declared deps (`SDKDeps`) but no code use was observed | info | Dep declared but not used — surfaces drift between manifests and code |
| META-003 | An `AgentDef` has `Opaque=true` (`Agent(**config)` or `tools=non-literal`) | info | Agent analysis is partial; tool-graph predicates on this agent are unreliable |
| META-004 | An audited SDK (Claude/OpenAI) was observed but **no loaded rule was applicable** to any discovered tool/agent | info | Distinguishes "could not audit" from "audited, clean" — prevents a false clean bill when discovery extracted nothing a rule targets |
| META-005 | One or more rules were **skipped** — they need a newer engine (a forward-incompatible scope / `applies_to` / language / predicate) | info | Honest "rules skipped" signal — a forward-compatible pack ran without the rules this build cannot evaluate (emitted by `EmitSkippedRulesMETA`) |

META-004 is emitted by `EmitCoverageMETA` (post-policy-selection, using
`Registry.ApplicableCategories`) — `Applies()` true means a rule was relevant,
not that it fired, so a genuinely clean repo still suppresses META-004.

META findings use `RuleID = "META-001"` etc. and `Category = ""` (no category
filter applies to them). They are included in `ScanResult.Findings` and
emitted in both human and JSON output formats.

### Evaluator semantics ([evaluator.go](internal/rules/evaluator.go))

`MatchExpr.Evaluate` is a recursive conjunctive walker:

- An empty `MatchExpr` returns true (vacuously matches; useful for a
  `scope: repo` rule with no predicate body, gated solely by `applies_to`).
  At tool/agent/subagent scope an empty match would fire on every instance, so
  the loader rejects it there (see Loader contract below).
- Every set field on a node contributes one boolean to a logical AND: all
  combinators, all primitives, and all nested struct predicates that are
  non-nil must hold for the node to match.
- The combinators `all` and `any` recurse; `not` negates the whole subtree.

The conjunctive default makes simple one-predicate rules read naturally as
YAML, while combinators are available when a rule needs disjunction or
negation.

### Loader contract ([loader.go](internal/rules/loader.go))

- `fs.WalkDir` from the FS root, picking up every `*.yaml` recursively.
- File handles are closed inside the per-file decode helper, not deferred to
  Load's return — so the descriptor budget is bounded by iteration, not by
  total policy count.
- `KnownFields(true)` rejects unknown YAML keys (catches typos like
  `has_blah` immediately).
- Required-field validation, enum validation (severity / category),
  duplicate-rule-ID detection across files. Every error is collected via
  `errors.Join` so a contributor sees every problem in one run.
- **Closed-value predicates**: a `repo_has_sdk_in_code` value that is not an
  SDK-enum token, or a `tool_claim_use` value outside `absent` / `unused` /
  `passthrough` / `checked` / `wrapped`, is rejected, since either would
  silently never match.
- **`applies_to`-vs-scope** check (`validAppliesToForScope`): the declared
  `applies_to` kinds must be legal for the rule's `scope`.
- **`match`-vs-scope** check (`MatchExpr.outOfScopePredicates`): every predicate
  set in `match:` must be one the rule's scope actually evaluates. A predicate
  outside the scope's set (e.g. a tool predicate like `has_docstring` on an
  `agent` rule) is rejected at load time — otherwise the scope's `Evaluate*`
  method, which only dispatches its own predicates, would silently drop the
  clause and the rule would fire more broadly than authored. The per-scope
  predicate set (`predicatesByScope`) is the lockstep mirror of the four
  `Evaluate*` methods; the check recurses through `all`/`any`/`not`.
- **Empty-match guard**: an empty top-level `match: {}` is vacuously true, so
  it is accepted only at `scope: repo` (the fires-once singleton pattern). At
  tool/agent/subagent scope it would fire on every instance — almost always a
  forgotten predicate — so the loader rejects it.

### Rule source ([internal/rulesource/](internal/rulesource/))

The engine embeds no rules. `cmd/trustabl` resolves the `agent-reliability-rules`
repository into an `fs.FS` (see §2 — Rule resolution) and passes it to
`scanner.Run` via `Config.RulesFS`; the loader walks that FS, skipping the
top-level `manifest.yaml`. Tests inject `testdata/rules-fixture/` via
`os.DirFS`, and any `fs.FS` (e.g. an `fstest.MapFS`) can be handed to
`LoadRegistry` to exercise alternate rule sets.

### Detector interface boundary ([detectors/detector.go](internal/analysis/detectors/detector.go))

The `detectors` package is interface + runtime only. It owns six typed
interfaces — `ToolDetector`, `AgentDetector`, `RepoDetector`, `SubagentDetector`, `SkillDetector`, `SlashCommandDetector` — and the
`Registry` type that runs them. `Registry.New(tool, agent, repo, subagent, skill []…)` accepts
five slices (`WithSlashCommand` adds the sixth); `Run`, `Subset(cats…)`, `ApplicableCategories`, and `Count`
operate on the union. There is no single `Detector` interface and no
`Singleton` flag — scope is now an explicit choice at construction time.

The package deliberately ships no concrete detectors. Any producer (the rules
engine today; potentially a future Go-native or LLM-judged producer) builds
its own typed slices and hands them to `detectors.New(...)`. This keeps the
runtime agnostic to where a rule comes from.

### Rule lifecycle

From YAML source in the rules repository to a `Finding` emitted at scan time:

```mermaid
flowchart LR
    yaml["agent-reliability-rules<br/>&lt;sdk&gt;/&lt;topic&gt;.yaml"]
    resolve["rulesource.Resolve<br/>· go-git clone/fetch<br/>· cache fallback<br/>· schema_version gate"]
    fs[("Config.RulesFS<br/>(fs.FS)")]
    loader["rules.Load<br/>· KnownFields(true)<br/>· required-field validation<br/>· severity/category/scope enums<br/>· applies_to-vs-scope check<br/>· match-vs-scope check<br/>· cross-file ID uniqueness"]
    rules[("[]PolicyFile")]
    loadfor["rules.LoadFor(SDKsDetected)<br/>filters by inventory"]
    wrap["wrap each RuleDef as<br/>ToolRuleDetector / AgentRuleDetector / RepoRuleDetector / SubagentRuleDetector"]
    registry[("detectors.Registry")]
    evaluate["MatchExpr.Evaluate<br/>(recursive conjunctive walker)"]
    finding[("Finding<br/>RuleID · Severity · Confidence<br/>Explanation · SuggestedFix")]

    yaml --> resolve --> fs --> loader --> rules --> loadfor --> wrap --> registry
    registry -- "Run(profile, inv, parsed)" --> evaluate --> finding
```

---

## 6. Test strategy

Coverage is split across three layers, each with a focused contract:

1. **Predicate unit tests** ([predicates_test.go](internal/rules/predicates_test.go)).
   Each `Pred*` function in
   [internal/rules/predicates.go](internal/rules/predicates.go) is
   exercised against tiny Python snippets — the AST building blocks are
   verified in isolation.
2. **Per-rule fire/silent tests** ([policies_test.go](internal/rules/policies_test.go)).
   A table of `policyRuleCases` drives one fire and one silent case per
   shipped rule, loading the actual YAML from `testdata/rules-fixture/` via
   `os.DirFS`. Cases with `lang: typescript` are routed through `parseTSTool`
   / `parseTSAgentInline` helpers that run real TS discovery; Python cases
   use the existing Python parse path. `TestPolicyRules_AllRulesCovered` fails
   if any shipped rule (including TypeScript rules) lacks **both** a fire case
   (`wantFires=true`) and a silent case (`wantFires=false`) — one case alone
   would pass a predicate that is hard-wired to always fire (or never fire), so
   both are required. Adding a rule without both test cases is therefore a build
   failure regardless of language.
3. **End-to-end sweep** ([scanner_test.go](internal/scanner/scanner_test.go)).
   `TestScanExamples_NoCrash` walks every immediate subdirectory of
   `testdata/corpus/` (skipping the `ToolBench` dataset) and runs `scanner.Run`
   on each. It asserts no error and a populated manifest — *not* specific
   findings. The point is regression coverage: weird real-world code
   shouldn't panic the discovery pass.
4. **Determinism regression** ([determinism_test.go](internal/scanner/determinism_test.go)).
   `TestScanDeterministic` runs `scanner.Run` twice over
   `testdata/deterministic-fixture` and asserts that `ScanID` is identical
   across both runs. This enforces the §7 contract mechanically so a
   non-deterministic scan is a build failure, not a latent bug.

Real-world examples in `testdata/corpus/` are NOT a controlled fixture and are
not expected to trigger every rule. Per-rule correctness lives in
`policies_test.go`.

## 7. Determinism contract

Two invariants are load-bearing for the user-facing experience:

1. **Same inputs → same `ScanID`.** Derived from a stable identity label
   (`RemoteURL`, or the local target's basename — not the absolute path), every
   inventoried file list (Python, TypeScript, JavaScript, Go, C#, PHP, Rust,
   YAML, JSON, Markdown — each sorted independently and folded in under a label),
   and the resolved
   rules version, so neither file ordering from the OS walk nor the machine-
   specific mount point leaks into the ID.
   Folding all file lists — not just Python — keeps the ID honest for TS-only
   and markdown-only repos, where a Python-only ID would collide across
   materially different scans. Because the rules version is folded in, a scan
   run against a different rule pack produces a distinct ID — the ID is honest
   about which rules were applied, not just which code was scanned.
2. **Same inputs → byte-stable report.** The findings slice is assembled in a
   fixed order — META findings first (in emission order), then the rule findings
   sorted by `(RuleID, FilePath, StartLine, EndLine, ToolName, Title)`, then
   (under `--vuln-scan`) the synthesized vulnerability findings appended last;
   the inventory slices (`HostedTools`,
   `MCPServers`, `Subagents`, `Skills`, `SlashCommands`, `PluginManifests`,
   `ClaudeSettings`) and `Components` (by `(Kind, Path)`) are sorted by
   `FilePath` before marshaling. Ordered fields *within* an entity are sorted
   too — e.g. `ToolDef.ParamNames` is sorted in every discovery path, since the
   TS paths build it by ranging a Go map whose iteration order is random. The
   JSON output is therefore diff-stable across runs.

This matters because CI consumers diff scan output. A non-deterministic scan
means spurious diffs on every run, which trains users to ignore the diff
entirely.

The contract is enforced in
[internal/scanner/determinism_test.go](internal/scanner/determinism_test.go) and
[internal/scanner/scanid_test.go](internal/scanner/scanid_test.go):

- `TestScanDeterministic` — two `scanner.Run` calls over
  `testdata/deterministic-fixture` produce identical `ScanID` values, and a
  different rules version changes it.
- `TestScanDeterministic_TSReportByteStable` — repeated runs over the TS fixture
  marshal to byte-identical JSON (catches ordered-field nondeterminism like an
  unsorted `ParamNames`, which `ScanID` alone cannot see).
- `TestScanID_FoldsAllFileLists` / `TestScanID_StableUnderReordering` — the
  `ScanID` changes when any inventoried file list (TS/JS/Go/C#/PHP/Rust/Markdown/
  JSON/YAML, not just Python) changes, yet is invariant under file-walk reordering.

A change that violates any of these is a build failure.

New ordered output MUST be sorted deterministically before emitting. No
timestamp, no map iteration order, no goroutine scheduling may influence output.

---

## 8. CLI surface ([cmd/trustabl/main.go](cmd/trustabl/main.go))

```
trustabl scan <target> [--detectors=…] [--format=human|json|sarif]
                       [--output=PATH|-o PATH]
                       [--json-out=FILE] [--sarif-out=FILE] [--bom-out=FILE]
                       [--strict] [--no-color] [--no-progress]
                       [--rules-repo=URL] [--rules-ref=REF] [--channel=NAME]
                       [--no-rules-update] [--vuln-scan] [--include-test-paths]
trustabl forge [target] [--policy=CATEGORY,…] [--lang=LANG,…]
                        [--output=PATH|-o PATH] [--rules-ref=REF]
trustabl enrich        [-i SCAN_JSON] [-r REPO_ROOT] [-o OUTPUT_FILE]
                       [--diff] [--apply] [--only-enriched] [--rule RULE_ID]
                       [--langsmith] [--langsmith-project NAME]
trustabl mcp           [--rules-repo=URL] [--rules-ref=REF] [--no-rules-update]
trustabl rules pull    [--rules-repo=URL] [--rules-ref=REF]
trustabl rules validate [DIR]
trustabl vulndb pull   [--no-update]
trustabl llm           list | key set|get|delete | model set | provider set|list
trustabl capabilities
trustabl version

Global (persistent) flags, valid on every subcommand:
                       [-v|--verbose] [--debug]   stderr diagnostics; --debug implies --verbose
```

`--rules-repo` (env `TRUSTABL_RULES_REPO`) overrides the rules repository URL;
`--rules-ref` selects a branch or tag; `--channel=NAME` resolves rules from a
signature-verified release channel instead of the git source (see §2 — Rule
resolution; `scan` only — the `mcp` and `rules pull` frontends do not expose
`--channel`); `--no-rules-update` skips the network fetch and uses the local
cache only (and, with `--vuln-scan`, pins the OSV snapshot to the cache too).
`--vuln-scan` matches concretely-pinned dependencies against a cached OSV
snapshot and emits CVE/GHSA findings (see §2 — Vulnerability matching);
`--bom-out=FILE` writes a CycloneDX BOM. `--output`/`-o` writes the report to a
file instead of stdout (the report is rendered before the file is opened, so
it is written even when findings raise a nonzero exit code, which is what lets
a code-scanning workflow upload the SARIF on `if: always()`). `--include-test-paths`
opts a test-path finding (`Finding.Origin == models.OriginTest`; see §2 — Step
4c) back into `Surfaces`/`OverallScore` and the exit-code gate; by default such
a finding is still reported in every format, just excluded from scoring and
from failing the build (see internal/pathclass).
`trustabl rules pull` downloads the rule packs into the cache without
scanning. See §2 — Rule resolution. `trustabl capabilities` prints this
build's rule-evaluation vocabulary (the scopes, predicates, and `applies_to`
kinds it understands) as JSON — consumed by the rules-CI gate to detect a pack
that targets a newer engine than this build supports. `trustabl rules validate
[DIR]` strict-loads a local rule-pack directory against this build's schema (the
`agent-reliability-rules` CI gate). `trustabl vulndb pull` pre-downloads the OSV snapshot
for every ecosystem so a later `--vuln-scan` runs offline. `trustabl llm`
manages the BYOK provider/key/model config consumed by `enrich` (§8.2).

Exit codes:

- `0` — no findings ≥ medium (or no findings at all).
- `1` — at least one finding ≥ medium, OR `--strict` and any finding present.
- `2` — scanner / I/O error; no usable rules found and none fetchable
  (run `trustabl rules pull`); or, under `--channel`, a signed-rules
  verification failure (bad signature, untrusted/expired key, channel
  confusion, an expired or rolled-back statement, or a digest mismatch) —
  fail-closed, see §2.

The CLI is a thin shell over `scanner.Run`. The same
`Run(Config) (ScanResult, error)` is what the MCP frontend (§8.1), a future
GitHub Action, or a test harness calls; the boundary is intentionally narrow.

### Crash reporting ([internal/crash/](internal/crash/))

`internal/crash` implements local-first crash reporting. It is invoked from two `recover()` sites:

1. **Top-level recover in `main()`** (`cmd/trustabl/main.go`) — catches any unrecovered panic that bubbles out of a cobra command handler, including startup and non-scan subcommands.
2. **Scan-goroutine recover in `runScan`** (`cmd/trustabl/scan.go`) — catches panics in the `go func()` that runs `scanner.Run`. It calls `rep.Done()` and then routes the recovered value and stack **back to the main goroutine** over the `done` channel (as `scanOutcome.panicVal` / `panicStack`) rather than prompting from the worker. The main goroutine invokes `crash.Handle` only after `rep.Run()` has returned and the TTY is restored to normal mode — this avoids reading `os.Stdin` while bubbletea still owns the terminal in raw mode, and lets the worker's deferred cleanups run as the panic unwinds.

Both recover sites ultimately call `crash.Handle(recovered, debug.Stack(), buildCrashMeta(), tel)` (the top-level `main()` recover directly; the scan path via the main goroutine after `rep.Run()`), which:

1. Calls `Capture` to build a scrubbed `Report`: the panic value is passed through `scrubSecrets` (best-effort redaction of common secret shapes — `sk-ant-*`, `sk-proj-*`, long hex/base64 strings), and `renderStack` trims the raw `debug.Stack()` output to function names and `basename:line` pairs with argument values and source lines removed.
2. Always writes the report to `~/.config/trustabl/crash-<UTC-timestamp>.log` (mode `0600`, directory `0700`), even in CI.
3. Only in an interactive TTY (stderr is a terminal and neither `CI` nor a recognized CI provider env var is set), prompts the user with a numbered menu (Send / Open GitHub issue / Do nothing, default: nothing).
4. If the user chooses Send, calls `tel.TrackCrash(rep.Props())`, which fires the `crash.reported` event over a **dedicated crash transport** (`Client.crashSink`) that is live whenever a PostHog key is built into the binary, **independent of the telemetry mode**. Crash reporting is a separate consent from usage telemetry: the "Send" menu item is always offered (never hidden or renumbered by the telemetry setting), and the send works even when telemetry is `disabled`; it only no-ops when the build has no PostHog key. The choice is per-crash and never persisted.

After `Handle` returns, the caller flushes telemetry (`tel.Flush()`) and calls `os.Exit(2)` — the exit code is always 2 for a panic, matching the scanner-error bucket.

**Scope of the crash path.** Only unrecovered panics route through `crash.Handle`. Categorized scan errors (rules fetch failure, clone failure, parse error) still return typed errors, emit `scan.failed` telemetry via the normal `Track` path, and exit 2 through the `exitCodeError` mechanism — they never touch `internal/crash`.

### 8.1 MCP frontend ([cmd/trustabl/mcp.go](cmd/trustabl/mcp.go) + [internal/mcpserver/](internal/mcpserver/))

`trustabl mcp` runs a Model Context Protocol (MCP) server over stdio, so an MCP
client (Claude Code, Cursor, Claude Desktop) can scan code an agent just wrote.
It is a **second frontend over the same scanner core** as the CLI scan command —
not a new analysis path. The command's scan handler resolves rules with
`rulesource.Resolve` and runs `scanner.Run` exactly as the `scan` command does,
then serializes the deterministic `ScanResult` onto the protocol stream itself.
There is no second serialization format: the `scan` tool returns the same
indented `ScanResult` JSON that `--format json` emits.

`internal/mcpserver` owns the protocol, not any scanning. It is a hand-rolled
JSON-RPC 2.0 server over newline-delimited stdio (`jsonrpc.go`) plus the MCP
method handlers (`server.go`): `initialize`, `tools/list`, `tools/call`, and
`ping`. No third-party MCP SDK is pulled in — the official Go SDK requires a
newer Go than this module's floor, and the stdio surface needed here is small,
so a direct implementation keeps `go.mod` and the Go version directive
unchanged. The scanner is injected as a `ScanFunc` seam, which is what lets the
server be unit-tested against the local rules fixture with no network
(`server_test.go`).

Two tools are exposed, kept deliberately minimal and honest:

- `scan` — input `{ "path": string, "rules_ref"?: string, "vuln_scan"?: bool }`.
  Runs the scanner against `path` and returns the `ScanResult` JSON as a text
  content block. A scan failure is returned as an `isError` tool result (the
  model sees the message), not a JSON-RPC protocol error. The MCP frontend has
  no `--channel` flag, so it cannot resolve a signed release channel; its only
  rules-source controls are the command-level `--rules-repo` / `--rules-ref` /
  `--no-rules-update` and the per-call `rules_ref`.
- `version` — reports the build version, commit, and date.

**Protocol-stream discipline.** MCP stdio uses **stdout** for the JSON-RPC
stream, so in server mode nothing else may write to stdout. This aligns with the
existing stderr-only progress contract (§7): the scan handler attaches the
`progress.NewNop()` reporter, the human/stdout report path is never invoked, and
the "server ready" line and any diagnostics go to stderr. The server serializes
results itself; the byte-stable `ScanResult` is reused verbatim, so the
determinism contract holds across this frontend too.

### 8.2 Enrich subcommand ([cmd/trustabl/enrich.go](cmd/trustabl/enrich.go) + [internal/enrichment/](internal/enrichment/))

`trustabl enrich` is a post-scan enrichment step: it reads a `ScanResult`
produced by `trustabl scan --format json`, runs each finding through a
two-layer enrichment pipeline, and writes an `EnrichmentResult` with
AI-generated explanations, concrete code fixes, and exact line replacements.

**BYOK model.** The API key is stored in `~/.config/trustabl/keys.json`
(managed by `trustabl llm key set`). Supported providers: `anthropic`, `openai`,
and `google`. Switch with `trustabl llm provider set <provider>` or export
`ANTHROPIC_API_KEY` / `OPENAI_API_KEY` / `GOOGLE_API_KEY` (Anthropic takes
priority when multiple vars are set). Only a small code snippet (~10–30 lines)
per finding is sent to the provider directly — never via any Trustabl service.

**Two-layer pipeline.** For each finding:

1. **Layer 1 — Code scope** (`internal/enrichment/scope.go`): read the flagged
   source file from disk and extract the enclosing function or class block
   around the flagged line. A `→` marker is placed on the flagged line. Falls
   back to ±5 context lines if no enclosing block is found.
2. **Layer 2 — Finding metadata**: rule ID, title, severity, scope, explanation,
   and suggested fix are read directly from the `ScanResult` JSON — no re-scan.

All findings in one file are batched into a single LLM call
(`internal/enrichment/llm.go`). Three worker goroutines process files in parallel.
The LLM client calls the active provider's model (from `llm.Load()`) and parses
a JSON array response — one `enrichResult` per finding. A `salvagePartialJSON`
fallback recovers partial objects if the response is truncated.

**Replacement validation and targeted correction**
(`internal/enrichment/validate.go` + `Pipeline.validateAndCorrect` in
`internal/enrichment/pipeline.go`). Every non-empty `Replacement` is spliced
into the file and syntax-checked in-process before it can reach `--apply` or
the JSON output: `validateSyntax` reuses `internal/analysis/astutil`'s
existing tree-sitter parsers (Python, Go, TS/TSX, C#, PHP, Rust —
`HasError()` on the parsed root; an extension with no grammar here is skipped,
not failed closed). A replacement that fails the check gets up to
`maxCorrectionAttempts-1` (currently 1) targeted correction calls —
`llmEnricher.reviseResult`, a small single-issue prompt scoped to just that
finding's prior bad replacement and the parse error, never a re-run of the
whole batch. The correction call returns ONLY the fixed code: it merges into
the existing `enrichResult`, replacing `Replacement` alone —
`Explanation`/`Fix`/`Original`/`FalsePositive` and the line range stay exactly
as the original generation produced them, since the syntax check only proved
the code was wrong, not the rest of the result. If correction is exhausted
without a clean parse, the finding falls back to the same "no code change"
shape the LLM itself can produce: `Replacement`/`LineStart`/`LineEnd` cleared,
`Explanation` kept. This keeps
`enrich`'s own non-determinism (LLM output) from ever writing unparseable code
to disk, while leaving `trustabl scan`'s byte-stable/`ScanID` contract
untouched — `enrich` is a separate command outside the scan pipeline.

**Optional runtime trace grounding (`--langsmith`,
[internal/langsmith/](internal/langsmith/)).** With `--langsmith`, tool-scope
findings gain a third context layer: recent executions of each flagged tool are
sampled from a LangSmith project (up to 25 most-recent `run_type: tool` runs
matching the tool's name) and aggregated into a `models.ToolTraceStats`: run
count, error count, mean latency, and up to 3 distinct recent error messages.
The summary is carried on the output as `EnrichedFinding.TraceEvidence` and fed
to the LLM prompt as `Runtime trace evidence:` so explanations cite observed
behavior instead of speculating. Gating is a double gate: the flag is the
explicit opt-in and `LANGSMITH_API_KEY` is the BYOK credential; the flag
without the key is a hard error (silently emitting output the user believes is
trace-informed would be worse), while everything past that degrades per
finding: a trace API error or a tool with no run history logs a warning and
falls back to plain static enrichment, never failing the run. The project is
resolved `--langsmith-project` → `$LANGSMITH_PROJECT` → `"default"`
(`$LANGSMITH_ENDPOINT` overrides the API host for self-hosted deployments).
The client caches per tool name for the invocation: repeat findings on one
tool cost one fetch, and the pipeline consumes it through the
`enrichment.TraceSource` seam, so tests inject a fake exactly as they do for
the LLM client. Only tool *names* are sent to LangSmith; trace content flows
in, never out. Nothing in the scan pipeline imports `internal/langsmith`; the
scan's no-network and determinism contracts are untouched. Trace evidence is
attached before the LLM call, so it survives an LLM failure
(`Enriched=false` findings still carry their `trace_evidence`).

The `--diff` flag renders a unified diff of all proposed replacements to **stderr**
(in finding order, after all workers finish) so users can preview exactly what
`--apply` would write. The diff is also stored as a `diff` field on each
`EnrichedFinding` in the JSON output (`omitempty` — absent when `--diff` is not
set). `--diff` and `--apply` are independent: `--diff` alone previews without
writing; `--diff --apply` previews and writes; `--apply` alone writes without a
diff preview.

The `--apply` flag writes replacements back to disk in descending line order
(so earlier replacements don't shift subsequent line indices). Without `--apply`,
replacements appear in the JSON output only.

**Exit codes for enrich:**

- `0` — success (even if some findings could not be enriched).
- `2` — any error: bad input JSON, an I/O failure, no LLM key configured for the
  active provider, or the enrichment pipeline failed. `enrich` constructs no
  `exitCodeError`, so every failure path funnels through `main`'s catch-all to
  exit `2` — there is no distinct exit-`1` bucket.

### 8.3 Forge subcommand ([cmd/trustabl/forge.go](cmd/trustabl/forge.go) + [internal/forge/](internal/forge/))

`trustabl forge` is the pre-coding counterpart to `trustabl scan`. Instead of
auditing code after it is written, it generates a combined `SKILL.md` that
encodes the detection rules as actionable constraints an agent applies *before*
writing any SDK code.

**Pipeline** (four steps, no AST):

1. **Detect** (`internal/forge/detect.go`) — calls `ingestion.Resolve` and
   `ingestion.Recon` against the target directory to obtain
   `RepoProfile.SDKDeps` and `RepoProfile.ObsDeps`, then maps each dep name through a local
   `depCategoryMap` table (mirrors `scanner.depNameToSDK`, plus the recon-only
   `google-adk-go`) to produce a sorted, deduplicated
   `[]models.DetectorCategory`. Each dep's `Source` manifest is mapped through
   `ingestion.ManifestLanguage` to a language, yielding `(category, language)`
   pairs for Python, TypeScript and Go. A category declared in a manifest with
   no known language (`composer.json`, say) is also recorded in
   `Detection.Unplaced`. An observability dep whose vendor has a row in
   `backendBlocks` (LangWatch, Python and TypeScript), declared in a hand-edited
   manifest (not a lock file), becomes a `TracingBackend{Vendor, Language}` in
   `Detection.Backends`. `DetectCategories` returns the categories alone.

2. **MergeCategories** — deduplicates and sorts the auto-detected slice with
   any categories supplied via `--policy`. Explicit additions are additive, not
   overrides — useful when a new SDK is being introduced before its first
   dependency declaration.

   **SelectTracing** then decides what the Runtime Tracing section covers:
   detected pairs as detected (no cross product). An explicit `--policy`
   category or `--lang` language widens the selection only when detection did
   not already place it: a category with no detected pair pairs with every
   selected language, and a language that was not detected pairs with every
   category. Repeating something detection already found changes nothing.
   A detected backend is kept when its language is selected; `--lang` never
   adds one. When `claude_skill` is the only category, `TracingApplies` is false and the
   selection is empty, so neither the section nor the stderr "pass --lang"
   note appears. With no category at all forge exits 1 before this step; if
   `--lang` was given, that message says `--lang` does not select a rule pack.

   **SelectRuleLanguages** decides which languages each category's rules are
   kept for (`RuleLanguages`): the detected pairs, plus an explicit `--lang`
   on every listed category, plus an explicit `--policy` category paired with
   the explicit `--lang` values. It leaves a category unlisted, so all of its
   rules are kept, when forge does not know every language the SDK is used in:
   an `Unplaced` category, or a `--policy` category given with no `--lang`.

3. **rulesource.Resolve + rules.LoadLenient** — same resolution path as
   `trustabl scan`, keyed on `--rules-ref`. All policy packs are loaded;
   `GenerateCombined` filters to the requested categories itself.

4. **GenerateCombined** (`internal/forge/gen.go`) — emits a passive stamp
   comment (`<!-- generated: DATE | rules: SHA | schema: VERSION | sdks: LIST
   | template: N -->`) in the body — not in frontmatter — so the file is
   scannable to detect staleness. `template` is `TemplateVersion` (currently
   `4`); a stamp with no `template` field predates it and parses as `1`. Right
   after the stamp, GenerateCombined emits a constant `## How to Apply These
   Constraints` apply-loop section: a static four-step procedure telling the
   model to check each definition it writes against the matching constraints,
   name any violation by rule ID, apply that rule's directive, and log the
   repair. It then emits `## Tool-Call Claims` (`internal/forge/claims.go`):
   a reserved `claim` argument typed as an EBTE `ToolInvocationExplanation` on
   every tool with an effect (pure reads may skip it), the mediation step that checks it against server-held facts
   (deny on conflict, review on unknown, most restrictive wins), one placement
   block per selected SDK from the `claimPlacements` table, and a check list.
   Its text is embedded from `internal/forge/claimtext/`; it is omitted when
   no selected category has tool-calling code. It then emits
   `## Runtime Tracing` (`internal/forge/tracing.go`) for
   the selected languages: Step 1 sets up OpenTelemetry, Step 2 places the
   `agent-reliability-otel-labels` labels, Step 3 says how to choose their
   values, Step 4 lists checks. The text is embedded from
   `internal/forge/tracingtext/`; three small tables (`languageBlocks`,
   `frameworkRecipes`, `backendBlocks`) fix what exists and in what order. A
   selected backend's `tracingtext/backends/<vendor>_<language>_setup.md`
   replaces that language's generic setup block, which would create a second
   provider, under a `#### <Language> (<Vendor>)` heading, and its `_traps.md`
   follows the language traps in Step 4; the recipes and Steps 2 and 3 are
   shared. The LangWatch text gives its OTLP endpoint as scheme, host and path,
   never one URL, because a URL in a skill body trips CSKILL-020. The section is
   omitted when no selected language has a block. It drops each rule whose
   `language` the category is not used in, through `RuleDef.AppliesToLanguage`
   (the scanner's own language gate, so TypeScript keeps JavaScript rules and
   a rule with no language is always kept), and writes a one-line note under
   an SDK heading for a listed language that no rule of that pack targets
   (a Go-only Google ADK repo, today). It then routes each rule into
   per-category, per-scope buckets
   (`tools`, `agents`, `subagents`, `repos`, `skills`), emitting one
   `## SDK Name` section per category in `stamp.Categories` order, with
   `### Tool / Agent / Subagent / Repo / Skill Rules` subsections (empty
   subsections omitted). Rules within each subsection are sorted by severity
   (critical first) then rule ID ascending. `Generate` (below) does not emit
   the apply-loop section.

**matchConditionForScope** dispatches "When this applies" text by scope: tool →
"When defining a tool.", agent → "When declaring an agent.", repo → "For any
repo using this SDK.", subagent → "When declaring a subagent.", slash_command → "When declaring a
slash command.", skill →
delegates to the existing `matchCondition` predicate switch. This keeps the
generated prose accurate for all six scopes without enumerating 15+ predicates.

**Output.** A valid `SKILL.md` (`allowed-tools: Read`,
`disable-model-invocation: false`) intended to be dropped into
`.claude/skills/trustabl-pre-coding/` in the agent repo. Written to stdout or
`--output`. No file is written into the scanned repo.

**Exit codes for forge:**

- `0` — SKILL.md generated and written.
- `1` — no SDKs detected and no `--policy` given; or an unrecognized `--policy`
  or `--lang` value.
- `2` — rules fetch / load error (same as `scan`).

The `Generate` function (single-pack, skill-scope-only) is kept for backward
compatibility with existing tests; it is not exposed via the CLI. The
`GenerateCombined` path is what `trustabl forge` calls.

---

## 9. Build constraint: CGO

tree-sitter is a C library, so `CGO_ENABLED=1` is required. `README.md`
documents zig-cc as the easiest cross-compile path. If single-binary,
no-CGO distribution becomes a hard requirement, the swap target is
`github.com/go-python/gpython` with reduced fidelity on modern Python
(walrus, structural pattern matching, etc.). This is a known cliff; do not
take it absent a concrete distribution requirement.

---

## 10. What is intentionally out

- **LLM enrichment is a separate post-scan step.** `internal/llm/` owns key storage
  (`~/.config/trustabl/keys.json`, mode 0600) and is managed via
  `trustabl llm` (list / key set|get|delete / model set / base-url set /
  provider set|list). The package exposes `Load`/`Save` (atomic write, mode 0600), `SetActive`
  (switches active provider, auto-creates entry with a per-provider default
  model), `ValidateKey`, and `MaskKey`. A `defaultModels` map supplies
  fast/cheap defaults per known provider (`anthropic → claude-haiku-4-5`,
  `openai → gpt-4.1-nano`, `google → gemini-2.5-flash-lite`, `custom → ""`).
  `custom` is a fourth known provider for a self-hosted OpenAI-compatible
  endpoint (e.g. a local model server): `Load()` activates it whenever
  `OPENAI_BASE_URL` is set, ahead of the plain `OPENAI_API_KEY` branch, has no
  fixed default model (`TRUSTABL_LLM_MODEL` is required), and — unlike every
  other provider — does not require a key, since such endpoints often don't
  check one. `newLLMClient` (`internal/enrichment/llm.go`) wires its `BaseURL`
  into the OpenAI SDK client via `option.WithBaseURL`; wire-compatible with
  the `openai` case otherwise.
  `trustabl enrich` (§8.2) reads this config to call the active LLM provider with BYOK.
  The scan pipeline itself makes no LLM call — rule-based detection is the
  entire scan, with or without a key configured.
- **No corpus-eval benchmark.** Detection quality measured on a 20–40
  real-agent-repo corpus is the detection-quality target. The shipped
  rule-based detectors carry three-layer test coverage (see §6) — that is
  regression coverage, not the corpus eval, which requires labelled-finding
  ground truth on real repos.
- **No web app, no hosted API server.** The surfaces are the CLI scan and the
  local stdio MCP frontend (§8.1); neither opens a network socket. A hosted
  HTTP/API service is still out of scope.
- **No artifact generation or remediation.** Trustabl detects and reports; it
  does not write hook scripts, sandbox policies, or any other file into the
  scanned repo. An earlier version generated and could apply/export such
  artifacts; that path was removed.
