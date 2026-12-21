# Ecosystem integrations

Where Trustabl fits in each agent ecosystem it analyses, and where to find it
listed.

Trustabl is a static analyzer. It reads an agent repository, inventories the
agents, tools, subagents, skills and MCP servers in it, and evaluates each one
against a versioned rule pack. It does not run your agent, and scanning happens
entirely on your machine.

This page exists so that a developer arriving from one of these ecosystems can
tell, quickly, what Trustabl does for *their* framework and where the official
listing lives.

---

## Where Trustabl is listed

The directories Trustabl is published in, and the ones a submission is open
with. Checked live on 12 December 2026. MCP indexers, package registries and
curated lists are in [`listings.md`](listings.md).

| Directory | Status | Since |
|---|---|---|
| <picture><source media="(prefers-color-scheme: dark)" srcset="assets/partners/modelcontextprotocol-white.svg"><img src="assets/partners/modelcontextprotocol.svg" height="16" alt=""></picture> [MCP Registry](https://registry.modelcontextprotocol.io/?q=trustabl) | **Listed** | 24 Sep 2026 |
| <img src="assets/partners/claude.svg" height="16" alt=""> [Claude Directory](claude-plugin.md) | In review | — |
| <img src="assets/partners/visualstudiocode.svg" height="16" alt=""> [VS Code Marketplace](https://marketplace.visualstudio.com/items?itemName=trustabl.trustabl) | **Listed** | 11 Sep 2026 |
| <picture><source media="(prefers-color-scheme: dark)" srcset="assets/partners/cursor-white.svg"><img src="assets/partners/cursor.svg" height="16" alt=""></picture> [Cursor Directory](https://grok-build.directory/plugins/trustabl) (now Grok Build Directory) | **Listed** | 11 Aug 2026 |
| <picture><source media="(prefers-color-scheme: dark)" srcset="assets/partners/github-white.svg"><img src="assets/partners/github.svg" height="16" alt=""></picture> [GitHub Marketplace](https://github.com/marketplace/actions/trustabl-fix-agent-reliability-issues) | **Listed** | — |
| <img src="assets/partners/gitlab.svg" height="16" alt=""> [GitLab CI/CD Catalog](https://gitlab.com/explore/catalog/trustabl-ai/components) | **Listed** | — |
| <img src="assets/partners/bitbucket.svg" height="16" alt=""> [Bitbucket Pipes](https://bitbucket.org/hoolisoftware/trustabl-pipe) | **Listed** | 18 Aug 2026 |
| <img src="assets/partners/intoto.png" height="16" alt=""> [in-toto friends](https://github.com/in-toto/friends/pull/122) | **Listed** | 9 Oct 2026 |
| <img src="assets/partners/google.svg" height="16" alt=""> [Google ADK](https://github.com/google/adk-docs/pull/2290) | Submitted | 1 Oct 2026 |
| <picture><source media="(prefers-color-scheme: dark)" srcset="assets/partners/vercel-white.svg"><img src="assets/partners/vercel.svg" height="16" alt=""></picture> [Vercel AI SDK](https://github.com/vercel/ai/pull/22206) | Submitted | 7 Oct 2026 |
| <img src="assets/partners/nvidia.svg" height="16" alt=""> [NVIDIA NemoClaw](https://github.com/NVIDIA/nemoclaw-community/issues/196) | Proposed | 5 Oct 2026 |
| <img src="assets/partners/hol.png" height="16" alt=""> [HOL Registry](https://hol.org/registry/plugins/trustabl%2Fagent-reliability-analyzer) | **Listed** | Dec 2026 |
| <picture><source media="(prefers-color-scheme: dark)" srcset="assets/partners/owasp-white.svg"><img src="assets/partners/owasp.svg" height="16" alt=""></picture> OWASP GenAI Security Solutions Landscape | Submitted | 1 Dec 2026 |
| <img src="assets/partners/npm.svg" height="16" alt=""> [npm](https://www.npmjs.com/package/@trustabl/ai-sdk) | **Listed** | 2 Oct 2026 |
| <img src="assets/partners/pypi.svg" height="16" alt=""> [PyPI](https://pypi.org/project/pydantic-ai-trustabl/) | **Listed** | 6 Oct 2026 |
| <img src="assets/partners/pydantic.svg" height="16" alt=""> [Pydantic AI](https://github.com/pydantic/pydantic-ai/issues/9944) | Not listed, maintainers declined for now | 1 Dec 2026 |

---

## Agent frameworks

Every framework below is covered by the rule packs today. The listing column says
whether that ecosystem's own directory carries an entry for Trustabl, in the
order we are working them.

| # | Ecosystem | What Trustabl checks | Listing |
|---|---|---|---|
| 1 | <picture><source media="(prefers-color-scheme: dark)" srcset="assets/partners/anthropic-white.svg"><img src="assets/partners/anthropic.svg" height="16" alt=""></picture> **Claude Agent SDK** | Agents, tools, skills and hooks — unsafe tool grants, missing turn limits, prompt-injectable shell tools | **Listed** |
| 2 | <img src="assets/partners/google.svg" height="16" alt=""> **Google ADK** | Agents, tools, skills, plugins and callbacks | [Submitted](https://github.com/google/adk-docs/pull/2290) |
| 3 | <picture><source media="(prefers-color-scheme: dark)" srcset="assets/partners/vercel-white.svg"><img src="assets/partners/vercel.svg" height="16" alt=""></picture> **Vercel AI SDK** | Untyped tools, missing step bounds, provider shell and file tools, fetch calls with no timeout | [Submitted](https://github.com/vercel/ai/pull/22206) |
| 4 | <picture><source media="(prefers-color-scheme: dark)" srcset="assets/partners/openai-white.svg"><img src="assets/partners/openai.svg" height="16" alt=""></picture> **OpenAI Agents SDK** | Agents, tools, handoffs and guardrails | Closed — see below |
| 5 | <img src="assets/partners/pydantic.svg" height="16" alt=""> **Pydantic AI** | Typed tools, structured outputs, usage limits, idempotent mutations | Package published, not listed |

**Vercel AI SDK** is submitted. Its registry
([`content/tools-registry/registry.ts`](https://github.com/vercel/ai/blob/main/content/tools-registry/registry.ts))
accepts an entry only for a published npm package that an agent calls at
runtime, which is why
[`@trustabl/ai-sdk`](https://www.npmjs.com/package/@trustabl/ai-sdk) exists,
source at [trustabl/ai-sdk-tool](https://github.com/trustabl/ai-sdk-tool).
[Pull request #22206](https://github.com/vercel/ai/pull/22206) adds the entry.

Unlike Pydantic AI, this one is a direct pull request on purpose. Vercel
publishes a
[registry contribution guide](https://github.com/vercel/ai/blob/main/contributing/add-new-tool-to-registry.md)
that asks for a pull request with no prior issue, and the registry's own history
shows outside vendors adding themselves that way. The guide does set three
prerequisites: the package must be published, its documentation must cover the
AI SDK integration specifically, and the code example must be tested rather than
written from the API. All three were met before submitting, and the example was
executed against a real repository.

**OpenAI Agents SDK** is closed as researched. Its only listing is the external
tracing processors list, requests go through an issue rather than a pull request,
and its
[criteria](https://github.com/openai/openai-agents-python/blob/main/CONTRIBUTING.md#tracing-integration-listings)
are published. Five must all be met. Quoting the two that rule us out, rather
than paraphrasing them, because the reasoning is the useful part:

> The integration is available in a published, installable release and uses the
> Agents SDK tracing interface. [...] A planned integration, generic
> OpenTelemetry support, or a hooks-only or guardrails-only integration is
> insufficient.

A tracing processor receives spans from a running agent and exports them.
Trustabl never executes an agent, so there are no spans. Our OpenTelemetry work
does not help either: the criterion excludes generic OpenTelemetry support by
name.

> at least one independently verifiable example of continued use [...] by a user
> or project outside the integration maintainer's organization. Vendor demos,
> launch announcements, customer logos [...] do not satisfy this criterion.

That one cannot be satisfied on a first submission by construction, since it
asks for outside users of something that does not exist yet.

All thirty-one vendors on that list are observability platforms, Datadog,
Langfuse, Arize, PostHog and Weights & Biases among them. Receiving and storing
runtime traces is what the list is for, and the repository carries no vendor
directories at all, so there is no second route hiding in the source.

Qualifying would mean building a span exporter, standing up a destination,
documenting it to their specification, and finding an unaffiliated user who
keeps using it. That is a product decision about runtime observability, not a
listing task. If it is ever taken, this becomes reachable and can be reopened
deliberately.

**Pydantic AI** does publish a third-party directory, and an earlier version of
this page said otherwise. The mistake was reading `docs/third-party-tools.md`,
which covers MCP and LangChain tool *usage* and lists no vendors, and stopping
there. The vendor surface is two other places:

- [`docs/capabilities/third-party.md`](https://github.com/pydantic/pydantic-ai/blob/main/docs/capabilities/third-party.md)
  lists community capability packages, under headings that include **Guardrails
  & Safety** and **File Operations & Sandboxing**.
- [`src/pydantic_ai_harness/`](https://github.com/pydantic/pydantic-ai/tree/main/src/pydantic_ai_harness/pydantic_ai_harness)
  carries fifteen vendor integrations, among them StackOne, Pylon, Ordinal,
  PostHog and Macroscope.

[Macroscope](https://ai.pydantic.dev/docs/ai/harness/macroscope/) is the closest
precedent. It is a CLI code-review tool that otherwise ships as editor plugins,
wrapped as a capability that runs the CLI in the agent's workspace and returns
structured findings for the agent to validate and fix. That is the same design
as [`@trustabl/ai-sdk`](https://www.npmjs.com/package/@trustabl/ai-sdk).

Two routes exist. Pydantic's
[extensibility guide](https://github.com/pydantic/pydantic-ai/blob/main/docs/extensibility.md)
invites third parties to publish their own package under the `pydantic-ai-`
prefix, which needs no approval from anyone; upstreaming into the harness comes
later, in their words "once a capability has real users and a stable API".

We took the first route. [`pydantic-ai-trustabl`](https://pypi.org/project/pydantic-ai-trustabl/)
is published, source at [trustabl/pydantic-ai-tool](https://github.com/trustabl/pydantic-ai-tool).
It registers a `scan_repository` tool that runs the scanner in the agent's
workspace and returns a summarised report for the agent to verify and fix.
A [pull request](https://github.com/pydantic/pydantic-ai/pull/9876) adding the
directory entry was closed unmerged by a maintainer on 6 October, without a
comment, so the reason is not recorded. The package is unaffected and remains
installable; what we do not have is the directory entry.

Worth separating those two things. The integration exists and works. The
*listing* does not, and by our own standard a partner integration counts only
once it is publicly listed, so this target is not complete.

The reason the pull request failed is recoverable. A comment on an earlier
vendor pull request in the same repository sets out what maintainers expect:
docs changes adding third-party content should be discussed in an issue first,
and an entry has to sit in a category that matches what it does. Ours did
neither. It arrived without prior discussion, and it was filed under Guardrails
& Safety, which lists capabilities that shield a run in progress, while this one
analyses source code and never sees a request.

[Issue #9944](https://github.com/pydantic/pydantic-ai/issues/9944) took the
documented route instead: it asked maintainers which section they want, offered
a new heading as an alternative, and accepted "nowhere" as an answer.

They answered on 1 December 2026 and closed the issue: no listing for now. The
third-party capabilities page is now a short list in three groups (Agent Skills,
Data & Analytics, Retrieval & RAG), they will not add a group for a single
package, and the package's own README is the right home for the usage example.
A maintainer may revisit a category if more capabilities of this kind appear.
So the Pydantic AI target is closed until then, and no pull request follows.

Upstreaming into the harness is deliberately not attempted yet. Their guide
treats that as a conversation for a capability that already has users, and
opening it now would only add to a backlog.

**NVIDIA OpenShell** has no image catalogue to list in: `NVIDIA/OpenShell-Community`,
which accepted sandbox images and skills, carries the notice "This repository is
retired and will be archived" and OpenShell no longer depends on it. The live
[`NVIDIA/OpenShell`](https://github.com/NVIDIA/OpenShell) repository documents
extension points — drivers, gateway interceptors, isolation backends,
supervisor middleware — rather than a partner directory.

The relationship is real regardless, and it is the one target where the
integration already exists rather than needing to be built:
[Trustabl Agent Network Access Probe](https://github.com/trustabl/agent-network-access-probe) runs an agent tool
in an OpenShell sandbox, observes the network destinations it actually reaches,
and generates a least-privilege OpenShell `network_policies` draft from that
evidence.

There is now a route for it. `NVIDIA/nemoclaw-community` carries partner recipes
from outside vendors under `examples/recipes/partners/`, Tavily and Telnyx among
them, and the contributing guide asks for location, name and provenance to be
agreed with maintainers before anything is written. That agreement is what
[issue #196](https://github.com/NVIDIA/nemoclaw-community/issues/196) asks for.

The issue proposes **one** recipe, covering Probe deriving a least-privilege
policy from an observation run. The analyzer is named in it only as a possible
second recipe later, matching how the existing partner recipes are each scoped
narrowly. So the analyzer has no open NVIDIA submission today.

Checked against the public repositories only. NVIDIA may run a partner
programme that is not on GitHub.

These three are analysed the same way, but their ecosystems publish no
integrations directory, so there is nowhere to list:

| Ecosystem | What Trustabl checks |
|---|---|
| <img src="assets/partners/langchain.svg" height="16" alt=""> **LangChain / LangGraph** | Tool contracts, unbounded graphs, missing checkpointers, human-in-the-loop gaps |
| <img src="assets/partners/crewai.svg" height="16" alt=""> **CrewAI** | Unsafe tools, unbounded delegation, missing iteration caps, weak tool contracts |
| <img src="assets/partners/ag2.png" height="16" alt=""> **AutoGen / AG2** | Host-side code execution, missing human review, unbounded rounds, untyped tools |

Rules are versioned separately from the engine and fetched at scan time, so a
scan picks up new detections for these frameworks without upgrading the binary.

---

## MCP

Trustabl analyses MCP servers as a first-class scope: tool annotations, caller-
controlled URLs, missing titles, and tools that shell out.

Trustabl also ships an MCP server of its own, so an agent can run a scan as a
tool call. It is built into the CLI — `trustabl mcp` runs a stdio MCP server
exposing a `scan` tool backed by the same analysis as `trustabl scan`:

```json
{
  "mcpServers": {
    "trustabl": { "command": "trustabl", "args": ["mcp"] }
  }
}
```

Registry listing: **[io.github.trustabl/agent-reliability-analyzer](https://registry.modelcontextprotocol.io/?q=trustabl)**, live since 24 September 2026.

---

## Policy and standards

| Ecosystem | Relationship | Listing |
|---|---|---|
| <img src="assets/partners/intoto.png" height="16" alt=""> **in-toto** | Trustabl emits a signed scan attestation; in-toto makes it verifiable across the supply chain, so a verifier can prove an agent was checked against a known ruleset before it shipped | [Listed](https://github.com/in-toto/friends/pull/122) |
| <img src="assets/partners/nvidia.svg" height="16" alt=""> **NVIDIA OpenShell** | Trustabl derives least-privilege policy from agent code, identity and required endpoints; OpenShell enforces it at runtime | [Proposed](https://github.com/NVIDIA/nemoclaw-community/issues/196) |

See [`attestation.md`](attestation.md) for the attestation format.

---

## Editors and CI

Trustabl already ships integrations for these surfaces. They are listed on their
own marketplaces rather than here:

| Surface | Repository |
|---|---|
| <img src="assets/partners/githubactions.svg" height="16" alt=""> GitHub Actions | [trustabl/trustabl-action](https://github.com/trustabl/trustabl-action) |
| <img src="assets/partners/gitlab.svg" height="16" alt=""> GitLab CI/CD | [trustabl-ai/components](https://gitlab.com/trustabl-ai/components) |
| <img src="assets/partners/bitbucket.svg" height="16" alt=""> Bitbucket Pipelines | [hoolisoftware/trustabl-pipe](https://bitbucket.org/hoolisoftware/trustabl-pipe) |
| <img src="assets/partners/visualstudiocode.svg" height="16" alt=""> VS Code | [trustabl/trustabl-vscode](https://github.com/trustabl/trustabl-vscode) |
| <picture><source media="(prefers-color-scheme: dark)" srcset="assets/partners/cursor-white.svg"><img src="assets/partners/cursor.svg" height="16" alt=""></picture> Cursor | [trustabl/trustabl-cursor](https://github.com/trustabl/trustabl-cursor) |
| <picture><source media="(prefers-color-scheme: dark)" srcset="assets/partners/amazonaws-white.svg"><img src="assets/partners/amazonaws.svg" height="16" alt=""></picture> AWS | [trustabl/trustabl-aws](https://github.com/trustabl/trustabl-aws) |

---

## A note on coverage

"Not listed" means there is no official directory entry, not that the framework
is unsupported — every framework in the tables above is covered by the rule
packs. Where a framework has no integrations directory, there is nowhere to list.

If you maintain one of these ecosystems and want an integration page, open an
issue.
