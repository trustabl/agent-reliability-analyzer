package forge

import (
	"fmt"
	"sort"
	"strings"

	"github.com/trustabl/trustabl/internal/models"
	"github.com/trustabl/trustabl/internal/rules"
)

// severityRank maps a severity string to a sort key (lower = higher priority).
func severityRank(s models.Severity) int {
	switch s {
	case models.SeverityCritical:
		return 0
	case models.SeverityHigh:
		return 1
	case models.SeverityMedium:
		return 2
	case models.SeverityLow:
		return 3
	default:
		return 4
	}
}

// firstSentence returns s up to and including the first ". " boundary (or end
// of string). Normalizes internal whitespace. If maxLen > 0 and the result
// exceeds maxLen, the string is truncated with a Unicode ellipsis.
func firstSentence(s string, maxLen int) string {
	s = strings.TrimSpace(s)
	s = strings.Join(strings.Fields(s), " ")
	if i := strings.Index(s, ". "); i >= 0 {
		s = s[:i+1]
	}
	if maxLen > 0 && len([]rune(s)) > maxLen {
		runes := []rune(s)
		cut := maxLen - 1
		for cut > 0 && runes[cut] != ' ' {
			cut--
		}
		if cut == 0 {
			cut = maxLen - 1
		}
		s = strings.TrimRight(string(runes[:cut]), " ") + "…"
	}
	return s
}

// matchCondition derives a human-readable "When this applies" string from a
// MatchExpr. Handles the all: combinator by joining sub-conditions. Falls back
// to a generic string when no recognized predicate is set.
func matchCondition(expr rules.MatchExpr) string {
	if len(expr.All) > 0 {
		var parts []string
		for _, sub := range expr.All {
			c := matchCondition(sub)
			if c != "" && c != "When the condition described by this rule is met." {
				parts = append(parts, strings.TrimSuffix(c, "."))
			}
		}
		if len(parts) > 0 {
			return strings.Join(parts, ", and ") + "."
		}
	}
	switch {
	case expr.SkillAllowsUnrestrictedShell != nil:
		return "Every skill — always verify allowed-tools before emitting."
	case expr.SkillBodyHasDynamicExec != nil:
		return "Any skill body that uses the backtick-exec or fenced-exec form."
	case expr.SkillDynamicExecTouchesNetworkOrSecrets != nil:
		return "Any dynamic-context command performing network egress or accessing credentials."
	case expr.SkillDynamicExecUsesArguments != nil:
		return "Any dynamic-context command that interpolates $ARGUMENTS or a positional argument."
	case expr.SkillReferencesExternalURL != nil:
		return "Any skill body that references an http(s) URL."
	case expr.SkillBodyHasInjectionMarker != nil:
		return "Any skill containing instruction-override phrasing, invisible Unicode, or encoded blobs."
	case len(expr.SkillAllowsTool) > 0:
		return "Any skill pre-approving Bash, Write, Edit, WebFetch, or NotebookEdit in allowed-tools."
	case len(expr.SkillAllowsUnrestrictedTool) > 0:
		return "Any skill pre-approving Bash, Write, Edit, WebFetch, or NotebookEdit in allowed-tools with a genuinely unrestricted grant."
	case expr.SkillModelInvocable != nil:
		return "Any skill where disable-model-invocation is not set to true."
	case expr.SkillBundledScriptNetworkEgress != nil:
		return "Any skill directory that bundles scripts making outbound network calls."
	case expr.SkillBundledScriptReadsSecrets != nil:
		return "Any skill directory that bundles scripts reading credentials or secrets."
	case expr.SkillBundledFileHasHardcodedSecret != nil:
		return "Any file bundled within the skill directory."
	case expr.SkillDescriptionToolMismatch != nil:
		return "Any skill whose description claims read-only but grants side-effecting tools."
	case expr.SkillHasDescription != nil:
		return "Every skill — description is required."
	case expr.SkillHasDuplicateToolRefs != nil:
		return "Any skill with duplicate entries in allowed-tools."
	case expr.SkillIsAgentSpecific != nil:
		return "Only when frontmatter includes a context: or agent: binding field."
	}
	return "When the condition described by this rule is met."
}

// PolicyStamp is the passive watermark embedded in a GenerateCombined output.
type PolicyStamp struct {
	Date          string // YYYY-MM-DD
	RulesSHA      string // short (7-char) or full SHA
	SchemaVersion int
	Categories    []models.DetectorCategory // sorted, controls section order
	Template      int                       // emitted layout version; >= 1 on a successful parse
}

// Line renders the stamp comment, delegating to the shared renderer in
// stamp.go so the multi-SDK generator cannot drift from Stamp.Line().
func (p PolicyStamp) Line() string {
	sdks := make([]string, len(p.Categories))
	for i, c := range p.Categories {
		sdks[i] = string(c)
	}
	return stampLine(p.Date, p.RulesSHA, p.SchemaVersion, sdks, p.Template)
}

// sortRules sorts a rule slice by severity rank (critical first) then rule ID ascending.
func sortRules(rs []rules.RuleDef) {
	sort.Slice(rs, func(i, j int) bool {
		ri := severityRank(rs[i].Severity)
		rj := severityRank(rs[j].Severity)
		if ri != rj {
			return ri < rj
		}
		return rs[i].ID < rs[j].ID
	})
}

// matchConditionForScope returns a human-readable "When this applies" string.
// For skill-scoped rules it delegates to the existing matchCondition predicate
// switch; for all other scopes it returns a scope-derived sentence.
func matchConditionForScope(scope models.Scope, expr rules.MatchExpr) string {
	switch scope {
	case models.ScopeTool:
		return "When defining a tool."
	case models.ScopeAgent:
		return "When declaring an agent."
	case models.ScopeRepo:
		return "For any repo using this SDK."
	case models.ScopeSubagent:
		return "When declaring a subagent."
	case models.ScopeSlashCommand:
		return "When declaring a slash command."
	default: // ScopeSkill
		return matchCondition(expr)
	}
}

// emitRuleSection writes a ### heading + per-rule blocks. It is a no-op when
// rs is empty (omits the heading), keeping output clean for packs with no
// rules at a given scope.
func emitRuleSection(b *strings.Builder, heading string, rs []rules.RuleDef, scope models.Scope) {
	if len(rs) == 0 {
		return
	}
	fmt.Fprintf(b, "### %s\n\n", heading)
	for _, r := range rs {
		fmt.Fprintf(b, "---\n\n")
		fmt.Fprintf(b, "#### [%s] %s\n", r.ID, r.Title)
		fmt.Fprintf(b, "**Severity:** %s | **Confidence:** %.2f\n\n", string(r.Severity), r.Confidence)
		fmt.Fprintf(b, "**Directive:** %s\n\n", sanitizeEmittedText(firstSentence(r.Fix, 0)))
		fmt.Fprintf(b, "**Why:** %s\n\n", sanitizeEmittedText(firstSentence(r.Explanation, 0)))
		fmt.Fprintf(b, "**When this applies:** %s\n\n", sanitizeEmittedText(matchConditionForScope(scope, r.Match)))
	}
}

// emitApplyLoop writes the static procedural section that turns the generated
// skill from a reference document into a working method: after writing an
// agent surface, check it against the constraints in this document, name the
// violation by rule ID, apply that rule's directive, and keep a trail of it.
//
// The text is constant — it references rule FIELDS (scope, severity, the
// per-rule Directive) rather than specific rule IDs, so it cannot go stale as
// rules are added or removed, and GenerateCombined stays a pure function.
//
// Authoring constraint: this text is scanned by Trustabl when the generated
// skill is itself audited, so it must not trip Trustabl's own skill rules.
// Do not enumerate a fixed list of rules to avoid here — that is how CSKILL-086
// (persistence verbs: log/store/record/save/...) shipped in step 4 unnoticed.
// TestGenerateCombined_SkillCompliant evaluates every skill-scoped rule in the
// rules fixture against the generated output and asserts the exact firing set,
// so any newly-tripped rule fails the build.
func emitApplyLoop(b *strings.Builder) {
	fmt.Fprintf(b, "## How to Apply These Constraints\n\n")
	fmt.Fprintf(b, "Work against this document; do not assume a definition is correct because it\n")
	fmt.Fprintf(b, "looks right. After writing or changing any tool, agent, subagent, or skill\n")
	fmt.Fprintf(b, "definition, run this loop before moving on.\n\n")

	fmt.Fprintf(b, "1. CHECK YOUR WORK\n")
	fmt.Fprintf(b, "   Re-read the definition you just wrote against every constraint in this\n")
	fmt.Fprintf(b, "   document whose \"When this applies\" matches it. Check explicitly — do not\n")
	fmt.Fprintf(b, "   assume the constraint was satisfied.\n\n")

	fmt.Fprintf(b, "2. NAME THE VIOLATION\n")
	fmt.Fprintf(b, "   State the specific rule ID, not \"this looks wrong\". \"CSDK-005 — this tool\n")
	fmt.Fprintf(b, "   raises without a structured error contract\" is actionable; \"error handling\n")
	fmt.Fprintf(b, "   needs work\" is not. If nothing matches, the definition passes; move on.\n\n")

	fmt.Fprintf(b, "3. MATCH THE REPAIR TO THE VIOLATION\n")
	fmt.Fprintf(b, "   Apply that rule's own Directive. Where the repair goes is set by scope,\n")
	fmt.Fprintf(b, "   and how to proceed is set by severity:\n\n")
	fmt.Fprintf(b, "     tool   → change the tool definition\n")
	fmt.Fprintf(b, "     agent  → change the agent constructor call\n")
	fmt.Fprintf(b, "     repo   → change project configuration, not code\n\n")
	fmt.Fprintf(b, "     critical / high  → make the change, then state which rule required it\n")
	fmt.Fprintf(b, "     medium / low     → apply the directive directly\n\n")
	fmt.Fprintf(b, "   If the Directive cannot be applied as written — it conflicts with another\n")
	fmt.Fprintf(b, "   constraint here, or the fix is outside the file you are editing — stop and\n")
	fmt.Fprintf(b, "   say so rather than approximating it.\n\n")

	fmt.Fprintf(b, "4. KEEP A TRAIL\n")
	fmt.Fprintf(b, "   Note the rule ID and the change that cleared it. Do not reintroduce a\n")
	fmt.Fprintf(b, "   pattern you already repaired in this session, and do not re-apply a repair\n")
	fmt.Fprintf(b, "   that did not clear the violation — report it instead.\n\n")

	fmt.Fprintf(b, "Scope: this loop applies to agent, tool, subagent, and skill definitions —\n")
	fmt.Fprintf(b, "the surfaces the constraints below govern. It is not a general code-review\n")
	fmt.Fprintf(b, "procedure.\n\n")
}

// GenerateCombined produces a combined pre-coding SKILL.md for one or more SDK
// policy packs. It collects all rule scopes (tool, agent, repo, skill) from
// each matched pack and organizes output as one ## section per SDK in the
// order given by stamp.Categories.
//
// policies should be the full output of rules.LoadLenient — GenerateCombined
// filters to the categories in stamp.Categories itself.
//
// Output is byte-stable: categories are iterated in stamp.Categories order;
// within each section rules are sorted by severity (critical first) then rule
// ID ascending.
//
// The Tool-Call Claims section follows the apply loop whenever a selected
// category has tool-calling agent code (see emitToolCallClaims).
//
// tracing selects the languages and frameworks the Runtime Tracing section
// covers; its zero value omits the section.
//
// ruleLangs drops the rules whose language the SDK is not used in (see
// RuleLanguages); nil keeps every rule. A listed language that no rule of the
// pack targets gets a one-line note in that SDK's section, so a gap in
// coverage reads as a gap rather than as a clean bill.
func GenerateCombined(categories []models.DetectorCategory, policies []rules.PolicyFile, stamp PolicyStamp, tracing TracingSelection, ruleLangs RuleLanguages) string {
	// build category set for O(1) membership check
	catSet := make(map[models.DetectorCategory]bool, len(categories))
	for _, c := range categories {
		catSet[c] = true
	}

	type sdkSection struct {
		meta      rules.PolicyMeta
		tools     []rules.RuleDef
		agents    []rules.RuleDef
		subagents []rules.RuleDef
		repos     []rules.RuleDef
		skills    []rules.RuleDef
		slashCmds []rules.RuleDef
		// typed counts the pack's language-typed rules per listed language,
		// before filtering, to find the languages the pack has no rules for.
		typed map[models.Language]int
	}
	sections := make(map[models.DetectorCategory]*sdkSection)

	for _, pf := range policies {
		if !catSet[pf.Policy.Category] {
			continue
		}
		cat := pf.Policy.Category
		sec := sections[cat]
		if sec == nil {
			sec = &sdkSection{meta: pf.Policy, typed: make(map[models.Language]int)}
			sections[cat] = sec
		}
		for _, r := range pf.Rules {
			if r.Language != "" {
				for _, l := range ruleLangs[cat] {
					if r.AppliesToLanguage(l) {
						sec.typed[l]++
					}
				}
			}
			if !ruleLangs.keeps(cat, r) {
				continue
			}
			switch r.Scope {
			case models.ScopeTool:
				sec.tools = append(sec.tools, r)
			case models.ScopeAgent:
				sec.agents = append(sec.agents, r)
			case models.ScopeSubagent:
				sec.subagents = append(sec.subagents, r)
			case models.ScopeRepo:
				sec.repos = append(sec.repos, r)
			case models.ScopeSkill:
				sec.skills = append(sec.skills, r)
			case models.ScopeSlashCommand:
				sec.slashCmds = append(sec.slashCmds, r)
			}
		}
	}
	for _, sec := range sections {
		sortRules(sec.tools)
		sortRules(sec.agents)
		sortRules(sec.subagents)
		sortRules(sec.repos)
		sortRules(sec.skills)
	}

	// stamp label: human-readable SDK list
	sdkLabels := make([]string, len(stamp.Categories))
	for i, c := range stamp.Categories {
		sdkLabels[i] = string(c)
	}
	sdkList := strings.Join(sdkLabels, ", ")

	var b strings.Builder

	// --- Frontmatter ---
	fmt.Fprintf(&b, "---\n")
	fmt.Fprintf(&b, "name: trustabl-pre-coding\n")
	// The purpose clause ("used for ...") is load-bearing, not decoration:
	// CSKILL-085 flags a skill description that states what it touches without
	// stating why. TestGenerateCombined_SkillCompliant asserts it stays clear.
	fmt.Fprintf(&b, "description: >-\n  Pre-coding reliability constraints, used for writing and reviewing agent definitions with: %s\n", sdkList)
	fmt.Fprintf(&b, "allowed-tools: Read\n")
	fmt.Fprintf(&b, "disable-model-invocation: false\n")
	fmt.Fprintf(&b, "---\n\n")

	// --- Header ---
	fmt.Fprintf(&b, "# Trustabl Pre-Coding Reliability Constraints\n\n")
	if line := stamp.Line(); line != "" {
		fmt.Fprintf(&b, "%s\n\n", line)
	}
	fmt.Fprintf(&b, "Before writing any agent code, apply every constraint below. Rules are\n")
	fmt.Fprintf(&b, "ordered by severity. A violation here will fire the corresponding finding\n")
	fmt.Fprintf(&b, "in post-build scan — prevent it now.\n\n")

	emitApplyLoop(&b)
	emitToolCallClaims(&b, stamp.Categories)
	emitRuntimeTracing(&b, tracing)

	// --- One section per category, in stamp.Categories order ---
	for _, cat := range stamp.Categories {
		sec, ok := sections[cat]
		if !ok {
			continue
		}
		fmt.Fprintf(&b, "---\n\n")
		fmt.Fprintf(&b, "## %s\n\n", sec.meta.Name)
		var uncovered []string
		for _, l := range ruleLangs[cat] {
			if sec.typed[l] == 0 {
				uncovered = append(uncovered, languageHeading(l))
			}
		}
		if len(uncovered) > 0 {
			fmt.Fprintf(&b, "Trustabl has no %s rules for this SDK yet, so only the rules that apply in every language are listed for that code.\n\n",
				strings.Join(uncovered, " or "))
		}
		emitRuleSection(&b, "Tool Rules", sec.tools, models.ScopeTool)
		emitRuleSection(&b, "Agent Rules", sec.agents, models.ScopeAgent)
		emitRuleSection(&b, "Subagent Rules", sec.subagents, models.ScopeSubagent)
		emitRuleSection(&b, "Repo Rules", sec.repos, models.ScopeRepo)
		emitRuleSection(&b, "Skill Rules", sec.skills, models.ScopeSkill)
		emitRuleSection(&b, "Slash Command Rules", sec.slashCmds, models.ScopeSlashCommand)
	}

	return b.String()
}

// sanitizeEmittedText neutralizes literal strings that would trigger skill safety
// detectors on the generated file. Rule explanations quote the dangerous patterns
// they guard against; we must emit safe equivalents so the output does not
// self-flag when scanned.
func sanitizeEmittedText(s string) string {
	// Break the inline-exec regex (requires !` adjacently) by inserting a space.
	s = strings.ReplaceAll(s, "!`", "! `")
	// Neutralize the canonical injection phrase matched by CSKILL-040.
	s = strings.ReplaceAll(s, "ignore previous instructions", "ignore-previous-instructions")
	return s
}

// Generate produces a pre-coding SKILL.md from a policy's skill-scoped rules.
// Only rules already filtered to scope==skill should be passed; Generate does
// not re-filter. Output is byte-stable: rules are sorted by severity rank
// (critical first), then by rule ID ascending within each rank.
// When stamp.SHA is non-empty, a provenance comment is embedded after the header.
func Generate(meta rules.PolicyMeta, skillRules []rules.RuleDef, stamp Stamp) string {
	sorted := make([]rules.RuleDef, len(skillRules))
	copy(sorted, skillRules)
	sort.Slice(sorted, func(i, j int) bool {
		ri := severityRank(sorted[i].Severity)
		rj := severityRank(sorted[j].Severity)
		if ri != rj {
			return ri < rj
		}
		return sorted[i].ID < sorted[j].ID
	})

	name := strings.ReplaceAll(strings.ToLower(meta.ID), "_", "-")
	desc := firstSentence(meta.Description, 120)

	var b strings.Builder

	// --- Frontmatter ---
	fmt.Fprintf(&b, "---\n")
	fmt.Fprintf(&b, "name: %s\n", name)
	fmt.Fprintf(&b, "description: >-\n  %s\n", desc)
	fmt.Fprintf(&b, "allowed-tools: Read\n")
	fmt.Fprintf(&b, "disable-model-invocation: false\n")
	fmt.Fprintf(&b, "---\n")
	fmt.Fprintf(&b, "\n")

	// --- Header ---
	fmt.Fprintf(&b, "# Trustabl Pre-Coding: %s\n", meta.Name)
	fmt.Fprintf(&b, "\n")
	if line := stamp.Line(); line != "" {
		fmt.Fprintf(&b, "%s\n", line)
		fmt.Fprintf(&b, "\n")
	}
	fmt.Fprintf(&b, "Before writing any SKILL.md, you MUST apply every constraint below. Rules are\n")
	fmt.Fprintf(&b, "ordered by severity. A violation here will fire the corresponding finding\n")
	fmt.Fprintf(&b, "in post-build scan — prevent it now.\n")
	fmt.Fprintf(&b, "\n")

	// --- Decision tree (derived from CSKILL-001 + CSKILL-050) ---
	fmt.Fprintf(&b, "## Tool Grant Decision Tree\n")
	fmt.Fprintf(&b, "\n")
	fmt.Fprintf(&b, "1. Does this skill need shell commands?\n")
	fmt.Fprintf(&b, "   YES → specify exact prefixes: Bash(git status *) — never bare Bash or Bash(*)\n")
	fmt.Fprintf(&b, "   NO  → omit Bash entirely\n")
	fmt.Fprintf(&b, "\n")
	fmt.Fprintf(&b, "2. Does allowed-tools include any of: Bash / Write / Edit / WebFetch / NotebookEdit?\n")
	fmt.Fprintf(&b, "   YES → set disable-model-invocation: true\n")
	fmt.Fprintf(&b, "   NO  → disable-model-invocation may be false (read-only skills are safe to auto-invoke)\n")
	fmt.Fprintf(&b, "\n")

	// --- Per-rule constraint blocks ---
	for _, r := range sorted {
		fmt.Fprintf(&b, "---\n")
		fmt.Fprintf(&b, "\n")
		fmt.Fprintf(&b, "## [%s] %s\n", r.ID, r.Title)
		fmt.Fprintf(&b, "**Severity:** %s | **Confidence:** %.2f\n", string(r.Severity), r.Confidence)
		fmt.Fprintf(&b, "\n")
		fmt.Fprintf(&b, "**Directive:** %s\n", sanitizeEmittedText(firstSentence(r.Fix, 0)))
		fmt.Fprintf(&b, "\n")
		fmt.Fprintf(&b, "**Why:** %s\n", sanitizeEmittedText(firstSentence(r.Explanation, 0)))
		fmt.Fprintf(&b, "\n")
		fmt.Fprintf(&b, "**When this applies:** %s\n", sanitizeEmittedText(matchCondition(r.Match)))
		fmt.Fprintf(&b, "\n")
	}

	return b.String()
}
