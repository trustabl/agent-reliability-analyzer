package rules_test

import (
	"testing"

	"github.com/trustabl/trustabl/internal/models"
	"github.com/trustabl/trustabl/internal/rules"
)

func instrumentorInv(sdks []models.SDK, streamingOnly bool, tools ...models.ToolDef) models.RepoInventory {
	return models.RepoInventory{
		SDKsDetected: sdks,
		Tools:        tools,
		OtelLabelsSignals: []models.OtelLabelsSignal{
			{Kind: models.OtelLabelsInstrumentor, File: "app.py", StartLine: 3, Key: "openai_agents", StreamingOnly: streamingOnly},
		},
	}
}

var oaiTool = models.ToolDef{Kind: models.KindOpenAITool, Name: "search"}

// One instrumentor call in an OpenAI Agents repo is the install, run-start,
// tool-span and run-end rungs, so the whole OBS-006..008 ladder is satisfied.
func TestOtelInstrumentorCreditsTheLadder(t *testing.T) {
	inv := instrumentorInv([]models.SDK{models.SDKOpenAIAgents}, false, oaiTool)
	if !rules.PredRepoOtelLabelsInstalled(true, models.RepoProfile{}, inv) {
		t.Error("installed: an instrumentor call must count")
	}
	if !rules.PredRepoOtelLabelsInitialized(true, inv) {
		t.Error("initialized: an instrumentor call must count as the run start")
	}
	if !rules.PredRepoOtelLabelsImplemented(true, inv) {
		t.Error("implemented: an instrumentor call labels tool spans and records the run end")
	}
}

// The correctness rules read only calls the user wrote. The instrumentor's own
// run-end and tool-span labels are right by construction, so none of OBS-009..012
// may see them, and OBS-014 still needs a mark_reasoning call.
func TestOtelInstrumentorIsInvisibleToCorrectnessPredicates(t *testing.T) {
	inv := instrumentorInv([]models.SDK{models.SDKOpenAIAgents}, false, oaiTool)
	if rules.PredRepoOtelLabelsRunShared(true, inv) ||
		rules.PredRepoOtelLabelsToolSpanFailureUnsafe(true, inv) ||
		rules.PredRepoOtelLabelsAttemptConstant(true, inv) ||
		rules.PredRepoOtelLabelsRunEndSuccessOnly(true, inv) {
		t.Error("an instrumentor call must not trip OBS-009..012")
	}
	if !rules.PredRepoOtelLabelsReasoningLabelled(false, inv) {
		t.Error("the instrumentor does not label reasoning: reasoning_labelled must stay false")
	}
}

// Only OpenAI Agents is supported. A repo on another framework is not credited,
// whatever it passes to instrument(), and neither is a repo with no SDK.
func TestOtelInstrumentorOnlyCreditsOpenAIAgents(t *testing.T) {
	for _, sdks := range [][]models.SDK{{models.SDKLangChain}, {models.SDKClaudeAgentSDK}, {models.SDKPydanticAI}, nil} {
		inv := instrumentorInv(sdks, false, oaiTool)
		if rules.PredRepoOtelLabelsInstalled(true, models.RepoProfile{}, inv) {
			t.Errorf("sdks %v: installed must not be credited", sdks)
		}
		if rules.PredRepoOtelLabelsInitialized(true, inv) || rules.PredRepoOtelLabelsImplemented(true, inv) {
			t.Errorf("sdks %v: initialized / implemented must not be credited", sdks)
		}
	}
	// A repo that mixes OpenAI Agents with another framework is credited: the
	// instrumentor covers the OpenAI Agents part.
	mixed := instrumentorInv([]models.SDK{models.SDKLangChain, models.SDKOpenAIAgents}, false, oaiTool)
	if !rules.PredRepoOtelLabelsInitialized(true, mixed) {
		t.Error("a mixed repo that uses OpenAI Agents is credited")
	}
}

// run_streamed is not wrapped, so a streaming-only repo earns nothing.
func TestOtelInstrumentorStreamingOnlyIsNotCredited(t *testing.T) {
	inv := instrumentorInv([]models.SDK{models.SDKOpenAIAgents}, true, oaiTool)
	if rules.PredRepoOtelLabelsInstalled(true, models.RepoProfile{}, inv) ||
		rules.PredRepoOtelLabelsInitialized(true, inv) ||
		rules.PredRepoOtelLabelsImplemented(true, inv) {
		t.Error("a streaming-only instrumentor call must not credit any rung")
	}
}

// The package declared in a manifest or lock file proves it is installed, in an
// OpenAI Agents repo only, and nothing more: without a call no run is started.
func TestOtelInstrumentationDeclaredCreditsInstalledOnly(t *testing.T) {
	p := models.RepoProfile{OtelInstrumentationDeclaredIn: []string{"pyproject.toml"}}
	oai := models.RepoInventory{SDKsDetected: []models.SDK{models.SDKOpenAIAgents}, Tools: []models.ToolDef{oaiTool}}
	if !rules.PredRepoOtelLabelsInstalled(true, p, oai) {
		t.Error("declared in an OpenAI Agents repo counts as installed")
	}
	if rules.PredRepoOtelLabelsInitialized(true, oai) {
		t.Error("a declaration alone must not count as a started run")
	}
	other := models.RepoInventory{SDKsDetected: []models.SDK{models.SDKLangChain}}
	if rules.PredRepoOtelLabelsInstalled(true, p, other) {
		t.Error("declared in a LangChain repo must not count as installed")
	}
}

// A hand-written label next to the instrumentor is still judged on its own.
func TestOtelInstrumentorDoesNotMaskManualMistakes(t *testing.T) {
	inv := instrumentorInv([]models.SDK{models.SDKOpenAIAgents}, false, oaiTool)
	inv.OtelLabelsSignals = append(inv.OtelLabelsSignals,
		models.OtelLabelsSignal{Kind: models.OtelLabelsToolSpan, File: "tools.py", StartLine: 9, AttemptConst: true})
	if !rules.PredRepoOtelLabelsAttemptConstant(true, inv) {
		t.Error("a constant attempt in a hand-written mark_tool_span must still be reported")
	}
}

// OBS-016 counts the instrumentor's run_id under the ladder's gate, from
// non-test code.
func TestOtelSpanAttrsMissing_InstrumentorWritesRunID(t *testing.T) {
	keys := []string{"gen_ai.conversation.id", "gen_ai.tool.call.id", "trustabl.run_id"}
	oai := []models.SDK{models.SDKOpenAIAgents}
	if rules.PredRepoOtelSpanAttrsMissing(keys, instrumentorInv(oai, false, oaiTool)) {
		t.Error("an OpenAI Agents instrumentor call writes trustabl.run_id")
	}
	if !rules.PredRepoOtelSpanAttrsMissing(keys, instrumentorInv([]models.SDK{models.SDKLangChain}, false, oaiTool)) {
		t.Error("another framework gets no credit")
	}
	if !rules.PredRepoOtelSpanAttrsMissing(keys, instrumentorInv(oai, true, oaiTool)) {
		t.Error("streaming-only gets no credit")
	}
	inv := instrumentorInv(oai, false, oaiTool)
	inv.OtelLabelsSignals[0].TestOrigin = true
	if !rules.PredRepoOtelSpanAttrsMissing(keys, inv) {
		t.Error("a call in a test file gets no credit")
	}
}
