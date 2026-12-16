package rules

import "github.com/trustabl/trustabl/internal/models"

// Static batch 17 (schema 63): predicates over the template_source sink of the one-function
// taint pass. The closed sink sets of tool_source_reaches_sink and repo_source_reaches_sink do not
// gain template_source, so a binary below 63 skips the rules that use these predicates with
// META-005 instead of rejecting the files that hold them.

// templateFlows returns the tool's template_source flows.
func templateFlows(t models.ToolDef) []models.TaintFlow {
	return ToolSourceReachesSinkExpr{Sources: taintSources, Sinks: []string{models.SinkTemplateSource}}.MatchingFlows(t)
}

// PredToolParamReachesTemplateSource reports whether a parameter reaches the template text of
// jinja2.Template, <recv>.from_string or render_template_string in the tool's own function.
func PredToolParamReachesTemplateSource(t models.ToolDef) bool { return len(templateFlows(t)) > 0 }

// templateAsked reports whether tool_param_reaches_template_source: true appears in the match tree.
func (e MatchExpr) templateAsked() bool {
	if e.ToolParamReachesTemplateSource != nil && *e.ToolParamReachesTemplateSource {
		return true
	}
	for _, sub := range e.All {
		if sub.templateAsked() {
			return true
		}
	}
	for _, sub := range e.Any {
		if sub.templateAsked() {
			return true
		}
	}
	return false
}

// repoTemplateFlows returns the repo flows from model output into template text (RAW-004).
// RepoFlowsFor does not validate, so reusing it does not widen repo_source_reaches_sink's sinks.
func repoTemplateFlows(inv models.RepoInventory) []models.RepoFlow {
	return RepoSourceReachesSinkExpr{Sources: []string{string(models.SourceLLMOutput)}, Sinks: []string{models.SinkTemplateSource}}.RepoFlowsFor(inv)
}

// PredRepoLLMOutputReachesTemplateSource implements repo_llm_output_reaches_template_source.
func PredRepoLLMOutputReachesTemplateSource(inv models.RepoInventory) bool {
	return len(repoTemplateFlows(inv)) > 0
}
