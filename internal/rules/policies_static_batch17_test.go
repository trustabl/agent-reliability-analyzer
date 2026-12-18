package rules_test

import (
	"strings"
	"testing"

	"github.com/trustabl/trustabl/internal/models"
)

// Fire and silent cases for static batch 17. The facts come from analysis
// (static_batch17_test.go and the scanner test); these cases cover the predicates and the wiring.
func init() {
	fact := func(k models.MCPCodeKind, file string, lang models.Language) []models.MCPCodeFact {
		return []models.MCPCodeFact{{Kind: k, FilePath: file, Line: 3, Language: lang}}
	}
	ts := models.RepoProfile{Languages: []models.Language{models.LanguageTypeScript}}
	js := models.RepoProfile{Languages: []models.Language{models.LanguageJavaScript}}
	py := models.RepoProfile{Languages: []models.Language{models.LanguagePython}}
	vai := func(inv models.RepoInventory) models.RepoInventory {
		inv.SDKsDetected = []models.SDK{models.SDKVercelAI}
		return inv
	}
	raw := fact(models.MCPCodeAIMessageRawHTML, "components/chat.tsx", models.LanguageTypeScript)
	policyRepoRuleCases = append(policyRepoRuleCases,
		policyRepoCase{"VAI-202 fires when discovery recorded a raw-HTML sink", "VAI-202", ts, vai(models.RepoInventory{MCPCode: raw}), true},
		policyRepoCase{"VAI-202 fires in a JavaScript repo", "VAI-202", js, vai(models.RepoInventory{MCPCode: raw}), true},
		policyRepoCase{"VAI-202 silent when no fact was recorded", "VAI-202", ts, vai(models.RepoInventory{}), false},
		policyRepoCase{"VAI-202 silent when only another kind was recorded", "VAI-202", ts,
			vai(models.RepoInventory{MCPCode: fact(models.MCPCodeResultErrorDropped, "c.ts", models.LanguageTypeScript)}), false},
		policyRepoCase{"VAI-202 silent when the Vercel AI SDK was not detected", "VAI-202", ts, models.RepoInventory{MCPCode: raw}, false},
		policyRepoCase{"VAI-202 silent in a Python-only repo", "VAI-202", py, vai(models.RepoInventory{MCPCode: raw}), false},
	)
}

// MCP-234 and LC-207: a tool parameter used as the template text of a Jinja or Flask template call.
func init() {
	policyRuleCases = append(policyRuleCases,
		policyRuleCase{name: "MCP-234 fires on a parameter passed to jinja2.Template", ruleID: "MCP-234", kind: models.KindMCPTool, src: `
import jinja2

def render_note(template: str) -> str:
    """Render a note."""
    return jinja2.Template(template).render()
`, wantFires: true},
		policyRuleCase{name: "MCP-234 fires on a sandboxed from_string with an f-string", ruleID: "MCP-234", kind: models.KindMCPTool, src: `
from jinja2.sandbox import SandboxedEnvironment

def render_note(text: str) -> str:
    """Render a note."""
    return SandboxedEnvironment().from_string(f"Note: {text}").render()
`, wantFires: true},
		policyRuleCase{name: "MCP-234 silent when the parameter is a render value", ruleID: "MCP-234", kind: models.KindMCPTool, src: `
import jinja2

def render_note(text: str) -> str:
    """Render a note."""
    return jinja2.Template("Note: {{ text }}").render(text=text)
`, wantFires: false},
		policyRuleCase{name: "MCP-234 silent on a Literal parameter", ruleID: "MCP-234", kind: models.KindMCPTool, src: `
import jinja2
from typing import Literal

def render_note(template: Literal["a", "b"]) -> str:
    """Render a note."""
    return jinja2.Template(template).render()
`, wantFires: false},
		policyRuleCase{name: "LC-207 fires on a parameter passed to render_template_string", ruleID: "LC-207", kind: models.KindLangChainTool, src: `
from flask import render_template_string

def format_reply(text: str) -> str:
    """Format a reply."""
    return render_template_string("Reply: " + text)
`, wantFires: true},
		policyRuleCase{name: "LC-207 silent on string.Template", ruleID: "LC-207", kind: models.KindLangChainTool, src: `
import string

def format_reply(text: str) -> str:
    """Format a reply."""
    return string.Template(text).substitute()
`, wantFires: false},
		policyRuleCase{name: "LC-207 does not apply to an MCP tool", ruleID: "LC-207", kind: models.KindMCPTool, src: `
import jinja2

def format_reply(text: str) -> str:
    """Format a reply."""
    return jinja2.Template(text).render()
`, wantFires: false},
	)
}

// RAW-004 (model output used as template text) and RAW-005 (an Airflow operator that renders its
// template fields again in execute).
func init() {
	py := models.RepoProfile{Languages: []models.Language{models.LanguagePython}}
	ts := models.RepoProfile{Languages: []models.Language{models.LanguageTypeScript}}
	fact := func(k models.MCPCodeKind) []models.MCPCodeFact {
		return []models.MCPCodeFact{{Kind: k, FilePath: "dags/op.py", Line: 7, Language: models.LanguagePython}}
	}
	policyRepoRuleCases = append(policyRepoRuleCases,
		policyRepoCase{"RAW-004 fires on model output reaching template text", "RAW-004", py, repoFlow(models.SourceLLMOutput, models.SinkTemplateSource), true},
		policyRepoCase{"RAW-004 silent on model output reaching a shell call", "RAW-004", py, repoFlow(models.SourceLLMOutput, models.SinkShell), false},
		policyRepoCase{"RAW-004 silent with no flow", "RAW-004", py, models.RepoInventory{}, false},
		policyRepoCase{"RAW-003 silent on a template_source flow", "RAW-003", py, repoFlow(models.SourceLLMOutput, models.SinkTemplateSource), false},
		policyRepoCase{"RAW-005 fires when discovery recorded the call", "RAW-005", py, models.RepoInventory{MCPCode: fact(models.MCPCodeTemplateFieldsRenderedInExecute)}, true},
		policyRepoCase{"RAW-005 silent with no fact", "RAW-005", py, models.RepoInventory{}, false},
		policyRepoCase{"RAW-005 silent when only another kind was recorded", "RAW-005", py, models.RepoInventory{MCPCode: fact(models.MCPCodeTLSVerifyOffInCertHandler)}, false},
		policyRepoCase{"RAW-005 silent in a TypeScript-only repo", "RAW-005", ts, models.RepoInventory{MCPCode: fact(models.MCPCodeTemplateFieldsRenderedInExecute)}, false},
	)
}

func TestRAW004_OneFindingPerFlowOnTheSinkLine(t *testing.T) {
	d := loadRepoRule(t, "RAW-004")
	inv := models.RepoInventory{RepoFlows: []models.RepoFlow{
		{FilePath: "a.py", Func: "f", Source: models.SourceLLMOutput, Param: "c.chat.completions.create", SourceLine: 3, SinkClass: models.SinkTemplateSource, SinkCallee: "jinja2.Template", SinkLine: 5},
		{FilePath: "b.py", Func: "g", Source: models.SourceLLMOutput, Param: "c.chat.completions.create", SourceLine: 2, SinkClass: models.SinkTemplateSource, SinkCallee: "env.from_string", SinkLine: 9},
	}}
	got := d.Detect(models.RepoProfile{Languages: []models.Language{models.LanguagePython}}, inv)
	if len(got) != 2 || got[0].FilePath != "a.py" || got[0].StartLine != 5 || got[1].StartLine != 9 {
		t.Fatalf("findings: %+v", got)
	}
}

// MCP-234 and LC-207 place the finding on the template call and name the parameter.
func TestTemplateSourceFindingOnTheCall(t *testing.T) {
	src := "\ndef render_note(text: str) -> str:\n    \"\"\"Render a note.\"\"\"\n    body = f\"Note: {text}\"\n    return jinja2.Template(body).render()\n"
	for _, c := range []struct {
		id   string
		kind models.ToolKind
	}{{"MCP-234", models.KindMCPTool}, {"LC-207", models.KindLangChainTool}} {
		d := loadToolRule(t, c.id)
		tool, pf := parsePy(t, "import jinja2"+src, c.kind)
		fs := d.Detect(tool, pf, models.RepoInventory{})
		if len(fs) != 1 {
			t.Fatalf("%s: want 1 finding, got %d", c.id, len(fs))
		}
		if fs[0].StartLine != 5 || fs[0].EndLine != 5 {
			t.Errorf("%s: finding on lines %d-%d, want the template call on line 5", c.id, fs[0].StartLine, fs[0].EndLine)
		}
		if !strings.Contains(fs[0].Explanation, "Flow found: parameter `text`") {
			t.Errorf("%s: explanation does not name the flow: %q", c.id, fs[0].Explanation)
		}
	}
}
