package rules_test

import "github.com/trustabl/trustabl/internal/models"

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
