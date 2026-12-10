package rules_test

import "github.com/trustabl/trustabl/internal/models"

// Fire and silent cases for static batch 12: AGSRV-004, MCP-230, MCP-229, AGCFG-025, AGCFG-026
// and CSKILL-096. The repo facts come from analysis (static_batch12_test.go and the scanner test);
// these cases cover the predicates and the rule wiring.
func init() {
	fact := func(k models.MCPCodeKind, file string, lang models.Language) []models.MCPCodeFact {
		return []models.MCPCodeFact{{Kind: k, FilePath: file, Line: 3, Language: lang}}
	}
	py := models.RepoProfile{Languages: []models.Language{models.LanguagePython}}
	hit := []models.ConfigHit{{Location: models.Location{FilePath: "x", Line: 1}, Reason: "x"}}
	policyRepoRuleCases = append(policyRepoRuleCases,
		policyRepoCase{"AGSRV-004 fires when discovery recorded the handler", "AGSRV-004", py,
			models.RepoInventory{MCPCode: fact(models.MCPCodeTLSVerifyOffInCertHandler, "p.py", models.LanguagePython)}, true},
		policyRepoCase{"AGSRV-004 silent when no fact was recorded", "AGSRV-004", py, models.RepoInventory{}, false},
		policyRepoCase{"AGSRV-004 silent when only another kind was recorded", "AGSRV-004", py,
			models.RepoInventory{MCPCode: fact(models.MCPCodeResultErrorDropped, "p.py", models.LanguagePython)}, false},
		policyRepoCase{"MCP-230 fires when discovery recorded the adapter", "MCP-230", py,
			models.RepoInventory{MCPCode: fact(models.MCPCodeResultErrorDropped, "c.py", models.LanguagePython)}, true},
		policyRepoCase{"MCP-230 silent when no fact was recorded", "MCP-230", py, models.RepoInventory{}, false},
		policyRepoCase{"MCP-230 silent when only another kind was recorded", "MCP-230", py,
			models.RepoInventory{MCPCode: fact(models.MCPCodeTLSVerifyOffInCertHandler, "c.py", models.LanguagePython)}, false},
		policyRepoCase{"AGCFG-025 fires on a client endpoint fact", "AGCFG-025", models.RepoProfile{},
			models.RepoInventory{ProjectConfig: models.ProjectConfigFacts{ClientEndpointOverride: hit}}, true},
		policyRepoCase{"AGCFG-025 silent with no client endpoint fact", "AGCFG-025", models.RepoProfile{}, models.RepoInventory{}, false},
		policyRepoCase{"AGCFG-025 silent when only the Claude endpoint fact is present", "AGCFG-025", models.RepoProfile{},
			models.RepoInventory{ProjectConfig: models.ProjectConfigFacts{ModelEndpointOverride: hit}}, false},
		policyRepoCase{"AGCFG-026 fires on an unenforced prohibition fact", "AGCFG-026", models.RepoProfile{},
			models.RepoInventory{ProjectConfig: models.ProjectConfigFacts{GuidanceUnenforced: hit}}, true},
		policyRepoCase{"AGCFG-026 silent with no such fact", "AGCFG-026", models.RepoProfile{}, models.RepoInventory{}, false},
		policyRepoCase{"AGCFG-026 silent when only the model endpoint fact is present", "AGCFG-026", models.RepoProfile{},
			models.RepoInventory{ProjectConfig: models.ProjectConfigFacts{ModelEndpointOverride: hit}}, false},
	)
	sk := func(hazard bool, bundled ...models.BundledFile) models.SkillDef {
		return models.SkillDef{Name: "s", CharsetHazard: hazard, BundledFiles: bundled,
			Location: models.Location{FilePath: ".claude/skills/s/SKILL.md"}}
	}
	policySkillRuleCases = append(policySkillRuleCases,
		policySkillCase{"CSKILL-096 fires on a SKILL.md hazard", "CSKILL-096", sk(true), models.RepoInventory{}, true},
		policySkillCase{"CSKILL-096 fires on a bundled file hazard", "CSKILL-096",
			sk(false, models.BundledFile{Path: ".claude/skills/s/assets/a.txt", Kind: "resource", CharsetHazard: true}), models.RepoInventory{}, true},
		policySkillCase{"CSKILL-096 silent on a clean skill", "CSKILL-096",
			sk(false, models.BundledFile{Path: ".claude/skills/s/a.md", Kind: "markdown"}), models.RepoInventory{}, false},
	)
	policyRuleCases = append(policyRuleCases,
		policyRuleCase{name: "MCP-229 fires on an update tool with optional fields and no rule", ruleID: "MCP-229", kind: models.KindMCPTool, src: `
def update_contact(contact_id: str, email: str | None = None, phone: str | None = None) -> dict:
    """Update a contact."""
    return {}
`, wantFires: true},
		policyRuleCase{name: "MCP-229 silent when the description states the omission rule", ruleID: "MCP-229", kind: models.KindMCPTool, src: `
def update_contact(contact_id: str, email: str | None = None, phone: str | None = None) -> dict:
    """Update a contact. A field that is omitted is left unchanged; null clears it."""
    return {}
`, wantFires: false},
		policyRuleCase{name: "MCP-229 silent with one optional field", ruleID: "MCP-229", kind: models.KindMCPTool, src: `
def update_contact(contact_id: str, email: str | None = None) -> dict:
    """Update a contact."""
    return {}
`, wantFires: false},
		policyRuleCase{name: "MCP-229 silent on a tool not named like an update", ruleID: "MCP-229", kind: models.KindMCPTool, src: `
def search_contacts(query: str, limit: int = 10, offset: int = 0) -> dict:
    """Search contacts."""
    return {}
`, wantFires: false},
	)
}
