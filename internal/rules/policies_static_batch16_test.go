package rules_test

import "github.com/trustabl/trustabl/internal/models"

// Fire and silent cases for static batch 16: AGSRV-007, AGCFG-032, MCP-233 and AGCFG-033. The repo facts
// come from analysis (static_batch16_test.go and the scanner test); these cases cover the predicates and
// the rule wiring.
func init() {
	hit := []models.ConfigHit{{Location: models.Location{FilePath: "x", Line: 1}, Reason: "x"}}
	cfg := func(pc models.ProjectConfigFacts) models.RepoInventory {
		return models.RepoInventory{ProjectConfig: pc}
	}
	rp := models.RepoProfile{}
	policyRepoRuleCases = append(policyRepoRuleCases,
		policyRepoCase{"AGSRV-007 fires on a Vite fact", "AGSRV-007", rp, cfg(models.ProjectConfigFacts{ViteExposedAffected: hit}), true},
		policyRepoCase{"AGSRV-007 silent with no fact", "AGSRV-007", rp, models.RepoInventory{}, false},
		policyRepoCase{"AGSRV-007 silent on the AGSRV-006 fact", "AGSRV-007", rp, cfg(models.ProjectConfigFacts{CircleCIMCPNoAuth: hit}), false},
		policyRepoCase{"AGCFG-032 fires on a managed settings fact", "AGCFG-032", rp, cfg(models.ProjectConfigFacts{ManagedMCPSkillsNoRule: hit}), true},
		policyRepoCase{"AGCFG-032 silent with no fact", "AGCFG-032", rp, models.RepoInventory{}, false},
		policyRepoCase{"AGCFG-032 silent on the AGCFG-033 fact", "AGCFG-032", rp, cfg(models.ProjectConfigFacts{OtelExporterCredential: hit}), false},
		policyRepoCase{"MCP-233 fires on a frontmcp fact", "MCP-233", rp, cfg(models.ProjectConfigFacts{FrontmcpVercelBuildAffected: hit}), true},
		policyRepoCase{"MCP-233 silent with no fact", "MCP-233", rp, models.RepoInventory{}, false},
		policyRepoCase{"MCP-233 silent on the AGSRV-007 fact", "MCP-233", rp, cfg(models.ProjectConfigFacts{ViteExposedAffected: hit}), false},
		policyRepoCase{"AGCFG-033 fires on an exporter credential fact", "AGCFG-033", rp, cfg(models.ProjectConfigFacts{OtelExporterCredential: hit}), true},
		policyRepoCase{"AGCFG-033 silent with no fact", "AGCFG-033", rp, models.RepoInventory{}, false},
		policyRepoCase{"AGCFG-033 silent on the OBS-018 fact", "AGCFG-033", rp, cfg(models.ProjectConfigFacts{ClaudeOtelContentCapture: hit}), false},
	)
}
