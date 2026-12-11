package rules_test

import "github.com/trustabl/trustabl/internal/models"

// Fire and silent cases for static batch 14: AGCFG-028, AGCFG-029, AGSRV-005, MCP-231 and MCP-232. The
// repo facts come from analysis (static_batch14_test.go and the scanner test); these cases cover the
// predicates and the rule wiring.
func init() {
	fact := func(k models.MCPCodeKind) []models.MCPCodeFact {
		return []models.MCPCodeFact{{Kind: k, FilePath: "s.ts", Line: 3, Language: models.LanguageTypeScript}}
	}
	ts := models.RepoProfile{Languages: []models.Language{models.LanguageTypeScript}}
	hit := []models.ConfigHit{{Location: models.Location{FilePath: "x", Line: 1}, Reason: "x"}}
	cfg := func(pc models.ProjectConfigFacts) models.RepoInventory {
		return models.RepoInventory{ProjectConfig: pc}
	}
	policyRepoRuleCases = append(policyRepoRuleCases,
		policyRepoCase{"AGCFG-028 fires on a credential re-open fact", "AGCFG-028", models.RepoProfile{},
			cfg(models.ProjectConfigFacts{SandboxCredentialReopen: hit}), true},
		policyRepoCase{"AGCFG-028 silent with no fact", "AGCFG-028", models.RepoProfile{}, models.RepoInventory{}, false},
		policyRepoCase{"AGCFG-028 silent when only the hook fact is present", "AGCFG-028", models.RepoProfile{},
			cfg(models.ProjectConfigFacts{HTTPHookOutsideSandboxAllowlist: hit}), false},
		policyRepoCase{"AGCFG-029 fires on an http hook fact", "AGCFG-029", models.RepoProfile{},
			cfg(models.ProjectConfigFacts{HTTPHookOutsideSandboxAllowlist: hit}), true},
		policyRepoCase{"AGCFG-029 silent with no fact", "AGCFG-029", models.RepoProfile{}, models.RepoInventory{}, false},
		policyRepoCase{"AGCFG-029 silent when only the credential fact is present", "AGCFG-029", models.RepoProfile{},
			cfg(models.ProjectConfigFacts{SandboxCredentialReopen: hit}), false},
		policyRepoCase{"AGSRV-005 fires on a published AIO Sandbox fact", "AGSRV-005", models.RepoProfile{},
			cfg(models.ProjectConfigFacts{AIOSandboxPublished: hit}), true},
		policyRepoCase{"AGSRV-005 silent with no fact", "AGSRV-005", models.RepoProfile{}, models.RepoInventory{}, false},
		policyRepoCase{"AGSRV-005 silent when only the OpenHands fact is present", "AGSRV-005", models.RepoProfile{},
			cfg(models.ProjectConfigFacts{AgentServerNoKey: hit}), false},
		policyRepoCase{"MCP-231 fires when discovery recorded a listen call", "MCP-231", ts,
			models.RepoInventory{MCPCode: fact(models.MCPCodeListenWithoutHost)}, true},
		policyRepoCase{"MCP-231 silent when no fact was recorded", "MCP-231", ts, models.RepoInventory{}, false},
		policyRepoCase{"MCP-231 silent when only another kind was recorded", "MCP-231", ts,
			models.RepoInventory{MCPCode: fact(models.MCPCodeJWTIssuerFromToken)}, false},
		policyRepoCase{"MCP-232 fires when discovery recorded a jwtVerify call", "MCP-232", ts,
			models.RepoInventory{MCPCode: fact(models.MCPCodeJWTIssuerFromToken)}, true},
		policyRepoCase{"MCP-232 silent when no fact was recorded", "MCP-232", ts, models.RepoInventory{}, false},
		policyRepoCase{"MCP-232 silent when only another kind was recorded", "MCP-232", ts,
			models.RepoInventory{MCPCode: fact(models.MCPCodeListenWithoutHost)}, false},
	)
}
