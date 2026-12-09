package rules_test

import "github.com/trustabl/trustabl/internal/models"

// Fire and silent cases for static batch 11: MCP-228, AGSRV-003 and OBS-017. The facts come from
// analysis.DiscoverMCPCode, which has its own tests (analysis/static_batch11_test.go).
func init() {
	fact := func(k models.MCPCodeKind, file string, lang models.Language) []models.MCPCodeFact {
		return []models.MCPCodeFact{{Kind: k, FilePath: file, Line: 3, Language: lang}}
	}
	py := models.RepoProfile{Languages: []models.Language{models.LanguagePython}}
	ts := models.RepoProfile{Languages: []models.Language{models.LanguageTypeScript}}
	policyRepoRuleCases = append(policyRepoRuleCases,
		policyRepoCase{"MCP-228 fires when discovery recorded the gate", "MCP-228", py,
			models.RepoInventory{SDKsDetected: []models.SDK{models.SDKMCP}, MCPCode: fact(models.MCPCodeHostOnlyLocalGate, "server.py", models.LanguagePython)}, true},
		policyRepoCase{"MCP-228 silent when no fact was recorded", "MCP-228", py,
			models.RepoInventory{SDKsDetected: []models.SDK{models.SDKMCP}}, false},
		policyRepoCase{"MCP-228 silent when only another kind was recorded", "MCP-228", py,
			models.RepoInventory{SDKsDetected: []models.SDK{models.SDKMCP}, MCPCode: fact(models.MCPCodeDNSRebindingOff, "server.py", models.LanguagePython)}, false},
		policyRepoCase{"AGSRV-003 fires when discovery recorded the helper", "AGSRV-003", ts,
			models.RepoInventory{MCPCode: fact(models.MCPCodeAllowlistSkipsMissingID, "gl.ts", models.LanguageTypeScript)}, true},
		policyRepoCase{"AGSRV-003 silent when no fact was recorded", "AGSRV-003", ts,
			models.RepoInventory{}, false},
		policyRepoCase{"AGSRV-003 silent when only another kind was recorded", "AGSRV-003", ts,
			models.RepoInventory{MCPCode: fact(models.MCPCodeHostOnlyLocalGate, "gl.ts", models.LanguageTypeScript)}, false},
		policyRepoCase{"OBS-017 fires when discovery recorded the call", "OBS-017", py,
			models.RepoInventory{SDKsDetected: []models.SDK{models.SDKOpenAIAgents}, MCPCode: fact(models.MCPCodeOpenlitGuardFailsOpen, "app.py", models.LanguagePython)}, true},
		policyRepoCase{"OBS-017 silent when no fact was recorded", "OBS-017", py,
			models.RepoInventory{SDKsDetected: []models.SDK{models.SDKOpenAIAgents}}, false},
		policyRepoCase{"OBS-017 silent when only another kind was recorded", "OBS-017", py,
			models.RepoInventory{SDKsDetected: []models.SDK{models.SDKOpenAIAgents}, MCPCode: fact(models.MCPCodeHostOnlyLocalGate, "app.py", models.LanguagePython)}, false},
	)
}
