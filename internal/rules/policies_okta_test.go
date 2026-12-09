package rules_test

import "github.com/trustabl/trustabl/internal/models"

// Fire and silent cases for AGCFG-024. The cases are appended to the shared table in init so
// TestPolicyRules_AllRulesCovered sees them.
func init() {
	hit := models.ConfigHit{
		Location: models.Location{FilePath: ".mcp.json", Line: 3, EndLine: 3},
		Reason:   "MCP server x sends a literal credential in the Authorization header",
	}
	policyRepoRuleCases = append(policyRepoRuleCases,
		policyRepoCase{"AGCFG-024 fires on a recorded literal credential", "AGCFG-024", models.RepoProfile{},
			models.RepoInventory{ProjectConfig: models.ProjectConfigFacts{HardcodedMCPCredential: []models.ConfigHit{hit}}}, true},
		policyRepoCase{"AGCFG-024 silent with no recorded credential", "AGCFG-024", models.RepoProfile{},
			models.RepoInventory{}, false},
	)
}
