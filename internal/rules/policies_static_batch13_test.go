package rules_test

import "github.com/trustabl/trustabl/internal/models"

// Fire and silent cases for static batch 13: AGCFG-027. The fact comes from analysis
// (static_batch13_test.go); these cases cover the predicate and the rule wiring.
func init() {
	hit := []models.ConfigHit{{Location: models.Location{FilePath: ".claude/settings.json", Line: 4}, Reason: "x"}}
	policyRepoRuleCases = append(policyRepoRuleCases,
		policyRepoCase{"AGCFG-027 fires on an outside-project allow fact", "AGCFG-027", models.RepoProfile{},
			models.RepoInventory{ProjectConfig: models.ProjectConfigFacts{OutsideProjectFileAllow: hit}}, true},
		policyRepoCase{"AGCFG-027 silent with no such fact", "AGCFG-027", models.RepoProfile{}, models.RepoInventory{}, false},
		policyRepoCase{"AGCFG-027 silent when only the unscoped-allow fact is present", "AGCFG-027", models.RepoProfile{},
			models.RepoInventory{ProjectConfig: models.ProjectConfigFacts{UnscopedAllow: hit}}, false},
		policyRepoCase{"AGCFG-017 silent when only the outside-project fact is present", "AGCFG-017", models.RepoProfile{},
			models.RepoInventory{ProjectConfig: models.ProjectConfigFacts{OutsideProjectFileAllow: hit}}, false},
	)
}
