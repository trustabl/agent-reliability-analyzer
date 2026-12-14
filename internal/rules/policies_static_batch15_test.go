package rules_test

import "github.com/trustabl/trustabl/internal/models"

// Fire and silent cases for static batch 15: AGCFG-030, AGCFG-031, AGSRV-006 and OBS-018. The repo
// facts come from analysis (static_batch15_test.go and the scanner test); these cases cover the
// predicates and the rule wiring.
func init() {
	hit := []models.ConfigHit{{Location: models.Location{FilePath: "x", Line: 1}, Reason: "x"}}
	cfg := func(pc models.ProjectConfigFacts) models.RepoInventory {
		return models.RepoInventory{ProjectConfig: pc}
	}
	rp := models.RepoProfile{}
	policyRepoRuleCases = append(policyRepoRuleCases,
		policyRepoCase{"AGCFG-030 fires on a guard hook fact", "AGCFG-030", rp, cfg(models.ProjectConfigFacts{GuardHookFailsOpen: hit}), true},
		policyRepoCase{"AGCFG-030 silent with no fact", "AGCFG-030", rp, models.RepoInventory{}, false},
		policyRepoCase{"AGCFG-030 silent on the AGCFG-029 fact", "AGCFG-030", rp, cfg(models.ProjectConfigFacts{HTTPHookOutsideSandboxAllowlist: hit}), false},
		policyRepoCase{"AGCFG-031 fires on a broken hook fact", "AGCFG-031", rp, cfg(models.ProjectConfigFacts{HookScriptBroken: hit}), true},
		policyRepoCase{"AGCFG-031 silent with no fact", "AGCFG-031", rp, models.RepoInventory{}, false},
		policyRepoCase{"AGCFG-031 silent on the AGCFG-030 fact", "AGCFG-031", rp, cfg(models.ProjectConfigFacts{GuardHookFailsOpen: hit}), false},
		policyRepoCase{"AGSRV-006 fires on a CircleCI fact", "AGSRV-006", rp, cfg(models.ProjectConfigFacts{CircleCIMCPNoAuth: hit}), true},
		policyRepoCase{"AGSRV-006 silent with no fact", "AGSRV-006", rp, models.RepoInventory{}, false},
		policyRepoCase{"AGSRV-006 silent on the AIO fact", "AGSRV-006", rp, cfg(models.ProjectConfigFacts{AIOSandboxPublished: hit}), false},
		policyRepoCase{"OBS-018 fires on an OTEL capture fact", "OBS-018", rp, cfg(models.ProjectConfigFacts{ClaudeOtelContentCapture: hit}), true},
		policyRepoCase{"OBS-018 silent with no fact", "OBS-018", rp, models.RepoInventory{}, false},
		policyRepoCase{"OBS-018 silent on the AGCFG-030 fact", "OBS-018", rp, cfg(models.ProjectConfigFacts{GuardHookFailsOpen: hit}), false},
	)
}
