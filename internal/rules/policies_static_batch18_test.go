package rules_test

import "github.com/trustabl/trustabl/internal/models"

// Fire and silent cases for static batch 18: CSKILL-097, CCMD-004, CCMD-005, CSDK-210 and AGCFG-035. The
// facts come from analysis (static_batch18_test.go and the scanner test); these cases cover the
// predicates and the rule wiring.
func init() {
	hit := []models.ConfigHit{{Location: models.Location{FilePath: "x", Line: 1}, Reason: "x"}}
	cfg := func(pc models.ProjectConfigFacts) models.RepoInventory {
		return models.RepoInventory{ProjectConfig: pc}
	}
	rp := models.RepoProfile{}
	uses, fixed := []string{"git log --grep=$ARGUMENTS"}, []string{"git log -5"}
	none := models.RepoInventory{}
	sdk := []models.SDK{models.SDKClaudeAgentSDK}

	policySkillRuleCases = append(policySkillRuleCases,
		policySkillCase{"CSKILL-097 fires on $ARGUMENTS in an exec command", "CSKILL-097", models.SkillDef{DynamicExecCommands: uses}, none, true},
		policySkillCase{"CSKILL-097 silent on a fixed exec command", "CSKILL-097", models.SkillDef{DynamicExecCommands: fixed, HasDynamicArgs: true}, none, false},
	)
	policySlashCommandRuleCases = append(policySlashCommandRuleCases,
		policySlashCommandCase{"CCMD-004 fires on $ARGUMENTS in an exec command", "CCMD-004", models.SlashCommandDef{DynamicExecCommands: uses}, true},
		policySlashCommandCase{"CCMD-004 silent on a fixed exec command", "CCMD-004", models.SlashCommandDef{DynamicExecCommands: fixed}, false},
		policySlashCommandCase{"CCMD-005 fires on a shadowed command", "CCMD-005", models.SlashCommandDef{ShadowedBySkill: true}, true},
		policySlashCommandCase{"CCMD-005 silent on a command with its own name", "CCMD-005", models.SlashCommandDef{}, false},
	)
	policyRepoRuleCases = append(policyRepoRuleCases,
		policyRepoCase{"CSDK-210 fires on a dropped sandbox fact", "CSDK-210", rp, models.RepoInventory{SDKsDetected: sdk, ProjectConfig: models.ProjectConfigFacts{AgentSDKSandboxDropped: hit}}, true},
		policyRepoCase{"CSDK-210 silent with no fact", "CSDK-210", rp, models.RepoInventory{SDKsDetected: sdk}, false},
		policyRepoCase{"AGCFG-035 fires on a trust override fact", "AGCFG-035", rp, cfg(models.ProjectConfigFacts{EditorWorkspaceTrustOverride: hit}), true},
		policyRepoCase{"AGCFG-035 silent with no fact", "AGCFG-035", rp, none, false},
		policyRepoCase{"AGCFG-035 silent on the AGCFG-007 fact", "AGCFG-035", rp, cfg(models.ProjectConfigFacts{EditorAutoApprove: hit}), false},
	)
}
