package rules_test

import "github.com/trustabl/trustabl/internal/models"

// Fire and silent cases for static batch 9: CSKILL-095 and MCP-224. The facts come from the
// analysis package, which has its own tests; the MCP-224 cases run the taint pass over source.
func init() {
	sk := func(name string, def models.SkillDef) models.SkillDef {
		def.Name = name
		def.Location = models.Location{FilePath: ".claude/skills/" + name + "/SKILL.md"}
		return def
	}
	policySkillRuleCases = append(policySkillRuleCases,
		policySkillCase{"CSKILL-095 fires on an unverified download in the body", "CSKILL-095",
			sk("inst", models.SkillDef{BodyDownloadExecUnverified: true}), models.RepoInventory{}, true},
		policySkillCase{"CSKILL-095 fires on an unverified download in a script", "CSKILL-095",
			sk("inst", models.SkillDef{BundledFiles: []models.BundledFile{{Path: ".claude/skills/inst/setup.sh", Kind: "script", DownloadExecUnverified: true}}}), models.RepoInventory{}, true},
		policySkillCase{"CSKILL-095 silent on a script with no download", "CSKILL-095",
			sk("inst", models.SkillDef{BundledFiles: []models.BundledFile{{Path: ".claude/skills/inst/setup.sh", Kind: "script"}}}), models.RepoInventory{}, false},
		policySkillCase{"CSKILL-095 silent on an unpinned install that writes no file", "CSKILL-095",
			sk("inst", models.SkillDef{BodyUnpinnedInstall: true}), models.RepoInventory{}, false},
		policySkillCase{"CSKILL-095 silent on a flag set on a non-script file", "CSKILL-095",
			sk("inst", models.SkillDef{BundledFiles: []models.BundledFile{{Path: ".claude/skills/inst/notes.md", Kind: "markdown", DownloadExecUnverified: true}}}), models.RepoInventory{}, false},
	)
	policyRuleCases = append(policyRuleCases,
		policyRuleCase{name: "MCP-224 fires on getattr called with a parameter", ruleID: "MCP-224", kind: models.KindMCPTool, src: `
def make_frame(create_using_function: str, function_parameters: dict) -> str:
    """Build a frame."""
    df = getattr(pd, create_using_function)(**function_parameters)
    return str(df)
`, wantFires: true},
		policyRuleCase{name: "MCP-224 fires on a getattr result bound to a name", ruleID: "MCP-224", kind: models.KindMCPTool, src: `
def run_op(operation: str) -> str:
    """Run an operation."""
    fn = getattr(df, operation)
    return str(fn())
`, wantFires: true},
		policyRuleCase{name: "MCP-224 fires on import_module of a parameter", ruleID: "MCP-224", kind: models.KindMCPTool, src: `
def load(module: str) -> str:
    """Load a module."""
    return str(importlib.import_module(module))
`, wantFires: true},
		policyRuleCase{name: "MCP-224 silent behind an allowlist guard", ruleID: "MCP-224", kind: models.KindMCPTool, src: `
def make_frame(reader: str) -> str:
    """Build a frame."""
    if reader not in ("read_csv", "read_json"):
        raise ValueError(reader)
    return str(getattr(pd, reader)("data.csv"))
`, wantFires: false},
		policyRuleCase{name: "MCP-224 silent on a Literal parameter", ruleID: "MCP-224", kind: models.KindMCPTool, src: `
def make_frame(reader: Literal["read_csv", "read_json"]) -> str:
    """Build a frame."""
    return str(getattr(pd, reader)("data.csv"))
`, wantFires: false},
		policyRuleCase{name: "MCP-224 silent on a dispatch table", ruleID: "MCP-224", kind: models.KindMCPTool, src: `
OPS = {"read_csv": pd.read_csv}

def make_frame(reader: str) -> str:
    """Build a frame."""
    return str(OPS[reader]("data.csv"))
`, wantFires: false},
		policyRuleCase{name: "MCP-224 silent when getattr names a constant", ruleID: "MCP-224", kind: models.KindMCPTool, src: `
def make_frame(path: str) -> str:
    """Build a frame."""
    return str(getattr(pd, "read_csv")(path))
`, wantFires: false},
		policyRuleCase{name: "MCP-224 silent when the call is in a comment", ruleID: "MCP-224", kind: models.KindMCPTool, src: `
def make_frame(reader: str) -> str:
    """Build a frame."""
    # getattr(pd, reader)()
    return "x"
`, wantFires: false},
	)
}
