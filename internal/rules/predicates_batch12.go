package rules

import (
	"regexp"
	"strings"

	"github.com/trustabl/trustabl/internal/analysis"
	"github.com/trustabl/trustabl/internal/analysis/astutil"
	"github.com/trustabl/trustabl/internal/models"
)

// Static batch 12 predicates (schema 58).

var updateToolNameRe = regexp.MustCompile(`^_*(?:update|patch|set)_`)

// absenceWordingRe lists the words that state what an omitted or null field does. The list is the
// pack's own choice.
var absenceWordingRe = regexp.MustCompile(`(?i)\bomit|left out|leave (?:it |them |the |a |any )?(?:out|unchanged|as is|alone|blank)|leaving|not (?:provided|supplied|specified|passed|given|set|sent|included)|unspecified|unchanged|no change|not (?:changed|modified|updated|touched)|remain|retain|preserv|\bkeeps?\b|(?:none|null|empty|missing|absent) (?:means|value|is|are|will|leaves|clears|resets)|(?:if|when) (?:it is |they are |a |the )?(?:none|null|empty|missing|absent)|explicit(?:ly)? (?:none|null)|set to (?:none|null)|partial|only (?:the )?(?:fields|values|parameters|properties|arguments)|only (?:provided|supplied|given|specified|those)|\breset|\bclear|ignored|\bskipped`)

// PredToolUpdateOmissionUnstated implements tool_update_omission_unstated: a Python tool whose name
// starts with update_, patch_ or set_ and that has two or more optional parameters (a default value,
// or an Optional or None annotation), when neither its description nor its signature text uses a
// word that states what an omitted or null field does.
func PredToolUpdateOmissionUnstated(t models.ToolDef, pf analysis.ParsedFile) bool {
	if t.Language != models.LanguagePython || !updateToolNameRe.MatchString(strings.ToLower(t.Name)) {
		return false
	}
	fn := analysis.FindFunctionNode(t, pf)
	if fn == nil {
		return false
	}
	params := fn.ChildByFieldName("parameters")
	if params == nil {
		return false
	}
	optional := 0
	for i := 0; i < int(params.NamedChildCount()); i++ {
		p := params.NamedChild(i)
		switch p.Type() {
		case "default_parameter", "typed_default_parameter":
		case "typed_parameter":
			ty := p.ChildByFieldName("type")
			if ty == nil || !(strings.Contains(astutil.NodeText(ty, pf.Source), "Optional") || strings.Contains(astutil.NodeText(ty, pf.Source), "None")) {
				continue
			}
		default:
			continue
		}
		if nm := p.NamedChild(0); nm != nil && (astutil.NodeText(nm, pf.Source) == "self" || astutil.NodeText(nm, pf.Source) == "ctx") {
			continue
		}
		if ty := p.ChildByFieldName("type"); ty != nil && strings.Contains(astutil.NodeText(ty, pf.Source), "Context") {
			continue
		}
		optional++
	}
	if optional < 2 {
		return false
	}
	return !absenceWordingRe.MatchString(t.Description + "\n" + astutil.NodeText(params, pf.Source))
}

// PredSkillFileCharsetHazard implements skill_file_charset_hazard: SKILL.md or a bundled text file
// outside test paths is not valid UTF-8 or names a non-UTF-8 charset with a lossy error policy.
func PredSkillFileCharsetHazard(s models.SkillDef) bool {
	if s.CharsetHazard {
		return true
	}
	for _, b := range s.BundledFiles {
		if b.CharsetHazard {
			return true
		}
	}
	return false
}
