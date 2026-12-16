package rules_test

import "github.com/trustabl/trustabl/internal/models"

// Fire and silent cases for static batch 17. The facts come from analysis
// (static_batch17_test.go and the scanner test); these cases cover the predicates and the wiring.
// The OTL-125 plan adds a second init() below this one.
func init() {
	fact := func(k models.MCPCodeKind, file string, lang models.Language) []models.MCPCodeFact {
		return []models.MCPCodeFact{{Kind: k, FilePath: file, Line: 3, Language: lang}}
	}
	ts := models.RepoProfile{Languages: []models.Language{models.LanguageTypeScript}}
	js := models.RepoProfile{Languages: []models.Language{models.LanguageJavaScript}}
	py := models.RepoProfile{Languages: []models.Language{models.LanguagePython}}
	vai := func(inv models.RepoInventory) models.RepoInventory {
		inv.SDKsDetected = []models.SDK{models.SDKVercelAI}
		return inv
	}
	raw := fact(models.MCPCodeAIMessageRawHTML, "components/chat.tsx", models.LanguageTypeScript)
	policyRepoRuleCases = append(policyRepoRuleCases,
		policyRepoCase{"VAI-202 fires when discovery recorded a raw-HTML sink", "VAI-202", ts, vai(models.RepoInventory{MCPCode: raw}), true},
		policyRepoCase{"VAI-202 fires in a JavaScript repo", "VAI-202", js, vai(models.RepoInventory{MCPCode: raw}), true},
		policyRepoCase{"VAI-202 silent when no fact was recorded", "VAI-202", ts, vai(models.RepoInventory{}), false},
		policyRepoCase{"VAI-202 silent when only another kind was recorded", "VAI-202", ts,
			vai(models.RepoInventory{MCPCode: fact(models.MCPCodeResultErrorDropped, "c.ts", models.LanguageTypeScript)}), false},
		policyRepoCase{"VAI-202 silent when the Vercel AI SDK was not detected", "VAI-202", ts, models.RepoInventory{MCPCode: raw}, false},
		policyRepoCase{"VAI-202 silent in a Python-only repo", "VAI-202", py, vai(models.RepoInventory{MCPCode: raw}), false},
	)
}
