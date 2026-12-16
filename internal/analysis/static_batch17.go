package analysis

import "github.com/trustabl/trustabl/internal/models"

// Static batch 17 discovery (schema 63). Each pass records an MCPCodeFact; the kind list keeps
// its MCP name although neither kind here is MCP-specific.
//
//   - AI SDK message rendered as raw HTML (VAI-202, TypeScript and JavaScript): see
//     static_batch17_render.go.
func discoverStaticBatch17(pf ParsedFile, python bool) []models.MCPCodeFact {
	if pf.Tree == nil {
		return nil
	}
	if python {
		return nil
	}
	return discoverAIMessageRawHTML(pf)
}
