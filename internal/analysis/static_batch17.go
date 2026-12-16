package analysis

import (
	"strings"

	sitter "github.com/smacker/go-tree-sitter"

	"github.com/trustabl/trustabl/internal/analysis/astutil"
	"github.com/trustabl/trustabl/internal/models"
)

// Static batch 17 discovery (schema 63). Each pass records an MCPCodeFact; the kind list keeps
// its MCP name although neither kind here is MCP-specific.
//
//   - AI SDK message rendered as raw HTML (VAI-202, TypeScript and JavaScript): see
//     static_batch17_render.go.
//   - Airflow template fields rendered again in execute (RAW-005, Python): see
//     discoverTemplateFieldsInExecute.
func discoverStaticBatch17(pf ParsedFile, python bool) []models.MCPCodeFact {
	if pf.Tree == nil {
		return nil
	}
	if python {
		return discoverTemplateFieldsInExecute(pf)
	}
	return discoverAIMessageRawHTML(pf)
}

// RAW-005: in a Python file that imports airflow (import airflow, import airflow.x, from airflow…
// import …), each call of render_template_fields (self.render_template_fields(...),
// super().render_template_fields(...) or the bare name) made directly in the body of a method
// named execute defined in a class. Nested def, lambda and class bodies are not read; a helper the
// method calls is not followed. Airflow renders template fields before execute(), so the call
// renders already-rendered values a second time (CVE-2026-120353, fixed by apache/airflow#76244).
func discoverTemplateFieldsInExecute(pf ParsedFile) []models.MCPCodeFact {
	root := pf.Tree.RootNode()
	if !b17ImportsAirflow(root, pf.Source) {
		return nil
	}
	var out []models.MCPCodeFact
	astutil.Walk(root, func(cls *sitter.Node) bool {
		if cls.Type() != "class_definition" {
			return true
		}
		body := cls.ChildByFieldName("body")
		if body == nil {
			return true
		}
		for i := 0; i < int(body.NamedChildCount()); i++ {
			fn := body.NamedChild(i)
			if fn.Type() == "decorated_definition" {
				fn = fn.ChildByFieldName("definition")
			}
			if fn == nil || fn.Type() != "function_definition" || astutil.NodeText(fn.ChildByFieldName("name"), pf.Source) != "execute" {
				continue
			}
			b17RenderCalls(fn.ChildByFieldName("body"), pf, &out)
		}
		return true // a nested class is visited on its own
	})
	return out
}

// b17RenderCalls records each render_template_fields call in body, outside nested scopes.
func b17RenderCalls(body *sitter.Node, pf ParsedFile, out *[]models.MCPCodeFact) {
	if body == nil {
		return
	}
	astutil.Walk(body, func(n *sitter.Node) bool {
		switch n.Type() {
		case "function_definition", "lambda", "class_definition":
			return false
		case "call":
			fn := n.ChildByFieldName("function")
			name := ""
			switch {
			case fn == nil:
			case fn.Type() == "identifier":
				name = astutil.NodeText(fn, pf.Source)
			case fn.Type() == "attribute":
				name = astutil.NodeText(fn.ChildByFieldName("attribute"), pf.Source)
			}
			if name == "render_template_fields" {
				b12Add(out, models.MCPCodeTemplateFieldsRenderedInExecute, pf, n, models.LanguagePython)
			}
		}
		return true
	})
}

// b17ImportsAirflow reports whether the module imports airflow or one of its submodules.
func b17ImportsAirflow(root *sitter.Node, src []byte) bool {
	isAirflow := func(m string) bool { return m == "airflow" || strings.HasPrefix(m, "airflow.") }
	found := false
	astutil.Walk(root, func(n *sitter.Node) bool {
		if found {
			return false
		}
		switch n.Type() {
		case "import_statement":
			for i := 0; i < int(n.NamedChildCount()); i++ {
				c := n.NamedChild(i)
				if c.Type() == "aliased_import" {
					c = c.ChildByFieldName("name")
				}
				if c != nil && isAirflow(astutil.NodeText(c, src)) {
					found = true
				}
			}
		case "import_from_statement":
			if isAirflow(astutil.NodeText(n.ChildByFieldName("module_name"), src)) {
				found = true
			}
		}
		return true
	})
	return found
}
