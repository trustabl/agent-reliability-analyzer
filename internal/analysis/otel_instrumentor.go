package analysis

import (
	"strings"

	sitter "github.com/smacker/go-tree-sitter"

	"github.com/trustabl/trustabl/internal/analysis/astutil"
	"github.com/trustabl/trustabl/internal/models"
	"github.com/trustabl/trustabl/internal/pathclass"
)

// otelInstrumentationPyModule is the import name of
// agent-reliability-otel-instrumentation, the package whose instrumentors write
// the agent-reliability-otel-labels labels at run time.
const otelInstrumentationPyModule = "agent_reliability_otel_instrumentation"

// otelInstrumentorFramework is the one framework the package instruments in
// this release. Any other framework name (the package raises on it) and a
// framework passed as a variable earn no credit.
const otelInstrumentorFramework = "openai_agents"

func isOtelInstrumentationPyModule(mod string) bool {
	return mod == otelInstrumentationPyModule || strings.HasPrefix(mod, otelInstrumentationPyModule+".")
}

// DiscoverOtelInstrumentors finds the calls that turn on the OpenAI Agents
// instrumentor, one OtelLabelsInstrumentor signal per call:
//
//	instrument("openai_agents", ...)              the convenience function
//	OpenAIAgentsInstrumentor().instrument(...)    the class
//	inst = OpenAIAgentsInstrumentor(); inst.instrument(...)
//
// A name counts only when the file imports it from the package, so a project's
// own instrument() helper does not, and an aliased import (`instrument as
// setup`, `import agent_reliability_otel_instrumentation as ari`) resolves. The
// framework must be the literal "openai_agents", positional or framework=.
// uninstrument never counts. Python only: the package has no other binding.
//
// StreamingOnly is stamped when the repo calls Runner.run_streamed and never
// Runner.run / run_sync, because the instrumentor wraps only the non-streaming
// entry point.
func DiscoverOtelInstrumentors(parsed []ParsedFile) []models.OtelLabelsSignal {
	var out []models.OtelLabelsSignal
	var streamed, nonStreamed bool
	for _, pf := range parsed {
		if pf.Tree == nil || !strings.HasSuffix(pf.RelPath, ".py") {
			continue
		}
		s, n := pyRunnerEntryPoints(pf)
		streamed, nonStreamed = streamed || s, nonStreamed || n
		if !fileImportsModule(pf, isOtelInstrumentationPyModule) {
			continue
		}
		out = append(out, otelInstrumentorCalls(pf)...)
	}
	if streamed && !nonStreamed {
		for i := range out {
			out[i].StreamingOnly = true
		}
	}
	return out
}

// otelInstrumentorCalls returns the instrumentor-enabling calls in one file
// that imports the package.
func otelInstrumentorCalls(pf ParsedFile) []models.OtelLabelsSignal {
	aliases := pyImportAliases(pf, isOtelInstrumentationPyModule)
	root := pf.Tree.RootNode()
	test := pathclass.Classify(pf.RelPath) == models.OriginTest

	// Names bound to an instrumentor instance: inst = OpenAIAgentsInstrumentor().
	instances := map[string]bool{}
	astutil.Walk(root, func(n *sitter.Node) bool {
		if n.Type() != "assignment" {
			return true
		}
		left, right := n.ChildByFieldName("left"), n.ChildByFieldName("right")
		if left == nil || right == nil || left.Type() != "identifier" || right.Type() != "call" {
			return true
		}
		if fn := right.ChildByFieldName("function"); fn != nil &&
			resolveInstrumentationName(astutil.NodeText(fn, pf.Source), aliases) == "OpenAIAgentsInstrumentor" {
			instances[astutil.NodeText(left, pf.Source)] = true
		}
		return true
	})

	var out []models.OtelLabelsSignal
	astutil.Walk(root, func(n *sitter.Node) bool {
		if n.Type() != "call" {
			return true
		}
		fn := n.ChildByFieldName("function")
		if fn == nil {
			return true
		}
		ok := false
		switch {
		case resolveInstrumentationName(astutil.NodeText(fn, pf.Source), aliases) == "instrument":
			ok = instrumentFrameworkLiteral(n, pf.Source) == otelInstrumentorFramework
		case fn.Type() == "attribute" && astutil.NodeText(fn.ChildByFieldName("attribute"), pf.Source) == "instrument":
			obj := fn.ChildByFieldName("object")
			switch {
			case obj == nil:
			case obj.Type() == "call":
				if f := obj.ChildByFieldName("function"); f != nil {
					ok = resolveInstrumentationName(astutil.NodeText(f, pf.Source), aliases) == "OpenAIAgentsInstrumentor"
				}
			case obj.Type() == "identifier":
				ok = instances[astutil.NodeText(obj, pf.Source)]
			}
		}
		if ok {
			out = append(out, models.OtelLabelsSignal{
				Kind:       models.OtelLabelsInstrumentor,
				File:       pf.RelPath,
				StartLine:  astutil.NodeLine(n),
				EndLine:    astutil.NodeEndLine(n),
				Language:   models.LanguagePython,
				TestOrigin: test,
				Key:        otelInstrumentorFramework,
			})
		}
		return true
	})
	return out
}

// resolveInstrumentationName returns "instrument" or "OpenAIAgentsInstrumentor"
// when the callee names that export of the package in this file, "" otherwise.
// A bare name goes through the import aliases; a dotted callee needs a receiver
// that is the package (or one of its modules) or a module alias of it.
func resolveInstrumentationName(callee string, aliases map[string]string) string {
	callee = strings.TrimSpace(callee)
	name := callee
	if i := strings.LastIndex(callee, "."); i >= 0 {
		recv := callee[:i]
		name = callee[i+1:]
		// aliases[recv] is "*" for a module alias, or the submodule's own name for
		// `from agent_reliability_otel_instrumentation import openai_agents`.
		if v := aliases[recv]; !isOtelInstrumentationPyModule(recv) && v != "*" && v != "openai_agents" {
			return ""
		}
	} else {
		orig, ok := aliases[callee]
		if !ok || orig == "*" {
			return ""
		}
		name = orig
	}
	if name == "instrument" || name == "OpenAIAgentsInstrumentor" {
		return name
	}
	return ""
}

// instrumentFrameworkLiteral returns the string literal passed as the framework
// of instrument(): the first positional argument or framework=. Empty when it is
// not a literal.
func instrumentFrameworkLiteral(call *sitter.Node, src []byte) string {
	if v, ok := astutil.KwargValue(call, src, "framework"); ok {
		s, _ := pyStringLiteral(v)
		return s
	}
	args := call.ChildByFieldName("arguments")
	if args == nil {
		return ""
	}
	first := firstPositionalArg(args)
	if first == nil {
		return ""
	}
	s, _ := pyStringLiteral(astutil.NodeText(first, src))
	return s
}

// pyRunnerEntryPoints reports whether the file calls the OpenAI Agents runner's
// streaming entry point (run_streamed) and its non-streaming ones (run_sync, or
// run on a receiver named Runner).
func pyRunnerEntryPoints(pf ParsedFile) (streamed, nonStreamed bool) {
	astutil.Walk(pf.Tree.RootNode(), func(n *sitter.Node) bool {
		if n.Type() != "call" {
			return true
		}
		fn := n.ChildByFieldName("function")
		if fn == nil || fn.Type() != "attribute" {
			return true
		}
		switch astutil.NodeText(fn.ChildByFieldName("attribute"), pf.Source) {
		case "run_streamed":
			streamed = true
		case "run_sync":
			nonStreamed = true
		case "run":
			recv := astutil.NodeText(fn.ChildByFieldName("object"), pf.Source)
			if recv == "Runner" || strings.HasSuffix(recv, ".Runner") {
				nonStreamed = true
			}
		}
		return true
	})
	return streamed, nonStreamed
}
