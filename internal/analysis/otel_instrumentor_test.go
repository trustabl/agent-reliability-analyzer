package analysis_test

import (
	"testing"

	"github.com/trustabl/trustabl/internal/analysis"
	"github.com/trustabl/trustabl/internal/models"
)

// instrumentorSignals returns the instrumentor signals DiscoverOtelLabels finds
// in one Python file.
func instrumentorSignals(t *testing.T, path, src string) []models.OtelLabelsSignal {
	t.Helper()
	var out []models.OtelLabelsSignal
	for _, s := range analysis.DiscoverOtelLabels([]analysis.ParsedFile{parsePyFile(t, path, src)}) {
		if s.Kind == models.OtelLabelsInstrumentor {
			out = append(out, s)
		}
	}
	return out
}

// Every call form that turns on the OpenAI Agents instrumentor is recorded once,
// with the framework, and nothing else is: the package must be imported, the
// framework must be the literal "openai_agents", and uninstrument is not a start.
func TestDiscoverOtelInstrumentors_CallForms(t *testing.T) {
	const pkg = "agent_reliability_otel_instrumentation"
	cases := []struct {
		name string
		src  string
		want int
	}{
		{"convenience function", "from " + pkg + " import instrument\ninstrument(\"openai_agents\", side_effects={})\n", 1},
		{"single quotes", "from " + pkg + " import instrument\ninstrument('openai_agents')\n", 1},
		{"framework keyword", "from " + pkg + " import instrument\ninstrument(framework=\"openai_agents\")\n", 1},
		{"aliased function", "from " + pkg + " import instrument as setup\nsetup(\"openai_agents\")\n", 1},
		{"module alias", "import " + pkg + " as ari\nari.instrument(\"openai_agents\")\n", 1},
		{"full module path", "import " + pkg + "\n" + pkg + ".instrument(\"openai_agents\")\n", 1},
		{"class call", "from " + pkg + " import OpenAIAgentsInstrumentor\nOpenAIAgentsInstrumentor().instrument(side_effects={})\n", 1},
		{"aliased class", "from " + pkg + " import OpenAIAgentsInstrumentor as OAI\nOAI().instrument()\n", 1},
		{"submodule class", "from " + pkg + ".openai_agents import OpenAIAgentsInstrumentor\nOpenAIAgentsInstrumentor().instrument()\n", 1},
		{"class through module alias", "import " + pkg + " as ari\nari.OpenAIAgentsInstrumentor().instrument()\n", 1},
		{"instance variable", "from " + pkg + " import OpenAIAgentsInstrumentor\ni = OpenAIAgentsInstrumentor()\ni.instrument()\n", 1},
		{"two calls", "from " + pkg + " import instrument\ninstrument(\"openai_agents\")\ninstrument(\"openai_agents\")\n", 2},

		{"unsupported framework", "from " + pkg + " import instrument\ninstrument(\"langchain\")\n", 0},
		{"framework from a variable", "from " + pkg + " import instrument\ninstrument(name)\n", 0},
		{"no framework", "from " + pkg + " import instrument\ninstrument()\n", 0},
		{"uninstrument", "from " + pkg + " import uninstrument\nuninstrument(\"openai_agents\")\n", 0},
		{"class built, never instrumented", "from " + pkg + " import OpenAIAgentsInstrumentor\nOpenAIAgentsInstrumentor()\n", 0},
		{"own helper named instrument", "def instrument(f):\n    return f\ninstrument(\"openai_agents\")\n", 0},
		{"helper from another package", "from otel_helpers import instrument\ninstrument(\"openai_agents\")\n", 0},
		{"imported but not called", "from " + pkg + " import instrument\n", 0},
		{"instance of another class", "from " + pkg + " import OpenAIAgentsInstrumentor\nimport other\ni = other.Thing()\ni.instrument()\n", 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := instrumentorSignals(t, "app.py", tc.src)
			if len(got) != tc.want {
				t.Fatalf("got %d instrumentor signals %+v, want %d", len(got), got, tc.want)
			}
			for _, s := range got {
				if s.Key != "openai_agents" || s.Language != models.LanguagePython || s.File != "app.py" || s.StartLine < 1 {
					t.Errorf("unexpected signal %+v", s)
				}
			}
		})
	}
}

// The instrumentor wraps AgentRunner.run only, so a repo that streams and never
// runs non-streaming gets no credit; one non-streaming call anywhere in the repo
// lifts the flag, even from another file.
func TestDiscoverOtelInstrumentors_StreamingOnly(t *testing.T) {
	const setup = "from agent_reliability_otel_instrumentation import instrument\ninstrument(\"openai_agents\")\n"
	cases := []struct {
		name  string
		files map[string]string
		want  bool
	}{
		{"streamed only", map[string]string{"app.py": setup + "r = Runner.run_streamed(agent, p)\n"}, true},
		{"run_sync", map[string]string{"app.py": setup + "r = Runner.run_sync(agent, p)\n"}, false},
		{"awaited Runner.run", map[string]string{"app.py": setup + "r = await Runner.run(agent, p)\n"}, false},
		{"both", map[string]string{"app.py": setup + "Runner.run_streamed(a, p)\nRunner.run_sync(a, p)\n"}, false},
		{"run in another file", map[string]string{"app.py": setup + "Runner.run_streamed(a, p)\n", "svc.py": "r = Runner.run(a, p)\n"}, false},
		{"no runner call at all", map[string]string{"app.py": setup}, false},
		{"run on something that is not Runner", map[string]string{"app.py": setup + "Runner.run_streamed(a, p)\nthing.run(a)\n"}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var parsed []analysis.ParsedFile
			for _, p := range []string{"app.py", "svc.py"} {
				if src, ok := tc.files[p]; ok {
					parsed = append(parsed, parsePyFile(t, p, src))
				}
			}
			var got []models.OtelLabelsSignal
			for _, s := range analysis.DiscoverOtelLabels(parsed) {
				if s.Kind == models.OtelLabelsInstrumentor {
					got = append(got, s)
				}
			}
			if len(got) != 1 {
				t.Fatalf("got %d instrumentor signals, want 1", len(got))
			}
			if got[0].StreamingOnly != tc.want {
				t.Errorf("StreamingOnly: got %v, want %v", got[0].StreamingOnly, tc.want)
			}
		})
	}
}

// A call in a test file is flagged like every other label signal.
func TestDiscoverOtelInstrumentors_TestOrigin(t *testing.T) {
	got := instrumentorSignals(t, "tests/test_agent.py",
		"from agent_reliability_otel_instrumentation import instrument\ninstrument(\"openai_agents\")\n")
	if len(got) != 1 || !got[0].TestOrigin {
		t.Fatalf("got %+v, want one test-origin signal", got)
	}
}

// The instrumentor adds no import / run_start / tool_span / run_end signal of
// its own: it is one signal, so the report never claims a hand-written call.
func TestDiscoverOtelInstrumentors_OnlyOneSignalKind(t *testing.T) {
	got := analysis.DiscoverOtelLabels([]analysis.ParsedFile{parsePyFile(t, "app.py",
		"from agent_reliability_otel_instrumentation import instrument\ninstrument(\"openai_agents\")\n")})
	if len(got) != 1 || got[0].Kind != models.OtelLabelsInstrumentor {
		t.Fatalf("got %+v, want exactly one instrumentor signal", got)
	}
}
