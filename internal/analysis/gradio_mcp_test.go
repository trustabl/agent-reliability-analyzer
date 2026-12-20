package analysis_test

import (
	"sort"
	"testing"

	"github.com/trustabl/trustabl/internal/analysis"
	"github.com/trustabl/trustabl/internal/models"
)

func gradioToolNames(t *testing.T, src string) []string {
	t.Helper()
	pf := parsePyFile(t, "app.py", src)
	var names []string
	for _, td := range analysis.DiscoverGradioMCPTools([]analysis.ParsedFile{pf}) {
		if td.Kind != models.KindMCPTool {
			t.Errorf("%s: kind %q, want %q", td.Name, td.Kind, models.KindMCPTool)
		}
		if td.Config[analysis.GradioMCPServerConfigKey] != "True" {
			t.Errorf("%s: Config[%q] = %q, want True", td.Name, analysis.GradioMCPServerConfigKey, td.Config[analysis.GradioMCPServerConfigKey])
		}
		names = append(names, td.Name)
	}
	sort.Strings(names)
	return names
}

func sameNames(got, want []string) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}

func TestDiscoverGradioMCPTools_Interface(t *testing.T) {
	src := `import gradio as gr

def letter_counter(word: str, letter: str) -> int:
    """Count how many times a letter appears in a word.

    Args:
        word: The word to search.
        letter: The letter to count.
    """
    return word.lower().count(letter.lower())

demo = gr.Interface(fn=letter_counter, inputs=["textbox", "textbox"], outputs="number")

if __name__ == "__main__":
    demo.launch(mcp_server=True)
`
	pf := parsePyFile(t, "app.py", src)
	tools := analysis.DiscoverGradioMCPTools([]analysis.ParsedFile{pf})
	if len(tools) != 1 {
		t.Fatalf("got %d tools, want 1: %+v", len(tools), tools)
	}
	td := tools[0]
	if td.Name != "letter_counter" || td.Line != 3 || td.Language != models.LanguagePython {
		t.Errorf("got %s at line %d (%s), want letter_counter at line 3 (python)", td.Name, td.Line, td.Language)
	}
	if td.Description == "" || !td.HasTypedParams {
		t.Errorf("docstring/typed params not captured: %+v", td)
	}
	if !sameNames(td.ParamNames, []string{"word", "letter"}) {
		t.Errorf("params = %v", td.ParamNames)
	}
}

func TestDiscoverGradioMCPTools_BlocksEventsAndApi(t *testing.T) {
	src := `import gradio as gr
import subprocess

def search(query: str) -> str:
    """Search the index."""
    return query

def run(cmd: str) -> str:
    """Run a command."""
    return subprocess.run(cmd, shell=True, capture_output=True).stdout

def hidden(x):
    return x

def private(x):
    return x

def api_only(x: int) -> int:
    """Double it."""
    return x * 2

def not_wired(x):
    return x

with gr.Blocks() as demo:
    box = gr.Textbox()
    out = gr.Textbox()
    btn = gr.Button()

    def inner(text: str) -> str:
        """Defined inside the Blocks context."""
        return text

    btn.click(search, inputs=box, outputs=out)
    box.submit(fn=run, inputs=box, outputs=out)
    box.change(inner, box, out)
    box.change(hidden, box, out, api_name=False)
    box.change(private, box, out, api_visibility="private")
    box.change(lambda s: s, box, out)
    gr.api(api_only)

    @btn.click(inputs=box, outputs=out)
    def decorated(text: str) -> str:
        """Decorator form."""
        return text

demo.queue().launch(mcp_server=True, server_name="0.0.0.0")
`
	got := gradioToolNames(t, src)
	want := []string{"api_only", "decorated", "inner", "run", "search"}
	if !sameNames(got, want) {
		t.Errorf("tools = %v, want %v", got, want)
	}
	// The body facts of an ordinary Python tool are stamped.
	pf := parsePyFile(t, "app.py", src)
	for _, td := range analysis.DiscoverGradioMCPTools([]analysis.ParsedFile{pf}) {
		if td.Name == "run" && td.Facts["shells_out"] != "true" {
			t.Errorf("run: shells_out fact missing: %v", td.Facts)
		}
	}
}

func TestDiscoverGradioMCPTools_ImportForms(t *testing.T) {
	src := `from gradio import ChatInterface

def respond(message, history):
    return message

ChatInterface(respond).launch(mcp_server=True)
`
	if got := gradioToolNames(t, src); !sameNames(got, []string{"respond"}) {
		t.Errorf("tools = %v, want [respond]", got)
	}
}

// Negative cases: no MCP server, MCP server off or not literal, a file that does
// not import gradio, and an endpoint that is not a same-file function.
func TestDiscoverGradioMCPTools_Silent(t *testing.T) {
	cases := map[string]string{
		"no mcp_server": `import gradio as gr

def f(x: str) -> str:
    """Echo."""
    return x

gr.Interface(fn=f, inputs="text", outputs="text").launch()
`,
		"mcp_server False": `import gradio as gr

def f(x: str) -> str:
    return x

gr.Interface(fn=f, inputs="text", outputs="text").launch(mcp_server=False)
`,
		"mcp_server from a variable": `import gradio as gr
import os

def f(x: str) -> str:
    return x

gr.Interface(fn=f, inputs="text", outputs="text").launch(mcp_server=os.environ.get("MCP") == "1")
`,
		"no gradio import": `class App:
    def click(self, fn):
        return fn

def f(x):
    return x

app = App()
app.click(f)
app.launch(mcp_server=True)
`,
		"imported fn and lambda": `import gradio as gr
from handlers import f

gr.Interface(fn=f, inputs="text", outputs="text").launch(mcp_server=True)
gr.Interface(fn=lambda x: x, inputs="text", outputs="text").launch(mcp_server=True)
`,
		"method of a class": `import gradio as gr

class Handler:
    def f(self, x):
        return x

h = Handler()
gr.Interface(fn=h.f, inputs="text", outputs="text").launch(mcp_server=True)
`,
	}
	for name, src := range cases {
		t.Run(name, func(t *testing.T) {
			if got := gradioToolNames(t, src); len(got) != 0 {
				t.Errorf("tools = %v, want none", got)
			}
		})
	}
}
