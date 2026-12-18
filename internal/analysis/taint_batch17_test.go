package analysis

import (
	"testing"

	"github.com/trustabl/trustabl/internal/models"
)

func templateFlows(fs []models.TaintFlow) []models.TaintFlow {
	var out []models.TaintFlow
	for _, f := range fs {
		if f.SinkClass == models.SinkTemplateSource {
			out = append(out, f)
		}
	}
	return out
}

const tmplHdr = "import string\nimport jinja2\nfrom jinja2 import Environment, Template\nfrom jinja2.sandbox import SandboxedEnvironment\nfrom flask import render_template_string\nALLOWED = {'a'}\n"

func TestPyTemplateSourceFound(t *testing.T) {
	fire := map[string]string{
		"jinja2.Template":                       "@mcp.tool()\ndef t(p: str):\n    return jinja2.Template(p).render()\n",
		"imported Template, f-string":           "@mcp.tool()\ndef t(p: str):\n    return Template(f\"Hi {p}\").render()\n",
		"source keyword":                        "@mcp.tool()\ndef t(p: str):\n    return Template(source=p).render()\n",
		"Environment.from_string":               "@mcp.tool()\ndef t(p: str):\n    env = Environment()\n    return env.from_string(p).render()\n",
		"sandboxed from_string":                 "@mcp.tool()\ndef t(p: str):\n    return SandboxedEnvironment().from_string(p).render()\n",
		"render_template_string":                "@mcp.tool()\ndef t(p: str):\n    return render_template_string(p)\n",
		"render_template_string source keyword": "@mcp.tool()\ndef t(p: str):\n    return render_template_string(source=p)\n",
		"concatenation":                         "@mcp.tool()\ndef t(p: str):\n    return jinja2.Template('Hi ' + p).render()\n",
		"format":                                "@mcp.tool()\ndef t(p: str):\n    return jinja2.Template('Hi {}'.format(p)).render()\n",
		"percent":                               "@mcp.tool()\ndef t(p: str):\n    return jinja2.Template('Hi %s' % p).render()\n",
		"through a variable":                    "@mcp.tool()\ndef t(p: str):\n    src = p.strip()\n    return jinja2.Template(src).render()\n",
	}
	for name, body := range fire {
		fl := templateFlows(pyTaint(t, tmplHdr+body))
		if len(fl) != 1 {
			t.Errorf("%s: want one template_source flow, got %v", name, fl)
			continue
		}
		if fl[0].SinkLine < 1 || fl[0].Param != "p" {
			t.Errorf("%s: incomplete flow %+v", name, fl[0])
		}
	}
}

func TestPyTemplateSourceNotFound(t *testing.T) {
	silent := map[string]string{
		"value passed to render": "@mcp.tool()\ndef t(p: str):\n    return Template('Hi {{ name }}').render(name=p)\n",
		"string.Template":        "@mcp.tool()\ndef t(p: str):\n    return string.Template(p).substitute()\n",
		"get_template by name":   "@mcp.tool()\ndef t(p: str):\n    return Environment().get_template(p).render()\n",
		"int cast":               "@mcp.tool()\ndef t(p: str):\n    return jinja2.Template(int(p)).render()\n",
		"guard that returns":     "@mcp.tool()\ndef t(p: str):\n    if p not in ALLOWED:\n        return ''\n    return jinja2.Template(p).render()\n",
		"constant template":      "@mcp.tool()\ndef t(p: str):\n    return jinja2.Template('Hi').render()\n",
		"comment only":           "@mcp.tool()\ndef t(p: str):\n    # jinja2.Template(p)\n    return p\n",
	}
	for name, body := range silent {
		if fl := templateFlows(pyTaint(t, tmplHdr+body)); len(fl) != 0 {
			t.Errorf("%s: want no template_source flow, got %v", name, fl)
		}
	}
	// A bare Template that is not imported from jinja2 is not a sink.
	if fl := templateFlows(pyTaint(t, "from string import Template\n@mcp.tool()\ndef t(p: str):\n    return Template(p).substitute()\n")); len(fl) != 0 {
		t.Errorf("string.Template imported by name: %v", fl)
	}
}

// from_string is matched on any receiver except a bare CamelCase name not imported from jinja2,
// which is a classmethod call on some other class. An all-caps module constant holding an
// environment and a dotted receiver are matched.
func TestPyTemplateFromStringReceiver(t *testing.T) {
	hdr := "from jinja2 import Environment\nfrom jinja2.sandbox import SandboxedEnvironment\nfrom recipes import Recipe\n" +
		"import models\nfrom flask import Flask\napp = Flask(__name__)\nJINJA_ENV = SandboxedEnvironment()\nT2 = Environment()\n"
	fire := map[string]string{
		"env.from_string":                "@mcp.tool()\ndef t(p: str):\n    env = Environment()\n    return env.from_string(p).render()\n",
		"app.jinja_env.from_string":      "@mcp.tool()\ndef t(p: str):\n    return app.jinja_env.from_string(p).render()\n",
		"Environment().from_string":      "@mcp.tool()\ndef t(p: str):\n    return Environment().from_string(p).render()\n",
		"JINJA_ENV.from_string constant": "@mcp.tool()\ndef t(p: str):\n    return JINJA_ENV.from_string(p).render()\n",
		"T2.from_string constant":        "@mcp.tool()\ndef t(p: str):\n    return T2.from_string(p).render()\n",
		"models.Recipe.from_string":      "@mcp.tool()\ndef t(p: str):\n    return models.Recipe.from_string(p)\n",
	}
	for name, body := range fire {
		if fl := templateFlows(pyTaint(t, hdr+body)); len(fl) != 1 {
			t.Errorf("%s: want one template_source flow, got %v", name, fl)
		}
	}
	if fl := templateFlows(pyTaint(t, hdr+"@mcp.tool()\ndef t(p: str):\n    return Recipe.from_string(p)\n")); len(fl) != 0 {
		t.Errorf("Recipe.from_string: want no template_source flow, got %v", fl)
	}
	repo := "from recipes import Recipe\nfrom openai import OpenAI\nc = OpenAI()\n\ndef f():\n    r = c.chat.completions.create(model='m', messages=[])\n    return Recipe.from_string(r.choices[0].message.content)\n"
	if got := DiscoverRepoFlows([]ParsedFile{parsePyFile(t, "recipe.py", repo)}); len(got) != 0 {
		t.Errorf("Recipe.from_string in repo mode: %+v", got)
	}
	repoEnv := "from jinja2 import Environment\nfrom openai import OpenAI\nc = OpenAI()\nenv = Environment()\n\ndef f():\n    r = c.chat.completions.create(model='m', messages=[])\n    return env.from_string(r.choices[0].message.content).render()\n"
	if got := DiscoverRepoFlows([]ParsedFile{parsePyFile(t, "env.py", repoEnv)}); len(got) != 1 || got[0].SinkClass != models.SinkTemplateSource {
		t.Errorf("env.from_string in repo mode: %+v", got)
	}
	repoConst := "from jinja2 import Environment\nfrom openai import OpenAI\nc = OpenAI()\nENV = Environment()\n\ndef f():\n    r = c.chat.completions.create(model='m', messages=[])\n    reply = r.choices[0].message.content\n    return ENV.from_string(reply).render()\n"
	if got := DiscoverRepoFlows([]ParsedFile{parsePyFile(t, "const.py", repoConst)}); len(got) != 1 || got[0].SinkClass != models.SinkTemplateSource {
		t.Errorf("ENV.from_string in repo mode: %+v", got)
	}
}

func TestRepoFlowsTemplateSource(t *testing.T) {
	src := "import jinja2\nfrom openai import OpenAI\nc = OpenAI()\n\ndef f():\n    r = c.chat.completions.create(model='m', messages=[])\n    text = r.choices[0].message.content\n    return jinja2.Template(text).render()\n\ndef g():\n    r = c.chat.completions.create(model='m', messages=[])\n    return jinja2.Template('{{ x }}').render(x=r.choices[0].message.content)\n"
	got := DiscoverRepoFlows([]ParsedFile{parsePyFile(t, "agent.py", src)})
	if len(got) != 1 || got[0].Func != "f" || got[0].Source != models.SourceLLMOutput ||
		got[0].SinkClass != models.SinkTemplateSource || got[0].SinkLine != 8 {
		t.Errorf("template flows: %+v", got)
	}
	// Composite text built from the reply still counts.
	comp := "from jinja2 import Template\nimport anthropic\nclient = anthropic.Anthropic()\n\ndef f():\n    m = client.messages.create(model='m', max_tokens=10, messages=[])\n    return Template(f\"Summary: {m.content[0].text}\").render()\n"
	if got := DiscoverRepoFlows([]ParsedFile{parsePyFile(t, "b.py", comp)}); len(got) != 1 || got[0].SinkClass != models.SinkTemplateSource {
		t.Errorf("composite: %+v", got)
	}
	// An import alias leaves no literal Template( or render_template_string( in the file.
	aliased := map[string]string{
		"Template as T":                 "from jinja2 import Template as T\nfrom openai import OpenAI\nc = OpenAI()\n\ndef f():\n    r = c.chat.completions.create(model='m', messages=[])\n    return T(r.choices[0].message.content).render()\n",
		"render_template_string as rts": "from flask import render_template_string as rts\nfrom openai import OpenAI\nc = OpenAI()\n\ndef f():\n    r = c.chat.completions.create(model='m', messages=[])\n    reply = r.choices[0].message.content\n    return rts(reply)\n",
	}
	for name, a := range aliased {
		if got := DiscoverRepoFlows([]ParsedFile{parsePyFile(t, "alias.py", a)}); len(got) != 1 || got[0].SinkClass != models.SinkTemplateSource {
			t.Errorf("%s: want one template_source flow, got %+v", name, got)
		}
	}
	test := parsePyFile(t, "tests/test_agent.py", src)
	if got := DiscoverRepoFlows([]ParsedFile{test}); len(got) != 0 {
		t.Errorf("test path walked: %+v", got)
	}
}

// The template mode admits llm_output -> template_source only. A file that RAW-003's prefilter
// skips must not gain a shell flow because it now also holds a template call.
func TestRepoFlowsTemplateModeLeavesShellAlone(t *testing.T) {
	src := "from os import system\nimport jinja2\nfrom openai import OpenAI\nc = OpenAI()\n\ndef f():\n    r = c.chat.completions.create(model='m', messages=[])\n    system(r.choices[0].message.content)\n    return jinja2.Template('x').render()\n"
	for _, fl := range DiscoverRepoFlows([]ParsedFile{parsePyFile(t, "a.py", src)}) {
		if fl.SinkClass != models.SinkTemplateSource {
			t.Errorf("non-template flow from the template mode: %+v", fl)
		}
	}
}
