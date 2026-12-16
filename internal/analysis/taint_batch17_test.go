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
		"jinja2.Template":             "@mcp.tool()\ndef t(p: str):\n    return jinja2.Template(p).render()\n",
		"imported Template, f-string": "@mcp.tool()\ndef t(p: str):\n    return Template(f\"Hi {p}\").render()\n",
		"source keyword":              "@mcp.tool()\ndef t(p: str):\n    return Template(source=p).render()\n",
		"Environment.from_string":     "@mcp.tool()\ndef t(p: str):\n    env = Environment()\n    return env.from_string(p).render()\n",
		"sandboxed from_string":       "@mcp.tool()\ndef t(p: str):\n    return SandboxedEnvironment().from_string(p).render()\n",
		"render_template_string":      "@mcp.tool()\ndef t(p: str):\n    return render_template_string(p)\n",
		"concatenation":               "@mcp.tool()\ndef t(p: str):\n    return jinja2.Template('Hi ' + p).render()\n",
		"format":                      "@mcp.tool()\ndef t(p: str):\n    return jinja2.Template('Hi {}'.format(p)).render()\n",
		"percent":                     "@mcp.tool()\ndef t(p: str):\n    return jinja2.Template('Hi %s' % p).render()\n",
		"through a variable":          "@mcp.tool()\ndef t(p: str):\n    src = p.strip()\n    return jinja2.Template(src).render()\n",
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
