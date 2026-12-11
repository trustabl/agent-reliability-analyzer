package analysis

import (
	"testing"

	"github.com/trustabl/trustabl/internal/models"
)

func reflectFlows(fs []models.TaintFlow) []models.TaintFlow {
	var out []models.TaintFlow
	for _, f := range fs {
		if f.SinkClass == models.SinkReflectCall {
			out = append(out, f)
		}
	}
	return out
}

func TestPyReflectCallFound(t *testing.T) {
	const hdr = "import importlib\nimport operator\nimport pandas as pd\nfrom importlib import import_module\n"
	fire := map[string]string{
		"getattr then call (Agno shape)": "@mcp.tool()\ndef t(fn: str, kw: dict):\n    return getattr(pd, fn)(**kw)\n",
		"getattr into a variable":        "@mcp.tool()\ndef t(fn: str, kw: dict):\n    f = getattr(pd, fn)\n    return f(**kw)\n",
		"getattr with a default":         "@mcp.tool()\ndef t(op: str):\n    return getattr(pd, op, None)()\n",
		"through a strip":                "@mcp.tool()\ndef t(op: str):\n    name = op.strip()\n    return getattr(pd, name)()\n",
		"methodcaller":                   "@mcp.tool()\ndef t(op: str, df):\n    return operator.methodcaller(op)(df)\n",
		"globals table":                  "@mcp.tool()\ndef t(op: str):\n    return globals()[op]()\n",
		"vars table":                     "@mcp.tool()\ndef t(op: str):\n    return vars(pd)[op]()\n",
		"import_module":                  "@mcp.tool()\ndef t(mod: str):\n    return importlib.import_module(mod)\n",
		"bare import_module":             "@mcp.tool()\ndef t(mod: str):\n    return import_module(mod).run()\n",
		"__import__":                     "@mcp.tool()\ndef t(mod: str):\n    return __import__(mod)\n",
	}
	for name, body := range fire {
		fl := reflectFlows(pyTaint(t, hdr+body))
		if len(fl) != 1 {
			t.Errorf("%s: want one reflect_call flow, got %v", name, fl)
			continue
		}
		if fl[0].SinkLine < 1 || fl[0].Param == "" {
			t.Errorf("%s: incomplete flow %+v", name, fl[0])
		}
	}
}

func TestPyReflectCallNotFound(t *testing.T) {
	const hdr = "import importlib\nimport operator\nimport pandas as pd\nfrom typing import Literal\nfrom enum import Enum\n"
	silent := map[string]string{
		"literal annotation":       "@mcp.tool()\ndef t(fn: Literal['read_csv', 'read_json']):\n    return getattr(pd, fn)()\n",
		"allowlist guard":          "@mcp.tool()\ndef t(fn: str):\n    if fn not in ('read_csv', 'read_json'):\n        raise ValueError(fn)\n    return getattr(pd, fn)()\n",
		"constant name":            "@mcp.tool()\ndef t(x: str):\n    return getattr(pd, 'read_csv')(x)\n",
		"getattr read only":        "@mcp.tool()\ndef t(key: str):\n    return getattr(pd.options, key)\n",
		"prefixed name":            "@mcp.tool()\ndef t(op: str):\n    return getattr(pd, 'read_' + op)()\n",
		"dict dispatch table":      "TABLE = {'a': print}\n@mcp.tool()\ndef t(op: str):\n    return TABLE[op]()\n",
		"literal dict inline":      "@mcp.tool()\ndef t(op: str):\n    return {'a': print}[op]()\n",
		"param is the target":      "@mcp.tool()\ndef t(op: str):\n    return getattr(op, 'upper')()\n",
		"attribute of result":      "@mcp.tool()\ndef t(op: str):\n    return getattr(pd, op).__name__\n",
		"import constant":          "@mcp.tool()\ndef t(x: str):\n    return importlib.import_module('json').loads(x)\n",
		"prefixed import":          "@mcp.tool()\ndef t(name: str):\n    return importlib.import_module('plugins.' + name)\n",
		"in a comment":             "@mcp.tool()\ndef t(op: str):\n    # getattr(pd, op)()\n    return 1\n",
		"in a string":              "@mcp.tool()\ndef t(op: str):\n    return \"getattr(pd, op)()\"\n",
		"overwritten name":         "@mcp.tool()\ndef t(op: str):\n    op = 'read_csv'\n    return getattr(pd, op)()\n",
		"selected value passed on": "@mcp.tool()\ndef t(op: str):\n    f = getattr(pd, op)\n    return str(f)\n",
		"int cast":                 "@mcp.tool()\ndef t(op: str):\n    return getattr(pd, int(op))()\n",
	}
	for name, body := range silent {
		if fl := reflectFlows(pyTaint(t, hdr+body)); len(fl) != 0 {
			t.Errorf("%s: unexpected reflect_call flow %v", name, fl)
		}
	}
}

// A callable chosen by a parameter must not become a flow into any other sink class, so the batch 6 and
// 7 sinks see the same flows as before.
func TestPyReflectSelectionIsNotOtherSinkTaint(t *testing.T) {
	body := "import subprocess\n@mcp.tool()\ndef t(op: str):\n    f = getattr(subprocess, op)\n    subprocess.run(f)\n    eval(f)\n    open(f)\n    return 1\n"
	for _, f := range pyTaint(t, body) {
		if f.SinkClass != models.SinkReflectCall {
			t.Errorf("selection reached %s: %+v", f.SinkClass, f)
		}
	}
}

func TestPyReflectCallDeterministic(t *testing.T) {
	body := "import pandas as pd\n@mcp.tool()\ndef t(a: str, b: str):\n    x = getattr(pd, a)\n    y = getattr(pd, b)\n    return x() or y()\n"
	first := pyTaint(t, body)
	for i := 0; i < 20; i++ {
		got := pyTaint(t, body)
		if len(got) != len(first) {
			t.Fatalf("run %d: %d flows, first %d", i, len(got), len(first))
		}
		for j := range got {
			if got[j].Param != first[j].Param || got[j].SinkLine != first[j].SinkLine || got[j].SinkClass != first[j].SinkClass {
				t.Fatalf("run %d differs: %+v vs %+v", i, got[j], first[j])
			}
		}
	}
}
