package analysis_test

import (
	"testing"

	"github.com/trustabl/trustabl/internal/analysis"
)

// tsHTTPFacts wraps body in a Claude SDK tool handler placed after pre (imports, clients).
func tsHTTPFacts(t *testing.T, pre, body string) map[string]string {
	t.Helper()
	src := pre + "\nimport { tool } from \"@anthropic-ai/claude-agent-sdk\";\nimport { z } from \"zod\";\n" +
		"export const tl = tool(\"f\", \"f\", { id: z.string() }, async ({ id }) => {\n" + body + "\n  return { content: [] };\n});\n"
	return tsToolFacts(t, src)
}

func TestTSHTTPClients(t *testing.T) {
	cases := []struct {
		name, pre, body string
		call, noTimeout bool
		dynamic         bool
	}{
		{"axios.head fires", `import axios from "axios";`, `await axios.head("https://a.example/x");`, true, true, false},
		{"axios.head with timeout silent", `import axios from "axios";`, `await axios.head("https://a.example/x", { timeout: 5000 });`, true, false, false},
		{"node-fetch alias", `import nodeFetch from "node-fetch";`, "await nodeFetch(`https://${id}.example`);", true, true, true},
		{"node-fetch alias signal", `import nodeFetch from "node-fetch";`, `await nodeFetch("https://a.example", { signal: AbortSignal.timeout(1000) });`, true, false, false},
		{"undici named request", `import { request } from "undici";`, `await request(id);`, true, true, true},
		{"require undici", `const { request: rq } = require("undici");`, `await rq("https://a.example");`, true, true, false},
		{"ky default timeout", `import ky from "ky";`, `await ky.get("https://a.example");`, true, false, false},
		{"ky timeout false", `import ky from "ky";`, `await ky.get("https://a.example", { timeout: false });`, true, true, false},
		{"got.put", `import got from "got";`, `await got.put(id, { json: {} });`, true, true, true},
		{"got.put timeout", `import got from "got";`, `await got.put("https://a.example", { timeout: { request: 5 } });`, true, false, false},
		{"superagent", `import superagent from "superagent";`, `await superagent.get("https://a.example");`, true, true, false},
		{"superagent chain timeout", `import superagent from "superagent";`, `await superagent.get("https://a.example").timeout(5000);`, true, false, false},
		{"module const instance", `import axios from "axios";
const api = axios.create({ baseURL: "https://api.example" });`, `await api.post("/v1/x", { a: 1 });`, true, true, false},
		{"instance timeout in create", `import axios from "axios";
const api = axios.create({ timeout: 5000 });`, `await api.get("https://a.example");`, true, false, false},
		{"instance defaults.timeout", `import axios from "axios";
const api = axios.create();
api.defaults.timeout = 3000;`, `await api.get("https://a.example");`, true, false, false},
		{"instance call timeout", `import axios from "axios";
const api = axios.create();`, `await api.get("https://a.example", { timeout: 1000 });`, true, false, false},
		{"body key named timeout is not an option", `import axios from "axios";
const api = axios.create();`, `await api.post("https://a.example", { timeout: 5 });`, true, true, false},
		{"base url relative path template", `import axios from "axios";
const api = axios.create({ baseURL: "https://api.example" });`, "await api.get(`/items/${id}`);", true, true, false},
		{"no base url template is dynamic", `import axios from "axios";
const api = axios.create();`, "await api.get(`/items/${id}`);", true, true, true},
		{"url from literal const map", `import axios from "axios";
const api = axios.create();
const URLS = { a: "https://a.example/a" };`, `await api.post(URLS.a, {});`, true, true, false},
		{"url from param is dynamic", `import axios from "axios";
const api = axios.create();`, `await api.post(id, {});`, true, true, true},
		{"unknown receiver silent", `import axios from "axios";
const cache = new Map();`, `cache.get(id); cache.post(id);`, false, false, false},
		{"instance from another file silent", `import { api } from "./client";`, `await api.get(id);`, false, false, false},
		{"axios.create result not axios lib silent", `const api = makeClient();`, `await api.get(id);`, false, false, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := tsHTTPFacts(t, c.pre, c.body)
			if got := f["http_call"] == "true"; got != c.call {
				t.Fatalf("http_call=%v want %v (%v)", got, c.call, f)
			}
			if got := f["http_no_timeout"] == "true"; got != c.noTimeout {
				t.Errorf("http_no_timeout=%v want %v", got, c.noTimeout)
			}
			if got := f["dynamic_url"] == "true"; got != c.dynamic {
				t.Errorf("dynamic_url=%v want %v", got, c.dynamic)
			}
		})
	}
}

func TestTSHTTPClients_ClassFieldAndConstructor(t *testing.T) {
	src := `
import axios from "axios";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
class S {
  private api = axios.create({ timeout: 4000 });
  private other;
  constructor() {
    this.other = axios.create({ headers: {} });
    const server = new McpServer({ name: "s", version: "1" });
    server.tool("a", "a", { id: z.string() }, async ({ id }) => {
      await this.api.get("https://a.example");
      return { content: [] };
    });
    server.tool("b", "b", { id: z.string() }, async ({ id }) => {
      await this.other.get("https://a.example");
      return { content: [] };
    });
  }
}
`
	f := tsToolFactsAll(t, src)
	if f["a"]["http_call"] != "true" || f["a"]["http_no_timeout"] == "true" {
		t.Errorf("field with timeout: %v", f["a"])
	}
	if f["b"]["http_call"] != "true" || f["b"]["http_no_timeout"] != "true" {
		t.Errorf("constructor client without timeout: %v", f["b"])
	}
}

func tsToolFactsAll(t *testing.T, src string) map[string]map[string]string {
	t.Helper()
	pf := parseTSForTest(t, "src/a.ts", src)
	out := map[string]map[string]string{}
	for _, td := range analysis.DiscoverTSMCPProper([]analysis.ParsedFile{pf}, func(string) {}) {
		out[td.Name] = td.Facts
	}
	if len(out) == 0 {
		t.Fatal("no tools discovered")
	}
	return out
}

func TestTSHTTPClients_FixedHostPaths(t *testing.T) {
	pre := "import axios from \"axios\";\nconst api = axios.create();\nconst URLS = { r: \"https://api.example.com/research\" };\nconst U = \"https://api.example.com\";"
	cases := []struct {
		name, body string
		dynamic    bool
	}{
		{"template led by a literal-URL constant", "await api.get(`${URLS.r}/${id}`);", false},
		{"template with literal host then path", "await api.get(`https://api.example.com/x/${id}`);", false},
		{"local alias of a constant", "const endpoint = URLS.r; await api.post(endpoint, {});", false},
		{"host taken from input", "await api.get(`https://${id}/x`);", true},
		{"host suffix from input", "await api.get(`https://api.${id}/x`);", true},
		{"template led by input", "await api.get(`${id}/x`);", true},
		{"constant host plus input path by concat", "await api.get(U + \"/\" + id);", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := tsHTTPFacts(t, pre, c.body)
			if f["http_call"] != "true" {
				t.Fatalf("no http_call: %v", f)
			}
			if got := f["dynamic_url"] == "true"; got != c.dynamic {
				t.Errorf("dynamic_url=%v want %v", got, c.dynamic)
			}
		})
	}
}
