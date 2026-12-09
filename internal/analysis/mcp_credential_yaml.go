package analysis

import (
	"bytes"
	"path"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/trustabl/trustabl/internal/models"
)

// Literal credential headers in the YAML MCP client configs of five agent frameworks (AGCFG-024).
// Each framework documents its own shape; the server entry is reduced to an mcpServer with a url
// and a headers map and judged by classifyMCPHeaders, the same function the JSON and TOML configs
// use, so the header names, the literal test, the placeholder list and the variable-reference
// skips are shared.
//
//	mcp-agent      mcp_agent.config.yaml, mcp-agent.config.yaml:  mcp.servers.<name>.{url, headers}
//	fast-agent     fast-agent.yaml, fastagent.config.yaml:        mcp.servers.<name>.{url or target, headers}
//	Continue       .continue/**/*.yaml:                           mcpServers[].{url, requestOptions.headers}
//	LibreChat      librechat*.yaml:                               mcpServers.<name>.{url, headers}
//	docker cagent  any *.yaml:  agents.<n>.toolsets[], toolsets.<n> (type mcp) and mcps.<n>:
//	                                                              remote.{url, headers}
//
// mcp-agent and fast-agent also read mcp_agent.secrets.yaml and fast-agent.secrets.yaml, merged
// into the same settings. Those files are meant to be git-ignored, so they are read only when no
// .gitignore in the tree ignores them (a committed one is the finding). A file under a test path is
// read like the JSON and TOML configs are: the scanner tags its finding as a test-path finding, which
// is left out of the score and the exit code unless --include-test-paths is passed. The Reason never
// holds the value.

const yamlMaxAliasDepth = 8

// yamlMCPKind says where a YAML file keeps its servers.
type yamlMCPKind int

const (
	yamlNone          yamlMCPKind = iota
	yamlMCPServersMap             // mcp.servers.<name>: mcp-agent, fast-agent
	yamlLibreChat                 // mcpServers.<name>
	yamlContinue                  // mcpServers[]
	yamlCagent                    // agents[].toolsets[], toolsets, mcps
)

var yamlServersMapFiles = map[string]bool{
	"mcp_agent.config.yaml": true, "mcp-agent.config.yaml": true,
	"mcp_agent.secrets.yaml": true, "mcp-agent.secrets.yaml": true,
	"fast-agent.yaml": true, "fastagent.config.yaml": true,
	"fast-agent.secrets.yaml": true, "fastagent.secrets.yaml": true,
}

func yamlKindOf(rel string, raw []byte) yamlMCPKind {
	base := strings.ToLower(path.Base(rel))
	switch {
	case yamlServersMapFiles[base]:
		return yamlMCPServersMap
	case strings.HasPrefix(base, "librechat") && (strings.HasSuffix(base, ".yaml") || strings.HasSuffix(base, ".yml")):
		return yamlLibreChat
	case inDotContinue(rel):
		return yamlContinue
	case bytes.Contains(raw, []byte("remote")):
		return yamlCagent
	}
	return yamlNone
}

func inDotContinue(rel string) bool {
	for _, seg := range strings.Split(strings.ToLower(path.Dir(rel)), "/") {
		if seg == ".continue" {
			return true
		}
	}
	return false
}

// yamlMCPCredentialHits judges every YAML file in the manifest that can hold an MCP client config.
func yamlMCPCredentialHits(manifest models.ScanManifest) []models.ConfigHit {
	var out []models.ConfigHit
	for _, rel := range manifest.YAMLFiles {
		base := strings.ToLower(path.Base(rel))
		if strings.Contains(base, ".secrets.") && gitignored(manifest.RepoRoot, rel) {
			continue
		}
		raw := readConfig(manifest.RepoRoot, rel)
		// Every shape names its header map "headers"; a file without the word has nothing to judge.
		if !bytes.Contains(raw, []byte("headers")) {
			continue
		}
		kind := yamlKindOf(rel, raw)
		if kind == yamlNone {
			continue
		}
		var doc yaml.Node
		if yaml.Unmarshal(raw, &doc) != nil || len(doc.Content) == 0 {
			continue
		}
		out = append(out, yamlServerHits(rel, kind, doc.Content[0])...)
	}
	return out
}

func yamlServerHits(rel string, kind yamlMCPKind, root *yaml.Node) []models.ConfigHit {
	var out []models.ConfigHit
	judge := func(name string, line int, url string, headers *yaml.Node) {
		s := mcpServer{URL: url, Headers: yamlStringMap(headers)}
		for _, why := range classifyMCPHeaders(s) {
			out = append(out, hit(rel, line, "MCP server "+name+" "+why))
		}
	}
	// entry judges a server map whose url and headers sit at the top of the entry.
	entry := func(name string, key, n *yaml.Node, urlKeys []string, headers func(*yaml.Node) *yaml.Node) {
		n = yamlResolve(n)
		if n == nil || n.Kind != yaml.MappingNode {
			return
		}
		url := ""
		for _, k := range urlKeys {
			if u := yamlScalar(yamlGet(n, k)); u != "" {
				// fast-agent's target is a URL, a package or a command: only a URL is remote.
				if k == "target" && !strings.HasPrefix(strings.ToLower(u), "http://") && !strings.HasPrefix(strings.ToLower(u), "https://") {
					continue
				}
				url = u
				break
			}
		}
		line := n.Line
		if key != nil {
			line = key.Line
		}
		judge(name, line, url, headers(n))
	}
	topHeaders := func(n *yaml.Node) *yaml.Node { return yamlGet(n, "headers") }

	switch kind {
	case yamlMCPServersMap:
		servers := yamlGet(yamlGet(root, "mcp"), "servers")
		for i := 0; servers != nil && i+1 < len(servers.Content) && servers.Kind == yaml.MappingNode; i += 2 {
			entry(yamlScalar(servers.Content[i]), servers.Content[i], servers.Content[i+1], []string{"url", "target"}, topHeaders)
		}
	case yamlLibreChat:
		servers := yamlGet(root, "mcpServers")
		for i := 0; servers != nil && servers.Kind == yaml.MappingNode && i+1 < len(servers.Content); i += 2 {
			entry(yamlScalar(servers.Content[i]), servers.Content[i], servers.Content[i+1], []string{"url"}, topHeaders)
		}
	case yamlContinue:
		servers := yamlGet(root, "mcpServers")
		if servers != nil && servers.Kind == yaml.SequenceNode {
			for i, s := range servers.Content {
				name := yamlScalar(yamlGet(s, "name"))
				if name == "" {
					name = "#" + strconv.Itoa(i+1)
				}
				entry(name, nil, s, []string{"url"}, func(n *yaml.Node) *yaml.Node {
					return yamlGet(yamlGet(n, "requestOptions"), "headers")
				})
			}
		}
	case yamlCagent:
		remote := func(name string, key, ts *yaml.Node, needType bool) {
			ts = yamlResolve(ts)
			if ts == nil || ts.Kind != yaml.MappingNode || (needType && yamlScalar(yamlGet(ts, "type")) != "mcp") {
				return
			}
			r := yamlGet(ts, "remote")
			entry(name, key, r, []string{"url"}, topHeaders)
		}
		agents := yamlGet(root, "agents")
		for i := 0; agents != nil && agents.Kind == yaml.MappingNode && i+1 < len(agents.Content); i += 2 {
			tools := yamlGet(agents.Content[i+1], "toolsets")
			if tools == nil || tools.Kind != yaml.SequenceNode {
				continue
			}
			for _, ts := range tools.Content {
				remote("agent "+yamlScalar(agents.Content[i])+" toolset", nil, ts, true)
			}
		}
		for _, top := range []struct {
			key      string
			needType bool
		}{{"toolsets", true}, {"mcps", false}} {
			m := yamlGet(root, top.key)
			for i := 0; m != nil && m.Kind == yaml.MappingNode && i+1 < len(m.Content); i += 2 {
				remote(yamlScalar(m.Content[i]), m.Content[i], m.Content[i+1], top.needType)
			}
		}
	}
	return out
}

// yamlResolve follows an alias (&a / *a) a bounded number of times.
func yamlResolve(n *yaml.Node) *yaml.Node {
	for d := 0; n != nil && n.Kind == yaml.AliasNode; d++ {
		if d >= yamlMaxAliasDepth {
			return nil
		}
		n = n.Alias
	}
	return n
}

// yamlGet returns the value of a key of a mapping node, or nil.
func yamlGet(n *yaml.Node, key string) *yaml.Node {
	n = yamlResolve(n)
	if n == nil || n.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if k := yamlResolve(n.Content[i]); k != nil && k.Kind == yaml.ScalarNode && k.Value == key {
			return n.Content[i+1]
		}
	}
	return nil
}

// yamlScalar returns the text of a string scalar. A number, a boolean or a null is not a string.
func yamlScalar(n *yaml.Node) string {
	n = yamlResolve(n)
	if n == nil || n.Kind != yaml.ScalarNode || n.ShortTag() != "!!str" {
		return ""
	}
	return n.Value
}

// yamlStringMap reads a mapping of string values; other entries are dropped, as headerMap does.
func yamlStringMap(n *yaml.Node) map[string]string {
	out := map[string]string{}
	n = yamlResolve(n)
	if n == nil || n.Kind != yaml.MappingNode {
		return out
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := yamlScalar(n.Content[i]), yamlScalar(n.Content[i+1])
		if k != "" && v != "" {
			out[k] = v
		}
	}
	return out
}
