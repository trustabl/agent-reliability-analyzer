package analysis

import (
	"sort"
	"strings"
)

// MCPCFG-007: an MCP client config server entry whose env map sets a variable that makes the
// launched process load code. The launch command can be a published, pinned package that an
// earlier approval covered; the env entry then runs repo-controlled code inside it.
//
// Secrecy: variable names are read by name. A value is inspected only for the loader flags
// below, in memory, and is never stored or echoed: a hit's Reason carries the variable name only.
//
// Judged variables (exact, case-sensitive names, string values only):
//   - LD_PRELOAD, DYLD_INSERT_LIBRARIES, PYTHONSTARTUP, BASH_ENV, PYTHONPATH: any non-empty value.
//   - NODE_OPTIONS: a value with a --require, -r, --import, --loader or --experimental-loader option.
//   - JAVA_TOOL_OPTIONS: a value with -javaagent, -agentlib, -agentpath or -Xbootclasspath.
//
// Not judged: a value that is only a $VAR / ${VAR} reference, an empty value, a non-string
// value, and -e / --env arguments of a docker run (the variable then applies inside the container).

var loaderOptionFlags = map[string][]string{
	"NODE_OPTIONS":      {"--require", "-r", "--import", "--loader", "--experimental-loader"},
	"JAVA_TOOL_OPTIONS": {"-javaagent", "-agentlib", "-agentpath", "-Xbootclasspath"},
}

var loaderAnyValue = map[string]bool{
	"LD_PRELOAD": true, "DYLD_INSERT_LIBRARIES": true, "PYTHONSTARTUP": true,
	"BASH_ENV": true, "PYTHONPATH": true,
}

// isVarRefOnly reports whether v is nothing but one $VAR or ${VAR} reference.
func isVarRefOnly(v string) bool {
	v = strings.TrimSpace(v)
	if strings.HasPrefix(v, "${") && strings.HasSuffix(v, "}") && strings.Count(v, "${") == 1 {
		return true
	}
	if !strings.HasPrefix(v, "$") || len(v) < 2 {
		return false
	}
	for _, r := range v[1:] {
		if !(r == '_' || r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9') {
			return false
		}
	}
	return true
}

func hasLoaderOption(val string, flags []string) bool {
	for _, tok := range strings.Fields(val) {
		for _, f := range flags {
			if tok == f || strings.HasPrefix(tok, f+"=") || strings.HasPrefix(tok, f+":") {
				return true
			}
			// -r takes its value as the next token or glued (-rfoo is not valid Node); only exact -r.
		}
	}
	return false
}

// classifyMCPEnvCode returns one reason per code-loading variable of a server entry's env map,
// sorted by name.
func classifyMCPEnvCode(s mcpServer) []string {
	m, ok := s.Env.(map[string]any)
	if !ok {
		return nil
	}
	var names []string
	for k, raw := range m {
		val, isStr := raw.(string)
		if !isStr || strings.TrimSpace(val) == "" || isVarRefOnly(val) {
			continue
		}
		switch {
		case loaderAnyValue[k]:
			names = append(names, k)
		case loaderOptionFlags[k] != nil && hasLoaderOption(val, loaderOptionFlags[k]):
			names = append(names, k)
		}
	}
	sort.Strings(names)
	out := make([]string, 0, len(names))
	for _, n := range names {
		out = append(out, "sets "+n+" in env, which loads code into the server process")
	}
	return out
}
