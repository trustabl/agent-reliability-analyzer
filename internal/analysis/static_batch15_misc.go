package analysis

import (
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/trustabl/trustabl/internal/models"
	"github.com/trustabl/trustabl/internal/pathclass"
)

// Static batch 15, AGSRV-006 (CircleCI MCP server with request auth off) and OBS-018 (Claude Code run
// with OpenTelemetry content capture on in CI or in Agent SDK options).
//
// AGSRV-006 source: GHSA-xv5j-cwgj-22r4 / CVE-2026-95858, @circleci/mcp-server-circleci >= 0.16.1 and
// <= 0.19.1, fixed in 0.19.2. The package source reads process.env.start === 'remote',
// process.env.REQUIRE_REQUEST_TOKEN !== 'false' (auth is off only for the exact string "false"),
// process.env.MCP_BIND_HOST || '0.0.0.0', and MCP_ALLOW_UNAUTHENTICATED_NETWORK_ACCESS === 'true'.
//
// OBS-018 source: Claude Code monitoring docs (the OTEL_LOG_* variables, "default: disabled") and the
// changelog entry for 2.1.346 (OTEL_LOG_SYSTEM_PROMPTS). The docs say Claude Code ignores the OpenTelemetry
// exporter variables in a repository's .claude/settings.json, so only a workflow step or SDK options env
// is read here.
//
// Secrecy contract: a hit's Reason is a fixed phrase; no value, host or endpoint is stored.

const (
	reasonCircleCIExposed = "an MCP server for CircleCI runs on the remote HTTP transport with REQUIRE_REQUEST_TOKEN set to false and a bind address that is not loopback"
	reasonOtelCI          = "a workflow step that runs Claude Code turns on OpenTelemetry content capture and exports to an OTLP endpoint"
	reasonOtelSDK         = "Agent SDK options env turns on OpenTelemetry content capture and names an OTLP exporter"
)

// ── AGSRV-006 ───────────────────────────────────────────────────────────────

const circleciPkg = "mcp-server-circleci"

var cciNames = []string{"start", "REQUIRE_REQUEST_TOKEN", "MCP_BIND_HOST", "MCP_ALLOW_UNAUTHENTICATED_NETWORK_ACCESS"}

// cciLoopback mirrors isLoopbackBindHost of the package: localhost, ::1 and 127.0.0.0/8 only.
var cciLoopbackRe = regexp.MustCompile(`^(?:::ffff:)?127\.\d{1,3}\.\d{1,3}\.\d{1,3}$`)

func cciBindExposed(env map[string]string) bool {
	v, set := env["MCP_BIND_HOST"]
	if !set {
		return true // the package default is 0.0.0.0
	}
	v = strings.ToLower(strings.TrimSpace(v))
	if m := regexp.MustCompile(`^\$\{[A-Za-z_][A-Za-z0-9_]*:?-(.*)\}$`).FindStringSubmatch(v); m != nil {
		v = m[1]
	} else if strings.Contains(v, "$") {
		return false // a variable with no default is not judged
	}
	v = strings.TrimSuffix(strings.TrimPrefix(v, "["), "]")
	if v == "" {
		return true
	}
	return !(v == "localhost" || v == "::1" || cciLoopbackRe.MatchString(v))
}

// cciExposed reports whether an environment runs the remote transport with request auth off on a bind
// address that is not loopback. remoteHint is true when text outside env names start=remote.
func cciExposed(env map[string]string, remoteHint bool) bool {
	if env["start"] != "remote" && !remoteHint {
		return false
	}
	return env["REQUIRE_REQUEST_TOKEN"] == "false" && cciBindExposed(env)
}

func cciEnvFromAny(v any) map[string]string {
	out := map[string]string{}
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			out[k] = scalarString(val)
		}
	case []any:
		for _, e := range x {
			if s, ok := e.(string); ok {
				if k, val, ok := strings.Cut(s, "="); ok {
					out[k] = val
				}
			}
		}
	}
	return out
}

func scalarString(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case bool:
		if x {
			return "true"
		}
		return "false"
	case int:
		return strconv.Itoa(x)
	}
	return ""
}

// parseDotEnv reads KEY=VALUE lines, dropping comments, export and quotes.
func parseDotEnv(raw []byte) map[string]string {
	out := map[string]string{}
	for _, l := range nonCommentLines(string(raw)) {
		l = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(l), "export "))
		if k, v, ok := strings.Cut(l, "="); ok {
			out[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), `"'`)
		}
	}
	return out
}

func composePortsAllLoopback(ports any) bool {
	list, _ := ports.([]any)
	if len(list) == 0 {
		return false
	}
	for _, p := range list {
		switch x := p.(type) {
		case string:
			if publishState(x) != "loopback" {
				return false
			}
		case map[string]any:
			hostIP, _ := x["host_ip"].(string)
			if ipState(hostIP, true) != "loopback" {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func circleciCompose(root, rel string, raw []byte) bool {
	var doc struct {
		Services map[string]map[string]any `yaml:"services"`
	}
	if yaml.Unmarshal(raw, &doc) != nil {
		return false
	}
	for _, svc := range doc.Services {
		img, _ := svc["image"].(string)
		cmd := strings.ToLower(joinAny(svc["command"]) + " " + joinAny(svc["entrypoint"]))
		if !strings.Contains(strings.ToLower(img), circleciPkg) && !strings.Contains(cmd, circleciPkg) {
			continue
		}
		env := map[string]string{}
		var files []string
		switch f := svc["env_file"].(type) {
		case string:
			files = []string{f}
		case []any:
			for _, e := range f {
				if s, ok := e.(string); ok {
					files = append(files, s)
				}
			}
		}
		for _, f := range files {
			for k, v := range parseDotEnv(readConfig(root, path.Join(path.Dir(rel), f))) {
				env[k] = v
			}
		}
		for k, v := range cciEnvFromAny(svc["environment"]) {
			env[k] = v
		}
		if composePortsAllLoopback(svc["ports"]) {
			continue
		}
		if cciExposed(env, strings.Contains(cmd, "start=remote")) {
			return true
		}
	}
	return false
}

func joinAny(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case []any:
		var parts []string
		for _, e := range x {
			if s, ok := e.(string); ok {
				parts = append(parts, s)
			}
		}
		return strings.Join(parts, " ")
	}
	return ""
}

// k8sContainers collects every container mapping below any "containers" list.
func k8sContainers(v any, out *[]map[string]any) {
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			if k == "containers" {
				if list, ok := val.([]any); ok {
					for _, c := range list {
						if m, ok := c.(map[string]any); ok {
							*out = append(*out, m)
						}
					}
				}
			}
			k8sContainers(val, out)
		}
	case []any:
		for _, e := range x {
			k8sContainers(e, out)
		}
	}
}

func circleciK8s(raw []byte) bool {
	dec := yaml.NewDecoder(strings.NewReader(string(raw)))
	for {
		var doc any
		if err := dec.Decode(&doc); err != nil {
			return false
		}
		var cs []map[string]any
		k8sContainers(doc, &cs)
		for _, c := range cs {
			img, _ := c["image"].(string)
			cmd := strings.ToLower(joinAny(c["command"]) + " " + joinAny(c["args"]))
			if !strings.Contains(strings.ToLower(img), circleciPkg) && !strings.Contains(cmd, circleciPkg) {
				continue
			}
			env := map[string]string{}
			list, _ := c["env"].([]any)
			for _, e := range list {
				m, _ := e.(map[string]any)
				if name, ok := m["name"].(string); ok {
					env[name] = scalarString(m["value"])
				}
			}
			if cciExposed(env, strings.Contains(cmd, "start=remote")) {
				return true
			}
		}
	}
}

var dockerEnvRe = regexp.MustCompile(`(?i)^\s*ENV\s+(.*)$`)

// cciLineEnv reads the CircleCI variables set on one line: K=V tokens and -e K=V options.
func cciLineEnv(toks []string, env map[string]string) {
	for _, t := range toks {
		for _, n := range cciNames {
			if v, ok := strings.CutPrefix(t, n+"="); ok {
				env[n] = v
			}
		}
	}
}

// circleciScript reads a Dockerfile, shell script or Makefile that names the package. ENV lines and
// lines that only set variables form the file's environment; each line that names the package is
// judged with that environment plus the variables on the line itself, so two docker run commands in
// one file are not mixed.
func circleciScript(raw []byte) bool {
	text := joinContinuations(string(raw))
	if !strings.Contains(strings.ToLower(text), circleciPkg) {
		return false
	}
	fileEnv := map[string]string{}
	lines := nonCommentLines(text)
	for _, l := range lines {
		if strings.Contains(strings.ToLower(l), circleciPkg) {
			continue
		}
		if m := dockerEnvRe.FindStringSubmatch(l); m != nil {
			toks := shellTokens(m[1], false)
			if len(toks) == 2 && !strings.Contains(toks[0], "=") {
				fileEnv[toks[0]] = toks[1]
			}
			cciLineEnv(toks, fileEnv)
			continue
		}
		if t := strings.TrimSpace(l); strings.HasPrefix(t, "export ") || (strings.Contains(t, "=") && !strings.ContainsAny(strings.SplitN(t, "=", 2)[0], " \t/")) {
			cciLineEnv(shellTokens(strings.TrimPrefix(t, "export "), false), fileEnv)
		}
	}
	for _, l := range lines {
		if !strings.Contains(strings.ToLower(l), circleciPkg) {
			continue
		}
		env := map[string]string{}
		for k, v := range fileEnv {
			env[k] = v
		}
		toks := shellTokens(l, false)
		cciLineEnv(toks, env)
		for i, t := range toks {
			if (t == "-e" || t == "--env") && i+1 < len(toks) {
				cciLineEnv([]string{toks[i+1]}, env)
			}
		}
		loopbackOnly, anyPublish := true, false
		for i, t := range toks {
			if (t == "-p" || t == "--publish") && i+1 < len(toks) {
				anyPublish = true
				if publishState(toks[i+1]) != "loopback" {
					loopbackOnly = false
				}
			}
		}
		if anyPublish && loopbackOnly {
			continue
		}
		if cciExposed(env, false) {
			return true
		}
	}
	return false
}

// circleciUnauthenticatedHits implements the AGSRV-006 facts.
func circleciUnauthenticatedHits(manifest models.ScanManifest) []models.ConfigHit {
	root := manifest.RepoRoot
	var out []models.ConfigHit
	add := func(rel string, raw []byte) {
		out = append(out, hit(rel, lineOfText(raw, "REQUIRE_REQUEST_TOKEN"), reasonCircleCIExposed))
	}
	for _, rel := range manifest.YAMLFiles {
		raw := readConfig(root, rel)
		if !strings.Contains(strings.ToLower(string(raw)), circleciPkg) {
			continue
		}
		if (isComposeFile(rel) && circleciCompose(root, rel, raw)) || (!isComposeFile(rel) && circleciK8s(raw)) {
			add(rel, raw)
		}
	}
	for _, rel := range manifest.ServerScriptFiles {
		if raw := readConfig(root, rel); circleciScript(raw) {
			add(rel, raw)
		}
	}
	// A .env file is judged when a compose, Dockerfile or script in the same folder names the package.
	for _, rel := range manifest.ConfigFiles {
		if path.Base(rel) != ".env" {
			continue
		}
		raw := readConfig(root, rel)
		env := parseDotEnv(raw)
		if env["REQUIRE_REQUEST_TOKEN"] != "false" {
			continue
		}
		dir := path.Dir(rel)
		named, remote := false, env["start"] == "remote"
		for _, list := range [][]string{manifest.YAMLFiles, manifest.ServerScriptFiles} {
			for _, f := range list {
				if path.Dir(f) != dir {
					continue
				}
				t := strings.ToLower(string(readConfig(root, f)))
				if strings.Contains(t, circleciPkg) {
					named = true
					if regexp.MustCompile(`\bstart\b\W{1,3}remote`).MatchString(t) {
						remote = true
					}
				}
			}
		}
		if named && cciExposed(env, remote) {
			add(rel, raw)
		}
	}
	return out
}

// ── OBS-018 ─────────────────────────────────────────────────────────────────

var otelContentVars = []string{
	"OTEL_LOG_USER_PROMPTS", "OTEL_LOG_SYSTEM_PROMPTS", "OTEL_LOG_TOOL_DETAILS", "OTEL_LOG_TOOL_CONTENT",
	"OTEL_LOG_RAW_API_BODIES", "OTEL_LOG_ASSISTANT_RESPONSES",
}

func otelTruthy(v string) bool {
	v = strings.ToLower(strings.TrimSpace(strings.Trim(v, `"'`)))
	return v == "1" || v == "true"
}

func otelHasOTLP(env map[string]string) bool {
	for _, k := range []string{"OTEL_LOGS_EXPORTER", "OTEL_TRACES_EXPORTER", "OTEL_METRICS_EXPORTER"} {
		if strings.Contains(strings.ToLower(env[k]), "otlp") {
			return true
		}
	}
	for _, k := range []string{"OTEL_EXPORTER_OTLP_ENDPOINT", "OTEL_EXPORTER_OTLP_LOGS_ENDPOINT", "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT"} {
		if strings.TrimSpace(env[k]) != "" {
			return true
		}
	}
	return false
}

// otelCaptureOn: a content variable is 1 or true, an OTLP exporter is named, and telemetry is not off.
func otelCaptureOn(env map[string]string) bool {
	on := false
	for _, k := range otelContentVars {
		if otelTruthy(env[k]) {
			on = true
		}
	}
	if !on || !otelHasOTLP(env) {
		return false
	}
	t, set := env["CLAUDE_CODE_ENABLE_TELEMETRY"]
	return set && !(strings.TrimSpace(t) == "0" || strings.EqualFold(strings.TrimSpace(t), "false"))
}

var envAssignRe = regexp.MustCompile(`(?:^|[\s;&|"'])(?:export\s+)?((?:OTEL_[A-Z_]+|CLAUDE_CODE_ENABLE_TELEMETRY))=("[^"]*"|'[^']*'|[^\s"';&|]*)`)

func runAssignments(run string) map[string]string {
	out := map[string]string{}
	for _, m := range envAssignRe.FindAllStringSubmatch(run, -1) {
		out[m[1]] = strings.Trim(m[2], `"'`)
	}
	return out
}

func claudeEnvInput(v string) map[string]string {
	out := map[string]string{}
	for _, l := range strings.Split(v, "\n") {
		k, val, ok := strings.Cut(l, ":")
		if !ok {
			k, val, ok = strings.Cut(l, "=")
		}
		if ok {
			out[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(val), `"'`)
		}
	}
	return out
}

func mergeEnv(dst map[string]string, srcs ...map[string]string) {
	for _, s := range srcs {
		for k, v := range s {
			dst[k] = v
		}
	}
}

func otelWorkflowHits(manifest models.ScanManifest) []models.ConfigHit {
	var out []models.ConfigHit
	for _, c := range manifest.Components {
		if c.Kind != models.ComponentGitHubWorkflow {
			continue
		}
		raw := readConfig(manifest.RepoRoot, c.Path)
		p := &ciParser{budget: ciNodeBudget}
		wf, err := p.parseWorkflow(filepath.ToSlash(c.Path), raw)
		if err != nil || wf == nil {
			continue
		}
		for _, j := range wf.jobs {
			for _, a := range ciAgentsInJob(j) {
				if a.kind != ciClaudeAction && a.kind != ciClaudeBase && a.kind != "cli:claude" {
					continue
				}
				env := map[string]string{}
				mergeEnv(env, wf.env, j.env)
				for i := 0; i < a.step && i < len(j.steps); i++ {
					if strings.Contains(j.steps[i].run, "GITHUB_ENV") {
						mergeEnv(env, runAssignments(j.steps[i].run))
					}
				}
				st := j.steps[a.step]
				mergeEnv(env, st.env, claudeEnvInput(st.with["claude_env"]), runAssignments(st.run))
				if otelCaptureOn(env) {
					out = append(out, hit(wf.path, st.line, reasonOtelCI))
				}
			}
		}
	}
	return out
}

var (
	sdkImportRe    = regexp.MustCompile(`claude_agent_sdk|claude_code_sdk|@anthropic-ai/claude-agent-sdk|@anthropic-ai/claude-code`)
	otelContentRe  = regexp.MustCompile(`["']?(?:` + strings.Join(otelContentVars, "|") + `)["']?\s*[:=]\s*(?:["']1["']|["']true["']|true\b|True\b|1\b)`)
	otelExporterRe = regexp.MustCompile(`OTEL_(?:LOGS|TRACES|METRICS)_EXPORTER["']?\s*[:=]\s*["'][^"']*otlp|OTEL_EXPORTER_OTLP\w*ENDPOINT["']?\s*[:=]`)
	otelEnableRe   = regexp.MustCompile(`CLAUDE_CODE_ENABLE_TELEMETRY["']?\s*[:=]\s*(?:["']1["']|["']true["']|true\b|True\b|1\b)`)
	sdkEnvKeyRe    = regexp.MustCompile(`\benv\b\s*[:=]`)
)

const sdkWindow = 30

func otelSDKHits(manifest models.ScanManifest) []models.ConfigHit {
	var out []models.ConfigHit
	var files []string
	files = append(files, manifest.PythonFiles...)
	files = append(files, manifest.TypeScriptFiles...)
	files = append(files, manifest.JavaScriptFiles...)
	for _, rel := range files {
		if pathclass.Classify(rel) == models.OriginTest {
			continue
		}
		raw := readConfig(manifest.RepoRoot, rel)
		if !sdkImportRe.Match(raw) {
			continue
		}
		var lines []string
		for _, l := range strings.Split(string(raw), "\n") {
			t := strings.TrimSpace(l)
			if strings.HasPrefix(t, "#") || strings.HasPrefix(t, "//") || strings.HasPrefix(t, "*") || strings.HasPrefix(t, "/*") {
				l = ""
			}
			lines = append(lines, l)
		}
		for i, l := range lines {
			if !otelContentRe.MatchString(l) {
				continue
			}
			lo, hi := max(0, i-sdkWindow), min(len(lines), i+sdkWindow+1)
			win := strings.Join(lines[lo:hi], "\n")
			if sdkEnvKeyRe.MatchString(win) && otelExporterRe.MatchString(win) && otelEnableRe.MatchString(win) {
				out = append(out, hit(rel, i+1, reasonOtelSDK))
				break
			}
		}
	}
	return out
}

func otelContentCaptureHits(manifest models.ScanManifest) []models.ConfigHit {
	return append(otelWorkflowHits(manifest), otelSDKHits(manifest)...)
}
