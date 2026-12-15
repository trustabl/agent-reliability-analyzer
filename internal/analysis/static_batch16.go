package analysis

import (
	"encoding/json"
	"net/url"
	"path"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/trustabl/trustabl/internal/models"
	"github.com/trustabl/trustabl/internal/pathclass"
)

// Static batch 16 (AGSRV-007, AGCFG-032, MCP-233, AGCFG-033).
//
// AGSRV-007 reads a Vite dev server started on all interfaces in a repo that holds coding-agent config,
// with a lockfile that resolves vite (or vite-plus) to a version GHSA-p4f5-76q4-ffq7 lists.
// AGCFG-032 reads a committed managed-settings.json that sets disableDirectMcpSkills to false with no
// ask or deny rule for MCP skills.
// MCP-233 reads a frontmcp build for the vercel target with frontmcp resolved to 0.6.3 up to 1.15.4.
// AGCFG-033 reads a credential written into an OTLP exporter endpoint or headers value.
//
// Secrecy contract: a hit's Reason is a fixed phrase. No URL, header value, password or token is stored.

const (
	reasonViteExposed     = "a Vite dev server is started on all interfaces in a repo that holds coding-agent config, and a lockfile resolves vite or vite-plus to an affected version"
	reasonManagedMCPSkill = "managed-settings.json sets disableDirectMcpSkills to false and no ask or deny rule covers skills served by MCP servers"
	reasonFrontmcpVercel  = "frontmcp build for the vercel target runs with frontmcp resolved to a version before 1.15.5"
	reasonOtelCredURL     = "an OpenTelemetry exporter endpoint carries user:password@ userinfo"
	reasonOtelCredHeader  = "an OpenTelemetry exporter headers value carries a literal credential"
)

// ── shell helpers ───────────────────────────────────────────────────────────

var shellSepRe = regexp.MustCompile(`&&|\|\||[;|&\n]`)

// shellSegments splits a command line into commands and each command into words with quotes removed.
func shellSegments(s string) [][]string {
	var out [][]string
	for _, seg := range shellSepRe.Split(s, -1) {
		var words []string
		for _, w := range strings.Fields(seg) {
			words = append(words, strings.Trim(w, `"'`+"`"))
		}
		if len(words) > 0 {
			out = append(out, words)
		}
	}
	return out
}

// ── agent-config presence ───────────────────────────────────────────────────

// hasAgentConfig reports whether the repo holds coding-agent config: a .claude/, .codex/ or .gemini/
// folder (at any depth), or an AGENTS.md, CLAUDE.md or GEMINI.md file.
func hasAgentConfig(m models.ScanManifest) bool {
	test := func(p string) bool {
		p = filepath.ToSlash(p)
		switch path.Base(p) {
		case "AGENTS.md", "CLAUDE.md", "GEMINI.md", "agents.md", "claude.md":
			return true
		}
		for _, d := range []string{".claude/", ".codex/", ".gemini/"} {
			if strings.HasPrefix(p, d) || strings.Contains(p, "/"+d) {
				return true
			}
		}
		return false
	}
	for _, c := range m.Components {
		if test(c.Path) {
			return true
		}
	}
	for _, list := range [][]string{m.JSONFiles, m.MarkdownFiles, m.YAMLFiles, m.ConfigFiles, m.GuidanceFiles} {
		for _, p := range list {
			if test(p) {
				return true
			}
		}
	}
	return false
}

// ── AGSRV-007: Vite ─────────────────────────────────────────────────────────

// viteHostExposed judges the value after --host. No value, true, 0.0.0.0, ::, 0 and a host name that is
// not loopback bind beyond loopback; localhost, 127.x and ::1 do not.
func viteHostExposed(val string, has bool) bool {
	if !has {
		return true
	}
	v := strings.ToLower(strings.Trim(strings.TrimSpace(val), `[]"'`))
	switch {
	case v == "", v == "true", v == "0.0.0.0", v == "::", v == "0", v == "*":
		return true
	case v == "localhost", v == "::1", v == "false", strings.HasPrefix(v, "127."):
		return false
	case strings.HasPrefix(v, "$"):
		return false // a variable is not judged
	}
	return true
}

// viteDevCommandExposed reports whether a command line starts the Vite dev server with --host. vite build,
// vite preview and vite optimize are not the dev server.
func viteDevCommandExposed(cmd string) bool {
	for _, w := range shellSegments(cmd) {
		for i, tok := range w {
			if path.Base(tok) != "vite" {
				continue
			}
			rest := w[i+1:]
			if len(rest) > 0 {
				switch rest[0] {
				case "build", "preview", "optimize", "ssr":
					continue
				}
			}
			for j, a := range rest {
				switch {
				case a == "--host":
					val, has := "", false
					if j+1 < len(rest) && !strings.HasPrefix(rest[j+1], "-") {
						val, has = rest[j+1], true
					}
					if viteHostExposed(val, has) {
						return true
					}
				case strings.HasPrefix(a, "--host="):
					if viteHostExposed(strings.TrimPrefix(a, "--host="), true) {
						return true
					}
				}
			}
		}
	}
	return false
}

var viteConfigHostRe = regexp.MustCompile(`server\s*:\s*\{[^{}]*?\bhost\s*:\s*(?:true\b|["'](?:0\.0\.0\.0|::|0)["'])`)

var viteConfigNameRe = regexp.MustCompile(`^vite\.config\.(?:js|ts|mjs|mts|cjs|cts)$`)

func stripLineComments(raw []byte) string {
	var b strings.Builder
	for _, l := range strings.Split(string(raw), "\n") {
		if t := strings.TrimSpace(l); strings.HasPrefix(t, "//") || strings.HasPrefix(t, "*") || strings.HasPrefix(t, "/*") {
			l = ""
		}
		b.WriteString(l)
		b.WriteByte('\n')
	}
	return b.String()
}

// viteSite is one place that starts the Vite dev server on all interfaces.
type viteSite struct {
	file, dir string
	line      int
	anyBelow  bool
}

func viteExposureSites(m models.ScanManifest) []viteSite {
	root := m.RepoRoot
	var sites []viteSite
	for _, rel := range m.JSONFiles {
		if path.Base(rel) != "package.json" {
			continue
		}
		raw := readConfig(root, rel)
		var doc struct {
			Scripts map[string]any `json:"scripts"`
		}
		if len(raw) == 0 || json.Unmarshal(raw, &doc) != nil {
			continue
		}
		for name, v := range doc.Scripts {
			if s, ok := v.(string); ok && viteDevCommandExposed(s) {
				sites = append(sites, viteSite{rel, path.Dir(rel), lineOfText(raw, `"`+name+`"`), false})
			}
		}
	}
	for _, list := range [][]string{m.TypeScriptFiles, m.JavaScriptFiles} {
		for _, rel := range list {
			if !viteConfigNameRe.MatchString(path.Base(rel)) {
				continue
			}
			raw := readConfig(root, rel)
			if loc := viteConfigHostRe.FindStringIndex(stripLineComments(raw)); loc != nil {
				sites = append(sites, viteSite{rel, path.Dir(rel), lineOfText(raw, "host"), false})
			}
		}
	}
	for _, rel := range m.DevcontainerFiles {
		raw := readConfig(root, rel)
		var doc map[string]any
		if !parseJSONC(raw, &doc) {
			continue
		}
		dir := "." // a devcontainer is judged against any lockfile in the repo
		for _, k := range []string{"initializeCommand", "onCreateCommand", "updateContentCommand", "postCreateCommand", "postStartCommand", "postAttachCommand"} {
			if viteDevCommandExposed(commandText(doc[k])) {
				sites = append(sites, viteSite{rel, dir, lineOfText(raw, `"`+k+`"`), true})
			}
		}
	}
	for _, rel := range m.ServerScriptFiles {
		for n, l := range strings.Split(string(readConfig(root, rel)), "\n") {
			if viteDevCommandExposed(l) {
				sites = append(sites, viteSite{rel, path.Dir(rel), n + 1, true})
			}
		}
	}
	return sites
}

// commandText flattens a devcontainer command value: a string, an array of words, or an object of commands.
func commandText(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case []any:
		var parts []string
		for _, x := range t {
			if s, ok := x.(string); ok {
				parts = append(parts, s)
			}
		}
		return strings.Join(parts, " ")
	case map[string]any:
		var parts []string
		for _, x := range t {
			parts = append(parts, commandText(x))
		}
		return strings.Join(parts, "\n")
	}
	return ""
}

func viteExposedHits(m models.ScanManifest) []models.ConfigHit {
	if !hasAgentConfig(m) {
		return nil
	}
	sites := viteExposureSites(m)
	if len(sites) == 0 {
		return nil
	}
	locks := lockPkgs(m, "vite", "vite-plus")
	var out []models.ConfigHit
	for _, s := range sites {
		for _, l := range applicableLocks(locks, s.dir, s.anyBelow) {
			if (l.Name == "vite" && inRanges(l.Version, viteRanges)) || (l.Name == "vite-plus" && inRanges(l.Version, vitePlusRanges)) {
				out = append(out, hit(s.file, s.line, reasonViteExposed))
				break
			}
		}
	}
	return out
}

// ── AGCFG-032: managed settings, MCP skills ─────────────────────────────────

func mcpSkillRuleCovers(entry string) bool {
	e := strings.TrimSpace(entry)
	if e == "Skill" || e == "Skill(*)" {
		return true
	}
	if inner, ok := strings.CutPrefix(e, "Skill("); ok {
		inner = strings.TrimSuffix(inner, ")")
		return strings.HasPrefix(inner, "mcp__") || strings.Contains(inner, ":")
	}
	return false
}

func managedMCPSkillHits(m models.ScanManifest) []models.ConfigHit {
	var out []models.ConfigHit
	for _, rel := range m.JSONFiles {
		if path.Base(rel) != "managed-settings.json" {
			continue
		}
		raw := readConfig(m.RepoRoot, rel)
		var doc struct {
			Disable     *bool `json:"disableDirectMcpSkills"`
			Permissions struct {
				Ask  []string `json:"ask"`
				Deny []string `json:"deny"`
			} `json:"permissions"`
		}
		if !parseJSONC(raw, &doc) || doc.Disable == nil || *doc.Disable {
			continue
		}
		covered := false
		for _, e := range doc.Permissions.Ask {
			covered = covered || mcpSkillRuleCovers(e)
		}
		for _, e := range doc.Permissions.Deny {
			// A deny of a whole server (mcp__docs) blocks its skills and tools.
			covered = covered || mcpSkillRuleCovers(e) || strings.HasPrefix(strings.TrimSpace(e), "mcp__")
		}
		if !covered {
			out = append(out, hit(rel, lineOfText(raw, "disableDirectMcpSkills"), reasonManagedMCPSkill))
		}
	}
	return out
}

// ── MCP-233: frontmcp build --target vercel ─────────────────────────────────

// frontmcpVercelBuild reports whether a command line runs frontmcp build for the vercel target, and the
// version named on the command (npx frontmcp@1.15.4), if any.
func frontmcpVercelBuild(cmd string) (bool, string) {
	for _, w := range shellSegments(cmd) {
		for i, tok := range w {
			name, ver, _ := strings.Cut(path.Base(tok), "@")
			if name != "frontmcp" || i+1 >= len(w) || w[i+1] != "build" {
				continue
			}
			rest := w[i+2:]
			for j, a := range rest {
				switch {
				case (a == "--target" || a == "-t") && j+1 < len(rest) && rest[j+1] == "vercel",
					a == "--target=vercel", a == "-t=vercel":
					return true, ver
				}
			}
		}
	}
	return false, ""
}

type frontmcpSite struct {
	file, dir string
	line      int
	anyBelow  bool
	ver       string
}

var exactVersionRe = regexp.MustCompile(`^\d+\.\d+\.\d+(?:-[0-9A-Za-z.\-]+)?$`)

func frontmcpHits(m models.ScanManifest) []models.ConfigHit {
	root := m.RepoRoot
	var sites []frontmcpSite
	pins := map[string]string{} // package.json folder -> exact frontmcp version declared
	for _, rel := range m.JSONFiles {
		base := path.Base(rel)
		raw := readConfig(root, rel)
		switch base {
		case "package.json":
			var doc struct {
				Scripts map[string]any    `json:"scripts"`
				Deps    map[string]string `json:"dependencies"`
				Dev     map[string]string `json:"devDependencies"`
			}
			if len(raw) == 0 || json.Unmarshal(raw, &doc) != nil {
				continue
			}
			for _, d := range []map[string]string{doc.Deps, doc.Dev} {
				if v := strings.TrimSpace(d["frontmcp"]); exactVersionRe.MatchString(v) {
					pins[path.Dir(rel)] = v
				}
			}
			for name, v := range doc.Scripts {
				if s, ok := v.(string); ok {
					if ok, ver := frontmcpVercelBuild(s); ok {
						sites = append(sites, frontmcpSite{rel, path.Dir(rel), lineOfText(raw, `"`+name+`"`), false, ver})
					}
				}
			}
		case "vercel.json":
			var doc map[string]any
			if !parseJSONC(raw, &doc) {
				continue
			}
			for _, k := range []string{"buildCommand", "installCommand"} {
				if s, ok := doc[k].(string); ok {
					if ok, ver := frontmcpVercelBuild(s); ok {
						sites = append(sites, frontmcpSite{rel, path.Dir(rel), lineOfText(raw, `"`+k+`"`), false, ver})
					}
				}
			}
		}
	}
	for _, c := range m.Components {
		if c.Kind != models.ComponentGitHubWorkflow {
			continue
		}
		raw := readConfig(root, c.Path)
		p := &ciParser{budget: ciNodeBudget}
		wf, err := p.parseWorkflow(filepath.ToSlash(c.Path), raw)
		if err != nil || wf == nil {
			continue
		}
		for _, j := range wf.jobs {
			for _, st := range j.steps {
				if ok, ver := frontmcpVercelBuild(st.run); ok {
					sites = append(sites, frontmcpSite{wf.path, ".", st.line, true, ver})
				}
			}
		}
	}
	for _, rel := range m.ServerScriptFiles {
		for n, l := range strings.Split(string(readConfig(root, rel)), "\n") {
			if ok, ver := frontmcpVercelBuild(l); ok {
				sites = append(sites, frontmcpSite{rel, path.Dir(rel), n + 1, true, ver})
			}
		}
	}
	if len(sites) == 0 {
		return nil
	}
	locks := lockPkgs(m, "frontmcp")
	var out []models.ConfigHit
	for _, s := range sites {
		affected := false
		if s.ver != "" {
			affected = inRanges(s.ver, frontmcpRanges)
		} else {
			for _, l := range applicableLocks(locks, s.dir, s.anyBelow) {
				if inRanges(l.Version, frontmcpRanges) {
					affected = true
				}
			}
			for dir, v := range pins {
				if lockApplies(dir, s.dir, s.anyBelow) && inRanges(v, frontmcpRanges) {
					affected = true
				}
			}
		}
		if affected {
			out = append(out, hit(s.file, s.line, reasonFrontmcpVercel))
		}
	}
	return out
}

// ── AGCFG-033: credential in an OTLP exporter endpoint or headers ───────────

var (
	otelEndpointNameRe = regexp.MustCompile(`^OTEL_EXPORTER_OTLP(?:_(?:LOGS|METRICS|TRACES))?_ENDPOINT$`)
	otelHeadersNameRe  = regexp.MustCompile(`^OTEL_EXPORTER_OTLP(?:_(?:LOGS|METRICS|TRACES))?_HEADERS$`)
	userinfoRe         = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.\-]*://([^/\s@:]+):([^/\s@]+)@`)
	otelPlaceholders   = []string{"your", "xxx", "changeme", "change-me", "placeholder", "example", "redacted", "replace", "dummy", "fake", "sample", "password", "<", "todo"}
)

// otelUserinfoLiteral reports whether an endpoint value holds user:password@ with a literal password.
func otelUserinfoLiteral(v string) bool {
	m := userinfoRe.FindStringSubmatch(strings.TrimSpace(v))
	if m == nil {
		return false
	}
	pw := m[2]
	if strings.ContainsAny(pw, "${}") || strings.HasPrefix(pw, "%") && strings.HasSuffix(pw, "%") {
		return false
	}
	if _, err := url.Parse(strings.TrimSpace(v)); err != nil {
		return false
	}
	l := strings.ToLower(pw)
	for _, w := range otelPlaceholders {
		if strings.Contains(l, w) {
			return false
		}
	}
	return !upperIdentRe.MatchString(pw)
}

func otelCredentialHeaderName(n string) bool {
	l := strings.ToLower(strings.TrimSpace(n))
	switch l {
	case "authorization", "proxy-authorization", "x-api-key", "api-key", "apikey", "x-auth-token", "x-access-token", "x-honeycomb-team":
		return true
	}
	return strings.HasSuffix(l, "-api-key") || strings.HasSuffix(l, "-token") || strings.HasSuffix(l, "-apikey")
}

// otelHeadersLiteral reports whether an OTEL_EXPORTER_OTLP_*_HEADERS value (k=v,k2=v2, values may be
// percent-encoded) has a credential header with a literal value.
func otelHeadersLiteral(v string) bool {
	for _, pair := range strings.Split(v, ",") {
		k, val, ok := strings.Cut(pair, "=")
		if !ok || !otelCredentialHeaderName(k) {
			continue
		}
		if dec, err := url.PathUnescape(strings.TrimSpace(val)); err == nil {
			val = dec
		}
		if literalCredential(val) {
			return true
		}
	}
	return false
}

// otelCredentialReason judges one env name and value.
func otelCredentialReason(name, value string) string {
	switch {
	case otelEndpointNameRe.MatchString(name) && otelUserinfoLiteral(value):
		return reasonOtelCredURL
	case otelHeadersNameRe.MatchString(name) && otelHeadersLiteral(value):
		return reasonOtelCredHeader
	}
	return ""
}

func otelCredentialSettingsHits(m models.ScanManifest) []models.ConfigHit {
	var files []string
	for _, c := range m.Components {
		if c.Kind == models.ComponentClaudeSettings {
			files = append(files, c.Path)
		}
	}
	for _, rel := range m.JSONFiles {
		if path.Base(rel) == "managed-settings.json" {
			files = append(files, rel)
		}
	}
	var out []models.ConfigHit
	for _, rel := range files {
		raw := readConfig(m.RepoRoot, rel)
		var doc struct {
			Env map[string]any `json:"env"`
		}
		if !parseJSONC(raw, &doc) {
			continue
		}
		for k, v := range doc.Env {
			if s, ok := v.(string); ok {
				if reason := otelCredentialReason(k, s); reason != "" {
					out = append(out, hit(rel, lineOfText(raw, `"`+k+`"`), reason))
				}
			}
		}
	}
	return out
}

func otelCredentialWorkflowHits(m models.ScanManifest) []models.ConfigHit {
	var out []models.ConfigHit
	for _, c := range m.Components {
		if c.Kind != models.ComponentGitHubWorkflow {
			continue
		}
		raw := readConfig(m.RepoRoot, c.Path)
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
				for k, v := range env {
					if reason := otelCredentialReason(k, v); reason != "" {
						out = append(out, hit(wf.path, st.line, reason))
						break
					}
				}
			}
		}
	}
	return out
}

var (
	otelSDKCredEndpointRe = regexp.MustCompile(`["']?(OTEL_EXPORTER_OTLP(?:_(?:LOGS|METRICS|TRACES))?_ENDPOINT)["']?\s*[:=]\s*f?["']([^"'\n]+)["']`)
	otelSDKCredHeadersRe  = regexp.MustCompile(`["']?(OTEL_EXPORTER_OTLP(?:_(?:LOGS|METRICS|TRACES))?_HEADERS)["']?\s*[:=]\s*f?["']([^"'\n]+)["']`)
)

func otelCredentialSDKHits(m models.ScanManifest) []models.ConfigHit {
	var out []models.ConfigHit
	var files []string
	files = append(files, m.PythonFiles...)
	files = append(files, m.TypeScriptFiles...)
	files = append(files, m.JavaScriptFiles...)
	for _, rel := range files {
		if pathclass.Classify(rel) == models.OriginTest {
			continue
		}
		raw := readConfig(m.RepoRoot, rel)
		if !sdkImportRe.Match(raw) {
			continue
		}
		var lines []string
		for _, l := range strings.Split(string(raw), "\n") {
			if t := strings.TrimSpace(l); strings.HasPrefix(t, "#") || strings.HasPrefix(t, "//") || strings.HasPrefix(t, "*") || strings.HasPrefix(t, "/*") {
				l = ""
			}
			lines = append(lines, l)
		}
		for i, l := range lines {
			var reason string
			for _, re := range []*regexp.Regexp{otelSDKCredEndpointRe, otelSDKCredHeadersRe} {
				if mm := re.FindStringSubmatch(l); mm != nil {
					if strings.Contains(l, "${") && strings.Contains(l, "`") {
						continue // a template with a substitution is not a literal
					}
					reason = otelCredentialReason(mm[1], mm[2])
				}
			}
			if reason == "" {
				continue
			}
			lo, hi := max(0, i-sdkWindow), min(len(lines), i+sdkWindow+1)
			if sdkEnvKeyRe.MatchString(strings.Join(lines[lo:hi], "\n")) {
				out = append(out, hit(rel, i+1, reason))
				break
			}
		}
	}
	return out
}

func otelCredentialHits(m models.ScanManifest) []models.ConfigHit {
	out := otelCredentialSettingsHits(m)
	out = append(out, otelCredentialWorkflowHits(m)...)
	return append(out, otelCredentialSDKHits(m)...)
}
