package analysis

import (
	"encoding/json"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/trustabl/trustabl/internal/models"
)

// Static batch 15, hook configuration (AGCFG-030 and AGCFG-031).
//
// Both rules read the hook walk that AGCFG-029 added (walkSettingsHooks over b14Hook).
//
// AGCFG-030: the Claude Code hooks page says "On most events, when a hook fails or times out, Claude
// Code still carries out the action. A policy hook with a wrong path or a crashing script then lets
// everything through. To block the action instead, set "onFailure": "block" on a command, http, or
// mcp_tool hook." A PreToolUse or PermissionRequest hook with no onFailure of block, on a matcher that
// covers a shell, a file-write tool or an MCP tool, is reported.
//
// How the two config rules divide: AGCFG-029 reports an http hook whose host the Bash sandbox blocks
// (sandbox on, host not in sandbox.network.allowedDomains), which is a hook that is known to fail.
// AGCFG-030 reports every other guard hook without onFailure block: command and mcp_tool hooks, and an
// http hook that AGCFG-029 does not report. A hook AGCFG-029 reports is skipped here, so no hook is
// reported by both.
//
// AGCFG-031: a guard hook that names a repo-relative script that is not in the repo, in Claude Code
// settings (onFailure not block) or in .codex/hooks.json, or a Codex matcher that has a comma. The
// Codex hooks page defines matcher as "a regex string", so a comma is a literal character and a list
// such as "Edit,Write" matches no tool. The Claude Code page says a comma list is valid there, so a
// comma in a Claude Code matcher is not read.
//
// Secrecy contract: a hit's Reason is a fixed phrase. No command, path or matcher is stored.

const (
	reasonGuardFailsOpen   = "a PreToolUse or PermissionRequest hook on a shell, file-write or MCP tool matcher has no onFailure of block, so a crash, a timeout or a missing script lets the tool call go ahead"
	reasonGuardScriptGone  = "a PreToolUse or PermissionRequest hook runs a repo-relative script that is not in the repo and onFailure is not block, so the hook fails to start and the tool call goes ahead unchecked"
	reasonCodexScriptGone  = "a Codex PreToolUse or PermissionRequest hook runs a repo-relative script that is not in the repo, so the hook cannot run"
	reasonCodexMatcherList = "a Codex hook matcher holds a comma, which a regular expression reads as a literal character, so the list matches no tool"
)

// walkSettingsHooks calls fn for each node under the listed events of a settings hooks block. matcher is
// the matcher of the nearest enclosing group, or "" for a group with none (which matches every call).
func walkSettingsHooks(hooks map[string]json.RawMessage, events map[string]bool, fn func(event, matcher string, h b14Hook)) {
	for event, msg := range hooks {
		if events != nil && !events[event] {
			continue
		}
		var entries []b14Hook
		if json.Unmarshal(msg, &entries) != nil {
			continue
		}
		var walk func(es []b14Hook, matcher string)
		walk = func(es []b14Hook, matcher string) {
			for _, h := range es {
				m := matcher
				if s, ok := h.Matcher.(string); ok {
					m = s
				}
				fn(event, m, h)
				walk(h.Hooks, m)
			}
		}
		walk(entries, "")
	}
}

func anyString(v any) string {
	s, _ := v.(string)
	return s
}

func anyStrings(v any) []string {
	list, _ := v.([]any)
	var out []string
	for _, x := range list {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// isHandlerOf reports whether h is a handler of the type, or (for a command) an untyped one that holds
// a command, which hooksHits also reads.
func isCommandHandler(h b14Hook) bool {
	return (h.Type == "command" || (h.Type == "" && anyString(h.Command) != "")) && anyString(h.Command) != ""
}

func isGuardHandler(h b14Hook) bool {
	return isCommandHandler(h) || h.Type == "http" || h.Type == "mcp_tool"
}

func hookAsync(h b14Hook) bool {
	b, _ := h.Async.(bool)
	return b
}

// httpHookReportedByAGCFG029 mirrors the AGCFG-029 test for one http handler.
func httpHookReportedByAGCFG029(doc b14Settings, h b14Hook) bool {
	if h.Type != "http" || h.OnFailure == "block" || doc.Sandbox.Enabled == nil || !*doc.Sandbox.Enabled {
		return false
	}
	host := hookHostToJudge(h.URL)
	return host != "" && !anyDomainAllowed(doc.Sandbox.Network.AllowedDomains, host)
}

var (
	exactMatcherRe  = regexp.MustCompile(`^[A-Za-z0-9_\- ,|]+$`)
	guardedToolName = map[string]bool{"Bash": true, "PowerShell": true, "Write": true, "Edit": true, "MultiEdit": true}
)

// matcherCoversGuardedTool reports whether a hook matcher selects Bash, PowerShell, Write, Edit,
// MultiEdit or an MCP tool. An empty matcher and "*" select every call. A matcher with only letters,
// digits, _, -, spaces, commas and | is a list of exact names (the hooks page); anything else is a
// regular expression, tested here with Go's engine against the five names, and read as covering MCP
// tools when it spells mcp__. A pattern Go cannot compile is not judged. An mcp__ name with no tool
// part is an exact string that matches no tool.
func matcherCoversGuardedTool(m string) bool {
	m = strings.TrimSpace(m)
	if m == "" || m == "*" {
		return true
	}
	if exactMatcherRe.MatchString(m) {
		for _, p := range strings.FieldsFunc(m, func(r rune) bool { return r == '|' || r == ',' }) {
			p = strings.TrimSpace(p)
			if guardedToolName[p] || (strings.HasPrefix(p, "mcp__") && strings.Count(p, "__") >= 2) {
				return true
			}
		}
		return false
	}
	re, err := regexp.Compile(m)
	if err != nil {
		return false
	}
	for name := range guardedToolName {
		if re.MatchString(name) {
			return true
		}
	}
	return strings.Contains(m, "mcp__")
}

var b15GuardEvents = b14GuardEvents

// committedClaudeSettings yields each Claude Code settings component that is part of the repo: a
// settings.local.json that a .gitignore ignores is the developer's own file and is skipped.
func committedClaudeSettings(manifest models.ScanManifest, fn func(c models.AgentComponent, raw []byte, doc b14Settings)) {
	for _, c := range manifest.Components {
		if c.Kind != models.ComponentClaudeSettings {
			continue
		}
		if path.Base(c.Path) == "settings.local.json" && gitignored(manifest.RepoRoot, c.Path) {
			continue
		}
		raw := readConfig(manifest.RepoRoot, c.Path)
		var doc b14Settings
		if !parseJSONC(raw, &doc) {
			continue
		}
		fn(c, raw, doc)
	}
}

func handlerNeedle(h b14Hook) string {
	switch {
	case isCommandHandler(h):
		return anyString(h.Command)
	case h.Type == "http":
		return h.URL
	}
	return "mcp_tool"
}

// guardHookFailsOpenHits implements the AGCFG-030 facts.
func guardHookFailsOpenHits(manifest models.ScanManifest) []models.ConfigHit {
	var out []models.ConfigHit
	committedClaudeSettings(manifest, func(c models.AgentComponent, raw []byte, doc b14Settings) {
		walkSettingsHooks(doc.Hooks, b15GuardEvents, func(_, matcher string, h b14Hook) {
			if !isGuardHandler(h) || h.OnFailure == "block" || hookAsync(h) || !matcherCoversGuardedTool(matcher) {
				return
			}
			if httpHookReportedByAGCFG029(doc, h) {
				return
			}
			enc, _ := json.Marshal(handlerNeedle(h))
			out = append(out, hit(c.Path, lineOfText(raw, string(enc)), reasonGuardFailsOpen))
		})
	})
	return out
}

// ── AGCFG-031: script that is not in the repo ───────────────────────────────

var scriptInterpreters = map[string]bool{
	"node": true, "nodejs": true, "bun": true, "tsx": true, "python": true, "python3": true,
	"bash": true, "sh": true, "zsh": true, "ruby": true, "perl": true, "php": true,
}

// generatedDirs are first path segments that hold build output or installed packages. A script below
// one is not expected in the committed tree.
var generatedDirs = map[string]bool{
	"dist": true, "build": true, "out": true, "node_modules": true, "target": true, "bin": true,
	"obj": true, ".venv": true, "venv": true, "__pycache__": true, ".next": true, "coverage": true,
	".cache": true, "tmp": true, "temp": true,
}

// setupVerbRe marks a line of a setup file that writes, fetches or prepares a file.
var setupVerbRe = regexp.MustCompile(`(?i)(>|\btee\b|\bcp\b|\bmv\b|\bcurl\b|\bwget\b|\bln\b|\binstall\b|\bchmod\b|\btouch\b|\bgit\s+clone\b|<<|\bcopy\b|\bwrite|\bgenerat|\bcreate|\bdownload|\bfetch|\bbuild\b|\bcompile)`)

// hookScriptToken returns the token of a command that names the script the hook runs: the program
// itself, or the first file argument after an interpreter such as node or python. ok is false when no
// repo-relative script is named.
func hookScriptToken(command string, args []string, exec bool) (string, bool) {
	var toks []string
	if exec {
		toks = append([]string{command}, args...)
	} else {
		toks = shellTokens(joinContinuations(command), false)
	}
	i := 0
	for i < len(toks) && strings.Contains(toks[i], "=") && !strings.ContainsAny(toks[i], "/ ") {
		i++ // leading VAR=value assignments
	}
	if i >= len(toks) {
		return "", false
	}
	prog := toks[i]
	if scriptInterpreters[path.Base(prog)] || scriptInterpreters[strings.TrimRight(path.Base(prog), "0123456789.")] {
		for _, t := range toks[i+1:] {
			if strings.HasPrefix(t, "-") {
				continue
			}
			return t, isScriptArgument(t)
		}
		return "", false
	}
	return prog, isExecutablePath(prog)
}

// isExecutablePath is true for a program token that is a path: a project-dir variable, ./ or ../, or a
// name with a directory part. A bare name is looked up on PATH and is not judged.
func isExecutablePath(tok string) bool {
	tok = strings.Trim(tok, `"'`)
	return strings.HasPrefix(tok, gitTopLevel) || (isRepoRelativePath(tok) && strings.Contains(tok, "/"))
}

// isScriptArgument is true for the file argument of an interpreter: a repo-relative path, or a bare file
// name with a script extension.
func isScriptArgument(tok string) bool {
	tok = strings.Trim(tok, `"'`)
	if strings.HasPrefix(tok, gitTopLevel) {
		return true
	}
	if strings.HasPrefix(tok, "-") || strings.ContainsAny(tok, "*?`") || strings.Contains(tok, "$(") {
		return false
	}
	return strings.HasPrefix(tok, gitTopLevel) || isRepoRelativePath(tok)
}

const gitTopLevel = "$(git rev-parse --show-toplevel)"

var projectVarPrefixes = []string{"${CLAUDE_PROJECT_DIR}", "$CLAUDE_PROJECT_DIR", "${PWD}", "$PWD"}

// resolveHookScript turns a script token into candidate repo-relative paths. projectDir is the folder
// that holds the .claude or .codex folder. ok is false when the token is not judged (a variable other
// than the project directory, a glob, a path that leaves the repo).
func resolveHookScript(tok, projectDir string, codex bool) ([]string, bool) {
	tok = strings.NewReplacer(`"`, "", `'`, "").Replace(tok)
	if tok == "" || strings.ContainsAny(tok, "*?`\\") {
		return nil, false
	}
	rel := tok
	switch {
	case strings.HasPrefix(tok, gitTopLevel):
		rel = strings.TrimPrefix(tok, gitTopLevel)
		rel = strings.TrimLeft(rel, "/")
		return cleanCandidates("", rel)
	}
	for _, p := range projectVarPrefixes {
		if strings.HasPrefix(tok, p) {
			rel = strings.TrimLeft(strings.TrimPrefix(tok, p), "/")
			return cleanCandidates(projectDir, rel)
		}
	}
	if strings.ContainsAny(tok, "$~") || strings.HasPrefix(tok, "/") || strings.Contains(tok, "://") {
		return nil, false
	}
	return cleanCandidates(projectDir, rel)
}

func cleanCandidates(projectDir, rel string) ([]string, bool) {
	if rel == "" {
		return nil, false
	}
	var out []string
	for _, base := range uniqueStrings([]string{projectDir, ""}) {
		p := path.Clean(path.Join(base, rel))
		if p == "." || strings.HasPrefix(p, "../") || p == ".." {
			return nil, false
		}
		out = append(out, p)
	}
	return out, true
}

func uniqueStrings(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// scriptMissing reports whether none of the candidates exists, is ignored by git, lies in a build-output
// folder, or is named by a setup step the scan can see.
func scriptMissing(manifest models.ScanManifest, cands []string) bool {
	root := manifest.RepoRoot
	for _, p := range cands {
		if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(p))); err == nil {
			return false
		}
		if generatedDirs[strings.SplitN(p, "/", 2)[0]] || strings.Contains(p, "/node_modules/") || gitignored(root, p) {
			return false
		}
	}
	return !scriptNamedBySetup(manifest, cands)
}

// scriptNamedBySetup reports whether a package.json, a Makefile or shell script or Dockerfile, a
// workflow or a devcontainer file names one of the paths on a line that writes or prepares a file.
func scriptNamedBySetup(manifest models.ScanManifest, cands []string) bool {
	files := append([]string{}, manifest.ServerScriptFiles...)
	files = append(files, manifest.WorkflowFiles...)
	for _, f := range manifest.JSONFiles {
		if b := path.Base(f); b == "package.json" || b == "devcontainer.json" || b == ".devcontainer.json" {
			files = append(files, f)
		}
	}
	for _, f := range manifest.YAMLFiles {
		if isComposeFile(f) || strings.Contains(f, ".devcontainer/") || strings.Contains(f, "taskfile") || strings.Contains(strings.ToLower(f), "taskfile") {
			files = append(files, f)
		}
	}
	for _, f := range files {
		for _, line := range strings.Split(string(readConfig(manifest.RepoRoot, f)), "\n") {
			if !setupVerbRe.MatchString(line) {
				continue
			}
			for _, p := range cands {
				if strings.Contains(line, p) {
					return true
				}
			}
		}
	}
	return false
}

// settingsProjectDir is the folder that holds the .claude (or .codex) folder of a config file.
func settingsProjectDir(rel string) string {
	d := path.Dir(path.Dir(rel))
	if d == "." {
		return ""
	}
	return d
}

// codexHookDoc is the shape of .codex/hooks.json that AGCFG-031 reads.
type codexHookDoc struct {
	Hooks map[string]json.RawMessage `json:"hooks"`
}

// codexMatcherHonored are the Codex events whose matcher the hooks page says is applied.
var codexMatcherHonored = map[string]bool{
	"PermissionRequest": true, "PostToolUse": true, "PostCompact": true, "PreCompact": true, "PreToolUse": true,
	"SessionEnd": true, "SessionStart": true, "SubagentStart": true, "SubagentStop": true,
}

// matcherHasComma reports whether a regular expression holds a comma outside a character class and
// outside a {n,m} repeat.
func matcherHasComma(m string) bool {
	depthClass, depthBrace := 0, 0
	for i := 0; i < len(m); i++ {
		switch c := m[i]; {
		case c == '\\':
			i++
		case c == '[':
			depthClass++
		case c == ']' && depthClass > 0:
			depthClass--
		case c == '{' && depthClass == 0:
			depthBrace++
		case c == '}' && depthBrace > 0:
			depthBrace--
		case c == ',' && depthClass == 0 && depthBrace == 0:
			return true
		}
	}
	return false
}

// hookMissingScriptHits implements the AGCFG-031 facts.
func hookMissingScriptHits(manifest models.ScanManifest) []models.ConfigHit {
	var out []models.ConfigHit
	committedClaudeSettings(manifest, func(c models.AgentComponent, raw []byte, doc b14Settings) {
		pd := settingsProjectDir(c.Path)
		walkSettingsHooks(doc.Hooks, b15GuardEvents, func(_, _ string, h b14Hook) {
			if !isCommandHandler(h) || h.OnFailure == "block" || hookAsync(h) {
				return
			}
			args := anyStrings(h.Args)
			tok, ok := hookScriptToken(anyString(h.Command), args, h.Args != nil)
			if !ok {
				return
			}
			cands, ok := resolveHookScript(tok, pd, false)
			if !ok || !scriptMissing(manifest, cands) {
				return
			}
			enc, _ := json.Marshal(anyString(h.Command))
			out = append(out, hit(c.Path, lineOfText(raw, string(enc)), reasonGuardScriptGone))
		})
	})
	for _, c := range manifest.Components {
		if c.Kind != models.ComponentCodexHooks {
			continue
		}
		raw := readConfig(manifest.RepoRoot, c.Path)
		var doc codexHookDoc
		if !parseJSONC(raw, &doc) {
			continue
		}
		pd := settingsProjectDir(c.Path)
		walkSettingsHooks(doc.Hooks, nil, func(event, matcher string, h b14Hook) {
			if codexMatcherHonored[event] && matcherHasComma(matcher) && h.Hooks != nil {
				enc, _ := json.Marshal(matcher)
				out = append(out, hit(c.Path, lineOfText(raw, string(enc)), reasonCodexMatcherList))
			}
			if !b15GuardEvents[event] || !isCommandHandler(h) {
				return
			}
			for _, cmd := range []string{anyString(h.Command), anyString(h.CommandWindows)} {
				if cmd == "" {
					continue
				}
				tok, ok := hookScriptToken(cmd, nil, false)
				if !ok {
					continue
				}
				cands, ok := resolveHookScript(tok, pd, true)
				if !ok || !scriptMissing(manifest, cands) {
					continue
				}
				enc, _ := json.Marshal(cmd)
				out = append(out, hit(c.Path, lineOfText(raw, string(enc)), reasonCodexScriptGone))
			}
		})
	}
	return out
}
