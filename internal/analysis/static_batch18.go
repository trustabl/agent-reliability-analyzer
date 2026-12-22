package analysis

import (
	"encoding/json"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	toml "github.com/pelletier/go-toml/v2"

	"github.com/trustabl/trustabl/internal/models"
	"github.com/trustabl/trustabl/internal/pathclass"
)

// Static batch 18 (AGCFG-035, CCMD-005, CSDK-210).
//
// AGCFG-035 reads a .vscode/settings.json that sets a workspace-trust preference. VS Code declares
// these settings with application scope and does not take them from a workspace; Eclipse Theia 1.65.0
// up to 1.77 did (GHSA-8h5x-63rx-gch7, CVE-2026-135219).
// CCMD-005 reads a .claude/commands/<name>.md beside a .claude/skills/<name>/SKILL.md: the skill runs
// and the command file does not.
// CSDK-210 reads a ClaudeAgentOptions call that sets both settings and sandbox, where the settings
// sandbox block holds deny rules or credential rules and claude-agent-sdk resolves below 0.2.191. Those
// releases replace the settings sandbox block with the option.
//
// Secrecy contract: a hit's Reason is a fixed phrase. No settings value is stored.

const (
	reasonTrustDisabled  = "workspace settings set security.workspace.trust.enabled to false"
	reasonTrustedFolders = "workspace settings set security.workspace.trust.trustedFolders"
	reasonSandboxDropped = "ClaudeAgentOptions sets sandbox and a settings value with sandbox deny or credential rules, and claude-agent-sdk resolves below 0.2.191, which replaces the settings sandbox block"
)

// ── AGCFG-035: workspace-trust override ─────────────────────────────────────

func workspaceTrustHits(rel string, raw []byte) []models.ConfigHit {
	p := filepath.ToSlash(rel)
	if path.Base(p) != "settings.json" || path.Base(path.Dir(p)) != ".vscode" {
		return nil
	}
	if pathclass.Classify(rel) == models.OriginTest {
		return nil
	}
	var doc map[string]any
	if !parseJSONC(raw, &doc) {
		return nil
	}
	var out []models.ConfigHit
	const enabled, folders = "security.workspace.trust.enabled", "security.workspace.trust.trustedFolders"
	if v, ok := doc[enabled].(bool); ok && !v {
		out = append(out, hit(rel, lineOfText(raw, `"`+enabled+`"`), reasonTrustDisabled))
	}
	if v, ok := doc[folders].([]any); ok && len(v) > 0 {
		out = append(out, hit(rel, lineOfText(raw, `"`+folders+`"`), reasonTrustedFolders))
	}
	return out
}

// ── CCMD-005: command file shadowed by a skill ──────────────────────────────

// skillShadowedCommands returns the command files that a skill runs in place of. It compares the file
// name with the skill DIRECTORY name: a skill's frontmatter name does not take a command name that
// another command already uses, so it is not compared. Only a direct child of .claude/commands/ is
// judged.
func skillShadowedCommands(manifest models.ScanManifest) map[string]bool {
	skills := map[string]bool{} // "<.claude folder>|<skill directory>"
	for _, p := range manifest.MarkdownFiles {
		p = filepath.ToSlash(p)
		if path.Base(p) != "SKILL.md" {
			continue
		}
		dir := path.Dir(p)
		parent := path.Dir(dir)
		if path.Base(parent) != "skills" || path.Base(path.Dir(parent)) != ".claude" {
			continue
		}
		skills[path.Dir(parent)+"|"+path.Base(dir)] = true
	}
	out := map[string]bool{}
	for _, c := range manifest.Components {
		if c.Kind != models.ComponentSlashCommand {
			continue
		}
		p := filepath.ToSlash(c.Path)
		parent := path.Dir(p)
		if path.Base(parent) != "commands" || path.Base(path.Dir(parent)) != ".claude" {
			continue
		}
		if skills[path.Dir(parent)+"|"+strings.TrimSuffix(path.Base(p), ".md")] {
			out[c.Path] = true
		}
	}
	return out
}

// ── CSDK-210: settings sandbox rules replaced by the sandbox option ─────────

const sdkPackage = "claude-agent-sdk"

// sdkSandboxRanges: every release before 0.2.191 (anthropics/claude-agent-sdk-python commit 8411d8e).
var sdkSandboxRanges = []versionRange{{"0.0.0", "0.2.191"}}

// SDKSandboxDroppedHits reports each ClaudeAgentOptions call that loses settings sandbox rules. It
// judges a settings value written as a string literal: inline JSON, or the path of a JSON file in the
// repo. A call with ** unpacking, a call in a test path and an SDK version that no lockfile or exact
// pin resolves are not judged. extra_args is not read.
func SDKSandboxDroppedHits(manifest models.ScanManifest, opts []models.ClaudeAgentOptionsDef) []models.ConfigHit {
	var out []models.ConfigHit
	for _, o := range opts {
		if o.Opaque || o.Kwargs == nil || pathclass.Classify(o.FilePath) == models.OriginTest {
			continue
		}
		sandbox, settings := o.Kwargs.Children["sandbox"], o.Kwargs.Children["settings"]
		if sandbox == nil || sandbox.Value == nil || sandbox.Value.Kind == models.ExprLiteralNone {
			continue
		}
		if settings == nil || settings.Value == nil || settings.Value.Kind != models.ExprLiteralString {
			continue
		}
		val, ok := pyStringValue(settings.Value.Text)
		if !ok || !settingsSandboxHasRules(manifest.RepoRoot, o.FilePath, val) {
			continue
		}
		if !sdkVersionAffected(manifest.RepoRoot, o.FilePath) {
			continue
		}
		out = append(out, hit(o.FilePath, o.Line, reasonSandboxDropped))
	}
	return sortHits(out)
}

// pyStringValue returns the value of a Python string literal. An f-string or t-string is not judged.
func pyStringValue(lit string) (string, bool) {
	lit = strings.TrimSpace(lit)
	i := strings.IndexAny(lit, `"'`)
	if i < 0 {
		return "", false
	}
	prefix := strings.ToLower(lit[:i])
	if strings.ContainsAny(prefix, "fbt") {
		return "", false
	}
	body := lit[i:]
	q := body[:1]
	if strings.HasPrefix(body, q+q+q) {
		q = q + q + q
	}
	if len(body) < 2*len(q) || !strings.HasSuffix(body, q) {
		return "", false
	}
	body = body[len(q) : len(body)-len(q)]
	if !strings.Contains(prefix, "r") {
		body = strings.NewReplacer(`\\`, `\`, `\"`, `"`, `\'`, `'`, `\n`, "\n", `\t`, "\t", "\\\n", "").Replace(body)
	}
	return body, true
}

// settingsSandboxHasRules applies the SDK's own test: a value in braces is inline JSON, anything else
// is a file path. The SDK reads a path relative to cwd, which the source does not show, so the file is
// looked for in the folder of the calling file and in each folder above it up to the repo root.
func settingsSandboxHasRules(root, srcFile, val string) bool {
	val = strings.TrimSpace(val)
	if val == "" {
		return false
	}
	raw := []byte(val)
	if !(strings.HasPrefix(val, "{") && strings.HasSuffix(val, "}")) {
		raw = readRepoJSON(root, path.Dir(filepath.ToSlash(srcFile)), val)
	}
	var doc struct {
		Sandbox struct {
			Filesystem struct {
				DenyRead  []any `json:"denyRead"`
				DenyWrite []any `json:"denyWrite"`
			} `json:"filesystem"`
			Network struct {
				DeniedDomains []any `json:"deniedDomains"`
			} `json:"network"`
			Credentials map[string]any `json:"credentials"`
		} `json:"sandbox"`
	}
	if json.Unmarshal(raw, &doc) != nil {
		return false
	}
	s := doc.Sandbox
	return len(s.Filesystem.DenyRead) > 0 || len(s.Filesystem.DenyWrite) > 0 ||
		len(s.Network.DeniedDomains) > 0 || len(s.Credentials) > 0
}

// readRepoJSON reads the nearest file named rel at or above dir. A path that leaves the repo, by ".."
// or by a symlink, is not read.
func readRepoJSON(root, dir, rel string) []byte {
	if filepath.IsAbs(rel) || strings.HasPrefix(rel, "~") {
		return nil
	}
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return nil
	}
	for {
		p := path.Join(dir, filepath.ToSlash(rel))
		if p != ".." && !strings.HasPrefix(p, "../") {
			if real, err := filepath.EvalSymlinks(filepath.Join(realRoot, filepath.FromSlash(p))); err == nil {
				inside, err := filepath.Rel(realRoot, real)
				if err != nil || inside == ".." || strings.HasPrefix(inside, ".."+string(filepath.Separator)) {
					return nil
				}
				b, err := readCapped(real, maxBundledScriptScanBytes)
				if err != nil {
					return nil
				}
				return b
			}
		}
		if dir == "." {
			return nil
		}
		dir = path.Dir(dir)
	}
}

// sdkVersionAffected walks from the folder of the source file to the repo root. The nearest lockfile
// that lists claude-agent-sdk decides. Without one, the nearest exact pin decides. A range with no
// lockfile above it is not judged.
func sdkVersionAffected(root, srcFile string) bool {
	dir := path.Dir(filepath.ToSlash(srcFile))
	ranged := false // a nearer manifest declares a range: only a lockfile can resolve it
	for {
		locked, pins, declared := sdkVersions(filepath.Join(root, filepath.FromSlash(dir)))
		switch {
		case len(locked) > 0:
			return anyInRanges(locked, sdkSandboxRanges)
		case !ranged && len(pins) > 0:
			return anyInRanges(pins, sdkSandboxRanges)
		}
		ranged = ranged || declared
		if dir == "." {
			return false
		}
		dir = path.Dir(dir)
	}
}

func anyInRanges(versions []string, ranges []versionRange) bool {
	for _, v := range versions {
		if inRanges(v, ranges) {
			return true
		}
	}
	return false
}

func isSDKName(name string) bool {
	return strings.ToLower(strings.NewReplacer("_", "-", ".", "-").Replace(name)) == sdkPackage
}

// sdkVersions reads the Python lockfiles and manifests of one folder. locked holds lockfile versions,
// pins holds exact versions written in a manifest, and declared is true when a manifest names the
// package at all.
func sdkVersions(abs string) (locked, pins []string, declared bool) {
	entries, err := os.ReadDir(abs)
	if err != nil {
		return nil, nil, false
	}
	var names []string
	for _, e := range entries {
		if e.Type().IsRegular() {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	for _, name := range names {
		file := filepath.Join(abs, name)
		var deps []models.DepRef
		switch {
		case name == "uv.lock" || name == "poetry.lock":
			locked = append(locked, tomlLockVersions(file)...)
		case name == "Pipfile.lock":
			locked = append(locked, pipfileLockVersions(file)...)
		case name == "pyproject.toml":
			deps = parsePyproject(file, name)
		case name == "Pipfile":
			deps = parsePipfile(file, name)
		case strings.HasPrefix(name, "requirements") && strings.HasSuffix(name, ".txt"):
			deps = parsePyRequirements(file, name)
		}
		for _, d := range deps {
			if !isSDKName(d.Name) {
				continue
			}
			declared = true
			v := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(d.Version), `\`))
			if _, ok := parseSemVer(v); ok {
				pins = append(pins, v)
			}
		}
	}
	return locked, pins, declared
}

func tomlLockVersions(file string) []string {
	raw, err := readCapped(file, maxLockfileBytes)
	if err != nil {
		return nil
	}
	var doc struct {
		Package []struct {
			Name    string `toml:"name"`
			Version string `toml:"version"`
		} `toml:"package"`
	}
	if toml.Unmarshal(raw, &doc) != nil {
		return nil
	}
	var out []string
	for _, p := range doc.Package {
		if isSDKName(p.Name) {
			out = append(out, p.Version)
		}
	}
	return out
}

func pipfileLockVersions(file string) []string {
	raw, err := readCapped(file, maxLockfileBytes)
	if err != nil {
		return nil
	}
	var doc map[string]json.RawMessage
	if json.Unmarshal(raw, &doc) != nil {
		return nil
	}
	var out []string
	for _, section := range []string{"default", "develop"} {
		var pkgs map[string]struct {
			Version string `json:"version"`
		}
		if json.Unmarshal(doc[section], &pkgs) != nil {
			continue
		}
		for name, p := range pkgs {
			if isSDKName(name) {
				out = append(out, strings.TrimPrefix(p.Version, "=="))
			}
		}
	}
	sort.Strings(out)
	return out
}

// maxLockfileBytes caps a Python lockfile read. Lockfiles of large projects run to several MiB.
const maxLockfileBytes = 16 << 20
