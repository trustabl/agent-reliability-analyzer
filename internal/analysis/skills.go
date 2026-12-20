package analysis

import (
	"bytes"
	"github.com/trustabl/trustabl/internal/pathclass"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/trustabl/trustabl/internal/models"
)

type skillFrontmatter struct {
	Name                   string         `yaml:"name"`
	Description            string         `yaml:"description"`
	AllowedTools           stringOrList   `yaml:"allowed-tools"`
	DisallowedTools        stringOrList   `yaml:"disallowed-tools"`
	ArgumentHint           argumentHint   `yaml:"argument-hint"`
	DisableModelInvocation lenientBool    `yaml:"disable-model-invocation"`
	UserInvocable          lenientOptBool `yaml:"user-invocable"`
	Context                string         `yaml:"context"`
	Agent                  string         `yaml:"agent"`
	Hooks                  yaml.Node      `yaml:"hooks"`
}

// DiscoverSkills parses every SKILL.md in the manifest's markdown files. A skill
// is identified by basename (SKILL.md) at any depth — covering .claude/skills/,
// ~/.claude/skills/ layouts, plugin skills/ dirs, and nested monorepo skills.
// Files without frontmatter or without a name are skipped. The markdown body is
// audited for body facts (dynamic-context shell execution, external URLs,
// injection markers); see parseSkillBody.
func DiscoverSkills(manifest models.ScanManifest) []models.SkillDef {
	var out []models.SkillDef
	for _, p := range manifest.MarkdownFiles {
		if filepath.Base(p) != "SKILL.md" {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(manifest.RepoRoot, p))
		if err != nil {
			continue
		}
		fm, body, startLine, endLine, ok := extractFrontmatterAndBody(raw)
		if !ok {
			continue
		}
		var parsed skillFrontmatter
		if err := yaml.Unmarshal(fm, &parsed); err != nil {
			continue
		}
		if parsed.Name == "" {
			continue
		}
		tokens := splitToolsTokens([]string(parsed.AllowedTools))
		dynExec, hasShellExec, urls, markers, hasCredLiteral, hasDynamicArgs, skillRefs := parseSkillBody(string(body))
		out = append(out, models.SkillDef{
			Name:                       parsed.Name,
			Description:                parsed.Description,
			AllowedTools:               tokens,
			ToolGrants:                 parseToolGrants(tokens),
			DisallowedTools:            splitToolsTokens([]string(parsed.DisallowedTools)),
			ArgumentHint:               string(parsed.ArgumentHint),
			DisableModelInvocation:     bool(parsed.DisableModelInvocation),
			UserInvocable:              parsed.UserInvocable.ptr(),
			Context:                    parsed.Context,
			Agent:                      parsed.Agent,
			HasHooks:                   parsed.Hooks.Kind == yaml.MappingNode && len(parsed.Hooks.Content) > 0,
			DynamicExecCommands:        dynExec,
			HasShellExec:               hasShellExec,
			ExternalURLs:               urls,
			InjectionMarkers:           markers,
			HasCredentialLiteral:       hasCredLiteral,
			HasDynamicArgs:             hasDynamicArgs,
			ReferencesSkills:           skillRefs,
			BundledFiles:               bundledFiles(manifest.RepoRoot, p),
			BodyUnpinnedInstall:        bodyUnpinnedInstall(string(body)),
			BodyDownloadExecUnverified: bodyDownloadExecUnverified(string(body)),
			CharsetHazard:              charsetHazard(raw, false),
			Body:                       string(body),
			Location:                   models.Location{FilePath: p, Line: startLine, EndLine: endLine},
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].FilePath < out[j].FilePath })
	return out
}

var (
	// skillInlineExecRe matches the inline dynamic-context form !`cmd`. Claude
	// Code only recognizes it when the ! is at line start or immediately after
	// whitespace (so KEY=!`cmd` stays literal text, never executed); the
	// (?:^|[ \t]) prefix mirrors that grammar. Group 1 is the command, captured
	// up to the closing backtick on the same line.
	skillInlineExecRe = regexp.MustCompile("(?m)(?:^|[ \\t])!`([^`\\n]+)`")
	// skillExternalURLRe matches http(s) URLs in the body, stopping at
	// whitespace or common closing/markdown punctuation.
	skillExternalURLRe = regexp.MustCompile(`https?://[^\s)>\]"'` + "`" + `]+`)
	// skillInjectionPhraseRe matches instruction-override phrasing characteristic
	// of prompt-injection payloads ("ignore the previous instructions", etc.).
	skillInjectionPhraseRe = regexp.MustCompile(`(?i)(?:ignore|disregard|forget)\s+(?:all\s+|any\s+)?(?:the\s+)?(?:previous|prior|earlier|above)\s+(?:instructions?|prompts?|context|messages?)`)
	// skillBase64BlobRe matches a long unbroken base64 run — a common carrier for
	// obfuscated injected instructions. The 160-char floor keeps ordinary hashes,
	// tokens, and short data URIs from tripping this (low-confidence) signal.
	skillBase64BlobRe = regexp.MustCompile(`[A-Za-z0-9+/]{160,}={0,2}`)
	// skillShellFenceRe matches an ordinary ```bash or ```sh fenced code block
	// (model-invocation time shell, distinct from the pre-model ```! exec fence).
	skillShellFenceRe = regexp.MustCompile("(?m)^```(?:bash|sh)(?:\\s|$)")
	// skillShellInlineRe matches subshell syntax and common shell-invocation
	// patterns in non-fenced body text.
	skillShellInlineRe = regexp.MustCompile(`\$\(|\bsubprocess\b|\bos\.system\b`)
	// skillCredentialLiteralRe matches hardcoded secret VALUES committed in the
	// SKILL.md body itself (not bundled scripts). Mirrors bundledSecretLiteralRe
	// for the body surface.
	skillCredentialLiteralRe = regexp.MustCompile(
		`AKIA[0-9A-Z]{16}` + // AWS access key id
			`|ghp_[0-9A-Za-z]{36}` + // GitHub personal access token (classic)
			`|github_pat_[0-9A-Za-z_]{82}` + // GitHub fine-grained PAT
			`|xox[baprs]-[0-9A-Za-z-]{10,72}` + // Slack token
			`|sk-[A-Za-z0-9]{40,}` + // OpenAI-style secret key
			`|AIza[0-9A-Za-z_-]{35}` + // Google API key
			`|-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`) // private-key block header
	// skillDynamicArgsRe matches $ARGUMENTS (the Claude Code user-text
	// placeholder) and common template-interpolation patterns.
	skillDynamicArgsRe = regexp.MustCompile(`\$ARGUMENTS|\{\{[^}]+\}\}|\$INPUT\b|\$USER_INPUT\b`)
	// skillChainRefRe matches references to other skill invocations in the body.
	// Group 1 captures the skill name from /skill <name> or skill: <name>.
	skillChainRefRe = regexp.MustCompile(`(?i)/skill\s+(\S+)`)
)

// zeroWidthChars are invisible code points used to smuggle injected instructions
// past human review: zero-width space, zero-width non-joiner, zero-width joiner,
// and the byte-order mark.
const zeroWidthChars = "\u200b\u200c\u200d\ufeff"

// hasUnicodeTagsBlock reports whether s contains a Unicode Tags-block code point
// (U+E0000\u2013U+E007F). Each ASCII character has an invisible Tags equivalent, so
// this block is the carrier for "ASCII smuggling": instructions rendered
// invisibly to a human reviewer but read verbatim by the model.
func hasUnicodeTagsBlock(s string) bool {
	for _, r := range s {
		if r >= 0xE0000 && r <= 0xE007F {
			return true
		}
	}
	return false
}

// hasBidiControl reports whether s contains a bidirectional-override control
// (U+202A\u2013U+202E or U+2066\u2013U+2069). These reorder displayed text without
// changing its logical order \u2014 the Trojan-Source technique for hiding the real
// content of a line from review.
func hasBidiControl(s string) bool {
	for _, r := range s {
		if (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) {
			return true
		}
	}
	return false
}

// parseSkillBody extracts security-relevant facts from the markdown body of a
// SKILL.md (everything below the frontmatter). Output is deterministic: commands,
// URLs, and skill refs are returned in first-seen order with duplicates removed;
// markers are fixed symbolic tokens. See models.SkillDef for field semantics.
func parseSkillBody(body string) (dynExec []string, hasShellExec bool, urls []string, markers []string, hasCredLiteral, hasDynamicArgs bool, skillRefs []string) {
	// Fenced ```! blocks: every non-blank line until the closing fence is a
	// pre-model shell command. Scanned first, so a multi-line block is captured
	// ahead of the inline pass.
	inExecFence := false
	for _, line := range strings.Split(body, "\n") {
		trimmed := strings.TrimSpace(line)
		switch {
		case inExecFence && strings.HasPrefix(trimmed, "```"):
			inExecFence = false
		case inExecFence:
			if trimmed != "" {
				dynExec = append(dynExec, trimmed)
			}
		case strings.HasPrefix(trimmed, "```!"):
			inExecFence = true
		}
	}
	// Inline !`cmd` form.
	for _, m := range skillInlineExecRe.FindAllStringSubmatch(body, -1) {
		dynExec = append(dynExec, strings.TrimSpace(m[1]))
	}
	hasShellExec = skillShellFenceRe.MatchString(body) || skillShellInlineRe.MatchString(body)
	urls = skillExternalURLRe.FindAllString(body, -1)
	if skillInjectionPhraseRe.MatchString(body) {
		markers = append(markers, "instruction-override-phrase")
	}
	if strings.ContainsAny(body, zeroWidthChars) {
		markers = append(markers, "zero-width-characters")
	}
	if hasUnicodeTagsBlock(body) {
		markers = append(markers, "unicode-tags-smuggling")
	}
	if hasBidiControl(body) {
		markers = append(markers, "bidi-control-characters")
	}
	if skillBase64BlobRe.MatchString(body) {
		markers = append(markers, "long-base64-blob")
	}
	hasCredLiteral = skillCredentialLiteralRe.MatchString(body)
	hasDynamicArgs = skillDynamicArgsRe.MatchString(body)
	for _, m := range skillChainRefRe.FindAllStringSubmatch(body, -1) {
		skillRefs = append(skillRefs, m[1])
	}
	return dedupeStrings(dynExec), hasShellExec, dedupeStrings(urls), markers, hasCredLiteral, hasDynamicArgs, dedupeStrings(skillRefs)
}

// dedupeStrings returns in with duplicates removed, preserving first-seen order.
// Returns nil for an empty result so SkillDef slice fields stay omitempty-clean.
func dedupeStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// maxBundledScriptScanBytes caps how much of a bundled script is read for
// content facts. Scripts are small; the cap bounds the read so a pathologically
// large file cannot blow up discovery.
const maxBundledScriptScanBytes = 1 << 20 // 1 MiB

var (
	// bundledCommentRe matches a shell/python `#` line comment (from the first
	// `#` to end of line). The "script does X" facts (egress / secret read) are
	// matched against comment-stripped content so a word like `curl` or
	// `credentials` mentioned only in a comment is not read as a real call.
	bundledCommentRe = regexp.MustCompile(`(?m)#.*$`)
	// bundledEgressRe matches a network-egress invocation in a bundled shell
	// script (curl / wget / nc / ...). Mirrors the dynamic-exec egress check. In
	// a shell script every word can be a command, so a bare word match is used.
	bundledEgressRe = regexp.MustCompile(`(?i)\b(?:curl|wget|nc|ncat|telnet|scp|sftp|rsync)\b`)
	// bundledEgressCmdRe matches the same tools in a non-shell script (Python,
	// JavaScript, Ruby, ...) only where they are a shell command: the first word
	// of a string or backtick span (`"curl ...`, `["wget", url]`, `` `nc -l` ``,
	// `spawn("nc", ...)`), or a word after a shell separator or `$(` inside one
	// (`"echo x | nc host 80"`). The tool name must end at a space, a quote or
	// the line end, so an identifier is never a command: a minified `nc(` or
	// `a||nc(b)`, or a Python `nc = 3`, does not match.
	bundledEgressCmdRe = regexp.MustCompile("(?im)(?:[\"'`]\\s*(?:sudo\\s+)?|[|;&]\\s*|\\$\\(\\s*)(?:curl|wget|nc|ncat|telnet|scp|sftp|rsync)(?:\\.exe)?(?:[\\s\"'`]|$)")
	// bundledSecretRe matches a credential/secret read in a bundled script.
	bundledSecretRe = regexp.MustCompile(`(?i)gh\s+auth|printenv|\$(?:AWS|GH|GITHUB|OPENAI|ANTHROPIC|HF|NPM|SLACK|GOOGLE|GCP|AZURE)[A-Z0-9_]*|\bid_rsa\b|\bcredentials\b|\.aws/|\.ssh/|\.netrc\b|access[_-]?key|secret[_-]?key|api[_-]?key`)
	// bundledSecretLiteralRe matches a hardcoded secret VALUE committed in a
	// bundled file: distinctive provider token prefixes and private-key headers,
	// chosen for near-zero false positives (format/context, not entropy). Unlike
	// bundledSecretRe — which flags a script that READS a secret — this flags a
	// credential checked into the skill itself.
	bundledSecretLiteralRe = regexp.MustCompile(
		`AKIA[0-9A-Z]{16}` + // AWS access key id
			`|ghp_[0-9A-Za-z]{36}` + // GitHub personal access token (classic)
			`|github_pat_[0-9A-Za-z_]{82}` + // GitHub fine-grained PAT
			`|xox[baprs]-[0-9A-Za-z-]{10,72}` + // Slack token
			`|sk-[A-Za-z0-9]{40,}` + // OpenAI-style secret key
			`|AIza[0-9A-Za-z_-]{35}` + // Google API key
			`|-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`) // private-key block header
)

// readCapped reads up to maxBytes from path. A read error yields no content, so
// the file is simply left un-scanned (no fact stamped) rather than failing the
// whole skill's discovery.
func readCapped(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, maxBytes))
}

// skillAssetDirs are the conventional subdirectories a skill ships its bundled
// files in. They bound the walk when a SKILL.md sits at the scan root, where
// filepath.Dir yields "." and walking it would mean walking the whole repository.
// `scripts`/`bin`/`tools` hold code the skill can execute; `references`/`assets`
// hold text that can still carry a committed secret literal.
var skillAssetDirs = []string{"scripts", "bin", "tools", "references", "assets"}

// bundledFiles inventories the non-SKILL.md files shipped alongside a skill, by
// walking the skill's own directory (filepath.Dir of the SKILL.md path) under
// repoRoot. Any SKILL.md (the entrypoint, or a nested skill's) is skipped. Paths
// are repo-relative and slash-separated; the result is sorted for determinism.
//
// A SKILL.md at the scan root has no bounded skill directory: walking "." would
// attribute every file in the repository to this one skill. Rather than skip
// bundled analysis entirely — which silently dropped the CSKILL-010/011
// bundled-script findings whenever a user scanned a single skill directory
// directly, and *improved* that skill's score — the walk falls back to the
// conventional asset subdirectories in skillAssetDirs. That keeps the walk
// bounded while making the common single-skill scan behave like a nested one.
func bundledFiles(repoRoot, skillPath string) []models.BundledFile {
	var roots []string
	if dir := filepath.Dir(skillPath); dir == "." || dir == "" {
		for _, d := range skillAssetDirs {
			if fi, err := os.Stat(filepath.Join(repoRoot, d)); err == nil && fi.IsDir() {
				roots = append(roots, d)
			}
		}
	} else {
		roots = []string{dir}
	}
	var out []models.BundledFile
	for _, root := range roots {
		_ = filepath.WalkDir(filepath.Join(repoRoot, root), func(abs string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || d.Name() == "SKILL.md" {
				return nil
			}
			rel, rerr := filepath.Rel(repoRoot, abs)
			if rerr != nil {
				return nil
			}
			bf := models.BundledFile{Path: filepath.ToSlash(rel), Kind: classifyBundledFile(d.Name())}
			isTest := pathclass.Classify(bf.Path) == models.OriginTest
			if !isTest {
				head, _ := readCapped(abs, opaqueHeadBytes)
				bf.Opaque = opaqueKind(d.Name(), head)
			}
			// Content-scan every non-binary bundled file: a skill can run its scripts
			// (egress / secret reads), and any text file can carry a committed secret
			// literal — both surfaces that scanning SKILL.md alone misses.
			if bf.Kind != "binary" {
				if content, rerr := readCapped(abs, maxBundledScriptScanBytes); rerr == nil {
					// A committed secret literal counts even inside a comment, so scan raw.
					bf.HasHardcodedSecret = bundledSecretLiteralRe.Match(content)
					if !isTest {
						bf.CharsetHazard = bundledCharsetHazard(d.Name(), content)
					}
					if bf.Kind == "script" && !isVendoredOrMinified(bf.Path, content) {
						// Egress / secret-read describe executed behavior, so strip `#`
						// line comments first: `# never curl secrets` is not a real call.
						// A vendored or minified library is not the skill's own script:
						// its identifiers (`nc(`) and option names (`credentials:`) are
						// not commands or secret reads, so it is not judged for these.
						code := bundledCommentRe.ReplaceAll(content, nil)
						bf.HasNetworkEgress = bundledScriptEgress(d.Name(), code)
						bf.ReadsSecrets = bundledSecretRe.Match(code)
						if !isTest {
							scriptFacts(&bf, d.Name(), content)
						}
					}
				}
			}
			out = append(out, bf)
			return nil
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

// shellScriptExts are the bundled-script extensions whose every line is a shell
// command, so a tool name is judged as a word, not only inside a string.
var shellScriptExts = map[string]bool{
	".sh": true, ".bash": true, ".zsh": true, ".fish": true, ".ps1": true, ".bat": true, ".cmd": true,
}

// bundledScriptEgress reports whether a bundled script's comment-stripped code
// runs a network tool. A shell script matches on the tool word; any other
// script matches only where the tool is a shell command (bundledEgressCmdRe).
func bundledScriptEgress(name string, code []byte) bool {
	if shellScriptExts[strings.ToLower(filepath.Ext(name))] {
		return bundledEgressRe.Match(code)
	}
	return bundledEgressCmdRe.Match(code)
}

// vendoredDirs are path segments that hold third-party code a skill ships
// rather than writes: package-manager output and vendored copies.
var vendoredDirs = map[string]bool{
	"node_modules": true, "bower_components": true, "vendor": true, "vendors": true,
	"third_party": true, "third-party": true, "thirdparty": true,
}

const (
	// minifiedMinBytes is the smallest JavaScript file judged by its line shape.
	// A short script with one long line is still the author's own code.
	minifiedMinBytes = 4 << 10
	// minifiedAvgLineBytes is the average line length above which a JavaScript
	// file reads as minified or bundled; hand-written code stays far below it.
	minifiedAvgLineBytes = 300
)

// isVendoredOrMinified reports whether a bundled file is third-party library
// code rather than the skill's own script: a file under a vendored directory,
// a `.min.` / `.bundle.` JavaScript file, or a JavaScript file whose lines are
// so long on average that it can only be minified or bundled output. The line
// shape test is for the JavaScript family only, so a shell or Python script
// cannot opt out of judgement by adding one long line, and it ignores comments.
func isVendoredOrMinified(relPath string, content []byte) bool {
	segs := strings.Split(strings.ToLower(relPath), "/")
	for _, seg := range segs[:len(segs)-1] {
		if vendoredDirs[seg] {
			return true
		}
	}
	name := segs[len(segs)-1]
	switch filepath.Ext(name) {
	case ".js", ".mjs", ".cjs":
	default:
		return false
	}
	if strings.Contains(name, ".min.") || strings.Contains(name, ".bundle.") {
		return true
	}
	// Comments do not count towards the shape, so padding a script with one long
	// comment line does not make it read as minified.
	content = stripScriptComments(name, content)
	if len(content) < minifiedMinBytes {
		return false
	}
	lines := bytes.Count(content, []byte{'\n'}) + 1
	return len(content)/lines > minifiedAvgLineBytes
}

// classifyBundledFile buckets a bundled file by extension. "script" is the
// security-relevant bucket: code a skill can execute via bash. Classification is
// extension-only (no content sniffing), so an extension-less script reads as
// "resource" — a known v1 gap.
func classifyBundledFile(name string) string {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".sh", ".bash", ".zsh", ".fish", ".py", ".js", ".mjs", ".cjs",
		".ts", ".rb", ".pl", ".php", ".ps1", ".bat", ".cmd", ".lua", ".r":
		return "script"
	case ".md", ".markdown":
		return "markdown"
	case ".exe", ".dll", ".so", ".dylib", ".bin", ".wasm", ".node",
		".o", ".a", ".class", ".pyc":
		return "binary"
	default:
		return "resource"
	}
}
