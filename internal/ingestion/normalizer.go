package ingestion

import (
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/trustabl/trustabl/internal/models"
)

// Recon is the recon-step entrypoint. It walks the source tree (cheap, no AST)
// and returns a typed RepoProfile capturing languages, SDK deps, and the
// existing ScanManifest.
// onFile, when non-nil, is invoked once per file the recon pass touches — both
// as the tree is walked and as file bodies are read during component discovery.
// It is a progress hook only; it must not influence the returned profile.
func Recon(src *Source, onFile func(string)) (models.RepoProfile, error) {
	manifest, err := Normalize(src, onFile)
	if err != nil {
		return models.RepoProfile{}, err
	}
	langs := languagesFromManifest(manifest)
	sdks := detectSDKDeps(src.RootPath)
	return models.RepoProfile{
		Languages:                     langs,
		SDKDeps:                       sdks,
		ObsDeps:                       detectObsDeps(src.RootPath),
		OtelLabelsDeclaredIn:          detectOtelLabelsDeps(src.RootPath),
		OtelInstrumentationDeclaredIn: detectOtelInstrumentationDeps(src.RootPath),
		Manifest:                      manifest,
	}, nil
}

// obsDepNeedles maps a manifest substring to the observability vendor it
// declares. Patterns are lowercase; manifest text is lowercased before matching.
// Kept separate from detectSDKDeps' needles on purpose — see the ObsDep doc
// comment for why these must not become SDKDeps. A pattern in
// obsDepWholeNames matches only as a complete package name.
var obsDepNeedles = []struct {
	Vendor  models.ObservabilityVendor
	Pattern string
}{
	{models.VendorOTel, "opentelemetry"},
	{models.VendorOTel, "@opentelemetry/"},
	{models.VendorOpenLLMetry, "traceloop-sdk"},
	{models.VendorOpenLLMetry, "@traceloop/"},
	{models.VendorOpenInference, "openinference"},
	{models.VendorOpenInference, "arize-phoenix"},
	{models.VendorLangfuse, "langfuse"},
	{models.VendorLangSmith, "langsmith"},
	{models.VendorLogfire, "logfire"},
	{models.VendorBraintrust, "braintrust"},
	{models.VendorWeave, "weave"},
	{models.VendorAgentOps, "agentops"},
	{models.VendorMLflow, "mlflow"},
	{models.VendorDatadogLLMObs, "ddtrace"},
	{models.VendorOpik, "opik"},
	{models.VendorLangWatch, "langwatch"},
	// Helicone is deliberately absent: it is a provider base-URL override, not
	// an importable package, so no AST pass can ever produce a code signal for
	// it (see DiscoverObservability). Declaring the dep here without any way
	// to observe it being wired would permanently misfire OBS-005 ("declared
	// but never wired") on every real Helicone user with no way to clear it.
	// Deferred until the base-URL-literal detection is implemented.
}

// obsDepWholeNames are the needles of vendors that ship other packages whose
// names contain the needle. LangWatch's agent-testing library,
// langwatch-scenario (PyPI) and @langwatch/scenario (npm), is not its tracing SDK.
var obsDepWholeNames = map[string]bool{"langwatch": true}

// obsDepManifests are the fixed-name root manifests the needle scan reads.
var obsDepManifests = []string{
	"pyproject.toml", "requirements.txt", "Pipfile", "poetry.lock", "package.json",
}

// detectObsDeps scans the root dependency manifests for declared observability
// packages. Recon-only: a declared dep is a PRE-FILTER for the AST pass, never
// evidence on its own — repo_has_observability is satisfied by code signals.
func detectObsDeps(root string) []models.ObsDep {
	seen := make(map[string]bool)
	var out []models.ObsDep
	for _, mfile := range obsDepManifests {
		text, ok := readRootManifestLower(root, mfile)
		if !ok {
			continue
		}
		for _, n := range obsDepNeedles {
			whole := obsDepWholeNames[n.Pattern]
			if whole && !containsPackageName(text, n.Pattern) ||
				!whole && !strings.Contains(text, n.Pattern) {
				continue
			}
			key := string(n.Vendor) + "@" + mfile
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, models.ObsDep{Vendor: n.Vendor, Source: mfile, Confidence: 0.9})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Vendor != out[j].Vendor {
			return out[i].Vendor < out[j].Vendor
		}
		return out[i].Source < out[j].Source
	})
	return out
}

// containsPackageName reports whether name occurs in text as a complete package
// name: not preceded or followed by a character that can be part of one, so
// "langwatch==1.4.0" and "\"langwatch\":" match but "langwatch-scenario" and
// "@langwatch/scenario" do not.
func containsPackageName(text, name string) bool {
	for i := 0; ; {
		j := strings.Index(text[i:], name)
		if j < 0 {
			return false
		}
		start, end := i+j, i+j+len(name)
		if (start == 0 || !isPackageNameByte(text[start-1])) &&
			(end == len(text) || !isPackageNameByte(text[end])) {
			return true
		}
		i = start + 1
	}
}

func isPackageNameByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' ||
		c == '-' || c == '_' || c == '.' || c == '@' || c == '/'
}

// readRootManifestLower reads one fixed-name root manifest and lowercases it
// for needle matching. Size-capped before reading: these fixed root paths
// bypass the manifest walk's gate, so a hostile multi-GiB manifest would
// otherwise be slurped into memory.
func readRootManifestLower(root, mfile string) (string, bool) {
	path := filepath.Join(root, mfile)
	fi, serr := os.Stat(path)
	if serr != nil || fi.IsDir() || fi.Size() > maxScannedFileBytes {
		return "", false
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", false
	}
	return strings.ToLower(string(b)), true
}

// otelLabelsDepNeedles are the names agent-reliability-otel-labels is declared
// under: the PyPI distribution and its normalized underscore spelling. The npm
// package, @trustabl/agent-reliability-otel-labels, contains the first needle.
// Lowercase; manifest text is lowercased before matching.
//
// Kept out of obsDepNeedles on purpose. The library only labels spans that
// something else already emits, so counting it as an observability vendor
// would let it satisfy its own prerequisite and would make OBS-005 fire on a
// repo that declares nothing but this library.
var otelLabelsDepNeedles = []string{"agent-reliability-otel-labels", "agent_reliability_otel_labels"}

// detectOtelLabelsDeps returns the root manifests that declare
// agent-reliability-otel-labels, sorted. A lock file counts: unlike the
// OpenTelemetry packages, no observability package pulls the library in
// transitively, so an entry there means someone installed it. The one exception
// is agent-reliability-otel-instrumentation, which depends on it: a lock file
// for a repo that uses the instrumentor lists the labels package too, and that
// repo is credited by its instrumentor call (see detectOtelInstrumentationDeps),
// not by this match. go.mod is not read — the
// observability pass does not inspect Go, so a Go declaration could never be
// paired with a code signal.
func detectOtelLabelsDeps(root string) []string {
	var out []string
	for _, mfile := range obsDepManifests {
		text, ok := readRootManifestLower(root, mfile)
		if !ok {
			continue
		}
		for _, n := range otelLabelsDepNeedles {
			if strings.Contains(text, n) {
				out = append(out, mfile)
				break
			}
		}
	}
	sort.Strings(out)
	return out
}

// otelInstrumentationDepNeedles are the names agent-reliability-otel-instrumentation
// is declared under: the PyPI distribution and its normalized underscore
// spelling. Lowercase; manifest text is lowercased before matching.
var otelInstrumentationDepNeedles = []string{"agent-reliability-otel-instrumentation", "agent_reliability_otel_instrumentation"}

// otelInstrumentationManifests are the root files the package can be declared
// in. Python only: the package has no JavaScript binding. requirements*.txt is a
// glob (requirements-dev.txt and the like), so it is expanded per repo.
var otelInstrumentationManifests = []string{
	"pyproject.toml", "requirements.txt", "Pipfile", "Pipfile.lock", "poetry.lock", "uv.lock",
}

// detectOtelInstrumentationDeps returns the root manifests and lock files that
// name agent-reliability-otel-instrumentation, sorted. A lock file counts for
// the same reason as in detectOtelLabelsDeps: no other package depends on it. Only a name match is made here; whether the
// package is credited depends on the repo using OpenAI Agents (see
// rules.PredRepoOtelLabelsInstalled).
func detectOtelInstrumentationDeps(root string) []string {
	files := append([]string(nil), otelInstrumentationManifests...)
	if matches, err := filepath.Glob(filepath.Join(root, "requirements*.txt")); err == nil {
		for _, m := range matches {
			if base := filepath.Base(m); base != "requirements.txt" {
				files = append(files, base)
			}
		}
	}
	var out []string
	for _, mfile := range files {
		text, ok := readRootManifestLower(root, mfile)
		if !ok {
			continue
		}
		for _, n := range otelInstrumentationDepNeedles {
			if strings.Contains(text, n) {
				out = append(out, mfile)
				break
			}
		}
	}
	sort.Strings(out)
	return out
}

func languagesFromManifest(m models.ScanManifest) []models.Language {
	var langs []models.Language
	if len(m.PythonFiles) > 0 {
		langs = append(langs, models.LanguagePython)
	}
	if len(m.TypeScriptFiles) > 0 {
		langs = append(langs, models.LanguageTypeScript)
	}
	if len(m.JavaScriptFiles) > 0 {
		langs = append(langs, models.LanguageJavaScript)
	}
	if len(m.GoFiles) > 0 {
		langs = append(langs, models.LanguageGo)
	}
	if len(m.CSharpFiles) > 0 {
		langs = append(langs, models.LanguageCSharp)
	}
	if len(m.PHPFiles) > 0 {
		langs = append(langs, models.LanguagePHP)
	}
	if len(m.RustFiles) > 0 {
		langs = append(langs, models.LanguageRust)
	}
	return langs
}

// depManifestLanguages maps a fixed-name root dependency manifest to the
// language whose packages it declares. package.json is a best guess — it
// could be plain JavaScript.
var depManifestLanguages = map[string]models.Language{
	"pyproject.toml":   models.LanguagePython,
	"requirements.txt": models.LanguagePython,
	"Pipfile":          models.LanguagePython,
	"poetry.lock":      models.LanguagePython,
	"package.json":     models.LanguageTypeScript,
	"go.mod":           models.LanguageGo,
}

// ManifestLanguage returns the language a root dependency manifest declares
// packages for, and false for a manifest this table does not know.
func ManifestLanguage(name string) (models.Language, bool) {
	lang, ok := depManifestLanguages[name]
	return lang, ok
}

// detectSDKDeps scans pyproject.toml / requirements.txt / Pipfile / poetry.lock /
// package.json for known SDK package names.
func detectSDKDeps(root string) []models.SDKDep {
	type needle struct {
		Name      string
		Pattern   string
		Manifests []string
	}
	needles := []needle{
		// NOTE: "claude-agent-sdk" is a literal substring of the TS package id
		// "@anthropic-ai/claude-agent-sdk". Keep this needle's Manifests list
		// restricted to Python manifests ONLY (pyproject.toml, requirements.txt,
		// Pipfile, poetry.lock). Adding "package.json" here would cause every
		// TS-only Claude SDK repo to spuriously emit a Python "claude-agent-sdk"
		// SDKDep via substring match against the TS needle's text below.
		{Name: "claude-agent-sdk", Pattern: "claude-agent-sdk",
			Manifests: []string{"pyproject.toml", "requirements.txt", "Pipfile", "poetry.lock"}},
		{Name: "claude-agent-sdk", Pattern: "claude_agent_sdk",
			Manifests: []string{"pyproject.toml", "requirements.txt", "Pipfile", "poetry.lock"}},
		{Name: "openai-agents", Pattern: "openai-agents",
			Manifests: []string{"pyproject.toml", "requirements.txt", "Pipfile", "poetry.lock"}},
		{Name: "openai-agents", Pattern: "@openai/agents",
			Manifests: []string{"package.json"}},
		{Name: "google-adk", Pattern: "google-adk",
			Manifests: []string{"pyproject.toml", "requirements.txt", "Pipfile", "poetry.lock"}},
		// TS Claude SDK — restrict to package.json. See the comment above for
		// why this MUST NOT be combined with the Python "claude-agent-sdk" needle.
		{Name: "claude-agent-sdk", Pattern: "@anthropic-ai/claude-agent-sdk",
			Manifests: []string{"package.json"}},
		{Name: "google-adk", Pattern: "@google/adk",
			Manifests: []string{"package.json"}},
		// Google ADK for Go. Recon-only, like nvidia-nat below: there is no Go
		// ADK discovery pass, so this name is deliberately NOT in
		// scanner.depNameToSDK (a mapped name would emit a permanent false
		// META-002). forge maps it to the google_adk category to select the Go
		// runtime-tracing recipe.
		{Name: "google-adk-go", Pattern: "google.golang.org/adk",
			Manifests: []string{"go.mod"}},
		// MCP TypeScript SDK. The package id is unambiguous (no Python-substring
		// hazard), so it scans package.json only. Drives the "declared but
		// unused" drift signal; actual pack loading is driven by SDKMCP from
		// discovery, not this needle.
		{Name: "mcp", Pattern: "@modelcontextprotocol/sdk",
			Manifests: []string{"package.json"}},
		// MCP Go SDKs: the official go-sdk plus the most-adopted community SDKs
		// (mark3labs/mcp-go, metoro-io/mcp-golang). go.mod only — these module
		// paths are unambiguous. Drift signal only; pack loading is driven by
		// SDKMCP from discovery (the import-gated Go MCP tool walk), not this scan.
		{Name: "mcp", Pattern: "github.com/modelcontextprotocol/go-sdk",
			Manifests: []string{"go.mod"}},
		{Name: "mcp", Pattern: "github.com/mark3labs/mcp-go",
			Manifests: []string{"go.mod"}},
		{Name: "mcp", Pattern: "github.com/metoro-io/mcp-golang",
			Manifests: []string{"go.mod"}},
		// MCP C#/.NET SDK (the official ModelContextProtocol NuGet package +
		// sub-packages). Scanned in Central Package Management's
		// Directory.Packages.props and legacy packages.config (fixed-name root
		// manifests). The common per-project *.csproj has a variable filename the
		// fixed-name dep scan can't reach, so this needle is best-effort — drift
		// signal only; pack loading is driven by SDKMCP from discovery (the
		// [McpServerTool] attribute walk), not this scan. Pattern is lowercase to
		// match the lowercased manifest text.
		{Name: "mcp", Pattern: "modelcontextprotocol",
			Manifests: []string{"Directory.Packages.props", "packages.config"}},
		// MCP PHP SDKs: the official mcp/sdk and the community php-mcp/server,
		// declared in composer.json `require`. Patterns are lowercase to match the
		// lowercased manifest text. Drift signal only; pack loading is driven by
		// SDKMCP from discovery (the #[McpTool] attribute walk).
		{Name: "mcp", Pattern: "mcp/sdk",
			Manifests: []string{"composer.json"}},
		{Name: "mcp", Pattern: "php-mcp/server",
			Manifests: []string{"composer.json"}},
		// MCP Rust SDK: the official rmcp crate (modelcontextprotocol/rust-sdk),
		// declared in Cargo.toml / Cargo.lock. Pattern is lowercase to match the
		// lowercased manifest text. Drift signal only; pack loading is driven by
		// SDKMCP from discovery (the #[tool] attribute walk).
		{Name: "mcp", Pattern: "rmcp",
			Manifests: []string{"Cargo.toml", "Cargo.lock"}},
		// LangChain + LangGraph — one ecosystem, one SDK row (SDKLangChain). The
		// "langchain" pattern matches the umbrella plus every langchain-* /
		// @langchain/* distribution (langchain-core, langchain_community,
		// @langchain/langgraph, …); "langgraph" catches the graph runtime when it
		// is pulled in on its own. Both map to Name "langchain". This needle only
		// feeds the declared-vs-used drift signal — pack loading is gated on
		// observed code via deriveSDKsDetected, not on this dependency scan.
		{Name: "langchain", Pattern: "langchain",
			Manifests: []string{"pyproject.toml", "requirements.txt", "Pipfile", "poetry.lock", "package.json"}},
		{Name: "langchain", Pattern: "langgraph",
			Manifests: []string{"pyproject.toml", "requirements.txt", "Pipfile", "poetry.lock", "package.json"}},
		// CrewAI (Python). The "crewai" needle also catches the "crewai-tools"
		// companion package — both map to the one SDKCrewAI row.
		{Name: "crewai", Pattern: "crewai",
			Manifests: []string{"pyproject.toml", "requirements.txt", "Pipfile", "poetry.lock"}},
		// Pydantic AI (Python). MUST be "pydantic-ai" (catches "pydantic-ai-slim"
		// too), NOT the bare "pydantic" — pydantic is a ubiquitous validation dep
		// and would over-match nearly every FastAPI project.
		{Name: "pydantic-ai", Pattern: "pydantic-ai",
			Manifests: []string{"pyproject.toml", "requirements.txt", "Pipfile", "poetry.lock"}},
		// Strands Agents SDK (Python). "strands-agents" also matches the
		// separate strands-agents-tools package, which is only ever installed
		// beside the SDK.
		{Name: "strands-agents", Pattern: "strands-agents",
			Manifests: []string{"pyproject.toml", "requirements.txt", "Pipfile", "poetry.lock"}},
		// Hugging Face smolagents (Python). Drift signal only; SDKSmolagents in
		// SDKsDetected comes from discovery, and no pack ships for it.
		{Name: "smolagents", Pattern: "smolagents",
			Manifests: []string{"pyproject.toml", "requirements.txt", "Pipfile", "poetry.lock"}},
		// AutoGen / AG2 (Python). Two upstream lines: the AG2 fork (pyautogen / ag2)
		// and Microsoft's autogen-agentchat / autogen-core / autogen-ext.
		{Name: "autogen", Pattern: "pyautogen",
			Manifests: []string{"pyproject.toml", "requirements.txt", "Pipfile", "poetry.lock"}},
		{Name: "autogen", Pattern: "autogen-agentchat",
			Manifests: []string{"pyproject.toml", "requirements.txt", "Pipfile", "poetry.lock"}},
		// Vercel AI SDK (TypeScript). The core package is literally named "ai", so
		// the needle is the QUOTED JSON key `"ai"` — it matches the dependency
		// entry, not the substring "ai" inside "@langchain/openai" / "tailwindcss".
		// The @ai-sdk/ provider packages are the unambiguous secondary anchor.
		// Both are drift signals only; pack loading is gated on observed code via
		// deriveSDKsDetected (import gate on 'ai'), never on this dep scan.
		{Name: "vercel-ai", Pattern: "\"ai\"",
			Manifests: []string{"package.json"}},
		{Name: "vercel-ai", Pattern: "@ai-sdk/",
			Manifests: []string{"package.json"}},
		// NVIDIA NeMo Agent Toolkit (Python). The PyPI package is "nvidia-nat";
		// substring matching also covers the bracketed extras the install docs use
		// (nvidia-nat[langchain], …) and any nvidia-nat-* subdistribution. Recon-only
		// today: there is no NeMo discovery pass, so this feeds the declared-dep
		// inventory and nothing else — deliberately NOT wired into
		// scanner.depNameToSDK, which would emit a permanent false META-002.
		{Name: "nvidia-nat", Pattern: "nvidia-nat",
			Manifests: []string{"pyproject.toml", "requirements.txt", "Pipfile", "poetry.lock"}},
	}
	seen := make(map[string]bool)
	var out []models.SDKDep
	for _, n := range needles {
		for _, mfile := range n.Manifests {
			path := filepath.Join(root, mfile)
			// Size-cap before reading: these hardcoded root paths bypass the
			// manifest walk's maxScannedFileBytes gate, so a hostile multi-GiB
			// pyproject.toml/package.json would otherwise be slurped into memory.
			if fi, serr := os.Stat(path); serr != nil || fi.IsDir() || fi.Size() > maxScannedFileBytes {
				continue
			}
			b, err := os.ReadFile(path)
			if err != nil {
				continue
			}
			if strings.Contains(strings.ToLower(string(b)), n.Pattern) {
				key := n.Name + "@" + mfile
				if seen[key] {
					continue
				}
				seen[key] = true
				out = append(out, models.SDKDep{
					Name:       n.Name,
					Source:     mfile,
					Confidence: 0.9,
				})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Source < out[j].Source
	})
	return out
}

// Normalize walks the source tree and produces a ScanManifest. It does NOT
// parse any source language — that's the analysis layer's job. This is the
// cheap pass: "what files are here, what agent components exist, and which
// integrations does the repo declare?"
//
// Skips common noise (.git, .venv, node_modules, __pycache__, dist, build,
// .tox, .mypy_cache, .pytest_cache) and any other dot-prefixed directory,
// EXCEPT .claude/ — that's a real agent-config directory we deliberately
// descend into.
// maxScannedFileBytes caps the size of an individual source file the scan will
// consider. A single multi-gigabyte file (hostile, or a generated blob checked
// into the repo) must not be slurped into memory by a downstream reader and
// OOM the scan. Files over this cap are left out of the manifest entirely, so
// no reader ever opens them. 10 MiB comfortably covers real source files.
const maxScannedFileBytes = 10 << 20

func Normalize(src *Source, onFile func(string)) (models.ScanManifest, error) {
	manifest := models.ScanManifest{
		RepoRoot:    src.RootPath,
		IsRemote:    src.IsRemote,
		RemoteURL:   src.RemoteURL,
		PythonFiles: []string{},
		YAMLFiles:   []string{},
	}

	err := filepath.WalkDir(src.RootPath, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			// GitHub runs only workflows directly under the repo-root
			// .github/workflows, so that is the only part of .github the walk
			// enters; a nested .github (or any other .github subdirectory) is
			// skipped like every other dot-directory.
			if drel, derr := filepath.Rel(src.RootPath, path); derr == nil {
				if skip, handled := githubDirDecision(filepath.ToSlash(drel)); handled {
					if skip {
						return filepath.SkipDir
					}
					return nil
				}
				if skip, handled := devcontainerDirDecision(filepath.ToSlash(drel)); handled {
					if skip {
						return filepath.SkipDir
					}
					return nil
				}
			}
			if shouldSkipDir(d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		// Skip symlinks: following one can read content outside the repo tree
		// (e.g. a link to /etc/passwd or ../../secret), whose bytes are not part
		// of the repo being scanned and could surface in a finding snippet.
		// WalkDir does not descend symlinked directories, but it still yields
		// symlinked files — exclude them here so no downstream reader follows them.
		if d.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		// Cap individual file size so a giant file cannot OOM a downstream reader.
		// Skip the file on a stat error too: the manifest is the sole size gate,
		// so an un-stattable entry must not slip through unbounded.
		if info, ierr := d.Info(); ierr != nil || info.Size() > maxScannedFileBytes {
			return nil
		}
		rel, err := filepath.Rel(src.RootPath, path)
		if err != nil {
			return nil
		}
		// Normalize to forward slashes so manifest paths are platform-stable
		// (matters on Windows; everything downstream sees POSIX separators).
		rel = filepath.ToSlash(rel)

		// Progress: report every file the walk visits.
		if onFile != nil {
			onFile(rel)
		}

		// Classify by extension off the slash-normalized rel, lowercased, so an
		// uppercase extension (Agent.PY, Tool.TS, CLAUDE.MD) on a case-insensitive
		// filesystem (Windows/macOS) is still recognized rather than silently
		// dropped from the manifest. Matching the OS-native `path` here was both
		// case-sensitive and inconsistent with the rel that gets stored.
		lower := strings.ToLower(rel)
		if rel == "CODEOWNERS" || rel == ".github/CODEOWNERS" || rel == "docs/CODEOWNERS" {
			manifest.CodeownersFiles = append(manifest.CodeownersFiles, rel)
		}
		// Only repo-root workflow files are kept from .github/. Everything else
		// directly under it (dependabot.yml, CODEOWNERS, copilot-instructions.md)
		// stays out of the manifest, and workflows stay out of YAMLFiles.
		if strings.HasPrefix(lower, ".github/") {
			if isWorkflowFile(lower) {
				manifest.WorkflowFiles = append(manifest.WorkflowFiles, rel)
			}
			if isCopilotInstructionFile(lower) {
				manifest.GuidanceFiles = append(manifest.GuidanceFiles, rel)
			}
			return nil
		}
		// Windsurf and Devin keep rules under .windsurf/ and .devin/. Only the rules
		// files are recorded; nothing else under those directories enters the manifest.
		if isRootWindsurfDir(lower) {
			if isWindsurfRuleFile(lower) {
				manifest.GuidanceFiles = append(manifest.GuidanceFiles, rel)
			}
			return nil
		}
		if lower == ".windsurfrules" || (strings.HasPrefix(lower, ".cursor/rules/") && strings.HasSuffix(lower, ".mdc")) {
			manifest.GuidanceFiles = append(manifest.GuidanceFiles, rel)
		}
		if lower == "yarn.lock" || strings.HasSuffix(lower, "/yarn.lock") {
			manifest.LockfileFiles = append(manifest.LockfileFiles, rel)
		}
		if isDevcontainerFile(lower) {
			manifest.DevcontainerFiles = append(manifest.DevcontainerFiles, rel)
		}
		if strings.HasPrefix(lower, ".devcontainer/") {
			// Only devcontainer.json is read from this folder; its Dockerfile, compose file and
			// scripts stay out of the other lists, as they did while the folder was skipped.
			return nil
		}
		if isHuskyHookFile(lower) {
			manifest.HuskyFiles = append(manifest.HuskyFiles, rel)
		}
		// AGSRV-001/002 inputs: Spring application properties and the files that can
		// carry an adk or docker run command line.
		if isApplicationPropertiesFile(lower) {
			manifest.PropertiesFiles = append(manifest.PropertiesFiles, rel)
		}
		if isServerScriptFile(lower) {
			manifest.ServerScriptFiles = append(manifest.ServerScriptFiles, rel)
		}
		// Harness config the pre-trust rules read: any ".env" file and the Codex
		// project config. Kept narrow on purpose (pyproject.toml etc. are not).
		if filepath.Base(lower) == ".env" || lower == ".codex/config.toml" || strings.HasSuffix(lower, "/.codex/config.toml") {
			manifest.ConfigFiles = append(manifest.ConfigFiles, rel)
		}
		switch {
		case strings.HasSuffix(lower, ".py"):
			manifest.PythonFiles = append(manifest.PythonFiles, rel)
		case strings.HasSuffix(lower, ".ts"),
			strings.HasSuffix(lower, ".tsx"),
			strings.HasSuffix(lower, ".mts"),
			strings.HasSuffix(lower, ".cts"):
			manifest.TypeScriptFiles = append(manifest.TypeScriptFiles, rel)
		case strings.HasSuffix(lower, ".js"), strings.HasSuffix(lower, ".jsx"),
			strings.HasSuffix(lower, ".mjs"), strings.HasSuffix(lower, ".cjs"):
			manifest.JavaScriptFiles = append(manifest.JavaScriptFiles, rel)
		case strings.HasSuffix(lower, ".go"):
			manifest.GoFiles = append(manifest.GoFiles, rel)
		case strings.HasSuffix(lower, ".cs"):
			manifest.CSharpFiles = append(manifest.CSharpFiles, rel)
		case strings.HasSuffix(lower, ".php"):
			manifest.PHPFiles = append(manifest.PHPFiles, rel)
		case strings.HasSuffix(lower, ".rs"):
			manifest.RustFiles = append(manifest.RustFiles, rel)
		case strings.HasSuffix(lower, ".yaml"), strings.HasSuffix(lower, ".yml"):
			manifest.YAMLFiles = append(manifest.YAMLFiles, rel)
		case strings.HasSuffix(lower, ".json"):
			manifest.JSONFiles = append(manifest.JSONFiles, rel)
		case strings.HasSuffix(lower, ".md"):
			manifest.MarkdownFiles = append(manifest.MarkdownFiles, rel)
		}
		return nil
	})
	if err != nil {
		return manifest, err
	}

	// Sort each manifest file list so the serialized report never depends on the
	// filesystem walk order. WalkDir is lexical today, but the byte-stable-report
	// contract must not silently rest on that — this is the one set of output
	// slices not otherwise sorted before emit.
	for _, fl := range []*[]string{
		&manifest.PythonFiles, &manifest.TypeScriptFiles, &manifest.JavaScriptFiles,
		&manifest.GoFiles, &manifest.CSharpFiles, &manifest.PHPFiles, &manifest.RustFiles,
		&manifest.YAMLFiles, &manifest.JSONFiles, &manifest.MarkdownFiles,
	} {
		sort.Strings(*fl)
	}
	sort.Strings(manifest.ConfigFiles)
	sort.Strings(manifest.WorkflowFiles)
	sort.Strings(manifest.GuidanceFiles)
	sort.Strings(manifest.HuskyFiles)
	sort.Strings(manifest.CodeownersFiles)
	sort.Strings(manifest.LockfileFiles)
	sort.Strings(manifest.DevcontainerFiles)
	sort.Strings(manifest.PropertiesFiles)
	sort.Strings(manifest.ServerScriptFiles)

	manifest.HasClaudeSDKDependency = detectClaudeSDKDependency(src.RootPath)
	manifest.HasOpenShellArtifact = detectOpenShellArtifact(manifest.YAMLFiles, src.RootPath)
	manifest.Components = discoverComponents(src.RootPath, manifest, onFile)
	return manifest, nil
}

// stagedHarnessRoots returns the directories ("" for the repo root, otherwise
// "dir/") that hold a staged OpenCode harness tree: a systemprompt.md and a
// guardrails.md side by side. Either name alone is too common to label, so the
// pair is the signature. The result is sorted, longest root last.
func stagedHarnessRoots(markdown []string) []string {
	seen := map[string]map[string]bool{}
	for _, p := range markdown {
		p = filepath.ToSlash(p)
		i := strings.LastIndex(p, "/")
		dir, base := p[:i+1], strings.ToLower(p[i+1:])
		if base != "systemprompt.md" && base != "guardrails.md" {
			continue
		}
		if seen[dir] == nil {
			seen[dir] = map[string]bool{}
		}
		seen[dir][base] = true
	}
	var roots []string
	for dir, names := range seen {
		if names["systemprompt.md"] && names["guardrails.md"] {
			roots = append(roots, dir)
		}
	}
	sort.Slice(roots, func(i, j int) bool {
		if len(roots[i]) != len(roots[j]) {
			return len(roots[i]) < len(roots[j])
		}
		return roots[i] < roots[j]
	})
	return roots
}

// relativeToHarnessRoot returns p relative to the deepest staged-harness root
// that contains it.
func relativeToHarnessRoot(p string, roots []string) (string, bool) {
	p = filepath.ToSlash(p)
	for i := len(roots) - 1; i >= 0; i-- {
		if strings.HasPrefix(p, roots[i]) {
			return p[len(roots[i]):], true
		}
	}
	return "", false
}

// inOpencodeDir reports whether p sits directly under .opencode/<one of names>/
// at any depth of the repo (monorepos nest projects).
func inOpencodeDir(p string, names ...string) bool {
	parts := strings.Split(strings.ToLower(filepath.ToSlash(p)), "/")
	for i := 0; i+2 < len(parts); i++ {
		if parts[i] != ".opencode" {
			continue
		}
		for _, n := range names {
			if parts[i+1] == n {
				return true
			}
		}
	}
	return false
}

// githubDirDecision decides the walk for a directory whose slash-separated path
// relative to the scan root is rel. handled is false when rel is not under the
// root .github, so the normal dot-directory rules apply.
// devcontainerDirDecision descends into the repo-root .devcontainer folder and its direct
// subfolders, where the dev container spec looks for devcontainer.json. Deeper folders and a
// .devcontainer folder anywhere else are skipped like other dot-directories.
func devcontainerDirDecision(rel string) (skip, handled bool) {
	switch {
	case rel == ".devcontainer":
		return false, true
	case strings.HasPrefix(rel, ".devcontainer/"):
		return strings.Count(rel, "/") > 1, true
	}
	return false, false
}

func githubDirDecision(rel string) (skip, handled bool) {
	switch {
	case rel == ".github" || rel == ".github/workflows" || rel == ".github/instructions":
		return false, true
	case strings.HasPrefix(rel, ".github/instructions/"):
		return false, true
	case strings.HasPrefix(rel, ".github/"):
		return true, true
	}
	return false, false
}

// isWorkflowFile reports whether lower (a lowercased, slash-separated relative
// path) is a *.yml / *.yaml file directly inside .github/workflows.
func isWorkflowFile(lower string) bool {
	rest, ok := strings.CutPrefix(lower, ".github/workflows/")
	if !ok || rest == "" || strings.Contains(rest, "/") {
		return false
	}
	return strings.HasSuffix(rest, ".yml") || strings.HasSuffix(rest, ".yaml")
}

// isCopilotInstructionFile reports whether lower is .github/copilot-instructions.md
// or a *.instructions.md file under .github/instructions.
func isCopilotInstructionFile(lower string) bool {
	if lower == ".github/copilot-instructions.md" {
		return true
	}
	return strings.HasPrefix(lower, ".github/instructions/") && strings.HasSuffix(lower, ".instructions.md")
}

// isRootWindsurfDir reports whether lower sits under the repo-root .windsurf/ or
// .devin/ directory.
func isRootWindsurfDir(lower string) bool {
	return strings.HasPrefix(lower, ".windsurf/") || strings.HasPrefix(lower, ".devin/")
}

// isWindsurfRuleFile reports whether lower is a *.md file under .windsurf/rules/
// or .devin/rules/.
func isWindsurfRuleFile(lower string) bool {
	return (strings.HasPrefix(lower, ".windsurf/rules/") || strings.HasPrefix(lower, ".devin/rules/")) &&
		strings.HasSuffix(lower, ".md")
}

// isHuskyHookFile reports whether lower is a file directly inside a .husky
// directory at any depth. Husky writes its own helper files to .husky/_, which
// is a subdirectory and so never matches.
func isHuskyHookFile(lower string) bool {
	dir, _ := path.Split(lower)
	return strings.HasSuffix(dir, "/.husky/") || dir == ".husky/"
}

// isApplicationPropertiesFile reports whether lower names a Spring application
// properties file (application.properties, application-dev.properties, ...).
func isApplicationPropertiesFile(lower string) bool {
	base := path.Base(lower)
	return strings.HasPrefix(base, "application") && strings.HasSuffix(base, ".properties")
}

// isServerScriptFile reports whether lower names a file that can carry a server
// start command: a Dockerfile, a Makefile or a shell script.
func isServerScriptFile(lower string) bool {
	base := path.Base(lower)
	return strings.HasPrefix(base, "dockerfile") || strings.HasSuffix(base, ".dockerfile") ||
		base == "makefile" || strings.HasSuffix(base, ".sh")
}

// isDevcontainerFile reports whether lower is .devcontainer.json, .devcontainer/devcontainer.json or
// .devcontainer/<folder>/devcontainer.json (the three places the dev container spec reads).
func isDevcontainerFile(lower string) bool {
	if lower == ".devcontainer.json" || lower == ".devcontainer/devcontainer.json" {
		return true
	}
	rest, ok := strings.CutPrefix(lower, ".devcontainer/")
	return ok && strings.HasSuffix(rest, "/devcontainer.json") && strings.Count(rest, "/") == 1
}

func shouldSkipDir(name string) bool {
	switch name {
	case ".git", ".venv", "venv", "node_modules", "__pycache__",
		"dist", "build", ".tox", ".mypy_cache", ".pytest_cache":
		return true
	case ".claude", ".claude-plugin":
		// Agent-config directories — deliberately descend into them
		// (.claude/ holds agents/skills/commands/settings; .claude-plugin/
		// holds plugin.json / marketplace.json).
		return false
	case ".gemini", ".vscode", ".cursor", ".codex", ".amazonq", ".continue":
		// Other harnesses' project config (settings, hooks, MCP, env) that takes
		// effect when the folder is opened — read by the agent_config rules.
		// .amazonq holds Amazon Q Developer's mcp.json (MCPCFG-007).
		return false
	case ".husky":
		// Git hook files (see isHuskyHookFile); read by the script-bypass rule.
		return false
	case ".windsurf", ".devin":
		// Windsurf and Devin rules files (see isWindsurfRuleFile). The walk records
		// only those files; everything else in these directories is left out.
		return false
	case ".agents", ".opencode":
		// Codex keeps project skills under .agents/ and OpenCode keeps plugins and
		// agents under .opencode/. Skipping them hid those files from the scan, so a
		// harness scan read as empty.
		return false
	}
	// Skip other dot-prefixed dirs (build caches, editor metadata, etc.).
	if strings.HasPrefix(name, ".") {
		return true
	}
	return false
}

// detectClaudeSDKDependency: cheap text scan of pyproject.toml / requirements.txt
// for the Anthropic SDK marker. This is intentionally fuzzy — false positives are
// cheaper than false negatives at the manifest stage; detectors will be precise.
//
// NOTE: the needles below are SUBSTRINGS of the TS package id
// "@anthropic-ai/claude-agent-sdk". The candidates list is restricted to
// Python manifests ONLY. Do NOT add package.json here — every TS-only Claude
// SDK repo would spuriously set HasClaudeSDKDependency=true via substring.
func detectClaudeSDKDependency(root string) bool {
	candidates := []string{
		filepath.Join(root, "pyproject.toml"),
		filepath.Join(root, "requirements.txt"),
		filepath.Join(root, "Pipfile"),
		filepath.Join(root, "poetry.lock"),
	}
	needles := []string{
		"claude-agent-sdk",
		"claude_agent_sdk",
		"anthropic-agent",
		"anthropic[agent",
	}
	for _, p := range candidates {
		// Size-cap: these root manifests bypass the walk's size gate (see detectSDKDeps).
		if fi, serr := os.Stat(p); serr != nil || fi.IsDir() || fi.Size() > maxScannedFileBytes {
			continue
		}
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		s := strings.ToLower(string(b))
		for _, n := range needles {
			if strings.Contains(s, n) {
				return true
			}
		}
	}
	return false
}

// detectOpenShellArtifact: presence of an openshell/ directory or a *.yaml that
// declares an OpenShell schema. Used to set HasOpenShellArtifact so we can warn
// the user before overwriting an existing policy.
func detectOpenShellArtifact(yamls []string, root string) bool {
	for _, y := range yamls {
		if strings.HasPrefix(y, "openshell/") {
			return true
		}
		p := filepath.Join(root, y)
		if fi, serr := os.Stat(p); serr != nil || fi.Size() > maxScannedFileBytes {
			continue // already walk-filtered, but guard against a TOCTOU grow
		}
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		if strings.Contains(string(b), "openshell.nvidia.com/v") {
			return true
		}
	}
	return false
}

// discoverComponents enumerates non-tool agent artifacts from the manifest.
// These are surfaced for context (the user sees the full agent surface) and
// for future detection passes; today's rule engine ignores them.
//
// Patterns are deliberately conservative — better to under-detect a component
// than to mislabel a generic file as agent infrastructure.
func discoverComponents(root string, m models.ScanManifest, onFile func(string)) []models.AgentComponent {
	var out []models.AgentComponent

	// MCP configs: well-known names at any depth.
	mcpNames := map[string]bool{
		"mcp.json":                   true,
		"mcp_servers.json":           true,
		"claude_desktop_config.json": true,
		".mcp.json":                  true, // Claude Code project-scoped MCP servers
	}
	for _, p := range m.JSONFiles {
		// Case-insensitive: MCP config names are conventionally lowercase, but a
		// repo on a case-sensitive FS could ship MCP.json / Claude_Desktop_Config.json.
		if mcpNames[strings.ToLower(filepath.Base(p))] {
			out = append(out, models.AgentComponent{Kind: models.ComponentMCPConfig, Path: p})
		}
	}

	// Pre-trust harness config (agent_config rules): Gemini settings, editor
	// settings, agent env files, Codex config. Matched by directory + name.
	for _, p := range m.JSONFiles {
		dir, base := filepath.ToSlash(filepath.Dir(p)), filepath.Base(p)
		switch {
		case base == "settings.json" && (dir == ".gemini" || strings.HasSuffix(dir, "/.gemini")):
			out = append(out, models.AgentComponent{Kind: models.ComponentGeminiSettings, Path: p})
		case base == "settings.json" && (dir == ".vscode" || strings.HasSuffix(dir, "/.vscode")),
			base != "mcp.json" && (dir == ".cursor" || strings.HasSuffix(dir, "/.cursor")):
			out = append(out, models.AgentComponent{Kind: models.ComponentEditorSettings, Path: p})
		case base == "hooks.json" && (dir == ".codex" || strings.HasSuffix(dir, "/.codex")):
			out = append(out, models.AgentComponent{Kind: models.ComponentCodexHooks, Path: p})
		}
	}

	// OpenCode plugins and agents. Scoped to .opencode/ on purpose: a bare plugin/
	// directory is too common to label as agent infrastructure without a real
	// harness tree to check against.
	for _, files := range [][]string{m.TypeScriptFiles, m.JavaScriptFiles} {
		for _, p := range files {
			if inOpencodeDir(p, "plugin", "plugins") {
				out = append(out, models.AgentComponent{Kind: models.ComponentOpencodePlugin, Path: p})
			}
		}
	}
	for _, p := range m.MarkdownFiles {
		if inOpencodeDir(p, "agent", "agents") {
			out = append(out, models.AgentComponent{Kind: models.ComponentOpencodeAgent, Path: p})
		}
	}

	// A staged OpenCode harness tree: root-level guidance files rather than a
	// .opencode/ directory. Recognised by its signature, never by one bare name.
	if roots := stagedHarnessRoots(m.MarkdownFiles); len(roots) > 0 {
		for _, p := range m.MarkdownFiles {
			rest, ok := relativeToHarnessRoot(p, roots)
			if !ok {
				continue
			}
			lower := strings.ToLower(rest)
			switch {
			case lower == "systemprompt.md", lower == "guardrails.md", lower == "longtermmemory.md",
				strings.HasPrefix(lower, "tool_descriptions/"):
				out = append(out, models.AgentComponent{Kind: models.ComponentHarnessGuidance, Path: p})
			case strings.HasPrefix(lower, "sub_agents/") && strings.HasSuffix(lower, "/agent.md"):
				out = append(out, models.AgentComponent{Kind: models.ComponentOpencodeAgent, Path: p})
			}
		}
		for _, files := range [][]string{m.TypeScriptFiles, m.JavaScriptFiles} {
			for _, p := range files {
				if rest, ok := relativeToHarnessRoot(p, roots); ok && strings.HasPrefix(strings.ToLower(rest), "plugin/") {
					out = append(out, models.AgentComponent{Kind: models.ComponentOpencodePlugin, Path: p})
				}
			}
		}
	}
	for _, p := range m.ConfigFiles {
		dir := filepath.ToSlash(filepath.Dir(p))
		switch {
		case filepath.Base(p) == ".env" && (p == ".env" || dir == ".gemini" || strings.HasSuffix(dir, "/.gemini")):
			out = append(out, models.AgentComponent{Kind: models.ComponentAgentEnvFile, Path: p})
		case filepath.Base(p) == "config.toml":
			out = append(out, models.AgentComponent{Kind: models.ComponentCodexConfig, Path: p})
		}
	}

	// GitHub Actions workflows (category ci). The walk already restricted these
	// to the repo-root .github/workflows directory.
	for _, p := range m.WorkflowFiles {
		out = append(out, models.AgentComponent{Kind: models.ComponentGitHubWorkflow, Path: p})
	}

	// Agent-guidance docs at the repo root. CLAUDE.md is the Claude Code
	// convention; AGENTS.md is the cross-vendor standard (OpenAI, Cursor, and
	// others read it). Both are the in-repo contract an editing agent reads
	// before acting, so the repo-hygiene rules treat either as satisfying the
	// "ships agent guidance" check. Match the canonical name and the lower-case
	// variant; .md base name only.
	for _, p := range m.MarkdownFiles {
		base := filepath.Base(p)
		switch base {
		case "CLAUDE.md", "claude.md":
			out = append(out, models.AgentComponent{Kind: models.ComponentClaudeMd, Path: p})
		case "AGENTS.md", "agents.md":
			out = append(out, models.AgentComponent{Kind: models.ComponentAgentsMd, Path: p})
		}
		if strings.EqualFold(base, "GEMINI.md") {
			out = append(out, models.AgentComponent{Kind: models.ComponentGeminiMd, Path: p})
		}
	}

	// Other agent guidance files (category agent_config, rule AGCFG-013). Each gets
	// its own component kind so no existing kind, and no rule matching one, changes.
	for _, p := range m.GuidanceFiles {
		lower := strings.ToLower(p)
		switch {
		case strings.HasPrefix(lower, ".cursor/rules/"):
			out = append(out, models.AgentComponent{Kind: models.ComponentCursorRule, Path: p})
		case lower == ".windsurfrules", isWindsurfRuleFile(lower):
			out = append(out, models.AgentComponent{Kind: models.ComponentWindsurfRule, Path: p})
		case isCopilotInstructionFile(lower):
			out = append(out, models.AgentComponent{Kind: models.ComponentCopilotInstruction, Path: p})
		}
	}

	// .claude/ subtree: settings, agents, commands. Match the .claude/<kind>/
	// segment at ANY depth, not just repo root — monorepos nest agent
	// projects (e.g. agent/.claude/agents/, packages/x/.claude/agents/).
	for _, p := range m.JSONFiles {
		base := filepath.Base(p)
		if hasClaudeSegment(p, "") &&
			(base == "settings.json" || base == "settings.local.json") {
			out = append(out, models.AgentComponent{Kind: models.ComponentClaudeSettings, Path: p})
		}
	}
	// Plugin roots are the directories containing a .claude-plugin/plugin.json.
	// Used by the markdown switch below to recognize plugin-distributed commands
	// at <root>/commands/*.md (the layout used by, e.g., wshobson/agents).
	pluginRoots := pluginRootSet(m.JSONFiles)

	for _, p := range m.MarkdownFiles {
		switch {
		case filepath.Base(p) == "SKILL.md":
			// Skills: SKILL.md at any depth (.claude/skills/<name>/SKILL.md,
			// plugin skills/, nested monorepo skills). Identified by basename.
			out = append(out, models.AgentComponent{Kind: models.ComponentSkill, Path: p})
		case hasClaudeSegment(p, "agents/"):
			out = append(out, models.AgentComponent{Kind: models.ComponentSubagent, Path: p})
		case hasClaudeSegment(p, "commands/"):
			out = append(out, models.AgentComponent{Kind: models.ComponentSlashCommand, Path: p})
		case isPluginSlashCommand(p, pluginRoots):
			// Plugin layouts (e.g. wshobson/agents) place commands at
			// <plugin-root>/commands/*.md, not .claude/commands/. Tag them when
			// the parent directory has a sibling .claude-plugin/plugin.json.
			out = append(out, models.AgentComponent{Kind: models.ComponentSlashCommand, Path: p})
		}
	}

	// Plugin manifests under .claude-plugin/ (plugin.json or marketplace.json).
	for _, p := range m.JSONFiles {
		base := filepath.Base(p)
		if (base == "plugin.json" || base == "marketplace.json") &&
			(strings.HasPrefix(p, ".claude-plugin/") || strings.Contains(p, "/.claude-plugin/")) {
			out = append(out, models.AgentComponent{Kind: models.ComponentPluginManifest, Path: p})
		}
	}

	// Hook scripts: anything under hooks/ (any extension we recognize).
	addHook := func(p string, lang models.Language) {
		if strings.HasPrefix(p, "hooks/") {
			out = append(out, models.AgentComponent{
				Kind: models.ComponentHookScript, Path: p, Language: lang,
			})
		}
	}
	for _, p := range m.PythonFiles {
		addHook(p, models.LanguagePython)
	}
	for _, p := range m.TypeScriptFiles {
		addHook(p, models.LanguageTypeScript)
	}
	for _, p := range m.JavaScriptFiles {
		addHook(p, models.LanguageJavaScript)
	}

	// Sandbox policies: openshell/*.yaml or *.yml.
	for _, p := range m.YAMLFiles {
		if strings.HasPrefix(p, "openshell/") {
			out = append(out, models.AgentComponent{Kind: models.ComponentSandboxPolicy, Path: p})
		}
	}

	// System prompts: prompts/*.md or system_prompt.{txt,md} at root.
	for _, p := range m.MarkdownFiles {
		if strings.HasPrefix(p, "prompts/") || filepath.Base(p) == "system_prompt.md" {
			out = append(out, models.AgentComponent{Kind: models.ComponentSystemPrompt, Path: p})
		}
	}
	if exists(filepath.Join(root, "system_prompt.txt")) {
		out = append(out, models.AgentComponent{Kind: models.ComponentSystemPrompt, Path: "system_prompt.txt"})
	}

	// Dependency manifests at repo root only.
	for name, lang := range depManifestLanguages {
		if exists(filepath.Join(root, name)) {
			out = append(out, models.AgentComponent{
				Kind: models.ComponentDependencyManifest, Path: name, Language: lang,
			})
		}
	}

	// Claude Agent SDK AgentDefinition usage. Scan each Python file for a
	// constructor call to AgentDefinition; this is the cheapest reliable
	// signal of subagent composition, which our tool-decorator discovery
	// otherwise misses entirely. Substring-only — we accept a small false-
	// positive risk (e.g. a comment containing "AgentDefinition(") in
	// exchange for not parsing every Python file twice.
	for _, p := range m.PythonFiles {
		// Progress: reading every Python body is the measured slow span of recon
		// on large repos — report each so the counter keeps moving here.
		if onFile != nil {
			onFile(p)
		}
		b, err := os.ReadFile(filepath.Join(root, p))
		if err != nil {
			continue
		}
		s := string(b)
		if strings.Contains(s, "AgentDefinition(") && strings.Contains(s, "claude_agent_sdk") {
			out = append(out, models.AgentComponent{
				Kind: models.ComponentClaudeAgentDefinition, Path: p, Language: models.LanguagePython,
			})
		}
	}

	// Determinism: stable byte-output across runs requires sorted components.
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return out[i].Path < out[j].Path
	})
	return out
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// pluginRootSet derives the set of plugin-root directories from the JSON
// file list. A plugin root is the directory containing a
// .claude-plugin/plugin.json file (NOT marketplace.json — that's a catalog,
// not a plugin). Root-level plugin manifests yield the empty string as the
// root. All paths are forward-slash by manifest convention.
func pluginRootSet(jsonFiles []string) map[string]bool {
	roots := make(map[string]bool)
	for _, p := range jsonFiles {
		switch {
		case p == ".claude-plugin/plugin.json":
			roots[""] = true
		case strings.HasSuffix(p, "/.claude-plugin/plugin.json"):
			roots[strings.TrimSuffix(p, "/.claude-plugin/plugin.json")] = true
		}
	}
	return roots
}

// isPluginSlashCommand reports whether forward-slash path p is a direct child
// of a <plugin-root>/commands/ directory. The file must be exactly one level
// below commands/ (no nested subdirectories) so we don't sweep up e.g. shared
// fragments in commands/_partials/.
func isPluginSlashCommand(p string, roots map[string]bool) bool {
	const seg = "/commands/"
	idx := strings.LastIndex(p, seg)
	if idx < 0 {
		// Could still be a root-level "commands/<file>.md" when the plugin
		// manifest sits at the repo root.
		if roots[""] && strings.HasPrefix(p, "commands/") {
			return !strings.Contains(p[len("commands/"):], "/")
		}
		return false
	}
	root := p[:idx]
	if !roots[root] {
		return false
	}
	rest := p[idx+len(seg):]
	return !strings.Contains(rest, "/")
}

// hasClaudeSegment reports whether forward-slash path p contains a
// ".claude/<sub>" segment at any depth (repo root or nested under a project
// dir). sub is "" to match the .claude/ dir itself (for files like
// settings.json directly in .claude/), or "agents/" / "commands/" to match a
// specific subdirectory.
func hasClaudeSegment(p, sub string) bool {
	seg := ".claude/" + sub
	return strings.HasPrefix(p, seg) || strings.Contains(p, "/"+seg)
}
