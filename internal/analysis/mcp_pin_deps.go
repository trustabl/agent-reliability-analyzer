package analysis

import (
	"strings"

	"github.com/trustabl/trustabl/internal/models"
)

// DiscoverMCPPinDeps returns the registry packages that a committed MCP client
// config launches at an exact version, as dependencies for the opt-in
// --vuln-scan layer. Each carries the config file and the line of its server
// entry as Source and StartLine, so a vulnerability or malware record for the
// pinned version is reported against the config that launches it.
//
// It reads the entries the MCPCFG-002/003 checks read, with the same runner
// parsing (scanRunnerArgs and the pin tests): npx, bunx and pnpm dlx on an
// exact npm version; uvx and uv tool run on name@version, name==version or a
// --from spec; pipx run on a --spec or positional name==version. A launch that
// is not pinned to an exact version is MCPCFG-003's and is not returned. A
// docker image is not returned either: OSV has no container-image ecosystem. A
// path, git or URL spec, a spec with an interpolation, and a remote url server
// are not judged. The result is sorted and de-duplicated.
//
// The caller keeps these out of the repo's dependency inventory (the BOM and
// the license scan): their one use is the match against the OSV snapshot.
func DiscoverMCPPinDeps(manifest models.ScanManifest) []models.DepRef {
	var out []models.DepRef
	add := func(path string, entries []mcpEntry) {
		for _, e := range entries {
			for _, d := range mcpPinnedPackages(e.s) {
				d.Source, d.StartLine, d.EndLine = path, e.line, e.line
				out = append(out, d)
			}
		}
	}
	for _, c := range manifest.Components {
		switch c.Kind {
		case models.ComponentMCPConfig, models.ComponentGeminiSettings:
			if entries, ok := jsonMCPEntries(readConfig(manifest.RepoRoot, c.Path)); ok {
				add(c.Path, entries)
			}
		case models.ComponentCodexConfig:
			add(c.Path, codexMCPEntries(readConfig(manifest.RepoRoot, c.Path)))
		}
	}
	return dedupeDeps(out)
}

// mcpPinnedPackages returns the exact-version registry packages one server
// entry launches (Name, Version and Ecosystem set).
func mcpPinnedPackages(s mcpServer) []models.DepRef {
	if s.URL != "" || s.HTTPURL != "" || s.Command == "" || isRepoRelativePath(s.Command) {
		return nil
	}
	var out []models.DepRef
	npm := func(specs []string) {
		for _, sp := range specs {
			if name, ver, ok := npmPinnedSpec(sp); ok {
				out = append(out, models.DepRef{Name: name, Version: ver, Ecosystem: "npm"})
			}
		}
	}
	py := func(args []string, from, value map[string]bool, atExact bool) {
		r := scanRunnerArgs(args, from, value, nil)
		specs := r.flagSpecs
		if len(specs) == 0 && r.positional != "" {
			specs = []string{r.positional}
		}
		for _, sp := range specs {
			if name, ver, ok := pyPinnedSpec(sp, atExact); ok {
				out = append(out, models.DepRef{Name: name, Version: ver, Ecosystem: "pypi"})
			}
		}
	}
	a := s.Args
	switch base := mcpCommandBase(s.Command); {
	case base == "npx" || base == "bunx" || (base == "pnpm" && len(a) > 0 && a[0] == "dlx"):
		npm(npmRunnerPackages(s))
	case base == "uvx":
		py(a, uvFromFlags, uvValueFlags, true)
	case base == "uv" && len(a) > 1 && a[0] == "tool" && a[1] == "run":
		py(a[2:], uvFromFlags, uvValueFlags, true)
	case base == "pipx" && len(a) > 0 && a[0] == "run":
		py(a[1:], pipxSpecFlags, pipxValueFlags, false)
	}
	return out
}

// npmPinnedSpec splits an npm spec pinned to an exact version (name@1.2.3 or
// @scope/name@1.2.3) into name and version. ok is false for anything else.
func npmPinnedSpec(spec string) (name, ver string, ok bool) {
	spec = strings.TrimSpace(spec)
	if pinned, judged := npmSpecPinned(spec); !pinned || !judged {
		return "", "", false
	}
	body := strings.TrimPrefix(spec, "@")
	i := strings.IndexByte(body, '@')
	if i <= 0 {
		return "", "", false
	}
	name = spec[:len(spec)-len(body)] + body[:i]
	return name, strings.TrimPrefix(body[i+1:], "v"), true
}

// pyPinnedSpec splits a Python spec pinned to an exact version (name==1.2.3,
// name===1.2.3, or uv's name@1.2.3 when atExact) into name and version, with
// any extras and environment marker dropped. ok is false for anything else.
func pyPinnedSpec(spec string, atExact bool) (name, ver string, ok bool) {
	if pinned, judged := pySpecPinned(spec, atExact); !pinned || !judged {
		return "", "", false
	}
	spec = strings.TrimSpace(strings.SplitN(spec, ";", 2)[0])
	var rest string
	switch {
	case pyExactPinRe.MatchString(spec):
		i := strings.Index(spec, "==")
		name, rest = spec[:i], strings.TrimPrefix(spec[i:], "===")
		rest = strings.TrimPrefix(rest, "==")
	default:
		n, v, cut := strings.Cut(spec, "@")
		if !cut {
			return "", "", false
		}
		name, rest = n, v
	}
	if j := strings.IndexByte(name, '['); j >= 0 {
		name = name[:j]
	}
	name, rest = strings.TrimSpace(name), strings.TrimSpace(rest)
	if name == "" || rest == "" || strings.EqualFold(rest, "latest") {
		return "", "", false
	}
	return name, rest, true
}
