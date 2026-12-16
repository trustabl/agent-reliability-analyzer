package analysis

import (
	"encoding/json"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/trustabl/trustabl/internal/models"
)

// Static batch 16: lockfile version reads shared by AGSRV-007 (vite) and MCP-233 (frontmcp).
//
// Three lockfiles are read: package-lock.json (and npm-shrinkwrap.json), pnpm-lock.yaml and yarn.lock
// (classic and Berry). Each yields the resolved version of the packages asked for, with the folder of the
// lockfile. A range in package.json is never judged here; only a version a lockfile resolved is.

// lockPkg is one resolved package in one lockfile.
type lockPkg struct {
	Dir     string // folder of the lockfile, "." for the repo root
	Name    string
	Version string
}

// semVer is the numeric part of a version and whether it carries a pre-release tag.
type semVer struct {
	major, minor, patch int
	pre                 bool
}

var semVerRe = regexp.MustCompile(`^v?(\d+)\.(\d+)\.(\d+)(-[0-9A-Za-z.\-]+)?(?:\+[0-9A-Za-z.\-]+)?$`)

func parseSemVer(v string) (semVer, bool) {
	m := semVerRe.FindStringSubmatch(strings.TrimSpace(v))
	if m == nil {
		return semVer{}, false
	}
	a, _ := strconv.Atoi(m[1])
	b, _ := strconv.Atoi(m[2])
	c, _ := strconv.Atoi(m[3])
	return semVer{a, b, c, m[4] != ""}, true
}

// cmp returns -1, 0 or 1. A pre-release sorts below the release with the same numbers.
func (a semVer) cmp(b semVer) int {
	for _, p := range [][2]int{{a.major, b.major}, {a.minor, b.minor}, {a.patch, b.patch}} {
		if p[0] != p[1] {
			if p[0] < p[1] {
				return -1
			}
			return 1
		}
	}
	switch {
	case a.pre && !b.pre:
		return -1
	case !a.pre && b.pre:
		return 1
	}
	return 0
}

// versionRange is [from, below): from is inclusive, below is exclusive (the first fixed version).
type versionRange struct{ from, below string }

func inRanges(version string, ranges []versionRange) bool {
	v, ok := parseSemVer(version)
	if !ok {
		return false
	}
	for _, r := range ranges {
		lo, ok1 := parseSemVer(r.from)
		hi, ok2 := parseSemVer(r.below)
		if ok1 && ok2 && v.cmp(lo) >= 0 && v.cmp(hi) < 0 {
			return true
		}
	}
	return false
}

// viteRanges follow GHSA-p4f5-76q4-ffq7 and NVD CVE-2026-140097: each fixed version is the exclusive end.
var viteRanges = []versionRange{
	{"4.0.0", "6.4.6"}, {"7.0.0", "7.3.8"}, {"8.0.0", "8.1.7"}, {"8.2.0", "8.2.5"}, {"8.3.0", "8.3.7"},
}

// vitePlusRanges: vite-plus up to and including 1.5.0.
var vitePlusRanges = []versionRange{{"0.0.0", "1.5.1"}}

// frontmcpRanges follow GHSA-j8w6-4c4p-p8h8: >= 0.6.3 and < 1.15.5.
var frontmcpRanges = []versionRange{{"0.6.3", "1.15.5"}}

// lockPkgs returns the resolved versions of the named packages in every lockfile of the manifest.
func lockPkgs(manifest models.ScanManifest, names ...string) []lockPkg {
	want := map[string]bool{}
	for _, n := range names {
		want[n] = true
	}
	root := manifest.RepoRoot
	var out []lockPkg
	for _, rel := range manifest.JSONFiles {
		if b := path.Base(rel); b == "package-lock.json" || b == "npm-shrinkwrap.json" {
			out = append(out, npmLockPkgs(path.Dir(rel), readConfig(root, rel), want)...)
		}
	}
	for _, rel := range manifest.YAMLFiles {
		if path.Base(rel) == "pnpm-lock.yaml" {
			out = append(out, pnpmLockPkgs(path.Dir(rel), readConfig(root, rel), want)...)
		}
	}
	for _, rel := range manifest.LockfileFiles {
		if path.Base(rel) == "yarn.lock" {
			out = append(out, yarnLockPkgs(path.Dir(rel), readConfig(root, rel), want)...)
		}
	}
	return out
}

type npmLockDep struct {
	Version      string                `json:"version"`
	Dependencies map[string]npmLockDep `json:"dependencies"`
}

func npmLockPkgs(dir string, raw []byte, want map[string]bool) []lockPkg {
	if len(raw) == 0 {
		return nil
	}
	var doc struct {
		Packages     map[string]npmLockDep `json:"packages"`
		Dependencies map[string]npmLockDep `json:"dependencies"`
	}
	if json.Unmarshal(raw, &doc) != nil {
		return nil
	}
	var out []lockPkg
	for key, p := range doc.Packages {
		i := strings.LastIndex(key, "node_modules/")
		if i < 0 {
			continue
		}
		if n := key[i+len("node_modules/"):]; want[n] && p.Version != "" {
			out = append(out, lockPkg{dir, n, p.Version})
		}
	}
	var walk func(m map[string]npmLockDep)
	walk = func(m map[string]npmLockDep) {
		for n, d := range m {
			if want[n] && d.Version != "" {
				out = append(out, lockPkg{dir, n, d.Version})
			}
			walk(d.Dependencies)
		}
	}
	walk(doc.Dependencies)
	return out
}

// pnpmKeyRe matches a package key of any pnpm lockfile version: /vite@5.4.0(...):, vite@5.4.0:, /vite/4.1.0:.
var pnpmKeyRe = regexp.MustCompile(`^\s{2}['"]?/?((?:@[\w.\-]+/)?[\w.\-]+)[@/](\d+\.\d+\.\d+(?:-[0-9A-Za-z.\-]+)?)`)

func pnpmLockPkgs(dir string, raw []byte, want map[string]bool) []lockPkg {
	var out []lockPkg
	section := ""
	for _, l := range strings.Split(string(raw), "\n") {
		if l != "" && l[0] != ' ' && l[0] != '#' {
			section = strings.TrimSuffix(strings.TrimSpace(l), ":")
			continue
		}
		if section != "packages" && section != "snapshots" {
			continue
		}
		if m := pnpmKeyRe.FindStringSubmatch(l); m != nil && want[m[1]] {
			out = append(out, lockPkg{dir, m[1], m[2]})
		}
	}
	// Importer entries repeat the versions of the package sections, so those sections are enough.
	return out
}

var yarnVersionRe = regexp.MustCompile(`^\s+version:?\s+"?([^"\s]+)"?\s*$`)

func yarnLockPkgs(dir string, raw []byte, want map[string]bool) []lockPkg {
	var out []lockPkg
	var names []string
	for _, l := range strings.Split(string(raw), "\n") {
		switch {
		case l == "" || strings.HasPrefix(l, "#"):
			continue
		case l[0] != ' ':
			names = names[:0]
			if !strings.HasSuffix(strings.TrimSpace(l), ":") {
				continue
			}
			for _, spec := range strings.Split(strings.TrimSuffix(strings.TrimSpace(l), ":"), ",") {
				spec = strings.Trim(strings.TrimSpace(spec), `"'`)
				if i := strings.Index(spec[min(1, len(spec)):], "@"); i >= 0 {
					if n := spec[:i+min(1, len(spec))]; want[n] {
						names = append(names, n)
					}
				}
			}
		case len(names) > 0:
			if m := yarnVersionRe.FindStringSubmatch(l); m != nil {
				for _, n := range names {
					out = append(out, lockPkg{dir, n, m[1]})
				}
				names = names[:0]
			}
		}
	}
	return out
}

// lockApplies reports whether a lockfile in lockDir covers a project in projDir: the lockfile is in the
// project folder or one above it (a workspace root). anyBelow also accepts a lockfile in a folder below
// projDir, for a site (a devcontainer, a Dockerfile, a workflow) that starts a project from outside it.
func lockApplies(lockDir, projDir string, anyBelow bool) bool {
	if lockDir == "." || lockDir == projDir || strings.HasPrefix(projDir, lockDir+"/") {
		return true
	}
	return anyBelow && (projDir == "." || strings.HasPrefix(lockDir, projDir+"/"))
}

// applicableLocks returns the lockfile entries that judge a project in projDir. A project with a lockfile
// of its own is judged by that lockfile alone; a workspace root lockfile above it is not consulted. A site
// that starts a project from outside it (anyBelow) is judged by every lockfile that applies.
func applicableLocks(locks []lockPkg, projDir string, anyBelow bool) []lockPkg {
	var out []lockPkg
	best := -1
	for _, l := range locks {
		if !lockApplies(l.Dir, projDir, anyBelow) {
			continue
		}
		out = append(out, l)
		if l.Dir == "." {
			best = max(best, 0)
		} else {
			best = max(best, len(l.Dir))
		}
	}
	if anyBelow {
		return out
	}
	var near []lockPkg
	for _, l := range out {
		n := len(l.Dir)
		if l.Dir == "." {
			n = 0
		}
		if n == best {
			near = append(near, l)
		}
	}
	return near
}
