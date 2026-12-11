package analysis

import (
	"encoding/json"
	"path"
	"strings"

	"github.com/trustabl/trustabl/internal/models"
)

// Static batch 13, committed config (AGCFG-027).
//
// Claude Code's permissions page ("How path patterns match") gives four anchors for the path in a
// Read or Edit rule: "//path" is an absolute path from the filesystem root, "~/path" is a path from
// the home directory, "/path" is relative to the settings source (the primary working directory
// for project settings) and "path" or "./path" is relative to the current directory. The page
// warns that "/Users/alice/file" is not an absolute path. Only the first two anchors reach outside
// the project, so only they are judged here; "/**" in a committed project settings file stays
// inside the project and is not flagged.
//
// The page also says Claude Code "accepts a rule with a path other than *" for Write "but doesn't
// match a read, search, or edit against it", and tells the reader to write Edit(path) in its
// place. A Write(path) entry therefore grants nothing and is not judged.

// outsideProjectPathKind classifies a Read or Edit rule pattern that is anchored outside the
// project. It returns a key that a deny or ask rule of the same tool and pattern cancels, and the
// clause the hit's Reason uses.
func outsideProjectPathKind(r models.PermissionRule) (key, why string, ok bool) {
	if r.Tool != "Read" && r.Tool != "Edit" {
		return "", "", false
	}
	pat := strings.TrimSpace(r.Pattern)
	switch {
	case strings.HasPrefix(pat, "//"):
		rest := strings.TrimLeft(pat, "/")
		if rest == "" || rest == "*" || rest == "**" {
			return r.Tool + ":" + pat, "the filesystem root", true
		}
		return r.Tool + ":" + pat, "an absolute path outside the project", true
	case pat == "~" || strings.HasPrefix(pat, "~/"):
		rest := strings.TrimLeft(strings.TrimPrefix(pat, "~"), "/")
		if rest == "" || rest == "*" || rest == "**" {
			return r.Tool + ":" + pat, "the home directory", true
		}
		return r.Tool + ":" + pat, "a path under the home directory", true
	}
	return "", "", false
}

// outsideProjectFileAllowHits flags the permissions.allow entries outsideProjectPathKind judges.
// A deny or ask rule with the same tool and path in a settings file of the same .claude/ folder
// cancels the entry; a narrower deny does not, since the allow still covers the rest.
func outsideProjectFileAllowHits(root string, claude []models.ClaudeSettings) []models.ConfigHit {
	restrict := map[string]map[string]bool{}
	for _, cs := range claude {
		dir := path.Dir(cs.FilePath)
		for _, r := range append(append([]models.PermissionRule{}, cs.Permissions.Deny...), cs.Permissions.Ask...) {
			if key, _, ok := outsideProjectPathKind(r); ok {
				mark(restrict, dir, key)
			}
		}
	}
	var out []models.ConfigHit
	for _, cs := range claude {
		for _, r := range cs.Permissions.Allow {
			key, why, ok := outsideProjectPathKind(r)
			if !ok || restrict[path.Dir(cs.FilePath)][key] {
				continue
			}
			line := r.Line
			if line < 1 {
				enc, _ := json.Marshal(r.Raw)
				line = lineOfText(readConfig(root, cs.FilePath), string(enc))
			}
			out = append(out, hit(cs.FilePath, line, "permissions.allow entry "+strings.TrimSpace(r.Raw)+" pre-approves "+r.Tool+" on "+why))
		}
	}
	return out
}
