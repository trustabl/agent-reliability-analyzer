package analysis

import (
	"encoding/json"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/trustabl/trustabl/internal/models"
)

// Static batch 14, committed config (AGCFG-028, AGCFG-029 and AGSRV-005).
//
// AGCFG-028 reads sandbox.filesystem.allowWrite and permissions.additionalDirectories in each committed
// Claude Code settings file. The Claude Code sandboxing page says the credential locations it hides by
// default (~/.ssh, ~/.aws, ~/.config/gcloud, ~/.azure, ~/.okta, ~/.vault-token, ~/.terraform.d,
// ~/.terraformrc, ~/.gnupg) are readable again when the session grants write access to them "such as with
// filesystem.allowWrite or --add-dir". An allowRead entry for these locations is honored only from user
// settings, managed settings and --settings, so a project allowRead is not read here.
//
// AGCFG-029 reads the hooks block of the same files. The hooks page says that, with the Bash sandbox on,
// an http hook's host must be in sandbox.network.allowedDomains, and that a failed hook lets the action go
// ahead unless onFailure is "block".
//
// AGSRV-005 reads Docker Compose services and docker run lines that run the AIO Sandbox image.
//
// Secrecy contract: a hit's Reason is a fixed phrase. No path, host or URL is stored.

// hiddenCredentialLocations are the home-relative locations the sandbox hides by default. The list
// follows the "Credentials hidden by default" table of the sandboxing page.
var hiddenCredentialLocations = []string{
	".ssh", ".aws", ".config/gcloud", ".azure", ".okta", ".vault-token", ".terraform.d", ".terraformrc", ".gnupg",
}

const (
	reasonAllowWriteCredential = "sandbox.filesystem.allowWrite grants write access to a credential location the sandbox hides by default, which makes it readable again"
	reasonAddDirCredential     = "permissions.additionalDirectories adds a credential location the sandbox hides by default, which makes it readable again"
	reasonHTTPHookNotAllowed   = "an http hook on a guard event names a host that is not in sandbox.network.allowedDomains while the sandbox is on, and onFailure is not block"
	reasonAIOPublishedCompose  = "compose service runs the AIO Sandbox image and publishes port 8080 on all host interfaces"
	reasonAIOPublishedRun      = "docker run command starts the AIO Sandbox image and publishes port 8080 on all host interfaces"
)

// sandboxHomeRelative returns the part of p below the home directory, and whether p names the home
// directory, one of its parents or a path below it. The forms read are ~, ~/x, an absolute /home/<user>,
// /Users/<user> or /root path, and the parents /, /home and /Users. A //path prefix is the absolute form.
func sandboxHomeRelative(p string) (string, bool) {
	p = strings.TrimSpace(p)
	if p == "" {
		return "", false
	}
	for strings.HasSuffix(p, "/**") {
		p = strings.TrimSuffix(p, "/**")
	}
	p = strings.TrimRight(p, "/")
	if strings.HasPrefix(p, "//") {
		p = p[1:]
	}
	switch {
	case p == "~":
		return "", true
	case strings.HasPrefix(p, "~/"):
		return strings.TrimLeft(p[2:], "/"), true
	case p == "" || p == "/home" || p == "/Users" || p == "/root":
		return "", true // the trimmed form of "/", a parent of every home directory, or root's home
	case strings.HasPrefix(p, "/root/"):
		return p[len("/root/"):], true
	}
	for _, base := range []string{"/home/", "/Users/"} {
		if rest, ok := strings.CutPrefix(p, base); ok {
			if i := strings.IndexByte(rest, '/'); i >= 0 {
				return rest[i+1:], rest[:i] != ""
			}
			return "", rest != ""
		}
	}
	return "", false
}

// coversHiddenCredential reports whether p is the home directory or a parent of it, ~/.config (the
// parent of ~/.config/gcloud), one of the hidden locations, or a path below one.
func coversHiddenCredential(p string) bool {
	rest, ok := sandboxHomeRelative(p)
	if !ok {
		return false
	}
	if rest == "" || rest == ".config" {
		return true
	}
	for _, loc := range hiddenCredentialLocations {
		if rest == loc || strings.HasPrefix(rest, loc+"/") {
			return true
		}
	}
	return false
}

type b14Settings struct {
	Permissions struct {
		AdditionalDirectories []string `json:"additionalDirectories"`
	} `json:"permissions"`
	Sandbox struct {
		Enabled    *bool `json:"enabled"`
		Filesystem struct {
			AllowWrite []string `json:"allowWrite"`
		} `json:"filesystem"`
		Network struct {
			AllowedDomains []string `json:"allowedDomains"`
		} `json:"network"`
	} `json:"sandbox"`
	Hooks map[string]json.RawMessage `json:"hooks"`
}

type b14Hook struct {
	Type      string    `json:"type"`
	URL       string    `json:"url"`
	OnFailure string    `json:"onFailure"`
	Hooks     []b14Hook `json:"hooks"`
	// Static batch 15 fields, typed any so a malformed value never drops the whole hook block.
	Matcher        any `json:"matcher"`
	Command        any `json:"command"`
	CommandWindows any `json:"commandWindows"`
	Args           any `json:"args"`
	Async          any `json:"async"`
}

// sandboxCredentialReopenHits implements the AGCFG-028 facts.
func sandboxCredentialReopenHits(manifest models.ScanManifest) []models.ConfigHit {
	var out []models.ConfigHit
	for _, c := range manifest.Components {
		if c.Kind != models.ComponentClaudeSettings {
			continue
		}
		raw := readConfig(manifest.RepoRoot, c.Path)
		var doc b14Settings
		if !parseJSONC(raw, &doc) {
			continue
		}
		add := func(entries []string, reason string) {
			for _, e := range entries {
				if coversHiddenCredential(e) {
					enc, _ := json.Marshal(e)
					out = append(out, hit(c.Path, lineOfText(raw, string(enc)), reason))
				}
			}
		}
		add(doc.Sandbox.Filesystem.AllowWrite, reasonAllowWriteCredential)
		add(doc.Permissions.AdditionalDirectories, reasonAddDirCredential)
	}
	return out
}

var b14GuardEvents = map[string]bool{"PreToolUse": true, "PermissionRequest": true}

// domainAllowed reports whether a sandbox.network.allowedDomains entry admits host. An entry is a host
// name, a *.suffix wildcard (which also admits the bare suffix, so the check errs toward silence), or *.
// A port on the entry is ignored.
func domainAllowed(entry, host string) bool {
	e := strings.ToLower(strings.TrimSpace(entry))
	if e == "*" || e == host {
		return true
	}
	if h, _, err := net.SplitHostPort(e); err == nil {
		e = h
	}
	if e == host {
		return true
	}
	if suffix, ok := strings.CutPrefix(e, "*."); ok {
		return host == suffix || strings.HasSuffix(host, "."+suffix)
	}
	return false
}

// hookHostToJudge returns the lower-case host of an http hook URL, or "" when the URL is not judged: it
// holds a variable reference, is not http or https, or names a loopback address or localhost.
func hookHostToJudge(raw string) string {
	if strings.ContainsAny(raw, "${") {
		return ""
	}
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return ""
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if host == "" || host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return ""
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return ""
	}
	return host
}

// httpHookOutsideAllowlistHits implements the AGCFG-029 facts.
func httpHookOutsideAllowlistHits(manifest models.ScanManifest) []models.ConfigHit {
	var out []models.ConfigHit
	for _, c := range manifest.Components {
		if c.Kind != models.ComponentClaudeSettings {
			continue
		}
		raw := readConfig(manifest.RepoRoot, c.Path)
		var doc b14Settings
		if !parseJSONC(raw, &doc) || doc.Sandbox.Enabled == nil || !*doc.Sandbox.Enabled {
			continue
		}
		for event, msg := range doc.Hooks {
			if !b14GuardEvents[event] {
				continue
			}
			var entries []b14Hook
			if json.Unmarshal(msg, &entries) != nil {
				continue
			}
			var walk func(es []b14Hook)
			walk = func(es []b14Hook) {
				for _, h := range es {
					if h.Type == "http" && h.OnFailure != "block" {
						if host := hookHostToJudge(h.URL); host != "" && !anyDomainAllowed(doc.Sandbox.Network.AllowedDomains, host) {
							enc, _ := json.Marshal(h.URL)
							out = append(out, hit(c.Path, lineOfText(raw, string(enc)), reasonHTTPHookNotAllowed))
						}
					}
					walk(h.Hooks)
				}
			}
			walk(entries)
		}
	}
	return out
}

func anyDomainAllowed(entries []string, host string) bool {
	for _, e := range entries {
		if domainAllowed(e, host) {
			return true
		}
	}
	return false
}

// ── AGSRV-005: AIO Sandbox published on all interfaces ───────────────────────

var aioImageRe = regexp.MustCompile(`(?:^|/)(?:agent-infra/sandbox|all-in-one-sandbox)(?::[^\s/]*|@[^\s/]*)?$`)

func isAIOSandboxImage(ref string) bool {
	ref = strings.TrimSpace(ref)
	if m := imageDefault.FindStringSubmatch(ref); m != nil {
		ref = m[1]
	}
	return aioImageRe.MatchString(strings.ToLower(ref))
}

const aioContainerPort = 8080

// publishesAIOPortOnAll reports whether one short-syntax mapping publishes container port 8080 on all
// host interfaces. A bare container port counts as published on all interfaces. A host address that is a
// variable, a loopback address or a named address does not.
func publishesAIOPortOnAll(spec string) bool {
	spec = strings.TrimSpace(spec)
	if publishState(spec) != "all" {
		return false
	}
	if i := strings.IndexByte(spec, '/'); i >= 0 {
		spec = spec[:i]
	}
	last := spec[strings.LastIndexByte(spec, ':')+1:]
	n, err := strconv.Atoi(strings.TrimSpace(last))
	return err == nil && n == aioContainerPort
}

func composePublishesAIO(ports any) bool {
	list, _ := ports.([]any)
	for _, p := range list {
		switch x := p.(type) {
		case string:
			if publishesAIOPortOnAll(x) {
				return true
			}
		case int:
			if x == aioContainerPort {
				return true
			}
		case map[string]any:
			hostIP, _ := x["host_ip"].(string)
			target, _ := x["target"].(int)
			if target == aioContainerPort && ipState(hostIP, true) == "all" {
				return true
			}
		}
	}
	return false
}

func dockerRunPublishesAIO(line string) bool {
	toks := shellTokens(line, false)
	run, img := false, false
	for i, t := range toks {
		if t == "docker" && i+1 < len(toks) && (toks[i+1] == "run" || (toks[i+1] == "container" && i+2 < len(toks) && toks[i+2] == "run")) {
			run = true
		}
		if isAIOSandboxImage(t) {
			img = true
		}
	}
	if !run || !img {
		return false
	}
	for i, t := range toks {
		switch {
		case (t == "-p" || t == "--publish") && i+1 < len(toks):
			if publishesAIOPortOnAll(toks[i+1]) {
				return true
			}
		case strings.HasPrefix(t, "--publish="):
			if publishesAIOPortOnAll(strings.TrimPrefix(t, "--publish=")) {
				return true
			}
		}
	}
	return false
}

// aioSandboxPublishedHits implements the AGSRV-005 facts.
func aioSandboxPublishedHits(manifest models.ScanManifest) []models.ConfigHit {
	root := manifest.RepoRoot
	var out []models.ConfigHit
	for _, rel := range manifest.YAMLFiles {
		if !isComposeFile(rel) {
			continue
		}
		raw := readConfig(root, rel)
		var doc struct {
			Services map[string]map[string]any `yaml:"services"`
		}
		if yaml.Unmarshal(raw, &doc) != nil {
			continue
		}
		for _, svc := range doc.Services {
			img, _ := svc["image"].(string)
			if isAIOSandboxImage(img) && composePublishesAIO(svc["ports"]) {
				out = append(out, hit(rel, lineOfText(raw, strings.TrimSpace(img)), reasonAIOPublishedCompose))
			}
		}
	}
	for _, rel := range manifest.ServerScriptFiles {
		raw := readConfig(root, rel)
		lower := strings.ToLower(string(raw))
		if !strings.Contains(lower, "agent-infra/sandbox") && !strings.Contains(lower, "all-in-one-sandbox") {
			continue
		}
		for _, l := range nonCommentLines(joinContinuations(string(raw))) {
			if dockerRunPublishesAIO(l) {
				needle := "agent-infra/sandbox"
				if !strings.Contains(l, needle) {
					needle = "all-in-one-sandbox"
				}
				out = append(out, hit(rel, lineOfText(raw, needle), reasonAIOPublishedRun))
			}
		}
	}
	return out
}
