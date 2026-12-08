// Package selfupdate keeps a directly installed Trustabl binary current.
//
// Policy (agreed with the team, Dec 2026):
//   - Local, interactive runs: check at most once a day; a binary installed
//     straight from a GitHub release replaces itself and prints one line.
//   - Homebrew, Scoop, Snap, npm, container and plugin-pinned installs are owned by
//     something else: never touch the file, print how to upgrade instead.
//   - CI and integrations (non-interactive runs) never auto-update; they stay
//     on the version they pinned.
//   - TRUSTABL_NO_UPDATE=1 turns the automatic check off everywhere.
package selfupdate

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"golang.org/x/mod/semver"
)

// Repo is the GitHub repository releases are published to.
const Repo = "trustabl/agent-reliability-analyzer"

// DisableEnv turns the automatic check off when set to a non-empty value
// other than "0" or "false".
const DisableEnv = "TRUSTABL_NO_UPDATE"

// CheckInterval is the minimum time between automatic checks.
const CheckInterval = 24 * time.Hour

// maxDownload caps a release archive download (current archives are ~30 MB).
const maxDownload = 200 << 20

// Method is how the running binary was installed.
type Method string

const (
	Direct   Method = "direct" // a release archive unpacked by hand or by install script
	Homebrew Method = "homebrew"
	Scoop    Method = "scoop"
	NPM      Method = "npm"
	Docker   Method = "docker"
	Snap     Method = "snap" // read-only squashfs; snapd refreshes it
	// Integration is a binary a plugin or extension downloaded and pinned
	// (Claude Code, Cursor, ...): it owns the version, so never replace it.
	Integration Method = "integration"
)

// UpgradeHint is the command a package-managed install should run.
func (m Method) UpgradeHint() string {
	switch m {
	case Homebrew:
		return "brew upgrade trustabl"
	case Scoop:
		return "scoop update trustabl"
	case NPM:
		return "update the npm package that installed it"
	case Docker:
		return "pull the newer container image"
	case Snap:
		return "sudo snap refresh trustabl"
	case Integration:
		return "update the plugin or extension that installed it"
	}
	return "trustabl update"
}

// Disabled reports whether the user turned automatic checks off.
func Disabled() bool {
	v := strings.TrimSpace(strings.ToLower(os.Getenv(DisableEnv)))
	return v != "" && v != "0" && v != "false"
}

// DetectMethod classifies an executable path. inContainer is passed in so the
// classification stays a pure function (tests, and /.dockerenv lookups).
func DetectMethod(exe string, inContainer bool) Method {
	p := strings.ToLower(strings.ReplaceAll(exe, `\`, "/")) // OS-independent, so tests match on any runner
	switch {
	case inContainer:
		return Docker
	case strings.Contains(p, "/cellar/"), strings.Contains(p, "/homebrew/"), strings.Contains(p, "/linuxbrew/"):
		return Homebrew
	case strings.HasPrefix(p, "/snap/"):
		return Snap
	case strings.Contains(p, "/scoop/"):
		return Scoop
	case strings.Contains(p, "/node_modules/"):
		return NPM
	case strings.Contains(p, "/.claude/"), strings.Contains(p, "/.cursor/"), strings.Contains(p, "/plugins/"):
		return Integration
	}
	return Direct
}

// InContainer reports whether we run inside a Docker/OCI container.
func InContainer() bool {
	if _, err := os.Stat("/.dockerenv"); err == nil {
		return true
	}
	_, err := os.Stat("/run/.containerenv")
	return err == nil
}

// Executable returns the running binary's real path (symlinks resolved, so a
// Homebrew symlink in /usr/local/bin resolves into the Cellar).
func Executable() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	if real, err := filepath.EvalSymlinks(exe); err == nil {
		return real, nil
	}
	return exe, nil
}

// Newer reports whether latest is a higher release than current. Versions may
// carry or omit the leading "v". A current of "dev" (a local go build) or any
// unparsable version is never considered outdated.
func Newer(latest, current string) bool {
	l, c := canon(latest), canon(current)
	if !semver.IsValid(l) || !semver.IsValid(c) {
		return false
	}
	return semver.Compare(l, c) > 0
}

// Valid reports whether v is a release version (false for "dev" builds).
func Valid(v string) bool { return semver.IsValid(canon(v)) }

func canon(v string) string {
	v = strings.TrimSpace(v)
	if v != "" && v[0] != 'v' {
		v = "v" + v
	}
	return v
}

// State is the small file that rate-limits automatic checks.
type State struct {
	CheckedAt time.Time `json:"checked_at"`
	Latest    string    `json:"latest"`
}

// Due reports whether an automatic check should run now.
func (s State) Due(now time.Time) bool { return now.Sub(s.CheckedAt) >= CheckInterval }

// LoadState reads the state file; a missing or corrupt file means "never checked".
func LoadState(path string) State {
	var s State
	if b, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(b, &s)
	}
	return s
}

// SaveState writes the state file, creating its directory.
func SaveState(path string, s State) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	b, _ := json.Marshal(s)
	return os.WriteFile(path, b, 0o644)
}

// Client talks to GitHub. BaseURL and DownloadURL are overridable for tests.
type Client struct {
	HTTP        *http.Client
	APIBase     string // default https://api.github.com
	DownloadURL string // default https://github.com
}

func (c *Client) http() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return http.DefaultClient
}

func (c *Client) apiBase() string {
	if c.APIBase != "" {
		return c.APIBase
	}
	return "https://api.github.com"
}

func (c *Client) dlBase() string {
	if c.DownloadURL != "" {
		return c.DownloadURL
	}
	return "https://github.com"
}

// Latest returns the tag of the newest non-prerelease release, e.g. "v0.1.18".
func (c *Client) Latest(ctx context.Context) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		c.apiBase()+"/repos/"+Repo+"/releases/latest", nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := c.http().Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("latest release: HTTP %d", resp.StatusCode)
	}
	var body struct {
		TagName string `json:"tag_name"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&body); err != nil {
		return "", err
	}
	if body.TagName == "" {
		return "", errors.New("latest release: no tag")
	}
	return body.TagName, nil
}

// ArchiveName is the release archive for this platform, matching
// .goreleaser.yaml: trustabl_<version>_<os>_<arch>.tar.gz (.zip on Windows).
func ArchiveName(tag, goos, goarch string) string {
	ext := ".tar.gz"
	if goos == "windows" {
		ext = ".zip"
	}
	return fmt.Sprintf("trustabl_%s_%s_%s%s", strings.TrimPrefix(tag, "v"), goos, goarch, ext)
}

func (c *Client) get(ctx context.Context, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.http().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("download %s: HTTP %d", url, resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxDownload+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxDownload {
		return nil, fmt.Errorf("download %s: larger than %d bytes", url, maxDownload)
	}
	return b, nil
}

// Download fetches this platform's archive for tag, checks it against the
// release's checksums.txt, and returns the extracted binary.
// ponytail: checksum only (same HTTPS origin as the archive); add a
// build-provenance attestation check if releases ever move off GitHub.
func (c *Client) Download(ctx context.Context, tag string) ([]byte, error) {
	name := ArchiveName(tag, runtime.GOOS, runtime.GOARCH)
	base := c.dlBase() + "/" + Repo + "/releases/download/" + tag + "/"
	sums, err := c.get(ctx, base+"checksums.txt")
	if err != nil {
		return nil, err
	}
	want, err := checksumFor(sums, name)
	if err != nil {
		return nil, err
	}
	archive, err := c.get(ctx, base+name)
	if err != nil {
		return nil, err
	}
	got := sha256.Sum256(archive)
	if hex.EncodeToString(got[:]) != want {
		return nil, fmt.Errorf("checksum mismatch for %s", name)
	}
	return extractBinary(archive, strings.HasSuffix(name, ".zip"))
}

func checksumFor(sums []byte, name string) (string, error) {
	sc := bufio.NewScanner(bytes.NewReader(sums))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 2 && f[1] == name {
			return strings.ToLower(f[0]), nil
		}
	}
	return "", fmt.Errorf("checksums.txt has no entry for %s", name)
}

func binaryName() string {
	if runtime.GOOS == "windows" {
		return "trustabl.exe"
	}
	return "trustabl"
}

func extractBinary(archive []byte, isZip bool) ([]byte, error) {
	want := binaryName()
	if isZip {
		zr, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
		if err != nil {
			return nil, err
		}
		for _, f := range zr.File {
			if filepath.Base(f.Name) == want {
				rc, err := f.Open()
				if err != nil {
					return nil, err
				}
				defer rc.Close()
				return io.ReadAll(io.LimitReader(rc, maxDownload))
			}
		}
		return nil, fmt.Errorf("archive has no %s", want)
	}
	gz, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return nil, err
	}
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return nil, fmt.Errorf("archive has no %s", want)
		}
		if err != nil {
			return nil, err
		}
		if h.Typeflag == tar.TypeReg && filepath.Base(h.Name) == want {
			return io.ReadAll(io.LimitReader(tr, maxDownload))
		}
	}
}

// Replace swaps the binary at exe for newBin. The running file is renamed
// aside first, which works on Windows too (a running .exe can be renamed but
// not overwritten); the leftover .old file is removed now where possible and
// by CleanupOld on a later run otherwise.
func Replace(exe string, newBin []byte) error {
	info, err := os.Stat(exe)
	if err != nil {
		return err
	}
	tmp := exe + ".new"
	if err := os.WriteFile(tmp, newBin, info.Mode().Perm()|0o100); err != nil {
		return err
	}
	old := exe + ".old"
	_ = os.Remove(old)
	if err := os.Rename(exe, old); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, exe); err != nil {
		_ = os.Rename(old, exe) // put the working binary back
		os.Remove(tmp)
		return err
	}
	_ = os.Remove(old) // fails on Windows while running; CleanupOld gets it later
	return nil
}

// CleanupOld removes a .old binary left by an earlier Replace on Windows.
func CleanupOld(exe string) { _ = os.Remove(exe + ".old") }
