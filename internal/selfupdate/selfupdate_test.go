package selfupdate

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestNewer(t *testing.T) {
	cases := []struct {
		latest, current string
		want            bool
	}{
		{"v0.1.18", "0.1.17", true},
		{"v0.1.17", "0.1.17", false},
		{"v0.1.16", "0.1.17", false},
		{"v0.2.0", "v0.1.99", true},
		{"v0.1.18", "dev", false}, // local go build never "outdated"
		{"garbage", "0.1.17", false},
	}
	for _, c := range cases {
		if got := Newer(c.latest, c.current); got != c.want {
			t.Errorf("Newer(%q, %q) = %v, want %v", c.latest, c.current, got, c.want)
		}
	}
}

func TestDetectMethod(t *testing.T) {
	cases := map[string]Method{
		"/opt/homebrew/Cellar/trustabl/0.1.17/bin/trustabl":          Homebrew,
		"/home/linuxbrew/.linuxbrew/Cellar/trustabl/0.1.17/trustabl": Homebrew,
		`C:\Users\a\scoop\apps\trustabl\current\trustabl.exe`:        Scoop,
		"/repo/node_modules/@trustabl/x/bin/trustabl":                NPM,
		"/home/a/.claude/plugins/data/trustabl/bin/trustabl":         Integration,
		"/snap/trustabl/42/bin/trustabl":                             Snap,
		"/usr/local/bin/trustabl":                                    Direct,
		`C:\Tools\trustabl.exe`:                                      Direct,
	}
	for exe, want := range cases {
		if got := DetectMethod(exe, false); got != want {
			t.Errorf("DetectMethod(%q) = %s, want %s", exe, got, want)
		}
	}
	if got := DetectMethod("/usr/local/bin/trustabl", true); got != Docker {
		t.Errorf("in container = %s, want docker", got)
	}
}

func TestDisabled(t *testing.T) {
	for v, want := range map[string]bool{"": false, "0": false, "false": false, "1": true, "yes": true} {
		t.Setenv(DisableEnv, v)
		if got := Disabled(); got != want {
			t.Errorf("Disabled() with %q = %v, want %v", v, got, want)
		}
	}
}

func TestStateDue(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "update-check.json")
	now := time.Now()
	if !LoadState(path).Due(now) {
		t.Fatal("missing state must be due")
	}
	if err := SaveState(path, State{CheckedAt: now, Latest: "v0.1.18"}); err != nil {
		t.Fatal(err)
	}
	s := LoadState(path)
	if s.Due(now.Add(time.Hour)) || !s.Due(now.Add(25*time.Hour)) || s.Latest != "v0.1.18" {
		t.Fatalf("state round-trip wrong: %+v", s)
	}
}

func archiveWith(t *testing.T, bin []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	if runtime.GOOS == "windows" {
		zw := zip.NewWriter(&buf)
		w, _ := zw.Create("trustabl.exe")
		w.Write(bin)
		zw.Close()
		return buf.Bytes()
	}
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	tw.WriteHeader(&tar.Header{Name: "LICENSE", Mode: 0o644, Size: 2, Typeflag: tar.TypeReg})
	tw.Write([]byte("hi"))
	tw.WriteHeader(&tar.Header{Name: "trustabl", Mode: 0o755, Size: int64(len(bin)), Typeflag: tar.TypeReg})
	tw.Write(bin)
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

// fakeGitHub serves releases/latest, checksums.txt and the platform archive.
func fakeGitHub(t *testing.T, tag string, archive []byte, badSum bool) *httptest.Server {
	t.Helper()
	name := ArchiveName(tag, runtime.GOOS, runtime.GOARCH)
	sum := sha256.Sum256(archive)
	hexSum := hex.EncodeToString(sum[:])
	if badSum {
		hexSum = hex.EncodeToString(make([]byte, 32))
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/repos/"+Repo+"/releases/latest", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, `{"tag_name":%q}`, tag)
	})
	mux.HandleFunc("/"+Repo+"/releases/download/"+tag+"/checksums.txt", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, "%s  other_file.tar.gz\n%s  %s\n", hexSum, hexSum, name)
	})
	mux.HandleFunc("/"+Repo+"/releases/download/"+tag+"/"+name, func(w http.ResponseWriter, _ *http.Request) {
		w.Write(archive)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestDownloadAndReplace(t *testing.T) {
	newBin := []byte("NEW BINARY v0.1.18")
	srv := fakeGitHub(t, "v0.1.18", archiveWith(t, newBin), false)
	c := &Client{APIBase: srv.URL, DownloadURL: srv.URL}

	tag, err := c.Latest(context.Background())
	if err != nil || tag != "v0.1.18" {
		t.Fatalf("Latest = %q, %v", tag, err)
	}
	bin, err := c.Download(context.Background(), tag)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(bin, newBin) {
		t.Fatalf("extracted %q", bin)
	}

	exe := filepath.Join(t.TempDir(), "trustabl")
	os.WriteFile(exe, []byte("OLD"), 0o755)
	if err := Replace(exe, bin); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(exe); !bytes.Equal(got, newBin) {
		t.Fatalf("binary not replaced: %q", got)
	}
	if _, err := os.Stat(exe + ".new"); !os.IsNotExist(err) {
		t.Fatal(".new left behind")
	}
}

func TestDownloadRejectsChecksumMismatch(t *testing.T) {
	srv := fakeGitHub(t, "v0.1.18", archiveWith(t, []byte("x")), true)
	c := &Client{APIBase: srv.URL, DownloadURL: srv.URL}
	if _, err := c.Download(context.Background(), "v0.1.18"); err == nil {
		t.Fatal("checksum mismatch must fail")
	}
}

func TestArchiveName(t *testing.T) {
	if got := ArchiveName("v0.1.18", "linux", "amd64"); got != "trustabl_0.1.18_linux_amd64.tar.gz" {
		t.Error(got)
	}
	if got := ArchiveName("v0.1.18", "windows", "amd64"); got != "trustabl_0.1.18_windows_amd64.zip" {
		t.Error(got)
	}
}
