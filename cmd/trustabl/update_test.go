package main

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/trustabl/trustabl/internal/selfupdate"
)

// latestOnly serves only releases/latest and counts calls.
func latestOnly(t *testing.T, tag string, calls *int32) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(calls, 1)
		if strings.HasSuffix(r.URL.Path, "/releases/latest") {
			fmt.Fprintf(w, `{"tag_name":%q}`, tag)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func testUpdater(t *testing.T, srv *httptest.Server, method selfupdate.Method, current string) *updater {
	t.Helper()
	dir := t.TempDir()
	exe := filepath.Join(dir, "trustabl")
	os.WriteFile(exe, []byte("OLD"), 0o755)
	return &updater{
		client:     &selfupdate.Client{APIBase: srv.URL, DownloadURL: srv.URL},
		current:    current,
		exe:        exe,
		method:     method,
		statePath:  filepath.Join(dir, "update-check.json"),
		now:        time.Now,
		checkTO:    2 * time.Second,
		downloadTO: 2 * time.Second,
	}
}

func TestAutoUpdateManagedPrintsHintOncePerDay(t *testing.T) {
	var calls int32
	srv := latestOnly(t, "v0.1.18", &calls)
	u := testUpdater(t, srv, selfupdate.Homebrew, "0.1.17")

	var out bytes.Buffer
	u.auto(&out)
	if !strings.Contains(out.String(), "brew upgrade trustabl") {
		t.Fatalf("want brew hint, got %q", out.String())
	}
	if got, _ := os.ReadFile(u.exe); string(got) != "OLD" {
		t.Fatal("a package-managed binary must never be touched")
	}

	out.Reset()
	u.auto(&out) // same day: no network, no output
	if out.Len() != 0 || atomic.LoadInt32(&calls) != 1 {
		t.Fatalf("second run must be silent and offline; out=%q calls=%d", out.String(), calls)
	}
}

func TestAutoUpdateSkipsDevAndCurrent(t *testing.T) {
	var calls int32
	srv := latestOnly(t, "v0.1.17", &calls)

	var out bytes.Buffer
	testUpdater(t, srv, selfupdate.Direct, "dev").auto(&out)
	if atomic.LoadInt32(&calls) != 0 {
		t.Fatal("dev build must not check")
	}
	testUpdater(t, srv, selfupdate.Direct, "0.1.17").auto(&out)
	if out.Len() != 0 {
		t.Fatalf("up to date must be silent, got %q", out.String())
	}
}

func TestAutoUpdateDirectFailureLeavesBinary(t *testing.T) {
	var calls int32
	srv := latestOnly(t, "v0.1.18", &calls) // archive 404s
	u := testUpdater(t, srv, selfupdate.Direct, "0.1.17")

	var out bytes.Buffer
	u.auto(&out)
	if !strings.Contains(out.String(), `trustabl update`) {
		t.Fatalf("want retry hint, got %q", out.String())
	}
	if got, _ := os.ReadFile(u.exe); string(got) != "OLD" {
		t.Fatal("failed download must keep the old binary")
	}
}
