package ingestion

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// symlinkOrSkip creates a symlink, skipping the test where the platform or
// account cannot (Windows without developer mode).
func symlinkOrSkip(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
}

func writeFixture(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for rel, body := range files {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func scanFiles(t *testing.T, target string) ([]string, *Source) {
	t.Helper()
	src, err := Resolve(context.Background(), target, nil)
	if err != nil {
		t.Fatalf("Resolve(%s): %v", target, err)
	}
	defer src.Cleanup()
	m, err := Normalize(src, nil)
	if err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	return m.PythonFiles, src
}

var symlinkFixture = map[string]string{
	"agent.py":     "def f():\n    pass\n",
	"pkg/tools.py": "def g():\n    pass\n",
}

func TestResolve_SymlinkedRootMatchesRealRoot(t *testing.T) {
	base := t.TempDir()
	real := filepath.Join(base, "real")
	link := filepath.Join(base, "link")
	writeFixture(t, real, symlinkFixture)
	symlinkOrSkip(t, real, link)

	want, _ := scanFiles(t, real)
	got, src := scanFiles(t, link)
	if len(want) != 2 {
		t.Fatalf("real root saw %v, want 2 python files", want)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("symlinked root files = %v, want %v (relative paths must match the real root)", got, want)
	}
	if src.DisplayPath != link {
		t.Errorf("DisplayPath = %q, want the path the user gave %q", src.DisplayPath, link)
	}
}

func TestResolve_BrokenSymlinkRootErrors(t *testing.T) {
	base := t.TempDir()
	link := filepath.Join(base, "broken")
	symlinkOrSkip(t, filepath.Join(base, "missing"), link)
	_, err := Resolve(context.Background(), link, nil)
	if err == nil {
		t.Fatal("broken symlink root must be an error, not an empty scan")
	}
	if !strings.Contains(err.Error(), link) {
		t.Errorf("error %q should name the path the user gave", err)
	}
}

func TestResolve_SymlinkToFileRootErrors(t *testing.T) {
	base := t.TempDir()
	writeFixture(t, base, map[string]string{"a.py": "x=1\n"})
	link := filepath.Join(base, "filelink")
	symlinkOrSkip(t, filepath.Join(base, "a.py"), link)
	if _, err := Resolve(context.Background(), link, nil); err == nil {
		t.Fatal("symlink to a file must not resolve as a directory root")
	}
}

func TestResolve_RegularRootUnchanged(t *testing.T) {
	real := t.TempDir()
	writeFixture(t, real, symlinkFixture)
	abs, _ := filepath.Abs(real)
	files, src := scanFiles(t, real)
	if len(files) != 2 {
		t.Errorf("regular root saw %v, want 2 files", files)
	}
	if src.RootPath != abs || src.DisplayPath != abs {
		t.Errorf("regular root: RootPath=%q DisplayPath=%q, want both %q", src.RootPath, src.DisplayPath, abs)
	}
}

// Links inside the tree are still not followed: a symlinked directory is not
// descended and a symlinked file is not read, for real and symlinked roots alike.
func TestNormalize_InnerSymlinksStillNotFollowed(t *testing.T) {
	base := t.TempDir()
	outside := filepath.Join(base, "outside")
	writeFixture(t, outside, map[string]string{"secret.py": "s=1\n"})
	real := filepath.Join(base, "real")
	writeFixture(t, real, map[string]string{"agent.py": "a=1\n"})
	symlinkOrSkip(t, outside, filepath.Join(real, "dirlink"))
	symlinkOrSkip(t, filepath.Join(outside, "secret.py"), filepath.Join(real, "filelink.py"))
	symlinkOrSkip(t, real, filepath.Join(real, "loop"))
	rootLink := filepath.Join(base, "rootlink")
	symlinkOrSkip(t, real, rootLink)

	for _, target := range []string{real, rootLink} {
		files, _ := scanFiles(t, target)
		if !reflect.DeepEqual(files, []string{"agent.py"}) {
			t.Errorf("target %s: files = %v, want only agent.py (inner symlinks must not be followed)", target, files)
		}
	}
}
