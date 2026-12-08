package source

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func write(t *testing.T, root, rel, content string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestClean(t *testing.T) {
	ok := map[string]string{
		"a.yml":                  "a.yml",
		"t/../a.yml":             "a.yml",
		"pipelines/./x/../y.yml": "pipelines/y.yml",
	}
	for in, want := range ok {
		if got, reason := Clean(in); got != want || reason != "" {
			t.Errorf("Clean(%q) = %q %q, want %q", in, got, reason, want)
		}
	}
	for _, bad := range []string{"", "../a.yml", "a/../../b.yml", "/etc/passwd", "C:/x.yml", `a\b.yml`, "a.yml:stream", "a\x00.yml",
		"CON.yml", "dir/nul", "lpt1.txt", "a.yml.", "a.yml ", ".git/config", ".GIT/HEAD", "bad\xff.yml", ".."} {
		if _, reason := Clean(bad); reason != ReasonPathOutsideRoot {
			t.Errorf("Clean(%q) accepted", bad)
		}
	}
}

func TestRead(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "pipelines/a.yml", "steps: []\n")
	write(t, dir, "big.yml", strings.Repeat("x", 64))
	write(t, dir, "small.yml", "x")
	r, err := Open(dir, 32, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if data, reason := r.Read("pipelines/a.yml"); reason != "" || string(data) != "steps: []\n" {
		t.Fatalf("Read = %q %q", data, reason)
	}
	cases := map[string]string{
		"missing.yml":       ReasonTemplateNotFound,
		"Pipelines/a.yml":   ReasonTemplateNotFound, // case must match exactly, on every OS
		"pipelines/A.yml":   ReasonTemplateNotFound,
		"pipelines":         ReasonTemplateNotFound, // a directory is not a file
		"pipelines/a.yml/x": ReasonTemplateNotFound,
		"../outside.yml":    ReasonPathOutsideRoot,
		"big.yml":           ReasonLimitFileSize,
	}
	for p, want := range cases {
		if _, reason := r.Read(p); reason != want {
			t.Errorf("Read(%q) = %q, want %q", p, reason, want)
		}
	}

	total, _ := Open(dir, 32, 10) // a.yml is exactly 10 bytes
	if _, reason := total.Read("pipelines/a.yml"); reason != "" {
		t.Fatalf("first read within the total budget failed: %s", reason)
	}
	if _, reason := total.Read("small.yml"); reason != ReasonLimitTotalBytes {
		t.Fatalf("total budget not enforced: %q", reason)
	}
	if r.Label() != filepath.Base(r.dir) || strings.ContainsAny(r.Label(), `/\`) {
		t.Fatalf("label %q must be the directory name only", r.Label())
	}
}

func TestReadRefusesLinks(t *testing.T) {
	dir := t.TempDir()
	outside := t.TempDir()
	write(t, outside, "secret.yml", "steps: []\n")
	write(t, dir, "real/a.yml", "steps: []\n")
	if err := os.Symlink(filepath.Join(outside, "secret.yml"), filepath.Join(dir, "link.yml")); err != nil {
		t.Skipf("cannot create symlinks here: %v", err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "linkdir")); err != nil {
		t.Skipf("cannot create directory symlinks here: %v", err)
	}
	r, err := Open(dir, 1<<20, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"link.yml", "linkdir/secret.yml"} {
		if _, reason := r.Read(p); reason != ReasonLinkNotFollowed {
			t.Errorf("Read(%q) = %q, want LinkNotFollowed", p, reason)
		}
	}
	files, _ := r.Discover(nil)
	if strings.Join(files, ",") != "real/a.yml" {
		t.Errorf("Discover followed a link: %v", files)
	}
}

func TestReadUnreadable(t *testing.T) {
	if runtime.GOOS == "windows" || os.Getuid() == 0 {
		t.Skip("permissions cannot make a file unreadable here")
	}
	dir := t.TempDir()
	write(t, dir, "locked.yml", "steps: []\n")
	if err := os.Chmod(filepath.Join(dir, "locked.yml"), 0); err != nil {
		t.Fatal(err)
	}
	r, _ := Open(dir, 1<<20, 1<<20)
	if _, reason := r.Read("locked.yml"); reason != ReasonUnreadable {
		t.Fatalf("Read = %q, want Unreadable", reason)
	}
}

func TestDiscover(t *testing.T) {
	dir := t.TempDir()
	for _, p := range []string{"azure-pipelines.yml", "b/x.YAML", "node_modules/m.yml", ".git/h.yml", "vendor/v.yml", "README.md"} {
		write(t, dir, p, "steps: []\n")
	}
	r, _ := Open(dir, 1<<20, 1<<20)
	files, incomplete := r.Discover([]string{"node_modules", "vendor"})
	if incomplete || strings.Join(files, ",") != "azure-pipelines.yml,b/x.YAML" {
		t.Fatalf("Discover = %v %v", files, incomplete)
	}
}

// A file Git and Linux accept but this reader refuses must not disappear silently.
func TestDiscoverReportsRefusedNames(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows cannot create these names")
	}
	// "trailing.yml." would not be a YAML file at all; a refused directory keeps the extension.
	for _, name := range []string{"con.yml", "trailing./x.yml"} {
		dir := t.TempDir()
		write(t, dir, "azure-pipelines.yml", "steps: []\n")
		write(t, dir, name, "steps: []\n")
		r, _ := Open(dir, 1<<20, 1<<20)
		if files, incomplete := r.Discover(nil); !incomplete || strings.Join(files, ",") != "azure-pipelines.yml" {
			t.Errorf("%s: files %v, incomplete %v", name, files, incomplete)
		}
	}
}

// A mapped checkout shares the run's totalBytes budget (SPEC §5.2): reading 30 bytes from
// each of two roots with a 50-byte budget must stop at the second.
func TestSiblingSharesTotalBytes(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	write(t, a, "x.yml", strings.Repeat("a", 30))
	write(t, b, "y.yml", strings.Repeat("b", 30))
	ra, _ := Open(a, 100, 50)
	rb, err := ra.Sibling(b)
	if err != nil {
		t.Fatal(err)
	}
	if _, reason := ra.Read("x.yml"); reason != "" {
		t.Fatal(reason)
	}
	if _, reason := rb.Read("y.yml"); reason != ReasonLimitTotalBytes {
		t.Errorf("second root read %q, want %s", reason, ReasonLimitTotalBytes)
	}
}
