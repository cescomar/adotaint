package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/cescomar/adotaint/internal/report"
)

// TestCanariesNeverReachOutput scans files whose script text, parameter defaults, variable
// values, conditions, expressions, display names, template paths and syntax errors carry
// markers: no marker may appear in the console, JSON, SARIF or baseline output or in stderr
// (SPEC §2.3), and no CI logging command either (SPEC §2.4).
func TestCanariesNeverReachOutput(t *testing.T) {
	root := filepath.Join("..", "..", "testdata", "canary", "repo")
	for _, args := range [][]string{
		{"scan", "--root", root, "azure-pipelines.yml", "broken.yml"}, // findings and diagnostics
		{"scan", "--root", root}, // discovery
	} {
		dir := t.TempDir()
		files := [][2]string{{"--json", "r.json"}, {"--sarif", "r.sarif"}, {"--baseline-out", "b.json"}, {"--facts", "f.json"}}
		for _, f := range files {
			args = append(args, f[0], filepath.Join(dir, f[1]))
		}
		var stdout, stderr bytes.Buffer
		code := run(args, &stdout, &stderr)
		if code == 3 {
			t.Fatalf("%v: %s", args, stderr.String())
		}
		outputs := []string{stdout.String(), stderr.String()}
		for _, f := range files {
			data, err := os.ReadFile(filepath.Join(dir, f[1]))
			if err != nil {
				t.Fatal(err)
			}
			outputs = append(outputs, string(data))
		}
		var report struct {
			Findings []json.RawMessage `json:"findings"`
		}
		if err := json.Unmarshal([]byte(outputs[2]), &report); err != nil || len(report.Findings) == 0 {
			t.Fatalf("%v: want findings in a valid report: %v", args, err)
		}
		for _, out := range outputs {
			if strings.Contains(out, "CANARY") || strings.Contains(out, "##vso[") {
				t.Fatalf("%v: output leaks file content:\n%s", args, out)
			}
		}
	}
}

// Exercise the documented Linux step offline, with a real archive and a wrong digest.
func TestCIChecksumFailure(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if runtime.GOOS == "windows" {
		// Prefer Git Bash over the Windows launcher for WSL.
		if git, e := exec.LookPath("git"); e == nil {
			path := filepath.Join(filepath.Dir(git), "..", "bin", "bash.exe")
			if _, e := os.Stat(path); e == nil {
				bash, err = path, nil
			}
		}
	}
	if err != nil {
		t.Skip("requires bash")
	}
	data, err := os.ReadFile(filepath.Join("..", "..", "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	_, rest, _ := strings.Cut(string(data), "- script: |\n")
	step, _, ok := strings.Cut(rest, "\n  displayName: adotaint")
	if !ok {
		t.Fatal("cannot locate the CI step")
	}
	step = strings.NewReplacer("<sha256 from checksums.txt>", strings.Repeat("0", 64),
		"$(Agent.TempDirectory)", "$work", "$(Build.ArtifactStagingDirectory)", "$work",
		"$(Build.SourcesDirectory)", "$work").Replace(step)
	cmd := exec.Command(bash, "--noprofile", "--norc", "-c", `export LC_ALL=C
work=$PWD
release=adotaint_v0.9.0_linux_amd64
mkdir "$release" || exit 10
printf '#!/bin/bash\necho scanned\n' > "$release/adotaint"
chmod +x "$release/adotaint"
tar czf release.tar.gz "$release" && rm -r "$release" || exit 11
curl() { cp "$work/release.tar.gz" "$3"; }
tar() { echo extracting; command tar "$@"; }
`+step)
	cmd.Dir = t.TempDir()
	out, err := cmd.CombinedOutput()
	if err == nil || !bytes.Contains(out, []byte("FAILED")) || bytes.Contains(out, []byte("extracting")) || bytes.Contains(out, []byte("scanned")) {
		t.Errorf("wrong digest must stop the step: %v\n%s", err, out)
	}
}

func TestScanErrors(t *testing.T) {
	root := filepath.Join("..", "..", "testdata", "cases", "YML001", "01-bash-source-branch-name", "repo")
	dir := t.TempDir()
	same := filepath.Join(dir, "report.out")
	for name, args := range map[string][]string{
		"missing entry":     {"scan", "--root", root, "missing.yml"},
		"entry outside":     {"scan", "--root", root, "../expected.json"},
		"bad fail-on":       {"scan", "--root", root, "--fail-on", "severe"},
		"missing root":      {"scan", "--root", filepath.Join(root, "nope")},
		"empty config flag": {"scan", "--root", root, "--config="},
		"unknown flag":      {"scan", "--##vso[task.complete]"},
		"repository syntax": {"scan", "--root", root, "--repository", "templates"},
		"repository self":   {"scan", "--root", root, "--repository", "self=" + root},
		"repository twice":  {"scan", "--root", root, "--repository", "t=" + root, "--repository", "t=" + root},
		"repository dir":    {"scan", "--root", root, "--repository", "t=" + filepath.Join(root, "nope")},
		"empty facts flag":  {"scan", "--root", root, "--facts="},
		"outputs collide":   {"scan", "--root", root, "--json", same, "--sarif", same},
		"outputs alias":     {"scan", "--root", root, "--format", "json", "--output", same, "--baseline-out", dir + string(filepath.Separator) + "x" + string(filepath.Separator) + ".." + string(filepath.Separator) + "report.out"},
	} {
		var stdout, stderr bytes.Buffer
		if code := run(args, &stdout, &stderr); code != 3 || strings.Contains(stderr.String(), "##vso[") {
			t.Errorf("%s: exit %d, stderr %q", name, code, stderr.String())
		}
	}
	if _, err := os.Stat(same); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("colliding outputs must be rejected before anything is written: %v", err)
	}
	// Two names of one existing file (a hard link) are the same output too.
	original, link := filepath.Join(dir, "a.json"), filepath.Join(dir, "b.sarif")
	if err := os.WriteFile(original, []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(original, link); err != nil {
		t.Skipf("hard links unsupported: %v", err)
	}
	var stdout, stderr bytes.Buffer
	if code := run([]string{"scan", "--root", root, "--json", original, "--sarif", link}, &stdout, &stderr); code != 3 {
		t.Errorf("hard-linked outputs: exit %d, stderr %q", code, stderr.String())
	}
	if data, _ := os.ReadFile(original); string(data) != "keep" {
		t.Errorf("hard-linked outputs must not be written: %q", data)
	}
}

func TestScanFlagsAfterEntriesAndJSONFile(t *testing.T) {
	root := filepath.Join("..", "..", "testdata", "cases", "YML001", "01-bash-source-branch-name", "repo")
	out := filepath.Join(t.TempDir(), "report.json")
	var stdout, stderr bytes.Buffer
	code := run([]string{"scan", "--root", root, "azure-pipelines.yml", "--json", out, "--fail-on", "Critical"}, &stdout, &stderr)
	if code != 0 || !strings.Contains(stdout.String(), "Exit 0:") {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, stdout.String(), stderr.String())
	}
	data, err := os.ReadFile(out)
	if err != nil || !bytes.Contains(data, []byte(`"YML001"`)) {
		t.Fatalf("report file: %v %s", err, data)
	}
}

// TestExitCodesOnBinary builds the command and checks every exit code end to end (SPEC §11).
func TestExitCodesOnBinary(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the binary")
	}
	bin := filepath.Join(t.TempDir(), "adotaint")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	cases := filepath.Join("..", "..", "testdata", "cases")
	for name, tc := range map[string]struct {
		args []string
		want int
	}{
		"clean":                 {[]string{"scan", "--root", filepath.Join(cases, "_engine", "23-discovery-ignores-multi-document", "repo")}, 0},
		"finding":               {[]string{"scan", "--root", filepath.Join(cases, "YML001", "01-bash-source-branch-name", "repo")}, 1},
		"finding below fail-on": {[]string{"scan", "--root", filepath.Join(cases, "YML002", "16-persist-credentials-true", "repo")}, 0},
		"incomplete":            {[]string{"scan", "--root", filepath.Join(cases, "_engine", "22-explicit-multi-document", "repo"), "multi.yml"}, 2},
		"incomplete allowed":    {[]string{"scan", "--allow-incomplete-coverage", "--root", filepath.Join(cases, "_engine", "22-explicit-multi-document", "repo"), "multi.yml"}, 0},
		"error":                 {[]string{"scan", "--root", filepath.Join(cases, "nope")}, 3},
	} {
		cmd := exec.Command(bin, tc.args...)
		cmd.Stdout, cmd.Stderr = nil, nil
		err := cmd.Run()
		code := 0
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			code = exit.ExitCode()
		} else if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if code != tc.want {
			t.Errorf("%s: exit %d, want %d", name, code, tc.want)
		}
	}
}

// In Azure Pipelines the BUILD_* variables describe the self or triggering repository: another
// checkout scanned in the same job, or self's own folder when a resource repository triggered
// the run, must not take that identity, or adoscope would join facts to the wrong pipelines.
func TestRepositoryDefaultsOnlyForTheirCheckout(t *testing.T) {
	const sha, other40 = "1111111111111111111111111111111111111111", "2222222222222222222222222222222222222222"
	self, other := t.TempDir(), t.TempDir()
	head := func(dir, content string) {
		if err := os.MkdirAll(filepath.Join(dir, ".git"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, ".git", "HEAD"), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	head(self, sha+"\n")
	t.Setenv("BUILD_REPOSITORY_PROVIDER", "TfsGit")
	t.Setenv("BUILD_REPOSITORY_LOCALPATH", self)
	t.Setenv("BUILD_REPOSITORY_ID", "self-id")
	t.Setenv("SYSTEM_TEAMPROJECTID", "project-id")
	t.Setenv("BUILD_SOURCEVERSION", sha)
	if r := repository(self, "", "", ""); r.RepositoryID == nil || *r.RepositoryID != "self-id" || r.Revision == nil || *r.Revision != sha || r.Provider == nil {
		t.Errorf("the triggering checkout lost its labels: %+v", r)
	}
	none := func(name string, r report.Repository) {
		if r.RepositoryID != nil || r.ProjectID != nil || r.Revision != nil || r.Provider != nil {
			t.Errorf("%s took the triggering repository's labels: %+v", name, r)
		}
	}
	none("another checkout", repository(other, "", "", ""))
	// A resource repository triggered the run: self is at the local path, but at another commit.
	t.Setenv("BUILD_SOURCEVERSION", other40)
	none("self at another commit", repository(self, "", "", ""))
	head(self, "ref: refs/heads/main\n")
	t.Setenv("BUILD_SOURCEVERSION", sha)
	none("a branch checkout", repository(self, "", "", ""))
	if r := repository(other, "other-id", "", "other-sha"); *r.RepositoryID != "other-id" || *r.Revision != "other-sha" {
		t.Errorf("flags must label any checkout: %+v", r)
	}
}
