package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// azureTemplate is templates/azure-pipelines.yml, the pipeline users copy.
type azureTemplate struct {
	Variables []struct{ Name, Value string }
	Steps     []struct {
		Bash        string
		DisplayName string `yaml:"displayName"`
		Env         map[string]string
	}
}

func readTemplate(t *testing.T) azureTemplate {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "templates", "azure-pipelines.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var tpl azureTemplate
	if err := yaml.Unmarshal(data, &tpl); err != nil {
		t.Fatal(err)
	}
	return tpl
}

// command prepares the template's script step with that name as the agent runs it: its env
// with the template's own variables, changed by vars, then the agent's environment.
func (tpl azureTemplate) command(t *testing.T, name, prelude string, vars map[string]string, agent ...string) *exec.Cmd {
	t.Helper()
	values := map[string]string{"Build.Repository.ID": "11111111-1111-1111-1111-111111111111", "Build.SourceVersion": strings.Repeat("a", 40)}
	for _, v := range tpl.Variables {
		values[v.Name] = v.Value
	}
	for k, v := range vars {
		if _, ok := values[k]; !ok {
			t.Fatalf("the template has no variable %s", k)
		}
		values[k] = v
	}
	macro := regexp.MustCompile(`\$\(([\w.]+)\)|\$\{\{ variables\.(\w+) \}\}`)
	var expand func(string) string
	expand = func(s string) string {
		return macro.ReplaceAllStringFunc(s, func(m string) string {
			names := macro.FindStringSubmatch(m)
			v, ok := values[names[1]+names[2]]
			if !ok {
				t.Fatalf("%s is not defined in the template", m)
			}
			return expand(v)
		})
	}
	for _, step := range tpl.Steps {
		if step.DisplayName != name {
			continue
		}
		cmd := exec.Command(bash(t), "--noprofile", "--norc", "-c", prelude+step.Bash)
		cmd.Env = append(os.Environ(), agent...)
		for k, v := range step.Env {
			cmd.Env = append(cmd.Env, k+"="+expand(v))
		}
		return cmd
	}
	t.Fatalf("the template has no step %q", name)
	return nil
}

func bash(t *testing.T) string {
	t.Helper()
	path, err := exec.LookPath("bash")
	if runtime.GOOS == "windows" {
		// Prefer Git Bash over the Windows launcher for WSL.
		if git, e := exec.LookPath("git"); e == nil {
			if p := filepath.Join(filepath.Dir(git), "..", "bin", "bash.exe"); exists(p) {
				path, err = p, nil
			}
		}
	}
	if err != nil {
		t.Skip("requires bash")
	}
	return path
}

func exists(path string) bool { _, err := os.Stat(path); return err == nil }

// The template and its config must pass adotaint itself, and pin a release.
func TestTemplateIsClean(t *testing.T) {
	dir := filepath.Join("..", "..", "templates")
	if code, out, errOut := runCLI("scan", "--root", dir, "--fail-on", "Info", "--config", filepath.Join(dir, "adotaint.config.yml"), "azure-pipelines.yml"); code != 0 {
		t.Errorf("exit %d\n%s%s", code, out, errOut)
	}
	pins := map[string]string{}
	for _, v := range readTemplate(t).Variables {
		pins[v.Name] = v.Value
	}
	if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(pins["adotaintSha256"]) || !regexp.MustCompile(`^v\d+\.\d+\.\d+$`).MatchString(pins["adotaintVersion"]) {
		t.Errorf("pins %q %q: not a release and its digest", pins["adotaintVersion"], pins["adotaintSha256"])
	}
}

func TestTemplateChecksumFailure(t *testing.T) {
	work := t.TempDir()
	cmd := readTemplate(t).command(t, "Get adotaint", `export LC_ALL=C
curl() { echo other > "$3"; }
tar() { echo extracting; }
`, map[string]string{"adotaintSha256": strings.Repeat("0", 64)}, "AGENT_TEMPDIRECTORY="+filepath.ToSlash(work))
	out, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "FAILED") || strings.Contains(string(out), "extracting") {
		t.Errorf("a wrong digest must stop the step: %v\n%s", err, out)
	}
}

func TestTemplateScan(t *testing.T) {
	tpl := readTemplate(t)
	work := t.TempDir()
	write := func(name, text string) {
		t.Helper()
		path := filepath.Join(work, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	build := exec.Command("go", "build", "-o", filepath.Join(work, "adotaint"), ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	out := filepath.Join(work, "staging", "adotaint")
	scan := func(want int, contains string, vars map[string]string) {
		t.Helper()
		slash := filepath.ToSlash(work)
		cmd := tpl.command(t, "Scan pipelines", "", vars, "PIPELINE_WORKSPACE="+slash, "AGENT_TEMPDIRECTORY="+slash, "BUILD_ARTIFACTSTAGINGDIRECTORY="+slash+"/staging")
		text, _ := cmd.CombinedOutput()
		if got := cmd.ProcessState.ExitCode(); got != want || !strings.Contains(string(text), contains) {
			t.Errorf("exit %d, want %d with %q\n%s", got, want, contains, text)
		}
	}
	const settings = "self/.azuredevops/adotaint/"

	write("self/azure-pipelines.yml", "steps:\n- bash: echo $(Build.SourceBranch)\n")
	write(settings+"azure-pipelines.yml", "steps:\n- bash: echo ok\n")
	scan(1, "No baseline yet", nil)
	for _, name := range []string{"adotaint.sarif", "report.json", "adotaint.baseline.json"} {
		if !exists(filepath.Join(out, name)) {
			t.Errorf("missing %s", name)
		}
	}
	scan(0, "", map[string]string{"failOn": "None"})

	// The baseline of the run, committed next to the configuration, accepts what it holds.
	baseline, err := os.ReadFile(filepath.Join(out, "adotaint.baseline.json"))
	if err != nil {
		t.Fatal(err)
	}
	write(settings+"adotaint.baseline.json", string(baseline))
	scan(0, "in baseline: 1", nil)
	write("self/new.yml", "steps:\n- bash: echo $(Build.SourceVersionMessage)\n")
	scan(1, "new: 1", nil)
	write(settings+"adotaint.config.yml", "entryPoints: [azure-pipelines.yml]\n")
	scan(0, "(Explicit)", nil)
	write(settings+"adotaint.config.yml", "entryPoint: [azure-pipelines.yml]\n")
	scan(3, "the scan did not run", nil)
	scan(3, "settings folder does not exist", map[string]string{"settings": "self/typo"}) // never the defaults instead

	// CENTRAL: another checkout, its templates in a third one, the settings in this one.
	write("app/azure-pipelines.yml", "steps:\n- template: t.yml@shared\n")
	write("shared/t.yml", "steps:\n- bash: echo ok\n")
	write("self/app/adotaint.config.yml", "entryPoints: [azure-pipelines.yml]\n")
	id, version := "22222222-2222-2222-2222-222222222222", strings.Repeat("b", 40)
	central := map[string]string{"target": "app", "settings": "self/app", "targetId": id, "targetVersion": version}
	scan(2, "could not be analyzed", central)
	central["acceptIncomplete"] = "true"
	scan(0, "ExternalTemplate", central)
	central["acceptIncomplete"], central["templateRepositories"] = "false", "shared=shared"
	scan(0, "1 fully evaluated", central)
	report, err := os.ReadFile(filepath.Join(out, "report.json"))
	if err != nil || !strings.Contains(string(report), id) || !strings.Contains(string(report), version) {
		t.Errorf("the report must name the scanned repository and its commit: %v", err)
	}
}
