package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/cescomar/adotaint/internal/report"
)

const unsafePipeline = "steps:\n- bash: echo $(Build.SourceBranchName)\n"

func writeFile(t *testing.T, path, content string) string {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

// scanJSON runs scan with --format json and returns the exit code, the report and stderr.
func scanJSON(t *testing.T, args ...string) (int, map[string]any, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := run(append([]string{"scan", "--format", "json"}, args...), &stdout, &stderr)
	var rep map[string]any
	if code != 3 {
		if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
			t.Fatalf("%v: %v\n%s", args, err, stdout.String())
		}
		validateReport(t, stdout.Bytes())
	}
	return code, rep, stderr.String()
}

func TestBaselineEndToEnd(t *testing.T) {
	root, dir := t.TempDir(), t.TempDir()
	writeFile(t, filepath.Join(root, "azure-pipelines.yml"), unsafePipeline)
	writeFile(t, filepath.Join(root, "b.yml"), "steps:\n- bash: echo safe\n")
	baseline := filepath.Join(dir, "baseline.json")

	if code, _, stderr := scanJSON(t, "--root", root, "--repository-id", "repo-a", "--baseline-out", baseline); code != 1 {
		t.Fatalf("first run: exit %d %s", code, stderr)
	}
	code, rep, _ := scanJSON(t, "--root", root, "--repository-id", "repo-a", "--baseline", baseline)
	summary := rep["baseline"].(map[string]any)
	if code != 0 || summary["existing"] != 1.0 || summary["new"] != 0.0 || !rep["findings"].([]any)[0].(map[string]any)["inBaseline"].(bool) {
		t.Fatalf("known finding failed the run: exit %d %v", code, summary)
	}
	if code, _, _ := scanJSON(t, "--root", root, "--repository-id", "repo-b", "--baseline", baseline); code != 3 {
		t.Errorf("baseline of another repository: exit %d", code)
	}

	// Gone, but only b.yml was scanned: not proof of a fix.
	_, rep, _ = scanJSON(t, "--root", root, "--baseline", baseline, "b.yml")
	if s := rep["baseline"].(map[string]any); s["unverified"] != 1.0 || s["resolved"] != 0.0 {
		t.Errorf("narrower scan counted as resolved: %v", s)
	}
	writeFile(t, filepath.Join(root, "azure-pipelines.yml"), "steps:\n- bash: echo \"$BUILD_SOURCEBRANCHNAME\"\n")
	_, rep, _ = scanJSON(t, "--root", root, "--baseline", baseline)
	if s := rep["baseline"].(map[string]any); s["resolved"] != 1.0 || s["unverified"] != 0.0 {
		t.Errorf("fixed finding not resolved: %v", s)
	}

	writeFile(t, filepath.Join(dir, "broken.json"), `{"tool":"adotaint","kind":"Baseline","schemaVersion":1,"findings":[{"ruleId":"YML001"}]}`)
	if code, _, _ := scanJSON(t, "--root", root, "--baseline", filepath.Join(dir, "broken.json")); code != 3 {
		t.Errorf("malformed baseline: exit %d", code)
	}
}

func TestUndefinedCodeVariablesCompleteness(t *testing.T) {
	const use = "steps:\n- bash: echo $(Target)\n"
	for _, tc := range []struct {
		name, yaml string
		complete   bool
		undefined  []string
		exit       int
	}{
		{"closed", use, true, []string{"Target"}, 0},
		{"group", "variables:\n- group: shared\n" + use, false, nil, 0},
		{"group with predefined names", "variables:\n- group: shared\nsteps:\n- bash: echo $(Build.BuildId) $(system.DefinitionId) $(Agent.Name) $(Pipeline.Workspace) $(Environment.Id) $(Resources.X) $(Release.X) $(Common.X)\n", true, nil, 0},
		{"group with mixed names", "variables:\n- group: shared\nsteps:\n- bash: echo $(Build.BuildId) $(Target)\n", false, nil, 0},
		{"group with lookalike", "variables:\n- group: shared\nsteps:\n- bash: echo $(BuildTarget)\n", false, nil, 0},
		{"matrix", "jobs:\n- job: build\n  strategy:\n    matrix:\n      linux: {Target: dev}\n  steps:\n  - bash: echo $(Target)\n", false, nil, 0},
		{"unread template", "variables:\n- template: missing.yml\n" + use, false, nil, 2},
		{"computed name", "parameters:\n- name: key\n  type: string\n  default: Target\nvariables:\n- name: ${{ parameters.key }}\n  value: safe\n" + use, false, nil, 0},
		{"transitive", "variables:\n- group: shared\n- name: Target\n  value: $(Indirect)\n" + use, false, nil, 0},
		{"known name", "variables:\n- group: shared\n- name: Target\n  value: safe\n" + use, true, nil, 0},
		{"argv only", "variables:\n- group: shared\nsteps:\n- task: PythonScript@0\n  inputs:\n    scriptPath: demo.py\n    arguments: $(Target)\n", true, nil, 0},
		{"mixed jobs", "jobs:\n- job: first\n  variables:\n  - group: shared\n  steps:\n  - bash: echo $(Target)\n- job: second\n  steps:\n  - bash: echo $(Known)\n", false, []string{"Known"}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeFile(t, filepath.Join(root, "main.yml"), tc.yaml)
			path := filepath.Join(root, "facts.json")
			code, _, stderr := scanJSON(t, "--root", root, "--facts", path, "main.yml")
			if code != tc.exit {
				t.Fatalf("exit %d, want %d: %s", code, tc.exit, stderr)
			}
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			validateAgainst(t, "facts", data)
			var got report.Facts
			if err := json.Unmarshal(data, &got); err != nil {
				t.Fatal(err)
			}
			p := got.Pipelines[0]
			if p.UndefinedVariablesInCodeSinksComplete != tc.complete || !slices.Equal(p.UndefinedVariablesInCodeSinks, tc.undefined) {
				t.Errorf("undefined variables %v, complete %v; want %v, %v", p.UndefinedVariablesInCodeSinks, p.UndefinedVariablesInCodeSinksComplete, tc.undefined, tc.complete)
			}
			if tc.exit == 0 && p.Coverage.Status != "Evaluated" {
				t.Errorf("list uncertainty changed overall facts coverage: %+v", p.Coverage)
			}
		})
	}
}

func TestSharedArgumentsFactsAndBaseline(t *testing.T) {
	root, dir := t.TempDir(), t.TempDir()
	writeFile(t, filepath.Join(root, "shared.yml"), `parameters:
- name: options
  type: object
  default: {}
steps:
- task: AzureCLI@2
  inputs:
    azureSubscription: Demo
    ${{ each v in parameters.options }}:
      ${{ v.key }}: ${{ v.value }}
    scriptLocation: scriptPath
    scriptPath: demo
    arguments: $(Build.SourceBranch)
`)
	for file, mode := range map[string]string{"argv.yml": "bash", "script.yml": "pscore"} {
		writeFile(t, filepath.Join(root, file), "steps:\n- template: shared.yml\n  parameters:\n    options:\n      scriptType: "+mode+"\n")
	}
	baseline, facts := filepath.Join(dir, "baseline.json"), filepath.Join(dir, "facts.json")
	code, before, stderr := scanJSON(t, "--root", root, "--baseline-out", baseline, "argv.yml")
	if code != 0 {
		t.Fatalf("argv only: exit %d %s", code, stderr)
	}
	first := before["findings"].([]any)[0].(map[string]any)
	code, after, stderr := scanJSON(t, "--root", root, "--baseline", baseline, "--facts", facts, "--fail-on", "High", "argv.yml", "script.yml")
	if code != 1 {
		t.Fatalf("a new caller reaches a shell: exit %d %s", code, stderr)
	}
	findings := after["findings"].([]any)
	summary := after["baseline"].(map[string]any)
	if len(findings) != 1 || summary["new"] != 1.0 || summary["existing"] != 0.0 {
		t.Fatalf("expected one escalated finding: %v %v", findings, summary)
	}
	current := findings[0].(map[string]any)
	if first["severity"] != "Medium" || current["severity"] != "High" || first["fingerprint"] != current["fingerprint"] || current["inBaseline"] != false {
		t.Fatalf("expected the same finding at higher severity: %v -> %v", first, current)
	}
	data, err := os.ReadFile(facts)
	if err != nil {
		t.Fatal(err)
	}
	var got report.Facts
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Pipelines) != 2 {
		t.Fatalf("expected facts for both callers: %+v", got.Pipelines)
	}
	for i, name := range []string{"argv.yml", "script.yml"} {
		p := got.Pipelines[i]
		var want []string
		if name == "script.yml" {
			want = []string{"Build.SourceBranch"}
		}
		if p.EntryPoint != name || *p.UntrustedSinkFindings != 1 || *p.UntrustedCodeSinkFindings != len(want) || !slices.Equal(p.VariablesInCodeSinks, want) {
			t.Errorf("wrong facts for %s: %+v", name, p)
		}
	}
}

func TestSuppressionsEndToEnd(t *testing.T) {
	root, dir := t.TempDir(), t.TempDir()
	writeFile(t, filepath.Join(root, "azure-pipelines.yml"), unsafePipeline)
	_, rep, _ := scanJSON(t, "--root", root)
	fp := rep["findings"].([]any)[0].(map[string]any)["fingerprint"].(string)

	for expires, want := range map[string]struct {
		code  int
		state string
	}{"2999-12-31": {0, "Active"}, "2000-01-01": {1, "Expired"}} {
		cfg := writeFile(t, filepath.Join(dir, "c.yml"), "suppressions:\n- rule: YML001\n  fingerprint: "+fp+"\n  reason: reviewed\n  expires: "+expires+"\n")
		code, rep, stderr := scanJSON(t, "--root", root, "--config", cfg)
		state := rep["suppressions"].([]any)[0].(map[string]any)["state"]
		if code != want.code || state != want.state {
			t.Errorf("expires %s: exit %d state %v, want %d %s", expires, code, state, want.code, want.state)
		}
		if want.state == "Expired" && !strings.Contains(stderr, "expired on 2000-01-01") {
			t.Errorf("no warning for an expired suppression: %q", stderr)
		}
	}

	// An expired entry next to its renewal: the finding stays suppressed, so no warning.
	entry := "- rule: YML001\n  fingerprint: " + fp + "\n  reason: reviewed\n  expires: "
	cfg := writeFile(t, filepath.Join(dir, "c.yml"), "suppressions:\n"+entry+"2000-01-01\n"+entry+"2999-12-31\n")
	if code, _, stderr := scanJSON(t, "--root", root, "--config", cfg); code != 0 || strings.Contains(stderr, "reported again") {
		t.Errorf("renewed suppression: exit %d, stderr %q", code, stderr)
	}
}

func TestOutputFormats(t *testing.T) {
	root := filepath.Join("..", "..", "testdata", "cases", "YML001", "01-bash-source-branch-name", "repo")
	dir := t.TempDir()
	runs := make([][3]string, 2)
	for i := range runs {
		var stdout, stderr bytes.Buffer
		js, sarif := filepath.Join(dir, "r.json"), filepath.Join(dir, "r.sarif")
		if code := run([]string{"scan", "--root", root, "--json", js, "--sarif", sarif}, &stdout, &stderr); code != 1 {
			t.Fatalf("exit %d: %s", code, stderr.String())
		}
		j, _ := os.ReadFile(js)
		s, _ := os.ReadFile(sarif)
		runs[i] = [3]string{stdout.String(), string(j), string(s)}
	}
	generated := regexp.MustCompile(`"generatedAt": "[^"]*"`)
	for i, name := range []string{"console", "json", "sarif"} {
		a, b := generated.ReplaceAllString(runs[0][i], ""), generated.ReplaceAllString(runs[1][i], "")
		if a != b {
			t.Errorf("%s differs between two runs", name)
		}
	}
	if !strings.Contains(runs[0][0], "azure-pipelines.yml:8:24:") || !strings.Contains(runs[0][2], `"adotaint/v1"`) {
		t.Errorf("console or SARIF content:\n%s\n%s", runs[0][0], runs[0][2])
	}

	out := filepath.Join(dir, "out.sarif")
	var stdout, stderr bytes.Buffer
	if code := run([]string{"scan", "--root", root, "--format", "sarif", "--output", out}, &stdout, &stderr); code != 1 || stdout.Len() != 0 {
		t.Errorf("--output: exit %d, stdout %q", code, stdout.String())
	}
	for _, args := range [][]string{{"--format", "html"}, {"--output="}, {"--sarif="}, {"--baseline", filepath.Join(dir, "missing.json")}} {
		if code := run(append([]string{"scan", "--root", root}, args...), &stdout, &stderr); code != 3 {
			t.Errorf("%v: exit %d", args, code)
		}
	}
}
