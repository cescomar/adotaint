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

func readFacts(t *testing.T, path string) report.Facts {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	validateAgainst(t, "facts", data)
	var got report.Facts
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	return got
}

func TestScanRoot(t *testing.T) {
	t.Chdir(t.TempDir())
	writeFile(t, "pipeline.yml", unsafePipeline)
	for _, tc := range []struct {
		args []string
		exit int
	}{
		{nil, 1},
		{[]string{"--root", ""}, 3},
		{[]string{"--root=", "--root", "."}, 1},
		{[]string{"--root", ".", "--root="}, 3},
	} {
		var stdout, stderr bytes.Buffer
		if code := run(append([]string{"scan"}, tc.args...), &stdout, &stderr); code != tc.exit {
			t.Errorf("%q: exit %d, want %d: %s", tc.args, code, tc.exit, stderr.String())
		}
	}
}

func TestEmptyConfigEntryPoints(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "pipeline.yml"), unsafePipeline)
	config := filepath.Join(t.TempDir(), "config.yml")
	for body, want := range map[string]int{"entryPoints: []\n": 3, "rules: {}\n": 1} {
		writeFile(t, config, body)
		if code, _, stderr := scanJSON(t, "--root", root, "--config", config); code != want {
			t.Errorf("%q: exit %d, want %d: %s", body, code, want, stderr)
		}
	}
}

func TestTaskArgumentSinks(t *testing.T) {
	for _, tc := range []struct {
		task, mode, input string
		gap               string
	}{
		{"PowerShellOnTargetMachines@3", "ScriptType: Inline", "NewPsSessionOptionArguments", ""},
		{"PowerShellOnTargetMachines@3", "ScriptType: FilePath", "NewPsSessionOptionArguments", ""},
		{"PowerShellOnTargetMachines@3", "ScriptType: $(mode)", "NewPsSessionOptionArguments", "DynamicValue"},
		{"SSH@0.284.0", "runOptions: script", "args", ""},
		{"SSH@0.284", "runOptions: script", "args", "UnknownTaskVersion"},
		{"SSH@0.a.0", "runOptions: script", "args", "UnknownTaskVersion"},
		{"SSH@99.1.2", "runOptions: script", "args", "UnknownTaskVersion"},
		{"91443475-df55-4874-944b-39253b558790@0", "runOptions: script", "args", "UnknownTaskVersion"},
		{"91443475-df55-4874-944b-39253b558790@0", "runOptions: commands", "commands", "UnknownTaskVersion"},
		{"${{ parameters.task }}", "runOptions: commands", "commands", "DynamicValue"},
	} {
		t.Run(tc.task+"/"+tc.mode, func(t *testing.T) {
			root := t.TempDir()
			writeFile(t, filepath.Join(root, "p.yml"), "steps:\n- task: "+tc.task+"\n  inputs:\n    "+tc.mode+"\n    "+tc.input+": $(Build.SourceBranchName) $(System.AccessToken)\n")
			path := filepath.Join(root, "facts.json")
			code, rep, stderr := scanJSON(t, "--root", root, "--facts", path, "p.yml")
			if code == 3 {
				t.Fatal(stderr)
			}
			p := readFacts(t, path).Pipelines[0]
			if tc.gap != "" && !slices.Contains(p.Coverage.Reasons, tc.gap) {
				t.Errorf("want %s, got %+v", tc.gap, p.Coverage)
			}
			findings := rep["findings"].([]any)
			if tc.gap != "" && tc.input != "NewPsSessionOptionArguments" {
				if code != 2 || len(findings) != 0 {
					t.Errorf("expected a gap only: exit %d, %d findings", code, len(findings))
				}
				return
			}
			if code != 1 || len(findings) != 2 || !slices.Equal(p.VariablesInCodeSinks, []string{"Build.SourceBranchName", "System.AccessToken"}) {
				t.Fatalf("exit %d, %d findings, code inputs %v", code, len(findings), p.VariablesInCodeSinks)
			}
			for i, want := range []string{"YML001 High Arguments:Build.SourceBranchName", "YML009 Medium Arguments:System.AccessToken"} {
				f := findings[i].(map[string]any)
				if got := f["ruleId"].(string) + " " + f["severity"].(string) + " " + f["key"].(string); got != want {
					t.Errorf("got %s, want %s", got, want)
				}
			}
		})
	}
}

func TestExtendedPipelineResources(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "a.yml"), "extends: {template: upstream.yml}\n")
	writeFile(t, filepath.Join(root, "b.yml"), "extends: {template: shared.yml}\n")
	writeFile(t, filepath.Join(root, "upstream.yml"), `resources:
  pipelines:
  - pipeline: up
    source: sourcePipeline
extends: {template: shared.yml}
`)
	writeFile(t, filepath.Join(root, "shared.yml"), `steps:
- bash: echo $(resources.pipeline.up.sourceBranch) $(resources.pipeline.up.requestedFor)
- bash: echo ${{ variables['resources.pipeline.up.sourceBranch'] }}
`)
	code, rep, stderr := scanJSON(t, "--root", root, "a.yml", "b.yml")
	if code != 1 {
		t.Fatalf("exit %d, want 1: %s", code, stderr)
	}
	findings := rep["findings"].([]any)
	if len(findings) != 2 {
		t.Fatalf("want two runtime reads: %v", findings)
	}
	for _, finding := range findings {
		f := finding.(map[string]any)
		if f["severity"] != "High" || !slices.Equal(f["entryPoints"].([]any), []any{"a.yml"}) {
			t.Errorf("wrong scope: %v", f)
		}
	}
}

func TestSetVariableFlags(t *testing.T) {
	for flag, want := range map[string][]string{
		"isOutput= TrUe ":                   {"pub.x"},
		"isOutput=1":                        {"copied", "x"},
		" isOutput=true":                    {"copied", "x"},
		"isOutput=$(publish)":               {"pub.x"},
		"isOutput=$(disabled)":              {"copied", "x"},
		"isOutput=${{ variables.publish }}": {"pub.x"},
		"isOutput=${{ parameters.q }}":      {"pub.x"},
		"isOutput=$(unknown)":               {"copied", "pub.x", "x"},
		"isOutput=${{ parameters.p }}":      {"copied", "pub.x", "x"},
		"isOutput=$FLAG":                    {"copied", "pub.x", "x"},
		"issecret= TRUE ":                   {"x"},
		"issecret=$(publish)":               {"x"},
		"issecret=$(unknown)":               {"copied", "x"},
	} {
		t.Run(flag, func(t *testing.T) {
			root := t.TempDir()
			writeFile(t, filepath.Join(root, "p.yml"), `parameters:
- name: p
  type: boolean
  default: true
- name: q
  type: string
  default: 'true'
  values: ['true']
variables: {publish: true, disabled: false, x: safe}
steps:
- bash: echo "##vso[task.setvariable variable=x;`+flag+`]$BUILD_SOURCEBRANCHNAME"
  name: pub
- bash: echo "##vso[task.setvariable variable=copied]$X"
- bash: echo $(x) $(pub.x) $(copied)
`)
			code, rep, stderr := scanJSON(t, "--root", root, "p.yml")
			if code != 1 {
				t.Fatalf("exit %d, want 1: %s", code, stderr)
			}
			var got []string
			for _, finding := range rep["findings"].([]any) {
				got = append(got, finding.(map[string]any)["via"].(string))
			}
			slices.Sort(got)
			if !slices.Equal(got, want) {
				t.Errorf("tainted %v, want %v", got, want)
			}
		})
	}
}

func TestUpdateBuildNumber(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "p.yml"), `name: stable
jobs:
- job: producer
  steps:
  - bash: |
      echo "##vso[build.updatebuildnumber]$BUILD_SOURCEBRANCHNAME"
      echo $(Build.BuildNumber)
    target:
      settableVariables: none
  - bash: echo "##vso[build.updatebuildnumber]stable"
  - bash: echo $(Build.BuildNumber)
    name: consumer
- job: independent
  steps:
  - bash: echo $(Build.BuildNumber)
`)
	code, rep, stderr := scanJSON(t, "--root", root, "p.yml")
	if code != 1 {
		t.Fatalf("exit %d, want 1: %s", code, stderr)
	}
	findings := rep["findings"].([]any)
	if len(findings) != 1 {
		t.Fatalf("want one later read in the same job, got %v", findings)
	}
	f := findings[0].(map[string]any)
	if f["via"] != "Build.BuildNumber" || !strings.Contains(f["structuralPath"].(string), "steps[consumer]") || !strings.Contains(f["detail"].(string), "build.updatebuildnumber") {
		t.Errorf("wrong runtime flow: %v", f)
	}
}

func TestEntryPointInventory(t *testing.T) {
	root, dir := t.TempDir(), t.TempDir()
	writeFile(t, filepath.Join(root, "first.yml"), "steps:\n- template: second.yml\n  parameters: {label: demo}\n")
	writeFile(t, filepath.Join(root, "second.yml"), `parameters:
- name: label
  type: string
  default: $(Build.SourceBranch)
steps:
- bash: echo ${{ parameters.label }}
`)
	inventory := writeFile(t, filepath.Join(dir, "entries.json"), `["first.yml","second.yml","second.yml"]`)
	path := filepath.Join(dir, "facts.json")
	code, rep, stderr := scanJSON(t, "--root", root, "--entry-points", inventory, "--facts", path)
	if code != 1 {
		t.Fatalf("standalone use of second.yml: exit %d %s", code, stderr)
	}
	facts := readFacts(t, path)
	if facts.EntryPointSource != "Explicit" || len(facts.Pipelines) != 2 || facts.Pipelines[1].EntryPoint != "second.yml" || *facts.Pipelines[0].UntrustedCodeSinkFindings != 0 || *facts.Pipelines[1].UntrustedCodeSinkFindings != 1 {
		t.Fatalf("wrong definition coverage: %+v", facts)
	}
	f := rep["findings"].([]any)[0].(map[string]any)
	if f["ruleId"] != "YML001" || f["severity"] != "High" || !slices.Equal(f["entryPoints"].([]any), []any{"second.yml"}) {
		t.Errorf("wrong finding: %v", f)
	}
	for _, extra := range [][]string{{"first.yml"}, {"--entry-points", inventory}} {
		if code, _, _ := scanJSON(t, append([]string{"--root", root, "--entry-points", inventory}, extra...)...); code != 3 {
			t.Errorf("ambiguous inventory %v: exit %d", extra, code)
		}
	}
	// encoding/json silently replaces invalid UTF-8; that would scan this different file.
	writeFile(t, filepath.Join(root, "x\ufffd.yml"), "steps:\n- bash: echo safe\n")
	for _, bad := range []string{"[]", "null", `["first.yml",null]`, `["first.yml"] garbage`, `["../outside.yml"]`, `["missing.yml"]`, "[\"x\xff.yml\"]"} {
		writeFile(t, inventory, bad)
		if code, _, _ := scanJSON(t, "--root", root, "--entry-points", inventory); code != 3 {
			t.Errorf("invalid inventory %s: exit %d", bad, code)
		}
	}
}

func TestMappedRevisionLabels(t *testing.T) {
	root, mapped := t.TempDir(), t.TempDir()
	writeFile(t, filepath.Join(root, "main.yml"), "steps:\n- template: build.yml@shared\n")
	path := filepath.Join(root, "facts.json")
	self := strings.Repeat("a", 40)
	args := []string{"--root", root, "--revision", self, "--repository", "shared=" + mapped, "--facts", path, "main.yml"}
	for i, yaml := range []string{"steps:\n- bash: echo ok\n", unsafePipeline} {
		writeFile(t, filepath.Join(mapped, "build.yml"), yaml)
		sha := strings.Repeat([]string{"b", "c"}[i], 40)
		if code, _, stderr := scanJSON(t, append(args, "--repository-revision", "shared="+sha)...); code != i {
			t.Fatalf("snapshot %d: exit %d %s", i, code, stderr)
		}
		facts := readFacts(t, path)
		if *facts.Repository.Revision != self || len(facts.MappedRepositories) != 1 || facts.MappedRepositories[0].Alias != "shared" || *facts.MappedRepositories[0].Revision != sha || *facts.Pipelines[0].UntrustedCodeSinkFindings != i {
			t.Errorf("wrong snapshot: %+v", facts)
		}
	}
	for _, bad := range [][]string{{"other=" + self}, {"shared=main"}, {"shared=" + self, "--repository-revision", "shared=" + self}} {
		if code, _, _ := scanJSON(t, append(append(args, "--repository-revision"), bad...)...); code != 3 {
			t.Errorf("invalid label %v: exit %d", bad, code)
		}
	}
}

func TestYamlBoundCodeUses(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "main.yml"), `stages:
- stage: test
  variables:
    StageValue: safe
  jobs:
  - job: first
    variables:
      Target: safe
      Shared: safe
      Open: safe
      Chain: $(Target) $(StageValue) $(External)
      ${{ if eq(variables['Build.Reason'], 'Manual') }}:
        Maybe: safe
        Target: another
    steps:
    - bash: echo $(Chain) $(Target) $(Shared) $(Open) $(Maybe)
  - job: second
    steps:
    - bash: echo $(shared)
  - job: third
    variables:
    - group: shared
    steps:
    - bash: echo $(open)
`)
	path := filepath.Join(root, "facts.json")
	if code, _, stderr := scanJSON(t, "--root", root, "--facts", path, "main.yml"); code != 0 {
		t.Fatalf("exit %d %s", code, stderr)
	}
	p := readFacts(t, path).Pipelines[0]
	if !slices.Equal(p.YamlBoundVariablesInCodeSinks, []string{"Chain", "StageValue", "Target"}) ||
		!slices.Equal(p.UndefinedVariablesInCodeSinks, []string{"External", "shared"}) || p.UndefinedVariablesInCodeSinksComplete {
		t.Errorf("wrong scope attribution: %+v", p)
	}
}

func TestYamlBindingIncludesArgvUses(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "facts.json")
	const script = `jobs:
- job: first
  variables: {Target: safe}
  steps:
  - bash: echo $(Target)
`
	const argv = `- job: second
  steps:
  - task: PythonScript@0
    inputs:
      scriptSource: inline
      script: print(1)
      arguments: $(Target)
`
	for _, extra := range []string{"", argv} {
		writeFile(t, filepath.Join(root, "main.yml"), script+extra)
		if code, _, stderr := scanJSON(t, "--root", root, "--facts", path, "main.yml"); code != 0 {
			t.Fatalf("exit %d %s", code, stderr)
		}
		p := readFacts(t, path).Pipelines[0]
		if !slices.Equal(p.VariablesInCodeSinks, []string{"Target"}) || !p.UndefinedVariablesInCodeSinksComplete ||
			len(p.UndefinedVariablesInCodeSinks) != 0 || slices.Contains(p.YamlBoundVariablesInCodeSinks, "Target") != (extra == "") {
			t.Errorf("wrong binding with argv=%v: %+v", extra != "", p)
		}
	}
}

func TestDynamicBuildNumberThroughEnvironment(t *testing.T) {
	root := t.TempDir()
	const pipeline = `parameters:
- name: runName
  type: string
name: ${{ parameters.runName }}
steps:
- bash: echo "##vso[task.setvariable variable=Target]$BUILD_BUILDNUMBER"
`
	for _, env := range []string{"", "  env: {BUILD_BUILDNUMBER: fixed}\n"} {
		writeFile(t, filepath.Join(root, "main.yml"), pipeline+env+"- bash: echo $(Target)\n")
		path := filepath.Join(root, "facts.json")
		code, rep, stderr := scanJSON(t, "--root", root, "--facts", path, "main.yml")
		if env != "" {
			if code != 0 {
				t.Errorf("literal override: exit %d %s", code, stderr)
			}
			continue
		}
		if code != 2 {
			t.Fatalf("dynamic run number: exit %d %s", code, stderr)
		}
		rule := rep["rules"].([]any)[0].(map[string]any)
		p := readFacts(t, path).Pipelines[0]
		if rule["id"] != "YML001" || rule["status"] != "Partial" || !slices.Contains(rule["reasons"].([]any), any("DynamicValue")) || p.Coverage.Status != "Partial" || !slices.Contains(p.Coverage.Reasons, "DynamicValue") {
			t.Errorf("lost run number uncertainty: %v %+v", rule, p)
		}
	}
}

func TestDownloadPipeEndpoints(t *testing.T) {
	root := t.TempDir()
	for command, want := range map[string]int{
		"curl -fsSL https://example.invalid/a | bash < /dev/null":                  0,
		"curl -o local https://example.invalid/a | bash":                           0,
		"curl -fsSL --output=local https://example.invalid/a | bash":               0,
		"curl -o - https://example.invalid/a | bash":                               1,
		"curl -o //dev/stdout https://example.invalid/a | bash":                    1,
		"curl -o /tmp/../dev/stdout https://example.invalid/a | bash":              1,
		"curl -o ../../dev/stdout https://example.invalid/a | bash":                1,
		"curl -o /tmp/../proc/self/fd/1 https://example.invalid/a | bash":          1,
		"curl -o local https://example.invalid/a https://example.invalid/b | bash": 1,
		"curl https://example.invalid/a | bash 2</dev/null":                        1,
		"curl https://example.invalid/a | bash -s '<' /dev/null":                   1,
	} {
		writeFile(t, filepath.Join(root, "main.yml"), "steps:\n- bash: "+command+"\n")
		code, rep, stderr := scanJSON(t, "--root", root, "--fail-on", "Medium", "main.yml")
		if code != want || len(rep["findings"].([]any)) != want || want == 1 && rep["findings"].([]any)[0].(map[string]any)["ruleId"] != "YML008" {
			t.Errorf("%s: exit %d, want %d; %s %v", command, code, want, stderr, rep["findings"])
		}
	}
}

func TestBaselineFindingValidation(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "azure-pipelines.yml"), unsafePipeline)
	path := filepath.Join(t.TempDir(), "baseline.json")
	if code, _, stderr := scanJSON(t, "--root", root, "--baseline-out", path); code != 1 {
		t.Fatalf("first scan: exit %d %s", code, stderr)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var b report.Baseline
	if err := json.Unmarshal(data, &b); err != nil {
		t.Fatal(err)
	}
	b.Findings[0].Suppressed = true
	b.Findings[0].Severity = 0 // v0.6 and v0.7
	data, err = json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	before, after, ok := strings.Cut(string(data), `,"suppressed":true`)
	if !ok {
		t.Fatal("missing suppression in fixture")
	}
	for _, tc := range []struct {
		name, fields, want string
		exit               int
	}{
		{"legacy suppressed", `,"suppressed":true`, "", 1},
		{"legacy accepted", `,"suppressed":false`, "", 0},
		{"missing", ``, "suppressed", 3},
		{"null", `,"suppressed":null`, "suppressed", 3},
		{"wrong type", `,"suppressed":"false"`, "suppressed", 3},
		{"duplicate key", `,"suppressed":true,"suppressed":false`, "suppressed", 3},
		{"null severity", `,"suppressed":false,"severity":null`, "severity", 3},
		{"wrong severity", `,"suppressed":false,"severity":42`, "severity", 3},
	} {
		writeFile(t, path, before+tc.fields+after)
		code, _, stderr := scanJSON(t, "--root", root, "--baseline", path)
		if code != tc.exit || tc.want != "" && (!strings.Contains(stderr, tc.want) || !strings.Contains(stderr, "/findings/0")) {
			t.Errorf("%s: exit %d %s", tc.name, code, stderr)
		}
	}
	b.Findings = append(b.Findings, b.Findings[0])
	b.Findings[1].Suppressed = false
	data, err = json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, path, string(data))
	if code, _, stderr := scanJSON(t, "--root", root, "--baseline", path); code != 3 || !strings.Contains(stderr, "finding 1") || !strings.Contains(stderr, "fingerprint") {
		t.Errorf("duplicate fingerprint: exit %d %s", code, stderr)
	}
	for _, suffix := range []string{"]", "}"} {
		writeFile(t, path, before+`,"suppressed":false`+after+suffix)
		if code, _, _ := scanJSON(t, "--root", root, "--baseline", path); code != 3 {
			t.Errorf("trailing %s: exit %d", suffix, code)
		}
	}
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
		{"empty each", `parameters:
- name: names
  type: object
  default: []
jobs:
- job: A
  variables:
  - ${{ each n in parameters.names }}:
    - name: Target
      value: safe
  steps:
  - bash: echo $(Target)
`, false, nil, 0},
		{"conditional only", "variables:\n  ${{ if true }}:\n    Target: safe\n" + use, false, nil, 0},
		{"if else", "variables:\n  ${{ if true }}:\n    Target: safe\n  ${{ else }}:\n    target: other\n" + use, true, nil, 0},
		{"if else list", "variables:\n- ${{ if true }}:\n  - name: Target\n    value: safe\n- ${{ else }}:\n  - name: Target\n    value: other\n" + use, true, nil, 0},
		{"elseif missing name", "variables:\n  ${{ if true }}:\n    Target: safe\n  ${{ elseif false }}:\n    Other: safe\n  ${{ else }}:\n    Target: other\n" + use, false, nil, 0},
		{"conditional compile time only", "variables:\n  ${{ if true }}:\n    Maybe: safe\n  Target: ${{ variables.Maybe }}\n" + use, true, nil, 0},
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
			p := readFacts(t, path).Pipelines[0]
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
	got := readFacts(t, facts)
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
