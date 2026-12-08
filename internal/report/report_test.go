package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/cescomar/adotaint/internal/engine"
	"github.com/cescomar/adotaint/internal/rules"
)

func TestLogSafe(t *testing.T) {
	cases := map[string]string{
		"plain name":                    "plain name",
		"##vso[task.setvariable]x":      "## vso[task.setvariable]x",
		"a ##[error]b":                  "a ## [error]b",
		"::set-output name=x::y":        ": :set-output name=x::y",
		"  ::warning::x":                "  : :warning::x",
		"line1\n##vso[task.complete]":   "line1\uFFFD## vso[task.complete]",
		"\x1b[31mred\x1b[0m":            "\uFFFD[31mred\uFFFD[0m",
		"tab\there":                     "tab here",
		"bidi\u202Etxt.yml":             "bidi\uFFFDtxt.yml",
		"c1\u009bcontrol":               "c1\uFFFDcontrol",
		"name with ## and [ separately": "name with ## and [ separately",
		"\u3000::warning::x":            "\u3000: :warning::x",
		"a\u2028::b":                    "a\uFFFD::b",
		"nel\u0085x":                    "nel\uFFFDx",
		"bad\xffutf8":                   "bad\uFFFDutf8",
	}
	for in, want := range cases {
		if got := LogSafe(in); got != want {
			t.Errorf("LogSafe(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestWriteJSONIsDeterministicWithEmptyLists(t *testing.T) {
	src := "Build.SourceBranchName"
	r := Report{
		Tool: "adotaint", SchemaVersion: SchemaVersion, Version: "test",
		GeneratedAt: time.Date(2027, 1, 15, 10, 0, 0, 999, time.FixedZone("CET", 3600)),
		Scope:       Scope{Root: "repo", EntryPointSource: "Discovered"},
		EntryPoints: []engine.EntryPoint{{Path: "z.yml", Status: engine.CoverageEvaluated}, {Path: "a.yml", Status: engine.CoverageEvaluated}},
		Rules:       []RuleEntry{{ID: "YML002", Severity: rules.Medium, Status: engine.StatusEvaluated}, {ID: "YML001", Severity: rules.High, Status: engine.StatusEvaluated}},
		Findings: []rules.Finding{
			{RuleID: "YML001", Severity: rules.High, Location: rules.Location{File: "b.yml", Line: 2, Column: 1}, Source: &src},
			{RuleID: "YML001", Severity: rules.High, Location: rules.Location{File: "a.yml", Line: 9, Column: 1}},
		},
	}
	var first, second bytes.Buffer
	if err := WriteJSON(&first, r); err != nil {
		t.Fatal(err)
	}
	if err := WriteJSON(&second, r); err != nil {
		t.Fatal(err)
	}
	if first.String() != second.String() {
		t.Fatal("two writes differ")
	}
	out := first.String()
	for _, want := range []string{`"generatedAt": "2027-01-15T09:00:00Z"`, `"reasons": []`, `"parameters": {}`, `"standards": []`, `"via": null`, `"source": "Build.SourceBranchName"`, `"severity": "High"`} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %s", want)
		}
	}
	var back struct {
		EntryPoints []engine.EntryPoint `json:"entryPoints"`
		Rules       []RuleEntry         `json:"rules"`
		Findings    []rules.Finding     `json:"findings"`
	}
	if err := json.Unmarshal(first.Bytes(), &back); err != nil {
		t.Fatal(err)
	}
	if back.EntryPoints[0].Path != "a.yml" || back.Rules[0].ID != "YML001" || back.Findings[0].Location.File != "a.yml" {
		t.Fatalf("not sorted: %+v", back)
	}
	if r.EntryPoints[0].Path != "z.yml" {
		t.Fatal("WriteJSON modified the caller's report")
	}

	var empty bytes.Buffer
	if err := WriteJSON(&empty, Report{Tool: "adotaint"}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"entryPoints": []`, `"rules": []`, `"findings": []`} {
		if !strings.Contains(empty.String(), want) {
			t.Errorf("empty report lacks %s", want)
		}
	}
}

func TestWriteJSONNeverEmitsCICommands(t *testing.T) {
	f := rules.Finding{RuleID: "YML001", Severity: rules.High, Location: rules.Location{File: "##vso[task.setvariable variable=x]y.yml", Line: 1, Column: 1}}
	var out bytes.Buffer
	if err := WriteJSON(&out, Report{Findings: []rules.Finding{f}}); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(out.Bytes(), []byte("##")) {
		t.Fatalf("JSON contains a CI marker:\n%s", out.String())
	}
	var back struct {
		Findings []rules.Finding `json:"findings"`
	}
	if err := json.Unmarshal(out.Bytes(), &back); err != nil || back.Findings[0].Location.File != f.Location.File {
		t.Fatalf("escaped JSON must decode to the same path: %v %+v", err, back)
	}
}
