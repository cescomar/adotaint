package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/cescomar/adotaint/internal/config"
	"github.com/cescomar/adotaint/internal/engine"
	"github.com/cescomar/adotaint/internal/rules"
)

func date(s string) time.Time {
	t, err := time.Parse(time.DateOnly, s)
	if err != nil {
		panic(err)
	}
	return t
}

// sample: one entry point a.yml reaching a.yml and t.yml, YML001 Evaluated, one finding.
func sample() Report {
	src := "Build.SourceBranchName"
	return Report{
		Tool: "adotaint", Version: "v0.1.0",
		Scope:       Scope{Root: "repo", EntryPointSource: "Discovered"},
		EntryPoints: []engine.EntryPoint{{Path: "a.yml", Status: engine.CoverageEvaluated, Files: map[string]bool{"a.yml": true, "t.yml": true}}},
		Rules: []RuleEntry{
			{ID: "YML001", Severity: rules.High, Parameters: map[string]any{"untrustedVariables": []string{"Build.SourceBranchName"}}, Status: engine.StatusEvaluated},
			{ID: "YML002", Severity: rules.Medium, Status: engine.StatusDisabled},
		},
		Findings: []rules.Finding{{
			RuleID: "YML001", Title: "Untrusted predefined variable expanded into a script", Severity: rules.High,
			EntryPoints: []string{"a.yml"}, Location: rules.Location{File: "t.yml", Line: 3, Column: 7},
			StructuralPath: "steps[run]", Source: &src, Key: "InlineScript:" + src, Detail: "detail ##vso[task.complete]", Remediation: "fix",
			Fingerprint: strings.Repeat("a", 64),
		}},
	}
}

func TestSuppressValidThroughItsDay(t *testing.T) {
	fp := strings.Repeat("a", 64)
	sups := []config.Suppression{
		{Rule: "YML001", Fingerprint: fp, Reason: "reviewed", Expires: date("2027-03-31")},
		{Rule: "YML002", Fingerprint: fp, Reason: "other rule", Expires: date("2027-03-31")},
	}
	for today, want := range map[string]string{"2027-03-31": SuppressionActive, "2027-04-01": SuppressionExpired} {
		r := sample()
		Suppress(&r, sups, date(today))
		if got := r.Suppressions[0].State; got != want || r.Findings[0].Suppressed != (want == SuppressionActive) {
			t.Errorf("%s: state %s, suppressed %v; want %s", today, got, r.Findings[0].Suppressed, want)
		}
		if r.Suppressions[1].State != SuppressionUnmatched && today == "2027-03-31" {
			t.Errorf("a suppression of another rule matched: %+v", r.Suppressions[1])
		}
	}
}

func TestApplyBaselineProvesResolvedOnlyWhereItCouldBeSeen(t *testing.T) {
	old := sample()
	base := NewBaseline(old)
	// The baseline must survive a write/read round trip unchanged in meaning.
	var buf bytes.Buffer
	if err := WriteBaseline(&buf, base); err != nil {
		t.Fatal(err)
	}
	base, err := ReadBaseline(buf.Bytes())
	if err != nil {
		t.Fatal(err)
	}

	gone := func(change func(*Report)) BaselineSummary {
		r := sample()
		r.Findings = nil
		change(&r)
		s, err := ApplyBaseline(&r, base, nil, date("2027-01-01"))
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	if s := gone(func(*Report) {}); s.Resolved != 1 || s.Unverified != 0 {
		t.Errorf("fixed under the same conditions: %+v", s)
	}
	for name, change := range map[string]func(*Report){
		"rule partial":       func(r *Report) { r.Rules[0].Status = engine.StatusPartial },
		"rule disabled":      func(r *Report) { r.Rules[0].Status = engine.StatusDisabled },
		"parameters changed": func(r *Report) { r.Rules[0].Parameters = map[string]any{"untrustedVariables": []string{"X"}} },
		"entry point gone":   func(r *Report) { r.EntryPoints[0].Path = "b.yml" },
		"entry point partial": func(r *Report) {
			r.EntryPoints[0].Status = engine.CoveragePartial
		},
		"file not reached": func(r *Report) { r.EntryPoints[0].Files = map[string]bool{"a.yml": true} },
	} {
		if s := gone(change); s.Resolved != 0 || s.Unverified != 1 {
			t.Errorf("%s: %+v, want unverified", name, s)
		}
	}

	r := sample()
	s, _ := ApplyBaseline(&r, base, nil, date("2027-01-01"))
	if !r.Findings[0].InBaseline || s.Existing != 1 || s.New != 0 {
		t.Errorf("known finding: %+v %+v", r.Findings[0].InBaseline, s)
	}
	legacy := base
	legacy.Findings = []BaselineFinding{base.Findings[0]}
	legacy.Findings[0].Severity = 0
	r = sample()
	if s, _ := ApplyBaseline(&r, legacy, nil, date("2027-01-01")); !r.Findings[0].InBaseline || s.Existing != 1 || s.New != 0 {
		t.Errorf("a baseline without severity must still accept a known finding: %+v", s)
	}
	expires := date("2026-12-31")
	r = sample()
	s, _ = ApplyBaseline(&r, base, &expires, date("2027-01-01"))
	if r.Findings[0].InBaseline || !s.Expired || s.New != 1 || *s.Expires != "2026-12-31" {
		t.Errorf("expired baseline still accepts: %+v", s)
	}

	suppressed := base
	suppressed.Findings = []BaselineFinding{base.Findings[0]}
	suppressed.Findings[0].Suppressed = true
	r = sample()
	if s, _ := ApplyBaseline(&r, suppressed, nil, date("2027-01-01")); r.Findings[0].InBaseline || s.New != 1 {
		t.Errorf("a finding suppressed in the baseline was accepted as debt: %+v", s)
	}

	a, b := "11111111-1111-1111-1111-111111111111", "22222222-2222-2222-2222-222222222222"
	other := base
	other.Scope.Repository.RepositoryID = &a
	r = sample()
	r.Scope.Repository.RepositoryID = &b
	if _, err := ApplyBaseline(&r, other, nil, date("2027-01-01")); err != ErrOtherRepository {
		t.Errorf("baseline of another repository: %v", err)
	}
}

func TestReadBaselineRejectsWhatItCannotTrust(t *testing.T) {
	for name, data := range map[string]string{
		"not json":       `{`,
		"a report":       `{"tool":"adotaint","schemaVersion":1,"findings":[]}`,
		"other tool":     `{"tool":"adoscope","kind":"Baseline","schemaVersion":1}`,
		"future schema":  `{"tool":"adotaint","kind":"Baseline","schemaVersion":2}`,
		"no fingerprint": `{"tool":"adotaint","kind":"Baseline","schemaVersion":1,"findings":[{"ruleId":"YML001","file":"a.yml","entryPoints":["a.yml"]}]}`,
		"trailing data":  `{"tool":"adotaint","kind":"Baseline","schemaVersion":1} {}`,
	} {
		if _, err := ReadBaseline([]byte(data)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestWriteSARIF(t *testing.T) {
	r := sample()
	r.EntryPoints = append(r.EntryPoints, engine.EntryPoint{Path: "b c.yml", Status: engine.CoveragePartial, Reasons: []string{"ExternalTemplate"}})
	r.Findings[0].Location.File = "dir/t #1.yml"
	reason := "reviewed"
	r.Findings[0].Suppressed, r.Findings[0].SuppressionReason = true, &reason
	r.Baseline = &BaselineSummary{}
	var buf bytes.Buffer
	if err := WriteSARIF(&buf, r); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), "##") {
		t.Error("a CI logging command marker survived")
	}
	var log struct {
		Version string `json:"version"`
		Runs    []struct {
			ColumnKind string `json:"columnKind"`
			Tool       struct {
				Driver struct {
					SemanticVersion string `json:"semanticVersion"`
					Rules           []struct {
						ID                   string `json:"id"`
						DefaultConfiguration struct {
							Enabled bool `json:"enabled"`
						} `json:"defaultConfiguration"`
						Properties map[string]any `json:"properties"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Invocations []struct {
				ExecutionSuccessful bool `json:"executionSuccessful"`
				Notifications       []struct {
					Level   string                `json:"level"`
					Message struct{ Text string } `json:"message"`
				} `json:"toolExecutionNotifications"`
			} `json:"invocations"`
			Results []struct {
				RuleIndex int    `json:"ruleIndex"`
				Level     string `json:"level"`
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct{ URI, URIBaseID string }      `json:"artifactLocation"`
						Region           struct{ StartLine, StartColumn int } `json:"region"`
					} `json:"physicalLocation"`
				} `json:"locations"`
				PartialFingerprints map[string]string                        `json:"partialFingerprints"`
				Suppressions        []struct{ Status, Justification string } `json:"suppressions"`
				BaselineState       string                                   `json:"baselineState"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(buf.Bytes(), &log); err != nil {
		t.Fatal(err)
	}
	run := log.Runs[0]
	res := run.Results[0]
	loc := res.Locations[0].PhysicalLocation
	switch {
	case log.Version != "2.1.0", run.ColumnKind != "utf16CodeUnits", run.Tool.Driver.SemanticVersion != "0.1.0":
		t.Errorf("run: %+v", run)
	case len(run.Tool.Driver.Rules) != 2, run.Tool.Driver.Rules[0].Properties["security-severity"] != "8.0", run.Tool.Driver.Rules[1].DefaultConfiguration.Enabled:
		t.Errorf("rules: %+v", run.Tool.Driver.Rules)
	case res.RuleIndex != 0, res.Level != "error", res.PartialFingerprints["adotaint/v1"] != strings.Repeat("a", 64):
		t.Errorf("result: %+v", res)
	case loc.ArtifactLocation.URI != "dir/t%20%231.yml", loc.ArtifactLocation.URIBaseID != "%SRCROOT%", loc.Region.StartLine != 3, loc.Region.StartColumn != 7:
		t.Errorf("location: %+v", loc)
	case len(res.Suppressions) != 1 || res.Suppressions[0].Justification != "reviewed", res.BaselineState != "new":
		t.Errorf("suppression/baseline: %+v", res)
	case !run.Invocations[0].ExecutionSuccessful, len(run.Invocations[0].Notifications) != 1, !strings.Contains(run.Invocations[0].Notifications[0].Message.Text, "b c.yml is Partial: ExternalTemplate"):
		t.Errorf("invocation: %+v", run.Invocations)
	}
}

func TestSARIFResultSeverity(t *testing.T) {
	r := sample()
	argv := r.Findings[0]
	argv.Severity, argv.Fingerprint = rules.Medium, strings.Repeat("b", 64)
	for _, mixed := range []bool{false, true} {
		if mixed {
			r.Findings = append(r.Findings, sample().Findings[0])
		} else {
			r.Findings = []rules.Finding{argv}
		}
		var buf bytes.Buffer
		if err := WriteSARIF(&buf, r); err != nil {
			t.Fatal(err)
		}
		var log sarifLog
		if err := json.Unmarshal(buf.Bytes(), &log); err != nil {
			t.Fatal(err)
		}
		run := log.Runs[0]
		rule := run.Tool.Driver.Rules[0]
		if mixed && rule.Properties.SecuritySeverity != "" || !mixed && (rule.Properties.SecuritySeverity != "5.5" || rule.DefaultConfiguration.Level != "warning") {
			t.Errorf("misleading descriptor: %+v", rule)
		}
		if len(run.Results) != len(r.Findings) {
			t.Fatalf("missing results: %+v", run.Results)
		}
		for _, res := range run.Results {
			fp := res.PartialFingerprints["adotaint/v1"]
			want := map[string]string{argv.Fingerprint: "warning:5.5", strings.Repeat("a", 64): "error:8.0"}
			if res.RuleID != "YML001" || res.RuleIndex != 0 || res.Level+":"+res.Properties["security-severity"] != want[fp] {
				t.Errorf("wrong result identity or severity: %+v", res)
			}
		}
	}
}

func TestWriteConsole(t *testing.T) {
	r := sample()
	r.Rules[0].Status, r.Rules[0].Message = engine.StatusPartial, "YML001 is Partial: DynamicValue."
	r.Suppressions = []SuppressionState{{Rule: "YML001", Fingerprint: strings.Repeat("b", 64), Reason: "old", Expires: "2026-01-01", State: SuppressionExpired}}
	var buf bytes.Buffer
	if err := WriteConsole(&buf, r, ConsoleOptions{FailOn: rules.High, Exit: engine.ExitFindings}); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{
		"High (1)", "[YML001] Untrusted predefined variable expanded into a script (1)", "t.yml:3:7: detail ## vso[", "Fix: fix",
		"Coverage gaps (1)", "[YML001] Partial: YML001 is Partial: DynamicValue.", "Suppressions to review (1)",
		"Summary - Critical: 0, High: 1", "rules: 0/1 fully evaluated", "Exit 1: open findings at or above High",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "\x1b") || strings.Contains(out, "##vso[") {
		t.Errorf("escape or logging command in:\n%s", out)
	}
	buf.Reset()
	_ = WriteConsole(&buf, r, ConsoleOptions{Color: true, FailOn: rules.High, Exit: engine.ExitFindings})
	if !strings.Contains(buf.String(), "\x1b[31mHigh (1)\x1b[0m") {
		t.Errorf("no color on request:\n%q", buf.String())
	}
}
