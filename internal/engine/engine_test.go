package engine

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/cescomar/adotaint/internal/model"
	"github.com/cescomar/adotaint/internal/rules"
)

func ep(path string, status Coverage, reasons ...string) EntryPoint {
	return EntryPoint{Path: path, Status: status, Reasons: reasons}
}

func TestRuleStatus(t *testing.T) {
	ok := ep("a.yml", CoverageEvaluated)
	cases := map[string]struct {
		disabled bool
		eps      []EntryPoint
		gaps     []string
		out      rules.Output
		failed   bool
		want     Status
		reasons  []string
	}{
		"all evaluated":            {eps: []EntryPoint{ok}, want: StatusEvaluated, reasons: []string{}},
		"disabled wins":            {disabled: true, eps: []EntryPoint{ep("a.yml", CoverageNotEvaluated, ReasonUnsupportedYaml)}, failed: true, want: StatusDisabled, reasons: []string{}},
		"failure is error":         {eps: []EntryPoint{ok}, failed: true, want: StatusError, reasons: []string{}},
		"no entry points":          {want: StatusNotEvaluated, reasons: []string{ReasonNoEntryPoints}},
		"nothing modeled":          {eps: []EntryPoint{ep("a.yml", CoverageNotEvaluated, ReasonUnsupportedYaml)}, want: StatusNotEvaluated, reasons: []string{ReasonUnsupportedYaml}},
		"mixed entries":            {eps: []EntryPoint{ok, ep("b.yml", CoverageNotEvaluated, ReasonUnsupportedYaml)}, want: StatusPartial, reasons: []string{ReasonUnsupportedYaml}},
		"partial entry":            {eps: []EntryPoint{ep("a.yml", CoveragePartial, ReasonExternalTemplate)}, want: StatusPartial, reasons: []string{ReasonExternalTemplate}},
		"partial without reasons":  {eps: []EntryPoint{ep("a.yml", CoveragePartial)}, want: StatusPartial, reasons: []string{}},
		"coverage outside enum":    {eps: []EntryPoint{ok, ep("b.yml", "Maybe")}, want: StatusPartial, reasons: []string{}},
		"only unknown coverage":    {eps: []EntryPoint{ep("a.yml", "")}, want: StatusNotEvaluated, reasons: []string{}},
		"rule unknown":             {eps: []EntryPoint{ok}, out: rules.Output{Unknowns: []model.Gap{{Reason: ReasonPropagationDepth}}}, want: StatusPartial, reasons: []string{ReasonPropagationDepth}},
		"run gap":                  {eps: []EntryPoint{ok}, gaps: []string{ReasonDiscoveryIncomplete}, want: StatusPartial, reasons: []string{ReasonDiscoveryIncomplete}},
		"reasons sorted, distinct": {eps: []EntryPoint{ep("a.yml", CoveragePartial, ReasonTemplateCycle, ReasonExternalTemplate), ep("b.yml", CoveragePartial, ReasonExternalTemplate)}, out: rules.Output{Unknowns: []model.Gap{{Reason: ReasonDynamicValue}}}, want: StatusPartial, reasons: []string{ReasonDynamicValue, ReasonExternalTemplate, ReasonTemplateCycle}},
		"unknown rule reason":      {eps: []EntryPoint{ok}, out: rules.Output{Unknowns: []model.Gap{{Reason: "CANARY-script-text"}}}, want: StatusError, reasons: []string{}},
		"unknown entry reason":     {eps: []EntryPoint{ep("a.yml", CoveragePartial, "CANARY-path")}, want: StatusError, reasons: []string{}},
		"unknown run gap":          {eps: []EntryPoint{ok}, gaps: []string{"CANARY-gap"}, want: StatusError, reasons: []string{}},
		"finding of another rule":  {eps: []EntryPoint{ok}, out: rules.Output{Findings: []rules.Finding{finding("YML002", "a.yml", 1, 1, "k")}}, want: StatusError, reasons: []string{}},
		"finding without location": {eps: []EntryPoint{ok}, out: rules.Output{Findings: []rules.Finding{finding("", "a.yml", 0, 1, "k")}}, want: StatusError, reasons: []string{}},
		"finding with bad severity": {eps: []EntryPoint{ok}, out: rules.Output{Findings: []rules.Finding{func() rules.Finding {
			f := finding("", "a.yml", 1, 1, "k")
			f.Severity = -1
			return f
		}()}}, want: StatusError, reasons: []string{}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			got := RuleStatus("YML001", tc.disabled, tc.eps, tc.gaps, tc.out, tc.failed)
			if got.Status != tc.want || !reflect.DeepEqual(got.Reasons, tc.reasons) {
				t.Fatalf("got %s %v (%s), want %s %v", got.Status, got.Reasons, got.Message, tc.want, tc.reasons)
			}
			if strings.Contains(got.Message, "CANARY") {
				t.Fatalf("message echoes rule or model text: %q", got.Message)
			}
		})
	}
}

func TestRuleStatusMessageTruncatesButReasonsDoNot(t *testing.T) {
	eps := []EntryPoint{ep("a.yml", CoveragePartial, ReasonLimitDepth, ReasonLimitFileCount, ReasonLimitFileSize, ReasonLimitNodes)}
	got := RuleStatus("YML001", false, eps, nil, rules.Output{}, false)
	if len(got.Reasons) != 4 || got.Message != "Incomplete analysis: LimitDepth, LimitFileCount, LimitFileSize, +1 more; findings may be missing." {
		t.Fatalf("got %v %q", got.Reasons, got.Message)
	}
}

// finding builds a raw finding; the physical offset follows the displayed position unless a
// test sets it (two references in one folded scalar share the displayed position).
func finding(rule, file string, line, col int, key string, entries ...string) rules.Finding {
	if len(entries) == 0 {
		entries = []string{"azure-pipelines.yml"}
	}
	return rules.Finding{RuleID: rule, Location: rules.Location{File: file, Line: line, Column: col}, SourceOffset: line*1000 + col,
		StructuralPath: "steps[build]", Key: key, EntryPoints: entries}
}

func TestCompleteFillsMetadataAndClampsSeverity(t *testing.T) {
	r, _ := rules.Lookup("YML001")
	weak := finding("", "a.yml", 3, 1, "Arguments:Build.SourceBranch")
	weak.Severity = rules.Medium
	strong := finding("", "a.yml", 2, 1, "InlineScript:Build.SourceBranch")

	got := Complete(r, r.Severity, []rules.Finding{weak, strong})
	if got[0].Severity != rules.High || got[1].Severity != rules.Medium {
		t.Fatalf("severities %s %s, want High (rule) then Medium (own, weaker)", got[0].Severity, got[1].Severity)
	}
	if got[0].RuleID != "YML001" || got[0].Title != r.Title || got[0].Remediation != r.Remediation || !reflect.DeepEqual(got[0].Standards, r.Standards) {
		t.Fatalf("metadata not filled: %+v", got[0])
	}
	lowered := Complete(r, rules.Low, []rules.Finding{weak, strong})
	if lowered[0].Severity != rules.Low || lowered[1].Severity != rules.Low {
		t.Fatalf("a lowered rule must lower its findings: %s %s", lowered[0].Severity, lowered[1].Severity)
	}
}

func TestCompleteMergesOccurrencesAndNumbersRepeats(t *testing.T) {
	r, _ := rules.Lookup("YML001")
	key := "InlineScript:Build.SourceBranchName"
	got := Complete(r, r.Severity, []rules.Finding{
		finding("", "t.yml", 5, 20, key, "pr.yml"),
		finding("", "t.yml", 5, 9, key, "ci.yml"),
		finding("", "t.yml", 5, 20, key, "ci.yml"), // same occurrence through another entry point
	})
	if len(got) != 2 {
		t.Fatalf("want 2 findings (one merged), got %d", len(got))
	}
	if got[0].Location.Column != 9 || got[0].Occurrence != 0 || got[1].Occurrence != 1 {
		t.Fatalf("occurrences not in source order: %+v", got)
	}
	if !reflect.DeepEqual(got[1].EntryPoints, []string{"ci.yml", "pr.yml"}) {
		t.Fatalf("entry points not merged and sorted: %v", got[1].EntryPoints)
	}
	if got[0].Fingerprint == got[1].Fingerprint {
		t.Fatal("two occurrences share a fingerprint")
	}
}

func TestCompleteKeepsTwoReferencesAtOneDisplayedPosition(t *testing.T) {
	r, _ := rules.Lookup("YML001")
	key := "InlineScript:Build.SourceBranchName"
	first := finding("", "t.yml", 7, 12, key, "ci.yml")
	second := first
	second.SourceOffset += 40 // the same macro later in the same folded scalar
	pr1, pr2 := first, second
	pr1.EntryPoints, pr2.EntryPoints = []string{"pr.yml"}, []string{"pr.yml"}
	got := Complete(r, r.Severity, []rules.Finding{second, pr1, first, pr2})
	if len(got) != 2 || got[0].Occurrence != 0 || got[1].Occurrence != 1 || got[0].Fingerprint == got[1].Fingerprint {
		t.Fatalf("want two findings with occurrences 0 and 1, got %+v", got)
	}
	for _, f := range got {
		if !reflect.DeepEqual(f.EntryPoints, []string{"ci.yml", "pr.yml"}) {
			t.Fatalf("entry points = %v", f.EntryPoints)
		}
	}
}

func TestCompleteMergesSeveralPlaces(t *testing.T) {
	r, _ := rules.Lookup("YML003")
	at := func(line int, sev rules.Severity, entry string) rules.Finding {
		f := finding("", "t.yml", line, 5, "parameters.x", entry)
		f.SourceOffset, f.Severity = 0, sev
		return f
	}
	fs := []rules.Finding{at(3, rules.Low, "a.yml"), at(9, rules.Medium, "a.yml"), at(7, rules.Medium, "b.yml"), at(9, rules.Medium, "b.yml")}
	got := Complete(r, r.Severity, fs)
	slices.Reverse(fs)
	if again := Complete(r, r.Severity, fs); !reflect.DeepEqual(got, again) {
		t.Fatalf("merge depends on input order:\n%+v\n%+v", got, again)
	}
	want := []rules.Location{{File: "t.yml", Line: 3, Column: 5}, {File: "t.yml", Line: 9, Column: 5}}
	if len(got) != 1 || got[0].Location.Line != 7 || got[0].Severity != rules.Medium || !reflect.DeepEqual(got[0].RelatedLocations, want) || !reflect.DeepEqual(got[0].EntryPoints, []string{"a.yml", "b.yml"}) {
		t.Fatalf("want one finding at the first of the worst places: %+v", got)
	}
}

func TestCompleteMergeIsOrderIndependent(t *testing.T) {
	r, _ := rules.Lookup("YML001")
	src, other := "Build.SourceBranchName", "Build.SourceVersionMessage"
	conditional := finding("", "t.yml", 8, 3, "InlineScript:branch", "pr.yml")
	conditional.Conditional = &rules.Position{File: "pr.yml", Line: 8}
	conditional.Source = &src
	conditional.Severity = rules.Medium
	conditional.Detail = "medium"
	plain := finding("", "t.yml", 8, 3, "InlineScript:branch", "ci.yml")
	plain.Source = &other
	plain.Detail = "high"
	plain.CodeEntryPoints = plain.EntryPoints // only this caller passes the value to a shell

	a := Complete(r, r.Severity, []rules.Finding{conditional, plain})
	b := Complete(r, r.Severity, []rules.Finding{plain, conditional})
	if !reflect.DeepEqual(a, b) {
		t.Fatalf("merge depends on input order:\n%+v\n%+v", a, b)
	}
	f := a[0]
	if f.Conditional != nil || f.Source != nil || f.Severity != rules.High || f.Detail != "high" || !reflect.DeepEqual(f.CodeEntryPoints, []string{"ci.yml"}) {
		t.Fatalf("expected the worst severity, no shared source or conditional, and only ci.yml reaching a shell: %+v", f)
	}
}

func TestFingerprint(t *testing.T) {
	// Vectors computed independently (Python: json.dumps(..., separators=(',', ':'),
	// ensure_ascii=False)). Changing the serialization silently invalidates every baseline and
	// suppression, so it must fail here.
	base := Fingerprint("YML001", "templates/a.yml", "steps[build]", "InlineScript:Build.SourceBranchName", 0)
	if base != "d1dce84a9f7f50183cded8d0acd3aacfc789d1db1df13d5d895ef08444317c65" {
		t.Fatalf("fingerprint format changed: %s", base)
	}
	if got := Fingerprint("YML001", "a<b>&.yml", "p", "k", 0); got != "3af1ef85288b9e46aba65b3548f14b233cfdff5921d310254828d311b070f437" {
		t.Fatalf("HTML characters must not be escaped: %s", got)
	}
	if Fingerprint("YML001", "templates/A.yml", "steps[build]", "InlineScript:Build.SourceBranchName", 0) == base {
		t.Fatal("file case must change the fingerprint")
	}
	if Fingerprint("YML001", "templates/a.yml", "steps[build]", "InlineScript:Build.SourceBranchName", 1) == base {
		t.Fatal("occurrence must change the fingerprint")
	}
}

func TestExitCode(t *testing.T) {
	high := rules.Finding{Severity: rules.High}
	medium := rules.Finding{Severity: rules.Medium}
	suppressed := rules.Finding{Severity: rules.Critical, Suppressed: true}
	known := rules.Finding{Severity: rules.Critical, InBaseline: true}
	partial := []RuleResult{{ID: "YML001", Status: StatusPartial}}
	clean := []RuleResult{{ID: "YML001", Status: StatusEvaluated}, {ID: "YML002", Status: StatusDisabled}}
	cases := map[string]struct {
		findings []rules.Finding
		results  []RuleResult
		failOn   rules.Severity
		allow    bool
		want     int
	}{
		"clean":                           {nil, clean, rules.High, false, ExitOK},
		"finding at threshold":            {[]rules.Finding{high}, clean, rules.High, false, ExitFindings},
		"finding below threshold":         {[]rules.Finding{medium}, clean, rules.High, false, ExitOK},
		"finding beats incomplete":        {[]rules.Finding{high}, partial, rules.High, false, ExitFindings},
		"incomplete":                      {[]rules.Finding{medium}, partial, rules.High, false, ExitIncomplete},
		"incomplete allowed":              {nil, partial, rules.High, true, ExitOK},
		"suppressed and baseline ignored": {[]rules.Finding{suppressed, known}, clean, rules.Info, false, ExitOK},
		"fail-on none":                    {[]rules.Finding{high}, clean, 0, false, ExitOK},
		"error is incomplete":             {nil, []RuleResult{{Status: StatusError}}, rules.High, false, ExitIncomplete},
		"not evaluated is incomplete":     {nil, []RuleResult{{Status: StatusNotEvaluated}}, rules.High, false, ExitIncomplete},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if got := ExitCode(tc.findings, tc.results, tc.failOn, tc.allow); got != tc.want {
				t.Fatalf("ExitCode = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestParseFailOn(t *testing.T) {
	for in, want := range map[string]rules.Severity{"high": rules.High, "CRITICAL": rules.Critical, "None": 0, "info": rules.Info} {
		if got, err := ParseFailOn(in); err != nil || got != want {
			t.Errorf("ParseFailOn(%q) = %v, %v", in, got, err)
		}
	}
	if _, err := ParseFailOn("severe"); err == nil {
		t.Error("invalid value accepted")
	}
}

func TestEvaluateIsolatesAPanickingRule(t *testing.T) {
	base := rules.Rule{Title: "t", Category: "c", Severity: rules.High, Rationale: "r", Remediation: "m"}
	boom, fine := base, base
	boom.ID, boom.Test = "TST001", func(*model.Run, map[string]any) rules.Output { panic("CANARY secret text") }
	fine.ID, fine.Test = "TST002", func(*model.Run, map[string]any) rules.Output {
		return rules.Output{Findings: []rules.Finding{finding("", "a.yml", 1, 1, "k", "a.yml")}}
	}
	run := &model.Run{Entries: []model.EntryCoverage{{Path: "a.yml", Status: model.Evaluated}}}
	res := Evaluate(run, []rules.Rule{boom, fine}, func(r rules.Rule) RuleSettings { return RuleSettings{Severity: r.Severity} })
	if res.Rules[0].Status != StatusError || strings.Contains(res.Rules[0].Message, "CANARY") {
		t.Fatalf("panicking rule: %+v", res.Rules[0])
	}
	if res.Rules[1].Status != StatusEvaluated || len(res.Findings) != 1 || res.Findings[0].RuleID != "TST002" {
		t.Fatalf("other rules must continue: %+v %+v", res.Rules[1], res.Findings)
	}
	disabled := Evaluate(run, []rules.Rule{fine}, func(rules.Rule) RuleSettings { return RuleSettings{Disabled: true} })
	if disabled.Rules[0].Status != StatusDisabled || len(disabled.Findings) != 0 {
		t.Fatalf("a disabled rule must not run: %+v", disabled)
	}
}
