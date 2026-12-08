package rules

import (
	"os"
	"strings"
	"testing"

	"github.com/cescomar/adotaint/internal/model"
)

func TestCatalogIsValidAndSorted(t *testing.T) {
	if err := Check(Catalog()); err != nil {
		t.Fatal(err)
	}
	for i := 1; i < len(Catalog()); i++ {
		if Catalog()[i-1].ID >= Catalog()[i].ID {
			t.Fatalf("catalog not sorted: %s before %s", Catalog()[i-1].ID, Catalog()[i].ID)
		}
	}
}

func TestCheckRejectsBrokenRules(t *testing.T) {
	valid := Rule{ID: "TST001", Title: "t", Category: "c", Severity: Low, Rationale: "r", Remediation: "m",
		Test: func(*model.Run, map[string]any) Output { return Output{} }}
	if err := Check([]Rule{valid}); err != nil {
		t.Fatalf("the base rule must be valid: %v", err)
	}
	cases := map[string]struct {
		mutate func(*Rule)
		want   string
	}{
		"bad id":           {func(r *Rule) { r.ID = "tst1" }, "id must match"},
		"empty title":      {func(r *Rule) { r.Title = " " }, "Title is empty"},
		"bad severity":     {func(r *Rule) { r.Severity = 0 }, "invalid severity"},
		"bad standard":     {func(r *Rule) { r.Standards = []string{"CICD-SEC-11"} }, "invalid standard"},
		"unsupported type": {func(r *Rule) { r.Parameters = map[string]any{"x": 1.5} }, "unsupported type"},
		"invalid defaults": {func(r *Rule) { r.Validate = func(map[string]any) []string { return []string{"nope"} } }, "default parameters: nope"},
		"missing test":     {func(r *Rule) { r.Test = nil }, "Test is missing"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			r := valid
			tc.mutate(&r)
			err := Check([]Rule{r})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Check = %v, want error containing %q", err, tc.want)
			}
		})
	}
	if err := Check([]Rule{valid, valid}); err == nil || !strings.Contains(err.Error(), "duplicate id") {
		t.Fatalf("duplicate ids not rejected: %v", err)
	}
}

func TestParseSeverityIsExact(t *testing.T) {
	if s, ok := ParseSeverity("High"); !ok || s != High {
		t.Fatalf("ParseSeverity(High) = %v, %v", s, ok)
	}
	for _, bad := range []string{"high", "HIGH", "", "Severe"} {
		if _, ok := ParseSeverity(bad); ok {
			t.Errorf("ParseSeverity(%q) accepted", bad)
		}
	}
	if _, err := Severity(0).MarshalText(); err == nil {
		t.Error("unset severity must not serialize")
	}
}

func TestYML001ValidateRejectsBadNames(t *testing.T) {
	got := yml001.Validate(map[string]any{"untrustedVariables": []string{"Build.SourceBranch", "build.sourcebranch", "git rev-parse"}})
	if len(got) != 2 {
		t.Fatalf("want a duplicate and an invalid name, got %q", got)
	}
}

func TestRulesDocIsCurrent(t *testing.T) {
	data, err := os.ReadFile("../../docs/rules.md")
	if err != nil {
		t.Fatal(err)
	}
	if strings.ReplaceAll(string(data), "\r\n", "\n") != Markdown(Catalog()) {
		t.Fatal("docs/rules.md is stale: run `go run ./cmd/adotaint rules --format markdown > docs/rules.md`")
	}
}
