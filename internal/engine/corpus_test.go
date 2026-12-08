package engine

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cescomar/adotaint/internal/rules"
)

// goldenCase mirrors testdata/cases/README.md. Unknown fields fail the test, so the corpus
// cannot drift from its documented format.
type goldenCase struct {
	Description string `json:"description"`
	Args        *struct {
		EntryPoints  []string          `json:"entryPoints"`
		Repositories map[string]string `json:"repositories"` // alias -> directory in the case
	} `json:"args"`
	ExitCode    *int         `json:"exitCode"`
	EntryPoints []EntryPoint `json:"entryPoints"`
	Rules       map[string]struct {
		Status  Status   `json:"status"`
		Reasons []string `json:"reasons"`
	} `json:"rules"`
	Findings []struct {
		RuleID         string          `json:"ruleId"`
		Severity       string          `json:"severity"`
		File           string          `json:"file"`
		Line           int             `json:"line"`
		Column         int             `json:"column"`
		StructuralPath string          `json:"structuralPath"`
		Key            string          `json:"key"`
		Source         string          `json:"source"`
		Via            string          `json:"via"`
		Conditional    *rules.Position `json:"conditional"`
		Occurrence     *int            `json:"occurrence"`
		EntryPoints    []string        `json:"entryPoints"`
	} `json:"findings"`
}

// TestGoldenCorpusContract checks every expected.json against the contracts that exist
// before the scanner: known rules, severities and reason codes, documented ordering, and the
// rule status aggregation of SPEC §7.2 (each rule's status must follow from the entry points
// plus the rule's own unknowns).
func TestGoldenCorpusContract(t *testing.T) {
	paths, err := filepath.Glob("../../testdata/cases/*/*/expected.json")
	if err != nil || len(paths) == 0 {
		t.Fatalf("no golden cases found: %v", err)
	}
	for _, path := range paths {
		t.Run(filepath.Base(filepath.Dir(path)), func(t *testing.T) {
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			dec := json.NewDecoder(bytes.NewReader(data))
			dec.DisallowUnknownFields()
			var c goldenCase
			if err := dec.Decode(&c); err != nil {
				t.Fatal(err)
			}
			if c.Description == "" {
				t.Error("missing description")
			}
			entryReasons := map[string]bool{}
			entryPaths := map[string]bool{}
			for _, ep := range c.EntryPoints {
				entryPaths[ep.Path] = true
				if !slices.Contains([]Coverage{CoverageEvaluated, CoveragePartial, CoverageNotEvaluated}, ep.Status) {
					t.Errorf("entry %s: coverage %q outside the enum", ep.Path, ep.Status)
				}
				for _, r := range ep.Reasons {
					checkReason(t, r)
					entryReasons[r] = true
				}
				if (ep.Status == CoverageEvaluated) != (len(ep.Reasons) == 0) {
					t.Errorf("entry %s: status %s with reasons %v", ep.Path, ep.Status, ep.Reasons)
				}
			}
			if len(c.Rules) != len(rules.Catalog()) {
				t.Errorf("rules %v: want exactly the catalog", c.Rules)
			}
			// Consistency, not detection: reasons absent from the entry points must be the rule's
			// own unknowns, and the documented aggregation must then give the expected status.
			for _, r := range rules.Catalog() {
				want, ok := c.Rules[r.ID]
				if !ok {
					t.Errorf("rule %s missing", r.ID)
					continue
				}
				var unknowns []string
				for _, reason := range want.Reasons {
					checkReason(t, reason)
					if !entryReasons[reason] {
						unknowns = append(unknowns, reason)
					}
				}
				got := RuleStatus(r.ID, false, c.EntryPoints, nil, rules.Output{Unknowns: unknowns}, false)
				if got.Status != want.Status || !slices.Equal(got.Reasons, want.Reasons) {
					t.Errorf("rule %s: expected %s %v, aggregation gives %s %v", r.ID, want.Status, want.Reasons, got.Status, got.Reasons)
				}
			}
			// A pinned exit code must follow from the expected findings and statuses (SPEC §4).
			if c.ExitCode != nil {
				var fs []rules.Finding
				for _, f := range c.Findings {
					sev, _ := rules.ParseSeverity(f.Severity)
					fs = append(fs, rules.Finding{Severity: sev})
				}
				var results []RuleResult
				for id, r := range c.Rules {
					results = append(results, RuleResult{ID: id, Status: r.Status})
				}
				if got := ExitCode(fs, results, rules.High, false); got != *c.ExitCode {
					t.Errorf("exitCode %d does not follow from the expected findings and statuses (%d)", *c.ExitCode, got)
				}
			}
			for i, f := range c.Findings {
				if _, ok := rules.Lookup(f.RuleID); !ok {
					t.Errorf("finding %d: unknown rule %s", i, f.RuleID)
				}
				if _, ok := rules.ParseSeverity(f.Severity); !ok {
					t.Errorf("finding %d: severity %q", i, f.Severity)
				}
				if f.Line < 1 || f.Column < 1 || f.StructuralPath == "" || f.Key == "" || len(f.EntryPoints) == 0 {
					t.Errorf("finding %d: incomplete", i)
				}
				for _, e := range f.EntryPoints {
					if !entryPaths[e] {
						t.Errorf("finding %d: entry point %s is not in the case", i, e)
					}
				}
				file := filepath.Join(filepath.Dir(path), "repo", filepath.FromSlash(f.File))
				if i := strings.LastIndexByte(f.File, '@'); i >= 0 && c.Args != nil && c.Args.Repositories[f.File[i+1:]] != "" {
					file = filepath.Join(filepath.Dir(path), c.Args.Repositories[f.File[i+1:]], filepath.FromSlash(f.File[:i]))
				}
				if info, err := os.Stat(file); f.File == "" || err != nil || !info.Mode().IsRegular() {
					t.Errorf("finding %d: %q is not a regular file of the case (%v)", i, f.File, err)
				}
				if i > 0 {
					p := c.Findings[i-1]
					if p.File > f.File || (p.File == f.File && (p.Line > f.Line || (p.Line == f.Line && p.Column > f.Column))) {
						t.Errorf("finding %d: not in file, line, column order", i)
					}
				}
			}
		})
	}
}

func checkReason(t *testing.T, code string) {
	t.Helper()
	if !KnownReason(code) {
		t.Errorf("unknown reason code %q", code)
	}
}
