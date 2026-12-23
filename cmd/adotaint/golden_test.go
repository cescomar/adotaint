package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// expectedCase is the projection documented in testdata/cases/README.md.
type expectedCase struct {
	Args *struct {
		EntryPoints  []string          `json:"entryPoints"`
		Repositories map[string]string `json:"repositories"`
	} `json:"args"`
	ExitCode    *int `json:"exitCode"`
	EntryPoints []struct {
		Path    string   `json:"path"`
		Status  string   `json:"status"`
		Reasons []string `json:"reasons"`
		Gaps    *[]gap   `json:"gaps"` // compared only when listed
	} `json:"entryPoints"`
	Rules map[string]struct {
		Status  string   `json:"status"`
		Reasons []string `json:"reasons"`
		Gaps    *[]gap   `json:"gaps"` // compared only when listed
	} `json:"rules"`
	Findings []expectedFinding `json:"findings"`
}

type gap struct {
	Reason string `json:"reason"`
	File   string `json:"file"`
	Line   int    `json:"line"`
	Column int    `json:"column"`
}

type expectedFinding struct {
	RuleID         string    `json:"ruleId"`
	Severity       string    `json:"severity"`
	File           string    `json:"file"`
	Line           int       `json:"line"`
	Column         int       `json:"column"`
	Related        []related `json:"relatedLocations"`
	StructuralPath string    `json:"structuralPath"`
	Key            string    `json:"key"`
	Source         *string   `json:"source"`
	Via            *string   `json:"via"`
	Conditional    *position `json:"conditional"`
	Occurrence     *int      `json:"occurrence"`
	EntryPoints    []string  `json:"entryPoints"`
}

type related struct {
	File   string `json:"file"`
	Line   int    `json:"line"`
	Column int    `json:"column"`
}

type position struct {
	File string `json:"file"`
	Line int    `json:"line"`
}

// reportProjection is the part of the JSON report the golden cases pin.
type reportProjection struct {
	EntryPoints []struct {
		Path    string   `json:"path"`
		Status  string   `json:"status"`
		Reasons []string `json:"reasons"`
		Gaps    []gap    `json:"gaps"`
	} `json:"entryPoints"`
	Rules []struct {
		ID      string   `json:"id"`
		Status  string   `json:"status"`
		Reasons []string `json:"reasons"`
		Gaps    []gap    `json:"gaps"`
	} `json:"rules"`
	Findings []struct {
		RuleID   string `json:"ruleId"`
		Severity string `json:"severity"`
		Location struct {
			File   string `json:"file"`
			Line   int    `json:"line"`
			Column int    `json:"column"`
		} `json:"location"`
		Related        []related `json:"relatedLocations"`
		StructuralPath string    `json:"structuralPath"`
		Key            string    `json:"key"`
		Source         *string   `json:"source"`
		Via            *string   `json:"via"`
		Conditional    *position `json:"conditional"`
		Occurrence     int       `json:"occurrence"`
		EntryPoints    []string  `json:"entryPoints"`
	} `json:"findings"`
}

// TestGoldenCases scans every case of testdata/cases end to end and compares the report
// with expected.json: entry points, rule statuses and reasons (and gaps where listed),
// findings, and the exit code. Every reason of an entry point or rule must be located by a gap,
// except the run-level ones (SPEC §7.2).
func TestGoldenCases(t *testing.T) {
	paths, err := filepath.Glob("../../testdata/cases/*/*/expected.json")
	if err != nil || len(paths) == 0 {
		t.Fatalf("no golden cases: %v", err)
	}
	for _, path := range paths {
		dir := filepath.Dir(path)
		t.Run(filepath.Base(filepath.Dir(dir))+"/"+filepath.Base(dir), func(t *testing.T) {
			var want expectedCase
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(data, &want); err != nil {
				t.Fatal(err)
			}
			factsOut := filepath.Join(t.TempDir(), "facts.json")
			args := []string{"scan", "--format", "json", "--root", filepath.Join(dir, "repo"), "--facts", factsOut}
			if want.Args != nil {
				for alias, sub := range want.Args.Repositories {
					args = append(args, "--repository", alias+"="+filepath.Join(dir, sub))
				}
				args = append(args, want.Args.EntryPoints...)
			}
			var stdout, stderr bytes.Buffer
			code := run(args, &stdout, &stderr)
			if code == 3 {
				t.Fatalf("scan failed: %s", stderr.String())
			}
			var got reportProjection
			if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
				t.Fatalf("report is not JSON: %v\n%s", err, stdout.String())
			}
			validateAgainst(t, "report", stdout.Bytes())
			facts, err := os.ReadFile(factsOut)
			if err != nil {
				t.Fatal(err)
			}
			validateAgainst(t, "facts", facts)
			compareFacts(t, filepath.Join(dir, "facts.json"), facts)
			if want.ExitCode != nil && code != *want.ExitCode {
				t.Errorf("exit code %d, want %d", code, *want.ExitCode)
			}
			if len(got.EntryPoints) != len(want.EntryPoints) {
				t.Errorf("entry points:\n got %v\nwant %v", got.EntryPoints, want.EntryPoints)
			}
			for i, ep := range got.EntryPoints {
				located(t, "entry point "+ep.Path, ep.Reasons, ep.Gaps)
				if i >= len(want.EntryPoints) {
					continue
				}
				w := want.EntryPoints[i]
				if ep.Path != w.Path || ep.Status != w.Status || !reflect.DeepEqual(ep.Reasons, w.Reasons) {
					t.Errorf("entry point %d: got %s %s %v, want %s %s %v", i, ep.Path, ep.Status, ep.Reasons, w.Path, w.Status, w.Reasons)
				}
				if w.Gaps != nil && !reflect.DeepEqual(ep.Gaps, *w.Gaps) {
					t.Errorf("entry point %s gaps:\n got %v\nwant %v", ep.Path, ep.Gaps, *w.Gaps)
				}
			}
			for _, r := range got.Rules {
				located(t, "rule "+r.ID, r.Reasons, r.Gaps)
				w := want.Rules[r.ID]
				if r.Status != w.Status || !reflect.DeepEqual(r.Reasons, w.Reasons) {
					t.Errorf("rule %s: got %s %v, want %s %v", r.ID, r.Status, r.Reasons, w.Status, w.Reasons)
				}
				if w.Gaps != nil && !reflect.DeepEqual(r.Gaps, *w.Gaps) {
					t.Errorf("rule %s gaps:\n got %v\nwant %v", r.ID, r.Gaps, *w.Gaps)
				}
			}
			var gotFindings []expectedFinding
			for i, f := range got.Findings {
				ef := expectedFinding{
					RuleID: f.RuleID, Severity: f.Severity, File: f.Location.File, Line: f.Location.Line, Column: f.Location.Column,
					StructuralPath: f.StructuralPath, Key: f.Key, Source: f.Source, Via: f.Via, Conditional: f.Conditional, EntryPoints: f.EntryPoints,
				}
				if len(f.Related) > 0 {
					ef.Related = f.Related
				}
				if i < len(want.Findings) && want.Findings[i].Occurrence != nil {
					ef.Occurrence = &got.Findings[i].Occurrence
				}
				gotFindings = append(gotFindings, ef)
			}
			if !reflect.DeepEqual(gotFindings, nilIfEmpty(want.Findings)) {
				t.Errorf("findings:\n got %s\nwant %s", show(gotFindings), show(want.Findings))
			}
		})
	}
}

// located checks that every reason has a gap with a position, except the run-level reasons,
// and that every gap explains one of the reasons.
func located(t *testing.T, what string, reasons []string, gaps []gap) {
	t.Helper()
	at := map[string]bool{}
	for _, g := range gaps {
		if g.File == "" || g.Line < 1 || g.Column < 1 || !slices.Contains(reasons, g.Reason) {
			t.Errorf("%s: gap %v is not a located reason of %v", what, g, reasons)
		}
		at[g.Reason] = true
	}
	for _, r := range reasons {
		if !at[r] && r != "DiscoveryIncomplete" && r != "NoEntryPoints" {
			t.Errorf("%s: reason %s has no location in %v", what, r, gaps)
		}
	}
}

func nilIfEmpty(fs []expectedFinding) []expectedFinding {
	if len(fs) == 0 {
		return nil
	}
	return fs
}

func show(fs []expectedFinding) string {
	var b strings.Builder
	for _, f := range fs {
		data, _ := json.Marshal(f)
		b.Write(data)
		b.WriteString("\n     ")
	}
	return b.String()
}
