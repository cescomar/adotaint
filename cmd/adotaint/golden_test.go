package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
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
	} `json:"entryPoints"`
	Rules map[string]struct {
		Status  string   `json:"status"`
		Reasons []string `json:"reasons"`
	} `json:"rules"`
	Findings []expectedFinding `json:"findings"`
}

type expectedFinding struct {
	RuleID         string    `json:"ruleId"`
	Severity       string    `json:"severity"`
	File           string    `json:"file"`
	Line           int       `json:"line"`
	Column         int       `json:"column"`
	StructuralPath string    `json:"structuralPath"`
	Key            string    `json:"key"`
	Source         *string   `json:"source"`
	Via            *string   `json:"via"`
	Conditional    *position `json:"conditional"`
	Occurrence     *int      `json:"occurrence"`
	EntryPoints    []string  `json:"entryPoints"`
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
	} `json:"entryPoints"`
	Rules []struct {
		ID      string   `json:"id"`
		Status  string   `json:"status"`
		Reasons []string `json:"reasons"`
	} `json:"rules"`
	Findings []struct {
		RuleID   string `json:"ruleId"`
		Severity string `json:"severity"`
		Location struct {
			File   string `json:"file"`
			Line   int    `json:"line"`
			Column int    `json:"column"`
		} `json:"location"`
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
// with expected.json: entry points, rule statuses and reasons, findings, and the exit code.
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
			if fmt.Sprint(got.EntryPoints) != fmt.Sprint(want.EntryPoints) {
				t.Errorf("entry points:\n got %v\nwant %v", got.EntryPoints, want.EntryPoints)
			}
			for _, r := range got.Rules {
				w := want.Rules[r.ID]
				if r.Status != w.Status || !reflect.DeepEqual(r.Reasons, w.Reasons) {
					t.Errorf("rule %s: got %s %v, want %s %v", r.ID, r.Status, r.Reasons, w.Status, w.Reasons)
				}
			}
			var gotFindings []expectedFinding
			for i, f := range got.Findings {
				ef := expectedFinding{
					RuleID: f.RuleID, Severity: f.Severity, File: f.Location.File, Line: f.Location.Line, Column: f.Location.Column,
					StructuralPath: f.StructuralPath, Key: f.Key, Source: f.Source, Via: f.Via, Conditional: f.Conditional, EntryPoints: f.EntryPoints,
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
