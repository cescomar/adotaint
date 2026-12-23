package report

import (
	"bytes"
	"cmp"
	"encoding/json"
	"io"
	"slices"
	"time"

	"github.com/cescomar/adotaint/internal/engine"
	"github.com/cescomar/adotaint/internal/model"
	"github.com/cescomar/adotaint/internal/rules"
)

// SchemaVersion of the JSON report; it changes when the shape changes incompatibly.
const SchemaVersion = 1

// Repository identifies the scanned repository; values are labels, never trusted (SPEC §4).
type Repository struct {
	Provider     *string `json:"provider"`
	ProjectID    *string `json:"projectId"`
	RepositoryID *string `json:"repositoryId"`
	Revision     *string `json:"revision"`
}

// Scope says what was scanned. Root is a label (the directory name), never an absolute path;
// Repositories are the aliases mapped with --repository (their directories are never shown).
type Scope struct {
	Root             string     `json:"root"`
	Repositories     []string   `json:"repositories"`
	Repository       Repository `json:"repository"`
	EntryPointSource string     `json:"entryPointSource"` // Explicit | Discovered
}

// RuleEntry is the effective metadata and status of one rule.
type RuleEntry struct {
	ID         string         `json:"id"`
	Severity   rules.Severity `json:"severity"`
	Parameters map[string]any `json:"parameters"`
	Status     engine.Status  `json:"status"`
	Reasons    []string       `json:"reasons"`
	Gaps       []model.Gap    `json:"gaps"`
	Message    string         `json:"message"`
}

// Report is the JSON report (SPEC §10.3).
type Report struct {
	Tool          string              `json:"tool"`
	SchemaVersion int                 `json:"schemaVersion"`
	Version       string              `json:"version"`
	GeneratedAt   time.Time           `json:"generatedAt"`
	Scope         Scope               `json:"scope"`
	EntryPoints   []engine.EntryPoint `json:"entryPoints"`
	Rules         []RuleEntry         `json:"rules"`
	Findings      []rules.Finding     `json:"findings"`
	Suppressions  []SuppressionState  `json:"suppressions"`
	Baseline      *BaselineSummary    `json:"baseline"` // null without --baseline
}

// WriteJSON writes the report deterministically (see normalized).
//
// The JSON may be printed to a CI log, where '##vso[' or '##[' inside a string would still be
// a logging command (the agent matches anywhere in the line): every '##' is written as
// '#\u0023', which decodes to the same value. JSON never puts '::' at the start of a line,
// and encoding/json already escapes control characters and U+2028/U+2029.
func WriteJSON(w io.Writer, r Report) error { return encode(w, normalized(r)) }

// normalized is the order every output uses: entry points, rules and findings sorted,
// set-like lists (reasons, gaps, entry points of a finding) sorted and distinct, empty lists as []
// (never null), time in UTC seconds. The caller's report is not modified.
func normalized(r Report) Report {
	r.GeneratedAt = r.GeneratedAt.UTC().Truncate(time.Second)
	r.Scope.Repositories = nonNil(r.Scope.Repositories)
	r.EntryPoints = slices.Clone(r.EntryPoints)
	for i := range r.EntryPoints {
		r.EntryPoints[i].Reasons = sortedSet(r.EntryPoints[i].Reasons)
		r.EntryPoints[i].Gaps = model.SortGaps(r.EntryPoints[i].Gaps)
	}
	slices.SortFunc(r.EntryPoints, func(a, b engine.EntryPoint) int { return cmp.Compare(a.Path, b.Path) })
	r.Rules = slices.Clone(r.Rules)
	for i := range r.Rules {
		r.Rules[i].Reasons = sortedSet(r.Rules[i].Reasons)
		r.Rules[i].Gaps = model.SortGaps(r.Rules[i].Gaps)
		if r.Rules[i].Parameters == nil {
			r.Rules[i].Parameters = map[string]any{}
		}
	}
	slices.SortFunc(r.Rules, func(a, b RuleEntry) int { return cmp.Compare(a.ID, b.ID) })
	r.Findings = slices.Clone(r.Findings)
	for i := range r.Findings {
		r.Findings[i].Standards = nonNil(r.Findings[i].Standards)
		r.Findings[i].EntryPoints = sortedSet(r.Findings[i].EntryPoints)
		r.Findings[i].RelatedLocations = nonNil(r.Findings[i].RelatedLocations)
	}
	engine.SortFindings(r.Findings)
	r.EntryPoints, r.Rules, r.Findings, r.Suppressions = nonNil(r.EntryPoints), nonNil(r.Rules), nonNil(r.Findings), nonNil(r.Suppressions)
	return r
}

// encode writes indented JSON without HTML escaping, with every '##' written as '#\u0023'
// so that no string can be a CI logging command when the file is printed (SPEC §2.4).
func encode(w io.Writer, v any) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return err
	}
	_, err := w.Write(bytes.ReplaceAll(buf.Bytes(), []byte("##"), []byte(`#\u0023`)))
	return err
}

func sortedSet(s []string) []string {
	out := slices.Compact(slices.Sorted(slices.Values(s)))
	return nonNil(out)
}

func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}
