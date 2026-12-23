package report

import (
	"cmp"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/cescomar/adotaint/internal/engine"
	"github.com/cescomar/adotaint/internal/rules"
)

// BaselineKind marks a baseline file; a report or another tool's file is refused.
const BaselineKind = "Baseline"

// Baseline is what --baseline-out writes (SPEC §10.4): enough to recognize known findings and
// to prove a gone finding resolved, nothing more.
type Baseline struct {
	Tool          string            `json:"tool"`
	Kind          string            `json:"kind"`
	SchemaVersion int               `json:"schemaVersion"`
	Version       string            `json:"version"`
	GeneratedAt   time.Time         `json:"generatedAt"`
	Scope         Scope             `json:"scope"`
	Rules         []BaselineRule    `json:"rules"`
	Findings      []BaselineFinding `json:"findings"`
}

// BaselineRule records the parameters a rule ran with: a finding gone after a parameter
// change proves nothing.
type BaselineRule struct {
	ID         string         `json:"id"`
	Parameters map[string]any `json:"parameters"`
}

// BaselineFinding is one accepted finding.
type BaselineFinding struct {
	RuleID      string         `json:"ruleId"`
	File        string         `json:"file"`
	Key         string         `json:"key"`
	Fingerprint string         `json:"fingerprint"`
	EntryPoints []string       `json:"entryPoints"`
	Suppressed  bool           `json:"suppressed"`
	Severity    rules.Severity `json:"severity,omitempty"`
}

// BaselineSummary is the comparison with a baseline (SPEC §10.4). New + Existing are the open
// (unsuppressed) findings; Resolved and Unverified count baseline findings that are gone.
type BaselineSummary struct {
	New        int     `json:"new"`
	Existing   int     `json:"existing"`
	Resolved   int     `json:"resolved"`
	Unverified int     `json:"unverified"`
	Expires    *string `json:"expires"` // baselineExpires from the config, YYYY-MM-DD
	Expired    bool    `json:"expired"`
}

// NewBaseline extracts the baseline of a report.
func NewBaseline(r Report) Baseline {
	b := Baseline{Tool: r.Tool, Kind: BaselineKind, SchemaVersion: SchemaVersion, Version: r.Version, GeneratedAt: r.GeneratedAt.UTC().Truncate(time.Second), Scope: r.Scope}
	b.Scope.Repositories = nonNil(b.Scope.Repositories)
	for _, rule := range r.Rules {
		params := rule.Parameters
		if params == nil {
			params = map[string]any{}
		}
		b.Rules = append(b.Rules, BaselineRule{ID: rule.ID, Parameters: params})
	}
	for _, f := range r.Findings {
		b.Findings = append(b.Findings, BaselineFinding{
			RuleID: f.RuleID, File: f.Location.File, Key: f.Key, Fingerprint: f.Fingerprint,
			EntryPoints: sortedSet(f.EntryPoints), Suppressed: f.Suppressed, Severity: f.Severity,
		})
	}
	slices.SortFunc(b.Rules, func(a, b BaselineRule) int { return strings.Compare(a.ID, b.ID) })
	slices.SortFunc(b.Findings, func(a, b BaselineFinding) int {
		return cmp.Or(strings.Compare(a.File, b.File), strings.Compare(a.RuleID, b.RuleID), strings.Compare(a.Fingerprint, b.Fingerprint))
	})
	b.Rules, b.Findings = nonNil(b.Rules), nonNil(b.Findings)
	return b
}

// WriteBaseline writes a baseline deterministically, with the same escaping as the report.
func WriteBaseline(w io.Writer, b Baseline) error { return encode(w, b) }

// ReadBaseline parses and checks a baseline file: the gate decides on it, so anything
// malformed is an error, never a shorter baseline.
func ReadBaseline(data []byte) (Baseline, error) {
	var b Baseline
	// A missing severity means legacy debt. An explicit null never does.
	finding := jsonv2.UnmarshalFunc(func(data []byte, f *BaselineFinding) error {
		wire := struct {
			*BaselineFinding
			Suppressed *bool           `json:"suppressed"`
			Severity   *rules.Severity `json:"severity"`
		}{BaselineFinding: f, Severity: &f.Severity}
		if err := jsonv2.Unmarshal(data, &wire); err != nil {
			return err
		}
		if wire.Suppressed == nil {
			return errors.New("suppressed must be a boolean")
		}
		if wire.Severity == nil {
			return errors.New("severity must not be null")
		}
		f.Suppressed = *wire.Suppressed
		return nil
	})
	if err := jsonv2.Unmarshal(data, &b, jsonv2.WithUnmarshalers(finding)); err != nil {
		return Baseline{}, fmt.Errorf("not a JSON baseline: %w", err)
	}
	switch {
	case b.Tool != "adotaint" || b.Kind != BaselineKind:
		return Baseline{}, errors.New("not an adotaint baseline (write one with --baseline-out)")
	case b.SchemaVersion != SchemaVersion:
		return Baseline{}, fmt.Errorf("baseline schemaVersion %d; this adotaint reads %d", b.SchemaVersion, SchemaVersion)
	}
	seen := make(map[string]bool, len(b.Findings))
	for i, f := range b.Findings {
		if f.RuleID == "" || f.File == "" || f.Key == "" || len(f.Fingerprint) != 64 || len(f.EntryPoints) == 0 {
			return Baseline{}, fmt.Errorf("baseline finding %d lacks ruleId, file, key, fingerprint or entryPoints; write a new baseline", i)
		}
		if seen[f.Fingerprint] {
			return Baseline{}, fmt.Errorf("baseline finding %d: duplicate fingerprint", i)
		}
		seen[f.Fingerprint] = true
	}
	return b, nil
}

// ErrOtherRepository rejects a baseline written for another repository: every finding would
// silently become new, or worse, known.
var ErrOtherRepository = errors.New("the baseline belongs to another repository (scope.repository.repositoryId differs)")

// ApplyBaseline marks findings known to the baseline (InBaseline) and summarizes. A baseline
// finding that is gone is Resolved only when this run could have seen it: the rule is
// Evaluated with the same parameters, and every entry point the baseline recorded for it was
// Evaluated in this run and reached its file. Otherwise it is Unverified: a narrower scan or a
// coverage gap is not a fix. Findings suppressed in the baseline are not accepted debt. After
// expires (valid through that day, UTC) nothing is accepted any more.
func ApplyBaseline(r *Report, b Baseline, expires *time.Time, today time.Time) (BaselineSummary, error) {
	if old, now := b.Scope.Repository.RepositoryID, r.Scope.Repository.RepositoryID; old != nil && now != nil && !strings.EqualFold(*old, *now) {
		return BaselineSummary{}, ErrOtherRepository
	}
	var s BaselineSummary
	if expires != nil {
		date := expires.Format(time.DateOnly)
		s.Expires, s.Expired = &date, today.After(*expires)
	}
	known := map[string]BaselineFinding{}
	for _, f := range b.Findings {
		if f.Suppressed {
			continue
		}
		// v0.12.0 wrote one YML003 finding per use, with the kind of sink before the parameter:
		// read them as the one finding per parameter and file they are now.
		if _, key, ok := strings.Cut(f.Key, ":"); ok && f.RuleID == "YML003" {
			f.Key, f.Fingerprint = key, engine.Fingerprint(f.RuleID, f.File, "parameters["+strings.TrimPrefix(key, "parameters.")+"]", key, 0)
			if old, ok := known[f.Fingerprint]; ok {
				f.EntryPoints = append(slices.Clone(f.EntryPoints), old.EntryPoints...)
				f.Severity = max(f.Severity, old.Severity)
			}
		}
		known[f.Fingerprint] = f
	}
	current := map[string]bool{}
	for i := range r.Findings {
		f := &r.Findings[i]
		current[f.Fingerprint] = true
		old, ok := known[f.Fingerprint]
		// Baselines written before severity was recorded accept any severity.
		f.InBaseline = ok && !s.Expired && (old.Severity == 0 || f.Severity <= old.Severity)
		switch {
		case f.Suppressed:
		case f.InBaseline:
			s.Existing++
		default:
			s.New++
		}
	}

	status := map[string]RuleEntry{}
	for _, rule := range r.Rules {
		status[rule.ID] = rule
	}
	then := map[string]string{}
	for _, rule := range b.Rules {
		then[rule.ID] = canonical(rule.Parameters)
	}
	entries := map[string]engine.EntryPoint{}
	for _, ep := range r.EntryPoints {
		entries[ep.Path] = ep
	}
	for fp, old := range known {
		if current[fp] {
			continue
		}
		rule, ok := status[old.RuleID]
		params, recorded := then[old.RuleID]
		proven := ok && recorded && rule.Status == engine.StatusEvaluated && params == canonical(rule.Parameters)
		for _, path := range old.EntryPoints {
			ep, ok := entries[path]
			proven = proven && ok && ep.Status == engine.CoverageEvaluated && ep.Files[old.File]
		}
		if proven {
			s.Resolved++
		} else {
			s.Unverified++
		}
	}
	r.Baseline = &s
	return s, nil
}

// canonical is the JSON of a parameter map (encoding/json sorts keys), so values read back
// from a file ([]any) compare equal to live ones ([]string). nil and {} are the same.
func canonical(params map[string]any) string {
	if len(params) == 0 {
		return "{}"
	}
	data, _ := json.Marshal(params) // strings, numbers, booleans and lists of them only
	return string(data)
}
