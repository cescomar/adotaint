// Package rules holds the rule catalog (metadata, parameter defaults, validation) and the
// finding model shared by the engine and the reports.
package rules

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/cescomar/adotaint/internal/model"
)

// Severity orders findings. The zero value means "not set": a finding without a severity
// takes its rule's effective severity.
type Severity int

const (
	Info Severity = iota + 1
	Low
	Medium
	High
	Critical
)

var severityNames = map[Severity]string{Info: "Info", Low: "Low", Medium: "Medium", High: "High", Critical: "Critical"}

func (s Severity) String() string { return severityNames[s] }

// MarshalText writes the exact spelling used in config files and reports.
func (s Severity) MarshalText() ([]byte, error) {
	name, ok := severityNames[s]
	if !ok {
		return nil, fmt.Errorf("invalid severity %d", int(s))
	}
	return []byte(name), nil
}

// UnmarshalText reads the exact spelling, so reports can be read back by consumers.
func (s *Severity) UnmarshalText(text []byte) error {
	sev, ok := ParseSeverity(string(text))
	if !ok {
		return fmt.Errorf("invalid severity %q", text)
	}
	*s = sev
	return nil
}

// ParseSeverity accepts the exact spelling only: reports and gates compare severities
// case-sensitively, so "high" in a config is an error, not High.
func ParseSeverity(s string) (Severity, bool) {
	for sev, name := range severityNames {
		if name == s {
			return sev, true
		}
	}
	return 0, false
}

// Rule is one rule: metadata, parameters and the test that runs on the pipeline model.
type Rule struct {
	ID          string
	Title       string
	Category    string
	Severity    Severity
	Standards   []string // OWASP Top 10 CI/CD Security Risks ids
	Rationale   string
	Remediation string
	// Parameters are the defaults, overridable from the config. Supported types:
	// []string, int, bool, string; the default decides the type a config value must have.
	Parameters map[string]any
	// Validate checks the meaning of effective parameters; it returns one message per problem.
	Validate func(params map[string]any) []string
	// Test inspects the model; it returns findings and reason codes, never does I/O.
	Test func(run *model.Run, params map[string]any) Output
}

var (
	idPattern       = regexp.MustCompile(`^[A-Z]{3}\d{3}$`)
	standardPattern = regexp.MustCompile(`^CICD-SEC-(10|[1-9])$`)
)

var catalog = mustCheck([]Rule{yml001, yml002, yml003, yml008, yml009, yml010, yml011})

// Catalog returns the rules sorted by id. Callers must not modify the returned rules.
func Catalog() []Rule { return catalog }

// Lookup finds a rule by exact id.
func Lookup(id string) (Rule, bool) {
	i := slices.IndexFunc(catalog, func(r Rule) bool { return r.ID == id })
	if i < 0 {
		return Rule{}, false
	}
	return catalog[i], true
}

func mustCheck(rs []Rule) []Rule {
	if err := Check(rs); err != nil {
		panic(err)
	}
	sort.Slice(rs, func(i, j int) bool { return rs[i].ID < rs[j].ID })
	return rs
}

// Check validates a catalog: a broken catalog must stop the tool, never produce a
// shorter report.
func Check(rs []Rule) error {
	var errs []error
	seen := map[string]bool{}
	for _, r := range rs {
		where := fmt.Sprintf("rule %q", r.ID)
		if !idPattern.MatchString(r.ID) {
			errs = append(errs, fmt.Errorf("%s: id must match %s", where, idPattern))
		}
		if seen[r.ID] {
			errs = append(errs, fmt.Errorf("%s: duplicate id", where))
		}
		seen[r.ID] = true
		for _, f := range [][2]string{{"Title", r.Title}, {"Category", r.Category}, {"Rationale", r.Rationale}, {"Remediation", r.Remediation}} {
			if strings.TrimSpace(f[1]) == "" {
				errs = append(errs, fmt.Errorf("%s: %s is empty", where, f[0]))
			}
		}
		if r.Test == nil {
			errs = append(errs, fmt.Errorf("%s: Test is missing", where))
		}
		if _, ok := severityNames[r.Severity]; !ok {
			errs = append(errs, fmt.Errorf("%s: invalid severity %d", where, int(r.Severity)))
		}
		for _, s := range r.Standards {
			if !standardPattern.MatchString(s) {
				errs = append(errs, fmt.Errorf("%s: invalid standard %q (expected CICD-SEC-1 .. CICD-SEC-10)", where, s))
			}
		}
		for _, name := range ParameterNames(r.Parameters) {
			switch v := r.Parameters[name].(type) {
			case []string, int, bool, string:
			default:
				errs = append(errs, fmt.Errorf("%s: parameter %q has unsupported type %T", where, name, v))
			}
		}
		if r.Validate != nil {
			for _, msg := range r.Validate(r.Parameters) {
				errs = append(errs, fmt.Errorf("%s: default parameters: %s", where, msg))
			}
		}
	}
	return errors.Join(errs...)
}

// ParameterNames returns the parameter names in sorted order (deterministic output).
func ParameterNames(params map[string]any) []string {
	names := make([]string, 0, len(params))
	for name := range params {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}
