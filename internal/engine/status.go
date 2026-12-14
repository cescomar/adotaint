package engine

import (
	"fmt"
	"slices"
	"strings"

	"github.com/cescomar/adotaint/internal/model"
	"github.com/cescomar/adotaint/internal/rules"
)

// Coverage is how much of an entry point was modeled.
type Coverage string

const (
	CoverageEvaluated    Coverage = "Evaluated"
	CoveragePartial      Coverage = "Partial"
	CoverageNotEvaluated Coverage = "NotEvaluated"
)

// EntryPoint is one pipeline definition file and its coverage; Gaps locate its reasons.
// Files are the repository files it reached (internal: a baseline finding is proven gone only
// where it could have been seen).
type EntryPoint struct {
	Path    string          `json:"path"`
	Status  Coverage        `json:"status"`
	Reasons []string        `json:"reasons"`
	Gaps    []model.Gap     `json:"gaps"`
	Files   map[string]bool `json:"-"`
}

// Status of a rule in a report.
type Status string

const (
	StatusEvaluated    Status = "Evaluated"
	StatusPartial      Status = "Partial"
	StatusNotEvaluated Status = "NotEvaluated"
	StatusError        Status = "Error"
	StatusDisabled     Status = "Disabled"
)

// RuleResult is the status of one rule. Gaps locate its reasons that have a position: the
// rule's own unknowns and the gaps of the entry points that are not Evaluated.
type RuleResult struct {
	ID      string
	Status  Status
	Reasons []string
	Gaps    []model.Gap
	Message string
}

// Incomplete reports whether the status counts toward exit code 2.
func (r RuleResult) Incomplete() bool {
	return r.Status == StatusPartial || r.Status == StatusNotEvaluated || r.Status == StatusError
}

// RuleStatus decides the status of one rule (SPEC §7.2), in this order: Disabled, Error,
// NotEvaluated (nothing modeled), Partial (any gap or unknown), Evaluated. The decision comes
// from the coverage values, never from whether reasons happen to be present: an entry point
// that is not Evaluated is a gap even without a reason. runGaps are run-level reasons such as
// DiscoveryIncomplete; failed means the rule's test panicked.
// Messages are fixed text plus reason codes: nothing a rule or a file produced is echoed.
func RuleStatus(id string, disabled bool, eps []EntryPoint, runGaps []string, out rules.Output, failed bool) RuleResult {
	res := RuleResult{ID: id, Reasons: []string{}, Gaps: []model.Gap{}}
	if disabled {
		res.Status, res.Message = StatusDisabled, "Disabled by config."
		return res
	}
	reasons := slices.Clone(runGaps)
	for _, u := range out.Unknowns {
		reasons = append(reasons, u.Reason)
	}
	gaps := slices.Clone(out.Unknowns)
	modeled, gap := 0, len(eps) == 0 || len(reasons) > 0
	for _, ep := range eps {
		switch ep.Status {
		case CoverageEvaluated:
			modeled++
		case CoveragePartial:
			modeled++
			gap = true
		default: // NotEvaluated, or a value outside the enum: nothing usable was modeled
			gap = true
		}
		if ep.Status != CoverageEvaluated {
			reasons = append(reasons, ep.Reasons...)
			gaps = append(gaps, ep.Gaps...)
		}
	}
	if len(eps) == 0 {
		reasons = append(reasons, ReasonNoEntryPoints)
	}
	switch {
	case failed:
		res.Status, res.Message = StatusError, "The rule failed with an internal error; its findings are not reported."
		return res
	case !allKnown(reasons):
		res.Status, res.Message = StatusError, "Internal error: an unknown reason code was produced; findings are not reported."
		return res
	case !validFindings(id, out.Findings):
		res.Status, res.Message = StatusError, "Internal error: the rule produced an invalid finding; findings are not reported."
		return res
	}
	res.Reasons = distinctSorted(reasons)
	res.Gaps = model.SortGaps(gaps)
	switch {
	case modeled == 0:
		res.Status, res.Message = StatusNotEvaluated, withReasons("Nothing could be analyzed", res.Reasons)+"."
	case gap:
		res.Status, res.Message = StatusPartial, withReasons("Incomplete analysis", res.Reasons)+"; findings may be missing."
	default:
		res.Status = StatusEvaluated
	}
	return res
}

func allKnown(codes []string) bool {
	for _, c := range codes {
		if !KnownReason(c) {
			return false
		}
	}
	return true
}

// validFindings rejects findings that would break the report contract.
func validFindings(id string, fs []rules.Finding) bool {
	for _, f := range fs {
		_, validSeverity := rules.ParseSeverity(f.Severity.String())
		switch {
		case f.RuleID != "" && f.RuleID != id,
			f.Location.File == "" || f.Location.Line < 1 || f.Location.Column < 1 || f.SourceOffset < 0,
			f.StructuralPath == "" || f.Key == "" || len(f.EntryPoints) == 0,
			f.Severity != 0 && !validSeverity:
			return false
		}
	}
	return true
}

func withReasons(text string, reasons []string) string {
	if len(reasons) == 0 {
		return text
	}
	return text + ": " + summarize(reasons)
}

// summarize shows at most three reasons, then a count; JSON keeps all of them.
func summarize(reasons []string) string {
	if len(reasons) <= 3 {
		return strings.Join(reasons, ", ")
	}
	return fmt.Sprintf("%s, +%d more", strings.Join(reasons[:3], ", "), len(reasons)-3)
}

func distinctSorted(s []string) []string {
	out := slices.Clone(s)
	slices.Sort(out)
	out = slices.Compact(out)
	if out == nil {
		return []string{}
	}
	return out
}
