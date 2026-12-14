package engine

import (
	"github.com/cescomar/adotaint/internal/model"
	"github.com/cescomar/adotaint/internal/rules"
)

// RuleSettings is the effective configuration of one rule.
type RuleSettings struct {
	Disabled   bool
	Severity   rules.Severity
	Parameters map[string]any
}

// Result is what a scan produced, before suppressions and baselines.
type Result struct {
	EntryPoints []EntryPoint
	Rules       []RuleResult
	Findings    []rules.Finding
}

// Evaluate runs every rule of the catalog on the model. A rule that panics is Error and its
// findings are dropped; other rules continue. Findings of a rule that is not usable (Error)
// are never reported.
func Evaluate(run *model.Run, catalog []rules.Rule, settings func(rules.Rule) RuleSettings) Result {
	res := Result{}
	for _, c := range run.Entries {
		res.EntryPoints = append(res.EntryPoints, EntryPoint{Path: c.Path, Status: Coverage(c.Status), Reasons: c.Reasons, Gaps: c.Gaps, Files: c.Files})
	}
	for _, r := range catalog {
		s := settings(r)
		var out rules.Output
		failed := false
		if !s.Disabled {
			out, failed = runTest(r, run, s.Parameters)
		}
		status := RuleStatus(r.ID, s.Disabled, res.EntryPoints, run.RunGaps, out, failed)
		res.Rules = append(res.Rules, status)
		if status.Status != StatusError && !s.Disabled {
			res.Findings = append(res.Findings, Complete(r, s.Severity, out.Findings)...)
		}
	}
	SortFindings(res.Findings)
	return res
}

func runTest(r rules.Rule, run *model.Run, params map[string]any) (out rules.Output, failed bool) {
	defer func() {
		if recover() != nil {
			out, failed = rules.Output{}, true
		}
	}()
	return r.Test(run, params), false
}
