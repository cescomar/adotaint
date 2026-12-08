package engine

import (
	"fmt"
	"strings"

	"github.com/cescomar/adotaint/internal/rules"
)

// Exit codes, the same contract as adoscope.ps1 (SPEC §4).
const (
	ExitOK         = 0
	ExitFindings   = 1
	ExitIncomplete = 2
	ExitError      = 3
)

// ParseFailOn reads --fail-on, case-insensitively. "None" returns 0: no severity fails.
func ParseFailOn(s string) (rules.Severity, error) {
	if strings.EqualFold(s, "None") {
		return 0, nil
	}
	for _, sev := range []rules.Severity{rules.Info, rules.Low, rules.Medium, rules.High, rules.Critical} {
		if strings.EqualFold(s, sev.String()) {
			return sev, nil
		}
	}
	return 0, fmt.Errorf("invalid --fail-on %q (expected Critical, High, Medium, Low, Info or None)", s)
}

// ExitCode applies the precedence 1 (finding at or above failOn, not suppressed, not in the
// baseline), then 2 (incomplete coverage of an enabled rule, unless allowed), then 0. A real
// finding is never hidden behind a coverage gap. Code 3 belongs to the caller.
func ExitCode(findings []rules.Finding, results []RuleResult, failOn rules.Severity, allowIncomplete bool) int {
	if failOn != 0 {
		for _, f := range findings {
			if !f.Suppressed && !f.InBaseline && f.Severity >= failOn {
				return ExitFindings
			}
		}
	}
	if !allowIncomplete {
		for _, r := range results {
			if r.Incomplete() {
				return ExitIncomplete
			}
		}
	}
	return ExitOK
}
