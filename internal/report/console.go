package report

import (
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/cescomar/adotaint/internal/engine"
	"github.com/cescomar/adotaint/internal/model"
	"github.com/cescomar/adotaint/internal/rules"
)

// ConsoleOptions are what the console needs beyond the report.
type ConsoleOptions struct {
	Color  bool           // ANSI colors: only on a terminal, never with NO_COLOR (the caller decides)
	FailOn rules.Severity // 0 means None
	Exit   int            // the exit code the run ends with, explained on the summary line
}

var severityColor = map[rules.Severity]string{rules.Critical: "35", rules.High: "31", rules.Medium: "33", rules.Low: "36", rules.Info: "37"}

// WriteConsole writes the human-readable report (SPEC §10.6): open findings grouped by
// severity (highest first) and rule, one line each, with the fix once per rule; then coverage
// gaps, suppressions to review, and a summary with the exit reason. Every line goes through
// LogSafe before colors are added, so nothing from a file can break a CI log.
func WriteConsole(w io.Writer, r Report, o ConsoleOptions) error {
	r = normalized(r)
	var b strings.Builder
	line := func(color, format string, args ...any) {
		text := LogSafe(fmt.Sprintf(format, args...))
		if o.Color && color != "" {
			text = "\x1b[" + color + "m" + text + "\x1b[0m"
		}
		b.WriteString(text + "\n")
	}

	evaluated := 0
	for _, ep := range r.EntryPoints {
		if ep.Status == engine.CoverageEvaluated {
			evaluated++
		}
	}
	line("", "adotaint %s - %s: %d entry point(s) (%s), %d fully evaluated", r.Version, r.Scope.Root, len(r.EntryPoints), r.Scope.EntryPointSource, evaluated)

	counts := map[rules.Severity]int{}
	suppressed := 0
	for _, sev := range []rules.Severity{rules.Critical, rules.High, rules.Medium, rules.Low, rules.Info} {
		var group []rules.Finding
		for _, f := range r.Findings {
			switch {
			case f.Severity != sev:
			case f.Suppressed:
				suppressed++
			default:
				group = append(group, f)
			}
		}
		counts[sev] = len(group)
		if len(group) == 0 {
			continue
		}
		line("", "")
		line(severityColor[sev], "%s (%d)", sev, len(group))
		// By rule, in source order within a rule.
		slices.SortStableFunc(group, func(a, b rules.Finding) int { return strings.Compare(a.RuleID, b.RuleID) })
		for start := 0; start < len(group); {
			end := start
			for end < len(group) && group[end].RuleID == group[start].RuleID {
				end++
			}
			first := group[start]
			line(severityColor[sev], "  [%s] %s (%d)", first.RuleID, first.Title, end-start)
			for _, f := range group[start:end] {
				known := ""
				if f.InBaseline {
					known = " (baseline)"
				}
				line("", "    %s:%d:%d%s: %s", f.Location.File, f.Location.Line, f.Location.Column, known, message(f))
			}
			line("", "    Fix: %s", first.Remediation)
			start = end
		}
	}

	var gaps, inherited []string // inherited: rules incomplete only because of the entry points
	located, reasons := map[model.Gap]bool{}, map[string]bool{}
	for _, ep := range r.EntryPoints {
		if ep.Status != engine.CoverageEvaluated {
			gaps = append(gaps, fmt.Sprintf("  entry point %s: %s (%s)%s", ep.Path, ep.Status, strings.Join(ep.Reasons, ", "), at(" at ", ep.Gaps)))
			for _, g := range ep.Gaps {
				located[g] = true
			}
			for _, reason := range ep.Reasons {
				reasons[reason] = true
			}
		}
	}
	evaluatedRules, enabled := 0, 0
	var disabled []string
	for _, rule := range r.Rules {
		switch rule.Status {
		case engine.StatusDisabled:
			disabled = append(disabled, rule.ID)
			continue
		case engine.StatusEvaluated:
			evaluatedRules++
		default:
			own := slices.DeleteFunc(slices.Clone(rule.Gaps), func(g model.Gap) bool { return located[g] })
			if rule.Status == engine.StatusPartial && len(own) == 0 && len(rule.Reasons) > 0 && !slices.ContainsFunc(rule.Reasons, func(reason string) bool { return !reasons[reason] }) {
				inherited = append(inherited, rule.ID)
				break
			}
			gaps = append(gaps, fmt.Sprintf("  [%s] %s: %s%s", rule.ID, rule.Status, rule.Message, at(" Gaps at ", own)))
		}
		enabled++
	}
	if len(gaps) > 0 {
		line("", "")
		line("33", "Coverage gaps (%d)", len(gaps))
		for _, g := range gaps {
			line("", "%s", g)
		}
		if len(inherited) > 0 {
			line("", "  Partial because of these entry points: %s. Findings may be missing.", strings.Join(inherited, ", "))
		}
		if reasons[model.ReasonExternalTemplate] {
			line("", "  ExternalTemplate: check out the other repository and pass --repository ALIAS=DIR to read its templates.")
		}
	}

	var stale []SuppressionState
	for _, s := range r.Suppressions {
		if s.State != SuppressionActive {
			stale = append(stale, s)
		}
	}
	if len(stale) > 0 {
		line("", "")
		line("33", "Suppressions to review (%d): Expired ones are reported again, Unmatched ones match nothing", len(stale))
		for _, s := range stale {
			line("", "  [%s] %s (valid through %s): %s - %s", s.Rule, s.State, s.Expires, s.Fingerprint, s.Reason)
		}
	}

	var parts []string
	for _, sev := range []rules.Severity{rules.Critical, rules.High, rules.Medium, rules.Low, rules.Info} {
		parts = append(parts, fmt.Sprintf("%s: %d", sev, counts[sev]))
	}
	summary := strings.Join(parts, ", ") + fmt.Sprintf(" | suppressed: %d", suppressed)
	if bl := r.Baseline; bl != nil {
		summary += fmt.Sprintf(" | new: %d, in baseline: %d, resolved: %d, gone but unverified: %d", bl.New, bl.Existing, bl.Resolved, bl.Unverified)
		if bl.Expires != nil {
			state := "valid through"
			if bl.Expired {
				state = "expired"
			}
			summary += fmt.Sprintf(", baseline %s %s", state, *bl.Expires)
		}
	}
	summary += fmt.Sprintf(" | rules: %d/%d fully evaluated", evaluatedRules, enabled)
	if len(disabled) > 0 {
		summary += fmt.Sprintf(", %d disabled (%s)", len(disabled), strings.Join(disabled, ", "))
	}
	line("", "")
	line("", "Summary - %s", summary)
	line(exitColor(o.Exit), "Exit %d: %s", o.Exit, exitReason(o))
	_, err := io.WriteString(w, b.String())
	return err
}

// message is the detail of a finding and up to ten of the other lines it covers. Related
// locations are in the file of the finding.
func message(f rules.Finding) string {
	var lines []string
	last := 0
	for _, l := range f.RelatedLocations {
		if l.Line != f.Location.Line && l.Line != last {
			lines = append(lines, strconv.Itoa(l.Line))
			last = l.Line
		}
	}
	if len(lines) == 0 {
		return f.Detail
	}
	more := ""
	if len(lines) > 10 {
		more = fmt.Sprintf(" and %d more", len(lines)-10)
		lines = lines[:10]
	}
	return fmt.Sprintf("%s Also at line(s) %s%s.", f.Detail, strings.Join(lines, ", "), more)
}

func exitReason(o ConsoleOptions) string {
	switch o.Exit {
	case engine.ExitFindings:
		return fmt.Sprintf("open findings at or above %s (--fail-on)", o.FailOn)
	case engine.ExitIncomplete:
		return "a rule could not be fully evaluated (see coverage gaps; --allow-incomplete-coverage accepts this)"
	}
	return "nothing fails the run (no open finding at or above --fail-on, no coverage gap that counts)"
}

func exitColor(code int) string {
	switch code {
	case engine.ExitFindings:
		return "31"
	case engine.ExitIncomplete:
		return "33"
	}
	return "32"
}

// at lists up to three gap locations as `file:line (Reason)`, then how many more, after label.
func at(label string, gaps []model.Gap) string {
	if len(gaps) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString(label)
	for i, g := range gaps[:min(3, len(gaps))] {
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, "%s:%d (%s)", g.File, g.Line, g.Reason)
	}
	if len(gaps) > 3 {
		fmt.Fprintf(&b, ", +%d more", len(gaps)-3)
	}
	return b.String()
}
