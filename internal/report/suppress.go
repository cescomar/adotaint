package report

import (
	"time"

	"github.com/cescomar/adotaint/internal/config"
)

// Suppression states (SPEC §8).
const (
	SuppressionActive    = "Active"    // in force, and it matched a finding
	SuppressionExpired   = "Expired"   // past its date: its findings are reported again
	SuppressionUnmatched = "Unmatched" // in force, but nothing to suppress (fixed, or a wrong entry)
)

// SuppressionState is one configured suppression and what it did in this run.
type SuppressionState struct {
	Rule        string `json:"rule"`
	Fingerprint string `json:"fingerprint"`
	Reason      string `json:"reason"`
	Expires     string `json:"expires"` // YYYY-MM-DD, valid through that day (UTC)
	State       string `json:"state"`
}

// Suppress marks the findings matched by an unexpired suppression (same rule and fingerprint)
// and records the state of every suppression in the report, in config order. today is a UTC
// date; a suppression is valid through its expiry day.
func Suppress(r *Report, sups []config.Suppression, today time.Time) {
	r.Suppressions = r.Suppressions[:0]
	for _, s := range sups {
		st := SuppressionState{Rule: s.Rule, Fingerprint: s.Fingerprint, Reason: s.Reason, Expires: s.Expires.Format(time.DateOnly), State: SuppressionUnmatched}
		if today.After(s.Expires) {
			st.State = SuppressionExpired
		} else {
			for i := range r.Findings {
				f := &r.Findings[i]
				if f.RuleID == s.Rule && f.Fingerprint == s.Fingerprint {
					reason := s.Reason
					f.Suppressed, f.SuppressionReason = true, &reason
					st.State = SuppressionActive
				}
			}
		}
		r.Suppressions = append(r.Suppressions, st)
	}
}

// Today is the current UTC date, the day suppressions and baselines are judged against.
func Today() time.Time {
	y, m, d := time.Now().UTC().Date()
	return time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
}
