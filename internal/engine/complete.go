package engine

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"

	"github.com/cescomar/adotaint/internal/rules"
)

// Complete turns the raw findings of one rule into report findings (SPEC §10.1-10.2):
//   - the same physical occurrence (file, source offset, path, key) reached through several
//     inclusion contexts becomes one finding: entry points are united, the severity is the
//     worst context's, and source, via and conditional are kept only when every context
//     agrees (a caller that reaches the step unconditionally makes it unconditional); the
//     location and detail are the worst context's, ties broken by position, then entry point,
//     so input order never matters. A rule that reports several places as one finding gives
//     them one offset, path and key: the places other than the first are RelatedLocations;
//   - severity: the finding's own when weaker than the rule's effective severity, else the
//     rule's (a config that lowers a rule lowers its weaker findings too);
//   - occurrence numbers findings with equal (file, path, key) in source order;
//   - fingerprint from rule, file, path, key and occurrence, never from line or column.
func Complete(r rules.Rule, effective rules.Severity, raw []rules.Finding) []rules.Finding {
	type physical struct {
		file      string
		offset    int
		path, key string
	}
	groups := map[physical][]rules.Finding{}
	var order []physical
	for _, f := range raw {
		id := physical{f.Location.File, f.SourceOffset, f.StructuralPath, f.Key}
		if _, ok := groups[id]; !ok {
			order = append(order, id)
		}
		f.EntryPoints = distinctSorted(f.EntryPoints)
		if f.Severity == 0 || f.Severity > effective {
			f.Severity = effective
		}
		groups[id] = append(groups[id], f)
	}

	merged := make([]rules.Finding, 0, len(order))
	for _, id := range order {
		merged = append(merged, mergeContexts(groups[id]))
	}
	SortFindings(merged)
	ordinal := map[[3]string]int{}
	for i := range merged {
		f := &merged[i]
		f.RuleID = r.ID
		f.Title, f.Category, f.Rationale, f.Remediation = r.Title, r.Category, r.Rationale, r.Remediation
		f.Standards = slices.Clone(r.Standards)
		group := [3]string{f.Location.File, f.StructuralPath, f.Key}
		f.Occurrence = ordinal[group]
		ordinal[group]++
		f.Fingerprint = Fingerprint(f.RuleID, f.Location.File, f.StructuralPath, f.Key, f.Occurrence)
	}
	return slices.DeleteFunc(merged, func(f rules.Finding) bool { return f.Commented })
}

func compareLocations(a, b rules.Location) int {
	return cmp.Or(cmp.Compare(a.File, b.File), cmp.Compare(a.Line, b.Line), cmp.Compare(a.Column, b.Column))
}

// mergeContexts folds the findings of one group, independently of their order.
func mergeContexts(fs []rules.Finding) rules.Finding {
	if len(fs) == 1 {
		return fs[0]
	}
	slices.SortStableFunc(fs, func(a, b rules.Finding) int {
		return cmp.Or(cmp.Compare(b.Severity, a.Severity), compareLocations(a.Location, b.Location), slices.Compare(a.EntryPoints, b.EntryPoints), cmp.Compare(a.Detail, b.Detail))
	})
	out := fs[0]
	var entries, code []string
	for _, f := range fs {
		if f.Location != out.Location {
			out.RelatedLocations = append(out.RelatedLocations, f.Location)
		}
		entries = append(entries, f.EntryPoints...)
		code = append(code, f.CodeEntryPoints...)
		if !equalPtr(out.Source, f.Source) {
			out.Source = nil
		}
		if !equalPtr(out.Via, f.Via) {
			out.Via = nil
		}
		if !equalPtr(out.Conditional, f.Conditional) {
			out.Conditional = nil
		}
	}
	slices.SortFunc(out.RelatedLocations, compareLocations)
	out.RelatedLocations = slices.Compact(out.RelatedLocations)
	out.EntryPoints = distinctSorted(entries)
	slices.Sort(code)
	out.CodeEntryPoints = slices.Compact(code)
	return out
}

func equalPtr[T comparable](a, b *T) bool {
	return (a == nil && b == nil) || (a != nil && b != nil && *a == *b)
}

// SortFindings orders findings in source order (file, line, column, physical offset), then by
// rule, key and occurrence.
func SortFindings(fs []rules.Finding) {
	slices.SortStableFunc(fs, func(a, b rules.Finding) int {
		return cmp.Or(
			compareLocations(a.Location, b.Location),
			cmp.Compare(a.SourceOffset, b.SourceOffset),
			cmp.Compare(a.RuleID, b.RuleID),
			cmp.Compare(a.Key, b.Key),
			cmp.Compare(a.Occurrence, b.Occurrence),
		)
	})
}

// Fingerprint is sha256 of the compact JSON array ["v1", rule, file, path, key, occurrence],
// without HTML escaping, as lowercase hex. File keeps its case: Git paths are case-sensitive.
func Fingerprint(ruleID, file, structuralPath, key string, occurrence int) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode([]any{"v1", ruleID, file, structuralPath, key, occurrence}); err != nil {
		panic(err) // strings and an int always encode
	}
	sum := sha256.Sum256(bytes.TrimSuffix(buf.Bytes(), []byte("\n")))
	return hex.EncodeToString(sum[:])
}
