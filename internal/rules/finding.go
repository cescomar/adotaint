package rules

import (
	"go.yaml.in/yaml/v3"

	"github.com/cescomar/adotaint/internal/model"
	"github.com/cescomar/adotaint/internal/yamlx"
)

// Location is a 1-based position in a repository file; columns count UTF-16 code units
// (SPEC §10.1).
type Location struct {
	File   string `json:"file"`
	Line   int    `json:"line"`
	Column int    `json:"column"`
}

// Position is a file and line, for context such as the enclosing conditional block.
type Position struct {
	File string `json:"file"`
	Line int    `json:"line"`
}

// Finding is one thing to fix. Rules set what they observed (entry points, location, path,
// key, source/via/conditional, detail, the physical offset and, when weaker than the rule, a
// severity); the engine fills the rule metadata, the occurrence and the fingerprint.
type Finding struct {
	RuleID      string   `json:"ruleId"`
	Title       string   `json:"title"`
	Category    string   `json:"category"`
	Severity    Severity `json:"severity"`
	Standards   []string `json:"standards"`
	EntryPoints []string `json:"entryPoints"`
	Location    Location `json:"location"`
	// RelatedLocations are the other places one finding covers, in source order (YML003: every
	// other use of the parameter in the file). Set by the engine, never hashed.
	RelatedLocations []Location `json:"relatedLocations"`
	StructuralPath   string     `json:"structuralPath"`
	Source           *string    `json:"source"`
	Via              *string    `json:"via"`
	Conditional      *Position  `json:"conditional"` // innermost ${{ if/elseif/else/each }} in this inclusion context
	Key              string     `json:"key"`
	Occurrence       int        `json:"occurrence"`
	// SourceOffset is the byte offset of the observed reference in Location.File. It
	// identifies the physical occurrence when the displayed position cannot (two macros in one
	// folded scalar share the scalar's start). Internal: never exported or hashed.
	SourceOffset int `json:"-"`
	// Commented: the match is in a comment and is not reported. It still takes its number among
	// the occurrences, so a fingerprint never moves from a comment to a command.
	Commented bool `json:"-"`
	// CodeEntryPoints lists the callers where a shell or interpreter parses this YML001
	// occurrence, rather than only passing it as argv. Internal: facts only, never hashed.
	CodeEntryPoints []string `json:"-"`

	Detail            string  `json:"detail"`
	Rationale         string  `json:"rationale"`
	Remediation       string  `json:"remediation"`
	Fingerprint       string  `json:"fingerprint"`
	Suppressed        bool    `json:"suppressed"`
	SuppressionReason *string `json:"suppressionReason"`
	InBaseline        bool    `json:"inBaseline"`
}

// Output is what a rule's test returns: findings and the reason codes of what it could not
// decide, each at the value where the rule gave up. Panics are recovered by the engine.
// Defined here so rules never import the engine.
type Output struct {
	Findings []Finding
	Unknowns []model.Gap
}

// scriptFinding is a finding at a reference inside a step's script: its location, path and
// key, and the conditional block the step or its sink is in. The rule adds the detail.
func scriptFinding(entry string, step *model.Step, sk sink, t located, ref yamlx.Ref, key string) Finding {
	f := Finding{
		EntryPoints:    []string{entry},
		Location:       Location{File: t.file.Path, Line: ref.Line, Column: ref.Column},
		SourceOffset:   ref.Offset,
		StructuralPath: t.path,
		Key:            key,
	}
	c := step.Conditional
	if sk.cond != nil {
		c = &model.Conditional{File: step.File.Path, Line: sk.cond.Line}
	}
	if c != nil {
		f.Conditional = &Position{File: c.File, Line: c.Line}
	}
	return f
}

// gapsAt locates every reason at node n of file f.
func gapsAt(f *yamlx.File, n *yaml.Node, reasons ...string) []model.Gap {
	out := make([]model.Gap, 0, len(reasons))
	for _, r := range reasons {
		out = append(out, model.GapAt(f, n, r))
	}
	return out
}
