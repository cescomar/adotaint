package rules

import (
	"fmt"
	"regexp"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/cescomar/adotaint/internal/model"
	"github.com/cescomar/adotaint/internal/yamlx"
)

var yml002 = Rule{
	ID:        "YML002",
	Title:     "Checkout persists credentials",
	Category:  "Security",
	Severity:  Medium,
	Standards: []string{"CICD-SEC-6"},
	Rationale: "persistCredentials: true leaves the job's OAuth token in the Git configuration of the working copy after the fetch. " +
		"Every later step of the job can read it, including build tools and scripts that come from the repository being built.",
	Remediation: "Remove persistCredentials: true. If a later step must push or fetch, pass $(System.AccessToken) to that step only, through env:. " +
		"If the job also runs an AI agent, do this in a separate job (YML011).",
	Test: testYML002,
}

var checkoutTarget = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

// PersistValue reads a persistCredentials value as the agent does (StringUtil.ConvertToBoolean:
// true, 1, $true, case-insensitive). unknown is DynamicValue for an expression or a non-scalar,
// AmbiguousBoolean for YAML 1.1 forms such as yes/on, whose serialization by the service is
// unverified (SPEC §6.2).
func PersistValue(n *yaml.Node) (persist bool, unknown string) {
	text, ok := yamlx.Scalar(n)
	switch lower := strings.ToLower(strings.TrimSpace(text)); {
	case !ok || yamlx.IsExpression(text):
		return false, "DynamicValue"
	case lower == "false" || lower == "0" || lower == "":
		return false, ""
	case lower != "true" && lower != "1" && lower != "$true":
		return false, "AmbiguousBoolean"
	}
	return true, ""
}

// ChecksOut reports whether a step is a checkout that fetches a repository in some branch:
// `checkout: none` fetches nothing, so nothing can be persisted, but `none` in one
// conditional branch does not clear a real checkout in another.
func ChecksOut(s *model.Step) bool {
	for _, e := range s.All("checkout") {
		if v, _ := yamlx.Scalar(e.Value); !strings.EqualFold(strings.TrimSpace(v), "none") {
			return true
		}
	}
	return false
}

func testYML002(run *model.Run, _ map[string]any) Output {
	var out Output
	for _, ctx := range run.Contexts {
		for _, step := range ctx.Steps {
			if !ChecksOut(step) {
				continue
			}
			for _, entry := range step.All("persistCredentials") {
				file, path := step.At(entry)
				persist, unknown := PersistValue(entry.Value)
				if unknown != "" {
					out.Unknowns = append(out.Unknowns, model.GapAt(file, entry.Value, unknown))
				}
				if !persist {
					continue
				}
				target := "dynamic"
				for _, c := range step.All("checkout") {
					if t, ok := yamlx.Scalar(c.Value); ok && checkoutTarget.MatchString(t) && !strings.EqualFold(t, "none") {
						target = t
					}
				}
				pos := file.PositionOf(entry.Key)
				f := Finding{
					EntryPoints:    []string{ctx.Entry},
					Location:       Location{File: file.Path, Line: pos.Line, Column: pos.Column},
					SourceOffset:   pos.Offset,
					StructuralPath: path,
					Key:            "checkout:" + target,
					Detail:         fmt.Sprintf("Step %s checks out %s with persistCredentials: true; the job token stays in the Git configuration for the rest of the job.", step.Path, target),
				}
				if c := step.ConditionalOf(entry); c != nil {
					f.Conditional = &Position{File: c.File, Line: c.Line}
					f.Detail += fmt.Sprintf(" The step is inside a conditional block at %s:%d.", c.File, c.Line)
				}
				out.Findings = append(out.Findings, f)
			}
		}
	}
	return out
}
