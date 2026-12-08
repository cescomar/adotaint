package rules

import (
	"fmt"
	"regexp"
	"strings"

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
	Remediation: "Remove persistCredentials: true. If a later step must push or fetch, pass $(System.AccessToken) to that step only, through env:.",
	Test:        testYML002,
}

var checkoutTarget = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

// testYML002 reads persistCredentials as the agent does (StringUtil.ConvertToBoolean: true,
// 1, $true, case-insensitive). Expressions are DynamicValue; YAML 1.1 forms such as yes/on,
// whose serialization by the service is unverified, are AmbiguousBoolean (SPEC §6.2).
func testYML002(run *model.Run, _ map[string]any) Output {
	var out Output
	for _, ctx := range run.Contexts {
		for _, step := range ctx.Steps {
			if step.Kind != "checkout" {
				continue
			}
			for _, entry := range step.All("persistCredentials") {
				text, ok := yamlx.Scalar(entry.Value)
				lower := strings.ToLower(strings.TrimSpace(text))
				switch {
				case !ok || yamlx.IsExpression(text):
					out.Unknowns = append(out.Unknowns, "DynamicValue")
					continue
				case lower == "false" || lower == "0" || lower == "":
					continue
				case lower != "true" && lower != "1" && lower != "$true":
					out.Unknowns = append(out.Unknowns, "AmbiguousBoolean")
					continue
				}
				target := "dynamic"
				if t, ok := yamlx.Scalar(step.Value); ok && checkoutTarget.MatchString(t) {
					target = t
				}
				pos := step.File.PositionOf(entry.Key)
				f := Finding{
					EntryPoints:    []string{ctx.Entry},
					Location:       Location{File: step.File.Path, Line: pos.Line, Column: pos.Column},
					SourceOffset:   pos.Offset,
					StructuralPath: step.Path,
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
