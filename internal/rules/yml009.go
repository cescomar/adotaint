package rules

import (
	"fmt"

	"github.com/cescomar/adotaint/internal/model"
)

var yml009 = Rule{
	ID:        "YML009",
	Title:     "Job access token expanded into a script",
	Category:  "Security",
	Severity:  Medium,
	Standards: []string{"CICD-SEC-6"},
	Rationale: "$(System.AccessToken) is replaced in the text before the interpreter runs: the job's OAuth token is written into the generated script under the agent's temp directory, " +
		"or into the arguments of the process, where other processes on the agent, crash dumps and command tracing (set -x) can read it. " +
		"Secret masking only covers the log, and only the exact value.",
	Remediation: "Map the token to the step that needs it, through env: (SYSTEM_ACCESSTOKEN: $(System.AccessToken)), and read it from the environment; " +
		"for Git, prefer the checkout step over a header built in the script. " +
		"If the job also runs an AI agent, do this in a separate job (YML011).",
	Test: testYML009,
}

func testYML009(run *model.Run, _ map[string]any) Output {
	// Microsoft documents System.AccessToken as available in templates: compile-time reads count.
	src := sources{
		names:   map[string]string{"system.accesstoken": "System.AccessToken"},
		reasons: map[string]string{"system.accesstoken": "the job's OAuth token"},
	}
	var out Output
	out.Unknowns = scanSources(run, func(*model.Context) sources { return src }, func(h hit) {
		f := yml001Finding(h)
		f.Severity = 0 // the rule's: exposure, not injection, whatever the sink
		where := "the generated script file"
		switch {
		case h.sk.argv:
			where = "the arguments of the process it starts"
		case h.sk.kind == SinkArguments:
			where = "the script or command line the task builds"
		}
		f.Detail = fmt.Sprintf("$(System.AccessToken) is expanded into the text of step %s: the job's OAuth token is written into %s.", h.step.Path, where)
		if h.via != "" {
			f.Detail += fmt.Sprintf(" It arrives through variable %s.", h.via)
		}
		if f.Conditional != nil {
			f.Detail += fmt.Sprintf(" The step is inside a conditional block at %s:%d.", f.Conditional.File, f.Conditional.Line)
		}
		out.Findings = append(out.Findings, f)
	})
	return out
}
