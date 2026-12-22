package rules

import (
	"fmt"
	"strings"

	"github.com/cescomar/adotaint/internal/model"
)

var yml011 = Rule{
	ID:        "YML011",
	Title:     "AI agent shares a job with a later credentialed step",
	Category:  "Security",
	Severity:  Medium,
	Standards: []string{"CICD-SEC-4", "CICD-SEC-6"},
	Rationale: "The steps of a job run on the same agent machine, as the same user, in the same workspace. " +
		"An AI coding agent follows instructions found in what it reads, so whoever writes that text can steer it: it can change the files and the Git configuration that the later step uses " +
		"(hooks, core.hooksPath, core.fsmonitor, the remote URL) before that step runs with the credential, and it can print logging commands that change later steps " +
		"(##vso[task.prependpath], ##vso[task.setvariable]); processes it starts may outlive its step. " +
		"Giving the credential only to the later step therefore does not isolate it from the agent.",
	Remediation: "Run the agent in a job of its own, without credentials (no $(System.AccessToken) in env:, no checkout with persistCredentials: true, no AzureCLI or AzurePowerShell task), " +
		"publish its output as an artifact, and use the credential in a later job that validates that output as untrusted input. " +
		"If the agent must stay in the job, restrict what it can change: target: commands: restricted with settableVariables: none.",
	Test: testYML011,
}

func testYML011(run *model.Run, _ map[string]any) Output {
	token := sources{names: map[string]string{"system.accesstoken": "System.AccessToken"}}
	var out Output
	for _, ctx := range run.Contexts {
		var jobs []*model.Job
		steps := map[*model.Job][]*model.Step{}
		for _, step := range ctx.Steps {
			if _, seen := steps[step.Job]; !seen {
				jobs = append(jobs, step.Job)
			}
			steps[step.Job] = append(steps[step.Job], step)
		}
		for _, job := range jobs {
			o := yml011Job(ctx, steps[job], token)
			out.Findings = append(out.Findings, o.Findings...)
			out.Unknowns = append(out.Unknowns, o.Unknowns...)
		}
	}
	return out
}

// yml011Job reports the agent steps of one job (steps in run order) that no credential of
// their own reaches, while a later step of the job uses one.
func yml011Job(ctx *model.Context, steps []*model.Step, token sources) Output {
	var out Output
	// What each checkout leaves for the steps after it: cheap, and needed for every step.
	persistedBy := make([]string, len(steps))
	persistGaps := make([][]model.Gap, len(steps))
	for i, step := range steps {
		persistedBy[i], persistGaps[i] = persistsToken(step)
	}
	// YML010's three credential forms, applied to a step as the user of the credential.
	// A step's env: is followed only once, and only when an agent step needs the answer.
	forms := make([][]string, len(steps))
	reasons := make([][]string, len(steps))
	read := make([]bool, len(steps))
	credentialsOf := func(i int) []string {
		if !read[i] {
			forms[i], reasons[i] = credentials(ctx, steps[i], token, "")
			if persistedBy[i] != "" {
				forms[i] = append(forms[i], "the job's OAuth token it persists in the Git configuration (persistCredentials: true)")
			}
			read[i] = true
		}
		return forms[i]
	}
	persisted := false        // an earlier checkout of the job persists the token
	var undecided []model.Gap // its persistCredentials values that cannot be read
	for i, step := range steps {
		hits, gaps := agentRuns(ctx, step)
		out.Unknowns = append(out.Unknowns, gaps...)
		// A credential the agent step itself can use is YML010's finding, not this one.
		if len(hits) > 0 && !persisted && len(credentialsOf(i)) == 0 {
			later := -1
			for j := i + 1; j < len(steps) && later < 0; j++ {
				if len(credentialsOf(j)) > 0 {
					later = j
				}
			}
			if later >= 0 {
				for _, h := range hits {
					out.Findings = append(out.Findings, yml011Finding(ctx.Entry, step, steps[later], h, forms[later]))
				}
			} else {
				// Only a later step whose credential cannot be decided can change the
				// outcome; without one, nothing the rule could not read matters here.
				var after []model.Gap
				for j := i + 1; j < len(steps); j++ {
					after = append(after, gapsAt(steps[j].File, steps[j].Node, reasons[j]...)...)
					after = append(after, persistGaps[j]...)
				}
				if len(after) > 0 {
					out.Unknowns = append(out.Unknowns, gapsAt(step.File, step.Node, reasons[i]...)...)
					out.Unknowns = append(out.Unknowns, undecided...)
					out.Unknowns = append(out.Unknowns, after...)
				}
			}
		}
		persisted = persisted || persistedBy[i] != ""
		undecided = append(undecided, persistGaps[i]...)
	}
	return out
}

func yml011Finding(entry string, step, later *model.Step, h agentHit, forms []string) Finding {
	f := agentFinding(entry, step, h)
	where := fmt.Sprintf("Step %s", step.Path)
	if h.t.path != step.Path {
		where = fmt.Sprintf("A template parameter passed into step %s (%s)", step.Path, step.File.Path)
	}
	f.Detail = fmt.Sprintf("%s runs the AI agent %s non-interactively without a credential of its own, and the later step %s of the same job runs with %s.",
		where, h.name, later.Path, strings.Join(forms, " and "))
	if f.Conditional != nil {
		f.Detail += fmt.Sprintf(" The step is inside a conditional block at %s:%d.", f.Conditional.File, f.Conditional.Line)
	}
	if c := later.Conditional; c != nil {
		f.Detail += fmt.Sprintf(" Step %s is inside a conditional block at %s:%d.", later.Path, c.File, c.Line)
	}
	return f
}
