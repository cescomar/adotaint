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
	Remediation: "Run the agent in a job of its own, without credentials (no $(System.AccessToken) in env: or in the script text, no checkout with persistCredentials: true, no AzureCLI or AzurePowerShell task), " +
		"publish its output as an artifact, and use the credential in a later job that validates that output as untrusted input. " +
		"If the agent must stay in the job, target: commands: restricted with settableVariables: none limits its logging commands only; it can still change files and the Git configuration, and this finding remains.",
	Test: testYML011,
}

func testYML011(run *model.Run, _ map[string]any) Output {
	token, inSinks := accessToken, tokenInSinks(run)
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
			o := yml011Job(ctx, steps[job], token, inSinks)
			out.Findings = append(out.Findings, o.Findings...)
			out.Unknowns = append(out.Unknowns, o.Unknowns...)
		}
	}
	return out
}

// yml011Job reports the agent steps of one job (steps in run order) that no credential of
// their own reaches, while a later step of the job uses one.
func yml011Job(ctx *model.Context, steps []*model.Step, token sources, inSinks map[*model.Step]bool) Output {
	var out Output
	// One walk of the job in run order: the agent runs of each step, the credentials it can
	// use (read with the variables the steps before it set at runtime, as YML001 and YML009
	// do) and what its checkout leaves for the steps after it.
	persistedBy := make([]string, len(steps))
	persistGaps := make([][]model.Gap, len(steps))
	forms := make([][]string, len(steps))
	reasons := make([][]string, len(steps))
	agents := make([][]agentHit, len(steps))
	rt := map[string]*runtimeVar{}
	for i, step := range steps {
		var gaps []model.Gap
		agents[i], gaps = agentRuns(ctx, step)
		out.Unknowns = append(out.Unknowns, gaps...)
		forms[i], reasons[i] = credentials(ctx, step, token, "", inSinks[step], rt)
		persistedBy[i], persistGaps[i] = persistsToken(step)
		if persistedBy[i] != "" {
			forms[i] = append(forms[i], "the job's OAuth token it persists in the Git configuration (persistCredentials: true)")
		}
		persistGaps[i] = append(persistGaps[i], setsVariables(ctx, step, rt)...)
	}
	persisted := false        // an earlier checkout of the job persists the token
	reported := false         // the gaps of every later step are already in out
	var undecided []model.Gap // its persistCredentials values that cannot be read
	for i, step := range steps {
		hits := agents[i]
		// A credential the agent step itself can use is YML010's finding, not this one.
		if len(hits) > 0 && !persisted && len(forms[i]) == 0 {
			later := -1
			for j := i + 1; j < len(steps) && later < 0; j++ {
				if len(forms[j]) > 0 {
					later = j
				}
			}
			if later >= 0 {
				for _, h := range hits {
					out.Findings = append(out.Findings, yml011Finding(ctx.Entry, step, steps[later], h, forms[later]))
				}
			} else if runs(hits) {
				// Only a later step whose credential cannot be decided can change the
				// outcome; without one, nothing the rule could not read matters here.
				var after []model.Gap
				for j := i + 1; j < len(steps) && !reported; j++ {
					after = append(after, gapsAt(steps[j].File, steps[j].Node, reasons[j]...)...)
					after = append(after, persistGaps[j]...)
				}
				if len(after) > 0 {
					reported = true
					out.Unknowns = append(out.Unknowns, gapsAt(step.File, step.Node, reasons[i]...)...)
					out.Unknowns = append(out.Unknowns, undecided...)
					undecided = nil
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
	f.Detail = fmt.Sprintf("%s runs the AI agent %s non-interactively without a known credential of its own, and the later step %s of the same job runs with %s.",
		where, h.name, later.Path, strings.Join(forms, " and "))
	if f.Conditional != nil {
		f.Detail += fmt.Sprintf(" The step is inside a conditional block at %s:%d.", f.Conditional.File, f.Conditional.Line)
	}
	if c := later.Conditional; c != nil {
		f.Detail += fmt.Sprintf(" Step %s is inside a conditional block at %s:%d.", later.Path, c.File, c.Line)
	}
	return f
}
