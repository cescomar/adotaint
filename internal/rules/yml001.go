package rules

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/cescomar/adotaint/internal/model"
	"github.com/cescomar/adotaint/internal/yamlx"
)

// macroName is what the agent accepts between $( and ): letters, digits, '.', '_', '-'
// (SPEC §7.3).
var macroName = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

var yml001 = Rule{
	Test:      testYML001,
	ID:        "YML001",
	Title:     "Untrusted predefined variable expanded into a script",
	Category:  "Security",
	Severity:  High,
	Standards: []string{"CICD-SEC-4"},
	Rationale: "The agent replaces $(Variable) macros in the text of a script or of shell-parsed arguments before the interpreter runs, so quoting in the script does not help. " +
		"Values such as branch names, commit messages and author names are chosen by whoever pushes or opens a pull request: " +
		"Git allows characters like $ ( ) ; & | ` in branch names, enough to run commands inside the pipeline with its identity and secrets.",
	Remediation: "Do not expand the value into the script text. Non-secret predefined variables are already in the environment (Build.SourceBranchName as BUILD_SOURCEBRANCHNAME): " +
		"read them as data, quoted (\"$BUILD_SOURCEBRANCHNAME\" in bash, $env:BUILD_SOURCEBRANCHNAME in PowerShell), or map them explicitly with env:. " +
		"Never pass them to eval, Invoke-Expression or a shell -c.",
	Parameters: map[string]any{
		// Canonical spelling: keys of findings use it whatever the case in the pipeline.
		"untrustedVariables": []string{
			"Build.RequestedFor",
			"Build.SourceBranch",
			"Build.SourceBranchName",
			"Build.SourceVersionAuthor",
			"Build.SourceVersionMessage",
			"System.PullRequest.SourceBranch",
			"System.PullRequest.SourceRepositoryUri",
		},
	},
	Validate: func(params map[string]any) []string {
		var problems []string
		names := params["untrustedVariables"].([]string)
		if len(names) == 0 {
			// An empty list would make YML001 find nothing and read as clean: disable it instead.
			problems = append(problems, "untrustedVariables: list at least one variable, or disable YML001")
		}
		seen := map[string]bool{}
		for _, name := range names {
			if !macroName.MatchString(name) {
				problems = append(problems, fmt.Sprintf("untrustedVariables: %q is not a variable name (letters, digits, '.', '_', '-')", name))
			}
			if seen[strings.ToLower(name)] {
				problems = append(problems, fmt.Sprintf("untrustedVariables: %q is listed twice (names are case-insensitive)", name))
			}
			seen[strings.ToLower(name)] = true
		}
		return problems
	},
}

// untrustedReasons explains the default sources in findings (SPEC §7.3).
var untrustedReasons = map[string]string{
	"build.sourcebranch":                     "branch name chosen by whoever pushes",
	"build.sourcebranchname":                 "branch name chosen by whoever pushes",
	"system.pullrequest.sourcebranch":        "pull request source branch, a fork branch on GitHub",
	"system.pullrequest.sourcerepositoryuri": "fork URL chosen by the pull request author",
	"build.sourceversionmessage":             "commit message",
	"build.sourceversionauthor":              "commit author name",
	"build.requestedfor":                     "display name of whoever pushed or queued",
}

// runtimeOnly are default sources that Microsoft documents as not available in templates:
// ${{ variables['X'] }} expands to empty text, so only their $(X) macros are findings.
var runtimeOnly = map[string]bool{
	"system.pullrequest.sourcebranch":        true,
	"system.pullrequest.sourcerepositoryuri": true,
	"build.sourceversionmessage":             true,
}

var (
	paramExpr = regexp.MustCompile(`^\s*parameters\.([A-Za-z0-9_]+)\s*$`)
	varExpr   = regexp.MustCompile(`^\s*variables(?:\[\s*'([A-Za-z0-9_.]+)'\s*\]|\.([A-Za-z0-9_]+))\s*$`)
)

// place is where a reference physically is: the step itself, or a caller's binding.
type place struct {
	file *yamlx.File
	path string
}

func testYML001(run *model.Run, params map[string]any) Output {
	untrusted := map[string]string{} // lowercase -> canonical
	for _, name := range params["untrustedVariables"].([]string) {
		untrusted[strings.ToLower(name)] = name
	}
	var out Output
	out.Unknowns = scanSources(run, func(ctx *model.Context) sources { return pipelineSources(ctx, untrusted) },
		func(h hit) { out.Findings = append(out.Findings, yml001Finding(h)) })
	return out
}

// Reference is a variable name read by a definition's value. Scope is where to look it up:
// nil for a runtime reference (the job's variables, where the value is expanded), the
// declaring scope for a compile-time ${{ variables.X }}.
type Reference struct {
	Name  string
	Scope *model.Scope
}

// VariableReferences returns the variables a definition's value reads: those whose text can
// reach a whole-value runtime expression $[ ... ], macros $(X), and compile-time
// ${{ variables.X }}. dynamic is true when the value holds an expression whose result is not
// followed (a template function or parameter, a runtime output variable or unknown function).
func VariableReferences(v *model.Variable) (refs []Reference, dynamic bool) {
	if v.Value == nil {
		return nil, false
	}
	names, _, dynamic := yamlx.RuntimeReferences(v.Value.Value)
	for _, n := range names {
		refs = append(refs, Reference{Name: n})
	}
	for _, r := range v.File.Macros(v.Value) {
		refs = append(refs, Reference{Name: r.Name})
	}
	for _, e := range v.File.Expressions(v.Value) {
		if m := varExpr.FindStringSubmatch(e.Name); m != nil {
			refs = append(refs, Reference{Name: m[1] + m[2], Scope: v.Scope})
		} else {
			dynamic = true
		}
	}
	return refs, dynamic
}

func yml001Finding(h hit) Finding {
	sk, step, source, via := h.sk, h.step, h.source, h.via
	where := "an inline script"
	switch {
	case sk.argv:
		where = "the arguments (split into argv, no shell: the value can add or change arguments, not run commands)"
	case sk.kind == SinkArguments:
		where = "the shell-parsed arguments"
	}
	f := Finding{
		Severity:       sk.severity,
		EntryPoints:    []string{h.entry},
		Location:       Location{File: h.at.file.Path, Line: h.ref.Line, Column: h.ref.Column},
		SourceOffset:   h.ref.Offset,
		StructuralPath: h.at.path,
		Source:         &source,
		Key:            sk.kind + ":" + source,
		Detail:         fmt.Sprintf("$(%s) is expanded into %s of step %s: %s.", source, where, step.Path, h.reason),
	}
	if !sk.argv {
		f.CodeEntryPoints = f.EntryPoints
	}
	if h.at.path != step.Path {
		f.Detail = fmt.Sprintf("$(%s) is passed as a template parameter into %s of step %s (%s): %s.", source, where, step.Path, step.File.Path, h.reason)
	}
	if via != "" {
		f.Via = &via
		f.Key = sk.kind + ":" + via
		f.Detail += fmt.Sprintf(" It arrives through variable %s.", via)
	}
	if s := h.setBy; s != nil {
		f.Detail += fmt.Sprintf(" Variable %s may be set at runtime by step %s with a task.setvariable logging command (%s:%d).", s.name, s.step, s.file, s.line)
	}
	if h.key != "" {
		f.Key = h.key
	}
	c := step.Conditional
	if sk.cond != nil {
		c = &model.Conditional{File: step.File.Path, Line: sk.cond.Line}
	}
	if c != nil {
		f.Conditional = &Position{File: c.File, Line: c.Line}
		f.Detail += fmt.Sprintf(" The step is inside a conditional block at %s:%d.", c.File, c.Line)
	}
	return f
}
