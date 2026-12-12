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

// maxPropagation bounds the search for longer chains, which v1 reports as unknown.
const maxPropagation = 16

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
	report := func(entry string, step *model.Step, sk sink, at place, ref yamlx.Ref, name string) {
		source, via, depth, dynamic := trace(name, step.Scope, untrusted)
		switch {
		case source != "": // a concrete route to a source, however many variables it crosses
			out.Findings = append(out.Findings, yml001Finding(entry, step, sk, at, ref, source, via))
		case depth > maxPropagation:
			out.Unknowns = append(out.Unknowns, "PropagationDepth")
		case dynamic:
			out.Unknowns = append(out.Unknowns, "DynamicValue")
		}
	}
	for _, ctx := range run.Contexts {
		for _, step := range ctx.Steps {
			sinks, unknowns := stepSinks(step)
			out.Unknowns = append(out.Unknowns, unknowns...)
			here := place{step.File, step.Path}
			for _, sk := range sinks {
				for _, ref := range step.File.Macros(sk.node) {
					report(ctx.Entry, step, sk, here, ref, ref.Name)
				}
				// Template expressions are replaced before the job runs: whatever they insert
				// is then macro-expanded in the script (SPEC §6.3).
				for _, expr := range step.File.Expressions(sk.node) {
					switch p, v := paramExpr.FindStringSubmatch(expr.Name), varExpr.FindStringSubmatch(expr.Name); {
					case p != nil:
						b, tooDeep := model.Resolve(step.Params[p[1]])
						if tooDeep {
							out.Unknowns = append(out.Unknowns, "PropagationDepth")
							continue
						}
						if b == nil {
							continue // a queue-time parameter without default: YML003, not a predefined variable
						}
						value, ok := yamlx.Scalar(b.Node)
						if !ok || strings.Contains(value, "${{") {
							out.Unknowns = append(out.Unknowns, "DynamicValue")
							continue
						}
						for _, ref := range b.File.Macros(b.Node) {
							report(ctx.Entry, step, sk, place{b.File, b.Path}, ref, ref.Name)
						}
					case v != nil:
						name := v[1] + v[2]
						if variable := step.Scope.Lookup(name); variable != nil {
							for _, alt := range variable.All() {
								if alt.Value == nil || yamlx.IsExpression(alt.Value.Value) {
									out.Unknowns = append(out.Unknowns, "DynamicValue")
									break
								}
							}
							continue
						}
						if _, ok := untrusted[strings.ToLower(name)]; ok && !runtimeOnly[strings.ToLower(name)] { // predefined, available at compile time
							report(ctx.Entry, step, sk, here, expr, name)
						}
					default:
						out.Unknowns = append(out.Unknowns, "DynamicValue")
					}
				}
			}
		}
	}
	return out
}

// trace follows a referenced name to an untrusted source: depth 1 is the source itself,
// 2 one variable in between (reported), more is beyond v1 (unknown); 0 is not untrusted.
// A name in untrustedVariables is a source even if the pipeline defines a variable with the
// same name: whether such a definition can override the predefined value is unverified, and
// a false negative is worse than a false positive here. Variables are expanded recursively
// at job start with the job's variables; ${{ variables.X }} was replaced earlier, where the
// variable was declared. Every value a conditionally defined variable may have is followed,
// breadth first, so the shortest route to a source wins. A chain longer than maxPropagation
// is too deep (never safe); dynamic is set when a value holds an expression that cannot be
// followed.
func trace(name string, scope *model.Scope, untrusted map[string]string) (source, via string, depth int, dynamic bool) {
	if canon, ok := untrusted[strings.ToLower(name)]; ok {
		return canon, "", 1, false
	}
	v := scope.Lookup(name)
	if v == nil {
		return "", "", 0, false
	}
	type node struct {
		v     *model.Variable
		depth int
	}
	var queue []node
	for _, alt := range v.All() {
		queue = append(queue, node{alt, 1})
	}
	seen := map[*model.Variable]bool{}
	deep := false
	for len(queue) > 0 {
		n := queue[0]
		queue = queue[1:]
		if seen[n.v] {
			continue
		}
		seen[n.v] = true
		refs, dyn := VariableReferences(n.v)
		dynamic = dynamic || dyn
		for _, r := range refs {
			if canon, ok := untrusted[strings.ToLower(r.Name)]; ok {
				return canon, v.Name, n.depth + 1, false
			}
			lookup := scope
			if r.Scope != nil {
				lookup = r.Scope
			}
			inner := lookup.Lookup(r.Name)
			if inner == nil {
				continue
			}
			for _, alt := range inner.All() {
				switch {
				case seen[alt]:
				case n.depth+1 > maxPropagation:
					deep = true
				default:
					queue = append(queue, node{alt, n.depth + 1})
				}
			}
		}
	}
	if deep {
		return "", v.Name, maxPropagation + 1, dynamic
	}
	return "", v.Name, 0, dynamic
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

func yml001Finding(entry string, step *model.Step, sk sink, at place, ref yamlx.Ref, source, via string) Finding {
	where := "an inline script"
	switch {
	case sk.argv:
		where = "the arguments (split into argv, no shell: the value can add or change arguments, not run commands)"
	case sk.kind == SinkArguments:
		where = "the shell-parsed arguments"
	}
	reason := untrustedReasons[strings.ToLower(source)]
	if reason == "" {
		reason = "listed in untrustedVariables"
	}
	f := Finding{
		Severity:       sk.severity,
		EntryPoints:    []string{entry},
		Location:       Location{File: at.file.Path, Line: ref.Line, Column: ref.Column},
		SourceOffset:   ref.Offset,
		StructuralPath: at.path,
		Source:         &source,
		Key:            sk.kind + ":" + source,
		Detail:         fmt.Sprintf("$(%s) is expanded into %s of step %s: %s.", source, where, step.Path, reason),
		ArgvOnly:       sk.argv,
	}
	if at.path != step.Path {
		f.Detail = fmt.Sprintf("$(%s) is passed as a template parameter into %s of step %s (%s): %s.", source, where, step.Path, step.File.Path, reason)
	}
	if via != "" {
		f.Via = &via
		f.Key = sk.kind + ":" + via
		f.Detail += fmt.Sprintf(" It arrives through variable %s.", via)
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
