package rules

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/cescomar/adotaint/internal/model"
	"github.com/cescomar/adotaint/internal/yamlx"
)

var yml003 = Rule{
	ID:        "YML003",
	Title:     "Free-form parameter expanded into a script",
	Category:  "Security",
	Severity:  Medium,
	Standards: []string{"CICD-SEC-4"},
	Rationale: "Whoever can queue the pipeline can replace a string parameter's default with arbitrary text; if the file is a template, whoever writes its callers chooses it. " +
		"Azure Pipelines inserts it before the interpreter parses the script, so even a quoted value can run commands. " +
		"This takes permission to queue the pipeline, not just to push a branch. Without a shell the value can still change the arguments.",
	Remediation: "Map the parameter through env: and read it as data, quoted (\"$MSG\" in bash, $env:MSG in PowerShell), or restrict it to a list of safe values with values:.",
	Test:        testYML003,
}

func testYML003(run *model.Run, _ map[string]any) Output {
	var out Output
	callers, readable := templateCallers(run)
	followed := map[parameterUse]bool{} // every use an entry point reaches: are all its values known?
	blind := map[parameterUse]bool{}    // steps (no file) an entry point reaches with sinks it cannot tell
	var uses []parameterUse             // of each finding
	var own []bool                      // and whether its step is written in the entry file
	for _, ctx := range run.Contexts {
		for _, step := range ctx.Steps {
			sinks, reasons := stepSinks(step)
			if len(reasons) > 0 {
				blind[parameterUse{entry: ctx.Entry, step: step.Node}] = true
			}
			if len(reasons) > 0 && possibleParameterSink(step) {
				out.Unknowns = append(out.Unknowns, gapsAt(step.File, step.Node, reasons...)...)
			}
			for _, sk := range sinks {
				direct := func(ref yamlx.Ref, param string) {
					use, gaps := parameterUse{ctx.Entry, step.Node, sk.file.Path, ref.Offset}, len(out.Unknowns)
					texts, unbound, deep := parameterChoices(ctx, step, param, func(name string, decl *yaml.Node) {
						free, unknown := freeString(decl)
						if unknown != nil {
							out.Unknowns = append(out.Unknowns, model.GapAt(ctx.File, unknown, "DynamicValue"))
						}
						if free && macroName.MatchString(name) {
							out.Findings = append(out.Findings, yml003Finding(ctx, step, sk, ref, name))
							uses = append(uses, use)
							own = append(own, step.File == ctx.File)
						}
					})
					if deep {
						out.Unknowns = append(out.Unknowns, model.GapAt(sk.file, sk.node, "PropagationDepth"))
					}
					known := readable[ctx.Entry] && !unbound
					for _, t := range texts {
						known = known && fixedText(t.node)
						if parameterValue(step, t.file, t.node, nil) {
							out.Unknowns = append(out.Unknowns, model.GapAt(t.file, t.node, "DynamicValue"))
						}
					}
					before, again := followed[use]
					followed[use] = known && len(out.Unknowns) == gaps && (before || !again)
				}
				if parameterValue(step, sk.file, sk.node, direct) {
					out.Unknowns = append(out.Unknowns, model.GapAt(sk.file, sk.node, "DynamicValue"))
				}
			}
		}
	}
	for i := range out.Findings {
		use := uses[i]
		by := callers[use.entry]
		// Every caller must reach this use with known values. Otherwise what the template may
		// receive is unknown, and its own parameter stays the evidence. A step in another file
		// proves nothing: a caller may reach it without this template.
		unproven := func(caller string) bool {
			return blind[parameterUse{entry: caller, step: use.step}] || !followed[parameterUse{caller, use.step, use.file, use.offset}]
		}
		if own[i] && len(by) > 0 && !slices.ContainsFunc(by, unproven) {
			f := &out.Findings[i]
			f.Severity = Low
			f.Detail += fmt.Sprintf(" %s is also a template of %s: the values passed there were checked.", use.entry, by[0])
		}
	}
	return out
}

// parameterUse is one ${{ parameters.x }} in a sink of a step, as an entry point expands it.
type parameterUse struct {
	entry  string
	step   *yaml.Node
	file   string
	offset int
}

// fixedText reports whether n is literal text: no template, runtime or macro expression.
func fixedText(n *yaml.Node) bool {
	s, ok := yamlx.Scalar(n)
	return ok && !strings.Contains(s, "${{") && !strings.Contains(s, "$[") && !strings.Contains(s, "$(")
}

// templateCallers lists, for each discovered entry point, the others that expand it as a
// template: those not fully modeled, or discovery would have dropped it. A file the user named
// is a pipeline: it has none. readable tells the entry points whose inclusions were all
// expanded with the arguments they have: no unread argument, no limit, no inclusion cycle.
func templateCallers(run *model.Run) (callers map[string][]string, readable map[string]bool) {
	callers, readable = map[string][]string{}, map[string]bool{}
	if run.Source != "Discovered" {
		return callers, readable
	}
	for _, e := range run.Entries {
		readable[e.Path] = !e.UnreadArguments && !slices.ContainsFunc(e.Reasons, func(reason string) bool {
			return reason == model.ReasonTemplateCycle || strings.HasPrefix(reason, "Limit")
		})
	}
	for _, by := range run.Entries {
		for path := range by.Files {
			if _, isEntry := readable[path]; isEntry && path != by.Path {
				callers[path] = append(callers[path], by.Path)
			}
		}
	}
	return callers, readable
}

// yml003Finding is one use of a parameter. Every use in a file has the same path, key and
// offset, so the engine merges them into one finding: there is one parameter to fix.
func yml003Finding(ctx *model.Context, step *model.Step, sk sink, ref yamlx.Ref, name string) Finding {
	here := located{sk.file, sk.node, "parameters[" + name + "]"}
	f := scriptFinding(ctx.Entry, step, sk, here, ref, "parameters."+name)
	f.SourceOffset = 0
	if sk.argv {
		f.Severity = Low
	}
	f.Detail = fmt.Sprintf("Free-form parameter %s is expanded into step %s.", name, step.Path)
	if step.File != ctx.File {
		f.Detail += " It is forwarded through a template."
	}
	if c := f.Conditional; c != nil {
		f.Detail += fmt.Sprintf(" The step is inside a conditional block at %s:%d.", c.File, c.Line)
	}
	return f
}

// freeString returns the value that prevents a decision, if any. A macro in a values:
// list is a literal queue choice (YML001 reads the macro); template expressions are not.
func freeString(decl *yaml.Node) (free bool, unknown *yaml.Node) {
	if decl.Kind != yaml.MappingNode { // legacy mapping: the callers are unknown
		return false, decl
	}
	isString := true
	if typ := firstOf(decl, "type"); typ != nil {
		t, ok := yamlx.Scalar(typ)
		if !ok || yamlx.IsExpression(t) {
			return false, typ
		}
		isString = strings.EqualFold(t, "string")
	}
	values := firstOf(decl, "values")
	if values == nil {
		return isString, nil
	}
	if values.Kind != yaml.SequenceNode {
		return false, values
	}
	for _, v := range values.Content {
		if s, ok := yamlx.Scalar(v); !ok || strings.Contains(s, "${{") || strings.Contains(s, "$[") {
			return false, v
		}
	}
	return false, nil
}

func possibleParameterSink(step *model.Step) bool {
	for _, name := range sinkLikeInputs {
		if in := step.Input(name); in != nil {
			for _, v := range in.Values {
				file, _ := step.At(v)
				if parameterValue(step, file, v.Value, nil) {
					return true
				}
			}
		}
	}
	return false
}

// parameterValue calls direct for plain references and reports whether a parameter may
// also arrive through a variable or an expression we cannot follow.
func parameterValue(step *model.Step, file *yamlx.File, node *yaml.Node, direct func(yamlx.Ref, string)) bool {
	viaVariable := func(name string, scope *model.Scope) bool {
		_, _, _, dynamic, _ := trace(name, scope, sources{parametersOnly: true}, nil)
		return dynamic
	}
	unknown := false
	for _, expr := range file.Expressions(node) {
		if p := paramExpr.FindStringSubmatch(expr.Name); direct != nil && p != nil {
			direct(expr, p[1])
		} else if v := varExpr.FindStringSubmatch(expr.Name); v != nil {
			unknown = unknown || viaVariable(v[1]+v[2], step.Scope.Compile())
		} else if readsParameter(expr) {
			unknown = true
		}
	}
	for _, ref := range file.Macros(node) {
		unknown = unknown || viaVariable(ref.Name, step.Scope)
	}
	return unknown
}

// Skip single-quoted expression literals, including doubled quotes inside them.
var parameterRead = regexp.MustCompile(`(?i)^(?:[^']|'[^']*')*(?:^|[\s(,])parameters\b`)

func readsParameter(expr yamlx.Ref) bool { return parameterRead.MatchString(expr.Name) }
