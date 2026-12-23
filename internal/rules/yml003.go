package rules

import (
	"fmt"
	"regexp"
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
	for _, ctx := range run.Contexts {
		for _, step := range ctx.Steps {
			sinks, reasons := stepSinks(step)
			if len(reasons) > 0 && possibleParameterSink(step) {
				out.Unknowns = append(out.Unknowns, gapsAt(step.File, step.Node, reasons...)...)
			}
			for _, sk := range sinks {
				direct := func(ref yamlx.Ref, param string) {
					texts, _, deep := parameterChoices(ctx, step, param, func(name string, decl *yaml.Node) {
						free, unknown := freeString(decl)
						if unknown != nil {
							out.Unknowns = append(out.Unknowns, model.GapAt(ctx.File, unknown, "DynamicValue"))
						}
						if free && macroName.MatchString(name) {
							out.Findings = append(out.Findings, yml003Finding(ctx, step, sk, ref, name))
						}
					})
					if deep {
						out.Unknowns = append(out.Unknowns, model.GapAt(sk.file, sk.node, "PropagationDepth"))
					}
					for _, t := range texts {
						if parameterValue(step, t.file, t.node, nil) {
							out.Unknowns = append(out.Unknowns, model.GapAt(t.file, t.node, "DynamicValue"))
						}
					}
				}
				if parameterValue(step, sk.file, sk.node, direct) {
					out.Unknowns = append(out.Unknowns, model.GapAt(sk.file, sk.node, "DynamicValue"))
				}
			}
		}
	}
	return out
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
	viaVariable := func(name string) bool {
		_, _, _, dynamic, _ := trace(name, step.Scope, sources{parametersOnly: true}, nil)
		return dynamic
	}
	unknown := false
	for _, expr := range file.Expressions(node) {
		if p := paramExpr.FindStringSubmatch(expr.Name); direct != nil && p != nil {
			direct(expr, p[1])
		} else if v := varExpr.FindStringSubmatch(expr.Name); v != nil {
			unknown = unknown || viaVariable(v[1]+v[2])
		} else if readsParameter(expr) {
			unknown = true
		}
	}
	for _, ref := range file.Macros(node) {
		unknown = unknown || viaVariable(ref.Name)
	}
	return unknown
}

// Skip single-quoted expression literals, including doubled quotes inside them.
var parameterRead = regexp.MustCompile(`(?i)^(?:[^']|'[^']*')*(?:^|[\s(,])parameters\b`)

func readsParameter(expr yamlx.Ref) bool { return parameterRead.MatchString(expr.Name) }
