package rules

import (
	"regexp"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/cescomar/adotaint/internal/model"
	"github.com/cescomar/adotaint/internal/yamlx"
)

// Sink kinds (SPEC §6.5).
const (
	SinkInlineScript = "InlineScript"
	SinkArguments    = "Arguments"
)

// sink is a value whose text an interpreter parses.
type sink struct {
	node     *yaml.Node
	cond     *yaml.Node // ${{ if }} key around the value inside the step, if any
	kind     string
	severity Severity
	argv     bool // arguments split into the program's argv, no shell: they can add or change arguments, not run commands
}

var taskGUID = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

var sinkLikeInputs = []string{"script", "inlinescript", "inline", "arguments", "scriptarguments"}

// stepSinks returns the sinks of a step, or reason codes when the step's sinks cannot be
// decided: DynamicValue (a mode input set by an expression, or different in conditional
// branches) or UnknownTaskVersion (a major version not in the table, or a task referenced by
// GUID, with inputs named like a sink). Mode-independent sinks are returned even when a mode
// is dynamic. Sources: task.json and task code of microsoft/azure-pipelines-tasks (SPEC §6.5);
// defaults apply when a mode input is absent.
func stepSinks(s *model.Step) (sinks []sink, unknowns []string) {
	switch s.Kind {
	case "script", "bash", "pwsh", "powershell":
		for _, e := range s.All(s.Kind) {
			sinks = append(sinks, sink{node: e.Value, cond: e.Cond, kind: SinkInlineScript, severity: High})
		}
		return sinks, nil
	case "task":
	default:
		return nil, nil
	}
	add := func(input string, kind string, sev Severity) {
		if in := s.Input(input); in != nil {
			for _, v := range in.Values {
				sinks = append(sinks, sink{node: v.Value, cond: v.Cond, kind: kind, severity: sev})
			}
		}
	}
	// mode returns the lowercase value of a mode input or its default; ok is false when the
	// mode cannot be read as one literal (expression, or several conditional values).
	mode := func(input, def string) (string, bool) {
		in := s.Input(input)
		if in == nil {
			return def, true
		}
		var values []string
		for _, v := range in.Values {
			text, isScalar := yamlx.Scalar(v.Value)
			if !isScalar || yamlx.IsExpression(text) {
				return "", false
			}
			values = append(values, strings.ToLower(strings.TrimSpace(text)))
		}
		for _, v := range values {
			if v != values[0] {
				return "", false
			}
		}
		return values[0], true
	}
	dynamic := func() { unknowns = append(unknowns, "DynamicValue") }
	argv := func(input string) {
		from := len(sinks)
		add(input, SinkArguments, Medium)
		for i := from; i < len(sinks); i++ {
			sinks[i].argv = true
		}
	}

	// publisher.extension.contribution.TaskName@N is the same task as TaskName@N.
	name := strings.ToLower(s.Task)
	if i := strings.LastIndexByte(name, '.'); i >= 0 {
		name = name[i+1:]
	}
	known := map[string][]int{"cmdline": {2}, "bash": {3}, "powershell": {2}, "pythonscript": {0}, "azurecli": {2, 3}, "azurepowershell": {5}}
	majors, isKnown := known[name]
	supported := false
	for _, m := range majors {
		supported = supported || m == s.TaskMajor
	}
	if !supported {
		if isKnown || taskGUID.MatchString(name) {
			for _, input := range sinkLikeInputs {
				if s.Input(input) != nil {
					return nil, []string{"UnknownTaskVersion"}
				}
			}
		}
		return nil, nil
	}

	switch name {
	case "cmdline":
		add("script", SinkInlineScript, High)
	case "bash": // anything other than filePath runs the inline script (bash.ts)
		if m, ok := mode("targetType", "filepath"); !ok {
			dynamic()
		} else if m == "filepath" {
			add("arguments", SinkArguments, High) // written into a generated script
		} else {
			add("script", SinkInlineScript, High)
		}
	case "powershell": // filePath or inline; anything else fails the task
		if m, ok := mode("targetType", "filepath"); !ok {
			dynamic()
		} else if m == "filepath" {
			add("arguments", SinkArguments, High)
		} else if m == "inline" {
			add("script", SinkInlineScript, High)
		}
	case "pythonscript":
		if m, ok := mode("scriptSource", "filepath"); !ok {
			dynamic()
		} else if m == "inline" {
			add("script", SinkInlineScript, High)
		}
		argv("arguments") // split into argv in both modes, no shell
	case "azurecli":
		if m, ok := mode("scriptLocation", "scriptpath"); !ok {
			dynamic()
		} else if m == "inlinescript" {
			add("inlineScript", SinkInlineScript, High)
		}
		// Arguments are a sink in every script type (scriptArguments, alias arguments).
		t, ok := mode("scriptType", "")
		if !ok {
			dynamic() // worst case reported
		}
		if ok && t == "bash" { // tool.line: argv, no shell
			argv("scriptArguments")
			argv("arguments")
			break
		}
		add("scriptArguments", SinkArguments, High) // ps, pscore: concatenated into PowerShell text; batch: until verified
		add("arguments", SinkArguments, High)
	case "azurepowershell":
		if m, ok := mode("ScriptType", "filepath"); !ok {
			dynamic()
		} else if m == "inlinescript" {
			add("Inline", SinkInlineScript, High)
		} else if m == "filepath" {
			add("ScriptArguments", SinkArguments, High) // concatenated into the generated script
		}
	}
	return sinks, unknowns
}

// SinkVariables returns the names referenced by $(...) in the sinks of a step, including
// values passed as template parameters and inserted with ${{ parameters.X }} (SPEC §9): code
// in sinks a shell or interpreter parses, argv in those split into a program's arguments
// without a shell; and the reason codes of sinks that could not be decided (as stepSinks).
// Names only, as written, possibly repeated.
func SinkVariables(s *model.Step) (code, argv, unknowns []string) {
	sinks, unknowns := stepSinks(s)
	for _, sk := range sinks {
		names := &code
		if sk.argv {
			names = &argv
		}
		for _, ref := range s.File.Macros(sk.node) {
			*names = append(*names, ref.Name)
		}
		for _, expr := range s.File.Expressions(sk.node) {
			if p := paramExpr.FindStringSubmatch(expr.Name); p != nil {
				if b := model.Resolve(s.Params[p[1]]); b != nil {
					for _, ref := range b.File.Macros(b.Node) {
						*names = append(*names, ref.Name)
					}
				}
			}
		}
	}
	return code, argv, unknowns
}
