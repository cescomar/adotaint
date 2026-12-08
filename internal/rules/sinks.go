package rules

import (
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
	kind     string
	severity Severity
}

// stepSinks returns the sinks of a step, or a reason code when the step's sinks cannot be
// decided: DynamicValue (a mode input set by an expression) or UnknownTaskVersion (a major
// version not in the table with inputs named like a sink). Mode-independent sinks are
// returned even when a mode is dynamic. Sources: task.json and task code of
// microsoft/azure-pipelines-tasks (SPEC §6.5); defaults apply when a mode input is absent.
func stepSinks(s *model.Step) (sinks []sink, unknowns []string) {
	switch s.Kind {
	case "script", "bash", "pwsh", "powershell":
		return []sink{{s.Value, SinkInlineScript, High}}, nil
	case "task":
	default:
		return nil, nil
	}
	add := func(input string, kind string, sev Severity) {
		if n := s.Input(input); n != nil {
			sinks = append(sinks, sink{n, kind, sev})
		}
	}
	mode := func(input, def string) (string, bool) {
		n := s.Input(input)
		if n == nil {
			return def, true
		}
		v, ok := yamlx.Scalar(n)
		if !ok || yamlx.IsExpression(v) {
			unknowns = append(unknowns, "DynamicValue")
			return "", false
		}
		return strings.ToLower(strings.TrimSpace(v)), true
	}
	known := map[string][]int{"cmdline": {2}, "bash": {3}, "powershell": {2}, "pythonscript": {0}, "azurecli": {2, 3}, "azurepowershell": {5}}
	name := strings.ToLower(s.Task)
	majors, isKnown := known[name]
	if !isKnown {
		return nil, nil
	}
	supported := false
	for _, m := range majors {
		supported = supported || m == s.TaskMajor
	}
	if !supported {
		for _, input := range []string{"script", "inlinescript", "inline", "arguments", "scriptarguments"} {
			if s.Input(input) != nil {
				return nil, []string{"UnknownTaskVersion"}
			}
		}
		return nil, nil
	}

	switch name {
	case "cmdline":
		add("script", SinkInlineScript, High)
	case "bash": // anything other than filePath runs the inline script (bash.ts)
		if m, ok := mode("targetType", "filepath"); ok {
			if m == "filepath" {
				add("arguments", SinkArguments, High) // written into a generated script
			} else {
				add("script", SinkInlineScript, High)
			}
		}
	case "powershell": // filePath or inline; anything else fails the task
		if m, ok := mode("targetType", "filepath"); ok {
			switch m {
			case "filepath":
				add("arguments", SinkArguments, High)
			case "inline":
				add("script", SinkInlineScript, High)
			}
		}
	case "pythonscript":
		if m, ok := mode("scriptSource", "filepath"); ok && m == "inline" {
			add("script", SinkInlineScript, High)
		}
		add("arguments", SinkArguments, Medium) // split into argv in both modes, no shell
	case "azurecli":
		if m, ok := mode("scriptLocation", "scriptpath"); ok && m == "inlinescript" {
			add("inlineScript", SinkInlineScript, High)
		}
		if t, ok := mode("scriptType", ""); ok {
			sev := High // ps, pscore: concatenated into PowerShell text; batch: until verified
			if t == "bash" {
				sev = Medium // tool.line: argv, no shell
			}
			add("scriptArguments", SinkArguments, sev)
			add("arguments", SinkArguments, sev) // alias
		}
	case "azurepowershell":
		if m, ok := mode("ScriptType", "filepath"); ok {
			switch m {
			case "inlinescript":
				add("Inline", SinkInlineScript, High)
			case "filepath":
				add("ScriptArguments", SinkArguments, High) // concatenated into the generated script
			}
		}
	}
	return sinks, unknowns
}
