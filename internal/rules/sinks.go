package rules

import (
	"regexp"
	"slices"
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

// sink is a value whose text an interpreter parses, with where it physically is (the step, or
// the binding a pair copied by `${{ each }}` comes from).
type sink struct {
	node     *yaml.Node
	cond     *yaml.Node // ${{ if }} key around the value inside the step, if any
	file     *yamlx.File
	path     string
	kind     string
	severity Severity
	argv     bool // arguments split into the program's argv, no shell: they can add or change arguments, not run commands
}

var taskGUID = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

var sinkLikeInputs = []string{"script", "inlinescript", "inline", "arguments", "scriptarguments", "args", "commands", "newpssessionoptionarguments"}

// codeLikeInputs are input names that hold code in the tasks of the table: another task with
// one of them referencing a variable or parameter may run that text.
var codeLikeInputs = []string{"script", "inlinescript", "inline", "commands"}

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
			file, path := s.At(e)
			sinks = append(sinks, sink{node: e.Value, cond: e.Cond, file: file, path: path, kind: SinkInlineScript, severity: High})
		}
		return sinks, nil
	case "task":
	default:
		return nil, nil
	}
	add := func(input string, kind string, sev Severity) {
		if in := s.Input(input); in != nil {
			for _, v := range in.Values {
				file, path := s.At(v)
				sinks = append(sinks, sink{node: v.Value, cond: v.Cond, file: file, path: path, kind: kind, severity: sev})
			}
		}
	}
	// modes returns the lowercase values a mode input can take, each once: its literal values
	// (every conditional branch), and the default when it is set only under `${{ if }}` keys
	// (unless the input is required, def "": the task then fails without it). The sinks of
	// every mode are kept. ok is false when a value is an expression or not a scalar.
	modes := func(input, def string) (set []string, ok bool) {
		in := s.Input(input)
		if in == nil {
			return []string{def}, true
		}
		unconditional := false
		for _, v := range in.Values {
			text, isScalar := yamlx.Scalar(v.Value)
			if !isScalar || yamlx.IsExpression(text) {
				return nil, false
			}
			set = append(set, strings.ToLower(strings.TrimSpace(text)))
			unconditional = unconditional || v.Cond == nil
		}
		if !unconditional && def != "" {
			set = append(set, def)
		}
		slices.Sort(set)
		return slices.Compact(set), true
	}
	dynamic := func() { unknowns = append(unknowns, "DynamicValue") }
	argv := func(input string) {
		from := len(sinks)
		add(input, SinkArguments, Medium)
		for i := from; i < len(sinks); i++ {
			sinks[i].argv = true
		}
	}

	// A task chosen by an expression (`task: ${{ parameters.task }}`) is not known: with inputs
	// named like sinks it may run them, so it is never clean.
	if yamlx.IsExpression(s.Task) {
		for _, input := range sinkLikeInputs {
			if s.Input(input) != nil {
				return nil, []string{"DynamicValue"}
			}
		}
		return nil, nil
	}
	name := taskName(s)
	known := map[string][]int{"cmdline": {2}, "bash": {3}, "powershell": {2}, "pythonscript": {0}, "azurecli": {2, 3}, "azurepowershell": {5},
		"ssh": {0}, "powershellontargetmachines": {3}}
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
		// A task outside the table is not modeled: code-like inputs with references are not
		// proven safe.
		for _, input := range codeLikeInputs {
			if in := s.Input(input); in != nil && slices.ContainsFunc(in.Values, func(v yamlx.Entry) bool {
				text, ok := yamlx.Scalar(v.Value)
				return !ok || yamlx.IsExpression(text)
			}) {
				return nil, []string{"UnmodeledTask"}
			}
		}
		return nil, nil
	}

	switch name {
	case "cmdline":
		add("script", SinkInlineScript, High)
	case "bash": // anything other than filePath runs the inline script (bash.ts)
		if set, ok := modes("targetType", "filepath"); !ok {
			dynamic()
		} else {
			if slices.Contains(set, "filepath") {
				add("arguments", SinkArguments, High) // written into a generated script
			}
			if slices.ContainsFunc(set, func(m string) bool { return m != "filepath" }) {
				add("script", SinkInlineScript, High)
			}
		}
	case "powershell": // filePath or inline; anything else fails the task
		if set, ok := modes("targetType", "filepath"); !ok {
			dynamic()
		} else {
			if slices.Contains(set, "filepath") {
				add("arguments", SinkArguments, High)
			}
			if slices.Contains(set, "inline") {
				add("script", SinkInlineScript, High)
			}
		}
	case "pythonscript":
		if set, ok := modes("scriptSource", "filepath"); !ok {
			dynamic()
		} else if slices.Contains(set, "inline") {
			add("script", SinkInlineScript, High)
		}
		argv("arguments") // split into argv in both modes, no shell
	case "azurecli":
		if set, ok := modes("scriptLocation", "scriptpath"); !ok {
			dynamic()
		} else if slices.Contains(set, "inlinescript") {
			add("inlineScript", SinkInlineScript, High)
		}
		// Arguments are a sink in every script type (scriptArguments, alias arguments).
		set, ok := modes("scriptType", "")
		if !ok {
			dynamic() // worst case reported
		}
		if ok && !slices.ContainsFunc(set, func(t string) bool { return t != "bash" }) { // tool.line: argv, no shell
			argv("scriptArguments")
			argv("arguments")
			break
		}
		add("scriptArguments", SinkArguments, High) // ps, pscore: concatenated into PowerShell text; batch: until verified
		add("arguments", SinkArguments, High)
	case "azurepowershell":
		if set, ok := modes("ScriptType", "filepath"); !ok {
			dynamic()
		} else {
			if slices.Contains(set, "inlinescript") {
				add("Inline", SinkInlineScript, High)
			}
			if slices.Contains(set, "filepath") {
				add("ScriptArguments", SinkArguments, High) // concatenated into the generated script
			}
		}
	case "ssh": // runOptions commands (default) and inline run on the remote shell; script appends args to the remote command line (ssh.ts)
		if set, ok := modes("runOptions", "commands"); !ok {
			dynamic()
		} else {
			if slices.Contains(set, "commands") {
				add("commands", SinkInlineScript, High)
			}
			if slices.Contains(set, "inline") {
				add("inline", SinkInlineScript, High)
			}
			if slices.Contains(set, "script") {
				add("args", SinkArguments, High)
			}
		}
	case "powershellontargetmachines": // ScriptType Inline (default) or FilePath, whose arguments join the remote PowerShell command
		add("NewPsSessionOptionArguments", SinkArguments, High) // Invoke-Expression before script selection
		if set, ok := modes("ScriptType", "inline"); !ok {
			dynamic()
		} else {
			if slices.Contains(set, "inline") {
				add("InlineScript", SinkInlineScript, High)
			}
			if slices.Contains(set, "filepath") {
				add("ScriptArguments", SinkArguments, High)
			}
		}
	}
	return sinks, unknowns
}

// inlineScripts calls do for the text of every inline script a step runs (its own, and the
// text bound to a sink that is one template parameter), and returns the reason codes of the
// sinks and values it could not read. Rules that read script text share this walk.
func inlineScripts(ctx *model.Context, step *model.Step, do func(sk sink, t located, text string)) []model.Gap {
	sinks, unknowns := stepSinks(step)
	gaps := gapsAt(step.File, step.Node, unknowns...)
	for _, sk := range sinks {
		if sk.argv || sk.kind != SinkInlineScript {
			continue
		}
		texts, u := sinkTexts(ctx, step, sk)
		gaps = append(gaps, gapsAt(sk.file, sk.node, u...)...)
		for _, t := range texts {
			text, _ := yamlx.Scalar(t.node)
			do(sk, t, text)
		}
	}
	return gaps
}

// taskName is a task step's name in lower case, without version or publisher prefix:
// publisher.extension.contribution.TaskName@N is the same task as TaskName@N.
func taskName(s *model.Step) string {
	name := strings.ToLower(s.Task)
	if i := strings.LastIndexByte(name, '.'); i >= 0 {
		name = name[i+1:]
	}
	return name
}

// SinkVariables returns the names referenced by $(...) in the sinks of a step, including
// values passed as template parameters and inserted with ${{ parameters.X }}, and names
// bound to $(${{ parameters.X }}) (SPEC §9): code in sinks a shell or interpreter parses,
// argv in those split into a program's arguments without a shell; and the reason codes of
// sinks that could not be decided (as stepSinks). Names only, as written, possibly repeated.
func SinkVariables(ctx *model.Context, s *model.Step) (code, argv, unknowns []string) {
	sinks, unknowns := stepSinks(s)
	for _, sk := range sinks {
		names := &code
		if sk.argv {
			names = &argv
		}
		for _, ref := range sk.file.Macros(sk.node) {
			*names = append(*names, ref.Name)
		}
		for _, ref := range sk.file.Find(sk.node, indirectMacro) {
			bound, unknown := indirectNames(ctx, s, ref.Name)
			if unknown != "" {
				unknowns = append(unknowns, unknown)
			}
			*names = append(*names, bound...)
		}
		for _, expr := range sk.file.Expressions(sk.node) {
			if p := paramExpr.FindStringSubmatch(expr.Name); p != nil {
				texts, _, tooDeep := choices(ctx, s, p[1])
				if tooDeep {
					unknowns = append(unknowns, "PropagationDepth")
				}
				for _, t := range texts {
					for _, ref := range t.file.Macros(t.node) {
						*names = append(*names, ref.Name)
					}
				}
			}
		}
	}
	return code, argv, unknowns
}
