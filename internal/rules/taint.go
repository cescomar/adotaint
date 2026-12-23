package rules

import (
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/cescomar/adotaint/internal/model"
	"github.com/cescomar/adotaint/internal/yamlx"
)

// sources are the names one rule follows in one context: lowercase name -> canonical
// spelling, the reason findings give for each, those that only $(X) macros reach (Microsoft
// documents them as not available in templates), and names whose value could not be
// established (a read is DynamicValue).
type sources struct {
	names       map[string]string
	reasons     map[string]string
	runtimeOnly map[string]bool
	dynamic     map[string]bool
	// unclassified: a variable set at runtime to a value that cannot be classified is unknown
	// when read (injection); an exposure rule only follows values that do reach its source.
	unclassified   bool
	parametersOnly bool // YML003: only expressions reading parameters make a YAML variable dynamic
}

func (s sources) reason(canon string) string {
	if r := s.reasons[strings.ToLower(canon)]; r != "" {
		return r
	}
	return "listed in untrustedVariables"
}

// hit is a reference in a sink whose value reaches a source.
type hit struct {
	entry  string
	step   *model.Step
	sk     sink
	at     place
	ref    yamlx.Ref
	source string
	via    string // the variable it arrives through, "" for the source itself
	reason string
	setBy  *runtimeVar // the runtime setting it arrives through, nil when only YAML variables
	key    string      // overrides the Key: a reference form that has its own identity
}

// taint is what a value may hold: a source (with its reason), or something that cannot be
// classified, or neither (known safe).
type taint struct {
	source, reason string
	dynamic        bool
}

// or keeps every possibility: a source wins over an unclassified value.
func (a taint) or(b taint) taint {
	switch {
	case a.source != "":
		return a
	case b.source != "":
		return b
	}
	a.dynamic = a.dynamic || b.dynamic
	return a
}

// runtimeVar is what steps of a job may have set with logging commands (SPEC §7.3),
// as later steps see it: through $(name) (value), and through the environment (env), which
// only public settings feed. Settings only add possibilities: nothing proves that a command
// ran, so a later safe value never clears an earlier one.
type runtimeVar struct {
	name     string // as set; <step name>.<name> for an output variable
	value    taint
	env      taint
	exported bool // some public setting: the name is in the environment of later steps
	file     string
	line     int
	step     string
	command  string
}

var (
	// indirectMacro is $(${{ parameters.x }}): the bound text becomes the macro name.
	indirectMacro = regexp.MustCompile(`\$\(\$\{\{\s*parameters\.([A-Za-z0-9_]+)\s*\}\}\)`)
	macroRef      = regexp.MustCompile(`\$\(([A-Za-z0-9_.-]+)\)`)
	wholeParam    = regexp.MustCompile(`^\$\{\{\s*parameters\.([A-Za-z0-9_]+)\s*\}\}$`)
	// Command.TryParse: ordinal "##vso[", case-insensitive area and event, one space
	// before properties. The second capture holds task.setvariable properties only.
	loggingCommand = regexp.MustCompile(`##vso\[(?i:(task\.setvariable ([^\]\r\n]*)|build\.updatebuildnumber))\]`)
	// envRef is an environment variable read by bash, PowerShell or cmd (also %X:a=b%, %X:~n%
	// and delayed !X!).
	envRef = regexp.MustCompile(`(?i)\$\{?env:([A-Za-z_][A-Za-z0-9_]*)\}?|\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?|%([A-Za-z_][A-Za-z0-9_]*)(?::[^%\r\n]*)?%|!([A-Za-z_][A-Za-z0-9_]*)(?::[^!\r\n]*)?!`)
	// stepName is what the steps schema allows as a step name.
	stepName = regexp.MustCompile(`^[-_A-Za-z0-9]+$`)
	// Namespaces shared by agent environment prefixes and dotted pipeline macros.
	predefinedNamespaces = []string{"BUILD", "SYSTEM", "AGENT", "PIPELINE", "ENVIRONMENT", "RESOURCES"}
)

// IsPredefinedVariable matches the dotted namespaces excluded by adoscope PIP009.
// Release and Common are excluded there, not treated as known shell environment values.
func IsPredefinedVariable(name string) bool {
	ns, _, dotted := strings.Cut(name, ".")
	return dotted && (strings.EqualFold(ns, "Release") || strings.EqualFold(ns, "Common") ||
		slices.ContainsFunc(predefinedNamespaces, func(p string) bool { return strings.EqualFold(ns, p) }))
}

// secretSource are sources the agent never exports to the environment unless mapped.
var secretSource = map[string]bool{"system.accesstoken": true}

// maxPropagation bounds the search for longer chains, which are reported as unknown.
const maxPropagation = 16

// trace follows a referenced name to a source: depth 1 is the source itself, 2 one variable
// in between, and so on; 0 is not a source. A source name counts even if the pipeline defines
// a variable with the same name: whether such a definition can override the predefined value
// is unverified, and a false negative is worse than a false positive here. Variables are
// expanded at runtime with the job's variables, re-expanded before each step, so every
// runtime edge also consults what earlier steps may have set (rt, nil when none);
// ${{ variables.X }} was replaced at compile time, where the variable was declared, and never
// sees runtime-only sources. Every value a conditionally defined variable may have is
// followed, breadth first, so the shortest route wins. A chain longer than maxPropagation is
// too deep (never safe); dynamic is set when a value cannot be followed.
func trace(name string, scope *model.Scope, src sources, rt map[string]*runtimeVar) (source, via string, depth int, dynamic bool, setBy *runtimeVar) {
	key := strings.ToLower(name)
	if canon, ok := src.names[key]; ok {
		return canon, "", 1, false, nil
	}
	if v := rt[key]; v != nil && v.value.source != "" {
		return v.value.source, v.name, 2, false, v
	}
	dynamic = src.dynamic[key] || rt[key] != nil && rt[key].value.dynamic && src.unclassified
	v := scope.Lookup(name)
	if v == nil {
		return "", "", 0, dynamic, nil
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
		if dyn && src.parametersOnly {
			dyn = slices.ContainsFunc(n.v.File.Expressions(n.v.Value), readsParameter)
		}
		dynamic = dynamic || dyn
		for _, r := range refs {
			rk := strings.ToLower(r.Name)
			compile := r.Scope != nil
			if canon, ok := src.names[rk]; ok && !(compile && src.runtimeOnly[rk]) {
				return canon, v.Name, n.depth + 1, false, nil
			}
			if !compile {
				if w := rt[rk]; w != nil && w.value.source != "" {
					return w.value.source, v.Name, n.depth + 2, false, w
				}
				dynamic = dynamic || src.dynamic[rk] || rt[rk] != nil && rt[rk].value.dynamic && src.unclassified
			}
			lookup := scope
			if compile {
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
		return "", v.Name, maxPropagation + 1, dynamic, nil
	}
	return "", v.Name, 0, dynamic, nil
}

// located is a scalar a sink runs and where it physically is: the sink itself, or the
// binding a whole-script ${{ parameters.x }} stands for.
type located struct {
	file *yamlx.File
	node *yaml.Node
	path string
}

// sinkTexts returns the script a sink runs: its own text or, when the whole sink is one
// ${{ parameters.x }}, each text the parameter may hold, where it is written. A parameter
// inserted into a larger script is not a script of its own (it may be data). unknowns: a whole
// script that cannot be read (unbound, another expression, too deep).
func sinkTexts(ctx *model.Context, step *model.Step, sk sink) (texts []located, unknowns []string) {
	text, _ := yamlx.Scalar(sk.node)
	whole := strings.TrimSpace(text)
	m := wholeParam.FindStringSubmatch(whole)
	switch {
	case m != nil:
		all, _, tooDeep := choices(ctx, step, m[1])
		if tooDeep {
			return nil, []string{"PropagationDepth"}
		}
		for _, t := range all {
			if s, ok := yamlx.Scalar(t.node); ok && !strings.Contains(s, "${{") {
				texts = append(texts, t)
			} else {
				unknowns = append(unknowns, "DynamicValue")
			}
		}
		if len(all) == 0 {
			unknowns = append(unknowns, "DynamicValue")
		}
		return texts, unknowns
	case strings.HasPrefix(whole, "${{") && strings.HasSuffix(whole, "}}") && strings.Count(whole, "${{") == 1:
		return nil, []string{"DynamicValue"} // a function computes the whole script
	}
	return []located{{sk.file, sk.node, sk.path}}, nil
}

// choices returns the texts a template parameter may hold, where they are written: the bound
// value and the values callers pass in conditional branches, followed through forwarded
// ${{ parameters.y }}. A runtime parameter of the entry file is picked by whoever queues the
// run: its default (kept first, so its findings keep their identity) and every other values:
// entry; without values:, any text (free; the default is the one known). Unbound elsewhere:
// no text, free.
func choices(ctx *model.Context, step *model.Step, param string) (texts []located, free, tooDeep bool) {
	return parameterChoices(ctx, step, param, nil)
}

// With an entry callback, stop each route at the entry parameter, before reading its
// default. YML003 needs the declaration, not the texts the other rules scan. free is then
// about the other routes: one ends at a name that nothing binds or declares.
func parameterChoices(ctx *model.Context, step *model.Step, param string, entry func(string, *yaml.Node)) (texts []located, free, tooDeep bool) {
	seen := map[*model.Binding]bool{} // as model.ResolveAll: each value once
	var walk func(b *model.Binding, name string, file *yamlx.File, depth int)
	walk = func(b *model.Binding, name string, file *yamlx.File, depth int) {
		if depth > maxPropagation {
			tooDeep = true
			return
		}
		if entry != nil && file == ctx.File {
			if n, decl := entryParameter(ctx, name); decl != nil {
				entry(n, decl)
			} else {
				free = true
			}
			return
		}
		if b == nil {
			if ctx != nil && file == ctx.File {
				free = entryValues(ctx, name, nil, &texts) || free
			} else {
				free = true
			}
			return
		}
		if seen[b] {
			return
		}
		seen[b] = true
		for _, alt := range b.Alts {
			walk(alt, name, file, depth)
		}
		v, ok := yamlx.Scalar(b.Node)
		if m := wholeParam.FindStringSubmatch(strings.TrimSpace(v)); ok && m != nil {
			walk(b.Params[strings.ToLower(m[1])], m[1], b.File, depth+1)
			return
		}
		texts = append(texts, located{b.File, b.Node, b.Path})
		if ctx != nil && b.File == ctx.File && strings.HasPrefix(b.Path, "parameters[") && strings.HasSuffix(b.Path, "].default") {
			entry := strings.TrimSuffix(strings.TrimPrefix(b.Path, "parameters["), "].default")
			free = entryValues(ctx, entry, b.Node, &texts) || free
		}
	}
	walk(step.Params[strings.ToLower(param)], param, step.File, 0)
	return texts, free, tooDeep
}

// entryParameter returns the declared spelling and declaration, or the key for a legacy mapping.
func entryParameter(ctx *model.Context, name string) (string, *yaml.Node) {
	params := firstOf(ctx.File.Root, "parameters")
	if params != nil {
		for i, decl := range params.Content {
			var n string
			if params.Kind == yaml.MappingNode {
				if i%2 != 0 {
					continue
				}
				n = decl.Value
			} else {
				n, _ = yamlx.Scalar(firstOf(decl, "name"))
			}
			if strings.EqualFold(n, name) {
				return n, decl
			}
		}
	}
	return "", nil
}

// entryValues appends the values: of a runtime parameter of the entry file other than its
// default; free is true when it has none (any text may be queued).
func entryValues(ctx *model.Context, name string, def *yaml.Node, texts *[]located) (free bool) {
	n, decl := entryParameter(ctx, name)
	values := firstOf(decl, "values")
	if values == nil || values.Kind != yaml.SequenceNode {
		return true
	}
	defText, _ := yamlx.Scalar(def)
	for j, v := range values.Content {
		if s, ok := yamlx.Scalar(v); def != nil && ok && s == defText {
			continue // the default, already read where it is written
		}
		*texts = append(*texts, located{ctx.File, v, "parameters[" + n + "].values[" + strconv.Itoa(j) + "]"}) // declared spelling: one occurrence, one path
	}
	return false
}

// indirectNames classifies $(${{ parameters.x }}): the names the parameter may hold, exactly
// as written (the agent looks the substring up literally). unknown is the reason code when a
// name cannot be established (any text may be queued, an expression, too deep).
func indirectNames(ctx *model.Context, step *model.Step, param string) (names []string, unknown string) {
	texts, free, tooDeep := choices(ctx, step, param)
	if tooDeep {
		return nil, "PropagationDepth"
	}
	if free {
		unknown = "DynamicValue" // chosen at queue time: it may select any variable
	}
	for _, t := range texts {
		s, ok := yamlx.Scalar(t.node)
		switch {
		case !ok || strings.Contains(s, "${{") || strings.Contains(s, "$("):
			unknown = "DynamicValue"
		case macroName.MatchString(s) && !slices.Contains(names, s):
			names = append(names, s)
		}
	}
	return names, unknown
}

func firstOf(m *yaml.Node, key string) *yaml.Node {
	v, _ := yamlx.Get(m, key)
	return v
}

// scanSources walks the sinks of every step in model order and calls found for each
// reference that reaches a source: directly, through YAML variables, through a template
// parameter, or through a variable an earlier step of the same job may have set at runtime.
// It returns the reason codes of what could not be followed.
func scanSources(run *model.Run, sourcesOf func(*model.Context) sources, found func(hit)) (unknowns []model.Gap) {
	for _, ctx := range run.Contexts {
		src := sourcesOf(ctx)
		set := map[*model.Job]map[string]*runtimeVar{}
		for _, step := range ctx.Steps {
			rt := set[step.Job]
			if rt == nil {
				rt = map[string]*runtimeVar{}
				set[step.Job] = rt
			}
			sinks, u := stepSinks(step)
			unknowns = append(unknowns, gapsAt(step.File, step.Node, u...)...)
			gap := func(sk sink, reason string) { unknowns = append(unknowns, model.GapAt(sk.file, sk.node, reason)) }
			read := func(sk sink, at place, ref yamlx.Ref, name, key string) {
				source, via, depth, dynamic, setBy := trace(name, step.Scope, src, rt)
				switch {
				case source != "": // a concrete route to a source, however many variables it crosses
					found(hit{ctx.Entry, step, sk, at, ref, source, via, src.reason(source), setBy, key})
				case depth > maxPropagation:
					gap(sk, "PropagationDepth")
				case dynamic:
					gap(sk, "DynamicValue")
				}
			}
			for _, sk := range sinks {
				here := place{sk.file, sk.path}
				for _, ref := range sk.file.Macros(sk.node) {
					read(sk, here, ref, ref.Name, "")
				}
				for _, ref := range sk.file.Find(sk.node, indirectMacro) {
					names, unknown := indirectNames(ctx, step, ref.Name)
					if unknown != "" {
						gap(sk, unknown)
					}
					for _, name := range names {
						// Its own Key, in a spelling no macro can have: a finding at a form earlier
						// versions did not read must not take over existing fingerprints.
						read(sk, here, ref, name, sk.kind+":${{parameters."+ref.Name+"}}")
					}
				}
				// Template expressions are replaced before the job runs: whatever they insert
				// is then macro-expanded in the script (SPEC §6.3).
				for _, expr := range sk.file.Expressions(sk.node) {
					switch p, v := paramExpr.FindStringSubmatch(expr.Name), varExpr.FindStringSubmatch(expr.Name); {
					case p != nil:
						texts, _, tooDeep := choices(ctx, step, p[1])
						if tooDeep {
							gap(sk, "PropagationDepth")
						}
						// No text: a queue-time parameter without default, YML003, not a predefined variable.
						for _, t := range texts {
							if value, ok := yamlx.Scalar(t.node); !ok || strings.Contains(value, "${{") {
								unknowns = append(unknowns, model.GapAt(t.file, t.node, "DynamicValue")) // the value given
								continue
							}
							for _, ref := range t.file.Macros(t.node) {
								read(sk, place{t.file, t.path}, ref, ref.Name, "")
							}
						}
					case v != nil:
						name := v[1] + v[2]
						if variable := step.Scope.Lookup(name); variable != nil {
							for _, alt := range variable.All() {
								if alt.Value == nil || yamlx.IsExpression(alt.Value.Value) {
									gap(sk, "DynamicValue")
									break
								}
							}
							continue
						}
						if _, ok := src.names[strings.ToLower(name)]; ok && !src.runtimeOnly[strings.ToLower(name)] { // available at compile time
							read(sk, here, expr, name, "")
						}
					default:
						gap(sk, "DynamicValue")
					}
				}
			}
			unknowns = append(unknowns, gapsAt(step.File, step.Node, setVariables(ctx, step, sinks, src, rt)...)...)
		}
	}
	return unknowns
}

// stepRuns reports whether a step can run: an unconditional enabled: false never does.
func stepRuns(step *model.Step) bool {
	for _, e := range step.All("enabled") {
		if v, _ := yamlx.Scalar(e.Value); e.Cond == nil && strings.EqualFold(strings.TrimSpace(v), "false") {
			return false
		}
	}
	return true
}

// setVariables records variable writes from logging commands in the inline scripts of
// a step for the later steps of its job. Every command is a possible write joined with what
// was there: the script may branch, the step may not run, and nothing here proves the command
// was printed. isreadonly is not honored (the agent enforces it only behind a server flag).
// Not followed: scripts in files, commands built at runtime, other jobs (their output
// variables are DynamicValue).
func setVariables(ctx *model.Context, step *model.Step, sinks []sink, src sources, rt map[string]*runtimeVar) (unknowns []string) {
	if !stepRuns(step) {
		return nil
	}
	type write struct {
		key string
		v   *runtimeVar
	}
	var writes []write
	for _, sk := range sinks {
		if sk.argv || sk.kind != SinkInlineScript {
			continue
		}
		texts, _ := sinkTexts(ctx, step, sk) // an unreadable script body is YML008's gap, not a variable
		for _, t := range texts {
			text, _ := yamlx.Scalar(t.node)
			refs := t.file.Find(t.node, loggingCommand)
			for i, m := range loggingCommand.FindAllStringSubmatchIndex(text, -1) {
				raw, expanded := payload(text, m[0], m[1], shellOf(step))
				value := valueTaint(ctx, raw, expanded, step, src, rt)
				command, names, public := "build.updatebuildnumber", []string{"Build.BuildNumber"}, true
				if m[4] >= 0 {
					command = "task.setvariable"
					var unknown bool
					names, public, unknown = variableTargets(ctx, step, rt, text[m[4]:m[5]])
					if unknown && (value.source != "" || value.dynamic && src.unclassified) {
						unknowns = append(unknowns, "DynamicValue") // a later read may use a name not known here
					}
				}
				if value.source != "" {
					value.dynamic = false
				}
				for _, n := range names {
					v := &runtimeVar{name: n, value: value, file: t.file.Path, step: step.Path, command: command}
					if public {
						v.env, v.exported = value, true
					}
					if i < len(refs) {
						v.line = refs[i].Line
					}
					writes = append(writes, write{strings.ToLower(n), v})
				}
			}
		}
	}
	// Applied after the whole step: its own commands reach the later steps only.
	for _, w := range writes {
		rt[w.key] = join(rt[w.key], w.v)
	}
	return unknowns
}

// variableTargets returns all possible macro names, whether the setting may be exported,
// and whether some name could not be established.
func variableTargets(ctx *model.Context, step *model.Step, rt map[string]*runtimeVar, properties string) (names []string, public, unknown bool) {
	var name, output, secret string
	for p := range strings.SplitSeq(properties, ";") {
		k, v, _ := strings.Cut(p, "=")
		switch strings.ToLower(k) { // the agent does not trim property keys or variable names
		case "variable":
			name = v
		case "isoutput":
			output = v
		case "issecret":
			secret = v
		}
	}
	if !macroName.MatchString(name) {
		return nil, false, true
	}
	if !settable(step, name) {
		return nil, false, false
	}
	qualified, plain := commandFlag(ctx, step, rt, output)
	if qualified {
		names, unknown = stepNames(ctx, step)
		for i := range names {
			names[i] += "." + name
		}
	}
	if plain {
		names = append(names, name)
	}
	_, public = commandFlag(ctx, step, rt, secret)
	return names, public, unknown
}

// commandFlag models Boolean.TryParse (invalid literals mean false). Preserve both
// possibilities when the macro, template or shell can supply an unknown value.
func commandFlag(ctx *model.Context, step *model.Step, rt map[string]*runtimeVar, value string) (yes, no bool) {
	value = strings.TrimSpace(value)
	var name string
	switch {
	case strings.HasPrefix(value, "$(") && strings.HasSuffix(value, ")"):
		name = value[2 : len(value)-1]
		if rt[strings.ToLower(name)] != nil {
			return true, true
		}
	case strings.HasPrefix(value, "${{") && strings.HasSuffix(value, "}}"):
		if m := varExpr.FindStringSubmatch(value[3 : len(value)-2]); m != nil {
			name = m[1] + m[2]
		} else if m := wholeParam.FindStringSubmatch(value); m != nil {
			texts, free, deep := choices(ctx, step, m[1])
			if free || deep || len(texts) != 1 {
				return true, true
			}
			text, ok := yamlx.Scalar(texts[0].node)
			if !ok {
				return true, true
			}
			value = strings.TrimSpace(text)
		}
	}
	if name != "" {
		v := step.Scope.Lookup(name)
		if v == nil || v.Conditional || v.Value == nil || step.Scope.Open() {
			return true, true
		}
		value = strings.TrimSpace(v.Value.Value)
	}
	if strings.ContainsAny(value, "$`") || strings.ContainsAny(value, "%!") && envRef.MatchString(value) {
		return true, true
	}
	yes = strings.EqualFold(value, "true")
	return yes, !yes
}

// join keeps every possibility of the macro value and of the exported value; the location
// named in findings is the setting that brought the source.
func join(a, b *runtimeVar) *runtimeVar {
	if a == nil {
		return b
	}
	out := *a
	if a.value.source == "" && b.value.source != "" {
		out.file, out.line, out.step, out.command = b.file, b.line, b.step, b.command
	}
	out.value = a.value.or(b.value)
	out.env = a.env.or(b.env)
	out.exported = a.exported || b.exported
	return &out
}

// payload returns what follows "]" on the command line up to the first unquoted separator
// (; | & > or the end of the line): raw is that text as written (the agent replaces macros in
// it before the shell runs), expanded keeps only what the shell expands (no quote marks, no
// single-quoted text, no escaped character).
func payload(text string, cmdStart, valueStart int, sh shellKind) (raw, expanded string) {
	// The escape character, and whether single quotes quote: bash \\ and yes, PowerShell ` and
	// yes; cmd (or a script whose shell depends on the agent's OS) none and no, so a backslash
	// never hides a variable there.
	escape, single := byte('\\'), byte('\'')
	switch sh {
	case shellPowerShell:
		escape = '`'
	case shellUnknown:
		escape, single = 0, 0
	}
	lineStart := strings.LastIndexByte(text[:cmdStart], '\n') + 1
	var quote byte
	for i := lineStart; i < cmdStart; i++ {
		switch c := text[i]; {
		case quote == 0 && (c == '"' || c == single && single != 0):
			quote = c
		case c == quote:
			quote = 0
		case c == escape && escape != 0 && quote != '\'':
			i++
		}
	}
	var exp strings.Builder
	end := valueStart
	for ; end < len(text) && text[end] != '\n' && text[end] != '\r'; end++ {
		c := text[end]
		switch {
		case quote == 0 && strings.IndexByte(";|&>", c) >= 0:
			return text[valueStart:end], exp.String()
		case quote == 0 && (c == '"' || c == single && single != 0):
			quote = c
			exp.WriteByte(' ') // a quote mark ends a variable name: "$A"_x reads A
		case c == quote:
			quote = 0
			exp.WriteByte(' ')
		case c == escape && escape != 0 && quote != '\'':
			end++ // the next character is literal
			exp.WriteByte(' ')
		case quote == '\'':
		default:
			exp.WriteByte(c)
		}
	}
	return text[valueStart:min(end, len(text))], exp.String()
}

// settable applies the step's target.settableVariables: the command is ineffective only when
// every possible target forbids the name (none, or a list of literal names without it); a
// pattern or an expression in the list may allow it (the agent matches case-insensitive
// globs), and a target set only in conditional branches may be absent.
func settable(step *model.Step, name string) bool {
	targets := step.All("target")
	unconditional := false
	for _, e := range targets {
		unconditional = unconditional || e.Cond == nil
		if allows(e.Value, name) {
			return true
		}
	}
	return !unconditional
}

func allows(target *yaml.Node, name string) bool {
	list, _ := yamlx.Get(target, "settableVariables")
	if s, ok := yamlx.Scalar(list); ok && strings.EqualFold(strings.TrimSpace(s), "none") {
		return false
	}
	if list == nil || list.Kind != yaml.SequenceNode {
		return true
	}
	for _, n := range list.Content {
		s, ok := yamlx.Scalar(n)
		if !ok || strings.ContainsAny(s, "*?[{!$") || strings.EqualFold(strings.TrimSpace(s), name) {
			return true
		}
	}
	return false
}

// valueTaint classifies the payload of a logging command: the source it reaches through
// macros or environment variables, else dynamic when it holds anything that is not literal
// text (command substitution, an unknown shell or environment variable).
func valueTaint(ctx *model.Context, raw, expanded string, step *model.Step, src sources, rt map[string]*runtimeVar) taint {
	var t taint
	for _, m := range macroRef.FindAllStringSubmatch(raw, -1) {
		t = t.or(lookupTaint(m[1], step, src, rt))
	}
	rest := macroRef.ReplaceAllString(expanded, "")
	t.dynamic = t.dynamic || strings.Contains(rest, "$(") || strings.Contains(rest, "${{") || strings.Contains(rest, "`")
	for _, m := range envRef.FindAllStringSubmatch(rest, -1) {
		t = t.or(envTaint(ctx, m[1]+m[2]+m[3]+m[4], step, src, rt))
	}
	return t
}

// lookupTaint is what a macro $(name) holds for valueTaint. The agent leaves an unknown macro
// as is: $(date) is then command substitution. A name with a dot is most likely predefined
// (Build.BuildId).
func lookupTaint(name string, step *model.Step, src sources, rt map[string]*runtimeVar) taint {
	s, _, depth, d, _ := trace(name, step.Scope, src, rt)
	if s != "" {
		return taint{source: s, reason: src.reason(s)}
	}
	unknownCommand := step.Scope.Lookup(name) == nil && rt[strings.ToLower(name)] == nil && !strings.Contains(name, ".")
	return taint{dynamic: d || depth > maxPropagation || unknownCommand}
}

// envTaint follows an environment variable read by a script: the step's env: entries (every
// branch, also a mapping a ${{ parameters.x }} stands for; an unconditional literal one hides
// the rest), else every export of that name the agent may make: public sources and pipeline
// variables (upper case, '.' as '_', matched against declared names) and public variables
// set at runtime. Secrets are never exported unless mapped. A name nothing exports is a shell
// variable or not modeled: dynamic, unless it is a known predefined name.
func envTaint(ctx *model.Context, env string, step *model.Step, src sources, rt map[string]*runtimeVar) taint {
	var t taint
	mapped, hidden := false, false
	mappings, dynamic := envMappings(ctx, step)
	t.dynamic = dynamic
	for _, mp := range mappings {
		entries, dynamic := yamlx.Entries(mp.node)
		t.dynamic = t.dynamic || dynamic != nil
		for _, en := range entries {
			if !strings.EqualFold(en.Key.Value, env) {
				continue
			}
			mapped, hidden = true, hidden || !mp.conditional && en.Cond == nil
			text, ok := yamlx.Scalar(en.Value)
			for _, m := range macroRef.FindAllStringSubmatch(text, -1) {
				t = t.or(lookupTaint(m[1], step, src, rt))
			}
			t.dynamic = t.dynamic || !ok || strings.Contains(text, "${{") || strings.Contains(text, "$[")
		}
	}
	if hidden {
		return t
	}
	upper := strings.ToUpper(env)
	exported := mapped
	for key := range src.dynamic {
		if envName(key) == upper {
			t.dynamic = true
		}
	}
	for _, key := range slices.Sorted(maps.Keys(src.names)) {
		if canon := src.names[key]; !secretSource[key] && envName(canon) == upper {
			t, exported = t.or(taint{source: canon, reason: src.reason(canon)}), true
		}
	}
	for _, key := range slices.Sorted(maps.Keys(rt)) {
		if v := rt[key]; v.exported && envName(v.name) == upper {
			t, exported = t.or(v.env), true
		}
	}
	for _, v := range step.Scope.LookupEnv(upper) {
		// The YAML value; a runtime setting of the same name is followed above, and a secret
		// one is never exported.
		yamlOnly := maps.Clone(rt)
		delete(yamlOnly, strings.ToLower(v.Name))
		t, exported = t.or(lookupTaint(v.Name, step, src, yamlOnly)), true
	}
	if !exported && !strings.HasPrefix(upper, "TF_BUILD") {
		ns, _, prefixed := strings.Cut(upper, "_")
		t.dynamic = t.dynamic || !prefixed || !slices.Contains(predefinedNamespaces, ns)
	}
	return t
}

// envMapping is an env: mapping a step may have; conditional when other executions may use
// another one (a ${{ if }} branch, or one of the values a template parameter may hold).
type envMapping struct {
	node        *yaml.Node
	conditional bool
}

// envMappings returns the env: mappings of a step: every branch, also a mapping a
// ${{ parameters.x }} stands for. dynamic: env: given by a value that cannot be followed
// (another expression, a parameter any text may be queued for) may map any name.
func envMappings(ctx *model.Context, step *model.Step) (mappings []envMapping, dynamic bool) {
	for _, e := range step.All("env") {
		text, isScalar := yamlx.Scalar(e.Value)
		m := wholeParam.FindStringSubmatch(strings.TrimSpace(text))
		switch {
		case e.Value == nil || isScalar && e.Value.Tag == "!!null":
		case e.Value.Kind == yaml.MappingNode:
			mappings = append(mappings, envMapping{e.Value, e.Cond != nil})
		case isScalar && m != nil:
			texts, free, tooDeep := choices(ctx, step, m[1])
			dynamic = dynamic || free || tooDeep
			for _, c := range texts {
				if c.node.Kind == yaml.MappingNode {
					mappings = append(mappings, envMapping{c.node, true}) // a choice: never hides the rest
				} else {
					dynamic = true
				}
			}
		default:
			dynamic = true
		}
	}
	return mappings, dynamic
}

func envName(name string) string { return strings.ToUpper(strings.ReplaceAll(name, ".", "_")) }

// pipelineSources adds the sources a context derives from its pipeline (SPEC §7.3): the
// branch and requester of each pipeline resource, and the run number when its `name:`
// format includes a source. All are set when the run starts: runtime only.
func pipelineSources(ctx *model.Context, base map[string]string) sources {
	s := sources{names: maps.Clone(base), reasons: maps.Clone(untrustedReasons), runtimeOnly: maps.Clone(runtimeOnly),
		dynamic: map[string]bool{}, unclassified: true}
	add := func(canon, reason string) {
		key := strings.ToLower(canon)
		if _, ok := s.names[key]; !ok {
			s.names[key] = canon
		}
		if s.reasons[key] == "" {
			s.reasons[key] = reason
		}
		s.runtimeOnly[key] = true
	}
	for _, a := range ctx.Pipelines {
		if macroName.MatchString(a) {
			add("resources.pipeline."+a+".sourceBranch", "branch of the run of pipeline resource "+a+", chosen by whoever pushed it")
			add("resources.pipeline."+a+".requestedFor", "display name of whoever started the run of pipeline resource "+a)
		}
	}
	name, _ := yamlx.Get(ctx.File.Root, "name")
	if name == nil {
		return s
	}
	from, dynamic := "", false
	// macro reads one $(X) of the format, written in the entry file or inserted by a
	// compile-time variable.
	macro := func(n string) {
		if strings.EqualFold(n, "SourceBranchName") { // run number token
			from = "Build.SourceBranchName"
			return
		}
		src, _, depth, d, _ := trace(n, ctx.Variables, s, nil)
		if src != "" {
			from = src
		}
		dynamic = dynamic || d || depth > maxPropagation
	}
	for _, ref := range ctx.File.Macros(name) {
		macro(ref.Name)
	}
	for _, expr := range ctx.File.Expressions(name) {
		v := varExpr.FindStringSubmatch(expr.Name)
		if v == nil {
			dynamic = true // a parameter or function: the inserted text is not followed
			continue
		}
		vn := v[1] + v[2]
		if canon, ok := s.names[strings.ToLower(vn)]; ok && !s.runtimeOnly[strings.ToLower(vn)] {
			from = canon
			continue
		}
		variable := ctx.Variables.Lookup(vn)
		if variable == nil {
			continue // inserts empty text
		}
		for _, alt := range variable.All() {
			if alt.Value == nil || strings.Contains(alt.Value.Value, "${{") || strings.Contains(alt.Value.Value, "$[") {
				dynamic = true
				continue
			}
			for _, ref := range alt.File.Macros(alt.Value) {
				macro(ref.Name)
			}
		}
	}
	switch {
	case from != "":
		// The run number cannot hold " / \ : < > ' | ? @ *; $ ( ) ; & ` remain.
		add("Build.BuildNumber", "run number built from "+from)
	case dynamic:
		s.dynamic["build.buildnumber"] = true
	}
	return s
}

// stepNames returns every name a step may have: literal ones, and the values a
// `name: ${{ parameters.x }}` may hold. unknown is true when a name cannot be established.
func stepNames(ctx *model.Context, step *model.Step) (names []string, unknown bool) {
	for _, e := range step.All("name") {
		id, _ := yamlx.Scalar(e.Value)
		if stepName.MatchString(id) {
			names = append(names, id)
			continue
		}
		m := wholeParam.FindStringSubmatch(strings.TrimSpace(id))
		if m == nil {
			unknown = true
			continue
		}
		texts, free, tooDeep := choices(ctx, step, m[1])
		unknown = unknown || free || tooDeep
		for _, t := range texts {
			if s, _ := yamlx.Scalar(t.node); stepName.MatchString(s) {
				names = append(names, s)
			} else {
				unknown = true
			}
		}
	}
	return names, unknown
}

type shellKind int

const (
	shellUnknown shellKind = iota // cmd, or a script whose shell depends on the agent's OS
	shellBash
	shellPowerShell
)

// shellOf is the shell that parses a step's inline scripts: `script` and CmdLine run cmd on
// Windows and bash elsewhere, so they are unknown.
func shellOf(step *model.Step) shellKind {
	switch strings.ToLower(step.Kind) {
	case "pwsh", "powershell":
		return shellPowerShell
	case "bash":
		return shellBash
	}
	switch taskName(step) {
	case "powershell", "azurepowershell", "powershellontargetmachines":
		return shellPowerShell
	case "bash", "ssh":
		return shellBash
	case "azurecli":
		if in := step.Input("scriptType"); in != nil && len(in.Values) == 1 {
			switch t, _ := yamlx.Scalar(in.Values[0].Value); strings.ToLower(strings.TrimSpace(t)) {
			case "ps", "pscore":
				return shellPowerShell
			case "bash":
				return shellBash
			}
		}
	}
	return shellUnknown
}
