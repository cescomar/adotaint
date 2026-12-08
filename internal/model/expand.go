package model

import (
	"regexp"
	"slices"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/cescomar/adotaint/internal/yamlx"
)

// expander models one entry point (one inclusion context at a time).
type expander struct {
	b          *Builder
	ctx        *Context
	reasons    map[string]bool
	files      map[string]bool
	inclusions int64
	stack      []string // files being expanded, for cycles and depth
	conds      []*Conditional
}

// binding is a value passed to a template parameter: where it physically lives.
type binding struct {
	file   *yamlx.File
	node   *yaml.Node
	path   string              // structural path of the binding in file
	params map[string]*binding // the parameters visible where the binding was written
}

// frame is what a list is expanded with.
type frame struct {
	file   *yamlx.File
	params map[string]*binding
	scope  *Scope
}

func (e *expander) gap(reason string) { e.reasons[reason] = true }

func (e *expander) useFile(f *yamlx.File) {
	e.files[f.Path] = true
	if f.Duplicate {
		e.gap(ReasonDuplicateKey)
	}
}

// pipeline models the entry file: variables, then extends or stages/jobs/steps.
func (e *expander) pipeline(f *yamlx.File) {
	scope := newScope(nil)
	fr := frame{file: f, scope: scope}
	if vars, _ := yamlx.Get(f.Root, "variables"); vars != nil {
		e.variables(fr, vars, scope)
	}
	if ext, _ := yamlx.Get(f.Root, "extends"); ext != nil {
		e.extends(fr, ext)
		return
	}
	e.body(fr, f.Root, "")
}

// body expands the first of stages, jobs or steps found in a pipeline or extends template.
func (e *expander) body(fr frame, m *yaml.Node, prefix string) {
	for _, kind := range []string{"stages", "jobs", "steps"} {
		if list, _ := yamlx.Get(m, kind); list != nil {
			e.list(fr, list, kind, prefix)
			return
		}
	}
}

func (e *expander) extends(fr frame, ext *yaml.Node) {
	ref, _ := yamlx.Get(ext, "template")
	refValue, ok := yamlx.Scalar(ref)
	if !ok {
		e.gap(ReasonDynamicStructure)
		return
	}
	args, _ := yamlx.Get(ext, "parameters")
	e.include(fr, refValue, args, "extends", func(tf frame, root *yaml.Node) {
		if vars, _ := yamlx.Get(root, "variables"); vars != nil {
			e.variables(tf, vars, tf.scope)
		}
		e.body(tf, root, "")
	})
}

// include reads a template, binds its parameters and calls expand with the template's frame.
// argsPath is the structural path, in the caller's file, of the item holding `parameters`.
func (e *expander) include(fr frame, ref string, args *yaml.Node, argsPath string, expand func(frame, *yaml.Node)) {
	target, reason := resolveTemplate(fr.file.Path, ref)
	if reason != "" {
		e.gap(reason)
		return
	}
	switch {
	case slices.Contains(e.stack, target):
		e.gap(ReasonTemplateCycle)
		return
	case int64(len(e.stack)) > e.b.limits.NestingDepth:
		e.gap(ReasonLimitDepth)
		return
	}
	e.inclusions++
	if e.inclusions > e.b.limits.InclusionsPerEntryPoint {
		e.gap(ReasonLimitInclusions)
		return
	}
	if !e.files[target] && int64(len(e.files)) >= e.b.limits.FilesPerEntryPoint {
		e.gap(ReasonLimitFileCount)
		return
	}
	tf, reason := e.b.load(target)
	if reason == "" && (tf.Root == nil || tf.Root.Kind != yaml.MappingNode) {
		reason = yamlx.ReasonUnsupportedYaml
	}
	if reason != "" {
		e.gap(reason)
		return
	}
	e.useFile(tf)
	e.stack = append(e.stack, target)
	defer func() { e.stack = e.stack[:len(e.stack)-1] }()
	expand(frame{file: tf, scope: fr.scope, params: e.bind(fr, tf, args, argsPath)}, tf.Root)
}

// bind maps the template's declared parameters to the caller's arguments, or to defaults.
func (e *expander) bind(caller frame, tf *yamlx.File, args *yaml.Node, argsPath string) map[string]*binding {
	out := map[string]*binding{}
	decl, _ := yamlx.Get(tf.Root, "parameters")
	if decl == nil {
		return out
	}
	declare := func(name string, def *yaml.Node, defPath string) {
		if arg, _ := yamlx.Get(args, name); arg != nil {
			out[name] = &binding{file: caller.file, node: arg, path: argsPath + ".parameters[" + name + "]", params: caller.params}
		} else if def != nil {
			out[name] = &binding{file: tf, node: def, path: defPath, params: nil}
		}
	}
	switch decl.Kind {
	case yaml.SequenceNode: // - name: x, type: t, default: d
		for _, p := range decl.Content {
			name, _ := yamlx.Scalar(firstValue(p, "name"))
			def, _ := yamlx.Get(p, "default")
			declare(name, def, "parameters["+name+"].default")
		}
	case yaml.MappingNode: // legacy form: name: default
		for i := 0; i+1 < len(decl.Content); i += 2 {
			name := decl.Content[i].Value
			declare(name, decl.Content[i+1], "parameters["+name+"]")
		}
	}
	return out
}

func firstValue(m *yaml.Node, key string) *yaml.Node {
	v, _ := yamlx.Get(m, key)
	return v
}

var (
	paramInsertion = regexp.MustCompile(`^\$\{\{\s*parameters\.([A-Za-z0-9_]+)\s*\}\}$`)
	conditionalKey = regexp.MustCompile(`^\$\{\{\s*(if|elseif|else|each)\b`)
	identifier     = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
)

// list expands a stages, jobs or steps sequence. Item ids follow SPEC §10.2 and depend only
// on the physical list, never on the inclusion context.
func (e *expander) list(fr frame, seq *yaml.Node, kind, prefix string) {
	if seq.Kind != yaml.SequenceNode {
		e.gap(ReasonDynamicStructure)
		return
	}
	counts := map[string]int{}
	next := func(k string) string {
		id := k + "#" + strconv.Itoa(counts[k])
		counts[k]++
		return id
	}
	for _, item := range seq.Content {
		switch {
		case item.Kind == yaml.ScalarNode:
			e.insertParameter(fr, item, kind)
		case item.Kind != yaml.MappingNode:
			e.gap(ReasonDynamicStructure)
		case len(item.Content) == 2 && strings.HasPrefix(item.Content[0].Value, "${{"):
			key := item.Content[0]
			m := conditionalKey.FindStringSubmatch(key.Value)
			if m == nil {
				e.gap(ReasonDynamicStructure) // ${{ insert }} or another construct in a list
				continue
			}
			itemPath := prefix + kind + "[" + next(m[1]) + "]"
			e.conds = append(e.conds, &Conditional{File: fr.file.Path, Line: key.Line})
			e.list(fr, item.Content[1], kind, itemPath+".")
			e.conds = e.conds[:len(e.conds)-1]
		default:
			if ref, _ := yamlx.Get(item, "template"); ref != nil {
				itemPath := prefix + kind + "[" + next("template") + "]"
				refValue, ok := yamlx.Scalar(ref)
				if !ok {
					e.gap(ReasonDynamicStructure)
					continue
				}
				args, _ := yamlx.Get(item, "parameters")
				e.include(fr, refValue, args, itemPath, func(tf frame, root *yaml.Node) {
					if inner, _ := yamlx.Get(root, kind); inner != nil {
						e.list(tf, inner, kind, "")
					} else {
						e.gap(ReasonDynamicStructure) // not a template of this kind
					}
				})
				continue
			}
			switch kind {
			case "stages":
				e.stage(fr, item, prefix, next)
			case "jobs":
				e.job(fr, item, prefix, next)
			case "steps":
				e.step(fr, item, prefix, next)
			}
		}
	}
}

// insertParameter handles `- ${{ parameters.x }}` in a list: the caller's stepList, jobList
// or stageList is expanded where it physically lives, with the caller's parameters.
func (e *expander) insertParameter(fr frame, item *yaml.Node, kind string) {
	m := paramInsertion.FindStringSubmatch(item.Value)
	if m == nil {
		e.gap(ReasonDynamicStructure)
		return
	}
	b := fr.params[m[1]]
	switch {
	case b == nil:
		e.gap(ReasonDynamicStructure)
	case b.node.Kind == yaml.SequenceNode:
		e.list(frame{file: b.file, params: b.params, scope: fr.scope}, b.node, kind, b.path+".")
	case b.node.Kind == yaml.ScalarNode && b.node.Tag == "!!null":
	default:
		e.gap(ReasonDynamicStructure)
	}
}

func idOf(item *yaml.Node, key, fallback string) string {
	if v, ok := yamlx.Scalar(firstValue(item, key)); ok && identifier.MatchString(v) {
		return v
	}
	return fallback
}

func (e *expander) stage(fr frame, item *yaml.Node, prefix string, next func(string) string) {
	path := prefix + "stages[" + idOf(item, "stage", next("stage")) + "]"
	scope := newScope(fr.scope)
	if vars, _ := yamlx.Get(item, "variables"); vars != nil {
		e.variables(fr, vars, scope)
	}
	if jobs, _ := yamlx.Get(item, "jobs"); jobs != nil {
		e.list(frame{file: fr.file, params: fr.params, scope: scope}, jobs, "jobs", path+".")
	}
}

var hooks = []string{"preDeploy", "deploy", "routeTraffic", "postRouteTraffic"}

func (e *expander) job(fr frame, item *yaml.Node, prefix string, next func(string) string) {
	key := "job"
	if v, _ := yamlx.Get(item, "deployment"); v != nil {
		key = "deployment"
	}
	path := prefix + "jobs[" + idOf(item, key, next("job")) + "]"
	scope := newScope(fr.scope)
	if vars, _ := yamlx.Get(item, "variables"); vars != nil {
		e.variables(fr, vars, scope)
	}
	jf := frame{file: fr.file, params: fr.params, scope: scope}
	if steps, _ := yamlx.Get(item, "steps"); steps != nil {
		e.list(jf, steps, "steps", path+".")
	}
	strategy, _ := yamlx.Get(item, "strategy")
	if key != "deployment" || strategy == nil || strategy.Kind != yaml.MappingNode {
		return
	}
	for i := 0; i+1 < len(strategy.Content); i += 2 {
		name, s := strategy.Content[i].Value, strategy.Content[i+1]
		for _, hook := range hooks {
			if h, _ := yamlx.Get(s, hook); h != nil {
				if steps, _ := yamlx.Get(h, "steps"); steps != nil {
					e.list(jf, steps, "steps", path+"."+name+"."+hook+".")
				}
			}
		}
		if on, _ := yamlx.Get(s, "on"); on != nil {
			for _, outcome := range []string{"failure", "success"} {
				if h, _ := yamlx.Get(on, outcome); h != nil {
					if steps, _ := yamlx.Get(h, "steps"); steps != nil {
						e.list(jf, steps, "steps", path+"."+name+".on."+outcome+".")
					}
				}
			}
		}
	}
}

var stepKinds = []string{"script", "bash", "pwsh", "powershell", "checkout", "task", "download", "downloadBuild", "getPackage", "publish", "reviewApp"}

func (e *expander) step(fr frame, item *yaml.Node, prefix string, next func(string) string) {
	s := &Step{File: fr.file, Node: item, Scope: fr.scope, TaskMajor: -1}
	for _, k := range stepKinds {
		if v, _ := yamlx.Get(item, k); v != nil {
			s.Kind, s.Value = k, v
			break
		}
	}
	if s.Kind == "" {
		e.gap(ReasonDynamicStructure)
		return
	}
	s.Path = prefix + "steps[" + idOf(item, "name", next(s.Kind)) + "]"
	if len(e.conds) > 0 {
		s.Conditional = e.conds[len(e.conds)-1]
	}
	if s.Kind == "task" {
		if v, ok := yamlx.Scalar(s.Value); ok {
			name, version, _ := strings.Cut(v, "@")
			s.Task = name
			if major, err := strconv.Atoi(version); err == nil {
				s.TaskMajor = major
			}
		}
		s.Inputs = map[string]*yaml.Node{}
		if inputs, _ := yamlx.Get(item, "inputs"); inputs != nil && inputs.Kind == yaml.MappingNode {
			for i := 0; i+1 < len(inputs.Content); i += 2 {
				name := strings.ToLower(inputs.Content[i].Value)
				if _, dup := s.Inputs[name]; dup {
					e.gap(ReasonDuplicateKey) // Script and script are the same input
				}
				s.Inputs[name] = inputs.Content[i+1]
			}
		}
	}
	e.ctx.Steps = append(e.ctx.Steps, s)
}

// variables adds definitions to scope: a mapping (name: value), or a list of
// {name, value}, {group} (names unknown), {template} (variable template) and conditionals.
func (e *expander) variables(fr frame, n *yaml.Node, scope *Scope) {
	switch n.Kind {
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			key, value := n.Content[i], n.Content[i+1]
			if strings.HasPrefix(key.Value, "${{") {
				e.variables(fr, value, scope)
				continue
			}
			scope.set(&Variable{Name: key.Value, File: fr.file, Value: scalarOrNil(value)})
		}
	case yaml.SequenceNode:
		for _, item := range n.Content {
			if item.Kind == yaml.MappingNode && len(item.Content) == 2 && strings.HasPrefix(item.Content[0].Value, "${{") {
				e.variables(fr, item.Content[1], scope)
				continue
			}
			if name, ok := yamlx.Scalar(firstValue(item, "name")); ok {
				scope.set(&Variable{Name: name, File: fr.file, Value: scalarOrNil(firstValue(item, "value"))})
				continue
			}
			if ref, ok := yamlx.Scalar(firstValue(item, "template")); ok {
				args, _ := yamlx.Get(item, "parameters")
				e.include(fr, ref, args, "variables", func(tf frame, root *yaml.Node) {
					if vars, _ := yamlx.Get(root, "variables"); vars != nil {
						e.variables(tf, vars, scope)
					}
				})
			}
		}
	}
}

func scalarOrNil(n *yaml.Node) *yaml.Node {
	if n != nil && n.Kind == yaml.ScalarNode {
		return n
	}
	return nil
}
