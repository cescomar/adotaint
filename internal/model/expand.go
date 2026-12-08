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

// frame is what a list is expanded with.
type frame struct {
	file   *yamlx.File
	params map[string]*Binding
	loops  map[string]*Binding // ${{ each x in parameters.list }}: x -> the bound list
	scope  *Scope
	pooled bool // an enclosing pipeline or stage sets `pool:` unconditionally
}

func (fr frame) with(file *yamlx.File, params map[string]*Binding) frame {
	return frame{file: file, params: params, loops: fr.loops, scope: fr.scope, pooled: fr.pooled}
}

func (e *expander) gap(reason string) { e.reasons[reason] = true }

func (e *expander) useFile(f *yamlx.File) {
	e.files[f.Path] = true
	if f.Duplicate {
		e.gap(ReasonDuplicateKey)
	}
}

// pipeline models the entry file: parameters (their defaults: values chosen at queue time
// are not known), variables, then extends or stages/jobs/steps.
func (e *expander) pipeline(f *yamlx.File) {
	scope := newScope(nil)
	fr := frame{file: f, scope: scope}
	fr.params = e.bind(fr, f, nil, "")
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
// A steps body is one implicit job.
func (e *expander) body(fr frame, m *yaml.Node, prefix string) {
	fr.pooled = e.settings(fr, m, false) || fr.pooled
	for _, kind := range []string{"stages", "jobs", "steps"} {
		if list, key := yamlx.Get(m, kind); list != nil {
			if kind == "steps" && !fr.pooled {
				e.ctx.Pools = append(e.ctx.Pools, Setting{File: fr.file, Key: key})
			}
			e.list(fr, list, kind, prefix)
			return
		}
	}
}

// settings records the `pool:` (and, for a deployment job, `environment:`) of a pipeline,
// stage or job, in every conditional branch. pooled is true when a pool is set
// unconditionally (a conditional one may leave the default pool in another branch).
func (e *expander) settings(fr frame, m *yaml.Node, deployment bool) (pooled bool) {
	entries, _ := yamlx.Entries(m)
	for _, en := range entries {
		switch {
		case en.Key.Value == "pool":
			e.ctx.Pools = append(e.ctx.Pools, Setting{fr.file, en.Key, en.Value})
			pooled = pooled || en.Cond == nil
		case en.Key.Value == "environment" && deployment:
			e.ctx.Environments = append(e.ctx.Environments, Setting{fr.file, en.Key, en.Value})
		}
	}
	return pooled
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
	target, reason := e.b.resolveTemplate(fr.file.Path, ref)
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
	expand(frame{file: tf, scope: fr.scope, pooled: fr.pooled, params: e.bind(fr, tf, args, argsPath)}, tf.Root)
}

// bind maps a file's declared parameters to the caller's arguments, or to their defaults.
func (e *expander) bind(caller frame, tf *yamlx.File, args *yaml.Node, argsPath string) map[string]*Binding {
	out := map[string]*Binding{}
	decl, _ := yamlx.Get(tf.Root, "parameters")
	if decl == nil {
		return out
	}
	declare := func(name string, def *yaml.Node, defPath string) {
		if arg, _ := yamlx.Get(args, name); arg != nil {
			out[name] = &Binding{File: caller.file, Node: arg, Path: argsPath + ".parameters[" + name + "]", Params: caller.params}
		} else if def != nil {
			out[name] = &Binding{File: tf, Node: def, Path: defPath}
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
	insertion      = regexp.MustCompile(`^\$\{\{\s*(?:parameters\.)?([A-Za-z0-9_]+)\s*\}\}$`)
	conditionalKey = regexp.MustCompile(`^\$\{\{\s*(if|elseif|else|each)\b`)
	eachOverParam  = regexp.MustCompile(`^\$\{\{\s*each\s+([A-Za-z0-9_]+)\s+in\s+parameters\.([A-Za-z0-9_]+)\s*\}\}$`)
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
			e.insert(fr, item, kind)
		case item.Kind != yaml.MappingNode:
			e.gap(ReasonDynamicStructure)
		case len(item.Content) == 2 && strings.HasPrefix(item.Content[0].Value, "${{"):
			key := item.Content[0]
			m := conditionalKey.FindStringSubmatch(key.Value)
			if m == nil {
				e.gap(ReasonDynamicStructure) // ${{ insert }} or another construct in a list
				continue
			}
			inner := fr
			if loop := eachOverParam.FindStringSubmatch(key.Value); loop != nil {
				// The body is modeled once, with the loop variable bound to the whole list.
				inner.loops = map[string]*Binding{}
				for k, v := range fr.loops {
					inner.loops[k] = v
				}
				inner.loops[loop[1]] = Resolve(fr.params[loop[2]])
			}
			itemPath := prefix + kind + "[" + next(m[1]) + "]"
			e.conds = append(e.conds, &Conditional{File: fr.file.Path, Line: key.Line})
			e.list(inner, item.Content[1], kind, itemPath+".")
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

// insert handles `- ${{ parameters.x }}` (a stepList, jobList or stageList, possibly
// forwarded through several templates) and `- ${{ x }}` for the variable of an enclosing
// `${{ each x in parameters.list }}`: the bound list is expanded where it physically lives.
func (e *expander) insert(fr frame, item *yaml.Node, kind string) {
	m := insertion.FindStringSubmatch(item.Value)
	if m == nil {
		e.gap(ReasonDynamicStructure)
		return
	}
	var b *Binding
	if strings.Contains(item.Value, "parameters.") {
		b = Resolve(fr.params[m[1]])
	} else if loop, ok := fr.loops[m[1]]; ok {
		b = loop
	}
	switch {
	case b == nil:
		e.gap(ReasonDynamicStructure)
	case b.Node.Kind == yaml.SequenceNode:
		e.list(fr.with(b.File, b.Params), b.Node, kind, b.Path+".")
	case b.Node.Kind == yaml.ScalarNode && b.Node.Tag == "!!null":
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
	pooled := e.settings(fr, item, false)
	if vars, _ := yamlx.Get(item, "variables"); vars != nil {
		e.variables(fr, vars, scope)
	}
	if jobs, _ := yamlx.Get(item, "jobs"); jobs != nil {
		inner := fr
		inner.scope = scope
		inner.pooled = pooled || fr.pooled
		e.list(inner, jobs, "jobs", path+".")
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
	if pooled := e.settings(fr, item, key == "deployment"); !pooled && !fr.pooled {
		_, k := yamlx.Get(item, key)
		e.ctx.Pools = append(e.ctx.Pools, Setting{File: fr.file, Key: k}) // the definition's default pool
	}
	if vars, _ := yamlx.Get(item, "variables"); vars != nil {
		e.variables(fr, vars, scope)
	}
	jf := fr
	jf.scope = scope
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
	entries, dynamic := yamlx.Entries(item)
	if dynamic {
		e.gap(ReasonDynamicStructure)
	}
	s := &Step{File: fr.file, Node: item, Entries: entries, Scope: fr.scope, Params: fr.params, TaskMajor: -1}
	for _, k := range stepKinds {
		if all := s.All(k); len(all) > 0 {
			s.Kind, s.Value = k, all[len(all)-1].Value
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
		s.Inputs = map[string]*Input{}
		for _, in := range s.All("inputs") {
			pairs, dynamic := yamlx.Entries(in.Value)
			if dynamic {
				e.gap(ReasonDynamicStructure)
			}
			unconditional := map[string]int{} // input -> index of its unconditional value
			for _, p := range pairs {
				name := strings.ToLower(p.Key.Value)
				if s.Inputs[name] == nil {
					s.Inputs[name] = &Input{}
				}
				in := s.Inputs[name]
				if p.Cond == nil {
					if i, dup := unconditional[name]; dup {
						e.gap(ReasonDuplicateKey) // Script and script are the same input
						in.Values[i] = p          // the last value is used
						continue
					}
					unconditional[name] = len(in.Values)
				}
				in.Values = append(in.Values, p)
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
		pairs, dynamic := yamlx.Entries(n)
		if dynamic {
			e.gap(ReasonDynamicStructure)
		}
		for _, p := range pairs {
			scope.set(&Variable{Name: p.Key.Value, File: fr.file, Value: scalarOrNil(p.Value)})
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
