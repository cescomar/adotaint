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
	// inherit: `pool:` values of the enclosing pipeline and stages that a job without its own
	// unconditional pool may run on; recorded only when such a job exists (SPEC §9).
	inherit []Setting
	job     *Job // the job whose steps this frame expands
}

func (fr frame) with(file *yamlx.File, params map[string]*Binding) frame {
	return frame{file: file, params: params, loops: fr.loops, scope: fr.scope, pooled: fr.pooled, inherit: fr.inherit, job: fr.job}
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
	e.ctx.Variables = scope
	openIfDynamic(scope, f.Root)
	fr := frame{file: f, scope: scope}
	fr.params = e.bind(fr, f, nil, "")
	e.each(fr, f.Root, "variables", func(_, vars *yaml.Node, seg string) { e.variables(fr, vars, scope, seg != "") })
	if ext, _ := yamlx.Get(f.Root, "extends"); ext != nil {
		fr.inherit, fr.pooled = e.settings(fr, f.Root, false) // a pool next to extends applies to the template's jobs
		e.extends(fr, ext)
		return
	}
	e.body(fr, f.Root, "")
}

// body expands stages, jobs or steps of a pipeline or extends template, in every conditional
// branch (a branch may choose stages and another jobs). A steps body is one implicit job.
func (e *expander) body(fr frame, m *yaml.Node, prefix string) {
	fr = fr.enclosing(e.settings(fr, m, false))
	job := &Job{} // a steps body is one implicit job, whichever branch chooses it
	for _, kind := range []string{"stages", "jobs", "steps"} {
		e.each(fr, m, kind, func(key, list *yaml.Node, seg string) {
			inner := fr
			if kind == "steps" {
				e.runOn(job, fr.inherit...)
				if !fr.pooled {
					e.runOn(job, Setting{File: fr.file, Key: key, Implicit: PoolDefault})
				}
				inner.job = job
			}
			e.list(inner, list, kind, prefix+seg)
		})
	}
}

// each calls f for every value of key in mapping m: the last unconditional one (a repeated key
// keeps its last value, SPEC §6.1) and every conditional branch, with the branch's `${{ if }}`
// as the innermost conditional and seg its structural path segment ("if#0." ...; "" when
// unconditional). A computed key is DynamicStructure.
func (e *expander) each(fr frame, m *yaml.Node, key string, f func(k, v *yaml.Node, seg string)) (found bool) {
	if m != nil && m.Kind != yaml.MappingNode {
		// An expression (or another shape) where a mapping must be: `strategy: ${{ parameters.x }}`,
		// a hook or `on:` taken from a parameter. Its content is not modeled: never clean.
		e.gap(ReasonDynamicStructure)
		return false
	}
	entries, dynamic := yamlx.Entries(m)
	if dynamic {
		e.gap(ReasonDynamicStructure)
	}
	last := -1
	for i, en := range entries {
		if en.Key.Value == key && en.Cond == nil {
			last = i
		}
	}
	for i, en := range entries {
		if en.Key.Value != key || (en.Cond == nil && i != last) {
			continue
		}
		found = true
		if en.Cond == nil {
			f(en.Key, en.Value, "")
			continue
		}
		e.conds = append(e.conds, &Conditional{File: fr.file.Path, Line: en.Cond.Line})
		f(en.Key, en.Value, condSegment(m, en.Cond))
		e.conds = e.conds[:len(e.conds)-1]
	}
	return found
}

// condSegment names a conditional key of a mapping by kind and ordinal among the conditional
// keys of that kind in the mapping (depth first), as list items are named (SPEC §10.2):
// independent of line numbers, distinct for if and else branches.
func condSegment(m, cond *yaml.Node) string {
	kind := conditionalKey.FindStringSubmatch(cond.Value)[1]
	n := 0
	var walk func(*yaml.Node) bool
	walk = func(mm *yaml.Node) bool {
		for i := 0; i+1 < len(mm.Content); i += 2 {
			k := mm.Content[i]
			c := conditionalKey.FindStringSubmatch(k.Value)
			if c == nil {
				continue
			}
			if k == cond {
				return true
			}
			if c[1] == kind {
				n++
			}
			if mm.Content[i+1].Kind == yaml.MappingNode && walk(mm.Content[i+1]) {
				return true
			}
		}
		return false
	}
	walk(m)
	return kind + "#" + strconv.Itoa(n) + "."
}

// Implicit pools (Setting.Implicit): a job without `pool:` runs on the definition's default
// pool; a deployment job without pool may run on the VMs of its environment (unknown).
const (
	PoolDefault = "Default"
	PoolUnknown = "Unknown"
)

// runOn records pools a job may run on, in the job and in the entry point's list.
func (e *expander) runOn(j *Job, pools ...Setting) {
	if len(j.Pools) == 0 && len(pools) > 0 {
		e.ctx.Jobs = append(e.ctx.Jobs, j)
	}
	j.Pools = append(j.Pools, pools...)
	e.ctx.Pools = append(e.ctx.Pools, pools...)
}

// enclosing returns the frame for what a pipeline or stage level contains, given the pools
// that level sets: an unconditional pool replaces the inherited ones, a conditional one adds
// to them.
func (fr frame) enclosing(pools []Setting, pooled bool) frame {
	if pooled {
		fr.inherit = pools
	} else {
		fr.inherit = append(fr.inherit[:len(fr.inherit):len(fr.inherit)], pools...)
	}
	fr.pooled = pooled || fr.pooled
	return fr
}

// settings returns the `pool:` values of a pipeline, stage, job or deployment hook, in every
// conditional branch, and records a deployment job's `environment:`. pooled is true when a
// pool is set unconditionally, or in every branch of an `${{ if }}` / `${{ elseif }}` /
// `${{ else }}` chain of the mapping that ends with an else.
func (e *expander) settings(fr frame, m *yaml.Node, deployment bool) (pools []Setting, pooled bool) {
	entries, _ := yamlx.Entries(m)
	branches := map[*yaml.Node]bool{}
	for _, en := range entries {
		switch {
		case en.Key.Value == "pool":
			pools = append(pools, Setting{File: fr.file, Key: en.Key, Value: en.Value, Cond: en.Cond})
			if en.Cond == nil {
				pooled = true
			} else {
				branches[en.Cond] = true
			}
		case en.Key.Value == "environment" && deployment:
			e.ctx.Environments = append(e.ctx.Environments, Setting{File: fr.file, Key: en.Key, Value: en.Value})
		}
	}
	if pooled || len(branches) == 0 {
		return pools, pooled
	}
	all := false // every branch of the current chain so far has a pool
	for i := 0; i+1 < len(m.Content); i += 2 {
		c := conditionalKey.FindStringSubmatch(m.Content[i].Value)
		switch {
		case c == nil || c[1] == "each":
			all = false
		case c[1] == "if":
			all = branches[m.Content[i]]
		default: // elseif, else
			all = all && branches[m.Content[i]]
			if c[1] == "else" && all {
				return pools, true
			}
		}
	}
	return pools, false
}

func (e *expander) extends(fr frame, ext *yaml.Node) {
	ref, _ := yamlx.Get(ext, "template")
	refValue, ok := yamlx.Scalar(ref)
	if !ok {
		e.gap(ReasonDynamicStructure)
		return
	}
	args := argsOf(ext)
	e.include(fr, refValue, args, "extends", func(tf frame, root *yaml.Node) {
		openIfDynamic(tf.scope, root)
		e.each(tf, root, "variables", func(_, vars *yaml.Node, seg string) { e.variables(tf, vars, tf.scope, seg != "") })
		e.body(tf, root, "")
	})
}

// include reads a template, binds its parameters and calls expand with the template's frame.
// argsPath is the structural path, in the caller's file, of the item holding `parameters`.
func (e *expander) include(fr frame, ref string, args *yaml.Node, argsPath string, expand func(frame, *yaml.Node)) {
	target, alias, reason := e.b.resolveTemplate(relPath(fr.file), fr.file.Repo, ref)
	if reason != "" {
		e.gap(reason)
		return
	}
	key := alias + "\x00" + target
	switch {
	case slices.Contains(e.stack, key):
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
	if !e.files[display(target, alias)] && int64(len(e.files)) >= e.b.limits.FilesPerEntryPoint {
		e.gap(ReasonLimitFileCount)
		return
	}
	tf, reason := e.b.load(target, alias)
	if reason == "" && (tf.Root == nil || tf.Root.Kind != yaml.MappingNode) {
		reason = yamlx.ReasonUnsupportedYaml
	}
	if reason != "" {
		e.gap(reason)
		return
	}
	e.useFile(tf)
	e.stack = append(e.stack, key)
	defer func() { e.stack = e.stack[:len(e.stack)-1] }()
	expand(frame{file: tf, scope: fr.scope, pooled: fr.pooled, inherit: fr.inherit, job: fr.job, params: e.bind(fr, tf, args, argsPath)}, tf.Root)
}

// bind maps a file's declared parameters to the caller's arguments, or to their defaults.
func (e *expander) bind(caller frame, tf *yamlx.File, args *yaml.Node, argsPath string) map[string]*Binding {
	out := map[string]*Binding{}
	decl, _ := yamlx.Get(tf.Root, "parameters")
	if decl == nil || !e.mapping(args) {
		return out // no declared parameters, or arguments from an expression: none are known
	}
	entries, dynamic := yamlx.Entries(args)
	if dynamic {
		e.gap(ReasonDynamicStructure) // `${{ insert }}: ${{ parameters.x }}` among the arguments: any may be overridden
	}
	declare := func(name string, def *yaml.Node, defPath string) {
		var main *Binding
		var alts []*Binding
		for _, en := range entries {
			if en.Key.Value != name {
				continue
			}
			b := &Binding{File: caller.file, Node: en.Value, Path: argsPath + ".parameters[" + name + "]", Params: caller.params}
			if en.Cond == nil {
				main = b // a repeated key keeps its last value
			} else {
				alts = append(alts, b)
			}
		}
		if main == nil && def != nil {
			main = &Binding{File: tf, Node: def, Path: defPath}
		}
		if main == nil && len(alts) > 0 {
			main, alts = alts[0], alts[1:]
		}
		if main != nil {
			main.Alts = alts
			out[name] = main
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
			inners := []frame{fr}
			if loop := eachOverParam.FindStringSubmatch(key.Value); loop != nil {
				// The body is modeled once per list a caller may pass, with the loop variable bound
				// to the whole list.
				lists, _ := ResolveAll(fr.params[loop[2]]) // too deep: unbound, the body's insertions are gaps
				if len(lists) == 0 {
					lists = []*Binding{nil}
				}
				inners = inners[:0]
				for _, list := range lists {
					inner := fr
					inner.loops = map[string]*Binding{}
					for k, v := range fr.loops {
						inner.loops[k] = v
					}
					inner.loops[loop[1]] = list
					inners = append(inners, inner)
				}
			}
			itemPath := prefix + kind + "[" + next(m[1]) + "]"
			e.conds = append(e.conds, &Conditional{File: fr.file.Path, Line: key.Line})
			for _, inner := range inners {
				e.list(inner, item.Content[1], kind, itemPath+".")
			}
			e.conds = e.conds[:len(e.conds)-1]
		default:
			if ref, _ := yamlx.Get(item, "template"); ref != nil {
				itemPath := prefix + kind + "[" + next("template") + "]"
				refValue, ok := yamlx.Scalar(ref)
				if !ok {
					e.gap(ReasonDynamicStructure)
					continue
				}
				args := argsOf(item)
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
	var bs []*Binding
	if strings.Contains(item.Value, "parameters.") {
		bs, _ = ResolveAll(fr.params[m[1]]) // too deep: unbound, a gap below
	} else if loop, ok := fr.loops[m[1]]; ok && loop != nil {
		bs = []*Binding{loop}
	}
	if len(bs) == 0 {
		e.gap(ReasonDynamicStructure)
	}
	for _, b := range bs { // every list a caller may pass, also under ${{ if }}
		switch {
		case b.Node.Kind == yaml.SequenceNode:
			e.list(fr.with(b.File, b.Params), b.Node, kind, b.Path+".")
		case b.Node.Kind == yaml.ScalarNode && b.Node.Tag == "!!null":
		default:
			e.gap(ReasonDynamicStructure)
		}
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
	openIfDynamic(scope, item)
	pools, pooled := e.settings(fr, item, false)
	e.each(fr, item, "variables", func(_, vars *yaml.Node, seg string) { e.variables(fr, vars, scope, seg != "") })
	inner := fr.enclosing(pools, pooled)
	inner.scope = scope
	e.each(fr, item, "jobs", func(_, jobs *yaml.Node, seg string) { e.list(inner, jobs, "jobs", path+"."+seg) })
}

var hooks = []string{"preDeploy", "deploy", "routeTraffic", "postRouteTraffic"}

// strategyNames are the deployment strategies of Azure Pipelines.
var strategyNames = []string{"runOnce", "rolling", "canary"}

func (e *expander) job(fr frame, item *yaml.Node, prefix string, next func(string) string) {
	key := "job"
	if v, _ := yamlx.Get(item, "deployment"); v != nil {
		key = "deployment"
	}
	deployment := key == "deployment"
	path := prefix + "jobs[" + idOf(item, key, next("job")) + "]"
	scope := newScope(fr.scope)
	own, ownPooled := e.settings(fr, item, deployment)
	pooled := ownPooled || fr.pooled
	e.each(fr, item, "variables", func(_, vars *yaml.Node, seg string) { e.variables(fr, vars, scope, seg != "") })
	openIfDynamic(scope, item)
	entries, _ := yamlx.Entries(item)
	for _, en := range entries {
		if en.Key.Value != "strategy" {
			continue
		}
		// Each matrix leg defines variables (not modeled); an expression may hold a matrix.
		inner, dynamic := yamlx.Entries(en.Value)
		scope.open = scope.open || dynamic || en.Value.Kind != yaml.MappingNode || slices.ContainsFunc(inner, func(s yamlx.Entry) bool { return s.Key.Value == "matrix" })
	}
	jf := fr
	jf.scope = scope
	jf.pooled = pooled
	_, jobKey := yamlx.Get(item, key)
	var implicitJob *Setting
	if !pooled {
		implicitJob = &Setting{File: fr.file, Key: jobKey, Implicit: PoolDefault}
	}
	e.runSteps(fr, jf, item, own, ownPooled, fr.inherit, implicitJob, path+".")
	if !deployment {
		return
	}
	// A deployment hook may set its own pool; without one it runs on the job's, or, when the
	// environment may hold VM resources, on those machines (unknown here). Strategies, hooks
	// and their steps may each sit under a conditional key.
	implicit := PoolDefault
	if mayTargetVMs(item) {
		implicit = PoolUnknown
	}
	// A hook inherits the job's pools, and through them the stage's and pipeline's.
	jobPools := fr.enclosing(own, ownPooled).inherit
	hook := func(h, hookKey *yaml.Node, hookPath string) {
		hookOwn, hookSet := e.settings(fr, h, false)
		var implicitHook *Setting
		if !hookSet && !pooled {
			implicitHook = &Setting{File: fr.file, Key: hookKey, Implicit: implicit}
		}
		e.runSteps(fr, jf, h, hookOwn, hookSet, jobPools, implicitHook, hookPath) // each hook runs as a job of its own
	}
	e.each(fr, item, "strategy", func(_, strategy *yaml.Node, seg string) {
		if strategy.Kind != yaml.MappingNode {
			e.gap(ReasonDynamicStructure) // a strategy from an expression: its jobs are not modeled
			return
		}
		strategies, dynamic := yamlx.Entries(strategy)
		if dynamic {
			e.gap(ReasonDynamicStructure)
		}
		for _, st := range strategies {
			if !slices.Contains(strategyNames, st.Key.Value) {
				e.gap(ReasonDynamicStructure) // not a deployment strategy: its text never reaches a path
				continue
			}
			base := path + "." + seg + st.Key.Value + "."
			for _, h := range hooks {
				e.each(fr, st.Value, h, func(k, v *yaml.Node, hseg string) { hook(v, k, base+hseg+h+".") })
			}
			e.each(fr, st.Value, "on", func(_, on *yaml.Node, oseg string) {
				for _, outcome := range []string{"failure", "success"} {
					e.each(fr, on, outcome, func(k, v *yaml.Node, hseg string) { hook(v, k, base+oseg+"on."+hseg+outcome+".") })
				}
			})
		}
	})
}

// runSteps expands the steps of a job or deployment hook mapping m. Each steps branch is a job
// of its own: it runs on m's pools except those in another branch of the same
// `${{ if }}`/`${{ elseif }}`/`${{ else }}` chain of m (a pool and steps chosen together),
// on the inherited pools unless m sets its own unconditionally, and on implicit when m has none.
func (e *expander) runSteps(fr, jf frame, m *yaml.Node, own []Setting, ownSet bool, inherited []Setting, implicit *Setting, path string) {
	entries, _ := yamlx.Entries(m)
	condOf := map[*yaml.Node]*yaml.Node{}
	for _, en := range entries {
		condOf[en.Key] = en.Cond
	}
	exclusive := chains(m)
	e.each(fr, m, "steps", func(k, steps *yaml.Node, seg string) {
		job := &Job{}
		for _, p := range own {
			if !exclusive(p.Cond, condOf[k]) {
				e.runOn(job, p)
			}
		}
		if !ownSet {
			e.runOn(job, inherited...)
		}
		if implicit != nil {
			e.runOn(job, *implicit)
		}
		sf := jf
		sf.job = job
		e.list(sf, steps, "steps", path+seg)
	})
}

// chains reports whether two conditional keys are different branches of one
// `${{ if }}`/`${{ elseif }}`/`${{ else }}` chain among m's own keys: then at most one applies.
// Keys of nested or independent conditionals may both apply, so they are never exclusive.
func chains(m *yaml.Node) func(a, b *yaml.Node) bool {
	chain := map[*yaml.Node]int{}
	n := 0
	for i := 0; i+1 < len(m.Content); i += 2 {
		k := m.Content[i]
		c := conditionalKey.FindStringSubmatch(k.Value)
		switch {
		case c == nil || c[1] == "each":
			n++ // ends a chain
		case c[1] == "if":
			n++
			chain[k] = n
		default: // elseif, else
			chain[k] = n
		}
	}
	return func(a, b *yaml.Node) bool {
		ca, okA := chain[a]
		cb, okB := chain[b]
		return okA && okB && a != b && ca == cb
	}
}

// mayTargetVMs: some `environment:` of the job (in any branch) is `env.resource` (resource
// type unknown here), an expression, or a mapping selecting a resource (resourceName or
// resourceId) that is a virtual machine or of unknown type.
func mayTargetVMs(job *yaml.Node) bool {
	entries, _ := yamlx.Entries(job)
	for _, en := range entries {
		if en.Key.Value != "environment" {
			continue
		}
		env := en.Value
		if text, ok := yamlx.Scalar(env); ok {
			if strings.Contains(text, ".") || yamlx.IsExpression(text) {
				return true
			}
			continue
		}
		if env.Kind != yaml.MappingNode {
			return true
		}
		typ, _ := yamlx.Get(env, "resourceType")
		if t, ok := yamlx.Scalar(typ); ok {
			if !strings.EqualFold(t, "kubernetes") {
				return true
			}
			continue
		}
		name, _ := yamlx.Get(env, "resourceName")
		id, _ := yamlx.Get(env, "resourceId")
		if name != nil || id != nil {
			return true
		}
	}
	return false
}

var stepKinds = []string{"script", "bash", "pwsh", "powershell", "checkout", "task", "download", "downloadBuild", "getPackage", "publish", "reviewApp"}

func (e *expander) step(fr frame, item *yaml.Node, prefix string, next func(string) string) {
	entries, dynamic := yamlx.Entries(item)
	if dynamic {
		e.gap(ReasonDynamicStructure)
	}
	s := &Step{File: fr.file, Node: item, Entries: entries, Scope: fr.scope, Params: fr.params, TaskMajor: -1, Job: fr.job}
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
			if !e.mapping(in.Value) {
				continue
			}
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
// {name, value}, {group} (names unknown), {template} (variable template) and conditionals. A
// definition inside a conditional branch keeps the earlier value as an alternative.
func (e *expander) variables(fr frame, n *yaml.Node, scope *Scope, conditional bool) {
	switch n.Kind {
	case yaml.MappingNode:
		pairs, dynamic := yamlx.Entries(n)
		if dynamic {
			e.gap(ReasonDynamicStructure)
			scope.open = true
		}
		for _, p := range pairs {
			scope.set(&Variable{Name: p.Key.Value, File: fr.file, Value: scalarOrNil(p.Value)}, conditional || p.Cond != nil)
		}
	case yaml.SequenceNode:
		for _, item := range n.Content {
			if item.Kind == yaml.MappingNode && len(item.Content) == 2 && strings.HasPrefix(item.Content[0].Value, "${{") {
				e.variables(fr, item.Content[1], scope, true)
				continue
			}
			if name, ok := yamlx.Scalar(firstValue(item, "name")); ok {
				if strings.Contains(name, "${{") {
					scope.open = true // the name is chosen at compile time
					continue
				}
				// `value:` may be chosen by ${{ if }} keys inside the item: every value is possible.
				entries, dynamic := yamlx.Entries(item)
				if dynamic {
					e.gap(ReasonDynamicStructure)
					scope.open = true
				}
				first := true
				for _, en := range entries {
					if en.Key.Value == "value" {
						scope.set(&Variable{Name: name, File: fr.file, Value: scalarOrNil(en.Value)}, conditional || !first || en.Cond != nil)
						first = false
					}
				}
				if first {
					scope.set(&Variable{Name: name, File: fr.file}, conditional)
				}
				continue
			}
			if g, _ := yamlx.Get(item, "group"); g != nil {
				scope.open = true
				continue
			}
			if ref, ok := yamlx.Scalar(firstValue(item, "template")); ok {
				args := argsOf(item)
				read := false
				e.include(fr, ref, args, "variables", func(tf frame, root *yaml.Node) {
					for _, k := range []string{"stages", "jobs", "steps", "extends"} {
						if v, _ := yamlx.Get(root, k); v != nil {
							e.gap(ReasonDynamicStructure) // not a variables template: its content is not expanded here
							return
						}
					}
					read = true
					openIfDynamic(scope, root)
					e.each(tf, root, "variables", func(_, vars *yaml.Node, seg string) { e.variables(tf, vars, scope, conditional || seg != "") })
				})
				scope.open = scope.open || !read
				continue
			}
			scope.open = true // an item of another shape (an expression such as ${{ item }}): its names are unknown
		}
	default:
		if !e.mapping(n) { // an expression where definitions must be: never clean
			scope.open = true
		}
	}
}

// mapping reports whether n can be read as a mapping (absent or null is an empty one). Any
// other shape, such as an expression for task inputs, variables or template arguments
// (`inputs: ${{ parameters.x }}`), is DynamicStructure: what it holds is not modeled.
func (e *expander) mapping(n *yaml.Node) bool {
	if n == nil || n.Kind == yaml.MappingNode || n.Kind == yaml.ScalarNode && n.Tag == "!!null" {
		return true
	}
	e.gap(ReasonDynamicStructure)
	return false
}

func scalarOrNil(n *yaml.Node) *yaml.Node {
	if n != nil && n.Kind == yaml.ScalarNode {
		return n
	}
	return nil
}

// openIfDynamic marks a scope open when its mapping has keys given by an expression
// (`${{ insert }}: ${{ parameters.x }}`): they may define variables.
func openIfDynamic(scope *Scope, m *yaml.Node) {
	if _, dynamic := yamlx.Entries(m); dynamic {
		scope.open = true
	}
}

// argsOf returns the template arguments of an item: its `parameters:` mapping, with the
// `parameters:` mappings under ${{ if }} keys around it kept as conditional branches of one
// mapping (bind reads them as alternatives).
func argsOf(item *yaml.Node) *yaml.Node {
	entries, _ := yamlx.Entries(item)
	direct, _ := yamlx.Get(item, "parameters")
	var conds []yamlx.Entry
	for _, en := range entries {
		if en.Key.Value == "parameters" && en.Cond != nil {
			conds = append(conds, en)
		}
	}
	if len(conds) == 0 {
		return direct
	}
	out := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	if direct != nil {
		if direct.Kind != yaml.MappingNode {
			return direct // an expression: bind reports it
		}
		out.Content = append(out.Content, direct.Content...)
	}
	for _, en := range conds {
		out.Content = append(out.Content, en.Cond, en.Value)
	}
	return out
}
