package model

import (
	"cmp"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/cescomar/adotaint/internal/yamlx"
)

// expander models one entry point (one inclusion context at a time).
type expander struct {
	b     *Builder
	ctx   *Context
	gaps  map[Gap]bool
	files map[string]bool
	// What the limits count: ordinary content, and lists passed to templates that are not read
	// (frame.unread) apart, so scanning these never costs what is scanned without them.
	spent, unread counts
	stack         []string            // files being expanded, for cycles and depth
	kinds         map[*Binding]string // listKind of each list read
	unreadArgs    bool                // EntryCoverage.UnreadArguments
	legJobs       map[*Job][]*Job     // the jobs of the second and later matrix legs
	legSteps      int                 // step copies added for them (maxLegSteps)
	conds         []*Conditional
}

type counts struct {
	files      int64 // templates first read
	inclusions int64
	insertions int64 // lists expanded from a parameter (spend)
}

func (e *expander) counts(fr frame) *counts {
	if fr.unread {
		return &e.unread
	}
	return &e.spent
}

// frame is what a list is expanded with.
type frame struct {
	file   *yamlx.File
	params map[string]*Binding
	loops  map[string]*Binding // ${{ each x in parameters.list }}: x (lower case) -> the bound list, nil when unknown
	scope  *Scope
	pooled bool // an enclosing pipeline or stage sets `pool:` unconditionally
	// inherit: `pool:` values of the enclosing pipeline and stages that a job without its own
	// unconditional pool may run on; recorded only when such a job exists (SPEC §9).
	inherit []Setting
	job     *Job // the job whose steps this frame expands
	unread  bool // inside a list passed to a template that was not read (passed)
}

func (fr frame) with(file *yamlx.File, params map[string]*Binding) frame {
	return frame{file: file, params: params, loops: fr.loops, scope: fr.scope, pooled: fr.pooled, inherit: fr.inherit, job: fr.job, unread: fr.unread}
}

// in returns the frame a bound value is read with: the names visible where it was written.
func (fr frame) in(b *Binding) frame {
	fr = fr.with(b.File, b.Params)
	fr.loops = b.Loops
	return fr
}

// at returns the frame and structural path prefix an entry of a mapping is read with: the
// mapping's, or those of the binding a copied pair physically is in (SPEC §6.3).
func (fr frame) at(en yamlx.Entry, prefix string) (frame, string) {
	if en.File == nil {
		return fr, prefix
	}
	return fr.with(en.File, fr.params), en.Path + "."
}

// entries is yamlx.Entries with the pairs `${{ each }}` copies from a parameter (copied). A key
// set unconditionally more than once (written and copied, or by two copies) keeps every value:
// each copied one is an alternative, conditional on its `each` key, so neither the written
// value nor the copied one is dropped (SPEC §6.3).
func (e *expander) entries(fr frame, m *yaml.Node) ([]yamlx.Entry, *yaml.Node) {
	return e.entriesOf(fr, m, false)
}

// entriesOf is entries; with forward (template arguments), `${{ each v in parameters }}`
// forwards the parameters of fr's file (forwarded), with the same collision rule.
func (e *expander) entriesOf(fr frame, m *yaml.Node, forward bool) ([]yamlx.Entry, *yaml.Node) {
	var eachOf map[*yaml.Node]*yaml.Node // copied key -> the each key that copied it
	entries, dynamic := yamlx.EntriesWith(m, func(key, value, cond *yaml.Node) ([]yamlx.Entry, *yaml.Node, bool) {
		pairs, d, ok := e.copied(fr.params, key, value, cond)
		if !ok && forward {
			pairs, ok = forwarded(fr.file, fr.params, key, value, cond)
		}
		for _, p := range pairs {
			if eachOf == nil {
				eachOf = map[*yaml.Node]*yaml.Node{}
			}
			eachOf[p.Key] = key
		}
		return pairs, d, ok
	})
	if eachOf == nil {
		return entries, dynamic
	}
	set := map[string]int{}
	for _, en := range entries {
		if en.Cond == nil {
			set[strings.ToLower(en.Key.Value)]++
		}
	}
	for i, en := range entries {
		if eachOf[en.Key] != nil && en.Cond == nil && set[strings.ToLower(en.Key.Value)] > 1 {
			entries[i].Cond = eachOf[en.Key]
		}
	}
	return entries, dynamic
}

// forwarded expands `${{ each v in parameters }}: {${{ v.key }}: ${{ v.value }}}` among the
// template arguments written in file f: for every parameter f declares, and every argument its
// caller bound (params; a template without declarations receives whatever it is passed), the
// argument `name: ${{ parameters.name }}`, so the callee binds exactly what explicit forwarding
// binds (SPEC §6.3). An `${{ if }}` around the pair built from eq, ne, and, or, not, in, notIn
// over v.key and literals drops the names it rejects; any other filter makes every argument
// conditional on it. ok is false for any other shape.
func forwarded(f *yamlx.File, params map[string]*Binding, key, value, cond *yaml.Node) (entries []yamlx.Entry, ok bool) {
	loop := eachOverParams.FindStringSubmatch(key.Value)
	if loop == nil {
		return nil, false
	}
	filter, ok := pairOf(loop[1], value)
	if !ok {
		return nil, false
	}
	var names []string
	declarations(f, func(name string, _ *yaml.Node, _ string) { names = append(names, name) })
	for _, name := range slices.Sorted(maps.Keys(params)) { // lower case; includes a template's open bag
		if !slices.ContainsFunc(names, func(n string) bool { return strings.EqualFold(n, name) }) {
			names = append(names, name)
		}
	}
	for _, name := range names {
		c := cond
		if b := params[strings.ToLower(name)]; b != nil && b.Optional && c == nil {
			c = key // absent in some branches: the callee's own default stays possible
		}
		if filter != nil {
			keep, known := keyFilter(ifKey.FindStringSubmatch(filter.Value)[1], loop[1], name)
			if known && !keep {
				continue
			}
			if !known {
				c = filter
			}
		}
		entries = append(entries, yamlx.Entry{
			Key: &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: name},
			// Where the pair is written, for the order of the arguments (passed).
			Value: &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "${{ parameters." + name + " }}", Line: key.Line, Column: key.Column},
			Cond:  c,
		})
	}
	return entries, true
}

var filterToken = regexp.MustCompile(`^\s*('(?:[^']|'')*'|[A-Za-z_][A-Za-z0-9_.]*|[(),])`)

// keyFilter evaluates cond, an `${{ if }}` condition over v.key, for one parameter name: eq,
// ne, and, or, not, in and notIn over v.key and quoted literals (compared ignoring case, as
// Azure expressions do). known is false for anything else.
func keyFilter(cond, v, name string) (keep, known bool) {
	var toks []string
	for rest := cond; strings.TrimSpace(rest) != ""; {
		m := filterToken.FindStringSubmatch(rest)
		if m == nil {
			return false, false
		}
		toks, rest = append(toks, m[1]), rest[len(m[0]):]
	}
	i := 0
	var eval func() (any, bool)
	eval = func() (any, bool) {
		if i >= len(toks) {
			return nil, false
		}
		t := toks[i]
		i++
		switch {
		case t[0] == '\'':
			return strings.ReplaceAll(t[1:len(t)-1], "''", "'"), true
		case strings.EqualFold(t, v+".key"):
			return name, true
		case i >= len(toks) || toks[i] != "(":
			return nil, false
		}
		i++
		var args []any
		for i < len(toks) && toks[i] != ")" {
			if len(args) > 0 {
				if toks[i] != "," {
					return nil, false
				}
				i++
			}
			a, ok := eval()
			if !ok {
				return nil, false
			}
			args = append(args, a)
		}
		if i >= len(toks) {
			return nil, false
		}
		i++
		return apply(strings.ToLower(t), args)
	}
	r, ok := eval()
	keep, known = r.(bool)
	if !ok || !known || i != len(toks) {
		return false, false
	}
	return keep, true
}

// apply evaluates a function of keyFilter: eq, ne, in and notIn compare operands of one type
// (strings ignoring case, or booleans); and, or and not take booleans. Mixed types are unknown.
func apply(fn string, args []any) (any, bool) {
	var strs []string
	var bools []bool
	for _, a := range args {
		switch a := a.(type) {
		case string:
			strs = append(strs, a)
		case bool:
			bools = append(bools, a)
		}
	}
	same := func(a, b any) bool {
		if s, ok := a.(string); ok {
			return strings.EqualFold(s, b.(string))
		}
		return a == b
	}
	homogeneous := len(strs) == len(args) || len(bools) == len(args)
	switch {
	case (fn == "eq" || fn == "ne") && len(args) == 2 && homogeneous:
		return same(args[0], args[1]) == (fn == "eq"), true
	case (fn == "in" || fn == "notin") && len(args) >= 2 && homogeneous:
		found := slices.ContainsFunc(args[1:], func(a any) bool { return same(args[0], a) })
		return found == (fn == "in"), true
	case fn == "and" && len(bools) >= 2 && len(bools) == len(args):
		return !slices.Contains(bools, false), true
	case fn == "or" && len(bools) >= 2 && len(bools) == len(args):
		return slices.Contains(bools, true), true
	case fn == "not" && len(bools) == 1 && len(args) == 1:
		return !bools[0], true
	}
	return nil, false
}

// copiedKeys records DynamicStructure at every one of keys an `${{ each }}` copy supplies to m,
// where it is written: the model reads these keys as written in m (template, deployment,
// extends, ...), so a copied one would be dropped without a trace. Names are compared ignoring
// case: a copy is never trusted to differ from them by case alone.
func (e *expander) copiedKeys(fr frame, m *yaml.Node, keys ...string) {
	entries, _ := e.entries(fr, m)
	for _, en := range entries {
		if en.File != nil && slices.ContainsFunc(keys, func(k string) bool { return strings.EqualFold(k, en.Key.Value) }) {
			e.gap(ReasonDynamicStructure, en.File, en.Key)
		}
	}
}

// copied expands `${{ each v in parameters.x }}: {${{ v.key }}: ${{ v.value }}}` (the pair
// possibly under one `${{ if }}` that reads only v.key, kept as the pairs' conditional): the
// pairs of every literal mapping x may hold, where they are written. They are unconditional
// when x has one value whatever the conditions, else conditional on the each key. ok is false
// for any other shape. dynamic is the each key when x is unbound, too deep, or a value that is
// not a literal mapping (that value is also a gap where it is written).
func (e *expander) copied(params map[string]*Binding, key, value, cond *yaml.Node) (entries []yamlx.Entry, dynamic *yaml.Node, ok bool) {
	param, filter := copyOf(key, value)
	if param == "" {
		return nil, nil, false
	}
	bs, tooDeep, unbound := resolveAll(params[strings.ToLower(param)])
	if tooDeep || unbound {
		dynamic = key
	}
	switch {
	case filter != nil:
		cond = filter
	case !sole(params[strings.ToLower(param)]):
		cond = key
	}
	for _, b := range bs {
		if b.File == e.ctx.File && strings.HasPrefix(b.Path, "parameters[") {
			e.unreadArgs = true // the default of a runtime parameter: whoever queues may write other pairs
		}
		switch {
		case b.Node.Kind == yaml.ScalarNode && b.Node.Tag == "!!null":
		case b.Node.Kind != yaml.MappingNode || hasExpression(b.Node):
			// ponytail: a template expression in the copied value would be read with this
			// template's parameters, not the caller's; copy it once Entry carries the caller's.
			e.gap(ReasonDynamicStructure, b.File, b.Node)
			dynamic = key
		default:
			for i := 0; i+1 < len(b.Node.Content); i += 2 {
				entries = append(entries, yamlx.Entry{Key: b.Node.Content[i], Value: b.Node.Content[i+1], Cond: cond, File: b.File, Path: b.Path})
			}
		}
	}
	return entries, dynamic, true
}

// copyOf matches the shape copied expands: the parameter's name ("" for another shape) and
// the `${{ if }}` around the pair, if any.
func copyOf(key, value *yaml.Node) (param string, filter *yaml.Node) {
	loop := eachOverParam.FindStringSubmatch(key.Value)
	if loop == nil {
		return "", nil
	}
	filter, ok := pairOf(loop[1], value)
	if !ok {
		return "", nil
	}
	return loop[2], filter
}

// pairOf matches the body of an `${{ each v in ... }}` copy: exactly `${{ v.key }}:
// ${{ v.value }}`, possibly under one `${{ if }}` (filter) that reads only v.key.
func pairOf(loopVar string, value *yaml.Node) (filter *yaml.Node, ok bool) {
	if value.Kind != yaml.MappingNode || len(value.Content) != 2 {
		return nil, false
	}
	k, v := value.Content[0], value.Content[1]
	if c := ifKey.FindStringSubmatch(k.Value); c != nil && v.Kind == yaml.MappingNode && len(v.Content) == 2 {
		// Only functions, quoted literals and v.key may remain in the condition.
		rest := strings.ReplaceAll(quotedLiteral.ReplaceAllString(strings.ToLower(c[1]), ""), strings.ToLower(loopVar)+".key", "")
		if strings.Trim(functionName.ReplaceAllString(rest, "("), " \t(),") != "" {
			return nil, false
		}
		filter, k, v = k, v.Content[0], v.Content[1]
	}
	if !exprIs(k.Value, loopVar+".key") || v.Kind != yaml.ScalarNode || !exprIs(v.Value, loopVar+".value") {
		return nil, false
	}
	return filter, true
}

// exprIs reports whether s is exactly `${{ want }}` (property names are case-insensitive).
func exprIs(s, want string) bool {
	inner, ok := strings.CutPrefix(strings.TrimSpace(s), "${{")
	inner, closed := strings.CutSuffix(inner, "}}")
	return ok && closed && strings.EqualFold(strings.TrimSpace(inner), want)
}

// hasExpression reports whether a key or scalar under n holds a template expression.
func hasExpression(n *yaml.Node) bool {
	return strings.Contains(n.Value, "${{") || slices.ContainsFunc(n.Content, hasExpression)
}

// sole reports whether b is one value whatever the conditions: no caller along its forwarding
// chain passes alternatives, or the only value, under `${{ if }}`.
func sole(b *Binding) bool {
	for range maxForwarding + 1 {
		if b == nil || b.Optional || len(b.Alts) > 0 {
			return false
		}
		v, ok := yamlx.Scalar(b.Node)
		m := parameterRef.FindStringSubmatch(strings.TrimSpace(v))
		if !ok || m == nil {
			return true
		}
		b = b.Params[strings.ToLower(m[1])]
	}
	return false
}

// gap records reason at node n of file f: where the model stops (SPEC §7.2).
func (e *expander) gap(reason string, f *yamlx.File, n *yaml.Node) {
	e.gaps[GapAt(f, n, reason)] = true
}

func (e *expander) useFile(f *yamlx.File) {
	e.files[f.Path] = true
	if f.Duplicate != nil {
		e.gap(ReasonDuplicateKey, f, f.Duplicate)
	}
}

// pipeline models the entry file: parameters (their defaults: values chosen at queue time
// are not known), variables, then extends or stages/jobs/steps. It reports whether the file
// has an extends or a stages, jobs or steps key (in any conditional branch).
func (e *expander) pipeline(f *yamlx.File) bool {
	scope := newScope(nil)
	e.ctx.Variables = scope
	fr := frame{file: f, scope: scope}
	fr.params = e.bind(fr, f, nil, "")
	e.openIfDynamic(fr, scope, f.Root)
	e.each(fr, f.Root, "variables", "", func(vf frame, en yamlx.Entry, _ string) { e.variables(vf, en.Value, scope, en.Cond != nil) })
	e.copiedKeys(fr, f.Root, "trigger", "pr", "schedules", "resources", "name")
	ext := e.pipelineRoot(fr, f.Root)
	fr = fr.enclosing(e.settings(fr, f.Root, false)) // a pool next to extends applies to the template's jobs
	if ext != nil {
		e.extends(fr, ext)
		return true
	}
	return e.body(fr, f.Root, "")
}

// body expands stages, jobs or steps of a pipeline or extends template, in every conditional
// branch (a branch may choose stages and another jobs), with fr the frame enclosing what the
// root contains (its pools applied). A steps body is one implicit job. It reports whether m
// has any of those keys.
func (e *expander) body(fr frame, m *yaml.Node, prefix string) (found bool) {
	job := &Job{} // a steps body is one implicit job, whichever branch chooses it
	for _, kind := range []string{"stages", "jobs", "steps"} {
		if e.each(fr, m, kind, prefix, func(inner frame, en yamlx.Entry, p string) {
			if kind == "steps" {
				e.runOn(job, fr.inherit...)
				if !fr.pooled {
					e.runOn(job, Setting{File: inner.file, Key: en.Key, Implicit: PoolDefault})
				}
				inner.job = job
			}
			e.list(inner, en.Value, kind, p)
		}) {
			found = true
		}
	}
	return found
}

// each calls f for every value of key in mapping m: the last unconditional one (a repeated key
// keeps its last value, SPEC §6.1) and every conditional branch, with the branch's `${{ if }}`
// as the innermost conditional. f gets the frame and the structural path prefix of the mapping
// holding the value: fr and base with the branch's segment ("if#0." ...), or, for a pair
// copied from a parameter, those of the binding it physically is in. A computed key is
// DynamicStructure.
func (e *expander) each(fr frame, m *yaml.Node, key, base string, f func(fr frame, en yamlx.Entry, prefix string)) (found bool) {
	if m != nil && m.Kind != yaml.MappingNode {
		// An expression (or another shape) where a mapping must be: `strategy: ${{ parameters.x }}`,
		// a hook or `on:` taken from a parameter. Its content is not modeled: never clean.
		e.gap(ReasonDynamicStructure, fr.file, m)
		return false
	}
	entries, dynamic := e.entries(fr, m)
	if dynamic != nil {
		e.gap(ReasonDynamicStructure, fr.file, dynamic)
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
		in, prefix := fr.at(en, base)
		if en.Cond == nil {
			f(in, en, prefix)
			continue
		}
		if en.File == nil {
			prefix += condSegment(m, en.Cond)
			in = in.hide(m, en.Key)
		}
		e.conds = append(e.conds, &Conditional{File: fr.file.Path, Line: en.Cond.Line})
		f(in, en, prefix)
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
	entries, _ := e.entries(fr, m)
	branches := map[*yaml.Node]bool{}
	for _, en := range entries {
		switch {
		case en.Key.Value == "pool":
			pools = append(pools, Setting{File: cmp.Or(en.File, fr.file), Key: en.Key, Value: en.Value, Cond: en.Cond})
			if en.Cond == nil {
				pooled = true
			} else {
				branches[en.Cond] = true
			}
		case en.Key.Value == "environment" && deployment:
			e.ctx.Environments = append(e.ctx.Environments, Setting{File: cmp.Or(en.File, fr.file), Key: en.Key, Value: en.Value})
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
	e.copiedKeys(fr, ext, "template", "parameters")
	ref, _ := yamlx.Get(ext, "template")
	if _, ok := yamlx.Scalar(ref); !ok {
		e.gap(ReasonDynamicStructure, fr.file, cmp.Or(ref, ext))
		return
	}
	e.include(fr, ref, ext, "extends", func(tf frame, root *yaml.Node) {
		e.openIfDynamic(tf, tf.scope, root)
		e.each(tf, root, "variables", "", func(vf frame, en yamlx.Entry, _ string) { e.variables(vf, en.Value, tf.scope, en.Cond != nil) })
		next := e.pipelineRoot(tf, root)
		in := tf.enclosing(e.settings(tf, root, false))
		e.body(in, root, "") // a body next to extends (a gap) is still read: its findings are kept
		if next != nil {
			// The template it extends defines its variables in a level of its own: they shadow
			// this level's for that template only, not for the body kept here nor for this
			// level's compile-time references (scopes are read after expansion).
			in.scope = newScope(tf.scope)
			e.ctx.Variables = in.scope
			e.extends(in, next)
		}
	})
}

// pipelineRoot collects pipeline resource aliases and returns the last `extends:` written
// in the entry file or an extends template. It records DynamicStructure at every other `extends` key (under
// `${{ if }}` or `${{ insert }}`, or copied by `${{ each }}`: which template runs is not
// modeled; it never replaces the written one) and, when m extends, at every `stages`, `jobs`
// or `steps` key next to it (not run as written).
func (e *expander) pipelineRoot(fr frame, m *yaml.Node) *yaml.Node {
	res, _ := yamlx.Get(m, "resources")
	if list, _ := yamlx.Get(res, "pipelines"); list != nil {
		for _, item := range list.Content {
			alias, _ := yamlx.Get(item, "pipeline")
			if name, ok := yamlx.Scalar(alias); ok {
				e.ctx.Pipelines = append(e.ctx.Pipelines, name)
			}
		}
	}
	ext, _ := yamlx.Get(m, "extends")
	entries, _ := e.entries(fr, m)
	for _, en := range entries {
		switch {
		case en.File != nil && strings.EqualFold(en.Key.Value, "extends"):
			e.gap(ReasonDynamicStructure, en.File, en.Key)
		case en.File == nil && en.Key.Value == "extends" && !slices.Contains(m.Content, en.Key):
			e.gap(ReasonDynamicStructure, fr.file, en.Key)
		}
	}
	if ext == nil {
		return nil
	}
	for _, en := range entries {
		if en.Key.Value == "stages" || en.Key.Value == "jobs" || en.Key.Value == "steps" {
			e.gap(ReasonDynamicStructure, cmp.Or(en.File, fr.file), en.Key)
		}
	}
	return ext
}

// include reads a template, binds its parameters to the arguments of item and calls expand
// with the template's frame. ref is the scalar `template:` value, where every gap of the
// inclusion is located; argsPath is the structural path, in the caller's file, of item.
func (e *expander) include(fr frame, ref *yaml.Node, item *yaml.Node, argsPath string, expand func(frame, *yaml.Node)) {
	target, alias, reason := e.b.resolveTemplate(relPath(fr.file), fr.file.Repo, ref.Value)
	if reason != "" {
		e.gap(reason, fr.file, ref)
		e.passed(fr, ref, item, argsPath)
		return
	}
	key := alias + "\x00" + target
	switch {
	case slices.Contains(e.stack, key):
		e.gap(ReasonTemplateCycle, fr.file, ref)
		return
	case int64(len(e.stack)) > e.b.limits.NestingDepth:
		e.gap(ReasonLimitDepth, fr.file, ref)
		return
	}
	n := e.counts(fr)
	n.inclusions++
	if n.inclusions > e.b.limits.InclusionsPerEntryPoint {
		e.gap(ReasonLimitInclusions, fr.file, ref)
		return
	}
	first := !e.files[display(target, alias)]
	if first && n.files+1 >= e.b.limits.FilesPerEntryPoint { // the entry file counts
		e.gap(ReasonLimitFileCount, fr.file, ref)
		return
	}
	tf, reason := e.b.load(target, alias)
	if reason == "" && (tf.Root == nil || tf.Root.Kind != yaml.MappingNode) {
		reason = yamlx.ReasonUnsupportedYaml
	}
	if reason != "" {
		e.gap(reason, fr.file, ref)
		e.passed(fr, ref, item, argsPath)
		return
	}
	e.useFile(tf)
	if first {
		n.files++
	}
	e.stack = append(e.stack, key)
	defer func() { e.stack = e.stack[:len(e.stack)-1] }()
	expand(frame{file: tf, scope: fr.scope, pooled: fr.pooled, inherit: fr.inherit, job: fr.job, unread: fr.unread, params: e.bind(fr, tf, item, argsPath)}, tf.Root)
}

// passed expands the stages, jobs and steps lists among the arguments of a template that was
// not read (SPEC §6.4): what the template does with them is unknown, but their text is here.
// It may add variables (the scope is open) and pools (a job without one runs on an unknown
// pool). The gap of the inclusion stays: the template's own content is never clean.
func (e *expander) passed(fr frame, ref, item *yaml.Node, argsPath string) {
	if int64(len(e.stack)) > e.b.limits.NestingDepth {
		e.gap(ReasonLimitDepth, fr.file, ref)
		return
	}
	e.stack = append(e.stack, "") // counts for the depth, never a cycle
	defer func() { e.stack = e.stack[:len(e.stack)-1] }()
	type passedList struct {
		name string
		at   *yaml.Node // the argument
		list *Binding
	}
	var args []passedList
	for name, b := range e.bind(fr, &yamlx.File{}, item, argsPath) { // no declarations: every argument is bound
		own := *b
		own.Alts = nil
		for _, value := range append([]*Binding{&own}, b.Alts...) {
			lists, _ := ResolveAll(value)
			for _, list := range lists {
				args = append(args, passedList{name, value.Node, list})
			}
		}
	}
	position := func(a, b *yaml.Node) int {
		return cmp.Or(cmp.Compare(a.Line, b.Line), cmp.Compare(a.Column, b.Column))
	}
	slices.SortFunc(args, func(a, b passedList) int { // as written; forwarded names have no position
		return cmp.Or(position(a.at, b.at), position(a.list.Node, b.list.Node), strings.Compare(a.name, b.name), strings.Compare(a.list.File.Path, b.list.File.Path))
	})
	inherit := fr.inherit
	fr.scope = newScope(fr.scope)
	fr.scope.open = true
	fr.pooled, fr.unread = false, true
	for _, arg := range args {
		in := fr.in(arg.list)
		kind := e.listKind(in, arg.list)
		if kind == "template" {
			kind = ""
			for _, k := range []string{"stages", "jobs", "steps"} {
				if strings.HasSuffix(strings.ToLower(arg.name), k) {
					kind = k
				}
			}
		}
		if kind == "" {
			continue // data, or a list nothing here tells the kind of
		}
		if !e.spend(fr, ref) {
			return
		}
		if kind == "steps" && in.job == nil {
			in.job = &Job{}
			e.runOn(in.job, inherit...)
			e.runOn(in.job, Setting{File: fr.file, Key: ref, Implicit: PoolUnknown})
		}
		e.list(in, arg.list.Node, kind, arg.list.Path+".")
	}
}

// spend counts one more list expanded from a parameter, against the limit of template
// inclusions: a list inserted twice by each template that forwards it doubles at every level.
func (e *expander) spend(fr frame, at *yaml.Node) bool {
	n := e.counts(fr)
	n.insertions++
	if n.insertions > e.b.limits.InclusionsPerEntryPoint {
		e.gap(ReasonLimitInclusions, fr.file, at)
		return false
	}
	return true
}

// listKind tells whether the list b, read with frame fr, holds stages, jobs or steps: by the
// first item that says so (in conditional blocks and inserted lists too). "template" when its
// items only include templates, "" for anything else.
func (e *expander) listKind(fr frame, b *Binding) string {
	kind, known := e.kinds[b]
	if !known {
		kind = e.kindOf(fr, b.Node)
		if e.kinds == nil {
			e.kinds = map[*Binding]string{}
		}
		e.kinds[b] = kind
	}
	return kind
}

// kindOf is listKind of a list, or of an insertion standing for one, written in fr's file.
func (e *expander) kindOf(fr frame, n *yaml.Node) (kind string) {
	if m := insertion.FindStringSubmatch(n.Value); m != nil {
		lists, _ := inserted(fr, n, m[1])
		for _, b := range lists {
			if k := e.listKind(fr.in(b), b); k != "" && k != "template" {
				return k
			} else if k != "" {
				kind = k
			}
		}
	}
	if n.Kind != yaml.SequenceNode {
		return kind
	}
	for _, item := range n.Content {
		k := ""
		if item.Kind == yaml.MappingNode {
			k = e.itemKind(fr, item)
		} else {
			k = e.kindOf(fr, item)
		}
		if k != "" && k != "template" {
			return k
		}
		kind = cmp.Or(kind, k)
	}
	return kind
}

// itemKind is kindOf for a list item, or for a mapping under one of its `${{ }}` keys: by the
// first key that says so, a pair copied from a parameter (copied) included.
func (e *expander) itemKind(fr frame, m *yaml.Node) (kind string) {
	for i := 0; i+1 < len(m.Content); i += 2 {
		key, value, k := m.Content[i], m.Content[i+1], ""
		switch {
		case key.Value == "stage":
			return "stages"
		case key.Value == "job" || key.Value == "deployment":
			return "jobs"
		case slices.Contains(stepKinds, key.Value):
			return "steps"
		case key.Value == "template":
			k = "template"
		case !strings.HasPrefix(key.Value, "${{"):
		case value.Kind != yaml.MappingNode:
			k = e.kindOf(fr.loop(key.Value), value)
		default:
			param, _ := copyOf(key, value)
			if param == "" {
				k = e.itemKind(fr.loop(key.Value), value)
				break
			}
			copied, _ := ResolveAll(fr.params[strings.ToLower(param)])
			for _, b := range copied {
				// Only a literal mapping is copied; following the others would multiply at each level.
				if b.Node.Kind == yaml.MappingNode && !hasExpression(b.Node) && (k == "" || k == "template") {
					k = cmp.Or(e.itemKind(fr.in(b), b.Node), k)
				}
			}
		}
		if k != "" && k != "template" {
			return k
		}
		kind = cmp.Or(kind, k)
	}
	return kind
}

// bind maps a file's parameters to the arguments of item (the template list item, `extends`
// or variables template holding `template:`; nil for an entry point), or to their defaults.
// Names are case-insensitive (keys are lower case), as expressions read them. A template
// without declarations, or with the legacy mapping form, also receives every other argument
// written (an open bag); typed declarations reject other arguments, so none are bound.
func (e *expander) bind(caller frame, tf *yamlx.File, item *yaml.Node, argsPath string) map[string]*Binding {
	out := map[string]*Binding{}
	args, unknown := argsOf(item)
	if unknown != nil {
		e.gap(ReasonDynamicStructure, caller.file, unknown) // an item-level key that may pass arguments
	}
	if !e.mapping(caller.file, args) {
		e.unreadArgs = true
		return out // arguments from an expression: none are known
	}
	entries, dynamic := e.entriesOf(caller, args, true)
	if dynamic != nil {
		e.gap(ReasonDynamicStructure, caller.file, dynamic) // `${{ insert }}: ${{ parameters.x }}` among the arguments: any may be overridden
	}
	e.unreadArgs = e.unreadArgs || unknown != nil || dynamic != nil
	declare := func(name string, def *yaml.Node, defPath string, open bool) {
		var main *Binding
		var alts []*Binding
		for _, en := range entries {
			if !strings.EqualFold(en.Key.Value, name) {
				continue
			}
			b := &Binding{File: caller.file, Node: en.Value, Path: argsPath + ".parameters[" + en.Key.Value + "]", Params: caller.params, Loops: caller.loops}
			if en.File != nil { // copied from a parameter by `${{ each }}`: where it is written
				b.File, b.Path = en.File, en.Path+"."+en.Key.Value
			}
			if en.Cond == nil {
				main = b // a repeated key keeps its last value
			} else {
				b.Loops = caller.hide(args, en.Key).loops
				alts = append(alts, b)
			}
		}
		// Values are visited alternatives first, then the binding (ResolveAll): keep the written
		// order, the default last, so earlier findings keep their occurrences.
		exhaustive := main == nil && len(alts) > 0 && supplies(item, name, true)
		if main == nil && def != nil {
			if exhaustive { // every execution passes name: the default is never used
				main, alts = alts[len(alts)-1], alts[:len(alts)-1]
			} else {
				main = &Binding{File: tf, Node: def, Path: defPath}
			}
		}
		optional := false
		if main == nil && len(alts) > 0 {
			main, alts, optional = alts[0], alts[1:], open && !exhaustive
		}
		if main != nil {
			main.Alts, main.Optional = alts, optional
			out[strings.ToLower(name)] = main
		}
	}
	decl, _ := yamlx.Get(tf.Root, "parameters")
	open := decl == nil || decl.Kind == yaml.MappingNode
	declarations(tf, func(name string, def *yaml.Node, defPath string) { declare(name, def, defPath, false) })
	for _, en := range entries {
		if open && out[strings.ToLower(en.Key.Value)] == nil {
			declare(en.Key.Value, nil, "", true)
		}
	}
	return out
}

// supplies is a sufficient syntactic proof that every execution passes argument name (compared
// case-insensitively) in m: with item, a template item whose last `parameters:` mapping (SPEC
// §6.1) holds the arguments, else the arguments. A key written unconditionally passes it, or an
// `${{ if }}`/`${{ elseif }}`/`${{ else }}` chain of m's own adjacent keys, ended by
// `${{ else }}`, whose every branch passes it (a null or expression branch does not). Names
// supplied by `${{ insert }}`, an `${{ each }}` copy or forwarding, or a computed key never count.
func supplies(m *yaml.Node, name string, item bool) bool {
	if m == nil || m.Kind != yaml.MappingNode {
		return false
	}
	last := lastParameters(m)
	all := false // every branch of the current chain so far passes name
	for i := 0; i+1 < len(m.Content); i += 2 {
		k, v := m.Content[i], m.Content[i+1]
		c := conditionalKey.FindStringSubmatch(k.Value)
		switch {
		case c == nil && item && i == last && supplies(v, name, false),
			c == nil && !item && strings.EqualFold(k.Value, name):
			return true
		case c == nil || c[1] == "each":
			all = false // any other key ends a chain, as in chains
		case c[1] == "if":
			all = supplies(v, name, item)
		case c[1] == "elseif":
			all = all && supplies(v, name, item)
		default: // else
			if all && supplies(v, name, item) {
				return true
			}
			all = false
		}
	}
	return false
}

// declarations calls f for every parameter file f declares, with its default and the
// default's structural path.
func declarations(file *yamlx.File, f func(name string, def *yaml.Node, defPath string)) {
	decl, _ := yamlx.Get(file.Root, "parameters")
	if decl == nil {
		return
	}
	switch decl.Kind {
	case yaml.SequenceNode: // - name: x, type: t, default: d
		for _, p := range decl.Content {
			name, _ := yamlx.Scalar(firstValue(p, "name"))
			def, _ := yamlx.Get(p, "default")
			f(name, def, "parameters["+name+"].default")
		}
	case yaml.MappingNode: // legacy form: name: default
		for i := 0; i+1 < len(decl.Content); i += 2 {
			name := decl.Content[i].Value
			f(name, decl.Content[i+1], "parameters["+name+"]")
		}
	}
}

func firstValue(m *yaml.Node, key string) *yaml.Node {
	v, _ := yamlx.Get(m, key)
	return v
}

var (
	insertion      = regexp.MustCompile(`^\$\{\{\s*(?:parameters\.)?([A-Za-z0-9_]+)\s*\}\}$`)
	conditionalKey = regexp.MustCompile(`^\$\{\{\s*(if|elseif|else|each)\b`)
	eachOverParam  = regexp.MustCompile(`^\$\{\{\s*each\s+([A-Za-z0-9_]+)\s+in\s+parameters\.([A-Za-z0-9_]+)\s*\}\}$`)
	eachOverParams = regexp.MustCompile(`^\$\{\{\s*each\s+([A-Za-z0-9_]+)\s+in\s+parameters\s*\}\}$`)
	eachVariable   = regexp.MustCompile(`^\$\{\{\s*each\s+([A-Za-z0-9_]+)\s+in\b`)
	identifier     = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	ifKey          = regexp.MustCompile(`^\$\{\{\s*if\s(.*)\}\}$`)
	insertKey      = regexp.MustCompile(`^\$\{\{\s*insert\b`)
	quotedLiteral  = regexp.MustCompile(`'(?:[^']|'')*'`)
	functionName   = regexp.MustCompile(`[a-z]+\s*\(`)
)

// loop returns the frame the body under a `${{ }}` key is read with: for an `${{ each x in
// ... }}`, x stands for the whole list, whichever a caller passes (so the body is read once),
// and is unknown when the list is not a parameter.
func (fr frame) loop(key string) frame {
	x := eachVariable.FindStringSubmatch(key)
	if x == nil {
		return fr
	}
	loops := map[string]*Binding{}
	maps.Copy(loops, fr.loops)
	loops[strings.ToLower(x[1])] = nil
	if m := eachOverParam.FindStringSubmatch(key); m != nil {
		loops[strings.ToLower(x[1])] = fr.params[strings.ToLower(m[2])]
	}
	fr.loops = loops
	return fr
}

// hide returns the frame for the value of key, which is under `${{ }}` keys of mapping m: the
// variable of an `${{ each }}` it is under is unknown there, never the one of an enclosing
// list. An `${{ each }}` next to it hides nothing.
func (fr frame) hide(m, key *yaml.Node) frame {
	if len(fr.loops) == 0 {
		return fr
	}
	var find func(m *yaml.Node) bool
	find = func(m *yaml.Node) bool {
		for i := 0; m.Kind == yaml.MappingNode && i+1 < len(m.Content); i += 2 {
			k := m.Content[i]
			if k == key {
				return true
			}
			if !strings.HasPrefix(k.Value, "${{") || !find(m.Content[i+1]) {
				continue
			}
			if x := eachVariable.FindStringSubmatch(k.Value); x != nil && fr.loops[strings.ToLower(x[1])] != nil {
				fr.loops = maps.Clone(fr.loops)
				fr.loops[strings.ToLower(x[1])] = nil
			}
			return true
		}
		return false
	}
	find(m)
	return fr
}

// inserted returns the lists an insertion of name (`${{ parameters.name }}` or a loop
// variable) may stand for; complete is false when some value is unknown.
func inserted(fr frame, item *yaml.Node, name string) (lists []*Binding, complete bool) {
	from := fr.loops
	if strings.Contains(item.Value, "parameters.") {
		from = fr.params
	}
	lists, tooDeep, unbound := resolveAll(from[strings.ToLower(name)])
	return lists, !tooDeep && !unbound
}

// list expands a stages, jobs or steps sequence. Item ids follow SPEC §10.2 and depend only
// on the physical list, never on the inclusion context.
func (e *expander) list(fr frame, seq *yaml.Node, kind, prefix string) {
	if seq.Kind != yaml.SequenceNode {
		e.insert(fr, seq, kind) // `stages: ${{ parameters.stages }}`, or a gap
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
		case item.Kind != yaml.MappingNode || len(item.Content) == 0:
			e.gap(ReasonDynamicStructure, fr.file, item)
		case len(item.Content) == 2 && strings.HasPrefix(item.Content[0].Value, "${{") && !copies(item):
			key := item.Content[0]
			m := conditionalKey.FindStringSubmatch(key.Value)
			if m == nil {
				e.gap(ReasonDynamicStructure, fr.file, key) // ${{ insert }} or another construct in a list
				continue
			}
			itemPath := prefix + kind + "[" + next(m[1]) + "]"
			e.conds = append(e.conds, &Conditional{File: fr.file.Path, Line: key.Line})
			e.list(fr.loop(key.Value), item.Content[1], kind, itemPath+".")
			e.conds = e.conds[:len(e.conds)-1]
		default:
			e.copiedKeys(fr, item, "template", "parameters", "deployment")
			nx := next
			if copies(item) {
				// A copied item's id never depends on the binding: `each#<n>`, as the block it is
				// written as (SPEC §10.2).
				id := next("each")
				nx = func(string) string { return id }
			}
			if ref, _ := yamlx.Get(item, "template"); ref != nil {
				itemPath := prefix + kind + "[" + next("template") + "]"
				if _, ok := yamlx.Scalar(ref); !ok {
					e.gap(ReasonDynamicStructure, fr.file, ref)
					continue
				}
				e.include(fr, ref, item, itemPath, func(tf frame, root *yaml.Node) {
					e.copiedKeys(tf, root, kind)
					if inner, _ := yamlx.Get(root, kind); inner != nil {
						e.list(tf, inner, kind, "")
					} else {
						e.gap(ReasonDynamicStructure, fr.file, ref) // not a template of this kind
					}
				})
				continue
			}
			switch kind {
			case "stages":
				e.stage(fr, item, prefix, nx)
			case "jobs":
				e.job(fr, item, prefix, nx)
			case "steps":
				e.step(fr, item, prefix, nx)
			}
		}
	}
}

// insert handles `- ${{ parameters.x }}` (a stepList, jobList or stageList, possibly
// forwarded through several templates), the same as the whole value of a stages, jobs or
// steps key, and `- ${{ x }}` for the variable of an enclosing
// `${{ each x in parameters.list }}`: the bound list is expanded where it physically lives.
func (e *expander) insert(fr frame, item *yaml.Node, kind string) {
	m := insertion.FindStringSubmatch(item.Value)
	if m == nil {
		e.gap(ReasonDynamicStructure, fr.file, item)
		return
	}
	bs, complete := inserted(fr, item, m[1])
	if !complete {
		e.gap(ReasonDynamicStructure, fr.file, item)
	}
	for _, b := range bs { // every list a caller may pass, also under ${{ if }}
		switch {
		case b.Node.Kind == yaml.SequenceNode:
			if !e.spend(fr, item) {
				return
			}
			e.list(fr.in(b), b.Node, kind, b.Path+".")
		case b.Node.Kind == yaml.ScalarNode && b.Node.Tag == "!!null":
		default:
			e.gap(ReasonDynamicStructure, b.File, b.Node)
		}
	}
}

// copies reports whether a list item is a mapping whose only key copies a parameter's pairs
// (copied): a step, job or stage, not a block of items.
func copies(item *yaml.Node) bool {
	param, _ := copyOf(item.Content[0], item.Content[1])
	return param != ""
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
	e.openIfDynamic(fr, scope, item)
	pools, pooled := e.settings(fr, item, false)
	e.each(fr, item, "variables", "", func(vf frame, en yamlx.Entry, _ string) { e.variables(vf, en.Value, scope, en.Cond != nil) })
	inner := fr.enclosing(pools, pooled)
	inner.scope = scope
	e.each(inner, item, "jobs", path+".", func(jf frame, en yamlx.Entry, p string) { e.list(jf, en.Value, "jobs", p) })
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
	e.each(fr, item, "variables", "", func(vf frame, en yamlx.Entry, _ string) { e.variables(vf, en.Value, scope, en.Cond != nil) })
	e.openIfDynamic(fr, scope, item)
	entries, _ := e.entries(fr, item)
	for _, en := range entries {
		if en.Key.Value != "strategy" {
			continue
		}
		// Each matrix leg defines variables; an expression may hold a matrix.
		inner, dynamic := e.entries(fr, en.Value)
		scope.open = scope.open || dynamic != nil || en.Value.Kind != yaml.MappingNode || slices.ContainsFunc(inner, func(s yamlx.Entry) bool { return s.Key.Value == "matrix" })
		if !deployment { // only an ordinary job can have a matrix
			e.matrix(fr.of(en), en, scope)
		}
	}
	jf := fr
	jf.scope = scope
	jf.pooled = pooled
	_, jobKey := yamlx.Get(item, key)
	implicit := PoolDefault
	if fr.unread {
		implicit = PoolUnknown // the template the job is passed to may set one
	}
	var implicitJob *Setting
	if !pooled {
		implicitJob = &Setting{File: fr.file, Key: jobKey, Implicit: implicit}
	}
	e.runSteps(jf, item, own, ownPooled, fr.inherit, implicitJob, path+".")
	if !deployment {
		return
	}
	// A deployment hook may set its own pool; without one it runs on the job's, or, when the
	// environment may hold VM resources, on those machines (unknown here). Strategies, hooks
	// and their steps may each sit under a conditional key.
	if mayTargetVMs(entries) {
		implicit = PoolUnknown
	}
	// A hook inherits the job's pools, and through them the stage's and pipeline's.
	jobPools := fr.enclosing(own, ownPooled).inherit
	hook := func(hf frame, h, hookKey *yaml.Node, hookPath string) {
		hookOwn, hookSet := e.settings(hf, h, false)
		var implicitHook *Setting
		if !hookSet && !pooled {
			implicitHook = &Setting{File: hf.file, Key: hookKey, Implicit: implicit}
		}
		e.runSteps(hf, h, hookOwn, hookSet, jobPools, implicitHook, hookPath) // each hook runs as a job of its own
	}
	e.each(jf, item, "strategy", path+".", func(sf frame, en yamlx.Entry, p string) {
		strategy := en.Value
		if strategy.Kind != yaml.MappingNode {
			e.gap(ReasonDynamicStructure, sf.file, strategy) // a strategy from an expression: its jobs are not modeled
			return
		}
		strategies, dynamic := e.entries(sf, strategy)
		if dynamic != nil {
			e.gap(ReasonDynamicStructure, sf.file, dynamic)
		}
		for _, st := range strategies {
			if !slices.Contains(strategyNames, st.Key.Value) {
				e.gap(ReasonDynamicStructure, cmp.Or(st.File, sf.file), st.Key) // not a deployment strategy: its text never reaches a path
				continue
			}
			stf, base := sf.at(st, p)
			if st.Cond != nil {
				stf = stf.hide(strategy, st.Key)
			}
			base += st.Key.Value + "."
			for _, h := range hooks {
				e.each(stf, st.Value, h, base, func(hf frame, en yamlx.Entry, hp string) { hook(hf, en.Value, en.Key, hp+h+".") })
			}
			e.each(stf, st.Value, "on", base, func(of frame, on yamlx.Entry, op string) {
				for _, outcome := range []string{"failure", "success"} {
					e.each(of, on.Value, outcome, op+"on.", func(hf frame, en yamlx.Entry, hp string) { hook(hf, en.Value, en.Key, hp+outcome+".") })
				}
			})
		}
	})
}

// matrix adds to scope the legs of a job's strategy: each leg is a job of its own, with its
// own variables. A name keeps the value it had before as another possible one. Legs with the
// same names and only literal values differ in nothing a rule reads: they are kept once. What
// cannot be read is one more leg, which may define any name; an execution that may have no
// matrix is one without variables.
func (e *expander) matrix(fr frame, strategy yamlx.Entry, scope *Scope) {
	kept, names := map[string]bool{}, map[string]string{} // names: one spelling, whatever the legs write
	add := func(unread bool, vars []*Variable) {
		leg := &Scope{parent: scope, vars: map[string]*Variable{}, compile: scope, unread: unread}
		ids := make([]string, len(vars))
		for i, v := range vars {
			ids[i] = strings.ToLower(v.Name)
			if names[ids[i]] == "" {
				names[ids[i]] = v.Name
				if before := scope.Lookup(v.Name); before != nil {
					names[ids[i]] = before.Name
				}
			}
			v.Name = names[ids[i]]
			leg.set(v, true)
			v.Scope = scope // its ${{ variables.X }} were read before the job had a matrix
			if v.Value != nil && (yamlx.IsExpression(v.Value.Value) || strings.Contains(v.Value.Value, "$(")) {
				ids[i] += fmt.Sprintf("=%p", v.Value)
			}
		}
		slices.Sort(ids)
		if id := fmt.Sprint(unread, ids); !kept[id] {
			kept[id] = true
			scope.legs = append(scope.legs, leg)
		}
	}
	found, absent := false, strategy.Cond != nil
	readLeg := func(lf frame, m *yaml.Node) bool {
		var all, always []*Variable
		entries, dynamic := e.entries(lf, m)
		for _, p := range entries {
			v := Variable{Name: p.Key.Value, File: cmp.Or(p.File, lf.file), Value: scalarOrNil(p.Value)}
			all = append(all, &v)
			if p.Cond == nil {
				same := v
				always = append(always, &same)
			}
		}
		add(dynamic != nil, all)
		if len(always) < len(all) { // in some executions the names in conditional branches are absent
			add(dynamic != nil, always)
		}
		return true
	}
	readMatrix := func(mf frame, m *yaml.Node) bool {
		legs, dynamic := e.entries(mf, m)
		read := dynamic == nil
		for _, leg := range legs {
			read = e.mappings(mf.of(leg), leg.Value, readLeg) && read
		}
		absent = absent || len(legs) == 0 && read
		return read
	}
	read := e.mappings(fr, strategy.Value, func(sf frame, m *yaml.Node) bool {
		entries, dynamic := e.entries(sf, m)
		read, always := dynamic == nil, false
		for _, s := range entries {
			if s.Key.Value == "matrix" {
				found, always = true, always || s.Cond == nil
				read = e.mappings(sf.of(s), s.Value, readMatrix) && read
			}
		}
		absent = absent || !always
		return read
	})
	if !read {
		add(true, nil)
	}
	if absent && (found || !read) {
		add(false, nil)
	}
}

// of returns the frame for the value of entry en: where it is written, when it was copied by
// an `${{ each }}`.
func (fr frame) of(en yamlx.Entry) frame {
	if en.File != nil {
		fr.file = en.File
	}
	return fr
}

// maxLegSteps bounds the copies of steps the legs of matrices add to an entry point.
const maxLegSteps = 100_000

// perLeg adds step s to the model once for each leg of its job's matrix: the first leg keeps
// the job, every other one is a job on the same pools.
func (e *expander) perLeg(s *Step, at frame) {
	legs := s.Scope.perLeg()
	if len(legs) == 0 {
		e.ctx.Steps = append(e.ctx.Steps, s)
		return
	}
	if left := maxLegSteps - e.legSteps; len(legs)-1 > left {
		e.gap(ReasonLimitInclusions, at.file, s.Node)
		legs = legs[:1+left]
	}
	e.legSteps += len(legs) - 1
	for i, leg := range legs {
		c := *s
		c.Scope = leg
		if i > 0 && s.Job != nil {
			if e.legJobs == nil {
				e.legJobs = map[*Job][]*Job{}
			}
			for len(e.legJobs[s.Job]) < i {
				j := &Job{Pools: slices.Clone(s.Job.Pools)}
				e.legJobs[s.Job] = append(e.legJobs[s.Job], j)
				e.ctx.Jobs = append(e.ctx.Jobs, j)
			}
			c.Job = e.legJobs[s.Job][i-1]
		}
		e.ctx.Steps = append(e.ctx.Steps, &c)
	}
}

// mappings calls do for every mapping n may stand for: n itself (an empty one for null) or,
// for `${{ parameters.x }}` or a loop variable, the values bound to it. It reports whether
// all of them are known and do accepted them.
func (e *expander) mappings(fr frame, n *yaml.Node, do func(frame, *yaml.Node) bool) bool {
	switch {
	case n.Kind == yaml.MappingNode:
		return do(fr, n)
	case n.Kind != yaml.ScalarNode:
		return false
	case n.Tag == "!!null":
		return do(fr, &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"})
	}
	m := insertion.FindStringSubmatch(strings.TrimSpace(n.Value))
	if m == nil {
		return false
	}
	bs, known := inserted(fr, n, m[1])
	for _, b := range bs {
		// A binding is never itself a plain reference: resolveAll followed those.
		known = (b.Node.Kind != yaml.ScalarNode || b.Node.Tag == "!!null") && e.mappings(fr.in(b), b.Node, do) && known
	}
	return known
}

// runSteps expands the steps of a job or deployment hook mapping m with frame jf. Each steps
// branch is a job of its own: it runs on m's pools except those in another branch of the same
// `${{ if }}`/`${{ elseif }}`/`${{ else }}` chain of m (a pool and steps chosen together),
// on the inherited pools unless m sets its own unconditionally, and on implicit when m has none.
func (e *expander) runSteps(jf frame, m *yaml.Node, own []Setting, ownSet bool, inherited []Setting, implicit *Setting, path string) {
	exclusive := chains(m)
	e.each(jf, m, "steps", path, func(sf frame, en yamlx.Entry, p string) {
		job := &Job{}
		for _, s := range own {
			if !exclusive(s.Cond, en.Cond) {
				e.runOn(job, s)
			}
		}
		if !ownSet {
			e.runOn(job, inherited...)
		}
		if implicit != nil {
			e.runOn(job, *implicit)
		}
		sf.job = job
		e.list(sf, en.Value, "steps", p)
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

// mayTargetVMs: some `environment:` among a job's entries (in any branch) is `env.resource`
// (resource type unknown here), an expression, or a mapping selecting a resource (resourceName
// or resourceId) that is a virtual machine or of unknown type.
func mayTargetVMs(entries []yamlx.Entry) bool {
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
var taskVersion = regexp.MustCompile(`^[0-9]+(?:\.[0-9]+\.[0-9]+)?$`)

func (e *expander) step(fr frame, item *yaml.Node, prefix string, next func(string) string) {
	entries, dynamic := e.entries(fr, item)
	if dynamic != nil {
		e.gap(ReasonDynamicStructure, fr.file, dynamic) // it may also say enabled: true
	}
	s := &Step{File: fr.file, Node: item, Entries: entries, Scope: fr.scope, Params: fr.params, TaskMajor: -1, Job: fr.job}
	for _, k := range stepKinds {
		if all := s.All(k); len(all) > 0 {
			s.Kind, s.Value = k, all[len(all)-1].Value
			break
		}
	}
	if s.Kind == "" {
		e.gap(ReasonDynamicStructure, fr.file, item)
		return
	}
	s.Path = prefix + "steps[" + idOf(item, "name", next(s.Kind)) + "]"
	if dynamic == nil && s.disabled() {
		return // it never runs: nothing in it is a finding, a gap or a fact
	}
	if len(e.conds) > 0 {
		s.Conditional = e.conds[len(e.conds)-1]
	}
	if s.Kind == "task" {
		if v, ok := yamlx.Scalar(s.Value); ok {
			name, version, _ := strings.Cut(v, "@")
			s.Task = name
			if taskVersion.MatchString(version) {
				part, _, _ := strings.Cut(version, ".")
				if major, err := strconv.Atoi(part); err == nil {
					s.TaskMajor = major
				}
			}
		}
		s.Inputs = map[string]*Input{}
		for _, in := range s.All("inputs") {
			inFile := cmp.Or(in.File, fr.file) // the inputs mapping may itself be copied
			if !e.mapping(inFile, in.Value) {
				e.unreadArgs = true
				continue
			}
			pairs, dynamic := e.entries(fr, in.Value)
			if dynamic != nil {
				e.unreadArgs = true
				e.gap(ReasonDynamicStructure, inFile, dynamic)
			}
			unconditional := map[string]int{} // input -> index of its unconditional value
			for _, p := range pairs {
				if p.File == nil { // the inputs mapping may itself be copied
					p.File, p.Path = in.File, in.Path
				}
				name := strings.ToLower(p.Key.Value)
				if s.Inputs[name] == nil {
					s.Inputs[name] = &Input{}
				}
				in := s.Inputs[name]
				if p.Cond == nil {
					if i, dup := unconditional[name]; dup {
						e.gap(ReasonDuplicateKey, cmp.Or(p.File, fr.file), p.Key) // Script and script are the same input
						in.Values[i] = p                                          // the last value is used
						continue
					}
					unconditional[name] = len(in.Values)
				}
				in.Values = append(in.Values, p)
			}
		}
	}
	e.perLeg(s, fr)
}

// variables adds definitions to scope: a mapping (name: value), or a list of
// {name, value}, {group} (names unknown), {template} (variable template) and conditionals. A
// definition inside a conditional branch keeps the earlier value as an alternative.
func (e *expander) variables(fr frame, n *yaml.Node, scope *Scope, conditional bool) {
	switch n.Kind {
	case yaml.MappingNode:
		pairs, dynamic := e.entries(fr, n)
		if dynamic != nil {
			e.gap(ReasonDynamicStructure, fr.file, dynamic)
			scope.open = true
		}
		for _, p := range pairs {
			scope.set(&Variable{Name: p.Key.Value, File: cmp.Or(p.File, fr.file), Value: scalarOrNil(p.Value)}, conditional || p.Cond != nil)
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
				entries, dynamic := e.entries(fr, item)
				if dynamic != nil {
					e.gap(ReasonDynamicStructure, fr.file, dynamic)
					scope.open = true
				}
				first := true
				for _, en := range entries {
					if en.Key.Value == "value" {
						v := &Variable{Name: name, File: cmp.Or(en.File, fr.file), Value: scalarOrNil(en.Value)}
						v.Exhaustive = first && !conditional && en.Cond != nil && supplies(item, "value", false)
						scope.set(v, conditional || !first || en.Cond != nil)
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
			if ref := firstValue(item, "template"); ref != nil && ref.Kind == yaml.ScalarNode {
				e.copiedKeys(fr, item, "parameters")
				read := false
				e.include(fr, ref, item, "variables", func(tf frame, root *yaml.Node) {
					e.copiedKeys(tf, root, "stages", "jobs", "steps", "extends")
					for _, k := range []string{"stages", "jobs", "steps", "extends"} {
						if v, _ := yamlx.Get(root, k); v != nil {
							e.gap(ReasonDynamicStructure, fr.file, ref) // not a variables template: its content is not expanded here
							return
						}
					}
					read = true
					e.openIfDynamic(tf, scope, root)
					e.each(tf, root, "variables", "", func(vf frame, en yamlx.Entry, _ string) {
						e.variables(vf, en.Value, scope, conditional || en.Cond != nil)
					})
				})
				scope.open = scope.open || !read
				continue
			}
			scope.open = true // an item of another shape (an expression such as ${{ item }}): its names are unknown
		}
	default:
		if !e.mapping(fr.file, n) { // an expression where definitions must be: never clean
			scope.open = true
		}
	}
	if !conditional {
		scope.markExhaustive(n)
	}
}

// markExhaustive proves presence, not a particular value. Keep the alternatives and their
// Conditional flags intact. Only adjacent branches with direct literal definitions count.
func (s *Scope) markExhaustive(n *yaml.Node) {
	var seen map[string]int
	arm := 0
	for i := 0; i < len(n.Content); i++ {
		var key, body *yaml.Node
		if n.Kind == yaml.MappingNode {
			key, body = n.Content[i], n.Content[i+1]
			i++
		} else if item := n.Content[i]; item.Kind == yaml.MappingNode && len(item.Content) == 2 {
			key, body = item.Content[0], item.Content[1]
		}
		if key == nil || !strings.HasPrefix(key.Value, "${{") {
			arm = 0
			continue
		}
		c := conditionalKey.FindStringSubmatch(key.Value)
		if c == nil || c[1] == "each" {
			arm = 0
			continue
		}
		if c[1] == "if" {
			seen, arm = map[string]int{}, 1
		} else if arm == 0 {
			continue
		} else {
			arm++
		}
		for j := 0; j < len(body.Content); j++ {
			var name string
			switch body.Kind {
			case yaml.MappingNode:
				name = body.Content[j].Value
				j++
			case yaml.SequenceNode:
				name, _ = yamlx.Scalar(firstValue(body.Content[j], "name"))
			}
			name = strings.ToLower(name)
			if name != "" && seen[name] == arm-1 {
				seen[name] = arm
				if v := s.vars[name]; c[1] == "else" && v != nil {
					v.Exhaustive = true
				}
			}
		}
		if c[1] == "else" {
			arm = 0
		}
	}
}

// mapping reports whether n can be read as a mapping (absent or null is an empty one). Any
// other shape, such as an expression for task inputs, variables or template arguments
// (`inputs: ${{ parameters.x }}`), is DynamicStructure: what it holds is not modeled.
func (e *expander) mapping(f *yamlx.File, n *yaml.Node) bool {
	if n == nil || n.Kind == yaml.MappingNode || n.Kind == yaml.ScalarNode && n.Tag == "!!null" {
		return true
	}
	e.gap(ReasonDynamicStructure, f, n)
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
func (e *expander) openIfDynamic(fr frame, scope *Scope, m *yaml.Node) {
	if _, dynamic := e.entries(fr, m); dynamic != nil {
		scope.open = true
	}
}

// argsOf returns the template arguments of item (nil for none), as yamlx.Entries reads the
// item: of each mapping, the last `parameters:` written (a repeated key keeps its last value,
// SPEC §6.1), those under an `${{ if }}`, `${{ elseif }}`, `${{ else }}` or `${{ each }}` key
// kept under that key (bind reads them as conditional alternatives), those under a literal
// `${{ insert }}` merged where it is. An unconditionally inserted argument whose name the
// mapping around the insert also writes in its own `parameters:` is dropped (the written one is
// kept) and the insert is unknown, as is an inserted `parameters:` expression beside a written
// one; one under a conditional key in the insert stays an alternative. An
// unconditional `parameters:` expression is otherwise the whole arguments (none are known).
// unknown is the first item-level key that may pass arguments but cannot be read: a computed
// key, an `${{ }}` key whose value is an expression, the key around a conditional
// `parameters:` expression, such an insert. Copies are left to copiedKeys.
func argsOf(item *yaml.Node) (args, unknown *yaml.Node) {
	// walk reads mapping m under cond; inside the insert at, shadowed (non-nil when the mapping
	// around writes `parameters:`) holds the names written there, until a conditional key.
	var walk func(m, cond, at *yaml.Node, shadowed map[string]bool) []*yaml.Node
	walk = func(m, cond, at *yaml.Node, shadowed map[string]bool) (out []*yaml.Node) {
		last := lastParameters(m)
		own := shadowed // the names an insert in m may not override
		if last >= 0 && m.Content[last+1].Kind == yaml.MappingNode {
			own = maps.Clone(shadowed)
			if own == nil {
				own = map[string]bool{}
			}
			entries, _ := yamlx.Entries(m.Content[last+1])
			for _, en := range entries {
				own[strings.ToLower(en.Key.Value)] = true
			}
		}
		for i := 0; i+1 < len(m.Content) && args == nil; i += 2 {
			k, v := m.Content[i], m.Content[i+1]
			switch {
			case k.Value == "parameters" && i != last: // superseded
			case v.Kind == yaml.ScalarNode && v.Tag == "!!null":
			case k.Value == "parameters" && v.Kind == yaml.MappingNode:
				pairs, dropped := unshadowed(v.Content, shadowed)
				if dropped {
					unknown = cmp.Or(unknown, at)
				}
				out = append(out, pairs...)
			case k.Value == "parameters" && shadowed != nil:
				unknown = cmp.Or(unknown, at)
			case k.Value == "parameters" && cond == nil:
				args = v // an expression: bind reports it
			case k.Value == "parameters":
				unknown = cmp.Or(unknown, cond)
			case !strings.HasPrefix(strings.TrimSpace(k.Value), "${{"):
			case v.Kind != yaml.MappingNode:
				unknown = cmp.Or(unknown, k)
			case insertKey.MatchString(k.Value):
				out = append(out, walk(v, cond, k, own)...)
			case conditionalKey.MatchString(k.Value):
				if p, _ := copyOf(k, v); p == "" {
					out = append(out, k, &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Content: walk(v, k, nil, nil)})
				}
			default:
				unknown = cmp.Or(unknown, k)
			}
		}
		return out
	}
	if item == nil {
		return nil, nil
	}
	content := walk(item, nil, nil, nil)
	if args != nil {
		return args, unknown
	}
	return &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Content: content}, unknown
}

// lastParameters is the index in m.Content of the last `parameters:` key of mapping m, -1 if none.
func lastParameters(m *yaml.Node) int {
	last := -1
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == "parameters" {
			last = i
		}
	}
	return last
}

// unshadowed drops from argument pairs those named in shadowed (ignoring case), also under
// `${{ insert }}` (not under conditional keys: those are alternatives); dropped reports any.
func unshadowed(pairs []*yaml.Node, shadowed map[string]bool) (out []*yaml.Node, dropped bool) {
	if len(shadowed) == 0 {
		return pairs, false
	}
	for i := 0; i+1 < len(pairs); i += 2 {
		k, v := pairs[i], pairs[i+1]
		switch {
		case shadowed[strings.ToLower(k.Value)]:
			dropped = true
		case insertKey.MatchString(k.Value) && v.Kind == yaml.MappingNode:
			inner, d := unshadowed(v.Content, shadowed)
			out = append(out, k, &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Content: inner})
			dropped = dropped || d
		default:
			out = append(out, k, v)
		}
	}
	return out, dropped
}
