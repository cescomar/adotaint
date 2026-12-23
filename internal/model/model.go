// Package model expands pipeline entry points into the steps they run, per inclusion
// context (SPEC §6): templates from the same repository are followed, template expressions
// are not evaluated (every conditional branch is kept), and variables are resolved per scope.
// The model keeps YAML nodes in memory for the rules; outputs are built by the rules from
// typed facts only (SPEC §2.3).
package model

import (
	"cmp"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/cescomar/adotaint/internal/yamlx"
)

// Coverage values (the engine maps them to its own enum).
const (
	Evaluated    = "Evaluated"
	Partial      = "Partial"
	NotEvaluated = "NotEvaluated"
)

// Reason codes produced by the model (the engine's catalog holds the same strings).
const (
	ReasonDuplicateKey           = "DuplicateKey"
	ReasonDynamicStructure       = "DynamicStructure"
	ReasonExternalTemplate       = "ExternalTemplate"
	ReasonUnresolvedTemplatePath = "UnresolvedTemplatePath"
	ReasonTemplateCycle          = "TemplateCycle"
	ReasonLimitDepth             = "LimitDepth"
	ReasonLimitFileCount         = "LimitFileCount"
	ReasonLimitInclusions        = "LimitInclusions"
	ReasonDiscoveryIncomplete    = "DiscoveryIncomplete"
)

// EntryCoverage is the coverage of one entry point and the files it reached.
type EntryCoverage struct {
	Path    string
	Status  string
	Reasons []string
	Gaps    []Gap // where each reason arises (SPEC §10.3), sorted and distinct
	Files   map[string]bool
	// UnreadArguments: some template arguments or task inputs could not be read (a
	// DynamicStructure gap at them), or pairs somewhere are copied from an object chosen at
	// queue time: a template below may receive other values, or run them, than the model shows.
	UnreadArguments bool
}

// Gap is a reason code and the position of the YAML node that caused it, in a file named as
// findings name it (its path, or `alias:path`). Columns count UTF-16 code units (SPEC §10.1).
type Gap struct {
	Reason string `json:"reason"`
	File   string `json:"file"`
	Line   int    `json:"line"`
	Column int    `json:"column"`
}

// GapAt locates reason at node n of file f.
func GapAt(f *yamlx.File, n *yaml.Node, reason string) Gap {
	p := f.PositionOf(n)
	return Gap{Reason: reason, File: f.Path, Line: p.Line, Column: p.Column}
}

// SortGaps sorts gaps by file, line, column and reason, drops repeats, and never returns nil.
func SortGaps(gaps []Gap) []Gap {
	out := slices.Clone(gaps)
	slices.SortFunc(out, func(a, b Gap) int {
		return cmp.Or(strings.Compare(a.File, b.File), cmp.Compare(a.Line, b.Line), cmp.Compare(a.Column, b.Column), strings.Compare(a.Reason, b.Reason))
	})
	out = slices.Compact(out)
	if out == nil {
		return []Gap{}
	}
	return out
}

// Run is the model of one scan.
type Run struct {
	Source   string // Explicit | Discovered
	Entries  []EntryCoverage
	RunGaps  []string
	Contexts []*Context // one per modeled entry point (Evaluated or Partial)
}

// Context is one entry point and what it runs: steps, the jobs that run them with their
// pools, and the pools and deployment environments it declares (for the facts file, SPEC §9).
type Context struct {
	Entry        string
	File         *yamlx.File // the entry file
	Pipelines    []string    // pipeline resource aliases from the entry file and its extends chain
	Variables    *Scope      // pipeline-level variables: the entry file's and the extends template's
	Steps        []*Step
	Jobs         []*Job // jobs and hooks that run on some pool, in model order
	Pools        []Setting
	Environments []Setting
}

// Setting is a `pool:` or `environment:` value where it physically is. Implicit is set
// (PoolDefault, PoolUnknown) for a job that has no `pool:`; Value is then nil. Cond is the
// innermost `${{ }}` key around it in its mapping, nil when unconditional.
type Setting struct {
	File     *yamlx.File
	Key      *yaml.Node
	Value    *yaml.Node
	Implicit string
	Cond     *yaml.Node
}

// Conditional is the innermost ${{ if/elseif/else/each }} around a node, in one context.
type Conditional struct {
	File string
	Line int
}

// Binding is a value passed to a template parameter (or a parameter's default): where it
// physically lives, and the parameters visible where it was written.
type Binding struct {
	File   *yamlx.File
	Node   *yaml.Node
	Path   string // structural path of the value in File
	Params map[string]*Binding
	Loops  map[string]*Binding // `${{ each }}` variables visible where it was written
	// Alts are other values a caller passes in conditional branches (`${{ if }}` keys among the
	// template arguments); the binding itself is the unconditional one, the default, or the
	// first conditional one when every execution passes the name (SPEC §6.3).
	Alts []*Binding
	// Optional: an argument of a template without declarations that the caller passes only in
	// some conditional branches: in the others the name is absent (forwarding it is conditional).
	Optional bool
}

// maxForwarding bounds chains of `${{ parameters.x }}` forwarded from template to template.
const maxForwarding = 16

var parameterRef = regexp.MustCompile(`^\$\{\{\s*parameters\.([A-Za-z0-9_]+)\s*\}\}$`)

// Resolve follows a binding whose value is exactly `${{ parameters.y }}` to the caller's
// binding of y, as compile-time expansion does, through at most maxForwarding forwards. It
// returns nil when the chain ends unbound, and tooDeep when it is longer: then the value is
// unknown, never "unbound".
func Resolve(b *Binding) (resolved *Binding, tooDeep bool) {
	for i := 0; b != nil; i++ {
		v, ok := yamlx.Scalar(b.Node)
		m := parameterRef.FindStringSubmatch(strings.TrimSpace(v))
		if !ok || m == nil {
			return b, false
		}
		if i == maxForwarding {
			return nil, true
		}
		b = b.Params[strings.ToLower(m[1])]
	}
	return nil, false
}

// ResolveAll is Resolve over every value a binding may have, the conditional alternatives a
// caller passes (Alts) included at each forward, each distinct value once. tooDeep as Resolve.
func ResolveAll(b *Binding) (out []*Binding, tooDeep bool) {
	out, tooDeep, _ = resolveAll(b)
	return out, tooDeep
}

// resolveAll is ResolveAll; unbound reports that some alternative ends in a parameter nothing
// binds (b nil included): out is then not every value.
func resolveAll(b *Binding) (out []*Binding, tooDeep, unbound bool) {
	seen := map[*Binding]bool{} // alternatives forwarding one parameter would multiply at each level
	var walk func(b *Binding, depth int)
	walk = func(b *Binding, depth int) {
		if b == nil {
			unbound = true
			return
		}
		if seen[b] {
			return
		}
		if depth > maxForwarding {
			tooDeep = true
			return
		}
		seen[b] = true
		for _, a := range b.Alts {
			walk(a, depth)
		}
		v, ok := yamlx.Scalar(b.Node)
		if m := parameterRef.FindStringSubmatch(strings.TrimSpace(v)); ok && m != nil {
			walk(b.Params[strings.ToLower(m[1])], depth+1)
			return
		}
		out = append(out, b)
	}
	walk(b, 0)
	return out, tooDeep, unbound
}

// Input is a task input: every value it can take (one per conditional branch).
type Input struct {
	Values []yamlx.Entry
}

// Step is one step as reached from one entry point.
type Step struct {
	File        *yamlx.File
	Node        *yaml.Node
	Entries     []yamlx.Entry     // the step's keys, conditional branches flattened
	Path        string            // structural path in File (SPEC §10.2)
	Kind        string            // script, bash, pwsh, powershell, checkout, task, download, ...
	Value       *yaml.Node        // the shorthand value: script text, checkout target, task name
	Task        string            // task name without version, for task steps
	TaskMajor   int               // -1 unless the version is N or N.m.p with a representable major
	Inputs      map[string]*Input // lowercase input name
	Conditional *Conditional
	Scope       *Scope
	Params      map[string]*Binding // template parameters visible to the step
	Job         *Job                // the job (or deployment hook) that runs the step
}

// Job is a job, a deployment hook (each runs as a job of its own) or the implicit job of a
// `steps:` body: the pools it may run on, in every conditional branch.
type Job struct {
	Pools []Setting
}

// Input returns a task input by name, case-insensitively, or nil.
func (s *Step) Input(name string) *Input { return s.Inputs[strings.ToLower(name)] }

// All returns every value a step key can take: each conditional branch, plus the last
// unconditional definition (a repeated key keeps its last value, SPEC §6.1).
func (s *Step) All(key string) []yamlx.Entry {
	var out []yamlx.Entry
	last := -1
	for _, e := range s.Entries {
		if e.Key.Value != key {
			continue
		}
		if e.Cond == nil {
			if last >= 0 {
				out[last] = e
				continue
			}
			last = len(out)
		}
		out = append(out, e)
	}
	return out
}

// disabled reports whether the step never runs: `enabled: false` in every execution, and no
// conditional branch that says otherwise.
func (s *Step) disabled() bool {
	off := false
	for _, e := range s.All("enabled") {
		if v, _ := yamlx.Scalar(e.Value); !strings.EqualFold(strings.TrimSpace(v), "false") {
			return false
		}
		off = true
	}
	return off && (slices.ContainsFunc(s.All("enabled"), func(e yamlx.Entry) bool { return e.Cond == nil }) || supplies(s.Node, "enabled", false))
}

// ConditionalOf returns the condition of an entry if it has one, else the step's.
func (s *Step) ConditionalOf(e yamlx.Entry) *Conditional {
	if e.Cond != nil {
		return &Conditional{File: s.File.Path, Line: e.Cond.Line}
	}
	return s.Conditional
}

// At returns where an entry of the step physically is: the step's file and path, or, for a
// pair copied from a parameter by `${{ each }}`, the binding's (SPEC §6.3).
func (s *Step) At(e yamlx.Entry) (*yamlx.File, string) {
	if e.File != nil {
		return e.File, e.Path
	}
	return s.File, s.Path
}

// Variable is a variable definition visible in a scope. Prev is the definition it may leave
// in place when it is (re)defined inside a conditional branch. Scope is where it was declared:
// compile-time references in its value (${{ variables.X }}) are read there.
type Variable struct {
	Name        string
	File        *yamlx.File
	Value       *yaml.Node // nil when the value is not a scalar
	Prev        *Variable
	Scope       *Scope
	Conditional bool // defined inside a conditional branch
	Exhaustive  bool // the name is present in every arm of an if/elseif/else chain
}

// All returns the definition and the values it may have instead.
func (v *Variable) All() []*Variable {
	var out []*Variable
	for ; v != nil; v = v.Prev {
		out = append(out, v)
	}
	return out
}

// Scope is a level of variables (pipeline, stage, job); inner levels shadow outer ones.
type Scope struct {
	parent *Scope
	vars   map[string]*Variable // lowercase name
	open   bool                 // names may be defined here that the model does not know (variable group, unresolved template...)
	// A job with a matrix: legs are the levels its steps run in, one for each leg. In such a
	// level (or a copy of an inner one below it) compile is the level it stands for.
	legs    []*Scope
	compile *Scope
	unread  bool // the leg could not be read: it may define any name, with a value written in YAML
}

func newScope(parent *Scope) *Scope { return &Scope{parent: parent, vars: map[string]*Variable{}} }

// Open reports whether this level or an outer one may define names the model does not know
// (a variable group, a variables template not read, a name or mapping given by an expression,
// a matrix), in any conditional branch: a name without YAML definition may then come from it.
func (s *Scope) Open() bool {
	for sc := s; sc != nil; sc = sc.parent {
		if sc.open {
			return true
		}
	}
	return false
}

// Compile returns the level where the template expressions of a step are read: a matrix does
// not exist yet when they are.
func (s *Scope) Compile() *Scope {
	if s.compile != nil {
		return s.compile
	}
	return s
}

// perLeg returns this level as each leg of the job's matrix sees it, nil without a matrix.
func (s *Scope) perLeg() []*Scope {
	if s == nil {
		return nil
	}
	if s.legs != nil {
		return s.legs
	}
	var out []*Scope
	for _, leg := range s.parent.perLeg() {
		out = append(out, &Scope{parent: leg, vars: s.vars, open: s.open, compile: s})
	}
	return out
}

// Unread reports whether a matrix leg of this level or an outer one could not be read.
func (s *Scope) Unread() bool {
	for sc := s; sc != nil; sc = sc.parent {
		if sc.unread {
			return true
		}
	}
	return false
}

// Lookup finds a variable by name, case-insensitively (variable names are case-insensitive).
func (s *Scope) Lookup(name string) *Variable {
	for sc := s; sc != nil; sc = sc.parent {
		if v, ok := sc.vars[strings.ToLower(name)]; ok {
			return v
		}
	}
	return nil
}

// LookupEnv finds the visible variables the agent exports under an environment name (upper
// case, '.' as '_'). Names that collide after conversion (my.var, my_var) are all returned,
// sorted by name: which one the environment ends up holding is not known.
func (s *Scope) LookupEnv(env string) []*Variable {
	var out []*Variable
	for sc := s; sc != nil; sc = sc.parent {
		for _, v := range sc.vars {
			if strings.EqualFold(strings.ReplaceAll(v.Name, ".", "_"), env) && s.Lookup(v.Name) == v {
				out = append(out, v)
			}
		}
	}
	slices.SortFunc(out, func(a, b *Variable) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// set defines a variable; a conditional definition keeps what was visible before as possible.
func (s *Scope) set(v *Variable, conditional bool) {
	if conditional {
		v.Prev = s.Lookup(v.Name)
	}
	v.Scope, v.Conditional = s, conditional
	s.vars[strings.ToLower(v.Name)] = v
}

// Unconditional returns the names this scope and its outer levels (the levels of nested
// extends templates) define outside any conditional branch, as written, sorted: for each name,
// the visible definition or one it may leave in place. A later conditional redefinition keeps
// the name: some YAML value always applies.
func (s *Scope) Unconditional() []string {
	var out []string
	seen := map[string]bool{}
	for sc := s; sc != nil; sc = sc.parent {
		for name := range sc.vars {
			if seen[name] {
				continue
			}
			seen[name] = true
			for _, alt := range s.Lookup(name).All() {
				if !alt.Conditional {
					out = append(out, alt.Name)
					break
				}
			}
		}
	}
	slices.Sort(out)
	return out
}
