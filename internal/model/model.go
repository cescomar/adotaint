// Package model expands pipeline entry points into the steps they run, per inclusion
// context (SPEC §6): templates from the same repository are followed, template expressions
// are not evaluated (every conditional branch is kept), and variables are resolved per scope.
// The model keeps YAML nodes in memory for the rules; outputs are built by the rules from
// typed facts only (SPEC §2.3).
package model

import (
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
	ReasonNoEntryPoints          = "NoEntryPoints"
)

// EntryCoverage is the coverage of one entry point.
type EntryCoverage struct {
	Path    string
	Status  string
	Reasons []string
}

// Run is the model of one scan.
type Run struct {
	Source   string // Explicit | Discovered
	Entries  []EntryCoverage
	RunGaps  []string
	Contexts []*Context // one per modeled entry point (Evaluated or Partial)
}

// Context is one entry point and the steps it runs.
type Context struct {
	Entry string
	Steps []*Step
}

// Conditional is the innermost ${{ if/elseif/else/each }} around a node, in one context.
type Conditional struct {
	File string
	Line int
}

// Step is one step as reached from one entry point.
type Step struct {
	File        *yamlx.File
	Node        *yaml.Node
	Path        string                // structural path in File (SPEC §10.2)
	Kind        string                // script, bash, pwsh, powershell, checkout, task, download, ...
	Value       *yaml.Node            // the shorthand value: script text, checkout target, task name
	Task        string                // task name without version, for task steps
	TaskMajor   int                   // -1 when the version is not a number
	Inputs      map[string]*yaml.Node // lowercase input name -> last value
	Conditional *Conditional
	Scope       *Scope
}

// Input returns a task input by name, case-insensitively.
func (s *Step) Input(name string) *yaml.Node { return s.Inputs[strings.ToLower(name)] }

// Variable is a variable definition visible in a scope.
type Variable struct {
	Name  string
	File  *yamlx.File
	Value *yaml.Node // nil when the value is not a scalar
}

// Scope is a level of variables (pipeline, stage, job); inner levels shadow outer ones.
type Scope struct {
	parent *Scope
	vars   map[string]*Variable // lowercase name
}

func newScope(parent *Scope) *Scope { return &Scope{parent: parent, vars: map[string]*Variable{}} }

// Lookup finds a variable by name, case-insensitively (variable names are case-insensitive).
func (s *Scope) Lookup(name string) *Variable {
	for sc := s; sc != nil; sc = sc.parent {
		if v, ok := sc.vars[strings.ToLower(name)]; ok {
			return v
		}
	}
	return nil
}

func (s *Scope) set(v *Variable) { s.vars[strings.ToLower(v.Name)] = v }
