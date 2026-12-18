package report

import (
	"cmp"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"

	"github.com/cescomar/adotaint/internal/engine"
	"github.com/cescomar/adotaint/internal/model"
	"github.com/cescomar/adotaint/internal/rules"
	"github.com/cescomar/adotaint/internal/yamlx"
)

// FactsKind marks a facts file (SPEC §9).
const FactsKind = "PipelineFacts"

// Facts is what adoscope reads to correlate pipeline code with organization settings.
type Facts struct {
	Tool               string             `json:"tool"`
	Kind               string             `json:"kind"`
	SchemaVersion      int                `json:"schemaVersion"`
	Version            string             `json:"version"`
	GeneratedAt        time.Time          `json:"generatedAt"`
	Repository         Repository         `json:"repository"`
	MappedRepositories []MappedRepository `json:"mappedRepositories,omitempty"`
	EntryPointSource   string             `json:"entryPointSource"`
	Pipelines          []PipelineFacts    `json:"pipelines"`
}

// MappedRepository labels one local template checkout, not a resolved YAML ref.
type MappedRepository struct {
	Alias    string  `json:"alias"`
	Revision *string `json:"revision"`
}

// PipelineFacts are the facts of one entry point. VariablesInCodeSinks,
// UntrustedCodeSinkFindings and PoolFact.PersistCredentials were added in v0.3.0,
// YamlVariables in v0.5.0, UndefinedVariablesInCodeSinks in v0.6.0 (still schema 1: a reader
// that finds them absent uses the pipeline-wide fields or knows less).
type PipelineFacts struct {
	EntryPoint           string            `json:"entryPoint"`
	Coverage             FactsCoverage     `json:"coverage"`
	Triggers             Triggers          `json:"triggers"`
	Pools                []PoolFact        `json:"pools"`
	Environments         []EnvironmentFact `json:"environments"`
	PersistCredentials   *bool             `json:"persistCredentials"`
	VariablesInSinks     []string          `json:"variablesInSinks"`
	VariablesInCodeSinks []string          `json:"variablesInCodeSinks"`
	YamlVariables        []string          `json:"yamlVariables"` // pipeline-level YAML definitions outside conditionals: not settable at queue time
	// Code names with an unconditional YAML definition at every use, including argv.
	YamlBoundVariablesInCodeSinks []string `json:"yamlBoundVariablesInCodeSinks,omitempty"`
	// Names a code sink reads (directly or through YAML variables) that no YAML definition
	// visible from the step gives, in a step that links no variable group: their value comes
	// from the pipeline settings, queue time or the system.
	UndefinedVariablesInCodeSinks []string `json:"undefinedVariablesInCodeSinks"`
	// A runtime name in an open scope or defined only on some paths may be external. Its absence
	// from the list is not proof of a fix, even when the rules are fully evaluated.
	UndefinedVariablesInCodeSinksComplete bool             `json:"undefinedVariablesInCodeSinksComplete"`
	UntrustedSinkFindings                 *int             `json:"untrustedSinkFindings"`     // null when YML001 is disabled
	UntrustedCodeSinkFindings             *int             `json:"untrustedCodeSinkFindings"` // the same, in sinks a shell or interpreter parses
	Repositories                          []RepositoryFact `json:"repositories"`
}

// FactsCoverage is the entry point's coverage plus what the facts could not decide.
type FactsCoverage struct {
	Status  engine.Coverage `json:"status"`
	Reasons []string        `json:"reasons"`
}

// Triggers declared in the entry file.
type Triggers struct {
	CI        string `json:"ci"`
	PR        string `json:"pr"`
	Schedules string `json:"schedules"`
}

// PoolFact is one `pool:`. PersistCredentials is whether a checkout of a job running on it
// persists credentials (true, false only when known for every such job, else null).
type PoolFact struct {
	Kind               string  `json:"kind"` // Hosted | Named | Default | Unknown
	Name               *string `json:"name"`
	File               string  `json:"file"`
	Line               int     `json:"line"`
	PersistCredentials *bool   `json:"persistCredentials"`
}

// EnvironmentFact is one deployment job `environment:`.
type EnvironmentFact struct {
	Name string `json:"name"`
	File string `json:"file"`
	Line int    `json:"line"`
}

// RepositoryFact is one `resources.repositories` entry.
type RepositoryFact struct {
	Alias   string  `json:"alias"`
	Type    *string `json:"type"`
	Name    *string `json:"name"`
	RefKind string  `json:"refKind"` // Branch | Tag | Commit | Omitted | Expression
}

// maxVariableHops bounds the transitive closure of variables referenced from sinks.
const maxVariableHops = 16

var commitSHA = regexp.MustCompile(`^[0-9a-fA-F]{40}$`)

// NewFacts builds the facts of a scan from its model and its finished report (suppressions
// applied). Names only: no values, expressions or script text (SPEC §9).
func NewFacts(run *model.Run, r Report, revisions map[string]string) Facts {
	r = normalized(r)
	f := Facts{
		Tool: r.Tool, Kind: FactsKind, SchemaVersion: SchemaVersion, Version: r.Version, GeneratedAt: r.GeneratedAt,
		Repository: r.Scope.Repository, EntryPointSource: r.Scope.EntryPointSource, Pipelines: []PipelineFacts{},
	}
	for _, alias := range r.Scope.Repositories {
		m := MappedRepository{Alias: alias}
		if revision, ok := revisions[alias]; ok {
			m.Revision = &revision
		}
		f.MappedRepositories = append(f.MappedRepositories, m)
	}
	contexts := map[string]*model.Context{}
	for _, c := range run.Contexts {
		contexts[c.Entry] = c
	}
	var yml001 *RuleEntry
	for i := range r.Rules {
		if r.Rules[i].ID == "YML001" {
			yml001 = &r.Rules[i]
		}
	}
	usable := yml001 != nil && yml001.Status != engine.StatusError
	for _, ep := range r.EntryPoints {
		ctx := contexts[ep.Path]
		// What YML001 could not decide for this entry point alone (dynamic values, propagation
		// beyond one hop): without it, zero findings or a short variable list would read as proof.
		var undecided []string
		if ctx != nil && usable {
			rule, _ := rules.Lookup("YML001")
			params := yml001.Parameters
			if yml001.Status == engine.StatusDisabled {
				params = rule.Parameters // only the reason codes are used
			}
			for _, u := range rule.Test(&model.Run{Contexts: []*model.Context{ctx}}, params).Unknowns {
				undecided = append(undecided, u.Reason)
			}
		}
		p := pipelineFacts(ep, ctx, undecided)
		if usable && yml001.Status != engine.StatusDisabled {
			all, code := 0, 0
			for _, finding := range r.Findings {
				if finding.RuleID == "YML001" && !finding.Suppressed && slices.Contains(finding.EntryPoints, ep.Path) {
					all++
					if slices.Contains(finding.CodeEntryPoints, ep.Path) {
						code++
					}
				}
			}
			p.UntrustedSinkFindings, p.UntrustedCodeSinkFindings = &all, &code
		}
		f.Pipelines = append(f.Pipelines, p)
	}
	return f
}

func pipelineFacts(ep engine.EntryPoint, ctx *model.Context, undecided []string) PipelineFacts {
	p := PipelineFacts{
		EntryPoint: ep.Path,
		Coverage:   FactsCoverage{Status: ep.Status, Reasons: append(slices.Clone(ep.Reasons), undecided...)},
		Triggers:   Triggers{CI: "Unknown", PR: "Unknown", Schedules: "Unknown"},
	}
	gap := func(reason string) { p.Coverage.Reasons = append(p.Coverage.Reasons, reason) }
	var all persistence
	var byJob map[*model.Job]persistence
	var openRead bool
	unbound := map[string]bool{}
	if ctx != nil {
		root := ctx.File.Root
		p.Triggers = Triggers{CI: trigger(root, "trigger"), PR: trigger(root, "pr"), Schedules: "Absent"}
		if s, _ := yamlx.Get(root, "schedules"); s != nil {
			switch {
			case s.Kind == yaml.SequenceNode && len(s.Content) == 0:
				p.Triggers.Schedules = "Absent"
			case s.Kind == yaml.SequenceNode:
				p.Triggers.Schedules = "Declared"
			default:
				p.Triggers.Schedules = "Unknown" // null, an expression or another shape
			}
		}
		all, byJob, openRead = p.steps(ctx, gap, unbound)
		for _, s := range ctx.Environments {
			if name, ok := environmentName(s.Value); ok {
				p.Environments = append(p.Environments, EnvironmentFact{Name: name, File: s.File.Path, Line: s.Key.Line})
			} else {
				gap("DynamicValue")
			}
		}
		p.Repositories = repositories(root, gap)
		if ctx.Variables != nil {
			p.YamlVariables = ctx.Variables.Unconditional()
		}
	}

	p.Coverage.Reasons = sortedSet(p.Coverage.Reasons)
	if p.Coverage.Status == engine.CoverageEvaluated && len(p.Coverage.Reasons) > 0 {
		p.Coverage.Status = engine.CoveragePartial
	}
	if ctx != nil { // use final coverage: any gap above makes the entry point Partial
		p.UndefinedVariablesInCodeSinksComplete = p.Coverage.Status == engine.CoverageEvaluated && !openRead
		p.PersistCredentials = all.value(p.Coverage.Status)
		for _, j := range ctx.Jobs {
			for _, s := range j.Pools {
				f := poolFact(s)
				f.PersistCredentials = byJob[j].value(p.Coverage.Status)
				p.Pools = append(p.Pools, f)
			}
		}
	}
	slices.SortFunc(p.Pools, func(a, b PoolFact) int {
		return cmp.Or(strings.Compare(a.File, b.File), cmp.Compare(a.Line, b.Line), strings.Compare(a.Kind, b.Kind))
	})
	// One entry per pool: credentials persist on it when they do in any job running on it.
	var pools []PoolFact
	for _, f := range p.Pools {
		if n := len(pools); n > 0 && pools[n-1].File == f.File && pools[n-1].Line == f.Line && pools[n-1].Kind == f.Kind && equalPtr(pools[n-1].Name, f.Name) {
			pools[n-1].PersistCredentials = mergePersist(pools[n-1].PersistCredentials, f.PersistCredentials)
			continue
		}
		pools = append(pools, f)
	}
	p.Pools = pools
	slices.SortFunc(p.Environments, func(a, b EnvironmentFact) int {
		return cmp.Or(strings.Compare(a.Name, b.Name), strings.Compare(a.File, b.File), cmp.Compare(a.Line, b.Line))
	})
	p.Environments = slices.Compact(p.Environments)
	p.Pools, p.Environments, p.Repositories, p.YamlVariables = nonNil(p.Pools), nonNil(p.Environments), nonNil(p.Repositories), nonNil(p.YamlVariables)
	p.VariablesInSinks, p.VariablesInCodeSinks = sortedSet(p.VariablesInSinks), nonNil(sortedSet(p.VariablesInCodeSinks))
	p.UndefinedVariablesInCodeSinks = nonNil(sortedSet(p.UndefinedVariablesInCodeSinks))
	if p.Coverage.Status == engine.CoverageEvaluated {
		for _, name := range p.VariablesInCodeSinks {
			if !unbound[strings.ToLower(name)] {
				p.YamlBoundVariablesInCodeSinks = append(p.YamlBoundVariablesInCodeSinks, name)
			}
		}
	}
	return p
}

// persistence is what the checkouts of a job (or of the entry point) show.
type persistence struct{ yes, unknown bool }

// value is true when credentials persist, false only when known not to on an Evaluated entry
// point, else nil (SPEC §9).
func (p persistence) value(status engine.Coverage) *bool {
	switch {
	case p.yes:
		return &p.yes
	case !p.unknown && status == engine.CoverageEvaluated:
		return &p.yes // false
	}
	return nil
}

// mergePersist folds two values for one pool: true wins, then unknown, then false.
func mergePersist(a, b *bool) *bool {
	switch {
	case a != nil && *a:
		return a
	case b != nil && *b:
		return b
	case a == nil || b == nil:
		return nil
	}
	return a
}

// steps reads the checkouts and sinks of every step reached from the entry point: whether
// credentials persist in the entry point and in each job, and the variables in every sink
// and in sinks a shell or interpreter parses.
func (p *PipelineFacts) steps(ctx *model.Context, gap func(string), unbound map[string]bool) (all persistence, byJob map[*model.Job]persistence, openRead bool) {
	byJob = map[*model.Job]persistence{}
	for _, s := range ctx.Steps {
		if rules.ChecksOut(s) {
			job := byJob[s.Job]
			for _, e := range s.All("persistCredentials") {
				p, reason := rules.PersistValue(e.Value)
				job.yes = job.yes || p
				if reason != "" {
					job.unknown = true
					gap(reason)
				}
			}
			byJob[s.Job] = job
			all.yes, all.unknown = all.yes || job.yes, all.unknown || job.unknown
		}
		codeRefs, argvRefs, unknowns := rules.SinkVariables(ctx, s)
		for _, reason := range unknowns {
			gap(reason)
		}
		inCode, undefined, open := closure(codeRefs, s.Scope, gap, unbound)
		openRead = openRead || open
		p.VariablesInCodeSinks = append(p.VariablesInCodeSinks, inCode...)
		p.UndefinedVariablesInCodeSinks = append(p.UndefinedVariablesInCodeSinks, undefined...)
		p.VariablesInSinks = append(p.VariablesInSinks, inCode...)
		inArgv, _, _ := closure(argvRefs, s.Scope, gap, unbound)
		p.VariablesInSinks = append(p.VariablesInSinks, inArgv...)
	}
	return all, byJob, openRead
}

// closure adds the variables that referenced variables reference, as the agent expands them
// at job start (compile-time ${{ variables.X }} in the declaring scope), through every value a
// conditionally defined variable may have. Cycles stop. An unvisited variable still to expand
// after maxVariableHops is a gap (PropagationDepth); an expression that cannot be followed is
// DynamicValue: never a complete list. undefined are the runtime references no YAML
// definition at all gives in a closed scope. openRead records a non-predefined runtime
// read with uncertain coverage (open scope or non-exhaustive definitions). unbound collects
// names with even one use lacking an unconditional definition, across all sinks and casings.
func closure(names []string, scope *model.Scope, gap func(string), unbound map[string]bool) (out, undefined []string, openRead bool) {
	out = slices.Clone(names)
	frontier := make([]rules.Reference, len(names))
	for i, n := range names {
		frontier[i] = rules.Reference{Name: n}
	}
	seen := map[*model.Variable]bool{}
	for hop := 0; len(frontier) > 0; hop++ {
		var next []rules.Reference
		for _, r := range frontier {
			lookup := scope
			if r.Scope != nil {
				lookup = r.Scope
			}
			v := lookup.Lookup(r.Name)
			bound, exhaustive := false, false
			for alt := v; alt != nil; alt = alt.Prev {
				bound = bound || !alt.Conditional
				exhaustive = exhaustive || alt.Exhaustive
				switch {
				case seen[alt]:
				case hop == maxVariableHops:
					gap("PropagationDepth")
				default:
					seen[alt] = true
					refs, dynamic := rules.VariableReferences(alt)
					if dynamic {
						gap("DynamicValue")
					}
					for _, ref := range refs {
						out = append(out, ref.Name)
					}
					next = append(next, refs...)
				}
			}
			if !bound {
				unbound[strings.ToLower(r.Name)] = true
				if r.Scope == nil && !exhaustive {
					if v == nil && !scope.Open() {
						undefined = append(undefined, r.Name)
					} else {
						openRead = openRead || !rules.IsPredefinedVariable(r.Name)
					}
				}
			}
		}
		frontier = next
	}
	return out, undefined, openRead
}

func trigger(root *yaml.Node, key string) string {
	v, _ := yamlx.Get(root, key)
	switch {
	case v == nil:
		return "Default"
	case v.Kind == yaml.SequenceNode || v.Kind == yaml.MappingNode:
		return "Declared"
	}
	if text, ok := yamlx.Scalar(v); ok && v.Tag != "!!null" && strings.EqualFold(strings.TrimSpace(text), "none") {
		return "None"
	}
	return "Unknown" // null, an expression, or a scalar that lists no branch
}

func poolFact(s model.Setting) PoolFact {
	f := PoolFact{Kind: "Unknown", File: s.File.Path}
	if s.Key != nil {
		f.Line = s.Key.Line
	}
	if s.Implicit != "" { // a job without `pool:`
		f.Kind = s.Implicit
		return f
	}
	n := s.Value
	if s.Value.Kind == yaml.MappingNode {
		n, _ = yamlx.Get(s.Value, "name")
		if image, _ := yamlx.Get(s.Value, "vmImage"); n == nil && image != nil {
			f.Kind = "Hosted"
			return f
		}
	}
	name, ok := nameOf(n)
	switch {
	case !ok:
	case strings.EqualFold(name, "server"):
		f.Kind = "Agentless" // a job that runs on the server, without an agent
	case strings.EqualFold(name, "Azure Pipelines"):
		f.Kind = "Hosted"
	default:
		f.Kind, f.Name = "Named", &name
	}
	return f
}

// nameOf accepts a scalar that can be written to the facts file as a name: a string (not a
// YAML null), one line of at most 256 characters, without control, format (bidirectional) or
// line/paragraph separator characters, not an expression. Anything else is not a name (§2.3).
func nameOf(n *yaml.Node) (string, bool) {
	text, ok := yamlx.Scalar(n)
	if !ok || n.Tag == "!!null" {
		return "", false
	}
	return safeName(text)
}

func safeName(s string) (string, bool) {
	s = strings.TrimSpace(s)
	bad := func(r rune) bool { return unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) }
	if s == "" || utf8.RuneCountInString(s) > 256 || yamlx.IsExpression(s) || strings.IndexFunc(s, bad) >= 0 {
		return "", false
	}
	return s, true
}

// environmentName reads `environment: env[.resource]` or `environment: {name: env}` (the
// mapping names the environment exactly).
func environmentName(v *yaml.Node) (string, bool) {
	if v.Kind == yaml.MappingNode {
		n, _ := yamlx.Get(v, "name")
		return nameOf(n)
	}
	name, ok := nameOf(v)
	name, _, _ = strings.Cut(name, ".")
	return name, ok
}

func repositories(root *yaml.Node, gap func(string)) []RepositoryFact {
	res, _ := yamlx.Get(root, "resources")
	list, _ := yamlx.Get(res, "repositories")
	if list == nil {
		return nil
	}
	if list.Kind != yaml.SequenceNode {
		gap("DynamicValue")
		return nil
	}
	var out []RepositoryFact
	for _, item := range list.Content {
		alias, ok := nameOf(firstOf(item, "repository"))
		if !ok || !repositoryAlias.MatchString(alias) {
			gap("DynamicValue")
			continue
		}
		f := RepositoryFact{Alias: alias, Type: repositoryType(firstOf(item, "type")), Name: literal(firstOf(item, "name")), RefKind: "Omitted"}
		if ref := firstOf(item, "ref"); ref != nil {
			text, ok := yamlx.Scalar(ref)
			text = strings.TrimSpace(text)
			switch {
			case !ok || yamlx.IsExpression(text):
				f.RefKind = "Expression"
			case text == "":
			case strings.HasPrefix(text, "refs/tags/"):
				f.RefKind = "Tag"
			case commitSHA.MatchString(text):
				f.RefKind = "Commit"
			default:
				f.RefKind = "Branch" // refs/heads/..., a bare name, or another moving ref
			}
		}
		out = append(out, f)
	}
	slices.SortFunc(out, func(a, b RepositoryFact) int { return strings.Compare(a.Alias, b.Alias) })
	return out
}

func firstOf(item *yaml.Node, key string) *yaml.Node {
	v, _ := yamlx.Get(item, key)
	return v
}

// literal is a scalar that is a name (nameOf), else nil.
func literal(n *yaml.Node) *string {
	if name, ok := nameOf(n); ok {
		return &name
	}
	return nil
}

var repositoryAlias = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)

// repositoryType is one of the documented repository resource types, lowercase, else nil.
func repositoryType(n *yaml.Node) *string {
	text, _ := yamlx.Scalar(n)
	t := strings.ToLower(strings.TrimSpace(text))
	if !slices.Contains([]string{"git", "github", "githubenterprise", "bitbucket"}, t) {
		return nil
	}
	return &t
}

func equalPtr(a, b *string) bool { return (a == nil && b == nil) || (a != nil && b != nil && *a == *b) }

// WriteFacts writes a facts file deterministically, with the same escaping as the report.
func WriteFacts(w io.Writer, f Facts) error { return encode(w, f) }
