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
	Tool             string          `json:"tool"`
	Kind             string          `json:"kind"`
	SchemaVersion    int             `json:"schemaVersion"`
	Version          string          `json:"version"`
	GeneratedAt      time.Time       `json:"generatedAt"`
	Repository       Repository      `json:"repository"`
	EntryPointSource string          `json:"entryPointSource"`
	Pipelines        []PipelineFacts `json:"pipelines"`
}

// PipelineFacts are the facts of one entry point.
type PipelineFacts struct {
	EntryPoint            string            `json:"entryPoint"`
	Coverage              FactsCoverage     `json:"coverage"`
	Triggers              Triggers          `json:"triggers"`
	Pools                 []PoolFact        `json:"pools"`
	Environments          []EnvironmentFact `json:"environments"`
	PersistCredentials    *bool             `json:"persistCredentials"`
	VariablesInSinks      []string          `json:"variablesInSinks"`
	UntrustedSinkFindings *int              `json:"untrustedSinkFindings"` // null when YML001 is disabled
	Repositories          []RepositoryFact  `json:"repositories"`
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

// PoolFact is one `pool:`.
type PoolFact struct {
	Kind string  `json:"kind"` // Hosted | Named | Default | Unknown
	Name *string `json:"name"`
	File string  `json:"file"`
	Line int     `json:"line"`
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
func NewFacts(run *model.Run, r Report) Facts {
	r = normalized(r)
	f := Facts{
		Tool: r.Tool, Kind: FactsKind, SchemaVersion: SchemaVersion, Version: r.Version, GeneratedAt: r.GeneratedAt,
		Repository: r.Scope.Repository, EntryPointSource: r.Scope.EntryPointSource, Pipelines: []PipelineFacts{},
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
			undecided = rule.Test(&model.Run{Contexts: []*model.Context{ctx}}, params).Unknowns
		}
		p := pipelineFacts(ep, ctx, undecided)
		if usable && yml001.Status != engine.StatusDisabled {
			n := 0
			for _, finding := range r.Findings {
				if finding.RuleID == "YML001" && !finding.Suppressed && slices.Contains(finding.EntryPoints, ep.Path) {
					n++
				}
			}
			p.UntrustedSinkFindings = &n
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
		for _, s := range ctx.Pools {
			p.Pools = append(p.Pools, poolFact(s))
		}
		for _, s := range ctx.Environments {
			if name, ok := environmentName(s.Value); ok {
				p.Environments = append(p.Environments, EnvironmentFact{Name: name, File: s.File.Path, Line: s.Key.Line})
			} else {
				gap("DynamicValue")
			}
		}
		p.Repositories = repositories(root, gap)
		p.PersistCredentials, p.VariablesInSinks = steps(ctx, ep.Status, gap)
	}

	p.Coverage.Reasons = sortedSet(p.Coverage.Reasons)
	if p.Coverage.Status == engine.CoverageEvaluated && len(p.Coverage.Reasons) > 0 {
		p.Coverage.Status = engine.CoveragePartial
	}
	slices.SortFunc(p.Pools, func(a, b PoolFact) int {
		return cmp.Or(strings.Compare(a.File, b.File), cmp.Compare(a.Line, b.Line), strings.Compare(a.Kind, b.Kind))
	})
	p.Pools = slices.CompactFunc(p.Pools, func(a, b PoolFact) bool {
		return a.File == b.File && a.Line == b.Line && a.Kind == b.Kind && equalPtr(a.Name, b.Name)
	})
	slices.SortFunc(p.Environments, func(a, b EnvironmentFact) int {
		return cmp.Or(strings.Compare(a.Name, b.Name), strings.Compare(a.File, b.File), cmp.Compare(a.Line, b.Line))
	})
	p.Environments = slices.Compact(p.Environments)
	p.Pools, p.Environments, p.Repositories = nonNil(p.Pools), nonNil(p.Environments), nonNil(p.Repositories)
	p.VariablesInSinks = sortedSet(p.VariablesInSinks)
	return p
}

// steps reads the checkouts and sinks of every step reached from the entry point.
func steps(ctx *model.Context, status engine.Coverage, gap func(string)) (persist *bool, names []string) {
	yes, unknown := false, false
	for _, s := range ctx.Steps {
		if rules.ChecksOut(s) {
			for _, e := range s.All("persistCredentials") {
				p, reason := rules.PersistValue(e.Value)
				yes = yes || p
				if reason != "" {
					unknown = true
					gap(reason)
				}
			}
		}
		direct, unknowns := rules.SinkVariables(s)
		for _, reason := range unknowns {
			gap(reason)
		}
		names = append(names, closure(direct, s.Scope, gap)...)
	}
	switch {
	case yes:
		persist = &yes
	case !unknown && status == engine.CoverageEvaluated:
		persist = &yes // false
	}
	return persist, names
}

// closure adds the variables that referenced variables reference, as the agent expands them
// at job start, through every value a conditionally defined variable may have. Cycles stop;
// a chain longer than maxVariableHops is a gap (PropagationDepth), never a complete list.
func closure(names []string, scope *model.Scope, gap func(string)) []string {
	out := slices.Clone(names)
	seen := map[*model.Variable]bool{}
	for hop := 0; len(names) > 0; hop++ {
		if hop == maxVariableHops {
			gap("PropagationDepth")
			break
		}
		var next []string
		for _, n := range names {
			v := scope.Lookup(n)
			if v == nil {
				continue
			}
			for _, alt := range v.All() {
				if !seen[alt] {
					seen[alt] = true
					next = append(next, rules.VariableReferences(alt)...)
				}
			}
		}
		out = append(out, next...)
		names = next
	}
	return out
}

func trigger(root *yaml.Node, key string) string {
	v, _ := yamlx.Get(root, key)
	switch {
	case v == nil:
		return "Default"
	case v.Kind == yaml.SequenceNode || v.Kind == yaml.MappingNode:
		return "Declared"
	}
	text, ok := yamlx.Scalar(v)
	switch {
	case !ok || v.Tag == "!!null" || yamlx.IsExpression(text):
		return "Unknown"
	case strings.EqualFold(strings.TrimSpace(text), "none"):
		return "None"
	}
	return "Declared"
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
	text, hasName := yamlx.Scalar(s.Value)
	if s.Value.Kind == yaml.MappingNode {
		n, _ := yamlx.Get(s.Value, "name")
		text, hasName = yamlx.Scalar(n)
		if image, _ := yamlx.Get(s.Value, "vmImage"); n == nil && image != nil {
			f.Kind = "Hosted"
			return f
		}
	}
	name, ok := safeName(text)
	switch {
	case !hasName || !ok:
	case strings.EqualFold(name, "server"):
		f.Kind = "Agentless" // a job that runs on the server, without an agent
	case strings.EqualFold(name, "Azure Pipelines"):
		f.Kind = "Hosted"
	default:
		f.Kind, f.Name = "Named", &name
	}
	return f
}

// safeName accepts a name that can be written to the facts file: one line, no control
// characters, at most 256 characters, not an expression. Anything else is not a name (§2.3).
func safeName(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if s == "" || utf8.RuneCountInString(s) > 256 || yamlx.IsExpression(s) || strings.IndexFunc(s, unicode.IsControl) >= 0 {
		return "", false
	}
	return s, true
}

// environmentName reads `environment: env[.resource]` or `environment: {name: env}` (the
// mapping names the environment exactly).
func environmentName(v *yaml.Node) (string, bool) {
	mapping := v.Kind == yaml.MappingNode
	if mapping {
		v, _ = yamlx.Get(v, "name")
	}
	text, ok := yamlx.Scalar(v)
	if !ok {
		return "", false
	}
	if !mapping {
		text, _, _ = strings.Cut(text, ".")
	}
	return safeName(text)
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
		alias, ok := yamlx.Scalar(firstOf(item, "repository"))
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

// literal is a scalar that is a safe name (safeName), else nil.
func literal(n *yaml.Node) *string {
	text, ok := yamlx.Scalar(n)
	if !ok {
		return nil
	}
	if name, ok := safeName(text); ok {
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
