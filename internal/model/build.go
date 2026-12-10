package model

import (
	"fmt"
	"path"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/cescomar/adotaint/internal/source"
	"github.com/cescomar/adotaint/internal/yamlx"
)

// Limits bound one scan (SPEC §5.2).
type Limits struct {
	FilesPerEntryPoint      int64
	InclusionsPerEntryPoint int64
	NestingDepth            int64
	NodesPerFile            int64
}

// Builder loads each file once and models entry points.
type Builder struct {
	root   *source.Root
	repos  map[string]*source.Root // --repository alias=DIR (SPEC §6.4)
	limits Limits
	cache  map[string]loaded
}

type loaded struct {
	file   *yamlx.File
	reason string
}

// NewBuilder prepares a builder over a confined root and the checkouts mapped to repository
// aliases (each its own confined root).
func NewBuilder(root *source.Root, repos map[string]*source.Root, limits Limits) *Builder {
	return &Builder{root: root, repos: repos, limits: limits, cache: map[string]loaded{}}
}

// display is how a file is named in every output: its path, or `alias:path` for a mapped
// checkout. A path of the scanned repository never contains ':' (source.Clean), so the name
// is unambiguous; identity inside the model is (alias, path).
func display(rel, alias string) string {
	if alias == "" {
		return rel
	}
	return alias + ":" + rel
}

// relPath is the repository path of a loaded file.
func relPath(f *yamlx.File) string {
	if f.Repo == "" {
		return f.Path
	}
	return strings.TrimPrefix(f.Path, f.Repo+":")
}

// load reads and parses a repository path of the scanned repository (alias "") or of a
// mapped checkout, once; the reason is "" when usable.
func (b *Builder) load(rel, alias string) (*yamlx.File, string) {
	key := alias + "\x00" + rel
	if l, ok := b.cache[key]; ok {
		return l.file, l.reason
	}
	var l loaded
	root := b.root
	if alias != "" {
		root = b.repos[alias]
	}
	data, reason := root.Read(rel)
	if reason != "" {
		l = loaded{reason: reason}
	} else {
		l.file, l.reason = yamlx.Parse(display(rel, alias), data, b.limits.NodesPerFile)
		if l.file != nil {
			l.file.Repo = alias
		}
	}
	b.cache[key] = l
	return l.file, l.reason
}

// ErrExplicitEntry is returned when an entry point named by the caller cannot be read at
// all (missing, outside the root, a link, unreadable): the caller asked for it (exit 3).
type ErrExplicitEntry struct {
	Path   string
	Reason string
}

func (e *ErrExplicitEntry) Error() string {
	return fmt.Sprintf("entry point %q: %s", e.Path, e.Reason)
}

// BuildExplicit models the entry points named by the caller.
func (b *Builder) BuildExplicit(entries []string) (*Run, error) {
	run := &Run{Source: "Explicit"}
	seen := map[string]bool{}
	for _, e := range entries {
		clean, reason := source.Clean(e)
		if reason != "" {
			return nil, &ErrExplicitEntry{Path: e, Reason: reason}
		}
		if seen[clean] {
			continue
		}
		seen[clean] = true
		if _, reason := b.load(clean, ""); reason != "" && reason != yamlx.ReasonUnsupportedYaml && reason != yamlx.ReasonLimitNodes &&
			reason != source.ReasonLimitFileSize && reason != source.ReasonLimitTotalBytes {
			return nil, &ErrExplicitEntry{Path: clean, Reason: reason}
		}
		b.model(run, clean)
	}
	return run, nil
}

// BuildDiscovered finds entry points (SPEC §5.3) and models them.
func (b *Builder) BuildDiscovered(exclude []string) *Run {
	run := &Run{Source: "Discovered"}
	files, incomplete := b.root.Discover(exclude)
	if incomplete {
		run.RunGaps = append(run.RunGaps, ReasonDiscoveryIncomplete)
	}
	edges := map[string][]string{} // file -> files of the scanned repository it includes
	var candidates []string
	for _, p := range files {
		f, reason := b.load(p, "")
		switch {
		case reason == "":
		case reason == yamlx.ReasonUnsupportedYaml && f != nil && f.Root != nil && !f.MultiDoc && looksLikePipeline(f.Root):
			// Looks like a pipeline but uses YAML Azure Pipelines rejects: report it, never ignore it.
			candidates = append(candidates, p)
			continue
		case reason == yamlx.ReasonUnsupportedYaml:
			continue // invalid YAML or several documents: not a pipeline
		default:
			run.RunGaps = append(run.RunGaps, ReasonDiscoveryIncomplete) // unreadable or over a limit: may be a pipeline
			continue
		}
		if f.Root == nil {
			continue
		}
		for _, ref := range templateRefs(f.Root) {
			if target, alias, kind := b.resolveTemplate(p, "", ref); kind == "" && alias == "" && target != p {
				edges[p] = append(edges[p], target)
			}
		}
		if looksLikePipeline(f.Root) {
			candidates = append(candidates, p)
		}
	}
	reach := closureOf(edges)
	for _, p := range candidates {
		if !includedOnly(p, reach) {
			b.model(run, p)
		}
	}
	dropReached(run)
	return run
}

// closureOf returns, for every file, the files it reaches through literal includes.
func closureOf(edges map[string][]string) map[string]map[string]bool {
	reach := map[string]map[string]bool{}
	for from := range edges {
		seen := map[string]bool{}
		stack := slices.Clone(edges[from])
		for len(stack) > 0 {
			p := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if !seen[p] {
				seen[p] = true
				stack = append(stack, edges[p]...)
			}
		}
		reach[from] = seen
	}
	return reach
}

// includedOnly: another file reaches p and p does not reach it back, so p is a template of
// it. Files on an inclusion cycle reach each other and stay entry points.
func includedOnly(p string, reach map[string]map[string]bool) bool {
	for q, r := range reach {
		if q != p && r[p] && !reach[p][q] {
			return true
		}
	}
	return false
}

// dropReached removes discovered entry points that another entry point reaches as a template
// through @self from a mapped checkout, which the literal include graph cannot see. Only an
// entry point that was fully modeled (Evaluated, so its reached files are complete) and is
// kept itself can make another redundant, and never one that reaches it back.
func dropReached(run *Run) {
	drop := map[string]bool{}
	for changed := true; changed; {
		changed = false
		for _, e := range run.Entries {
			if drop[e.Path] {
				continue
			}
			for _, o := range run.Entries {
				if o.Path != e.Path && !drop[o.Path] && o.Status == Evaluated && o.Files[e.Path] && !e.Files[o.Path] {
					drop[e.Path], changed = true, true
					break
				}
			}
		}
	}
	run.Entries = slices.DeleteFunc(run.Entries, func(e EntryCoverage) bool { return drop[e.Path] })
	run.Contexts = slices.DeleteFunc(run.Contexts, func(c *Context) bool { return drop[c.Entry] })
}

var pipelineKeys = []string{"trigger", "pr", "schedules", "resources", "stages", "jobs", "steps", "extends"}

// looksLikePipeline: a mapping with a pipeline key, where stages/jobs/steps are sequences
// (a GitHub Actions workflow has an `on` key and a `jobs` mapping).
func looksLikePipeline(root *yaml.Node) bool {
	if root == nil || root.Kind != yaml.MappingNode {
		return false
	}
	found := false
	for i := 0; i+1 < len(root.Content); i += 2 {
		key, value := root.Content[i].Value, root.Content[i+1]
		if key == "on" {
			return false
		}
		if slices.Contains([]string{"stages", "jobs", "steps"}, key) && value.Kind != yaml.SequenceNode {
			return false
		}
		found = found || slices.Contains(pipelineKeys, key)
	}
	return found
}

// templateRefs collects the literal `template:` values a file includes where Azure Pipelines
// reads them (SPEC §6.4): a list item (stages, jobs, steps, variables, also inside template
// parameters) or `extends:`, through `${{ }}` keys, below the top-level keys a pipeline or
// template has. A `template:` key anywhere else (another tool's YAML, even in a list) includes
// nothing, so it cannot hide a pipeline from discovery.
func templateRefs(root *yaml.Node) []string {
	var refs []string
	var walk func(n *yaml.Node, includes bool)
	walk = func(n *yaml.Node, includes bool) {
		switch n.Kind {
		case yaml.SequenceNode:
			for _, c := range n.Content {
				walk(c, true)
			}
		case yaml.MappingNode:
			for i := 0; i+1 < len(n.Content); i += 2 {
				k, v := n.Content[i], n.Content[i+1]
				if s, ok := yamlx.Scalar(v); ok && includes && k.Value == "template" {
					refs = append(refs, s)
					continue
				}
				walk(v, k.Value == "extends" || includes && strings.HasPrefix(k.Value, "${{"))
			}
		}
	}
	var top func(m *yaml.Node)
	top = func(m *yaml.Node) {
		if m == nil || m.Kind != yaml.MappingNode {
			return
		}
		for i := 0; i+1 < len(m.Content); i += 2 {
			k, v := m.Content[i].Value, m.Content[i+1]
			switch {
			case strings.HasPrefix(k, "${{"):
				top(v)
			case slices.Contains(templateKeys, k):
				walk(v, k == "extends")
			}
		}
	}
	top(root)
	return refs
}

// templateKeys are the top-level keys under which a pipeline or template includes others.
var templateKeys = []string{"stages", "jobs", "steps", "variables", "parameters", "extends"}

// resolveTemplate resolves a template reference from the including file (SPEC §6.4). kind is
// "" for a readable location, else the reason it is not read. `path@alias` is read from the
// checkout mapped to alias, relative to its root; `@self` is the scanned repository (relative
// to the including file from a file of the scanned repository, to its root from a mapped
// checkout); an unqualified path stays in the including file's repository, relative to the
// including file. A leading '/' is always the root.
func (b *Builder) resolveTemplate(from, fromAlias, ref string) (target, alias, kind string) {
	ref = strings.TrimSpace(ref)
	if yamlx.IsExpression(ref) {
		return "", "", ReasonUnresolvedTemplatePath
	}
	alias = fromAlias
	relative := true
	if i := strings.LastIndexByte(ref, '@'); i >= 0 {
		ref, alias = ref[:i], ref[i+1:]
		if alias == "self" {
			alias = ""
		} else if b.repos[alias] == nil {
			return "", "", ReasonExternalTemplate
		}
		relative = alias == "" && fromAlias == ""
	}
	switch {
	case strings.HasPrefix(ref, "/"):
		ref = strings.TrimPrefix(ref, "/")
	case relative:
		ref = path.Join(path.Dir(from), ref)
	}
	clean, reason := source.Clean(ref)
	if reason != "" {
		return "", "", reason
	}
	return clean, alias, ""
}

// model expands one entry point and records its coverage.
func (b *Builder) model(run *Run, entry string) {
	f, reason := b.load(entry, "")
	if reason == "" && (f.Root == nil || f.Root.Kind != yaml.MappingNode) {
		reason = yamlx.ReasonUnsupportedYaml
	}
	if reason != "" {
		run.Entries = append(run.Entries, EntryCoverage{Path: entry, Status: NotEvaluated, Reasons: []string{reason}})
		return
	}
	e := &expander{b: b, ctx: &Context{Entry: entry, File: f}, reasons: map[string]bool{}, files: map[string]bool{}}
	e.useFile(f)
	e.stack = []string{"\x00" + entry}
	e.pipeline(f)
	cov := EntryCoverage{Path: entry, Status: Evaluated, Files: e.files}
	for r := range e.reasons {
		cov.Reasons = append(cov.Reasons, r)
	}
	slices.Sort(cov.Reasons)
	if len(cov.Reasons) > 0 {
		cov.Status = Partial
	}
	run.Entries = append(run.Entries, cov)
	run.Contexts = append(run.Contexts, e.ctx)
}
