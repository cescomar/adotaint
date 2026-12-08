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

// split separates a model path into the repository path and the alias of a mapped checkout
// ("" for the scanned repository). Files of a mapped checkout are named `path@alias`, as
// Azure Pipelines references them.
func (b *Builder) split(p string) (rel, alias string) {
	if i := strings.LastIndexByte(p, '@'); i >= 0 && b.repos[p[i+1:]] != nil {
		return p[:i], p[i+1:]
	}
	return p, ""
}

// load reads and parses a model path once; the reason is "" when usable.
func (b *Builder) load(p string) (*yamlx.File, string) {
	if l, ok := b.cache[p]; ok {
		return l.file, l.reason
	}
	var l loaded
	root := b.root
	rel, alias := b.split(p)
	if alias != "" {
		root = b.repos[alias]
	}
	data, reason := root.Read(rel)
	if reason != "" {
		l = loaded{reason: reason}
	} else {
		l.file, l.reason = yamlx.Parse(p, data, b.limits.NodesPerFile)
	}
	b.cache[p] = l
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
		if _, reason := b.load(clean); reason != "" && reason != yamlx.ReasonUnsupportedYaml && reason != yamlx.ReasonLimitNodes &&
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
	included := map[string]bool{}
	var candidates []string
	for _, p := range files {
		f, reason := b.load(p)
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
			if target, kind := b.resolveTemplate(p, ref); kind == "" {
				included[target] = true
			}
		}
		if looksLikePipeline(f.Root) {
			candidates = append(candidates, p)
		}
	}
	for _, p := range candidates {
		if !included[p] {
			b.model(run, p)
		}
	}
	return run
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

// templateRefs collects every literal `template:` value in a file (inclusions for discovery).
func templateRefs(n *yaml.Node) []string {
	var refs []string
	if n.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(n.Content); i += 2 {
			if v, ok := yamlx.Scalar(n.Content[i+1]); ok && n.Content[i].Value == "template" {
				refs = append(refs, v)
			}
		}
	}
	for _, c := range n.Content {
		refs = append(refs, templateRefs(c)...)
	}
	return refs
}

// resolveTemplate resolves a template reference from the including file (SPEC §6.4). kind is
// "" for a readable location, else the reason it is not read. `path@alias` is read from the
// checkout mapped to alias, `@self` is the scanned repository (also from a mapped checkout);
// an unqualified path stays in the including file's repository. A path is relative to the
// including file when it stays in the same repository, else to the target repository's root;
// a leading '/' is always the root.
func (b *Builder) resolveTemplate(including, ref string) (target, kind string) {
	ref = strings.TrimSpace(ref)
	if yamlx.IsExpression(ref) {
		return "", ReasonUnresolvedTemplatePath
	}
	from, fromAlias := b.split(including)
	to := fromAlias
	if i := strings.LastIndexByte(ref, '@'); i >= 0 {
		ref, to = ref[:i], ref[i+1:]
		if to == "self" {
			to = ""
		} else if b.repos[to] == nil {
			return "", ReasonExternalTemplate
		}
	}
	switch {
	case strings.HasPrefix(ref, "/"):
		ref = strings.TrimPrefix(ref, "/")
	case to == fromAlias:
		ref = path.Join(path.Dir(from), ref)
	}
	clean, reason := source.Clean(ref)
	if reason != "" {
		return "", reason
	}
	if to != "" {
		clean += "@" + to
	}
	return clean, ""
}

// model expands one entry point and records its coverage.
func (b *Builder) model(run *Run, entry string) {
	f, reason := b.load(entry)
	if reason == "" && (f.Root == nil || f.Root.Kind != yaml.MappingNode) {
		reason = yamlx.ReasonUnsupportedYaml
	}
	if reason != "" {
		run.Entries = append(run.Entries, EntryCoverage{Path: entry, Status: NotEvaluated, Reasons: []string{reason}})
		return
	}
	e := &expander{b: b, ctx: &Context{Entry: entry, File: f}, reasons: map[string]bool{}, files: map[string]bool{}}
	e.useFile(f)
	e.stack = []string{entry}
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
