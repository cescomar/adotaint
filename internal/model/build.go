package model

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode/utf16"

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
	if e.Reason == source.ReasonTemplateNotFound {
		return fmt.Sprintf("entry point %q: no such file under the scanned root (names are case-sensitive); check entryPoints in the configuration, or the paths given", e.Path)
	}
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

// BuildDiscovered finds entry points (SPEC §5.3) and models them. Every candidate is modeled;
// one that another, fully modeled entry point expands is then a template of it (dropReached).
// Inclusion syntax alone never drops a candidate: a file that names a pipeline where Azure
// Pipelines never expands it (another tool's YAML, a parameter default) would hide it.
func (b *Builder) BuildDiscovered(exclude []string) *Run {
	run := &Run{Source: "Discovered"}
	files, incomplete := b.root.Discover(exclude)
	if incomplete {
		run.RunGaps = append(run.RunGaps, ReasonDiscoveryIncomplete)
	}
	for _, p := range files {
		f, reason := b.load(p, "")
		switch {
		case reason == "" && looksLikePipeline(f.Root):
			b.model(run, p)
		case reason == "":
		case reason == yamlx.ReasonUnsupportedYaml && f != nil && (looksLikePipeline(f.Root) || (f.Root == nil || f.MultiDoc) && pipelineText(f.Data)):
			// Looks like a pipeline but is not YAML this parser or Azure Pipelines accepts: report
			// it, never ignore it.
			b.model(run, p)
		case reason == yamlx.ReasonUnsupportedYaml:
			// invalid YAML or several documents of something else
		default:
			run.RunGaps = append(run.RunGaps, ReasonDiscoveryIncomplete) // unreadable or over a limit: may be a pipeline
		}
	}
	dropReached(run)
	return run
}

// dropReached removes discovered entry points that another entry point expands as a
// template, in the scanned repository or through @self from a mapped checkout. Only an entry
// point that was fully modeled (Evaluated, so every file it reached was expanded as what it
// includes) and is kept itself can make another redundant, and never one that reaches it back
// (an inclusion cycle).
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

var rootKey = regexp.MustCompile(`^["']?(trigger|stages|jobs|steps|extends|on)["']?[ \t]*:`)

// pipelineText is looksLikePipeline for a file that does not parse or holds several
// documents: among the lines indented as the first of their document, one starts with a key
// of a pipeline body and none with the `on:` of a GitHub Actions workflow.
func pipelineText(data []byte) bool {
	found, root := false, -1
	lines := strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(text(data))
	for _, line := range strings.Split(lines, "\n") {
		key := strings.TrimLeft(line, " ")
		switch {
		case strings.HasPrefix(line, "---"):
			root = -1
			continue
		case strings.TrimSpace(key) == "" || key[0] == '#' || key[0] == '%':
			continue
		case root < 0:
			root = len(line) - len(key)
		}
		if m := rootKey.FindStringSubmatch(key); m != nil && len(line)-len(key) == root {
			if m[1] == "on" {
				return false
			}
			found = true
		}
	}
	return found
}

// text decodes a file as YAML does: UTF-16 after a byte order mark, else UTF-8.
func text(data []byte) string {
	var order binary.ByteOrder
	switch {
	case bytes.HasPrefix(data, []byte{0xFF, 0xFE}):
		order = binary.LittleEndian
	case bytes.HasPrefix(data, []byte{0xFE, 0xFF}):
		order = binary.BigEndian
	default:
		return strings.TrimPrefix(string(data), "\uFEFF")
	}
	units := make([]uint16, 0, len(data)/2)
	for i := 2; i+1 < len(data); i += 2 {
		units = append(units, order.Uint16(data[i:]))
	}
	return string(utf16.Decode(units))
}

var wholeExpression = regexp.MustCompile(`(?s)^\s*\$\{\{.*\}\}\s*$`)

var pipelineKeys = []string{"trigger", "pr", "schedules", "resources", "stages", "jobs", "steps", "extends"}

// looksLikePipeline: a mapping with a pipeline key, where stages/jobs/steps are sequences or
// an expression that may insert one (a GitHub Actions workflow has an `on` key and a `jobs`
// mapping). A scalar `extends` (Vale, yamllint) is not one; an `extends` expression may
// insert a mapping, so it still counts.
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
		if slices.Contains([]string{"stages", "jobs", "steps"}, key) && value.Kind != yaml.SequenceNode && !wholeExpression.MatchString(value.Value) {
			return false
		}
		if key == "extends" && value.Kind != yaml.MappingNode && !strings.HasPrefix(value.Value, "${{") {
			continue
		}
		found = found || slices.Contains(pipelineKeys, key)
	}
	return found
}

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
	var e *expander
	if reason == "" {
		e = &expander{b: b, ctx: &Context{Entry: entry, File: f}, gaps: map[Gap]bool{}, files: map[string]bool{}}
		e.useFile(f)
		e.stack = []string{"\x00" + entry}
		if !e.pipeline(f) && len(e.gaps) == 0 && run.Source == "Explicit" {
			// Named as a pipeline, but no extends, stages, jobs or steps and no gap saying why:
			// nothing that runs was modeled (a variables-only file, another tool's YAML), so it
			// must not read as clean. Discovery keeps such files (a kustomization's `resources`).
			reason = yamlx.ReasonUnsupportedYaml
		}
	}
	if reason != "" {
		// The whole file is unusable: located at its start.
		gap := Gap{Reason: reason, File: entry, Line: 1, Column: 1}
		run.Entries = append(run.Entries, EntryCoverage{Path: entry, Status: NotEvaluated, Reasons: []string{reason}, Gaps: []Gap{gap}})
		return
	}
	cov := EntryCoverage{Path: entry, Status: Evaluated, Files: e.files, UnreadArguments: e.unreadArgs, Gaps: SortGaps(slices.Collect(maps.Keys(e.gaps)))}
	for _, g := range cov.Gaps {
		cov.Reasons = append(cov.Reasons, g.Reason)
	}
	slices.Sort(cov.Reasons)
	cov.Reasons = slices.Compact(cov.Reasons)
	if len(cov.Reasons) > 0 {
		cov.Status = Partial
	}
	run.Entries = append(run.Entries, cov)
	run.Contexts = append(run.Contexts, e.ctx)
}
