// Package config loads the operator's config file (SPEC §8). The file is trusted because the
// operator names it, but it is parsed with the same restrictions as pipeline files, and every
// unknown key, rule id or parameter is an error: a typo must not fall back to defaults.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/cescomar/adotaint/internal/rules"
)

// MaxFileSize bounds the config file read.
const MaxFileSize = 1 << 20

// Limits bound the work spent on one scan (SPEC §5.2).
type Limits struct {
	BytesPerFile            int64 `yaml:"bytesPerFile"`
	FilesPerEntryPoint      int64 `yaml:"filesPerEntryPoint"`
	InclusionsPerEntryPoint int64 `yaml:"inclusionsPerEntryPoint"`
	NestingDepth            int64 `yaml:"nestingDepth"`
	TotalBytes              int64 `yaml:"totalBytes"`
	NodesPerFile            int64 `yaml:"nodesPerFile"`
}

// Suppression accepts one finding, by fingerprint, until Expires (valid through that day, UTC).
type Suppression struct {
	Rule        string
	Fingerprint string
	Reason      string
	Expires     time.Time
}

// Config is a validated configuration.
type Config struct {
	EntryPoints      []string
	DiscoveryExclude []string
	Disabled         []string
	Parameters       map[string]map[string]any // rule id -> overridden parameters only
	Severity         map[string]rules.Severity
	Suppressions     []Suppression
	BaselineExpires  *time.Time
	Limits           Limits
}

// Default is the configuration used when no file is given.
func Default() Config {
	return Config{
		DiscoveryExclude: []string{"node_modules", "vendor"},
		Parameters:       map[string]map[string]any{},
		Severity:         map[string]rules.Severity{},
		Limits: Limits{
			BytesPerFile:            1 << 20,
			FilesPerEntryPoint:      100,
			InclusionsPerEntryPoint: 2000,
			NestingDepth:            100,
			TotalBytes:              64 << 20,
			NodesPerFile:            200000,
		},
	}
}

// IsDisabled reports whether the config disables the rule.
func (c Config) IsDisabled(id string) bool { return slices.Contains(c.Disabled, id) }

// EffectiveParameters returns the rule's defaults overlaid with the config's values.
func (c Config) EffectiveParameters(r rules.Rule) map[string]any {
	out := make(map[string]any, len(r.Parameters))
	for k, v := range r.Parameters {
		out[k] = v
	}
	for k, v := range c.Parameters[r.ID] {
		out[k] = v
	}
	return out
}

// EffectiveSeverity returns the config's severity for the rule, or the rule's own.
func (c Config) EffectiveSeverity(r rules.Rule) rules.Severity {
	if s, ok := c.Severity[r.ID]; ok {
		return s
	}
	return r.Severity
}

// Load reads and validates a config file.
func Load(path string, catalog []rules.Rule) (Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return Config{}, fmt.Errorf("config: %w", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, MaxFileSize+1))
	if err != nil {
		return Config{}, fmt.Errorf("config: %w", err)
	}
	if len(data) > MaxFileSize {
		return Config{}, fmt.Errorf("config: larger than %d bytes", MaxFileSize)
	}
	return Parse(data, catalog)
}

type rawConfig struct {
	EntryPoints []string `yaml:"entryPoints"`
	Discovery   *struct {
		Exclude []string `yaml:"exclude"`
	} `yaml:"discovery"`
	Rules *struct {
		Disabled   []string                        `yaml:"disabled"`
		Parameters map[string]map[string]yaml.Node `yaml:"parameters"`
		Severity   map[string]string               `yaml:"severity"`
	} `yaml:"rules"`
	Suppressions []struct {
		Rule        string `yaml:"rule"`
		Fingerprint string `yaml:"fingerprint"`
		Reason      string `yaml:"reason"`
		Expires     string `yaml:"expires"`
	} `yaml:"suppressions"`
	BaselineExpires *string              `yaml:"baselineExpires"`
	Limits          map[string]yaml.Node `yaml:"limits"`
}

var fingerprintPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Parse validates config data against the rule catalog and returns every problem found.
func Parse(data []byte, catalog []rules.Rule) (Config, error) {
	doc, err := parseDocument(data)
	if err != nil {
		return Config{}, fmt.Errorf("config: %w", err)
	}
	cfg := Default()
	if doc == nil {
		return cfg, nil
	}
	var raw rawConfig
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&raw); err != nil {
		return Config{}, fmt.Errorf("config: %w", err)
	}

	byID := map[string]rules.Rule{}
	for _, r := range catalog {
		byID[r.ID] = r
	}
	var errs []error
	add := func(format string, args ...any) { errs = append(errs, fmt.Errorf("config: "+format, args...)) }

	if raw.EntryPoints != nil && len(raw.EntryPoints) == 0 {
		add("entryPoints: expected at least one path (omit entryPoints for discovery)")
	}
	cfg.EntryPoints = raw.EntryPoints
	checkList("entryPoints", raw.EntryPoints, add)
	// Defaults stay unless exclude is given; `exclude: []` clears them on purpose.
	if raw.Discovery != nil && raw.Discovery.Exclude != nil {
		cfg.DiscoveryExclude = raw.Discovery.Exclude
		checkList("discovery.exclude", raw.Discovery.Exclude, add)
	}
	if raw.Rules != nil {
		cfg.Disabled = raw.Rules.Disabled
		checkList("rules.disabled", raw.Rules.Disabled, add)
		for _, id := range raw.Rules.Disabled {
			if _, ok := byID[id]; !ok {
				add("rules.disabled: unknown rule %q", id)
			}
		}
		for _, id := range sortedKeys(raw.Rules.Severity) {
			value := raw.Rules.Severity[id]
			if _, ok := byID[id]; !ok {
				add("rules.severity: unknown rule %q", id)
				continue
			}
			sev, ok := rules.ParseSeverity(value)
			if !ok {
				add("rules.severity.%s: %q is not one of Critical, High, Medium, Low, Info (exact spelling)", id, value)
				continue
			}
			cfg.Severity[id] = sev
		}
		for _, id := range sortedKeys(raw.Rules.Parameters) {
			r, ok := byID[id]
			if !ok {
				add("rules.parameters: unknown rule %q", id)
				continue
			}
			cfg.Parameters[id] = parseParameters(r, raw.Rules.Parameters[id], add)
		}
	}
	for i, s := range raw.Suppressions {
		where := fmt.Sprintf("suppressions[%d]", i)
		if _, ok := byID[s.Rule]; !ok {
			add("%s.rule: unknown rule %q", where, s.Rule)
		}
		if !fingerprintPattern.MatchString(s.Fingerprint) {
			add("%s.fingerprint: expected 64 lowercase hex characters (from a report)", where)
		}
		if strings.TrimSpace(s.Reason) == "" {
			add("%s.reason: required", where)
		}
		expires, err := time.Parse(time.DateOnly, s.Expires)
		if err != nil {
			add("%s.expires: %q is not a date (YYYY-MM-DD)", where, s.Expires)
		}
		cfg.Suppressions = append(cfg.Suppressions, Suppression{Rule: s.Rule, Fingerprint: s.Fingerprint, Reason: s.Reason, Expires: expires})
	}
	if raw.BaselineExpires != nil {
		t, err := time.Parse(time.DateOnly, *raw.BaselineExpires)
		if err != nil {
			add("baselineExpires: %q is not a date (YYYY-MM-DD)", *raw.BaselineExpires)
		}
		cfg.BaselineExpires = &t
	}
	if raw.Limits != nil {
		parseLimits(raw.Limits, &cfg.Limits, add)
	}
	if err := errors.Join(errs...); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// parseDocument enforces the restrictions of SPEC §6.1 on the config too: one document,
// no anchors, aliases, merge keys, complex keys or non-core tags, no duplicate keys.
func parseDocument(data []byte) (*yaml.Node, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, nil
		}
		return nil, err
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("only one YAML document is allowed")
	}
	if err := checkNode(&doc); err != nil {
		return nil, err
	}
	root := doc.Content[0]
	if root.Kind == yaml.ScalarNode && root.Tag == "!!null" {
		return nil, nil // empty document, comments only, or a bare '~'
	}
	if root.Kind != yaml.MappingNode {
		return nil, errors.New("the top level must be a mapping")
	}
	if err := checkTypes(root, ""); err != nil {
		return nil, err
	}
	return &doc, nil
}

// checkTypes enforces YAML types before Go's coercions (a bare 23 or true must not become
// the string "23" or "true", a null must not silently empty a list). Every scalar is a
// non-null string, except limits (integers), dates (string or timestamp) and rule
// parameters, which are typed against the rule's defaults later.
func checkTypes(n *yaml.Node, path string) error {
	switch n.Kind {
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			child := path + "." + n.Content[i].Value
			if path == "" {
				child = n.Content[i].Value
			}
			if strings.HasPrefix(child, "rules.parameters.") && strings.Count(child, ".") >= 3 {
				continue
			}
			if err := checkTypes(n.Content[i+1], child); err != nil {
				return err
			}
		}
	case yaml.SequenceNode:
		for _, c := range n.Content {
			if err := checkTypes(c, path+"[]"); err != nil {
				return err
			}
		}
	case yaml.ScalarNode:
		want := []string{"!!str"}
		switch {
		case strings.HasPrefix(path, "limits."):
			want = []string{"!!int"}
		case path == "baselineExpires" || path == "suppressions[].expires":
			want = []string{"!!str", "!!timestamp"}
		}
		if !slices.Contains(want, n.Tag) {
			return fmt.Errorf("line %d: %s: expected %s, got %s", n.Line, path, strings.Join(want, " or "), n.Tag)
		}
	}
	return nil
}

var scalarTags = map[string]bool{"!!str": true, "!!int": true, "!!bool": true, "!!float": true, "!!null": true, "!!timestamp": true}

func checkNode(n *yaml.Node) error {
	if n.Kind == yaml.AliasNode || n.Anchor != "" {
		return fmt.Errorf("line %d: anchors and aliases are not supported", n.Line)
	}
	// The tag must be the core tag of the node's kind: `!!null {...}` or `!!map [...]` would
	// otherwise change how the value is read.
	switch n.Kind {
	case yaml.MappingNode:
		if n.Tag != "!!map" {
			return fmt.Errorf("line %d: tag %q is not supported on a mapping", n.Line, n.Tag)
		}
	case yaml.SequenceNode:
		if n.Tag != "!!seq" {
			return fmt.Errorf("line %d: tag %q is not supported on a sequence", n.Line, n.Tag)
		}
	case yaml.ScalarNode:
		if !scalarTags[n.Tag] {
			return fmt.Errorf("line %d: tag %q is not supported", n.Line, n.Tag)
		}
	}
	if n.Kind == yaml.MappingNode {
		seen := map[string]bool{}
		for i := 0; i+1 < len(n.Content); i += 2 {
			k := n.Content[i]
			if k.Kind != yaml.ScalarNode {
				return fmt.Errorf("line %d: complex mapping keys are not supported", k.Line)
			}
			if k.Value == "<<" && k.Tag == "!!merge" {
				return fmt.Errorf("line %d: merge keys are not supported", k.Line)
			}
			if seen[k.Value] {
				return fmt.Errorf("line %d: duplicate key %q", k.Line, k.Value)
			}
			seen[k.Value] = true
		}
	}
	for _, c := range n.Content {
		if err := checkNode(c); err != nil {
			return err
		}
	}
	return nil
}

// parseParameters type-checks overrides against the rule's defaults, then runs the rule's
// Validate on the effective parameters.
func parseParameters(r rules.Rule, raw map[string]yaml.Node, add func(string, ...any)) map[string]any {
	out := map[string]any{}
	for _, name := range sortedKeys(raw) {
		node := raw[name]
		where := fmt.Sprintf("rules.parameters.%s.%s", r.ID, name)
		def, ok := r.Parameters[name]
		if !ok {
			add("%s: unknown parameter (known: %v)", where, rules.ParameterNames(r.Parameters))
			continue
		}
		v, err := decodeLike(&node, def)
		if err != nil {
			add("%s: %v", where, err)
			continue
		}
		out[name] = v
	}
	if r.Validate != nil {
		effective := map[string]any{}
		for k, v := range r.Parameters {
			effective[k] = v
		}
		for k, v := range out {
			effective[k] = v
		}
		for _, msg := range r.Validate(effective) {
			add("rules.parameters.%s: %s", r.ID, msg)
		}
	}
	return out
}

func decodeLike(n *yaml.Node, def any) (any, error) {
	switch def.(type) {
	case []string:
		if n.Kind != yaml.SequenceNode {
			return nil, errors.New("expected a list of strings")
		}
		list := make([]string, 0, len(n.Content))
		for _, c := range n.Content {
			if c.Kind != yaml.ScalarNode || c.Tag != "!!str" || c.Value == "" {
				return nil, fmt.Errorf("line %d: expected a non-empty string", c.Line)
			}
			list = append(list, c.Value)
		}
		return list, nil
	case int:
		var v int
		if n.Tag != "!!int" || n.Decode(&v) != nil || v < 1 {
			return nil, errors.New("expected a whole number >= 1")
		}
		return v, nil
	case bool:
		var v bool
		if n.Tag != "!!bool" || n.Decode(&v) != nil {
			return nil, errors.New("expected true or false")
		}
		return v, nil
	case string:
		if n.Kind != yaml.ScalarNode || n.Tag != "!!str" || n.Value == "" {
			return nil, errors.New("expected a non-empty string")
		}
		return n.Value, nil
	}
	return nil, fmt.Errorf("unsupported default type %T", def)
}

func parseLimits(raw map[string]yaml.Node, l *Limits, add func(string, ...any)) {
	fields := map[string]*int64{
		"bytesPerFile": &l.BytesPerFile, "filesPerEntryPoint": &l.FilesPerEntryPoint,
		"inclusionsPerEntryPoint": &l.InclusionsPerEntryPoint, "nestingDepth": &l.NestingDepth,
		"totalBytes": &l.TotalBytes, "nodesPerFile": &l.NodesPerFile,
	}
	for _, key := range sortedKeys(raw) {
		value := raw[key]
		dst, ok := fields[key]
		if !ok {
			add("limits.%s: unknown limit (known: %v)", key, sortedKeys(fields))
			continue
		}
		var v int64
		if value.Tag != "!!int" || value.Decode(&v) != nil || v < 1 {
			add("limits.%s: expected a whole number >= 1", key)
			continue
		}
		*dst = v
	}
}

func checkList(where string, list []string, add func(string, ...any)) {
	seen := map[string]bool{}
	for _, s := range list {
		if s == "" {
			add("%s: empty entry", where)
		}
		if seen[s] {
			add("%s: %q is listed twice", where, s)
		}
		seen[s] = true
	}
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}
