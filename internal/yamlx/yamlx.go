// Package yamlx parses pipeline files with the restrictions of Azure Pipelines (SPEC §6.1)
// and maps references inside scalars back to exact source positions (SPEC §10.1).
package yamlx

import (
	"bytes"
	"errors"
	"io"
	"regexp"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"
)

// Reason codes produced here (the engine's catalog holds the same strings).
const (
	ReasonUnsupportedYaml = "UnsupportedYaml"
	ReasonLimitNodes      = "LimitNodes"
)

// File is one parsed file. Root is the top-level node of the first document, nil when the
// document is empty or could not be decoded.
type File struct {
	Path       string // repository-relative, '/' separated
	Data       []byte
	Root       *yaml.Node
	MultiDoc   bool // more than one document: never a pipeline
	Duplicate  bool // a mapping repeats a key; the last value is used
	lineStarts []int
}

var scalarTags = map[string]bool{"!!str": true, "!!int": true, "!!bool": true, "!!float": true, "!!null": true, "!!timestamp": true}

// Parse decodes data and checks it. The reason is "" when the file is usable, else
// UnsupportedYaml (invalid YAML, several documents, anchors, aliases, merge keys, complex
// keys, tags other than the core tag of the node's kind) or LimitNodes. The returned file
// keeps Root whenever the first document decoded, so discovery can tell whether an
// unsupported file looks like a pipeline.
func Parse(path string, data []byte, maxNodes int64) (*File, string) {
	f := &File{Path: path, Data: data, lineStarts: lineStarts(data)}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return f, ""
		}
		return f, ReasonUnsupportedYaml
	}
	if len(doc.Content) > 0 {
		f.Root = doc.Content[0]
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		f.MultiDoc = true
		return f, ReasonUnsupportedYaml
	}
	if f.Root != nil && f.Root.Kind == yaml.ScalarNode && f.Root.Tag == "!!null" {
		f.Root = nil
		return f, ""
	}
	count := int64(0)
	if reason := f.check(&doc, &count, maxNodes); reason != "" {
		return f, reason
	}
	return f, ""
}

func (f *File) check(n *yaml.Node, count *int64, maxNodes int64) string {
	*count++
	if *count > maxNodes {
		return ReasonLimitNodes
	}
	if n.Kind == yaml.AliasNode || n.Anchor != "" {
		return ReasonUnsupportedYaml
	}
	switch n.Kind {
	case yaml.MappingNode:
		if n.Tag != "!!map" {
			return ReasonUnsupportedYaml
		}
		seen := map[string]bool{}
		for i := 0; i+1 < len(n.Content); i += 2 {
			k := n.Content[i]
			if k.Kind != yaml.ScalarNode || (k.Value == "<<" && k.Tag == "!!merge") {
				return ReasonUnsupportedYaml
			}
			if seen[k.Value] {
				f.Duplicate = true
			}
			seen[k.Value] = true
		}
	case yaml.SequenceNode:
		if n.Tag != "!!seq" {
			return ReasonUnsupportedYaml
		}
	case yaml.ScalarNode:
		if !scalarTags[n.Tag] {
			return ReasonUnsupportedYaml
		}
	}
	for _, c := range n.Content {
		if reason := f.check(c, count, maxNodes); reason != "" {
			return reason
		}
	}
	return ""
}

// Get returns the value of key in mapping m, the last one when the key is repeated (the
// documented offline policy for duplicate keys), and the key node.
func Get(m *yaml.Node, key string) (value, keyNode *yaml.Node) {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil, nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			keyNode, value = m.Content[i], m.Content[i+1]
		}
	}
	return value, keyNode
}

// Scalar returns the value of a scalar node, and false for anything else.
func Scalar(n *yaml.Node) (string, bool) {
	if n == nil || n.Kind != yaml.ScalarNode {
		return "", false
	}
	return n.Value, true
}

// Position is a 1-based line and UTF-16 column with the byte offset in the file.
type Position struct {
	Line, Column, Offset int
}

// PositionOf returns the position of a node (yaml.v3 columns count code points).
func (f *File) PositionOf(n *yaml.Node) Position {
	return f.position(f.offset(n.Line, n.Column))
}

func (f *File) offset(line, column int) int {
	if line < 1 || line > len(f.lineStarts) {
		return 0
	}
	off := f.lineStarts[line-1]
	for i := 1; i < column && off < len(f.Data) && f.Data[off] != '\n'; i++ {
		_, size := utf8.DecodeRune(f.Data[off:])
		off += size
	}
	return off
}

func (f *File) position(off int) Position {
	line := 1
	for line < len(f.lineStarts) && f.lineStarts[line] <= off {
		line++
	}
	col := 1
	for _, r := range string(f.Data[f.lineStarts[line-1]:off]) {
		col += len(utf16.Encode([]rune{r}))
	}
	return Position{Line: line, Column: col, Offset: off}
}

func lineStarts(data []byte) []int {
	starts := []int{0}
	for i, b := range data {
		if b == '\n' {
			starts = append(starts, i+1)
		}
	}
	return starts
}

// macroPattern is what the agent substitutes: $( then a name of letters, digits, '.', '_',
// then ) (SPEC §7.3). Command substitution such as $(git rev-parse HEAD) does not match.
var macroPattern = regexp.MustCompile(`\$\(([A-Za-z0-9_.]+)\)`)

// Ref is a macro reference with its exact source position.
type Ref struct {
	Name string
	Position
}

// Macros returns the $(Name) references of a scalar. Each is located at its own '$' in the
// source: the literal macro text is searched after the scalar's start, in order. When the
// source cannot be trusted to contain it literally (a double-quoted scalar with escapes), the
// position is the scalar's start and the offset start+1+index keeps occurrences distinct.
func (f *File) Macros(n *yaml.Node) []Ref {
	value, ok := Scalar(n)
	if !ok {
		return nil
	}
	matches := macroPattern.FindAllStringSubmatchIndex(value, -1)
	if len(matches) == 0 {
		return nil
	}
	start := f.offset(n.Line, n.Column)
	end := len(f.Data)
	exact := true
	if n.Style&yaml.DoubleQuotedStyle != 0 {
		end, exact = doubleQuotedEnd(f.Data, start)
	}
	refs := make([]Ref, 0, len(matches))
	cursor := start
	for i, m := range matches {
		text := value[m[0]:m[1]]
		ref := Ref{Name: value[m[2]:m[3]]}
		if at := bytes.Index(f.Data[cursor:end], []byte(text)); exact && at >= 0 {
			ref.Position = f.position(cursor + at)
			cursor += at + len(text)
		} else {
			exact = false
			ref.Position = f.position(start)
			ref.Offset = start + 1 + i
		}
		refs = append(refs, ref)
	}
	return refs
}

// doubleQuotedEnd finds the closing quote of a double-quoted scalar starting at start; exact
// is false when the scalar contains escapes (the value text then differs from the source).
func doubleQuotedEnd(data []byte, start int) (end int, exact bool) {
	for i := start + 1; i < len(data); i++ {
		switch data[i] {
		case '\\':
			return len(data), false
		case '"':
			return i, true
		}
	}
	return len(data), false
}

// runtimeVariable matches a runtime expression that is the whole value and reads one
// variable: $[ variables['Name'] ] or $[ variables.Name ] (Microsoft: a runtime expression
// must be the entire right side of a definition).
var runtimeVariable = regexp.MustCompile(`^\$\[\s*variables(?:\[\s*'([A-Za-z0-9_.]+)'\s*\]|\.([A-Za-z0-9_]+))\s*\]$`)

// RuntimeVariable returns the variable read by a whole-value runtime expression.
func RuntimeVariable(value string) (string, bool) {
	m := runtimeVariable.FindStringSubmatch(strings.TrimSpace(value))
	if m == nil {
		return "", false
	}
	return m[1] + m[2], true
}

// IsExpression reports whether a value contains a template expression, a macro or a runtime
// expression, i.e. it cannot be read as a literal.
func IsExpression(value string) bool {
	return strings.Contains(value, "${{") || strings.Contains(value, "$(") || strings.Contains(value, "$[")
}
