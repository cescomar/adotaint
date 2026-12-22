// Package yamlx parses pipeline files with the restrictions of Azure Pipelines (SPEC §6.1)
// and maps references inside scalars back to exact source positions (SPEC §10.1).
package yamlx

import (
	"bytes"
	"errors"
	"io"
	"regexp"
	"slices"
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
	Path       string // repository-relative, '/' separated; `path@alias` for a mapped checkout
	Repo       string // alias of the mapped checkout the file comes from, "" for the scanned one
	Data       []byte
	Root       *yaml.Node
	MultiDoc   bool       // more than one document: never a pipeline
	Duplicate  *yaml.Node // the first repeated key of a mapping (the last value is used), nil when none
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
			if seen[k.Value] && f.Duplicate == nil {
				f.Duplicate = k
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

// Entry is a key/value pair of a mapping. Cond is the innermost ${{ if/elseif/else/each }}
// key that contains the pair, nil when the pair is unconditional. File and Path are where a
// pair copied from another mapping (a parameter's value merged by `${{ each }}`, SPEC §6.3)
// physically is: nil and "" for the mapping's own pairs.
type Entry struct {
	Key, Value, Cond *yaml.Node
	File             *File
	Path             string
}

var expressionKey = regexp.MustCompile(`^\$\{\{\s*(if|elseif|else|each|insert)\b`)

// Entries flattens a mapping: pairs under ${{ if }}, ${{ elseif }}, ${{ else }}, ${{ each }}
// and ${{ insert }} keys are returned with every branch (expressions are not evaluated,
// SPEC §6.3). dynamic is the first key that is another expression (a computed key), which
// cannot be modeled; nil when none.
func Entries(m *yaml.Node) (entries []Entry, dynamic *yaml.Node) { return EntriesWith(m, nil) }

// EntriesWith is Entries where expand may stand for the pairs of an `${{ each }}` key (ok
// true), cond being the conditional key around it; its dynamic (a node of m) counts as a
// computed key.
func EntriesWith(m *yaml.Node, expand func(key, value, cond *yaml.Node) (copied []Entry, dynamic *yaml.Node, ok bool)) (entries []Entry, dynamic *yaml.Node) {
	var walk func(m, cond *yaml.Node)
	walk = func(m, cond *yaml.Node) {
		if m == nil || m.Kind != yaml.MappingNode {
			return
		}
		for i := 0; i+1 < len(m.Content); i += 2 {
			k, v := m.Content[i], m.Content[i+1]
			if !strings.HasPrefix(strings.TrimSpace(k.Value), "${{") {
				entries = append(entries, Entry{Key: k, Value: v, Cond: cond})
				continue
			}
			kind := expressionKey.FindStringSubmatch(k.Value)
			if kind == nil || v.Kind != yaml.MappingNode {
				if dynamic == nil {
					dynamic = k
				}
				continue
			}
			if kind[1] == "each" && expand != nil {
				if copied, d, ok := expand(k, v, cond); ok {
					entries = append(entries, copied...)
					if dynamic == nil {
						dynamic = d
					}
					continue
				}
			}
			inner := k
			if kind[1] == "insert" {
				inner = cond
			}
			walk(v, inner)
		}
	}
	walk(m, nil)
	return entries, dynamic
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
	for i := 1; i < column && off < len(f.Data) && f.Data[off] != '\n' && f.Data[off] != '\r'; i++ {
		_, size := utf8.DecodeRune(f.Data[off:])
		off += size
	}
	return off
}

func (f *File) position(off int) Position { return f.positionAfter(Position{}, off) }

// positionAfter is position, counting from an earlier position of the file (zero: none).
func (f *File) positionAfter(p Position, off int) Position {
	line, col, from := p.Line, p.Column, p.Offset
	if line == 0 {
		line, col, from = 1, 1, f.lineStarts[0]
	}
	for line < len(f.lineStarts) && f.lineStarts[line] <= off {
		from, col = f.lineStarts[line], 1
		line++
	}
	for from < off {
		r, size := utf8.DecodeRune(f.Data[from:off])
		col += max(utf16.RuneLen(r), 1)
		from += size
	}
	return Position{Line: line, Column: col, Offset: off}
}

func lineStarts(data []byte) []int {
	starts := []int{0}
	if bytes.HasPrefix(data, []byte("\xef\xbb\xbf")) {
		starts[0] = 3 // yaml.v3 columns start after a UTF-8 byte order mark
	}
	for i, b := range data {
		// YAML line breaks are \n, \r\n and a lone \r (yaml.v3 counts lines the same way).
		if b == '\n' || b == '\r' && (i+1 == len(data) || data[i+1] != '\n') {
			starts = append(starts, i+1)
		}
	}
	return starts
}

// macroPattern is what the agent substitutes: $( then a name of letters, digits, '.', '_',
// '-' (resource aliases such as resources.pipeline.up-stream.sourceBranch), then ) (SPEC §7.3).
// Command substitution such as $(git rev-parse HEAD) does not match.
var macroPattern = regexp.MustCompile(`\$\(([A-Za-z0-9_.-]+)\)`)

// expressionPattern is a template expression ${{ ... }}; Name is its inner text.
var expressionPattern = regexp.MustCompile(`\$\{\{(.*?)\}\}`)

// Ref is a reference with its source position. Exact is false when the position is the
// scalar's start because the text could not be located in the source.
type Ref struct {
	Name  string
	Exact bool
	Position
}

// Macros returns the $(Name) references of a scalar (see locate for positions).
func (f *File) Macros(n *yaml.Node) []Ref { return f.locate(n, macroPattern) }

// Expressions returns the ${{ ... }} expressions of a scalar, Name being the inner text.
// The text is for rule logic only and must never be written to an output.
func (f *File) Expressions(n *yaml.Node) []Ref { return f.locate(n, expressionPattern) }

// Find returns the matches of re in a scalar, Name being its first group (see locate for
// positions). The text is for rule logic only and must never be written to an output.
func (f *File) Find(n *yaml.Node, re *regexp.Regexp) []Ref { return f.locate(n, re) }

// locate finds re in a scalar's value and places each match at its own position in the
// source: the literal text is searched inside the scalar's source span, in order. A block
// scalar's span starts on the line after its indicator, so a comment on the indicator line is
// never matched; plain and quoted scalars cannot contain comments. When the source cannot be
// trusted to contain the text literally (a double-quoted scalar with escapes, or text not
// found), the position is the scalar's start and the offset start+1+index-in-value keeps
// occurrences distinct.
func (f *File) locate(n *yaml.Node, re *regexp.Regexp) []Ref {
	value, ok := Scalar(n)
	if !ok {
		return nil
	}
	matches := re.FindAllStringSubmatchIndex(value, -1)
	if len(matches) == 0 {
		return nil
	}
	start := f.offset(n.Line, n.Column)
	from, end, exact := start, len(f.Data), true
	switch {
	case n.Style&(yaml.LiteralStyle|yaml.FoldedStyle) != 0:
		if n.Line < len(f.lineStarts) {
			from = f.lineStarts[n.Line]
		} else {
			exact = false
		}
	case n.Style&yaml.DoubleQuotedStyle != 0:
		end, exact = doubleQuotedEnd(f.Data, start)
	}
	refs := make([]Ref, 0, len(matches))
	cursor := from
	var last Position // the previous match: counting restarts there, not at the line's start
	for _, m := range matches {
		text := value[m[0]:m[1]]
		ref := Ref{Name: value[m[2]:m[3]]}
		if at := bytes.Index(f.Data[cursor:end], []byte(text)); exact && at >= 0 {
			ref.Exact = true
			ref.Position = f.positionAfter(last, cursor+at)
			last = ref.Position
			cursor += at + len(text)
		} else {
			exact = false
			ref.Position = f.position(start)
			ref.Offset = min(start+1+m[0], len(f.Data)) // a key, not a location: stays in the file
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

// Runtime expressions $[ ... ] are the whole right side of a variable definition (Microsoft).
// They are not evaluated: what matters is which variables' text can reach the result.
var (
	runtimeToken = regexp.MustCompile(`'(?:[^']|'')*'|[A-Za-z_][A-Za-z0-9_.]*|[0-9][0-9.]*|\S`)
	// Functions whose result is a boolean or a number: no text of their arguments survives.
	runtimeNoText = map[string]bool{"and": true, "or": true, "not": true, "xor": true, "eq": true, "ne": true,
		"gt": true, "ge": true, "lt": true, "le": true, "in": true, "notin": true, "contains": true,
		"containsvalue": true, "startswith": true, "endswith": true, "length": true, "counter": true}
	// Functions whose result is (part of) the text of some arguments: their indexes, nil for all.
	// iif returns its second or third argument; replace keeps the input and inserts the
	// replacement, never the searched text.
	runtimeText = map[string][]int{"coalesce": nil, "format": nil, "join": nil, "lower": nil, "upper": nil,
		"split": nil, "trim": nil, "converttojson": nil, "replace": {0, 2}, "iif": {1, 2}}
)

// RuntimeReferences reads a value that is a whole runtime expression $[ ... ] (ok false
// otherwise: `$[` inside text is plain text). refs are the variables whose text can reach the
// result: variables['X'] / variables.X outside quoted literals, through text functions, never
// through a function that returns a boolean or a number nor through iif's condition. dynamic
// is true when text from anything else can reach it (an output variable of another job, an
// unknown function, an expression that does not parse): it is not followed.
func RuntimeReferences(value string) (refs []string, ok, dynamic bool) {
	v := strings.TrimSpace(value)
	if !strings.HasPrefix(v, "$[") || !strings.HasSuffix(v, "]") {
		return nil, false, false
	}
	p := &runtimeParser{toks: runtimeToken.FindAllString(v[2:len(v)-1], -1)}
	p.expr(true)
	if p.i < len(p.toks) {
		p.dynamic = true
	}
	return p.refs, true, p.dynamic
}

// runtimeParser walks the tokens of a runtime expression. carry tells whether the text of the
// expression being read can reach the result.
type runtimeParser struct {
	toks    []string
	i       int
	refs    []string
	dynamic bool
}

func (p *runtimeParser) peek() string {
	if p.i < len(p.toks) {
		return p.toks[p.i]
	}
	return ""
}

func (p *runtimeParser) next() string {
	t := p.peek()
	p.i++
	return t
}

func (p *runtimeParser) expr(carry bool) {
	t := p.next()
	switch {
	case t == "":
		p.dynamic = true
	case t[0] == '\'' || t[0] >= '0' && t[0] <= '9': // a literal
	case t[0] == '_' || t[0] >= 'A' && t[0] <= 'Z' || t[0] >= 'a' && t[0] <= 'z':
		lower := strings.ToLower(t)
		switch {
		case p.peek() == "(":
			p.next()
			p.call(lower, carry)
		case lower == "true" || lower == "false" || lower == "null":
		case lower == "variables" && p.peek() == "[":
			p.next()
			name := p.next()
			if len(name) < 2 || name[0] != '\'' || p.next() != "]" {
				p.dynamic = true
			} else if carry {
				p.refs = append(p.refs, strings.ReplaceAll(name[1:len(name)-1], "''", "'"))
			}
		case strings.HasPrefix(lower, "variables.") && len(t) > len("variables."):
			if carry {
				p.refs = append(p.refs, t[len("variables."):])
			}
		default: // another context (dependencies, stageDependencies, pipeline, ...): not followed
			p.dynamic = p.dynamic || carry
			for p.peek() == "[" {
				p.next()
				p.expr(false)
				if p.next() != "]" {
					p.dynamic = true
					return
				}
			}
		}
	default:
		p.dynamic = p.dynamic || carry
	}
}

// call reads the arguments of function name up to its closing parenthesis.
func (p *runtimeParser) call(name string, carry bool) {
	reaching, isText := runtimeText[name]
	if !isText && !runtimeNoText[name] {
		p.dynamic = p.dynamic || carry // an unknown function: its result is not followed
	}
	if p.peek() == ")" {
		p.next()
		return
	}
	for arg := 0; ; arg++ {
		p.expr(carry && isText && (reaching == nil || slices.Contains(reaching, arg)))
		switch p.next() {
		case ",":
		case ")":
			return
		default:
			p.dynamic = true
			return
		}
	}
}

// IsExpression reports whether a value contains a template expression, a macro or a runtime
// expression, i.e. it cannot be read as a literal.
func IsExpression(value string) bool {
	return strings.Contains(value, "${{") || strings.Contains(value, "$(") || strings.Contains(value, "$[")
}
