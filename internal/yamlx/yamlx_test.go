package yamlx

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

func TestParseRejects(t *testing.T) {
	cases := map[string]string{
		"anchor":        "a: &x 1\nb: 2\n",
		"alias":         "a: &x 1\nb: *x\n",
		"merge":         "a: {x: 1}\nb:\n  <<: {y: 2}\n",
		"complex key":   "? [a, b]\n: 1\n",
		"set":           "a: !!set {x}\n",
		"custom tag":    "a: !foo 1\n",
		"binary":        "a: !!binary aGk=\n",
		"null mapping":  "!!null {a: 1}\n",
		"two documents": "a: 1\n---\nb: 2\n",
		"invalid":       "steps:\n- script: echo \"x: y\n",
	}
	for name, data := range cases {
		if _, reason := Parse("f.yml", []byte(data), 1000); reason != ReasonUnsupportedYaml {
			t.Errorf("%s: reason %q, want UnsupportedYaml", name, reason)
		}
	}
	if f, reason := Parse("f.yml", []byte("a: 1\n---\nb: 2\n"), 1000); !f.MultiDoc || reason == "" {
		t.Error("multi-document not flagged")
	}
	if _, reason := Parse("f.yml", []byte("a: [1, 2, 3, 4, 5]\n"), 4); reason != ReasonLimitNodes {
		t.Errorf("node limit: %q", reason)
	}
	f, reason := Parse("f.yml", []byte("a: 1\na: 2\n"), 1000)
	if reason != "" || f.Duplicate == nil {
		t.Fatalf("duplicate keys: %q %v", reason, f.Duplicate)
	}
	if v, _ := Get(f.Root, "a"); v.Value != "2" {
		t.Errorf("Get must return the last value, got %q", v.Value)
	}
	if f, reason := Parse("f.yml", []byte("# nothing\n"), 1000); reason != "" || f.Root != nil {
		t.Errorf("empty file: %q %v", reason, f.Root)
	}
}

func TestMacrosPositions(t *testing.T) {
	src := "steps:\n" +
		"- script: echo $(Build.SourceBranch) $(x) $(git rev-parse HEAD)\n" + // plain
		"- script: |\n    a\n    b $(Build.SourceBranchName)\n" + // literal block
		"- script: \"🚀 $(A) é $(A)\"\n" + // double-quoted, non-BMP, repeated
		"- script: \"esc\\t $(B)\"\n" + // double-quoted with an escape: start of scalar
		"- script: 'it''s $(C)'\n"
	f, reason := Parse("f.yml", []byte(src), 1000)
	if reason != "" {
		t.Fatal(reason)
	}
	steps, _ := Get(f.Root, "steps")
	type want struct {
		name           string
		line, col, off int
	}
	check := func(i int, w []want) {
		t.Helper()
		v, _ := Get(steps.Content[i], "script")
		refs := f.Macros(v)
		if len(refs) != len(w) {
			t.Fatalf("step %d: %d refs, want %d", i, len(refs), len(w))
		}
		for j, r := range refs {
			if r.Name != w[j].name || r.Line != w[j].line || r.Column != w[j].col || (w[j].off >= 0 && r.Offset != w[j].off) {
				t.Errorf("step %d ref %d = %+v, want %+v", i, j, r, w[j])
			}
		}
	}
	check(0, []want{{"Build.SourceBranch", 2, 16, -1}, {"x", 2, 38, -1}})
	check(1, []want{{"Build.SourceBranchName", 5, 7, -1}})
	check(2, []want{{"A", 6, 15, -1}, {"A", 6, 22, -1}})                           // 🚀 counts 2 UTF-16 units, é one
	check(3, []want{{"B", 7, 11, strings.Index(src, `"esc`) + 1 + len("esc\t ")}}) // escapes: scalar start, offset by index in value
	check(4, []want{{"C", 8, 18, -1}})
}

// Which variables' text reaches a runtime expression's result; the rest is dynamic, never
// silently safe.
func TestRuntimeReferences(t *testing.T) {
	for in, want := range map[string]string{
		"$[ variables['Build.SourceBranchName'] ]":                         "Build.SourceBranchName",
		"$[variables.branch]":                                              "branch",
		"  $[ variables[ 'x.y' ] ]  ":                                      "x.y",
		"$[ replace(variables['Build.SourceBranch'], 'refs/heads/', '') ]": "Build.SourceBranch",
		"$[ coalesce(variables.a, format('{0}-x', variables['b'])) ]":      "a,b",
		"$[ eq(variables['Build.SourceBranch'], 'refs/heads/main') ]":      "",
		"$[ counter(variables['Build.SourceBranchName'], 0) ]":             "",
		"$[ dependencies.A.outputs['set.tag'] ]":                           "dynamic",
		"$[ format('{0}', dependencies.A.outputs['s.v'], variables.x) ]":   "x,dynamic",
		"$[ iif(true, 'it''s', variables['Build.RequestedFor']) ]":         "Build.RequestedFor",
		// iif returns one of its branches: a condition on untrusted text yields constants.
		"$[ iif(startsWith(variables['Build.SourceBranch'], 'refs/heads/release/'), 'Release', 'Debug') ]": "",
		"$[ iif(eq(variables.c, 'y'), variables.a, 'x') ]":                                                 "a",
		"$[ format('variables.source') ]":                                                                  "",
		"$[ format('it''s variables.b {0}', variables.a) ]":                                                "a",
		"$[ replace('abc', variables['x'], 'b') ]":                                                         "",
		"$[ format('{0}', eq(variables.a, 'x')) ]":                                                         "",
		"$[ format('{0}', iif(eq(variables.c, 'y'), 'p', 'q')) ]":                                          "",
		"$[ upper(unknownFunction(variables.a)) ]":                                                         "dynamic",
		"$[ coalesce(variables.a, ]":                                                                       "a,dynamic",
	} {
		refs, ok, dynamic := RuntimeReferences(in)
		got := strings.Join(refs, ",")
		if dynamic {
			got = strings.TrimPrefix(got+",dynamic", ",")
		}
		if !ok || got != want {
			t.Errorf("RuntimeReferences(%q) = %q %v, want %q", in, got, ok, want)
		}
	}
	for _, in := range []string{"build-$[ variables['x'] ]", "$(x)", "plain"} {
		if _, ok, _ := RuntimeReferences(in); ok {
			t.Errorf("RuntimeReferences(%q) read as a runtime expression", in)
		}
	}
}

// FuzzParse: no panic and positions stay inside the file, whatever the input.
func FuzzParse(f *testing.F) {
	seeds, _ := filepath.Glob("../../testdata/cases/*/*/repo/*.yml")
	for _, s := range seeds {
		if data, err := os.ReadFile(s); err == nil {
			f.Add(data)
		}
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		file, _ := Parse("f.yml", data, 10000)
		if file != nil && file.Root != nil {
			checkPositions(t, file, file.Root)
		}
	})
}

// checkPositions: every reference is inside the file; an exact one points at its own text,
// after the scalar's start (and after the indicator line of a block scalar), in order.
func checkPositions(t *testing.T, f *File, n *yaml.Node) {
	if n.Kind == yaml.ScalarNode {
		start := f.offset(n.Line, n.Column)
		if n.Style&(yaml.LiteralStyle|yaml.FoldedStyle) != 0 && n.Line < len(f.lineStarts) {
			start = f.lineStarts[n.Line]
		}
		for kind, refs := range map[string][]Ref{"$(%s)": f.Macros(n), "${{%s}}": f.Expressions(n)} {
			last := -1
			for _, r := range refs {
				if r.Offset < 0 || r.Offset > len(f.Data) || r.Line < 1 || r.Column < 1 {
					t.Fatalf("reference outside the file: %+v", r)
				}
				if !r.Exact {
					continue
				}
				text := fmt.Sprintf(kind, r.Name)
				if r.Offset < start || r.Offset <= last || !bytes.HasPrefix(f.Data[r.Offset:], []byte(text)) {
					t.Fatalf("exact reference %+v does not point at %q after the scalar start %d", r, text, start)
				}
				last = r.Offset
			}
		}
	}
	for _, c := range n.Content {
		checkPositions(t, f, c)
	}
}
