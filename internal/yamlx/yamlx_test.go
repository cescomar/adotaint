package yamlx

import (
	"os"
	"path/filepath"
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
	if reason != "" || !f.Duplicate {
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
	check(2, []want{{"A", 6, 15, -1}, {"A", 6, 22, -1}}) // 🚀 counts 2 UTF-16 units, é one
	v, _ := Get(steps.Content[3], "script")
	start := f.PositionOf(v)
	check(3, []want{{"B", 7, start.Column, start.Offset + 1}})
	check(4, []want{{"C", 8, 18, -1}})
}

func TestRuntimeVariable(t *testing.T) {
	for in, want := range map[string]string{
		"$[ variables['Build.SourceBranchName'] ]": "Build.SourceBranchName",
		"$[variables.branch]":                      "branch",
		"  $[ variables[ 'x.y' ] ]  ":              "x.y",
	} {
		if got, ok := RuntimeVariable(in); !ok || got != want {
			t.Errorf("RuntimeVariable(%q) = %q %v", in, got, ok)
		}
	}
	for _, in := range []string{"build-$[ variables['x'] ]", "$[ coalesce(variables['x'], 'y') ]", "$(x)"} {
		if _, ok := RuntimeVariable(in); ok {
			t.Errorf("RuntimeVariable(%q) accepted", in)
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

func checkPositions(t *testing.T, f *File, n *yaml.Node) {
	for _, r := range f.Macros(n) {
		if r.Offset < 0 || r.Offset > len(f.Data) || r.Line < 1 || r.Column < 1 {
			t.Fatalf("reference outside the file: %+v", r)
		}
	}
	for _, c := range n.Content {
		checkPositions(t, f, c)
	}
}
