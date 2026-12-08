package model

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cescomar/adotaint/internal/source"
)

func repo(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for rel, content := range files {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

var roomy = Limits{FilesPerEntryPoint: 100, InclusionsPerEntryPoint: 2000, NestingDepth: 100, NodesPerFile: 200000}

func builder(t *testing.T, dir string, lim Limits, bytesPerFile int64) *Builder {
	t.Helper()
	root, err := source.Open(dir, bytesPerFile, 64<<20)
	if err != nil {
		t.Fatal(err)
	}
	return NewBuilder(root, nil, lim)
}

func reasonsOf(t *testing.T, run *Run, entry string) []string {
	t.Helper()
	for _, e := range run.Entries {
		if e.Path == entry {
			return e.Reasons
		}
	}
	t.Fatalf("entry %s not modeled: %+v", entry, run.Entries)
	return nil
}

func TestLimits(t *testing.T) {
	chain := map[string]string{"p.yml": "steps:\n- template: t1.yml\n"}
	for i := 1; i <= 5; i++ {
		next := "- script: echo end\n"
		if i < 5 {
			next = "- template: t" + string(rune('0'+i+1)) + ".yml\n"
		}
		chain["t"+string(rune('0'+i))+".yml"] = "steps:\n" + next
	}
	repeated := map[string]string{"p.yml": "steps:\n" + strings.Repeat("- template: t.yml\n", 5), "t.yml": "steps:\n- script: echo x\n"}

	cases := map[string]struct {
		files map[string]string
		lim   Limits
		want  string
	}{
		"depth":      {chain, Limits{FilesPerEntryPoint: 100, InclusionsPerEntryPoint: 100, NestingDepth: 3, NodesPerFile: 1000}, ReasonLimitDepth},
		"files":      {chain, Limits{FilesPerEntryPoint: 3, InclusionsPerEntryPoint: 100, NestingDepth: 100, NodesPerFile: 1000}, ReasonLimitFileCount},
		"inclusions": {repeated, Limits{FilesPerEntryPoint: 100, InclusionsPerEntryPoint: 3, NestingDepth: 100, NodesPerFile: 1000}, ReasonLimitInclusions},
		"nodes":      {repeated, Limits{FilesPerEntryPoint: 100, InclusionsPerEntryPoint: 100, NestingDepth: 100, NodesPerFile: 6}, "LimitNodes"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			run, err := builder(t, repo(t, tc.files), tc.lim, 1<<20).BuildExplicit([]string{"p.yml"})
			if err != nil {
				t.Fatal(err)
			}
			got := reasonsOf(t, run, "p.yml")
			if !slices.Contains(got, tc.want) || run.Entries[0].Status == Evaluated {
				t.Fatalf("reasons %v (status %s), want %s", got, run.Entries[0].Status, tc.want)
			}
		})
	}
	// The same template included five times is parsed once but counted five times.
	run, _ := builder(t, repo(t, repeated), roomy, 1<<20).BuildExplicit([]string{"p.yml"})
	if len(run.Contexts[0].Steps) != 5 || run.Entries[0].Status != Evaluated {
		t.Fatalf("five inclusions: %d steps, %s", len(run.Contexts[0].Steps), run.Entries[0].Status)
	}
}

func TestTemplateReasons(t *testing.T) {
	dir := repo(t, map[string]string{
		"p.yml": "steps:\n" +
			"- template: missing.yml\n" +
			"- template: ${{ parameters.where }}.yml\n" +
			"- template: x.yml@other\n" +
			"- template: jobs.yml\n" + // a jobs template used as steps
			"- ${{ parameters.nothing }}\n" +
			"- ${{ insert }}: {}\n" +
			"- script: echo ok\n",
		"jobs.yml": "jobs:\n- job: a\n  steps: []\n",
	})
	run, err := builder(t, dir, roomy, 1<<20).BuildExplicit([]string{"p.yml"})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{ReasonDynamicStructure, ReasonExternalTemplate, source.ReasonTemplateNotFound, ReasonUnresolvedTemplatePath}
	if got := reasonsOf(t, run, "p.yml"); !slices.Equal(got, want) {
		t.Fatalf("reasons %v, want %v", got, want)
	}
	if len(run.Contexts[0].Steps) != 1 {
		t.Fatalf("the modeled step must be kept: %d", len(run.Contexts[0].Steps))
	}
}

func TestExplicitEntryErrors(t *testing.T) {
	b := builder(t, repo(t, map[string]string{"a.yml": "steps: []\n"}), roomy, 1<<20)
	for _, entry := range []string{"missing.yml", "../a.yml", "/a.yml", "A.yml"} {
		var target *ErrExplicitEntry
		if _, err := b.BuildExplicit([]string{entry}); !errors.As(err, &target) {
			t.Errorf("%s: err %v, want ErrExplicitEntry", entry, err)
		}
	}
}

func TestDiscovery(t *testing.T) {
	dir := repo(t, map[string]string{
		"azure-pipelines.yml":         "steps:\n- template: templates/s.yml\n",
		"templates/s.yml":             "steps:\n- script: echo hi\n",
		".github/workflows/ci.yml":    "on: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n",
		"k8s.yml":                     "apiVersion: v1\nkind: Service\n",
		"broken.yml":                  "steps: [\n",
		"stages-as-mapping.yml":       "stages:\n  a: 1\n",
		"other/release-pipeline.yaml": "trigger: none\njobs:\n- job: r\n  steps: []\n",
		"big/huge.yml":                strings.Repeat("# filler\n", 200),
	})
	run := builder(t, dir, roomy, 1024).BuildDiscovered(nil)
	var entries []string
	for _, e := range run.Entries {
		entries = append(entries, e.Path)
	}
	if !slices.Equal(entries, []string{"azure-pipelines.yml", "other/release-pipeline.yaml"}) {
		t.Fatalf("entries %v", entries)
	}
	if !slices.Contains(run.RunGaps, ReasonDiscoveryIncomplete) {
		t.Fatalf("an oversized YAML file may be a pipeline: run gaps %v", run.RunGaps)
	}
}

// TestResolveTemplateAcrossRepositories pins SPEC §6.4 with a checkout mapped to alias t:
// unqualified paths stay in the including file's repository, @self is the scanned one, a
// mapped alias is read from its own root, and no path leaves the root it resolves in.
func TestResolveTemplateAcrossRepositories(t *testing.T) {
	b := NewBuilder(nil, map[string]*source.Root{"t": {}}, roomy)
	for _, tc := range []struct{ including, ref, target, reason string }{
		{"a/b.yml", "c.yml", "a/c.yml", ""},
		{"a/b.yml", "/c.yml", "c.yml", ""},
		{"a/b.yml", "c.yml@self", "a/c.yml", ""},
		{"a/b.yml", "s/c.yml@t", "s/c.yml@t", ""},
		{"a/b.yml", "c.yml@u", "", ReasonExternalTemplate},
		{"x/y.yml@t", "z.yml", "x/z.yml@t", ""},
		{"x/y.yml@t", "/z.yml", "z.yml@t", ""},
		{"x/y.yml@t", "z.yml@self", "z.yml", ""},
		{"x/y.yml@t", "../../z.yml", "", source.ReasonPathOutsideRoot},
		{"x/y.yml@t", "../z.yml@self", "", source.ReasonPathOutsideRoot},
		{"a/b.yml", "${{ parameters.p }}.yml", "", ReasonUnresolvedTemplatePath},
	} {
		from, fromAlias, _ := strings.Cut(tc.including, "@")
		target, alias, reason := b.resolveTemplate(from, fromAlias, tc.ref)
		if reason == "" {
			target = display(target, alias)
		}
		if target != tc.target || reason != tc.reason {
			t.Errorf("%s includes %s: got %q %q, want %q %q", tc.including, tc.ref, target, reason, tc.target, tc.reason)
		}
	}
}

// A file of the scanned repository whose name ends with @<mapped alias> is still that file:
// identity is (repository, path), never the printable name (explicit entry and @self).
func TestMappedAliasDoesNotCaptureLocalNames(t *testing.T) {
	main := repo(t, map[string]string{
		"x.yml@t": "steps:\n- checkout: self\n  persistCredentials: true\n",
		"p.yml":   "steps:\n- template: x.yml@t@self\n",
	})
	mapped := repo(t, map[string]string{"x.yml": "steps:\n- bash: echo mapped\n"})
	root, _ := source.Open(main, 1<<20, 1<<20)
	other, _ := root.Sibling(mapped)
	b := NewBuilder(root, map[string]*source.Root{"t": other}, roomy)
	run, err := b.BuildExplicit([]string{"x.yml@t", "p.yml"})
	if err != nil {
		t.Fatal(err)
	}
	for _, ctx := range run.Contexts {
		if len(ctx.Steps) != 1 || ctx.Steps[0].Kind != "checkout" || ctx.Steps[0].File.Repo != "" {
			t.Errorf("%s: steps %+v, want the local checkout", ctx.Entry, ctx.Steps)
		}
	}
}
