package model

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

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

// What a template that is not read does with a list is unknown: its variables and pools must
// not be reported as known.
func TestListsPassedToUnreadTemplate(t *testing.T) {
	dir := repo(t, map[string]string{
		"p.yml": "parameters:\n- name: p\n  type: stepList\n  default:\n  - template: t.yml\n" +
			"variables:\n  a: x\n" +
			"extends:\n  template: x.yml@other\n  parameters:\n" +
			"    same: ${{ parameters.p }}\n" +
			"    data:\n    - name: not-a-step\n" +
			"    onlyTemplates:\n    - template: t.yml\n" + // the name does not tell the kind
			"    preSteps:\n    - ${{ if a }}: ${{ parameters.p }}\n" + // named by the argument, not by p
			"    jobs:\n" +
			"    - job: none\n      steps:\n      - script: echo 1\n" +
			"    - job: own\n      pool: mine\n      steps:\n      - script: echo 2\n" +
			"    - deployment: d\n      environment: {name: e, resourceType: Kubernetes}\n      strategy:\n        runOnce:\n          deploy:\n            steps:\n            - script: echo 3\n",
		"t.yml": "steps:\n- script: echo t\n",
	})
	run, err := builder(t, dir, roomy, 1<<20).BuildExplicit([]string{"p.yml"})
	if err != nil {
		t.Fatal(err)
	}
	if got := reasonsOf(t, run, "p.yml"); !slices.Equal(got, []string{ReasonExternalTemplate}) {
		t.Errorf("reasons %v", got)
	}
	var got []string
	for _, s := range run.Contexts[0].Steps {
		if !s.Scope.Open() || s.Scope.Lookup("a") == nil {
			t.Errorf("%s: scope must be open and keep the caller's variables", s.Path)
		}
		pools := ""
		for _, p := range s.Job.Pools {
			pools += " " + p.Implicit
			if p.Value != nil {
				pools += p.Value.Value
			}
		}
		got = append(got, s.Value.Value+pools)
	}
	want := []string{"echo t Unknown", "echo 1 Unknown", "echo 2 mine", "echo 3 Unknown"}
	if !slices.Equal(got, want) {
		t.Errorf("steps %q, want %q", got, want)
	}
}

// Scanning what is passed to a template that is not read never costs what comes after it.
func TestUnreadTemplateHasItsOwnLimits(t *testing.T) {
	files := map[string]string{
		"p.yml": "steps:\n- template: x.yml@other\n  parameters:\n    steps:\n" + strings.Repeat("    - template: a.yml\n", 4) + "    - template: b.yml\n    - template: c.yml\n- template: d.yml\n",
	}
	for _, f := range []string{"a", "b", "c", "d"} {
		files[f+".yml"] = "steps:\n- script: " + f + "\n"
	}
	run, err := builder(t, repo(t, files), Limits{FilesPerEntryPoint: 3, InclusionsPerEntryPoint: 5, NestingDepth: 100, NodesPerFile: 1000}, 1<<20).BuildExplicit([]string{"p.yml"})
	if err != nil {
		t.Fatal(err)
	}
	if got := reasonsOf(t, run, "p.yml"); !slices.Equal(got, []string{ReasonExternalTemplate, ReasonLimitInclusions}) {
		t.Errorf("reasons %v", got)
	}
	if steps := run.Contexts[0].Steps; steps[len(steps)-1].Value.Value != "d" {
		t.Error("the step after the unread template was lost")
	}
}

// Lists forwarded from template to template: bounded work, and never Evaluated when one of the
// values a caller may pass is unknown.
func TestForwardedListsAreBoundedAndComplete(t *testing.T) {
	twice := map[string]string{"p.yml": "steps:\n- template: t1.yml\n  parameters:\n    x:\n    - bash: echo\n"}
	branches := map[string]string{"p.yml": twice["p.yml"]}
	for i := 1; i < 15; i++ {
		file, next := "t"+strconv.Itoa(i)+".yml", "steps:\n- template: t"+strconv.Itoa(i+1)+".yml\n  parameters:\n"
		twice[file] = next + "    x:\n    - ${{ parameters.x }}\n    - ${{ parameters.x }}\n"
		branches[file] = next + "    x: ${{ parameters.x }}\n    ${{ if a }}:\n      x: ${{ parameters.x }}\n    ${{ if b }}:\n      x: ${{ parameters.x }}\n"
	}
	twice["t15.yml"] = "steps:\n- template: x.yml@other\n  parameters:\n    steps:\n    - ${{ parameters.x }}\n"
	branches["t15.yml"] = "steps:\n- ${{ parameters.x }}\n"
	copied := map[string]string{"p.yml": "steps:\n- template: t1.yml\n  parameters:\n    o: {displayName: x}\n"}
	pair := func(v string) string {
		return "${{ each " + v + " in parameters.o }}:\n        ${{ " + v + ".key }}: ${{ " + v + ".value }}\n"
	}
	for i := 1; i < 25; i++ {
		copied["t"+strconv.Itoa(i)+".yml"] = "steps:\n- template: t" + strconv.Itoa(i+1) + ".yml\n  parameters:\n    o:\n" + "      " + pair("p") + "      " + pair("q") + "      " + pair("r")
	}
	copied["t25.yml"] = "steps:\n- template: x.yml@other\n  parameters:\n    pre:\n    - " + pair("p")
	unknown := "steps:\n- template: t.yml\n  parameters:\n    ${{ if a }}:\n      x: ${{ parameters.nope }}\n    ${{ else }}:\n      x: []\n"
	cases := map[string]struct {
		files map[string]string
		steps int // at most
		want  []string
	}{
		"inserted twice at each level": {twice, 2000, []string{ReasonExternalTemplate, ReasonLimitInclusions}},
		"three branches at each level": {branches, 1, nil},
		"three copies at each level":   {copied, 0, []string{ReasonExternalTemplate}},
		"unknown branch, list item":    {map[string]string{"p.yml": unknown, "t.yml": "steps:\n- ${{ parameters.x }}\n"}, 0, []string{ReasonDynamicStructure}},
		"unknown branch, whole value":  {map[string]string{"p.yml": unknown, "t.yml": "steps: ${{ parameters.x }}\n"}, 0, []string{ReasonDynamicStructure}},
		"unknown branch, copied pairs": {map[string]string{
			"p.yml": strings.NewReplacer("x: ${{", "o: ${{", "x: []", "o: {x: []}").Replace(unknown),
			"t.yml": "steps:\n- template: i.yml\n  parameters:\n    ${{ each p in parameters.o }}:\n      ${{ p.key }}: ${{ p.value }}\n",
			"i.yml": "steps: ${{ parameters.x }}\n"}, 0, []string{ReasonDynamicStructure}},
		"each over something else hides the outer variable": {map[string]string{
			"p.yml": "parameters:\n- name: a\n  default: [{bash: echo}]\nsteps:\n- ${{ each s in parameters.a }}:\n  - ${{ each s in parameters['b'] }}:\n    - ${{ s }}\n"},
			0, []string{ReasonDynamicStructure}},
		"each in a mapping hides the outer variable": {map[string]string{
			"p.yml": "parameters:\n- name: a\n  default: [{bash: echo}]\n- name: b\n  default: [{bash: echo}]\nsteps:\n- ${{ each s in parameters.a }}:\n  - template: t.yml\n    parameters:\n      ${{ each s in parameters.b }}:\n        x:\n        - ${{ s }}\n",
			"t.yml": "steps: ${{ parameters.x }}\n"}, 0, []string{ReasonDynamicStructure}},
		"empty item": {map[string]string{"p.yml": "steps:\n- {}\n- template: x.yml@other\n  parameters:\n    steps: [{}, {bash: echo}]\n"},
			1, []string{ReasonDynamicStructure, ReasonExternalTemplate}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			run, err := builder(t, repo(t, tc.files), roomy, 1<<20).BuildExplicit([]string{"p.yml"})
			if err != nil {
				t.Fatal(err)
			}
			if got := reasonsOf(t, run, "p.yml"); !slices.Equal(got, tc.want) || len(run.Contexts[0].Steps) > tc.steps {
				t.Errorf("reasons %v, %d steps; want %v, at most %d", got, len(run.Contexts[0].Steps), tc.want, tc.steps)
			}
		})
	}
}

// Lists whose text must reach the model, by the scripts found.
func TestListsAreNotLost(t *testing.T) {
	const sibling = "parameters:\n- name: tasks\n  default: [{bash: a}]\n- name: meta\n  type: object\n  default: {displayName: Test}\n"
	for name, tc := range map[string]struct {
		files map[string]string
		want  []string
	}{
		"an each next to a branch hides nothing in it": {map[string]string{
			"p.yml": sibling + "jobs:\n- ${{ each x in parameters.tasks }}:\n  - job: j\n    ${{ if true }}:\n      steps: ['${{ x }}']\n    ${{ each x in parameters.meta }}:\n      ${{ x.key }}: ${{ x.value }}\n"},
			[]string{"a"}},
		"pairs copied only in some branches keep the default": {map[string]string{
			"p.yml": "steps:\n- template: t.yml\n  parameters:\n    ${{ if c }}:\n      obj: {tasks: [{bash: a}]}\n",
			"t.yml": "steps:\n- template: u.yml\n  parameters:\n    ${{ each p in parameters.obj }}:\n      ${{ p.key }}: ${{ p.value }}\n",
			"u.yml": "parameters:\n  tasks: [{bash: b}]\nsteps:\n- ${{ parameters.tasks }}\n"},
			[]string{"a", "b"}},
		"forwarded arguments come where they are written": {map[string]string{
			"p.yml": "steps:\n- template: t.yml\n  parameters:\n    afterSteps: [{bash: b}]\n",
			"t.yml": "steps:\n- template: u.yml@lib\n  parameters:\n    beforeSteps: [{bash: a}]\n    ${{ each p in parameters }}:\n      ${{ p.key }}: ${{ p.value }}\n"},
			[]string{"a", "b"}},
		"a step made of copied pairs tells the kind": {map[string]string{
			"p.yml": "parameters:\n- name: obj\n  default: {bash: a}\nsteps:\n- template: t.yml@lib\n  parameters:\n    pre:\n    - ${{ each p in parameters.obj }}:\n        ${{ p.key }}: ${{ p.value }}\n    post:\n    - displayName: x\n      ${{ if c }}: {bash: b}\n"},
			[]string{"a", "b"}},
	} {
		run, err := builder(t, repo(t, tc.files), roomy, 1<<20).BuildExplicit([]string{"p.yml"})
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, s := range run.Contexts[0].Steps {
			got = append(got, s.Value.Value)
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: scripts %q, want %q", name, got, tc.want)
		}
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
		} else if entry == "missing.yml" && !strings.Contains(err.Error(), "check entryPoints") {
			t.Errorf("%s: %q does not say what to check", entry, err)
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
		".vale/Acme/Simply.yml":       "extends: existence\ntokens: [simply]\n",
		"extends-seq.yml":             "extends:\n- a\n",
		"extends-expr.yml":            "extends: ${{ parameters.x }}\n",
		"scalar-extends-trigger.yml":  "trigger: none\nextends: default\n",
	})
	run := builder(t, dir, roomy, 1024).BuildDiscovered(nil)
	var entries []string
	for _, e := range run.Entries {
		entries = append(entries, e.Path)
	}
	if !slices.Equal(entries, []string{"azure-pipelines.yml", "broken.yml", "extends-expr.yml", "other/release-pipeline.yaml", "scalar-extends-trigger.yml"}) {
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
		{"a/b.yml", "s/c.yml@t", "t:s/c.yml", ""},
		{"a/b.yml", "c.yml@u", "", ReasonExternalTemplate},
		{"t:x/y.yml", "z.yml", "t:x/z.yml", ""},
		{"t:x/y.yml", "z.yml@t", "t:z.yml", ""}, // a qualified path is relative to the alias's root
		{"t:x/y.yml", "/z.yml", "t:z.yml", ""},
		{"t:x/y.yml", "z.yml@self", "z.yml", ""},
		{"t:x/y.yml", "../../z.yml", "", source.ReasonPathOutsideRoot},
		{"t:x/y.yml", "../z.yml@self", "", source.ReasonPathOutsideRoot},
		{"a/b.yml", "${{ parameters.p }}.yml", "", ReasonUnresolvedTemplatePath},
	} {
		fromAlias, from, ok := strings.Cut(tc.including, ":")
		if !ok {
			fromAlias, from = "", tc.including
		}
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

// The local file and the mapped file of the same spelling are two files everywhere: in the
// files an entry point reached (baseline proof) and in their printed names.
func TestCollidingNamesStayDistinct(t *testing.T) {
	main := repo(t, map[string]string{
		"x.yml@t": "steps:\n- bash: echo local\n",
		"p.yml":   "steps:\n- template: x.yml@t@self\n- template: x.yml@t\n",
	})
	mapped := repo(t, map[string]string{"x.yml": "steps:\n- bash: echo mapped\n"})
	root, _ := source.Open(main, 1<<20, 1<<20)
	other, _ := root.Sibling(mapped)
	run, err := NewBuilder(root, map[string]*source.Root{"t": other}, roomy).BuildExplicit([]string{"p.yml"})
	if err != nil {
		t.Fatal(err)
	}
	files := run.Entries[0].Files
	if !files["x.yml@t"] || !files["t:x.yml"] || len(files) != 3 {
		t.Errorf("files %v, want p.yml, x.yml@t and t:x.yml", files)
	}
}

// Discovery keeps files that include each other (an inclusion cycle), whatever its length:
// neither is only a template of the other.
func TestDiscoveryKeepsInclusionCycles(t *testing.T) {
	dir := repo(t, map[string]string{
		"a.yml": "trigger: none\nsteps:\n- template: b.yml\n",
		"b.yml": "trigger: none\nsteps:\n- template: c.yml\n",
		"c.yml": "trigger: none\nsteps:\n- template: a.yml\n- bash: echo $(Build.SourceBranchName)\n",
		"t.yml": "steps:\n- bash: echo template\n",
		"d.yml": "trigger: none\nsteps:\n- template: t.yml\n",
	})
	run := builder(t, dir, roomy, 1<<20).BuildDiscovered(nil)
	var got []string
	for _, e := range run.Entries {
		got = append(got, e.Path)
	}
	if strings.Join(got, ",") != "a.yml,b.yml,c.yml,d.yml" {
		t.Errorf("entry points %v, want the cycle and d.yml, not the template t.yml", got)
	}
}

// A forwarding chain is followed for maxForwarding forwards; a longer one is unknown, never
// "unbound" (which reads as a queue-time parameter, so clean).
func TestResolveForwardingDepth(t *testing.T) {
	chain := func(forwards int) *Binding {
		b := &Binding{Node: &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "$(Build.SourceBranchName)"}}
		for range forwards {
			b = &Binding{Node: &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "${{ parameters.p }}"}, Params: map[string]*Binding{"p": b}}
		}
		return b
	}
	if b, deep := Resolve(chain(maxForwarding)); deep || b == nil || b.Node.Value != "$(Build.SourceBranchName)" {
		t.Errorf("%d forwards: got %v, tooDeep %v", maxForwarding, b, deep)
	}
	if b, deep := Resolve(chain(maxForwarding + 1)); !deep || b != nil {
		t.Errorf("%d forwards: got %v, tooDeep %v, want too deep", maxForwarding+1, b, deep)
	}
	if b, deep := Resolve(&Binding{Node: &yaml.Node{Kind: yaml.ScalarNode, Value: "${{ parameters.p }}"}}); deep || b != nil {
		t.Errorf("unbound: got %v, tooDeep %v", b, deep)
	}
}

// TestEachCopiesMapping pins SPEC §6.3: `${{ each p in parameters.s }}: {${{ p.key }}:
// ${{ p.value }}}` merges the literal mapping s holds where the each key is (a key also written
// there keeps both values, the copied one as an alternative), each value located where it is
// written; any other value or shape stays DynamicStructure.
func TestEachCopiesMapping(t *testing.T) {
	const each = "${{ each p in parameters.s }}:\n"
	const copy = each + "    ${{ p.key }}: ${{ p.value }}\n"
	const filtered = each + "    ${{ if ne(p.key, 'condition') }}:\n      ${{ p.key }}: ${{ p.value }}\n"
	const old = "bash: echo old\n  "
	cases := map[string]struct {
		step, args string
		reasons    []string
		bash       []string // file:text of every value the step's bash may take
	}{
		"literal":                {copy, "s: {bash: echo hi}", nil, []string{"p.yml:echo hi"}},
		"written before":         {old + copy, "s: {bash: echo hi}", nil, []string{"t.yml:echo old", "p.yml:echo hi"}},
		"written after":          {copy + "  bash: echo new\n", "s: {bash: echo hi}", nil, []string{"p.yml:echo hi", "t.yml:echo new"}},
		"filter is conditional":  {old + filtered, "s: {bash: echo hi}", nil, []string{"t.yml:echo old", "p.yml:echo hi"}},
		"conditional argument":   {old + copy, "${{ if eq(variables.x, 'y') }}:\n      s: {bash: echo hi}", nil, []string{"t.yml:echo old", "p.yml:echo hi"}},
		"null":                   {old + copy, "s:", nil, []string{"t.yml:echo old"}},
		"filter reads the value": {old + strings.ReplaceAll(filtered, "p.key,", "p.value,"), "s: {bash: echo hi}", []string{ReasonDynamicStructure}, []string{"t.yml:echo old"}},
		"list":                   {old + copy, "s: [bash]", []string{ReasonDynamicStructure}, []string{"t.yml:echo old"}},
		"expression inside":      {old + copy, "s: {bash: '${{ parameters.y }}'}", []string{ReasonDynamicStructure}, []string{"t.yml:echo old"}},
		"other body":             {old + each + "    ${{ p.key }}: x\n", "s: {bash: echo hi}", []string{ReasonDynamicStructure}, []string{"t.yml:echo old"}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			dir := repo(t, map[string]string{
				"p.yml": "steps:\n- template: t.yml\n  parameters:\n    " + tc.args + "\n",
				"t.yml": "parameters:\n- name: s\n  type: object\n  default: {}\nsteps:\n- " + tc.step,
			})
			run, err := builder(t, dir, roomy, 1<<20).BuildExplicit([]string{"p.yml"})
			if err != nil {
				t.Fatal(err)
			}
			if got := reasonsOf(t, run, "p.yml"); !slices.Equal(got, tc.reasons) {
				t.Errorf("reasons %v, want %v", got, tc.reasons)
			}
			var bash []string
			for _, s := range run.Contexts[0].Steps {
				for _, e := range s.All("bash") {
					file, _ := s.At(e)
					bash = append(bash, file.Path+":"+e.Value.Value)
				}
			}
			if !slices.Equal(bash, tc.bash) {
				t.Errorf("bash %q, want %q", bash, tc.bash)
			}
		})
	}
}

// TestEachForwardsParameters pins SPEC §6.3: `${{ each p in parameters }}` among template
// arguments binds the callee exactly as `name: ${{ parameters.name }}` written for every
// parameter of the current template would: same values, files, paths, alternatives, unbound
// and default cases.
func TestEachForwardsParameters(t *testing.T) {
	const mid = "parameters:\n- name: a\n- name: b\n  default: bdef\n- name: c\n- name: d\n  default: ddef\nsteps:\n- template: leaf.yml\n  parameters:\n"
	const leaf = "parameters:\n- name: a\n- name: b\n- name: c\n  default: cdef\n- name: d\n- name: e\n  default: edef\nsteps:\n- bash: echo\n"
	const p = "steps:\n- template: mid.yml\n  parameters:\n    a: $(Build.SourceBranchName)\n    ${{ if eq(variables.x, 'y') }}:\n      d: alt\n"
	view := func(args string) (string, []string) {
		t.Helper()
		run, err := builder(t, repo(t, map[string]string{"p.yml": p, "mid.yml": mid + args, "leaf.yml": leaf}), roomy, 1<<20).BuildExplicit([]string{"p.yml"})
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, name := range []string{"a", "b", "c", "d", "e"} {
			bs, deep := ResolveAll(run.Contexts[0].Steps[0].Params[name])
			out = append(out, name+":"+strconv.FormatBool(deep))
			for _, b := range bs {
				out = append(out, b.File.Path+"|"+b.Path+"|"+b.Node.Value+"|"+strconv.Itoa(b.Node.Line))
			}
		}
		return strings.Join(out, "\n"), reasonsOf(t, run, "p.yml")
	}
	explicit, er := view("    a: ${{ parameters.a }}\n    b: ${{ parameters.b }}\n    c: ${{ parameters.c }}\n    d: ${{ parameters.d }}\n")
	forwarded, fr := view("    ${{ each p in parameters }}:\n      ${{ p.key }}: ${{ p.value }}\n")
	if forwarded != explicit || !slices.Equal(fr, er) {
		t.Errorf("each forwarding:\n%s %v\nexplicit:\n%s %v", forwarded, fr, explicit, er)
	}
	withoutB, _ := view("    a: ${{ parameters.a }}\n    c: ${{ parameters.c }}\n    d: ${{ parameters.d }}\n")
	if filtered, _ := view("    ${{ each p in parameters }}:\n      ${{ if ne(p.key, 'B') }}:\n        ${{ p.key }}: ${{ p.value }}\n"); filtered != withoutB {
		t.Errorf("filtered each forwarding:\n%s\nexplicit without b:\n%s", filtered, withoutB)
	}
	if !strings.Contains(explicit, "p.yml|steps[template#0].parameters[a]|$(Build.SourceBranchName)|4") || !strings.Contains(explicit, "c:false\nd:false\np.yml") {
		t.Errorf("unexpected explicit binding:\n%s", explicit)
	}
}

// TestBindExhaustiveChain pins SPEC §6.3: the default (or, in an open bag, the absent outcome)
// is possible only if some execution passes no argument for the name. Values are pinned in
// the order consumers visit them (ResolveAll): occurrences and fingerprints depend on it.
func TestBindExhaustiveChain(t *testing.T) {
	const ifA, elseif, els = "${{ if eq(variables.x, 'a') }}:", "${{ elseif eq(variables.x, 'b') }}:", "${{ else }}:"
	const pa = "parameters:\n    "
	cases := map[string]struct {
		item             string // the template item after `- template: t.yml`
		declared, bag    string // values cmd may hold, declared with default def or in an open bag
		dynamicStructure bool
	}{
		"if else":           {pa + ifA + " {cmd: a}\n    " + els + " {cmd: b}", "a b", "b a", false},
		"if elseif else":    {pa + ifA + " {cmd: a}\n    " + elseif + " {cmd: b}\n    " + els + " {cmd: c}", "a b c", "b c a", false},
		"name case":         {pa + ifA + " {CMD: a}\n    " + els + " {Cmd: b}", "a b", "b a", false},
		"if only":           {pa + ifA + " {cmd: a}", "a def", "a", false},
		"else lacks it":     {pa + ifA + " {cmd: a}\n    " + els + " {other: b}", "a def", "a", false},
		"elseif lacks it":   {pa + ifA + " {cmd: a}\n    " + elseif + " {other: b}\n    " + els + " {cmd: c}", "a c def", "c a", false},
		"nested exhaustive": {pa + ifA + "\n      " + ifA + " {cmd: a}\n      " + els + " {cmd: b}\n    " + els + " {cmd: c}", "a b c", "b c a", false},
		"nested open":       {pa + ifA + "\n      " + ifA + " {cmd: a}\n    " + els + " {cmd: c}", "a c def", "c a", false},
		"insert in else":    {pa + ifA + " {cmd: a}\n    " + els + "\n      ${{ insert }}: {cmd: b}", "a b def", "b a", false},
		"around":            {ifA + "\n    parameters: {cmd: a}\n  " + els + "\n    parameters: {cmd: b}", "a b", "b a", false},
		"around nested":     {ifA + "\n    " + ifA + "\n      parameters: {cmd: a}\n  " + els + "\n    parameters: {cmd: b}", "a b def", "b a", false},
		"around plain key":  {ifA + "\n    parameters: {cmd: a}\n  other: x\n  " + els + "\n    parameters: {cmd: b}", "a b def", "b a", false},
		"around null":       {ifA + "\n    parameters: {cmd: a}\n  " + elseif + "\n  " + els + "\n    parameters: {cmd: b}", "a b def", "b a", false},
		"around expression": {ifA + "\n    parameters: {cmd: a}\n  " + elseif + " ${{ parameters.opts }}\n  " + els + "\n    parameters: {cmd: b}", "a b def", "b a", true},
		"inserted":          {"${{ insert }}:\n    parameters: {cmd: a}", "a", "a", false},
		"inserted around":   {ifA + "\n    ${{ insert }}: {parameters: {cmd: a}}", "a def", "a", false},
		"insert expression": {"${{ insert }}: ${{ parameters.opts }}", "def", "", true},
		// A repeated `parameters:` keeps its last value (SPEC §6.1), DuplicateKey only.
		"superseded":            {"parameters: {cmd: a}\n  parameters: {other: b}", "def", "", false},
		"superseded expression": {"parameters: ${{ parameters.opts }}\n  parameters: {cmd: a}", "a", "a", false},
		"superseded in branch":  {ifA + "\n    parameters: {cmd: a}\n    parameters: {other: x}\n  " + els + "\n    parameters: {cmd: b}", "b def", "b", false},
		// An inserted argument never overrides a written one: the insert is unknown.
		"inserted written":     {"parameters: {cmd: a}\n  ${{ insert }}:\n    parameters: {cmd: b}", "a", "a", true},
		"inserted first":       {"${{ insert }}:\n    parameters: {CMD: b}\n  parameters: {cmd: a}", "a", "a", true},
		"inserted expression":  {"parameters: {cmd: a}\n  ${{ insert }}:\n    parameters: ${{ parameters.opts }}", "a", "a", true},
		"inserted disjoint":    {"parameters: {other: a}\n  ${{ insert }}:\n    parameters: {cmd: b}", "b", "b", false},
		"inserted conditional": {"${{ insert }}:\n    " + ifA + "\n      parameters: {cmd: b}\n  parameters: {cmd: a}", "b a", "b a", false},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			for _, bag := range []bool{false, true} {
				tf, want := "parameters:\n- name: cmd\n  default: def\nsteps:\n- bash: echo\n", tc.declared
				if bag {
					tf, want = "steps:\n- bash: echo\n", tc.bag
				}
				dir := repo(t, map[string]string{"p.yml": "steps:\n- template: t.yml\n  " + tc.item + "\n", "t.yml": tf})
				run, err := builder(t, dir, roomy, 1<<20).BuildExplicit([]string{"p.yml"})
				if err != nil {
					t.Fatal(err)
				}
				b := run.Contexts[0].Steps[0].Params["cmd"]
				bs, _ := ResolveAll(b)
				var got []string
				for _, v := range bs {
					got = append(got, v.Node.Value)
				}
				if strings.Join(got, " ") != want || bag && b != nil && b.Optional != strings.HasSuffix(tc.declared, " def") {
					t.Errorf("bag %v: values %q, want %q (optional %v)", bag, got, want, b != nil && b.Optional)
				}
				if got := reasonsOf(t, run, "p.yml"); slices.Equal(got, []string{ReasonDynamicStructure}) != tc.dynamicStructure {
					t.Errorf("bag %v: reasons %v", bag, got)
				}
			}
		})
	}
}

func TestKeyFilter(t *testing.T) {
	cases := []struct {
		cond, name  string
		keep, known bool
	}{
		{"ne(p.key, 'jobs')", "jobs", false, true},
		{"ne(p.key, 'jobs')", "JOBS", false, true},
		{"ne(P.Key, 'jobs')", "pool", true, true},
		{"and(ne(p.key, 'steps'), ne(p.key, 'is1ESPipeline'))", "is1esPipeline", false, true},
		{"and(ne(p.key, 'steps'), ne(p.key, 'is1ESPipeline'))", "pool", true, true},
		{"or(eq(p.key, 'a'), not(in(p.key, 'b', 'c')))", "c", false, true},
		{"notIn(p.key, 'b', 'it''s')", "it's", false, true},
		{"startsWith(p.key, 'a')", "a", false, false},
		{"ne(p.key)", "a", false, false},
		{"and(p.key, 'a')", "a", false, false},
		{"eq(p.key, 'a'))", "a", false, false},
		{"eq(p.key, 'a'", "a", false, false},
		{"'a'", "a", false, false},
		// Booleans compare with booleans (the reviewer's repro: false for script).
		{"eq(eq(p.key, 'script'), eq(p.key, 'metadata'))", "script", false, true},
		{"eq(eq(p.key, 'script'), eq(p.key, 'metadata'))", "pool", true, true},
		{"ne(eq(p.key, 'a'), eq(p.key, 'b'))", "a", true, true},
		{"in(eq(p.key, 'a'), eq(p.key, 'b'), eq(p.key, 'c'))", "a", false, true},
		{"eq(eq(p.key, 'a'), 'True')", "a", false, false}, // mixed types: unknown, never guessed
	}
	for _, tc := range cases {
		if keep, known := keyFilter(tc.cond, "p", tc.name); keep != tc.keep || known != tc.known {
			t.Errorf("keyFilter(%q, %q) = %v, %v, want %v, %v", tc.cond, tc.name, keep, known, tc.keep, tc.known)
		}
	}
}
