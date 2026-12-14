package main

import (
	"bytes"
	"cmp"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// twinCase is twin.json: the entry points to scan and the report of explicit/.
type twinCase struct {
	Description string     `json:"description"`
	EntryPoints []string   `json:"entryPoints"`
	Expected    twinReport `json:"expected"`
}

// twinReport is the part of the JSON report a twin compares; text fields (title, detail,
// message, rationale) are left out.
type twinReport struct {
	EntryPoints []twinStatus  `json:"entryPoints"`
	Rules       []twinStatus  `json:"rules"`
	Findings    []twinFinding `json:"findings"`
}

type twinStatus struct {
	Path    string   `json:"path,omitempty"`
	ID      string   `json:"id,omitempty"`
	Status  string   `json:"status"`
	Reasons []string `json:"reasons"`
	Gaps    []gap    `json:"gaps"`
}

type twinFinding struct {
	RuleID   string `json:"ruleId"`
	Severity string `json:"severity"`
	Location struct {
		File   string `json:"file"`
		Line   int    `json:"line"`
		Column int    `json:"column"`
	} `json:"location"`
	StructuralPath string    `json:"structuralPath"`
	Key            string    `json:"key"`
	Fingerprint    string    `json:"fingerprint"`
	Occurrence     int       `json:"occurrence"`
	Source         *string   `json:"source"`
	Via            *string   `json:"via"`
	Conditional    *position `json:"conditional"`
	EntryPoints    []string  `json:"entryPoints"`
}

const (
	forwardingBegin = "# forwarding-begin"
	forwardingEnd   = "# forwarding-end"
)

// TestForwardingTwins is a differential test of a template forwarding its own parameters
// (`${{ each v in parameters }}` among template arguments, SPEC §6.3). Each scenario of
// testdata/cases/_engine/61-forwarding-twins has two scan roots, identical line by line
// except between `# forwarding-begin` and `# forwarding-end` comment lines (padded with
// comments, so every other line keeps its number): each/ forwards with `${{ each }}`,
// explicit/ writes the same forwarding as `<name>: ${{ parameters.<name> }}` arguments
// (names a filter drops left out, alternatives under an `${{ if }}` the model does not
// evaluate). twin.json pins the scan of explicit/ (the output of the release before forwarding
// was modeled) and each/ must give the same report: entry points and rules (status, reasons,
// gaps), findings (location, structural path, key, fingerprint, occurrence, source, via,
// conditional, entry points). The only allowed difference is where a gap inside a forwarding
// block is (the two spellings put the arguments on different lines): such gaps are compared
// by file, block and reason.
func TestForwardingTwins(t *testing.T) {
	dirs, err := filepath.Glob("../../testdata/cases/_engine/61-forwarding-twins/*")
	if err != nil || len(dirs) == 0 {
		t.Fatalf("no forwarding twins: %v", err)
	}
	for _, dir := range dirs {
		t.Run(filepath.Base(dir), func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join(dir, "twin.json"))
			if err != nil {
				t.Fatal(err)
			}
			dec := json.NewDecoder(bytes.NewReader(data))
			dec.DisallowUnknownFields()
			var c twinCase
			if err := dec.Decode(&c); err != nil {
				t.Fatal(err)
			}
			each, explicit := filepath.Join(dir, "each"), filepath.Join(dir, "explicit")
			blocks := twinBlocks(t, each, explicit)
			t.Run("explicit", func(t *testing.T) {
				if got := scanTwin(t, explicit, c.EntryPoints); !reflect.DeepEqual(got, c.Expected) {
					t.Errorf("report of explicit/:\n got %s\nwant %s", showTwin(got), showTwin(c.Expected))
				}
			})
			t.Run("each", func(t *testing.T) {
				got, want := scanTwin(t, each, c.EntryPoints), c.Expected
				blurBlocks(&got, blocks)
				blurBlocks(&want, blocks)
				if !reflect.DeepEqual(got, want) {
					t.Errorf("each/ differs from explicit/:\n got %s\nwant %s", showTwin(got), showTwin(want))
				}
			})
		})
	}
}

// twinBlocks checks that each/ and explicit/ hold the same files, equal outside the
// forwarding blocks, and returns the blocks per file (report name): marker lines, 1-based.
func twinBlocks(t *testing.T, each, explicit string) map[string][][2]int {
	t.Helper()
	blocks := map[string][][2]int{}
	files := func(root string) []string {
		var out []string
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err == nil && !d.IsDir() {
				rel, _ := filepath.Rel(root, path)
				out = append(out, filepath.ToSlash(rel))
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	names := files(each)
	if other := files(explicit); !slices.Equal(names, other) {
		t.Fatalf("each/ has %v, explicit/ has %v", names, other)
	}
	for _, name := range names {
		a, err := os.ReadFile(filepath.Join(each, name))
		if err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(filepath.Join(explicit, name))
		if err != nil {
			t.Fatal(err)
		}
		la, lb := strings.Split(string(a), "\n"), strings.Split(string(b), "\n")
		if len(la) != len(lb) {
			t.Errorf("%s: %d lines in each/, %d in explicit/", name, len(la), len(lb))
			continue
		}
		begin := 0
		for i := range la {
			mark := strings.TrimSpace(la[i])
			switch {
			case mark == forwardingBegin || mark == forwardingEnd:
				if strings.TrimSpace(lb[i]) != mark || (mark == forwardingBegin) != (begin == 0) {
					t.Errorf("%s:%d: unpaired or misplaced %q", name, i+1, mark)
					continue
				}
				if mark == forwardingBegin {
					begin = i + 1
					continue
				}
				if e, x := strings.Join(la[begin:i], "\n"), strings.Join(lb[begin:i], "\n"); !strings.Contains(e, " in parameters }}:") || strings.Contains(x, "${{ each") {
					t.Errorf("%s:%d: the block must forward with each/ and be explicit in explicit/", name, begin)
				}
				blocks[name] = append(blocks[name], [2]int{begin, i + 1})
				begin = 0
			case begin == 0 && la[i] != lb[i]:
				t.Errorf("%s:%d: each/ and explicit/ differ outside a forwarding block", name, i+1)
			}
		}
		if begin != 0 {
			t.Errorf("%s:%d: unterminated forwarding block", name, begin)
		}
	}
	if len(blocks) == 0 {
		t.Fatal("no forwarding block")
	}
	return blocks
}

func scanTwin(t *testing.T, root string, entries []string) twinReport {
	t.Helper()
	var stdout, stderr bytes.Buffer
	if code := run(append([]string{"scan", "--format", "json", "--root", root}, entries...), &stdout, &stderr); code == 3 {
		t.Fatalf("scan of %s failed: %s", root, stderr.String())
	}
	var r twinReport
	if err := json.Unmarshal(stdout.Bytes(), &r); err != nil {
		t.Fatalf("report is not JSON: %v", err)
	}
	return r
}

// blurBlocks moves every gap inside a forwarding block to the block's first line, column 0,
// keeping its file and reason, and removes the duplicates this creates.
func blurBlocks(r *twinReport, blocks map[string][][2]int) {
	for _, list := range [][]twinStatus{r.EntryPoints, r.Rules} {
		for i := range list {
			gaps := list[i].Gaps
			for j, g := range gaps {
				for _, b := range blocks[g.File] {
					if g.Line > b[0] && g.Line < b[1] {
						gaps[j].Line, gaps[j].Column = b[0], 0
					}
				}
			}
			slices.SortFunc(gaps, func(a, b gap) int {
				return cmp.Or(strings.Compare(a.File, b.File), cmp.Compare(a.Line, b.Line), cmp.Compare(a.Column, b.Column), strings.Compare(a.Reason, b.Reason))
			})
			list[i].Gaps = slices.Compact(gaps)
		}
	}
}

// showTwin prints one entry point, rule or finding per line.
func showTwin(r twinReport) string {
	var b strings.Builder
	add := func(v any) {
		data, _ := json.Marshal(v)
		b.WriteString("\n     ")
		b.Write(data)
	}
	for _, s := range slices.Concat(r.EntryPoints, r.Rules) {
		add(s)
	}
	for _, f := range r.Findings {
		add(f)
	}
	return b.String()
}
