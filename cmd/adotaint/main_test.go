package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cescomar/adotaint/internal/rules"
)

func runCLI(args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := run(args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestCommands(t *testing.T) {
	if code, out, _ := runCLI("version"); code != 0 || out != "adotaint dev\n" {
		t.Errorf("version = %d %q", code, out)
	}
	if code, out, _ := runCLI("--help"); code != 0 || !strings.Contains(out, "adotaint rules") {
		t.Errorf("help = %d %q", code, out)
	}
	if code, _, errOut := runCLI(); code != 3 || !strings.Contains(errOut, "Usage") {
		t.Errorf("no args = %d %q", code, errOut)
	}
	if code, _, errOut := runCLI("##vso[task.complete]"); code != 3 || strings.Contains(errOut, "##vso[") {
		t.Errorf("unknown command = %d, stderr must be log-safe: %q", code, errOut)
	}
	if code, _, _ := runCLI("version", "--bad"); code != 3 {
		t.Errorf("version --bad = %d, want 3", code)
	}
}

func TestRulesFormats(t *testing.T) {
	code, out, _ := runCLI("rules")
	if code != 0 || !strings.Contains(out, "YML001") || !strings.Contains(out, "untrustedVariables") {
		t.Errorf("text = %d %q", code, out)
	}
	code, out, _ = runCLI("rules", "--format", "markdown")
	if code != 0 || out != rules.Markdown(rules.Catalog()) {
		t.Errorf("markdown = %d", code)
	}
	code, out, _ = runCLI("rules", "--format", "json")
	var list []map[string]any
	if code != 0 || json.Unmarshal([]byte(out), &list) != nil || len(list) != len(rules.Catalog()) || list[0]["severity"] != "High" {
		t.Errorf("json = %d %q", code, out)
	}
}

func TestRulesWithConfig(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good.yml")
	bad := filepath.Join(dir, "bad.yml")
	os.WriteFile(good, []byte("rules:\n  disabled: [YML002]\n  severity: {YML001: Critical}\n"), 0o600)
	os.WriteFile(bad, []byte("rules:\n  disabled: [YML999]\n"), 0o600)

	code, out, _ := runCLI("rules", "--config", good)
	if code != 0 || !strings.Contains(out, "Critical") || !strings.Contains(out, "(disabled)") {
		t.Errorf("good config = %d %q", code, out)
	}
	if code, _, errOut := runCLI("rules", "--config", bad); code != 3 || !strings.Contains(errOut, "YML999") {
		t.Errorf("bad config = %d %q", code, errOut)
	}
}

func TestRulesBadUsage(t *testing.T) {
	for _, args := range [][]string{{"rules", "--format", "xml"}, {"rules", "--nope"}, {"rules", "extra"}} {
		if code, _, _ := runCLI(args...); code != 3 {
			t.Errorf("%v = %d, want 3", args, code)
		}
	}
	if code, out, errOut := runCLI("rules", "-h"); code != 0 || !strings.Contains(out, "Usage: adotaint rules") || errOut != "" {
		t.Errorf("rules -h = %d, stdout %q, stderr %q; want help on stdout", code, out, errOut)
	}
	for _, args := range [][]string{{"rules", "--config="}, {"rules", "--format", "markdown", "--config", "x.yml"}} {
		if code, _, _ := runCLI(args...); code != 3 {
			t.Errorf("%v = %d, want 3", args, code)
		}
	}
	if code, _, errOut := runCLI("rules", "--##vso[task.complete]"); code != 3 || strings.Contains(errOut, "##vso[") {
		t.Errorf("flag errors must be log-safe: %d %q", code, errOut)
	}
}
