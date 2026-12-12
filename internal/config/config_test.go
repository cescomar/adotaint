package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/cescomar/adotaint/internal/rules"
)

const fp = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func TestParseFullConfig(t *testing.T) {
	data := `
entryPoints: [azure-pipelines.yml, pipelines/release.yml]
discovery:
  exclude: [node_modules]
rules:
  disabled: [YML002]
  parameters:
    YML001:
      untrustedVariables: [Build.SourceBranchName, Custom.Var, resources.pipeline.up-stream.sourceBranch]
  severity:
    YML001: Critical
suppressions:
  - rule: YML001
    fingerprint: ` + fp + `
    reason: Reviewed
    expires: 2027-03-31
baselineExpires: 2027-06-30
limits:
  bytesPerFile: 2048
`
	cfg, err := Parse([]byte(data), rules.Catalog())
	if err != nil {
		t.Fatal(err)
	}
	yml001, _ := rules.Lookup("YML001")
	yml002, _ := rules.Lookup("YML002")
	switch {
	case !reflect.DeepEqual(cfg.EntryPoints, []string{"azure-pipelines.yml", "pipelines/release.yml"}):
		t.Errorf("entryPoints = %v", cfg.EntryPoints)
	case !cfg.IsDisabled("YML002") || cfg.IsDisabled("YML001"):
		t.Errorf("disabled = %v", cfg.Disabled)
	case cfg.EffectiveSeverity(yml001) != rules.Critical || cfg.EffectiveSeverity(yml002) != rules.Medium:
		t.Errorf("severity = %v", cfg.Severity)
	case !reflect.DeepEqual(cfg.EffectiveParameters(yml001)["untrustedVariables"], []string{"Build.SourceBranchName", "Custom.Var", "resources.pipeline.up-stream.sourceBranch"}):
		t.Errorf("parameters = %v", cfg.EffectiveParameters(yml001))
	case len(cfg.Suppressions) != 1 || !cfg.Suppressions[0].Expires.Equal(time.Date(2027, 3, 31, 0, 0, 0, 0, time.UTC)):
		t.Errorf("suppressions = %+v", cfg.Suppressions)
	case cfg.BaselineExpires == nil || cfg.BaselineExpires.Format(time.DateOnly) != "2027-06-30":
		t.Errorf("baselineExpires = %v", cfg.BaselineExpires)
	case cfg.Limits.BytesPerFile != 2048 || cfg.Limits.FilesPerEntryPoint != 100:
		t.Errorf("limits = %+v", cfg.Limits)
	case !reflect.DeepEqual(cfg.DiscoveryExclude, []string{"node_modules"}):
		t.Errorf("exclude = %v", cfg.DiscoveryExclude)
	}
}

func TestParseEmptyIsDefault(t *testing.T) {
	for _, data := range []string{"", "# only a comment\n", "~\n", "---\n", "\ufeff# BOM\n"} {
		cfg, err := Parse([]byte(data), rules.Catalog())
		if err != nil || !reflect.DeepEqual(cfg, Default()) {
			t.Errorf("Parse(%q) = %+v, %v; want defaults", data, cfg, err)
		}
	}
}

func TestDiscoveryExcludeKeepsDefaultsUnlessGiven(t *testing.T) {
	cfg, err := Parse([]byte("discovery: {}\n"), rules.Catalog())
	if err != nil || !reflect.DeepEqual(cfg.DiscoveryExclude, Default().DiscoveryExclude) {
		t.Fatalf("discovery: {} = %v, %v; want defaults", cfg.DiscoveryExclude, err)
	}
	cfg, err = Parse([]byte("discovery:\n  exclude: []\n"), rules.Catalog())
	if err != nil || cfg.DiscoveryExclude == nil || len(cfg.DiscoveryExclude) != 0 {
		t.Fatalf("exclude: [] = %#v, %v; want an empty list", cfg.DiscoveryExclude, err)
	}
}

func TestParseRejects(t *testing.T) {
	cases := map[string]struct{ data, want string }{
		"unknown top-level key":   {"entrypoints: [a.yml]\n", "entrypoints"},
		"duplicate key":           {"entryPoints: [a.yml]\nentryPoints: [b.yml]\n", "duplicate key"},
		"anchor":                  {"discovery: &d\n  exclude: [x]\n", "anchors"},
		"alias":                   {"x: &a [1]\nentryPoints: *a\n", "anchors"},
		"merge key":               {"rules:\n  <<: {disabled: [YML001]}\n", "merge keys"},
		"second document":         {"entryPoints: [a.yml]\n---\nentryPoints: [b.yml]\n", "one YAML document"},
		"set tag":                 {"entryPoints: !!set {a.yml}\n", "tag"},
		"not a mapping":           {"- a.yml\n", "mapping"},
		"unknown disabled rule":   {"rules:\n  disabled: [YML999]\n", `unknown rule "YML999"`},
		"lowercase severity":      {"rules:\n  severity:\n    YML001: high\n", "exact spelling"},
		"unknown severity rule":   {"rules:\n  severity:\n    YML999: High\n", `unknown rule "YML999"`},
		"unknown parameter rule":  {"rules:\n  parameters:\n    YML999: {x: 1}\n", `unknown rule "YML999"`},
		"unknown parameter":       {"rules:\n  parameters:\n    YML001: {untrusted: [a]}\n", "unknown parameter"},
		"wrong parameter type":    {"rules:\n  parameters:\n    YML001: {untrustedVariables: Build.SourceBranch}\n", "list of strings"},
		"non-string list item":    {"rules:\n  parameters:\n    YML001: {untrustedVariables: [1]}\n", "non-empty string"},
		"invalid parameter name":  {"rules:\n  parameters:\n    YML001: {untrustedVariables: [git rev-parse]}\n", "is not a variable name"},
		"bad fingerprint":         {"suppressions:\n  - {rule: YML001, fingerprint: ABC, reason: r, expires: 2027-01-01}\n", "64 lowercase hex"},
		"missing reason":          {"suppressions:\n  - {rule: YML001, fingerprint: " + fp + ", expires: 2027-01-01}\n", "reason: required"},
		"bad expiry":              {"suppressions:\n  - {rule: YML001, fingerprint: " + fp + ", reason: r, expires: soon}\n", "not a date"},
		"unknown suppressed rule": {"suppressions:\n  - {rule: YML999, fingerprint: " + fp + ", reason: r, expires: 2027-01-01}\n", `unknown rule "YML999"`},
		"bad baseline expiry":     {"baselineExpires: 31/12/2027\n", "not a date"},
		"unknown limit":           {"limits:\n  files: 3\n", "unknown limit"},
		"zero limit":              {"limits:\n  nestingDepth: 0\n", ">= 1"},
		"repeated entry point":    {"entryPoints: [a.yml, a.yml]\n", "listed twice"},
		"empty entry point":       {"entryPoints: ['']\n", "empty entry"},
		"non-string entry points": {"entryPoints: [true, 23]\n", "expected !!str"},
		"null entry point":        {"entryPoints: [null]\n", "expected !!str"},
		"null section":            {"discovery:\n", "expected !!str"},
		"null-tagged mapping":     {"!!null {rules: {severity: {YML001: Low}}}\n", "not supported on a mapping"},
		"map-tagged sequence":     {"entryPoints: !!map [a.yml]\n", "not supported on a sequence"},
		"numeric reason":          {"suppressions:\n  - {rule: YML001, fingerprint: " + fp + ", reason: 42, expires: 2027-01-01}\n", "expected !!str"},
		"blank reason":            {"suppressions:\n  - {rule: YML001, fingerprint: " + fp + ", reason: '  ', expires: 2027-01-01}\n", "reason: required"},
		"empty baseline expiry":   {"baselineExpires: ''\n", "not a date"},
		"quoted limit":            {"limits:\n  nestingDepth: '5'\n", "expected !!int"},
		"timestamp with time":     {"baselineExpires: 2027-01-01T10:00:00Z\n", "not a date"},
		"empty untrusted list":    {"rules:\n  parameters:\n    YML001: {untrustedVariables: []}\n", "at least one variable"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Parse([]byte(tc.data), rules.Catalog())
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Parse = %v, want error containing %q", err, tc.want)
			}
		})
	}
}

func TestParseReportsEveryProblem(t *testing.T) {
	_, err := Parse([]byte("rules:\n  disabled: [YML998, YML999]\n"), rules.Catalog())
	if err == nil || !strings.Contains(err.Error(), "YML998") || !strings.Contains(err.Error(), "YML999") {
		t.Fatalf("want both unknown rules reported, got %v", err)
	}
}

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "adotaint.yml")
	if err := os.WriteFile(path, []byte("entryPoints: [a.yml]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if cfg, err := Load(path, rules.Catalog()); err != nil || len(cfg.EntryPoints) != 1 {
		t.Fatalf("Load = %+v, %v", cfg, err)
	}
	if _, err := Load(filepath.Join(dir, "missing.yml"), rules.Catalog()); err == nil {
		t.Fatal("missing file accepted")
	}
	big := filepath.Join(dir, "big.yml")
	if err := os.WriteFile(big, []byte("# "+strings.Repeat("x", MaxFileSize)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(big, rules.Catalog()); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("oversized config accepted: %v", err)
	}
}
