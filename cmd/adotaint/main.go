// Command adotaint is an offline static security analyzer for Azure Pipelines YAML.
// This is the only package that exits; everything else returns errors (SPEC §3).
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"strings"
	"text/tabwriter"

	"github.com/cescomar/adotaint/internal/config"
	"github.com/cescomar/adotaint/internal/engine"
	"github.com/cescomar/adotaint/internal/report"
	"github.com/cescomar/adotaint/internal/rules"
)

// version is set at release time with -ldflags "-X main.version=vX.Y.Z"; `go install` and
// `go build` leave it to the module version Go records in the binary.
var version = "dev"

const usage = `adotaint: offline static security analyzer for Azure Pipelines YAML

Usage:
  adotaint scan [--root DIR] [ENTRY ... | --entry-points FILE] [--config FILE] [--format console|json|sarif] [--output FILE]
                [--json FILE] [--sarif FILE] [--facts FILE] [--baseline FILE] [--baseline-out FILE]
                [--repository ALIAS=DIR ...] [--repository-revision ALIAS=SHA ...]
                [--fail-on SEVERITY] [--allow-incomplete-coverage]
                [--repository-id ID] [--project-id ID] [--revision SHA]
  adotaint rules [--format text|json|markdown] [--config FILE]
  adotaint version

Exit codes: 0 ok, 1 findings at or above --fail-on (default High), 2 incomplete coverage, 3 error.
`

func main() {
	if info, ok := debug.ReadBuildInfo(); ok && version == "dev" && strings.HasPrefix(info.Main.Version, "v") {
		version = info.Main.Version
	}
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return engine.ExitError
	}
	switch args[0] {
	case "version":
		if len(args) > 1 {
			fmt.Fprintf(stderr, "adotaint version: unexpected argument %q\n", report.LogSafe(args[1]))
			return engine.ExitError
		}
		fmt.Fprintln(stdout, "adotaint", version)
		return engine.ExitOK
	case "scan":
		return runScan(args[1:], stdout, stderr)
	case "rules":
		return runRules(args[1:], stdout, stderr)
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
		return engine.ExitOK
	}
	fmt.Fprintf(stderr, "adotaint: unknown command %q\n\n%s", report.LogSafe(args[0]), usage)
	return engine.ExitError
}

func runRules(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("rules", flag.ContinueOnError)
	fs.SetOutput(io.Discard) // errors are printed below, log-safe; help goes to stdout
	format := fs.String("format", "text", "output format: text, json or markdown (markdown documents the catalog defaults)")
	configPath := fs.String("config", "", "config file: show effective severities, parameters and disabled rules")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprintln(stdout, "Usage: adotaint rules [--format text|json|markdown] [--config FILE]")
			fs.SetOutput(stdout)
			fs.PrintDefaults()
			return engine.ExitOK
		}
		fmt.Fprintln(stderr, "adotaint rules:", report.LogSafe(err.Error()))
		return engine.ExitError
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "adotaint rules: unexpected argument %q\n", report.LogSafe(fs.Arg(0)))
		return engine.ExitError
	}
	configSet := false
	fs.Visit(func(f *flag.Flag) { configSet = configSet || f.Name == "config" })
	switch {
	case configSet && *configPath == "":
		fmt.Fprintln(stderr, "adotaint rules: --config needs a file")
		return engine.ExitError
	case configSet && *format == "markdown":
		fmt.Fprintln(stderr, "adotaint rules: --format markdown documents the catalog defaults and does not take --config")
		return engine.ExitError
	}
	cfg := config.Default()
	if configSet {
		var err error
		if cfg, err = config.Load(*configPath, rules.Catalog()); err != nil {
			fmt.Fprintln(stderr, report.LogSafe(err.Error()))
			return engine.ExitError
		}
	}

	var err error
	switch *format {
	case "text":
		err = writeRulesText(stdout, cfg)
	case "json":
		err = writeRulesJSON(stdout, cfg)
	case "markdown":
		_, err = io.WriteString(stdout, rules.Markdown(rules.Catalog()))
	default:
		fmt.Fprintf(stderr, "adotaint rules: invalid --format %q (text, json or markdown)\n", report.LogSafe(*format))
		return engine.ExitError
	}
	if err != nil {
		fmt.Fprintln(stderr, "adotaint:", report.LogSafe(err.Error()))
		return engine.ExitError
	}
	return engine.ExitOK
}

func writeRulesText(w io.Writer, cfg config.Config) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	for _, r := range rules.Catalog() {
		state := ""
		if cfg.IsDisabled(r.ID) {
			state = " (disabled)"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s%s\n", r.ID, cfg.EffectiveSeverity(r), strings.Join(r.Standards, ","), r.Title, state)
		params := cfg.EffectiveParameters(r)
		for _, name := range rules.ParameterNames(params) {
			fmt.Fprintf(tw, "\t\t\t  %s = %s\n", name, rules.FormatValue(params[name]))
		}
	}
	return tw.Flush()
}

type ruleJSON struct {
	ID          string         `json:"id"`
	Title       string         `json:"title"`
	Category    string         `json:"category"`
	Severity    rules.Severity `json:"severity"`
	Standards   []string       `json:"standards"`
	Disabled    bool           `json:"disabled"`
	Parameters  map[string]any `json:"parameters"`
	Rationale   string         `json:"rationale"`
	Remediation string         `json:"remediation"`
}

func writeRulesJSON(w io.Writer, cfg config.Config) error {
	out := []ruleJSON{}
	for _, r := range rules.Catalog() {
		out = append(out, ruleJSON{
			ID: r.ID, Title: r.Title, Category: r.Category, Severity: cfg.EffectiveSeverity(r),
			Standards: r.Standards, Disabled: cfg.IsDisabled(r.ID), Parameters: cfg.EffectiveParameters(r),
			Rationale: r.Rationale, Remediation: r.Remediation,
		})
	}
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}
