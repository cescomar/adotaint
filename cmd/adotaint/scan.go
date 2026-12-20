package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/cescomar/adotaint/internal/config"
	"github.com/cescomar/adotaint/internal/engine"
	"github.com/cescomar/adotaint/internal/model"
	"github.com/cescomar/adotaint/internal/report"
	"github.com/cescomar/adotaint/internal/rules"
	"github.com/cescomar/adotaint/internal/source"
)

const scanUsage = "Usage: adotaint scan [--root DIR] [ENTRY ... | --entry-points FILE] [--config FILE] [--format console|json|sarif] [--output FILE] [--json FILE] [--sarif FILE] [--facts FILE] [--baseline FILE] [--baseline-out FILE] [--repository ALIAS=DIR ...] [--repository-revision ALIAS=SHA ...] [--fail-on SEVERITY] [--allow-incomplete-coverage] [--repository-id ID] [--project-id ID] [--revision SHA]"

func runScan(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	root := fs.String("root", ".", "repository checkout to scan")
	var inventory []string
	fs.Func("entry-points", "file containing a nonempty JSON array of pipeline paths relative to --root", func(path string) error {
		if inventory != nil {
			return errors.New("only one entry point inventory is allowed")
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if !utf8.Valid(data) || json.Unmarshal(data, &inventory) != nil || len(inventory) == 0 {
			return errors.New("expected a nonempty UTF-8 JSON array of pipeline paths")
		}
		return nil
	})
	configPath := fs.String("config", "", "config file (never read from the scanned tree unless named here)")
	format := fs.String("format", "console", "report format on stdout (or --output): console, json or sarif")
	outputPath := fs.String("output", "", "write the --format report to this file instead of stdout")
	jsonPath := fs.String("json", "", "also write the JSON report to this file")
	sarifPath := fs.String("sarif", "", "also write a SARIF 2.1.0 report to this file")
	baselinePath := fs.String("baseline", "", "baseline file (from --baseline-out): known findings do not fail the run")
	baselineOut := fs.String("baseline-out", "", "write the findings of this run as a baseline file")
	factsPath := fs.String("facts", "", "write the pipeline facts file for adoscope")
	repos := repositoryFlag{}
	fs.Var(repos, "repository", "ALIAS=DIR: read templates referenced as path@ALIAS from the checkout in DIR (repeatable)")
	revisions := map[string]string{}
	fs.Func("repository-revision", "ALIAS=SHA: label a mapped checkout in --facts (repeatable)", func(value string) error {
		alias, sha, _ := strings.Cut(value, "=")
		if !aliasPattern.MatchString(alias) || !validSHA(sha) {
			return errors.New("expected ALIAS=SHA (40 hex digits)")
		}
		if revisions[alias] != "" {
			return fmt.Errorf("alias %s given twice", alias)
		}
		revisions[alias] = sha
		return nil
	})
	failOn := fs.String("fail-on", "High", "lowest severity that fails the run: Critical, High, Medium, Low, Info or None")
	allowIncomplete := fs.Bool("allow-incomplete-coverage", false, "do not exit 2 when a rule is Partial, NotEvaluated or Error")
	repositoryID := fs.String("repository-id", "", "Azure Repos repository id (label for reports)")
	projectID := fs.String("project-id", "", "Azure DevOps project id (label for reports)")
	revision := fs.String("revision", "", "commit being scanned (label for reports)")

	entries, err := parseInterleaved(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprintln(stdout, scanUsage)
			fs.SetOutput(stdout)
			fs.PrintDefaults()
			return engine.ExitOK
		}
		return fail(stderr, "adotaint scan: %s", err)
	}
	if *root == "" {
		return fail(stderr, "adotaint scan: --root needs a directory")
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	threshold, err := engine.ParseFailOn(*failOn)
	if err != nil {
		return fail(stderr, "adotaint scan: %s", err)
	}
	cfg := config.Default()
	if set["config"] {
		if *configPath == "" {
			return fail(stderr, "adotaint scan: --config needs a file")
		}
		if cfg, err = config.Load(*configPath, rules.Catalog()); err != nil {
			return fail(stderr, "%s", err)
		}
	}
	for _, name := range []string{"output", "json", "sarif", "facts", "baseline", "baseline-out"} {
		if set[name] && fs.Lookup(name).Value.String() == "" {
			return fail(stderr, "adotaint scan: --%s needs a file", name)
		}
	}
	// Each output replaces its file: two naming the same file would silently keep only the last.
	// Names are compared as absolute paths; existing files also by identity (links).
	written := map[string]string{}
	existing := map[string]os.FileInfo{}
	for _, name := range []string{"output", "json", "sarif", "facts", "baseline-out"} {
		p := fs.Lookup(name).Value.String()
		if p == "" {
			continue
		}
		key, err := filepath.Abs(p)
		if err != nil {
			return fail(stderr, "adotaint scan: --%s %q: %s", name, p, err)
		}
		if runtime.GOOS == "windows" || runtime.GOOS == "darwin" { // case-insensitive file systems by default
			key = strings.ToLower(key)
		}
		if other, ok := written[key]; ok {
			return fail(stderr, "adotaint scan: --%s and --%s name the same file %q", other, name, p)
		}
		written[key] = name
		if info, err := os.Stat(p); err == nil {
			for other, o := range existing {
				if os.SameFile(info, o) {
					return fail(stderr, "adotaint scan: --%s and --%s name the same file %q", other, name, p)
				}
			}
			existing[name] = info
		}
	}
	writeFormat, ok := map[string]func(io.Writer, report.Report) error{
		"json":  report.WriteJSON,
		"sarif": report.WriteSARIF,
		"console": func(w io.Writer, r report.Report) error {
			return report.WriteConsole(w, r, report.ConsoleOptions{Color: *outputPath == "" && colorTerminal(stdout), FailOn: threshold, Exit: exitCode(r, threshold, *allowIncomplete)})
		},
	}[*format]
	if !ok {
		return fail(stderr, "adotaint scan: invalid --format %q (expected console, json or sarif)", *format)
	}
	var baseline *report.Baseline
	if *baselinePath != "" {
		data, err := os.ReadFile(*baselinePath)
		if err == nil {
			var b report.Baseline
			b, err = report.ReadBaseline(data)
			baseline = &b
		}
		if err != nil {
			return fail(stderr, "adotaint scan: baseline %q: %s", *baselinePath, err)
		}
	}
	if inventory != nil {
		if len(entries) != 0 {
			return fail(stderr, "adotaint scan: --entry-points and positional entry points are mutually exclusive")
		}
		entries = inventory
	} else if len(entries) == 0 {
		entries = cfg.EntryPoints
	}
	for alias := range revisions {
		if repos[alias] == "" || *factsPath == "" {
			return fail(stderr, "adotaint scan: --repository-revision requires --facts and a --repository mapping for %s", alias)
		}
	}

	src, err := source.Open(*root, cfg.Limits.BytesPerFile, cfg.Limits.TotalBytes)
	if err != nil {
		return fail(stderr, "adotaint scan: cannot open the root %q (missing, not a directory or unreadable)", *root)
	}
	mapped := map[string]*source.Root{}
	for alias, dir := range repos {
		if mapped[alias], err = src.Sibling(dir); err != nil {
			return fail(stderr, "adotaint scan: cannot open the checkout of repository %s %q (missing, not a directory or unreadable)", alias, dir)
		}
	}
	b := model.NewBuilder(src, mapped, model.Limits{
		FilesPerEntryPoint:      cfg.Limits.FilesPerEntryPoint,
		InclusionsPerEntryPoint: cfg.Limits.InclusionsPerEntryPoint,
		NestingDepth:            cfg.Limits.NestingDepth,
		NodesPerFile:            cfg.Limits.NodesPerFile,
	})
	var run *model.Run
	if len(entries) > 0 {
		if run, err = b.BuildExplicit(entries); err != nil {
			return fail(stderr, "adotaint scan: %s", err)
		}
	} else {
		run = b.BuildDiscovered(cfg.DiscoveryExclude)
	}

	res := engine.Evaluate(run, rules.Catalog(), func(r rules.Rule) engine.RuleSettings {
		return engine.RuleSettings{Disabled: cfg.IsDisabled(r.ID), Severity: cfg.EffectiveSeverity(r), Parameters: cfg.EffectiveParameters(r)}
	})
	rep := report.Report{
		Tool: "adotaint", SchemaVersion: report.SchemaVersion, Version: version, GeneratedAt: time.Now(),
		Scope: report.Scope{
			Root:             src.Label(),
			Repositories:     slices.Sorted(maps.Keys(repos)),
			Repository:       repository(*root, *repositoryID, *projectID, *revision),
			EntryPointSource: run.Source,
		},
		EntryPoints: res.EntryPoints,
		Findings:    res.Findings,
	}
	for i, r := range rules.Catalog() {
		st := res.Rules[i]
		rep.Rules = append(rep.Rules, report.RuleEntry{
			ID: r.ID, Severity: cfg.EffectiveSeverity(r), Parameters: cfg.EffectiveParameters(r),
			Status: st.Status, Reasons: st.Reasons, Gaps: st.Gaps, Message: st.Message,
		})
	}

	today := report.Today()
	report.Suppress(&rep, cfg.Suppressions, today)
	if baseline != nil {
		sum, err := report.ApplyBaseline(&rep, *baseline, cfg.BaselineExpires, today)
		if err != nil {
			return fail(stderr, "adotaint scan: baseline %q: %s", *baselinePath, err)
		}
		switch {
		case sum.Expired:
			fmt.Fprintln(stderr, report.LogSafe(fmt.Sprintf("adotaint scan: warning: the baseline expired on %s (baselineExpires): the findings it accepted count as new again. Review them, then write a new baseline with --baseline-out.", *sum.Expires)))
		case cfg.BaselineExpires != nil && cfg.BaselineExpires.Sub(today) <= 14*24*time.Hour:
			fmt.Fprintln(stderr, report.LogSafe(fmt.Sprintf("adotaint scan: warning: the baseline expires on %s (baselineExpires): after that its findings count as new.", *sum.Expires)))
		}
	}
	for _, s := range rep.Suppressions {
		if s.State != report.SuppressionExpired {
			continue
		}
		for _, f := range rep.Findings {
			if f.RuleID == s.Rule && f.Fingerprint == s.Fingerprint && !f.Suppressed {
				fmt.Fprintln(stderr, report.LogSafe(fmt.Sprintf("adotaint scan: warning: suppression of %s %s expired on %s: its finding is reported again.", s.Rule, s.Fingerprint, s.Expires)))
			}
		}
	}

	outputs := []struct {
		path  string
		write func(io.Writer, report.Report) error
	}{
		{*jsonPath, report.WriteJSON},
		{*sarifPath, report.WriteSARIF},
		{*baselineOut, func(w io.Writer, r report.Report) error { return report.WriteBaseline(w, report.NewBaseline(r)) }},
		{*factsPath, func(w io.Writer, r report.Report) error {
			return report.WriteFacts(w, report.NewFacts(run, r, revisions))
		}},
		{*outputPath, writeFormat},
	}
	for _, o := range outputs {
		if o.path == "" {
			continue
		}
		var buf bytes.Buffer
		err := o.write(&buf, rep)
		if err == nil {
			err = os.WriteFile(o.path, buf.Bytes(), 0o644)
		}
		if err != nil {
			return fail(stderr, "adotaint scan: cannot write %q: %s", o.path, err)
		}
	}
	if *outputPath == "" {
		if err := writeFormat(stdout, rep); err != nil {
			return fail(stderr, "adotaint scan: cannot write the report: %s", err)
		}
	}
	return exitCode(rep, threshold, *allowIncomplete)
}

// exitCode of a finished report: suppressions and the baseline are applied (SPEC §4).
func exitCode(r report.Report, threshold rules.Severity, allowIncomplete bool) int {
	results := make([]engine.RuleResult, len(r.Rules))
	for i, rule := range r.Rules {
		results[i] = engine.RuleResult{ID: rule.ID, Status: rule.Status}
	}
	return engine.ExitCode(r.Findings, results, threshold, allowIncomplete)
}

// colorTerminal: ANSI colors only on a terminal, never with NO_COLOR (https://no-color.org).
func colorTerminal(w io.Writer) bool {
	if v, set := os.LookupEnv("NO_COLOR"); set && v != "" {
		return false
	}
	if runtime.GOOS == "windows" {
		return false // ponytail: legacy consoles print raw escapes; enable VT mode if colors are wanted there
	}
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

// parseInterleaved accepts flags before and after entry points; after `--` everything is an
// entry point.
func parseInterleaved(fs *flag.FlagSet, args []string) ([]string, error) {
	var positional []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		rest := fs.Args()
		if consumed := len(args) - len(rest); consumed > 0 && args[consumed-1] == "--" {
			return append(positional, rest...), nil
		}
		if len(rest) == 0 {
			return positional, nil
		}
		positional = append(positional, rest[0])
		args = rest[1:]
	}
}

// repositoryFlag maps repository aliases to local checkouts (--repository ALIAS=DIR).
type repositoryFlag map[string]string

var aliasPattern = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

func (r repositoryFlag) String() string { return "" }

func (r repositoryFlag) Set(v string) error {
	alias, dir, ok := strings.Cut(v, "=")
	switch {
	case !ok || dir == "" || !aliasPattern.MatchString(alias):
		return errors.New("--repository needs ALIAS=DIR (alias of letters, digits, '.', '_', '-')")
	case alias == "self":
		return errors.New("--repository: self is the scanned repository (--root)")
	case r[alias] != "":
		return fmt.Errorf("--repository: alias %s given twice", alias)
	}
	r[alias] = dir
	return nil
}

// repository labels the scanned repository: flags first, then the Azure Pipelines
// environment when it describes an Azure Repos Git repository checked out at root (SPEC §4).
// The BUILD_* variables describe the self or triggering repository, and
// BUILD_REPOSITORY_LOCALPATH may be self's folder while a resource repository triggered the
// run: the defaults apply only when root is that path and its checked-out commit (a detached
// .git/HEAD, as the agent leaves it) is BUILD_SOURCEVERSION.
func repository(root, repositoryID, projectID, revision string) report.Repository {
	var r report.Repository
	inAzureRepos := os.Getenv("BUILD_REPOSITORY_PROVIDER") == "TfsGit" && samePath(root, os.Getenv("BUILD_REPOSITORY_LOCALPATH")) &&
		checkedOut(root, os.Getenv("BUILD_SOURCEVERSION"))
	pick := func(flagValue, env string) *string {
		if flagValue == "" && inAzureRepos {
			flagValue = os.Getenv(env)
		}
		if flagValue == "" {
			return nil
		}
		return &flagValue
	}
	r.RepositoryID = pick(repositoryID, "BUILD_REPOSITORY_ID")
	r.ProjectID = pick(projectID, "SYSTEM_TEAMPROJECTID")
	r.Revision = pick(revision, "BUILD_SOURCEVERSION")
	if inAzureRepos {
		p := "TfsGit"
		r.Provider = &p
	}
	return r
}

// samePath reports whether two directory paths name the same place (case-insensitively on
// Windows); an empty path is never the same.
func samePath(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	a, errA := filepath.Abs(a)
	b, errB := filepath.Abs(b)
	if errA != nil || errB != nil {
		return false
	}
	if runtime.GOOS == "windows" {
		return strings.EqualFold(a, b)
	}
	return a == b
}

func validSHA(sha string) bool {
	return len(sha) == 40 && strings.Trim(strings.ToLower(sha), "0123456789abcdef") == ""
}

// checkedOut reports whether root's Git HEAD is detached at commit sha (40 hex digits). Only
// the first bytes of .git/HEAD are read; a branch HEAD, a worktree or no Git is never a match.
func checkedOut(root, sha string) bool {
	if !validSHA(sha) {
		return false
	}
	f, err := os.Open(filepath.Join(root, ".git", "HEAD"))
	if err != nil {
		return false
	}
	defer f.Close()
	head, err := io.ReadAll(io.LimitReader(f, 64))
	return err == nil && strings.EqualFold(strings.TrimSpace(string(head)), sha)
}

func fail(stderr io.Writer, format string, args ...any) int {
	fmt.Fprintln(stderr, report.LogSafe(fmt.Sprintf(format, args...)))
	return engine.ExitError
}
