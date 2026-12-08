package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/cescomar/adotaint/internal/config"
	"github.com/cescomar/adotaint/internal/engine"
	"github.com/cescomar/adotaint/internal/model"
	"github.com/cescomar/adotaint/internal/report"
	"github.com/cescomar/adotaint/internal/rules"
	"github.com/cescomar/adotaint/internal/source"
)

const scanUsage = "Usage: adotaint scan [--root DIR] [ENTRY ...] [--config FILE] [--json FILE] [--fail-on SEVERITY] [--allow-incomplete-coverage] [--repository-id ID] [--project-id ID] [--revision SHA]"

func runScan(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	root := fs.String("root", ".", "repository checkout to scan")
	configPath := fs.String("config", "", "config file (never read from the scanned tree unless named here)")
	jsonPath := fs.String("json", "", "write the JSON report to this file instead of stdout")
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
	if set["json"] && *jsonPath == "" {
		return fail(stderr, "adotaint scan: --json needs a file")
	}
	if len(entries) == 0 {
		entries = cfg.EntryPoints
	}

	src, err := source.Open(*root, cfg.Limits.BytesPerFile, cfg.Limits.TotalBytes)
	if err != nil {
		return fail(stderr, "adotaint scan: cannot open the root %q (missing, not a directory or unreadable)", *root)
	}
	b := model.NewBuilder(src, model.Limits{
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
			Repository:       repository(*repositoryID, *projectID, *revision),
			EntryPointSource: run.Source,
		},
		EntryPoints: res.EntryPoints,
		Findings:    res.Findings,
	}
	for i, r := range rules.Catalog() {
		st := res.Rules[i]
		rep.Rules = append(rep.Rules, report.RuleEntry{
			ID: r.ID, Severity: cfg.EffectiveSeverity(r), Parameters: cfg.EffectiveParameters(r),
			Status: st.Status, Reasons: st.Reasons, Message: st.Message,
		})
	}

	var buf bytes.Buffer
	if err := report.WriteJSON(&buf, rep); err != nil {
		return fail(stderr, "adotaint scan: %s", err)
	}
	if *jsonPath != "" {
		err = os.WriteFile(*jsonPath, buf.Bytes(), 0o644)
	} else {
		_, err = stdout.Write(buf.Bytes())
	}
	if err != nil {
		return fail(stderr, "adotaint scan: cannot write the report: %s", err)
	}
	return engine.ExitCode(res.Findings, res.Rules, threshold, *allowIncomplete)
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

// repository labels the scanned repository: flags first, then the Azure Pipelines
// environment when it describes an Azure Repos Git repository (SPEC §4).
func repository(repositoryID, projectID, revision string) report.Repository {
	var r report.Repository
	inAzureRepos := os.Getenv("BUILD_REPOSITORY_PROVIDER") == "TfsGit"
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

func fail(stderr io.Writer, format string, args ...any) int {
	fmt.Fprintln(stderr, report.LogSafe(fmt.Sprintf(format, args...)))
	return engine.ExitError
}
