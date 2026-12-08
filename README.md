# adotaint

Offline static security analyzer for **Azure Pipelines YAML**. Companion of
[adoscope](https://github.com/cescomar/adoscope): adoscope audits the configuration of an
Azure DevOps organization, adotaint audits the code of its pipelines.

**Status: phase 2. No release yet.** `scan` works end to end and reports YML001 and YML002
as JSON; SARIF, the console report, baselines and suppressions arrive in phase 3. The design
is in [SPEC.md](SPEC.md), the rule catalog in [docs/rules.md](docs/rules.md), the test corpus
in [testdata/cases](testdata/cases).

```
go run ./cmd/adotaint scan --root path/to/repo              # discover pipelines, JSON on stdout
go run ./cmd/adotaint scan --root repo azure-pipelines.yml   # explicit entry points
go run ./cmd/adotaint scan --json report.json --fail-on Medium
go run ./cmd/adotaint rules --config my.yml                 # validate a config, show its effect
```

Exit codes: 0 ok, 1 findings at or above `--fail-on` (default High), 2 incomplete coverage
(a rule could not analyze everything; never reported as clean), 3 error.

## License

[MIT](LICENSE)
