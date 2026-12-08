# adotaint

Offline static security analyzer for **Azure Pipelines YAML**. Companion of
[adoscope](https://github.com/cescomar/adoscope): adoscope audits the configuration of an
Azure DevOps organization, adotaint audits the code of its pipelines.

**Status: phase 1 (skeleton). No release yet, and no `scan` command yet: it arrives in
phase 2 with the pipeline model.** The design is in [SPEC.md](SPEC.md), the rule catalog in
[docs/rules.md](docs/rules.md), the hand-written test corpus in
[testdata/cases](testdata/cases).

```
go run ./cmd/adotaint rules                    # rules, severities, parameters
go run ./cmd/adotaint rules --config my.yml    # validate a config and show its effect
```

## License

[MIT](LICENSE)
