# Contributing to adotaint

## Report a wrong result

A false alarm, or a problem adotaint does not see, is the most useful thing you can send:
[open an issue](https://github.com/cescomar/adotaint/issues/new/choose) with

- the smallest YAML that shows it, **rewritten with invented names**. Never paste a real
  pipeline, a token or a report from your organization: issues are public;
- the command, and what `adotaint version` prints;
- what you expected and why, with a link to the Azure Pipelines documentation if you have one.

A vulnerability in adotaint itself goes through [SECURITY.md](SECURITY.md), not an issue.

## Change the code

For anything larger than a small fix, open an issue first. [DESIGN.md](DESIGN.md) lists what
adotaint does not do on purpose, such as network access and other CI systems.

You need the Go version in [go.mod](go.mod). Build the command with `go build ./cmd/adotaint`.
Before a pull request run these checks; CI adds a few longer ones:

```sh
gofmt -l .          # must print nothing
go vet ./...
go run honnef.co/go/tools/cmd/staticcheck@v0.8.2 ./...
go test ./...
```

`cmd/adotaint` is the command line. The rest is in `internal/`: `config` reads the settings,
`source` reads files, `yamlx` parses them, `model` expands templates and variables, `rules` has
one file for each rule, `engine` decides the statuses and `report` writes the outputs. [SPEC.md](SPEC.md) is the full specification.

### Add a test case

A change in behavior needs a golden case: a small repository and the result expected from it.

1. Create `testdata/cases/<RULE>/<NN-short-name>/repo/` with the YAML files. Use `_engine`
   instead of a rule id for parsing, templates and discovery.
2. Write `expected.json` next to `repo/`; the format is in
   [testdata/cases/README.md](testdata/cases/README.md).
3. Run `go test ./cmd/adotaint -run TestGoldenCases`.

Add the safe version of the same YAML too: a rule must not report the fix it recommends.

`docs/rules.md` is generated from the rules, and a test fails when it is out of date. Update it
in bash with `go run ./cmd/adotaint rules --format markdown > docs/rules.md`.

### What a change must keep

- Nothing is counted as clean when it could not be read: report a coverage gap.
- No script text, variable value or parameter value in any output.
- Fingerprints do not change, or users lose their baselines.
- No network access, and no new dependency without discussing it first.

Describe a visible change under *Unreleased* in [CHANGELOG.md](CHANGELOG.md).
