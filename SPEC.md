# adotaint — Build Specification for AI Coding Agents

> Name chosen 2026-12-08 after availability checks (GitHub user/org and `cescomar/adotaint`,
> npm, PyPI, crates.io, Homebrew, PowerShell Gallery, Visual Studio Marketplace: no hits).
> The first working name, `adolint`, is the binary of an unrelated Go linter for Azure
> Pipelines YAML (<https://github.com/danielsada/go-ado-pipelines-lint>). Go module:
> `github.com/cescomar/adotaint`.

You are helping build **adotaint**, a static security analyzer for **Azure Pipelines YAML**,
written in Go. It is the companion of [adoscope](https://github.com/cescomar/adoscope), which
audits the *configuration* of an Azure DevOps organization through the REST API; adotaint
audits the *code* of the pipelines, offline. Read this whole file before writing code.

## 1. Goal and target

Given a repository checkout, find the pipeline entry points, resolve the templates they
include from the same repository, and report security findings with file, line, severity,
rationale and remediation. Output formats: console, JSON, SARIF (for pull request
annotations) and a **facts file** that adoscope can import to correlate code with
organization settings (§9).

Users:
- developers and platform teams, on every pull request and in pre-commit;
- security engineers, as a one-shot scan of a repository;
- adoscope, through the facts file.

Target: the Azure Pipelines YAML schema as accepted by Azure DevOps Services. Repositories
can live in Azure Repos, GitHub or elsewhere: adotaint only reads files on disk.

**Non-goals (v1):** network access of any kind; evaluating template expressions; GitHub
Actions, GitLab CI or other CI formats; classic (designer) pipelines; auto-fix; Azure
DevOps settings (that is adoscope's job).

### Related tools (checked 2026-12-08)

- **go-ado-pipelines-lint** (binary `adolint`, Go, MIT): schema/style linter with strong template
  expansion (conditional views, budgets, positions mapped back to source), SARIF; one
  security rule (hard-coded secret). No injection, credential or correlation rules. Prior
  art worth reading for template expansion.
- **azdolint** (Rust): checks that referenced variable groups exist, through the API.
- **poutine**, **Checkov**, **pipeline-check**, **fluxgate**, **pipeaudit**: security
  scanners with shallow or young Azure Pipelines coverage (see the adoscope research notes).

Our differentiation: source-to-sink analysis including task inputs and their modes,
honest coverage (`Partial` instead of clean), baselines, and correlation with organization
settings through adoscope (§9).

## 2. Non-negotiable constraints

1. **Offline, always.** No network calls, no telemetry, no update checks. Templates from
   other repositories are not fetched: they are reported as unresolved (§6.4).
2. **The scanned repository is untrusted input.** adotaint runs on pull requests, so every
   byte of the checkout may be written by an attacker. adotaint never executes, imports or
   loads code, rules or configuration *from the scanned tree*. Repository inputs (entry
   points, templates) are confined to the root (§5). Operator inputs — the config file and
   the baseline named on the command line — are trusted by the act of naming them and may
   live outside the root (for example in a trusted template repository checkout).
3. **No secrets or code in output.** Output is built from an **allow-list** of exportable
   fields, never by copying text from a file. Allowed: repository-relative paths, line and
   column, names of predefined Azure Pipelines variables (public vocabulary), literal names
   that are valid identifiers (`name:` of steps, `stage:`/`job:`/`deployment:` ids, variable,
   parameter, pool, environment and repository-alias names — names, never values, the same
   policy as adoscope), task names, and enumerated reason codes (§10). Never exported:
   script text, expressions, variable or parameter values and defaults, conditions,
   `displayName` (free text), parser error messages. A name that is dynamic or not a valid
   identifier is replaced by the structural id. The same policy applies to stderr and
   diagnostics.
4. **Log-safe output.** adotaint runs inside Azure Pipelines and GitHub Actions. Any text
   taken from the scanned files that reaches stdout/stderr goes through one sanitizer that
   neutralizes `##vso[`, `##[` (anywhere: the agent matches ordinally in the whole line), a
   `::` after leading Unicode whitespace, ANSI escapes, other control characters, Unicode
   line/paragraph separators and bidirectional controls. The JSON writer writes every `##` as
   `#\u0023` (same decoded value), so a JSON report printed to a log is safe too. A pipeline
   file must not be able to issue logging commands to the pipeline that lints it.
5. **Never report clean on missing data.** A rule that could not analyze part of its input
   (unsupported YAML, unresolved template, limit exceeded, unreadable file) is `Partial` or
   `NotEvaluated`, never "no findings" (§7.2). Same semantics as adoscope.
6. **Dependencies:** Go standard library plus `go.yaml.in/yaml/v3` (maintained by the YAML
   organization since go-yaml was marked unmaintained in April 2025; see
   <https://pkg.go.dev/go.yaml.in/yaml/v3>). Nothing else in the shipped binary. Ask before
   adding anything. Release tooling (§12) is not shipped and may use pinned tools.
7. **Deterministic.** Same input, same output, byte for byte (sorted findings, stable
   fingerprints, no map iteration order leaking into output). Timestamps only in the report
   header.
8. **Cross-platform.** Linux, macOS, Windows; amd64 and arm64. Paths in output always use
   `/` and are repository-relative.

## 3. Architecture

```
adotaint scan
   ├── config        → flags + explicit config file, validated against the rule catalog
   ├── source        → confined reader: root, entry points, limits, no links (§5)
   ├── yamlx         → yaml.v3 Node tree, rejects unsupported YAML, keeps line/column (§6.1)
   ├── model         → pipeline model: templates resolved, expression blocks marked (§6)
   ├── engine        → runs enabled rules, records per-rule status and coverage (§7)
   ├── baseline/suppressions
   └── report        → console | json | sarif | facts (§9, §10)
```

Rules never read files and never see raw YAML: they receive the model only. This keeps
rules small, testable and unable to leak text the model did not keep.

### Folder layout

```
cmd/adotaint/            main package: flag parsing, exit codes (the only place that exits)
internal/source/        confined file access, limits
internal/yamlx/         parsing, unsupported-feature detection, positions
internal/model/         pipeline model, template resolution, expression blocks
internal/rules/         one file per rule (yml001.go ...), registry
internal/engine/        runner, status, coverage
internal/config/        config file, flags, validation
internal/report/        console, json, sarif, baseline, suppressions, facts; log sanitizer
docs/schema/            JSON Schema of the report (checked against every golden case)
testdata/cases/<RULE>/<case>/   input tree + expected.json (golden)
docs/rules.md           generated from rule metadata (a test fails when stale)
templates/              the pipeline users copy, pinned to a release (tests run its scripts)
SPEC.md README.md CHANGELOG.md SECURITY.md LICENSE (MIT)
```

## 4. Command line

```
adotaint scan [--root DIR] [ENTRY ... | --entry-points FILE]
             [--config FILE] [--format console|json|sarif] [--output FILE]
             [--sarif FILE] [--json FILE] [--facts FILE]
             [--baseline FILE] [--baseline-out FILE] [--repository ALIAS=DIR ...]
             [--repository-revision ALIAS=SHA ...]
             [--fail-on Critical|High|Medium|Low|Info|None] [--allow-incomplete-coverage]
             [--repository-id ID] [--project-id ID] [--revision SHA]
adotaint rules            # list rules with severity and parameters
adotaint version
```

- Omitting `--root` selects the current directory. An explicitly empty `--root` is an
  error (exit 3). `ENTRY` paths are relative to the root.
- Multiple outputs in one run are allowed: `--format` (default `console`) goes to stdout, or
  to `--output FILE`; `--json`, `--sarif`, `--baseline-out`, `--facts` write files in the
  same run. Two of these outputs naming the same file (compared as absolute paths, ignoring
  case on Windows and macOS, and by file identity when the file exists, so links count) are
  exit 3, before anything is written. An empty file argument,
  an unknown format, an unreadable or malformed baseline, a
  bad `--repository` (not `ALIAS=DIR`, `self`, an alias given twice, a directory that cannot
  be opened) are exit 3. Flags may come before or after the entry points; `--` ends them.
- `--repository-id`, `--project-id`, `--revision` identify the repository for the facts file
  and the baseline (§9, §10.3). When absent and adotaint runs in Azure Pipelines on an Azure
  Repos Git repository (`BUILD_REPOSITORY_PROVIDER=TfsGit`), **the root is
  `BUILD_REPOSITORY_LOCALPATH` and its checked-out commit (a detached `.git/HEAD`, as the
  agent leaves it) is `BUILD_SOURCEVERSION`**, they default to `BUILD_REPOSITORY_ID`,
  `SYSTEM_TEAMPROJECTID` and `BUILD_SOURCEVERSION`. Those variables describe the self or
  triggering repository: with several checkouts the local path is their common parent, and
  when a resource repository triggers the run it may be self's folder at another commit. A
  checkout that is not proven to be theirs takes no default: pass the flags for it. They are recorded,
  never trusted for anything but labeling.
- `--repository-revision ALIAS=SHA` labels one checkout in `--facts` (§9). It requires a
  `--repository` mapping of that exact alias and a 40-hex-digit commit id. Missing mapping,
  missing `--facts`, duplicate alias or malformed SHA: exit 3. No revision is inferred from
  a resource declaration, the scanned repository or an agent environment for a mapped alias.

### Exit codes (same contract as `adoscope.ps1`)

| Code | Meaning |
|---|---|
| 0 | None of the conditions below |
| 1 | At least one unsuppressed, not-in-baseline finding at or above `--fail-on` (default `High`) |
| 2 | No code 1, and an enabled rule is `Partial`, `NotEvaluated` or `Error`, unless `--allow-incomplete-coverage` |
| 3 | Terminating error: bad flags, invalid or duplicate-key config, unreadable root, missing explicit entry point, baseline of another repository, internal failure |

Precedence: 3, then 1, then 2, then 0 — a real finding is never hidden behind a coverage gap.
Only enabled rules count toward code 2. A scan that finds no entry point at all is not
clean: every rule is `NotEvaluated` with `NoEntryPoints` (exit 2).

## 5. Reading the repository (trust boundary)

### 5.1 Root and confinement

- The root is resolved once to an absolute, cleaned path. Every **repository input** adotaint
  reads must be a **regular file inside the root**. Rejected (reason `PathOutsideRoot` or `LinkNotFollowed`):
  any path whose cleaned form leaves the root; any symlink, junction or reparse point in the
  file or in any directory between the root and the file (checked with `Lstat` per
  component, not by string prefix); drive letters, UNC paths, device names (`CON`, `NUL`...),
  alternate data streams.
- A template path that resolves to a rejected path makes the including entry point
  `Partial` with that reason; no other file is read in its place. A local template that does
  not exist is `TemplateNotFound`; one that cannot be read is `Unreadable`.
- `.git/` is never read.

### 5.2 Limits

Defaults mirror the limits Azure Pipelines documents for templates (100 files per
pipeline, 100 nesting levels, about 20 MB parse memory, "typically 600 KB - 2 MB of on-disk
YAML"): <https://learn.microsoft.com/en-us/azure/devops/pipelines/process/templates>. Older
versions of that page say 20 levels and 10 MB; the defaults take the larger values.

| Limit | Default | Exceeded → |
|---|---|---|
| Bytes per file | 1 MiB | file skipped, `LimitFileSize` |
| Files per entry point (incl. templates) | 100 | stop expanding, `LimitFileCount` |
| Template inclusions per entry point (every inclusion, cache hits included); lists expanded from a parameter are counted apart, with the same limit. Files and inclusions reached only through lists passed to a template that is not read (§6.4) have counts of their own | 2,000 | stop expanding that branch, `LimitInclusions` |
| Template nesting depth | 100 | stop expanding, `LimitDepth` |
| Total bytes read per run | 64 MiB | stop reading new files, `LimitTotalBytes` |
| YAML nodes per file | 200,000 | file skipped, `LimitNodes` |
| Agent command names per command line (YML010, YML011) | 64 | the rest of the line is not read, `LimitAgentCommands` |
| Bytes a quoted argument may continue past a newline (YML010, YML011) | 4,096 | the quote is taken as unclosed and the command line ends at the newline |

Limits are checked **before** the content is materialized where possible (size from `Lstat`,
reads through a `LimitReader`). A cycle (`a.yml` → `b.yml` → `a.yml`) is detected with the
inclusion stack and reported as `TemplateCycle`. A file included several times is **parsed**
once (cache by cleaned path), but it is **modeled** per inclusion context (caller bindings
and variable scope differ), and every inclusion counts toward `LimitInclusions`. Findings
already established before a limit stops a branch are kept.

### 5.3 Entry points

An entry point is a pipeline definition file; it may **also** be a template. Sources, in order:
1. `ENTRY` arguments or `--entry-points FILE`, otherwise `entryPoints` in the config file.
   If present, `entryPoints` must be a nonempty list (exit 3 for `[]`); omit it for discovery.
   The inventory is a nonempty UTF-8 JSON array of repository-relative paths for this
   `--root`, for example `["first.yml","pipelines/second.yml"]`. It is read only when named
   by the caller. Repeating the flag, mixing it with positional paths, an empty or malformed
   inventory, or a missing or rejected path is a terminating error (exit 3), never a fallback
   to discovery. As for positional paths, the CLI list takes precedence over config, paths
   are cleaned and deduplicated and **every distinct definition is modeled on its own**,
   even when included elsewhere with different parameters. The caller supplies the complete
   list: a scan cannot detect omissions in an inventory.
2. Otherwise, **discovery**: every `*.yml` / `*.yaml` under the root (skipping `.git`, and
   directories in `discovery.exclude`, default `node_modules`, `vendor`) whose top-level node
   is a mapping with at least one of `trigger`, `pr`, `schedules`, `resources`, `stages`,
   `jobs`, `steps`, `extends`, **in the Azure Pipelines form** (`stages`, `jobs`, `steps` are
   sequences or one whole `${{ }}` expression, golden case `_engine/100`; a GitHub Actions workflow has a `jobs` *mapping* and an `on` key and is not a
   pipeline; `extends` is a mapping or a `${{ }}` expression, so another tool's scalar
   `extends`, such as Vale's `extends: existence` or yamllint's `extends: default`, does not
   count). Every such file is modeled; one that another discovered entry point expands as
   a template is then dropped, but only when that entry point is fully modeled (`Evaluated`,
   so the template's content was expanded where it is included) and the two do not reach each
   other (an inclusion cycle). Inclusion syntax alone never makes a file a template: a
   `template:` that Azure Pipelines would not expand there (another tool's YAML, a parameter
   default never inserted, a pipeline included as a variables template) cannot hide a
   pipeline. A template that looks like a pipeline and is only included by entry points that
   are `Partial` stays an entry point. A discovered file that is not a pipeline (for example a
   Kubernetes manifest) is ignored silently.
   - A YAML file that cannot be read or exceeds a limit during discovery may be a pipeline:
     every rule gets `DiscoveryIncomplete` and is at best `Partial`.
   - A file with several documents, or that this parser cannot read, is `NotEvaluated` with
     `UnsupportedYaml`, as an explicit entry point and, when it looks like a pipeline, in
     discovery (golden case `_engine/99`): Azure Pipelines may read it, and skipping it
     would read as clean. Such a file looks like one when, among the lines indented as the
     first of their document, one starts with `trigger:`, `stages:`, `jobs:`, `steps:` or
     `extends:` and none with `on:`. Others (a chart template, several Kubernetes manifests)
     are ignored silently.
   - An explicit entry point that is a mapping without `extends`, `stages`, `jobs` or
     `steps` (in any conditional branch), and with no other coverage gap, runs nothing that
     can be checked (for example a variables template or another tool's YAML): it is
     `NotEvaluated` with `UnsupportedYaml`, never clean (golden case `_engine/96`).
   - A single-document file whose top level has a pipeline key but that uses an unsupported
     feature (anchors, aliases, merge keys, complex keys, custom or set tags) is a discovered
     entry point with status `NotEvaluated`, reason `UnsupportedYaml`: it looks like a
     pipeline, so ignoring it would read as clean (golden case `_engine/18`).

The report records the entry point list and how it was obtained (`Explicit` or
`Discovered`). Discovery is a heuristic: a template only used by other repositories is
analyzed as if it were an entry point, with its compile-time parameters treated as
unknown (§6.3). Conversely a definition that is also included as a template can disappear
as an independent entry point. A gate names all definition paths explicitly from a trusted
inventory or configuration the pull request cannot change
([docs/azure-pipelines.md](docs/azure-pipelines.md)).

## 6. Pipeline model

### 6.1 Parsing

Parse with `go.yaml.in/yaml/v3` into `yaml.Node` (positions kept). Reject, with reason
`UnsupportedYaml`, a file that contains: anchors, aliases or merge keys (`<<`); more than one
document; complex (non-scalar) mapping keys; `!!set` and any tag other than the core scalar,
sequence and mapping tags. Microsoft documents "Unsupported features include anchors,
complex keys, and sets"
(<https://learn.microsoft.com/en-us/azure/devops/pipelines/yaml-schema/>) and its language
server reports "Only single-document files are supported": rejecting them is correct and
removes alias-expansion bombs. A rejected file is never partially analyzed.

Duplicate keys: Azure Pipelines **rejects** a file with duplicate keys ("'dependsOn' is
already defined"), so such a pipeline never runs as written. Offline policy: keep the last
value, record `DuplicateKey`, entry point `Partial`. Keys are compared exactly, except task
inputs, which are compared case-insensitively (`Script` and `script` in one `inputs` map
are duplicates). A duplicate key in the **config file** is a terminating error (exit 3).

Case: pipeline keywords (`steps`, `script`, `checkout`...) match exactly; task names and
task input names match case-insensitively (the agent uses an ordinal-ignore-case input
dictionary); boolean-like values are compared lowercase.

### 6.2 Shape

The model is the YAML tree normalized to the canonical pipeline shape:
`stages[] → jobs[] → steps[]`, where a pipeline with only `jobs` or `steps` gets an implicit
stage/job. Every model node keeps: `File`, `Line`, `Column`, and a **structural path**
(§10.2). Job kinds: `job`, `deployment` (with the hooks of its `runOnce`, `rolling` or `canary`
strategy flattened in order, another strategy key, or a strategy, hook or `on:` that is an
expression rather than a mapping (`strategy: ${{ parameters.x }}`), being `DynamicStructure`, and
the `environment` name), `template`. Step kinds: `script`, `bash`, `pwsh`, `powershell`,
`checkout`, `download`, `downloadBuild`, `getPackage`, `publish`, `reviewApp`, `task`,
`template`.

For each step the model keeps typed facts, not text:
- `Kind`, `TaskName`, `TaskMajor` (for `task:`), `Name` (literal `name:` when it is a valid
  identifier, else none: the structural id is used). `displayName` is never kept (§2.3).
- `Sinks`: for each place where text is interpreted by a shell or interpreter (§6.5), the
  list of **references** found in it, each with its own source position (§10.1):
  `MacroRef{Name}` for `$(Name)`, `TemplateRef{Root, Path}` for `${{ ... }}` (root =
  `parameters` | `variables`, path = first identifier). A variable whose **whole** value is a
  runtime expression `$[ ... ]` (Microsoft: it must be the entire right side) references
  every `variables['Name']` / `variables.Name` whose text can reach the result: outside quoted
  literals, through text-returning functions (`format`, `coalesce`, `lower`, ...; `replace`
  carries its input and replacement, `iif` only its second and third arguments), never through
  a function that returns a boolean or a number (`eq`, `startsWith`, `counter`, ...) at any
  depth. Anything else whose text can reach it (an output variable of another job, an unknown
  function, an expression that does not parse) is `DynamicValue`;
  the expression is never evaluated. `$[` elsewhere is plain text. The
  surrounding text is discarded.
- `Env`: names of environment variables mapped in `env:`, each with the references of its
  value (data flow into the process environment — the safe pattern).
- `Inputs`: for tasks, input names with references of their values.
- `Checkout`: `self` / repository alias / `none`, `PersistCredentials`: `True` (lowercase
  value in {`true`, `1`, `$true`}, as the agent's `StringUtil.ConvertToBoolean`), `Expression`
  (value contains `${{`, `$(` or `$[`), `Absent`, `False` (lowercase value in {`false`, `0`}
  or empty), otherwise `Ambiguous` (`yes`, `on`, ...: how the service serializes YAML 1.1
  booleans to this string property is unverified).
- `Conditions`: the chain of `${{ if }}` / `${{ elseif }}` / `${{ else }}` / `${{ each }}`
  blocks enclosing the node, each as `{kind, file, line}`, without the condition text. A
  condition belongs to the inclusion context where it appears: a template included
  conditionally by one caller and unconditionally by another yields per-context facts.

Pipeline-level facts: `Triggers` (`trigger`, `pr`, `schedules` declared / `none` /
absent), `Resources.Repositories` (alias, type, name, `RefKind`:
`CommitSha` (40 hex) | `Tag` (`refs/tags/...`) | `Branch` | `Omitted` | `Expression`),
`Pools` per job (`Hosted` (`vmImage`) | `Named` | `Expression`), `Variables` (names, and for
each the references of its value), `Parameters` (name, type, whether `values:` is present),
`Extends` (template reference).

### 6.3 Template expressions are not evaluated

- `${{ if / elseif / else }}` blocks: **all branches are kept**, each node tagged with its
  `Conditions`. Findings inside a conditional say so ("inside a conditional block at
  `<file>:<line>`") so the reader can judge reachability. This over-approximates; it never
  hides a step.
- `${{ each }}`: the body is modeled **once**; the loop variable is an unknown reference, and
  a reference to it is never promoted to a known source. Exception: `${{ each s in
  parameters.list }}` with `- ${{ s }}` as the body inserts the caller's bound list (its
  steps keep the caller's positions); the `each` key is their conditional.
- `${{ each v in parameters.x }}:` as a key **inside a mapping** (the pipeline, a stage, a job,
  a deployment hook or strategy, a step, `inputs:`, `variables:`, template `parameters:`) whose
  value is exactly `${{ v.key }}: ${{ v.value }}`, possibly under one `${{ if }}` whose
  condition reads only `v.key` (functions, quoted literals, `v.key`), copies x: for every value
  x may hold (the binding, a default, values a caller passes under `${{ if }}`, forwarded as
  `${{ parameters.y }}`), a literal mapping's entries are merged at that point as if written
  there, each where it physically is (the caller's file and the binding's path, so a finding in
  a copied value is located at the binding). The `${{ if }}` is the copied entries'
  conditional; without it they are unconditional when x has one value whatever the
  conditions, else the `each` key is their conditional. A copied key that is also set
  unconditionally by a key written in the mapping (or by another copy; names compared
  case-insensitively) never replaces it: both values are kept, the copied one conditional on
  its `each` key, as branches are (the run would use one, or reject the duplicate). A null value
  copies nothing. A single-key list item of that shape is a step, job or stage, not a block of
  items. A copy that supplies a key the model reads only as written is `DynamicStructure` at
  the copied key, in the caller's file: `template`, `parameters` and `deployment` of a list
  item, `template` and `parameters` of `extends`, `extends`, `trigger`, `pr`, `schedules`,
  `resources` and `name` at the pipeline root, the `stages`, `jobs` or `steps` a template is
  included for (and `stages`, `jobs`, `steps`, `extends` of a variables template) at its root.
  x unbound, too deep, any other value (a list, a
  scalar, a mapping holding a template expression) or any other body or `each` is
  `DynamicStructure`.
- `${{ each v in parameters }}:` (every parameter) as a key **among template arguments** (the
  `parameters:` of a `template:` list item or of `extends`) with that same body forwards the
  current template's own parameters: it is exactly `name: ${{ parameters.name }}` written for
  every parameter the file holding it declares and every argument bound to it (see the open
  bag below), so the callee binds the same values, alternatives and positions as explicit
  forwarding (a declared parameter without value is unbound in the callee, its default
  unused; the 16-forward bound applies). An argument of an open bag passed only under
  `${{ if }}` (no value otherwise) is forwarded conditionally, so the callee's own default
  stays possible. A filter (one `${{ if }}` reading only `v.key`, as above) built only from
  `eq`, `ne`, `and`, `or`, `not`, `in`, `notIn` over `v.key`, quoted literals and booleans
  (operands of one type; strings compared ignoring case) is evaluated per name and drops the
  names it rejects; any other such filter keeps every name as a conditional alternative. A
  written argument of the same name is kept as above, the forwarded one conditional on the
  `each` key. Elsewhere (a pipeline, stage, job or step mapping), or with any other body (a
  filter reading more than `v.key` included), it is `DynamicStructure`.
- **Parameter names** are case-insensitive, as expressions read them (`parameters.Script`
  and a parameter declared `script` are one). A template **without declarations, or with the
  legacy mapping form** (`parameters: {name: default}`), is an open bag: every argument the
  caller writes is bound under its name (the .NET Arcade wrappers rely on it). Typed
  declarations (`- name: ...`) bind declared names only: Azure Pipelines rejects any other
  argument. A finding keeps the spelling where its text is written (an argument's key, or the
  declared name for a default or a runtime `values:` entry).
- **Template item keys:** the arguments of a template item (a `template:` list item, `extends`,
  a variables template) are its `parameters:` mappings, read with the item's expression keys
  as any mapping is: those under `${{ if }}`/`${{ elseif }}`/`${{ else }}` keys are
  conditional, a literal `${{ insert }}` beside `template:` merges its `parameters:` where it
  is. A repeated `parameters:` key keeps its last value (§6.1): a superseded mapping or
  expression passes nothing and is no gap. An argument inserted unconditionally never
  overrides one the mapping around the insert writes in its own `parameters:` (the written
  value is kept; which one Azure Pipelines would use is not decided), and an inserted
  `parameters:` expression beside a written `parameters:` does not hide it: either makes the
  insert `DynamicStructure`. An inserted argument of another name is merged, and one under a
  conditional key inside the insert is an alternative as any conditional argument. An item-level key that may pass arguments but
  cannot be read (an `${{ insert }}` of an expression, an expression as a branch, a computed
  key) is `DynamicStructure` at that key, the entry point `Partial`: the arguments that can be
  read are still bound, and the defaults of the others stay possible.
- **Defaults and conditional arguments:** a parameter's default is a possible value unless
  the model has a sufficient syntactic proof that every execution passes the name; for an
  undeclared name of an open bag the same proof rules out the name being absent (a declared
  name, legacy form included, falls back to its default). The proof is an argument written
  unconditionally, or an `${{ if }}`/`${{ elseif }}`/`${{ else }}` chain of adjacent keys among
  the template arguments, or around the item's `parameters:` keys, that ends with
  `${{ else }}` and whose every branch writes the name, in the branch's own arguments or
  through such a chain nested in it. A plain key between the branches ends the chain; a null or
  expression branch writes nothing. A name supplied only by `${{ insert }}`, an `${{ each }}`
  copy or forwarding inside a branch does not count, so the default stays possible (an
  unconditional one replaces the default as any argument does). A chain is not looked for
  through an `${{ insert }}` wrapping it, even a literal unconditional one: the default stays
  possible. When the default is excluded, the branches' values are kept in their written
  order.
- `${{ insert }}`: the inserted mapping is merged at that point.
- Expression keys **inside a mapping** (the pipeline, a stage, a job, a step, `variables:`,
  `inputs:`, checkout options) are flattened the same way: every branch's entries are kept,
  each with its condition (steps or jobs under `${{ if }}` keys of a job or stage are modeled
  with that conditional). Any other key that is an expression (a computed key, an
  `${{ insert }}` of a parameter) is `DynamicStructure`. A repeated key keeps its last
  unconditional value (`Script` and `script` are the same input), plus every conditional one.
- Template expressions **inside a sink value** are replaced before the job runs, and what
  they insert is then macro-expanded:
  - `${{ parameters.X }}` follows the binding chain through forwarding templates (at most 16
    forwards; a longer chain is `Unknown` with `PropagationDepth`, never read as unbound).
    YML001 and YML009 scan scalar bindings, defaults and `values:` for macros. A finding is
    located where the text is written. A non-scalar binding or one built from an expression
    is `Unknown` (`DynamicValue`). An entry parameter with no default or `values:` supplies
    no text to those rules. YML003 checks the entry declaration instead and reports a
    free-form string at the expression in the sink, with or without a default.
  - `${{ variables.X }}` / `${{ variables['X'] }}`: a pipeline variable is safe when its value is
    a literal and `DynamicValue` when it is an expression; a name in `untrustedVariables` is a
    finding located at the expression when the predefined value is available at compile time
    (`Build.SourceBranch[Name]`, `Build.RequestedFor`). `System.PullRequest.SourceBranch`,
    `System.PullRequest.SourceRepositoryUri` and `Build.SourceVersionMessage` are not
    available in templates (Microsoft's predefined variables table): the expression expands to
    empty text and is no finding. Names added in the config are always findings.
  - Any other expression (functions, operators) is `Unknown` (`DynamicValue`).
- Compile-time references to `parameters.X` of an entry point resolve to the parameter
  declaration (type, `values:`), not to a value. References to `parameters.X` inside a
  template resolve through **this inclusion's** caller binding when the caller passes a
  literal or a reference; otherwise `Unknown`. A structure that cannot be modeled (a binding
  or insert built from an unknown value) is kept as `Unknown` with a reason, never dropped.
- Variables are resolved per scope (pipeline, stage, job, variable templates in order); a
  job variable shadows a pipeline variable of the same name. The template an extends template
  extends (§6.4) defines its root variables in a pipeline level of its own, inside the
  outer one: they shadow the outer levels' for that template and below, never for the body
  kept next to the inner `extends` nor for the outer levels' `${{ variables.X }}`. A variable
  defined inside a conditional branch (also a list item whose `value:` is chosen by
  `${{ if }}`) may also keep the value it had before: every value is followed, breadth first
  (the shortest route to a source wins). `${{ variables.X }}` in a variable value is read in
  the scope that declares the variable (it was replaced before the job's own variables
  existed); any other template expression in a variable value is `DynamicValue` when the
  variable reaches a sink.
- Each leg of a job's `strategy: matrix:` is a job of its own: its steps are read once per
  leg, with that leg's variables, and values never cross from one leg to another. A name may
  also keep the value it had before (which one wins when the job defines it too is not
  modeled). Template expressions, `${{ variables.X }}` included, never see a matrix: they
  were replaced before it existed. The matrix, a leg or the whole strategy may be a
  `${{ parameters.x }}` bound to a mapping. What cannot be read (`$[ ... ]`, an `${{ each }}`
  over computed values) is one more leg that may define any name with a value written in
  YAML: a name a sink reads, other than one in a predefined namespace, is `DynamicValue`
  there. A matrix that may be absent (in a conditional branch) adds the job without it, and
  a leg with names in conditional branches is also read without them. Legs that differ only
  in literal values are read once; past 100,000 step copies in an entry point the other legs
  are not read (`LimitInclusions`).
- A step with `enabled: false` in every execution (no conditional branch says otherwise, and
  all its keys can be read) never runs: it is not modeled, so no rule, gap or fact comes
  from it.
- A `$(name)` without a YAML definition is not by itself a finding or gap. It may come from
  the pipeline UI, a variable group or queue time. In known scopes the facts file exports
  `undefinedVariablesInCodeSinks` (§9) for adoscope's PIP009 to check which are settable.

### 6.4 Template resolution

| Reference | Resolution |
|---|---|
| `template: path.yml` | relative to the **including file's** directory |
| `template: /path.yml` | relative to the repository root |
| `template: path.yml@self` | same rules as an unqualified path, in the root repository |
| `template: path.yml@alias` (alias mapped with `--repository alias=DIR`) | read from that checkout, relative to its root; the file is named `alias:path.yml` in every output (a path of the scanned repository never contains `:`, so names never collide). Inside it, an unqualified path stays in that checkout (relative to the including file), `/path` and `path@alias` are relative to its root, `@self` is the scanned repository (relative to its root) |
| `template: path.yml@alias` (alias not mapped) | **not fetched**: entry point `Partial` with `ExternalTemplate` |
| path containing `${{`, `$(` or `$[` | `UnresolvedTemplatePath`, entry point `Partial` (runtime paths are never expanded) |
| local file missing / unreadable | `TemplateNotFound` / `Unreadable`, entry point `Partial` |
| `- ${{ parameters.x }}` with no list bound (a binding forwarded as `${{ parameters.y }}` is followed), `${{ insert }}` in a list, a template of another kind (a jobs template used as steps, a file with `stages`, `jobs`, `steps` or `extends` used as a variables template), an item that is neither a step, a job nor a stage, an expression where a mapping must be (`inputs:`, `variables:`, template `parameters:`, `strategy:` given as `${{ parameters.x }}`), an `${{ each }}` copy (§6.3) of a value that is not a literal mapping, `${{ each v in parameters }}` outside template arguments | `DynamicStructure`, entry point `Partial`: the structure is not guessed, and template arguments from an expression bind no parameter (defaults are not assumed) |
| `extends: template: ...` | resolved as above; the extended template becomes the body. An extended template's own root `extends:` is followed the same way (cycle, depth and limits on the same inclusion stack; each level's `variables:` in a level of its own (§6.3), its arguments bound in its frame, a `pool:` next to it applying to the jobs below). Only an `extends` key written at the root is followed (the last one); one under a root `${{ if }}`, `${{ elseif }}`, `${{ else }}` or `${{ insert }}`, or copied by `${{ each }}` (of the entry file or of a template), is `DynamicStructure` at that key and never replaces the written one; without a written `extends`, the root's `stages`, `jobs` or `steps` are expanded. A root `stages`, `jobs` or `steps` next to a written `extends` (directly or under a root conditional) is `DynamicStructure` at that key: not run as written; in an extended template it is still expanded with the variables up to its level, so its findings are kept |

Template kinds: stage, job, step and variable templates; parameters of type `stepList`,
`jobList`, `stageList` are followed through the caller's binding. A step supplied by the
caller through such a parameter keeps the caller's file and position (§10.2). The parameter
may be a list item (`- ${{ parameters.x }}`) or the whole value of a `stages`, `jobs` or
`steps` key (`stages: ${{ parameters.x }}`).

**Lists passed to a template that is not read** (alias not mapped, unresolved path, missing or
unusable file) are still expanded, where they are written: an argument whose value is a list
of stages, jobs or steps, directly, in conditional blocks or forwarded from a parameter. The
kind is told by the items (`stage`, `job`, `deployment` or a step key); a list that only
includes templates needs an argument name ending in `stages`, `jobs` or `steps`. Any other
argument, a list nested in an object included, is not read. What the template does with a
list is unknown, so:

- the inclusion keeps its gap and the entry point stays `Partial`;
- variable scopes inside the list are open (§6.3): the template may define names;
- a job without `pool:` is `Unknown`, not `Default` (§9), next to any pool it inherits;
- steps passed to a steps template belong to the job that includes it, in the order written;
  steps passed to any other template are a job of their own per list.

`--repository alias=DIR` maps an alias to another local checkout: still offline, still
confined (each mapped directory is its own root, with the same limits and one `totalBytes`
budget for the whole run). The scope of every report lists the mapped aliases, never their
directories.
SARIF locates files of a mapped checkout with `uriBaseId: <alias>`; code scanning UIs may show
them without a link. Discovery reads the scanned repository only. A discovered entry point
that a fully modeled (`Evaluated`) entry point expands, in the scanned repository or through
`@self` from a mapped checkout, is a template and is dropped (§5.3); a partial traversal
never proves an entry point redundant.

### 6.5 Sinks (where text becomes code)

A sink is a value whose text an interpreter parses. The table is built in (v1); extending it
from the config waits for a real need. Sources: `task.json` of each task in `microsoft/azure-pipelines-tasks` (latest
majors on 2026-12-08; there is no Bash@4, PowerShell@3, CmdLine@3, PythonScript@1 or
AzurePowerShell@6) and the task code.

| Step / task | Mode input (task default) | Sink fields | Sink kind | Severity |
|---|---|---|---|---|
| `script`, `bash`, `pwsh`, `powershell` | — | the step value | `InlineScript` | High |
| `CmdLine@2` | — (always inline) | `script` | `InlineScript` | High |
| `Bash@3`, `PowerShell@2` | `targetType` (`filePath`) | `script` only when `targetType` is `inline` | `InlineScript` | High |
| `Bash@3`, `PowerShell@2` | `targetType` (`filePath`) | `arguments` only in filePath mode: written into a generated script and parsed by the shell | `Arguments` | High |
| `PythonScript@0` | `scriptSource` (`filePath`) | `script` when `inline`; `arguments` (split into argv, no shell) | `InlineScript` / `Arguments` | High / Medium |
| `AzureCLI@2`, `AzureCLI@3` | `scriptLocation` (`scriptPath`) | `inlineScript` when `inlineScript` | `InlineScript` | High |
| `AzureCLI@2`, `AzureCLI@3` | `scriptType` | `scriptArguments` (alias `arguments`): with `ps`/`pscore` concatenated into the PowerShell invocation text, in both locations | `Arguments` | High |
| `AzureCLI@2`, `AzureCLI@3` | `scriptType` | same input with `bash` (`tool.line`, split into argv, no shell) | `Arguments` | Medium |
| `AzureCLI@2`, `AzureCLI@3` | `scriptType` | same input with `batch` (treated as High until its invocation is verified) | `Arguments` | High |
| `AzurePowerShell@5` | `ScriptType` (`FilePath`) | `Inline` when `InlineScript` | `InlineScript` | High |
| `AzurePowerShell@5` | `ScriptType` (`FilePath`) | `ScriptArguments` only in FilePath mode, concatenated into the generated PowerShell script | `Arguments` | High |
| `SSH@0` | `runOptions` (`commands`) | `commands` in commands mode and `inline` in inline mode, run by the remote shell | `InlineScript` | High |
| `SSH@0` | `runOptions` (`commands`) | `args` in script mode, appended to the remote command line (sanitized only behind a task feature flag) | `Arguments` | High |
| `PowerShellOnTargetMachines@3` | `ScriptType` (`Inline`) | `InlineScript` in Inline mode | `InlineScript` | High |
| `PowerShellOnTargetMachines@3` | `ScriptType` (`Inline`) | `ScriptArguments` in FilePath mode, joined into the remote PowerShell invocation | `Arguments` | High |
| `PowerShellOnTargetMachines@3` | any `ScriptType` | `NewPsSessionOptionArguments`, evaluated by `Invoke-Expression` to create the session options | `Arguments` | High |

- When the mode input is absent, the task default applies (the agent merges `task.json`
  defaults): a `script` input on `Bash@3` without `targetType` is never run and is **not** a
  sink (golden case `YML001/07`).
- A mode input (`targetType`, `scriptSource`, `scriptLocation`, `scriptType`, `ScriptType`)
  whose value is an expression or macro: the rule emits `Unknown` (`DynamicValue`) and **no**
  finding for the fields whose sink status depends on the mode; sinks independent of the mode
  are still reported. Literal values in conditional branches are each possible: the sinks of
  every such mode are kept, and a mode set only under `${{ if }}` keys may also be absent, so
  the task default is one of them (unless the input is required). AzureCLI
  `scriptArguments` is a sink for every `scriptType`: with a dynamic `scriptType` the finding
  is kept at the worst severity (High) and the rule also emits `DynamicValue`; it is argv
  (Medium) only when every possible `scriptType` is `bash`.
- A task named by an expression (`task: ${{ parameters.task }}`) with an input named like a
  sink (`script`, `inline`, `inlineScript`, `arguments`, `scriptArguments`, `args`, `commands`,
  `NewPsSessionOptionArguments`) is `DynamicValue`.
- Task names and input names match case-insensitively; aliases are resolved. A fully
  qualified name (`publisher.extension.contribution.TaskName@N`) is matched on its last
  segment. Both `@N` and a pinned `@N.m.p` (decimal components) use major `N`. A GUID,
  an unrecognized version of a known task or an unsupported major is `Unknown`
  (`UnknownTaskVersion`) when it has inputs named like a known sink. Any other task is not
  modeled: an input named like code (`script`, `inlineScript`, `inline`, `commands`) whose
  value references a variable, parameter or expression is `Unknown` (`UnmodeledTask`), never
  clean.
- Values of `env:` are **not** sinks. Re-parsing an environment value in the script
  (`eval "$BUILD_SOURCEVERSIONMESSAGE"`, `Invoke-Expression $env:BUILD_SOURCEVERSIONMESSAGE`)
  is not detected.
- Backlog sinks (not v1): `ServiceFabricPowerShell@1` `Inline`, `AzureCLI@1`,
  `BatchScript@1` arguments (its invocation is not verified). `ShellScript@2` `args` are
  passed to Bash with the script path, not as inline code.

## 7. Rules

### 7.1 Rule definition

```go
type Rule struct {
    ID          string            // ^[A-Z]{3}\d{3}$, e.g. YML001
    Title       string
    Category    string            // Security
    Severity    Severity          // Critical | High | Medium | Low | Info
    Standards   []string          // OWASP Top 10 CI/CD ids, CICD-SEC-1 .. CICD-SEC-10
    Rationale   string
    Remediation string
    Parameters  map[string]any    // defaults, overridable via config; typed and validated
    Validate    func(params) []string
    Test        func(m *model.Run, params) rules.Output   // findings + reason codes; never I/O
}
```

Same contract as adoscope checks: invalid or duplicate rules fail at startup (a test
enforces it); a rule returns `rules.Output{Findings, Unknowns}` (defined in the rules package,
so rules never import the engine); a rule that panics is `Error` (recovered), other rules
continue. Error and status messages are fixed text plus reason codes: nothing a rule or a
file produced is echoed. A rule parameter that must not be empty is rejected by config
validation (an empty `untrustedVariables` would find nothing and read as clean: disable the
rule instead).

### 7.2 Rule status

Two levels, kept separate:

**Entry point coverage** (how much of the pipeline was modeled): `Evaluated` (fully),
`Partial` (modeled with gaps: external or unresolved template, limit, duplicate key...),
`NotEvaluated` (nothing modeled: unsupported or unreadable file).

**Rule status**, one per rule in every report, decided in this order:
1. `Disabled` — disabled by config (reported, not counted for exit 2).
2. `Error` — the rule panicked or emitted an invalid finding.
3. `NotEvaluated` — no entry point was modeled at all (`NoEntryPoints`, or every entry
   point `NotEvaluated`).
4. `Partial` — at least one entry point is not `Evaluated`, or a run-level gap exists
   (`DiscoveryIncomplete`), or the rule emitted an `Unknown`. Findings found elsewhere are
   still reported.
5. `Evaluated` — otherwise.

`reasons` is the sorted, distinct union of the reason codes behind the status (entry point
gaps, run-level gaps, the rule's own unknowns). Only the human message truncates (three
reasons, then a count); JSON keeps them all.

`gaps` says where each reason arises: `{reason, file, line, column}` (file named as findings
name it, column in UTF-16 code units), sorted by file, line, column, reason and distinct. A
model gap is located at the YAML node that caused it: the computed key, the expression where a
mapping or list must be, the `template:` value (unresolved, external, missing or unsupported
template, cycle, limits), the repeated key, the `${{ each }}` key of a copy (§6.3) that cannot
be expanded and also, when the value bound is not a literal mapping, that value where it is
written, a copied key the model reads only as written (§6.3) where the caller wrote it; an
entry file that cannot be read at all at line 1,
column 1. A rule's own unknown is located at the sink, the value or the step where the rule
gave up; a rule's `gaps` also hold those of its entry points that are not `Evaluated`.
Run-level reasons (`DiscoveryIncomplete`, `NoEntryPoints`) have no location. The console shows
up to three locations as `file:line (Reason)`, then a count.

### 7.3 v1 rules

#### YML001 — Untrusted predefined variable expanded into a script (High, CICD-SEC-4)

- **Source:** a `MacroRef` whose name (case-insensitive) is in `untrustedVariables`, also
  when the pipeline defines a variable with the same name: whether such a definition can
  override the predefined value is unverified, and a silent false negative is worse than a
  false positive (golden case `YML001/40`).
  Default list (verified on
  <https://learn.microsoft.com/en-us/azure/devops/pipelines/build/variables> and in the agent
  source, 2026-12-08), each with its reason:

  | Variable | Reason |
  |---|---|
  | `Build.SourceBranch`, `Build.SourceBranchName` | branch name chosen by whoever pushes; Git allows `$ ( ) ; & \| \` ' " < >` in ref names |
  | `System.PullRequest.SourceBranch` | pull request source branch, a fork branch on GitHub |
  | `System.PullRequest.SourceRepositoryUri` | fork URL (GitHub) |
  | `Build.SourceVersionMessage` | commit message |
  | `Build.SourceVersionAuthor` | commit author name (not in the docs; defined by the agent, `Constants.cs`) |
  | `Build.RequestedFor` | display name of the pusher or queuer |

  Optional, not in the default list: `System.PullRequest.TargetBranch`,
  `Build.RequestedForEmail`, `Build.QueuedBy`.
  **Derived sources** (since v0.6.0, always on, per entry point, runtime only): for each
  alias of `resources.pipelines` in the entry file or its `extends` chain,
  `resources.pipeline.<alias>.sourceBranch`
  (branch of the upstream run) and `resources.pipeline.<alias>.requestedFor` (an alias may
  contain `-`); Microsoft documents pipeline resource metadata as runtime only, so
  `${{ variables[...] }}` of them is not a finding. And `Build.BuildNumber` when the entry
  file's `name:` (run number format) contains the `$(SourceBranchName)` token, a macro that
  reaches a source, or `${{ variables.X }}` whose text holds either; any other expression
  (`${{ parameters.x }}`, a function) makes a read of `Build.BuildNumber` `DynamicValue`,
  including a later sink reached via `BUILD_BUILDNUMBER` and `task.setvariable` in the same
  job. An unconditional `env:` mapping hides the automatic export. The
  run number forbids `" / \ : < > ' | ? @ *` only, so `$ ( ) ; & \`` survive; it is not
  available in templates. `runID` and `runName` are not sources.
  Numeric and SHA values (`System.PullRequest.PullRequestId`, `Build.SourceVersion`) are safe.
  The agent only replaces `##vso` with `**vso` in some variables (PRs #3987, #4048, #5184):
  shell metacharacters are never escaped, and an attempt to do so was reverted (#4088).
- **Recognizer:** `\$\(([A-Za-z0-9_.-]+)\)`, as the agent does (`VarUtil.ExpandValues`: text up
  to the first `)`, looked up case-insensitively, left unchanged when unknown, no
  re-expansion). `$(git rev-parse HEAD)` is not a `MacroRef`. `$(${{ parameters.x }})`
  (since v0.6.0): the scalar bound to `x`, when it is a variable name as written, is the macro
  name; when `x` is a runtime parameter of the entry file, whoever queues may pick any of its
  `values:` (each is followed, with or without a default; without `values:` the name is
  `DynamicValue`). The same holds for every `${{ parameters.x }}` inserted into a sink: each
  `values:` entry of a runtime parameter is read where it is written. A template argument passed
  only under `${{ if }}` keys (inside `parameters:` or around it) is one more value the
  parameter may hold, beside the default unless every branch passes it (§6.3); a stepList
  passed that way is expanded too. Findings sit at
  the indirect macro with Key `<sink kind>:${{parameters.x}}`, a spelling no macro can have,
  so the occurrences and fingerprints of existing findings do not move. For this indirect
  macro an unbound name, an expression or a chain too deep is `DynamicValue` /
  `PropagationDepth`, in the facts too.
- **Propagation:** a pipeline or job variable whose value references a source (`$(source)`,
  `$[ variables['source'] ]`, a text function of it) is itself a source "via variable X". The
  agent expands variables recursively, again before each step, so the chain is real: it is followed
  breadth first through every value of each variable, and a source reached within 16
  variables is a finding (golden case `YML001/09`). A longer chain is not followed: the rule
  emits `Unknown` (`PropagationDepth`) and is `Partial`.
- **Variables set at runtime** (since v0.6.0): an inline script (`InlineScript` sink, never
  argv; when the whole sink is one `${{ parameters.x }}`, its bound text) that prints the
  logging command `##vso[task.setvariable variable=NAME;...]VALUE` may set `NAME` for the
  **later steps of the same job**, in model order (with `isOutput=true`, under every name the
  step may have, also the values of a `name: ${{ parameters.x }}`; a name given by another
  expression is `DynamicValue`). `##vso[build.updatebuildnumber]VALUE` may likewise
  set `Build.BuildNumber` for later steps of that job, independently of the initial `name:`.
  Recognition follows the agent's parser: ordinal `##vso[`, area and event case-insensitive,
  one space before properties, no trimming of property keys or variable names.
  `isOutput` and `isSecret` accept `true` ignoring case and surrounding whitespace, not `1`.
  A single known YAML value or parameter binding can determine the flag; when indeterminate,
  keep both the qualified and plain names for `isOutput`, and the possible public export
  for `isSecret`. The
  value is the rest of the command line up to the first unquoted `;` `|` `&` `>` (echo joins
  its arguments; a quote mark ends a variable name); the shell expands no environment variable
  inside single quotes or after its escape character (bash `\`, PowerShell `` ` ``); `script`
  and CmdLine may run cmd, where a backslash is literal and single quotes do not quote, so
  neither hides a variable there; the agent replaces macros everywhere. It reaches a source through a macro,
  or through an environment variable: the step's `env:` entries (every branch, also conditional
  keys inside the mapping and the mappings an `env: ${{ parameters.x }}` may hold; an
  unconditional literal one hides the rest; `env:` given by another expression is
  `DynamicValue`), else every export of that name (sources and pipeline
  variables under their environment name, upper case with `.` as `_`, matched against
  declared names; public variables set at runtime; all collisions are followed). Secrets
  (`System.AccessToken`, `issecret=true` settings) are never exported unless mapped: the
  exported value of a name is joined from its public settings and its YAML value only. A later `$(NAME)`, or a
  YAML variable that reads it at runtime, is then a finding "via variable X" whose detail
  names the setting step and line; with `isOutput=true` the name is `<step name>.NAME` (a
  step without `name:` cannot be read; names allow `-`).
  **Every command is a possible write joined with what was there:** nothing proves the script
  printed it, so a later safe value never clears an earlier one, and `isreadonly` is not
  honored (the agent enforces it only behind a server flag). Only `task.setvariable` is also excluded when every possible
  `target.settableVariables` forbids it
  (`none`, or a list of literal names without it; a pattern may allow it; a target set only
  in conditional branches may be absent). A value that is not literal (command substitution,
  including a macro-shaped `$(date)` with no such variable; a shell or unknown environment
  variable; a template expression) makes a later read `DynamicValue`; known predefined
  environment names (`BUILD_*`, `SYSTEM_*`, `AGENT_*`, `PIPELINE_*`, `ENVIRONMENT_*`,
  `RESOURCES_*`, `TF_BUILD`) that are not sources are known values. Not followed: scripts in
  files, commands built at runtime, variables set by tasks; output variables of other jobs
  (`$[ dependencies... ]`) stay `DynamicValue`.
- **Sink:** per §6.5; the finding takes the sink's severity. References in `env:` values are
  not findings: `env:` values are expanded the same way but reach the process as data
  (`TaskRunner.cs`).
- Macro syntax is substituted by the agent before the shell sees the text, so quoting in
  the script does not help (<https://learn.microsoft.com/en-us/azure/devops/pipelines/security/inputs>).
- **Detail:** built only from typed facts (§2.3), e.g. "`$(Build.SourceBranchName)` is
  expanded into an inline script of step `steps[bash#0]` (job `compile`): branch name chosen
  by whoever pushes." Plus "via variable X" and "inside a conditional block at
  `<file>:<line>`" when applicable.
- **Key:** `<sink kind>:<name as referenced in the sink>`, using the canonical spelling from
  `untrustedVariables` for sources (`$(build.sourcebranchname)` → `Build.SourceBranchName`) and
  the declared spelling for variables.
- **Remediation:** do not expand the value into the script text. Non-secret predefined
  variables are already in the environment (`BUILD_SOURCEBRANCHNAME`): read them as data,
  quoted (`"$BUILD_SOURCEBRANCHNAME"` in bash, `$env:BUILD_SOURCEBRANCHNAME` in PowerShell),
  or map them explicitly with `env:`; never pass them to `eval`, `Invoke-Expression` or a
  shell `-c`.
- Research: Legit Security, CVE-2023-21553
  (<https://www.legitsecurity.com/blog/remote-code-execution-vulnerability-in-azure-pipelines-can-lead-to-software-supply-chain-attack>);
  Pulse Security (<https://pulsesecurity.co.nz/advisories/Azure-Devops-Command-Injection>).

#### YML002 — Checkout persists credentials (Medium, CICD-SEC-6)

- **Finding:** a `checkout` step with `PersistCredentials: True`.
- `Expression` → `Unknown` (`DynamicValue`); `Ambiguous` → `Unknown` (`AmbiguousBoolean`):
  no finding, YML002 `Partial`. `Absent` / `False` → no finding.
- **Rationale:** "Set to 'true' to leave the OAuth token in the Git config after the initial
  fetch" (<https://learn.microsoft.com/en-us/azure/devops/pipelines/yaml-schema/steps-checkout>).
  Every later step of the job can then read it, including tools and scripts that come from
  the repository being built [INFERENCE from the documented behavior].
- **Key:** `checkout:<repository alias or self>`.
- **Remediation:** remove `persistCredentials: true`; if a later step must push or fetch,
  pass `$(System.AccessToken)` to that step only, through `env:`. If the job also runs an AI
  agent, do this in a separate job (YML011).

#### YML003 — Free-form parameter expanded into a script (Medium, CICD-SEC-4)

- **Source:** a runtime parameter declared in the entry file, of type `string` (compared
  case-insensitively), without `values:`. A `default:` does not restrict whoever queues the
  run. Number, boolean and structured parameters are not findings. Microsoft's
  [parameter schema](https://learn.microsoft.com/en-us/azure/devops/pipelines/yaml-schema/parameters-parameter)
  says in its remarks that `type` is required, but the
  [template documentation](https://learn.microsoft.com/en-us/azure/devops/pipelines/process/templates)
  says untyped scalar parameters are strings. The rule conservatively treats an omitted
  `type` as `string`. A template scanned on its own as an entry file looks the same as a
  pipeline without `trigger:`, so its parameters are sources too: there the caller, not
  whoever queues, chooses the text. Name the real pipelines as entry points to follow what
  the callers pass.
- **Sink:** `${{ parameters.X }}` anywhere in a sink (§6.5), including the whole script and
  `$(${{ parameters.X }})` (the value can close the parenthesis). Follow plain forwarding
  through templates, including conditional alternatives (§6.3). A literal passed by a
  caller, a template default or a name not declared by the entry file is not a source.
  A literal sequence of allowed values rules out free text. `$(name)` in such a list is a
  literal queue choice; YML001 and YML009 still check what it expands to.
- **Unknown:** `DynamicValue` at a computed type, a `values:` that is not a literal list or
  its nonliteral item, or the key of a legacy mapping declaration when scanned as an entry
  file (its callers are unknown). A parameter in another expression, including a computed
  binding or a pipeline variable read as `$(v)`, is `DynamicValue` at the binding or sink.
  More than 16 forwards is `PropagationDepth` at the sink. An undecidable task or mode
  contributes the §6.5 gap at the step only when a sink-like input may read a parameter.
- **Severity:** Medium for scripts and shell-parsed arguments. The value is inserted before
  parsing, so quoting in the script does not help. Exploitation takes permission to queue
  the pipeline, not just to push a branch. Low for argv without a shell: the value can
  change arguments, not run shell commands.
  Also Low, in **discovery** only, for a use in a step written in a template whose callers
  were followed: at least one other entry point (`Partial`, or the template would have been
  dropped, §5.3) expands the file, and every one that does reaches this use with known
  values only: literal text (passed or a template's default) or a declared parameter of its
  own entry file, which is a finding there if it is free-form. An argument absent in some
  conditional branches is no value there. It stays Medium when a caller
  - passes anything else: a template, runtime or macro expression, a list or mapping, a name
    nobody declares;
  - has, anywhere, template arguments or task inputs that cannot be read (`${{ insert }}` of
    an expression), or pairs that `${{ each }}` copies from an object chosen at queue time;
  - was stopped by a limit (§5.2) or an inclusion cycle;
  - includes the file without reaching the use, or reaches its step with sinks that cannot be
    told (§6.5).

  A step in another template that this one includes keeps Medium: a caller may reach it
  another way. So do entry points named by the user. Callers that were not found (another
  repository, a computed template path) are not known: that is why the finding stays. If the
  callers go away the severity rises again, and against a baseline that counts as new.
- **Location and key:** one finding per parameter and file that uses it, however many uses:
  there is one parameter to map or restrict. The key is `parameters.<name>` in the entry
  declaration's spelling, the structural path `parameters[<name>]`. `location` is the `$` of
  `${{` of the first use with the worst severity, `relatedLocations` the positions of the
  other uses, each once (§10.1: in some quoted scalars all have the scalar's). Two entry
  parameters reaching one expression are two findings. Callers with the same key merge
  (§10.2). `source` and `via` are `null`. Consequence: another use of a parameter already in
  the baseline, in the same file and not more severe, is not a new finding.
- **Remediation:** map the parameter through `env:` and read it quoted (`"$MSG"` in bash),
  or restrict it to a list of safe values with `values:`.

#### YML008 — Downloaded script run without verification (Medium, CICD-SEC-3)

- **Finding:** in an `InlineScript` sink (never argv), or the bound text when the whole sink
  is one `${{ parameters.x }}` (a parameter inserted into a larger script may be data and is
  not read as a script), within one command line (not across an unquoted `;`; quoted text is
  skipped): `curl`/`wget` piped into `sh`, `bash`, `zsh`, `dash`, `ksh`, `python*`, `perl`,
  `ruby`, `node` or `php` (optionally through `sudo`) that reads its program from standard
  input: no inline program or no-exec option (`-c`/`-n` for shells, `-c`/`-m` python, `-e`
  perl/ruby, `-e`/`-p` node, `-r` php), no `--version`/`--help`, no script operand (options
  that take a value end their letter group and take the rest or the next word: shell `-o`/`+o`,
  python `-W`/`-X`, shell `-O`; a shell's `+letters` unset options and the last of `-n`/`+n`
  wins; redirections are not operands; after `--` an operand is a script; quotes are removed
  before reading words, and an Azure Pipelines `$(macro)` or `$(substitution)` is part of a
  word, not a separator (see YML010), except that after a `$(` that does not close on the
  line later substitutions on it are read as text, while macros are still one word); with a
  shell's `-s` the operands are its arguments. Also
  `iwr`/`irm`/`curl`/`wget`/`Invoke-WebRequest`/`Invoke-RestMethod` piped into
  `iex`/`Invoke-Expression`; `iex` of `DownloadString` or of a web request;
  `sh -c "$(curl …)"` and `bash <(curl …)`.
- Not a finding: a download to a file, a pipe into a data tool (`jq`, `tar`, `sha256sum`).
  For an apparent pipe, exclude simple literal input redirection to `/dev/null` on fd 0
  (`bash < /dev/null`) and `curl -o file URL | bash` (also `--output`, one HTTP(S) URL,
  optional leading `-fsSL` flags). `-o -`, multiple URLs and redirections on other file
  descriptors do not establish this exclusion. This is not shell or filesystem evaluation;
  more complex options, quoting, substitutions and redirects may still be reported.
  A match on a line that is only a comment is not a finding: the line's first character is
  `#`, the line before does not end in `\` or a backtick, and only plain words (letters,
  digits, blanks and `.,:/!#_-`) stand between them. Any other character may close a quote or
  a block comment opened before, or run the match anyway (`$(` in a here-document, `&` in
  cmd). It keeps its occurrence number (§10.2), so later fingerprints do not move. Otherwise
  matching is textual: a command after a `#` later in the line, or in a string that is only
  printed, is still a finding (suppress it).
- Sinks the rule cannot decide (§6.5), and a whole script given by an unbound parameter or
  another expression, are reason codes (`DynamicValue`).
- **Key:** `<sink kind>:<interpreter>` (lower case). **Position:** the start of the match.
- **Remediation:** download to a file, verify its SHA-256 against a committed value, then run
  it; or use a pinned package, task or image.

#### YML009 — Job access token expanded into a script (Medium, CICD-SEC-6)

- **Finding:** `$(System.AccessToken)` reaching any sink (§6.5), directly, through
  variables (as YML001, up to 16 hops) or through a variable set at runtime. The agent
  replaces the macro in the text: the token is written into the generated script under the
  agent's temp directory (inline scripts, and the arguments Bash, PowerShell and similar tasks
  write into the script or command line they build), or into the arguments of the process
  (argv-only sinks); masking covers the log only.
- The token mapped through `env:` and read from the environment is not a finding; an
  unmapped `$SYSTEM_ACCESSTOKEN` is not exported. Microsoft documents the token as available
  in templates: `${{ variables['System.AccessToken'] }}` is a finding.
- A value set at runtime that cannot be classified is not a reason code here (YML009 follows
  only values that reach the token).
- **Key:** `<sink kind>:<name as referenced>`; `source` is `System.AccessToken`.
- **Remediation:** map the token through `env:` to the step that needs it. If the job also
  runs an AI agent, do this in a separate job (YML011).

#### YML010 — AI agent runs with pipeline credentials (High, CICD-SEC-4, CICD-SEC-6)

- **Finding:** in an `InlineScript` sink (never argv), or the bound text when the whole sink
  is one `${{ parameters.x }}` (as YML008), an AI agent CLI started without a terminal. The
  command name (any case, optional `.exe`/`.cmd`, also after an npm scope such as
  `@openai/codex`; not preceded or followed by `-` or `.`, and not followed by `/` or `\`,
  so not `ssh-agent`, `CLAUDE.md` or the directory of `…/gemini-cli/node_modules/.bin/gemini`)
  followed on its command line (words as YML008, quotes removed, up to an unquoted `;`, `&`,
  `|`, `)` or `#` outside a macro; see macros, quoting and continuations below) by one of
  these words, compared case-sensitively
  (`--flag=value` also counts), per each CLI's documentation as of December 2026:

  | CLI | Command | Runs without a terminal with |
  |---|---|---|
  | Aider | `aider` | `-m`, `--message`, `--msg`, `-f`, `--message-file` |
  | Claude Code | `claude`, `claude-code` | `-p`, `--print` |
  | Codex | `codex` | `exec`, `e`, `review` |
  | Copilot CLI | `copilot` | `-p`, `--prompt`; or a prompt on standard input |
  | Cursor CLI | `cursor-agent`, `agent` | `-p`, `--print` |
  | Gemini CLI | `gemini`, `gemini-cli` | `-p`, `--prompt`; a prompt on standard input; in command position, a quoted first operand (Gemini CLI is headless without a TTY) |
  | Grok Build | `grok` | `-p`, `--single` |
  | OpenCode | `opencode` | `run` |

  The generic Cursor alias `agent`, and Gemini's quoted positional prompt, must be in
  command position: at the start of a logical line or after `;`, `&` (including `&&` and
  PowerShell's call operator), `|`, `(` (including `$(`), `{` or a backtick. Spaces,
  tabs, a path in the same word and repeated `NAME=value`, `sudo`, `env`, `exec`, `time`,
  `nohup`, `command`, a package launcher (`npx`, `bunx`, `pnpm dlx`, `yarn dlx`, with an
  npm scope such as `@google/`) or `timeout <duration>` prefixes with option words are
  allowed, including options with operands such as `sudo -u root` and `timeout -k 5 10`.
  An option operand is not a command (`sudo -u agent` names a user). A PowerShell assignment
  (`$x = agent …`) or shell keyword (`if`, `then`, `else`, `elif`, `do`, `while`,
  `until`, `!`) can also introduce a command. Gemini's flag and standard input forms stay
  textual in any position, so the name in prose inside another command's quoted argument
  (`az repos pr create --description "… using Gemini CLI. Requires human review."`) is not
  a run, while `gemini "summarize this diff"` and `sudo gemini "a b"` are.

  An Azure Pipelines macro `$(name)` (`[A-Za-z0-9_.-]+`, no spaces) is part of a word and
  never ends the command line: the agent replaces it in the text before the shell runs, so
  its `)` is not a shell token (`claude --model $(m) -p x` is a run). A command substitution
  is not a macro: in `out=$(claude -p "x")` the `)` still ends the command line, and the
  agent inside it is found on its own. A command substitution that closes on the line is
  part of a word as well (`claude --model $(cat m) -p y`); after one that does not close,
  later substitutions on that line are read as text, while macros are still one word.

  The command word itself can be quoted: a quote that opens the command word, in the command
  position above, and closes at its end is removed, and the path rule applies to the
  unquoted word, so `"claude" --print x`, `"/opt/claude" --print x` and
  `"$HOME/.local/bin/claude" --print x` are runs. A quoted argument of another command is
  not (`git log --author "claude" -p`, `echo "use claude" -p x`), and neither is a quoted
  word the name does not end (`"claude"x -p y`), a word followed by `=` (`GEMINI=x`,
  `@{ Gemini = "…" }`) or a name followed by `/` or `\`. A command line quoted as a whole
  (`echo "claude --print x"`) still matches: matching is textual.

  Separators (`;`, `&`, `|`, `)`, and `#` at the start of a word) end a command line only
  outside quotes, so the name inside another command's quoted argument is not a command
  (`grep -E "claude|copilot"`, `--title "Claude & Gemini review"`). The quoted argument of
  an option that takes a command line is read as commands, so `bash -lc "cat p | gemini"`
  is a run: the option is `-c`, `-lc` or `-Command` and the command is a shell (`sh`,
  `bash`, `zsh`, `dash`, `ksh`, `pwsh`, `powershell`, with any path or `.exe`) among the 32
  words before the option, so `git -c "alias.r=!gemini 'a b'"` is not read as commands. A
  command line ends at the first newline outside quotes, so a quoted argument may span
  lines (§5.2).

  Before and after the name, a newline escaped by a backslash (bash), backtick
  (PowerShell), or either backslash or caret (unknown shell, including `script:` and
  CmdLine) continues the line. LF and CRLF behave alike. A trailing pipe also
  continues onto the next line.
  Standard input means the command is in command position (above) after a single pipe (not
  `||`; `|&` and PowerShell's `| &` count), including a pipe on the previous line and
  through `npx`, `bunx`, `pnpm dlx` or `yarn dlx` with optional flags, package scope and
  `@version`, or an unquoted redirection starting a word with `<` or `0<` (including `<<`
  and `<<<`), wherever it stands on the line. The last
  stdin redirection overrides earlier ones and any pipe. A literal `/dev/null`
  target supplies no prompt, regardless of preceding flags; explicit prompt flags
  and positional prompts still count. A command line whose first word manages the CLI
  (`login`, `logout`, `--version`, `extensions`, `mcp`, `config`, `auth`, `update`,
  `install`) reads no prompt from standard input. For Gemini in command position, the first
  operand is a prompt when it is quoted, whatever it holds (`gemini "$PROMPT"`); options,
  their values and redirections are skipped while looking for it, so a boolean flag such as
  `--yolo` can precede the prompt, while `--option=value` and the word after a
  [value-taking option](https://geminicli.com/docs/cli/cli-reference/#cli-options)
  (including [policy and session options](https://github.com/google-gemini/gemini-cli/blob/main/packages/cli/src/config/config.ts))
  are not prompts. An unquoted first operand is a subcommand or a word of surrounding prose,
  so `gemini chat "a b"` is not a run.

  More agent names on one command line than the limit of §5.2 are not read: that is a
  `LimitAgentCommands` gap, never a clean result. Only one finding per agent and command,
  so the package and the command of `npx -p @anthropic-ai/claude-code claude -p x` are one.

  It is a finding only when the step can use a credential:
  - `$(System.AccessToken)` in a value of its `env:` (every branch, a mapping bound to a
    template parameter included), directly, through variables defined in YAML (as YML001, up
    to 16 hops) or through a variable an earlier step of the job set with `task.setvariable`
    (as YML001 and YML009 follow it);
  - `$(System.AccessToken)` expanded into one of the step's own sinks (§6.5), as YML009
    reports it: the token is then in the script text or the arguments the agent can read;
  - an earlier checkout of the same job with `persistCredentials: true` (YML002);
  - the step is an `AzureCLI` or `AzurePowerShell` task (the service connection's sign-in).
- An agent with only its own API key, a credential in another job, or the CLI without one of
  the forms above (`--version`, an install, a management subcommand) is not a finding.
  A line that is only a comment is skipped as in YML008. Otherwise matching remains textual:
  except for the forms that need command position (`agent`, Gemini's quoted prompt), even an
  echoed command line can be a finding (suppress it).
- Not covered: other tasks that use a service connection or leave credentials behind (for
  example `AzureKeyVault`, `Docker`, `npmAuthenticate`), and secret variables or personal
  access tokens mapped into `env:`. Known textual false positive, accepted: a name used as
  an image or argument of another command (`docker build -t aider -f Dockerfile .`) is
  reported when the step has a credential; suppress it.
- When no credential is known to be in reach: `env:` given by an expression that cannot be
  followed, or a value in it that is not literal text, the job token written by an earlier
  step to a variable whose name cannot be read (`##vso[task.setvariable variable=$(x)]`),
  an earlier undecidable
  `persistCredentials` of the job, and a task given an `azureSubscription` (or
  `connectedServiceNameARM`) under a name the model cannot resolve — by GUID
  (`UnknownTaskVersion`) or chosen by an expression (`DynamicValue`) — are reason codes
  (`DynamicValue`, `PropagationDepth`, `AmbiguousBoolean`, `UnknownTaskVersion`); so are
  sinks the rule cannot decide (§6.5) and `LimitAgentCommands`. A value in the step's own
  text that cannot be followed is YML009's reason code, not repeated here.
- **Rationale:** the agent follows instructions in what it reads (the change's files, diff
  and commit messages, branch names, pull request text), and some agents read their
  permissions from settings files in the checked-out repository, so its flags do not bound
  it [INFERENCE from the agents' documented project settings].
- **Key:** `<sink kind>:<agent>`: `aider`, `claude`, `codex`, `copilot`, `cursor-agent` (also
  for `agent`), `gemini`, `grok`, `opencode`. **Position:** the start of the command name.
- **Remediation:** run the agent in a job without credentials and publish its result from a
  later job that does not run it; if the agent must write, limit the job authorization scope
  and the build identity's permissions.

#### YML011 — AI agent shares a job with a later credentialed step (Medium, CICD-SEC-4, CICD-SEC-6)

- **Finding:** a step S that runs an AI agent CLI without a terminal (exactly YML010's
  detection) and has no credential in reach of its own — otherwise YML010 reports it and
  YML011 does not — while a step T of the same job that runs after S (step order) can use
  one, in the credential forms of YML010 applied to T: `$(System.AccessToken)` in a value of
  T's `env:` (directly, through variables defined in YAML, or through a variable a step
  before T set with `task.setvariable`, as YML010) or expanded into one of T's own sinks
  (YML009); T is a `checkout` with `persistCredentials: true`; T is an `AzureCLI` or
  `AzurePowerShell` task. One finding per agent run in S, not one per later step: the first
  such T is named in the detail. If S's own credentials cannot be decided, YML011 still
  reports (the detail says "without a known credential of its own") and YML010 is `Partial`.
- A credential only in steps before S is not a finding (their process has ended), except a
  checkout that persists the token, which stays in the Git configuration and is YML010's
  finding on S; neither is a credential only in other jobs: that is the remediation. A conditional
  S or T is still a finding, with the conditional block noted as YML010 does; mutually
  exclusive `${{ if }}`/`${{ else }}` branches are not distinguished, so an S and a T that
  can never run together are still reported.
- When no credential is known to be in reach, the reason codes of YML010
  (`DynamicValue`, `PropagationDepth`, `AmbiguousBoolean`) for every step after S whose
  credential cannot be decided; those of S itself, and an earlier undecidable
  `persistCredentials` of the job, count only when there is such a later step, that is when
  the gap can change the outcome. The sinks the rule cannot decide (§6.5) and
  `LimitAgentCommands` (§5.2) are always reported.
- **Rationale:** the steps of a job run on the same agent machine, as the same user, in the
  same workspace. The agent can change the files and the Git configuration that the later
  step uses (hooks, `core.hooksPath`, `core.fsmonitor`, the remote URL) before that step runs
  with the credential, and it can print logging commands that change later steps
  (`##vso[task.prependpath]`, `##vso[task.setvariable]`); processes it starts may outlive its
  step [INFERENCE]. Giving the credential only to the later step therefore does not isolate
  it from the agent.
- **Key:** `<sink kind>:<agent>`, as YML010. **Position:** the start of the agent's command
  name. **Detail:** step S, step T and T's credential form.
- **Remediation:** run the agent in a job of its own without credentials
  (`persistCredentials: false`, no token in `env:` or in the script text, no `AzureCLI`),
  publish its output as an artifact, and use the credential in a later job that validates
  that output as untrusted input. If the agent must stay in the job,
  `target: commands: restricted` with `settableVariables: none` limits its logging commands
  only; it can still change files and the Git configuration, and this finding remains.

### 7.4 Backlog (not v1; each needs its own fixtures before it is written)

| Id | Rule | Notes |
|---|---|---|
| YML004 | Repository resource or `@alias` template with a mutable ref (`Branch`, `Omitted`, `Expression`) | Declaration fact; `Omitted` means `refs/heads/main`, not the repo default |
| YML005 | (merged into YML001 in v0.6.0: variables set at runtime are followed) | The agent turns `##vso` into `**vso` in Build/System.SourceVersionMessage, Build/System.DefinitionName, Build.SourceVersionAuthor, System.Job/Phase/StageDisplayName, Release.DefinitionName, Release.EnvironmentName, Agent.Name, Agent.MachineName (PRs #3987, #4048, #5184); branch names, PR variables and RequestedFor are **not** deactivated |
| YML006 | Floating task versions (`Task@N` is always floating within a major) / Marketplace publisher allowlist | Needs a parameterized allowlist |
| YML007 | Self-hosted pool in a pipeline with a `pr` trigger | `pr:` only applies to GitHub/Bitbucket repositories; Azure Repos use branch policies (correlation belongs in adoscope) |

## 8. Configuration

File: named explicitly with `--config` (never auto-loaded from the scanned tree: a pull
request must not be able to disable rules for itself). YAML, parsed with the same parser and
the same restrictions (§6.1).

```yaml
entryPoints: [azure-pipelines.yml, pipelines/release.yml]   # optional; otherwise discovery
discovery:
  exclude: [node_modules, vendor]
rules:
  disabled: [YML002]
  parameters:
    YML001:
      untrustedVariables: [Build.SourceBranchName, Custom.Var]
  severity:
    YML002: Low
suppressions:
  - rule: YML001
    fingerprint: <sha256>
    reason: Reviewed, value validated in the script
    expires: 2027-03-31
baselineExpires: 2027-06-30
limits:
  bytesPerFile: 1048576
```

- Unknown keys, rule ids and parameter names are errors (exit 3): a typo must not silently
  fall back to defaults. Parameter types follow the default; `Validate` checks meaning.
- Severities use exact spelling. Suppressions need `rule`, `fingerprint`, `reason`,
  `expires`; one matches the findings with that rule and fingerprint and is valid through its
  expiry day (UTC). Each is reported as `Active` (matched), `Expired` (its findings count
  again; a warning on stderr) or `Unmatched` (nothing to suppress: fixed, or a wrong entry).
- CLI flags override config values. Recommended CI usage: the config file comes from a
  trusted location (the target branch or the pipeline's own template repository), not from
  the pull request's head.

## 9. Facts file (contract with adoscope)

`--facts FILE` writes what adoscope needs to correlate code with organization settings,
nothing more. It is a separate file because its audience is a machine and its schema
evolves with adoscope. Schema: `docs/schema/facts.schema.json`.

```json
{
  "tool": "adotaint",
  "kind": "PipelineFacts",
  "schemaVersion": 1,
  "version": "dev",
  "generatedAt": "2027-01-15T10:00:00Z",
  "repository": { "provider": "TfsGit", "projectId": "<guid|null>", "repositoryId": "<guid|null>", "revision": "<sha|null>" },
  "mappedRepositories": [ { "alias": "templates", "revision": null } ],
  "entryPointSource": "Explicit",
  "pipelines": [
    {
      "entryPoint": "pipelines/release.yml",
      "coverage": { "status": "Partial", "reasons": ["ExternalTemplate"] },
      "triggers": { "ci": "Declared", "pr": "Default", "schedules": "Absent" },
      "pools": [ { "kind": "Named", "name": "linux-selfhosted", "file": "pipelines/release.yml", "line": 12, "persistCredentials": true } ],
      "environments": [ { "name": "prod", "file": "templates/deploy.yml@templates", "line": 30 } ],
      "persistCredentials": true,
      "variablesInSinks": [ "TargetSubscription" ],
      "variablesInCodeSinks": [ "TargetSubscription" ],
      "yamlVariables": [ "BuildConfiguration" ],
      "undefinedVariablesInCodeSinks": [ "TargetSubscription" ],
      "undefinedVariablesInCodeSinksComplete": false,
      "untrustedSinkFindings": 1,
      "untrustedCodeSinkFindings": 1,
      "repositories": [ { "alias": "templates", "type": "git", "name": "platform/templates", "refKind": "Branch" } ]
    }
  ]
}
```

One entry per entry point, sorted by `entryPoint` (repository-relative, `/`, case preserved).
Lists are never null; set-like lists are sorted and distinct. `coverage` is the entry point's
coverage plus what the facts themselves could not decide (a sink whose mode is dynamic, an
unknown task version or a task outside the table, a dynamic `persistCredentials` or
`environment`: reasons `DynamicValue`, `AmbiguousBoolean`, `UnknownTaskVersion`,
`UnmodeledTask`, status at least `Partial`). Every `false` below is decided on this final
coverage. A
pipeline whose coverage is not `Evaluated` may miss facts: consumers treat its lists as
incomplete, never as "none".

- `mappedRepositories` (since v0.9.0, optional, schema 1) lists **all** `--repository` aliases sorted by
  alias, not just repositories declared in the YAML or used by one pipeline. Each revision is
  the `--repository-revision` label or `null` if unknown. Omitted without mappings and in
  older files. Missing metadata is not evidence that no templates were used. Like
  `repository.revision` on the root, a label neither authenticates the producer nor proves
  checkout contents, freshness or correspondence to a definition's ref. No paths to local
  checkouts are emitted.
- `triggers` come from the entry file only (triggers are not allowed in templates). Each of
  `ci` (`trigger:`), `pr` (`pr:`) is `Declared` (a list or mapping of branches or paths),
  `None` (`trigger: none` / `pr: none`), `Default` (key absent: the default applies, all
  branches for CI; for PR only on GitHub and Bitbucket, Azure Repos use branch policies) or
  `Unknown` (null, an expression, another scalar, or the entry file was not modeled).
  `schedules` is `Declared` (a
  non-empty list), `Absent` (no key, or an empty list) or `Unknown`. Triggers overridden in
  the pipeline settings are adoscope's side.
- `pools`: every `pool:` a job of the entry point runs on (pipeline, a pool next to `extends`,
  stage, job, deployment hook; every conditional branch and template): a pool of the
  pipeline, a stage or a deployment job is listed only when a job or hook below it has no
  unconditional pool of its own (a pool overridden everywhere runs nothing), deduplicated by kind,
  name, file and line. `kind` is `Hosted` (`vmImage` without `name`, or the name `Azure
  Pipelines`; `name` null), `Named` (a pool name: self-hosted or scale-set, or a hosted one
  adoscope can tell), `Agentless` (`pool: server`: no agent), or `Unknown` (an expression, a
  value that is not a name, or a deployment hook without pool whose environment may hold VM
  resources; `name` null). `Default` (`name` null, at the job, hook or `steps:` key) is a job
  with no `pool:` in the job, its stage or the pipeline, unconditionally or in every branch of
  an `${{ if }}` chain with an `else`: it runs on the definition's default pool, which adoscope
  reads from the definition. Each pool's `persistCredentials` (since v0.3.0) is the value
  below for the jobs that run on it: `true` when a checkout of one of them persists
  credentials, `false` only when known not to for all of them on an `Evaluated` entry point,
  else `null`. A deployment hook runs as a job of its own, and so does each `steps` branch of
  an `${{ if }}`/`${{ elseif }}`/`${{ else }}` chain of a job or hook: it runs on the pools of
  its own branch and on those outside the chain, not on the other branches' pools.
- `environments`: every `environment:` of a deployment job: `name` is the environment name
  (`env.resource` → `env`; the mapping form's `name:` as written); an expression or a value
  that is not a name is skipped and adds `DynamicValue` to `coverage`.
- `persistCredentials`: `true` when a checkout reached from the entry point persists
  credentials (in any conditional branch; `checkout: none` fetches nothing); `false` only when
  every checkout is known not to and the entry point is `Evaluated`; otherwise `null`.
- `variablesInSinks`: names of variables referenced by `$(...)` in any sink (§6.5) of the
  pipeline, after template resolution (including values passed as template parameters and,
  since v0.6.0, the name bound to `$(${{ parameters.x }})`), plus
  the variables those variables reference (`$(X)`, `$[ variables.X ]`, `${{ variables.X }}`,
  every value of a variable defined in conditional branches), transitively up to 16 hops; a
  longer chain adds `PropagationDepth` to `coverage`. Names only, as written.
- `variablesInCodeSinks` (since v0.3.0): the same for sinks a shell or interpreter parses
  only; a variable only in arguments split into argv without a shell (§6.5: PythonScript,
  AzureCLI with `bash`) is in `variablesInSinks` alone.
- `yamlVariables` (since v0.5.0): names of the variables the YAML defines at pipeline level
  (the entry file's root `variables:` and every extends level's, variable templates
  included), outside any `${{ if }}` branch, as written. Their value is fixed: Microsoft
  documents that a variable in the YAML `variables:` block cannot be overridden at queue
  time. Stage, job and conditional definitions are not listed (other jobs or branches still
  read the queue-time value), nor variable groups.
- `yamlBoundVariablesInCodeSinks` (since v0.9.0, optional, schema 1): names in `variablesInCodeSinks`
  for which **every** direct and transitive read in **any sink, including argv**, has an
  unconditional definition visible in its YAML scope (pipeline, stage or job). An argv-only
  name never enters the list. A conditional assignment with an
  unconditional fallback still qualifies; one without it does not. References in values
  are resolved as above, at the job for runtime reads and at declaration for compile-time
  reads. Compare names case-insensitively across jobs, retaining the spellings used. If
  job A defines `Target` for a script but job B reads `$(target)` in `PythonScript@0`
  arguments without a definition, neither spelling is bound everywhere. Emitted only on
  `Evaluated` coverage and only when nonempty.
  It establishes YAML coverage of the name, not the value of the variable at execution:
  referenced names are classified separately, and runtime writes may still change values.
- `undefinedVariablesInCodeSinks` (since v0.6.0): the `variablesInCodeSinks` read at runtime
  (directly, or through the YAML variables they reference) that no YAML definition visible
  from the reading step gives, in any branch, while every scope visible from the step has
  only known names. A scope is open, and lists nothing, when it links a variable group, has a
  `strategy` holding a matrix (in any branch) or given by an expression, a variables template
  that could not be read, a variable or `variables:` item given by an expression, or keys
  given by an expression (`${{ insert }}: ${{ parameters.x }}`), also at the root of an
  extends or variables template. Their value comes from the pipeline
  settings, queue time, the system, or an earlier step that may set it at runtime: the
  per-use evidence a consumer needs before calling a name settable at queue time. A name
  absent proves nothing (coverage gaps, open scopes, definitions only in some branches); a
  predefined name may be listed.
- `undefinedVariablesInCodeSinksComplete` (since v0.8.0, additive, schema 1): a boolean emitted for each
  entry point with the list above. True only when final facts coverage is `Evaluated` and
  **no non-predefined runtime reference in a code sink** (direct or transitive) lacked a
  visible YAML definition in an open scope or had only definitions that might all be
  skipped. In particular, an `each` can execute zero times and an `if` without a fallback
  may not run. Such names are not added to the undefined list: a definition exists on
  some paths. An unconditional fallback or an adjacent `if`/`elseif`/`else` chain directly
  defining the same name in every arm preserves completeness. This does not turn conditional
  declarations into unconditional bindings. v0.8.0 did not check conditional coverage:
  its `true` cannot rule out this gap. Completeness is for PIP009 candidates: ignore
  `Build.`, `System.`, `Agent.`, `Pipeline.`, `Environment.`, `Resources.`, `Release.` and
  `Common.` (case-insensitive, including the dot). This does not filter the lists themselves.
  An open scope alone, an argv-only read or a compile-time lookup does not make the list
  incomplete. False means keep the listed names but do not
  infer absence. This flag does not change overall coverage or any rule. It describes the
  list as defined above, not the effective precedence of queue, group or runtime values.
  Older schema-1 files without the flag give no such guarantee.
- `untrustedSinkFindings`: unsuppressed YML001 findings listing this entry point; `null` when
  YML001 is disabled (unknown, not zero). `untrustedCodeSinkFindings` (since v0.3.0): those
  whose sink a shell or interpreter parses in at least one inclusion context **of this entry
  point**. Another caller of the same template cannot turn argv into code for this pipeline.
- `repositories`: `resources.repositories` of the entry file: `alias`, `type` (`git`,
  `github`, `githubenterprise`, `bitbucket`, else null), `name` (null when not a name) and
  `refKind`: `Branch` (`refs/heads/...`, a bare name or another moving ref), `Tag`
  (`refs/tags/...`), `Commit` (40 hex characters), `Omitted` (no or empty `ref`:
  `refs/heads/main`, not the repository default branch) or `Expression`.
- No values, expressions, script text, display names or finding details. A name is one line
  of at most 256 characters without control characters or expressions; anything else is not
  written.

The fields marked "since v0.3.0" are additions within schema 1: a file written by an older
adotaint lacks them, and a reader then uses the pipeline-wide fields as before.

**Join in adoscope** (work in the adoscope repository, not here; listed so both sides agree):
1. `Get-AdoBuildDefinition` keeps `process.yamlFilename`, `repository.id` and the default
   queue (`queue` id and name, its pool's id, name and `isHosted`), for `Default` pools.
2. A new optional input: facts files given on the command line (`-PipelineFactsPath`); a
   definition matches a pipeline when `repository.id` equals `repository.repositoryId`
   (case-insensitive GUID) and `yamlFilename` (`\` → `/`, then one leading `/` removed) equals
   `entryPoint` (case-sensitive: Git paths are). A facts file that is not adotaint
   `PipelineFacts` schema 1, or two files for the same repository, is an error; facts are
   never saved into an offline context. A check relying on facts reports missing matches.
3. PIP009 consumer contract: `undefinedVariablesInCodeSinks` supplies positive evidence of
   a **possible external** runtime input, not proof that a queue-time override will run.
   `task.setvariable` is a possible write, not proof that a prior value was replaced.
   `yamlBoundVariablesInCodeSinks` supplies the opposite evidence for a name on an
   `Evaluated` pipeline. Other code-sink names (for example a conditional definition
   with no fallback or a group of unknown contents) are **unknown**, not proven
   queue-controlled or safe. On older files, including v0.8.0, use the existing evidence
   of `undefinedVariablesInCodeSinks` and pipeline-level `yamlVariables` where available;
   a name match alone is insufficient. Neither an unknown name nor an incomplete list
   proves a finding resolved. These are consumption requirements, not a guarantee that
   an installed adoscope already implements this distinction.
   PIP010: untrusted input reaching scripts of a pipeline that deploys to production
   (`untrustedSinkFindings` > 0 + EnvironmentDeployments; findings suppressed in adotaint are
   not counted). AGT005: credentials persisted on self-hosted agents (`persistCredentials:
   true` + a `Named` pool, or a `Default` pool through the definition's queue, that is
   self-hosted per QueuePermissions).
4. adoscope reports the facts' `revision` and `generatedAt`, as it reports `CollectedAt`:
   facts from an old revision must not read as current.

## 10. Outputs

### 10.1 Finding

```json
{
  "ruleId": "YML001",
  "title": "Untrusted predefined variable expanded into a script",
  "category": "Security",
  "severity": "High",
  "standards": ["CICD-SEC-4"],
  "entryPoints": ["azure-pipelines.yml", "pipelines/pr.yml"],
  "location": { "file": "templates/build.yml", "line": 18, "column": 7 },
  "relatedLocations": [],
  "structuralPath": "jobs[compile].steps[Build]",
  "source": "Build.SourceBranchName",
  "via": null,
  "conditional": null,
  "key": "InlineScript:Build.SourceBranchName",
  "occurrence": 0,
  "detail": "...",
  "rationale": "...",
  "remediation": "...",
  "fingerprint": "<sha256 hex>",
  "suppressed": false,
  "suppressionReason": null,
  "inBaseline": false
}
```

One finding is one thing to fix: a template used by several pipelines yields **one**
finding at the template location, listing the entry points that reach it. `relatedLocations`
are the other places of the same file that one finding covers, in source order: only YML003
has them (§8).

`location` points at the `$` of the macro or expression for YML001 and YML009 (inside
literal block scalars too), at the `${{` in the sink for YML003 and at the offending key or
command for the other rules. Lines and columns are
1-based; columns count **UTF-16 code units** (the SARIF default `columnKind`, used by GitHub
code scanning). The literal macro text is searched in the source after the scalar's start,
so folded (`>`) and quoted scalars point at the macro itself; only a double-quoted scalar
with escapes, where the value text may differ from the source, falls back to the start of the
scalar (the internal offset still keeps occurrences distinct). `source`, `via`
and `conditional` (`{file, line}` of the innermost enclosing `${{ if/elseif/else/each }}` in
this inclusion context) are rule-specific and `null` when not applicable.

`entryPoints` lists only the entry points through which the source actually reaches the
sink (a template whose caller A passes an untrusted value and caller B a safe one lists A).

### 10.2 Fingerprint

`sha256(json ["v1", ruleId, file, structuralPath, key, occurrence])`, hex lowercase. The
array is serialized as compact UTF-8 JSON without HTML escaping (Go:
`json.Encoder` with `SetEscapeHTML(false)`, trailing newline removed).

- `file` keeps its case (Git paths are case-sensitive); the fingerprint is **not**
  lowercased as a whole.
- `structuralPath` is relative to the **file that contains the node** (a template file has
  its own paths), uses names when present and indexes otherwise. Implicit levels (a
  pipeline with only `steps` has no stage or job segment) are omitted. Grammar:
  `stages[<id>].jobs[<id>].steps[<id>]`, where a stage or job `<id>` is its name; a step
  `<id>` is its `name:`, else `<kind>#<i>` with `i` its index among steps of the same kind in
  that list (`script#2`, `task#0`), so inserting a task above a script does not move it. A
  `${{ if }}` / `${{ elseif }}` / `${{ else }}` / `${{ each }}` block is an item
  `if#<n>` / `elseif#<n>` / `else#<n>` / `each#<n>` (n-th block **of that kind** in that list,
  from 0) whose children continue with the same collection name:
  `steps[if#0].steps[details]`. An `${{ if }}` key inside a mapping (a job, a stage, the
  pipeline, a strategy or hook) adds the same segment before what it contains:
  `jobs[build].if#0.steps[bash#0]`, `else#0.jobs[loud]...`. Deployment hooks are named:
  `jobs[deploy_web].runOnce.deploy.steps[release]`. A job defined in a job template starts at
  `jobs[<id>]` and a stage in a stage template at `stages[<id>]`, without the caller's
  prefix. A step supplied by the caller through a `stepList`/`jobList`/`stageList` parameter
  keeps the caller's file and the physical path of the binding:
  `extends.parameters[pre].steps[prep]`. A value copied by `${{ each }}` (§6.3) is likewise
  in the binding: a step's copied entries have the binding's path
  (`steps[template#0].parameters[testStep]`), and what a copied entry contains continues from
  it (`jobs[template#0].parameters[jobProperties].steps[bash#0]`); a step's own `<id>` never
  reads a copied `name:`. A list item that is only such a copy is named `each#<n>` like the
  block it is written as (`steps[each#0]`), whatever the caller binds, so the ids of the
  steps, jobs and stages around it never depend on the binding.
- `occurrence`: the same **physical** occurrence — identified internally by file and byte
  offset of the reference, because two macros in one folded scalar share the displayed
  position — reached through several inclusion contexts is **one** finding: entry points
  united, the worst context's severity and detail, and `source`, `via`, `conditional` kept
  only when every context agrees (one unconditional caller makes the finding unconditional).
  The result   never depends on input order. YML003 merges every use of a parameter in a file in the same
  way. Then findings with equal `(ruleId, file,
  structuralPath, key)` are numbered 0, 1, ... in source order.
- Line, column, revision and any text from the file other than names are never part of it:
  moving code does not create a new finding.

Test cases: line move, step inserted before, the same macro twice in one sink, case-only
path difference, template reached by two entry points, order of entry points irrelevant.

### 10.3 JSON report

`tool`, `schemaVersion`, `version`, `generatedAt`, `scope`
(`root` as a label only — never an absolute path, which leaks user names —,
`repository` as in §9, `entryPointSource`), `entryPoints` with coverage status, reasons
(the one canonical list) and gaps (§7.2), `rules` (id, effective parameters, severity, status,
reasons, gaps, message), `findings`, `suppressions` (rule, fingerprint, reason, expires, state, in config
order) and `baseline` (`new`, `existing`, `resolved`, `unverified`, `expires`, `expired`;
`null` without `--baseline`). Set-like lists (reasons, gaps, entry points of a finding) are
sorted and distinct. Schema: `docs/schema/report.schema.json`, checked against every golden case.

### 10.4 Baseline

`--baseline-out` writes `kind: Baseline` with `scope`, `rules` (id, parameters) and findings
(ruleId, file, key, fingerprint, entryPoints, suppressed, severity) only. `--baseline` accepts only
such a file (tool, kind, schemaVersion and every finding's fields are checked; anything else
is exit 3). Each finding must have a unique fingerprint and an explicit boolean `suppressed`.
`severity` may be absent but not null. Duplicate JSON keys and trailing data are invalid.

`--baseline FILE` marks known findings `inBaseline` and reports `New`, `Existing`,
`Resolved`, `Unverified`. A finding whose severity rose since the baseline counts as **New**
(`inBaseline: false`) and is subject to `--fail-on` again. The fingerprint does not change.
Older baseline entries without `severity` still accept the finding at any severity.
A baseline finding that is gone is **Resolved** only if:
- the baseline and the run have the same `repository.repositoryId` (when both have one);
  a baseline of another repository is rejected (exit 3);
- **every entry point the baseline recorded for that finding** was analyzed in this run and
  is `Evaluated`, and the file was reached from it (a narrower scan, a skipped file, a
  partial entry point, or a template now reached only through a different caller proves
  nothing);
- the rule is `Evaluated` and its effective parameters equal those in the baseline.

Otherwise it is **Unverified**. The revision is provenance, not identity: two consecutive
commits are comparable. Findings that were suppressed in the baseline are not accepted debt
(they come back when their suppression ends). `New + Existing` are the open (unsuppressed)
findings. `baselineExpires` works as in adoscope: valid through that day, then nothing is
accepted (every finding is new again) and stderr says so; within 14 days stderr warns.

### 10.5 SARIF 2.1.0

One rule per rule id, one result per finding, `partialFingerprints["adotaint/v1"]`,
`physicalLocation.artifactLocation.uri` = repository-relative path with
`uriBaseId: "%SRCROOT%"`, `region.startLine/startColumn` with `columnKind:
"utf16CodeUnits"` on the run, `baselineState` (`new`/`unchanged`) with a baseline, a
suppressed finding as `suppressions: [{kind: external, status: accepted, justification}]`,
each result's `properties["security-severity"]` and `level` from that finding's severity
(Critical 9.5, High 8.0, Medium 5.5, Low 3.0, Info 1.0; High and above `error`, Medium
`warning`, else `note`). Descriptors use the common score and level of their results, or
the configured severity if there are no results. A rule with mixed severities keeps its
configured default level and **omits** the descriptor score: viewers reading only rule
properties may not show a security score. Rule ids and fingerprints do not change.
Disabled rules have `enabled: false`, coverage gaps (rules and entry
points not Evaluated) as warning notifications whose messages are reason codes and paths
only, a rule in Error as an error notification with `executionSuccessful: false`. Must be
accepted by GitHub code scanning and by GitHub Advanced Security for Azure DevOps
(`AdvancedSecurity-Publish@1`).

### 10.6 Console

Grouped by severity then rule; one line per open finding `file:line:column: detail`
(`(baseline)` when known), the fix once per rule; coverage gaps, each entry point once and
the rules that are `Partial` only because of them on one line; suppressions to review;
summary line with counts, the rules the configuration disables and the exit reason.
Suppressed findings are counted, not listed.
Colors only on a terminal, never when `NO_COLOR` is set, and not on Windows (legacy consoles
print raw escapes). All lines through the log sanitizer (§2.4) before colors are added.

## 11. Testing

- `go test ./...` with the race detector in CI; `go vet`; `staticcheck` (pinned, CI only).
- **Golden cases** under `testdata/cases/<RULE>/<case>/`: an input tree and
  `expected.json` (findings, statuses, reasons). Each rule has at least: compliant, non-
  compliant, the safe remediation pattern (`env:` for YML001), inside a template, inside a
  conditional, through a template parameter binding, and unsupported input (→ `Partial`).
  Corpus seeds: cicd-goat Azure scenarios
  (<https://github.com/greylag-ci/cicd-goat/blob/main/tools/scenarios.yaml>), the published
  research in §7.3, Microsoft documentation examples. All synthetic: no real organization
  names, ids or URLs.
- **Secrecy canaries:** fixtures put a unique marker in script text, a parameter default,
  a variable value, a condition, an expression, a `displayName` and a syntax error; a test
  asserts that no marker appears in console, stderr, JSON, SARIF, facts or baseline output,
  on a run with findings and on a run with diagnostics.
- **Trust boundary:** symlink and junction (where the OS allows), `../` escape, absolute
  template path, template cycle, every limit, an unreadable file. Each must end in the
  documented reason and status, never a panic and never a read outside the root.
- **Fuzzing:** `go test -fuzz` on `yamlx` and `model` with the golden inputs as seed corpus;
  invariant: no panic, limits respected.
- **Exit codes:** one end-to-end test per code (0, 1, 2, 3), on the built binary.
- **Log sanitizer:** `##vso[`, `##[`, `::`, ANSI and control characters in names, paths
  and reason messages.
- **Determinism:** two runs produce identical JSON and SARIF (minus `generatedAt`).
- **Docs:** `docs/rules.md` regenerated and compared in a test.
- Coverage gate: 85% of statements in `internal/`.

## 12. Build and release

- Go version pinned in `go.mod` (`go` + `toolchain`); `go.sum` committed; `CGO_ENABLED=0`;
  `-trimpath`; reproducible flags.
- CI on GitHub Actions: actions pinned to commit SHAs, tools at exact versions, Dependabot for
  Go modules and actions, OpenSSF Scorecard on the repository itself.
- Release on `vX.Y.Z` tags: binaries for linux/darwin/windows × amd64/arm64, SHA-256
  checksums, build provenance attestations (GitHub `attest-build-provenance`), SBOM.
- Distribution after v0.1: a Go install path, a container image, an Azure Pipelines template
  (and later a Marketplace task), a pre-commit hook.

## 13. Work plan

Stop after each phase for review.

0. **Validation (no product code)** — done 2026-12-08, reviewed. Name: `adotaint`
   (header). Microsoft documentation and agent/task sources checked:
   variable list (§7.3), task modes and inputs (§6.5, independently re-verified), duplicate
   keys and case (§6.1), `env:` expansion (§7.3), `persistCredentials` values (§6.2). 20
   golden cases in `testdata/cases`, all valid YAML except the intentionally unsupported
   one. Go 1.27.4 installed; `go.mod` pins it in phase 1 (`go 1.27`, `toolchain go1.27.4`).
   **Before phase 2**, add golden cases (P0 first):
   - P0: mixed explicit entries (one valid with a finding, one multi-document) → finding
     kept, rules `Partial`, exit 1; the multi-document one alone → exit 2; in discovery →
     ignored. Secrecy canaries (§11). One template, two callers with an unsafe and a safe
     binding (and a job-level override) → only the unsafe entry point listed. Duplicate
     `script` keys and `Script`/`script` inside `inputs`. `targetType: $(mode)` next to a
     certain finding; `Bash@99` with `inputs.script` and a control without sink inputs.
     Variable template with `branch: $[ variables['Build.SourceBranchName'] ]` used as
     `$(branch)`, plus `$[` in the middle of text. `extends` with a `stepList` parameter
     carrying a macro step and a `persistCredentials: true` checkout.
   - P1: job and stage templates (`/templates/...`, `@self`); `if`/`elseif`/`else` with a
     sink per branch and `each` over two items (modeled once); AzureCLI `scriptArguments`
     vs `arguments` with `bash` and `pscore`, AzurePowerShell FilePath vs InlineScript,
     PowerShell without `targetType`, Python without `scriptSource`; checkout `none` alone,
     `tools` alias with `true`, `'1'`, `'$TRUE'`, `'0'`, `yes`/`on`; the same macro twice in
     one sink, a folded scalar, a non-BMP character before the macro; a GitHub Actions
     workflow, a missing template, `!!set`, limits at the boundary.
   - Also from the phase 1 review: two macros in one folded scalar reached from two entry
     points (two findings, two entry points each); the same template with callers in
     reversed order (identical output); a non-BMP character before a macro (UTF-16 column).
   - One shared path check for explicit entry points (CLI and config) before any I/O: a path
     that is absolute or leaves the root after cleaning is exit 3; an internal `..` that
     stays inside the root is accepted. Drives, UNC, alternate data streams, device names and
     reparse points are covered by the confined reader (§5.1). Paths that are not valid UTF-8
     are rejected before they reach JSON.
1. **Skeleton** — done 2026-12-08, reviewed: rule catalog and its validation (`adotaint rules`, generated
   `docs/rules.md`), strict config, engine (rule status aggregation, finding completion,
   occurrence and fingerprint, exit code), JSON report, log sanitizer, reason-code catalog
   checked against the golden corpus, CI. The `scan` command is wired in phase 2, when there
   is a model to scan: phase 1 ships no command that reports on a repository.
2. **Source + parsing + model + `scan` + YML001/YML002 detection** — done 2026-12-08:
   confined reader, limits, discovery, `yamlx`, model with templates in the same
   repository, conditionals, parameter binding, variables per scope; the two rules run on the
   model, so `scan` never reports a rule as evaluated without running it. Golden harness (31
   cases, end to end), exit codes on the built binary, canaries, trust-boundary, limit and
   fuzz tests.
3. **SARIF + console + baseline + suppressions** — done 2026-12-08: reports, baseline and
   suppressions end to end, JSON Schema, release workflow (archives, checksums, SBOM,
   provenance), Scorecard. Released as v0.1.0 (2026-12-08); v0.2.0 (2026-12-09) fixes the
   joint review of both tools; v0.3.0 (2026-12-10) adds code sinks and per-pool credential
   persistence to the facts; v0.4.0 (2026-12-10) fixes the counter-review of v0.3.0; v0.5.0
   (2026-12-12) fixes the fifth review and adds `yamlVariables` to the facts; v0.6.0 (2026-12-13)
   adds YML008, YML009, runtime variables, derived sources and `undefinedVariablesInCodeSinks`.
   Later releases, up to the current version, are listed in the CHANGELOG.
4. **Facts file + `--repository alias=DIR`** — done 2026-12-08: `--facts` (schema in
   `docs/schema/facts.schema.json`, golden facts in `_engine/41` and `YML001/01`), mapped
   checkouts (`_engine/42`); the adoscope side (§9) in the adoscope repository.
5. **Backlog rules** (§7.4), one at a time, each with fixtures first.

## 14. Definition of done (per change)

- `go test ./...`, `go vet`, `staticcheck` clean; golden, canary and determinism tests pass.
- New rules documented through their metadata and covered by golden cases.
- No network call, no new dependency, no read outside the root, no file text in output
  beyond what §2.3 allows.
- README, CHANGELOG and this file updated when behavior or structure changes.

## 15. When unsure

Ask instead of guessing on: new dependencies; changes to the finding model, fingerprint or
facts schema (adoscope depends on it); anything that would read outside the root, execute
anything, or write file content to an output.
