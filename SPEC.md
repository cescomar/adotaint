# adolint — Build Specification for AI Coding Agents

> **Working name, not final.** Phase 0 found `adolint` already taken by an unrelated Go
> linter for Azure Pipelines YAML (<https://github.com/danielsada/go-ado-pipelines-lint>,
> binary `adolint`, rule ids `ADO###`, created 2026-11-23). The final name must contain
> neither "Azure" (Microsoft trademark guidelines) nor collide on GitHub, pkg.go.dev, npm,
> PyPI, crates.io or the Visual Studio Marketplace; renaming is a find/replace.

You are helping build **adolint**, a static security analyzer for **Azure Pipelines YAML**,
written in Go. It is the companion of [adoscope](https://github.com/cescomar/adoscope), which
audits the *configuration* of an Azure DevOps organization through the REST API; adolint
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
can live in Azure Repos, GitHub or elsewhere: adolint only reads files on disk.

**Non-goals (v1):** network access of any kind; evaluating template expressions; GitHub
Actions, GitLab CI or other CI formats; classic (designer) pipelines; auto-fix; Azure
DevOps settings (that is adoscope's job).

### Related tools (checked 2026-12-08)

- **go-ado-pipelines-lint** (`adolint`, Go, MIT): schema/style linter with strong template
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
2. **The scanned repository is untrusted input.** adolint runs on pull requests, so every
   byte of the checkout may be written by an attacker. adolint never executes, imports or
   loads code, rules or configuration *from the scanned tree* unless the caller names the
   config file explicitly (§8). Reading is confined to the root (§5).
3. **No secrets or code in output.** Reports, facts, baselines and logs never contain script
   text, expression text, variable or parameter values, parameter defaults, or parser error
   text quoted from the file. They may contain: repository-relative paths, line and column,
   names of predefined Azure Pipelines variables (public vocabulary), names of
   user-defined variables, parameters, stages, jobs, steps, pools, environments and
   repository aliases (names, never values — the same policy as adoscope), and enumerated
   reason codes (§10).
4. **Log-safe output.** adolint runs inside Azure Pipelines and GitHub Actions. Any text
   taken from the scanned files that reaches stdout/stderr goes through one sanitizer that
   neutralizes `##vso[`, `##[`, a leading `::`, ANSI escapes and other control characters.
   A pipeline file must not be able to issue logging commands to the pipeline that lints it.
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
adolint scan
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
cmd/adolint/            main package: flag parsing, exit codes (the only place that exits)
internal/source/        confined file access, limits
internal/yamlx/         parsing, unsupported-feature detection, positions
internal/model/         pipeline model, template resolution, expression blocks
internal/rules/         one file per rule (yml001.go ...), registry
internal/engine/        runner, status, coverage
internal/config/        config file, flags, validation
internal/baseline/      baseline read/write and comparison
internal/report/        console, json, sarif, facts; log sanitizer
testdata/cases/<RULE>/<case>/   input tree + expected.json (golden)
docs/rules.md           generated from rule metadata (a test fails when stale)
SPEC.md README.md CHANGELOG.md SECURITY.md LICENSE (MIT)
```

## 4. Command line

```
adolint scan [--root DIR] [ENTRY ...]
             [--config FILE] [--format console|json|sarif] [--output FILE]
             [--sarif FILE] [--json FILE] [--facts FILE]
             [--baseline FILE] [--baseline-out FILE]
             [--fail-on Critical|High|Medium|Low|Info|None] [--allow-incomplete-coverage]
             [--repository-id ID] [--project-id ID] [--revision SHA]
adolint rules            # list rules with severity and parameters
adolint version
```

- `--root` defaults to the current directory. `ENTRY` paths are relative to the root.
- Multiple outputs in one run are allowed (`--sarif`, `--json`, `--facts` together with the
  console).
- `--repository-id`, `--project-id`, `--revision` identify the repository for the facts file
  and the baseline (§9, §10.3). When absent and adolint runs in Azure Pipelines on an Azure
  Repos Git repository (`BUILD_REPOSITORY_PROVIDER=TfsGit`), they default to
  `BUILD_REPOSITORY_ID`, `SYSTEM_TEAMPROJECTID` and `BUILD_SOURCEVERSION`. They are recorded,
  never trusted for anything but labeling.

### Exit codes (same contract as `adoscope.ps1`)

| Code | Meaning |
|---|---|
| 0 | No unsuppressed, not-in-baseline finding at or above `--fail-on` (default `High`), and every enabled rule `Evaluated` |
| 1 | At least one unsuppressed, not-in-baseline finding at or above `--fail-on` |
| 2 | Otherwise, incomplete coverage: an enabled rule is `Partial`, `NotEvaluated` or `Error`, unless `--allow-incomplete-coverage` |
| 3 | Terminating error: bad flags, invalid config, unreadable root, baseline of another repository, internal failure |

Only enabled rules count toward code 2. adolint has no organization-level rules, so a clean
local scan exits 0 (the problem found in review of the integrated design does not arise).

## 5. Reading the repository (trust boundary)

### 5.1 Root and confinement

- The root is resolved once to an absolute, cleaned path. Every file adolint reads must be a
  **regular file inside the root**. Rejected (reason `PathOutsideRoot` or `LinkNotFollowed`):
  any path whose cleaned form leaves the root; any symlink, junction or reparse point in the
  file or in any directory between the root and the file (checked with `Lstat` per
  component, not by string prefix); drive letters, UNC paths, device names (`CON`, `NUL`...),
  alternate data streams.
- A template path that resolves to a rejected path makes the including entry point
  `Partial` with that reason; no other file is read in its place.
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
| Template nesting depth | 100 | stop expanding, `LimitDepth` |
| Total bytes read per run | 64 MiB | stop reading new files, `LimitTotalBytes` |
| YAML nodes per file | 200,000 | file skipped, `LimitNodes` |

Limits are checked **before** the content is materialized where possible (size from `Lstat`,
reads through a `LimitReader`). A cycle (`a.yml` → `b.yml` → `a.yml`) is detected with the
inclusion stack and reported as `TemplateCycle`. A file included several times is parsed
once (cache by cleaned path).

### 5.3 Entry points

An entry point is a pipeline definition file, as opposed to a template. Sources, in order:
1. `ENTRY` arguments, or `entryPoints` in the config file: used as given; a missing or
   rejected one is a terminating error (exit 3) — the caller asked for it.
2. Otherwise, **discovery**: every `*.yml` / `*.yaml` under the root (skipping `.git`, and
   directories in `discovery.exclude`, default `node_modules`, `vendor`) whose top-level node
   is a mapping with at least one of `trigger`, `pr`, `schedules`, `resources`, `stages`,
   `jobs`, `steps`, `extends`, **and** that no other discovered file includes as a template.
   Files with a top-level `parameters` and one of `stages|jobs|steps|variables` that are
   included by someone are templates. A discovered file that is neither clearly a pipeline nor
   included (for example a Kubernetes manifest) is ignored silently.
   - A file with several documents, or that is not valid YAML, is not a pipeline (Azure
     Pipelines does not accept it): ignored silently in discovery; as an explicit entry point
     it is `NotEvaluated` with `UnsupportedYaml`.
   - A single-document file whose top level has a pipeline key but that uses an unsupported
     feature (anchors, aliases, merge keys, complex keys, custom tags) is a discovered entry
     point with status `NotEvaluated`, reason `UnsupportedYaml`: it looks like a pipeline, so
     ignoring it would read as clean (golden case `_engine/18`).

The report records the entry point list and how it was obtained (`Explicit` or
`Discovered`). Discovery is a heuristic: a template only used by other repositories is
analyzed as if it were an entry point, with its compile-time parameters treated as
unknown (§6.3).

## 6. Pipeline model

### 6.1 Parsing

Parse with `go.yaml.in/yaml/v3` into `yaml.Node` (positions kept). Reject, with reason
`UnsupportedYaml`, a file that contains: anchors, aliases or merge keys (`<<`); more than one
document; complex (non-scalar) mapping keys; custom tags. Microsoft documents "Unsupported
features include anchors, complex keys, and sets"
(<https://learn.microsoft.com/en-us/azure/devops/pipelines/yaml-schema/>) and its language
server reports "Only single-document files are supported": rejecting them is correct and
removes alias-expansion bombs. A rejected file is never partially analyzed.

Duplicate keys: the service rejects them ("'dependsOn' is already defined"); the template
reader of the same code base compares them case-insensitively [UNVERIFIED for Azure
Pipelines itself]. Keep the last, record `DuplicateKey`, entry point `Partial`.

Case: pipeline keywords (`steps`, `script`, `checkout`...) match exactly; task names and
task input names match case-insensitively (the agent uses an ordinal-ignore-case input
dictionary); boolean-like values are compared lowercase.

### 6.2 Shape

The model is the YAML tree normalized to the canonical pipeline shape:
`stages[] → jobs[] → steps[]`, where a pipeline with only `jobs` or `steps` gets an implicit
stage/job. Every model node keeps: `File`, `Line`, `Column`, and a **structural path**
(§10.2). Job kinds: `job`, `deployment` (with `strategy.*.steps` hooks flattened in order and
the `environment` name), `template`. Step kinds: `script`, `bash`, `pwsh`, `powershell`,
`checkout`, `download`, `downloadBuild`, `getPackage`, `publish`, `reviewApp`, `task`,
`template`.

For each step the model keeps typed facts, not text:
- `Kind`, `TaskName`, `TaskMajor` (for `task:`), `Name`, `DisplayNameText` (display name
  is kept for reports only after log sanitization and truncation to 120 runes),
- `Sinks`: for each place where text is interpreted by a shell or interpreter (§6.5), the
  list of **references** found in it: `MacroRef{Name}` for `$(Name)`,
  `TemplateRef{Root, Path}` for `${{ ... }}` (root = `parameters` | `variables`, path =
  first identifier), `RuntimeRef{Name}` for `$[ ... ]` references to `variables['Name']`.
  The surrounding text is discarded.
- `Env`: names of environment variables mapped in `env:`, each with the references of its
  value (data flow into the process environment — the safe pattern).
- `Inputs`: for tasks, input names with references of their values.
- `Checkout`: `self` / repository alias / `none`, `PersistCredentials`: `True` (lowercase
  value in {`true`, `1`, `$true`}, as the agent's `StringUtil.ConvertToBoolean`), `Expression`
  (value contains `${{`, `$(` or `$[`), `Absent`, otherwise `False`. YAML 1.1 forms
  (`yes`, `on`) are `Unknown` [UNVERIFIED how the service maps them].
- `ConditionalPath`: the chain of `${{ if }}` / `${{ elseif }}` / `${{ else }}` /
  `${{ each }}` blocks enclosing the node, by line, without the condition text.

Pipeline-level facts: `Triggers` (`trigger`, `pr`, `schedules` declared / `none` /
absent), `Resources.Repositories` (alias, type, name, `RefKind`:
`CommitSha` (40 hex) | `Tag` (`refs/tags/...`) | `Branch` | `Omitted` | `Expression`),
`Pools` per job (`Hosted` (`vmImage`) | `Named` | `Expression`), `Variables` (names, and for
each the references of its value), `Parameters` (name, type, whether `values:` is present),
`Extends` (template reference).

### 6.3 Template expressions are not evaluated

- `${{ if / elseif / else }}` blocks: **all branches are kept**, each node tagged with its
  `ConditionalPath`. Findings inside a conditional say so in `Detail` ("inside a conditional
  block at line N") so the reader can judge reachability. This over-approximates; it never
  hides a step.
- `${{ each }}`: the body is kept once; the loop variable is an unknown reference.
- `${{ insert }}`: the inserted mapping is merged at that point.
- Compile-time references to `parameters.X` of an entry point resolve to the parameter
  declaration (type, `values:`), not to a value. References to `parameters.X` inside a
  template resolve through the caller's binding when the caller passes a literal or a
  reference; otherwise `Unknown`.

### 6.4 Template resolution

| Reference | Resolution |
|---|---|
| `template: path.yml` | relative to the **including file's** directory |
| `template: /path.yml` | relative to the repository root |
| `template: path.yml@self` | same rules as an unqualified path, in the root repository |
| `template: path.yml@alias` (other alias) | **not fetched**: node kept as `ExternalTemplate{alias, path}`, entry point `Partial` with `ExternalTemplate` |
| path containing `${{` or `$(` | `UnresolvedTemplatePath`, entry point `Partial` |
| `extends: template: ...` | resolved as above; the extended template becomes the body |

Template kinds: stage, job, step and variable templates; parameters of type `stepList`,
`jobList`, `stageList` are followed through the caller's binding.

Phase 3 adds `--repository alias=DIR` to map an alias to another local checkout (still
offline, still confined: each mapped directory is its own root).

### 6.5 Sinks (where text becomes code)

A sink is a value whose text an interpreter parses. Defaults (a rule parameter, extendable
via config). Sources: `task.json` of each task in `microsoft/azure-pipelines-tasks` (latest
majors on 2026-12-08; there is no Bash@4, PowerShell@3, CmdLine@3, PythonScript@1 or
AzurePowerShell@6) and the task code.

| Step / task | Mode input (task default) | Sink fields | Sink kind | Severity |
|---|---|---|---|---|
| `script`, `bash`, `pwsh`, `powershell` | — | the step value | `InlineScript` | High |
| `CmdLine@2` | — (always inline) | `script` | `InlineScript` | High |
| `Bash@3`, `PowerShell@2` | `targetType` (`filePath`) | `script` only when `targetType` is `inline` | `InlineScript` | High |
| `Bash@3`, `PowerShell@2` | `targetType` (`filePath`) | `arguments` only in filePath mode: written into a generated script and parsed by the shell | `Arguments` | High |
| `PythonScript@0` | `scriptSource` (`filePath`) | `script` when `inline`; `arguments` (split into argv, no shell) | `InlineScript` / `Arguments` | High / Medium |
| `AzureCLI@2`, `AzureCLI@3` | `scriptLocation` (`scriptPath`) | `inlineScript` when `inlineScript`; `scriptArguments` (alias `arguments`) | `InlineScript` / `Arguments` | High / Medium |
| `AzurePowerShell@5` | `ScriptType` (`FilePath`) | `Inline` when `InlineScript`; `ScriptArguments` only in FilePath mode | `InlineScript` / `Arguments` | High / Medium |

- When the mode input is absent, the task default applies (the agent merges `task.json`
  defaults): a `script` input on `Bash@3` without `targetType` is never run and is **not** a
  sink (golden case `YML001/07`).
- A mode input whose value is an expression or macro makes both fields candidates and the
  rule emits `Unknown` (`DynamicValue`).
- Task names and input names match case-insensitively; aliases are resolved. A task major
  version not in the table is `Unknown` (`UnknownTaskVersion`) when it has inputs named like a
  known sink.
- Values of `env:` are **not** sinks.
- Backlog sinks (not v1): `PowerShellOnTargetMachines@3` `InlineScript` (default mode
  `Inline`), `SSH@0` `inline`/`commands`, `ServiceFabricPowerShell@1` `Inline`, `AzureCLI@1`,
  `ShellScript@2`, `BatchScript@1` arguments.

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
    Test        func(m *model.Run, params) Output   // findings + unknowns; never I/O
}
```

Same contract as adoscope checks: invalid or duplicate rules fail at startup (a test
enforces it); a rule emits `Finding`s and `Unknown{Reason}`; a rule that panics is `Error`
(recovered), other rules continue.

### 7.2 Rule status

One per enabled rule in every report:
- `Evaluated` — every entry point the rule needs was fully modeled.
- `Partial` — at least one entry point is `Partial` (unsupported file, external or
  unresolved template, limit) or the rule emitted an `Unknown`. Findings found elsewhere are
  still reported. The message lists at most three distinct reasons, then a count.
- `NotEvaluated` — no entry point could be modeled at all, or a required parameter is empty.
- `Error` — the rule panicked or emitted an invalid finding.
- `Disabled` — disabled by config (reported, not counted for exit 2).

### 7.3 v1 rules

#### YML001 — Untrusted predefined variable expanded into a script (High, CICD-SEC-4)

- **Source:** a `MacroRef` whose name (case-insensitive) is in `untrustedVariables`.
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
  `Build.RequestedForEmail`, `Build.QueuedBy`, `resources.pipeline.<alias>.sourceBranch`.
  Numeric and SHA values (`System.PullRequest.PullRequestId`, `Build.SourceVersion`) are safe.
  The agent only replaces `##vso` with `**vso` in some variables (PRs #3987, #4048, #5184):
  shell metacharacters are never escaped, and an attempt to do so was reverted (#4088).
- **Recognizer:** `\$\(([A-Za-z0-9_.]+)\)`, as the agent does (`VarUtil.ExpandValues`: text up
  to the first `)`, looked up case-insensitively, left unchanged when unknown, no
  re-expansion). `$(git rev-parse HEAD)` is not a `MacroRef`.
- **Propagation (one hop):** a pipeline or job variable whose value references a source
  (`$(source)`, `$[ variables['source'] ]`) is itself a source "via variable X". The agent
  expands variables recursively at job start, so the chain is real. A variable that
  references a propagated variable (two hops or more) used in a sink is not followed in v1:
  the rule emits `Unknown` (`PropagationDepth`) and is `Partial` (golden case `YML001/09`).
- **Sink:** per §6.5; the finding takes the sink's severity. References in `env:` values are
  not findings: `env:` values are expanded the same way but reach the process as data
  (`TaskRunner.cs`).
- Macro syntax is substituted by the agent before the shell sees the text, so quoting in
  the script does not help (<https://learn.microsoft.com/en-us/azure/devops/pipelines/security/inputs>).
- **Detail:** "`$(Build.SourceBranchName)` is expanded into an inline script of step
  'Build' (job 'compile'); <reason>." Plus "via variable X" and "inside a conditional block
  at line N" when applicable.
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
- `Expression` → `Unknown` (`DynamicValue`). `Absent` / `False` → no finding.
- **Rationale:** "Set to 'true' to leave the OAuth token in the Git config after the initial
  fetch" (<https://learn.microsoft.com/en-us/azure/devops/pipelines/yaml-schema/steps-checkout>).
  Every later step of the job can then read it, including tools and scripts that come from
  the repository being built [INFERENCE from the documented behavior].
- **Key:** `checkout:<repository alias or self>`.
- **Remediation:** remove `persistCredentials: true`; if a later step must push or fetch,
  pass `$(System.AccessToken)` to that step only, through `env:`.

### 7.4 Backlog (not v1; each needs its own fixtures before it is written)

| Id | Rule | Notes |
|---|---|---|
| YML003 | `string` parameter without `values:` expanded into a sink | Separate injection (sink) from pool/template-path selection (policy) |
| YML004 | Repository resource or `@alias` template with a mutable ref (`Branch`, `Omitted`, `Expression`) | Declaration fact; `Omitted` means `refs/heads/main`, not the repo default |
| YML005 | `##vso[task.setvariable` in a sink fed by an untrusted source | The agent turns `##vso` into `**vso` in Build/System.SourceVersionMessage, Build/System.DefinitionName, Build.SourceVersionAuthor, System.Job/Phase/StageDisplayName, Release.DefinitionName, Release.EnvironmentName, Agent.Name, Agent.MachineName (PRs #3987, #4048, #5184); branch names, PR variables and RequestedFor are **not** deactivated |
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
- Severities use exact spelling. Suppressions need `fingerprint`, `reason`, `expires`; they
  are reported as `Active`, `Expired` or `Unmatched`.
- CLI flags override config values. Recommended CI usage: the config file comes from a
  trusted location (the target branch or the pipeline's own template repository), not from
  the pull request's head.

## 9. Facts file (contract with adoscope)

`--facts FILE` writes what adoscope needs to correlate code with organization settings,
nothing more. It is a separate file because its audience is a machine and its schema
evolves with adoscope.

```json
{
  "tool": "adolint",
  "kind": "PipelineFacts",
  "schemaVersion": 1,
  "version": "0.1.0",
  "generatedAt": "2027-01-15T10:00:00Z",
  "repository": { "provider": "TfsGit", "projectId": "<guid|null>", "repositoryId": "<guid|null>", "revision": "<sha|null>" },
  "entryPointSource": "Discovered",
  "pipelines": [
    {
      "entryPoint": "pipelines/release.yml",
      "coverage": { "status": "Partial", "reasons": ["ExternalTemplate"] },
      "triggers": { "ci": "Declared", "pr": "Absent", "schedules": "Absent" },
      "pools": [ { "kind": "Named", "name": "linux-selfhosted", "file": "pipelines/release.yml", "line": 12 } ],
      "environments": [ { "name": "prod", "line": 30 } ],
      "persistCredentials": true,
      "variablesInSinks": [ "TargetSubscription" ],
      "untrustedSinkFindings": 1,
      "repositories": [ { "alias": "templates", "type": "git", "name": "platform/templates", "refKind": "Branch" } ]
    }
  ]
}
```

- `entryPoint` is repository-relative with `/`, case preserved, no leading `/`.
- `variablesInSinks`: names of variables referenced by `$(...)` in any sink (§6.5) of the
  pipeline, after template resolution. Names only.
- No values, expressions, script text, display names or finding details.

**Join in adoscope** (work in the adoscope repository, not here; listed so both sides agree):
1. `Get-AdoBuildDefinition` keeps `process.yamlFilename` and `repository.id` (today it keeps
   `process.type` and `repository.type` only).
2. A new optional collection `PipelineFacts`, loaded from one or more facts files given on the
   command line; a definition matches a pipeline when `repository.id` equals
   `repository.repositoryId` and `yamlFilename` (leading `/` removed, `\` → `/`) equals
   `entryPoint`. Unmatched definitions make dependent checks `Partial`.
3. First consumers: PIP009 raises its finding when the queue-time variable is in
   `variablesInSinks` (today its rationale says adoscope cannot know whether the variable
   is used); a check joining `persistCredentials` / named pools with QueuePermissions and
   EnvironmentDeployments.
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
  "structuralPath": "jobs[compile].steps[Build]",
  "source": "Build.SourceBranchName",
  "via": null,
  "conditionalLine": null,
  "key": "InlineScript:Build.SourceBranchName",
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
finding at the template location, listing the entry points that reach it.

`location` points at the `$` of the macro occurrence for YML001 (inside block scalars too),
and at the key of the offending setting for other rules. `source`, `via` and
`conditionalLine` are rule-specific and `null` when not applicable.

### 10.2 Fingerprint

`sha256(json ["v1", ruleId, file, structuralPath, key, occurrence])`, hex lowercase.

- `file` keeps its case (Git paths are case-sensitive); the fingerprint is **not**
  lowercased as a whole.
- `structuralPath` is relative to the **file that contains the node** (a template file has
  its own paths), uses names when present and indexes otherwise. Implicit levels (a
  pipeline with only `steps` has no stage or job segment) are omitted. Grammar:
  `stages[<id>].jobs[<id>].steps[<id>]`, where a stage or job `<id>` is its name; a step
  `<id>` is its `name:`, else `<kind>#<i>` with `i` its index among steps of the same kind in
  that list (`script#2`, `task#0`), so inserting a task above a script does not move it. A
  `${{ if }}` / `${{ each }}` block is an item `if#<n>` / `each#<n>` (n-th block of that list)
  whose children continue with the same collection name:
  `steps[if#0].steps[details]`. Deployment hooks are named:
  `jobs[deploy_web].runOnce.deploy.steps[release]`.
- `occurrence`: 0, or the ordinal among findings with all other fields equal (two
  identical anonymous steps).
- Line, column, revision and any text from the file other than names are never part of it:
  moving code does not create a new finding.

Test cases: line move, step inserted before, two identical anonymous steps, case-only path
difference, template reached by two entry points.

### 10.3 JSON report

`tool`, `schemaVersion`, `version`, `generatedAt`, `scope`
(`root` as a label only — never an absolute path, which leaks user names —,
`repository` as in §9, `entryPoints`, `entryPointSource`), `entryPoints` with coverage status
and reasons, `rules` (id, effective parameters, severity, status, message), `suppressions`
with state, `findings`, `baseline` summary when `--baseline` is used. A JSON Schema is
published in `docs/schema/`.

### 10.4 Baseline

`--baseline-out` writes `kind: Baseline` with `scope`, `rules` (id, parameters) and findings
(ruleId, file, key, fingerprint, suppressed) only.

`--baseline FILE` marks known findings `inBaseline` and reports `New`, `Existing`,
`Resolved`, `Unverified`. A baseline finding that is gone is **Resolved** only if:
- the baseline and the run have the same `repository.repositoryId` (when both have one);
  a baseline of another repository is rejected (exit 3);
- the file of the finding was analyzed in this run, from an entry point that is `Evaluated`
  for the rule (a narrower scan, a skipped file or a partial entry point proves nothing);
- the rule is `Evaluated` and its effective parameters equal those in the baseline.

Otherwise it is **Unverified**. The revision is provenance, not identity: two consecutive
commits are comparable. `baselineExpires` works as in adoscope.

### 10.5 SARIF 2.1.0

One rule per rule id, one result per finding, `partialFingerprints["adolint/v1"]`,
`physicalLocation.artifactLocation.uri` = repository-relative path with
`uriBaseId: "%SRCROOT%"`, `region.startLine/startColumn`, `baselineState` with a baseline,
`security-severity` on rules (same mapping as adoscope), coverage gaps as warning
notifications whose messages are reason codes and paths only. Must be accepted by GitHub
code scanning and by GitHub Advanced Security for Azure DevOps.

### 10.6 Console

Grouped by severity then rule; one line per finding `file:line: detail`; coverage gaps;
suppression states; summary line with counts and exit reason. Colors only on a TTY and never
when `NO_COLOR` is set. All file-derived text through the log sanitizer (§2.4).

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
  a variable value, a condition and an expression; a test asserts that no marker appears in
  console, JSON, SARIF, facts or baseline output.
- **Trust boundary:** symlink and junction (where the OS allows), `../` escape, absolute
  template path, template cycle, every limit, an unreadable file. Each must end in the
  documented reason and status, never a panic and never a read outside the root.
- **Fuzzing:** `go test -fuzz` on `yamlx` and `model` with the golden inputs as seed corpus;
  invariant: no panic, limits respected.
- **Exit codes:** one end-to-end test per code (0, 1, 2, 3), on the built binary.
- **Log sanitizer:** `##vso[`, `##[`, `::`, ANSI and control characters in names and display
  names.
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

0. **Validation (no product code)** — done 2026-12-08. Name: `adolint` taken, final name
   open (header). Microsoft documentation and agent/task sources checked: variable list
   (§7.3), task modes and inputs (§6.5), duplicate keys and case (§6.1), `env:` expansion
   (§7.3), `persistCredentials` values (§6.2). 20 golden cases in `testdata/cases`. Go
   1.27.4 installed; `go.mod` pins it in phase 1 (`go 1.27`, `toolchain go1.27.4`).
1. **Skeleton:** CLI, config, rule registry and validation, engine with statuses, JSON
   report, exit codes, log sanitizer, CI.
2. **Source + parsing + model:** confined reader, limits, `yamlx`, model with templates in
   the same repository, conditionals, parameter binding. Canary, trust-boundary and fuzz tests.
3. **YML001, YML002 + SARIF + console + baseline + suppressions.** Release v0.1.0.
4. **Facts file**, then the adoscope side (§9) in the adoscope repository. `--repository
   alias=DIR`.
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
