# Changelog

All notable changes to adotaint. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- [How serious is a finding](docs/usage.md#how-serious-is-a-finding): who chooses each value,
  and when that gives them something they did not already have.

### Fixed

- The [setup guide](docs/azure-pipelines.md#6-decide-who-can-change-the-check) left ways around
  a required check. If you followed it, check these points:
  - restrict who can edit the pipeline in Azure DevOps: by default Contributors can point it to
    another file;
  - on GitHub, keep the owners in `.github/CODEOWNERS`: a new file there replaces one in the
    root or in `docs/`;
  - on GitHub, accept the required check only from the Azure Pipelines app.
- The guide and the pipeline template say that the central repository works only with Azure
  Repos.

## [0.15.0] - 2026-12-23

A false clean is fixed in discovery, so a repository that passed can get a finding (exit 1) or
a coverage gap (exit 2). The opposite can also happen: a file that is both a pipeline and a
template of one discovered only now counts as its template, as it already did for any other
(SPEC §5.3), and findings it gives only when run on its own go away. Name the pipelines
(`entryPoints`) to analyze each on its own: the findings of those scans do not change.
Fingerprints and the baseline format do not change.

### Fixed

- Discovery analyzes a pipeline whose `stages`, `jobs` or `steps` is an expression, such as
  `steps: ${{ parameters.steps }}`. It was skipped in silence. On the 80 repositories of the
  study this adds one entry point and no finding.

### Changed

- The console summary names the rules the configuration disables: `rules: 6/6 fully
  evaluated, 1 disabled (YML001)`. A pull request that turned a rule off left no trace there.
- An entry point that does not exist says so, and to check `entryPoints`, instead of
  `TemplateNotFound`.

### Added

- [templates/azure-pipelines.yml](templates/azure-pipelines.yml): a pipeline to copy, with a
  pinned release, baseline, report artifact, optional Advanced Security upload, and the lines
  to run it from a repository pull requests cannot change.
- [docs/azure-pipelines.md](docs/azure-pipelines.md) takes a team from the first run to a
  required check; [docs/usage.md](docs/usage.md) has the reference that was in the README,
  which now starts from an example.

## [0.14.0] - 2026-12-23

Two false cleans are fixed, so a pipeline that passed can get a High finding (exit 1) or a
coverage gap (exit 2). Fingerprints and baselines do not change.

### Fixed

- Variables defined by a job's `strategy: matrix:` are followed: an untrusted value, a
  free-form parameter or the job token passed through a matrix into a script was reported as
  clean. When a matrix cannot be read, a name a script takes from it is a coverage gap.
- Discovery reports a file with the keys of a pipeline that cannot be parsed, or that holds
  several documents, as `NotEvaluated` (exit 2). It was skipped in silence.
- A step with `enabled: false` gives no finding, gap or fact in any rule. Only the AI agent
  rules skipped it.
- YML008, YML010 and YML011 skip lines that are only a comment.
- `adotaint version` and the reports show the version when installed with `go install`.

### Changed

- The console prints a coverage gap once per entry point, not again for every rule, and says
  how to read templates of another repository.
- YML003 is Low instead of Medium for a template that discovery scans on its own when every
  caller found in the repository passes known values: 46 of 253 Medium findings on the 80
  repositories of the study. Nothing is hidden, fingerprints and baselines do not change, and
  entry points named with `entryPoints` or `--entry-points` keep Medium.
- README: the baseline command no longer fails on the findings it records.

## [0.13.0] - 2026-12-23

More of a `Partial` pipeline is scanned, so existing pipelines can get new findings, High ones
included (exit 1 at the default `--fail-on`).

YML003 fingerprints change. Baselines written by v0.12.0 still work and need no change.
Suppressions of YML003 findings must be written again with the new fingerprint, and code
scanning closes the old YML003 alerts and opens the new ones.

### Changed

- YML003 reports one finding per parameter and file instead of one per use: 595 uses are 274
  findings on the 80 repositories of the study. The finding is at the first of the most severe
  uses. The new `relatedLocations` of the JSON report (also in SARIF) lists the others, and
  the console shows their lines. Another use of a parameter already in the baseline, in the
  same file and not more severe, is therefore not a new finding.

### Fixed

- Stages, jobs and steps passed as arguments to a template that is not read (another
  repository, a computed path) are now scanned. Before, an injection written in the pipeline
  itself was hidden behind `ExternalTemplate`. The entry point stays `Partial`.
- `stages: ${{ parameters.stages }}` (also `jobs:` and `steps:`) expands the list passed by the
  caller instead of being a `DynamicStructure` gap.
- A list built from an `${{ each }}` variable was read with a variable of the same name in the
  template that receives it: steps could be missed and the pipeline still be `Evaluated`.
- A list parameter with a value that cannot be resolved in one conditional branch is now a
  `DynamicStructure` gap. Before, the other branches were enough for `Evaluated`.
- An object passed only under `${{ if }}` to a template without declared parameters, then
  copied with `${{ each }}`, hid the default of the parameter it sets: `Evaluated` without it.
- An empty item (`{}`) in a list of stages, jobs or steps stopped the scan with an error. It is
  now a `DynamicStructure` gap.
- Templates that forward a list several times at every level could make a scan run for minutes
  or more. Lists expanded from parameters now count against `inclusionsPerEntryPoint`, apart
  from inclusions.

## [0.12.0] - 2026-12-22

YML003 is enabled by default. It can add Medium findings (exit 1 with `--fail-on Medium`)
and coverage gaps (exit 2 at any `--fail-on`) where the parameter or sink cannot be decided.
Templates that discovery scans on their own are reported too: name the real pipelines with
`entryPoints` or `--entry-points` to avoid it. Baseline existing findings, or disable YML003
in the config.

### Added

- YML003 (Medium): a free-form string parameter expanded into a script or shell-parsed
  arguments, directly or through templates. Whoever queues the pipeline can replace even
  a default. Arguments passed without a shell are Low.

### Security

- Built with Go 1.27.5, which fixes GO-2026-7038 (excessive memory use when decoding JSON).
  adotaint decodes JSON only from files the operator names. CI now runs `govulncheck`.

## [0.11.0] - 2026-12-22

YML011 is enabled by default. It can add Medium findings (exit 1 with `--fail-on Medium`) and
coverage gaps (exit 2 at any `--fail-on`) when an AI agent step is followed by a step whose
credentials cannot be read; YML010 can now add a coverage gap too (`LimitAgentCommands`, or
the job token written at runtime to a variable whose name cannot be read, before an agent
step; exit 2 at any `--fail-on`). YML010 also reports command lines it used to miss (macros, quoted
command words, Cursor's `agent` through a package launcher, `codex review`, a token expanded
into the step's own script, and variables set at runtime with `task.setvariable`), which can
add High findings and exit 1 with the default gate. Baseline existing findings, or disable
YML010/YML011 in the config. YML010 and YML008 no longer report some false positives, so
some baselined findings may show as resolved.

### Added

- YML011 (Medium): an inline script runs an AI agent CLI without a terminal and without a
  credential of its own, while a later step of the same job uses one (`$(System.AccessToken)`
  in its `env:` or expanded into its script, a `checkout` with `persistCredentials: true`, or
  an `AzureCLI` or `AzurePowerShell` task). The steps of a job share the machine, the user and
  the workspace, so giving the credential only to the later step does not isolate it from the
  agent.
- YML010 and YML011 count two more credentials in reach of an agent step: the job token
  expanded into the step's own script or arguments (what YML009 reports), and the token
  reaching its `env:` through a variable an earlier step set with `##vso[task.setvariable]`,
  as YML001 and YML009 already follow it.
- YML010 and YML011 report a coverage gap instead of a clean result when a step is given an
  Azure service connection under a task name the model cannot resolve: by GUID
  (`UnknownTaskVersion`) or chosen by an expression (`DynamicValue`).
- `codex review` is a non-interactive Codex run.
- A new reason code, `LimitAgentCommands`: at most 64 agent command names are read per
  command line (a hostile script can otherwise make the scan quadratic); the rest of the
  line is a coverage gap.

### Fixed

- YML010 reads a whole command line when it contains an Azure Pipelines macro: the agent
  replaces `$(name)` before the shell runs, so the macro's `)` no longer ends the scan
  (`aider --model $(m) --message "…"` is now a finding). A command substitution
  (`claude --model $(cat m) -p y`) and a `#` inside a word no longer end it either.
- YML010 recognizes a quoted command word: `"claude" --print x`,
  `"/opt/claude" --print x` and `"$HOME/.local/bin/claude" --print x` are now findings.
- YML010 counts Gemini CLI's positional prompt only when `gemini` is in command position
  and the prompt is its first operand, quoted: the product name in the prose of another
  command's quoted argument (`az repos pr create --description "… using Gemini CLI."`) is
  no longer reported, and `gemini "$PROMPT"` now is. A quoted prompt after an unquoted
  operand (`gemini chat "a b"`), or after a value-taking option missing from the list, is
  no longer a finding. Its `-p`/`--prompt` and standard input forms are unchanged.
- YML010 recognizes Cursor CLI's `agent` alias after a package launcher (`npx agent -p …`,
  `bunx`, `pnpm dlx`, `yarn dlx`).
- YML010 no longer takes a directory for the command: a name followed by `/` or `\`
  (`~/claude/bin/x -p y`, `cat p | …/gemini-cli/node_modules/.bin/gemini --version`) is a
  path component, not the agent. A name that does not end its word, or that is followed by
  `=`, is not a command either (`GEMINI="x"`, `CODEX=1 docker exec …`, `"claude"x -p y`,
  `@{ Gemini = "Google Gemini" }`).
- YML010 no longer reads a separator, pipe or redirection inside a quoted argument as the
  end of a command, so prose and patterns are not runs (`grep -E "claude|copilot"`,
  `git commit -m "Co-authored-by: Copilot <…>"`, `echo "| Gemini | pass |"`). The quoted
  argument of `-c`, `-lc` or `-Command` is still read as a command line when the command is
  a shell, so `bash -lc "cat p | gemini"` remains a finding while the argument of
  `git -c`, `python -c` or `cmd /c` is not read as commands.
- YML010 finds more real runs: a pipe through a launcher with options, a path or a quoted
  path (`cat p | timeout 600 gemini --yolo`, `Get-Content p | & gemini --yolo`, `cat x |& gemini`),
  a redirection after other arguments, `env -u NAME`, a PowerShell assignment of a scoped
  variable (`$env:R = gemini "a b"`), a package with `@version`, a quoted argument written
  across lines, and the backtick continuation of an `AzureCLI` PowerShell script
  (`scriptType: ps`/`pscore`) or of a publisher-prefixed `PowerShell@2` task.
- YML010 and YML011 ignore steps with `enabled: false`, as the runtime-variable analysis does.
- The words of a command line are read the same way for YML008 and YML010: an Azure
  Pipelines `$(macro)` and a command substitution `$(cmd …)` are one word, and `#` starts a
  comment only at the beginning of a word. YML008 no longer reports
  `curl … | bash -o $(opt) -c …`, and now reports a download piped to a shell whose option
  value is a command substitution (`bash -o $(echo pipefail)`).
- A management command never reads a prompt from standard input: `echo $K | copilot login`,
  `echo y | copilot --version` and `yes | gemini extensions install …` are no longer findings.
- One finding per agent and command: `npx -p @anthropic-ai/claude-code claude -p x` is one
  finding, not two.
- The YML011 remediation no longer suggests `target: commands: restricted` as a fix: it
  limits the agent's logging commands only, and the finding remains. The YML002 and YML009
  remediations point at YML011 when the job also runs an agent.
- Scanning is faster on long script lines: positions are counted from the previous match
  instead of the start of the line, which also sped up YML001 and YML009 on scripts with
  many macros.

## [0.10.0] - 2026-12-21

YML010 is enabled by default and can add High findings, so a gate using the default
`--fail-on High` may now exit 1. To avoid this, baseline existing findings or disable
YML010 in the config. `--root ""`, `entryPoints: []`, colliding output paths and
malformed baselines now fail with exit 3. Fixes to YML001 can also add High findings, and
body-less explicit entry points or unrecognized task versions now exit 2.

### Added

- [DESIGN.md](DESIGN.md): problem, goals, non-goals and the key design decisions with their
  trade-offs. README links it with the other documents and summarizes the real-world study.
- YML010 (High): an inline script runs Aider, Claude Code, Codex, Copilot CLI, Cursor CLI,
  Gemini CLI, Grok Build or OpenCode without a terminal and with access to pipeline
  credentials. The rule checks for `$(System.AccessToken)` in the step's `env:` (directly
  or through variables), an earlier checkout with `persistCredentials: true` in the same
  job, or an `AzureCLI` or `AzurePowerShell` task's service connection sign-in. It also
  recognizes prompts on standard input for Copilot CLI and Gemini CLI, and quoted
  positional prompts containing a space for Gemini CLI. Whoever writes the text the
  agent reads can steer it into using those credentials.

### Fixed

- An explicit entry point without `extends`, `stages`, `jobs` or `steps` (for example a
  variables-only file) is now `NotEvaluated` (exit 2) instead of fully evaluated and clean.
- Two of `--output`, `--json`, `--sarif`, `--facts` and `--baseline-out` naming the same
  file now fail with exit 3 before anything is written; previously the last one silently
  replaced the others.
- `--baseline` now rejects missing or null `suppressed` flags, null severities, duplicate
  JSON keys or fingerprints, and trailing data (exit 3). Older baselines without `severity`
  remain valid.
- `PowerShellOnTargetMachines@3` now checks `NewPsSessionOptionArguments` for injection
  and token exposure regardless of the script mode.
- Pipeline resource branches and requesters declared in `extends` templates are now
  tracked for each pipeline that extends them.
- `task.setvariable` now handles spaces and case in boolean values and keeps both possible
  variable names when `isOutput` is uncertain. `build.updatebuildnumber` now propagates
  untrusted values to later steps of the same job.
- Pinning a full task version such as `SSH@0.284.0` no longer hides findings. Unrecognized
  versions and GUIDs with `args` or `commands` now report a coverage gap.
- An empty `--root` or `entryPoints: []` now fails with exit 3. Omit these options to
  scan the current directory or discover pipelines, respectively.
- The Linux CI example now stops before extraction on checksum failure, runs from a
  fresh agent temp directory and scans the complete list in the trusted config.

## [0.9.0] - 2026-12-19

The updated facts schema still accepts v0.8.0 files. External validators using the v0.8.0
JSON schema reject the new fields `yamlBoundVariablesInCodeSinks` and `mappedRepositories`.
Update those validators to the new `docs/schema/facts.schema.json` before sending new facts.

### Added

- `scan --entry-points FILE` accepts a JSON array of definition paths for one checkout.
  A pipeline also used as a template is scanned independently. Discovery remains the default.
- Facts (still schema 1) identify script variables defined in YAML at every use, including
  arguments in other jobs. `--repository-revision ALIAS=SHA` records the declared commit
  of a mapped template checkout; an unknown commit stays null.

### Fixed

- Facts no longer claim a complete list of external script inputs when a variable is
  defined only in branches or loops that may be skipped.
- A dynamic run number passed through `BUILD_BUILDNUMBER` and `task.setvariable` to a
  script now leaves YML001 coverage Partial instead of reporting a clean scan.
- YML008 ignores simple pipes where `curl -o file` saves the download or the interpreter
  reads from `/dev/null` instead of the pipe.
- SARIF results carry the score of the individual finding, including Medium argv findings.
  Rules with mixed severities no longer advertise a single conflicting score.

## [0.8.0] - 2026-12-18

The facts schema is still 1. Regenerate baselines with `--baseline-out` to record severity:
until then a finding whose severity rises is still accepted. adoscope reads the new facts flag
to tell a complete list of variables without a definition from one a variable group may hide.

### Added

- Facts include `undefinedVariablesInCodeSinksComplete` per pipeline (still schema 1).
  A variable group, matrix or computed variable name can hide the source of a script input
  even when the scan is fully evaluated. Known names are kept; rule coverage is unchanged.

### Fixed

- When two pipelines use the same template arguments differently, the facts count a code
  sink only for pipelines that pass those arguments to a shell or interpreter.
- Baselines now record severity. A finding that rises in severity counts as new and can
  fail the build again. Older baselines without severity still accept it as before.

## [0.7.0] - 2026-12-14

The facts schema is still 1. Expect many entry points to turn from `Evaluated` to `Partial`
against an existing baseline: pipelines extending a template that itself extends another
(often a template in another repository, such as the 1ES Pipeline Templates) were read as
clean without being modeled. Defaults that no execution can use are no longer findings.

### Added

- The JSON report locates coverage gaps: each entry point and rule has `gaps`, a list of
  `{reason, file, line, column}` naming where each reason arises (the computed key, the
  `template:` reference, the sink or value a rule could not decide). `reasons` is unchanged;
  `schemaVersion` stays 1. The console shows up to three locations per Partial entry point or
  rule.

### Changed

- `${{ each v in parameters.x }}: ${{ v.key }}: ${{ v.value }}` inside a pipeline, stage, job,
  step, `inputs:`, `variables:` or template arguments (also filtered by an `${{ if }}` on
  `v.key`, the vscode step form) merges the literal mapping x holds instead of being
  `DynamicStructure`: entry points that copy job properties or a whole step from a parameter
  can now be `Evaluated`, and findings in copied values are located at the caller's binding.
  A copied key also written in the mapping keeps both values (the copied one conditional on
  the `each` key); a list item that is only a copy is named `each#<n>`; a copy that supplies
  `template`, `deployment`, `extends`, `parameters` or a root key read as written
  (`trigger`, `resources`, ...) is `DynamicStructure` at the copied key. An unbound or
  non-literal x is still `DynamicStructure`.
- `${{ each parameter in parameters }}: ${{ parameter.key }}: ${{ parameter.value }}` among
  template arguments (a template forwarding all of its own parameters, as .NET Arcade
  `eng/common` does) now binds the callee exactly as `name: ${{ parameters.name }}` written for
  every parameter the template has instead of being `DynamicStructure`: such entry points can
  be `Evaluated`, and findings in forwarded values keep their location at the original
  binding. An `${{ if }}` filter built from `eq`, `ne`, `and`, `or`, `not`, `in`, `notIn` over
  `parameter.key` drops the names it rejects; any other filter on `parameter.key` forwards every
  name as a conditional alternative. The same `each` anywhere else is still `DynamicStructure`.
- Templates without parameter declarations, or with the legacy mapping form, receive every
  argument the caller passes: values passed to such a template were ignored, so a finding in
  them could be missed. Parameter names are compared ignoring case (`parameters.Script` reads
  a parameter declared `script`), as Azure Pipelines does.
- Discovery no longer takes another tool's YAML for a pipeline when its only pipeline key is a
  scalar `extends` (Vale `extends: existence`, yamllint `extends: default`, warp configs):
  Azure Pipelines requires a mapping there, so these files stop being `Partial` entry points.
  An `extends: ${{ ... }}` expression still makes a file an entry point.

### Fixed

- An extends template whose root has its own `extends:` (azure-sdk archetypes extending
  `1es-redirect.yml`, dotnet/runtime `templateDispatch.yml`) is now followed: the template it
  extends was ignored, so such entry points could be `Evaluated` with findings missing. Each
  level binds its own arguments; the variables of a template reached through an inner
  `extends` are a level of their own (a redefinition there changes neither a body kept next to
  that `extends` nor an outer level's `${{ variables.X }}`; the entry file and the first
  extends template share one level, as before; `yamlVariables` lists every level's). A pool
  next to the inner `extends` applies, and cycles and limits are checked as for any
  inclusion. An `extends` under a root `${{ if }}` or `${{ insert }}` (entry file or template)
  and `stages`, `jobs` or `steps` next to an `extends` are `DynamicStructure` at their key
  instead of silently ignored, followed or taken as run; an inserted `extends` never replaces
  the written one.
- A template parameter written in every branch of an `${{ if }}`/`${{ elseif }}`/`${{ else }}`
  chain of template arguments (or around the item's `parameters:`) no longer takes its default
  as a possible value: an untrusted default that can never be used is no longer reported
  (since 0.6.0), and an undeclared argument of an open-bag template is no longer treated as
  possibly absent. This is a syntactic proof: a chain without `${{ else }}`, a plain key
  between its branches, a branch that is null, an expression or does not write the name, or a
  name supplied in a branch only by `${{ insert }}`, an `${{ each }}` copy or forwarding keeps
  the default possible. The other values keep their order, so existing findings keep their
  occurrences and fingerprints.
- A literal `${{ insert }}` beside `template:` (a template item, `extends`, a variables
  template) holding `parameters:` now passes those arguments: they were ignored and the
  parameters' defaults used instead, so a finding in them was missed or one reported in a
  default the caller overrides. An argument inserted unconditionally and also written directly
  in the item keeps the direct value, and the insert is `DynamicStructure` at its key (one
  under `${{ if }}` stays an alternative, as before). An `${{ insert }}` of an
  expression there, or another item-level key that cannot be read, is `DynamicStructure` at
  that key: the run is `Partial` and the defaults stay possible.

## [0.6.0] - 2026-12-13

Read together with adoscope v0.12.0, which will use `undefinedVariablesInCodeSinks`. The facts
schema is still 1.

Expect new YML001 findings and new Partial results against an existing baseline, and two new
rules.

### Added

- YML008 (Medium): a script downloaded and piped into an interpreter (`curl … | bash`,
  `iwr … | iex`, `iex` of `DownloadString`, `bash <(curl …)`) runs whatever the server returns.
- YML009 (Medium): `$(System.AccessToken)` written into script text or arguments, directly,
  through variables or at compile time, puts the job token in the generated script or the
  process arguments; map it through `env:`.
- YML001 follows variables set at runtime with `##vso[task.setvariable]` to the later steps of
  the same job (also `isOutput`, from an environment variable or an `env:` mapping, and YAML
  variables that read them), honoring `settableVariables` and `enabled: false`. A command
  only adds possibilities: a later safe value never clears an earlier one. A value it cannot
  classify makes the later read `DynamicValue` instead of clean; facts coverage reports it the
  same way.
- YML001 derived sources (runtime only): the branch and requester of each pipeline resource
  (`resources.pipeline.<alias>.sourceBranch`, `.requestedFor`), and `Build.BuildNumber` when the
  run number format includes the branch, also through a compile-time variable.
- YML001 and facts read `$(${{ parameters.x }})`: the bound name is the macro, with its own
  Key so existing fingerprints do not move; every `values:` choice of a runtime parameter is
  followed, and an unbound or free parameter is `DynamicValue`.
- A `${{ parameters.x }}` inserted into a sink from a runtime parameter of the entry file is read
  in every one of its `values:`, not only the default: whoever queues the run picks it.
  Template arguments passed under `${{ if }}` keys are followed too.
- Facts (still schema 1, an addition): `undefinedVariablesInCodeSinks` lists the names a code
  sink reads that no YAML definition visible from the step gives, in steps whose variable
  scopes are fully known (no variable group, matrix or unread template), so adoscope can tell a
  queue-time value from a stage or job definition.

## [0.5.0] - 2026-12-12

Read together with adoscope v0.11.0, which uses `yamlVariables`. The facts schema is still 1.

Expect new YML001 findings, new entry points and coverage gaps against an existing baseline:
they are risks earlier versions missed. Two High findings on compile-time expressions
disappear: they were false.

### Security

- Discovery could be steered by the tree being scanned: a file naming a pipeline where Azure
  Pipelines never expands it (a `variables:` list of a non-pipeline file, a parameter default,
  a pipeline included as a variables template) made adotaint treat that pipeline as a
  template and skip it, so a pull request could add an injection and a two-line decoy and
  pass with exit 0. Discovery now models every pipeline-shaped file and drops one only when a
  fully modeled entry point expanded it; including a pipeline as a variables template is
  `DynamicStructure`. For a pull request gate, name the entry points in a trusted config
  (README).

### Added

- Facts (still schema 1, an addition): `yamlVariables` lists the variables the YAML defines
  at pipeline level outside conditional branches, which cannot be overridden at queue time,
  so adoscope can tell them from queue-time variables.
- Sinks: `SSH@0` (`commands`, `inline`, `args`) and `PowerShellOnTargetMachines@3`
  (`InlineScript`, `ScriptArguments`). A task outside the table with a reference in an input
  named like code (`script`, `inlineScript`, `inline`, `commands`) is `UnmodeledTask`, a new
  reason code, instead of clean.

### Fixed

- An expression where a mapping must be (`inputs: ${{ parameters.x }}`,
  `variables: ${{ parameters.vars }}`, template `parameters: ${{ parameters.all }}`) was
  skipped and read as clean, and the template's defaults were bound as known values; it is
  now `DynamicStructure`.
- A `${{ parameters.x }}` forwarded through more than 16 templates read as unbound (clean); it
  is now `PropagationDepth`, and the 16th forward is followed.
- Facts could say `persistCredentials: false` for an entry point the facts themselves made
  `Partial`; `false` now needs the final coverage to be `Evaluated`.
- `${{ variables['System.PullRequest.SourceBranch'] }}`,
  `System.PullRequest.SourceRepositoryUri` and `Build.SourceVersionMessage` at compile time
  are no longer findings: Microsoft documents them as not available in templates.
- `untrustedVariables` and the macro recognizer accept `-` in names, as the agent does, so a
  resource alias such as `resources.pipeline.up-stream.sourceBranch` can be listed.
- A template that looks like a pipeline and is only included by entry points that are not
  fully modeled is now an entry point of its own (a partial traversal never proves it
  redundant).

### Documentation

- SPEC §7.3: variables set at runtime with `##vso[task.setvariable]` are not followed (v1
  limitation).

## [0.4.0] - 2026-12-10

Read together with adoscope v0.10.0. The facts schema is unchanged (schema 1).

Expect new YML001 findings and coverage gaps against an existing baseline: they are risks
earlier versions missed. Some High findings on runtime expressions disappear: they were false.

### Fixed

- A deployment `strategy`, strategy, hook or `on:` taken from an expression
  (`strategy: ${{ parameters.lifecycle }}`) was skipped and the run read as fully evaluated;
  it is now `DynamicStructure`.
- A task mode set only under `${{ if }}` (Bash@3 `targetType: inline` in one branch) hid the
  default mode's sinks, such as filePath `arguments`. Every possible literal mode, the
  default included, now keeps its sinks; differing literal branches no longer make the rule
  Partial.
- A task named by an expression (`task: ${{ parameters.task }}`) with sink-like inputs was
  skipped silently; it is now `DynamicValue`.
- A `template:` key in a list of another tool's YAML file still hid the pipeline it named
  from discovery; inclusions now count only below the top-level keys of a pipeline or
  template.
- Runtime expressions: `iif` carried the variables of its condition and quoted text was read
  as a variable reference, so `iif(startsWith(variables['Build.SourceBranch'], ...),
  'Release', 'Debug')` was a High finding. Only text that can reach the result counts now.
- `BUILD_REPOSITORY_ID` and `BUILD_SOURCEVERSION` labeled self's facts when a resource
  repository triggered the run (they describe that repository); the defaults now also
  require the checkout's commit to be `BUILD_SOURCEVERSION`.
- Facts: a pool and steps chosen together by `${{ if }}`/`${{ else }}` in one job counted as
  one job, so a self-hosted pool of one branch showed the other branch's persisted
  credentials; each branch is now a job of its own.

## [0.3.0] - 2026-12-10

Read together with adoscope v0.10.0, which uses the new facts. Findings, fingerprints and
exit codes are those of v0.2.0.

### Added

- Facts (still schema 1, additions only): `variablesInCodeSinks` and
  `untrustedCodeSinkFindings` count only sinks a shell or interpreter parses, so adoscope can
  tell code injection from arguments passed as argv; each pool's `persistCredentials` says
  whether a job running on that pool persists checkout credentials, instead of the
  pipeline-wide value alone. adoscope versions that predate them ignore them; the v0.2.0
  JSON schema (`additionalProperties: false`) rejects them.

## [0.2.0] - 2026-12-09

Expect new YML001 findings and coverage gaps against an existing baseline: they are risks
v0.1.0 missed.

### Fixed

- A variable whose value is a runtime expression with a function, such as
  `$[ replace(variables['Build.SourceBranch'], 'refs/heads/', '') ]`, was read as safe and the
  run as fully evaluated. Text functions now carry the variables they read (a finding);
  boolean and number functions (`eq`, `counter`, ...) are safe; anything else (an output
  variable of another job) is `DynamicValue`.
- A source reached through two or more variables was found and then dropped
  (`PropagationDepth`); it is now a finding, up to 16 variables.
- In Azure Pipelines, a checkout scanned with `--root` other than the pipeline's own took the
  `BUILD_REPOSITORY_ID` and `BUILD_SOURCEVERSION` of the self (or triggering) repository, so
  adoscope could join its facts to another repository's pipelines. The defaults now apply
  only when the root is `BUILD_REPOSITORY_LOCALPATH`; pass `--repository-id` and
  `--revision` for other checkouts.
- Facts listed a pool of the pipeline, a stage or a deployment job that every job below
  overrides, so adoscope AGT005 reported a self-hosted pool no job runs on. Only pools jobs
  run on are listed.
- A `template:` key of another tool's YAML file hid the pipeline it named from discovery;
  only inclusions where Azure Pipelines reads them count.
- An unknown deployment strategy key reached the structural path of findings; it is now
  `DynamicStructure` and never written.
- Arguments of PythonScript@0 and of AzureCLI with `scriptType: bash` are passed as argv
  without a shell; findings no longer call them shell-parsed.

## [0.1.0] - 2026-12-08

First release.

### Added

- Reports: console (default; grouped by severity and rule, coverage gaps, suppressions to
  review, summary with the exit reason; colors only on a terminal and never with `NO_COLOR`),
  JSON (`--format json`, `--json FILE`, schema in `docs/schema/report.schema.json`) and SARIF
  2.1.0 (`--format sarif`, `--sarif FILE`) for GitHub code scanning and GitHub Advanced
  Security for Azure DevOps. `--output FILE` writes the `--format` report to a file.
- Baselines: `--baseline-out` writes one, `--baseline` accepts its findings as known debt.
  A finding that disappears is Resolved only when the run could have seen it, otherwise
  Unverified; a baseline of another repository is an error; `baselineExpires` ends it.
- Suppressions by fingerprint in the config, with a reason and an expiry date; each is
  reported as Active, Expired or Unmatched.
- Release pipeline: archives for Linux, macOS and Windows on amd64 and arm64, checksums, a
  CycloneDX SBOM and build provenance attestations; OpenSSF Scorecard.
- Build specification (`SPEC.md`) and hand-written golden test corpus (`testdata/cases`).
- Rule catalog for YML001 and YML002 (metadata, parameters, validation), `adotaint rules`
  (text, JSON, Markdown) and generated `docs/rules.md`.
- Strict config file: one document, no anchors, aliases, merge keys or duplicate keys;
  unknown keys, rules and parameters are errors.
- Engine contracts: rule status aggregation, finding completion, occurrence and
  fingerprint, exit codes; deterministic JSON report; log-safe text.
- `adotaint scan`: discovers pipelines (or takes explicit entry points; files that include
  each other in a cycle stay entry points), expands templates from the same repository with
  every conditional branch, resolves variables per scope and inclusion context, and reports
  YML001 (untrusted predefined variables expanded into inline scripts or shell-parsed
  arguments, through task modes and defaults) and YML002 (checkout with persistCredentials,
  unless every branch of the checkout is `none`). Steps, jobs, stages, strategies and
  deployment hooks under `${{ if }}` / `${{ else }}` keys are analyzed with their conditional
  and a branch segment in their structural path. Conditional keys inside steps and task
  inputs, template parameters and compile-time variables inserted into scripts, forwarded
  step lists, `each` over step lists and fully qualified task names are followed; what
  cannot be followed makes the rule Partial.
- Variable propagation: every value of a variable (also one set in a conditional branch or
  a list item's conditional `value:`) is followed breadth first, up to 16 hops (beyond:
  `PropagationDepth`); `${{ variables.X }}` is read in the scope that declares the variable,
  other template expressions are `DynamicValue`.
- `--facts FILE`: pipeline facts for adoscope (triggers, pools, deployment environments,
  persisted credentials, variables reaching scripts, untrusted-input findings, repository
  resources and their ref kinds), schema in `docs/schema/facts.schema.json`.
- `--repository ALIAS=DIR`: templates referenced as `path@ALIAS` are read from a local
  checkout of that repository (confined like the scanned one, one byte budget for the run)
  instead of being reported as external; their findings are named `ALIAS:path`. Report
  scopes list the mapped aliases.
- Confined reading: paths cleaned and checked before any I/O, no links or junctions, exact
  file-name case, size, node, file, inclusion and nesting limits; anything not analyzed makes
  the affected rules Partial or NotEvaluated, never clean.
