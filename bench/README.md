# Comparison with poutine and pipeline-check

`compare.py` runs adotaint, [poutine](https://github.com/boostsecurityio/poutine) and
[pipeline-check](https://github.com/dmartinochoa/pipeline-check) on three corpora, each with
the ground truth of its own authors, and counts per entry point and category whether each
tool reports it. Results below: 2026-12-13, adotaint v0.6.0 (`ae25299`), poutine v1.1.6,
pipeline-check 1.19.0, all with default settings.

| Category | adotaint | poutine | pipeline-check |
|---|---|---|---|
| injection (untrusted value in a script) | YML001 | `injection` | ADO-002 |
| persistCredentials | YML002 | none | ADO-032 |
| script piped into a shell | YML008 | `unverified_script_exec` | ADO-016 |
| `$(System.AccessToken)` in script text | YML009 | none | none |

How to read it:

- **adotaint's own corpus is not neutral.** It is adotaint's specification: adotaint passes it
  by construction (its golden tests). It shows what the others miss on the cases adotaint
  was designed for, not adotaint's accuracy. The two other corpora are the others' own
  fixtures, where adotaint is the outsider.
- Each tool is given every entry point explicitly. poutine only reads files named
  `*azure-pipelines*.yml`, so each entry point is also copied under that name; findings in
  other files do not count. pipeline-check reports per file, not per line, so the unit is the
  entry point, never the line.
- A negative counts only where adotaint's coverage is complete (entry point and rule
  Evaluated). Where adotaint is Partial it does not claim the pipeline is safe, so a report
  there is "unscored", neither right nor wrong. Inputs Azure DevOps itself rejects
  (duplicate keys, anchors, several documents) are not scored.
- Categories without a rule in a tool are "no rule", not misses.
- Not measured: real-world precision on public repositories (needs manual adjudication),
  speed, and rules outside these four categories (pinning, secrets in variables, SBOM, ...),
  where pipeline-check covers far more ground than adotaint.

Reproduce:

```
go install github.com/boostsecurityio/poutine@v1.1.6
pip install pipeline-check==1.19.0
git clone --depth 1 --branch v1.1.6 https://github.com/boostsecurityio/poutine.git poutine-src
git clone --depth 1 --branch v1.19.0 https://github.com/dmartinochoa/pipeline-check.git pc-src
python bench/compare.py --adotaint adotaint --poutine poutine --pipeline-check pipeline_check \
  --poutine-src poutine-src --pipeline-check-src pc-src --out results.md
```

## adotaint golden cases

| Category | Positive | Negative | Unscored | adotaint TP | adotaint FP | poutine TP | poutine FP | pipeline-check TP | pipeline-check FP |
|---|---|---|---|---|---|---|---|---|---|
| injection | 57 | 10 | 28 | 57/57 | 0/10 | 14/57 | 0/10 | 22/57 | 0/10 |
| persistCredentials | 11 | 47 | 37 | 11/11 | 0/47 | no rule |  | 5/11 | 0/47 |
| pipeToShell | 2 | 46 | 47 | 2/2 | 0/46 | 2/2 | 0/46 | 2/2 | 0/46 |
| tokenInScript | 3 | 40 | 52 | 3/3 | 0/40 | no rule |  | no rule |  |

Units a tool got wrong:

| Case | Entry point | Category | Truth | Wrong |
|---|---|---|---|---|
| _engine/41-pipeline-facts | chain.yml | injection | positive | poutine, pipeline-check |
| _engine/42-mapped-repository | azure-pipelines.yml | injection | positive | poutine, pipeline-check |
| _engine/43-review-regressions | jobs-conditional.yml | injection | positive | poutine, pipeline-check |
| _engine/43-review-regressions | jobs-conditional.yml | persistCredentials | positive | pipeline-check |
| _engine/43-review-regressions | vars.yml | injection | positive | poutine, pipeline-check |
| _engine/44-second-review | body-branches.yml | injection | positive | poutine, pipeline-check |
| _engine/44-second-review | body-branches.yml | persistCredentials | positive | pipeline-check |
| _engine/44-second-review | checkout-branches.yml | persistCredentials | positive | pipeline-check |
| _engine/44-second-review | hooks.yml | injection | positive | poutine, pipeline-check |
| _engine/44-second-review | scopes.yml | injection | positive | poutine, pipeline-check |
| _engine/44-second-review | variables.yml | injection | positive | poutine |
| _engine/45-phase-a | chain16.yml | injection | positive | poutine, pipeline-check |
| _engine/45-phase-a | python.yml | injection | positive | poutine, pipeline-check |
| _engine/45-phase-a | runtime.yml | injection | positive | poutine, pipeline-check |
| _engine/45-phase-a | strategy.yml | injection | positive | poutine |
| _engine/46-counter-review | bash-mode.yml | injection | positive | poutine, pipeline-check |
| _engine/46-counter-review | branch-pools.yml | persistCredentials | positive | pipeline-check |
| _engine/46-counter-review | runtime.yml | injection | positive | poutine, pipeline-check |
| _engine/48-fifth-review | remote-shells.yml | injection | positive | poutine, pipeline-check |
| YML001/05-variable-name-is-case-insensitive | azure-pipelines.yml | injection | positive | poutine |
| YML001/06-bash-task-inline | azure-pipelines.yml | injection | positive | poutine |
| YML001/07-bash-task-default-file-path | azure-pipelines.yml | injection | positive | poutine |
| YML001/08-one-hop-through-variable | azure-pipelines.yml | injection | positive | poutine |
| YML001/09-two-hops-is-followed | azure-pipelines.yml | injection | positive | poutine, pipeline-check |
| YML001/10-step-template-same-repo | azure-pipelines.yml | injection | positive | poutine, pipeline-check |
| YML001/11-template-shared-by-two-pipelines | pipelines/ci.yml | injection | positive | poutine, pipeline-check |
| YML001/11-template-shared-by-two-pipelines | pipelines/pr.yml | injection | positive | poutine, pipeline-check |
| YML001/12-inside-conditional | azure-pipelines.yml | injection | positive | poutine, pipeline-check |
| YML001/14-deployment-job-hook | azure-pipelines.yml | injection | positive | poutine |
| YML001/15-task-inputs-case-and-aliases | azure-pipelines.yml | injection | positive | poutine, pipeline-check |
| YML001/24-template-callers-safe-and-unsafe | a.yml | injection | positive | poutine, pipeline-check |
| YML001/28-variable-template-runtime-expression | azure-pipelines.yml | injection | positive | poutine, pipeline-check |
| YML001/29-extends-step-list | azure-pipelines.yml | injection | positive | poutine, pipeline-check |
| YML001/29-extends-step-list | azure-pipelines.yml | persistCredentials | positive | pipeline-check |
| YML001/30-folded-scalar-two-macros | ci.yml | injection | positive | poutine, pipeline-check |
| YML001/30-folded-scalar-two-macros | pr.yml | injection | positive | poutine, pipeline-check |
| YML001/34-parameter-into-script | a.yml | injection | positive | poutine, pipeline-check |
| YML001/35-compile-time-predefined-variable | azure-pipelines.yml | injection | positive | poutine, pipeline-check |
| YML001/36-conditional-inputs-and-checkout | azure-pipelines.yml | injection | positive | poutine, pipeline-check |
| YML001/36-conditional-inputs-and-checkout | azure-pipelines.yml | persistCredentials | positive | pipeline-check |
| YML001/37-qualified-task-and-guid | azure-pipelines.yml | injection | positive | poutine |
| YML001/38-forwarded-step-list-and-each | a.yml | injection | positive | poutine, pipeline-check |
| YML001/39-azurecli-dynamic-script-type | azure-pipelines.yml | injection | positive | poutine, pipeline-check |
| YML001/41-indirect-macro | azure-pipelines.yml | injection | positive | poutine, pipeline-check |
| YML001/43-derived-sources | azure-pipelines.yml | injection | positive | poutine, pipeline-check |
| YML001/44-runtime-variables-review | azure-pipelines.yml | injection | positive | poutine, pipeline-check |
| YML001/45-indirect-runtime-parameter | azure-pipelines.yml | injection | positive | poutine, pipeline-check |
| YML001/46-conditional-template-arguments | azure-pipelines.yml | injection | positive | poutine, pipeline-check |
| YML009/02-compile-time | azure-pipelines.yml | injection | positive | poutine, pipeline-check |

## pipeline-check fixtures

| Category | Positive | Negative | Unscored | adotaint TP | adotaint FP | poutine TP | poutine FP | pipeline-check TP | pipeline-check FP |
|---|---|---|---|---|---|---|---|---|---|
| injection | 1 | 1 | 0 | 1/1 | 0/1 | 1/1 | 0/1 | 1/1 | 0/1 |
| persistCredentials | 1 | 1 | 0 | 1/1 | 0/1 | no rule |  | 1/1 | 0/1 |
| pipeToShell | 1 | 1 | 0 | 1/1 | 0/1 | 1/1 | 0/1 | 1/1 | 0/1 |

Units a tool got wrong:

None.

## poutine fixtures

| Category | Positive | Negative | Unscored | adotaint TP | adotaint FP | poutine TP | poutine FP | pipeline-check TP | pipeline-check FP |
|---|---|---|---|---|---|---|---|---|---|
| injection | 1 | 4 | 0 | 1/1 | 0/4 | 1/1 | 0/4 | 1/1 | 0/4 |
| pipeToShell | 1 | 4 | 0 | 1/1 | 0/4 | 1/1 | 0/4 | 0/1 | 0/4 |

Units a tool got wrong:

| Case | Entry point | Category | Truth | Wrong |
|---|---|---|---|---|
| azure-pipelines-1.yml | azure-pipelines.yml | pipeToShell | positive | pipeline-check |

# Real-world study

`realworld.py` clones the YAML files of each repository in `realworld-repos.txt` at the
commit pinned there (raw results are not committed: reports from real repositories never are), runs adotaint in discovery mode,
then poutine and pipeline-check on the first 15 discovered entry points of each repository,
given explicitly as above. Run on 2026-12-13 with the versions above.

Sample: a convenience sample, not a random one. 20 large open-source projects known to use
Azure Pipelines (Microsoft, .NET, Azure SDKs, scientific Python) and the 60 most-starred
repositories with the GitHub topic `azure-pipelines` pushed since 2024. 54 of the 80 have at
least one pipeline.

## Coverage: how often adotaint says Partial

2420 discovered entry points: 1417 Evaluated, 1001 Partial, 2 NotEvaluated. Partial is
concentrated (Azure SDK for JS 255, dotnet/runtime 203, then 83 and below). Discovery also
keeps templates that only other repositories include, whose parameters are unknown by
design. Among entry points with a top-level `trigger`, `pr`, `schedules`, `resources` or
`extends` (pipelines, not templates), 562 of 1610 (35%) are Partial.

| Partial reason | Entry points |
|---|---|
| DynamicStructure | 724 |
| UnresolvedTemplatePath | 202 |
| ExternalTemplate | 98 |
| TemplateNotFound | 15 |
| DuplicateKey | 12 |
| PathOutsideRoot | 10 |
| UnsupportedYaml | 2 |
| LimitInclusions | 1 |

The report named the reason, not where it came from, so the constructs behind them were first
estimated from the entry point files:

- `${{ each p in parameters.x }}: ${{ p.key }}: ${{ p.value }}` (copying a mapping parameter
  into a job, the .NET Arcade and 1ES idiom) appeared in 36% of DynamicStructure entry point
  files and 2% of Evaluated ones. Reproduced: with a literal binding it is DynamicStructure.
  The located gaps (below) showed that it was rarely the cause of their gap.
- `template: ${{ parameters.x }}`: 49 of the 69 expression template paths in
  UnresolvedTemplatePath files. Reproduced: a path bound to a literal is still unresolved,
  and the findings of the template it names are missed.

## After located gaps, each-copy and the discovery fix (0.7.0)

With `gaps` in the report (file, line, column of every gap), each gap was classified by the
construct on its line. The largest group was not a construct at all: 331 discovered "entry
points" were other tools' YAML whose only pipeline key is a scalar `extends` (Vale styles,
yamllint, Azure SDK warp configs), which Azure Pipelines rejects. Discovery now skips them.
The each-copy idiom is expanded when the parameter holds literal mappings.

Same 80 repositories and commits: 2087 entry points, 1417 Evaluated, 668 Partial (32%, was
41%), 2 NotEvaluated. The 333 entry points that disappeared are those 331 files and 2
templates now expanded by a pipeline that became Evaluated. No finding of the compared entry
points changed.

| Gap reason | Construct at the gap | Distinct places | Entry points affected |
|---|---|---|---|
| DynamicStructure | value from an expression (`${{ v.key }}: ${{ v.value }}` and similar) | 252 | 302 |
| DynamicStructure | other | 109 | 248 |
| UnresolvedTemplatePath | template path from an expression | 61 | 202 |
| ExternalTemplate | template of another repository | 95 | 98 |
| DynamicStructure | `each` of another shape | 7 | 36 |

Next candidates by entry points affected: `${{ each parameter in parameters }}:
${{ parameter.key }}: ${{ parameter.value }}` (a template forwarding all its own parameters to
another, 230 of the 252 places, .NET Arcade `eng/common`), then template paths from a
parameter bound to a literal.

## After parameter forwarding and open parameter bags (0.7.0)

`${{ each parameter in parameters }}` among template arguments is now modeled as explicit
forwarding, templates without declarations (most Arcade wrappers) receive every argument, and
parameter names are case-insensitive. Same 80 repositories and commits: 2040 entry points,
1467 Evaluated, 571 Partial (28%, was 32%), 2 NotEvaluated. `diffruns.py` against the previous
build: no finding lost, no entry point worse, 47 templates dropped from discovery because a
now-Evaluated pipeline expands them (none had a finding of its own). Remaining largest causes:
template paths from an expression (202 entry points) and other DynamicStructure shapes (248).

## After nested extends (0.7.0)

An extends template's own `extends:` is now followed; before, it was ignored and the entry
point could be Evaluated with nothing modeled. Same 80 repositories and commits: 2057 entry
points, 704 Evaluated, 1351 Partial (66%, was 28%), 2 NotEvaluated. `diffruns.py` against the
previous build: no finding lost or gained in the repositories, 763 entry points Evaluated to
Partial, 17 templates back in discovery. 754 of the 763 are azure-sdk-for-js and -python
pipelines whose archetype extends `1es-redirect.yml`, which picks a 1ES Pipeline Template in
another repository: these were false cleans. Template paths from an expression, tried on a
branch, removed that gap from about 120 entry points but changed no finding and one entry
point status, so they are not in this release.

## Diffing two builds

`diffruns.py --old A --new B --work DIR [--repos realworld-repos.txt] [--golden testdata/cases]`
scans every repository of the study (checkouts under `DIR`, cloned as above when missing) in
discovery mode and every golden case with its args, once per build, and prints the findings
lost (by fingerprint: regression candidates) and gained, the entry points whose status got
worse, disappeared or appeared, and status and Partial-reason counts old vs new. Only paths,
positions, rule ids, keys, structural paths and reason codes are printed. Exit code 1 when a
finding was lost or an entry point got worse or disappeared (expected when discovery
legitimately drops files; read the list).

From 0.6.0 to the build above: no finding lost, 3 gained (golden each-copy cases), 342 entry
points disappeared (the scalar-extends files, the 2 vscode templates and the golden each-copy
templates now expanded), none worse, 7 better.


## Findings and disagreements

358 entry points compared (at most 15 per repository).

| Category | adotaint | poutine | pipeline-check | Units where they disagree |
|---|---|---|---|---|
| injection | 6 | 2 | 17 | 19 |
| persistCredentials | 15 | no rule | 8 | 7 |
| pipeToShell | 5 | 0 | 2 | 6 |
| tokenInScript | 15 | no rule | no rule | 0 |

Every disagreement was checked by hand at the reported line:

- **Injection, adotaint only (4):** all true matches of the rule: a branch name in a PowerShell
  string, in a template's docker command and in task arguments, and a PR source branch through
  `setvariable` in a template. True means the value reaches the script; whether it can be
  exploited there (who can push a branch, what the job can do) was not tested. Projects with
  findings are not named here.
- **Injection, pipeline-check only (15):** one false positive (`$(Build.SourceVersion)`, a
  commit SHA, which pipeline-check counts as untrusted with pull request ids and numbers).
  The other 14 are its second check: a free-form `string` template or runtime parameter
  spliced into a script. No predefined untrusted value is involved, so it is not YML001.
  In v0.6.0–v0.11.0 YML001 checked the known text (defaults and `values:`) for predefined
  variables, not the free text chosen at queue time. An entry parameter without a default
  or `values:` contributed no text to that check. Splicing it into a script could scan
  clean. YML003 now reports free-form entry strings, including through templates. The
  numbers above are from the original comparison.
- **persistCredentials, adotaint only (7):** all true, in templates that
  pipeline-check does not follow.
- **pipeToShell (6):** adotaint only, 3 true (`bash -c "$(curl …)"` in a shared
  template) and 1 debatable (`curl … | sh` inside an exported string that cibuildwheel runs
  later). adotaint and pipeline-check, 1 true (poutine misses `| sudo bash`).
  pipeline-check only, 1 on a CircleCI orb file that adotaint discovers as a Partial entry
  point: neither is an Azure pipeline finding, and the file should not have been discovered.
- adotaint's positives without a competitor rule (tokenInScript, and the injections and
  pipeToShell findings the others also report) were checked too: all match the rule.

## YML010 (0.10.0)

Same 80 repositories and pinned commits (`realworld-repos.txt`), YAML-only clones as above.
adotaint built from tag v0.10.0, run in discovery mode on 2026-12-21. Raw results are not
committed.

53 of the 80 repositories have at least one discovered entry point (54 in the first run
above). Of 2057 entry points, 704 were Evaluated, 1351 Partial and 2 NotEvaluated.

YML010 reported **0 findings**. Per repository, YML010 was Evaluated in 30, Partial in 23
and NotEvaluated in 27 (the 27 with no entry point).

To check for missed agents, every YAML file in the clones was searched for an agent CLI
package name (Claude Code, Codex, Copilot, Gemini CLI, Cursor agent, OpenCode) or a
non-interactive run of `claude`, `codex`, `copilot`, `gemini`, `aider`, `opencode` or
`grok`. The search did not cover the Aider or Grok package names, nor `agent -p` and
`cursor-agent -p` runs. 7 files in 4 repositories matched; all 7 were checked by hand:

| Kind | Files |
|---|---|
| pnpm lockfiles or workspace configuration listing agent CLI packages, in 1 repository | 3 |
| GitHub Actions workflows in 3 repositories | 4 |

The workflows install the Copilot SDK, check the Copilot CLI with `--version` or run
`claude plugin validate`; adotaint does not scan GitHub Actions workflows. None of the
matches is an Azure pipeline step. Scripts called by pipelines were not searched (YAML-only
clones).

On the same clones, v0.9.0 and v0.10.0 gave identical entry point statuses and identical
finding counts for every other rule.

This is a convenience sample, with commits pinned on 2026-12-13. With no positive case in the
corpus, it shows no false positives on pipelines without agents; it says little about
precision on agent-like text and nothing about recall, which rests on the golden cases in
`testdata/cases/YML010`. The detection changes after v0.10.0 and YML011 were not re-measured
on this corpus.

## YML003 (0.12.0)

77 of the 80 repositories at the same pinned commits (without dotnet/runtime and the Azure
SDKs for Python and JS), YAML-only clones, discovery mode, run on 2026-12-22. `diffruns.py`
against v0.11.0: no finding lost, no entry point status changed, and only YML003 findings
gained.

YML003 reported 407 findings in 13 repositories, one per occurrence: 146 are in one of them.
152 reach an entry file with a top-level key such as `trigger`, `pr`, `schedules`,
`resources`, `extends`, `pool` or `name`. The other 255 are only in entry files without one,
mostly templates scanned on their own, where the caller chooses the text. This measures
volume, not precision; the next section has both.

## YML003 (0.13.0)

All 80 repositories at the same pinned commits, YAML-only clones, discovery mode.

**Precision.** The 587 findings of v0.12.0 (one per use, 243 parameters) were classified by
following every caller in the repository, then again by a second reviewer that did not see
the first verdicts. Both reviews were AI-assisted. They agreed on 86% of the parameters, and
never disagreed between "chosen" and "fixed"; the rest was settled by reading the files.

| Who chooses the text | Uses | Share |
|---|---|---|
| Whoever queues the pipeline | 214 | 36% |
| Nobody: every caller in the repository passes fixed text | 230 | 39% |
| Unknown: a template without callers in the repository | 102 | 17% |
| Not decidable | 41 | 7% |

The fixed ones come from templates that discovery scans on their own because adotaint cannot
follow a caller. Naming the real pipelines as entry points avoids them.

**Volume.** v0.13.0 scans the stages, jobs and steps passed to templates that are not read
(8 more uses) and reports one finding per parameter and file: the 595 uses are 274 findings,
none lost. The other rules gained 21 findings that v0.12.0 hid behind `ExternalTemplate`: 16
YML001, 4 YML009 and 1 YML002, in two repositories. No finding was lost and no entry
point changed status.

## YML003 severity (after 0.13.0)

Same repositories and commits. A template whose callers were all followed is now Low instead
of Medium: 46 of the 253 Medium findings, 207 stay Medium. Nothing else changes: same
findings, fingerprints, gaps and statuses. By the classification above (a finding counts as
chosen when any of its uses is):

| Who chooses the text | Medium before | Medium now |
|---|---|---|
| Whoever queues the pipeline | 48 | 48 |
| Nobody: fixed text | 110 | 70 |
| Unknown: no callers in the repository | 67 | 61 |
| Not decidable | 23 | 23 |
| Not classified (new in 0.13.0) | 5 | 5 |

The conditions were refined on these same repositories (a first version lowered two chosen
findings), so the first row is not an independent estimate.

## Matrix, disabled steps and unreadable files (0.14.0)

Same repositories and commits, against the previous build: no finding lost or gained, no rule
newly incomplete. 7 files that have the keys of a pipeline but do not parse, skipped in silence
before, are now `NotEvaluated`. 78 script positions read a name that a matrix adotaint
cannot read may define: they are now a `DynamicValue` gap.

## Can the YML001 findings be exploited? (0.15.0)

Same repositories and commits. The 48 YML001 findings, in 10 repositories, were read one by
one with the triggers of their pipelines. The reading was AI-assisted, without a second
reviewer.

| Who chooses the value | Findings | What it gives them, from the public YAML |
|---|---|---|
| Whoever can create a branch | 40 | Nothing shown: a push normally runs the YAML of the pushed branch |
| The author of a pull request, also from a fork | 6 | Nothing shown: validation normally uses the merged YAML, with the author's changes |
| Whoever the build is requested for | 1 | Not decidable: what the value can contain was not established |
| The branch of the pipeline that starts this one | 1 | Nothing shown: its completion trigger lists five fixed branches; other ways to start it were not checked |

So none was shown to be exploitable by an outsider, and none reads the commit message. This is
not proof that they are safe: permissions, secrets for forks and approvals are not public, and
entry points that are `Partial` may hide more. The matches are correct; how much they matter
depends on the setup ([how to judge](../docs/usage.md#how-serious-is-a-finding)).
