# Using adotaint

## Commands

```
adotaint scan                                   # find the pipelines under the current directory
adotaint scan --root repo azure-pipelines.yml   # name them
adotaint scan --root repo --entry-points definitions.json   # name them in a JSON array of paths
adotaint scan --sarif adotaint.sarif --json adotaint.json   # console plus files
adotaint scan --format sarif --output adotaint.sarif        # only SARIF
adotaint scan --fail-on Medium
adotaint scan --repository shared=../shared     # read templates referenced as path@shared
adotaint rules --config adotaint.config.yml     # check a configuration, show its effect
```

An *entry point* is a file Azure Pipelines starts from. Without names adotaint looks for them.
That is right for a first look; for a check that must hold, name **all** of them with
`entryPoints` in the configuration or `--entry-points`: discovery can take a pipeline that
another one includes for a template only. An incomplete list scans only what it names.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Nothing fails the run |
| 1 | An open finding at or above `--fail-on` (default High) |
| 2 | No such finding, but a rule could not analyze everything (`--allow-incomplete-coverage` accepts it) |
| 3 | The scan did not run: wrong option, configuration or path |

## How serious is a finding

YML001 and YML003 say that text somebody else may choose reaches a script. *High* is what they
could do with it, not proof that they can. To decide what to fix first, ask: **could that
person already change what this pipeline runs?** If not, check whether they can start the run
with characters a shell acts on, and what the job would give them.

| Value | Who chooses it | When it can give them something new |
|---|---|---|
| `Build.SourceVersionMessage` | Whoever influences the message of the commit that starts the run (first line, at most 200 characters). In a pull request it is that of the merge commit | On a protected branch, when their text survives the merge: a reviewer reads the change, seldom the message. Fix it first |
| `System.PullRequest.SourceBranch` | The author of the pull request, also from a fork | When the pipeline file is not in the pull request, as in a [central Azure Repos repository](azure-pipelines.md#6-decide-who-can-change-the-check). Otherwise the run normally uses the [merged YAML](https://learn.microsoft.com/en-us/azure/devops/pipelines/repos/github), with the changes the author proposes |
| `Build.SourceBranch`, `Build.SourceBranchName` | Whoever can create a branch that starts the pipeline | When the pipeline file is not taken from that branch, or a required, protected template restricts the code they can add |
| A free-form parameter (YML003) | Whoever can queue the pipeline and set its parameters | When they can queue it but not edit it |

What the job can reach matters as much: its token, secrets, service connections and the
network of a self-hosted agent. adotaint reads only YAML, so it cannot see who has which
permission, whether forks get secrets, or which approvals apply.

Fix the others too. The change is usually small, the injected text does not show in the diff of
the YAML, and a finding that gives nothing today can matter once the pipeline moves to a
protected place.

## Coverage gaps

What a rule cannot analyze is reported, never counted as clean: a template of another
repository that was not [mapped](#commands), a structure it cannot expand, an unknown task
version. The console gives the first places as `file:line (Reason)`, the JSON report all of
them. A rule or a pipeline with a gap is *Partial*, or *NotEvaluated* when nothing was read. Stages, jobs and steps passed to a template that cannot be read are still scanned.

A `$(name)` that no YAML file defines is not a finding or a gap by itself: it may come from
the pipeline UI, a variable group or whoever queues the run. When the scope is known, the
facts file lists these names in `undefinedVariablesInCodeSinks`, and adoscope's PIP009 checks
which ones can be set at queue time.

## Baseline

1. Record today's findings:
   `adotaint scan --fail-on None --baseline-out adotaint.baseline.json`. Without
   `--fail-on None` the file is written too, but the run exits 1 if it records a High finding.
2. Then `adotaint scan --baseline adotaint.baseline.json` fails only on new ones. Coverage
   gaps are not in the baseline: they still exit 2.

A finding that disappears is **resolved** only if this run could have seen it: the same rule
parameters, and the same pipelines fully analyzed. Otherwise it is **unverified**.

## Configuration

A YAML file named with `--config`: adotaint never picks one up from the scanned files by
itself. Whoever controls the command, the configuration or the baseline can still silence
findings, so in a check on pull requests decide who can change them ([how](azure-pipelines.md#6-decide-who-can-change-the-check)).
[templates/adotaint.config.yml](../templates/adotaint.config.yml) shows the common keys,
[SPEC.md](../SPEC.md#8-configuration) all of them.

A suppression accepts one reviewed finding until a date:

```yaml
suppressions:
  - rule: YML001
    fingerprint: <from the JSON or SARIF report>
    reason: Only release managers can create branches in this repository
    expires: 2027-03-31
baselineExpires: 2027-06-30   # after this day the baseline accepts nothing
```

## Facts for adoscope

`adotaint scan --facts facts.json` writes what [adoscope](https://github.com/cescomar/adoscope)
needs to know about the pipelines of a repository; its own pipeline template already does it.

Facts name the repository by `--repository-id` and `--revision`. In Azure Pipelines they
default to the pipeline's own checkout only: for another repository checked out in the same
job pass them, or adoscope cannot match its pipelines. For templates read with
`--repository shared=DIR`, add `--repository-revision shared=SHA` with the full commit. These
are labels: they verify neither the checkout nor the file. The format is in
[SPEC.md §9](../SPEC.md#9-facts-file-contract-with-adoscope), and the JSON Schemas of the
report and of the facts are in [schema](schema).
