# adotaint

Offline static security analyzer for **Azure Pipelines YAML**. Companion of
[adoscope](https://github.com/cescomar/adoscope): adoscope audits the configuration of an
Azure DevOps organization, adotaint audits the code of its pipelines.

It reads a repository checkout, expands templates from the same repository with every
conditional branch, and reports:

| Rule | Severity | What |
|---|---|---|
| [YML001](docs/rules.md#yml001) | High | An untrusted value (branch name, commit message, author, PR source branch, the branch of a pipeline resource, a run number built from the branch) expanded with `$(...)` into an inline script or shell-parsed arguments, directly, through variables, or set at runtime by an earlier step: command injection by whoever can push a branch or write a commit message |
| [YML002](docs/rules.md#yml002) | Medium | A `checkout` with `persistCredentials: true`: the job token stays in `.git/config` for every later step |
| [YML003](docs/rules.md#yml003) | Medium | A free-form string parameter expanded into a script or arguments, even through templates. Whoever queues the pipeline, or a template's caller, chooses the text. Low for arguments passed without a shell, and for a template whose callers were found to pass known values |
| [YML008](docs/rules.md#yml008) | Medium | A script downloaded and piped into an interpreter (`curl … \| bash`, `iwr … \| iex`) with no verification |
| [YML009](docs/rules.md#yml009) | Medium | `$(System.AccessToken)` written into script text instead of mapped through `env:` |
| [YML010](docs/rules.md#yml010) | High | An AI agent CLI (`claude -p`, `codex exec`, `copilot -p`, `gemini -p`, `agent -p`, `grok -p`, `aider -m`, `opencode run`) run without a terminal where it can use the job token (mapped through `env:`, expanded into its script, or persisted by the checkout) or an `AzureCLI`/`AzurePowerShell` task's service connection: whoever writes the text it reads can steer it |
| [YML011](docs/rules.md#yml011) | Medium | The same agent CLI run without a credential of its own, but in a job where a later step uses one (token in its `env:` or its script, a checkout with `persistCredentials: true`, an `AzureCLI`/`AzurePowerShell` task's service connection): same machine, same user, same workspace |

Within each rule's scope, what it cannot analyze (a template in another repository, a dynamic
structure, an unknown task version) is reported as a coverage gap, never as clean. Stages,
jobs and steps your pipeline passes to such a template are still scanned.
A `$(name)` with no YAML definition is not by itself a finding or gap: it may come from the
pipeline UI, a variable group or queue time. The facts file lists such names in
`undefinedVariablesInCodeSinks` when the scope is known. adoscope's PIP009 checks which are
settable at queue time.

No network access, no execution, and no script text, values or expressions from your files
in any output.

**On real repositories** ([bench/README.md](bench/README.md), 80 public projects, 358 entry
points compared with poutine and pipeline-check, every disagreement checked by hand):
the injections and checkout-credential findings that only adotaint reported were all true
positives, most of them reached through templates or `setvariable`.

| Document | What |
|---|---|
| [DESIGN.md](DESIGN.md) | Problem, goals and non-goals, architecture, key decisions and their trade-offs, limitations |
| [docs/rules.md](docs/rules.md) | Every rule: severity, standards, why it matters, how to fix, parameters |
| [SPEC.md](SPEC.md) | Full specification: trust boundary, pipeline model, sinks, facts contract, outputs |
| [docs/schema](docs/schema) | JSON Schema of the report and of the facts file |
| [bench/README.md](bench/README.md) | Comparison with other scanners and the real-world study |

## Install

Download an archive from the [releases](https://github.com/cescomar/adotaint/releases), or:

```
go install github.com/cescomar/adotaint/cmd/adotaint@latest
```

## Usage

```
adotaint scan                                   # discover pipelines under the current directory
adotaint scan --root repo azure-pipelines.yml   # explicit entry points
adotaint scan --root repo --entry-points definitions.json --facts facts.json
adotaint scan --sarif adotaint.sarif --json adotaint.json   # console plus files
adotaint scan --format sarif --output adotaint.sarif        # only SARIF
adotaint scan --fail-on Medium
adotaint scan --repository templates=../platform-templates   # read templates referenced as path@templates
adotaint scan --facts adotaint-facts.json      # pipeline facts for adoscope (SPEC §9)
adotaint rules --config adotaint.yml            # validate a config, show its effect
```

Exit codes: 0 ok, 1 an open finding at or above `--fail-on` (default High), 2 incomplete
coverage (a rule could not analyze everything; `--allow-incomplete-coverage` accepts it),
3 error. A real finding always wins over a coverage gap.
Each coverage gap names where it arises (`file:line (Reason)` on the console, `gaps` in the
JSON report), so a Partial result can be traced to the construct that caused it.

Facts identify the repository by `--repository-id` (and `--revision`): in Azure Pipelines they
default to the pipeline's own checkout only. For another repository checked out in the same
job, pass them explicitly, or adoscope cannot match its pipelines.
For mapped checkouts, add `--repository-revision templates=SHA` with `--facts` and
`--repository templates=DIR`. Use the full 40-digit hex commit. These labels do not
verify the checkout or authenticate the file. For names used in code, facts distinguish
unconditional YAML definitions at every use (including arguments) from possible external
inputs (see [SPEC §9](SPEC.md#9-facts-file-contract-with-adoscope)).

## Adopting it on an existing repository

1. Write a baseline of today's findings:
   `adotaint scan --fail-on None --baseline-out adotaint-baseline.json`. Without
   `--fail-on None` the file is written too, but the run exits 1 on the findings it records.
   Exit 2 still means that something could not be analyzed: fix it (map the other
   repositories with `--repository`) or accept it with `--allow-incomplete-coverage`, here
   and in CI.
2. In CI, `adotaint scan --baseline adotaint-baseline.json`: known findings are reported but
   do not fail the run; new ones do. A finding that disappears counts as **resolved** only if
   the run could have seen it (same rule parameters, the same entry points fully analyzed);
   otherwise it is **unverified**.
3. Accept a reviewed finding with a suppression that expires, in a config file passed with
   `--config` (never read from the scanned tree, so a pull request cannot silence itself):

```yaml
suppressions:
  - rule: YML001
    fingerprint: <from the JSON or SARIF report>
    reason: Only release managers can create branches in this repository
    expires: 2027-03-31
baselineExpires: 2027-06-30   # after this day the baseline accepts nothing
```

## In Azure Pipelines

Take the config and baseline from a trusted place (the target branch or a template
repository), not from the pull request being scanned. As a pull request gate:

- Run it as a **required build validation** on the target branch, from a pipeline whose YAML,
  adotaint pin and config live outside the pull request (another repository, or a template
  enforced by a Required template check), and scan the pull request's revision. A step in the
  pull request's own YAML can be removed by that pull request.
- Name **all** pipeline definitions in that trusted config (`entryPoints:`) or pass a
  trusted `--entry-points definitions.json` per checkout, for example
  `["azure-pipelines.yml","pipelines/release.yml"]`. Discovery is the default, but can
  mistake a pipeline also included by another pipeline for a template only. An invalid
  or empty inventory fails the scan; an incomplete one scans only what it names.

On a Linux x64 agent, stage that trusted config with its complete `entryPoints` list at
`$(Agent.TempDirectory)/adotaint.yml` before this step. Pin the verified archive digest
in the trusted template, not in the checkout being scanned.

```yaml
steps:
- script: |
    set -euo pipefail
    scratch="$(mktemp -d "$(Agent.TempDirectory)/adotaint.XXXXXXXX")"
    trap 'rm -rf -- "$scratch"' EXIT
    cd "$scratch"
    curl -sSfL -o adotaint.tar.gz https://github.com/cescomar/adotaint/releases/download/v0.14.0/adotaint_v0.14.0_linux_amd64.tar.gz
    echo "<sha256 from checksums.txt>  adotaint.tar.gz" | sha256sum -c -
    tar -xzf adotaint.tar.gz --strip-components=1 adotaint_v0.14.0_linux_amd64/adotaint
    mkdir -p "$(Build.ArtifactStagingDirectory)/sarif"
    ./adotaint scan --root "$(Build.SourcesDirectory)" --config "$(Agent.TempDirectory)/adotaint.yml" \
      --sarif "$(Build.ArtifactStagingDirectory)/sarif/adotaint.sarif"
  displayName: adotaint
# With GitHub Advanced Security for Azure DevOps, publish the results as code scanning alerts:
- task: AdvancedSecurity-Publish@1
  condition: always()
  inputs:
    SarifsInputDirectory: $(Build.ArtifactStagingDirectory)/sarif
    Category: adotaint
```

On GitHub, upload the SARIF file with `github/codeql-action/upload-sarif`.

## Verifying a release

Each release ships `checksums.txt`, a CycloneDX SBOM and a build provenance attestation.

```sh
sha256sum -c checksums.txt --ignore-missing   # macOS: shasum -a 256 -c checksums.txt --ignore-missing
gh attestation verify adotaint_v0.14.0_linux_amd64.tar.gz --repo cescomar/adotaint
```

## License

[MIT](LICENSE)
