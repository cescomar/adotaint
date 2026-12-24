# adotaint

[![CI](https://github.com/cescomar/adotaint/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/cescomar/adotaint/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/cescomar/adotaint)](https://github.com/cescomar/adotaint/releases/latest)
[![License: MIT](https://img.shields.io/github/license/cescomar/adotaint)](LICENSE)

**Finds injection and exposed credentials in Azure Pipelines YAML, before they are merged.**
One offline binary: no account, no token, nothing to install in Azure DevOps.

[Try it](#try-it) · [Set it up in Azure Pipelines](docs/azure-pipelines.md) · [Rules](docs/rules.md) · [Contributing](CONTRIBUTING.md)

![adotaint follows a branch name through a variable and a template parameter to the script that runs it: YML001, High, exit 1](docs/images/scan.svg)

## What it catches

```yaml
trigger: ['*']

steps:
- bash: |
    echo "Building $(Build.SourceBranchName)"
    ./build.sh
```

This pipeline runs commands chosen by whoever can push a branch. Azure Pipelines pastes the
branch name into the script before bash reads it, so a branch called `x";id;"` runs `id` on
your agent, with whatever the job can reach. Quotes do not help.

The fix is to read the value as data:

```yaml
- bash: |
    echo "Building $BUILD_SOURCEBRANCHNAME"
    ./build.sh
```

Real cases are rarely this visible. As in the picture, adotaint follows the value through variables, matrices,
parameters, templates and `task.setvariable`, from where it enters to the script that runs it.

## Try it

Download the archive for your system from the
[releases](https://github.com/cescomar/adotaint/releases) and unpack it, or, with Go 1.27 or
later:

```
go install github.com/cescomar/adotaint/cmd/adotaint@latest
```

Then, in a repository with Azure Pipelines:

```
adotaint scan
```

It looks for the pipelines, reads the templates they include and prints each problem with its
line and its fix. It only reads files: it runs nothing and never uses the network.

## Use it in Azure Pipelines

[templates/azure-pipelines.yml](templates/azure-pipelines.yml) is a pipeline to copy into your
repository. It can accept the problems you already have and fail only on new ones, and keeps
the report as an artifact. It needs no secret, service connection or extension of its own.
The [setup guide](docs/azure-pipelines.md) takes you from the first run to a required check on
pull requests, and says what protects that check and what does not.

On GitHub, upload the SARIF file with `github/codeql-action/upload-sarif`.

## What it checks

| Rule | Severity | Problem |
|---|---|---|
| [YML001](docs/rules.md#yml001) | High | A branch name, commit message or other predefined text that may be untrusted reaches a script |
| [YML002](docs/rules.md#yml002) | Medium | A checkout leaves the job's token on disk for every later step |
| [YML003](docs/rules.md#yml003) | Medium | A free-form parameter reaches a script |
| [YML008](docs/rules.md#yml008) | Medium | A script is downloaded and run without verification |
| [YML009](docs/rules.md#yml009) | Medium | The job's token is written into a script |
| [YML010](docs/rules.md#yml010) | High | An AI agent runs where it can use pipeline credentials |
| [YML011](docs/rules.md#yml011) | Medium | An AI agent shares a job with a later step that uses credentials |

High is what an attacker could do, not proof that one can:
[how serious is a finding](docs/usage.md#how-serious-is-a-finding) helps you decide what to
fix first.

It does few things in depth. For wider checks (unpinned images, secrets in variables, missing
SBOM) use a broader scanner next to it.

## Why trust the result

- **It says what it could not read.** A template of another repository it was not given, or a
  structure it cannot expand, is a *coverage gap* in the report and fails the run unless you
  accept it. Values that only exist outside the YAML, such as variable groups, are
  [not visible to it](docs/usage.md#coverage-gaps).
- **It was compared by hand with other scanners** on 80 public projects: every injection and
  checkout credential that only adotaint reported was a true match, most of them reached
  through templates or `setvariable`. Method and limits: [bench/README.md](bench/README.md).
- **Scanning untrusted files is safe.** They are parsed, never executed. The output has paths,
  names and positions, never the text of a script or the value of a variable.
- **You can verify the binary.** Releases have checksums, an SBOM and a build provenance
  attestation (the second command needs the GitHub CLI, signed in):

```sh
sha256sum -c checksums.txt --ignore-missing   # macOS: shasum -a 256 -c checksums.txt --ignore-missing
gh attestation verify adotaint_*_linux_amd64.tar.gz --repo cescomar/adotaint
```

## Documentation

| Document | What |
|---|---|
| [docs/azure-pipelines.md](docs/azure-pipelines.md) | Setting up the check in Azure Pipelines |
| [docs/usage.md](docs/usage.md) | Commands, exit codes, coverage gaps, baseline, suppressions, facts for adoscope |
| [docs/rules.md](docs/rules.md) | Every rule: why it matters, how to fix, parameters |
| [DESIGN.md](DESIGN.md) | Goals, architecture, trade-offs, limitations |
| [SPEC.md](SPEC.md) | Full specification |

[adoscope](https://github.com/cescomar/adoscope) is the companion tool: it audits the settings
of an Azure DevOps organization, and can read what adotaint finds in its pipelines.

## Contributing

The most useful contribution is a pipeline it gets wrong: a false alarm, or a problem it does
not see. [CONTRIBUTING.md](CONTRIBUTING.md) says how to report one and how to build and test.
Report vulnerabilities in adotaint itself [privately](SECURITY.md).

## License

[MIT](LICENSE)
