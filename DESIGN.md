# adotaint design

The problem, the decisions that shape the tool and what they cost. Field-level detail is in
[SPEC.md](SPEC.md), the rules in [docs/rules.md](docs/rules.md), measurements in
[bench/README.md](bench/README.md).

## Problem

An Azure Pipelines step that writes `$(Build.SourceBranch)` or `$(Build.SourceVersionMessage)`
into an inline script is command injection: the agent substitutes the text before the shell
parses it, and Git allows `$ ( ) ; & | \`` in branch names. Whoever can push a branch or
write a commit message runs code with the pipeline's identity and secrets. The same class
includes credentials left on disk (`persistCredentials: true`), `curl | bash`, and the job
token pasted into script text.

Finding these needs more than a pattern match on one file. The untrusted value can reach the
script through variables, template parameters, templates in other files, `${{ if }}`
branches, `extends` chains, or a variable set at runtime by an earlier step. And the scanner
itself runs on pull requests, so every file it reads may be written by an attacker.

On adotaint's golden cases, poutine and pipeline-check report 14 and 22 of 57 injection
cases (measured on the v0.6.0 corpus); most of the misses cross a variable, a template or a conditional
([bench/README.md](bench/README.md)). That corpus is adotaint's own specification, so it
shows what they miss, not adotaint's accuracy.

## Goals

1. **Follow the value from source to sink** across variables, templates, parameters,
   conditionals and runtime variables, with task-specific knowledge of which inputs an
   interpreter parses.
2. **Safe on hostile input.** Reading a malicious repository cannot execute anything, read
   outside the checkout, exhaust memory or inject commands into the CI log.
3. **Honest coverage.** What a rule cannot decide within its scope is a gap with its location
   (except the run-level `NoEntryPoints` and `DiscoveryIncomplete`), never as clean.
4. **Deterministic.** Same input, same output byte for byte, apart from the report timestamp.
5. **Gate-able.** Stable fingerprints, baselines that do not mistake a narrower scan for a
   fix, expiring suppressions that the scanned pull request cannot write.

## Non-goals

- Network access of any kind; templates from other repositories are read only from a local
  checkout mapped with `--repository`.
- Evaluating template expressions (`${{ }}`): branches are kept, not decided.
- Other CI formats, classic pipelines, auto-fix.
- Azure DevOps organization settings: that is [adoscope](https://github.com/cescomar/adoscope),
  which consumes adotaint's facts file.

## Architecture

```mermaid
flowchart LR
  Flags[Flags + config file<br/>operator-trusted] --> Engine
  Src[source<br/>confined reader, limits] --> Yaml[yamlx<br/>YAML node tree + positions]
  Yaml --> Model[model<br/>templates resolved,<br/>conditions kept]
  Model --> Engine[engine<br/>rules + status + coverage gaps]
  Engine --> BS[baseline / suppressions]
  BS --> Out[console, JSON, SARIF, facts]
  Out --> Adoscope[adoscope<br/>PIP009, PIP010, AGT005]
```

Rules never read files: they run on the model, which carries the parsed YAML nodes. What a
rule can emit is fixed by the `Finding` fields (paths, positions, allow-listed names, reason
codes), so no file text can reach an output.

## Key decisions

| Decision | Rejected alternative | Why |
|---|---|---|
| Build a **pipeline model** (templates expanded per inclusion context, parameter bindings, variable scopes) and run taint analysis on it | Regex or single-file AST rules | Most real injections cross a variable, a template or a parameter. A file parsed once is modeled once per caller, because bindings and scopes differ |
| Keep **every `${{ if }}` branch**, tagged with its condition; model `${{ each }}` bodies once, expanding only the literal-mapping idioms common in real repositories | Evaluate expressions | Evaluation needs runtime values the scanner does not have. Over-approximation never hides a step; the finding says it is inside a conditional so the reader can judge reachability |
| **Sinks from task definitions**: which input is code depends on the task, its major version and its mode input (`targetType`, `scriptLocation`, `scriptType`...), with task defaults applied when absent | Treat every `script`-like input as a sink | `Bash@3` with a `script` input but default `filePath` mode never runs it. Argument inputs split into argv without a shell are Medium, not High. An unknown task version is `Unknown`, not clean |
| A name the pipeline also defines stays a source (`Build.SourceBranch` redefined in `variables:`) | Trust the redefinition | Whether a definition overrides the predefined value is unverified. A silent false negative is worse than a false positive |
| **Confined reader**: one root, `Lstat` on every path component, no symlinks, junctions, UNC, device names or `..` escapes, `.git/` never read | String-prefix checks | A pull request controls the tree; prefix checks fail on links and Windows path forms |
| **Limits**: 1 MiB per file, 100 files and 2,000 inclusions per entry point, depth 100, 64 MiB per run, 200,000 YAML nodes per file. Sizes are checked before content is read, the node limit during parsing | Trust input size | Bounds memory and time on hostile input. File count and depth follow Azure Pipelines' documented template limits; the other bounds are adotaint's own. Hitting one is a coverage gap |
| **Allow-list output**: paths, positions, predefined variable names, identifier-shaped names, reason codes. Never script text, values, expressions, conditions or `displayName` | Redact secrets from copied text | Redaction misses formats; text never copied cannot leak. One sanitizer neutralizes `##vso[`, `##[`, `::`, ANSI, control and bidi characters so a scanned file cannot issue logging commands to the pipeline scanning it |
| Config, baseline and suppressions only from paths the operator names; **never read from the scanned tree** | Repository-local config file | A pull request must not be able to silence its own findings |
| Fingerprint = SHA-256 of compact JSON `["v1", rule, file, structuralPath, key, occurrence]`, structural path by names and per-kind indexes | Line numbers | Inserting an unrelated step does not change other fingerprints, so baselines and SARIF alerts survive edits |
| Baseline finding **resolved** only if every entry point that reached it was analyzed and fully evaluated, and the rule is evaluated with the same parameters. A baseline recording a different repository id is refused | Diff of fingerprints | A narrower scan, a skipped file or a partial entry point proves nothing |
| **Facts file** with a versioned JSON Schema as the only interface to adoscope | Shared library or one combined tool | Different languages, release cycles and trust boundaries. The contract is testable on both sides |
| Go standard library plus `go.yaml.in/yaml/v3` only; static binaries | Rich dependency tree | Small supply-chain surface for a tool that runs on every pull request |

## Coverage model

Each entry point ends `Evaluated`, `Partial` or `NotEvaluated`; a rule can also end `Error`
(internal failure, its findings dropped, counted as incomplete) or `Disabled`. Every gap
except the two run-level reasons carries a reason code and a `file:line`: `ExternalTemplate`, `UnresolvedTemplatePath`,
`DynamicStructure`, `DynamicValue`, `UnknownTaskVersion`, `UnmodeledTask`, `TemplateCycle`,
limit reasons, `PathOutsideRoot`, `LinkNotFollowed`. Exit code 2 means a gap; a real finding
(exit 1) always wins.

Located gaps turned coverage into an engineering loop: classify gaps on real repositories,
model the most common construct, re-measure with `bench/diffruns.py` (findings lost, entry
points worse). The same loop exposed false cleans: following nested `extends` moved 763
entry points from Evaluated to Partial, almost all Azure SDK pipelines that pick a template
from another repository.

## Verification

- **Golden cases**: 147 input trees with `expected.json` (findings, statuses, reasons).
  YML001 and YML003 cover direct and forwarded values, conditional alternatives, safe
  remediations and cases the rules cannot decide. The report and
  facts produced for every case are validated against their JSON Schemas.
- **Secrecy canaries**: unique markers in script text, values, conditions, expressions,
  `displayName` and syntax errors; tests assert none reaches any output.
- **Fuzzing** of the YAML layer (`FuzzParse`, 60 s in CI); race detector on all packages;
  `go vet`, `staticcheck`; coverage gate of 85% of `internal/` statements, computed exactly.
- **Real-world study**: 80 public repositories at pinned commits; every disagreement with
  poutine and pipeline-check on 358 entry points checked by hand at the reported line.
- **Release**: `CGO_ENABLED=0`, `-trimpath`, binaries for 3 OS × 2 architectures,
  SHA-256 checksums, CycloneDX SBOM, GitHub build provenance attestation; OpenSSF Scorecard
  and SHA-pinned actions on the repository.

## Limitations and open questions

- **Coverage on large real repositories is low.** On the 80-repository study, 66% of
  discovered entry points are Partial after nested `extends` was modeled, mostly because
  their templates live in another repository. Mapping that checkout with `--repository`
  closes the gap; without it the result is honest but incomplete.
- Template paths computed from expressions (`template: ${{ parameters.x }}`) are not
  resolved, even when bound to a literal.
- YML003 reports free-form string parameters spliced into scripts or arguments, including
  through templates. Exploitation takes permission to queue the pipeline, not just to push.
  In a template that discovery scans on its own the caller chooses the text; these were most
  of the findings on real repositories, and in about four of ten uses every caller in the
  repository passes fixed text ([bench/README.md](bench/README.md#yml003-0130)). When every
  caller found passes known values the finding is Low, not hidden: other repositories may
  call the template too.
- YML003 has one finding per parameter and file. A new use of a parameter whose finding is
  already accepted in the baseline does not fail the gate, unless it is more severe.
- A `$(name)` without a YAML definition is not by itself a finding or gap. It may come from
  the pipeline UI, a variable group or queue time. In known scopes the facts file exports
  `undefinedVariablesInCodeSinks` for adoscope's PIP009 to check which are settable.
- Discovery skips, without a notice, a file whose root `steps`, `jobs` or `stages` is an
  expression (`steps: ${{ parameters.s }}`): the form is typical of templates, but a pipeline
  can have it. Naming the pipelines (`entryPoints`) analyzes them.
- Scripts that re-parse environment values (`eval "$BUILD_SOURCEVERSIONMESSAGE"`,
  `Invoke-Expression $env:BUILD_SOURCEVERSIONMESSAGE`) are not detected.
- Seven rules. Breadth (pinning, secrets in variables) is deliberately left to broader
  scanners.
