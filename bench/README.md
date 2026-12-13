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
