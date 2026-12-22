# Golden cases

Hand-written before any product code (SPEC §13, phase 0). Each case is a directory:

```
<RULE or _engine>/<nn-name>/
  repo/            the scanned root (synthetic files only)
  expected.json    what a scan of repo/ must report
  facts.json       optional: the exact facts file (SPEC §9) without version and generatedAt
  <dir>/           optional: a checkout mapped with args.repositories
```

`expected.json` is a **projection** of the JSON report (SPEC §10.3): only the fields below
are compared; everything else (titles, details, fingerprints, timestamps) is not pinned.

| Field | Meaning |
|---|---|
| `description` | What the case pins, in one or two sentences |
| `args.entryPoints` | Explicit entry points; absent = discovery (SPEC §5.3) |
| `args.repositories` | Optional: `{alias: dir}` passed as `--repository alias=<case>/dir`; findings in it are named `alias:path` |
| `exitCode` | Optional: exit code with the defaults (`--fail-on High`); it must follow from the findings and statuses |
| `entryPoints` | Every entry point with `status` (`Evaluated`, `Partial`, `NotEvaluated`) and `reasons` (SPEC reason codes) |
| `rules` | Status of every rule of the catalog with `reasons` (sorted, distinct; empty when `Evaluated`) |
| `gaps` | Optional, on an entry point or rule: its exact `gaps` (`{reason, file, line, column}`, SPEC §7.2); compared only when listed |
| `findings` | Exact list; order: file, line, column, ruleId |

A finding lists `ruleId`, `severity`, `file`, `line`, `column`, `structuralPath`, `key`,
`entryPoints` (only those through which the source reaches the sink) and `conditional`
(`{file, line}` of the enclosing `${{ if/elseif/else/each }}`, when any). YML001 and YML009
also list `source` (canonical predefined variable) and `via` (variable it flowed through,
when any). YML003 names the entry parameter in `key`, even when a template renames it.
Fields not listed for a finding are `null` in the report. `occurrence` is compared only when
the case lists it.

`line`/`column` are 1-based, columns in UTF-16 code units, and point at the `$` of the
`$(...)` occurrence for YML001 and YML009, at the `persistCredentials` key for YML002, at
the `$` of the `${{ ... }}` in the sink for YML003, at the start of the matched command for
YML008 and at the agent's command name for YML010 and YML011.

Some inputs test unsupported or invalid forms (`YML003/10` dynamic parameter declarations,
`_engine/18` anchors, `_engine/21` and `22` several documents, `_engine/25` and `94`
duplicate keys, the scalar `extends` files of `_engine/52`); every other input is meant to
be a valid pipeline or template.

`cmd/adotaint/golden_test.go` scans every case end to end and compares the report with this
projection; `internal/engine/corpus_test.go` checks the corpus format and its consistency.

Not representable as static files (created by the tests at run time): symlinks and
junctions, unreadable files, files over the size limits (`internal/source`,
`internal/model`). Secrecy canaries live in `testdata/canary`.
