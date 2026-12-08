# Golden cases

Hand-written before any product code (SPEC §13, phase 0). Each case is a directory:

```
<RULE or _engine>/<nn-name>/
  repo/            the scanned root (synthetic files only)
  expected.json    what a scan of repo/ must report
```

`expected.json`:

| Field | Meaning |
|---|---|
| `description` | What the case pins, in one or two sentences |
| `args.entryPoints` | Explicit entry points; absent = discovery (SPEC §5.3) |
| `entryPoints` | Every entry point with `status` (`Evaluated`, `Partial`, `NotEvaluated`) and `reasons` (SPEC reason codes) |
| `rules` | Status of YML001 and YML002, with `reasons` when not `Evaluated` |
| `findings` | Exact list; order: file, line, column, ruleId |

A finding lists `ruleId`, `severity`, `file`, `line`, `column`, `structuralPath`, `key`,
`entryPoints` and, when relevant, `via` (variable the source flowed through) and
`conditionalLine` (line of the enclosing `${{ if }}`). `detail` text is not pinned here.

`line`/`column` (1-based) point at the `$` of the `$(...)` occurrence for YML001 and at the
`persistCredentials` key for YML002.

Not representable as static files (created by the test at run time): symlinks and junctions,
unreadable files, files over the size limits.
