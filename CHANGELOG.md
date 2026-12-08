# Changelog

All notable changes to adotaint. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- `--facts FILE`: pipeline facts for adoscope (triggers, pools, deployment environments,
  persisted credentials, variables reaching scripts, untrusted-input findings, repository
  resources and their ref kinds), schema in `docs/schema/facts.schema.json`.
- `--repository ALIAS=DIR`: templates referenced as `path@ALIAS` are read from a local
  checkout of that repository (confined like the scanned one) instead of being reported as
  external; their findings are named `path@ALIAS`. Report scopes list the mapped aliases.

### Fixed

- Steps and jobs under `${{ if }}` / `${{ else }}` keys of a job, stage or pipeline were not
  analyzed; they are now, with their conditional.
- A variable redefined inside a conditional branch hid its other value; every value is now
  followed, and `${{ variables.X }}` inside a variable value is followed too.
- A variable chain longer than 16 hops was treated as safe; it is now `PropagationDepth`.
- `checkout: none` with `persistCredentials: true` was reported by YML002; it fetches nothing.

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
- `adotaint scan`: discovers pipelines (or takes explicit entry points), expands templates
  from the same repository with every conditional branch, resolves variables per scope and
  inclusion context, and reports YML001 (untrusted predefined variables expanded into
  inline scripts or shell-parsed arguments, through task modes and defaults, with one hop of
  variable propagation) and YML002 (checkout with persistCredentials) as JSON. Conditional
  keys inside steps and task inputs, template parameters and compile-time variables inserted
  into scripts, forwarded step lists, `each` over step lists and fully qualified task names
  are followed; what cannot be followed makes the rule Partial.
- Confined reading: paths cleaned and checked before any I/O, no links or junctions, exact
  file-name case, size, node, file, inclusion and nesting limits; anything not analyzed makes
  the affected rules Partial or NotEvaluated, never clean.
