# Changelog

All notable changes to adotaint. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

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
