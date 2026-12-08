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
