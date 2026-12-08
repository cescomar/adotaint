# Security policy

adotaint reads repositories that may be written by an attacker (pull requests) and runs inside
CI pipelines. A defect that lets a scanned file read outside the checkout, run code, leak its
content into an output, or control the pipeline running adotaint is treated as a vulnerability.

## Supported versions

Only the latest release receives security fixes. Upgrade before reporting.

## Reporting a vulnerability

Do not open a public issue. Report it privately through
[GitHub private vulnerability reporting](https://github.com/cescomar/adotaint/security/advisories/new)
(Security tab > Report a vulnerability).

Include the version, the command you ran and a minimal synthetic repository that reproduces
the problem. Never include real pipelines, tokens or reports from a real organization.

You can expect an acknowledgement within 7 days and a fix or an assessment within 30 days.
Once a fix is released, the advisory is published with credit to the reporter, unless you
prefer otherwise.

## In scope

- A file read outside the scanned root (path traversal, symlinks, junctions, devices).
- Code, configuration or rules loaded from the scanned tree without being named explicitly.
- Script text, expressions, variable or parameter values from a scanned file in console
  output, JSON, SARIF, facts or baseline files.
- CI logging commands (`##vso[`, `##[`, `::`) or terminal escapes in console output.
- A crafted file that hangs adotaint or exhausts memory despite the documented limits.
- Data that could not be analyzed being reported as a passed rule.
- Any network access.

## Out of scope

- Findings about your pipelines: those are what adotaint reports.
- Missing rules or false positives: open an issue.
