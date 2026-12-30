# Changelog

## Unreleased

- Reports lead with a one-page summary and move plan, commands and raw output
  to an appendix. Per-line output explanations now appear only in the app.
- Reports show each finding's owner, status, due date and retest evidence.
- Added a test coverage table to the app and report, and
  `GET /assessments/{id}/coverage`.
- Added **Save as PDF** to report history; printing includes collapsed sections.
- Added a provider connection test that runs before an API key is saved.
- Analysis, finding details, attack paths and reports do less repeated work on
  large scanner outputs. A repeated ZAP alert now lists its own URLs.
- A finished run no longer stores a second copy of its output.
- Docker builds reuse the downloaded scanners after an application update instead
  of installing them again. Changing scanner versions still rebuilds them.
- Added `Start Framework.cmd`, a double-click launcher for Windows.

## 4.0.0 - 2026-11-10

- Added reusable, versioned security-assessment scenarios with typed inputs,
  immutable plans, dependency branches, previews, imports and exports.
- Added campaign pause, resume, stop, cleanup review, completion and controlled
  retest comparisons.
- Added objective evidence, detection telemetry, named team credentials, worker
  inventory and shared SSH execution leases.
- Hardened provider credential handling when endpoints change.
- Extended reports with scenario, objective, cleanup, telemetry and provenance
  data while retaining failed, skipped and unevaluated outcomes.
- Added migration `0006_framework` and updated the operator interface for the
  framework workflow.
- Reduced the published repository to product source, deployment definitions,
  tests and maintained operator documentation. Local demos, presentations,
  generated PDFs and evaluation fixtures are excluded from the release.
