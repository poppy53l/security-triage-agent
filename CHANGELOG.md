# Changelog

All notable changes to this project are documented in this file.

The format follows Keep a Changelog, and this project uses semantic versioning.

## [Unreleased]

## [0.2.0] - 2026-12-07

### Added

- Incident correlation: findings for the same actor and source address merge into
  one incident inside a configurable time window, with merged evidence and actions.
- Two new detection rules: `password-spray` and `new-admin-source`.
- TOML configuration for correlation, per-rule enable/disable, per-rule parameters,
  and suppressions, with validation of unknown rules, parameters, and suppressions.
- Hash-chained JSONL audit log with `prev_hash` and `hash` on every entry, plus
  `triage-agent audit verify` to detect edits, insertions, and reordering.
- Critical-action protection: `--approve-all` leaves critical-risk actions pending
  and records a `protected-critical` decision. `--approve-all-critical` is required
  for blanket approval of critical actions.
- Blast radius on every proposed action, shown in all report formats.
- Self-contained HTML report with inline CSS and full HTML escaping.
- `--config`, `--format html`, and `--output` CLI options.
- `schema/event.schema.json` for the JSONL event format and `triage.example.toml`.
- Per-rule precision and recall breakdown in `triage-agent eval`.
- Expanded sample corpus: five findings across four correlated incidents.
- 126 tests and 97% branch coverage.

### Changed

- Findings are grouped into incidents instead of reported as flat alerts.
- Reports show rules, findings, evidence, blast radius, and action status per
  incident.
- Audit entries now include run id, findings, and the chain head.

## [0.1.0] - 2026-12-07

### Added

- JSONL event store with validation, sorting, and actor/IP indexes.
- Three detection rules: `brute-force`, `privileged-after-failures`, and
  `data-read-surge`.
- Read-only `TriageAgent` that investigates findings and builds capped timelines.
- `RuleBasedPlanner` behind a narrow `Planner` protocol for future model-backed
  planners.
- Approval policy with selected-action and approve-all modes.
- Simulated `ActionExecutor` that refuses unapproved actions and never touches a
  real system.
- JSONL audit log for run start, findings, approval decisions, simulated
  executions, and run completion.
- Text, markdown, and JSON reports with evidence tables and action status.
- CLI commands: `run`, `rules`, and `eval`.
- Synthetic sample corpus with three incidents and benign noise.
- Expected-findings file and precision/recall evaluation.
- 42 tests and GitHub Actions CI on Python 3.11 and 3.12.

[Unreleased]: https://github.com/poppy53l/security-triage-agent/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/poppy53l/security-triage-agent/releases/tag/v0.2.0
[0.1.0]: https://github.com/poppy53l/security-triage-agent/releases/tag/v0.1.0
