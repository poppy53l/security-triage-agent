# Changelog

All notable changes to this project are documented in this file.

The format follows Keep a Changelog, and this project uses semantic versioning.

## [Unreleased]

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

[Unreleased]: https://github.com/poppy53l/security-triage-agent/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/poppy53l/security-triage-agent/releases/tag/v0.1.0
