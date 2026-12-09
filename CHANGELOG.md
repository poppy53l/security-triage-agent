# Changelog

All notable changes to this project are documented in this file.

The format follows Keep a Changelog, and this project uses semantic versioning.

## [Unreleased]

## [0.4.3] - 2026-12-09

### Added

- `data/holdout_events.jsonl`, a labelled corpus separate from the tuned demo:
  a legitimate bulk export, two unrelated incidents four hours apart for the same
  account and address, and a low-volume spray below the rule threshold.
- `data/holdout_expected.json`, the outcomes recorded before running the rules.
- `tests/test_holdout.py`, a regression test that pins the known holdout result.

### Changed

- README documents the expected versus actual holdout result: one false alarm,
  one miss, and correct separation of the two same-account incidents.

### Notes

The holdout is not tuned. The unmodified rules score 4 true positives, 1 false
positive, and 1 false negative (precision 0.80, recall 0.80). The tuned sample
corpus remains at precision 1.00 and recall 1.00.

## [0.4.2] - 2026-12-09

### Fixed

- Text, markdown, and investigation output escape control characters from log
  data. An actor, target, summary, or event field containing ANSI or OSC
  sequences is shown as `\xNN` instead of being interpreted by the terminal.
- `eval` validates the expected-findings file: invalid JSON, a non-list top
  level, a non-object entry, and a missing `rule_id`, `actor`, or `source_ip`
  now produce an explicit error and exit code 2 instead of a traceback.
- `new-admin-source` reports `first_seen` as the timestamp of the first cited
  evidence event. It previously used the latest prior login, which could be
  later than the evidence the finding cited.

### Changed

- Test suite is now 172 tests at 97% branch coverage.

## [0.4.1] - 2026-12-09

### Fixed

- `password-spray` and `privileged-after-failures` now count only authentication
  failures. Previously any failed event, including an authorization denial, could
  satisfy the threshold and produce a finding whose summary claimed "failed
  logins". This keeps login and permission failures separate for every rule.
- Duplicate event ids across input files are rejected at load time. Findings cite
  event ids as evidence, so a silent overwrite made that evidence ambiguous.
- Timestamps without a timezone are rejected at load time. They previously loaded
  and could fail later when compared with timezone-aware events.
- `audit verify` reports an unreadable path (for example a directory) as an audit
  error instead of raising an uncaught exception.
- The CLI turns file write and read errors into a normal `error:` message and
  exit code 2.

### Changed

- Configuration validation rejects a non-boolean `enabled`, non-integer or
  non-positive rule parameters, and a non-integer correlation window. These
  previously reached detection and failed with a traceback, or were silently
  coerced.
- Test suite is now 166 tests at 97% branch coverage.

## [0.4.0] - 2026-12-08

### Added

- `triage-agent investigate EVENTS --actor|--ip|--rule|--event`: a focused,
  read-only view of one selector. It re-runs detection in memory and returns the
  selector's events, findings, incidents, proposed actions, ATT&CK techniques,
  related actors, and related sources.
- Text and JSON investigation output, plus `--output` to write either to a file.
- `investigate` attributes findings through a direct match or through a cited
  evidence event, so a password-spray victim is connected to the spray finding
  even though the finding names the synthetic actor `multiple`.
- `src/security_triage_agent/investigate.py` and `tests/test_investigate.py`.

### Changed

- Exactly one selector is required. The CLI rejects zero or several selectors,
  and the library raises `InvestigationError` for the same cases.
- A rule investigation expands its cited evidence ids into full events, so the
  result is self-contained rather than a list of dangling ids.
- Investigate never writes an audit entry, never applies approvals, and never
  executes an action; action status is always `proposed`.
- Test suite is now 156 tests at 97% branch coverage.

## [0.3.0] - 2026-12-07

### Added

- `authorization-probing` rule: five or more denied non-login actions for one actor
  and source address within ten minutes, mapped to ATT&CK T1078. It covers permission
  probing against APIs, storage, and other resources.
- ATT&CK technique metadata on every rule and finding, carried through text,
  markdown, JSON, and HTML reports. `triage-agent rules` also lists each rule's
  techniques.
- External audit-head checkpoints: `run --head-out` writes the chain head to a
  separate file, and `audit verify --head-file` or `--expect-head` compares it. This
  detects truncation of the final audit entries, which the chain alone cannot catch.
- Sample events for a denied-access burst by `grace` and a sixth expected finding.

### Changed

- `brute-force` now counts only authentication failures. Denied API or storage
  actions no longer inflate login-failure counts or create fake brute-force findings.
- `Event` distinguishes authentication actions from other actions through an
  `authentication` property.
- Reports show ATT&CK technique ids next to each finding.
- The sample corpus is now 45 events, 6 findings, 5 incidents, and 12 actions.
- 139 tests and 97% branch coverage.

### Fixed

- Authorization denials and authentication failures are no longer conflated by the
  login-failure rule.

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
- `RuleBasedPlanner` behind a narrow `Planner` protocol so another planner can be
  added without changing the runner, reporting, approval, or audit code.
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

[Unreleased]: https://github.com/poppy53l/security-triage-agent/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/poppy53l/security-triage-agent/releases/tag/v0.3.0
[0.2.0]: https://github.com/poppy53l/security-triage-agent/releases/tag/v0.2.0
[0.1.0]: https://github.com/poppy53l/security-triage-agent/releases/tag/v0.1.0
