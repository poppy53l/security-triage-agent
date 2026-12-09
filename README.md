# Security Triage Agent

[![CI](https://github.com/poppy53l/security-triage-agent/actions/workflows/ci.yml/badge.svg)](https://github.com/poppy53l/security-triage-agent/actions/workflows/ci.yml)

A local, read-only security triage agent. It reads authentication and cloud
activity logs, correlates related findings into incidents, cites the events behind
each claim, and proposes response actions. Nothing executes without explicit
approval, and the executor is simulated.

> **What the evaluation showed:** On a separate set of 28 synthetic log events, the unchanged rules got four findings right, flagged a legitimate bulk export, and missed a suspicious login pattern (80% precision and 80% recall). The tool also correctly kept two unrelated incidents involving the same account and IP separate. This is a small synthetic test, not a measure of real-world performance.

The goal is a small, honest incident-triage loop:

```text
events -> detections -> correlation -> investigation -> cited findings
                                                              |
                                                     proposed actions
                                                              |
                                                     explicit approval
                                                              |
                                                     simulated execution
                                                              |
                                                    hash-chained audit
```

This is not a SIEM and not an autonomous responder. It is a compact reference
implementation of the part that matters: **the agent can read and propose, but a
human decides what runs.**

## Why this exists

Most log tools give you alerts. The hard part is the step after that: group the
related activity, keep the timeline straight, and propose a proportionate response
without hiding the reasoning.

This project makes that step explicit and auditable:

- every finding cites event ids and maps to ATT&CK techniques;
- findings for the same actor and source address merge into one incident;
- every proposed action names its target, reason, risk, blast radius, and incident;
- critical-risk actions are protected from blanket approval;
- unapproved actions stay pending;
- every decision and simulated execution is written to a hash-chained JSONL audit
  log that can be verified offline;
- reports are available as text, markdown, JSON, and a self-contained HTML file;
- `investigate` pivots from one actor, address, rule, or event to the findings,
  incidents, actions, and ATT&CK techniques connected to it.

## What it detects

| Rule | Severity | ATT&CK | Logic |
|---|---|---|---|
| `brute-force` | high | T1110.001 | five or more failed logins for one account from one source within ten minutes |
| `privileged-after-failures` | critical | T1078 | a successful privileged action after three or more recent login failures |
| `data-read-surge` | high | T1530 | ten or more successful reads by one actor within five minutes |
| `password-spray` | high | T1110.003 | failed logins for five or more distinct accounts from one source within ten minutes |
| `new-admin-source` | high | T1078 | a privileged action from an address not previously used for a successful login |
| `authorization-probing` | medium | T1078 | five or more denied non-login actions for one actor and source within ten minutes |

The sample corpus contains six findings that correlate into five incidents:

1. bob: brute-force followed by privilege use (one critical incident);
2. dave: burst of customer-data reads;
3. mallory-style password spray across five accounts from one address;
4. frank: privileged action from a new source address;
5. grace: repeated denied reads against finance and backup objects from one source.

It also contains benign noise that should not fire. Authentication failures and
authorization failures are handled separately: `brute-force` and `password-spray`
count only login failures, `privileged-after-failures` counts only recent login
failures, and `authorization-probing` covers denied non-login actions. Permission
denials cannot create a fake login attack.

## Example

```text
$ triage-agent run data/sample_events.jsonl
triage run: 2026-12-07T11:44:51+00:00
run id: RUN-20261207T114451Z-9d797e
events: 45
incidents: 5
findings: 6
actions: 12 proposed, 0 executed (simulated)

INC-001 [CRITICAL] Possible account compromise leading to privilege use
  rules: brute-force, privileged-after-failures
  actor: bob  source: 198.51.100.23
  window: 2026-12-01T02:10:00+00:00 -> 2026-12-01T02:15:00+00:00
  - [CRITICAL] privileged-after-failures: bob performed iam:CreateAccessKey from 198.51.100.23 after 6 failed logins.
      attack: T1078
  - [HIGH] brute-force: 6 failed logins for bob from 198.51.100.23 in 3 minute(s).
      attack: T1110.001
  evidence: evt-0010, evt-0011, evt-0012, evt-0013, evt-0014, evt-0015, evt-0016, evt-0017
  actions:
    ACT-001 disable_account        bob                  risk=critical status=proposed
      blast radius: One account and its active sessions: bob
    ACT-002 revoke_sessions        bob                  risk=high     status=proposed
      blast radius: Active sessions for bob
    ACT-003 block_ip               198.51.100.23        risk=high     status=proposed
      blast radius: All traffic from 198.51.100.23
    ACT-004 force_password_reset   bob                  risk=medium   status=proposed
      blast radius: One account sign-in: bob
```

## Quick start

```bash
python -m venv .venv
# Windows
.venv\Scripts\activate
# Linux / macOS
source .venv/bin/activate

pip install -e ".[dev]"

triage-agent rules
triage-agent run data/sample_events.jsonl
triage-agent run data/sample_events.jsonl --format markdown
triage-agent run data/sample_events.jsonl --format html --output report.html
triage-agent run data/sample_events.jsonl --approve-all
triage-agent run data/sample_events.jsonl --audit-out audit/run.jsonl --head-out audit/run.head

# Focus on one actor, address, rule, or event
triage-agent investigate data/sample_events.jsonl --actor bob
triage-agent investigate data/sample_events.jsonl --ip 198.51.100.77
triage-agent investigate data/sample_events.jsonl --rule password-spray
triage-agent investigate data/sample_events.jsonl --event evt-0017 --format json
```

Compare detections against the expected sample findings:

```bash
triage-agent eval data/sample_events.jsonl data/expected_findings.json
```

```text
expected: 6
detected: 6
true positives: 6
false positives: 0
false negatives: 0
precision: 1.00
recall: 1.00
per-rule:
  rule                         detected expected  tp  fp  fn
  authorization-probing               1        1   1   0   0
  brute-force                         1        1   1   0   0
  data-read-surge                     1        1   1   0   0
  new-admin-source                    1        1   1   0   0
  password-spray                      1        1   1   0   0
  privileged-after-failures           1        1   1   0   0
```

## Honest holdout check

`data/sample_events.jsonl` is the tuned demo and stays the regression test. A
second, labelled corpus in [`data/holdout_events.jsonl`](data/holdout_events.jsonl)
was written to test the same rules on cases they were not tuned on. The expected
outcomes in [`data/holdout_expected.json`](data/holdout_expected.json) were
recorded before running the agent, and no rule was changed to make this set pass.

It contains one legitimate bulk export, two unrelated incidents four hours apart
for the same account and address (`h-0010`..`h-0015` and `h-0020`..`h-0024`), and
a low-volume spray below the `password-spray` threshold.

| Scenario | Expected | Actual | Result |
|---|---|---|---|
| Legitimate bulk export (`backup-service`, 12 reads in 5 minutes) | no finding | `data-read-surge` (high) | false alarm |
| Low-volume spray (4 accounts) | `password-spray` | no finding | miss |
| Same account and address, 4 hours apart | 2 separate incidents | 2 separate incidents | grouped correctly |

On this holdout the unmodified rules score 4 true positives, 1 false positive,
and 1 false negative: precision 0.80 and recall 0.80. The bulk export needs a
suppression or a human decision, and the 4-account spray sits just under the
threshold. These numbers come from synthetic data and say nothing about
production performance. The `backup-service` suppression shown under
[Configuration](#configuration) removes the false alarm; the low-volume miss
remains.

```bash
triage-agent eval data/holdout_events.jsonl data/holdout_expected.json
triage-agent run data/holdout_events.jsonl
```

`eval` exits 1 on this set: that is the documented result, not a broken test. The
two incidents stay separate because the default correlation window is 120
minutes. `INC-001` spans from the previous day because `new-admin-source` cites
the older successful login that made the new address "new"; the detection is
correct, but the window is wider than the activity.

## Investigating a selector

A run report is organised by incident. An analyst often starts from the other
direction: one account, one address, one rule, or one event. `investigate` re-runs
detection in memory and returns everything connected to that selector.

```text
$ triage-agent investigate data/sample_events.jsonl --actor bob
investigation: actor bob
events: 9
findings: 2
incidents: 1
actions: 4 proposed (none executed)
attack: T1078, T1110.001

incidents:
  INC-001 [CRITICAL] Possible account compromise leading to privilege use
    rules: brute-force, privileged-after-failures
    window: 2026-12-01T02:10:00+00:00 -> 2026-12-01T02:15:00+00:00

findings:
  [CRITICAL] privileged-after-failures: bob performed iam:CreateAccessKey ...
    attack: T1078
    evidence: evt-0010, evt-0011, evt-0012, evt-0013, evt-0014, evt-0015, evt-0017
  [HIGH] brute-force: 6 failed logins for bob from 198.51.100.23 in 3 minute(s).
    attack: T1110.001
    evidence: evt-0010, evt-0011, evt-0012, evt-0013, evt-0014, evt-0015, evt-0016

actions:
  ACT-001 disable_account          bob                    risk=critical status=proposed
    reason: Privileged action followed a cluster of authentication failures.
    blast radius: One account and its active sessions: bob
  ...
```

Selectors:

| Selector | What it returns |
|---|---|
| `--actor NAME` | the actor's events, plus findings and incidents that name or cite the actor |
| `--ip ADDRESS` | the address's events, plus findings and incidents from or citing it |
| `--rule RULE_ID` | the findings for that rule, with the evidence events they cite |
| `--event EVENT_ID` | the event, plus every finding and incident that cites it |

Exactly one selector is required; the CLI rejects zero or several. Findings are
attributed through two paths: a direct match on actor, address, or rule, or
membership of a cited evidence event. The second path matters for password spray:
the finding names the source address and the synthetic actor `multiple`, so a
targeted account is still connected to the incident through its own failed-login
event.

`investigate` is read-only. It runs the same detection and correlation as `run`,
but it does not write an audit file, does not apply approvals, and cannot execute
an action. Action status is always `proposed`.

`--format json` returns the same structure for downstream use: selector, summary,
events, findings, incident summaries, actions, ATT&CK techniques, related actors,
and related sources. Use `--output PATH` to write the result to a file.

## Approval model

The agent has two separate capabilities:

1. **Read** - it can query the event store and build a timeline.
2. **Propose** - it can create actions with a target, reason, risk, blast radius,
   and evidence.

It cannot execute. Execution is a separate step:

```bash
# keep everything pending
triage-agent run data/sample_events.jsonl

# approve selected actions, including a protected critical one
triage-agent run data/sample_events.jsonl --approve ACT-001,ACT-003

# approve every non-critical action
triage-agent run data/sample_events.jsonl --approve-all

# also approve critical-risk actions
triage-agent run data/sample_events.jsonl --approve-all --approve-all-critical
```

`--approve-all` deliberately leaves `critical` actions pending. They require an
explicit action id or `--approve-all-critical`. The audit log records the
`protected-critical` decision instead of silently approving them.

Approved actions go through `ActionExecutor`, which is deliberately simulated. It
returns a message like `simulated block_ip on 198.51.100.23` and never calls a real
API. The audit log records both the approval decision and the simulated execution.

## Tamper-evident audit

Each audit entry contains `prev_hash` and `hash`. The first entry starts from a
fixed genesis hash; every later entry commits to the previous one. Verify a run
offline:

```bash
triage-agent run data/sample_events.jsonl \
  --audit-out audit/run.jsonl \
  --head-out audit/run.head
triage-agent audit verify audit/run.jsonl --head-file audit/run.head
```

```text
audit ok: 25 entries
head: 3f4c9a...
```

Editing a payload, reordering entries, or breaking the chain is detected. The head
file is written after the run and stored separately. Passing it to `audit verify`
also detects truncation of the final entries, which the chain alone cannot catch.
Keep the head outside the audit directory if the threat model includes an attacker
who can rewrite both files.

## Configuration

Copy `triage.example.toml` to `triage.toml`, edit it, and pass it with `--config`:

```toml
[correlation]
window_minutes = 120

[rules.brute-force]
enabled = true
threshold = 5
minutes = 10

[rules.data-read-surge]
enabled = true
threshold = 10
minutes = 5

[rules.authorization-probing]
enabled = true
threshold = 5
minutes = 10

[[suppressions]]
rule_id = "data-read-surge"
actor = "backup-service"
reason = "Scheduled nightly export"
```

Configuration is validated. Unknown rules, unknown rule parameters, unknown
suppression rules, invalid TOML, wrong value types, and non-positive windows or
rule parameters produce an explicit error instead of being ignored. `enabled`
must be a boolean, and numeric rule parameters must be positive integers.

## Event format

One JSON object per line. A JSON Schema is included at
[`schema/event.schema.json`](schema/event.schema.json).

```json
{
  "event_id": "evt-0010",
  "timestamp": "2026-12-01T02:10:00+00:00",
  "actor": "bob",
  "action": "auth:login",
  "outcome": "failure",
  "source_ip": "198.51.100.23",
  "resource": "console",
  "user_agent": "Mozilla/5.0"
}
```

Required fields: `event_id`, `timestamp`, `actor`, `action`, `outcome`,
`source_ip`. `resource` and `user_agent` are optional. Timestamps must be ISO 8601
with a timezone. Event ids must be unique across all input files, because findings
cite them as evidence; a duplicate is rejected at load time.

## Output formats

- `text` - terminal triage summary (default)
- `markdown` - incident report with findings, evidence, and action tables
- `json` - machine-readable run, incidents, timelines, and actions
- `html` - self-contained report with inline CSS, no external assets

`investigate` supports `text` and `json`. Use `--output PATH` with any format to
write a file instead of stdout.

## Project layout

```text
security-triage-agent/
├── data/
│   ├── expected_findings.json
│   ├── holdout_events.jsonl
│   ├── holdout_expected.json
│   └── sample_events.jsonl
├── docs/
│   └── design.md
├── schema/
│   └── event.schema.json
├── src/security_triage_agent/
│   ├── agent.py       correlation, investigation, response planning
│   ├── cli.py         command-line interface
│   ├── config.py      TOML configuration and suppressions
│   ├── investigate.py focused actor, address, rule, or event view
│   ├── models.py      events, findings, actions, incidents, audit entries
│   ├── policy.py      approvals, critical guard, simulated executor, audit chain
│   ├── report.py      text, markdown, JSON, and HTML rendering
│   ├── rules.py       detection rules and config validation
│   └── store.py       JSONL event loading and search
├── tests/
└── triage.example.toml
```

## Design boundaries

- **Read-only by construction.** The investigation agent only receives an
  `EventStore`. It has no executor reference.
- **Approval is explicit.** `ActionExecutor` refuses any action not marked
  `approved`.
- **Critical actions are protected.** A blanket approval does not touch them.
- **Execution is simulated.** There is no cloud SDK, shell, or network client.
- **Audit is separate from stdout.** Reports go to stdout or a file; decisions go to
  a hash-chained JSONL audit file.
- **Planner is an interface.** `RuleBasedPlanner` is the baseline. Another planner
  can implement the same protocol without touching approval, execution, or
  reporting.
- **Logs are data, not instructions.** Detection and reporting never interpret log
  text as a command.
- **Terminal output is escaped.** Control characters from log data are shown as
  `\xNN`, so an ANSI or OSC sequence cannot drive the terminal.

## Limitations

- Detections are thresholds over a single event stream. There is no baseline
  learning, entity graph, or cross-source correlation beyond actor and source IP.
- Correlation merges only on actor plus source address within a time window. It does
  not infer shared infrastructure or lateral movement.
- The sample and holdout data are synthetic and small. Precision and recall on
  them say nothing about production performance, and the holdout deliberately
  keeps a known false alarm and a known miss.
- The executor is simulated. There are no integrations with cloud, identity, or
  network controls.
- The audit chain detects edits, insertions, and reordering. Truncation of the final
  entries is only detected when the head hash is stored separately with `--head-out`
  and supplied to `audit verify`; the chain alone cannot prove it saw every entry.
- ATT&CK mappings are rule-level, not per-event. They label the behaviour a rule
  covers, not a confirmed adversary technique.
- `investigate` uses exact selectors. It does not do substring, wildcard, or fuzzy
  matching, and it does not expand a selector through shared infrastructure.
- Timestamps are assumed to be ISO 8601 and timezone-aware.

## Development

```bash
ruff check .
ruff format --check .
pytest --cov=security_triage_agent --cov-branch
triage-agent eval data/sample_events.jsonl data/expected_findings.json
triage-agent eval data/holdout_events.jsonl data/holdout_expected.json
triage-agent investigate data/sample_events.jsonl --actor bob
triage-agent run data/sample_events.jsonl --format html --output report.html
triage-agent run data/sample_events.jsonl --audit-out audit/run.jsonl --head-out audit/run.head
triage-agent audit verify audit/run.jsonl --head-file audit/run.head
```

Quality baseline for v0.4.3: 175 tests, 97% branch coverage, CI on Python 3.11 and
3.12. The tuned sample corpus evaluates to precision 1.00 and recall 1.00; the
labelled holdout scores 0.80/0.80 by design.

## Security policy

See [SECURITY.md](SECURITY.md) for private vulnerability reporting and scope.

## License

MIT. See [LICENSE](LICENSE).
