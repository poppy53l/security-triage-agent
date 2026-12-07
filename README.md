# Security Triage Agent

A local, read-only security triage agent. It reads authentication and cloud
activity logs, produces cited findings, and proposes response actions. Nothing
executes without explicit approval, and the executor is simulated.

The goal is a small, honest incident-triage loop:

```text
events -> detections -> investigation -> cited findings -> proposed actions
                                                              |
                                                     explicit approval
                                                              |
                                                     simulated execution
                                                              |
                                                          audit log
```

This is not a SIEM and not an autonomous responder. It is a compact reference
implementation of the part that matters: **the agent can read and propose, but a
human decides what runs.**

## Why this exists

Most log tools give you alerts. The hard part is the step after that: collect the
evidence, keep the timeline straight, and propose a proportionate response
without hiding the reasoning.

This project makes that step explicit and auditable:

- every finding cites event ids;
- every proposed action names its target, reason, risk, and incident;
- unapproved actions stay pending;
- every approval decision and execution is written to a JSONL audit log;
- the executor cannot touch a real system; it only records simulated actions.

## What it detects

| Rule | Severity | Logic |
|---|---|---|
| `brute-force` | high | five or more failed logins from one source within ten minutes |
| `privileged-after-failures` | critical | a successful privileged action after three or more recent failures |
| `data-read-surge` | high | ten or more successful reads by one actor within five minutes |

The sample corpus contains three incidents: a brute-force attempt, a privileged
action after that attempt, and a burst of data reads. It also contains benign
noise that should not fire.

## Example

```text
$ triage-agent run data/sample_events.jsonl
triage run: 2026-12-07T11:30:03+00:00
events: 31
incidents: 3
actions: 6 proposed, 0 executed (simulated)

INC-001 [CRITICAL] Possible account compromise leading to privilege use
  rule: privileged-after-failures
  actor: bob  source: 198.51.100.23
  bob performed iam:CreateAccessKey from 198.51.100.23 after 6 failed logins.
  evidence: evt-0010, evt-0011, evt-0012, evt-0013, evt-0014, evt-0015, evt-0017
  actions:
    ACT-001 disable_account        bob                risk=critical status=pending
    ACT-002 revoke_sessions        bob                risk=high     status=pending
```

With `--approve-all`, the statuses become `executed-simulated` and the audit log
records the decision. The action is still only simulated.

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
triage-agent run data/sample_events.jsonl --approve-all
```

Compare detections against the expected sample findings:

```bash
triage-agent eval data/sample_events.jsonl data/expected_findings.json
```

```text
expected: 3
detected: 3
true positives: 3
false positives: 0
false negatives: 0
precision: 1.00
recall: 1.00
```

## Approval model

The agent has two separate capabilities:

1. **Read** — it can query the event store and build a timeline.
2. **Propose** — it can create actions with a target, reason, risk, and evidence.

It cannot execute. Execution is a separate step:

```bash
# keep everything pending
triage-agent run data/sample_events.jsonl

# approve selected actions
triage-agent run data/sample_events.jsonl --approve ACT-001,ACT-003

# approve everything
triage-agent run data/sample_events.jsonl --approve-all
```

Approved actions go through `ActionExecutor`, which is deliberately simulated. It
returns a message like `simulated block_ip on 198.51.100.23` and never calls a
real API. The audit log records both the approval decision and the simulated
execution.

## Event format

One JSON object per line:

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
`source_ip`. `resource` and `user_agent` are optional.

## Output formats

- `text` — terminal triage summary (default)
- `markdown` — incident report with evidence and action tables
- `json` — machine-readable run, incidents, timelines, and actions

## Project layout

```text
security-triage-agent/
├── data/
│   ├── expected_findings.json
│   └── sample_events.jsonl
├── docs/
│   └── design.md
├── src/security_triage_agent/
│   ├── agent.py       read-only investigation and response planning
│   ├── cli.py         command-line interface
│   ├── models.py      events, findings, actions, incidents, audit entries
│   ├── policy.py      approvals, simulated executor, audit log
│   ├── report.py      text, markdown, and JSON rendering
│   ├── rules.py       detection rules
│   └── store.py       JSONL event loading and search
└── tests/
```

## Design boundaries

- **Read-only by construction.** The investigation agent only receives an
  `EventStore`. It has no executor reference.
- **Approval is explicit.** `ActionExecutor` refuses any action not marked
  `approved`.
- **Execution is simulated.** There is no cloud SDK, shell, or network client.
- **Audit is separate from stdout.** Reports go to stdout; decisions go to a JSONL
  audit file.
- **Planner is an interface.** `RuleBasedPlanner` is the baseline. A model-backed
  planner can implement the same protocol without touching approval, execution, or
  reporting.

## Limitations

- Detections are simple thresholds over a single event stream. There is no
  correlation across sources, no baselining, and no entity graph.
- The sample data is synthetic and small. Precision and recall on it say nothing
  about production performance.
- The executor is simulated. There are no integrations with cloud, identity, or
  network controls.
- The audit log is local JSONL. It is not tamper-evident and has no retention
  policy.
- The agent does not learn. Every run applies the same rules.
- Timestamps are assumed to be ISO 8601 and timezone-aware.

## Roadmap

- More rules: impossible travel, new administrative source, access-key creation
  followed by reads, and denial bursts.
- Better correlation: actor and source-IP graphs, rule suppression, and incident
  merging.
- A model-backed planner behind the existing `Planner` protocol.
- Action previews with expected blast radius.
- A tamper-evident audit format and a report viewer.
- A larger labelled corpus with per-rule precision and recall.

## Development

```bash
ruff check .
ruff format --check .
pytest --cov=security_triage_agent --cov-branch
triage-agent eval data/sample_events.jsonl data/expected_findings.json
```

## License

MIT. See [LICENSE](LICENSE).
