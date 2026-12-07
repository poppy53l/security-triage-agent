# Design

## Goal

Turn a stream of security events into a small set of cited incidents, then
propose response actions without executing them.

The design optimises for three properties:

1. **Traceability** — every claim points at event ids.
2. **Separation of powers** — investigation cannot execute.
3. **Reversibility** — the default outcome is "nothing happened".

## Components

```text
JSONL events
    |
    v
EventStore  --->  detection rules  --->  findings
                                            |
                                            v
                                       TriageAgent
                                      /           \
                              timeline          actions
                                                    |
                                                    v
                                            approval policy
                                                    |
                                                    v
                                          simulated executor
                                                    |
                                                    v
                                                audit log
```

### `EventStore`

Loads JSONL, validates required fields, sorts by timestamp, and indexes by actor
and source IP. Search is in-memory and read-only.

### Detection rules

Each rule is a function over the store returning `Finding` objects. Rules are
small, testable, and independent. A finding carries:

- rule id and name;
- severity;
- actor and source IP;
- evidence event ids;
- a one-sentence summary;
- first and last seen timestamps.

Findings are deduplicated by `(rule_id, actor, source_ip)` so overlapping windows
do not create duplicate incidents.

### `TriageAgent`

The agent investigates each finding by pulling the actor history, the source-IP
history, and the evidence events. It builds a capped, ordered timeline and asks a
`Planner` for response actions.

The agent only receives an `EventStore`. It has no executor, no shell, and no
network client.

### `Planner`

`RuleBasedPlanner` maps a rule id to a small set of actions. The protocol is
intentionally narrow:

```python
def plan(finding: Finding, timeline: list[Event]) -> list[ActionSpec]
```

A model-backed planner can be added without changing the approval, execution, or
reporting layers.

### Approval policy and executor

`apply_approvals` marks actions as `approved` or `pending`, records the decision,
and sends approved actions to `ActionExecutor`.

`ActionExecutor` refuses any action whose status is not `approved`. When it does
run, it only returns a simulated result. The status becomes
`executed-simulated`.

### Audit log

Every run writes JSONL entries for:

- `run_started`;
- each `finding`;
- each `approval_decision`;
- each `action_executed`;
- `run_completed`.

The audit log is separate from the human report. The report can be rendered in
text, markdown, or JSON.

## Trust boundaries

| Input | Trust |
|---|---|
| Event records | untrusted data, never instructions |
| Rule configuration | trusted code |
| Agent output | advisory, not authority |
| Approval input | trusted operator action |
| Executor | simulated, no external side effects |

The agent treats log content as data. It does not interpret a log line as an
instruction, which keeps the failure mode different from a general tool-using
agent.

## Invariants

- An action cannot be executed unless its status is `approved`.
- The investigation agent cannot access the executor.
- The default run executes nothing.
- Every action belongs to exactly one incident.
- Every finding has at least one evidence event id.
- The timeline is sorted and capped.

## Failure modes considered

| Failure | Handling |
|---|---|
| Duplicate findings from overlapping windows | dedupe by rule, actor, and IP |
| Huge timelines | cap, but keep evidence events |
| Missing event file | explicit error, non-zero exit |
| Malformed JSONL | line-numbered error |
| Approval typo | unknown ids simply approve nothing |
| Accidental execution | executor requires `approved` status and is simulated |
| Report mistaken for action | status is printed on every action |

## What changes for real execution

Real integrations would need:

- a signed approval record, not a CLI flag;
- idempotency keys per action;
- preconditions and postcondition checks;
- a rollback plan for each action kind;
- rate limits and blast-radius limits;
- a tamper-evident audit store;
- an explicit separation between the approval service and the executor.

The current code keeps those concerns out of scope on purpose. Adding them is the
next project, not a hidden feature of this one.

## Non-goals

- Replacing a SIEM.
- Autonomous response.
- Threat hunting across multiple data sources.
- Real cloud or identity integrations.
- Model training or fine-tuning.
