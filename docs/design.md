# Design

## Goal

Turn a stream of security events into a small set of cited, correlated incidents,
then propose response actions without executing them.

The design optimises for four properties:

1. **Traceability** - every claim points at event ids.
2. **Separation of powers** - investigation cannot execute.
3. **Reversibility** - the default outcome is "nothing happened".
4. **Accountability** - the decision trail is hash-chained and verifiable.

## Components

```text
JSONL events
    |
    v
EventStore  --->  detection rules  --->  findings
                                            |
                                            v
                                       correlation
                                            |
                                            v
                                       TriageAgent
                                      /           \
                              timeline          actions
                                                    |
                                                    v
                                            approval policy
                                          (critical guard)
                                                    |
                                                    v
                                          simulated executor
                                                    |
                                                    v
                                            hash-chained audit
```

### `EventStore`

Loads JSONL, validates required fields, sorts by timestamp, and indexes by actor
and source IP. Search is in-memory and read-only. `by_actor` and `by_ip` return
copies so a caller cannot mutate the index.

### Detection rules

Each rule is a function over the store returning `Finding` objects. Rules are
small, testable, and independent. A finding carries:

- rule id and name;
- severity;
- actor and source IP;
- evidence event ids;
- a one-sentence summary;
- first and last seen timestamps;
- ATT&CK technique ids.

Six rules ship by default:

| Rule | ATT&CK | Logic |
|---|---|---|
| `brute-force` | T1110.001 | failed logins for one account from one source |
| `privileged-after-failures` | T1078 | privileged success after recent login failures |
| `data-read-surge` | T1530 | read burst by one actor |
| `password-spray` | T1110.003 | failed logins across many accounts from one source |
| `new-admin-source` | T1078 | privileged action from an unseen source |
| `authorization-probing` | T1078 | repeated denied non-login actions from one source |

`brute-force`, `password-spray`, and `privileged-after-failures` count only
authentication failures. `authorization-probing` handles denied non-login actions
such as API or storage calls. Keeping them separate means a client hammering
resources it cannot read does not look like a login attack, and a real login
attack is not diluted by permission errors.

Findings are deduplicated by `(rule_id, actor, source_ip)`. Suppressions are applied
after deduplication, so a suppression removes the merged finding, not one window of
it.

### Correlation

`correlate` groups findings into incidents. The key is the actor plus source
address. A finding joins an existing incident when its first-seen timestamp is
within `correlation.window_minutes` of that incident's last-seen timestamp. The
window is extended as findings merge.

Password spray findings use the synthetic actor `multiple`. To prevent unrelated
spray findings from merging through that string, the rule id is folded into the
actor portion of the key. Findings for different actors or different source
addresses never merge.

Incidents are ordered by highest severity first, then by first-seen time. Findings
inside an incident are ordered by severity, then time, then rule id.

### `TriageAgent`

The agent investigates each incident by pulling the actor history, the source-IP
history, and every evidence event. It builds a capped, ordered timeline and asks a
`Planner` for response actions.

Actions are deduplicated inside an incident by `(kind, target)`. If two findings
suggest the same action, the evidence sets are merged and the action is proposed
once.

The agent only receives an `EventStore`. It has no executor, no shell, and no
network client.

### `investigate`

`investigate` answers a selector question rather than an incident question. It
takes exactly one of an actor, source address, rule id, or event id, re-runs
detection and correlation in memory, and returns the matching events, findings,
incidents, actions, techniques, and related entities.

Findings are attributed to a selector through a direct match (actor, address, or
rule) or through a cited evidence event. The evidence path is what connects a
password-spray victim to the spray finding: the finding names the source address
and the synthetic actor `multiple`, while the victim appears only in the cited
login events.

A rule selector expands the finding's evidence ids into full events. The result is
read-only: no audit entry, no approval, no execution. This keeps a pivot cheap
and safe to run while an analyst is still deciding what happened.

### `Planner`

`RuleBasedPlanner` maps a rule id to a small set of actions. Each action includes a
target, reason, risk, and blast radius. The protocol is intentionally narrow:

```python
def plan(finding: Finding, timeline: list[Event]) -> list[ActionSpec]
```

Another planner can be added without changing the approval, execution, or reporting
layers.

### Approval policy and executor

`apply_approvals` marks actions as `approved` or `pending`, records the decision,
and sends approved actions to `ActionExecutor`.

Critical-risk actions are protected. `approve_all` approves only non-critical
actions; a critical action requires an explicit action id or
`approve_all_critical`. The audit log records `protected-critical` when a blanket
approval skips one.

`ActionExecutor` refuses any action whose status is not `approved`. When it does
run, it only returns a simulated result. The status becomes `executed-simulated`.

### Audit log

Every run writes JSONL entries for:

- `run_started`;
- each `incident`;
- each `finding`;
- each `approval_decision`;
- each `action_executed`;
- `run_completed`.

Each entry carries `prev_hash` and `hash`. The first entry uses a fixed genesis
hash. The next entry commits to the previous hash, and so on:

```text
hash_n = SHA-256(timestamp || kind || canonical_json(payload) || hash_{n-1})
```

`triage-agent audit verify` recomputes the chain. An edited payload, inserted entry,
or reordered entry fails verification. The chain alone cannot prove it saw the final
entries: an attacker could truncate the file at an earlier valid prefix. `run
--head-out` writes the head hash to a separate file after the run, and `audit verify
--head-file` (or `--expect-head`) compares it. A mismatch means the file was
truncated or replaced. The head should live outside the audit directory when the
threat model includes an attacker who can rewrite both.

## Configuration

`triage.example.toml` documents the format. Configuration covers:

- correlation window;
- per-rule enable/disable;
- per-rule parameters;
- suppressions with an optional actor, source IP, and reason.

Validation rejects unknown top-level keys, unknown rule ids, unknown rule
parameters, unknown suppression rules, invalid TOML, and non-positive windows.

## Trust boundaries

| Input | Trust |
|---|---|
| Event records | untrusted data, never instructions |
| Rule configuration | trusted code and trusted operator input |
| Agent output | advisory, not authority |
| Approval input | trusted operator action |
| Executor | simulated, no external side effects |

The agent treats log content as data. It does not interpret a log line as an
instruction, which keeps the failure mode different from a general tool-using
system.

## Invariants

- An action cannot be executed unless its status is `approved`.
- A critical action cannot be approved by `approve_all` alone.
- The investigation agent cannot access the executor.
- The default run executes nothing.
- Every action belongs to exactly one incident.
- Every finding has at least one evidence event id in practice; an empty evidence
  list is only possible for a hand-built finding.
- The timeline is sorted and capped, but evidence events are retained.
- Every audit entry commits to the previous one.
- Every finding carries at least one ATT&CK technique id.
- Authentication and authorization failures are counted by different rules.
- An investigation selects exactly one of actor, address, rule, or event.
- An investigation is read-only: it cannot approve, execute, or write audit
  entries.

## Failure modes considered

| Failure | Handling |
|---|---|
| Duplicate findings from overlapping windows | dedupe by rule, actor, and IP |
| Related findings presented as separate alerts | correlate by actor, IP, and time |
| Password spray merging through a synthetic actor | fold rule id into the key |
| Huge timelines | cap, but keep evidence events |
| Critical action approved by habit | explicit critical guard |
| Missing event file | explicit error, non-zero exit |
| Malformed JSONL | line-numbered error |
| Invalid configuration | explicit error, non-zero exit |
| Approval typo | unknown ids simply approve nothing |
| Accidental execution | executor requires `approved` status and is simulated |
| Audit edited after the fact | hash chain verification |
| Audit truncated after the fact | external head checkpoint |
| Permission denials counted as login failures | authentication-only login rules |
| Duplicate event ids making evidence ambiguous | rejected at load time |
| Ambiguous investigation selector | exactly one is required; zero or several is an error |
| Spray victim hidden behind a synthetic actor | findings matched through cited evidence |
| Investigation mistaken for response | no approval or execution path is reachable |
| Report mistaken for action | status is printed on every action |
| HTML report injection | all report values are HTML-escaped |
| Terminal control sequences in log data | output escapes control characters |
| Malformed expected-findings file | explicit error, non-zero exit |

## What changes for real execution

Real integrations would need:

- a signed approval record, not a CLI flag;
- idempotency keys per action;
- preconditions and postcondition checks;
- a rollback plan for each action kind;
- rate limits and blast-radius limits;
- an external witness or signed head for the audit chain, rather than a plain head
  file that an attacker may also rewrite;
- an explicit separation between the approval service and the executor.

The current code keeps those concerns out of scope on purpose. Adding them is the
next project, not a hidden feature of this one.

## Non-goals

- Replacing a SIEM.
- Autonomous response.
- Threat hunting across multiple data sources.
- Real cloud or identity integrations.
- Learning from analyst feedback.
