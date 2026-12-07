from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Protocol
from uuid import uuid4

from security_triage_agent.config import Config
from security_triage_agent.models import Action, Event, Finding, Incident, TriageRun
from security_triage_agent.rules import detect
from security_triage_agent.store import EventStore, EventStoreError


@dataclass(frozen=True, slots=True)
class ActionSpec:
    kind: str
    target: str
    reason: str
    risk: str
    blast_radius: str


class Planner(Protocol):
    """Maps a finding and its timeline to proposed actions.

    Another planner can implement this protocol without changing the runner,
    reporting, approval, or audit code.
    """

    def plan(self, finding: Finding, timeline: list[Event]) -> list[ActionSpec]: ...


class RuleBasedPlanner:
    """Deterministic response planning for the baseline agent."""

    def plan(self, finding: Finding, timeline: list[Event]) -> list[ActionSpec]:
        if finding.rule_id == "brute-force":
            return [
                ActionSpec(
                    "block_ip",
                    finding.source_ip,
                    "Source address produced repeated authentication failures.",
                    "high",
                    f"All traffic from {finding.source_ip}",
                ),
                ActionSpec(
                    "force_password_reset",
                    finding.actor,
                    "Account was targeted by a brute-force attempt.",
                    "medium",
                    f"One account sign-in: {finding.actor}",
                ),
            ]
        if finding.rule_id == "privileged-after-failures":
            return [
                ActionSpec(
                    "disable_account",
                    finding.actor,
                    "Privileged action followed a cluster of authentication failures.",
                    "critical",
                    f"One account and its active sessions: {finding.actor}",
                ),
                ActionSpec(
                    "revoke_sessions",
                    finding.actor,
                    "Active sessions may belong to an attacker.",
                    "high",
                    f"Active sessions for {finding.actor}",
                ),
            ]
        if finding.rule_id == "data-read-surge":
            return [
                ActionSpec(
                    "restrict_data_access",
                    finding.actor,
                    "Unusual burst of data reads may indicate collection or exfiltration.",
                    "high",
                    f"Read access for {finding.actor}",
                ),
                ActionSpec(
                    "notify_owner",
                    finding.actor,
                    "The account owner should confirm the activity.",
                    "low",
                    "No system change; notification only",
                ),
            ]
        if finding.rule_id == "password-spray":
            return [
                ActionSpec(
                    "block_ip",
                    finding.source_ip,
                    "One source attempted logins across multiple accounts.",
                    "high",
                    f"All traffic from {finding.source_ip}",
                ),
                ActionSpec(
                    "notify_owner",
                    "security-team",
                    "The identity team should review the targeted accounts.",
                    "low",
                    "No system change; notification only",
                ),
            ]
        if finding.rule_id == "new-admin-source":
            return [
                ActionSpec(
                    "revoke_sessions",
                    finding.actor,
                    "A privileged action came from a previously unseen source address.",
                    "high",
                    f"Active sessions for {finding.actor}",
                ),
                ActionSpec(
                    "notify_owner",
                    finding.actor,
                    "The account owner should confirm the privileged action and source.",
                    "low",
                    "No system change; notification only",
                ),
            ]
        if finding.rule_id == "authorization-probing":
            return [
                ActionSpec(
                    "notify_owner",
                    finding.actor,
                    "Repeated denied actions may indicate permission probing or a broken client.",
                    "low",
                    "No system change; notification only",
                ),
                ActionSpec(
                    "review_permissions",
                    finding.actor,
                    "Confirm the account needs these permissions or the activity is malicious.",
                    "low",
                    "No system change; access review only",
                ),
            ]
        return [
            ActionSpec(
                "notify_owner",
                finding.actor,
                f"Manual review required for {finding.rule_id}.",
                "low",
                "No system change; manual review only",
            )
        ]


def correlation_key(finding: Finding) -> tuple[str, str]:
    """Return the entity key used to merge findings into incidents.

    Password spray findings use the synthetic actor ``multiple``. That string
    must not cause unrelated spray findings to merge, so the rule id is folded
    into the actor portion of the key.
    """

    actor = finding.actor if finding.actor != "multiple" else f"multiple:{finding.rule_id}"
    return (actor, finding.source_ip)


def correlate(findings: list[Finding], *, window_minutes: int = 120) -> list[list[Finding]]:
    """Group findings for the same actor and source address into incidents."""

    ordered = sorted(
        findings,
        key=lambda finding: (finding.first_seen, -finding.severity_rank, finding.rule_id),
    )
    groups: list[list[Finding]] = []
    keys: list[tuple[str, str]] = []
    last_seen: list[datetime] = []

    for finding in ordered:
        key = correlation_key(finding)
        target: int | None = None
        for index in range(len(groups) - 1, -1, -1):
            if keys[index] != key:
                continue
            if finding.first_seen - last_seen[index] <= timedelta(minutes=window_minutes):
                target = index
                break
        if target is None:
            groups.append([finding])
            keys.append(key)
            last_seen.append(finding.last_seen)
            continue
        groups[target].append(finding)
        last_seen[target] = max(last_seen[target], finding.last_seen)

    for group in groups:
        group.sort(
            key=lambda finding: (-finding.severity_rank, finding.first_seen, finding.rule_id)
        )
    groups.sort(
        key=lambda group: (
            -max(finding.severity_rank for finding in group),
            min(finding.first_seen for finding in group),
        )
    )
    return groups


class TriageAgent:
    """Read-only investigation agent.

    The agent can read the event store and propose actions. It has no execution
    capability; approval and execution are handled separately.
    """

    def __init__(
        self,
        store: EventStore,
        *,
        planner: Planner | None = None,
        max_timeline: int = 30,
        config: Config | None = None,
        correlation_window_minutes: int | None = None,
    ) -> None:
        self.store = store
        self.planner = planner or RuleBasedPlanner()
        self.max_timeline = max_timeline
        self.config = config or Config()
        self.correlation_window_minutes = (
            correlation_window_minutes
            if correlation_window_minutes is not None
            else self.config.correlation_window_minutes
        )

    def run(self) -> TriageRun:
        started_at = datetime.now(UTC)
        findings = detect(self.store, config=self.config)
        groups = correlate(findings, window_minutes=self.correlation_window_minutes)

        incidents: list[Incident] = []
        action_counter = 0
        for index, group in enumerate(groups, start=1):
            incident_id = f"INC-{index:03d}"
            timeline = self._timeline(group)
            actions, action_counter = self._actions(group, timeline, incident_id, action_counter)
            incidents.append(
                Incident(
                    incident_id=incident_id,
                    findings=group,
                    timeline=timeline,
                    actions=actions,
                )
            )

        return TriageRun(
            run_id=f"RUN-{started_at.strftime('%Y%m%dT%H%M%SZ')}-{uuid4().hex[:6]}",
            started_at=started_at,
            event_count=len(self.store.all()),
            incidents=incidents,
        )

    def _actions(
        self,
        findings: list[Finding],
        timeline: list[Event],
        incident_id: str,
        counter: int,
    ) -> tuple[list[Action], int]:
        planned: dict[tuple[str, str], tuple[ActionSpec, list[str]]] = {}
        for finding in findings:
            for spec in self.planner.plan(finding, timeline):
                key = (spec.kind, spec.target)
                existing = planned.get(key)
                if existing is None:
                    planned[key] = (spec, list(finding.evidence))
                    continue
                existing_spec, evidence = existing
                planned[key] = (
                    existing_spec,
                    sorted(set(evidence) | set(finding.evidence)),
                )

        actions: list[Action] = []
        for spec, evidence in planned.values():
            counter += 1
            actions.append(
                Action(
                    action_id=f"ACT-{counter:03d}",
                    kind=spec.kind,
                    target=spec.target,
                    reason=spec.reason,
                    risk=spec.risk,
                    blast_radius=spec.blast_radius,
                    evidence=evidence,
                    incident=incident_id,
                )
            )
        return actions, counter

    def _timeline(self, findings: list[Finding]) -> list[Event]:
        related: dict[str, Event] = {}
        for finding in findings:
            if finding.actor != "multiple":
                for event in self.store.by_actor(finding.actor):
                    related[event.event_id] = event
            for event in self.store.by_ip(finding.source_ip):
                related[event.event_id] = event
            for event_id in finding.evidence:
                try:
                    related[event_id] = self.store.get(event_id)
                except EventStoreError:
                    continue

        ordered = sorted(related.values(), key=lambda event: (event.timestamp, event.event_id))
        if len(ordered) <= self.max_timeline:
            return ordered

        evidence = {event_id for finding in findings for event_id in finding.evidence}
        must_keep = [event for event in ordered if event.event_id in evidence]
        if len(must_keep) >= self.max_timeline:
            return must_keep[-self.max_timeline :]
        remaining = [event for event in ordered if event.event_id not in evidence]
        slots = max(0, self.max_timeline - len(must_keep))
        return sorted(must_keep + remaining[-slots:], key=lambda event: event.timestamp)
