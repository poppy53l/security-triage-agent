from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Protocol

from security_triage_agent.models import Action, Event, Finding, Incident, TriageRun
from security_triage_agent.rules import detect
from security_triage_agent.store import EventStore, EventStoreError


@dataclass(frozen=True, slots=True)
class ActionSpec:
    kind: str
    target: str
    reason: str
    risk: str


class Planner(Protocol):
    """Maps a finding and its timeline to proposed actions.

    A model-backed planner can implement this protocol without changing the
    runner, reporting, approval, or audit code.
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
                ),
                ActionSpec(
                    "force_password_reset",
                    finding.actor,
                    "Account was targeted by a brute-force attempt.",
                    "medium",
                ),
            ]
        if finding.rule_id == "privileged-after-failures":
            return [
                ActionSpec(
                    "disable_account",
                    finding.actor,
                    "Privileged action followed a cluster of authentication failures.",
                    "critical",
                ),
                ActionSpec(
                    "revoke_sessions",
                    finding.actor,
                    "Active sessions may belong to an attacker.",
                    "high",
                ),
            ]
        if finding.rule_id == "data-read-surge":
            return [
                ActionSpec(
                    "restrict_data_access",
                    finding.actor,
                    "Unusual burst of data reads may indicate collection or exfiltration.",
                    "high",
                ),
                ActionSpec(
                    "notify_owner",
                    finding.actor,
                    "The account owner should confirm the activity.",
                    "low",
                ),
            ]
        return [
            ActionSpec(
                "notify_owner",
                finding.actor,
                f"Manual review required for {finding.rule_id}.",
                "low",
            )
        ]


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
    ) -> None:
        self.store = store
        self.planner = planner or RuleBasedPlanner()
        self.max_timeline = max_timeline

    def run(self) -> TriageRun:
        incidents: list[Incident] = []
        action_counter = 0
        for index, finding in enumerate(detect(self.store), start=1):
            timeline = self._timeline(finding)
            specs = self.planner.plan(finding, timeline)
            actions: list[Action] = []
            for spec in specs:
                action_counter += 1
                actions.append(
                    Action(
                        action_id=f"ACT-{action_counter:03d}",
                        kind=spec.kind,
                        target=spec.target,
                        reason=spec.reason,
                        risk=spec.risk,
                        evidence=list(finding.evidence),
                        incident=f"INC-{index:03d}",
                    )
                )
            incidents.append(
                Incident(
                    incident_id=f"INC-{index:03d}",
                    finding=finding,
                    timeline=timeline,
                    actions=actions,
                )
            )
        return TriageRun(
            started_at=datetime.now(UTC),
            event_count=len(self.store.all()),
            incidents=incidents,
        )

    def _timeline(self, finding: Finding) -> list[Event]:
        related: dict[str, Event] = {}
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
        evidence = set(finding.evidence)
        must_keep = [event for event in ordered if event.event_id in evidence]
        if len(must_keep) >= self.max_timeline:
            return must_keep[-self.max_timeline :]
        remaining = [event for event in ordered if event.event_id not in evidence]
        slots = max(0, self.max_timeline - len(must_keep))
        return sorted(must_keep + remaining[-slots:], key=lambda event: event.timestamp)
