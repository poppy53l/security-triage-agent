"""Focused investigation of a single selector.

The run command answers "what is in this log?". This module answers the next
question an analyst asks: "show me everything about this actor, address, rule,
or event, and how it fits into the incidents the agent already found."

It is read-only. Detection and correlation are re-run in memory so the
investigation can attach findings, incidents, and proposed actions to the
selector; nothing is approved or executed.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from security_triage_agent.agent import TriageAgent
from security_triage_agent.config import Config
from security_triage_agent.models import Action, Event, Finding, Incident
from security_triage_agent.store import EventStore, EventStoreError

SELECTOR_FLAGS = {
    "actor": "--actor",
    "source_ip": "--ip",
    "rule": "--rule",
    "event": "--event",
}


class InvestigationError(ValueError):
    """Raised when an investigation selector is missing or ambiguous."""


@dataclass(slots=True)
class Investigation:
    kind: str
    value: str
    events: list[Event]
    findings: list[Finding]
    incidents: list[Incident]
    actions: list[Action]

    @property
    def techniques(self) -> list[str]:
        return sorted({item for finding in self.findings for item in finding.techniques})

    def related(self, attribute: str) -> list[tuple[str, int]]:
        counts: dict[str, int] = {}
        for event in self.events:
            key = getattr(event, attribute)
            counts[key] = counts.get(key, 0) + 1
        return sorted(counts.items(), key=lambda item: (-item[1], item[0]))

    def to_dict(self) -> dict[str, Any]:
        return {
            "selector": {"kind": self.kind, "value": self.value},
            "summary": {
                "events": len(self.events),
                "findings": len(self.findings),
                "incidents": len(self.incidents),
                "actions": len(self.actions),
                "techniques": self.techniques,
            },
            "events": [event.to_dict() for event in self.events],
            "findings": [finding.to_dict() for finding in self.findings],
            "incidents": [
                {
                    "incident_id": incident.incident_id,
                    "severity": incident.severity,
                    "title": incident.title,
                    "actor": incident.actor,
                    "source_ip": incident.source_ip,
                    "rule_ids": incident.rule_ids,
                    "first_seen": incident.first_seen.isoformat(),
                    "last_seen": incident.last_seen.isoformat(),
                }
                for incident in self.incidents
            ],
            "actions": [action.to_dict() for action in self.actions],
            "related_actors": [
                {"actor": name, "events": count} for name, count in self.related("actor")
            ],
            "related_sources": [
                {"source_ip": name, "events": count} for name, count in self.related("source_ip")
            ],
        }


def _selector(
    *,
    actor: str | None,
    source_ip: str | None,
    rule: str | None,
    event: str | None,
) -> tuple[str, str]:
    chosen = [
        (kind, value)
        for kind, value in (
            ("actor", actor),
            ("source_ip", source_ip),
            ("rule", rule),
            ("event", event),
        )
        if value is not None
    ]
    if not chosen:
        raise InvestigationError("choose exactly one selector: --actor, --ip, --rule, or --event")
    if len(chosen) > 1:
        names = ", ".join(SELECTOR_FLAGS[kind] for kind, _ in chosen)
        raise InvestigationError(f"selectors are mutually exclusive: {names}")
    kind, value = chosen[0]
    value = value.strip()
    if not value:
        raise InvestigationError(f"{SELECTOR_FLAGS[kind]} must not be empty")
    return kind, value


def _select_events(store: EventStore, kind: str, value: str) -> list[Event]:
    if kind == "actor":
        return store.by_actor(value)
    if kind == "source_ip":
        return store.by_ip(value)
    if kind == "event":
        return [store.get(value)]
    return []


def _select_findings(
    store: EventStore,
    kind: str,
    value: str,
    events: list[Event],
    findings: list[Finding],
) -> list[Finding]:
    event_ids = {event.event_id for event in events}
    selected: list[Finding] = []
    for finding in findings:
        cites_selected = bool(event_ids & set(finding.evidence))
        if kind == "rule":
            matched = finding.rule_id == value
        elif kind == "actor":
            matched = finding.actor == value or cites_selected
        elif kind == "source_ip":
            matched = finding.source_ip == value or cites_selected
        else:
            matched = cites_selected
        if matched:
            selected.append(finding)
    selected.sort(
        key=lambda finding: (
            -finding.severity_rank,
            finding.first_seen,
            finding.rule_id,
        )
    )
    return selected


def investigate(
    store: EventStore,
    *,
    actor: str | None = None,
    source_ip: str | None = None,
    rule: str | None = None,
    event: str | None = None,
    config: Config | None = None,
) -> Investigation:
    """Build a focused view of one selector.

    Exactly one of ``actor``, ``source_ip``, ``rule``, or ``event`` is required.
    Findings are attributed to a selector either directly (the finding names the
    actor, address, or rule) or through a cited event. That second path matters
    for a targeted account in a password spray: the finding names the source and
    the synthetic actor "multiple", but its evidence includes the account.
    """
    kind, value = _selector(actor=actor, source_ip=source_ip, rule=rule, event=event)
    run = TriageAgent(store, config=config or Config()).run()
    events = _select_events(store, kind, value)
    findings = _select_findings(store, kind, value, events, run.findings)
    if kind == "rule":
        evidence_ids = {item for finding in findings for item in finding.evidence}
        events = []
        for event_id in evidence_ids:
            try:
                events.append(store.get(event_id))
            except EventStoreError:
                continue
        events.sort(key=lambda item: (item.timestamp, item.event_id))
    finding_ids = {id(finding) for finding in findings}
    incidents = [
        incident
        for incident in run.incidents
        if any(id(finding) in finding_ids for finding in incident.findings)
    ]
    actions = [action for incident in incidents for action in incident.actions]

    return Investigation(
        kind=kind,
        value=value,
        events=events,
        findings=findings,
        incidents=incidents,
        actions=actions,
    )
