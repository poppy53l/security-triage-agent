from __future__ import annotations

from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta

from security_triage_agent.models import Event, Finding
from security_triage_agent.store import EventStore


@dataclass(frozen=True, slots=True)
class Rule:
    rule_id: str
    name: str
    description: str
    severity: str
    detect: Callable[[EventStore], list[Finding]]


def _window(events: list[Event], start: int, minutes: int) -> list[Event]:
    if start >= len(events):
        return []
    end = events[start].timestamp + timedelta(minutes=minutes)
    window: list[Event] = []
    for event in events[start:]:
        if event.timestamp > end:
            break
        window.append(event)
    return window


def _dedupe(findings: list[Finding]) -> list[Finding]:
    merged: dict[tuple[str, str, str], Finding] = {}
    for finding in findings:
        key = (finding.rule_id, finding.actor, finding.source_ip)
        current = merged.get(key)
        if current is None:
            merged[key] = finding
            continue
        current.evidence = sorted(set(current.evidence) | set(finding.evidence))
        current.first_seen = min(current.first_seen, finding.first_seen)
        current.last_seen = max(current.last_seen, finding.last_seen)
        if finding.severity_rank > current.severity_rank:
            current.severity = finding.severity
    return sorted(
        merged.values(),
        key=lambda finding: (-finding.severity_rank, finding.first_seen, finding.rule_id),
    )


def detect_brute_force(
    store: EventStore, *, threshold: int = 5, minutes: int = 10
) -> list[Finding]:
    findings: list[Finding] = []
    by_ip: dict[str, list[Event]] = {}
    for event in store.all():
        if event.failed:
            by_ip.setdefault(event.source_ip, []).append(event)

    for source_ip, failures in by_ip.items():
        failures.sort(key=lambda event: event.timestamp)
        index = 0
        while index < len(failures):
            window = _window(failures, index, minutes)
            if len(window) < threshold:
                index += 1
                continue
            actor = Counter(event.actor for event in window).most_common(1)[0][0]
            evidence = [event.event_id for event in window]
            success = _first_success_after(
                store,
                actor=actor,
                source_ip=source_ip,
                after=window[-1].timestamp,
                minutes=30,
            )
            if success is not None:
                evidence.append(success.event_id)
            span = max(
                1,
                int((window[-1].timestamp - window[0].timestamp).total_seconds() // 60) + 1,
            )
            findings.append(
                Finding(
                    rule_id="brute-force",
                    rule_name="Repeated authentication failures",
                    severity="high",
                    title="Brute-force attempt against an account",
                    actor=actor,
                    source_ip=source_ip,
                    evidence=evidence,
                    summary=(
                        f"{len(window)} failed logins for {actor} from {source_ip} "
                        f"in {span} minute(s)."
                    ),
                    first_seen=window[0].timestamp,
                    last_seen=window[-1].timestamp,
                )
            )
            index += len(window)
    return _dedupe(findings)


def detect_privileged_after_failures(
    store: EventStore, *, threshold: int = 3, minutes: int = 30
) -> list[Finding]:
    findings: list[Finding] = []
    for event in store.all():
        if not (event.succeeded and event.privileged):
            continue
        since = event.timestamp - timedelta(minutes=minutes)
        failures = [
            failure
            for failure in store.by_actor(event.actor)
            if failure.failed and since <= failure.timestamp <= event.timestamp
        ]
        if len(failures) < threshold:
            continue
        evidence = sorted({failure.event_id for failure in failures} | {event.event_id})
        findings.append(
            Finding(
                rule_id="privileged-after-failures",
                rule_name="Privileged action after authentication failures",
                severity="critical",
                title="Possible account compromise leading to privilege use",
                actor=event.actor,
                source_ip=event.source_ip,
                evidence=evidence,
                summary=(
                    f"{event.actor} performed {event.action} from {event.source_ip} "
                    f"after {len(failures)} failed logins."
                ),
                first_seen=min(failure.timestamp for failure in failures),
                last_seen=event.timestamp,
            )
        )
    return _dedupe(findings)


def detect_data_read_surge(
    store: EventStore, *, threshold: int = 10, minutes: int = 5
) -> list[Finding]:
    findings: list[Finding] = []
    by_actor: dict[str, list[Event]] = {}
    for event in store.all():
        if event.succeeded and event.read:
            by_actor.setdefault(event.actor, []).append(event)

    for actor, reads in by_actor.items():
        reads.sort(key=lambda event: event.timestamp)
        index = 0
        while index < len(reads):
            window = _window(reads, index, minutes)
            if len(window) < threshold:
                index += 1
                continue
            ips = Counter(event.source_ip for event in window)
            source_ip = ips.most_common(1)[0][0]
            findings.append(
                Finding(
                    rule_id="data-read-surge",
                    rule_name="Burst of data reads",
                    severity="high",
                    title="Unusual burst of data reads",
                    actor=actor,
                    source_ip=source_ip,
                    evidence=[event.event_id for event in window],
                    summary=(
                        f"{actor} read {len(window)} objects from {source_ip} "
                        f"in {minutes} minute(s)."
                    ),
                    first_seen=window[0].timestamp,
                    last_seen=window[-1].timestamp,
                )
            )
            index += len(window)
    return _dedupe(findings)


def _first_success_after(
    store: EventStore, *, actor: str, source_ip: str, after: datetime, minutes: int
) -> Event | None:
    until = after + timedelta(minutes=minutes)
    for event in store.search(actor=actor, source_ip=source_ip, since=after, until=until):
        if event.succeeded:
            return event
    return None


def default_rules() -> list[Rule]:
    return [
        Rule(
            "brute-force",
            "Repeated authentication failures",
            "Five or more failed logins from one source within ten minutes.",
            "high",
            detect_brute_force,
        ),
        Rule(
            "privileged-after-failures",
            "Privileged action after authentication failures",
            "A successful privileged action after three or more recent failures.",
            "critical",
            detect_privileged_after_failures,
        ),
        Rule(
            "data-read-surge",
            "Burst of data reads",
            "Ten or more successful reads by one actor within five minutes.",
            "high",
            detect_data_read_surge,
        ),
    ]


def detect(store: EventStore, rules: list[Rule] | None = None) -> list[Finding]:
    findings: list[Finding] = []
    for rule in rules or default_rules():
        findings.extend(rule.detect(store))
    return _dedupe(findings)
