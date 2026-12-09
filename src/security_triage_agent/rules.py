from __future__ import annotations

from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from security_triage_agent.config import Config, ConfigError
from security_triage_agent.models import Event, Finding
from security_triage_agent.store import EventStore


@dataclass(frozen=True, slots=True)
class Rule:
    rule_id: str
    name: str
    description: str
    severity: str
    detect: Callable[..., list[Finding]]
    defaults: dict[str, Any] = field(default_factory=dict)
    techniques: tuple[str, ...] = ()


ATTACK_TECHNIQUES: dict[str, tuple[str, ...]] = {
    "brute-force": ("T1110.001",),
    "privileged-after-failures": ("T1078",),
    "data-read-surge": ("T1530",),
    "password-spray": ("T1110.003",),
    "new-admin-source": ("T1078",),
    "authorization-probing": ("T1078",),
}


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
    by_key: dict[tuple[str, str], list[Event]] = {}
    for event in store.all():
        if event.failed and event.authentication:
            by_key.setdefault((event.source_ip, event.actor), []).append(event)

    for (source_ip, actor), failures in by_key.items():
        failures.sort(key=lambda event: event.timestamp)
        index = 0
        while index < len(failures):
            window = _window(failures, index, minutes)
            if len(window) < threshold:
                index += 1
                continue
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
            if failure.failed
            and failure.authentication
            and since <= failure.timestamp <= event.timestamp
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


def detect_password_spray(
    store: EventStore, *, threshold: int = 5, minutes: int = 10
) -> list[Finding]:
    findings: list[Finding] = []
    by_ip: dict[str, list[Event]] = {}
    for event in store.all():
        if event.failed and event.authentication:
            by_ip.setdefault(event.source_ip, []).append(event)

    for source_ip, failures in by_ip.items():
        failures.sort(key=lambda event: event.timestamp)
        index = 0
        while index < len(failures):
            window = _window(failures, index, minutes)
            actors = {event.actor for event in window}
            if len(actors) < threshold:
                index += 1
                continue
            findings.append(
                Finding(
                    rule_id="password-spray",
                    rule_name="Authentication failures across many accounts",
                    severity="high",
                    title="Password spray across multiple accounts",
                    actor="multiple",
                    source_ip=source_ip,
                    evidence=[event.event_id for event in window],
                    summary=(
                        f"{len(window)} failed logins across {len(actors)} accounts "
                        f"from {source_ip} in {minutes} minute(s)."
                    ),
                    first_seen=window[0].timestamp,
                    last_seen=window[-1].timestamp,
                )
            )
            index += len(window)
    return _dedupe(findings)


def detect_new_admin_source(store: EventStore) -> list[Finding]:
    findings: list[Finding] = []
    for event in store.all():
        if not (event.succeeded and event.privileged):
            continue
        prior_logins = [
            prior
            for prior in store.by_actor(event.actor)
            if prior.succeeded and not prior.privileged and prior.timestamp < event.timestamp
        ]
        known_ips = {prior.source_ip for prior in prior_logins}
        if not known_ips or event.source_ip in known_ips:
            continue
        cited = prior_logins[-3:]
        evidence = [prior.event_id for prior in cited] + [event.event_id]
        findings.append(
            Finding(
                rule_id="new-admin-source",
                rule_name="Privileged action from a new source address",
                severity="high",
                title="Privileged action from a new source address",
                actor=event.actor,
                source_ip=event.source_ip,
                evidence=evidence,
                summary=(
                    f"{event.actor} performed {event.action} from {event.source_ip}, "
                    f"which has not been used for a successful login before."
                ),
                first_seen=cited[0].timestamp,
                last_seen=event.timestamp,
            )
        )
    return _dedupe(findings)


def detect_authorization_probing(
    store: EventStore, *, threshold: int = 5, minutes: int = 10
) -> list[Finding]:
    """Flag repeated denied non-authentication actions for one actor and source.

    Authentication failures are handled by the brute-force rule. This rule
    covers authorization failures against APIs, storage, or other resources,
    which usually indicate permission probing or a broken client.
    """

    findings: list[Finding] = []
    by_key: dict[tuple[str, str], list[Event]] = {}
    for event in store.all():
        if event.failed and not event.authentication:
            by_key.setdefault((event.source_ip, event.actor), []).append(event)

    for (source_ip, actor), failures in by_key.items():
        failures.sort(key=lambda event: event.timestamp)
        index = 0
        while index < len(failures):
            window = _window(failures, index, minutes)
            if len(window) < threshold:
                index += 1
                continue
            findings.append(
                Finding(
                    rule_id="authorization-probing",
                    rule_name="Repeated authorization failures",
                    severity="medium",
                    title="Repeated authorization failures from one source",
                    actor=actor,
                    source_ip=source_ip,
                    evidence=[event.event_id for event in window],
                    summary=(
                        f"{len(window)} denied actions for {actor} from {source_ip} "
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
            "Five or more failed logins for one account from one source within ten minutes.",
            "high",
            detect_brute_force,
            {"threshold": 5, "minutes": 10},
            ATTACK_TECHNIQUES["brute-force"],
        ),
        Rule(
            "privileged-after-failures",
            "Privileged action after authentication failures",
            "A successful privileged action after three or more recent failures.",
            "critical",
            detect_privileged_after_failures,
            {"threshold": 3, "minutes": 30},
            ATTACK_TECHNIQUES["privileged-after-failures"],
        ),
        Rule(
            "data-read-surge",
            "Burst of data reads",
            "Ten or more successful reads by one actor within five minutes.",
            "high",
            detect_data_read_surge,
            {"threshold": 10, "minutes": 5},
            ATTACK_TECHNIQUES["data-read-surge"],
        ),
        Rule(
            "password-spray",
            "Authentication failures across many accounts",
            "Failed logins for five or more distinct accounts from one source within ten minutes.",
            "high",
            detect_password_spray,
            {"threshold": 5, "minutes": 10},
            ATTACK_TECHNIQUES["password-spray"],
        ),
        Rule(
            "new-admin-source",
            "Privileged action from a new source address",
            "A privileged action from an address not previously used for a successful login.",
            "high",
            detect_new_admin_source,
            {},
            ATTACK_TECHNIQUES["new-admin-source"],
        ),
        Rule(
            "authorization-probing",
            "Repeated authorization failures",
            "Five or more denied non-login actions for one actor and source within ten minutes.",
            "medium",
            detect_authorization_probing,
            {"threshold": 5, "minutes": 10},
            ATTACK_TECHNIQUES["authorization-probing"],
        ),
    ]


def effective_params(rule: Rule, config: Config | None = None) -> dict[str, Any]:
    config = config or Config()
    params = dict(rule.defaults)
    params.update(config.settings_for(rule.rule_id).params)
    return params


def validate_config(config: Config, rules: list[Rule] | None = None) -> None:
    """Reject rule ids, rule parameters, and suppressions that cannot work."""

    rules = rules or default_rules()
    by_id = {rule.rule_id: rule for rule in rules}
    unknown_rules = sorted(set(config.rules) - set(by_id))
    if unknown_rules:
        raise ConfigError(f"config references unknown rule(s): {', '.join(unknown_rules)}")
    for rule_id, settings in config.rules.items():
        defaults = by_id[rule_id].defaults
        unknown_params = sorted(set(settings.params) - set(defaults))
        if unknown_params:
            raise ConfigError(
                f"config for {rule_id} has unknown parameter(s): {', '.join(unknown_params)}"
            )
        for key, value in settings.params.items():
            if isinstance(defaults[key], int):
                if isinstance(value, bool) or not isinstance(value, int):
                    raise ConfigError(f"config for {rule_id} parameter {key} must be an integer")
                if value <= 0:
                    raise ConfigError(f"config for {rule_id} parameter {key} must be positive")
    for suppression in config.suppressions:
        if suppression.rule_id not in by_id:
            raise ConfigError(f"suppression references unknown rule: {suppression.rule_id}")


def detect(
    store: EventStore,
    rules: list[Rule] | None = None,
    config: Config | None = None,
) -> list[Finding]:
    config = config or Config()
    validated_rules = rules or default_rules()
    validate_config(config, validated_rules)
    findings: list[Finding] = []
    for rule in validated_rules:
        settings = config.settings_for(rule.rule_id)
        if not settings.enabled:
            continue
        for finding in rule.detect(store, **effective_params(rule, config)):
            finding.techniques = list(rule.techniques)
            findings.append(finding)
    deduped = _dedupe(findings)
    return [finding for finding in deduped if not config.is_suppressed(finding)]
