from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from security_triage_agent.config import Config, ConfigError, RuleSettings, Suppression
from security_triage_agent.models import Event
from security_triage_agent.rules import (
    default_rules,
    detect,
    detect_authorization_probing,
    detect_brute_force,
    detect_data_read_surge,
    detect_new_admin_source,
    detect_password_spray,
    detect_privileged_after_failures,
    effective_params,
    validate_config,
)
from security_triage_agent.store import EventStore

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = ROOT / "data" / "sample_events.jsonl"
EXAMPLE_CONFIG = ROOT / "triage.example.toml"


def store() -> EventStore:
    return EventStore.from_jsonl([SAMPLE])


def test_brute_force_detects_bob() -> None:
    findings = detect_brute_force(store())
    assert len(findings) == 1
    finding = findings[0]
    assert finding.actor == "bob"
    assert finding.source_ip == "198.51.100.23"
    assert finding.severity == "high"
    assert len(finding.evidence) == 7  # six failures plus the success
    assert "evt-0016" in finding.evidence


def test_brute_force_ignores_two_failures() -> None:
    findings = detect_brute_force(store())
    assert all(finding.actor != "eve" for finding in findings)


def test_brute_force_threshold_is_configurable() -> None:
    assert detect_brute_force(store(), threshold=7) == []


def test_privileged_after_failures_detects_bob() -> None:
    findings = detect_privileged_after_failures(store())
    assert len(findings) == 1
    finding = findings[0]
    assert finding.actor == "bob"
    assert finding.rule_id == "privileged-after-failures"
    assert finding.severity == "critical"
    assert "evt-0017" in finding.evidence


def test_privileged_after_failures_ignores_normal_admin() -> None:
    findings = detect_privileged_after_failures(store())
    assert all(finding.actor != "carol" for finding in findings)


def test_privileged_after_failures_threshold_is_configurable() -> None:
    assert detect_privileged_after_failures(store(), threshold=7) == []


def test_data_read_surge_detects_dave() -> None:
    findings = detect_data_read_surge(store())
    assert len(findings) == 1
    finding = findings[0]
    assert finding.actor == "dave"
    assert finding.source_ip == "203.0.113.9"
    assert len(finding.evidence) == 12


def test_data_read_surge_threshold_is_configurable() -> None:
    assert detect_data_read_surge(store(), threshold=20) == []


def test_password_spray_detects_many_accounts() -> None:
    findings = detect_password_spray(store())
    assert len(findings) == 1
    finding = findings[0]
    assert finding.rule_id == "password-spray"
    assert finding.actor == "multiple"
    assert finding.source_ip == "198.51.100.77"
    assert len(finding.evidence) == 5


def test_password_spray_threshold_is_configurable() -> None:
    assert detect_password_spray(store(), threshold=6) == []


def test_new_admin_source_detects_frank() -> None:
    findings = detect_new_admin_source(store())
    assert len(findings) == 1
    finding = findings[0]
    assert finding.actor == "frank"
    assert finding.source_ip == "203.0.113.66"
    assert finding.evidence == ["evt-0060", "evt-0061"]


def test_new_admin_source_ignores_known_addresses() -> None:
    findings = detect_new_admin_source(store())
    assert {finding.actor for finding in findings} == {"frank"}


def test_new_admin_source_first_seen_is_the_first_cited_event() -> None:
    start = datetime(2026, 12, 1, 2, 0, tzinfo=UTC)
    events = [
        Event(
            event_id=f"login-{index}",
            timestamp=start + timedelta(minutes=index),
            actor="frank",
            action="auth:login",
            outcome="success",
            source_ip=f"10.0.0.{index}",
        )
        for index in range(4)
    ]
    events.append(
        Event(
            "admin-1",
            start + timedelta(minutes=10),
            "frank",
            "iam:CreateAccessKey",
            "success",
            "203.0.113.66",
        )
    )
    finding = detect_new_admin_source(EventStore(events))[0]

    assert finding.evidence == ["login-1", "login-2", "login-3", "admin-1"]
    assert finding.first_seen == start + timedelta(minutes=1)


def test_authorization_probing_detects_grace() -> None:
    findings = detect_authorization_probing(store())
    assert len(findings) == 1
    finding = findings[0]
    assert finding.rule_id == "authorization-probing"
    assert finding.actor == "grace"
    assert finding.source_ip == "203.0.113.150"
    assert finding.severity == "medium"
    assert len(finding.evidence) == 6


def test_authorization_probing_threshold_is_configurable() -> None:
    assert detect_authorization_probing(store(), threshold=7) == []


def test_brute_force_ignores_denied_non_login_actions() -> None:
    findings = detect_brute_force(store())
    assert {finding.actor for finding in findings} == {"bob"}


def test_password_spray_ignores_authorization_denials() -> None:
    start = datetime(2026, 12, 1, 2, 0, tzinfo=UTC)
    events = [
        Event(
            event_id=f"evt-{index}",
            timestamp=start + timedelta(minutes=index),
            actor=f"user{index}",
            action="s3:GetObject",
            outcome="denied",
            source_ip="198.51.100.99",
        )
        for index in range(5)
    ]
    assert detect_password_spray(EventStore(events)) == []


def test_privileged_after_failures_ignores_authorization_denials() -> None:
    start = datetime(2026, 12, 1, 2, 0, tzinfo=UTC)
    events = [
        Event("evt-1", start, "eve", "auth:login", "failure", "198.51.100.99"),
        Event(
            "evt-2",
            start + timedelta(minutes=1),
            "eve",
            "auth:login",
            "failure",
            "198.51.100.99",
        ),
        Event(
            "evt-3",
            start + timedelta(minutes=2),
            "eve",
            "s3:GetObject",
            "denied",
            "198.51.100.99",
        ),
        Event(
            "evt-4",
            start + timedelta(minutes=3),
            "eve",
            "iam:CreateAccessKey",
            "success",
            "198.51.100.99",
        ),
    ]
    assert detect_privileged_after_failures(EventStore(events), threshold=3) == []


def test_privileged_after_failures_counts_three_login_failures() -> None:
    start = datetime(2026, 12, 1, 2, 0, tzinfo=UTC)
    events = [
        Event(
            f"evt-{index}",
            start + timedelta(minutes=index),
            "eve",
            "auth:login",
            "failure",
            "198.51.100.99",
        )
        for index in range(1, 4)
    ]
    events.append(
        Event(
            "evt-4",
            start + timedelta(minutes=4),
            "eve",
            "iam:CreateAccessKey",
            "success",
            "198.51.100.99",
        )
    )
    findings = detect_privileged_after_failures(EventStore(events), threshold=3)
    assert len(findings) == 1
    assert findings[0].summary.endswith("after 3 failed logins.")


def test_detect_returns_sorted_findings() -> None:
    findings = detect(store())
    assert len(findings) == 6
    assert [finding.severity for finding in findings] == [
        "critical",
        "high",
        "high",
        "high",
        "high",
        "medium",
    ]
    assert [finding.rule_id for finding in findings] == [
        "privileged-after-failures",
        "brute-force",
        "data-read-surge",
        "password-spray",
        "new-admin-source",
        "authorization-probing",
    ]


def test_detect_attaches_attack_techniques() -> None:
    findings = detect(store())
    techniques = {finding.rule_id: finding.techniques for finding in findings}
    assert techniques["brute-force"] == ["T1110.001"]
    assert techniques["password-spray"] == ["T1110.003"]
    assert techniques["data-read-surge"] == ["T1530"]
    assert all(finding.techniques for finding in findings)


def test_default_rules_are_declared() -> None:
    rules = default_rules()
    assert {rule.rule_id for rule in rules} == {
        "brute-force",
        "privileged-after-failures",
        "data-read-surge",
        "password-spray",
        "new-admin-source",
        "authorization-probing",
    }
    assert all(rule.description for rule in rules)


def test_config_can_disable_a_rule() -> None:
    config = Config(rules={"data-read-surge": RuleSettings(enabled=False)})
    findings = detect(store(), config=config)
    assert len(findings) == 5
    assert all(finding.rule_id != "data-read-surge" for finding in findings)


def test_config_can_change_rule_parameters() -> None:
    config = Config(rules={"brute-force": RuleSettings(params={"threshold": 7})})
    findings = detect(store(), config=config)
    assert len(findings) == 5
    assert all(finding.rule_id != "brute-force" for finding in findings)


def test_config_can_suppress_a_finding() -> None:
    config = Config(suppressions=[Suppression(rule_id="data-read-surge", actor="dave")])
    findings = detect(store(), config=config)
    assert len(findings) == 5
    assert all(finding.rule_id != "data-read-surge" for finding in findings)


def test_effective_params_merge_defaults_and_config() -> None:
    rule = next(rule for rule in default_rules() if rule.rule_id == "brute-force")
    config = Config(rules={"brute-force": RuleSettings(params={"threshold": 9})})
    params = effective_params(rule, config)
    assert params == {"threshold": 9, "minutes": 10}


def test_validate_config_rejects_unknown_rule() -> None:
    config = Config(rules={"does-not-exist": RuleSettings()})
    with pytest.raises(ConfigError, match="unknown rule"):
        validate_config(config)


def test_validate_config_rejects_unknown_parameter() -> None:
    config = Config(rules={"brute-force": RuleSettings(params={"nope": 1})})
    with pytest.raises(ConfigError, match="unknown parameter"):
        validate_config(config)


def test_validate_config_rejects_non_integer_parameter() -> None:
    config = Config(rules={"brute-force": RuleSettings(params={"threshold": "5"})})
    with pytest.raises(ConfigError, match="must be an integer"):
        validate_config(config)


def test_validate_config_rejects_non_positive_parameter() -> None:
    config = Config(rules={"brute-force": RuleSettings(params={"minutes": 0})})
    with pytest.raises(ConfigError, match="must be positive"):
        validate_config(config)


def test_validate_config_rejects_unknown_suppression_rule() -> None:
    config = Config(suppressions=[Suppression(rule_id="does-not-exist")])
    with pytest.raises(ConfigError, match="suppression references unknown rule"):
        validate_config(config)


def test_example_config_is_valid() -> None:
    from security_triage_agent.config import load_config

    config = load_config(EXAMPLE_CONFIG)
    validate_config(config)
    assert config.correlation_window_minutes == 120
    findings = detect(store(), config=config)
    assert len(findings) == 6
