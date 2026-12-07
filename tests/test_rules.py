from __future__ import annotations

from pathlib import Path

from security_triage_agent.rules import (
    default_rules,
    detect,
    detect_brute_force,
    detect_data_read_surge,
    detect_privileged_after_failures,
)
from security_triage_agent.store import EventStore

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = ROOT / "data" / "sample_events.jsonl"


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


def test_data_read_surge_detects_dave() -> None:
    findings = detect_data_read_surge(store())
    assert len(findings) == 1
    finding = findings[0]
    assert finding.actor == "dave"
    assert finding.source_ip == "203.0.113.9"
    assert len(finding.evidence) == 12


def test_data_read_surge_threshold_is_configurable() -> None:
    assert detect_data_read_surge(store(), threshold=20) == []


def test_detect_returns_sorted_findings() -> None:
    findings = detect(store())
    assert len(findings) == 3
    assert [finding.severity for finding in findings] == ["critical", "high", "high"]
    assert [finding.rule_id for finding in findings] == [
        "privileged-after-failures",
        "brute-force",
        "data-read-surge",
    ]


def test_default_rules_are_declared() -> None:
    rules = default_rules()
    assert {rule.rule_id for rule in rules} == {
        "brute-force",
        "privileged-after-failures",
        "data-read-surge",
    }
    assert all(rule.description for rule in rules)
