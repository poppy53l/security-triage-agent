from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest

from security_triage_agent.agent import TriageAgent
from security_triage_agent.models import AuditEntry, Event, Finding
from security_triage_agent.store import EventStore

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = ROOT / "data" / "sample_events.jsonl"


def event(**overrides) -> Event:
    values = {
        "event_id": "evt-1",
        "timestamp": datetime.now(UTC),
        "actor": "alice",
        "action": "auth:login",
        "outcome": "success",
        "source_ip": "10.0.0.5",
    }
    values.update(overrides)
    return Event(**values)


def finding(**overrides) -> Finding:
    values = {
        "rule_id": "custom",
        "rule_name": "Custom",
        "severity": "low",
        "title": "Custom",
        "actor": "alice",
        "source_ip": "10.0.0.5",
        "evidence": [],
        "summary": "summary",
        "first_seen": datetime.now(UTC),
        "last_seen": datetime.now(UTC),
    }
    values.update(overrides)
    return Finding(**values)


def test_event_outcome_properties() -> None:
    assert event(outcome="failure").failed
    assert event(outcome="FAILED").failed
    assert event(outcome="denied").failed
    assert event(outcome="error").failed
    assert event(outcome="success").succeeded
    assert event(outcome="SUCCEEDED").succeeded
    assert event(outcome="allowed").succeeded
    assert event(outcome="ok").succeeded
    assert not event(outcome="success").failed
    assert not event(outcome="failure").succeeded


def test_event_privileged_and_read_properties() -> None:
    assert event(action="iam:CreateAccessKey").privileged
    assert event(action="iam:ListUsers").privileged
    assert event(action="admin:SetRole").privileged
    assert not event(action="auth:login").privileged
    assert event(action="s3:GetObject").read
    assert event(action="s3:ListBucket").read
    assert event(action="download").read
    assert event(action="export").read
    assert not event(action="auth:login").read


def test_event_to_dict_and_from_dict_round_trip() -> None:
    original = event(resource="s3://bucket/key", user_agent="agent/1.0")
    payload = original.to_dict()
    assert set(payload) == {
        "event_id",
        "timestamp",
        "actor",
        "action",
        "outcome",
        "source_ip",
        "resource",
        "user_agent",
    }
    restored = Event.from_dict(payload)
    assert restored.event_id == original.event_id
    assert restored.timestamp == original.timestamp
    assert restored.resource == "s3://bucket/key"
    assert restored.user_agent == "agent/1.0"


def test_event_from_dict_keeps_raw_payload() -> None:
    payload = {
        "event_id": "evt-1",
        "timestamp": "2026-12-01T00:00:00+00:00",
        "actor": "alice",
        "action": "auth:login",
        "outcome": "success",
        "source_ip": "10.0.0.5",
        "extra": "kept",
    }
    event_obj = Event.from_dict(payload)
    assert event_obj.raw["extra"] == "kept"


def test_event_from_dict_requires_fields() -> None:
    with pytest.raises(ValueError, match="missing required field"):
        Event.from_dict({"event_id": "evt-1"})


def test_event_from_dict_requires_a_timezone() -> None:
    payload = {
        "event_id": "evt-1",
        "timestamp": "2026-12-01T00:00:00",
        "actor": "alice",
        "action": "auth:login",
        "outcome": "success",
        "source_ip": "10.0.0.5",
    }
    with pytest.raises(ValueError, match="timezone"):
        Event.from_dict(payload)


def test_finding_severity_rank_and_dict() -> None:
    assert finding(severity="critical").severity_rank == 4
    assert finding(severity="low").severity_rank == 1
    assert finding(severity="unknown").severity_rank == 0
    payload = finding(evidence=["evt-1"]).to_dict()
    assert payload["rule_id"] == "custom"
    assert payload["evidence"] == ["evt-1"]


def test_incident_properties_for_merged_findings() -> None:
    run = TriageAgent(EventStore.from_jsonl([SAMPLE])).run()
    incident = run.incidents[0]
    assert incident.incident_id == "INC-001"
    assert incident.actor == "bob"
    assert incident.source_ip == "198.51.100.23"
    assert incident.severity == "critical"
    assert incident.rule_ids == ["brute-force", "privileged-after-failures"]
    assert len(incident.findings) == 2
    assert len(incident.evidence) == 8
    assert incident.first_seen.isoformat() == "2026-12-01T02:10:00+00:00"
    assert incident.last_seen.isoformat() == "2026-12-01T02:15:00+00:00"
    payload = incident.to_dict()
    assert payload["incident_id"] == "INC-001"
    assert len(payload["findings"]) == 2
    assert payload["rule_ids"] == ["brute-force", "privileged-after-failures"]
    assert payload["severity"] == "critical"


def test_triage_run_properties_and_dict() -> None:
    run = TriageAgent(EventStore.from_jsonl([SAMPLE])).run()
    assert run.run_id.startswith("RUN-")
    assert len(run.findings) == 6
    assert len(run.actions) == 12
    payload = run.to_dict()
    assert payload["run_id"] == run.run_id
    assert payload["event_count"] == 45
    assert len(payload["incidents"]) == 5
    assert all(
        finding["techniques"]
        for incident in payload["incidents"]
        for finding in incident["findings"]
    )


def test_audit_entry_to_dict() -> None:
    entry = AuditEntry(
        timestamp=datetime.now(UTC),
        kind="test",
        payload={"ok": True},
        prev_hash="a",
        hash="b",
    )
    payload = entry.to_dict()
    assert set(payload) == {"timestamp", "kind", "payload", "prev_hash", "hash"}
    assert payload["prev_hash"] == "a"
    assert payload["hash"] == "b"
