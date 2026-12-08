from __future__ import annotations

import json
from pathlib import Path

import pytest

from security_triage_agent.investigate import InvestigationError, investigate
from security_triage_agent.report import (
    render_investigation_json,
    render_investigation_text,
)
from security_triage_agent.store import EventStore, EventStoreError

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = str(ROOT / "data" / "sample_events.jsonl")


@pytest.fixture(scope="module")
def store() -> EventStore:
    return EventStore.from_jsonl([SAMPLE])


def test_investigate_requires_a_selector(store: EventStore) -> None:
    with pytest.raises(InvestigationError, match="exactly one selector"):
        investigate(store)


def test_investigate_rejects_multiple_selectors(store: EventStore) -> None:
    with pytest.raises(InvestigationError, match="mutually exclusive"):
        investigate(store, actor="bob", rule="brute-force")


def test_investigate_rejects_an_empty_selector(store: EventStore) -> None:
    with pytest.raises(InvestigationError, match="--actor must not be empty"):
        investigate(store, actor="   ")


def test_investigate_actor_collects_events_findings_and_incident(store: EventStore) -> None:
    result = investigate(store, actor="bob")

    assert result.kind == "actor"
    assert result.value == "bob"
    assert len(result.events) == 9
    assert [finding.rule_id for finding in result.findings] == [
        "privileged-after-failures",
        "brute-force",
    ]
    assert [incident.incident_id for incident in result.incidents] == ["INC-001"]
    assert [action.action_id for action in result.actions] == [
        "ACT-001",
        "ACT-002",
        "ACT-003",
        "ACT-004",
    ]
    assert result.techniques == ["T1078", "T1110.001"]


def test_investigate_actor_uses_evidence_for_spray_victims(store: EventStore) -> None:
    result = investigate(store, actor="amelia")

    assert [finding.rule_id for finding in result.findings] == ["password-spray"]
    assert [incident.incident_id for incident in result.incidents] == ["INC-003"]
    assert [event.event_id for event in result.events] == ["evt-0050"]


def test_investigate_source_ip_collects_its_incident(store: EventStore) -> None:
    result = investigate(store, source_ip="198.51.100.23")

    assert result.kind == "source_ip"
    assert {finding.rule_id for finding in result.findings} == {
        "brute-force",
        "privileged-after-failures",
    }
    assert [incident.incident_id for incident in result.incidents] == ["INC-001"]


def test_investigate_rule_expands_cited_evidence(store: EventStore) -> None:
    result = investigate(store, rule="password-spray")

    assert [finding.rule_id for finding in result.findings] == ["password-spray"]
    assert len(result.events) == 5
    assert [event.event_id for event in result.events] == [
        "evt-0050",
        "evt-0051",
        "evt-0052",
        "evt-0053",
        "evt-0054",
    ]


def test_investigate_event_returns_the_citing_finding(store: EventStore) -> None:
    result = investigate(store, event="evt-0017")

    assert result.kind == "event"
    assert [event.event_id for event in result.events] == ["evt-0017"]
    assert [finding.rule_id for finding in result.findings] == ["privileged-after-failures"]
    assert [incident.incident_id for incident in result.incidents] == ["INC-001"]


def test_investigate_rejects_an_unknown_event(store: EventStore) -> None:
    with pytest.raises(EventStoreError, match="event not found"):
        investigate(store, event="evt-9999")


def test_investigate_unknown_rule_is_empty_but_valid(store: EventStore) -> None:
    result = investigate(store, rule="does-not-exist")

    assert result.events == []
    assert result.findings == []
    assert result.incidents == []
    assert result.actions == []
    text = render_investigation_text(result)
    assert "no events or findings matched" in text


def test_investigation_dict_has_a_stable_shape(store: EventStore) -> None:
    payload = json.loads(render_investigation_json(investigate(store, actor="bob")))

    assert payload["selector"] == {"kind": "actor", "value": "bob"}
    assert payload["summary"]["events"] == 9
    assert payload["summary"]["findings"] == 2
    assert payload["summary"]["incidents"] == 1
    assert payload["summary"]["actions"] == 4
    assert payload["summary"]["techniques"] == ["T1078", "T1110.001"]
    assert payload["related_actors"] == [{"actor": "bob", "events": 9}]
    assert payload["related_sources"] == [{"source_ip": "198.51.100.23", "events": 9}]
    assert payload["incidents"][0]["incident_id"] == "INC-001"
    assert payload["actions"][0]["status"] == "proposed"


def test_investigation_text_names_the_selector_and_evidence(store: EventStore) -> None:
    text = render_investigation_text(investigate(store, actor="bob"))

    assert text.startswith("investigation: actor bob")
    assert "actions: 4 proposed (none executed)" in text
    assert "attack: T1078, T1110.001" in text
    assert "INC-001 [CRITICAL]" in text
    assert "privileged-after-failures" in text
    assert "evt-0017" in text
    assert "related actors:" in text
    assert "related sources:" in text
