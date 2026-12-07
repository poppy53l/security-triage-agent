from __future__ import annotations

from pathlib import Path

from security_triage_agent.agent import ActionSpec, RuleBasedPlanner, TriageAgent
from security_triage_agent.store import EventStore

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = ROOT / "data" / "sample_events.jsonl"


def store() -> EventStore:
    return EventStore.from_jsonl([SAMPLE])


def test_agent_builds_incidents_and_actions() -> None:
    run = TriageAgent(store()).run()
    assert len(run.incidents) == 3
    assert len(run.actions) == 6
    assert [incident.incident_id for incident in run.incidents] == [
        "INC-001",
        "INC-002",
        "INC-003",
    ]
    assert [action.action_id for action in run.actions] == [
        "ACT-001",
        "ACT-002",
        "ACT-003",
        "ACT-004",
        "ACT-005",
        "ACT-006",
    ]


def test_agent_actions_default_to_proposed() -> None:
    run = TriageAgent(store()).run()
    assert all(action.status == "proposed" for action in run.actions)
    assert all(action.simulated for action in run.actions)
    assert all(action.requires_approval for action in run.actions)


def test_timeline_includes_evidence() -> None:
    run = TriageAgent(store()).run()
    for incident in run.incidents:
        timeline_ids = {event.event_id for event in incident.timeline}
        assert set(incident.finding.evidence) <= timeline_ids


def test_timeline_is_sorted() -> None:
    run = TriageAgent(store()).run()
    for incident in run.incidents:
        times = [event.timestamp for event in incident.timeline]
        assert times == sorted(times)


def test_custom_planner_is_used() -> None:
    class SingleActionPlanner:
        def plan(self, finding, timeline):
            return [ActionSpec("notify_owner", finding.actor, "custom", "low")]

    run = TriageAgent(store(), planner=SingleActionPlanner()).run()
    assert len(run.actions) == 3
    assert {action.kind for action in run.actions} == {"notify_owner"}


def test_rule_based_planner_covers_unknown_rule() -> None:
    from datetime import UTC, datetime

    from security_triage_agent.models import Finding

    finding = Finding(
        rule_id="custom",
        rule_name="Custom",
        severity="low",
        title="Custom",
        actor="alice",
        source_ip="10.0.0.5",
        evidence=[],
        summary="",
        first_seen=datetime.now(UTC),
        last_seen=datetime.now(UTC),
    )
    specs = RuleBasedPlanner().plan(finding, [])
    assert len(specs) == 1
    assert specs[0].kind == "notify_owner"


def test_timeline_is_capped() -> None:
    run = TriageAgent(store(), max_timeline=3).run()
    for incident in run.incidents:
        assert len(incident.timeline) <= 3


def test_no_findings_produces_empty_run(tmp_path: Path) -> None:
    events = tmp_path / "quiet.jsonl"
    events.write_text(
        '{"event_id":"e1","timestamp":"2026-12-01T00:00:00+00:00","actor":"alice",'
        '"action":"auth:login","outcome":"success","source_ip":"10.0.0.5"}\n',
        encoding="utf-8",
    )
    run = TriageAgent(EventStore.from_jsonl([events])).run()
    assert run.incidents == []
    assert run.actions == []
