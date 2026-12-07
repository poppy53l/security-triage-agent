from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

from security_triage_agent.agent import (
    ActionSpec,
    RuleBasedPlanner,
    TriageAgent,
    correlate,
)
from security_triage_agent.models import Finding
from security_triage_agent.store import EventStore

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = ROOT / "data" / "sample_events.jsonl"


def store() -> EventStore:
    return EventStore.from_jsonl([SAMPLE])


def finding(**overrides) -> Finding:
    values = {
        "rule_id": "brute-force",
        "rule_name": "Rule",
        "severity": "high",
        "title": "Title",
        "actor": "bob",
        "source_ip": "198.51.100.23",
        "evidence": [],
        "summary": "summary",
        "first_seen": datetime(2026, 12, 1, 2, 0, tzinfo=UTC),
        "last_seen": datetime(2026, 12, 1, 2, 0, tzinfo=UTC),
    }
    values.update(overrides)
    return Finding(**values)


def test_agent_builds_correlated_incidents_and_actions() -> None:
    run = TriageAgent(store()).run()
    assert len(run.incidents) == 5
    assert len(run.findings) == 6
    assert len(run.actions) == 12
    assert [incident.incident_id for incident in run.incidents] == [
        "INC-001",
        "INC-002",
        "INC-003",
        "INC-004",
        "INC-005",
    ]
    assert [action.action_id for action in run.actions] == [
        f"ACT-{index:03d}" for index in range(1, 13)
    ]


def test_agent_merges_findings_for_one_actor_and_source() -> None:
    run = TriageAgent(store()).run()
    incident = run.incidents[0]
    assert incident.rule_ids == ["brute-force", "privileged-after-failures"]
    assert len(incident.findings) == 2
    assert len(incident.actions) == 4
    assert {action.kind for action in incident.actions} == {
        "disable_account",
        "revoke_sessions",
        "block_ip",
        "force_password_reset",
    }


def test_agent_keeps_spray_and_other_incidents_separate() -> None:
    run = TriageAgent(store()).run()
    spray = next(incident for incident in run.incidents if "password-spray" in incident.rule_ids)
    assert spray.actor == "multiple"
    assert spray.rule_ids == ["password-spray"]
    assert len(spray.findings) == 1
    assert len(spray.timeline) == 5


def test_agent_handles_authorization_probing() -> None:
    run = TriageAgent(store()).run()
    incident = next(item for item in run.incidents if "authorization-probing" in item.rule_ids)
    assert incident.actor == "grace"
    assert incident.severity == "medium"
    assert incident.rule_ids == ["authorization-probing"]
    assert {action.kind for action in incident.actions} == {
        "notify_owner",
        "review_permissions",
    }


def test_agent_actions_default_to_proposed() -> None:
    run = TriageAgent(store()).run()
    assert all(action.status == "proposed" for action in run.actions)
    assert all(action.simulated for action in run.actions)
    assert all(action.requires_approval for action in run.actions)


def test_actions_have_blast_radius() -> None:
    run = TriageAgent(store()).run()
    assert all(action.blast_radius for action in run.actions)
    block = next(action for action in run.actions if action.kind == "block_ip")
    assert block.target in block.blast_radius


def test_timeline_includes_evidence() -> None:
    run = TriageAgent(store()).run()
    for incident in run.incidents:
        timeline_ids = {event.event_id for event in incident.timeline}
        assert set(incident.evidence) <= timeline_ids


def test_timeline_is_sorted() -> None:
    run = TriageAgent(store()).run()
    for incident in run.incidents:
        times = [event.timestamp for event in incident.timeline]
        assert times == sorted(times)


def test_custom_planner_is_used() -> None:
    class SingleActionPlanner:
        def plan(self, finding, timeline):
            return [ActionSpec("notify_owner", finding.actor, "custom", "low", "none")]

    run = TriageAgent(store(), planner=SingleActionPlanner()).run()
    assert len(run.actions) == 5
    assert {action.kind for action in run.actions} == {"notify_owner"}


def test_rule_based_planner_covers_unknown_rule() -> None:
    specs = RuleBasedPlanner().plan(finding(rule_id="custom"), [])
    assert len(specs) == 1
    assert specs[0].kind == "notify_owner"
    assert specs[0].blast_radius


def test_rule_based_planner_covers_each_rule() -> None:
    planner = RuleBasedPlanner()
    for rule_id in (
        "brute-force",
        "privileged-after-failures",
        "data-read-surge",
        "password-spray",
        "new-admin-source",
    ):
        specs = planner.plan(finding(rule_id=rule_id), [])
        assert specs
        assert all(spec.blast_radius for spec in specs)


def test_timeline_is_capped_and_keeps_evidence() -> None:
    run = TriageAgent(store(), max_timeline=3).run()
    for incident in run.incidents:
        assert len(incident.timeline) <= 3
        assert all(event.event_id in incident.evidence for event in incident.timeline)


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
    assert run.findings == []
    assert run.run_id.startswith("RUN-")


def test_correlate_merges_within_window() -> None:
    first = finding(first_seen=datetime(2026, 12, 1, 2, 0, tzinfo=UTC))
    second = finding(
        rule_id="data-read-surge",
        first_seen=datetime(2026, 12, 1, 2, 30, tzinfo=UTC),
    )
    assert len(correlate([first, second], window_minutes=120)) == 1
    assert len(correlate([first, second], window_minutes=10)) == 2


def test_correlate_does_not_merge_different_entities() -> None:
    first = finding(actor="bob")
    second = finding(rule_id="data-read-surge", actor="alice")
    assert len(correlate([first, second])) == 2


def test_correlate_does_not_merge_multiple_actor_rules() -> None:
    first = finding(rule_id="password-spray", actor="multiple")
    second = finding(rule_id="other-spray", actor="multiple")
    assert len(correlate([first, second])) == 2


def test_correlate_sorts_groups_by_severity_then_time() -> None:
    low = finding(severity="low", first_seen=datetime(2026, 12, 1, 1, 0, tzinfo=UTC))
    critical = finding(
        severity="critical",
        rule_id="privileged-after-failures",
        actor="alice",
        first_seen=datetime(2026, 12, 1, 3, 0, tzinfo=UTC),
    )
    groups = correlate([low, critical])
    assert groups[0][0].severity == "critical"
    assert groups[1][0].severity == "low"


def test_correlate_extends_last_seen() -> None:
    start = datetime(2026, 12, 1, 2, 0, tzinfo=UTC)
    first = finding(first_seen=start, last_seen=start)
    second = finding(
        rule_id="data-read-surge",
        first_seen=start + timedelta(minutes=30),
        last_seen=start + timedelta(minutes=45),
    )
    third = finding(
        rule_id="new-admin-source",
        first_seen=start + timedelta(minutes=100),
        last_seen=start + timedelta(minutes=100),
    )
    groups = correlate([first, second, third], window_minutes=60)
    assert len(groups) == 1
    assert max(item.last_seen for item in groups[0]) == start + timedelta(minutes=100)
