from __future__ import annotations

import json
from pathlib import Path

from security_triage_agent.agent import TriageAgent
from security_triage_agent.models import TriageRun
from security_triage_agent.store import EventStore

ROOT = Path(__file__).resolve().parents[1]
HOLDOUT = ROOT / "data" / "holdout_events.jsonl"
EXPECTED = ROOT / "data" / "holdout_expected.json"


def triage() -> TriageRun:
    return TriageAgent(EventStore.from_jsonl([HOLDOUT])).run()


def detected(run: TriageRun) -> set[tuple[str, str, str]]:
    return {
        (finding.rule_id, finding.actor, finding.source_ip)
        for incident in run.incidents
        for finding in incident.findings
    }


def expected() -> set[tuple[str, str, str]]:
    payload = json.loads(EXPECTED.read_text(encoding="utf-8"))
    return {(item["rule_id"], item["actor"], item["source_ip"]) for item in payload}


def test_holdout_loads_the_documented_events() -> None:
    assert len(EventStore.from_jsonl([HOLDOUT]).all()) == 28


def test_holdout_records_one_false_alarm_and_one_miss() -> None:
    run = triage()

    assert detected(run) - expected() == {("data-read-surge", "backup-service", "192.0.2.44")}
    assert expected() - detected(run) == {("password-spray", "multiple", "198.51.100.91")}


def test_holdout_keeps_the_same_account_incidents_separate() -> None:
    run = triage()
    frank = [
        incident
        for incident in run.incidents
        if any(finding.actor == "frank" for finding in incident.findings)
    ]
    assert len(frank) == 2

    rules = [frozenset(finding.rule_id for finding in incident.findings) for incident in frank]
    assert frozenset({"brute-force", "new-admin-source", "privileged-after-failures"}) in rules
    assert frozenset({"authorization-probing"}) in rules
    assert len(run.incidents) == 3
