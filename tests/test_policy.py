from __future__ import annotations

import json
from pathlib import Path

import pytest

from security_triage_agent.agent import TriageAgent
from security_triage_agent.models import Action
from security_triage_agent.policy import (
    ActionExecutor,
    ApprovalError,
    AuditLog,
    apply_approvals,
)
from security_triage_agent.store import EventStore

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = ROOT / "data" / "sample_events.jsonl"


def run():
    return TriageAgent(EventStore.from_jsonl([SAMPLE])).run()


def test_executor_rejects_unapproved_action() -> None:
    action = Action(
        action_id="ACT-001",
        kind="block_ip",
        target="198.51.100.23",
        reason="test",
        risk="high",
        evidence=[],
        incident="INC-001",
    )
    with pytest.raises(ApprovalError, match="explicit approval"):
        ActionExecutor().execute(action)


def test_executor_simulates_approved_action() -> None:
    action = Action(
        action_id="ACT-001",
        kind="block_ip",
        target="198.51.100.23",
        reason="test",
        risk="high",
        evidence=[],
        incident="INC-001",
    )
    action.status = "approved"
    result = ActionExecutor().execute(action)
    assert result.executed is True
    assert result.simulated is True
    assert action.status == "executed-simulated"


def test_apply_approvals_all() -> None:
    triage_run = run()
    results = apply_approvals(triage_run, approve_all=True)
    assert len(results) == 6
    assert all(result.simulated for result in results)
    assert all(action.status == "executed-simulated" for action in triage_run.actions)


def test_apply_approvals_selected() -> None:
    triage_run = run()
    results = apply_approvals(triage_run, approve_ids={"ACT-001"})
    assert [result.action_id for result in results] == ["ACT-001"]
    statuses = {action.action_id: action.status for action in triage_run.actions}
    assert statuses["ACT-001"] == "executed-simulated"
    assert statuses["ACT-002"] == "pending"


def test_apply_approvals_none_leaves_everything_pending() -> None:
    triage_run = run()
    results = apply_approvals(triage_run)
    assert results == []
    assert all(action.status == "pending" for action in triage_run.actions)


def test_audit_records_decisions_and_executions(tmp_path: Path) -> None:
    triage_run = run()
    audit = AuditLog(path=tmp_path / "audit.jsonl")
    apply_approvals(triage_run, approve_ids={"ACT-001"}, audit=audit)
    kinds = [entry.kind for entry in audit.entries]
    assert kinds.count("approval_decision") == 6
    assert kinds.count("action_executed") == 1
    written = audit.write()
    assert written is not None
    lines = written.read_text(encoding="utf-8").splitlines()
    assert len(lines) == len(audit.entries)
    payload = json.loads(lines[0])
    assert set(payload) == {"timestamp", "kind", "payload"}


def test_audit_without_path_does_not_write() -> None:
    audit = AuditLog()
    audit.record("test", {"ok": True})
    assert audit.write() is None
