from __future__ import annotations

import json
from pathlib import Path

import pytest

from security_triage_agent.agent import TriageAgent
from security_triage_agent.models import Action
from security_triage_agent.policy import (
    GENESIS_HASH,
    ActionExecutor,
    ApprovalError,
    AuditError,
    AuditLog,
    apply_approvals,
    reject_unapproved,
    verify_audit,
)
from security_triage_agent.store import EventStore

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = ROOT / "data" / "sample_events.jsonl"


def run():
    return TriageAgent(EventStore.from_jsonl([SAMPLE])).run()


def action(**overrides) -> Action:
    values = {
        "action_id": "ACT-001",
        "kind": "block_ip",
        "target": "198.51.100.23",
        "reason": "test",
        "risk": "high",
        "blast_radius": "All traffic from 198.51.100.23",
        "evidence": [],
        "incident": "INC-001",
    }
    values.update(overrides)
    return Action(**values)


def test_executor_rejects_unapproved_action() -> None:
    with pytest.raises(ApprovalError, match="explicit approval"):
        ActionExecutor().execute(action())


def test_executor_simulates_approved_action() -> None:
    item = action()
    item.status = "approved"
    result = ActionExecutor().execute(item)
    assert result.executed is True
    assert result.simulated is True
    assert result.message == "simulated block_ip on 198.51.100.23"
    assert item.status == "executed-simulated"


def test_apply_approvals_all_protects_critical() -> None:
    triage_run = run()
    results = apply_approvals(triage_run, approve_all=True)
    assert len(results) == 11
    assert all(result.simulated for result in results)
    critical = [item for item in triage_run.actions if item.risk == "critical"]
    assert len(critical) == 1
    assert critical[0].status == "pending"
    assert all(
        item.status == "executed-simulated"
        for item in triage_run.actions
        if item.risk != "critical"
    )


def test_apply_approvals_all_critical_executes_everything() -> None:
    triage_run = run()
    results = apply_approvals(triage_run, approve_all=True, approve_all_critical=True)
    assert len(results) == 12
    assert all(item.status == "executed-simulated" for item in triage_run.actions)


def test_apply_approvals_critical_only() -> None:
    triage_run = run()
    results = apply_approvals(triage_run, approve_all_critical=True)
    assert len(results) == 1
    statuses = {item.action_id: item.status for item in triage_run.actions}
    assert statuses["ACT-001"] == "executed-simulated"
    assert statuses["ACT-002"] == "pending"


def test_apply_approvals_selected_critical_id() -> None:
    triage_run = run()
    results = apply_approvals(triage_run, approve_ids={"ACT-001"})
    assert [result.action_id for result in results] == ["ACT-001"]
    statuses = {item.action_id: item.status for item in triage_run.actions}
    assert statuses["ACT-001"] == "executed-simulated"
    assert statuses["ACT-002"] == "pending"


def test_apply_approvals_selected_non_critical() -> None:
    triage_run = run()
    results = apply_approvals(triage_run, approve_ids={"ACT-002"})
    assert [result.action_id for result in results] == ["ACT-002"]
    statuses = {item.action_id: item.status for item in triage_run.actions}
    assert statuses["ACT-002"] == "executed-simulated"
    assert statuses["ACT-001"] == "pending"


def test_apply_approvals_none_leaves_everything_pending() -> None:
    triage_run = run()
    results = apply_approvals(triage_run)
    assert results == []
    assert all(item.status == "pending" for item in triage_run.actions)


def test_audit_records_decisions_and_executions(tmp_path: Path) -> None:
    triage_run = run()
    audit = AuditLog(path=tmp_path / "audit.jsonl")
    apply_approvals(triage_run, approve_ids={"ACT-001"}, audit=audit)
    kinds = [entry.kind for entry in audit.entries]
    assert kinds.count("approval_decision") == 12
    assert kinds.count("action_executed") == 1
    decisions = [entry for entry in audit.entries if entry.kind == "approval_decision"]
    assert any(entry.payload["decision"] == "approved-explicit" for entry in decisions)
    assert any(entry.payload["decision"] == "pending" for entry in decisions)

    written = audit.write()
    assert written is not None
    lines = written.read_text(encoding="utf-8").splitlines()
    assert len(lines) == len(audit.entries)
    payload = json.loads(lines[0])
    assert set(payload) == {"timestamp", "kind", "payload", "prev_hash", "hash"}
    assert payload["prev_hash"] == GENESIS_HASH
    assert payload["hash"] == audit.entries[0].hash
    assert audit.head == audit.entries[-1].hash


def test_audit_chain_verifies(tmp_path: Path) -> None:
    audit = AuditLog(path=tmp_path / "audit.jsonl")
    triage_run = run()
    apply_approvals(triage_run, approve_all=True, audit=audit)
    written = audit.write()
    assert written is not None
    verification = verify_audit(written)
    assert verification.ok is True
    assert verification.entries == len(audit.entries)
    assert verification.head == audit.head


def test_audit_verifies_with_expected_head(tmp_path: Path) -> None:
    audit = AuditLog(path=tmp_path / "audit.jsonl")
    audit.record("one", {"value": 1})
    audit.record("two", {"value": 2})
    written = audit.write()
    assert written is not None
    verification = verify_audit(written, expected_head=audit.head)
    assert verification.ok is True


def test_audit_detects_truncation_with_expected_head(tmp_path: Path) -> None:
    audit = AuditLog(path=tmp_path / "audit.jsonl")
    audit.record("one", {"value": 1})
    audit.record("two", {"value": 2})
    written = audit.write()
    assert written is not None
    expected = audit.head

    lines = written.read_text(encoding="utf-8").splitlines()
    written.write_text("\n".join(lines[:-1]) + "\n", encoding="utf-8")

    without_head = verify_audit(written)
    assert without_head.ok is True
    with_head = verify_audit(written, expected_head=expected)
    assert with_head.ok is False
    assert "head mismatch" in with_head.error


def test_audit_rejects_empty_expected_head(tmp_path: Path) -> None:
    audit = AuditLog(path=tmp_path / "audit.jsonl")
    audit.record("one", {"value": 1})
    written = audit.write()
    assert written is not None
    verification = verify_audit(written, expected_head="   ")
    assert verification.ok is False
    assert "expected head is empty" in verification.error


def test_audit_detects_payload_tampering(tmp_path: Path) -> None:
    audit = AuditLog(path=tmp_path / "audit.jsonl")
    audit.record("one", {"value": 1})
    audit.record("two", {"value": 2})
    written = audit.write()
    assert written is not None
    lines = written.read_text(encoding="utf-8").splitlines()
    payload = json.loads(lines[1])
    payload["payload"]["value"] = 99
    lines[1] = json.dumps(payload)
    tampered = tmp_path / "tampered.jsonl"
    tampered.write_text("\n".join(lines) + "\n", encoding="utf-8")

    verification = verify_audit(tampered)
    assert verification.ok is False
    assert "hash mismatch" in verification.error


def test_audit_detects_chain_break(tmp_path: Path) -> None:
    audit = AuditLog(path=tmp_path / "audit.jsonl")
    audit.record("one", {"value": 1})
    audit.record("two", {"value": 2})
    written = audit.write()
    assert written is not None
    lines = written.read_text(encoding="utf-8").splitlines()
    payload = json.loads(lines[1])
    payload["prev_hash"] = GENESIS_HASH
    lines[1] = json.dumps(payload)
    tampered = tmp_path / "tampered.jsonl"
    tampered.write_text("\n".join(lines) + "\n", encoding="utf-8")

    verification = verify_audit(tampered)
    assert verification.ok is False
    assert "chain break" in verification.error


def test_audit_detects_invalid_json(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    path.write_text("{not json}\n", encoding="utf-8")
    verification = verify_audit(path)
    assert verification.ok is False
    assert "invalid JSON" in verification.error


def test_audit_detects_missing_fields(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    path.write_text('{"timestamp":"2026-01-01T00:00:00+00:00"}\n', encoding="utf-8")
    verification = verify_audit(path)
    assert verification.ok is False
    assert "missing field" in verification.error


def test_audit_detects_non_object_payload(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    path.write_text(
        '{"timestamp":"t","kind":"k","payload":[],"prev_hash":"p","hash":"h"}\n',
        encoding="utf-8",
    )
    verification = verify_audit(path)
    assert verification.ok is False
    assert "payload must be a JSON object" in verification.error


def test_verify_audit_missing_file(tmp_path: Path) -> None:
    with pytest.raises(AuditError, match="not found"):
        verify_audit(tmp_path / "missing.jsonl")


def test_verify_audit_unreadable_path(tmp_path: Path) -> None:
    with pytest.raises(AuditError, match="could not be read"):
        verify_audit(tmp_path)


def test_audit_without_path_does_not_write() -> None:
    audit = AuditLog()
    audit.record("test", {"ok": True})
    assert audit.write() is None


def test_reject_unapproved_marks_actions() -> None:
    triage_run = run()
    audit = AuditLog()
    reject_unapproved(triage_run, audit=audit)
    assert all(item.status == "not-approved" for item in triage_run.actions)
    assert [entry.kind for entry in audit.entries] == ["approval_decision"] * 12
