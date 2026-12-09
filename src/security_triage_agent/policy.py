from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from security_triage_agent.models import Action, AuditEntry, TriageRun

GENESIS_HASH = "0" * 64


class ApprovalError(ValueError):
    """Raised when an action is executed without approval."""


class AuditError(ValueError):
    """Raised when an audit file cannot be read or verified."""


@dataclass(slots=True)
class ActionResult:
    action_id: str
    kind: str
    target: str
    executed: bool
    simulated: bool
    message: str


@dataclass(slots=True)
class AuditVerification:
    ok: bool
    entries: int
    head: str
    error: str = ""


class ActionExecutor:
    """A deliberately simulated executor.

    It never touches a real system. Its only job is to make the approval and
    execution path observable and auditable.
    """

    def execute(self, action: Action) -> ActionResult:
        if action.status != "approved":
            raise ApprovalError(
                f"action {action.action_id} is {action.status}; explicit approval is required"
            )
        action.status = "executed-simulated"
        return ActionResult(
            action_id=action.action_id,
            kind=action.kind,
            target=action.target,
            executed=True,
            simulated=True,
            message=f"simulated {action.kind} on {action.target}",
        )


def _canonical_entry(timestamp: str, kind: str, payload: dict[str, Any], prev_hash: str) -> str:
    return json.dumps(
        {
            "timestamp": timestamp,
            "kind": kind,
            "payload": payload,
            "prev_hash": prev_hash,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )


def _entry_hash(timestamp: str, kind: str, payload: dict[str, Any], prev_hash: str) -> str:
    body = _canonical_entry(timestamp, kind, payload, prev_hash)
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


@dataclass(slots=True)
class AuditLog:
    entries: list[AuditEntry] = field(default_factory=list)
    path: Path | None = None
    head: str = GENESIS_HASH

    def record(self, kind: str, payload: dict[str, Any]) -> AuditEntry:
        timestamp = datetime.now(UTC)
        values = dict(payload)
        prev_hash = self.head
        digest = _entry_hash(timestamp.isoformat(), kind, values, prev_hash)
        entry = AuditEntry(
            timestamp=timestamp,
            kind=kind,
            payload=values,
            prev_hash=prev_hash,
            hash=digest,
        )
        self.entries.append(entry)
        self.head = digest
        return entry

    def write(self) -> Path | None:
        if self.path is None:
            return None
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("w", encoding="utf-8") as handle:
            for entry in self.entries:
                handle.write(json.dumps(entry.to_dict(), ensure_ascii=False) + "\n")
        return self.path


def verify_audit(path: str | Path, *, expected_head: str | None = None) -> AuditVerification:
    """Verify the hash chain of an audit file.

    The chain detects edits, insertions, and reordering. Truncation of the final
    entries is only detected when the caller supplies ``expected_head`` from an
    external checkpoint written after the run.
    """

    file_path = Path(path)
    try:
        text = file_path.read_text(encoding="utf-8")
    except FileNotFoundError as exc:
        raise AuditError(f"audit file not found: {file_path}") from exc
    except OSError as exc:
        raise AuditError(f"audit file could not be read: {file_path}: {exc}") from exc

    prev_hash = GENESIS_HASH
    count = 0
    for line_number, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            data = json.loads(line)
        except json.JSONDecodeError as exc:
            return AuditVerification(
                ok=False,
                entries=count,
                head=prev_hash,
                error=f"line {line_number}: invalid JSON: {exc}",
            )
        if not isinstance(data, dict):
            return AuditVerification(
                ok=False,
                entries=count,
                head=prev_hash,
                error=f"line {line_number}: entry must be a JSON object",
            )
        missing = [
            key for key in ("timestamp", "kind", "payload", "prev_hash", "hash") if key not in data
        ]
        if missing:
            return AuditVerification(
                ok=False,
                entries=count,
                head=prev_hash,
                error=f"line {line_number}: missing field(s): {', '.join(missing)}",
            )
        if not isinstance(data["payload"], dict):
            return AuditVerification(
                ok=False,
                entries=count,
                head=prev_hash,
                error=f"line {line_number}: payload must be a JSON object",
            )
        if data["prev_hash"] != prev_hash:
            return AuditVerification(
                ok=False,
                entries=count,
                head=prev_hash,
                error=f"line {line_number}: chain break (prev_hash does not match)",
            )
        expected = _entry_hash(
            str(data["timestamp"]),
            str(data["kind"]),
            data["payload"],
            str(data["prev_hash"]),
        )
        if data["hash"] != expected:
            return AuditVerification(
                ok=False,
                entries=count,
                head=prev_hash,
                error=f"line {line_number}: hash mismatch",
            )
        prev_hash = str(data["hash"])
        count += 1

    if expected_head is not None:
        normalized = expected_head.strip().lower()
        if not normalized:
            return AuditVerification(
                ok=False,
                entries=count,
                head=prev_hash,
                error="expected head is empty",
            )
        if prev_hash != normalized:
            return AuditVerification(
                ok=False,
                entries=count,
                head=prev_hash,
                error=(
                    "head mismatch: the audit file may be truncated or replaced "
                    f"(expected {normalized}, got {prev_hash})"
                ),
            )

    return AuditVerification(ok=True, entries=count, head=prev_hash)


def apply_approvals(
    run: TriageRun,
    *,
    approve_all: bool = False,
    approve_all_critical: bool = False,
    approve_ids: set[str] | None = None,
    executor: ActionExecutor | None = None,
    audit: AuditLog | None = None,
) -> list[ActionResult]:
    """Apply the approval policy and execute approved actions.

    Critical-risk actions are protected from a blanket ``approve_all``. They
    require either an explicit action id or ``approve_all_critical``.
    """

    approve_ids = approve_ids or set()
    executor = executor or ActionExecutor()
    results: list[ActionResult] = []

    for action in run.actions:
        critical = action.risk == "critical"
        if action.action_id in approve_ids:
            approved = True
            decision = "approved-explicit"
        elif critical and approve_all_critical:
            approved = True
            decision = "approved-critical"
        elif critical and approve_all:
            approved = False
            decision = "protected-critical"
        elif approve_all:
            approved = True
            decision = "approved"
        else:
            approved = False
            decision = "pending"

        action.status = "approved" if approved else "pending"
        if audit is not None:
            audit.record(
                "approval_decision",
                {
                    "action_id": action.action_id,
                    "kind": action.kind,
                    "target": action.target,
                    "risk": action.risk,
                    "critical": critical,
                    "decision": decision,
                },
            )
        if not approved:
            continue

        result = executor.execute(action)
        results.append(result)
        if audit is not None:
            audit.record(
                "action_executed",
                {
                    "action_id": result.action_id,
                    "kind": result.kind,
                    "target": result.target,
                    "simulated": result.simulated,
                    "message": result.message,
                },
            )
    return results


def reject_unapproved(run: TriageRun, audit: AuditLog | None = None) -> None:
    for action in run.actions:
        if action.status == "proposed":
            action.status = "not-approved"
            if audit is not None:
                audit.record(
                    "approval_decision",
                    {
                        "action_id": action.action_id,
                        "kind": action.kind,
                        "target": action.target,
                        "risk": action.risk,
                        "critical": action.risk == "critical",
                        "decision": "not-approved",
                    },
                )
