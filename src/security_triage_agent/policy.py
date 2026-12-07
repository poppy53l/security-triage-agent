from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from security_triage_agent.models import Action, AuditEntry, TriageRun


class ApprovalError(ValueError):
    """Raised when an action is executed without approval."""


@dataclass(slots=True)
class ActionResult:
    action_id: str
    kind: str
    target: str
    executed: bool
    simulated: bool
    message: str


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


@dataclass(slots=True)
class AuditLog:
    entries: list[AuditEntry] = field(default_factory=list)
    path: Path | None = None

    def record(self, kind: str, payload: dict[str, object]) -> AuditEntry:
        entry = AuditEntry(timestamp=datetime.now(UTC), kind=kind, payload=dict(payload))
        self.entries.append(entry)
        return entry

    def write(self) -> Path | None:
        if self.path is None:
            return None
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("w", encoding="utf-8") as handle:
            for entry in self.entries:
                handle.write(json.dumps(entry.to_dict(), ensure_ascii=False) + "\n")
        return self.path


def apply_approvals(
    run: TriageRun,
    *,
    approve_all: bool = False,
    approve_ids: set[str] | None = None,
    executor: ActionExecutor | None = None,
    audit: AuditLog | None = None,
) -> list[ActionResult]:
    approve_ids = approve_ids or set()
    executor = executor or ActionExecutor()
    results: list[ActionResult] = []
    for action in run.actions:
        approved = approve_all or action.action_id in approve_ids
        decision = "approved" if approved else "pending"
        action.status = "approved" if approved else "pending"
        if audit is not None:
            audit.record(
                "approval_decision",
                {
                    "action_id": action.action_id,
                    "kind": action.kind,
                    "target": action.target,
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
                        "decision": "not-approved",
                    },
                )
