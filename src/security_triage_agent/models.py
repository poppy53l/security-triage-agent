from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}

PRIVILEGED_ACTIONS = {
    "iam:CreateAccessKey",
    "iam:AttachUserPolicy",
    "iam:CreateUser",
    "iam:PutUserPolicy",
    "iam:UpdateLoginProfile",
    "admin:SetRole",
}

READ_ACTIONS = {
    "s3:GetObject",
    "s3:ListBucket",
    "read",
    "download",
    "export",
}

AUTH_ACTIONS = {
    "authenticate",
    "authentication",
    "login",
    "signin",
    "sign-in",
    "sign_in",
}


@dataclass(slots=True)
class Event:
    event_id: str
    timestamp: datetime
    actor: str
    action: str
    outcome: str
    source_ip: str
    resource: str = ""
    user_agent: str = ""
    raw: dict[str, Any] = field(default_factory=dict)

    @property
    def failed(self) -> bool:
        return self.outcome.lower() in {"failure", "failed", "denied", "error"}

    @property
    def succeeded(self) -> bool:
        return self.outcome.lower() in {"success", "succeeded", "allowed", "ok"}

    @property
    def authentication(self) -> bool:
        action = self.action.lower()
        return (
            action in AUTH_ACTIONS
            or action.startswith("auth:login")
            or action.startswith("auth:signin")
        )

    @property
    def privileged(self) -> bool:
        return self.action in PRIVILEGED_ACTIONS or self.action.startswith("iam:")

    @property
    def read(self) -> bool:
        return self.action in READ_ACTIONS or self.action.startswith("s3:Get")

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "timestamp": self.timestamp.isoformat(),
            "actor": self.actor,
            "action": self.action,
            "outcome": self.outcome,
            "source_ip": self.source_ip,
            "resource": self.resource,
            "user_agent": self.user_agent,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Event:
        required = ("event_id", "timestamp", "actor", "action", "outcome", "source_ip")
        missing = [key for key in required if not data.get(key)]
        if missing:
            raise ValueError(f"event missing required field(s): {', '.join(missing)}")
        timestamp = datetime.fromisoformat(str(data["timestamp"]))
        if timestamp.tzinfo is None or timestamp.utcoffset() is None:
            raise ValueError("timestamp must include a timezone")
        return cls(
            event_id=str(data["event_id"]),
            timestamp=timestamp,
            actor=str(data["actor"]),
            action=str(data["action"]),
            outcome=str(data["outcome"]),
            source_ip=str(data["source_ip"]),
            resource=str(data.get("resource", "")),
            user_agent=str(data.get("user_agent", "")),
            raw=dict(data),
        )


@dataclass(slots=True)
class Finding:
    rule_id: str
    rule_name: str
    severity: str
    title: str
    actor: str
    source_ip: str
    evidence: list[str]
    summary: str
    first_seen: datetime
    last_seen: datetime
    techniques: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "severity": self.severity,
            "title": self.title,
            "actor": self.actor,
            "source_ip": self.source_ip,
            "evidence": self.evidence,
            "summary": self.summary,
            "first_seen": self.first_seen.isoformat(),
            "last_seen": self.last_seen.isoformat(),
            "techniques": self.techniques,
        }

    @property
    def severity_rank(self) -> int:
        return SEVERITY_ORDER.get(self.severity, 0)


@dataclass(slots=True)
class Action:
    action_id: str
    kind: str
    target: str
    reason: str
    risk: str
    blast_radius: str
    evidence: list[str]
    incident: str
    requires_approval: bool = True
    status: str = "proposed"
    simulated: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "action_id": self.action_id,
            "kind": self.kind,
            "target": self.target,
            "reason": self.reason,
            "risk": self.risk,
            "blast_radius": self.blast_radius,
            "evidence": self.evidence,
            "incident": self.incident,
            "requires_approval": self.requires_approval,
            "status": self.status,
            "simulated": self.simulated,
        }


@dataclass(slots=True)
class Incident:
    incident_id: str
    findings: list[Finding]
    timeline: list[Event]
    actions: list[Action] = field(default_factory=list)

    @property
    def primary(self) -> Finding:
        return max(self.findings, key=lambda finding: finding.severity_rank)

    @property
    def severity(self) -> str:
        return self.primary.severity

    @property
    def severity_rank(self) -> int:
        return self.primary.severity_rank

    @property
    def title(self) -> str:
        return self.primary.title

    @property
    def actor(self) -> str:
        return self.primary.actor

    @property
    def source_ip(self) -> str:
        return self.primary.source_ip

    @property
    def rule_ids(self) -> list[str]:
        return sorted({finding.rule_id for finding in self.findings})

    @property
    def first_seen(self) -> datetime:
        return min(finding.first_seen for finding in self.findings)

    @property
    def last_seen(self) -> datetime:
        return max(finding.last_seen for finding in self.findings)

    @property
    def evidence(self) -> list[str]:
        values: set[str] = set()
        for finding in self.findings:
            values.update(finding.evidence)
        return sorted(values)

    def to_dict(self) -> dict[str, Any]:
        return {
            "incident_id": self.incident_id,
            "severity": self.severity,
            "title": self.title,
            "actor": self.actor,
            "source_ip": self.source_ip,
            "rule_ids": self.rule_ids,
            "first_seen": self.first_seen.isoformat(),
            "last_seen": self.last_seen.isoformat(),
            "findings": [finding.to_dict() for finding in self.findings],
            "timeline": [event.to_dict() for event in self.timeline],
            "actions": [action.to_dict() for action in self.actions],
        }


@dataclass(slots=True)
class AuditEntry:
    timestamp: datetime
    kind: str
    payload: dict[str, Any]
    prev_hash: str = ""
    hash: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "timestamp": self.timestamp.isoformat(),
            "kind": self.kind,
            "payload": self.payload,
            "prev_hash": self.prev_hash,
            "hash": self.hash,
        }


@dataclass(slots=True)
class TriageRun:
    run_id: str
    started_at: datetime
    event_count: int
    incidents: list[Incident]

    @property
    def findings(self) -> list[Finding]:
        return [finding for incident in self.incidents for finding in incident.findings]

    @property
    def actions(self) -> list[Action]:
        return [action for incident in self.incidents for action in incident.actions]

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "started_at": self.started_at.isoformat(),
            "event_count": self.event_count,
            "incidents": [incident.to_dict() for incident in self.incidents],
        }
