from __future__ import annotations

import json

from security_triage_agent.models import TriageRun


def render_text(run: TriageRun) -> str:
    actions = run.actions
    executed = sum(1 for action in actions if action.status == "executed-simulated")
    lines: list[str] = []
    lines.append(f"triage run: {run.started_at.isoformat()}")
    lines.append(f"events: {run.event_count}")
    lines.append(f"incidents: {len(run.incidents)}")
    lines.append(f"actions: {len(actions)} proposed, {executed} executed (simulated)")
    lines.append("")
    if not run.incidents:
        lines.append("no findings")
        return "\n".join(lines)
    for incident in run.incidents:
        finding = incident.finding
        lines.append(f"{incident.incident_id} [{finding.severity.upper()}] {finding.title}")
        lines.append(f"  rule: {finding.rule_id}")
        lines.append(f"  actor: {finding.actor}  source: {finding.source_ip}")
        lines.append(f"  {finding.summary}")
        lines.append(f"  evidence: {', '.join(finding.evidence)}")
        lines.append("  actions:")
        for action in incident.actions:
            lines.append(
                f"    {action.action_id} {action.kind:<22} {action.target:<18} "
                f"risk={action.risk:<8} status={action.status}"
            )
        lines.append("")
    return "\n".join(lines).rstrip()


def render_markdown(run: TriageRun) -> str:
    actions = run.actions
    executed = sum(1 for action in actions if action.status == "executed-simulated")
    lines: list[str] = []
    lines.append("# Security triage report")
    lines.append("")
    lines.append(f"- Run: `{run.started_at.isoformat()}`")
    lines.append(f"- Events analysed: **{run.event_count}**")
    lines.append(f"- Incidents: **{len(run.incidents)}**")
    lines.append(f"- Actions proposed: **{len(actions)}**")
    lines.append(f"- Actions executed (simulated): **{executed}**")
    lines.append("")
    if not run.incidents:
        lines.append("No findings.")
        return "\n".join(lines)

    lines.append("## Summary")
    lines.append("")
    lines.append("| Incident | Severity | Rule | Actor | Source | Actions |")
    lines.append("|---|---|---|---|---|---|")
    for incident in run.incidents:
        finding = incident.finding
        lines.append(
            f"| {incident.incident_id} | {finding.severity} | {finding.rule_id} | "
            f"{finding.actor} | {finding.source_ip} | {len(incident.actions)} |"
        )
    lines.append("")

    for incident in run.incidents:
        finding = incident.finding
        lines.append(f"## {incident.incident_id}: {finding.title}")
        lines.append("")
        lines.append(f"- Rule: `{finding.rule_id}` ({finding.rule_name})")
        lines.append(f"- Severity: **{finding.severity}**")
        lines.append(f"- Actor: `{finding.actor}`")
        lines.append(f"- Source: `{finding.source_ip}`")
        lines.append(f"- First seen: `{finding.first_seen.isoformat()}`")
        lines.append(f"- Last seen: `{finding.last_seen.isoformat()}`")
        lines.append("")
        lines.append(finding.summary)
        lines.append("")
        lines.append("### Evidence")
        lines.append("")
        lines.append("| Time | Event | Actor | Action | Outcome | Source |")
        lines.append("|---|---|---|---|---|---|")
        for event in incident.timeline:
            lines.append(
                f"| {event.timestamp.isoformat()} | `{event.event_id}` | {event.actor} | "
                f"`{event.action}` | {event.outcome} | {event.source_ip} |"
            )
        lines.append("")
        lines.append("### Proposed actions")
        lines.append("")
        lines.append("| Action | Kind | Target | Risk | Status |")
        lines.append("|---|---|---|---|---|")
        for action in incident.actions:
            lines.append(
                f"| `{action.action_id}` | {action.kind} | `{action.target}` | "
                f"{action.risk} | {action.status} |"
            )
        lines.append("")
    return "\n".join(lines).rstrip()


def render_json(run: TriageRun) -> str:
    return json.dumps(run.to_dict(), indent=2, ensure_ascii=False)
