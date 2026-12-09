from __future__ import annotations

import html
import json
import re
from collections import Counter
from typing import TYPE_CHECKING

from security_triage_agent.models import Incident, TriageRun

if TYPE_CHECKING:
    from security_triage_agent.investigate import Investigation

_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def _scrub(text: str) -> str:
    """Escape control characters so log data cannot drive a terminal.

    Newline and tab are kept because the text renderers use them for layout.
    Everything else, including ANSI escape and OSC sequences, is shown as a
    literal ``\\xNN`` instead of being interpreted.
    """

    return _CONTROL.sub(lambda match: f"\\x{ord(match.group()):02x}", text)


def _counts(run: TriageRun) -> tuple[int, int, int]:
    actions = run.actions
    executed = sum(1 for action in actions if action.status == "executed-simulated")
    return len(run.findings), len(actions), executed


def render_text(run: TriageRun) -> str:
    findings_count, action_count, executed = _counts(run)
    lines: list[str] = []
    lines.append(f"triage run: {run.started_at.isoformat()}")
    lines.append(f"run id: {run.run_id}")
    lines.append(f"events: {run.event_count}")
    lines.append(f"incidents: {len(run.incidents)}")
    lines.append(f"findings: {findings_count}")
    lines.append(f"actions: {action_count} proposed, {executed} executed (simulated)")
    lines.append("")
    if not run.incidents:
        lines.append("no findings")
        return "\n".join(lines)

    for incident in run.incidents:
        lines.append(f"{incident.incident_id} [{incident.severity.upper()}] {incident.title}")
        lines.append(f"  rules: {', '.join(incident.rule_ids)}")
        lines.append(f"  actor: {incident.actor}  source: {incident.source_ip}")
        lines.append(
            f"  window: {incident.first_seen.isoformat()} -> {incident.last_seen.isoformat()}"
        )
        for finding in incident.findings:
            lines.append(f"  - [{finding.severity.upper()}] {finding.rule_id}: {finding.summary}")
            if finding.techniques:
                lines.append(f"      attack: {', '.join(finding.techniques)}")
        lines.append(f"  evidence: {', '.join(incident.evidence)}")
        lines.append("  actions:")
        for action in incident.actions:
            lines.append(
                f"    {action.action_id} {action.kind:<22} {action.target:<20} "
                f"risk={action.risk:<8} status={action.status}"
            )
            lines.append(f"      blast radius: {action.blast_radius}")
        lines.append("")
    return _scrub("\n".join(lines).rstrip())


def render_markdown(run: TriageRun) -> str:
    findings_count, action_count, executed = _counts(run)
    lines: list[str] = []
    lines.append("# Security triage report")
    lines.append("")
    lines.append(f"- Run id: `{run.run_id}`")
    lines.append(f"- Started: `{run.started_at.isoformat()}`")
    lines.append(f"- Events analysed: **{run.event_count}**")
    lines.append(f"- Incidents: **{len(run.incidents)}**")
    lines.append(f"- Findings: **{findings_count}**")
    lines.append(f"- Actions proposed: **{action_count}**")
    lines.append(f"- Actions executed (simulated): **{executed}**")
    lines.append("")
    if not run.incidents:
        lines.append("No findings.")
        return _scrub("\n".join(lines))

    lines.append("## Summary")
    lines.append("")
    lines.append("| Incident | Severity | Rules | Actor | Source | Actions |")
    lines.append("|---|---|---|---|---|---|")
    for incident in run.incidents:
        rules = ", ".join(f"`{rule_id}`" for rule_id in incident.rule_ids)
        lines.append(
            f"| {incident.incident_id} | {incident.severity} | {rules} | "
            f"{incident.actor} | {incident.source_ip} | {len(incident.actions)} |"
        )
    lines.append("")

    for incident in run.incidents:
        lines.append(f"## {incident.incident_id}: {incident.title}")
        lines.append("")
        lines.append(f"- Severity: **{incident.severity}**")
        lines.append(f"- Actor: `{incident.actor}`")
        lines.append(f"- Source: `{incident.source_ip}`")
        lines.append(f"- First seen: `{incident.first_seen.isoformat()}`")
        lines.append(f"- Last seen: `{incident.last_seen.isoformat()}`")
        lines.append("")
        lines.append("### Findings")
        lines.append("")
        lines.append("| Rule | Severity | ATT&CK | Summary | Evidence |")
        lines.append("|---|---|---|---|---|")
        for finding in incident.findings:
            techniques = ", ".join(f"`{item}`" for item in finding.techniques)
            lines.append(
                f"| `{finding.rule_id}` | {finding.severity} | {techniques} | "
                f"{finding.summary} | {len(finding.evidence)} events |"
            )
        lines.append("")
        lines.append("### Evidence")
        lines.append("")
        lines.append("| Time | Event | Actor | Action | Outcome | Source |")
        lines.append("|---|---|---|---|---|---|")
        evidence = set(incident.evidence)
        for event in incident.timeline:
            marker = "*" if event.event_id in evidence else ""
            lines.append(
                f"| {event.timestamp.isoformat()} | `{event.event_id}`{marker} | "
                f"{event.actor} | `{event.action}` | {event.outcome} | {event.source_ip} |"
            )
        lines.append("")
        lines.append("### Proposed actions")
        lines.append("")
        lines.append("| Action | Kind | Target | Risk | Blast radius | Status |")
        lines.append("|---|---|---|---|---|---|")
        for action in incident.actions:
            lines.append(
                f"| `{action.action_id}` | {action.kind} | `{action.target}` | "
                f"{action.risk} | {action.blast_radius} | {action.status} |"
            )
        lines.append("")
    return _scrub("\n".join(lines).rstrip())


def render_json(run: TriageRun) -> str:
    return json.dumps(run.to_dict(), indent=2, ensure_ascii=False)


def render_investigation_text(investigation: Investigation) -> str:
    kind = investigation.kind.replace("_", " ")
    lines: list[str] = []
    lines.append(f"investigation: {kind} {investigation.value}")
    lines.append(f"events: {len(investigation.events)}")
    lines.append(f"findings: {len(investigation.findings)}")
    lines.append(f"incidents: {len(investigation.incidents)}")
    lines.append(f"actions: {len(investigation.actions)} proposed (none executed)")
    if investigation.techniques:
        lines.append(f"attack: {', '.join(investigation.techniques)}")
    lines.append("")

    if not investigation.events and not investigation.findings:
        lines.append("no events or findings matched this selector")
        return _scrub("\n".join(lines))

    if investigation.incidents:
        lines.append("incidents:")
        for incident in investigation.incidents:
            lines.append(f"  {incident.incident_id} [{incident.severity.upper()}] {incident.title}")
            lines.append(f"    rules: {', '.join(incident.rule_ids)}")
            lines.append(
                f"    window: {incident.first_seen.isoformat()} -> {incident.last_seen.isoformat()}"
            )
        lines.append("")

    if investigation.findings:
        lines.append("findings:")
        for finding in investigation.findings:
            lines.append(f"  [{finding.severity.upper()}] {finding.rule_id}: {finding.summary}")
            if finding.techniques:
                lines.append(f"    attack: {', '.join(finding.techniques)}")
            lines.append(f"    evidence: {', '.join(finding.evidence)}")
        lines.append("")

    if investigation.actions:
        lines.append("actions:")
        for action in investigation.actions:
            lines.append(
                f"  {action.action_id} {action.kind:<24} {action.target:<22} "
                f"risk={action.risk:<8} status={action.status}"
            )
            lines.append(f"    reason: {action.reason}")
            lines.append(f"    blast radius: {action.blast_radius}")
        lines.append("")

    if investigation.events:
        lines.append("events:")
        for event in investigation.events:
            line = (
                f"  {event.timestamp.isoformat()}  {event.event_id}  "
                f"{event.actor}  {event.action}  {event.outcome}  {event.source_ip}"
            )
            lines.append(line)
            if event.resource:
                lines.append(f"    resource: {event.resource}")
        lines.append("")

    actors = investigation.related("actor")
    if actors:
        lines.append("related actors:")
        for name, count in actors:
            lines.append(f"  {name}: {count}")
        lines.append("")
    sources = investigation.related("source_ip")
    if sources:
        lines.append("related sources:")
        for name, count in sources:
            lines.append(f"  {name}: {count}")
        lines.append("")

    return _scrub("\n".join(lines).rstrip())


def render_investigation_json(investigation: Investigation) -> str:
    return json.dumps(investigation.to_dict(), indent=2, ensure_ascii=False)


def render_html(run: TriageRun) -> str:
    findings_count, action_count, executed = _counts(run)
    severity_counts = Counter(finding.severity for finding in run.findings)
    escape = html.escape

    parts: list[str] = []
    parts.append("<!doctype html>")
    parts.append('<html lang="en">')
    parts.append("<head>")
    parts.append('<meta charset="utf-8">')
    parts.append('<meta name="viewport" content="width=device-width, initial-scale=1">')
    parts.append(f"<title>Security triage report - {escape(run.run_id)}</title>")
    parts.append(
        "<style>"
        ":root{color-scheme:light dark;--bg:#f6f7f9;--panel:#fff;--ink:#1b1f24;"
        "--muted:#5b6573;--line:#d8dde5;--accent:#2f6feb;--critical:#b42318;"
        "--high:#b54708;--medium:#8a6100;--low:#356b3b;}"
        "@media (prefers-color-scheme:dark){:root{--bg:#111418;--panel:#181d23;"
        "--ink:#e8edf2;--muted:#9aa7b4;--line:#2c343d;--critical:#ff8a80;"
        "--high:#ffb86b;--medium:#ffd166;--low:#8fd694;}}"
        "*{box-sizing:border-box}"
        "body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 "
        '-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}'
        "main{max-width:1100px;margin:0 auto;padding:32px 20px 64px}"
        "h1{font-size:28px;margin:0 0 4px}"
        "h2{font-size:20px;margin:0 0 12px}"
        "h3{font-size:15px;margin:24px 0 8px;color:var(--muted);"
        "text-transform:uppercase;letter-spacing:.04em}"
        ".sub{color:var(--muted);margin:0 0 24px}"
        ".stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));"
        "gap:12px;margin:0 0 28px}"
        ".stat{background:var(--panel);border:1px solid var(--line);border-radius:10px;"
        "padding:14px 16px}"
        ".stat b{display:block;font-size:24px;line-height:1.2}"
        ".stat span{color:var(--muted);font-size:13px}"
        ".card{background:var(--panel);border:1px solid var(--line);border-radius:12px;"
        "padding:20px;margin:0 0 20px}"
        ".meta{display:flex;flex-wrap:wrap;gap:8px 18px;color:var(--muted);"
        "font-size:13px;margin:0 0 16px}"
        ".badge{display:inline-block;padding:2px 8px;border-radius:999px;"
        "font-size:12px;font-weight:700;text-transform:uppercase;letter-spacing:.04em}"
        ".critical{background:rgba(180,35,24,.12);color:var(--critical)}"
        ".high{background:rgba(181,71,8,.12);color:var(--high)}"
        ".medium{background:rgba(138,97,0,.12);color:var(--medium)}"
        ".low{background:rgba(53,107,59,.12);color:var(--low)}"
        "table{width:100%;border-collapse:collapse;font-size:13px}"
        "th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line);"
        "vertical-align:top}"
        "th{color:var(--muted);font-size:12px;text-transform:uppercase;"
        "letter-spacing:.04em}"
        "tr:last-child td{border-bottom:none}"
        "code{font:12px/1.4 ui-monospace,SFMono-Regular,Consolas,monospace}"
        ".finding{margin:0 0 10px;padding:10px 12px;border-left:3px solid var(--line);"
        "background:rgba(127,127,127,.06);border-radius:0 8px 8px 0}"
        ".finding p{margin:4px 0 0}"
        ".technique{display:inline-block;margin-left:6px;padding:1px 7px;"
        "border:1px solid var(--line);border-radius:999px;color:var(--muted);"
        "font:11px/1.5 ui-monospace,SFMono-Regular,Consolas,monospace}"
        "footer{color:var(--muted);font-size:12px;margin-top:28px}"
        "</style>"
    )
    parts.append("</head>")
    parts.append("<body><main>")
    parts.append("<h1>Security triage report</h1>")
    parts.append(
        f'<p class="sub">Run <code>{escape(run.run_id)}</code> started '
        f"{escape(run.started_at.isoformat())}</p>"
    )

    parts.append('<section class="stats">')
    for label, value in (
        ("Events", run.event_count),
        ("Incidents", len(run.incidents)),
        ("Findings", findings_count),
        ("Actions", action_count),
        ("Executed (simulated)", executed),
    ):
        parts.append(f'<div class="stat"><b>{value}</b><span>{escape(label)}</span></div>')
    parts.append("</section>")

    if severity_counts:
        parts.append('<section class="card">')
        parts.append("<h2>Severity mix</h2>")
        parts.append('<div class="meta">')
        for severity in ("critical", "high", "medium", "low"):
            if severity_counts.get(severity):
                parts.append(
                    f'<span class="badge {severity}">{escape(severity)} '
                    f"{severity_counts[severity]}</span>"
                )
        parts.append("</div></section>")

    if not run.incidents:
        parts.append('<section class="card"><h2>No findings</h2>')
        parts.append("<p>The event stream did not trigger any rule.</p></section>")
    for incident in run.incidents:
        parts.append(_render_incident_html(incident, escape))

    parts.append(
        "<footer>Generated by security-triage-agent. Execution is simulated; "
        "no system was changed.</footer>"
    )
    parts.append("</main></body></html>")
    return "\n".join(parts)


def _render_incident_html(incident: Incident, escape) -> str:
    parts: list[str] = []
    parts.append('<section class="card">')
    parts.append(
        f'<h2><span class="badge {escape(incident.severity)}">'
        f"{escape(incident.severity)}</span> {escape(incident.incident_id)}: "
        f"{escape(incident.title)}</h2>"
    )
    parts.append('<div class="meta">')
    parts.append(f"<span>Actor <code>{escape(incident.actor)}</code></span>")
    parts.append(f"<span>Source <code>{escape(incident.source_ip)}</code></span>")
    parts.append(f"<span>Rules {escape(', '.join(incident.rule_ids))}</span>")
    parts.append(f"<span>{escape(incident.first_seen.isoformat())}</span>")
    parts.append(f"<span>to {escape(incident.last_seen.isoformat())}</span>")
    parts.append("</div>")

    parts.append("<h3>Findings</h3>")
    for finding in incident.findings:
        parts.append('<div class="finding">')
        parts.append(
            f'<span class="badge {escape(finding.severity)}">'
            f"{escape(finding.severity)}</span> "
            f"<code>{escape(finding.rule_id)}</code>"
        )
        for technique in finding.techniques:
            parts.append(f'<span class="technique">{escape(technique)}</span>')
        parts.append(f"<p>{escape(finding.summary)}</p>")
        parts.append(
            f"<p><small>{len(finding.evidence)} cited event(s), first seen "
            f"{escape(finding.first_seen.isoformat())}</small></p>"
        )
        parts.append("</div>")

    parts.append("<h3>Evidence timeline</h3>")
    parts.append("<table><thead><tr><th>Time</th><th>Event</th><th>Actor</th>")
    parts.append("<th>Action</th><th>Outcome</th><th>Source</th></tr></thead><tbody>")
    evidence = set(incident.evidence)
    for event in incident.timeline:
        marker = " *" if event.event_id in evidence else ""
        parts.append(
            "<tr>"
            f"<td><code>{escape(event.timestamp.isoformat())}</code></td>"
            f"<td><code>{escape(event.event_id)}</code>{marker}</td>"
            f"<td>{escape(event.actor)}</td>"
            f"<td><code>{escape(event.action)}</code></td>"
            f"<td>{escape(event.outcome)}</td>"
            f"<td><code>{escape(event.source_ip)}</code></td>"
            "</tr>"
        )
    parts.append("</tbody></table>")

    parts.append("<h3>Proposed actions</h3>")
    parts.append(
        "<table><thead><tr><th>Action</th><th>Kind</th><th>Target</th>"
        "<th>Risk</th><th>Blast radius</th><th>Status</th><th>Reason</th>"
        "</tr></thead><tbody>"
    )
    for action in incident.actions:
        parts.append(
            "<tr>"
            f"<td><code>{escape(action.action_id)}</code></td>"
            f"<td>{escape(action.kind)}</td>"
            f"<td><code>{escape(action.target)}</code></td>"
            f'<td><span class="badge {escape(action.risk)}">'
            f"{escape(action.risk)}</span></td>"
            f"<td>{escape(action.blast_radius)}</td>"
            f"<td>{escape(action.status)}</td>"
            f"<td>{escape(action.reason)}</td>"
            "</tr>"
        )
    parts.append("</tbody></table>")
    parts.append("</section>")
    return "\n".join(parts)
