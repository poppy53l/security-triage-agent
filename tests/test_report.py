from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

from security_triage_agent.agent import TriageAgent
from security_triage_agent.investigate import investigate
from security_triage_agent.models import TriageRun
from security_triage_agent.report import (
    render_html,
    render_investigation_text,
    render_json,
    render_markdown,
    render_text,
)
from security_triage_agent.store import EventStore

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = ROOT / "data" / "sample_events.jsonl"


def run() -> TriageRun:
    return TriageAgent(EventStore.from_jsonl([SAMPLE])).run()


def empty_run() -> TriageRun:
    return TriageRun(
        run_id="RUN-TEST",
        started_at=datetime.now(UTC),
        event_count=0,
        incidents=[],
    )


def test_render_text_has_correlated_incidents() -> None:
    output = render_text(run())
    assert "run id: RUN-" in output
    assert "events: 45" in output
    assert "incidents: 5" in output
    assert "findings: 6" in output
    assert "actions: 12 proposed, 0 executed (simulated)" in output
    assert "INC-001 [CRITICAL] Possible account compromise leading to privilege use" in output
    assert "rules: brute-force, privileged-after-failures" in output
    assert "attack: T1110.001" in output
    assert "blast radius:" in output
    assert "status=proposed" in output


def test_render_text_empty_run() -> None:
    output = render_text(empty_run())
    assert "incidents: 0" in output
    assert "no findings" in output


def test_render_markdown_has_tables() -> None:
    output = render_markdown(run())
    assert output.startswith("# Security triage report")
    assert "| Incident | Severity | Rules | Actor | Source | Actions |" in output
    assert "### Findings" in output
    assert "| Rule | Severity | ATT&CK | Summary | Evidence |" in output
    assert "`T1110.001`" in output
    assert "### Evidence" in output
    assert "### Proposed actions" in output
    assert "`evt-0010`*" in output
    assert "Blast radius" in output


def test_render_markdown_empty_run() -> None:
    assert "No findings." in render_markdown(empty_run())


def test_render_json_round_trips() -> None:
    payload = json.loads(render_json(run()))
    assert payload["event_count"] == 45
    assert len(payload["incidents"]) == 5
    assert sum(len(incident["findings"]) for incident in payload["incidents"]) == 6
    assert sum(len(incident["actions"]) for incident in payload["incidents"]) == 12
    assert payload["incidents"][0]["findings"][0]["rule_id"] == "privileged-after-failures"
    assert payload["incidents"][0]["findings"][0]["techniques"] == ["T1078"]
    assert payload["incidents"][0]["actions"][0]["blast_radius"]


def test_render_html_is_self_contained() -> None:
    output = render_html(run())
    assert output.startswith("<!doctype html>")
    assert "<title>Security triage report - RUN-" in output
    assert "<style>" in output
    assert "INC-001" in output
    assert "Password spray across multiple accounts" in output
    assert "authorization-probing" in output
    assert "T1110.003" in output
    assert "Blast radius" in output
    assert "Execution is simulated" in output
    assert "<script" not in output


def test_render_html_escapes_untrusted_text() -> None:
    triage_run = run()
    triage_run.incidents[0].findings[0].title = "<script>alert(1)</script>"
    output = render_html(triage_run)
    assert "<script>alert(1)</script>" not in output
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in output


def test_terminal_output_escapes_control_characters() -> None:
    triage_run = run()
    finding = triage_run.incidents[0].findings[0]
    finding.actor = "\x1b[31mevil\x07"
    finding.summary = "bad\x1b]8;;http://example\x07link\x9b"

    for output in (render_text(triage_run), render_markdown(triage_run)):
        assert "\x1b" not in output
        assert "\x07" not in output
        assert "\x9b" not in output
        assert "\\x1b" in output


def test_investigation_text_escapes_control_characters() -> None:
    result = investigate(EventStore.from_jsonl([SAMPLE]), actor="bob")
    result.events[0].actor = "\x1b[31mbob"
    result.findings[0].summary = "bad\x1b"

    output = render_investigation_text(result)
    assert "\x1b" not in output
    assert "\\x1b" in output


def test_render_html_empty_run() -> None:
    output = render_html(empty_run())
    assert "No findings" in output
    assert "Execution is simulated" in output
