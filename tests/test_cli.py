from __future__ import annotations

import json
from pathlib import Path

from security_triage_agent.cli import main

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = str(ROOT / "data" / "sample_events.jsonl")
EXPECTED = str(ROOT / "data" / "expected_findings.json")


def test_cli_run_text(tmp_path: Path, capsys) -> None:
    audit = tmp_path / "audit.jsonl"
    code = main(["run", SAMPLE, "--audit-out", str(audit)])
    out = capsys.readouterr().out
    assert code == 0
    assert "incidents: 3" in out
    assert "INC-001 [CRITICAL]" in out
    assert audit.exists()


def test_cli_run_json(tmp_path: Path, capsys) -> None:
    audit = tmp_path / "audit.jsonl"
    code = main(["run", SAMPLE, "--format", "json", "--audit-out", str(audit)])
    payload = json.loads(capsys.readouterr().out)
    assert code == 0
    assert payload["event_count"] == 31
    assert len(payload["incidents"]) == 3
    assert len(payload["incidents"][0]["actions"]) == 2


def test_cli_run_markdown(tmp_path: Path, capsys) -> None:
    audit = tmp_path / "audit.jsonl"
    code = main(["run", SAMPLE, "--format", "markdown", "--audit-out", str(audit)])
    out = capsys.readouterr().out
    assert code == 0
    assert "# Security triage report" in out
    assert "| Incident | Severity |" in out


def test_cli_approve_all_executes_simulated(tmp_path: Path, capsys) -> None:
    audit = tmp_path / "audit.jsonl"
    code = main(["run", SAMPLE, "--format", "json", "--approve-all", "--audit-out", str(audit)])
    payload = json.loads(capsys.readouterr().out)
    assert code == 0
    statuses = {
        action["status"] for incident in payload["incidents"] for action in incident["actions"]
    }
    assert statuses == {"executed-simulated"}
    audit_lines = audit.read_text(encoding="utf-8").splitlines()
    assert any('"action_executed"' in line for line in audit_lines)


def test_cli_no_audit(tmp_path: Path, capsys) -> None:
    audit = tmp_path / "audit.jsonl"
    code = main(["run", SAMPLE, "--no-audit"])
    capsys.readouterr()
    assert code == 0
    assert not audit.exists()


def test_cli_rules_text(capsys) -> None:
    code = main(["rules"])
    out = capsys.readouterr().out
    assert code == 0
    assert "brute-force" in out
    assert "privileged-after-failures" in out


def test_cli_rules_json(capsys) -> None:
    code = main(["rules", "--format", "json"])
    payload = json.loads(capsys.readouterr().out)
    assert code == 0
    assert len(payload) == 3


def test_cli_eval_matches_expected(capsys) -> None:
    code = main(["eval", SAMPLE, EXPECTED])
    out = capsys.readouterr().out
    assert code == 0
    assert "precision: 1.00" in out
    assert "recall: 1.00" in out


def test_cli_eval_reports_mismatch(tmp_path: Path, capsys) -> None:
    expected = tmp_path / "expected.json"
    expected.write_text(
        json.dumps(
            [
                {
                    "rule_id": "brute-force",
                    "actor": "bob",
                    "source_ip": "198.51.100.23",
                },
                {
                    "rule_id": "data-read-surge",
                    "actor": "nobody",
                    "source_ip": "203.0.113.9",
                },
            ]
        ),
        encoding="utf-8",
    )
    code = main(["eval", SAMPLE, str(expected)])
    out = capsys.readouterr().out
    assert code == 1
    assert "false positive" in out
    assert "false negative" in out


def test_cli_missing_file(capsys) -> None:
    code = main(["run", "missing.jsonl", "--no-audit"])
    err = capsys.readouterr().err
    assert code == 2
    assert "not found" in err
