from __future__ import annotations

import json
from pathlib import Path

import pytest

from security_triage_agent.cli import main

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = str(ROOT / "data" / "sample_events.jsonl")
EXPECTED = str(ROOT / "data" / "expected_findings.json")


def audit_path(tmp_path: Path) -> Path:
    return tmp_path / "audit.jsonl"


def config_path(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "triage.toml"
    path.write_text(text, encoding="utf-8")
    return path


def test_cli_run_text(tmp_path: Path, capsys) -> None:
    audit = audit_path(tmp_path)
    code = main(["run", SAMPLE, "--audit-out", str(audit)])
    out = capsys.readouterr().out
    assert code == 0
    assert "incidents: 5" in out
    assert "findings: 6" in out
    assert "INC-001 [CRITICAL]" in out
    assert audit.exists()


def test_cli_run_json(tmp_path: Path, capsys) -> None:
    audit = audit_path(tmp_path)
    code = main(["run", SAMPLE, "--format", "json", "--audit-out", str(audit)])
    payload = json.loads(capsys.readouterr().out)
    assert code == 0
    assert payload["event_count"] == 45
    assert len(payload["incidents"]) == 5
    assert sum(len(incident["findings"]) for incident in payload["incidents"]) == 6
    assert sum(len(incident["actions"]) for incident in payload["incidents"]) == 12
    assert payload["incidents"][0]["severity"] == "critical"


def test_cli_run_markdown(tmp_path: Path, capsys) -> None:
    audit = audit_path(tmp_path)
    code = main(["run", SAMPLE, "--format", "markdown", "--audit-out", str(audit)])
    out = capsys.readouterr().out
    assert code == 0
    assert "# Security triage report" in out
    assert "| Incident | Severity |" in out


def test_cli_run_html(tmp_path: Path, capsys) -> None:
    audit = audit_path(tmp_path)
    code = main(["run", SAMPLE, "--format", "html", "--audit-out", str(audit)])
    out = capsys.readouterr().out
    assert code == 0
    assert out.startswith("<!doctype html>")
    assert "INC-001" in out


def test_cli_run_output_file(tmp_path: Path, capsys) -> None:
    audit = audit_path(tmp_path)
    output = tmp_path / "reports" / "report.html"
    code = main(
        [
            "run",
            SAMPLE,
            "--format",
            "html",
            "--output",
            str(output),
            "--audit-out",
            str(audit),
        ]
    )
    captured = capsys.readouterr()
    assert code == 0
    assert captured.out == ""
    assert "report:" in captured.err
    assert output.read_text(encoding="utf-8").startswith("<!doctype html>")


def test_cli_approve_all_protects_critical(tmp_path: Path, capsys) -> None:
    audit = audit_path(tmp_path)
    code = main(["run", SAMPLE, "--format", "json", "--approve-all", "--audit-out", str(audit)])
    payload = json.loads(capsys.readouterr().out)
    assert code == 0
    statuses = {
        action["status"] for incident in payload["incidents"] for action in incident["actions"]
    }
    assert statuses == {"executed-simulated", "pending"}
    critical = [
        action
        for incident in payload["incidents"]
        for action in incident["actions"]
        if action["risk"] == "critical"
    ]
    assert [action["status"] for action in critical] == ["pending"]
    audit_text = audit.read_text(encoding="utf-8")
    assert "protected-critical" in audit_text


def test_cli_approve_all_critical_executes_everything(tmp_path: Path, capsys) -> None:
    audit = audit_path(tmp_path)
    code = main(
        [
            "run",
            SAMPLE,
            "--format",
            "json",
            "--approve-all",
            "--approve-all-critical",
            "--audit-out",
            str(audit),
        ]
    )
    payload = json.loads(capsys.readouterr().out)
    assert code == 0
    statuses = {
        action["status"] for incident in payload["incidents"] for action in incident["actions"]
    }
    assert statuses == {"executed-simulated"}


def test_cli_approve_explicit_critical(tmp_path: Path, capsys) -> None:
    audit = audit_path(tmp_path)
    code = main(
        ["run", SAMPLE, "--format", "json", "--approve", "ACT-001", "--audit-out", str(audit)]
    )
    payload = json.loads(capsys.readouterr().out)
    assert code == 0
    statuses = {
        action["action_id"]: action["status"]
        for incident in payload["incidents"]
        for action in incident["actions"]
    }
    assert statuses["ACT-001"] == "executed-simulated"
    assert statuses["ACT-002"] == "pending"


def test_cli_no_audit(tmp_path: Path, capsys) -> None:
    audit = audit_path(tmp_path)
    code = main(["run", SAMPLE, "--no-audit", "--audit-out", str(audit)])
    capsys.readouterr()
    assert code == 0
    assert not audit.exists()


def test_cli_rules_text(capsys) -> None:
    code = main(["rules"])
    out = capsys.readouterr().out
    assert code == 0
    for rule_id in (
        "brute-force",
        "privileged-after-failures",
        "data-read-surge",
        "password-spray",
        "new-admin-source",
        "authorization-probing",
    ):
        assert rule_id in out


def test_cli_rules_json(capsys) -> None:
    code = main(["rules", "--format", "json"])
    payload = json.loads(capsys.readouterr().out)
    assert code == 0
    assert len(payload) == 6
    assert payload[0]["params"]["threshold"] == 5
    assert payload[0]["techniques"] == ["T1110.001"]
    assert all(item["enabled"] for item in payload)


def test_cli_rules_config_disabled(tmp_path: Path, capsys) -> None:
    config = config_path(tmp_path, "[rules.data-read-surge]\nenabled = false\n")
    code = main(["rules", "--format", "json", "--config", str(config)])
    payload = json.loads(capsys.readouterr().out)
    assert code == 0
    rule = next(item for item in payload if item["rule_id"] == "data-read-surge")
    assert rule["enabled"] is False


def test_cli_eval_matches_expected(capsys) -> None:
    code = main(["eval", SAMPLE, EXPECTED])
    out = capsys.readouterr().out
    assert code == 0
    assert "precision: 1.00" in out
    assert "recall: 1.00" in out
    assert "per-rule:" in out
    assert "password-spray" in out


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


def test_cli_eval_invalid_expected_shape(tmp_path: Path, capsys) -> None:
    expected = tmp_path / "expected.json"
    expected.write_text('{"not": "a list"}', encoding="utf-8")
    code = main(["eval", SAMPLE, str(expected)])
    err = capsys.readouterr().err
    assert code == 2
    assert "JSON list" in err


def test_cli_eval_invalid_expected_json(tmp_path: Path, capsys) -> None:
    expected = tmp_path / "expected.json"
    expected.write_text("not json", encoding="utf-8")
    code = main(["eval", SAMPLE, str(expected)])
    err = capsys.readouterr().err
    assert code == 2
    assert "invalid JSON" in err


def test_cli_eval_expected_entry_needs_fields(tmp_path: Path, capsys) -> None:
    expected = tmp_path / "expected.json"
    expected.write_text('[{"rule_id": "brute-force"}]', encoding="utf-8")
    code = main(["eval", SAMPLE, str(expected)])
    err = capsys.readouterr().err
    assert code == 2
    assert "missing field" in err
    assert "actor" in err


def test_cli_eval_expected_entry_must_be_object(tmp_path: Path, capsys) -> None:
    expected = tmp_path / "expected.json"
    expected.write_text('["brute-force"]', encoding="utf-8")
    code = main(["eval", SAMPLE, str(expected)])
    err = capsys.readouterr().err
    assert code == 2
    assert "must be a JSON object" in err


def test_cli_eval_with_config(tmp_path: Path, capsys) -> None:
    config = config_path(tmp_path, "[rules.data-read-surge]\nenabled = false\n")
    code = main(["eval", SAMPLE, EXPECTED, "--config", str(config)])
    out = capsys.readouterr().out
    assert code == 1
    assert "false negative" in out


def test_cli_audit_verify_ok(tmp_path: Path, capsys) -> None:
    audit = audit_path(tmp_path)
    assert main(["run", SAMPLE, "--audit-out", str(audit)]) == 0
    capsys.readouterr()
    code = main(["audit", "verify", str(audit)])
    out = capsys.readouterr().out
    assert code == 0
    assert "audit ok: 25 entries" in out
    assert "head:" in out


def test_cli_head_out_and_verify(tmp_path: Path, capsys) -> None:
    audit = audit_path(tmp_path)
    head = tmp_path / "audit.head"
    code = main(["run", SAMPLE, "--audit-out", str(audit), "--head-out", str(head)])
    capsys.readouterr()
    assert code == 0
    assert head.exists()
    assert len(head.read_text(encoding="utf-8").strip()) == 64

    code = main(["audit", "verify", str(audit), "--head-file", str(head)])
    out = capsys.readouterr().out
    assert code == 0
    assert "audit ok: 25 entries" in out


def test_cli_head_file_detects_truncation(tmp_path: Path, capsys) -> None:
    audit = audit_path(tmp_path)
    head = tmp_path / "audit.head"
    assert main(["run", SAMPLE, "--audit-out", str(audit), "--head-out", str(head)]) == 0
    capsys.readouterr()
    lines = audit.read_text(encoding="utf-8").splitlines()
    audit.write_text("\n".join(lines[:-1]) + "\n", encoding="utf-8")

    code = main(["audit", "verify", str(audit), "--head-file", str(head)])
    err = capsys.readouterr().err
    assert code == 1
    assert "head mismatch" in err
    assert "truncated" in err


def test_cli_expect_head(tmp_path: Path, capsys) -> None:
    audit = audit_path(tmp_path)
    head = tmp_path / "audit.head"
    assert main(["run", SAMPLE, "--audit-out", str(audit), "--head-out", str(head)]) == 0
    capsys.readouterr()
    expected = head.read_text(encoding="utf-8").strip()

    code = main(["audit", "verify", str(audit), "--expect-head", expected])
    out = capsys.readouterr().out
    assert code == 0
    assert "audit ok: 25 entries" in out


def test_cli_missing_head_file(tmp_path: Path, capsys) -> None:
    audit = audit_path(tmp_path)
    assert main(["run", SAMPLE, "--audit-out", str(audit)]) == 0
    capsys.readouterr()
    code = main(["audit", "verify", str(audit), "--head-file", str(tmp_path / "missing.head")])
    err = capsys.readouterr().err
    assert code == 2
    assert "head file not found" in err


def test_cli_head_out_requires_audit(tmp_path: Path, capsys) -> None:
    code = main(
        [
            "run",
            SAMPLE,
            "--no-audit",
            "--head-out",
            str(tmp_path / "audit.head"),
        ]
    )
    err = capsys.readouterr().err
    assert code == 2
    assert "requires an audit file" in err


def test_cli_audit_verify_detects_tampering(tmp_path: Path, capsys) -> None:
    audit = audit_path(tmp_path)
    assert main(["run", SAMPLE, "--audit-out", str(audit)]) == 0
    capsys.readouterr()
    lines = audit.read_text(encoding="utf-8").splitlines()
    entry = json.loads(lines[0])
    entry["payload"]["event_count"] = 999
    lines[0] = json.dumps(entry)
    audit.write_text("\n".join(lines) + "\n", encoding="utf-8")

    code = main(["audit", "verify", str(audit)])
    err = capsys.readouterr().err
    assert code == 1
    assert "audit invalid" in err
    assert "hash mismatch" in err


def test_cli_missing_file(capsys) -> None:
    code = main(["run", "missing.jsonl", "--no-audit"])
    err = capsys.readouterr().err
    assert code == 2
    assert "not found" in err


def test_cli_bad_config(tmp_path: Path, capsys) -> None:
    config = config_path(tmp_path, "unknown = 1\n")
    code = main(["run", SAMPLE, "--config", str(config), "--no-audit"])
    err = capsys.readouterr().err
    assert code == 2
    assert "unknown top-level" in err


def test_cli_investigate_actor_text(capsys) -> None:
    code = main(["investigate", SAMPLE, "--actor", "bob"])
    out = capsys.readouterr().out
    assert code == 0
    assert out.startswith("investigation: actor bob")
    assert "findings: 2" in out
    assert "INC-001 [CRITICAL]" in out
    assert "ACT-001" in out


def test_cli_investigate_json(capsys) -> None:
    code = main(["investigate", SAMPLE, "--ip", "198.51.100.23", "--format", "json"])
    payload = json.loads(capsys.readouterr().out)
    assert code == 0
    assert payload["selector"] == {"kind": "source_ip", "value": "198.51.100.23"}
    assert payload["summary"]["incidents"] == 1


def test_cli_investigate_output_file(tmp_path: Path, capsys) -> None:
    output = tmp_path / "reports" / "investigation.txt"
    code = main(
        [
            "investigate",
            SAMPLE,
            "--rule",
            "password-spray",
            "--output",
            str(output),
        ]
    )
    captured = capsys.readouterr()
    assert code == 0
    assert captured.out == ""
    assert "investigation:" in captured.err
    assert output.read_text(encoding="utf-8").startswith("investigation: rule password-spray")


def test_cli_investigate_unknown_event(capsys) -> None:
    code = main(["investigate", SAMPLE, "--event", "evt-9999"])
    err = capsys.readouterr().err
    assert code == 2
    assert "event not found" in err


def test_cli_investigate_requires_exactly_one_selector(capsys) -> None:
    with pytest.raises(SystemExit):
        main(["investigate", SAMPLE])
    assert "one of the arguments" in capsys.readouterr().err

    with pytest.raises(SystemExit):
        main(["investigate", SAMPLE, "--actor", "bob", "--rule", "brute-force"])
    assert "not allowed with" in capsys.readouterr().err
