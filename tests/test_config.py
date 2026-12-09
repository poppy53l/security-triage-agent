from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest

from security_triage_agent.config import (
    Config,
    ConfigError,
    RuleSettings,
    Suppression,
    default_config,
    load_config,
    validate_rule_ids,
)
from security_triage_agent.models import Finding


def finding(**overrides) -> Finding:
    values = {
        "rule_id": "brute-force",
        "rule_name": "Repeated authentication failures",
        "severity": "high",
        "title": "Brute-force attempt against an account",
        "actor": "bob",
        "source_ip": "198.51.100.23",
        "evidence": ["evt-1"],
        "summary": "summary",
        "first_seen": datetime.now(UTC),
        "last_seen": datetime.now(UTC),
    }
    values.update(overrides)
    return Finding(**values)


def write(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "triage.toml"
    path.write_text(text, encoding="utf-8")
    return path


def test_default_config_has_no_overrides() -> None:
    config = default_config()
    assert config.correlation_window_minutes == 120
    assert config.rules == {}
    assert config.suppressions == []


def test_load_config_without_path_returns_default() -> None:
    assert load_config(None).to_dict() == default_config().to_dict()


def test_load_config_reads_all_sections(tmp_path: Path) -> None:
    path = write(
        tmp_path,
        """
[correlation]
window_minutes = 30

[rules.brute-force]
enabled = false
threshold = 9

[[suppressions]]
rule_id = "data-read-surge"
actor = "dave"
source_ip = "203.0.113.9"
reason = "known export"
""",
    )
    config = load_config(path)
    assert config.correlation_window_minutes == 30
    settings = config.settings_for("brute-force")
    assert settings.enabled is False
    assert settings.params == {"threshold": 9}
    assert len(config.suppressions) == 1
    suppression = config.suppressions[0]
    assert suppression.rule_id == "data-read-surge"
    assert suppression.actor == "dave"
    assert suppression.reason == "known export"


def test_load_config_missing_file(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="not found"):
        load_config(tmp_path / "missing.toml")


def test_load_config_invalid_toml(tmp_path: Path) -> None:
    path = write(tmp_path, "not = [")
    with pytest.raises(ConfigError, match="invalid TOML"):
        load_config(path)


def test_load_config_unknown_top_level(tmp_path: Path) -> None:
    path = write(tmp_path, "[other]\nvalue = 1\n")
    with pytest.raises(ConfigError, match="unknown top-level"):
        load_config(path)


def test_load_config_correlation_not_table(tmp_path: Path) -> None:
    path = write(tmp_path, "correlation = 3\n")
    with pytest.raises(ConfigError, match="correlation must be a table"):
        load_config(path)


def test_load_config_window_must_be_positive(tmp_path: Path) -> None:
    path = write(tmp_path, "[correlation]\nwindow_minutes = 0\n")
    with pytest.raises(ConfigError, match="must be positive"):
        load_config(path)


def test_load_config_rules_not_table(tmp_path: Path) -> None:
    path = write(tmp_path, "rules = 3\n")
    with pytest.raises(ConfigError, match="rules must be a table"):
        load_config(path)


def test_load_config_rule_not_table(tmp_path: Path) -> None:
    path = write(tmp_path, "[rules]\nbrute-force = 3\n")
    with pytest.raises(ConfigError, match="must be a table"):
        load_config(path)


def test_load_config_rule_parameter_must_be_scalar(tmp_path: Path) -> None:
    path = write(tmp_path, "[rules.brute-force]\nthreshold = [1, 2]\n")
    with pytest.raises(ConfigError, match="must be a scalar"):
        load_config(path)


def test_load_config_rejects_non_boolean_enabled(tmp_path: Path) -> None:
    path = write(tmp_path, '[rules.brute-force]\nenabled = "false"\n')
    with pytest.raises(ConfigError, match="enabled must be a boolean"):
        load_config(path)


def test_load_config_window_must_be_integer(tmp_path: Path) -> None:
    path = write(tmp_path, '[correlation]\nwindow_minutes = "30"\n')
    with pytest.raises(ConfigError, match="must be an integer"):
        load_config(path)


def test_load_config_suppressions_must_be_array(tmp_path: Path) -> None:
    path = write(tmp_path, "suppressions = 3\n")
    with pytest.raises(ConfigError, match="array of tables"):
        load_config(path)


def test_load_config_suppression_requires_rule_id(tmp_path: Path) -> None:
    path = write(tmp_path, '[[suppressions]]\nactor = "dave"\n')
    with pytest.raises(ConfigError, match="must include rule_id"):
        load_config(path)


def test_suppression_matches_by_rule_actor_and_ip() -> None:
    suppression = Suppression(rule_id="brute-force", actor="bob", source_ip="198.51.100.23")
    assert suppression.matches(finding())
    assert not suppression.matches(finding(rule_id="data-read-surge"))
    assert not suppression.matches(finding(actor="alice"))
    assert not suppression.matches(finding(source_ip="203.0.113.9"))


def test_empty_suppression_matches_rule_only() -> None:
    suppression = Suppression(rule_id="brute-force")
    assert suppression.matches(finding())


def test_config_to_dict_is_stable() -> None:
    config = Config(
        correlation_window_minutes=15,
        rules={"brute-force": RuleSettings(enabled=False, params={"threshold": 4})},
        suppressions=[Suppression(rule_id="data-read-surge", reason="known")],
    )
    payload = config.to_dict()
    assert payload["correlation"] == {"window_minutes": 15}
    assert payload["rules"] == {"brute-force": {"enabled": False, "threshold": 4}}
    assert payload["suppressions"] == [
        {
            "rule_id": "data-read-surge",
            "actor": "",
            "source_ip": "",
            "reason": "known",
        }
    ]


def test_validate_rule_ids_rejects_unknown() -> None:
    config = Config(rules={"unknown": RuleSettings()})
    with pytest.raises(ConfigError, match="unknown rule"):
        validate_rule_ids(config, {"brute-force"})
