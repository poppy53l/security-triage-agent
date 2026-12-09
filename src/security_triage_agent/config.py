from __future__ import annotations

import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from security_triage_agent.models import Finding

ALLOWED_TOP_LEVEL = {"correlation", "rules", "suppressions"}


class ConfigError(ValueError):
    """Raised when a configuration file is invalid."""


@dataclass(slots=True)
class RuleSettings:
    enabled: bool = True
    params: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class Suppression:
    rule_id: str
    actor: str = ""
    source_ip: str = ""
    reason: str = ""

    def matches(self, finding: Finding) -> bool:
        if finding.rule_id != self.rule_id:
            return False
        if self.actor and finding.actor != self.actor:
            return False
        if self.source_ip:
            return finding.source_ip == self.source_ip
        return True


@dataclass(slots=True)
class Config:
    correlation_window_minutes: int = 120
    rules: dict[str, RuleSettings] = field(default_factory=dict)
    suppressions: list[Suppression] = field(default_factory=list)

    def settings_for(self, rule_id: str) -> RuleSettings:
        return self.rules.get(rule_id, RuleSettings())

    def is_suppressed(self, finding: Finding) -> bool:
        return any(suppression.matches(finding) for suppression in self.suppressions)

    def to_dict(self) -> dict[str, Any]:
        return {
            "correlation": {"window_minutes": self.correlation_window_minutes},
            "rules": {
                rule_id: {"enabled": settings.enabled, **settings.params}
                for rule_id, settings in sorted(self.rules.items())
            },
            "suppressions": [
                {
                    "rule_id": suppression.rule_id,
                    "actor": suppression.actor,
                    "source_ip": suppression.source_ip,
                    "reason": suppression.reason,
                }
                for suppression in self.suppressions
            ],
        }


def default_config() -> Config:
    return Config()


def load_config(path: str | Path | None) -> Config:
    if path is None:
        return default_config()
    file_path = Path(path)
    try:
        text = file_path.read_text(encoding="utf-8")
    except FileNotFoundError as exc:
        raise ConfigError(f"config file not found: {file_path}") from exc
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"invalid TOML in {file_path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ConfigError(f"config must be a TOML table: {file_path}")
    unknown = sorted(set(data) - ALLOWED_TOP_LEVEL)
    if unknown:
        raise ConfigError(f"unknown top-level key(s) in {file_path}: {', '.join(unknown)}")
    return _parse_config(data, file_path)


def _parse_config(data: dict[str, Any], path: Path) -> Config:
    correlation = data.get("correlation", {})
    if not isinstance(correlation, dict):
        raise ConfigError(f"correlation must be a table in {path}")
    window = correlation.get("window_minutes", 120)
    if isinstance(window, bool) or not isinstance(window, int):
        raise ConfigError(f"correlation.window_minutes must be an integer in {path}")
    if window <= 0:
        raise ConfigError("correlation.window_minutes must be positive")

    rules: dict[str, RuleSettings] = {}
    raw_rules = data.get("rules", {})
    if not isinstance(raw_rules, dict):
        raise ConfigError(f"rules must be a table in {path}")
    for rule_id, raw in raw_rules.items():
        if not isinstance(raw, dict):
            raise ConfigError(f"rules.{rule_id} must be a table in {path}")
        enabled = raw.get("enabled", True)
        if not isinstance(enabled, bool):
            raise ConfigError(f"rules.{rule_id}.enabled must be a boolean in {path}")
        params = {key: value for key, value in raw.items() if key != "enabled"}
        for key, value in params.items():
            if not isinstance(value, int | float | str):
                raise ConfigError(f"rules.{rule_id}.{key} must be a scalar in {path}")
        rules[str(rule_id)] = RuleSettings(enabled=enabled, params=params)

    suppressions: list[Suppression] = []
    raw_suppressions = data.get("suppressions", [])
    if not isinstance(raw_suppressions, list):
        raise ConfigError(f"suppressions must be an array of tables in {path}")
    for index, raw in enumerate(raw_suppressions, start=1):
        if not isinstance(raw, dict) or not raw.get("rule_id"):
            raise ConfigError(f"suppressions[{index}] must include rule_id in {path}")
        suppressions.append(
            Suppression(
                rule_id=str(raw["rule_id"]),
                actor=str(raw.get("actor", "")),
                source_ip=str(raw.get("source_ip", "")),
                reason=str(raw.get("reason", "")),
            )
        )

    return Config(
        correlation_window_minutes=window,
        rules=rules,
        suppressions=suppressions,
    )


def validate_rule_ids(config: Config, known: set[str]) -> None:
    unknown = sorted(set(config.rules) - known)
    if unknown:
        raise ConfigError(f"config references unknown rule(s): {', '.join(unknown)}")
