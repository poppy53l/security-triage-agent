from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = ROOT / "schema" / "event.schema.json"
SAMPLE = ROOT / "data" / "sample_events.jsonl"


def test_event_schema_is_valid_json() -> None:
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    assert schema["$schema"].endswith("2020-12/schema")
    assert schema["type"] == "object"
    assert schema["additionalProperties"] is True
    assert set(schema["required"]) == {
        "event_id",
        "timestamp",
        "actor",
        "action",
        "outcome",
        "source_ip",
    }
    for field in schema["required"]:
        assert schema["properties"][field]["type"] == "string"


def test_sample_events_satisfy_schema_required_fields() -> None:
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    required = schema["required"]
    for line_number, line in enumerate(SAMPLE.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        event = json.loads(line)
        for field in required:
            assert field in event, f"line {line_number} missing {field}"
            assert isinstance(event[field], str), f"line {line_number} {field} is not a string"
            assert event[field], f"line {line_number} {field} is empty"
        datetime.fromisoformat(event["timestamp"])
        for optional in ("resource", "user_agent"):
            if optional in event:
                assert isinstance(event[optional], str)
