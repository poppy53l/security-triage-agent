from __future__ import annotations

import json
from pathlib import Path

import pytest

from security_triage_agent.store import EventStore, EventStoreError

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = ROOT / "data" / "sample_events.jsonl"


def test_load_sample_events() -> None:
    store = EventStore.from_jsonl([SAMPLE])
    assert len(store.all()) == 31


def test_events_are_sorted_by_time() -> None:
    store = EventStore.from_jsonl([SAMPLE])
    times = [event.timestamp for event in store.all()]
    assert times == sorted(times)


def test_search_by_actor_and_ip() -> None:
    store = EventStore.from_jsonl([SAMPLE])
    bob = store.by_actor("bob")
    assert len(bob) == 9
    assert all(event.actor == "bob" for event in bob)
    failures = store.failures(source_ip="198.51.100.23")
    assert len(failures) == 6


def test_get_missing_event_raises() -> None:
    store = EventStore.from_jsonl([SAMPLE])
    with pytest.raises(EventStoreError, match="event not found"):
        store.get("evt-9999")


def test_invalid_json_line_raises(tmp_path: Path) -> None:
    path = tmp_path / "bad.jsonl"
    path.write_text("{not json}\n", encoding="utf-8")
    with pytest.raises(EventStoreError, match="invalid JSON"):
        EventStore.from_jsonl([path])


def test_missing_field_raises(tmp_path: Path) -> None:
    path = tmp_path / "bad.jsonl"
    event = {
        "event_id": "evt-1",
        "timestamp": "2026-12-01T00:00:00+00:00",
        "actor": "a",
        "action": "auth:login",
        "outcome": "success",
    }
    path.write_text(json.dumps(event) + "\n", encoding="utf-8")
    with pytest.raises(EventStoreError, match="source_ip"):
        EventStore.from_jsonl([path])


def test_missing_file_raises() -> None:
    with pytest.raises(EventStoreError, match="not found"):
        EventStore.from_jsonl(["does-not-exist.jsonl"])


def test_empty_file_raises(tmp_path: Path) -> None:
    path = tmp_path / "empty.jsonl"
    path.write_text("\n", encoding="utf-8")
    with pytest.raises(EventStoreError, match="no events"):
        EventStore.from_jsonl([path])
