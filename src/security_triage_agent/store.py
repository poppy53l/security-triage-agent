from __future__ import annotations

import json
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from security_triage_agent.models import Event


class EventStoreError(ValueError):
    """Raised when event data cannot be loaded."""


@dataclass(slots=True)
class EventStore:
    events: list[Event] = field(default_factory=list)
    _by_id: dict[str, Event] = field(init=False, repr=False, default_factory=dict)
    _by_actor: dict[str, list[Event]] = field(init=False, repr=False, default_factory=dict)
    _by_ip: dict[str, list[Event]] = field(init=False, repr=False, default_factory=dict)

    def __post_init__(self) -> None:
        self.events.sort(key=lambda event: (event.timestamp, event.event_id))
        self._by_id = {event.event_id: event for event in self.events}
        actors: dict[str, list[Event]] = defaultdict(list)
        ips: dict[str, list[Event]] = defaultdict(list)
        for event in self.events:
            actors[event.actor].append(event)
            ips[event.source_ip].append(event)
        self._by_actor = dict(actors)
        self._by_ip = dict(ips)

    @classmethod
    def from_jsonl(cls, paths: list[str | Path]) -> EventStore:
        events: list[Event] = []
        for raw_path in paths:
            path = Path(raw_path)
            try:
                text = path.read_text(encoding="utf-8")
            except FileNotFoundError as exc:
                raise EventStoreError(f"event file not found: {path}") from exc
            for line_number, line in enumerate(text.splitlines(), start=1):
                line = line.strip()
                if not line:
                    continue
                try:
                    data = json.loads(line)
                except json.JSONDecodeError as exc:
                    raise EventStoreError(f"invalid JSON in {path}:{line_number}: {exc}") from exc
                if not isinstance(data, dict):
                    raise EventStoreError(f"event must be a JSON object in {path}:{line_number}")
                try:
                    events.append(Event.from_dict(data))
                except ValueError as exc:
                    raise EventStoreError(f"{path}:{line_number}: {exc}") from exc
        if not events:
            raise EventStoreError("no events loaded")
        seen: set[str] = set()
        for event in events:
            if event.event_id in seen:
                raise EventStoreError(
                    f"duplicate event id: {event.event_id}; evidence would be ambiguous"
                )
            seen.add(event.event_id)
        return cls(events)

    def all(self) -> list[Event]:
        return list(self.events)

    def get(self, event_id: str) -> Event:
        try:
            return self._by_id[event_id]
        except KeyError as exc:
            raise EventStoreError(f"event not found: {event_id}") from exc

    def by_actor(self, actor: str) -> list[Event]:
        return list(self._by_actor.get(actor, []))

    def by_ip(self, source_ip: str) -> list[Event]:
        return list(self._by_ip.get(source_ip, []))

    def search(
        self,
        *,
        actor: str | None = None,
        source_ip: str | None = None,
        action_prefix: str | None = None,
        outcome: str | None = None,
        since: datetime | None = None,
        until: datetime | None = None,
    ) -> list[Event]:
        results: list[Event] = []
        for event in self.events:
            if actor is not None and event.actor != actor:
                continue
            if source_ip is not None and event.source_ip != source_ip:
                continue
            if action_prefix is not None and not event.action.startswith(action_prefix):
                continue
            if outcome is not None and event.outcome.lower() != outcome.lower():
                continue
            if since is not None and event.timestamp < since:
                continue
            if until is not None and event.timestamp > until:
                continue
            results.append(event)
        return results

    def failures(self, *, actor: str | None = None, source_ip: str | None = None) -> list[Event]:
        return [event for event in self.search(actor=actor, source_ip=source_ip) if event.failed]
