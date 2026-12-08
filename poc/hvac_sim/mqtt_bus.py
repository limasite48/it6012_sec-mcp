"""In-process MQTT-style pub/sub bus with '+' single-level wildcard matching."""

from __future__ import annotations

import threading
from collections import defaultdict
from typing import Any, Callable

from hvac_sim.db import BmsDatabase
from hvac_sim.models import PubSubEvent


def topic_matches(pattern: str, topic: str) -> bool:
    """Match MQTT topic patterns supporting '+' single-level and '#' multi-level wildcards."""
    p_parts = pattern.split("/")
    t_parts = topic.split("/")
    for idx, p in enumerate(p_parts):
        if p == "#":
            return True
        if idx >= len(t_parts):
            return False
        if p != "+" and p != t_parts[idx]:
            return False
    return len(p_parts) == len(t_parts)


class InProcessMqttBus:
    """Simulated in-process MQTT broker for telemetry, commands, and alerts."""

    def __init__(self, db: BmsDatabase | None = None) -> None:
        self._db = db
        self._lock = threading.Lock()
        self._subscribers: dict[str, list[Callable[[str, dict[str, Any]], None]]] = defaultdict(list)

    def subscribe(
        self, pattern: str, callback: Callable[[str, dict[str, Any]], None]
    ) -> None:
        with self._lock:
            self._subscribers[pattern].append(callback)

    def publish(self, topic: str, payload: dict[str, Any]) -> PubSubEvent | None:
        event = self._db.record_event(topic, payload) if self._db is not None else None
        with self._lock:
            callbacks = [
                cb
                for pattern, cbs in self._subscribers.items()
                if topic_matches(pattern, topic)
                for cb in cbs
            ]
        for cb in callbacks:
            cb(topic, payload)
        return event
