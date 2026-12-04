"""Lightweight in-process MQTT-style pub/sub topic logger."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from typing import Any


@dataclass(frozen=True)
class MQTTMessage:
    topic: str
    payload: dict[str, Any]
    timestamp: str


class InProcessMQTTBus:
    """Simulates MQTT pub/sub topics for BMS telemetry, commands, and alerts."""

    def __init__(self, max_history: int = 200) -> None:
        self._history: deque[MQTTMessage] = deque(maxlen=max_history)

    def publish(self, topic: str, payload: dict[str, Any]) -> MQTTMessage:
        msg = MQTTMessage(
            topic=topic,
            payload=payload,
            timestamp=datetime.now(timezone.utc).isoformat(),
        )
        self._history.append(msg)
        return msg

    def recent(self, topic_prefix: str | None = None) -> list[dict[str, Any]]:
        items = [
            asdict(m)
            for m in self._history
            if topic_prefix is None or m.topic.startswith(topic_prefix)
        ]
        return items


mqtt_bus = InProcessMQTTBus()
