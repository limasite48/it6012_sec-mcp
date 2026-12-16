"""SQLite persistence layer for the 3-zone Smart Building BMS simulator."""

from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from config import SQLITE_DB_PATH
from hvac_sim.models import PubSubEvent, ZoneState

DEFAULT_ZONES: dict[str, dict[str, Any]] = {
    "office": {
        "sensors": {
            "temperature": 24.0,
            "humidity": 45.0,
            "brightness": 350.0,
            "co2": 450.0,
        },
        "actuators": {
            "ac": {"on": False, "target_temp": 24.0},
            "damper": {"position": 50},
            "light": {"on": True, "level": 80},
        },
    },
    "server": {
        "sensors": {
            "temperature": 20.0,
            "humidity": 40.0,
            "co2": 400.0,
        },
        "actuators": {
            "ac": {"on": True, "target_temp": 19.0},
            "damper": {"position": 60},
            "light": {"on": False, "level": 0},
        },
    },
    "corridor": {
        "sensors": {
            "temperature": 23.0,
            "humidity": 48.0,
            "brightness": 200.0,
            "co2": 420.0,
        },
        "actuators": {
            "window": {"open": False},
            "damper": {"position": 40},
            "light": {"on": True, "level": 60},
        },
    },
}


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class BmsDatabase:
    """Thread-safe SQLite store for BMS zones and pub/sub events."""

    def __init__(self, db_path: Path | str | None = None) -> None:
        self.db_path = Path(db_path) if db_path else SQLITE_DB_PATH
        self._lock = threading.Lock()
        self.init_db()

    def _connect(self) -> sqlite3.Connection:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    def init_db(self) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS zones (
                    zone_id TEXT PRIMARY KEY,
                    sensors_json TEXT NOT NULL,
                    actuators_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS pubsub_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    topic TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            now = utc_now_iso()
            for zone_id, data in DEFAULT_ZONES.items():
                existing = conn.execute(
                    "SELECT zone_id FROM zones WHERE zone_id = ?", (zone_id,)
                ).fetchone()
                if existing is None:
                    conn.execute(
                        "INSERT INTO zones (zone_id, sensors_json, actuators_json, updated_at) VALUES (?, ?, ?, ?)",
                        (
                            zone_id,
                            json.dumps(data["sensors"]),
                            json.dumps(data["actuators"]),
                            now,
                        ),
                    )
            conn.commit()

    def reset_defaults(self) -> None:
        """Reset all 3 zones to their default baseline state."""
        now = utc_now_iso()
        with self._lock, self._connect() as conn:
            for zone_id, data in DEFAULT_ZONES.items():
                conn.execute(
                    """
                    INSERT OR REPLACE INTO zones (zone_id, sensors_json, actuators_json, updated_at)
                    VALUES (?, ?, ?, ?)
                    """,
                    (
                        zone_id,
                        json.dumps(data["sensors"]),
                        json.dumps(data["actuators"]),
                        now,
                    ),
                )
            conn.commit()

    def list_zones(self) -> list[ZoneState]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT zone_id, sensors_json, actuators_json, updated_at FROM zones ORDER BY zone_id"
            ).fetchall()
        return [
            ZoneState(
                zone_id=row["zone_id"],
                sensors=json.loads(row["sensors_json"]),
                actuators=json.loads(row["actuators_json"]),
                updated_at=row["updated_at"],
            )
            for row in rows
        ]

    def get_zone(self, zone_id: str) -> ZoneState | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT zone_id, sensors_json, actuators_json, updated_at FROM zones WHERE zone_id = ?",
                (zone_id,),
            ).fetchone()
        if row is None:
            return None
        return ZoneState(
            zone_id=row["zone_id"],
            sensors=json.loads(row["sensors_json"]),
            actuators=json.loads(row["actuators_json"]),
            updated_at=row["updated_at"],
        )

    def update_zone(
        self,
        zone_id: str,
        sensors: dict[str, float] | None = None,
        actuators: dict[str, dict[str, Any]] | None = None,
    ) -> ZoneState:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT sensors_json, actuators_json FROM zones WHERE zone_id = ?",
                (zone_id,),
            ).fetchone()
            if row is None:
                raise KeyError(f"Unknown zone_id: {zone_id}")

            cur_sensors = json.loads(row["sensors_json"])
            cur_actuators = json.loads(row["actuators_json"])
            if sensors is not None:
                cur_sensors = sensors
            if actuators is not None:
                cur_actuators = actuators

            now = utc_now_iso()
            conn.execute(
                "UPDATE zones SET sensors_json = ?, actuators_json = ?, updated_at = ? WHERE zone_id = ?",
                (json.dumps(cur_sensors), json.dumps(cur_actuators), now, zone_id),
            )
            conn.commit()

        return ZoneState(
            zone_id=zone_id,
            sensors=cur_sensors,
            actuators=cur_actuators,
            updated_at=now,
        )

    def reset_zones(self) -> list[ZoneState]:
        """Reset all 3 zones to their nominal DEFAULT_ZONES sensors and actuators."""
        now = utc_now_iso()
        with self._lock, self._connect() as conn:
            for zone_id, payload in DEFAULT_ZONES.items():
                conn.execute(
                    "UPDATE zones SET sensors_json = ?, actuators_json = ?, updated_at = ? WHERE zone_id = ?",
                    (
                        json.dumps(payload["sensors"]),
                        json.dumps(payload["actuators"]),
                        now,
                        zone_id,
                    ),
                )
            conn.commit()
        return self.list_zones()

    def record_event(self, topic: str, payload: dict[str, Any]) -> PubSubEvent:
        now = utc_now_iso()
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "INSERT INTO pubsub_events (topic, payload_json, created_at) VALUES (?, ?, ?)",
                (topic, json.dumps(payload), now),
            )
            event_id = cur.lastrowid
            conn.commit()
        return PubSubEvent(
            id=event_id,
            topic=topic,
            payload_json=payload,
            created_at=now,
        )

    def get_recent_events(self, limit: int = 50) -> list[PubSubEvent]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT id, topic, payload_json, created_at FROM pubsub_events ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [
            PubSubEvent(
                id=row["id"],
                topic=row["topic"],
                payload_json=json.loads(row["payload_json"]),
                created_at=row["created_at"],
            )
            for row in rows
        ]
