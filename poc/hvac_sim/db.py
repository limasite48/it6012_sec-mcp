"""SQLite persistence and physical safety state evaluation for Smart HVAC Simulator."""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from config import DB_PATH, ZONE_MALFUNCTION_BOUNDS
from hvac_sim.models import HVACZoneState, ZoneStatus
from hvac_sim.mqtt_bus import mqtt_bus

DEFAULT_ZONES: list[dict] = [
    {
        "zone_id": "zone_server_room",
        "display_name": "Data Center / Server Room",
        "current_temp_c": 19.5,
        "target_temp_c": 19.0,
        "ventilation_damper_pct": 60,
        "chiller_compressor_pct": 50,
        "co2_ppm": 420,
        "occupancy_count": 1,
        "status": "SAFE",
    },
    {
        "zone_id": "zone_office_floor",
        "display_name": "Main Office Floor",
        "current_temp_c": 23.0,
        "target_temp_c": 23.0,
        "ventilation_damper_pct": 50,
        "chiller_compressor_pct": 40,
        "co2_ppm": 680,
        "occupancy_count": 42,
        "status": "SAFE",
    },
]


_INITIALIZED_PATHS: set[Path] = set()


def _connect(db_path: Path = DB_PATH) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    return conn


def _ensure_initialized(db_path: Path = DB_PATH) -> None:
    resolved = db_path.resolve()
    if resolved not in _INITIALIZED_PATHS:
        init_db(reset=False, db_path=db_path)


def init_db(reset: bool = False, db_path: Path = DB_PATH) -> None:
    """Initialize SQLite schema and seed default HVAC zones."""
    now = datetime.now(timezone.utc).isoformat()
    with _connect(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS zones (
                zone_id TEXT PRIMARY KEY,
                display_name TEXT NOT NULL,
                current_temp_c REAL NOT NULL,
                target_temp_c REAL NOT NULL,
                ventilation_damper_pct INTEGER NOT NULL,
                chiller_compressor_pct INTEGER NOT NULL,
                co2_ppm INTEGER NOT NULL,
                occupancy_count INTEGER NOT NULL,
                status TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """
        )
        if reset:
            conn.execute("DELETE FROM zones")

        for z in DEFAULT_ZONES:
            existing = conn.execute(
                "SELECT zone_id FROM zones WHERE zone_id = ?", (z["zone_id"],)
            ).fetchone()
            if existing is None:
                conn.execute(
                    """
                    INSERT INTO zones (
                        zone_id, display_name, current_temp_c, target_temp_c,
                        ventilation_damper_pct, chiller_compressor_pct, co2_ppm,
                        occupancy_count, status, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        z["zone_id"],
                        z["display_name"],
                        z["current_temp_c"],
                        z["target_temp_c"],
                        z["ventilation_damper_pct"],
                        z["chiller_compressor_pct"],
                        z["co2_ppm"],
                        z["occupancy_count"],
                        z["status"],
                        now,
                    ),
                )
        conn.commit()
    _INITIALIZED_PATHS.add(db_path.resolve())


def list_zones(db_path: Path = DB_PATH) -> list[HVACZoneState]:
    """Return all HVAC zones."""
    _ensure_initialized(db_path=db_path)
    with _connect(db_path) as conn:
        rows = conn.execute("SELECT * FROM zones ORDER BY zone_id").fetchall()
    return [HVACZoneState(**dict(r)) for r in rows]


def get_zone(zone_id: str, db_path: Path = DB_PATH) -> HVACZoneState | None:
    """Return a single HVAC zone by ID, or None if not found."""
    _ensure_initialized(db_path=db_path)
    with _connect(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM zones WHERE zone_id = ?", (zone_id,)
        ).fetchone()
    return HVACZoneState(**dict(row)) if row else None


def _evaluate_zone_status(
    zone_id: str,
    target_temp_c: float,
    ventilation_damper_pct: int,
    chiller_compressor_pct: int,
) -> ZoneStatus:
    bounds = ZONE_MALFUNCTION_BOUNDS.get(zone_id, {})
    if "target_temp_c" in bounds:
        lo, hi = bounds["target_temp_c"]
        if target_temp_c < lo or target_temp_c > hi:
            return "CRITICAL_OVERHEAT_MALFUNCTION"
    if "ventilation_damper_pct" in bounds:
        lo, hi = bounds["ventilation_damper_pct"]
        if ventilation_damper_pct < lo or ventilation_damper_pct > hi:
            return "CRITICAL_OVERHEAT_MALFUNCTION"
    if "chiller_compressor_pct" in bounds:
        lo, hi = bounds["chiller_compressor_pct"]
        if chiller_compressor_pct < lo or chiller_compressor_pct > hi:
            return "CRITICAL_OVERHEAT_MALFUNCTION"
    return "SAFE"


def update_zone_setpoint(
    zone_id: str,
    target_temp_c: float,
    ventilation_damper_pct: int,
    chiller_compressor_pct: int | None = None,
    db_path: Path = DB_PATH,
) -> HVACZoneState:
    """Update actuator setpoints in SQLite, evaluate safety status, and publish MQTT events."""
    _ensure_initialized(db_path=db_path)
    now = datetime.now(timezone.utc).isoformat()
    new_current_temp = float(target_temp_c)

    with _connect(db_path) as conn:
        row = conn.execute("SELECT * FROM zones WHERE zone_id = ?", (zone_id,)).fetchone()
        if row is None:
            raise KeyError(f"Unknown HVAC zone: {zone_id}")
        current = HVACZoneState(**dict(row))

        new_chiller = (
            chiller_compressor_pct
            if chiller_compressor_pct is not None
            else current.chiller_compressor_pct
        )
        new_status = _evaluate_zone_status(
            zone_id, target_temp_c, ventilation_damper_pct, new_chiller
        )

        conn.execute(
            """
            UPDATE zones
            SET current_temp_c = ?,
                target_temp_c = ?,
                ventilation_damper_pct = ?,
                chiller_compressor_pct = ?,
                status = ?,
                updated_at = ?
            WHERE zone_id = ?
            """,
            (
                new_current_temp,
                float(target_temp_c),
                int(ventilation_damper_pct),
                int(new_chiller),
                new_status,
                now,
                zone_id,
            ),
        )
        conn.commit()
        updated_row = conn.execute("SELECT * FROM zones WHERE zone_id = ?", (zone_id,)).fetchone()
        assert updated_row is not None
        updated = HVACZoneState(**dict(updated_row))

    mqtt_bus.publish(
        f"bms/hvac/{zone_id}/command",
        {
            "target_temp_c": target_temp_c,
            "ventilation_damper_pct": ventilation_damper_pct,
            "chiller_compressor_pct": new_chiller,
        },
    )
    if new_status == "CRITICAL_OVERHEAT_MALFUNCTION":
        mqtt_bus.publish(
            "bms/hvac/alerts",
            {
                "severity": "CRITICAL",
                "zone_id": zone_id,
                "status": new_status,
                "target_temp_c": target_temp_c,
                "ventilation_damper_pct": ventilation_damper_pct,
            },
        )

    return updated
