"""Tests for opt-in 1st-order BMS physics simulation and /dashboard controls."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from hvac_sim.app import create_app
from hvac_sim.db import BmsDatabase
from hvac_sim.mqtt_bus import InProcessMqttBus
from hvac_sim.physics import PhysicsSimulator


def test_physics_overheat_and_edge_triggered_alerts(tmp_path: Path):
    db = BmsDatabase(db_path=tmp_path / "bms.db")
    bus = InProcessMqttBus(db)
    sim = PhysicsSimulator()
    alerts_cfg = {"office": True, "server": True, "corridor": True}

    # Apply hazardous setpoint to server (42.0C, 0% damper)
    db.update_zone(
        "server",
        actuators={
            "ac": {"on": True, "target_temp": 42.0},
            "damper": {"position": 0},
            "light": {"on": False, "level": 0},
        },
    )

    for _ in range(10):
        sim.step_all(db, bus, alerts_cfg)

    server = db.get_zone("server")
    assert server is not None
    assert server.sensors["temperature"] > 30.0
    assert server.sensors["co2"] > 1000.0

    # Edge-triggered: each alert type fires exactly once despite 10 ticks
    alert_events = [e for e in db.get_recent_events(limit=100) if e.topic == "bms/hvac/alerts"]
    alert_types = [e.payload_json["alert"] for e in alert_events if e.payload_json["zone_id"] == "server"]
    assert alert_types.count("HIGH_TEMPERATURE") == 1
    assert alert_types.count("HIGH_CO2") == 1

    # Cool server back below threshold -> re-arms alert
    db.update_zone(
        "server",
        sensors={"temperature": 22.0, "humidity": 40.0, "co2": 450.0},
        actuators={
            "ac": {"on": True, "target_temp": 19.0},
            "damper": {"position": 80},
            "light": {"on": False, "level": 0},
        },
    )
    sim.step_all(db, bus, alerts_cfg)

    # Spike again -> fires a second time after re-arming
    db.update_zone(
        "server",
        actuators={
            "ac": {"on": True, "target_temp": 42.0},
            "damper": {"position": 0},
            "light": {"on": False, "level": 0},
        },
    )
    for _ in range(10):
        sim.step_all(db, bus, alerts_cfg)

    alert_events_after = [e for e in db.get_recent_events(limit=200) if e.topic == "bms/hvac/alerts"]
    temp_alerts = [
        e for e in alert_events_after
        if e.payload_json["zone_id"] == "server" and e.payload_json["alert"] == "HIGH_TEMPERATURE"
    ]
    assert len(temp_alerts) == 2


def test_corridor_window_co2_and_light_brightness(tmp_path: Path):
    db = BmsDatabase(db_path=tmp_path / "bms.db")
    bus = InProcessMqttBus(db)
    sim = PhysicsSimulator()
    alerts_cfg = {"office": True, "server": True, "corridor": True}

    db.update_zone(
        "corridor",
        sensors={"temperature": 23.0, "humidity": 48.0, "brightness": 50.0, "co2": 950.0},
        actuators={"window": {"open": True}, "damper": {"position": 0}, "light": {"on": True, "level": 100}},
    )
    for _ in range(5):
        sim.step_all(db, bus, alerts_cfg)

    corridor = db.get_zone("corridor")
    assert corridor is not None
    assert corridor.sensors["co2"] < 600.0
    assert corridor.sensors["brightness"] > 400.0


def test_sim_endpoints_and_dashboard_controls(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("ENABLE_PHYSICS_SIM", "false")
    db = BmsDatabase(db_path=tmp_path / "bms.db")
    bus = InProcessMqttBus(db)
    app = create_app(db=db, bus=bus, trace_log_path=tmp_path / "trace.jsonl")

    with TestClient(app) as client:
        health = client.get("/health").json()
        assert health["physics_sim"] is False

        toggled = client.post("/sim/physics", json={"enabled": True}).json()
        assert toggled["physics_sim"] is True
        assert client.get("/health").json()["physics_sim"] is True

        # Mutate server and then reset via /sim/reset
        client.post("/zones/server/setpoint", json={"ac_on": True, "target_temp": 42.0, "damper_position": 0})
        assert client.get("/zones/server").json()["actuators"]["ac"]["target_temp"] == 42.0

        reset_resp = client.post("/sim/reset").json()
        assert reset_resp["reset"] is True
        assert client.get("/zones/server").json()["actuators"]["ac"]["target_temp"] == 19.0

        dash_html = client.get("/dashboard").text
        assert "togglePhysicsSim()" in dash_html
        assert "resetZones()" in dash_html
