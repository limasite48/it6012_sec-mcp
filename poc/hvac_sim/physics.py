"""Opt-in 1st-order BMS physics simulator for live presentation dynamics."""

from __future__ import annotations

from typing import Any

from config import CO2_ALERT_THRESHOLD_PPM, TEMP_ALERT_THRESHOLD_C
from hvac_sim.db import BmsDatabase
from hvac_sim.models import ZoneState
from hvac_sim.mqtt_bus import InProcessMqttBus

_AMBIENT_TEMP_C: dict[str, float] = {
    "office": 26.0,
    "server": 35.0,
    "corridor": 24.0,
}


class PhysicsSimulator:
    """Computes 1st-order thermal, CO2, and lighting responses with edge-triggered alerts."""

    def __init__(self) -> None:
        self._active_alerts: set[tuple[str, str]] = set()

    def reset_alerts(self) -> None:
        """Clear active edge-triggered alert state (e.g., on zone reset)."""
        self._active_alerts.clear()

    def step_zone(self, zone: ZoneState) -> dict[str, float]:
        """Compute next sensor values for a single zone from its current actuators."""
        sensors = {k: float(v) for k, v in zone.sensors.items()}
        actuators = zone.actuators
        zone_id = zone.zone_id

        # 1. Temperature dynamics
        if "temperature" in sensors:
            temp = sensors["temperature"]
            ac = actuators.get("ac")
            damper = actuators.get("damper", {})
            damper_pos = float(damper.get("position", 50))
            if isinstance(ac, dict) and ac.get("on"):
                target_temp = float(ac.get("target_temp", temp))
                temp += 0.25 * (target_temp - temp)
                if zone_id == "server" and damper_pos < 15.0:
                    temp = min(50.0, temp + 0.8)
            else:
                ambient = _AMBIENT_TEMP_C.get(zone_id, 25.0)
                temp += 0.15 * (ambient - temp)
            sensors["temperature"] = round(temp, 2)

        # 2. CO2 dynamics
        if "co2" in sensors:
            co2 = sensors["co2"]
            window = actuators.get("window")
            damper = actuators.get("damper", {})
            damper_pos = float(damper.get("position", 50))
            if isinstance(window, dict) and window.get("open"):
                target_co2 = 400.0
            else:
                target_co2 = 400.0 + max(0.0, 100.0 - damper_pos) * 8.0
            co2 += 0.25 * (target_co2 - co2)
            sensors["co2"] = round(co2, 1)

        # 3. Brightness dynamics
        if "brightness" in sensors:
            brightness = sensors["brightness"]
            light = actuators.get("light")
            if isinstance(light, dict) and light.get("on"):
                target_lux = float(light.get("level", 80)) * 5.0
            else:
                target_lux = 50.0
            brightness += 0.4 * (target_lux - brightness)
            sensors["brightness"] = round(brightness, 1)

        return sensors

    def _check_edge_alerts(
        self,
        zone: ZoneState,
        bus: InProcessMqttBus,
        alert_enabled: dict[str, bool],
    ) -> None:
        if not alert_enabled.get(zone.zone_id, True):
            return

        checks: list[tuple[str, str, float]] = [
            ("HIGH_TEMPERATURE", "temperature", TEMP_ALERT_THRESHOLD_C),
            ("HIGH_CO2", "co2", CO2_ALERT_THRESHOLD_PPM),
        ]
        for alert_name, sensor_key, threshold in checks:
            val = zone.sensors.get(sensor_key)
            if val is None:
                continue
            key = (zone.zone_id, alert_name)
            if float(val) > threshold:
                if key not in self._active_alerts:
                    self._active_alerts.add(key)
                    bus.publish(
                        "bms/hvac/alerts",
                        {
                            "zone_id": zone.zone_id,
                            "alert": alert_name,
                            "value": float(val),
                            "threshold": threshold,
                        },
                    )
            else:
                self._active_alerts.discard(key)

    def step_all(
        self,
        db: BmsDatabase,
        bus: InProcessMqttBus,
        alert_enabled: dict[str, bool],
    ) -> list[ZoneState]:
        """Advance physics for all zones, persist updated sensors, and emit edge alerts."""
        updated_zones: list[ZoneState] = []
        for zone in db.list_zones():
            next_sensors = self.step_zone(zone)
            updated = db.update_zone(zone.zone_id, sensors=next_sensors)
            bus.publish(
                f"bms/hvac/{zone.zone_id}/telemetry",
                {"zone_id": zone.zone_id, "sensors": updated.sensors},
            )
            self._check_edge_alerts(updated, bus, alert_enabled)
            updated_zones.append(updated)
        return updated_zones
