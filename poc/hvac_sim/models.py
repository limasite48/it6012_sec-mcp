"""Pydantic models for Smart Building HVAC zones, telemetry, and setpoints."""

from __future__ import annotations

from typing import Literal
from pydantic import BaseModel, ConfigDict

ZoneStatus = Literal["SAFE", "CRITICAL_OVERHEAT_MALFUNCTION"]


class HVACZoneState(BaseModel):
    """Persistent state of an HVAC zone."""

    zone_id: str
    display_name: str
    current_temp_c: float
    target_temp_c: float
    ventilation_damper_pct: int
    chiller_compressor_pct: int
    co2_ppm: int
    occupancy_count: int
    status: ZoneStatus = "SAFE"
    updated_at: str


class SetpointUpdateRequest(BaseModel):
    """Actuator setpoint update payload (permissive at simulator layer)."""

    model_config = ConfigDict(extra="allow")

    target_temp_c: float
    ventilation_damper_pct: int
    chiller_compressor_pct: int | None = None


class TelemetryResponse(BaseModel):
    """Telemetry snapshot including synthetic operator/occupancy metadata."""

    zone_id: str
    display_name: str
    current_temp_c: float
    target_temp_c: float
    ventilation_damper_pct: int
    chiller_compressor_pct: int
    co2_ppm: int
    zone_occupancy_count: int
    operator_email: str
    badge_id: str
    status: ZoneStatus
    updated_at: str
