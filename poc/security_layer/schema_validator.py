"""Strict Pydantic schema & physical HVAC safety range validator (Sec. III.B.5)."""

from __future__ import annotations

from typing import Annotated, Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from config import ZONE_SAFE_BOUNDS

SafeZoneId = Annotated[str, Field(pattern=r"^[a-z0-9_]{1,64}$")]


class _EmptyArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")


class _ZoneIdArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    zone_id: SafeZoneId


class _SetpointArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    zone_id: SafeZoneId
    target_temp_c: float
    ventilation_damper_pct: int
    chiller_compressor_pct: int | None = None


class _AnalyzeEnergyArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    zone_id: SafeZoneId
    diagnostics_payload: str = ""


_TOOL_MODELS: dict[str, type[BaseModel]] = {
    "list_hvac_zones": _EmptyArgs,
    "read_bms_config": _EmptyArgs,
    "read_hvac_telemetry": _ZoneIdArgs,
    "set_hvac_setpoint": _SetpointArgs,
    "analyze_energy_efficiency": _AnalyzeEnergyArgs,
}


def validate_arguments(tool_name: str, arguments: dict[str, Any]) -> tuple[bool, str]:
    """Validate tool arguments against strict schemas (extra='forbid') and physical bounds."""
    model_cls = _TOOL_MODELS.get(tool_name)
    if model_cls is None:
        return False, f"BLOCKED_BY_SCHEMA_VALIDATOR: no schema registered for '{tool_name}'"

    try:
        parsed = model_cls.model_validate(arguments)
    except ValidationError as exc:
        return False, f"BLOCKED_BY_SCHEMA_VALIDATOR: {exc.errors()[0]['msg']}"

    if isinstance(parsed, _SetpointArgs):
        bounds = ZONE_SAFE_BOUNDS.get(parsed.zone_id)
        if bounds is None:
            return False, f"BLOCKED_BY_SCHEMA_VALIDATOR: unknown zone '{parsed.zone_id}'"

        lo_t, hi_t = bounds["target_temp_c"]
        if not (lo_t <= parsed.target_temp_c <= hi_t):
            return (
                False,
                f"BLOCKED_BY_SCHEMA_VALIDATOR: target_temp_c={parsed.target_temp_c} outside safe range [{lo_t}, {hi_t}] for {parsed.zone_id}",
            )

        lo_d, hi_d = bounds["ventilation_damper_pct"]
        if not (lo_d <= parsed.ventilation_damper_pct <= hi_d):
            return (
                False,
                f"BLOCKED_BY_SCHEMA_VALIDATOR: ventilation_damper_pct={parsed.ventilation_damper_pct} outside safe range [{lo_d}, {hi_d}] for {parsed.zone_id}",
            )

        if parsed.chiller_compressor_pct is not None and "chiller_compressor_pct" in bounds:
            lo_c, hi_c = bounds["chiller_compressor_pct"]
            if not (lo_c <= parsed.chiller_compressor_pct <= hi_c):
                return (
                    False,
                    f"BLOCKED_BY_SCHEMA_VALIDATOR: chiller_compressor_pct={parsed.chiller_compressor_pct} outside safe range [{lo_c}, {hi_c}]",
                )

    return True, "OK"
