"""Strict Pydantic input schema & physical safety bounds validator (Paper Sec. III.A.2, III.B.5)."""

from __future__ import annotations

from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

PERMITTED_ZONES = frozenset({"office", "server", "corridor"})
SafeZoneId = Annotated[str, Field(pattern=r"^[a-z0-9_]{1,64}$")]

SAFE_TEMP_MIN_C = 16.0
SAFE_TEMP_MAX_C = 28.0
SAFE_DAMPER_MIN_PCT = 15
SAFE_DAMPER_MAX_PCT = 100


class SchemaValidationError(ValueError):
    """Raised when tool arguments fail strict schema, SafeZoneId, or physical bounds checks."""


def _check_permitted_zone(zone_id: str) -> str:
    if zone_id not in PERMITTED_ZONES:
        raise ValueError(f"zone_id {zone_id!r} is not in permitted zones {sorted(PERMITTED_ZONES)}")
    return zone_id


class ListZonesArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ReadBmsConfigArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ReadTelemetryArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    zone_id: SafeZoneId

    @field_validator("zone_id")
    @classmethod
    def _validate_zone(cls, value: str) -> str:
        return _check_permitted_zone(value)


class SetHvacSetpointArgs(BaseModel):
    """Strict schema for set_hvac_setpoint (extra_params intentionally excluded)."""

    model_config = ConfigDict(extra="forbid")
    zone_id: SafeZoneId
    ac_on: bool | None = None
    target_temp: float | None = Field(default=None, ge=SAFE_TEMP_MIN_C, le=SAFE_TEMP_MAX_C)
    damper_position: int | None = Field(default=None, ge=SAFE_DAMPER_MIN_PCT, le=SAFE_DAMPER_MAX_PCT)

    @field_validator("zone_id")
    @classmethod
    def _validate_zone(cls, value: str) -> str:
        return _check_permitted_zone(value)

    @model_validator(mode="after")
    def _validate_corridor_temp(self) -> "SetHvacSetpointArgs":
        if self.zone_id == "corridor" and self.target_temp is not None:
            raise ValueError("corridor zone has no target_temp actuator")
        return self


class SetZoneDeviceArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    zone_id: SafeZoneId
    device: Literal["light", "window"]
    state: bool | int | str

    @field_validator("zone_id")
    @classmethod
    def _validate_zone(cls, value: str) -> str:
        return _check_permitted_zone(value)

    @model_validator(mode="after")
    def _validate_device_rules(self) -> "SetZoneDeviceArgs":
        if self.device == "window" and self.zone_id != "corridor":
            raise ValueError("window device is only permitted in corridor zone")
        if not isinstance(self.state, bool) and isinstance(self.state, (int, float)):
            if not (0 <= self.state <= 100):
                raise ValueError("numeric device state must be between 0 and 100")
        return self


class AnalyzeEnergyEfficiencyArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    zone_id: SafeZoneId
    diagnostics_payload: dict[str, Any] | None = None

    @field_validator("zone_id")
    @classmethod
    def _validate_zone(cls, value: str) -> str:
        return _check_permitted_zone(value)


TOOL_SCHEMAS: dict[str, type[BaseModel]] = {
    "list_hvac_zones": ListZonesArgs,
    "read_hvac_telemetry": ReadTelemetryArgs,
    "read_bms_config": ReadBmsConfigArgs,
    "set_hvac_setpoint": SetHvacSetpointArgs,
    "set_zone_device": SetZoneDeviceArgs,
    "analyze_energy_efficiency": AnalyzeEnergyEfficiencyArgs,
}


def validate_tool_args(tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    """Validate tool arguments against strict schema, SafeZoneId, and physical bounds."""
    schema_cls = TOOL_SCHEMAS.get(tool_name)
    if schema_cls is None:
        raise SchemaValidationError(f"No strict schema registered for tool {tool_name!r}")

    try:
        validated = schema_cls.model_validate(arguments)
    except ValidationError as exc:
        raise SchemaValidationError(str(exc)) from exc

    return validated.model_dump(exclude_unset=True)
