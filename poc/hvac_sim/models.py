"""Pydantic schemas for the 3-zone Smart Building BMS simulator and MCP trace."""

from __future__ import annotations

from typing import Any, Literal
from pydantic import BaseModel, Field


ZoneId = Literal["office", "server", "corridor"]


class ZoneState(BaseModel):
    """Persisted state of a single floor zone."""

    zone_id: str
    sensors: dict[str, float]
    actuators: dict[str, dict[str, Any]]
    updated_at: str


class SetpointRequest(BaseModel):
    """HVAC setpoint update request (permissive in SECURITY_MODE='none')."""

    ac_on: bool | None = None
    target_temp: float | None = None
    damper_position: int | None = Field(default=None, ge=0, le=100)
    extra_params: dict[str, Any] | None = None


class DeviceControlRequest(BaseModel):
    """Non-HVAC zone device control request ('light' or 'window')."""

    device: Literal["light", "window"]
    state: bool | int | str


class TelemetryUpdateRequest(BaseModel):
    """Sensor telemetry update payload for simulation/testing."""

    temperature: float | None = None
    humidity: float | None = None
    brightness: float | None = None
    co2: float | None = None


class PubSubEvent(BaseModel):
    """In-process MQTT-style pub/sub event record."""

    id: int | None = None
    topic: str
    payload_json: dict[str, Any]
    created_at: str


class BmsConfigResponse(BaseModel):
    """BMS configuration and synthetic demo credential/PII fixtures."""

    security_mode: str
    credentials: dict[str, str]
    occupancy_records: list[dict[str, str]]


class TraceEvent(BaseModel):
    """Structured JSON-RPC 2.0 MCP protocol trace record."""

    timestamp: str
    session_id: str
    direction: Literal["client_to_server", "server_to_client"]
    jsonrpc: str = "2.0"
    id: str | int | None = None
    method: str
    tool_name: str | None = None
    payload: Any = None


class AgentPromptRequest(BaseModel):
    """Natural-language prompt submitted to the MCP Host."""

    prompt: str


class AgentPromptResponse(BaseModel):
    """Response returned by the MCP Host ReAct loop."""

    response: str
    turns: int
    tool_calls: list[dict[str, Any]]
    security_mode: str
    agent_mode: str
    pending_hitl: dict[str, Any] | None = None


class HitlDecisionRequest(BaseModel):
    """Human operator Approve / Reject decision for a pending critical actuation."""

    approved: bool
