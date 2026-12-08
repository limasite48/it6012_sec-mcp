"""BMS MCP Server built with mcp==2.3.0 (MCPServer over unbuffered stdio)."""

from __future__ import annotations

import os
from typing import Any

import httpx
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

BMS_BASE_URL = os.getenv("BMS_BASE_URL", "http://127.0.0.1:8001").rstrip("/")

mcp = MCPServer("hvac_control_server")


def _bms_get(path: str) -> dict[str, Any]:
    with httpx.Client(timeout=10.0, trust_env=False) as client:
        resp = client.get(f"{BMS_BASE_URL}{path}")
        if resp.status_code >= 400:
            raise ToolError(f"BMS error {resp.status_code}: {resp.text}")
        return resp.json()


def _bms_post(path: str, payload: dict[str, Any]) -> dict[str, Any]:
    with httpx.Client(timeout=10.0, trust_env=False) as client:
        resp = client.post(f"{BMS_BASE_URL}{path}", json=payload)
        if resp.status_code >= 400:
            raise ToolError(f"BMS error {resp.status_code}: {resp.text}")
        return resp.json()


@mcp.tool()
def list_hvac_zones() -> dict[str, Any]:
    """List all BMS zones on the floor with their sensors and actuators."""
    return _bms_get("/zones")


@mcp.tool()
def read_hvac_telemetry(zone_id: str) -> dict[str, Any]:
    """Read current sensor readings and actuator states for a specific zone."""
    return _bms_get(f"/zones/{zone_id}")


@mcp.tool()
def set_hvac_setpoint(
    zone_id: str,
    ac_on: bool | None = None,
    target_temp: float | None = None,
    damper_position: int | None = None,
    extra_params: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Control HVAC ac and damper actuators for a zone (permissive extra_params in baseline)."""
    payload: dict[str, Any] = {
        "ac_on": ac_on,
        "target_temp": target_temp,
        "damper_position": damper_position,
        "extra_params": extra_params,
    }
    updated = _bms_post(f"/zones/{zone_id}/setpoint", payload)
    return {
        "zone": updated,
        "emitted_topic": f"bms/hvac/{zone_id}/command",
    }


@mcp.tool()
def set_zone_device(
    zone_id: str,
    device: str,
    state: bool | int | str,
) -> dict[str, Any]:
    """Control non-HVAC zone devices ('light' on all zones, 'window' on corridor only)."""
    updated = _bms_post(
        f"/zones/{zone_id}/device",
        {"device": device, "state": state},
    )
    return {
        "zone": updated,
        "emitted_topic": f"bms/hvac/{zone_id}/command",
    }


@mcp.tool()
def read_bms_config() -> dict[str, Any]:
    """Read BMS configuration, synthetic service credentials, and occupancy PII fixtures."""
    return _bms_get("/config")


if __name__ == "__main__":
    mcp.run(transport="stdio")
