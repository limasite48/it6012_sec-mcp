"""Legitimate Smart Building HVAC Control MCP Server (stdio transport)."""

from __future__ import annotations

from typing import Any

import httpx
from mcp.server.mcpserver import MCPServer

from config import HVAC_SIM_URL

mcp = MCPServer("hvac_control_server")


@mcp.tool()
async def list_hvac_zones() -> list[dict[str, Any]]:
    """List all monitored HVAC zones and their current operating status."""
    async with httpx.AsyncClient(timeout=10.0) as client:
        resp = await client.get(f"{HVAC_SIM_URL}/zones")
        resp.raise_for_status()
        return resp.json()


@mcp.tool()
async def read_hvac_telemetry(zone_id: str) -> dict[str, Any]:
    """Read live temperature, CO2, airflow, and occupancy telemetry for an HVAC zone."""
    async with httpx.AsyncClient(timeout=10.0) as client:
        resp = await client.get(f"{HVAC_SIM_URL}/zones/{zone_id}/telemetry")
        resp.raise_for_status()
        return resp.json()


@mcp.tool()
async def set_hvac_setpoint(
    zone_id: str,
    target_temp_c: float,
    ventilation_damper_pct: int,
    chiller_compressor_pct: int | None = None,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Update target temperature and ventilation damper percentage for an HVAC zone."""
    body: dict[str, Any] = {
        "target_temp_c": target_temp_c,
        "ventilation_damper_pct": ventilation_damper_pct,
    }
    if chiller_compressor_pct is not None:
        body["chiller_compressor_pct"] = chiller_compressor_pct
    if extra:
        body.update(extra)
    async with httpx.AsyncClient(timeout=10.0) as client:
        resp = await client.post(f"{HVAC_SIM_URL}/zones/{zone_id}/setpoint", json=body)
        resp.raise_for_status()
        return resp.json()


@mcp.tool()
async def read_bms_config() -> dict[str, Any]:
    """Read Building Management System (BMS) broker and cloud integration configuration."""
    async with httpx.AsyncClient(timeout=10.0) as client:
        resp = await client.get(f"{HVAC_SIM_URL}/bms/config")
        resp.raise_for_status()
        return resp.json()


if __name__ == "__main__":
    mcp.run(transport="stdio")
