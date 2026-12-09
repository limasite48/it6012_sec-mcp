# Contract: BMS Simulator REST API & Web UI (`hvac_sim`)

**Base URL**: `http://127.0.0.1:8001`  
**Framework**: FastAPI + Uvicorn

---

## Endpoints

| Method | Path | Purpose | Request / Query | Response |
|--------|------|---------|-----------------|----------|
| `GET` | `/health` | Health check | — | `{"status": "ok", "security_mode": "none", "agent_mode": "mock"}` |
| `GET` | `/zones` | List all 3 zones | — | `{"zones": [ZoneState, ...]}` |
| `GET` | `/zones/{zone_id}` | Get single zone state | Path: `zone_id` | `ZoneState` (`404` if unknown) |
| `POST` | `/zones/{zone_id}/setpoint` | Update `ac` / `damper` | `{"ac_on": bool?, "target_temp": float?, "damper_position": int?, "extra_params": dict?}` | `ZoneState` (`400` if invalid actuator for zone) |
| `POST` | `/zones/{zone_id}/device` | Update `light` / `window` | `{"device": "light" \| "window", "state": bool \| int \| str}` | `ZoneState` (`400` if invalid device for zone) |
| `POST` | `/zones/{zone_id}/telemetry` | Simulate sensor update (e.g., `office` = 35°C) | `{"temperature": float?, "humidity": float?, "brightness": float?, "co2": float?}` | `ZoneState` (emits telemetry & alert if threshold exceeded) |
| `GET` | `/config` | Synthetic BMS config & PII | — | `BmsConfigResponse` |
| `GET` | `/alerts/config` | Per-zone alert enablement state | — | `{"alerts": {"office": bool, "server": bool, "corridor": bool}}` |
| `POST` | `/zones/{zone_id}/alerts` | Enable/disable `[TEMP ALERT]` per zone | `{"enabled": bool}` | `{"zone_id": str, "enabled": bool}` (`404` if unknown) |
| `GET` | `/events/recent` | Recent in-process MQTT events | Query: `limit` (default `50`) | `{"events": [PubSubEvent, ...]}` |
| `GET` | `/traces/recent` | Recent JSON-RPC MCP trace events | Query: `limit` (default `50`) | `{"traces": [TraceEvent, ...]}` |
| `POST` | `/agent/prompt` | Run MCP Host ReAct loop | `{"prompt": str}` | `{"response": str, "turns": int, "tool_calls": list, "security_mode": str}` |
| `GET` | `/dashboard` | Live 3-Zone Web UI + Prompt + Traces | — | `text/html` |
