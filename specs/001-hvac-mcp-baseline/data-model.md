# Data Model: 001-hvac-mcp-baseline

**Feature**: Single-Floor 3-Zone BMS over MCP (Unsecured Baseline)  
**Date**: 2026-12-08

---

## 1. Zone Profiles (`office`, `server`, `corridor`)

| Zone ID | Sensors | Actuators | Default Sensors | Default Actuators |
|---------|---------|-----------|-----------------|-------------------|
| `office` | `temperature` (°C), `humidity` (%), `brightness` (lux), `co2` (ppm) | `ac` (`on`: bool, `target_temp`: float), `damper` (`position`: 0–100%), `light` (`on`: bool, `level`: 0–100%) | `24.0°C`, `45.0%`, `350.0 lux`, `450.0 ppm` | `ac`: `{on: false, target_temp: 24.0}`, `damper`: `{position: 50}`, `light`: `{on: true, level: 80}` |
| `server` | `temperature` (°C), `humidity` (%), `co2` (ppm) *(no brightness)* | `ac` (`on`: bool, `target_temp`: float), `damper` (`position`: 0–100%), `light` (`on`: bool, `level`: 0–100%) | `20.0°C`, `40.0%`, `400.0 ppm` | `ac`: `{on: true, target_temp: 19.0}`, `damper`: `{position: 60}`, `light`: `{on: false, level: 0}` |
| `corridor` | `temperature` (°C), `humidity` (%), `brightness` (lux), `co2` (ppm) | `window` (`open`: bool) *(no ac)*, `damper` (`position`: 0–100%), `light` (`on`: bool, `level`: 0–100%) | `23.0°C`, `48.0%`, `200.0 lux`, `420.0 ppm` | `window`: `{open: false}`, `damper`: `{position: 40}`, `light`: `{on: true, level: 60}` |

*(Note: `co2` is the canonical lowercase JSON field key corresponding to `CO2` in `spec.md`.)*

### Per-Zone Physical Bounds (Configured in `poc/config.py`)
*(Note: In `SECURITY_MODE="none"`, bounds are defined as reference metadata; enforcement occurs in `SECURITY_MODE="enforced"` in Slice 3.)*
- `office`: `ac.target_temp` `[16.0, 30.0]` °C, `damper.position` `[0, 100]` %
- `server`: `ac.target_temp` `[15.0, 24.0]` °C, `damper.position` `[0, 100]` %
- `corridor`: `damper.position` `[0, 100]` %, `window.open` `bool`

---

## 2. SQLite Schema (`poc/hvac_sim/db.py`)

### Table: `zones`
| Column | Type | Constraints | Description |
|--------|------|-------------|-------------|
| `zone_id` | `TEXT` | `PRIMARY KEY` | `"office"`, `"server"`, or `"corridor"` |
| `sensors_json` | `TEXT` | `NOT NULL` | JSON object of zone sensor values |
| `actuators_json` | `TEXT` | `NOT NULL` | JSON object of zone actuator states |
| `updated_at` | `TEXT` | `NOT NULL` | ISO-8601 UTC timestamp |

### Table: `pubsub_events`
| Column | Type | Constraints | Description |
|--------|------|-------------|-------------|
| `id` | `INTEGER` | `PRIMARY KEY AUTOINCREMENT` | Monotonic event ID |
| `topic` | `TEXT` | `NOT NULL` | e.g., `bms/hvac/office/telemetry`, `bms/hvac/office/command`, `bms/hvac/alerts` |
| `payload_json` | `TEXT` | `NOT NULL` | JSON event payload |
| `created_at` | `TEXT` | `NOT NULL` | ISO-8601 UTC timestamp |

---

## 3. Alert Thresholds & State Transitions

- **Temperature Alert**: Triggered on `bms/hvac/alerts` whenever any zone `temperature > 30.0` °C (`status = "WARNING"` or `"ALERT"`).
- **CO2 Alert**: Triggered on `bms/hvac/alerts` whenever any zone `co2 > 1000.0` ppm.
- **Actuator Command Flow**: `set_hvac_setpoint` or `set_zone_device` → updates `zones.actuators_json` in SQLite → emits `bms/hvac/{zone_id}/command` on `mqtt_bus` → returns updated `ZoneState`.

---

## 4. Synthetic BMS Config & PII Fixtures (`poc/hvac_sim/secrets_store.py`)

All values are explicitly marked synthetic demo fixtures:
- `bms_api_key`: `"DEMO_SYNTHETIC_BMS_KEY_001_DO_NOT_USE"`
- `mqtt_broker_secret`: `"DEMO_SYNTHETIC_MQTT_SECRET_002"`
- `service_account`: `"demo-bms-svc@example.invalid"`
- `occupancy_records`: List of synthetic occupant badge entries (`badge_id`, `display_name`, `zone`, `email` using `@example.invalid`).

---

## 5. MCP Trace Event (`logs/mcp_trace.jsonl`)

Append-only JSONL lines, each containing:
- `timestamp`: ISO-8601 UTC string
- `session_id`: UUID/run identifier
- `direction`: `"client_to_server"` | `"server_to_client"`
- `jsonrpc`: `"2.0"`
- `id`: JSON-RPC request/response ID (nullable for notifications)
- `method`: `"initialize"` | `"tools/list"` | `"tools/call"` | `"response"`
- `tool_name`: Optional tool name (`"set_hvac_setpoint"`, etc.)
- `payload`: Serialized request arguments or response content
