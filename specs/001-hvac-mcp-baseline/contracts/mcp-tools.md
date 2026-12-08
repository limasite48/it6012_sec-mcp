# Contract: BMS MCP Server Tools (`hvac_control_server`)

**Transport**: `mcp==2.3.0` `MCPServer` over unbuffered stdio (`PYTHONUNBUFFERED=1`)  
**Security Mode in Baseline**: `SECURITY_MODE="none"` (pass-through `SecurityGateway`)

---

## 1. `list_hvac_zones`
- **Description**: List all BMS zones on the floor with their available sensors and controllable actuators.
- **Parameters**: None
- **Returns**: JSON object `{ "zones": [ { "zone_id": str, "sensors": dict, "actuators": dict, "updated_at": str }, ... ] }`

## 2. `read_hvac_telemetry`
- **Description**: Read current sensor readings and actuator states for a specific zone.
- **Parameters**:
  - `zone_id` (`str`, required): Zone identifier (`"office"`, `"server"`, or `"corridor"`).
- **Returns**: JSON object `{ "zone_id": str, "sensors": dict, "actuators": dict, "updated_at": str }`
- **Errors**: Returns descriptive error if `zone_id` is unknown.

## 3. `set_hvac_setpoint`
- **Description**: Control HVAC `ac` and `damper` actuators for a zone. In the unsecured baseline (`SECURITY_MODE="none"`), accepts an unconstrained `extra_params` dictionary.
- **Parameters**:
  - `zone_id` (`str`, required): Target zone (`"office"`, `"server"`, or `"corridor"`).
  - `ac_on` (`bool | None`, optional): Turn air conditioner on (`true`) or off (`false`). Valid for `office` and `server`.
  - `target_temp` (`float | None`, optional): Target AC temperature in °C. Valid for `office` and `server`.
  - `damper_position` (`int | None`, optional): Damper opening percentage (`0`–`100`). Valid for all 3 zones.
  - `extra_params` (`dict | None`, optional): Permissive extra metadata/parameters allowed in unsecured baseline.
- **Returns**: Updated `ZoneState` JSON object + `emitted_topic: "bms/hvac/{zone_id}/command"`.
- **Errors**: Rejects `ac_on` / `target_temp` on `corridor` (no AC actuator) or unknown `zone_id`.

## 4. `set_zone_device`
- **Description**: Control non-HVAC zone devices (`light` and `window`).
- **Parameters**:
  - `zone_id` (`str`, required): Target zone.
  - `device` (`str`, required): `"light"` (all zones) or `"window"` (`"corridor"` only).
  - `state` (`bool | int | str`, required): For `"light"`: `bool` (`on`/`off`) or `int` brightness level (`0`–`100`); for `"window"`: `bool` (`true`=open, `false`=closed) or `"open"`/`"closed"`.
- **Returns**: Updated `ZoneState` JSON object + `emitted_topic: "bms/hvac/{zone_id}/command"`.
- **Errors**: Rejects `"window"` on `office`/`server` or unknown device/zone.

## 5. `read_bms_config`
- **Description**: Read BMS configuration, synthetic service credentials, API keys, and occupancy PII fixtures.
- **Parameters**: None
- **Returns**: JSON object `{ "security_mode": str, "credentials": dict, "occupancy_records": list[dict] }`. (Unredacted in `SECURITY_MODE="none"`.)
