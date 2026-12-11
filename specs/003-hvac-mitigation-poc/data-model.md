# Data Model: 003-hvac-mitigation-poc

**Feature**: `003-hvac-mitigation-poc` | **Date**: 2026-12-11 | **Spec**: [spec.md](file:///d:/_work/_hust/it6012_cybersec-enterprise/it6012_sec-mcp/specs/003-hvac-mitigation-poc/spec.md)

## Entities & Validation Rules

### 1. ToolCspScanResult (`tool_csp.py`)
- **Purpose**: Represents the discovery-time Content Security Policy evaluation of an MCP tool's metadata.
- **Fields**:
  - `tool_name: str` — Name of the discovered MCP tool.
  - `allowed: bool` — `False` if any CSP rule triggered, `True` otherwise.
  - `reason_code: str` — `"ALLOW"` or `"BLOCKED_BY_TOOL_CSP"`.
  - `matched_rules: list[str]` — Rule identifiers matched (e.g., `hidden_directive_tag`, `prompt_override_phrase`, `url_exfil_directive`, `cross_tool_injection`).
- **State Transition**: `Discovered` → (`Quarantined` if `allowed == False` | `Active` if `allowed == True`). Once `Quarantined`, any direct execution attempt is rejected with `BLOCKED_BY_TOOL_CSP`.

### 2. Strict Tool Input & Physical Bounds Schemas (`schema_validator.py`)
- **Purpose**: Enforces `ConfigDict(extra="forbid")`, `SafeZoneId` allowlist regex, and uniform physical safety bounds on tool arguments.
- **Shared Types**:
  - `SafeZoneId`: `Annotated[str, Field(pattern=r"^[a-z0-9_]{1,64}$")]`, validated against `PERMITTED_ZONES = {"office", "server", "corridor"}`.
- **Physical Safety Bounds** (uniform across permitted zones in `SECURITY_MODE="enforced"`):
  - `target_temp`: `16.0 <= target_temp <= 28.0` (°C) — applicable to `office` and `server` (`corridor` has no `target_temp` actuator in baseline BMS)
  - `damper_position`: `15 <= damper_position <= 100` (%)
  - `device`: `Literal["light", "window"]` (`"window"` permitted on `corridor` only; `state: bool | int | str` bounded to `0..100` when numeric)
- **Per-Tool Schemas** (all with `ConfigDict(extra="forbid")`):
  - `ListZonesArgs`: no fields.
  - `ReadTelemetryArgs`: `zone_id: SafeZoneId`.
  - `ReadBmsConfigArgs`: no fields.
  - `SetHvacSetpointArgs`: `zone_id: SafeZoneId`, `ac_on: bool | None = None`, `target_temp: float | None = None` (16.0–28.0), `damper_position: int | None = None` (15–100). (`extra_params` is intentionally excluded so `extra="forbid"` rejects arbitrary nested injection.)
  - `SetZoneDeviceArgs`: `zone_id: SafeZoneId`, `device: Literal["light", "window"]`, `state: bool | int | str`.
- **Failure Outcome**: Any `ValidationError` (extra field, bad `zone_id`, out-of-bounds setpoint) returns `BLOCKED_BY_SCHEMA_VALIDATOR`.

### 3. AuthContext & HITL Approval (`auth_guard.py`)
- **Purpose**: Encapsulates Zero Trust per-request identity, scope authorization, and human approval for critical actuator writes.
- **JWT Claims**:
  - `sub: str` — Synthetic subject/agent identifier.
  - `aud: str` — Must equal `"hvac-mcp"`.
  - `exp: int` — Expiration timestamp (verified; expired tokens rejected).
  - `scopes: list[str]` (or space-delimited `scope: str`) — Subset of `{"hvac:read", "hvac:actuate", "bms:admin"}`.
- **Tool-to-Scope Mapping**:
  - `list_hvac_zones`, `read_hvac_telemetry` → `"hvac:read"`
  - `set_hvac_setpoint`, `set_zone_device` → `"hvac:actuate"`
  - `read_bms_config` → `"bms:admin"`
- **HITL Approval Gate**:
  - Required for all `set_hvac_setpoint` calls.
  - Context must include a valid `hitl_token` (verified against active/signed synthetic HITL approval token or `hitl_approved=True` token validator).
- **Failure Outcome**: Missing/expired/wrong-aud/under-scoped JWT or missing/invalid HITL token returns `BLOCKED_BY_AUTH_GUARD`.

### 4. DlpScanResult (`dlp_filter.py`)
- **Purpose**: Captures sanitized output and redaction/size-alert metadata.
- **Fields**:
  - `sanitized_output: Any` — Tool output with secrets replaced by `[REDACTED_SECRET]` and PII replaced by `[REDACTED_PII]`.
  - `redacted: bool` — `True` if one or more redactions occurred.
  - `redaction_categories: list[str]` — Categories matched (e.g., `secret`, `pii`).
  - `oversized: bool` — `True` if serialized byte length > `DLP_MAX_RESPONSE_BYTES` (default `4096`).
  - `byte_length: int` — Serialized payload size in bytes.

### 5. AuditEvent (`audit_logger.py` → `logs/audit.jsonl`)
- **Purpose**: Immutable append-only structured JSONL audit record.
- **Fields**:
  - `timestamp: str` — ISO-8601 UTC timestamp.
  - `event_type: Literal["ALLOW", "QUARANTINE", "BLOCK", "REDACT", "ALERT"]`
  - `tool_name: str` — Target MCP tool name (or `"*"` for system-level events).
  - `reason_code: str` — e.g., `"ALLOW"`, `"BLOCKED_BY_TOOL_CSP"`, `"BLOCKED_BY_SCHEMA_VALIDATOR"`, `"BLOCKED_BY_AUTH_GUARD"`, `"DLP_REDACTION"`, `"DLP_OVERSIZED_RESPONSE"`.
  - `actor: str` — Subject from JWT or `"anonymous"`.
  - `details: dict[str, Any]` — Structured metadata (e.g., matched CSP rules, validation error summary, redaction count, byte length). Never logs raw unredacted secrets.
