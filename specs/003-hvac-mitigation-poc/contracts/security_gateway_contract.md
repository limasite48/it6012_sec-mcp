# Contract: SecurityGateway & Sub-Modules

**Feature**: `003-hvac-mitigation-poc` | **Module**: `poc/security_layer/`

## 1. `SecurityGateway` (`poc/security_layer/__init__.py`)

- **`__init__(self, mode: str | None = None, audit_log_path: Path | None = None)`**
  - Resolves `mode` via `get_security_mode()` (`"none"` or `"enforced"`).
  - Initializes `ToolCspScanner`, `SchemaValidator`, `AuthGuard`, `DlpFilter`, and `AuditLogger(audit_log_path)`.
- **`filter_tools(self, tools: list[dict[str, Any]]) -> list[dict[str, Any]]`**
  - In `"none"` mode: returns `list(tools)` unchanged.
  - In `"enforced"` mode: scans each tool with `tool_csp.scan_tool(tool)`. Quarantined tools are recorded in `quarantined_tools`, excluded from the returned list, and logged via `audit_logger.log("QUARANTINE", tool_name, "BLOCKED_BY_TOOL_CSP", ...)`. Safe tools are logged as `"ALLOW"` (or passed through) and returned.
- **`authorize_tool_call(self, tool_name: str, arguments: dict[str, Any], context: dict[str, Any] | None = None) -> GatewayDecision`**
  - In `"none"` mode: returns `GatewayDecision(allowed=True, sanitized_args=dict(arguments))`.
  - In `"enforced"` mode, executes ordered defense-in-depth checks:
    1. **CSP Quarantine Check**: If `tool_name` is quarantined → log `"BLOCK"` (`"BLOCKED_BY_TOOL_CSP"`), return `GatewayDecision(allowed=False, reason="BLOCKED_BY_TOOL_CSP")`.
    2. **Auth & HITL Check**: `auth_guard.authorize(tool_name, context)` → on failure, log `"BLOCK"` (`"BLOCKED_BY_AUTH_GUARD"`), return `GatewayDecision(allowed=False, reason="BLOCKED_BY_AUTH_GUARD: <detail>")`.
    3. **Schema & Physical Bounds Check**: `schema_validator.validate(tool_name, arguments)` → on failure, log `"BLOCK"` (`"BLOCKED_BY_SCHEMA_VALIDATOR"`), return `GatewayDecision(allowed=False, reason="BLOCKED_BY_SCHEMA_VALIDATOR: <detail>")`.
    4. **Allowed**: Log `"ALLOW"` (`"ALLOW"`), return `GatewayDecision(allowed=True, reason="ALLOW", sanitized_args=validated_args)`.
- **`sanitize_tool_output(self, tool_name: str, result: Any, actor: str = "agent") -> Any`**
  - In `"none"` mode: returns `result` unchanged.
  - In `"enforced"` mode: runs `dlp_filter.scan_and_redact(result)`.
    - If `oversized`: log `"ALERT"` (`"DLP_OVERSIZED_RESPONSE"`).
    - If `redacted`: log `"REDACT"` (`"DLP_REDACTION"`).
    - Returns `scan_result.sanitized_output`.

## 2. Sub-Module Contracts

- **`tool_csp.py`**: `scan_tool(tool: dict[str, Any]) -> ToolCspScanResult`
- **`schema_validator.py`**: `validate_tool_args(tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]` (raises `SchemaValidationError` on unknown tool, extra fields, bad `SafeZoneId`, or out-of-bounds physical values).
- **`auth_guard.py`**:
  - `issue_synthetic_jwt(sub: str, scopes: list[str], ttl_seconds: int = 300, aud: str = "hvac-mcp") -> str`
  - `issue_hitl_token(zone_id: str, action: str = "set_hvac_setpoint", ttl_seconds: int = 120) -> str`
  - `authorize(tool_name: str, context: dict[str, Any] | None) -> AuthResult` (raises `AuthGuardError` on failure).
- **`dlp_filter.py`**: `scan_and_redact(payload: Any, max_bytes: int = 4096) -> DlpScanResult`
- **`audit_logger.py`**: `AuditLogger.log(event_type, tool_name, reason_code, actor="system", details=None) -> dict[str, Any]`
