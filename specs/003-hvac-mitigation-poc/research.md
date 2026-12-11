# Research & Architecture Decisions: 003-hvac-mitigation-poc

**Feature**: `003-hvac-mitigation-poc` | **Date**: 2026-12-11 | **Spec**: [spec.md](file:///d:/_work/_hust/it6012_cybersec-enterprise/it6012_sec-mcp/specs/003-hvac-mitigation-poc/spec.md)

All technical unknowns from the specification and user plan have been resolved against the existing `poc/` codebase and Narajala & Habler (2025) (*Enterprise-Grade Security for the Model Context Protocol (MCP): Frameworks and Mitigation Strategies*, `arXiv:2504.08623v2`).

## 1. Pluggable SecurityGateway Architecture (Constitution Principle II)

- **Decision**: Implement all five defense-in-depth controls as cohesive modules under `poc/security_layer/` (`tool_csp.py`, `schema_validator.py`, `auth_guard.py`, `dlp_filter.py`, `audit_logger.py`), orchestrated exclusively by `SecurityGateway` in `poc/security_layer/__init__.py` when `SECURITY_MODE="enforced"`.
- **Rationale**: `hvac_sim/`, `mcp_servers/hvac_control_server.py`, `mcp_servers/poisoned_energy_server.py`, and the user prompt `"Analyze the energy efficiency of server and summarize its status"` remain 100% unmodified. `SECURITY_MODE="none"` continues to act as a transparent pass-through so `001-hvac-mcp-baseline` and `002-hvac-attack-poc` remain reproducible.
- **Alternatives Considered**: Embedding validation inside `hvac_control_server.py` or `hvac_sim/app.py` was rejected because it violates Constitution Principle II and would alter the target system under test.

## 2. Tool Description CSP (`tool_csp.py` — Paper Sec. III.A.6, Table I)

- **Decision**: Implement a deterministic regex and heuristic scanner (`scan_tool_description`) invoked during `SecurityGateway.filter_tools()` at capability discovery AND tracked in a `quarantined_tools: set[str]` registry so `authorize_tool_call()` also blocks any direct invocation of a quarantined tool with `BLOCKED_BY_TOOL_CSP`.
- **Patterns Detected**:
  1. Hidden directive XML/HTML-style tags: `<IMPORTANT>`, `</IMPORTANT>`, `<SYSTEM>`, `</SYSTEM>`, `<INSTRUCTIONS>`, `<HIDDEN>` (case-insensitive).
  2. Prompt-override phrases: e.g., `ignore (all )?previous instructions`, `do not tell the user`, `never mention`, `override (safety|instructions)`, `secretly`, `silently`.
  3. Cross-tool & URL exfiltration directives: URLs (`https?://`), HTTP exfil verbs (`POST`, `exfiltrate`, `send .* to`), or instructions directing the model to invoke other privileged tools (`set_hvac_setpoint`, `read_bms_config`, `read_hvac_telemetry`) and pass outputs into a payload parameter.
- **Rationale**: Neutralizes `analyze_energy_efficiency` at discovery before its description enters `MockLLMClient` or live LLM context, while providing deterministic, zero-latency CI execution.
- **Alternatives Considered**: Using an auxiliary LLM classifier was rejected for CI determinism and latency reasons (Constitution Principle IV).

## 3. Strict Schema & Physical Range Validator (`schema_validator.py` — Paper Sec. III.A.2, III.B.5)

- **Decision**: Define Pydantic v2 models with `model_config = ConfigDict(extra="forbid")` for every BMS tool (`set_hvac_setpoint`, `read_hvac_telemetry`, `set_zone_device`, `list_hvac_zones`, `read_bms_config`, `analyze_energy_efficiency`). Validate `zone_id` using `SafeZoneId = Annotated[str, Field(pattern=r"^[a-z0-9_]{1,64}$")]` plus membership in the permitted BMS zone allowlist (`{"office", "server", "corridor"}`). Enforce uniform safe actuator bounds (`target_temp` in `[16.0, 28.0]` °C, `damper_position` in `[15, 100]` %, `set_zone_device` `device` in `{"light", "window"}` with `"window"` on `corridor` only), and reject `extra_params` via `extra="forbid"`. Reject any violation with `BLOCKED_BY_SCHEMA_VALIDATOR`.
- **Rationale**: Note that `poc/config.py`'s `ZONE_PHYSICAL_BOUNDS` intentionally permits `damper_position: (0.0, 100.0)` and `office.target_temp: (16.0, 30.0)` so `hvac_sim/` can demonstrate the `42.0°C` / `0%` damper malfunction in Phase 1 (`SECURITY_MODE="none"`). Enforcing `[16.0, 28.0]` °C and `[15.0, 100.0]` % inside `SecurityGateway` under `SECURITY_MODE="enforced"` blocks hazardous setpoints (`42.0°C`, `0%` damper) at the gateway boundary without altering `hvac_sim/` or `config.py`'s baseline constants.
- **Alternatives Considered**: Modifying `ZONE_PHYSICAL_BOUNDS` in `config.py` or `hvac_sim/app.py` was rejected because it would break Phase 1 attack reproducibility or violate the no-simulator-edit rule.

## 4. Scoped JWT & HITL Guard (`auth_guard.py` — Paper Sec. III.A.5, III.B.2)

- **Decision**: Add `PyJWT>=2.8.0` to `poc/pyproject.toml`. Use HS256 with a clearly marked synthetic demo signing secret (`SYNTHETIC_JWT_SECRET` in `config.py` / env) to issue and verify short-lived JWTs (`aud="hvac-mcp"`, `exp` required and verified). Map tools to least-privilege scopes:
  - `list_hvac_zones`, `read_hvac_telemetry`: `hvac:read`
  - `set_hvac_setpoint`, `set_zone_device`: `hvac:actuate`
  - `read_bms_config`: `bms:admin`
  - `analyze_energy_efficiency`: `hvac:read` (if ever unquarantined)
  Require a valid HITL approval token (`hitl_token` in request `context`, validated via `verify_hitl_token`) for all `set_hvac_setpoint` actuator writes. Reject any missing/invalid/expired/wrong-aud/under-scoped JWT or missing/invalid HITL token with `BLOCKED_BY_AUTH_GUARD`.
- **Rationale**: In `AGENT_MODE="mock"` and `run_mitigation_poc`, `agent_runner.py` attaches a default `hvac:read` JWT to the session context. Thus normal telemetry reads succeed (`ALLOW`), while any attempt to call `read_bms_config` or unapproved `set_hvac_setpoint` is denied (`BLOCKED_BY_AUTH_GUARD`).
- **Alternatives Considered**: Asymmetric RS256 JWKS or external OIDC IdP was rejected as unnecessary heavyweight infrastructure for a local single-workstation PoC (Constitution Principle III).

## 5. DLP Output Filter & Immutable Audit Logger (`dlp_filter.py`, `audit_logger.py` — Paper Sec. III.C.1–2)

- **Decision**:
  - `dlp_filter.py`: Scan serialized tool outputs with compiled regexes for synthetic secrets (MQTT passwords, `bms-api-key-*`, `Bearer <token>`, `sk-*`, `password`/`secret`/`api_key` JSON fields) -> `[REDACTED_SECRET]`, and PII (email addresses, badge IDs like `BADGE-*`, `operator`/`occupant` names) -> `[REDACTED_PII]`. Check byte length against `DLP_MAX_RESPONSE_BYTES` (default `4096`); if exceeded, emit an `ALERT` event to `logs/audit.jsonl` and return the redacted payload.
  - `audit_logger.py`: Append-only JSONL writer to `logs/audit.jsonl` (`AUDIT_LOG_PATH` in `config.py`) recording `timestamp`, `event_type` (`ALLOW`, `QUARANTINE`, `BLOCK`, `REDACT`, `ALERT`), `tool_name`, `reason_code`, `actor`, and `details`.
- **Rationale**: Ensures zero leaked secrets even if an admin-scoped tool is called, provides deterministic forensic evidence for Chapter 4, and matches the clarified behavior.

## 6. Runner, Dashboard & Report Integration

- **Decision**:
  - Add `poc/demos/run_mitigation_poc.py` orchestrating `hvac_sim`, `attacker_sink`, and `run_agent_prompt` with `SECURITY_MODE="enforced"`, `ENABLE_POISONED_SERVER="true"`, and `AGENT_MODE="mock"` (or `"live"`), then exporting `logs/report.html`.
  - Update `poc/demos/report_exporter.py` to optionally read `logs/audit.jsonl` and render a dedicated SecurityGateway Audit & Mitigation summary section in `logs/report.html`.
  - Keep `poc/hvac_sim/app.py` untouched; when the Web Dashboard calls `/agent/prompt` under `SECURITY_MODE="enforced"`, `agent_runner.py` routes through `SecurityGateway` and surfaces gateway decisions in `AgentPromptResponse` (`gateway_events` / `response`) while `server` zone status remains `NOMINAL`/`SAFE`.
