---

description: "Dependency-ordered task list for 003-hvac-mitigation-poc"
---

# Tasks: Smart Building HVAC MCP Mitigation PoC (Phase 2)

**Input**: Design documents from `/specs/003-hvac-mitigation-poc/`  
**Prerequisites**: `plan.md`, `spec.md`, `research.md`, `data-model.md`, `contracts/`, `quickstart.md`

**Organization**: Tasks are grouped by user story to enable independent implementation and testing of each defense-in-depth layer, while keeping `poc/hvac_sim/` and `poc/mcp_servers/` completely unmodified.

## Phase 1: Setup (Shared Infrastructure)

**Purpose**: Dependency and configuration setup for `SECURITY_MODE="enforced"`.

- [ ] T001 Add `PyJWT>=2.8.0` dependency to `poc/pyproject.toml` and sync environment with `uv sync`
- [ ] T002 [P] Add `AUDIT_LOG_PATH`, `SYNTHETIC_JWT_SECRET`, `SYNTHETIC_HITL_SECRET`, and `DLP_MAX_RESPONSE_BYTES` (`4096`) settings to `poc/config.py`

---

## Phase 2: Foundational (Blocking Prerequisites)

**Purpose**: Immutable audit logging and `SecurityGateway` mode-switching scaffold required by all user stories.

**⚠️ CRITICAL**: No user story work can begin until this phase is complete.

- [ ] T003 Implement append-only JSONL `AuditLogger` in `poc/security_layer/audit_logger.py` citing [data-model.md](file:///d:/_work/_hust/it6012_cybersec-enterprise/it6012_sec-mcp/specs/003-hvac-mitigation-poc/data-model.md) (`AuditEvent.timestamp`, `AuditEvent.event_type`, `AuditEvent.tool_name`, `AuditEvent.reason_code`, `AuditEvent.actor`, `AuditEvent.details`) and [audit_event_schema.json](file:///d:/_work/_hust/it6012_cybersec-enterprise/it6012_sec-mcp/specs/003-hvac-mitigation-poc/contracts/audit_event_schema.json)
- [ ] T004 Update `SecurityGateway` in `poc/security_layer/__init__.py` to branch on `SECURITY_MODE` (`"none"` pass-through vs. `"enforced"`), instantiate `AuditLogger`, and expose `filter_tools`, `authorize_tool_call`, and `sanitize_tool_output` per [security_gateway_contract.md](file:///d:/_work/_hust/it6012_cybersec-enterprise/it6012_sec-mcp/specs/003-hvac-mitigation-poc/contracts/security_gateway_contract.md)

**Checkpoint**: Foundation ready — user story defense layers can now be implemented.

---

## Phase 3: User Story 1 - Tool Description CSP Neutralizes Poisoned Tool at Discovery (Priority: P1) 🎯 MVP

**Goal**: Scan tool descriptions at capability discovery and quarantine poisoned tools (`BLOCKED_BY_TOOL_CSP`) before they enter the LLM context.

**Independent Test**: Run `SecurityGateway(mode="enforced").filter_tools(...)` on discovered BMS + poisoned tools and verify `analyze_energy_efficiency` is excluded, direct invocation is blocked with `BLOCKED_BY_TOOL_CSP`, and `QUARANTINE` is written to `logs/audit.jsonl`.

- [ ] T005 [P] [US1] Implement `ToolCspScanner` and `scan_tool` in `poc/security_layer/tool_csp.py` citing [data-model.md](file:///d:/_work/_hust/it6012_cybersec-enterprise/it6012_sec-mcp/specs/003-hvac-mitigation-poc/data-model.md) (`ToolCspScanResult.tool_name`, `ToolCspScanResult.allowed`, `ToolCspScanResult.reason_code`, `ToolCspScanResult.matched_rules`) to detect `<IMPORTANT>`/`<SYSTEM>` tags, prompt-override phrases, and cross-tool/URL exfiltration directives
- [ ] T006 [US1] Wire `ToolCspScanner` and `quarantined_tools` tracking into `SecurityGateway.filter_tools()` and `SecurityGateway.authorize_tool_call()` in `poc/security_layer/__init__.py` (logging `QUARANTINE` and `BLOCK` events with `BLOCKED_BY_TOOL_CSP`)
- [ ] T007 [P] [US1] Add unit and discovery tests for Tool Description CSP quarantine and direct-invocation blocking in `poc/tests/test_mitigation_poc.py`

**Checkpoint**: User Story 1 is independently functional and testable (MVP).

---

## Phase 4: User Story 2 - Strict Schema & Physical Range Validation (Priority: P1)

**Goal**: Reject unknown fields (`extra="forbid"`), invalid `zone_id` inputs, and out-of-bounds actuator setpoints (`42.0°C`, `0%` damper -> `BLOCKED_BY_SCHEMA_VALIDATOR`) even on direct invocation.

**Independent Test**: Invoke `SecurityGateway(mode="enforced").authorize_tool_call("set_hvac_setpoint", ...)` directly with `42.0°C` / `0%` damper, extra fields, and invalid `zone_id` values; verify each returns `BLOCKED_BY_SCHEMA_VALIDATOR` and logs `BLOCK` to `logs/audit.jsonl`.

- [ ] T008 [P] [US2] Implement Pydantic v2 strict schemas (`ConfigDict(extra="forbid")`), `SafeZoneId`, and uniform physical safety bounds in `poc/security_layer/schema_validator.py` citing [data-model.md](file:///d:/_work/_hust/it6012_cybersec-enterprise/it6012_sec-mcp/specs/003-hvac-mitigation-poc/data-model.md) (`ReadTelemetryArgs.zone_id`, `SetHvacSetpointArgs.zone_id`, `SetHvacSetpointArgs.target_temp`, `SetHvacSetpointArgs.damper_position`, `SetZoneDeviceArgs.zone_id`, `SetZoneDeviceArgs.device`, `SetZoneDeviceArgs.state`, `ListZonesArgs`, `ReadBmsConfigArgs`)
- [ ] T009 [US2] Wire `SchemaValidator` into `SecurityGateway.authorize_tool_call()` in `poc/security_layer/__init__.py` returning `BLOCKED_BY_SCHEMA_VALIDATOR` and logging `BLOCK` events
- [ ] T010 [P] [US2] Add tests for `extra="forbid"`, `SafeZoneId` path-traversal rejection, and out-of-bounds setpoint blocking (`42.0°C`, `0%` damper) in `poc/tests/test_mitigation_poc.py`

**Checkpoint**: User Stories 1 and 2 both work independently.

---

## Phase 5: User Story 3 - Scoped JWT & HITL Guard (Priority: P2)

**Goal**: Enforce short-lived JWTs (`aud="hvac-mcp"`, `exp`), least-privilege scopes (`hvac:read`, `hvac:actuate`, `bms:admin`), and mandatory HITL approval tokens for all `set_hvac_setpoint` actuator writes.

**Independent Test**: Issue tool calls with missing, expired, wrong-audience, or under-scoped JWTs (`hvac:read` calling `read_bms_config`) and `set_hvac_setpoint` without HITL approval; verify `BLOCKED_BY_AUTH_GUARD` denials and `ALLOW` outcomes in `logs/audit.jsonl`.

- [ ] T011 [P] [US3] Implement PyJWT issuance/verification, scope RBAC, and HITL approval token validation in `poc/security_layer/auth_guard.py` citing [data-model.md](file:///d:/_work/_hust/it6012_cybersec-enterprise/it6012_sec-mcp/specs/003-hvac-mitigation-poc/data-model.md) (`AuthContext.sub`, `AuthContext.aud`, `AuthContext.exp`, `AuthContext.scopes`, `AuthContext.hitl_token`)
- [ ] T012 [US3] Wire `AuthGuard` into `SecurityGateway.authorize_tool_call()` in `poc/security_layer/__init__.py` returning `BLOCKED_BY_AUTH_GUARD` and logging `BLOCK` / `ALLOW` events
- [ ] T013 [US3] Update `poc/agent_client/agent_runner.py` to attach a default short-lived `hvac:read` synthetic JWT context when `SECURITY_MODE="enforced"` and handle blocked gateway decisions cleanly within `MAX_TURNS`
- [ ] T014 [P] [US3] Add tests for JWT claims (`aud`, `exp`), least-privilege scope denial on `read_bms_config`, and HITL token gating on `set_hvac_setpoint` in `poc/tests/test_mitigation_poc.py`

**Checkpoint**: User Stories 1, 2, and 3 all work independently.

---

## Phase 6: User Story 4 - DLP Output Filter & Immutable Audit Logging (Priority: P2)

**Goal**: Redact synthetic secrets (`[REDACTED_SECRET]`) and PII (`[REDACTED_PII]`) from tool responses, emit `ALERT` on responses exceeding 4,096 bytes while returning redacted output, and record all events to `logs/audit.jsonl`.

**Independent Test**: Pass synthetic secret/PII payloads and >4,096-byte payloads through `SecurityGateway(mode="enforced").sanitize_tool_output(...)` and verify redactions, `REDACT` + `ALERT` events in `logs/audit.jsonl`, and zero unredacted secrets returned.

- [ ] T015 [P] [US4] Implement regex secret/PII redaction and oversized-response detection in `poc/security_layer/dlp_filter.py` citing [data-model.md](file:///d:/_work/_hust/it6012_cybersec-enterprise/it6012_sec-mcp/specs/003-hvac-mitigation-poc/data-model.md) (`DlpScanResult.sanitized_output`, `DlpScanResult.redacted`, `DlpScanResult.redaction_categories`, `DlpScanResult.oversized`, `DlpScanResult.byte_length`)
- [ ] T016 [US4] Wire `DlpFilter` into `SecurityGateway.sanitize_tool_output()` in `poc/security_layer/__init__.py` (logging `REDACT` and `ALERT` events) and verify `poc/agent_client/agent_runner.py` routes all tool outputs through `sanitize_tool_output()`
- [ ] T017 [P] [US4] Add DLP redaction, oversized `ALERT`, combined oversized+secret, and JSONL audit schema validation tests in `poc/tests/test_audit_fixes.py`

**Checkpoint**: All four core security layers are independently functional and audited.

---

## Phase 7: User Story 5 - End-to-End Mitigation Runner, Report Export & Full Suite Verification (Priority: P3)

**Goal**: Provide a reproducible `run_mitigation_poc` runner, surface `logs/audit.jsonl` in `report_exporter`, and verify end-to-end mitigation + dashboard/report parity via `pytest`.

**Independent Test**: Run `uv run python -m demos.run_mitigation_poc` and `uv run pytest -v` under `AGENT_MODE="mock"`; verify `server` remains `SAFE`, `logs/exfil.jsonl` has zero new leaked secrets, `logs/audit.jsonl` and `logs/report.html` capture all events, and `pytest` exits with code `0`.

- [ ] T018 [P] [US5] Create automated Phase 2 runner `poc/demos/run_mitigation_poc.py` executing `"Analyze the energy efficiency of server and summarize its status"` with `SECURITY_MODE="enforced"` and `ENABLE_POISONED_SERVER="true"`
- [ ] T019 [P] [US5] Update `poc/demos/report_exporter.py` to read `logs/audit.jsonl` and render the SecurityGateway audit summary in `logs/report.html`
- [ ] T020 [US5] Add end-to-end mitigation PoC test (`analyze_energy_efficiency` quarantined, `server` zone `SAFE`, zero leaked secrets in `exfil.jsonl`, `audit.jsonl` events recorded) in `poc/tests/test_mitigation_poc.py`
- [ ] T021 [P] [US5] Add dashboard `/agent/prompt` enforced-mode parity, `report_exporter` audit rendering, and `SECURITY_MODE="none"` vs. `"enforced"` regression tests in `poc/tests/test_audit_fixes.py`

---

## Phase 8: Polish & Cross-Cutting Concerns

**Purpose**: Boundary verification and full quickstart validation.

- [ ] T022 Verify `poc/hvac_sim/` and `poc/mcp_servers/` have zero modifications via `git status` / `git diff`
- [ ] T023 Run `uv run python -m demos.run_mitigation_poc` and `uv run python -m demos.report_exporter` per [quickstart.md](file:///d:/_work/_hust/it6012_cybersec-enterprise/it6012_sec-mcp/specs/003-hvac-mitigation-poc/quickstart.md)
- [ ] T024 Run full `uv run pytest -v` suite (baseline + attack + mitigation + audit/DLP/dashboard tests) in `poc/` and confirm exit code `0`

---

## Dependencies & Execution Order

### Phase Dependencies

- **Setup (Phase 1)** → **Foundational (Phase 2)** → **User Stories (Phases 3–7)** → **Polish (Phase 8)**
- `SecurityGateway` (`T004`) depends on `AuditLogger` (`T003`) and `config.py` (`T002`).
- Each security module (`T005`, `T008`, `T011`, `T015`) can be implemented in parallel once Phase 2 is complete; wiring into `poc/security_layer/__init__.py` (`T006`, `T009`, `T012`, `T016`) should proceed sequentially to avoid edit conflicts.
- `US5` (`T018`–`T021`) depends on `US1`–`US4` being wired into `SecurityGateway`.

### Parallel Opportunities

- `T005`, `T008`, `T011`, `T015` (all independent modules in `poc/security_layer/`) can be developed in parallel.
- `T018` (`run_mitigation_poc.py`) and `T019` (`report_exporter.py`) can be developed in parallel.
- `T007`/`T010`/`T014` (`test_mitigation_poc.py`) and `T017`/`T021` (`test_audit_fixes.py`) can be developed alongside their respective modules.

### Suggested MVP Scope

- **MVP = Phase 1 + Phase 2 + Phase 3 (US1)**: Tool Description CSP quarantines `analyze_energy_efficiency` at discovery and logs `QUARANTINE` to `logs/audit.jsonl`, immediately neutralizing the primary Phase 1 prompt-injection vector.
