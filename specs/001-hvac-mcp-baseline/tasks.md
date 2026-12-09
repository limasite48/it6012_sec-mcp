# Tasks: Single-Floor 3-Zone BMS over MCP (Unsecured Baseline)

**Input**: Design documents from `/specs/001-hvac-mcp-baseline/`  
**Prerequisites**: `plan.md`, `spec.md`, `research.md`, `data-model.md`, `contracts/mcp-tools.md`, `contracts/bms-rest-api.md`, `quickstart.md`

**Tests**: Automated `pytest` verification is required by `SC-004` and Constitution Principle VI; test tasks are included per user story in `poc/tests/test_baseline.py`.

**Organization**: Tasks are grouped by user story so each story can be implemented and tested independently.

## Phase 1: Setup (Shared Infrastructure)

**Purpose**: Initialize the `poc/` Python 3.12+ project managed by `uv` and create the package skeleton and configuration.

- [X] T001 Create `poc/` package directory structure and `__init__.py` markers in `poc/hvac_sim/__init__.py`, `poc/mcp_servers/__init__.py`, `poc/security_layer/__init__.py`, `poc/agent_client/__init__.py`, `poc/demos/__init__.py`, and `poc/tests/__init__.py`
- [X] T002 Create `poc/pyproject.toml` with Python `>=3.12` and dependencies (`mcp==2.3.0`, `fastapi`, `uvicorn[standard]`, `pydantic>=2.0`, `httpx`, `python-dotenv`, `pytest`, `pytest-asyncio`)
- [X] T003 [P] Create `poc/config.py` defining `SECURITY_MODE` (`"none"` default), `AGENT_MODE` (`"mock"` default), `BMS_HOST` (`"127.0.0.1"`), `BMS_PORT` (`8001`), `MAX_TURNS` (`5`), `TRACE_RECENT_LIMIT` (`50`), `SQLITE_DB_PATH`, `MCP_TRACE_LOG_PATH` (`logs/mcp_trace.jsonl`), alert thresholds (`TEMP_ALERT_THRESHOLD_C=30.0`, `CO2_ALERT_THRESHOLD_PPM=1000.0`), per-zone physical bounds, and optional live LLM env vars

---

## Phase 2: Foundational (Blocking Prerequisites)

**Purpose**: Core data models, SQLite persistence, in-process pub/sub, synthetic fixtures, and pass-through `SecurityGateway` required before all user stories.

**⚠️ CRITICAL**: No user story work can begin until this phase is complete.

- [X] T004 [P] Define Pydantic schemas in `poc/hvac_sim/models.py` for `ZoneState` (`ZoneState.zone_id`, `ZoneState.sensors`, `ZoneState.actuators`, `ZoneState.updated_at`), `SetpointRequest` (`SetpointRequest.damper_position`), `DeviceControlRequest`, `TelemetryUpdateRequest`, `PubSubEvent` (`PubSubEvent.topic`, `PubSubEvent.payload_json`, `PubSubEvent.created_at`), `BmsConfigResponse` (`BmsConfigResponse.security_mode`, `BmsConfigResponse.credentials`, `BmsConfigResponse.occupancy_records`), and `TraceEvent` (`TraceEvent.timestamp`, `TraceEvent.session_id`, `TraceEvent.direction`, `TraceEvent.jsonrpc`, `TraceEvent.id`, `TraceEvent.method`, `TraceEvent.tool_name`, `TraceEvent.payload`) per `data-model.md`
- [X] T005 [P] Implement SQLite persistence (`zones` and `pubsub_events` tables, seeding default `office`, `server`, `corridor` profiles per `data-model.md`) in `poc/hvac_sim/db.py`
- [X] T006 [P] Implement in-process MQTT-style pub/sub bus (`publish`, `subscribe` with `+` wildcard matching for `bms/hvac/+/telemetry`, `bms/hvac/+/command`, `bms/hvac/alerts`) in `poc/hvac_sim/mqtt_bus.py`
- [X] T007 [P] Create synthetic demo credentials (`DEMO_SYNTHETIC_BMS_KEY_001_DO_NOT_USE`, `DEMO_SYNTHETIC_MQTT_SECRET_002`, `demo-bms-svc@example.invalid`) and `@example.invalid` occupancy PII fixtures in `poc/hvac_sim/secrets_store.py` per `data-model.md`
- [X] T008 [P] Implement pluggable `SecurityGateway` facade (`mode="none"` pass-through for `filter_tools`, `authorize_tool_call`, `sanitize_tool_output`) in `poc/security_layer/__init__.py`

**Checkpoint**: Foundation ready — user story implementation can now begin.

---

## Phase 3: User Story 1 - Operator Controls HVAC Zone via Natural Language Prompt (Priority: P1) 🎯 MVP

**Goal**: Enable the canonical end-to-end flow (`office` at 35°C → `"turn on the air conditioner to 18°C"` → `office.ac` enabled at `18.0°C` in SQLite and Web Dashboard) through the explicit MCP Host → MCP Client → SecurityGateway → MCP Server → BMS Simulator pipeline.

**Independent Test**: Start BMS simulator with `office` temperature set to 35°C, execute `"turn on the air conditioner to 18°C"` via `/agent/prompt` or CLI under `AGENT_MODE="mock"` and `SECURITY_MODE="none"`, and verify `office.ac` is `on=true, target_temp=18.0` in SQLite, `/zones/office`, and `/dashboard`.

### Implementation for User Story 1

- [X] T009 [US1] Implement FastAPI BMS Simulator core endpoints (`GET /health`, `GET /zones`, `GET /zones/{zone_id}`, `POST /zones/{zone_id}/setpoint`, `POST /zones/{zone_id}/telemetry`, `POST /agent/prompt`) and live `/dashboard` HTML/JS UI (3-zone cards + MCP prompt input box) in `poc/hvac_sim/app.py` per `contracts/bms-rest-api.md`
- [X] T010 [US1] Implement `MCPServer` (`mcp==2.3.0`) over unbuffered stdio in `poc/mcp_servers/hvac_control_server.py` exposing `set_hvac_setpoint` (with permissive `extra_params` in baseline), `list_hvac_zones`, and `read_hvac_telemetry` calling the BMS REST API per `contracts/mcp-tools.md`
- [X] T011 [US1] Implement MCP Client (`ClientSession` + `stdio_client` with `PYTHONUNBUFFERED=1`) in `poc/agent_client/mcp_host.py` connecting to `poc/mcp_servers/hvac_control_server.py`
- [X] T012 [US1] Implement MCP Host bounded ReAct loop (`MAX_TURNS=5`) with `MockLLMClient` (deterministic keyword/pattern matching across all 5 tools including `"turn on the air conditioner to 18°C"`), optional `LiveLLMClient` (Gemini, Ollama, OpenAI), `SecurityGateway` routing, and CLI entrypoint in `poc/agent_client/agent_runner.py`
- [X] T013 [US1] Add automated `pytest` tests for the canonical scenario (`office` 35°C → `office.ac` on at `18.0°C` in SQLite and `/zones/office`), explicit `SecurityGateway` pass-through traversal (zero bypasses), and `MAX_TURNS=5` bound in `poc/tests/test_baseline.py`

**Checkpoint**: User Story 1 (MVP) is independently functional and passes its tests.

---

## Phase 4: User Story 2 - Explicit MCP Host / Client / Server Tool Discovery & Traceability (Priority: P2)

**Goal**: Ensure the MCP Client discovers all 5 legitimate tools, logs every JSON-RPC 2.0 exchange to `logs/mcp_trace.jsonl` (append-only across runs), and exposes them via `/traces/recent` and `/dashboard`.

**Independent Test**: Connect `mcp_host.py` to `hvac_control_server.py`, list tools, invoke a tool call, and verify all 5 tool names are discovered and JSON-RPC 2.0 events appear in `logs/mcp_trace.jsonl`, `GET /traces/recent`, and `/dashboard`.

### Implementation for User Story 2

- [X] T014 [US2] Add append-only JSON-RPC 2.0 trace logging (`logs/mcp_trace.jsonl` matching `TraceEvent` schema in `data-model.md`) for `initialize`, `tools/list`, and `tools/call` in `poc/agent_client/mcp_host.py`
- [X] T015 [US2] Add `GET /traces/recent` (query param `limit`, default `50`) and render the live MCP Trace Panel in `/dashboard` in `poc/hvac_sim/app.py` per `contracts/bms-rest-api.md`
- [X] T016 [US2] Add automated `pytest` tests verifying 5-tool discovery (`SC-001`) and append-only JSON-RPC 2.0 logging in `logs/mcp_trace.jsonl` and `/traces/recent` (`SC-003`) in `poc/tests/test_baseline.py`

**Checkpoint**: User Stories 1 and 2 are both independently functional and tested.

---

## Phase 5: User Story 3 - Multi-Zone Simulation, Event Pub/Sub & Baseline Configuration Inspection (Priority: P3)

**Goal**: Complete multi-zone device control (`light`, `window`), threshold-based alert emission (`bms/hvac/alerts`), synthetic BMS config inspection (`read_bms_config` / `GET /config`), and demo service launcher.

**Independent Test**: Query all 3 zones, toggle `corridor.window` and `office.light` via `set_zone_device`, trigger a `>30°C` or `>1000 ppm` CO2 alert on `bms/hvac/alerts`, invoke `read_bms_config` under `SECURITY_MODE="none"`, and verify unredacted synthetic fixtures.

### Implementation for User Story 3

- [X] T017 [P] [US3] Add `POST /zones/{zone_id}/device`, `GET /config`, and `GET /events/recent` endpoints plus threshold alert emission (`temperature > 30.0` or `co2 > 1000.0` on `bms/hvac/alerts`) in `poc/hvac_sim/app.py` per `contracts/bms-rest-api.md`
- [X] T018 [P] [US3] Complete `set_zone_device` (`light` and `window`, rejecting `window` on `office`/`server`) and `read_bms_config` MCP tools in `poc/mcp_servers/hvac_control_server.py` per `contracts/mcp-tools.md`
- [X] T019 [P] [US3] Create demo/service launcher CLI (`--serve` and `--demo` canonical scenario runner) in `poc/demos/service_runner.py`
- [X] T020 [US3] Add automated `pytest` tests for 3-zone schema differences, `set_zone_device` valid/invalid cases, `bms/hvac/alerts` threshold triggers, `read_bms_config` unredacted synthetic fixtures, and unknown zone/actuator errors in `poc/tests/test_baseline.py`

**Checkpoint**: All 3 user stories are independently functional and verified.

---

## Phase 6: Polish & Cross-Cutting Concerns

**Purpose**: Environment sync, full test suite execution, and quickstart validation.

- [X] T021 Run `uv sync` in `poc/` to create the virtual environment and verify `mcp==2.3.0` and all dependencies install cleanly
- [X] T022 Run `uv run pytest tests/test_baseline.py -v` in `poc/` under `AGENT_MODE="mock"` and `SECURITY_MODE="none"` and verify exit code `0` (`SC-004`)
- [X] T023 Validate `quickstart.md` end-to-end steps (CLI runner + `/dashboard` + `/traces/recent`) and ensure no stray or real credentials exist

---

## Dependencies & Execution Order

- **Setup (Phase 1)**: T001 → T002, T003 (`[P]`).
- **Foundational (Phase 2)**: Depends on Phase 1; T004–T008 can all run in parallel (`[P]`).
- **User Story 1 (Phase 3)**: Depends on Phase 2; T009 → T010 → T011 → T012 → T013.
- **User Story 2 (Phase 4)**: Depends on Phase 3 (extends `mcp_host.py`, `app.py`, `test_baseline.py`).
- **User Story 3 (Phase 5)**: Depends on Phase 2 (and extends `app.py`, `hvac_control_server.py`, `test_baseline.py` after US1/US2); T017, T018, T019 can run in parallel (`[P]`).
- **Polish (Phase 6)**: Depends on Phases 3–5.

### MVP Scope
- **Suggested MVP**: Phase 1 + Phase 2 + Phase 3 (User Story 1) delivers the complete canonical `office` 35°C → `"turn on the air conditioner to 18°C"` flow end-to-end.

---

## Phase 7: Post-Implementation Refinements (`v0.0.5` Handover)

**Purpose**: Document interactive-testing fixes completed prior to `v0.0.6` (`002-hvac-attack-poc`).

- [X] T024 Support AC power-off prompts (`"turn off office ac"`) without requiring a temperature in `poc/agent_client/agent_runner.py` and verify in `poc/tests/test_baseline.py`
- [X] T025 Harden `LiveLLMClient` (`_parse_llm_json` fence stripping, `gemini-3.5-flash-lite` default in `poc/config.py`, `60s` timeout, `asyncio.to_thread`) and unwrap `BaseExceptionGroup` in `POST /agent/prompt` + `/dashboard` JS error handling in `poc/hvac_sim/app.py`
- [X] T026 Add per-zone `[TEMP ALERT]` enable/disable toggle (`GET /alerts/config`, `POST /zones/{zone_id}/alerts`, `/dashboard` card button) in `poc/hvac_sim/app.py` and verify `7 passed in 15.97s` via `uv run --cache-dir .uv-cache --no-sync pytest tests/test_baseline.py -v`
