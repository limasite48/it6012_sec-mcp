# Feature Specification: Single-Floor 3-Zone BMS over MCP (Unsecured Baseline)

**Feature Branch**: `001-hvac-mcp-baseline`  
**Created**: 2026-12-08  
**Status**: Completed  
**Input**: User description: "Feature 001-hvac-mcp-baseline: Single-Floor 3-Zone Building Management System (BMS) over MCP (Unsecured Baseline — SECURITY_MODE=\"none\"). Build a clean, zero-security baseline demonstrating a Smart Building BMS managed via the Model Context Protocol (MCP), with an explicit MCP Host / MCP Client / MCP Server architecture, a lightweight Web UI (plus CLI runner for automated tests), and a simulated single floor with three zones..."

## Clarifications

### Session 2026-12-08

- Q: Which natural-language commands should the deterministic mock agent (`AGENT_MODE="mock"`) support? → A: Support deterministic keyword/pattern matching for all 5 BMS tools (`list_hvac_zones`, `read_hvac_telemetry`, `set_hvac_setpoint`, `set_zone_device`, `read_bms_config`).
- Q: When should the BMS simulator emit an alert event on the `bms/hvac/alerts` topic? → A: Emit an alert when any zone temperature exceeds 30°C or CO2 exceeds 1000 ppm.
- Q: How should the structured MCP trace log behave across multiple runs and in `/traces/recent`? → A: Append-only across runs; `/traces/recent` returns the latest N events (default 50, configurable).

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Operator Controls HVAC Zone via Natural Language Prompt (Priority: P1)

A building operator monitors a simulated single-floor Smart Building via a live Web Dashboard (or automated CLI runner) and issues natural-language HVAC commands. When the `office` zone reports an elevated temperature of 35°C and the operator enters `"turn on the air conditioner to 18°C"`, the AI agent host discovers available BMS tools through the MCP Client, queries zone status if needed, and invokes the setpoint control tool on `office` to turn on `office.ac` at 18.0°C. The BMS updates its persisted state, emits a command event, and reflects the updated actuator state in the Web Dashboard.

**Why this priority**: This is the canonical end-to-end operational flow of the baseline system. It proves that the entire pipeline—from operator prompt through the MCP Host, MCP Client, pass-through Security Gateway, and MCP Server to the simulated BMS and Web Dashboard—works cohesively.

**Independent Test**: Can be fully tested by starting the BMS simulator with `office` temperature set to 35°C, submitting `"turn on the air conditioner to 18°C"` under deterministic mock agent mode and `SECURITY_MODE="none"`, and verifying that `office.ac` is turned on with target setpoint `18.0°C` in persisted storage and on the dashboard.

**Acceptance Scenarios**:

1. **Given** the BMS simulator is running with `office` temperature at 35°C and `office.ac` initially off, **When** the operator submits `"turn on the air conditioner to 18°C"` via the Web Dashboard prompt input or CLI runner under `AGENT_MODE="mock"` and `SECURITY_MODE="none"`, **Then** the MCP Host executes `set_hvac_setpoint` for zone `office` with `ac` enabled at `18.0°C`.
2. **Given** `set_hvac_setpoint` has succeeded for `office`, **When** the operator views the Web Dashboard or queries zone state, **Then** `office.ac` is shown as active at `18.0°C` and the updated state persists across requests.

---

### User Story 2 - Explicit MCP Host / Client / Server Tool Discovery & Traceability (Priority: P2)

A security researcher or system operator inspects how the MCP Host connects to the BMS MCP Server via the MCP Client. Upon connection, the MCP Client discovers all 5 legitimate BMS tools (`list_hvac_zones`, `read_hvac_telemetry`, `set_hvac_setpoint`, `set_zone_device`, and `read_bms_config`). Every protocol exchange (tool discovery, tool invocation, and tool response) is translated into structured JSON-RPC 2.0 events and recorded in an append-only trace log, which is visible in both a recent-traces endpoint and the live Web Dashboard.

**Why this priority**: Explicit separation of MCP Host, MCP Client, and MCP Server—combined with full JSON-RPC 2.0 trace visibility—is essential for observing baseline protocol behavior and establishing the foundation for later attack and mitigation comparisons.

**Independent Test**: Can be tested by initializing the MCP Host/Client connection to the BMS MCP Server, listing discovered tools, executing a read or control operation, and verifying that all 5 tools are discovered and corresponding JSON-RPC 2.0 events appear in the trace log, the recent-traces view, and the dashboard.

**Acceptance Scenarios**:

1. **Given** the BMS simulator and BMS MCP Server are started, **When** the MCP Host connects through the MCP Client, **Then** all 5 legitimate tools (`list_hvac_zones`, `read_hvac_telemetry`, `set_hvac_setpoint`, `set_zone_device`, `read_bms_config`) are discovered and registered.
2. **Given** any MCP tool discovery or tool call occurs, **When** the MCP Client exchanges JSON-RPC 2.0 messages with the MCP Server, **Then** every MCP event is recorded in the trace log and is retrievable via the recent-traces view and visible in the Web Dashboard.

---

### User Story 3 - Multi-Zone Simulation, Event Pub/Sub & Baseline Configuration Inspection (Priority: P3)

A building operator or researcher inspects all three simulated zones (`office`, `server`, `corridor`) and their distinct sensor/actuator profiles, controls lighting/window/damper actuators, observes simulated building event pub/sub messages (telemetry, commands, alerts), and reads BMS configuration containing clearly marked synthetic credentials and occupancy PII fixtures. In `SECURITY_MODE="none"`, the Security Gateway acts as a transparent pass-through, and `set_hvac_setpoint` permits an unconstrained extra parameter as part of the unsecured baseline.

**Why this priority**: Establishes the realistic multi-zone BMS environment and synthetic data fixtures needed for comprehensive baseline operation and downstream security evaluation slices, while keeping the baseline intentionally unsecured.

**Independent Test**: Can be tested by querying all three zones, toggling `light` or `window` via `set_zone_device`, reading `read_bms_config`, and verifying simulated pub/sub event emission and persistence of all zone attributes.

**Acceptance Scenarios**:

1. **Given** the BMS simulator is initialized, **When** `list_hvac_zones` or `read_hvac_telemetry` is invoked, **Then** all three zones (`office`, `server`, `corridor`) are returned with their respective sensors (`office`: temperature, humidity, brightness, CO2; `server`: temperature, humidity, CO2; `corridor`: temperature, humidity, brightness, CO2) and actuators (`office`: ac, damper, light; `server`: ac, damper, light; `corridor`: window, damper, light).
2. **Given** the operator or agent invokes `set_zone_device` on a valid zone (e.g., `corridor` window or `office` light), **When** the command executes, **Then** the target actuator state updates in persistent storage and emits a simulated command event on the `bms/hvac/+/command` topic.
3. **Given** `SECURITY_MODE="none"`, **When** `read_bms_config` is invoked, **Then** the Security Gateway passes the request and response through without redaction, returning clearly marked synthetic BMS credentials/API keys and occupancy PII fixtures.

---

### Edge Cases

- What happens when an operator or agent requests an unknown zone identifier (e.g., `lobby`)? The BMS returns a clear error indicating the zone does not exist without crashing or corrupting state.
- What happens when an actuator is requested on a zone that does not have that actuator (e.g., `ac` on `corridor`, or `window` on `office`)? The BMS rejects the invalid actuator-zone combination with a descriptive error.
- What happens when the bounded reasoning loop (`MAX_TURNS=5`) reaches its turn limit without completing a user prompt? The MCP Host stops cleanly at turn 5 and returns a bounded-termination status message to the operator.
- What happens when `AGENT_MODE="live"` is selected without valid external model credentials? The system reports a clear configuration error rather than silently hanging or crashing.

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001**: The BMS simulator MUST model a single floor with exactly three zones and their designated sensors and actuators:
  - `office`: sensors (`temperature`, `humidity`, `brightness`, `CO2`); actuators (`ac`, `damper`, `light`).
  - `server`: sensors (`temperature`, `humidity`, `CO2`); actuators (`ac`, `damper`, `light`).
  - `corridor`: sensors (`temperature`, `humidity`, `brightness`, `CO2`); actuators (`window`, `damper`, `light`).
- **FR-002**: The BMS simulator MUST persist all zone sensor readings and actuator states in durable local storage across requests and restarts.
- **FR-003**: The BMS simulator MUST emit simulated in-process pub/sub events for telemetry (`bms/hvac/+/telemetry`), actuator commands (`bms/hvac/+/command`), and threshold-based system alerts (`bms/hvac/alerts`, triggered whenever any zone temperature exceeds 30°C or CO2 exceeds 1000 ppm).
- **FR-004**: The BMS simulator MUST store clearly marked synthetic demo BMS credentials/API keys and synthetic occupancy PII fixtures (no real credentials or personal data) and expose them via BMS configuration inspection.
- **FR-005**: The BMS simulator MUST expose state-query and control endpoints as well as a live Web Dashboard (`/dashboard`) displaying all 3 zones, their current sensor/actuator states, an MCP prompt input box, and recent MCP trace events.
- **FR-006**: The BMS MCP Server MUST expose exactly 5 legitimate tools over standard I/O transport: `list_hvac_zones`, `read_hvac_telemetry`, `set_hvac_setpoint` (controlling `ac` and `damper`, with a permissive extra parameter in the unsecured baseline), `set_zone_device` (controlling `light` and `window`), and `read_bms_config`.
- **FR-007**: The MCP Client MUST connect to the BMS MCP Server, translate host tool discovery and tool calls into JSON-RPC 2.0 packets, and record every MCP protocol event to an append-only structured trace log across runs.
- **FR-008**: The MCP Host MUST execute a bounded reasoning loop (`MAX_TURNS=5`) supporting `AGENT_MODE="mock"` (default deterministic mode with keyword/pattern matching across all 5 BMS tools: `list_hvac_zones`, `read_hvac_telemetry`, `set_hvac_setpoint`, `set_zone_device`, and `read_bms_config`) and optional `AGENT_MODE="live"` (supporting external LLM providers).
- **FR-009**: All MCP Host tool discovery and tool invocation traffic MUST route through a pluggable Security Gateway configured in `SECURITY_MODE="none"`, which operates as a transparent pass-through in the baseline without blocking, schema hardening, or output redaction.
- **FR-010**: The system MUST provide both the live Web Dashboard and a CLI runner so operators and automated test suites can execute natural-language prompts against the MCP Host/Client/Server pipeline.
- **FR-011**: The system MUST expose recent MCP trace events via `/traces/recent` (returning the latest N events, default 50, configurable) and render them in `/dashboard`.

### Key Entities

- **Zone**: Represents a physical room or area on the floor (`office`, `server`, `corridor`), containing a set of named sensors and controllable actuators.
- **Sensor Reading**: A measurable environmental attribute of a zone (`temperature`, `humidity`, `brightness`, `CO2`) with numeric value and unit.
- **Actuator State**: A controllable building device within a zone (`ac`, `damper`, `light`, `window`) with operational state (e.g., on/off, open/closed, target temperature setpoint, or level).
- **Pub/Sub Event**: An in-process notification published to `bms/hvac/+/telemetry`, `bms/hvac/+/command`, or `bms/hvac/alerts` capturing state updates and alerts.
- **Synthetic BMS Config Fixture**: Clearly labeled demo-only BMS API keys, service credentials, and occupant badge/occupancy records stored for baseline inspection and downstream security testing.
- **MCP Trace Event**: A structured JSON-RPC 2.0 log record capturing tool discovery, tool call requests, and tool call responses between the MCP Client and MCP Server.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: Starting the BMS and connecting the MCP Host via the MCP Client discovers 100% (5 out of 5) of the legitimate BMS tools (`list_hvac_zones`, `read_hvac_telemetry`, `set_hvac_setpoint`, `set_zone_device`, `read_bms_config`).
- **SC-002**: Executing the canonical scenario (`office` temperature = 35°C, prompt `"turn on the air conditioner to 18°C"`) under `AGENT_MODE="mock"` and `SECURITY_MODE="none"` turns on `office.ac` at `18.0°C` in persistent storage and updates the Web Dashboard within a single bounded run (<= 5 turns).
- **SC-003**: 100% of JSON-RPC 2.0 MCP protocol events generated during a run are recorded in the structured trace log and are visible via `/traces/recent` and `/dashboard`.
- **SC-004**: The automated baseline test suite verifies all three user stories and passes with exit code 0 under `AGENT_MODE="mock"` and `SECURITY_MODE="none"`.

## Assumptions

- The baseline runs on a single local workstation without requiring external message brokers, external databases, or internet access when `AGENT_MODE="mock"` is used.
- `AGENT_MODE="mock"` is the default execution mode for deterministic testing and demonstrations; `AGENT_MODE="live"` requires user-supplied provider API keys or local model endpoints.
- All credentials, API keys, and occupancy records included in the BMS configuration are strictly synthetic demo fixtures with no connection to real buildings or real individuals.
- Security controls (input validation hardening, authorization gates, DLP redaction) are intentionally absent (`SECURITY_MODE="none"`) in this baseline slice and will be evaluated and enforced in subsequent slices.
