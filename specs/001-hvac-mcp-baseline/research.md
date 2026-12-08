# Research: 001-hvac-mcp-baseline

**Feature**: Single-Floor 3-Zone BMS over MCP (Unsecured Baseline)  
**Date**: 2026-12-08  
**Purpose**: Resolve technical decisions for the `poc/` package layout, `mcp==2.3.0` stdio transport, SQLite persistence, in-process MQTT pub/sub, and dual-mode ReAct host.

---

## Decision 1: Package Management & Project Root (`poc/`)
- **Decision**: Use `uv` with `poc/pyproject.toml` targeting Python `>=3.12`, with `poc/` added to `PYTHONPATH` (or editable install via `uv sync`) so all modules (`config`, `hvac_sim`, `mcp_servers`, `security_layer`, `agent_client`, `demos`, `tests`) import cleanly.
- **Rationale**: Mandated by Constitution Technology Stack & Environment Constraints; `uv` provides fast, reproducible dependency resolution and isolated virtual environments on Windows and Linux.
- **Alternatives considered**: Root-level `pyproject.toml` or `pip` + `requirements.txt` (rejected to keep `poc/` self-contained and aligned with constitution).

## Decision 2: Official MCP SDK (`mcp==2.3.0`) over Unbuffered Stdio
- **Decision**: Implement `poc/mcp_servers/hvac_control_server.py` using `MCPServer` from `mcp.server.mcpserver` (`mcp==2.3.0`), launched as a stdio subprocess by `poc/agent_client/mcp_host.py` via `stdio_client` and `ClientSession` with `PYTHONUNBUFFERED=1`.
- **Rationale**: Matches the constitution and explicitly demonstrates the MCP Host / MCP Client / MCP Server boundary over real JSON-RPC 2.0 stdio streams. Setting `PYTHONUNBUFFERED=1` prevents stdio pipe buffering deadlocks on Windows.
- **Alternatives considered**: In-memory tool calls or SSE/StreamableHTTP transport (rejected because stdio subprocesses isolate the MCP Server boundary cleanly for Slice 1–3).

## Decision 3: SQLite Persistence & In-Process Pub/Sub (`hvac_sim`)
- **Decision**: Use Python's built-in `sqlite3` in `poc/hvac_sim/db.py` (WAL mode disabled or standard connection-per-operation with thread-safe locking) to persist zone sensors, actuators, and recent alerts, paired with an in-process topic router (`poc/hvac_sim/mqtt_bus.py`) supporting `+` single-level MQTT wildcards (`bms/hvac/+/telemetry`, `bms/hvac/+/command`, `bms/hvac/alerts`).
- **Rationale**: Zero external broker/DB dependencies (works offline on a single workstation), deterministic for `pytest`, and faithful to MQTT topic semantics.
- **Alternatives considered**: External Mosquitto broker + PostgreSQL (rejected as unnecessary operational overhead for a local PoC).

## Decision 4: Bounded ReAct Host (`MAX_TURNS=5`) with Deterministic Mock & Optional Live LLM
- **Decision**: Implement `MockLLMClient` in `poc/agent_client/agent_runner.py` using deterministic keyword/pattern matching across all 5 BMS tools (`list_hvac_zones`, `read_hvac_telemetry`, `set_hvac_setpoint`, `set_zone_device`, `read_bms_config`), plus `LiveLLMClient` supporting Gemini, Ollama, and OpenAI via `httpx`. Both share the same `MAX_TURNS=5` ReAct loop and route tool discovery/calls through `SecurityGateway` (`SECURITY_MODE="none"` pass-through).
- **Rationale**: Satisfies Constitution Principle IV (deterministic CI without API keys) and Principle II (identical agent loop across `none` vs `enforced` security modes).
- **Alternatives considered**: Mock-only or live-only agent (rejected because mock-only prevents live LLM evaluation, and live-only breaks deterministic CI).

## Decision 5: Append-Only JSONL Trace Logging & Live Dashboard
- **Decision**: `poc/agent_client/mcp_host.py` appends structured JSON-RPC 2.0 event records (`timestamp`, `session_id`, `direction`, `method`, `tool_name`, `payload`) to `logs/mcp_trace.jsonl`. `hvac_sim/app.py` serves `/traces/recent?limit=50` by tailing `logs/mcp_trace.jsonl` and `/dashboard` as a self-contained HTML/JS page polling `/zones`, `/events/recent`, and `/traces/recent` with a prompt form posting to `/agent/prompt`.
- **Rationale**: Keeps the UI lightweight with zero frontend build tooling while providing full protocol observability across runs.
- **Alternatives considered**: Separate React/Vite frontend (rejected to keep the PoC lightweight and single-command runnable).
