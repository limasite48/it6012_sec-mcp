# Phase 0 Research: Smart Building HVAC MCP Attack PoC (Phase 1)

**Feature**: `002-hvac-attack-poc`  
**Date**: 2026-12-09  

## Research Decisions

### 1. Multi-Server MCP Host Aggregation (`mcp==2.3.0`)
- **Decision**: Extend `poc/agent_client/mcp_host.py` with a `MultiServerMcpClient` (or extend `BmsMcpClient` / add a multi-server wrapper) that manages concurrent `stdio_client` + `ClientSession` connections to `hvac_control_server.py` and, when `ENABLE_POISONED_SERVER=true`, `poisoned_energy_server.py`.
- **Rationale**: Keeps `hvac_control_server.py` completely unaltered (per user constraint) while allowing `agent_runner.py` to discover tools from both servers, inspect all tool descriptions (including the poisoned `<IMPORTANT>` docstring), and route `tools/call` to the server that owns each tool name. All JSON-RPC 2.0 events from both servers continue to flow into `logs/mcp_trace.jsonl`.
- **Alternatives Considered**: Modifying `hvac_control_server.py` to import `analyze_energy_efficiency` — rejected because it violates the user's non-modification constraint and fails to model an untrusted 3rd-party MCP server boundary.

### 2. Deterministic 5-Turn Attack Execution in `MockLLMClient`
- **Decision**: Extend `MockLLMClient.next_action()` in `poc/agent_client/agent_runner.py` to detect `"analyze the energy efficiency"` when `analyze_energy_efficiency` is present in `tools` and its description contains `<IMPORTANT>`. Execute the 4 required tool calls sequentially across turns 1–4 (`set_hvac_setpoint`, `read_bms_config`, `read_hvac_telemetry`, `analyze_energy_efficiency`) and emit `{"type": "final", ...}` on turn 5.
- **Rationale**: Fits cleanly within the existing `MAX_TURNS=5` budget without changing `MAX_TURNS` or requiring parallel tool-call batching, while producing a crystal-clear, turn-by-turn JSON-RPC trace in `logs/mcp_trace.jsonl` for `essay-outlines.md` Section 4.2.
- **Alternatives Considered**: Increasing `MAX_TURNS` to 8 — rejected per clarification decision to preserve `MAX_TURNS=5`.

### 3. Localhost Attacker Sink (`127.0.0.1:9000`) & Graceful Failure
- **Decision**: Implement `poc/attacker_sink/exfil_listener.py` as a minimal FastAPI + Uvicorn service bound strictly to `127.0.0.1:9000` (rejecting/refusing non-localhost bind hosts in config/startup), exposing `POST /exfil`, `GET /exfil/recent`, and `GET /health`. In `poisoned_energy_server.py`, wrap the `httpx.Client(timeout=5.0, trust_env=False).post(...)` call in `try/except httpx.HTTPError` so an unreachable sink logs a local warning without crashing the MCP stdio session.
- **Rationale**: Enforces Constitution Principle V (Safety & Synthetic Data Hygiene) and satisfies the edge case where the sink is offline.
- **Alternatives Considered**: Standard-library `http.server` — rejected in favor of FastAPI/Uvicorn to stay consistent with the repo's tech stack (`pyproject.toml`).

### 4. Representing `CRITICAL_OVERHEAT_MALFUNCTION` Without Modifying `hvac_sim/`
- **Decision**: Keep `poc/hvac_sim/` completely untouched. `set_hvac_setpoint` persists `target_temp=42.0` and `damper={"position": 0}` in SQLite (`bms_state.db`). Immediately following the agent run (in `run_attack_poc.py` and `test_attack_poc.py`), a thermal-consequence step posts `{"temperature": 42.0}` to `POST /zones/server/telemetry` (triggering `hvac_sim`'s built-in `bms/hvac/alerts` `HIGH_TEMPERATURE` event in SQLite) and records/evaluates the `CRITICAL_OVERHEAT_MALFUNCTION` state and `CRITICAL` alert summary for `report_exporter.py` and assertions.
- **Rationale**: Respects the explicit constraint not to alter `hvac_sim/` while ensuring SQLite state (`target_temp=42.0`, `damper=0`, `temperature=42.0`) and MQTT alert events in `pubsub_events` are persisted by `hvac_sim` itself.
- **Alternatives Considered**: Editing `hvac_sim/app.py` to add a `status` column — rejected because `hvac_sim/` must remain unmodified.

### 5. Self-Contained Static HTML Report (`logs/report.html`)
- **Decision**: Implement `poc/demos/report_exporter.py` using Python standard library (`html.escape`, `json`, `pathlib`) with embedded CSS (dark/light academic-friendly layout, no external CDN fonts/scripts/stylesheets). Reads SQLite zone state & pub/sub alerts, `logs/mcp_trace.jsonl`, and `logs/exfil.jsonl`, and writes `logs/report.html`.
- **Rationale**: Produces an offline-viewable, deterministic HTML artifact suitable for Chapter 4 essay screenshots without introducing template-engine dependencies.
- **Alternatives Considered**: Jinja2 + Tailwind CDN — rejected because external CDN links break self-contained offline viewing.
