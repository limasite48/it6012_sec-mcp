# Implementation Plan: Single-Floor 3-Zone BMS over MCP (Unsecured Baseline)

**Branch**: `001-hvac-mcp-baseline` | **Date**: 2026-12-08 | **Spec**: [spec.md](file:///d:/_work/_hust/it6012_cybersec-enterprise/it6012_sec-mcp/specs/001-hvac-mcp-baseline/spec.md)

**Input**: Feature specification from `/specs/001-hvac-mcp-baseline/spec.md`

## Summary

Build an unsecured Smart Building Management System (BMS) baseline (`SECURITY_MODE="none"`) under `poc/` managed by `uv` (Python 3.12+), demonstrating an explicit **MCP Host → MCP Client → SecurityGateway (pass-through) → MCP Server (`mcp==2.3.0` over unbuffered stdio) → BMS Simulator (`hvac_sim`)** pipeline. The simulator persists 3 zones (`office`, `server`, `corridor`) in SQLite, emits in-process MQTT pub/sub events (`bms/hvac/+/telemetry`, `bms/hvac/+/command`, `bms/hvac/alerts`), stores clearly synthetic credential/PII fixtures, and serves a FastAPI REST API + live Web Dashboard (`/dashboard`, `/traces/recent`) on `:8001`.

## Technical Context

**Language/Version**: Python `3.12+` (managed by `uv` via `poc/pyproject.toml`)

**Primary Dependencies**: `mcp==2.3.0` (`MCPServer`, `ClientSession`, `stdio_client`), `fastapi`, `uvicorn[standard]`, `pydantic>=2.0`, `httpx`, `python-dotenv`

**Storage**: SQLite (`poc/hvac_sim/db.py` for zone sensors, actuators, and pub/sub events) + append-only JSONL (`logs/mcp_trace.jsonl` for MCP JSON-RPC 2.0 events)

**Testing**: `pytest`, `pytest-asyncio` (`poc/tests/test_baseline.py`)

**Target Platform**: Local workstation (Windows & Linux, localhost `127.0.0.1:8001`)

**Project Type**: Local multi-component service + stdio MCP server + CLI/Web UI PoC

**Performance Goals**: Single-turn/bounded (`MAX_TURNS=5`) prompt execution completes in `< 2s` under `AGENT_MODE="mock"`; dashboard polls live state cleanly.

**Constraints**: Zero external broker/DB dependencies; `AGENT_MODE="mock"` runs fully offline without API keys; `PYTHONUNBUFFERED=1` on stdio MCP subprocesses.

**Scale/Scope**: 1 simulated floor, 3 zones (`office`, `server`, `corridor`), 5 legitimate MCP tools, 1 pass-through `SecurityGateway`.

## Constitution Check

*GATE: Must pass before Phase 0 research. Re-check after Phase 1 design.*

- **Principle I (Essay-First Grounding & Zero Fabrication)**: PASS — Baseline architecture establishes the clean MCP Host/Client/Server reference pipeline (`arXiv:2504.08623v2`) with reproducible `pytest` and `logs/mcp_trace.jsonl` outputs.
- **Principle II (Pluggable Security Gateway `NONE` vs. `ENFORCED`)**: PASS — `poc/security_layer/__init__.py` implements `SecurityGateway` as a transparent pass-through when `SECURITY_MODE="none"`, isolating security enforcement from `hvac_sim/` and `hvac_control_server.py`.
- **Principle III (Explicit Scope Boundary)**: PASS — Only PoC-scoped baseline components and trace logging are implemented; essay-only infrastructure (Istio mTLS, DPoP, seccomp, ICAP) is excluded.
- **Principle IV (Deterministic CI + Optional Live LLM Dual-Mode)**: PASS — `AGENT_MODE="mock"` (`MockLLMClient`) is the default for `pytest` and CI; `LiveLLMClient` (Gemini, Ollama, OpenAI) is optional.
- **Principle V (Safety & Synthetic Data Hygiene)**: PASS — `poc/hvac_sim/secrets_store.py` uses clearly labeled `DEMO_SYNTHETIC_*` and `@example.invalid` fixtures; all services bind to `127.0.0.1`.
- **Principle VI (Vertical-Slice SDD & Tech Stack Discipline)**: PASS — Follows `specify → clarify → plan → tasks → implement` for `001-hvac-mcp-baseline` using `uv`, Python 3.12+, `mcp==2.3.0`, FastAPI, Uvicorn, Pydantic, and `pytest`.

*Post-Phase 1 Re-Check*: All Phase 1 artifacts (`data-model.md`, `contracts/`, `quickstart.md`) remain 100% compliant with Principles I–VI.

## Project Structure

### Documentation (this feature)

```text
specs/001-hvac-mcp-baseline/
├── plan.md                      # This file (/speckit-plan output)
├── research.md                  # Phase 0 output
├── data-model.md                # Phase 1 output
├── quickstart.md                # Phase 1 output
├── contracts/
│   ├── mcp-tools.md             # 5 MCP tool contracts
│   └── bms-rest-api.md          # FastAPI & /dashboard contract
└── tasks.md                     # Phase 2 output (/speckit-tasks)
```

### Source Code (repository root)

```text
poc/
├── pyproject.toml
├── config.py
├── hvac_sim/
│   ├── __init__.py
│   ├── models.py
│   ├── db.py
│   ├── mqtt_bus.py
│   ├── secrets_store.py
│   └── app.py
├── mcp_servers/
│   ├── __init__.py
│   └── hvac_control_server.py
├── security_layer/
│   ├── __init__.py
├── agent_client/
│   ├── __init__.py
│   ├── mcp_host.py
│   └── agent_runner.py
├── demos/
│   ├── __init__.py
│   └── service_runner.py
└── tests/
    ├── __init__.py
    └── test_baseline.py
```

**Structure Decision**: Self-contained `poc/` package managed by `uv` (`poc/pyproject.toml`), cleanly separating the BMS simulator (`hvac_sim/`), MCP Server (`mcp_servers/`), pluggable Security Gateway (`security_layer/`), MCP Client + Host (`agent_client/`), demo launcher (`demos/`), and automated tests (`tests/`).

## Complexity Tracking

No constitution violations or unjustified complexity deviations.

## Paper-to-PoC Traceability (`arXiv:2504.08623v2` & `essay-outlines.md`)

| `001-hvac-mcp-baseline` Component | Narajala & Habler (2025) Mapping | `essay-outlines.md` Chapter 4 Role |
|-----------------------------------|----------------------------------|------------------------------------|
| `poc/agent_client/agent_runner.py` (MCP Host) | Section II (MCP Host / Agent ReAct loop) | §4.1 PoC Architecture (`Figure 4.1`) |
| `poc/agent_client/mcp_host.py` (MCP Client) | Section II (MCP Client JSON-RPC 2.0 over stdio) + Table I (Audit/Traceability) | §4.1 Observability (`logs/mcp_trace.jsonl`) |
| `poc/security_layer/__init__.py` (`SecurityGateway`) | Section IV / Table I (Pluggable Security Gateway; `"none"` baseline vs. `"enforced"` Slice 3) | §4.1 & §4.4 (`SECURITY_MODE="none"` baseline) |
| `poc/mcp_servers/hvac_control_server.py` (`MCPServer`) | Section II & Section III (MCP Server tool exposure; permissive baseline schema before Slice 3 `SafeZoneId` / `extra="forbid"`) | §4.1 & §4.2 baseline legitimate tool surface |
| `poc/hvac_sim/` (`app.py`, `db.py`, `mqtt_bus.py`, `secrets_store.py`) | Section II–III (Downstream OT/BMS target, synthetic secrets/PII assets) | §4.1 Smart HVAC Sim (`GET /dashboard`, `GET /traces/recent`) |

**Reproducible Chapter 4 Baseline Evidence**:
- `uv run pytest tests/test_baseline.py -v` (`AGENT_MODE="mock"`, `SECURITY_MODE="none"`, exit code `0`)
- `logs/mcp_trace.jsonl` (append-only JSON-RPC 2.0 tool discovery & invocation records)

