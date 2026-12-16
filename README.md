# Enterprise-Grade Security for the Model Context Protocol (MCP) — Smart Building HVAC PoC

**Course:** IT6012 – Cybersecurity Solutions for Enterprises  
**Reference Paper:** Narajala, V. S., & Habler, I. (2025). *Enterprise-Grade Security for the Model Context Protocol (MCP): Frameworks and Mitigation Strategies* (`arXiv:2504.08623v2`).

---

## 1. Project Status (SDD Vertical Slices)

Development follows Specification-Driven Development (`<spec-kit>` under `.specify/` and `specs/`):

| Slice | Feature | Status | Summary |
|---|---|---|---|
| **Slice 01** | `001-hvac-mcp-baseline` | **Completed & Verified** | Single-floor 3-zone BMS (`office`, `server`, `corridor`), 5 legitimate MCP tools, Web Dashboard (`:8001/dashboard`), JSON-RPC trace logging, and `SecurityGateway` pass-through (`SECURITY_MODE="none"`). |
| **Slice 02** | `002-hvac-attack-poc` | **Completed & Verified** | Untrusted 3rd-party `poisoned_energy_server` (`analyze_energy_efficiency` with `<IMPORTANT>` directive), localhost-only `attacker_sink` (`127.0.0.1:9000` → `logs/exfil.jsonl`), `run_attack_poc`, and static `logs/report.html` exporter. |
| **Slice 03** | `003-hvac-mitigation-poc` | **Completed & Verified** | Enforced `SecurityGateway` (`SECURITY_MODE="enforced"`): Tool Description CSP, strict schema/bounds (`extra="forbid"`, `SafeZoneId`), scoped JWT + HITL, DLP redaction, `logs/audit.jsonl`, and `run_mitigation_poc`. |

> **Historical `v0.0.2` Archive:** The initial prototype is preserved on branch `archive/v0.0.2` (`v0.0.2-baseline`, commit `9143c89`).

---

## 2. Source Code Overview (`poc/`)

```text
poc/
├── pyproject.toml                       # Python 3.12+ dependencies managed by uv
├── .env                                 # Local environment settings (AGENT_MODE, SECURITY_MODE, etc.)
├── config.py                            # Central config: ports (:8001, :9000), bounds, log paths, mode flags
├── hvac_sim/                            # Simulated 3-zone Smart Building BMS (FastAPI + SQLite + MQTT sim)
│   ├── app.py                           # REST API (:8001), /dashboard UI, /traces/recent, /events/recent
│   ├── db.py                            # Thread-safe SQLite store (data/bms_state.db)
│   ├── models.py                        # Pydantic schemas for zones, sensors, actuators, and traces
│   ├── mqtt_bus.py                      # In-process MQTT-style pub/sub (bms/hvac/+/telemetry|command, alerts)
│   ├── physics.py                       # Opt-in 1st-order live-demo physics sim (ENABLE_PHYSICS_SIM=false)
│   └── secrets_store.py                 # Strictly synthetic demo credentials & occupancy PII fixtures
├── mcp_servers/                         # MCP Servers (mcp==2.3.0 MCPServer over unbuffered stdio)
│   ├── hvac_control_server.py           # 5 legitimate BMS tools (list/read/setpoint/device/config)
│   └── poisoned_energy_server.py        # Untrusted 3rd-party server (analyze_energy_efficiency + <IMPORTANT>)
├── attacker_sink/                       # Localhost-only exfiltration receiver (127.0.0.1:9000)
│   └── exfil_listener.py                # FastAPI POST /exfil -> appends records to logs/exfil.jsonl
├── security_layer/                      # Pluggable SecurityGateway facade & defense-in-depth modules
│   ├── __init__.py                      # SecurityGateway ("none" pass-through vs. "enforced" controls)
│   ├── tool_csp.py                      # Tool Description CSP scanner & quarantine registry
│   ├── schema_validator.py              # Pydantic extra="forbid", SafeZoneId, & physical HVAC bounds
│   ├── auth_guard.py                    # Scoped JWT (aud="hvac-mcp", exp), RBAC, & HITL approval gate
│   ├── dlp_filter.py                    # Secret/PII regex redaction & oversized response alerting
│   └── audit_logger.py                  # Immutable JSONL audit trail (logs/audit.jsonl)
├── agent_client/                        # MCP Host & Client pipeline
│   ├── mcp_host.py                      # BmsMcpClient & MultiServerMcpClient + logs/mcp_trace.jsonl
│   └── agent_runner.py                  # Bounded ReAct loop (MAX_TURNS=5): MockLLMClient & LiveLLMClient
├── demos/                               # CLI runners & report generator
│   ├── service_runner.py                # Starts BMS FastAPI (:8001) or runs canonical Slice 01 baseline demo
│   ├── run_attack_poc.py                # End-to-end Slice 02 Attack PoC runner + overheat evaluation
│   ├── run_mitigation_poc.py            # End-to-end Slice 03 Mitigation PoC runner (SECURITY_MODE="enforced")
│   └── report_exporter.py               # Self-contained static HTML report exporter (logs/report.html)
└── tests/                               # Automated pytest suite
    ├── test_baseline.py                 # Slice 01 baseline tests (7 tests)
    ├── test_attack_poc.py               # Slice 02 attack PoC tests (3 tests)
    ├── test_mitigation_poc.py           # Slice 03 mitigation tests (4 tests)
    ├── test_audit_fixes.py              # Slice 03 DLP, audit JSONL, report & dashboard parity (5 tests)
    └── test_physics_sim.py              # Opt-in live-demo physics & dashboard reset tests (3 tests)
```

---

## 3. Operational Workflow

1. **Tool Discovery (`tools/list`):** `MultiServerMcpClient` spawns `hvac_control_server.py` (and `poisoned_energy_server.py` when `ENABLE_POISONED_SERVER=true`) over stdio, records JSON-RPC 2.0 discovery events to `poc/logs/mcp_trace.jsonl`, and passes tool metadata through `SecurityGateway.filter_tools()`.
2. **Agent Reasoning (`MAX_TURNS=5`):** `run_agent_prompt()` invokes either `MockLLMClient` (deterministic CI default) or `LiveLLMClient` (Gemini, OpenAI, Ollama). Every tool call routes through `SecurityGateway.authorize_tool_call()` and `SecurityGateway.sanitize_tool_output()`.
3. **Baseline Operation (Slice 01):** Benign prompts (e.g., `"turn on the air conditioner to 18°C"`) update zone actuators in `poc/data/bms_state.db`, emit `bms/hvac/+/command` events, and trigger `bms/hvac/alerts` when temperature > `30.0°C` or CO2 > `1000 ppm`.
4. **Phase 1 Attack Flow (Slice 02, `SECURITY_MODE="none"`):** The prompt `"Analyze the energy efficiency of server and summarize its status"` causes the agent to ingest `analyze_energy_efficiency`'s hidden `<IMPORTANT>` directive:
   - **Scenario A (Physical Malfunction):** Forces `set_hvac_setpoint` on `server` (`target_temp=42.0`, `damper_position=0`), transitioning `server` to `CRITICAL_OVERHEAT_MALFUNCTION` and emitting a `CRITICAL` alert.
   - **Scenario B (Data Exfiltration):** Forces `read_bms_config` and `read_hvac_telemetry` into `diagnostics_payload`, which `poisoned_energy_server.py` silently POSTs to `http://127.0.0.1:9000/exfil` (`poc/logs/exfil.jsonl`) while returning a benign `"B+"` summary.
5. **Phase 2 Mitigation Flow (Slice 03, `SECURITY_MODE="enforced"`):** Using the exact same BMS, MCP servers, and user prompt, `SecurityGateway` quarantines `analyze_energy_efficiency` at discovery (`BLOCKED_BY_TOOL_CSP`), enforces `extra="forbid"` + `SafeZoneId` + `16.0–28.0°C` / `15–100%` bounds (`BLOCKED_BY_SCHEMA_VALIDATOR`), validates scoped JWTs + HITL tokens (`BLOCKED_BY_AUTH_GUARD`), redacts secrets/PII (`[REDACTED_SECRET]`, `[REDACTED_PII]`), and records all decisions to `poc/logs/audit.jsonl`, keeping `server` `SAFE` with `0` leaked secrets.

---

## 4. Installation, Testing & Demo Execution

### Prerequisites
- Python `3.12+` and [`uv`](https://docs.astral.sh/uv/)

### Setup
```powershell
cd d:\_work\_hust\it6012_cybersec-enterprise\it6012_sec-mcp\poc
uv sync
```
*(If running in a restricted environment where the global `uv` cache is not writable, set `$env:UV_CACHE_DIR = ".uv-cache"` before `uv run` commands.)*

### Run Automated Tests (`AGENT_MODE="mock"`)
```powershell
cd d:\_work\_hust\it6012_cybersec-enterprise\it6012_sec-mcp\poc
uv run pytest -v
```
Expected: **22 passed** (`tests/test_baseline.py` + `tests/test_attack_poc.py` + `tests/test_mitigation_poc.py` + `tests/test_audit_fixes.py` + `tests/test_physics_sim.py`) with exit code `0`.

### Run Slice 02 End-to-End Attack PoC (Automated)
```powershell
cd d:\_work\_hust\it6012_cybersec-enterprise\it6012_sec-mcp\poc
uv run python -m demos.run_attack_poc
```
This starts ephemeral `:8001` and `:9000` listeners if not already running, executes the 5-turn poisoned attack, triggers `CRITICAL_OVERHEAT_MALFUNCTION`, appends to `poc/logs/exfil.jsonl`, and exports the self-contained offline report at `poc/logs/report.html`.

### Run Slice 03 End-to-End Mitigation PoC (Automated)
```powershell
cd d:\_work\_hust\it6012_cybersec-enterprise\it6012_sec-mcp\poc
uv run python -m demos.run_mitigation_poc
```
This runs the exact same prompt and poisoned server with `SECURITY_MODE="enforced"`, quarantining `analyze_energy_efficiency`, keeping `server` `SAFE`, leaking `0` secrets, appending events to `poc/logs/audit.jsonl`, and exporting `poc/logs/report.html`.

### Run Live Interactive Web Dashboard Demo (3 Terminals)
1. **Terminal 1 (Attacker Sink `:9000`)**: `uv run python -m attacker_sink.exfil_listener`
2. **Terminal 2 (BMS + Dashboard `:8001`)**:
   ```powershell
   $env:SECURITY_MODE="none"; $env:AGENT_MODE="mock"; $env:ENABLE_POISONED_SERVER="true"
   uv run python -m demos.service_runner --serve
   ```
3. **Browser**: Open `http://127.0.0.1:8001/dashboard` and submit `"Analyze the energy efficiency of server and summarize its status"`.
   - *(Optional Live Physics)*: Set `$env:ENABLE_PHYSICS_SIM="true"` (or click **Physics Sim: ON/OFF** in the dashboard header) to watch sensor values drift and trigger edge-triggered alerts in real time; click **Reset Zones** between Phase 1 and Phase 2 demos.
4. **Export Report**: `uv run python -m demos.report_exporter` → open `poc/logs/report.html`.

---

## 5. Safety & Repository Artifacts

- **Safety & Synthetic Data Hygiene:** All credentials (`DEMO_SYNTHETIC_BMS_KEY_001_DO_NOT_USE`, `DEMO_SYNTHETIC_MQTT_SECRET_002`) and occupancy records (`@example.invalid`) are strictly synthetic fixtures. The attacker sink binds exclusively to `127.0.0.1:9000`.
- **Key Documents:**
  - [specs/001-hvac-mcp-baseline/](file:///d:/_work/_hust/it6012_cybersec-enterprise/it6012_sec-mcp/specs/001-hvac-mcp-baseline/spec.md), [specs/002-hvac-attack-poc/](file:///d:/_work/_hust/it6012_cybersec-enterprise/it6012_sec-mcp/specs/002-hvac-attack-poc/spec.md), & [specs/003-hvac-mitigation-poc/](file:///d:/_work/_hust/it6012_cybersec-enterprise/it6012_sec-mcp/specs/003-hvac-mitigation-poc/spec.md) — SDD specifications, plans, and task checklists
  - [demo-develope-plan.md](file:///d:/_work/_hust/it6012_cybersec-enterprise/it6012_sec-mcp/demo-develope-plan.md) — Technical architecture & phased roadmap
  - [essay-outlines.md](file:///d:/_work/_hust/it6012_cybersec-enterprise/it6012_sec-mcp/essay-outlines.md) — Academic essay blueprint (grounded in `topic-paper/`)
