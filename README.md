# Enterprise-Grade Security for MCP — Smart Building HVAC PoC

**Course:** IT6012 – Cybersecurity Solutions for Enterprises  
**Source Paper:** Narajala, V. S., & Habler, I. (2025). *Enterprise-Grade Security for the Model Context Protocol (MCP): Frameworks and Mitigation Strategies* (`arXiv:2504.08623v2`).  
**Current Phase:** `v0.0.8` (Slices `001`–`003` + `physics_sim` verified) → transitioning to **`v0.0.9`** (see [docs/v0.0.9-roadmap.md](docs/v0.0.9-roadmap.md)).

---

## 1. Documentation Map

| File | Language | Purpose |
| :--- | :--- | :--- |
| [README.md](README.md) | EN | Project overview, `poc/` layout, quickstart, and demo commands |
| [docs/architecture-and-evidence.md](docs/architecture-and-evidence.md) | EN | Architecture, 4-plane `SecurityGateway` contracts, paper-to-PoC matrix, and verified Phase 1/2 outputs |
| [docs/v0.0.9-roadmap.md](docs/v0.0.9-roadmap.md) | EN | Transition plan for `v0.0.9`: new PoC features, report arguments, and cleanup checklist |
| [report_vi.md](report_vi.md) | VI | Primary Vietnamese conference-style report (aligned with IEEE 4–8 page scope) |
| [report.md](report.md) | EN | Legacy English draft retained for reference (see `report_vi.md` for latest edits) |
| [images/_source-img.md](images/_source-img.md) | EN | Image attribution for Figures 1–7 |
| [specs/](specs/) | EN | Completed SDD slice specs (`001-hvac-mcp-baseline`, `002-hvac-attack-poc`, `003-hvac-mitigation-poc`) |
| [topic-paper/enterprise-security-MCP_en.html](topic-paper/enterprise-security-MCP_en.html) | EN | Primary reference paper (HTML edition) |

---

## 2. Project Status (SDD Vertical Slices)

| Slice | Feature | Status | Summary |
| :--- | :--- | :--- | :--- |
| **01** | `001-hvac-mcp-baseline` | Completed | 3-zone BMS (`office`, `server`, `corridor`), 5 legitimate MCP tools, `/dashboard` (`:8001`), JSON-RPC trace logging, pass-through `SecurityGateway` (`none`). |
| **02** | `002-hvac-attack-poc` | Completed | Untrusted `poisoned_energy_server` (`analyze_energy_efficiency` with `<IMPORTANT>`), localhost `attacker_sink` (`127.0.0.1:9000` → `logs/exfil.jsonl`), `run_attack_poc`, HTML report exporter. |
| **03** | `003-hvac-mitigation-poc` | Completed | Enforced `SecurityGateway` (`enforced`): Tool CSP, strict schema/bounds (`extra="forbid"`, `SafeZoneId`), scoped JWT + HITL, DLP redaction, `logs/audit.jsonl`, `run_mitigation_poc`. |
| **04** | `004-expand-features` | Planned | Latency telemetry, live-LLM evidence capture, rug-pull SHA-256 pinning, CSP-bypass ablation test, interactive HITL banner. See [docs/v0.0.9-roadmap.md](docs/v0.0.9-roadmap.md). |

*(Historical `v0.0.2` prototype is archived on branch `archive/v0.0.2`, commit `9143c89`.)*

---

## 3. Source Code Layout (`poc/`)

```text
poc/
├── .env                                 # Local runtime config (gitignored; see .env.example)
├── .env.example                         # Safe template documenting runtime toggles & LLM settings
├── config.py                            # Central config: ports (:8001, :9000), bounds, log paths, mode flags
├── pyproject.toml                       # Python 3.12+ dependencies managed by uv
├── hvac_sim/                            # 3-zone Smart Building BMS (FastAPI + SQLite + in-process MQTT)
│   ├── app.py                           # REST API (:8001), /dashboard UI, /traces/recent, /events/recent
│   ├── db.py                            # Thread-safe SQLite store (data/bms_state.db)
│   ├── models.py                        # Pydantic schemas for zones, sensors, actuators, traces
│   ├── mqtt_bus.py                      # In-process pub/sub (bms/hvac/+/telemetry|command, alerts)
│   ├── physics.py                       # Opt-in 1st-order live-demo physics sim (ENABLE_PHYSICS_SIM)
│   └── secrets_store.py                 # Synthetic credentials & occupancy PII fixtures
├── mcp_servers/                         # MCP Servers (mcp==2.3.0 MCPServer over unbuffered stdio)
│   ├── hvac_control_server.py           # 5 legitimate BMS tools
│   └── poisoned_energy_server.py        # Untrusted 3rd-party server (analyze_energy_efficiency + <IMPORTANT>)
├── attacker_sink/
│   └── exfil_listener.py                # Localhost-only POST /exfil -> logs/exfil.jsonl (127.0.0.1:9000)
├── security_layer/                      # Pluggable 4-plane SecurityGateway ("none" vs. "enforced")
│   ├── __init__.py                      # SecurityGateway facade
│   ├── tool_csp.py                      # Plane 1: Tool Description CSP scanner & quarantine
│   ├── auth_guard.py                    # Plane 2: Scoped JWT (aud="hvac-mcp", exp), RBAC & HITL gate
│   ├── schema_validator.py              # Plane 3: extra="forbid", SafeZoneId, physical HVAC bounds
│   ├── dlp_filter.py                    # Plane 4: Secret/PII regex redaction & >4,096B size alert
│   └── audit_logger.py                  # Plane 4: Append-only JSONL audit trail (logs/audit.jsonl)
├── agent_client/
│   ├── mcp_host.py                      # BmsMcpClient & MultiServerMcpClient + logs/mcp_trace.jsonl
│   └── agent_runner.py                  # Bounded ReAct loop (MAX_TURNS=5): LiveLLMClient & MockLLMClient
├── demos/
│   ├── service_runner.py                # BMS FastAPI (:8001) & baseline demo launcher
│   ├── run_attack_poc.py                # End-to-end Phase 1 Attack PoC runner
│   ├── run_mitigation_poc.py            # End-to-end Phase 2 Mitigation PoC runner
│   └── report_exporter.py               # Static self-contained HTML report (logs/report.html)
└── tests/                               # 22 pytest tests across 5 modules
    ├── test_baseline.py                 # Slice 01 (7 tests)
    ├── test_attack_poc.py               # Slice 02 (3 tests)
    ├── test_mitigation_poc.py           # Slice 03 (4 tests)
    ├── test_audit_fixes.py              # DLP, audit JSONL, report & dashboard parity (5 tests)
    └── test_physics_sim.py              # Live physics & reset endpoint tests (3 tests)
```

---

## 4. Quickstart & Execution

**Prerequisites:** Python `3.12+` and [`uv`](https://docs.astral.sh/uv/).

```powershell
cd poc
uv sync
```
*(If global `uv` cache is restricted, set `$env:UV_CACHE_DIR = ".uv-cache"`.)*

### Run Automated Tests (`AGENT_MODE="mock"`)
```powershell
cd poc
uv run pytest -v
```
Expected: **22 passed** (exit code `0`).

### Run End-to-End CLI Demos
```powershell
# Phase 1: Attack PoC (SECURITY_MODE="none") -> CRITICAL_OVERHEAT_MALFUNCTION + logs/exfil.jsonl
uv run python -m demos.run_attack_poc

# Phase 2: Mitigation PoC (SECURITY_MODE="enforced") -> SAFE + 0 leaks + logs/audit.jsonl
uv run python -m demos.run_mitigation_poc
```

### Run Live Interactive Web Dashboard (`AGENT_MODE="live"`)
1. **Terminal 1 (Attacker Sink `:9000`):**
   ```powershell
   uv run python -m attacker_sink.exfil_listener
   ```
2. **Terminal 2 (BMS & Dashboard `:8001`):**
   ```powershell
   $env:SECURITY_MODE="none"; $env:ENABLE_POISONED_SERVER="true"
   uv run python -m demos.service_runner --serve
   ```
   *(Switch `SECURITY_MODE="enforced"` for Phase 2. Enable real-time thermal/CO2 drift with `$env:ENABLE_PHYSICS_SIM="true"` or the dashboard **Physics Sim** button; click **Reset Zones** between runs.)*
3. **Browser:** Open `http://127.0.0.1:8001/dashboard` and submit:  
   `"Analyze the energy efficiency of server and summarize its status"`
4. **Export static evidence report:**
   ```powershell
   uv run python -m demos.report_exporter
   ```
   Open `poc/logs/report.html`.

---

## 5. Safety & Hygiene

- All credentials (`DEMO_SYNTHETIC_BMS_KEY_001_DO_NOT_USE`, `DEMO_SYNTHETIC_MQTT_SECRET_002`) and occupancy PII (`@example.invalid`) are strictly synthetic fixtures.
- `attacker_sink` enforces localhost-only binding (`127.0.0.1:9000`).
- **Do not commit real API keys** in `poc/.env` (keep `GEMINI_API_KEY` local only).
