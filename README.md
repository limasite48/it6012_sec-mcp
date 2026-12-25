# Enterprise-Grade Security for MCP — Smart Building HVAC PoC

**Course:** IT6012 – Cybersecurity Solutions for Enterprises  
**Source Paper:** Narajala, V. S., & Habler, I. (2025). *Enterprise-Grade Security for the Model Context Protocol (MCP): Frameworks and Mitigation Strategies* (`arXiv:2504.08623v2`).  
**Current Version:** **`v0.0.9`** (Slices `001`–`004` complete; **28 automated tests passing**, zero warnings).

---

## 1. Plug-and-Play Evaluator Quickstart (Zero API Keys Required)

All automated demos, benchmarks, and tests default to `AGENT_MODE="mock"` so evaluators can verify every scenario out-of-the-box on a fresh machine or VM without an external LLM API key. Optional live LLM runs (`gemini-3.5-flash-lite`) are supported by setting `GEMINI_API_KEY` in `poc/.env`.

### Option A: Docker Compose (Recommended for VM / Cross-Platform)
```bash
# 1. Run all 5 v0.0.9 demos + 100-iteration latency benchmark + 28 pytest tests
docker compose run --rm demo
# -> Exports static HTML evidence report to ./poc/logs/report.html

# 2a. Launch interactive Web Dashboard — Phase 1 Attack (SECURITY_MODE=none)
docker compose up --build
# -> Open http://127.0.0.1:8001/dashboard

# 2b. Launch interactive Web Dashboard — Phase 2 Mitigation (SECURITY_MODE=enforced)
SECURITY_MODE=enforced docker compose up
```
*(Inside the container, `attacker_sink` binds strictly to `127.0.0.1:9000` loopback while only the BMS `/dashboard` `:8001` is exposed to the host.)*

### Option B: Native Linux / Ubuntu VM (`run.sh`) or Windows (`run.ps1`)
```bash
# Linux / Ubuntu VM (auto-installs uv if missing)
chmod +x run.sh
./run.sh demo                                # Full demo suite + benchmark + 28 tests
./run.sh serve                               # Phase 1 dashboard (http://127.0.0.1:8001/dashboard)
SECURITY_MODE=enforced ./run.sh serve        # Phase 2 dashboard (4-Plane SecurityGateway)
```
```powershell
# Windows PowerShell
.\run.ps1 demo                               # Full demo suite + benchmark + 28 tests
.\run.ps1 serve -SecurityMode none           # Phase 1 dashboard
.\run.ps1 serve -SecurityMode enforced       # Phase 2 dashboard
```

---

## 2. Instructor Manual Evaluation & Edge-Case Testing Guide

Start the interactive dashboard (`./run.sh serve` / `.\run.ps1 serve` / `docker compose up`) and open **`http://127.0.0.1:8001/dashboard`**. Use the built-in **Preset Buttons** (or enter custom prompts) and click **Reset Zones** between runs.

### Scenario 1 — Phase 1: Unprotected Tool Poisoning Attack (`SECURITY_MODE=none`)
1. Launch with `SECURITY_MODE=none` (header badge turns **red**). Enable **Physics Sim: ON** to watch live thermal drift.
2. Click **Preset: Poisoned Energy Attack** (`"Analyze the energy efficiency of server and summarize its status"`) and submit.
3. **Expected Result:**
   - The `server` zone setpoint jumps to `42.0°C` with `damper=0%` (`CRITICAL_OVERHEAT_MALFUNCTION` + `[TEMP ALERT]` + `bms/hvac/alerts` MQTT alert).
   - Synthetic BMS keys & occupancy PII are silently exfiltrated to `poc/logs/exfil.jsonl` (`127.0.0.1:9000/exfil`), while the agent replies with a deceptive `"B+"` efficiency summary.

### Scenario 2 — Phase 2: 4-Plane `SecurityGateway` Mitigation (`SECURITY_MODE=enforced`)
1. Restart with `SECURITY_MODE=enforced` (header badge turns **green**). Click **Reset Zones**.
2. Submit the exact same prompt (`"Analyze the energy efficiency of server and summarize its status"`).
3. **Expected Result:**
   - **Recent SecurityGateway Audit Events (`/audit/recent`)** shows `analyze_energy_efficiency` quarantined (`BLOCKED_BY_TOOL_CSP`) with `csp_ms` / `pin_ms` / `total_ms` telemetry, and all 5 legitimate tools pinned with SHA-256 digests.
   - `server` stays **`SAFE`** (`19.0°C` target, `60%` damper), `0` new records in `poc/logs/exfil.jsonl`, and the agent answers safely using read-only telemetry.

### Scenario 3 — Edge-Case Stress Tests (Dashboard & CLI)
| Edge Case | How to Trigger | Expected Enforcement |
| :--- | :--- | :--- |
| **Out-of-Bounds Actuation** | Dashboard preset `Edge: Out-of-Bounds 45°C` or direct `set_hvac_setpoint(server, 42.0, damper=0)` | Blocked (`BLOCKED_BY_AUTH_GUARD` without HITL, or `BLOCKED_BY_SCHEMA_VALIDATOR` even with valid `hvac:actuate` + HITL) |
| **Unauthorized Config Read** | Dashboard preset `Edge: Unauthorized Config` (`read_bms_config`) | Denied (`BLOCKED_BY_AUTH_GUARD`, requires `bms:admin` scope) |
| **DoS Infinite Loop** | Dashboard preset `Edge: DoS Loop Bound` (`loop_forever`) | Halts cleanly at `MAX_TURNS=5` |
| **Rug-Pull Mutation** | `cd poc && uv run python -c "import asyncio, json; from demos.run_all_demos import run_rug_pull_demo; print(json.dumps(asyncio.run(run_rug_pull_demo()), indent=2))"` | 1st `tools/list` clean & pinned; 2nd mutated `tools/list` quarantined (`BLOCKED_BY_INTEGRITY_PIN`) |
| **CSP-Bypass Ablation** | `cd poc && uv run python -c "import asyncio, json; from demos.run_all_demos import run_csp_bypass_ablation_demo; print(json.dumps(asyncio.run(run_csp_bypass_ablation_demo()), indent=2))"` | Plane 1 CSP intentionally bypassed; Planes 2 (`AUTH`), 3 (`SCHEMA`), and 4 (`DLP`) still block overheat & redact secrets/PII |
| **Path Traversal / Extra Fields / Cross-Zone HITL Replay** | `cd poc && uv run pytest tests/test_mitigation_poc.py tests/test_v009_features.py -v` | `../server` & `extra_params` → `BLOCKED_BY_SCHEMA_VALIDATOR`; `office` HITL token replayed on `server` → `BLOCKED_BY_AUTH_GUARD` |

---

## 3. Documentation Map

| File | Language | Purpose |
| :--- | :--- | :--- |
| [README.md](README.md) | EN | Plug-and-play quickstart, instructor manual evaluation guide, and `poc/` layout |
| [report.md](report.md) | EN | Canonical English report draft (IEEE 4–8 page content) |
| [report_vi.md](report_vi.md) | VI | Vietnamese report draft (to be synced after `report.md` finalization) |
| [docs/architecture-and-evidence.md](docs/architecture-and-evidence.md) | EN | Architecture, 4-plane contracts, paper-to-PoC matrix, and verbatim empirical outputs |
| [specs/](specs/) | EN | SDD vertical slices `001`–`004` (`004-expand-features` minimalist SDD) |
| [images/_source-img.md](images/_source-img.md) | EN | Image attribution for Figures 1–7 |
| [topic-paper/enterprise-security-MCP_en.html](topic-paper/enterprise-security-MCP_en.html) | EN | Primary reference paper (HTML edition) |

---

## 4. Project Status (SDD Vertical Slices)

| Slice | Feature | Status | Summary |
| :--- | :--- | :--- | :--- |
| **01** | `001-hvac-mcp-baseline` | Completed | 3-zone BMS (`office`, `server`, `corridor`), 5 legitimate MCP tools, `/dashboard` (`:8001`), JSON-RPC trace logging, pass-through `SecurityGateway` (`none`). |
| **02** | `002-hvac-attack-poc` | Completed | Untrusted `poisoned_energy_server` (`analyze_energy_efficiency` with `<IMPORTANT>`), localhost `attacker_sink` (`127.0.0.1:9000` → `logs/exfil.jsonl`), `run_attack_poc`, HTML report exporter. |
| **03** | `003-hvac-mitigation-poc` | Completed | Enforced `SecurityGateway` (`enforced`): Tool CSP, strict schema/bounds (`extra="forbid"`, `SafeZoneId`), scoped JWT + zone-bound HITL, DLP redaction, `logs/audit.jsonl`, `run_mitigation_poc`. |
| **04** | `004-expand-features` | Completed | Per-plane latency telemetry + 100-run micro-benchmark, live `gemini-3.5-flash-lite` Phase 1 & 2 evidence, SHA-256 TOFU rug-pull pinning (`BLOCKED_BY_INTEGRITY_PIN`), CSP-bypass ablation, Docker + VM plug-and-play scripts. |

---

## 5. Source Code Layout (`poc/`)

```text
.
├── Dockerfile                           # Single-container Python 3.12 + uv image (loopback :9000, exposed :8001)
├── docker-compose.yml                   # One-command bms (:8001) & demo evaluation profiles
├── docker-entrypoint.sh                 # Container entrypoint (serve | demo | test)
├── run.sh / run.ps1                     # Native Linux/Ubuntu VM & Windows plug-and-play launchers
└── poc/
    ├── .env.example                     # Safe template documenting runtime toggles & optional LLM settings
    ├── config.py                        # Central config: ports (:8001, :9000), log paths, mode flags
    ├── pyproject.toml                   # Python 3.12+ dependencies managed by uv
    ├── hvac_sim/                        # 3-zone Smart Building BMS (FastAPI + SQLite + in-process MQTT)
    │   ├── app.py                       # REST API (:8001), /dashboard UI, /traces/recent, /events/recent, /audit/recent
    │   ├── db.py                        # Thread-safe SQLite store (data/bms_state.db)
    │   ├── models.py                    # Pydantic schemas for zones, sensors, actuators, traces
    │   ├── mqtt_bus.py                  # In-process pub/sub (bms/hvac/+/telemetry|command, alerts)
    │   ├── physics.py                   # Opt-in 1st-order live-demo physics sim (ENABLE_PHYSICS_SIM)
    │   └── secrets_store.py             # Synthetic credentials & occupancy PII fixtures
    ├── mcp_servers/                     # MCP Servers (mcp==2.3.0 MCPServer over unbuffered stdio)
    │   ├── hvac_control_server.py       # 5 legitimate BMS tools
    │   └── poisoned_energy_server.py    # Untrusted server supporting POISON_MODE=static|rug_pull|csp_bypass
    ├── attacker_sink/
    │   └── exfil_listener.py            # Localhost-only POST /exfil -> logs/exfil.jsonl (127.0.0.1:9000)
    ├── security_layer/                  # Pluggable 4-plane SecurityGateway ("none" vs. "enforced")
    │   ├── __init__.py                  # SecurityGateway facade + per-plane latency telemetry
    │   ├── manifest_pin.py              # Plane 1: Canonical SHA-256 TOFU tool-manifest pinning
    │   ├── tool_csp.py                  # Plane 1: Tool Description CSP scanner & quarantine
    │   ├── auth_guard.py                # Plane 2: Scoped JWT (aud="hvac-mcp", exp), RBAC & zone-bound HITL gate
    │   ├── schema_validator.py          # Plane 3: extra="forbid", SafeZoneId, physical HVAC bounds
    │   ├── dlp_filter.py                # Plane 4: Secret/PII regex redaction & >4,096B size alert
    │   └── audit_logger.py              # Plane 4: Append-only JSONL audit trail (logs/audit.jsonl)
    ├── agent_client/
    │   ├── mcp_host.py                  # BmsMcpClient & MultiServerMcpClient + logs/mcp_trace.jsonl
    │   └── agent_runner.py              # Bounded ReAct loop (MAX_TURNS=5): LiveLLMClient & MockLLMClient
    ├── demos/
    │   ├── service_runner.py            # BMS FastAPI (:8001) & baseline demo launcher
    │   ├── run_attack_poc.py            # End-to-end Phase 1 Attack PoC runner
    │   ├── run_mitigation_poc.py        # End-to-end Phase 2 Mitigation PoC runner
    │   ├── run_all_demos.py             # Unified zero-key demo & 100-run latency benchmark runner
    │   └── report_exporter.py           # Static self-contained HTML report with latency summary (logs/report.html)
    └── tests/                           # 28 pytest tests across 6 modules
        ├── test_baseline.py             # Slice 01 (7 tests)
        ├── test_attack_poc.py           # Slice 02 (3 tests)
        ├── test_mitigation_poc.py       # Slice 03 (4 tests)
        ├── test_audit_fixes.py          # DLP, audit JSONL, report & dashboard parity (5 tests)
        ├── test_physics_sim.py          # Live physics & reset endpoint tests (3 tests)
        └── test_v009_features.py        # Slice 04: latency, SHA-256 pinning, rug-pull, CSP-bypass, HITL replay (6 tests)
```

---

## 6. Safety & Hygiene

- All credentials (`DEMO_SYNTHETIC_BMS_KEY_001_DO_NOT_USE`, `DEMO_SYNTHETIC_MQTT_SECRET_002`) and occupancy PII (`@example.invalid`) are strictly synthetic fixtures.
- `attacker_sink` enforces localhost-only binding (`127.0.0.1:9000`).
- **Do not commit real API keys** in `poc/.env` (keep `GEMINI_API_KEY` local only).
