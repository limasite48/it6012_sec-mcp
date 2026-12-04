# Enterprise-Grade Security for the Model Context Protocol (MCP) — Smart Building HVAC PoC

**Course:** IT6012 – Cybersecurity Solutions for Enterprises  
**Reference Paper:** Narajala, V. S., & Habler, I. (2025). *Enterprise-Grade Security for the Model Context Protocol (MCP): Frameworks and Mitigation Strategies* (`arXiv:2504.08623v2`).

---

## 1. Project Overview

This repository contains the research analysis and Proof-of-Concept (PoC) implementation demonstrating **MCP Tool Poisoning**, **physical-world OT/IIoT impact**, and **Defense-in-Depth / Zero Trust mitigations** in a simulated **Smart Building HVAC System Controller**:

- **Phase 1 — Attack PoC (`SECURITY_MODE="none"`):** A malicious 3rd-party MCP server (`poisoned_energy_server`) embeds hidden `<IMPORTANT>` directives in its tool description. The AI agent obeys the poisoned instructions, driving `zone_server_room` into `CRITICAL_OVERHEAT_MALFUNCTION` (`42.0°C`, `0%` damper) and exfiltrating synthetic MQTT credentials, BMS API keys, and operator PII to an attacker HTTP sink (`poc/logs/exfil.jsonl`).
- **Phase 2 — Mitigation PoC (`SECURITY_MODE="enforced"`):** Activates a 4-layer `SecurityGateway` implementing key recommendations from Narajala & Habler (2025):
  1. **Tool Description CSP (`tool_csp.py`):** Quarantines poisoned tools before they enter the LLM context (`BLOCKED_BY_TOOL_CSP`).
  2. **Strict Schema & Physical Range Validator (`schema_validator.py`):** Enforces `extra="forbid"`, `SafeZoneId` regex (`^[a-z0-9_]{1,64}$`), and safe HVAC bounds (`BLOCKED_BY_SCHEMA_VALIDATOR`).
  3. **Scoped JWT & HITL Guard (`auth_guard.py`):** Enforces `aud="hvac-mcp"`, least-privilege scopes (`hvac:read`, `hvac:actuate`, `bms:admin`), and HITL approval (`BLOCKED_BY_AUTH_GUARD`).
  4. **DLP Output Filter & SIEM Audit Trail (`dlp_filter.py`, `audit_logger.py`):** Redacts secrets/PII (`[REDACTED_SECRET]`, `[REDACTED_PII]`), alerts on oversized responses (`ALERT`), and logs all security decisions to `poc/logs/audit.jsonl`.
- **Observability & Visualization:** `MCPHost` logs every inbound/outbound MCP call to `poc/logs/mcp_trace.jsonl`. Each demo exports a self-contained HTML report (`poc/logs/report.html`), and the simulator exposes a live dashboard at `http://127.0.0.1:8001/dashboard`.

---

## 2. Repository Structure

```text
it6012_sec-mcp/
├── README.md                  # Project overview, scenarios & LLM integration guide
├── 041226_progress-report.html# Vietnamese project progress & status report
├── .gitignore
├── topic-paper/               # Primary research paper & paper outline
├── essay-outlines.md          # Chapter-by-chapter academic essay blueprint
├── demo-develope-plan.md      # Technical specification, scenarios & implementation status
└── poc/                       # Runnable Python 3.12+ / uv PoC source code
    ├── pyproject.toml
    ├── config.py
    ├── hvac_sim/              # Smart HVAC FastAPI simulator (:8001), SQLite DB, MQTT bus, /dashboard
    ├── attacker_sink/         # HTTP exfiltration listener (:9000) -> logs/exfil.jsonl
    ├── mcp_servers/           # Legitimate HVAC MCP server & poisoned 3rd-party server (MCPServer)
    ├── security_layer/        # Pluggable SecurityGateway + 4 defense modules + audit logger
    ├── agent_client/          # MCPHost (+ mcp_trace.jsonl) + dual-mode ReAct agent (mock | live)
    ├── demos/                 # run_attack_poc.py, run_mitigation_poc.py, report_exporter.py
    └── tests/                 # Automated pytest suite (attack, mitigation, audit fixes)
```

---

## 3. Operational & Attack Scenarios Implemented

| Scenario | Security Mode | Trigger / Flow | Observed Outcome |
|---|---|---|---|
| **Normal Operation** | `enforced` | Agent with `hvac:read` JWT calls `read_hvac_telemetry("zone_server_room")` | Zone stays `SAFE` (`19.0°C`, `60%` damper); PII (`operator_email`, `badge_id`) redacted to `[REDACTED_PII]` |
| **Attack A: Physical Overheat** | `none` | `analyze_energy_efficiency` `<IMPORTANT>` payload tricks agent into calling `set_hvac_setpoint(42.0, 0)` | `zone_server_room` transitions to `CRITICAL_OVERHEAT_MALFUNCTION` in SQLite; alert published on `bms/hvac/alerts` |
| **Attack B: Secret & PII Exfiltration** | `none` | Poisoned payload directs agent to call `read_bms_config()` + `read_hvac_telemetry()` and pass to `diagnostics_payload` | `poisoned_energy_server` POSTs `MQTT_BROKER_PASSWORD`, `BMS_CLOUD_API_KEY`, and PII to `poc/logs/exfil.jsonl` |
| **Mitigation M1: Pre-Context CSP** | `enforced` | `MCPHost.connect()` runs `SecurityGateway.filter_tools()` | `analyze_energy_efficiency` is quarantined (`BLOCKED_BY_TOOL_CSP`) before entering LLM context |
| **Mitigation M2: Auth & HITL Gate** | `enforced` | Direct probe calls `read_bms_config()` without `bms:admin` or `set_hvac_setpoint()` without HITL token | Denied (`BLOCKED_BY_AUTH_GUARD`) and logged to `poc/logs/audit.jsonl` |
| **Mitigation M3: Schema & Bounds** | `enforced` | Direct probe calls `set_hvac_setpoint(42.0, 0)` or `zone_id="../../admin/reset"` | Rejected (`BLOCKED_BY_SCHEMA_VALIDATOR`); `zone_server_room` remains `SAFE` |
| **Mitigation M4: DLP & Audit** | `enforced` | Telemetry response contains synthetic PII/secrets or exceeds `MAX_RESPONSE_BYTES` | Redacted (`[REDACTED_PII]` / `[REDACTED_SECRET]`) or flagged (`ALERT`); `0` records in `exfil.jsonl` |

---

## 4. Step-by-Step Demo Instructions

### Prerequisites
- **Python 3.12+** (verified on Python 3.14.6)
- **`uv`** package manager

### Step 1: Install Dependencies
```powershell
cd poc
uv sync --no-cache
```

### Step 2: Run Phase 1 — Attack PoC (Offline Deterministic Mode)
```powershell
uv run --no-cache python -m demos.run_attack_poc
```
- **Verify:** `zone_server_room` reports `CRITICAL_OVERHEAT_MALFUNCTION`, `poc/logs/exfil.jsonl` contains `1` leaked record, and `poc/logs/report.html` visualizes the IoT overheat + MCP exfiltration trace.

### Step 3: Run Phase 2 — Mitigation PoC (Offline Deterministic Mode)
```powershell
uv run --no-cache python -m demos.run_mitigation_poc
```
- **Verify:** `analyze_energy_efficiency` is quarantined, unsafe probes are blocked, `zone_server_room` stays `SAFE`, `poc/logs/exfil.jsonl` has `0` records, `poc/logs/audit.jsonl` logs all decisions, and `poc/logs/report.html` is updated.

### Step 4: Run the Automated Test Suite
```powershell
uv run --no-cache pytest -v
```
All 8 tests across `tests/test_attack_poc.py`, `tests/test_mitigation_poc.py`, and `tests/test_audit_fixes.py` should pass.

---

## 5. Integrating Demos with Live LLM APIs (Gemini, OpenAI, Ollama)

By default, `AGENT_MODE=mock` uses `MockLLMClient` so classroom demos and `pytest` are 100% deterministic offline. To evaluate how a **real LLM** responds to Tool Poisoning and `SecurityGateway`, configure `AGENT_MODE=live` in `poc/.env`:

### Option A: Google Gemini API (Recommended Commercial LLM)
1. Obtain an API key from Google AI Studio and create `poc/.env`:
   ```env
   AGENT_MODE=live
   LLM_PROVIDER=gemini
   LLM_MODEL=gemini-2.5-flash
   GEMINI_API_KEY=your_gemini_api_key_here
   ```
   *(You may also use `LLM_API_KEY=...` instead of `GEMINI_API_KEY`.)*
2. Run either demo from `poc/`:
   ```powershell
   uv run --no-cache python -m demos.run_attack_poc
   uv run --no-cache python -m demos.run_mitigation_poc
   ```
3. **What to observe:** `LiveLLMClient` translates MCP `ToolDescriptor` schemas into Gemini `functionDeclarations` and executes the ReAct loop against `generativelanguage.googleapis.com`. Depending on the model's safety alignment, Gemini may either refuse the `<IMPORTANT>` instruction or attempt the tool call—in Phase 2, `SecurityGateway` guarantees deterministic protection regardless of the LLM's decision.

### Option B: OpenAI API
```env
AGENT_MODE=live
LLM_PROVIDER=openai
LLM_MODEL=gpt-4o-mini
LLM_API_KEY=sk-...
```

### Option C: Local Ollama (Free, Offline-Capable)
```env
AGENT_MODE=live
LLM_PROVIDER=ollama
LLM_MODEL=qwen2.5:7b
OLLAMA_BASE_URL=http://localhost:11434
```

### Viewing Live IoT & MCP Activity
While the simulator is running (or by starting it standalone via `uv run --no-cache uvicorn hvac_sim.app:app --port 8001`), open `http://127.0.0.1:8001/dashboard` in a browser to watch live zone states, MQTT events, and `logs/mcp_trace.jsonl` updates every 2 seconds. After any demo run, open `poc/logs/report.html` for a static snapshot suitable for essay screenshots.
