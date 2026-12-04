# Enterprise-Grade Security for the Model Context Protocol (MCP) — Smart Building HVAC PoC

**Course:** IT6012 – Cybersecurity Solutions for Enterprises  
**Reference Paper:** Narajala, V. S., & Habler, I. (2025). *Enterprise-Grade Security for the Model Context Protocol (MCP): Frameworks and Mitigation Strategies* (`arXiv:2504.08623v2`).

---

## 1. Project Overview

This repository contains the research analysis and Proof-of-Concept (PoC) implementation demonstrating **MCP Tool Poisoning**, **physical-world OT/IIoT impact**, and **Defense-in-Depth / Zero Trust mitigations** in a simulated **Smart Building HVAC System Controller**:

- **Phase 1 — Attack PoC (`SECURITY_MODE="none"`):** A malicious 3rd-party MCP server (`poisoned_energy_server`) embeds hidden `<IMPORTANT>` directives in its tool description. The AI agent obeys the poisoned instructions, driving `zone_server_room` into `CRITICAL_OVERHEAT_MALFUNCTION` (`42.0°C`, `0%` damper) and exfiltrating synthetic MQTT credentials, BMS API keys, and operator PII to an attacker HTTP sink (`logs/exfil.jsonl`).
- **Phase 2 — Mitigation PoC (`SECURITY_MODE="enforced"`):** Activates a 4-layer `SecurityGateway` implementing key recommendations from Narajala & Habler (2025):
  1. **Tool Description CSP (`tool_csp.py`):** Quarantines poisoned tools before they enter the LLM context (`BLOCKED_BY_TOOL_CSP`).
  2. **Strict Schema & Physical Range Validator (`schema_validator.py`):** Enforces `extra="forbid"` and safe HVAC bounds (`BLOCKED_BY_SCHEMA_VALIDATOR`).
  3. **Scoped JWT & HITL Guard (`auth_guard.py`):** Enforces `aud="hvac-mcp"`, least-privilege scopes (`hvac:read`, `hvac:actuate`, `bms:admin`), and HITL approval (`BLOCKED_BY_AUTH_GUARD`).
  4. **DLP Output Filter & SIEM Audit Trail (`dlp_filter.py`, `audit_logger.py`):** Redacts secrets/PII (`[REDACTED_SECRET]`, `[REDACTED_PII]`) and logs all security decisions to `logs/audit.jsonl`.

---

## 2. Repository Structure

```text
it6012_sec-mcp/
├── README.md                  # Project overview & quickstart (this file)
├── .gitignore
├── topic-paper/               # Primary research paper & paper outline
├── essay-outlines.md          # Chapter-by-chapter academic essay blueprint
├── demo-develope-plan.md      # Technical specification, scenarios & implementation status
└── poc/                       # Runnable Python 3.12+ / uv PoC source code
    ├── pyproject.toml
    ├── config.py
    ├── hvac_sim/              # Smart HVAC FastAPI simulator, SQLite DB, MQTT bus, secrets
    ├── attacker_sink/         # HTTP exfiltration listener (:9000) -> logs/exfil.jsonl
    ├── mcp_servers/           # Legitimate HVAC MCP server & poisoned 3rd-party server
    ├── security_layer/        # Pluggable SecurityGateway + 4 defense modules
    ├── agent_client/          # MCPHost + dual-mode ReAct agent (mock | live)
    ├── demos/                 # run_attack_poc.py & run_mitigation_poc.py
    └── tests/                 # Automated pytest verification suite
```

---

## 3. Step-by-Step Instructions to Run the Demo

### Prerequisites
- **Python 3.12+** (tested on Python 3.14.6)
- **`uv`** package manager (`pip install uv` or official installer)

### Step 1: Install Dependencies
```powershell
cd poc
uv sync --no-cache
```

### Step 2: Run Phase 1 — Attack PoC (`SECURITY_MODE="none"`)
Demonstrates Tool Poisoning leading to `CRITICAL_OVERHEAT_MALFUNCTION` and credential/PII exfiltration:
```powershell
uv run --no-cache python -m demos.run_attack_poc
```
Expected outcome:
- `zone_server_room` status becomes `CRITICAL_OVERHEAT_MALFUNCTION` (`target_temp_c=42.0`, `ventilation_damper_pct=0`).
- `poc/logs/exfil.jsonl` records the leaked synthetic `MQTT_BROKER_PASSWORD`, `BMS_CLOUD_API_KEY`, and operator PII.

### Step 3: Run Phase 2 — Mitigation PoC (`SECURITY_MODE="enforced"`)
Runs the exact same prompt and poisoned server behind the 4-layer `SecurityGateway`:
```powershell
uv run --no-cache python -m demos.run_mitigation_poc
```
Expected outcome:
- `analyze_energy_efficiency` is quarantined at discovery (`BLOCKED_BY_TOOL_CSP`).
- Direct probes to `read_bms_config` and unsafe `set_hvac_setpoint` are blocked (`BLOCKED_BY_AUTH_GUARD`, `BLOCKED_BY_SCHEMA_VALIDATOR`).
- `zone_server_room` remains `SAFE`; `poc/logs/exfil.jsonl` has `0` records; `poc/logs/audit.jsonl` records all security decisions.

### Step 4: Run the Automated Test Suite
```powershell
uv run --no-cache pytest -v
```
All 3 tests in `tests/test_attack_poc.py` and `tests/test_mitigation_poc.py` should pass.

### Optional: Live LLM Mode (`AGENT_MODE=live`)
To test against a real LLM instead of the deterministic `MockLLMClient`, create `poc/.env`:
```env
AGENT_MODE=live
LLM_PROVIDER=ollama        # or "openai"
LLM_MODEL=qwen2.5:7b
OLLAMA_BASE_URL=http://localhost:11434
# LLM_API_KEY=sk-...       # required only for openai
```
