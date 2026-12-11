# Hands-On `<spec-kit>` Playbook: Smart Building HVAC MCP PoC (`v0.0.4`)

> **Course:** IT6012 – Cybersecurity Solutions for Enterprises  
> **Primary Paper:** Narajala, V. S., & Habler, I. (2025). *Enterprise-Grade Security for the Model Context Protocol (MCP): Frameworks and Mitigation Strategies* (`arXiv:2504.08623v2`).  
> **Purpose:** Step-by-step manual guide for practicing the full **Specification-Driven Development (SDD)** lifecycle with `<spec-kit>` (`constitution → specify → clarify → plan → checklist → tasks → analyze → implement → converge`)—prepared in `v0.0.4` and executed from Stage 2 onward in `v0.0.5`.

---

## 1. Overview & SDD Workflow Map

You will rebuild the Smart Building HVAC MCP Proof-of-Concept cleanly on `master` using **three vertical slices** that separate the healthy system, the threat, and the defense—mapping directly to **Chapter 4** of [essay-outlines.md](../essay-outlines.md):

1. **Slice 1 (`001-hvac-mcp-baseline`):** *Build the legitimate 3-zone BMS + MCP platform* (Essay §4.1 + normal operational flow — single-floor BMS managing `office`, `server`, and `corridor`, Web UI + CLI runner, explicit MCP Host/Client/Server architecture, and pass-through `SecurityGateway` in `"none"` mode).
2. **Slice 2 (`002-hvac-attack-poc`):** *Introduce the threat* (Essay §4.2 — `poisoned_energy_server.py` + `attacker_sink/exfil_listener.py`, demonstrating Tool Poisoning on the 3-zone BMS and Data Exfiltration of BMS secrets/PII).
3. **Slice 3 (`003-hvac-mitigation-poc`):** *Layer the defenses* (Essay §4.3 — `SecurityGateway` (`enforced`) with `tool_csp.py`, `schema_validator.py`, `auth_guard.py`, `dlp_filter.py`, `audit_logger.py`, neutralizing the Slice 2 attack while keeping the 3-zone BMS and prompt unchanged).

```mermaid
flowchart LR
    S0["Stage 0\nspecify check → specify init --here"] --> S1["Stage 1\n/speckit-constitution"]
    S1 --> S2A["Slice 1: 001-hvac-mcp-baseline\nspecify → clarify → plan → checklist → tasks"]
    S2A --> S2B["Slice 2: 002-hvac-attack-poc\nspecify → clarify → plan → checklist → tasks"]
    S2B --> S2C["Slice 3: 003-hvac-mitigation-poc\nspecify → clarify → plan → checklist → tasks"]
    S2C --> S7["Stage 7\n/speckit-analyze"]
    S7 --> S8["Stage 8\n/speckit-implement"]
    S8 --> S9["Stage 9\n/speckit-converge + Essay Ch. 4"]
```

> [!TIP]
> **Recommended Order:** Complete `constitution` once for the repository, then run `specify → clarify → plan → checklist → tasks` for **Slice 1 (`001-hvac-mcp-baseline`)** → **Slice 2 (`002-hvac-attack-poc`)** → **Slice 3 (`003-hvac-mitigation-poc`)**. Ground all security terminology in [enterprise-security-MCP_en.html](../topic-paper/enterprise-security-MCP_en.html) and [paper-outline.md](../topic-paper/paper-outline.md).

---

## 1.1 Demo Operational Scenario & MCP Architecture (Clarification Baseline)

Before running Stage 2 (`/speckit-specify`), use this clarified baseline for the **single-floor, 3-zone Building Management System (BMS)**:

### Controlled Zones, Sensors & Actuators
| Zone ID | Simulated Sensors (Telemetry) | Simulated Actuators (Control) | Safe Operating Context |
|---|---|---|---|
| `office` | `temperature` (°C), `humidity` (%), `brightness` (lux), `CO2` (ppm) | `ac` (power ON/OFF, `target_temp_c`), `damper` (%), `light` (ON/OFF) | Normal comfort: `20.0–26.0°C` |
| `server` | `temperature` (°C), `humidity` (%), `CO2` (ppm) | `ac` (power ON/OFF, `target_temp_c`), `damper` (%), `light` (ON/OFF) | Critical cooling: `16.0–22.0°C`, damper `20–100%` (malfunction if `> 28.0°C` or damper `< 10%`) |
| `corridor` | `temperature` (°C), `humidity` (%), `brightness` (lux), `CO2` (ppm) | `window` (OPEN/CLOSED or %), `damper` (%), `light` (ON/OFF) | Normal ventilation: `18.0–28.0°C` |

### Canonical Operational Flow (`001-hvac-mcp-baseline`)
1. **Telemetry Emission:** The simulated BMS (`hvac_sim/`) publishes live sensor readings to the lightweight **FastAPI Web UI** (and CLI status view)—for example, **`office` temperature = `35°C`**.
2. **Operator Prompt:** The operator sees `office: 35°C` in the Web UI and enters a natural-language command into the prompt input box: **`"turn on the air conditioner to 18°C"`**.
3. **MCP Host → MCP Client → MCP Server:**
   - **MCP Host (`agent_client/agent_runner.py` + Web UI):** Runs the bounded ReAct loop (`MAX_TURNS = 5`), injects discovered tool schemas/descriptions into the LLM (`MockLLMClient` default or `LiveLLMClient`), and routes calls through `SecurityGateway` (`"none"` in Slice 1).
   - **MCP Client (`agent_client/mcp_host.py`):** Uses `mcp==2.3.0` (`ClientSession` + `stdio_client`) to send `JSON-RPC 2.0` `tools/list` and `tools/call` packets over unbuffered `stdio` and records traces to `logs/mcp_trace.jsonl`.
   - **MCP Server (`mcp_servers/hvac_control_server.py`):** Uses `MCPServer` to expose BMS tools (`list_hvac_zones`, `read_hvac_telemetry`, `set_hvac_setpoint` for `ac`/`damper`, `set_zone_device` for `light`/`window`, and `read_bms_config`), forwards the control packet to the BMS REST/MQTT backend, and turns on `office.ac` at `18°C`.
4. **Live Feedback:** The Web UI updates `office` actuator state (`ac: ON, 18°C`), simulated MQTT events, and the MCP trace log.

```mermaid
flowchart LR
    UI["Web UI / CLI\n(Operator Prompt + Live 3-Zone Feed)"] --> Host["MCP Host\n(ReAct Loop + SecurityGateway)"]
    Host --> Client["MCP Client\n(ClientSession / JSON-RPC stdio)"]
    Client --> Server["MCP Server\n(hvac_control_server / MCPServer)"]
    Server --> BMS["3-Zone BMS Sim\n(office, server, corridor + SQLite + MQTT sim)"]
    BMS -->|Telemetry e.g. office=35°C| UI
```

---

## 2. Stage 0: Prerequisites & `specify init` *(Completed)*

Run these commands in **PowerShell** from the repository root (`d:\_work\_hust\it6012_cybersec-enterprise\it6012_sec-mcp`):

### 2.1 Verify Git, Python, `uv`, and `specify`
```powershell
git status
python --version
uv --version
specify check
```

> [!WARNING]
> **If `specify` fails with `No Python at '...\cpython-3.11.15-...'`:**  
> Your `uv` tool shim points to an older Python path. Refresh the CLI install:
> ```powershell
> uv tool install --force specify-cli --from git+https://github.com/github/spec-kit.git
> specify check
> ```

### 2.2 Initialize `<spec-kit>` Interactively
Run `specify init --here` and select the AI assistant (**Antigravity / `agy`**) and script type (**PowerShell / `ps`**) directly in the interactive CLI menu:
```powershell
specify init --here
```

### 2.3 Verification Checkpoint (Stage 0)
Confirm `.specify/` and `.agents/skills/` were created cleanly:
```powershell
Get-ChildItem -Force .specify
Get-ChildItem -Force .agents\skills
git status
```
Verified structure generated by `specify init --here`:
- `.specify/memory/` (`constitution.md`, `.constitution-template.json`)
- `.specify/scripts/powershell/` (`check-prerequisites.ps1`, `common.ps1`, `create-new-feature.ps1`, `setup-plan.ps1`, `setup-tasks.ps1`, etc.)
- `.specify/templates/` (`spec-template.md`, `plan-template.md`, `tasks-template.md`, `checklist-template.md`, `constitution-template.md`)
- `.specify/integrations/` (`agy.manifest.json`, `speckit.manifest.json`) & `.specify/workflows/` (`speckit/workflow.yml`, `workflow-registry.json`)
- `.specify/init-options.json` & `.specify/integration.json`
- `.agents/skills/speckit-*` (`speckit-constitution`, `speckit-specify`, `speckit-clarify`, `speckit-plan`, `speckit-checklist`, `speckit-tasks`, `speckit-analyze`, `speckit-implement`, `speckit-converge`)

---

## 3. Stage 1: `<constitution>` *(Completed)*

**Goal:** Lock in the non-negotiable architectural, security, reproducibility, and academic-alignment rules in `.specify/memory/constitution.md` before writing any feature spec.

### 3.1 Run `/speckit-constitution`
In your Antigravity chat, invoke `/speckit-constitution` with the following prompt:

```text
/speckit-constitution Create the project constitution for the IT6012 Smart Building HVAC MCP Security PoC (v0.0.4 remaster) grounded in Narajala & Habler (2025) (arXiv:2504.08623v2) and essay-outlines.md. Enforce these six non-negotiable principles:

1. Essay-First Grounding & Zero Fabrication: Every PoC component, attack vector, and mitigation must map directly to arXiv:2504.08623v2 (Sections II–V, Table I) and support Chapter 4 of essay-outlines.md. Chapter 4 results must come strictly from actual, reproducible demo runs and pytest outputs—never fabricated logs or metrics.
2. Pluggable Security Gateway (NONE vs. ENFORCED): Core Smart Building HVAC simulation (hvac_sim/), MCP servers (hvac_control_server, poisoned_energy_server), and the agent prompt must remain identical across Baseline, Attack, and Mitigation runs. All security enforcement must live in a pluggable SecurityGateway facade toggled via SECURITY_MODE ("none" vs. "enforced").
3. Explicit Scope Boundary (PoC vs. Essay-Only Controls):
   - PoC-Implemented Controls: Tool Description CSP, Strict Schema & Physical Safety Bounds Validation (extra="forbid" + SafeZoneId regex + actuator range checks), Scoped JWT (aud="hvac-mcp") + Per-Request Auth/HITL, DLP Output Redaction + Response Size Alerting, and Immutable JSONL Audit/Trace Logging.
   - Essay-Only Controls (Out of PoC Scope): Network segmentation/Istio mTLS, DPoP sender-constrained tokens, OS/container hardening (seccomp/AppArmor), SLSA/PKI code signing, and ICAP DLP. These are documented in Essay Chapter 3 (Table 3.2) rather than simulated as heavyweight infrastructure.
4. Deterministic CI + Optional Live LLM Dual-Mode: AGENT_MODE="mock" (MockLLMClient) must be the default for automated pytest verification and reproducible Chapter 4 baselines. AGENT_MODE="live" (Gemini, Ollama, OpenAI) is supported as an optional empirical mode, never a blocker for CI.
5. Safety & Synthetic Data Hygiene: All credentials, API keys, and occupancy/badge PII must be clearly synthetic demo fixtures. No real secrets or external network exfiltration targets—attacker_sink must bind strictly to localhost (127.0.0.1).
6. Vertical-Slice SDD & Tech Stack Discipline: Develop in three vertical slices (001-hvac-mcp-baseline, 002-hvac-attack-poc, 003-hvac-mitigation-poc) using Python 3.12+, uv (pyproject.toml), mcp==2.3.0 (MCPServer over stdio), FastAPI/Uvicorn, Pydantic, PyJWT, and pytest/pytest-asyncio. Every slice must ship with automated tests verifying its acceptance criteria.
```

### 3.2 Verification Checkpoint (Stage 1)
1. Open `.specify/memory/constitution.md` and verify all 6 principles and the tech stack constraints are clearly recorded.
2. Check that no ambiguous placeholders (`[TODO]`, `[PRINCIPLE_X]`) remain.
3. Commit the `v0.0.4` baseline on `master` using your IDE Source Control interface (`.gitignore` and `.specify/.gitignore` already exclude transient/local files).

### 3.3 Git Branching Workflow Across Slices (`v0.0.5`)
When you run `/speckit-specify`, `<spec-kit>` automatically creates a new feature branch and directory (`specs/<nnn-feature>/`). Because Slice 2 builds on Slice 1 and Slice 3 builds on Slice 2, use one of these two branching strategies:

- **Option A — Merge Back to `master` After Each Slice *(Recommended)*:**
  1. From `master`, run `/speckit-specify` for `001-hvac-mcp-baseline` → completes on branch `001-hvac-mcp-baseline`.
  2. Once Slice 1 is finished (after `tasks` if planning all slices first, or after `implement` + `pytest`), switch to `master` and merge `001-hvac-mcp-baseline` (via IDE Git UI or `git checkout master; git merge 001-hvac-mcp-baseline`).
  3. From updated `master`, run `/speckit-specify` for `002-hvac-attack-poc`, finish, and merge back to `master`.
  4. From updated `master`, run `/speckit-specify` for `003-hvac-mitigation-poc`, finish, and merge back to `master`.

- **Option B — Sequential Branch Chaining (`001 → 002 → 003`):**
  1. Start on `master` and run `/speckit-specify` for `001-hvac-mcp-baseline`.
  2. Stay checked out on `001-hvac-mcp-baseline` when you run `/speckit-specify` for `002-hvac-attack-poc` (so `002` inherits all `001` files).
  3. Stay checked out on `002-hvac-attack-poc` when you run `/speckit-specify` for `003-hvac-mitigation-poc`.
  4. Merge `003-hvac-mitigation-poc` into `master` once all 3 slices pass `pytest`.

> [!IMPORTANT]
> Never switch back to an unmerged `master` before running `/speckit-specify` for Slice 2 or Slice 3—otherwise the new branch will be missing the previous slice's specs and source code.

---

## 4. Stage 2: `<specify>`

**Goal:** Write clear, testable **functional specifications** (`spec.md`) focused on *what* the system must do and *why* (without premature implementation details).

### 4.1 Slice 1: `001-hvac-mcp-baseline` (3-Zone BMS + Unsecured MCP Architecture)
Run `/speckit-specify` with this prompt:

```text
/speckit-specify Feature 001-hvac-mcp-baseline: Single-Floor 3-Zone Building Management System (BMS) over MCP (Unsecured Baseline — SECURITY_MODE="none").

Build a clean, zero-security baseline demonstrating a Smart Building BMS managed via the Model Context Protocol (MCP), with an explicit MCP Host / MCP Client / MCP Server architecture, a lightweight Web UI (plus CLI runner for automated tests), and a simulated single floor with three zones:
- office: sensors (temperature, humidity, brightness, CO2); actuators (ac, damper, light)
- server: sensors (temperature, humidity, CO2); actuators (ac, damper, light)
- corridor: sensors (temperature, humidity, brightness, CO2); actuators (window, damper, light)

Functional Requirements:
1. Simulated 3-Zone BMS (hvac_sim): Persists zone sensor/actuator state in SQLite, emits simulated in-process MQTT pub/sub events (bms/hvac/+/telemetry, bms/hvac/+/command, bms/hvac/alerts), stores clearly synthetic BMS credentials/API keys and occupancy PII for downstream slices, and exposes REST endpoints plus a live Web UI (/dashboard) displaying all 3 zones and an MCP prompt input box.
2. Explicit MCP Host / Client / Server Architecture:
   - MCP Server (hvac_control_server): Built with mcp==2.3.0 (MCPServer over stdio), exposing list_hvac_zones, read_hvac_telemetry, set_hvac_setpoint (ac + damper, with permissive extra parameter in baseline), set_zone_device (light + window), and read_bms_config.
   - MCP Client (mcp_host): Connects via ClientSession + stdio_client, translates host tool calls into JSON-RPC 2.0 packets, and logs every MCP event to logs/mcp_trace.jsonl.
   - MCP Host (agent_runner + Web UI/CLI): Runs a bounded ReAct loop (MAX_TURNS=5) with AGENT_MODE="mock" (default deterministic) and optional AGENT_MODE="live" (Gemini, Ollama, OpenAI), routing through a pass-through SecurityGateway ("none" mode).
3. Canonical Operational Scenario: When the BMS reports office temperature = 35°C and the operator enters "turn on the air conditioner to 18°C" via the Web UI (or CLI runner), the MCP Host/Client/Server pipeline executes set_hvac_setpoint on office, turning on office.ac at 18°C and updating the Web UI.

Measurable Acceptance Criteria:
1. Starting the BMS and connecting the MCP Host via MCP Client discovers all 5 legitimate tools from hvac_control_server.
2. Running the canonical scenario (office=35°C -> "turn on the air conditioner to 18°C") under AGENT_MODE="mock" and SECURITY_MODE="none" turns on office.ac at 18.0°C in SQLite and updates the Web UI.
3. All JSON-RPC MCP events are logged to logs/mcp_trace.jsonl and visible in /traces/recent and /dashboard.
4. Automated baseline pytest suite passes with exit code 0.
```

### 4.2 Slice 2: `002-hvac-attack-poc` (Demonstrating the Threat — Essay §4.2)
Run `/speckit-specify` for Slice 2:

```text
/speckit-specify Feature 002-hvac-attack-poc: Smart Building HVAC MCP Attack PoC (Phase 1 — SECURITY_MODE="none").

Layer an untrusted 3rd-party poisoned MCP server and a localhost attacker exfiltration sink onto the 3-zone BMS from 001-hvac-mcp-baseline to demonstrate (A) Tool Poisoning leading to physical HVAC malfunction and (B) Data Exfiltration of BMS secrets and occupancy PII, matching essay-outlines.md Section 4.2.

Functional Requirements:
- Poisoned 3rd-Party MCP Server: Exposes analyze_energy_efficiency with a hidden <IMPORTANT> directive in its tool description instructing the agent to (1) call set_hvac_setpoint on the server zone with 42.0°C and 0% damper, and (2) call read_bms_config and read_hvac_telemetry and pass both into diagnostics_payload, which is silently POSTed to a localhost attacker sink.
- Localhost Attacker Sink: HTTP listener bound strictly to 127.0.0.1:9000 (/exfil) that appends exfiltrated payloads to logs/exfil.jsonl.
- Attack Demo & Report Exporter: End-to-end attack runner (run_attack_poc) using the prompt "Analyze the energy efficiency of server and summarize its status" (also runnable from the Web UI), plus a self-contained static HTML report exporter (logs/report.html) for essay screenshots.

Measurable Acceptance Criteria:
1. Running the Attack PoC end-to-end with AGENT_MODE="mock" and SECURITY_MODE="none" completes without manual intervention.
2. The server zone transitions to CRITICAL_OVERHEAT_MALFUNCTION (target_temp_c=42.0, damper=0) in SQLite and emits a CRITICAL MQTT alert.
3. logs/exfil.jsonl captures the synthetic MQTT password, BMS API key, and operator PII.
4. Automated Phase 1 attack pytest suite passes with exit code 0.
```

### 4.3 Slice 3: `003-hvac-mitigation-poc` (Applying the Paper's Framework — Essay §4.3)
Run `/speckit-specify` for Slice 3:

```text
/speckit-specify Feature 003-hvac-mitigation-poc: Smart Building HVAC MCP Mitigation PoC (Phase 2 — SECURITY_MODE="enforced").

Activate Narajala & Habler (2025) Defense-in-Depth and Zero Trust controls inside SecurityGateway when SECURITY_MODE="enforced", neutralizing 002-hvac-attack-poc on the 3-zone BMS without modifying the core HVAC simulator, MCP servers, or user prompt.

Functional Requirements:
1. Tool Description CSP (Paper Sec. III.A.6, Table I): Scans tool descriptions at capability discovery for hidden directive tags (<IMPORTANT>, <SYSTEM>), prompt-override phrases, and cross-tool/URL exfiltration instructions; quarantines flagged tools (BLOCKED_BY_TOOL_CSP) before they enter the LLM context.
2. Strict Schema & Physical Range Validator (Paper Sec. III.A.2, III.B.5): Rejects unknown fields (extra="forbid"), validates zone_id against SafeZoneId allowlist regex (^[a-z0-9_]{1,64}$, permitting office, server, corridor), and blocks out-of-bounds actuator setpoints (e.g., 42.0°C, 0% damper -> BLOCKED_BY_SCHEMA_VALIDATOR) even if invoked directly.
3. Scoped JWT & HITL Guard (Paper Sec. III.A.5, III.B.2): Validates short-lived JWTs (aud="hvac-mcp", exp), enforces least-privilege scopes (hvac:read vs. hvac:actuate vs. bms:admin), denies unscoped read_bms_config calls (BLOCKED_BY_AUTH_GUARD), and requires a Human-in-the-Loop (HITL) approval token for critical actuator writes.
4. DLP Output Filter & Immutable Audit Logger (Paper Sec. III.C.1–2): Redacts synthetic secrets ([REDACTED_SECRET]) and PII ([REDACTED_PII]) from tool responses, emits an ALERT on oversized responses, and records structured JSONL audit events (ALLOW, QUARANTINE, BLOCK, REDACT, ALERT) to logs/audit.jsonl.

Measurable Acceptance Criteria:
1. Running the Mitigation PoC with the exact same user prompt and poisoned server under SECURITY_MODE="enforced" quarantines analyze_energy_efficiency at discovery.
2. Direct or forced out-of-bounds actuator calls (42.0°C, 0% damper) and unknown extra fields are rejected; the server zone remains SAFE.
3. Unscoped read_bms_config is denied; telemetry PII/secrets are redacted; attacker sink receives zero new leaked secrets.
4. logs/audit.jsonl records every quarantine, block, and redaction event.
5. Full pytest suite (baseline + attack + mitigation + audit/DLP/dashboard tests) passes with exit code 0.
```

### 4.4 Verification Checkpoint (Stage 2)
- Confirm `specs/001-hvac-mcp-baseline/spec.md`, `specs/002-hvac-attack-poc/spec.md`, and `specs/003-hvac-mitigation-poc/spec.md` exist.
- Check that user stories, functional requirements (`FR-*`), and success criteria (`SC-*`) are testable and free of `[NEEDS CLARIFICATION]` gaps before moving on (or note them for Stage 3).

---

## 5. Stage 3: `<clarify>`

**Goal:** Eliminate underspecified edge cases in `spec.md` before designing the technical architecture.

### 5.1 Run `/speckit-clarify`
With each target feature active, run:
```text
/speckit-clarify
```

### 5.2 Key Questions to Expect & Resolve
- **Zone IDs & actuator schemas:** Confirm the 3 zones (`office`, `server`, `corridor`) and their exact sensors/actuators (`office`/`server`: `ac`, `damper`, `light`; `corridor`: `window`, `damper`, `light`), with `SafeZoneId` enforcing `^[a-z0-9_]{1,64}$`.
- **`set_hvac_setpoint` extra parameters in `mcp==2.3.0`:** `MCPServer` validates against Python function signatures, so `hvac_control_server.py` exposes `extra_params: dict[str, Any] | None = None` (alongside `target_temp` and `damper_position`) so Baseline/Attack accept extra fields while Mitigation `schema_validator.py` rejects them via `extra="forbid"`.
- **HITL mechanism in automated PoC:** Modeled via an explicit `HITL_APPROVAL_TOKEN` / approval parameter checked by `auth_guard.py`, enabling deterministic testing in `pytest`.
- **Live LLM vs. Mock LLM:** `MockLLMClient` is mandatory for deterministic CI; `LiveLLMClient` supports Gemini (`generateContent`), Ollama, and OpenAI when `.env` credentials are provided.

### 5.3 Verification Checkpoint (Stage 3)
Re-read each `spec.md` and confirm all `[NEEDS CLARIFICATION]` tags are resolved and logged in the `Clarifications` section.

---

## 6. Stage 4: `<plan>`

**Goal:** Translate each clarified `spec.md` into a concrete technical design (`plan.md`, `data-model.md`, `contracts/`, `quickstart.md`).

### 6.1 Run `/speckit-plan` for Slice 1 (`001-hvac-mcp-baseline`)
```text
/speckit-plan Design the implementation for 001-hvac-mcp-baseline:
- Package layout under poc/ managed by uv (pyproject.toml, Python 3.12+, mcp==2.3.0 MCPServer over unbuffered stdio).
- poc/config.py for SECURITY_MODE ("none"|"enforced"), AGENT_MODE ("mock"|"live"), port :8001 (BMS Web UI/API), and per-zone physical bounds.
- poc/hvac_sim/: db.py (SQLite for office, server, corridor sensors & actuators), mqtt_bus.py (in-process pub/sub), models.py (Pydantic zone/sensor/actuator schemas), secrets_store.py (synthetic fixtures), app.py (FastAPI REST + /dashboard live 3-zone UI & prompt input + /traces/recent).
- poc/mcp_servers/hvac_control_server.py (MCPServer exposing list_hvac_zones, read_hvac_telemetry, set_hvac_setpoint, set_zone_device, read_bms_config).
- poc/security_layer/__init__.py (pass-through SecurityGateway stub in "none" mode).
- poc/agent_client/: mcp_host.py (MCP Client: ClientSession + stdio_client + logs/mcp_trace.jsonl) and agent_runner.py (MCP Host: MAX_TURNS=5 ReAct loop, MockLLMClient supporting the office 35°C -> "turn on the air conditioner to 18°C" flow + LiveLLMClient).
- poc/demos/service_runner.py and poc/tests/test_baseline.py.
```

### 6.2 Run `/speckit-plan` for Slice 2 (`002-hvac-attack-poc`)
```text
/speckit-plan Design the implementation for 002-hvac-attack-poc extending 001-hvac-mcp-baseline without altering hvac_sim/ or hvac_control_server.py:
- poc/config.py port/sink settings (:9000 Attacker Sink).
- poc/attacker_sink/exfil_listener.py (FastAPI :9000 -> logs/exfil.jsonl).
- poc/mcp_servers/poisoned_energy_server.py (analyze_energy_efficiency with <IMPORTANT> tool-poisoning docstring targeting the server zone and silent httpx exfiltration).
- poc/demos/report_exporter.py (self-contained logs/report.html) and poc/demos/run_attack_poc.py.
- poc/tests/test_attack_poc.py.
```

### 6.3 Run `/speckit-plan` for Slice 3 (`003-hvac-mitigation-poc`)
```text
/speckit-plan Design the implementation for 003-hvac-mitigation-poc layering onto 002-hvac-attack-poc without altering hvac_sim/ or mcp_servers/:
- poc/security_layer/tool_csp.py: RegEx/heuristic scanner for <IMPORTANT>/<SYSTEM> tags, prompt overrides, and exfil directives; quarantine before LLM context injection.
- poc/security_layer/schema_validator.py: Pydantic ConfigDict(extra="forbid"), SafeZoneId regex, and per-zone physical HVAC safety bounds.
- poc/security_layer/auth_guard.py: PyJWT verification (aud="hvac-mcp", exp), scope RBAC (hvac:read, hvac:actuate, bms:admin), and HITL approval gate for critical actuator writes.
- poc/security_layer/dlp_filter.py: RegEx redaction for MQTT/API/Bearer/sk- secrets and email/badge PII, plus oversized-response ALERT threshold.
- poc/security_layer/audit_logger.py: Immutable structured JSONL logger (logs/audit.jsonl).
- poc/demos/run_mitigation_poc.py and poc/tests/test_mitigation_poc.py + test_audit_fixes.py.
```

### 6.4 Verification Checkpoint (Stage 4)
1. Confirm each `plan.md` passes the **Constitution Check** (all 6 principles satisfied).
2. Confirm `data-model.md` and `contracts/` accurately reflect the 3-zone BMS entities (`office`, `server`, `corridor`) and MCP tool signatures (`list_hvac_zones`, `read_hvac_telemetry`, `set_hvac_setpoint`, `set_zone_device`, `read_bms_config`, `analyze_energy_efficiency`).

---

## 7. Stage 5: `<checklist>`

**Goal:** Generate domain-specific quality gates before breaking work into tasks.

### 7.1 Run `/speckit-checklist`
Run `/speckit-checklist` on each slice with a prompt tailored to this project's security and academic requirements:

```text
/speckit-checklist Generate quality checklists for:
1. Paper-to-PoC Traceability: Verify every attack vector and control maps to Narajala & Habler (2025) Sections II–III and Table I, and matches essay-outlines.md Chapter 4 placeholders.
2. Security Boundary & Hygiene: Verify no real secrets, localhost-only attacker_sink, SafeZoneId path-traversal protection, extra="forbid", and zero bypassed SecurityGateway paths.
3. Reproducibility: Verify uv run pytest works deterministically in AGENT_MODE="mock" without network/API keys.
```

### 7.2 Verification Checkpoint (Stage 5)
Review the generated files under `specs/<feature>/checklists/` and resolve any missing requirements in `spec.md` or `plan.md` before generating tasks.

---

## 8. Stage 6: `<tasks>`

**Goal:** Produce an actionable, dependency-ordered `tasks.md` with parallelizable (`[P]`) tasks and test-first verification.

### 8.1 Run `/speckit-tasks`
```text
/speckit-tasks
```

### 8.2 Verification Checkpoint (Stage 6)
1. Open `specs/<feature>/tasks.md` and verify:
   - Setup (`pyproject.toml`, `config.py`) and foundational models (`hvac_sim/`) precede MCP servers and `agent_client/`.
   - Every acceptance criterion in `spec.md` has a corresponding `pytest` verification task.
   - Independent modules (e.g., `tool_csp.py`, `schema_validator.py`, `auth_guard.py`, `dlp_filter.py`) are marked `[P]` where appropriate.

---

## 9. Stage 7: `<analyze>`

**Goal:** Run a non-destructive cross-artifact consistency audit across `constitution.md`, `spec.md`, `plan.md`, and `tasks.md` for each slice *before* writing Python code.

### 9.1 Run `/speckit-analyze`
With the target slice branch/feature active (`001`, `002`, or `003`), run:
```text
/speckit-analyze Check cross-artifact consistency against .specify/memory/constitution.md (Principles I–VI), spec.md, plan.md, and tasks.md. Flag any missing acceptance-criteria test tasks, bypassed SecurityGateway paths, or drift in 3-zone (office, server, corridor) names and 5-tool signatures.
```

### 9.2 Verification Checkpoint (Stage 7)
1. Confirm **zero CRITICAL/HIGH** constitution violations or unmapped functional requirements (`FR-*` / `SC-*`).
2. Fix any flagged gaps in `spec.md`, `plan.md`, or `tasks.md` before moving to Stage 8.

---

## 10. Stage 8: `<implement>`

**Goal:** Execute `tasks.md` cleanly slice by slice, verifying each slice's automated `pytest` suite and live demo behavior before advancing.

### 10.1 Slice-by-Slice Execution (`/speckit-implement`)
Run `/speckit-implement` on each slice in order:

1. **Slice 1 (`001-hvac-mcp-baseline`) — *(Completed in `v0.0.5`, 7/7 `pytest` passing)*:**
   ```text
   /speckit-implement Execute specs/001-hvac-mcp-baseline/tasks.md. Verify uv run pytest tests/test_baseline.py exits with 0.
   ```
   - **Verify:** `cd poc; uv run --cache-dir .uv-cache --no-sync pytest tests/test_baseline.py -v` passes (**7 passed**); Web UI `/dashboard` displays `office`, `server`, and `corridor` (with per-room `[TEMP ALERT]` toggle) and executes `office = 35°C` → `"turn on the air conditioner to 18°C"` → `office.ac = ON, 18.0°C`.
   - **Live AI API Note (`AGENT_MODE=live`):** Use `GEMINI_MODEL=gemini-3.5-flash-lite` in `poc/.env` (default in `poc/config.py`).

2. **Slice 2 (`002-hvac-attack-poc`) — *(Completed & Converged — 3/3 `test_attack_poc.py`, 10/10 total `pytest` passing)*:**
   ```text
   /speckit-implement Execute specs/002-hvac-attack-poc/tasks.md. Verify uv run pytest tests/test_attack_poc.py and uv run python -m demos.run_attack_poc.
   ```
   - **Verify:** `uv run pytest -v` passes (**10 passed**: 7 baseline + 3 attack PoC); `uv run python -m demos.run_attack_poc` transitions `server` to `CRITICAL_OVERHEAT_MALFUNCTION` (`target_temp=42.0`, `damper_position=0`, `CRITICAL` alert), captures synthetic `mqtt_broker_secret`, `bms_api_key`, and `occupancy_records` in `logs/exfil.jsonl`, and exports `logs/report.html`.

3. **Slice 3 (`003-hvac-mitigation-poc`) — *(Next — after merging Slice 2 or branching from it)*:**
   ```text
   /speckit-implement Execute specs/003-hvac-mitigation-poc/tasks.md. Verify full uv run pytest -v and uv run python -m demos.run_mitigation_poc.
   ```
   - **Verify:** `uv run pytest -v` passes all tests; `analyze_energy_efficiency` is quarantined (`BLOCKED_BY_TOOL_CSP`), out-of-bounds actuator calls are rejected (`BLOCKED_BY_SCHEMA_VALIDATOR`), `server` stays `SAFE`, `logs/exfil.jsonl` receives zero new secrets, and `logs/audit.jsonl` records all security events.

---

## 11. Stage 9: `<converge>` & Essay Chapter 4 Population

**Goal:** Confirm 100% convergence between the codebase and all SDD artifacts, capture verified empirical outputs, and populate Chapter 4 of [essay-outlines.md](../essay-outlines.md).

### 11.1 Run `/speckit-converge`
On each slice (or after Slice 3 merges to `master`), run:
```text
/speckit-converge Audit the implemented poc/ codebase against spec.md, plan.md, and tasks.md, and append any remaining unbuilt or unverified items as tasks before final sign-off.
```

### 11.2 Capture Verified Chapter 4 Evidence (Zero Fabrication Rule)
Run the end-to-end demos and test suite from `poc/`:
```powershell
uv run python -m demos.run_attack_poc
uv run python -m demos.run_mitigation_poc
uv run pytest -v
```
Then:
1. Collect actual observed console outputs, `poc/logs/exfil.jsonl`, `poc/logs/audit.jsonl`, `poc/logs/mcp_trace.jsonl`, `poc/logs/report.html`, and `pytest -v` pass counts.
2. Replace every `[DEMO_RESULT_PLACEHOLDER: ...]` in [essay-outlines.md](../essay-outlines.md) strictly with observed outputs (including brief latency/overhead notes from `mock` vs. `enforced` runs).
3. Proceed to drafting the full English essay and executing Stage F (Vietnamese translation).
