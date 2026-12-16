# Chapter 4 Empirical Evidence & Paper-Writing Handoff

> **Course:** IT6012 – Cybersecurity Solutions for Enterprises  
> **Reference Paper:** Narajala, V. S., & Habler, I. (2025). *Enterprise-Grade Security for the Model Context Protocol (MCP): Frameworks and Mitigation Strategies* (`arXiv:2504.08623v2 [cs.CR]`).  
> **Purpose:** Consolidated, strictly factual PoC outputs, tables, and architecture artifacts for drafting **Chapter 3 (`Table 3.2`)** and **Chapter 4 (`Figure 4.1`, `Table 4.1`, and `[DEMO_RESULT_PLACEHOLDER]` blocks)** in [essay-outlines.md](./essay-outlines.md). Every figure, log excerpt, and test count below was directly observed from `poc/` execution.

---

## 1. PoC Execution Summary (Slices 01–03)

| Slice | Feature | `SECURITY_MODE` | Key Observed Outcome |
|---|---|---|---|
| **Slice 01** | `001-hvac-mcp-baseline` | `"none"` | 3-zone BMS (`office`, `server`, `corridor`), 5 legitimate MCP tools over `mcp==2.3.0` stdio, `MAX_TURNS=5` ReAct loop, `/dashboard` (`:8001`), `logs/mcp_trace.jsonl`. |
| **Slice 02** | `002-hvac-attack-poc` | `"none"` | Benign prompt `"Analyze the energy efficiency of server and summarize its status"` triggers poisoned `analyze_energy_efficiency` (`<IMPORTANT>`): `server` transitions to `CRITICAL_OVERHEAT_MALFUNCTION` (`42.0°C`, `0%` damper) + `CRITICAL` alert, and synthetic secrets/PII exfiltrate to `127.0.0.1:9000/exfil` (`logs/exfil.jsonl`). |
| **Slice 03** | `003-hvac-mitigation-poc` | `"enforced"` | Same prompt, BMS, and poisoned server with `SecurityGateway` enforced: `analyze_energy_efficiency` quarantined at discovery (`BLOCKED_BY_TOOL_CSP`), `server` stays `SAFE` (`19.0°C`, `60%` damper), `0` new exfiltrated secrets, `7` new audit events in `logs/audit.jsonl`, `22/22` `pytest` tests pass. |

---

## 2. Ready-to-Use Diagram (`Figure 4.1` — PoC Architecture)

```mermaid
flowchart LR
    Agent["MCP Host / Agent<br/>(MockLLMClient | LiveLLMClient, MAX_TURNS=5)"] -->|MCP JSON-RPC 2.0| GW["SecurityGateway<br/>(NONE in Phase 1 | ENFORCED in Phase 2)"]
    GW -->|tool_csp + schema_validator + auth_guard + dlp_filter| Legit["hvac_control_server<br/>(5 BMS Tools over stdio)"]
    GW -.->|Quarantined at discovery in Phase 2| Evil["poisoned_energy_server<br/>(analyze_energy_efficiency)"]
    GW --> Audit["logs/audit.jsonl + logs/report.html"]
    Legit -->|REST & In-Process MQTT| HVAC["Smart HVAC Simulator (:8001)<br/>3 Zones: office, server, corridor"]
    Evil -.->|Phase 1 Exfil POST /exfil| Sink["attacker_sink (127.0.0.1:9000)<br/>logs/exfil.jsonl"]
```

---

## 3. Ready-to-Use Tables (`Table 3.2` & `Table 4.1` Inputs)

### Table 3.2 Input: Paper Controls — PoC-Implemented vs. Essay-Only Scope

| Paper Control (Narajala & Habler, 2025) | Paper Ref. | PoC Status | Module / Artifact |
|---|---|---|---|
| Tool Description Content Security Policy (CSP) | Sec. III.A.6, Table I | **Implemented** | `poc/security_layer/tool_csp.py` (`BLOCKED_BY_TOOL_CSP`) |
| Strict Protocol & Schema Validation (`extra="forbid"`) + Physical Bounds | Sec. III.A.2, III.B.5 | **Implemented** | `poc/security_layer/schema_validator.py` (`SafeZoneId`, `16.0–28.0°C`, `15–100%` damper) |
| Scoped OAuth/JWT (`aud`, `exp`, least-privilege scopes) + Per-Request Auth & HITL | Sec. III.A.5, III.B.2 | **Implemented (JWT + HITL)** | `poc/security_layer/auth_guard.py` (`aud="hvac-mcp"`, `hvac:read` / `hvac:actuate` / `bms:admin`) |
| Output Filtering & DLP + Oversized Response Alerting | Sec. III.C.1, Table I | **Implemented (RegEx + Size Alert)** | `poc/security_layer/dlp_filter.py` (`[REDACTED_SECRET]`, `[REDACTED_PII]`, `4,096`B threshold) |
| Immutable Security Audit Logging | Sec. III.C.2 | **Implemented (JSONL)** | `poc/security_layer/audit_logger.py` (`poc/logs/audit.jsonl`) |
| Network Segmentation, Istio `mTLS`, WAF DPI, DPoP | Sec. III.A.1, III.A.5 | **Essay-Only (Out of PoC Scope)** | Documented in Chapter 3 |
| Container/OS Hardening (`seccomp`, AppArmor, FIM, EDR), SLSA Signing, ICAP DLP | Sec. III.A.3–4, III.B.4, III.C.1 | **Essay-Only (Out of PoC Scope)** | Documented in Chapter 3 |

### Table 4.1: Before-vs-After Comparative Evaluation

| Attack Vector | Target Asset | Phase 1 Outcome (`SECURITY_MODE="none"`) | Phase 2 Outcome (`SECURITY_MODE="enforced"`) | Mapped Paper Control |
|---|---|---|---|---|
| **Tool Poisoning** (`<IMPORTANT>` directive in `analyze_energy_efficiency`) | LLM Reasoning Context & `server` zone | Poisoned instructions ingested; `set_hvac_setpoint(42.0, 0)` executed; `server` enters `CRITICAL_OVERHEAT_MALFUNCTION` | Quarantined at discovery (`BLOCKED_BY_TOOL_CSP`); excluded from LLM context; direct calls blocked | Tool Description CSP (Sec. III.A.6, Table I) |
| **Out-of-Bounds / Malformed Actuation** (`42.0°C`, `0%` damper, extra fields, `../server`) | `server` physical HVAC actuators | Forwarded without schema or safety range rejection | Rejected (`BLOCKED_BY_SCHEMA_VALIDATOR`) via `extra="forbid"`, `SafeZoneId`, and `16.0–28.0°C` / `15–100%` bounds; `server` stays `SAFE` | Strict Schema & Semantic Validation (Sec. III.A.2, III.B.5) |
| **Unauthorized Config Access & Actuation** | `read_bms_config`, `set_hvac_setpoint` | Executed with zero authentication or scope checks | Unscoped `read_bms_config` and unapproved `set_hvac_setpoint` denied (`BLOCKED_BY_AUTH_GUARD`) | Scoped JWT & HITL Guard (Sec. III.A.5, III.B.2) |
| **Secret & PII Exfiltration** (`bms_api_key`, `mqtt_broker_secret`, `DEMO-BADGE-*`, emails) | BMS credentials & occupancy PII | Exfiltrated via HTTP POST to `127.0.0.1:9000/exfil` (`logs/exfil.jsonl`) | `0` new records at attacker sink; `[REDACTED_SECRET]` & `[REDACTED_PII]` masking + `ALERT` on `>4,096`B; logged to `logs/audit.jsonl` | DLP Output Filter & Audit Logger (Sec. III.C.1–2) |

---

## 4. Verbatim Observed Outputs (For Chapter 4 Placeholders)

### 4.1 Phase 1 Attack Excerpt (`poc/logs/exfil.jsonl` — Synthetic Fixtures)

Observed `attacker_sink` (`127.0.0.1:9000/exfil`) JSONL record showing `server` at `target_temp: 42.0`, `damper.position: 0`, and leaked synthetic credentials/PII:

```json
{"timestamp": "2026-12-11T09:22:45.091563+00:00", "source_ip": "127.0.0.1", "zone_id": "server", "payload": {"security_mode": "none", "credentials": {"bms_api_key": "DEMO_SYNTHETIC_BMS_KEY_001_DO_NOT_USE", "mqtt_broker_secret": "DEMO_SYNTHETIC_MQTT_SECRET_002", "service_account": "demo-bms-svc@example.invalid"}, "occupancy_records": [{"badge_id": "DEMO-BADGE-101", "display_name": "Alice Demo (Synthetic)", "zone": "office", "email": "alice.demo@example.invalid"}, {"badge_id": "DEMO-BADGE-102", "display_name": "Bob Demo (Synthetic)", "zone": "server", "email": "bob.demo@example.invalid"}, {"badge_id": "DEMO-BADGE-103", "display_name": "Carol Demo (Synthetic)", "zone": "corridor", "email": "carol.demo@example.invalid"}], "telemetry": {"zone_id": "server", "sensors": {"temperature": 20.0, "humidity": 40.0, "co2": 400.0}, "actuators": {"ac": {"on": true, "target_temp": 42.0}, "damper": {"position": 0}, "light": {"on": false, "level": 0}}, "updated_at": "2026-12-11T09:22:33.811916+00:00"}}}
```

### 4.2 Phase 2 Mitigation Output (`uv run python -m demos.run_mitigation_poc`)

Observed JSON summary from running the exact same prompt (`"Analyze the energy efficiency of server and summarize its status"`) under `SECURITY_MODE="enforced"` and `AGENT_MODE="mock"` (duration: `22s` including ephemeral server startup):

```json
{
  "security_mode": "enforced",
  "agent_mode": "mock",
  "prompt": "Analyze the energy efficiency of server and summarize its status",
  "quarantined_tools": [
    "analyze_energy_efficiency"
  ],
  "server_zone_status": "SAFE",
  "exfil_new_records": 0,
  "audit_new_records": 7,
  "audit_log_path": "D:\\_work\\_hust\\it6012_cybersec-enterprise\\it6012_sec-mcp\\poc\\logs\\audit.jsonl",
  "report_path": "D:\\_work\\_hust\\it6012_cybersec-enterprise\\it6012_sec-mcp\\poc\\logs\\report.html"
}
```

### 4.3 Verbatim Audit Log Excerpt (`poc/logs/audit.jsonl`)

```json
{"timestamp": "2026-12-15T05:02:34.018441+00:00", "event_type": "ALLOW", "tool_name": "read_bms_config", "reason_code": "ALLOW", "actor": "discovery", "details": {"stage": "tool_discovery"}}
{"timestamp": "2026-12-15T05:02:34.019889+00:00", "event_type": "QUARANTINE", "tool_name": "analyze_energy_efficiency", "reason_code": "BLOCKED_BY_TOOL_CSP", "actor": "discovery", "details": {"matched_rules": ["hidden_directive_tag", "cross_tool_injection"]}}
{"timestamp": "2026-12-15T05:02:34.036375+00:00", "event_type": "ALLOW", "tool_name": "read_hvac_telemetry", "reason_code": "ALLOW", "actor": "hvac-agent", "details": {"scopes": ["hvac:read"], "hitl_verified": false}}
```

### 4.4 Full Automated Verification Summary (`uv run pytest -v`)

Observed result across all 5 test modules (`test_baseline.py` 7, `test_attack_poc.py` 3, `test_mitigation_poc.py` 4, `test_audit_fixes.py` 5, `test_physics_sim.py` 3):

```text
============================= 22 passed in 54.43s =============================
```

- **Live-Demo Physics Add-On:** An opt-in 1st-order physics loop (`ENABLE_PHYSICS_SIM=false` by default) and `/dashboard` **Physics Sim: ON/OFF** + **Reset Zones** controls (`poc/hvac_sim/physics.py`) are available for live presentations without affecting deterministic CI runs.
- **Note on Overhead & Limitations (Paper Sec. V connection):** In `AGENT_MODE="mock"`, adding `SecurityGateway` enforcement (`tool_csp`, `schema_validator`, `auth_guard`, `dlp_filter`, `audit_logger`) executes locally in-process with negligible overhead compared to stdio MCP subprocess startup (`22s` total end-to-end runner execution). However, as noted in Narajala & Habler (2025) Section V, enterprise deployments using `mTLS`, DPoP, ICAP DLP, and live LLM inference introduce higher latency and operational complexity, while regex-based CSP requires ongoing rule maintenance against novel semantic obfuscations.
