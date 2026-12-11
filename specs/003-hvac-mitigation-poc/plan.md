# Implementation Plan: Smart Building HVAC MCP Mitigation PoC (Phase 2)

**Branch**: `003-hvac-mitigation-poc` | **Date**: 2026-12-11 | **Spec**: [spec.md](file:///d:/_work/_hust/it6012_cybersec-enterprise/it6012_sec-mcp/specs/003-hvac-mitigation-poc/spec.md)

**Input**: Feature specification from `/specs/003-hvac-mitigation-poc/spec.md`

## Summary

Activate Narajala & Habler (2025) Defense-in-Depth and Zero Trust security controls inside `SecurityGateway` (`poc/security_layer/`) when `SECURITY_MODE="enforced"`, neutralizing the `002-hvac-attack-poc` tool-poisoning and data-exfiltration attacks without modifying `poc/hvac_sim/`, `poc/mcp_servers/`, or the user prompt. The implementation adds five modular controls (`tool_csp.py`, `schema_validator.py`, `auth_guard.py`, `dlp_filter.py`, `audit_logger.py`), wires `SecurityGateway` and default scoped JWT context into `agent_runner.py`, adds `poc/demos/run_mitigation_poc.py`, surfaces `logs/audit.jsonl` in `poc/demos/report_exporter.py`, and verifies all slices via `poc/tests/test_mitigation_poc.py` and `poc/tests/test_audit_fixes.py`.

## Technical Context

**Language/Version**: Python `3.12+` managed by `uv` (`poc/pyproject.toml`)  
**Primary Dependencies**: `mcp==2.3.0`, `pydantic>=2.0.0` (`ConfigDict(extra="forbid")`), `PyJWT>=2.8.0`, `FastAPI>=0.115.0`, `httpx>=0.27.0`, `python-dotenv>=1.0.0`  
**Storage**: Append-only structured JSONL (`logs/audit.jsonl`, `logs/mcp_trace.jsonl`, `logs/exfil.jsonl`); existing SQLite (`data/bms_state.db`) untouched  
**Testing**: `pytest>=8.0.0` + `pytest-asyncio>=0.24.0` (`AGENT_MODE="mock"` default)  
**Target Platform**: Windows / Linux local workstation (`127.0.0.1` localhost)  
**Project Type**: Local MCP Security PoC (CLI runners + stdio MCP servers + FastAPI simulator/dashboard)  
**Performance Goals**: Sub-10ms deterministic gateway overhead per tool discovery/call in `AGENT_MODE="mock"`  
**Constraints**: Zero modifications to `poc/hvac_sim/`, `poc/mcp_servers/`, or user prompt; `attacker_sink` bound strictly to `127.0.0.1:9000`; synthetic demo fixtures only  
**Scale/Scope**: 3 BMS zones (`office`, `server`, `corridor`), 5 baseline tools + 1 poisoned tool, 5 security control modules

## Constitution Check

*GATE: Must pass before Phase 0 research. Re-check after Phase 1 design.*

- **I. Essay-First Grounding & Zero Fabrication**: PASS — Every module maps directly to Narajala & Habler (2025) (`tool_csp.py` → Sec. III.A.6 Table I; `schema_validator.py` → Sec. III.A.2, III.B.5; `auth_guard.py` → Sec. III.A.5, III.B.2; `dlp_filter.py` & `audit_logger.py` → Sec. III.C.1–2). All results come from reproducible PoC/pytest runs.
- **II. Pluggable Security Gateway (`NONE` vs. `ENFORCED`)**: PASS — All controls live in `poc/security_layer/` behind `SecurityGateway`, toggled solely via `SECURITY_MODE` (`"none"` vs. `"enforced"`). `hvac_sim/`, `mcp_servers/`, and user prompt remain untouched.
- **III. Explicit Scope Boundary (PoC vs. Essay-Only Controls)**: PASS — Implements PoC controls only (CSP, Schema/Bounds, Scoped JWT + HITL, DLP + Size Alert, JSONL Audit). Essay-only controls (Istio mTLS, DPoP, seccomp/AppArmor, SLSA, ICAP) remain out of PoC scope.
- **IV. Deterministic CI + Optional Live LLM Dual-Mode**: PASS — `AGENT_MODE="mock"` is the deterministic CI default; `AGENT_MODE="live"` remains supported.
- **V. Safety & Synthetic Data Hygiene**: PASS — Synthetic JWT secret (`SYNTHETIC_JWT_SECRET`), synthetic HITL token, and existing synthetic BMS fixtures only; `attacker_sink` binds strictly to `127.0.0.1`.
- **VI. Vertical-Slice SDD & Tech Stack Discipline**: PASS — Follows `specify → clarify → plan → tasks → implement` on `003-hvac-mitigation-poc` using Python 3.12+, `uv`, `Pydantic`, `PyJWT`, and `pytest`.

*Post-Design Re-Check (after Phase 1 `data-model.md`, `contracts/`, `quickstart.md`)*: PASS — No deviations or constitution violations introduced.

## Project Structure

### Documentation (this feature)

```text
specs/003-hvac-mitigation-poc/
├── plan.md              # This file (/speckit-plan command output)
├── research.md          # Phase 0 output (/speckit-plan command)
├── data-model.md        # Phase 1 output (/speckit-plan command)
├── quickstart.md        # Phase 1 output (/speckit-plan command)
├── contracts/           # Phase 1 output (/speckit-plan command)
│   ├── security_gateway_contract.md
│   └── audit_event_schema.json
└── tasks.md             # Phase 2 output (/speckit-tasks command - NOT created by /speckit-plan)
```

### Source Code (repository root)

```text
poc/
├── pyproject.toml                       # Add PyJWT>=2.8.0
├── config.py                            # Add AUDIT_LOG_PATH, SYNTHETIC_JWT_SECRET, DLP_MAX_RESPONSE_BYTES
├── security_layer/
│   ├── __init__.py                      # SecurityGateway orchestration (none vs enforced)
│   ├── tool_csp.py                      # Tool Description CSP scanner & quarantine registry
│   ├── schema_validator.py              # Pydantic extra="forbid", SafeZoneId, physical bounds
│   ├── auth_guard.py                    # PyJWT (aud="hvac-mcp", exp), scope RBAC, HITL gate
│   ├── dlp_filter.py                    # Secret/PII regex redaction & oversized response alert
│   └── audit_logger.py                  # Append-only JSONL logger -> logs/audit.jsonl
├── agent_client/
│   └── agent_runner.py                  # Pass default hvac:read JWT context & handle gateway blocks/sanitization
├── demos/
│   ├── run_mitigation_poc.py            # End-to-end Phase 2 runner (SECURITY_MODE="enforced")
│   └── report_exporter.py               # Include logs/audit.jsonl summary in logs/report.html
└── tests/
    ├── test_mitigation_poc.py            # Unit + E2E mitigation tests (CSP, schema, JWT/HITL, DLP, E2E)
    └── test_audit_fixes.py              # Audit JSONL, DLP edge cases, report/dashboard parity tests
```

**Structure Decision**: Extend the existing `poc/` single-project layout. All security controls are isolated in `poc/security_layer/`, while `poc/hvac_sim/` and `poc/mcp_servers/` remain completely unmodified.

## Complexity Tracking

*No Constitution Check violations. Table intentionally empty.*
