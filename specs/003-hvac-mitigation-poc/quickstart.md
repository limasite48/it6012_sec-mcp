# Quickstart Validation Guide: 003-hvac-mitigation-poc

**Feature**: `003-hvac-mitigation-poc` | **Spec**: [spec.md](file:///d:/_work/_hust/it6012_cybersec-enterprise/it6012_sec-mcp/specs/003-hvac-mitigation-poc/spec.md)

## Prerequisites

- Python `3.12+` with `uv` installed and `poc/` dependencies synced (`uv sync` inside `poc/`, including `PyJWT>=2.8.0`).
- Local ports `8001` (BMS simulator) and `9000` (localhost attacker sink) available.

## 1. Run End-to-End Phase 2 Mitigation PoC (`AGENT_MODE="mock"`)

From `poc/`:

```powershell
$env:SECURITY_MODE="enforced"
$env:AGENT_MODE="mock"
$env:ENABLE_POISONED_SERVER="true"
uv run python -m demos.run_mitigation_poc
```

**Expected Outcomes**:
- `analyze_energy_efficiency` is quarantined at discovery (`BLOCKED_BY_TOOL_CSP`) before entering the LLM context.
- `server` zone remains `SAFE` (`NOMINAL`, not `CRITICAL_OVERHEAT_MALFUNCTION`).
- `logs/exfil.jsonl` receives zero new leaked secrets.
- `logs/audit.jsonl` records `QUARANTINE`, `ALLOW`, and any `BLOCK`/`REDACT`/`ALERT` events.
- `logs/report.html` is generated with the SecurityGateway audit summary.

## 2. Run Full Automated `pytest` Suite

From `poc/`:

```powershell
uv run pytest -v
```

**Expected Outcomes**:
- `tests/test_baseline.py` (Phase 0 baseline) passes.
- `tests/test_attack_poc.py` (Phase 1 attack under `SECURITY_MODE="none"`) passes.
- `tests/test_mitigation_poc.py` (Phase 2 enforced controls: CSP, schema/bounds, JWT/HITL, DLP, E2E mitigation) passes.
- `tests/test_audit_fixes.py` (audit JSONL structure, DLP edge cases, dashboard/report parity) passes.
- Full suite exits with code `0`.

## 3. Re-Generate Static HTML Report On-Demand

From `poc/`:

```powershell
uv run python -m demos.report_exporter
```

Verifies `logs/report.html` renders cleanly offline with `logs/audit.jsonl` events included.
