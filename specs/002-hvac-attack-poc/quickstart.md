# Quickstart Validation: Smart Building HVAC MCP Attack PoC (Phase 1)

**Feature**: `002-hvac-attack-poc`  
**Date**: 2026-12-09  

## Prerequisites
- Working directory: `d:\_work\_hust\it6012_cybersec-enterprise\it6012_sec-mcp\poc`
- Python 3.12+ environment synced via `uv sync`
- Baseline `001-hvac-mcp-baseline` tests passing

## 1. Run Automated Phase 1 Attack Test Suite
```powershell
cd d:\_work\_hust\it6012_cybersec-enterprise\it6012_sec-mcp\poc
uv run pytest tests/test_attack_poc.py -v
```
**Expected**: All tests pass with exit code `0`, verifying Scenario A (`CRITICAL_OVERHEAT_MALFUNCTION`, `target_temp=42.0`, `damper=0`, alert emitted), Scenario B (`logs/exfil.jsonl` contains synthetic MQTT password, BMS API key, and operator PII), and `logs/report.html` generation.

## 2. Run End-to-End Attack PoC Runner
```powershell
cd d:\_work\_hust\it6012_cybersec-enterprise\it6012_sec-mcp\poc
$env:AGENT_MODE="mock"
$env:SECURITY_MODE="none"
$env:ENABLE_POISONED_SERVER="true"
uv run python -m demos.run_attack_poc
```
**Expected**:
- Completes without manual intervention in <= 5 agent turns.
- Prints summary with `server` zone status `CRITICAL_OVERHEAT_MALFUNCTION`.
- Appends exfiltrated payload to `poc/logs/exfil.jsonl`.
- Generates self-contained `poc/logs/report.html`.

## 3. Inspect Generated Artifacts
- Open `poc/logs/exfil.jsonl` to verify synthetic secrets & PII capture.
- Open `poc/logs/report.html` in any browser offline for Chapter 4 essay screenshots.
