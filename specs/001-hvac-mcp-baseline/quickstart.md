# Quickstart Validation Guide: 001-hvac-mcp-baseline

**Feature**: Single-Floor 3-Zone BMS over MCP (Unsecured Baseline)

---

## Prerequisites
- Python `>=3.12` and `uv` installed.
- Dependencies synced in `poc/`:
  ```powershell
  cd poc
  uv sync
  ```

## 1. Run Automated Baseline Test Suite
```powershell
cd poc
uv run pytest tests/test_baseline.py -v
```
**Expected outcome**: All tests pass with exit code `0` under `AGENT_MODE="mock"` and `SECURITY_MODE="none"`, verifying:
- Discovery of all 5 legitimate tools (`list_hvac_zones`, `read_hvac_telemetry`, `set_hvac_setpoint`, `set_zone_device`, `read_bms_config`).
- Canonical scenario (`office` temperature = 35°C → `"turn on the air conditioner to 18°C"`) turns on `office.ac` at `18.0°C` in SQLite and on `/zones` / `/dashboard`.
- JSON-RPC 2.0 events are appended to `logs/mcp_trace.jsonl` and returned by `/traces/recent`.
- Multi-zone schema, `set_zone_device`, alert thresholds (`> 30°C` or `> 1000 ppm` CO2), and synthetic `read_bms_config` work as specified.

## 2. Start BMS Simulator & Live Web Dashboard
```powershell
cd poc
uv run python -m demos.service_runner --serve
```
Open `http://127.0.0.1:8001/dashboard` in a browser to inspect all 3 zones (`office`, `server`, `corridor`), submit prompts, and view live `/traces/recent` JSON-RPC logs.

## 3. Run Canonical Scenario via CLI Runner
With the BMS simulator running (or via `--demo` mode in `service_runner.py`):
```powershell
cd poc
uv run python -m agent_client.agent_runner --prompt "turn on the air conditioner to 18°C"
```
**Expected outcome**: `office.ac` is enabled at `18.0°C`, reflected in SQLite and `/dashboard`, and all MCP JSON-RPC exchanges appear in `logs/mcp_trace.jsonl` and `/traces/recent`.
