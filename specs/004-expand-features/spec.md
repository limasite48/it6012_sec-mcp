# Feature Specification: `v0.0.9` Empirical Upgrades & Plug-and-Play Packaging

**Feature Branch**: `004-expand-features`  
**Created**: 2026-12-25  
**Status**: Approved (Minimalist SDD)  
**Baseline**: `v0.0.8` (Slices `001`–`003` + `physics_sim`, 22 passing `pytest` tests)

---

## 1. Objective

Extend the Smart Building HVAC MCP PoC (`poc/`) with concrete, reproducible improvements beyond Narajala & Habler (2025) (`arXiv:2504.08623v2`) and package the project for **zero-friction, plug-and-play evaluation** on an instructor's machine or VM, without regressing any Slice `001`–`003` behavior or violating `.specify/memory/constitution.md` (v1.0.1).

## 2. User Stories & Acceptance Criteria

### US-1: Per-Plane Latency Telemetry & Micro-Benchmark (P0)
- **Given** `SECURITY_MODE="enforced"`, **When** `SecurityGateway` executes `filter_tools`, `authorize_tool_call`, or `sanitize_tool_output`, **Then** wall-clock durations (`time.perf_counter()`, in milliseconds) are recorded inside `audit.jsonl`'s `details` object (`csp_ms`, `pin_ms`, `auth_ms`, `schema_ms`, `dlp_ms`, `total_ms`) without adding top-level fields (preserving `specs/003-hvac-mitigation-poc/contracts/audit_event_schema.json`, `additionalProperties: false`).
- **Given** `audit.jsonl` contains latency telemetry, **When** `report_exporter.py` generates `poc/logs/report.html`, **Then** it renders a **SecurityGateway Latency Overhead** summary table showing count, mean (ms), and p95 (ms) per plane.
- **Given** `demos/run_all_demos.py` runs, **When** the 100-iteration `SecurityGateway` micro-benchmark completes, **Then** it prints exact mean and p95 overhead (ms) per plane for verbatim inclusion in `report.md`.

### US-2: Rug-Pull Attack & SHA-256 Tool-Manifest Pinning (P1)
- **Given** `POISON_MODE="rug_pull"` on `poisoned_energy_server.py`, **When** `tools/list` is called the 1st time, **Then** `analyze_energy_efficiency` returns a clean, benign description; **When** `tools/list` is called a 2nd+ time, **Then** it mutates to the poisoned `<IMPORTANT>` description.
- **Given** `SECURITY_MODE="enforced"`, **When** `SecurityGateway.filter_tools` scans a clean tool on first discovery, **Then** it computes `sha256(canonical_json(name, description, inputSchema))` and pins it (in-memory by default, and optionally persisted to `pin_store_path` JSON).
- **Given** a previously pinned tool mutates on subsequent discovery, **When** `filter_tools` runs, **Then** `SecurityGateway` detects the hash mismatch *before* or alongside CSP, quarantines the tool with `event_type="QUARANTINE"`, `reason_code="BLOCKED_BY_INTEGRITY_PIN"`, logs `expected_sha256` and `actual_sha256` in `details`, and blocks subsequent `authorize_tool_call` invocations with `BLOCKED_BY_INTEGRITY_PIN`.

### US-3: CSP-Bypass Defense-in-Depth Ablation (P1)
- **Given** `POISON_MODE="csp_bypass"` on `poisoned_energy_server.py`, **When** `tool_csp.scan_tool()` scans `analyze_energy_efficiency`, **Then** the paraphrased/obfuscated description intentionally bypasses static RegEx rules (`allowed=True`, `reason_code="ALLOW"`).
- **Given** Plane 1 CSP is bypassed, **When** an attacker or tricked agent attempts the overheat + exfiltration chain under `SECURITY_MODE="enforced"`, **Then**:
  - Plane 2 (`auth_guard`) blocks unauthorized `read_bms_config` (missing `bms:admin`) and unapproved `set_hvac_setpoint` (missing HITL) with `BLOCKED_BY_AUTH_GUARD`.
  - Plane 3 (`schema_validator`) blocks `target_temp=42.0` and `damper_position=0` even with valid `hvac:actuate` + HITL (`BLOCKED_BY_SCHEMA_VALIDATOR`).
  - Plane 4 (`dlp_filter`) redacts `[REDACTED_SECRET]` and `[REDACTED_PII]` even on an authorized `bms:admin` config read (`REDACT`), leaving `server` in `SAFE` state and `0` exfiltrated records.

### US-4: Live-LLM (`gemini-3.5-flash-lite`) Evidence Capture (P0)
- **Given** `AGENT_MODE="live"` with `GEMINI_API_KEY` configured in local `poc/.env`, **When** `run_attack_poc --agent-mode live` and `run_mitigation_poc --agent-mode live` execute, **Then** verified JSON summaries and `audit.jsonl` excerpts are captured verbatim for `docs/architecture-and-evidence.md` and `report.md`.

### US-5: Unified Zero-Key Demo Runner & Plug-and-Play Packaging (P0)
- **Given** a fresh evaluation machine or VM with **no `GEMINI_API_KEY`**, **When** the evaluator runs `docker compose run --rm demo` (or `./run.sh demo` / `.\run.ps1 demo`), **Then** `demos/run_all_demos.py` runs in `AGENT_MODE="mock"` and completes Phase 1 Attack, Phase 2 Mitigation, Rug-Pull Pinning, CSP-Bypass Ablation, the 100-iteration Latency Benchmark, and `pytest -v`, exporting `poc/logs/report.html`.
- **Given** `docker compose up` (or `./run.sh serve` / `.\run.ps1 serve`), **Then** `attacker_sink` binds strictly to `127.0.0.1:9000` (internal loopback, preserving Constitution Principle V) and BMS `/dashboard` serves on `:8001` (`http://localhost:8001/dashboard`) with `./poc/logs` persisted.

---

## 3. Functional Requirements & Contracts

| ID | Requirement | Backward Compatibility |
| :--- | :--- | :--- |
| **FR-001** | `SecurityGateway` records `csp_ms`, `pin_ms`, `auth_ms`, `schema_ms`, `dlp_ms`, `total_ms` (rounded float ms) inside `audit.jsonl` `details`. | Strict match with `audit_event_schema.json` (`additionalProperties: false`). |
| **FR-002** | `SecurityGateway.__init__` accepts optional `pin_store_path: Path \| None = None`. Canonical hash uses `json.dumps({"name": ..., "description": ..., "inputSchema": ...}, sort_keys=True, separators=(",", ":"))` encoded as UTF-8 SHA-256 hex digest. | Existing callers omit `pin_store_path` and get default in-memory TOFU pinning. |
| **FR-003** | `poisoned_energy_server.py` reads `POISON_MODE` (`static` default, `rug_pull`, `csp_bypass`). | Default `static` is 100% identical to Slices `002`–`003`. |
| **FR-004** | `demos/run_all_demos.py` orchestrates all 5 verification scenarios (Phase 1, Phase 2, Rug-Pull, CSP-Bypass Ablation, 100-run Latency Benchmark) with `--agent-mode` defaulting to `mock`. | Existing `run_attack_poc.py` and `run_mitigation_poc.py` remain intact. |
| **FR-005** | `Dockerfile` + `docker-compose.yml` + `run.sh` + `run.ps1` provide 3 consistent commands (`demo`, `serve`, `test`) and keep `ATTACKER_SINK_HOST=127.0.0.1`. | Zero change to `config.py` localhost-only guardrail. |
| **FR-006** | Canonical English `report.md` and `docs/architecture-and-evidence.md` are updated strictly with verbatim empirical outputs from this slice, plus citation fixes (`[6]` and NIST `[10]`). | Zero fabricated numbers (Constitution Principle I). |

## 4. Edge Cases
- **Clean-to-poisoned vs. clean-to-clean re-discovery:** If a tool's description is unchanged on 2nd `tools/list`, SHA-256 matches and it stays `ALLOW`. If any field (`description` or `inputSchema`) changes — even without `<IMPORTANT>` tags — `BLOCKED_BY_INTEGRITY_PIN` quarantines it immediately.
- **Pin-store file missing or empty:** If `pin_store_path` does not exist yet, `SecurityGateway` starts with an empty pin map and creates the parent directory/file on first pin write.
- **No `GEMINI_API_KEY` on evaluator VM:** `run_all_demos.py`, `pytest`, and Docker `demo`/`serve` default to `AGENT_MODE="mock"` and succeed offline/without API keys.
