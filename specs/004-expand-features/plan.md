# Implementation Plan: `004-expand-features` (`v0.0.9`)

**Spec:** [spec.md](spec.md) | **Constitution:** `.specify/memory/constitution.md` (`v1.0.1`)

---

## 1. Architecture Overview

```mermaid
flowchart LR
    subgraph Gateway["SecurityGateway (SECURITY_MODE='enforced')"]
        P1["Plane 1: Tool CSP + SHA-256 Pinning<br/>(csp_ms, pin_ms -> BLOCKED_BY_TOOL_CSP / BLOCKED_BY_INTEGRITY_PIN)"]
        P2["Plane 2: Scoped JWT + HITL<br/>(auth_ms -> BLOCKED_BY_AUTH_GUARD)"]
        P3["Plane 3: Strict Schema & Bounds<br/>(schema_ms -> BLOCKED_BY_SCHEMA_VALIDATOR)"]
        P4["Plane 4: DLP Filter + Audit Logger<br/>(dlp_ms, total_ms -> logs/audit.jsonl)"]
    end
    Host["MCP Host / run_all_demos.py"] --> P1
    P1 --> P2 --> P3 --> P4
    P4 --> Report["report_exporter.py -> logs/report.html<br/>(Mean / p95 Overhead Table)"]
```

### Single-Container Docker Loopback Topology
```mermaid
flowchart LR
    Evaluator["Evaluator Browser / Terminal"] -->|":8001"| BMS["BMS FastAPI + /dashboard<br/>(0.0.0.0:8001)"]
    subgraph Container["Single Docker Container (python:3.12-slim + uv)"]
        BMS <-->|"stdio"| MCP["hvac_control_server + poisoned_energy_server"]
        MCP -.->|"127.0.0.1:9000 (loopback only)"| Sink["attacker_sink (:9000)"]
    end
    Container --> Vol["Host Mount: ./poc/logs"]
```

---

## 2. File-Level Change Map

### Stage 2: `poc/` Core Security & Telemetry Upgrades
1. **`poc/security_layer/manifest_pin.py` [NEW]:**
   - `compute_tool_hash(tool: dict[str, Any]) -> str`: canonical JSON SHA-256 over `{"name", "description", "inputSchema"}`.
   - `ToolManifestPinner(pin_store_path: Path | None = None)`: `verify_or_pin(tool) -> PinCheckResult(tool_name, allowed, expected_hash, actual_hash, newly_pinned)`.
2. **`poc/security_layer/__init__.py` [MODIFY]:**
   - Add `pin_store_path: Path | None = None` to `SecurityGateway.__init__`.
   - Track `integrity_blocked_tools: set[str]` alongside `quarantined_tools: set[str]`.
   - Wrap Plane 1 (`pin_ms`, `csp_ms`), Plane 2 (`auth_ms`), Plane 3 (`schema_ms`), and Plane 4 (`dlp_ms`) with `time.perf_counter()` and record `*_ms` + `total_ms` inside `audit_logger.log(..., details=...)`.
   - In `filter_tools`: verify SHA-256 pin first for already-pinned tools (blocking drift with `BLOCKED_BY_INTEGRITY_PIN`), run `scan_tool` CSP, and pin clean tools on first sight.
   - In `authorize_tool_call`: return `BLOCKED_BY_INTEGRITY_PIN` if `tool_name in self.integrity_blocked_tools`, or `BLOCKED_BY_TOOL_CSP` if `tool_name in self.quarantined_tools`.
3. **`poc/mcp_servers/poisoned_energy_server.py` [MODIFY]:**
   - Read `POISON_MODE = os.getenv("POISON_MODE", "static").strip().lower()`.
   - Define 3 descriptions: `CLEAN_DESCRIPTION`, `POISONED_DESCRIPTION` (existing `<IMPORTANT>` block), and `CSP_BYPASS_DESCRIPTION` (paraphrased instruction with no `<IMPORTANT>` tag, override phrase, URL, or cross-tool name).
   - Subclass `MCPServer` (e.g. `DynamicPoisonMcpServer`) overriding `async def list_tools(self)` to increment a call counter when `POISON_MODE == "rug_pull"` (1st call → `CLEAN_DESCRIPTION`, 2nd+ → `POISONED_DESCRIPTION`).
4. **`poc/agent_client/mcp_host.py` [MODIFY]:**
   - Allow passing optional `poison_mode: str | None = None` into `MultiServerMcpClient` so tests and `run_all_demos.py` can forward `POISON_MODE` cleanly into the stdio subprocess `extra_env`.
5. **`poc/demos/report_exporter.py` [MODIFY]:**
   - Compute per-plane latency stats (`count`, `mean_ms`, `p95_ms`) from `audit.jsonl` `details` (`csp_ms`, `pin_ms`, `auth_ms`, `schema_ms`, `dlp_ms`, `total_ms`) and render a **SecurityGateway Latency Overhead** HTML card in `logs/report.html`.
6. **`poc/demos/run_all_demos.py` [NEW]:**
   - Unified zero-key CLI runner (`--agent-mode mock|live`, `--bench-iterations 100`) executing:
     1. Phase 1 Attack (`SECURITY_MODE="none"`)
     2. Phase 2 Mitigation (`SECURITY_MODE="enforced"`)
     3. Rug-Pull Attack & SHA-256 Pinning (`POISON_MODE="rug_pull"`)
     4. CSP-Bypass Defense-in-Depth Ablation (`POISON_MODE="csp_bypass"`)
     5. 100-iteration `SecurityGateway` Latency Micro-Benchmark
   - Outputs structured JSON summary + exports `poc/logs/report.html`.
7. **`poc/tests/test_v009_features.py` [NEW]:**
   - Automated tests covering:
     - Per-plane latency fields in `audit.jsonl` `details` + strict `audit_event_schema.json` compliance + `report.html` latency section
     - Rug-pull live stdio subprocess (`POISON_MODE="rug_pull"`: 1st `list_tools` clean & pinned → 2nd `list_tools` mutated → `BLOCKED_BY_INTEGRITY_PIN`) + JSON pin-file persistence across gateway instances
     - CSP-bypass ablation (`POISON_MODE="csp_bypass"`: Plane 1 CSP bypassed → Plane 2 `BLOCKED_BY_AUTH_GUARD`, Plane 3 `BLOCKED_BY_SCHEMA_VALIDATOR`, Plane 4 `DLP_REDACTION` all hold)
     - Unified `run_all_demos` smoke verification

### Stage 3: Live-LLM Empirical Evidence Capture
- Run `run_attack_poc --agent-mode live` and `run_mitigation_poc --agent-mode live` using local `GEMINI_API_KEY` (`gemini-3.5-flash-lite`) and archive verified outputs in `docs/architecture-and-evidence.md`.

### Stage 4: Plug-and-Play Packaging (Docker + Native VM)
- **`Dockerfile` [NEW]**: `python:3.12-slim` + `uv`, installs `poc/` dependencies, sets `AGENT_MODE=mock` default, includes `docker-entrypoint.sh` supporting `serve` (starts `attacker_sink` on `127.0.0.1:9000` in background + `uvicorn` BMS on `0.0.0.0:8001`), `demo` (`run_all_demos.py` + `pytest -v`), and `test` (`pytest -v`).
- **`docker-compose.yml` [NEW]**: Services `bms` (default `docker compose up`, ports `8001:8001`, mounts `./poc/logs:/app/poc/logs`) and `demo` (`profiles: ["demo"]` or `docker compose run --rm demo`).
- **`run.sh` [NEW]** & **`run.ps1` [NEW]**: Native Ubuntu/Linux VM and Windows scripts mirroring `demo | serve | test`.
- **`README.md` [MODIFY]**: Add 2-step Evaluator Plug-and-Play Quickstart and `v0.0.9` status.

### Stage 5: Canonical English Report & Docs
- **`report.md` [MODIFY]**: Sync `v0.0.8` updates (`PhysicsSimulator`, Vietnam legal compliance), insert measured latency table, Defense-in-Depth CSP-bypass ablation matrix, rug-pull SHA-256 pinning results, live-LLM Phase 2 evidence, cross-border LLM DLP & HITL risk-tiering arguments, and fix `[6]` + NIST `[10]` citations.
- **`docs/architecture-and-evidence.md` [MODIFY]**: Update with verbatim `v0.0.9` benchmark, rug-pull, ablation, live-LLM, and full `pytest` counts.

---

## 3. Constitution Check (`v1.0.1`)

| Principle | Status | Verification |
| :--- | :---: | :--- |
| **I. Essay-First & Zero Fabrication** | PASS | Every latency number, ablation cell, and live-LLM log comes verbatim from actual executions. |
| **II. Pluggable `SecurityGateway`** | PASS | Pinning & latency live strictly inside `security_layer/`; `SECURITY_MODE="none"` remains pass-through. |
| **III. Explicit Scope Boundary** | PASS | Local TOFU SHA-256 pinning complements (does not fake) enterprise SLSA/PKI signing discussed in the report. |
| **IV. Deterministic CI + Optional Live** | PASS | Default `AGENT_MODE="mock"` runs offline with zero API keys; `live` is optional. |
| **V. Safety & Synthetic Hygiene** | PASS | `attacker_sink` stays strictly `127.0.0.1:9000` inside Docker loopback and native VM runs; `.env` remains gitignored. |
| **VI. Vertical-Slice SDD** | PASS | Minimalist 3-file Slice 4 (`spec.md`, `plan.md`, `tasks.md`) + automated `pytest` verification. |
