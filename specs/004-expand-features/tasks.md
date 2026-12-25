# Tasks: `004-expand-features` (`v0.0.9`)

**Spec:** [spec.md](spec.md) | **Plan:** [plan.md](plan.md)

---

## Stage 1 — Quality & Workflow (Minimalist SDD)
- [x] **T1.1** Patch `.specify/memory/constitution.md` (`v1.0.0 → v1.0.1`) to authorize Slice `004-expand-features` under a minimalist 3-file SDD layout.
- [x] **T1.2** Create `specs/004-expand-features/spec.md` with user stories, acceptance criteria, and backward-compatible contracts.
- [x] **T1.3** Create `specs/004-expand-features/plan.md` with architecture diagrams, file map, and Constitution check.
- [x] **T1.4** Create `specs/004-expand-features/tasks.md` (this checklist) and verify `git status`.

## Stage 2 — `poc/` Core Security & Telemetry Upgrades
- [x] **T2.1** Implement `poc/security_layer/manifest_pin.py` (`compute_tool_hash`, `ToolManifestPinner` with in-memory TOFU + optional JSON `pin_store_path`).
- [x] **T2.2** Update `poc/security_layer/__init__.py` to integrate `ToolManifestPinner` (`BLOCKED_BY_INTEGRITY_PIN`) and `time.perf_counter()` per-plane telemetry (`csp_ms`, `pin_ms`, `auth_ms`, `schema_ms`, `dlp_ms`, `total_ms` inside `details`).
- [x] **T2.3** Update `poc/mcp_servers/poisoned_energy_server.py` and `poc/agent_client/mcp_host.py` to support `POISON_MODE` (`static` | `rug_pull` | `csp_bypass`).
- [x] **T2.4** Update `poc/demos/report_exporter.py` to render per-plane mean/p95 latency summary in `poc/logs/report.html`.
- [x] **T2.5** Implement `poc/demos/run_all_demos.py` (Phase 1, Phase 2, Rug-Pull, CSP-Bypass Ablation, 100-iteration Latency Micro-Benchmark, zero-key `mock` default).
- [x] **T2.6** Add `poc/tests/test_v009_features.py` and run full `uv run pytest -v` (confirm all 22 existing + new tests pass with exit code `0`).

## Stage 3 — Live-LLM (`gemini-3.5-flash-lite`) Empirical Evidence Capture
- [x] **T3.1** Execute `uv run python -m demos.run_attack_poc --agent-mode live` and record verified Phase 1 live summary.
- [x] **T3.2** Execute `uv run python -m demos.run_mitigation_poc --agent-mode live` and record verified Phase 2 live summary + `audit.jsonl` excerpt.

## Stage 4 — Plug-and-Play Packaging (Docker + Native VM)
- [x] **T4.1** Create `Dockerfile`, `docker-entrypoint.sh`, and `docker-compose.yml` (single-container loopback preserving `127.0.0.1:9000`, host-exposed `:8001`, `./poc/logs` mount, `demo` profile).
- [x] **T4.2** Create native `run.sh` (Ubuntu/Linux VM) and `run.ps1` (Windows) supporting `demo`, `serve`, and `test`.
- [x] **T4.3** Update `README.md` with 2-step Evaluator Plug-and-Play Quickstart and `v0.0.9` feature summary.
- [x] **T4.4** Verify `run.ps1 test` / `run.ps1 demo` (and Docker build if Docker daemon is available locally).

## Stage 5 — Canonical English Report & Documentation
- [x] **T5.1** Update `docs/architecture-and-evidence.md` with verbatim `v0.0.9` latency benchmarks, rug-pull & ablation outputs, live-LLM captures, and updated `pytest` baseline.
- [x] **T5.2** Update `report.md` (canonical English draft) with `v0.0.8` parity (`PhysicsSimulator`, Vietnam legal mapping), `v0.0.9` tables & arguments (latency, Defense-in-Depth ablation, rug-pull SHA-256 pinning, cross-border LLM DLP, HITL risk-tiering, indirect data poisoning), and fix `[6]` + NIST `[10]` citations.
- [x] **T5.3** Final cleanliness check (`git status`, confirm `poc/.env` is not tracked, confirm all tests pass).

## Post-Testing Refinements (Completed)
- [x] **T6.1** Remove built-in preset buttons from `/dashboard`; reframe prompts strictly as manual demo scenarios in `README.md`.
- [x] **T6.2** Sort `/audit/recent` & `/traces/recent` newest-first; add collapsible red Security Alert banner (**Hide / Show Alert**) and one-click `Export / Print Report` (`GET /report/export` → printable `report.html`).
- [x] **T6.3** Switch all log/DB/report timestamps to local `UTC+7` (`datetime.now().astimezone().isoformat()`, `TZ=ICT-7` in Docker).
- [x] **T6.4** Fix `mcp==2.3.0` `t.input_schema` forwarding in `mcp_host.py` so live `gemini-3.5-flash-lite` receives exact parameter schemas (`zone_id`, `device`, `state`, etc.).
- [x] **T6.5** Add concise interactive HITL approval bar (`tool_name(args) | Approve / Reject`) on `/dashboard` for `set_hvac_setpoint` and `set_zone_device` (`POST /hitl/{request_id}/decision`) with Plane 3 fail-safe and automated test (`29/29` passing, `0` warnings).
