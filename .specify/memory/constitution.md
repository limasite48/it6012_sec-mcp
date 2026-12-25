<!--
Sync Impact Report:
- Version change: 1.0.0 -> 1.0.1 (PATCH)
- Modified principles: Principle VI amended to authorize Slice 4 (004-expand-features) under a minimalist 3-file SDD layout (spec.md, plan.md, tasks.md) while retaining mandatory pytest verification.
- Added sections: None
- Removed sections: None
- Follow-up TODOs: None
-->
<!--
Sync Impact Report (1.0.0):
- Version change: template (unratified) -> 1.0.0 (initial ratification)
- Modified principles: Replaced template placeholders with 6 project-specific principles (I–VI)
- Added sections: Principle VI (Vertical-Slice SDD & Tech Stack Discipline), Technology Stack & Environment Constraints, SDD Workflow & Quality Gates, Governance
- Removed sections: None
- Follow-up TODOs: None
-->

# IT6012 Smart Building HVAC MCP Security PoC Constitution

## Core Principles

### I. Essay-First Grounding & Zero Fabrication (NON-NEGOTIABLE)

Every PoC component, attack vector, and mitigation control MUST map directly to Narajala & Habler (2025), *Enterprise-Grade Security for the Model Context Protocol (MCP): Frameworks and Mitigation Strategies* (`arXiv:2504.08623v2`, Sections II–V and Table I, referenced in `topic-paper/enterprise-security-MCP_en.html`), and MUST support Chapter 4 of `essay-outlines.md`. All Chapter 4 empirical results, console logs, JSONL audit/exfiltration excerpts, and test summaries MUST come strictly from actual, reproducible demo runs and `pytest` executions—never fabricated, extrapolated, or manually edited.

*Rationale:* The source code exists to empirically validate the academic essay's threat analysis and mitigation framework; fabricated outputs invalidate academic integrity.

### II. Pluggable Security Gateway (`NONE` vs. `ENFORCED`)

Core Smart Building HVAC simulation (`hvac_sim/`), MCP servers (`hvac_control_server`, `poisoned_energy_server`), and the user/agent prompt MUST remain identical across Baseline (`001`), Attack (`002`), and Mitigation (`003`) runs. All security enforcement MUST live in a pluggable `SecurityGateway` facade toggled exclusively via `SECURITY_MODE` (`"none"` vs. `"enforced"`).

*Rationale:* Isolating security controls in a single pluggable boundary proves that the mitigation framework stops real MCP threats without altering underlying OT/BMS logic or rigging the attack scenario.

### III. Explicit Scope Boundary (PoC vs. Essay-Only Controls)

The project MUST maintain a strict, documented boundary between controls implemented in the local PoC and enterprise-infrastructure controls analyzed only in the essay:
- **PoC-Implemented Controls:** Tool Description Content Security Policy (CSP), Strict Schema & Physical Safety Bounds Validation (`extra="forbid"`, `SafeZoneId` allowlist regex, and per-zone actuator range checks), Scoped JWT (`aud="hvac-mcp"`, `exp`, least-privilege scopes) + Per-Request Auth/Human-in-the-Loop (HITL) gate, DLP Output Redaction (`[REDACTED_SECRET]`, `[REDACTED_PII]`) + Response Size Alerting, and Immutable JSONL Audit/Trace Logging (`logs/audit.jsonl`, `logs/mcp_trace.jsonl`).
- **Essay-Only Controls (Out of PoC Scope):** Network segmentation / Istio service mesh `mTLS`, DPoP sender-constrained tokens, OS/container hardening (`seccomp`, AppArmor/SELinux, FIM, EDR), cryptographic code signing / SLSA supply chain, and ICAP DLP integration. These MUST be documented in Essay Chapter 3 (`Table 3.2`) rather than simulated as heavyweight infrastructure.

*Rationale:* Keeps the local PoC lightweight, deterministic, and runnable on a single workstation while preserving full theoretical coverage in the essay.

### IV. Deterministic CI + Optional Live LLM Dual-Mode

`AGENT_MODE="mock"` (`MockLLMClient`) MUST be the default execution mode for automated `pytest` verification and reproducible Chapter 4 baseline capture. `AGENT_MODE="live"` (supporting Google Gemini, Ollama, and OpenAI) SHOULD be supported as an optional empirical evaluation mode and MUST NEVER be a prerequisite or blocker for CI test passage.

*Rationale:* Live commercial LLMs introduce API-key dependencies, latency, and non-determinism; a deterministic mock ReAct client guarantees repeatable verification across all SDD slices.

### V. Safety & Synthetic Data Hygiene (NON-NEGOTIABLE)

All credentials, API keys, JWT signing secrets, and occupancy/badge PII MUST be clearly marked synthetic demo fixtures. No real credentials, production tokens, or external network exfiltration targets may ever be committed or contacted. The `attacker_sink` HTTP listener MUST bind strictly to localhost (`127.0.0.1`).

*Rationale:* Prevents accidental credential exposure or unintended external network traffic while faithfully demonstrating data exfiltration mechanics.

### VI. Vertical-Slice SDD & Tech Stack Discipline

Development MUST proceed in vertical slices—`001-hvac-mcp-baseline`, `002-hvac-attack-poc`, `003-hvac-mitigation-poc`, and `004-expand-features`—following the `<spec-kit>` SDD pipeline. Slices `001`–`003` use the full pipeline (`specify → clarify → plan → checklist → tasks → analyze → implement → converge`); Slice `004-expand-features` MAY use a minimalist 3-file SDD layout (`spec.md`, `plan.md`, `tasks.md`) to balance rigor with delivery deadlines. Every slice MUST ship with automated `pytest` tests verifying its acceptance criteria before advancing.

## Technology Stack & Environment Constraints

- **Language & Package Manager:** Python `3.12+` managed by `uv` (`poc/pyproject.toml`).
- **MCP SDK & Transport:** Official Python MCP SDK `mcp==2.3.0` (`MCPServer` from `mcp.server.mcpserver`, `ClientSession`, `stdio_client`) over unbuffered stdio subprocesses.
- **Web, Validation & Auth:** `FastAPI` + `Uvicorn` (HVAC Simulator `:8001` with `/dashboard` and `/traces/recent`; `attacker_sink` `:9000`), `Pydantic` (`ConfigDict(extra="forbid")`), `PyJWT`, `httpx`, and `python-dotenv`.
- **Testing & Observability:** `pytest` + `pytest-asyncio`, structured JSONL logs (`logs/mcp_trace.jsonl`, `logs/exfil.jsonl`, `logs/audit.jsonl`), and static HTML report export (`logs/report.html`).

## SDD Workflow & Quality Gates

- **Specification Before Code:** No Python source files under `poc/` may be implemented for a slice until its `spec.md`, `plan.md`, and `tasks.md` pass Constitution Check and `/speckit-analyze`.
- **Phase Integrity:** Slice 2 (`002-hvac-attack-poc`) MUST prove `CRITICAL_OVERHEAT_MALFUNCTION` and secret/PII exfiltration under `SECURITY_MODE="none"`; Slice 3 (`003-hvac-mitigation-poc`) MUST neutralize both under `SECURITY_MODE="enforced"` with zero leaked secrets and `zone_server_room` remaining `SAFE`.

## Governance

- **Supremacy:** This constitution supersedes ad-hoc implementation choices; any deviation in `spec.md`, `plan.md`, or `poc/` MUST be justified in the plan's Complexity Tracking table or amended here first.
- **Amendment & Versioning Policy:** Amendments follow semantic versioning (`MAJOR`: incompatible principle removal/redefinition; `MINOR`: new principle or material expansion; `PATCH`: wording/clarification refinements) and MUST update `Last Amended` in ISO `YYYY-MM-DD` format.
- **Compliance Review:** Every `/speckit-plan` and `/speckit-analyze` run MUST verify alignment with Principles I–VI before `/speckit-implement`.

**Version**: 1.0.1 | **Ratified**: 2026-12-08 | **Last Amended**: 2026-12-25
