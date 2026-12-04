# Smart Building HVAC MCP Security PoC (`poc/`)

For full scenario descriptions, LLM API integration (`gemini`, `openai`, `ollama`), and project overview, see the root [README.md](../README.md).

## Quick Commands

```powershell
cd poc
uv sync --no-cache

# Phase 1: Attack PoC (SECURITY_MODE=none)
uv run --no-cache python -m demos.run_attack_poc

# Phase 2: Mitigation PoC (SECURITY_MODE=enforced)
uv run --no-cache python -m demos.run_mitigation_poc

# Automated Test Suite (8 tests)
uv run --no-cache pytest -v
```

Generated artifacts after running demos:
- `logs/report.html` — Self-contained IoT + MCP + Security Audit HTML report
- `logs/mcp_trace.jsonl` — Inbound/outbound MCP call trace
- `logs/audit.jsonl` — `SecurityGateway` decision log (`ALLOW`, `QUARANTINE`, `BLOCK`, `REDACT`, `ALERT`)
- `logs/exfil.jsonl` — Attacker sink log (populated in Phase 1; empty in Phase 2)
