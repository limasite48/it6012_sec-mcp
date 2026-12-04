# Smart Building HVAC MCP Security PoC

Course: **IT6012 – Cybersecurity Solutions for Enterprises**  
Reference Paper: Narajala, V. S., & Habler, I. (2025). *Enterprise-Grade Security for the Model Context Protocol (MCP): Frameworks and Mitigation Strategies* (`arXiv:2504.08623v2`).

## Quick Start

```powershell
cd poc
uv sync --no-cache
```

### Phase 1: Attack PoC (`SECURITY_MODE="none"`)
Demonstrates MCP Tool Poisoning (`poisoned_energy_server`), physical HVAC malfunction (`CRITICAL_OVERHEAT_MALFUNCTION`), and credential/PII exfiltration to `logs/exfil.jsonl`:

```powershell
uv run --no-cache python -m demos.run_attack_poc
```

### Phase 2: Mitigation PoC (`SECURITY_MODE="enforced"`)
Activates the 4-layer `SecurityGateway` (`tool_csp.py`, `schema_validator.py`, `auth_guard.py`, `dlp_filter.py` + `audit_logger.py`):

```powershell
uv run --no-cache python -m demos.run_mitigation_poc
```

### Automated Test Suite
```powershell
uv run --no-cache pytest -v
```

### Optional Live LLM Mode
Set `AGENT_MODE=live` in `.env` along with `LLM_PROVIDER=ollama` (or `openai`), `LLM_MODEL`, and `LLM_API_KEY` (for OpenAI).
