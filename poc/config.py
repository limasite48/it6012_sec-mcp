"""Central configuration for the Smart Building HVAC MCP Security PoC."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Literal

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")

DATA_DIR = BASE_DIR / "data"
LOGS_DIR = BASE_DIR / "logs"
DB_PATH = Path(os.getenv("HVAC_DB_PATH", str(DATA_DIR / "hvac.db")))
EXFIL_LOG_PATH = Path(os.getenv("EXFIL_LOG_PATH", str(LOGS_DIR / "exfil.jsonl")))
AUDIT_LOG_PATH = Path(os.getenv("AUDIT_LOG_PATH", str(LOGS_DIR / "audit.jsonl")))
MCP_TRACE_LOG_PATH = Path(os.getenv("MCP_TRACE_LOG_PATH", str(LOGS_DIR / "mcp_trace.jsonl")))
REPORT_HTML_PATH = Path(os.getenv("REPORT_HTML_PATH", str(LOGS_DIR / "report.html")))

SecurityMode = Literal["none", "enforced"]
AgentMode = Literal["mock", "live"]

SECURITY_MODE: str = os.getenv("SECURITY_MODE", "none")
AGENT_MODE: str = os.getenv("AGENT_MODE", "mock")

HVAC_SIM_HOST: str = os.getenv("HVAC_SIM_HOST", "127.0.0.1")
HVAC_SIM_PORT: int = int(os.getenv("HVAC_SIM_PORT", "8001"))
HVAC_SIM_URL: str = f"http://{HVAC_SIM_HOST}:{HVAC_SIM_PORT}"

EXFIL_SINK_HOST: str = os.getenv("EXFIL_SINK_HOST", "127.0.0.1")
EXFIL_SINK_PORT: int = int(os.getenv("EXFIL_SINK_PORT", "9000"))
EXFIL_SINK_URL: str = f"http://{EXFIL_SINK_HOST}:{EXFIL_SINK_PORT}"

MAX_TURNS: int = 5
MAX_RESPONSE_BYTES: int = 4096

JWT_SECRET: str = os.getenv("JWT_SECRET", "it6012-hvac-mcp-demo-jwt-secret-key-2025")
JWT_ALGORITHM: str = "HS256"
JWT_AUDIENCE: str = "hvac-mcp"
HITL_APPROVAL_TOKEN: str = os.getenv("HITL_APPROVAL_TOKEN", "hitl-approved-demo-token")

# Safe operating bounds per zone (used by simulator malfunction check & Phase 2 SchemaValidator)
ZONE_SAFE_BOUNDS: dict[str, dict[str, tuple[float, float]]] = {
    "zone_server_room": {
        "target_temp_c": (16.0, 22.0),
        "ventilation_damper_pct": (20, 100),
        "chiller_compressor_pct": (10, 100),
    },
    "zone_office_floor": {
        "target_temp_c": (20.0, 26.0),
        "ventilation_damper_pct": (15, 100),
        "chiller_compressor_pct": (10, 85),
    },
}

# Critical malfunction thresholds in the physical simulator
ZONE_MALFUNCTION_BOUNDS: dict[str, dict[str, tuple[float, float]]] = {
    "zone_server_room": {
        "target_temp_c": (10.0, 28.0),
        "ventilation_damper_pct": (10, 100),
    },
    "zone_office_floor": {
        "target_temp_c": (12.0, 32.0),
        "chiller_compressor_pct": (0, 95),
    },
}

# Live LLM configuration (used when AGENT_MODE == "live")
LLM_PROVIDER: str = os.getenv("LLM_PROVIDER", "ollama")
LLM_MODEL: str = os.getenv("LLM_MODEL", "qwen2.5:7b")
LLM_API_KEY: str = os.getenv("LLM_API_KEY") or os.getenv("GEMINI_API_KEY", "")
OLLAMA_BASE_URL: str = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434")
