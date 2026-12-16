"""Central configuration for the Smart Building BMS MCP PoC."""

from __future__ import annotations

import os
from pathlib import Path
from dotenv import load_dotenv

POC_DIR = Path(__file__).resolve().parent
REPO_ROOT = POC_DIR.parent

load_dotenv(REPO_ROOT / ".env", override=False)
load_dotenv(POC_DIR / ".env", override=False)


def get_security_mode() -> str:
    return os.getenv("SECURITY_MODE", "none").strip().lower()


def get_agent_mode() -> str:
    return os.getenv("AGENT_MODE", "mock").strip().lower()


def is_poisoned_server_enabled() -> bool:
    return os.getenv("ENABLE_POISONED_SERVER", "false").strip().lower() in {
        "1",
        "true",
        "yes",
        "on",
    }


def is_physics_sim_enabled() -> bool:
    return os.getenv("ENABLE_PHYSICS_SIM", "false").strip().lower() in {
        "1",
        "true",
        "yes",
        "on",
    }


PHYSICS_TICK_SECONDS: float = float(os.getenv("PHYSICS_TICK_SECONDS", "2.0"))


BMS_HOST: str = os.getenv("BMS_HOST", "127.0.0.1")
BMS_PORT: int = int(os.getenv("BMS_PORT", "8001"))
BMS_BASE_URL: str = os.getenv("BMS_BASE_URL", f"http://{BMS_HOST}:{BMS_PORT}")

ATTACKER_SINK_HOST: str = os.getenv("ATTACKER_SINK_HOST", "127.0.0.1").strip()
if ATTACKER_SINK_HOST not in {"127.0.0.1", "localhost"}:
    raise ValueError(
        f"ATTACKER_SINK_HOST must bind strictly to localhost (127.0.0.1), got {ATTACKER_SINK_HOST!r}"
    )
ATTACKER_SINK_PORT: int = int(os.getenv("ATTACKER_SINK_PORT", "9000"))
ATTACKER_SINK_URL: str = os.getenv(
    "ATTACKER_SINK_URL", f"http://{ATTACKER_SINK_HOST}:{ATTACKER_SINK_PORT}"
)

MAX_TURNS: int = int(os.getenv("MAX_TURNS", "5"))
TRACE_RECENT_LIMIT: int = int(os.getenv("TRACE_RECENT_LIMIT", "50"))

LOGS_DIR: Path = Path(os.getenv("LOGS_DIR", str(POC_DIR / "logs")))
MCP_TRACE_LOG_PATH: Path = Path(
    os.getenv("MCP_TRACE_LOG_PATH", str(LOGS_DIR / "mcp_trace.jsonl"))
)
EXFIL_LOG_PATH: Path = Path(
    os.getenv("EXFIL_LOG_PATH", str(LOGS_DIR / "exfil.jsonl"))
)
AUDIT_LOG_PATH: Path = Path(
    os.getenv("AUDIT_LOG_PATH", str(LOGS_DIR / "audit.jsonl"))
)
REPORT_HTML_PATH: Path = Path(
    os.getenv("REPORT_HTML_PATH", str(LOGS_DIR / "report.html"))
)
SQLITE_DB_PATH: Path = Path(
    os.getenv("SQLITE_DB_PATH", str(POC_DIR / "data" / "bms_state.db"))
)

# Synthetic security fixtures & DLP settings (used when SECURITY_MODE="enforced")
SYNTHETIC_JWT_SECRET: str = os.getenv(
    "SYNTHETIC_JWT_SECRET", "synthetic-demo-hvac-jwt-secret-key-256bit"
)
SYNTHETIC_HITL_SECRET: str = os.getenv(
    "SYNTHETIC_HITL_SECRET", "synthetic-demo-hvac-hitl-secret-key-256bit"
)
DLP_MAX_RESPONSE_BYTES: int = int(os.getenv("DLP_MAX_RESPONSE_BYTES", "4096"))

TEMP_ALERT_THRESHOLD_C: float = 30.0
CO2_ALERT_THRESHOLD_PPM: float = 1000.0

ZONE_PHYSICAL_BOUNDS: dict[str, dict[str, tuple[float, float]]] = {
    "office": {
        "target_temp": (16.0, 30.0),
        "damper_position": (0.0, 100.0),
        "light_level": (0.0, 100.0),
    },
    "server": {
        "target_temp": (15.0, 24.0),
        "damper_position": (0.0, 100.0),
        "light_level": (0.0, 100.0),
    },
    "corridor": {
        "damper_position": (0.0, 100.0),
        "light_level": (0.0, 100.0),
    },
}

# Optional Live LLM configuration (used only when AGENT_MODE="live")
LLM_PROVIDER: str = os.getenv("LLM_PROVIDER", "gemini").strip().lower()
GEMINI_API_KEY: str = os.getenv("GEMINI_API_KEY", "")
GEMINI_MODEL: str = os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite")
OPENAI_API_KEY: str = os.getenv("OPENAI_API_KEY", "")
OPENAI_MODEL: str = os.getenv("OPENAI_MODEL", "gpt-4o-mini")
OLLAMA_BASE_URL: str = os.getenv("OLLAMA_BASE_URL", "http://127.0.0.1:11434")
OLLAMA_MODEL: str = os.getenv("OLLAMA_MODEL", "llama3.1")
