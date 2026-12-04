"""Immutable structured JSONL audit trail (SIEM-ready) for Phase 2."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from config import AUDIT_LOG_PATH


def log_audit_event(
    event_type: str,
    decision: str,
    tool_name: str,
    details: dict[str, Any] | None = None,
    audit_path: Path = AUDIT_LOG_PATH,
) -> dict[str, Any]:
    """Append a structured security event to logs/audit.jsonl."""
    audit_path.parent.mkdir(parents=True, exist_ok=True)
    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event_type": event_type,
        "decision": decision,
        "tool_name": tool_name,
        "details": details or {},
    }
    with audit_path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")
    return record
