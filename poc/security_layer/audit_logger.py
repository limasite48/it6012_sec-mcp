"""Immutable append-only structured JSONL audit logger (Paper Sec. III.C.2)."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from config import AUDIT_LOG_PATH

VALID_EVENT_TYPES = frozenset({"ALLOW", "QUARANTINE", "BLOCK", "REDACT", "ALERT"})


def _utc_now() -> str:
    return datetime.now().astimezone().isoformat()


class AuditLogger:
    """Append-only structured JSONL logger writing security events to logs/audit.jsonl."""

    def __init__(self, log_path: Path | None = None) -> None:
        self.log_path = log_path or AUDIT_LOG_PATH

    def log(
        self,
        event_type: str,
        tool_name: str,
        reason_code: str,
        actor: str = "system",
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Validate and append a structured audit event as a discrete JSONL line."""
        if event_type not in VALID_EVENT_TYPES:
            raise ValueError(
                f"Invalid audit event_type {event_type!r}; expected one of {sorted(VALID_EVENT_TYPES)}"
            )

        record: dict[str, Any] = {
            "timestamp": _utc_now(),
            "event_type": event_type,
            "tool_name": tool_name or "*",
            "reason_code": reason_code,
            "actor": actor or "anonymous",
            "details": dict(details or {}),
        }
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        with self.log_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, default=str) + "\n")
        return record
