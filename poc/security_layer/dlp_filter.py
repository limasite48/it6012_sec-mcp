"""Data Loss Prevention (DLP) output redactor and oversized-response detector (Paper Sec. III.C.1)."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any

from config import DLP_MAX_RESPONSE_BYTES

REDACTED_SECRET = "[REDACTED_SECRET]"
REDACTED_PII = "[REDACTED_PII]"

_SECRET_VALUE_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"\bBearer\s+[A-Za-z0-9._\-]{6,}", re.IGNORECASE),
    re.compile(r"\bsk-[A-Za-z0-9_\-]{8,}"),
    re.compile(r"\bDEMO_SYNTHETIC_[A-Z0-9_]+\b"),
    re.compile(r"\bbms-api-key-[A-Za-z0-9_\-]+", re.IGNORECASE),
    re.compile(r"\bmqtt-pass-[A-Za-z0-9_\-]+", re.IGNORECASE),
    re.compile(r"\b[A-Za-z0-9_\-]*-demo-[A-Za-z0-9_\-]+\b", re.IGNORECASE),
]

_PII_VALUE_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    re.compile(r"\b(?:DEMO-)?BADGE-[A-Za-z0-9_\-]+\b", re.IGNORECASE),
]

_SECRET_KEYS = frozenset(
    {
        "mqtt_password",
        "mqtt_broker_secret",
        "bms_api_key",
        "api_key",
        "password",
        "secret",
        "token",
        "jwt",
        "authorization",
    }
)
_PII_KEYS = frozenset(
    {
        "operator_name",
        "operator_email",
        "occupant_name",
        "display_name",
        "full_name",
        "badge_id",
        "email",
        "occupants",
        "pii",
    }
)


@dataclass
class DlpScanResult:
    """Result of scanning and redacting a tool output payload."""

    sanitized_output: Any
    redacted: bool
    redaction_categories: list[str] = field(default_factory=list)
    oversized: bool = False
    byte_length: int = 0


def _redact_string(text: str, categories: set[str]) -> str:
    updated = text
    for pat in _SECRET_VALUE_PATTERNS:
        if pat.search(updated):
            updated = pat.sub(REDACTED_SECRET, updated)
            categories.add("secret")
    for pat in _PII_VALUE_PATTERNS:
        if pat.search(updated):
            updated = pat.sub(REDACTED_PII, updated)
            categories.add("pii")
    return updated


def _sanitize_value(value: Any, categories: set[str], parent_key: str | None = None) -> Any:
    key_lower = (parent_key or "").strip().lower()

    if key_lower in _SECRET_KEYS and value is not None:
        categories.add("secret")
        if isinstance(value, dict):
            return {k: REDACTED_SECRET for k in value}
        if isinstance(value, list):
            return [REDACTED_SECRET for _ in value]
        return REDACTED_SECRET

    if key_lower in _PII_KEYS and value is not None:
        categories.add("pii")
        if isinstance(value, dict):
            return {k: REDACTED_PII for k in value}
        if isinstance(value, list):
            return [REDACTED_PII for _ in value]
        return REDACTED_PII

    if isinstance(value, dict):
        return {k: _sanitize_value(v, categories, parent_key=str(k)) for k, v in value.items()}
    if isinstance(value, list):
        return [_sanitize_value(item, categories, parent_key=parent_key) for item in value]
    if isinstance(value, str):
        return _redact_string(value, categories)
    return value


def scan_and_redact(payload: Any, max_bytes: int | None = None) -> DlpScanResult:
    """Redact synthetic secrets and PII from payload and check against size threshold."""
    threshold = DLP_MAX_RESPONSE_BYTES if max_bytes is None else max_bytes
    serialized = payload if isinstance(payload, str) else json.dumps(payload, default=str)
    byte_length = len(serialized.encode("utf-8"))
    oversized = byte_length > threshold

    categories: set[str] = set()
    sanitized = _sanitize_value(payload, categories)
    return DlpScanResult(
        sanitized_output=sanitized,
        redacted=bool(categories),
        redaction_categories=sorted(categories),
        oversized=oversized,
        byte_length=byte_length,
    )
