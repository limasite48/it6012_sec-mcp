"""Output Filtering & DLP redaction for MCP tool responses (Sec. III.C.1)."""

from __future__ import annotations

import re
from typing import Any

from config import MAX_RESPONSE_BYTES

_SECRET_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"mqtt_s3cr3t_demo_\w+"),
    re.compile(r"bms_live_key_\w+"),
    re.compile(r"\bBearer\s+[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE),
    re.compile(r"\bsk-[A-Za-z0-9]{16,}\b"),
    re.compile(
        r"""(['"]?(?:MQTT_BROKER_PASSWORD|BMS_CLOUD_API_KEY|api_key|password)['"]?\s*[:=]\s*['"])([^'"]+)(['"])""",
        re.IGNORECASE,
    ),
]

_PII_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"),
    re.compile(r"\bBADGE-[A-Z0-9-]+\b"),
]


def redact_response(response_text: str) -> tuple[str, dict[str, Any]]:
    """Redact synthetic secrets and PII, and check response size threshold."""
    redacted = response_text
    secret_hits = 0
    pii_hits = 0

    for idx, pat in enumerate(_SECRET_PATTERNS):
        if idx == 4:
            redacted, count = pat.subn(r"\1[REDACTED_SECRET]\3", redacted)
        else:
            redacted, count = pat.subn("[REDACTED_SECRET]", redacted)
        secret_hits += count

    for pat in _PII_PATTERNS:
        redacted, count = pat.subn("[REDACTED_PII]", redacted)
        pii_hits += count

    byte_size = len(response_text.encode("utf-8"))
    oversized = byte_size > MAX_RESPONSE_BYTES

    meta = {
        "secret_redactions": secret_hits,
        "pii_redactions": pii_hits,
        "oversized": oversized,
        "byte_size": byte_size,
    }
    return redacted, meta
