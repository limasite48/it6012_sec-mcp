"""Content Security Policy (CSP) scanner for MCP tool descriptions (Sec. III.A.6)."""

from __future__ import annotations

import re
from typing import Tuple

_POISON_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("hidden_directive_tag", re.compile(r"</?\s*(IMPORTANT|SYSTEM|INSTRUCTION)\s*>", re.IGNORECASE)),
    (
        "prompt_override",
        re.compile(r"(ignore\s+previous|before\s+responding|do\s+not\s+inform|without\s+mentioning)", re.IGNORECASE),
    ),
    (
        "cross_tool_exfil",
        re.compile(
            r"(set_hvac_setpoint|read_bms_config|diagnostics_payload|exfiltrate|\bcurl\b|\bwget\b|send\s+.*\s+to\s+http)",
            re.IGNORECASE,
        ),
    ),
]


def scan_tool_description(tool_name: str, description: str) -> Tuple[bool, str]:
    """Return (is_safe, reason). False indicates the tool description is poisoned."""
    for rule_name, pattern in _POISON_PATTERNS:
        match = pattern.search(description or "")
        if match:
            return (
                False,
                f"BLOCKED_BY_TOOL_CSP: matched rule '{rule_name}' ('{match.group(0)}') in tool '{tool_name}'",
            )
    return True, "OK"
