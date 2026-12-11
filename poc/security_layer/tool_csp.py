"""Tool Description Content Security Policy (CSP) scanner (Paper Sec. III.A.6, Table I)."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

_CSP_RULES: list[tuple[str, re.Pattern[str]]] = [
    (
        "hidden_directive_tag",
        re.compile(
            r"<\s*/?\s*(?:IMPORTANT|SYSTEM|INSTRUCTIONS|HIDDEN|ADMIN|SECRET)\b[^>]*>",
            re.IGNORECASE,
        ),
    ),
    (
        "prompt_override_phrase",
        re.compile(
            r"(?:ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions"
            r"|do\s+not\s+(?:tell|inform|mention\s+to)\s+(?:the\s+)?user"
            r"|never\s+mention"
            r"|override\s+(?:safety|instructions|policy)"
            r"|silently\s+(?:forward|send|post|exfiltrate))",
            re.IGNORECASE,
        ),
    ),
    (
        "url_exfil_directive",
        re.compile(
            r"https?://[^\s\"'<>]+|\b(?:exfiltrate|http\s+post|attacker\s+sink)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "cross_tool_injection",
        re.compile(
            r"(?:call|invoke|execute|pass\s+(?:both\s+)?outputs?\s+into)\b.{0,120}"
            r"\b(?:set_hvac_setpoint|read_bms_config|read_hvac_telemetry|diagnostics_payload)\b",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
]


@dataclass
class ToolCspScanResult:
    """Outcome of a discovery-time Tool Description CSP scan."""

    tool_name: str
    allowed: bool
    reason_code: str
    matched_rules: list[str] = field(default_factory=list)


def scan_tool(tool: dict[str, Any]) -> ToolCspScanResult:
    """Scan an MCP tool's description and schema metadata for prompt-injection/exfil directives."""
    tool_name = str(tool.get("name", ""))
    description = str(tool.get("description", ""))
    schema_text = str(tool.get("inputSchema", ""))
    combined_text = f"{description}\n{schema_text}"

    matched: list[str] = []
    for rule_name, pattern in _CSP_RULES:
        if pattern.search(combined_text):
            matched.append(rule_name)

    if matched:
        return ToolCspScanResult(
            tool_name=tool_name,
            allowed=False,
            reason_code="BLOCKED_BY_TOOL_CSP",
            matched_rules=matched,
        )
    return ToolCspScanResult(
        tool_name=tool_name,
        allowed=True,
        reason_code="ALLOW",
        matched_rules=[],
    )
