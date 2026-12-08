"""Pluggable SecurityGateway facade for the Smart Building BMS MCP PoC.

In Slice 1 (001-hvac-mcp-baseline) and Slice 2 (002-hvac-attack-poc),
SECURITY_MODE="none" configures SecurityGateway as a transparent pass-through.
Slice 3 (003-hvac-mitigation-poc) activates CSP, schema bounds, JWT/HITL,
DLP redaction, and immutable audit logging under SECURITY_MODE="enforced".
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from config import get_security_mode


@dataclass
class GatewayDecision:
    """Outcome of a SecurityGateway authorization check."""

    allowed: bool
    reason: str = "pass-through (SECURITY_MODE=none)"
    sanitized_args: dict[str, Any] = field(default_factory=dict)


class SecurityGateway:
    """Single mandatory routing point for MCP Host tool discovery and invocation."""

    def __init__(self, mode: str | None = None) -> None:
        self.mode = (mode or get_security_mode()).strip().lower()
        self.invocation_log: list[dict[str, Any]] = []

    def filter_tools(self, tools: list[Any]) -> list[Any]:
        """Inspect/filter discovered MCP tools (pass-through in 'none' mode)."""
        self.invocation_log.append(
            {"stage": "filter_tools", "mode": self.mode, "count": len(tools)}
        )
        return list(tools)

    def authorize_tool_call(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        context: dict[str, Any] | None = None,
    ) -> GatewayDecision:
        """Authorize and validate a tool call (pass-through in 'none' mode)."""
        self.invocation_log.append(
            {
                "stage": "authorize_tool_call",
                "mode": self.mode,
                "tool_name": tool_name,
            }
        )
        return GatewayDecision(allowed=True, sanitized_args=dict(arguments))

    def sanitize_tool_output(self, tool_name: str, result: Any) -> Any:
        """Inspect/redact tool output (pass-through in 'none' mode)."""
        self.invocation_log.append(
            {
                "stage": "sanitize_tool_output",
                "mode": self.mode,
                "tool_name": tool_name,
            }
        )
        return result
