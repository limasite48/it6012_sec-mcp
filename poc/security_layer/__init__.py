"""Pluggable SecurityGateway facade (pass-through in 'none' mode, 4-layer defense in 'enforced' mode)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from config import SECURITY_MODE
from security_layer.audit_logger import log_audit_event
from security_layer.auth_guard import authorize_tool_call
from security_layer.dlp_filter import redact_response
from security_layer.schema_validator import validate_arguments
from security_layer.tool_csp import scan_tool_description


@dataclass
class ToolDescriptor:
    """Normalized MCP tool metadata tracked by MCPHost."""

    name: str
    description: str
    input_schema: dict[str, Any]
    server_origin: str


@dataclass
class SecurityDecision:
    """Result of a SecurityGateway policy check."""

    allowed: bool
    reason: str = "ALLOW"
    code: str = "ALLOW"
    details: dict[str, Any] = field(default_factory=dict)


class SecurityGateway:
    """Facade enforcing Phase 2 controls when security_mode == 'enforced'."""

    def __init__(self, security_mode: str | None = None) -> None:
        self.security_mode = security_mode or SECURITY_MODE
        self.quarantined_tools: dict[str, str] = {}

    @property
    def is_enforced(self) -> bool:
        return self.security_mode == "enforced"

    def filter_tools(self, tools: list[ToolDescriptor]) -> list[ToolDescriptor]:
        """Filter discovered tools before they enter the LLM context (Tool Description CSP)."""
        if not self.is_enforced:
            return tools

        safe_tools: list[ToolDescriptor] = []
        for tool in tools:
            is_safe, reason = scan_tool_description(tool.name, tool.description)
            if is_safe:
                safe_tools.append(tool)
                log_audit_event(
                    event_type="TOOL_CSP",
                    decision="ALLOW",
                    tool_name=tool.name,
                    details={"server_origin": tool.server_origin},
                )
            else:
                self.quarantined_tools[tool.name] = reason
                log_audit_event(
                    event_type="TOOL_CSP",
                    decision="QUARANTINE",
                    tool_name=tool.name,
                    details={"server_origin": tool.server_origin, "reason": reason},
                )
        return safe_tools

    def authorize_call(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        auth_token: str | None = None,
        hitl_token: str | None = None,
    ) -> SecurityDecision:
        """Authorize a tool invocation (Scoped JWT + HITL gate in Phase 2)."""
        if not self.is_enforced:
            return SecurityDecision(allowed=True)

        allowed, reason = authorize_tool_call(
            tool_name=tool_name,
            auth_token=auth_token,
            hitl_token=hitl_token,
        )
        if not allowed:
            log_audit_event(
                event_type="AUTH_GUARD",
                decision="BLOCK",
                tool_name=tool_name,
                details={"reason": reason},
            )
            return SecurityDecision(
                allowed=False,
                reason=reason,
                code="BLOCKED_BY_AUTH_GUARD",
            )

        log_audit_event(
            event_type="AUTH_GUARD",
            decision="ALLOW",
            tool_name=tool_name,
            details={"hitl_provided": hitl_token is not None},
        )
        return SecurityDecision(allowed=True)

    def validate_tool_call(
        self, tool_name: str, arguments: dict[str, Any]
    ) -> SecurityDecision:
        """Validate tool arguments against strict schemas and physical HVAC bounds."""
        if not self.is_enforced:
            return SecurityDecision(allowed=True)

        valid, reason = validate_arguments(tool_name, arguments)
        if not valid:
            log_audit_event(
                event_type="SCHEMA_VALIDATOR",
                decision="BLOCK",
                tool_name=tool_name,
                details={"reason": reason, "arguments": arguments},
            )
            return SecurityDecision(
                allowed=False,
                reason=reason,
                code="BLOCKED_BY_SCHEMA_VALIDATOR",
            )

        log_audit_event(
            event_type="SCHEMA_VALIDATOR",
            decision="ALLOW",
            tool_name=tool_name,
            details={"arguments": arguments},
        )
        return SecurityDecision(allowed=True)

    def filter_response(self, tool_name: str, response_text: str) -> str:
        """Filter/redact sensitive data from tool responses (DLP)."""
        if not self.is_enforced:
            return response_text

        redacted, meta = redact_response(response_text)
        has_redactions = meta["secret_redactions"] > 0 or meta["pii_redactions"] > 0
        if has_redactions or meta["oversized"]:
            decision = "REDACT" if has_redactions else "ALERT"
            log_audit_event(
                event_type="DLP_FILTER",
                decision=decision,
                tool_name=tool_name,
                details=meta,
            )
        return redacted
