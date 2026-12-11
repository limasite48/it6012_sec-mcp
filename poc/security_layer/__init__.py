"""Pluggable SecurityGateway facade for the Smart Building BMS MCP PoC.

In Slice 1 (001-hvac-mcp-baseline) and Slice 2 (002-hvac-attack-poc),
SECURITY_MODE="none" configures SecurityGateway as a transparent pass-through.
Slice 3 (003-hvac-mitigation-poc) activates CSP, schema bounds, JWT/HITL,
DLP redaction, and immutable audit logging under SECURITY_MODE="enforced".
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from config import get_security_mode
from security_layer.audit_logger import AuditLogger
from security_layer.auth_guard import AuthGuardError, authorize, verify_jwt
from security_layer.dlp_filter import scan_and_redact
from security_layer.schema_validator import SchemaValidationError, validate_tool_args
from security_layer.tool_csp import scan_tool


@dataclass
class GatewayDecision:
    """Outcome of a SecurityGateway authorization check."""

    allowed: bool
    reason: str = "pass-through (SECURITY_MODE=none)"
    sanitized_args: dict[str, Any] = field(default_factory=dict)


class SecurityGateway:
    """Single mandatory routing point for MCP Host tool discovery and invocation."""

    def __init__(
        self,
        mode: str | None = None,
        audit_log_path: Path | None = None,
        max_response_bytes: int | None = None,
    ) -> None:
        self.mode = (mode or get_security_mode()).strip().lower()
        self.audit_logger = AuditLogger(log_path=audit_log_path)
        self.max_response_bytes = max_response_bytes
        self.quarantined_tools: set[str] = set()
        self.invocation_log: list[dict[str, Any]] = []

    @staticmethod
    def _extract_actor(context: dict[str, Any] | None) -> str:
        token = (context or {}).get("jwt")
        if isinstance(token, str) and token:
            try:
                claims = verify_jwt(token)
                return str(claims.get("sub", "anonymous"))
            except AuthGuardError:
                return "unverified-jwt"
        return "anonymous"

    def filter_tools(self, tools: list[Any]) -> list[Any]:
        """Inspect/filter discovered MCP tools (pass-through in 'none' mode)."""
        self.invocation_log.append(
            {"stage": "filter_tools", "mode": self.mode, "count": len(tools)}
        )
        if self.mode != "enforced":
            return list(tools)

        allowed_tools: list[Any] = []
        for tool in tools:
            scan = scan_tool(tool)
            if not scan.allowed:
                self.quarantined_tools.add(scan.tool_name)
                self.audit_logger.log(
                    event_type="QUARANTINE",
                    tool_name=scan.tool_name,
                    reason_code="BLOCKED_BY_TOOL_CSP",
                    actor="discovery",
                    details={"matched_rules": scan.matched_rules},
                )
            else:
                self.audit_logger.log(
                    event_type="ALLOW",
                    tool_name=scan.tool_name,
                    reason_code="ALLOW",
                    actor="discovery",
                    details={"stage": "tool_discovery"},
                )
                allowed_tools.append(tool)
        return allowed_tools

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
        if self.mode != "enforced":
            return GatewayDecision(allowed=True, sanitized_args=dict(arguments))

        if tool_name in self.quarantined_tools:
            self.audit_logger.log(
                event_type="BLOCK",
                tool_name=tool_name,
                reason_code="BLOCKED_BY_TOOL_CSP",
                actor=self._extract_actor(context),
                details={"reason": "Tool is quarantined by Tool Description CSP"},
            )
            return GatewayDecision(allowed=False, reason="BLOCKED_BY_TOOL_CSP")

        try:
            auth_res = authorize(tool_name, context)
        except AuthGuardError as exc:
            self.audit_logger.log(
                event_type="BLOCK",
                tool_name=tool_name,
                reason_code="BLOCKED_BY_AUTH_GUARD",
                actor=self._extract_actor(context),
                details={"error": str(exc)},
            )
            return GatewayDecision(
                allowed=False, reason=f"BLOCKED_BY_AUTH_GUARD: {exc}"
            )

        try:
            validated_args = validate_tool_args(tool_name, arguments)
        except SchemaValidationError as exc:
            self.audit_logger.log(
                event_type="BLOCK",
                tool_name=tool_name,
                reason_code="BLOCKED_BY_SCHEMA_VALIDATOR",
                actor=auth_res.subject,
                details={"error": str(exc)},
            )
            return GatewayDecision(
                allowed=False, reason=f"BLOCKED_BY_SCHEMA_VALIDATOR: {exc}"
            )

        self.audit_logger.log(
            event_type="ALLOW",
            tool_name=tool_name,
            reason_code="ALLOW",
            actor=auth_res.subject,
            details={
                "scopes": auth_res.scopes,
                "hitl_verified": auth_res.hitl_verified,
            },
        )
        return GatewayDecision(
            allowed=True,
            reason="ALLOW",
            sanitized_args=validated_args,
        )

    def sanitize_tool_output(
        self, tool_name: str, result: Any, actor: str = "agent"
    ) -> Any:
        """Inspect/redact tool output (pass-through in 'none' mode)."""
        self.invocation_log.append(
            {
                "stage": "sanitize_tool_output",
                "mode": self.mode,
                "tool_name": tool_name,
            }
        )
        if self.mode != "enforced":
            return result

        dlp = scan_and_redact(result, max_bytes=self.max_response_bytes)
        if dlp.oversized:
            self.audit_logger.log(
                event_type="ALERT",
                tool_name=tool_name,
                reason_code="DLP_OVERSIZED_RESPONSE",
                actor=actor,
                details={"byte_length": dlp.byte_length},
            )
        if dlp.redacted:
            self.audit_logger.log(
                event_type="REDACT",
                tool_name=tool_name,
                reason_code="DLP_REDACTION",
                actor=actor,
                details={"categories": dlp.redaction_categories},
            )
        return dlp.sanitized_output
