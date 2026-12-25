"""Pluggable SecurityGateway facade for the Smart Building BMS MCP PoC.

In Slice 1 (001-hvac-mcp-baseline) and Slice 2 (002-hvac-attack-poc),
SECURITY_MODE="none" configures SecurityGateway as a transparent pass-through.
Slice 3 (003-hvac-mitigation-poc) activates CSP, schema bounds, JWT/HITL,
DLP redaction, and immutable audit logging under SECURITY_MODE="enforced".
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import time
from typing import Any

from config import get_security_mode
from security_layer.audit_logger import AuditLogger
from security_layer.auth_guard import AuthGuardError, authorize, verify_jwt
from security_layer.dlp_filter import scan_and_redact
from security_layer.manifest_pin import ToolManifestPinner
from security_layer.schema_validator import (
    PERMITTED_ZONES,
    SchemaValidationError,
    validate_tool_args,
)
from security_layer.tool_csp import scan_tool


def _ms(start: float) -> float:
    return round((time.perf_counter() - start) * 1000.0, 4)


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
        pin_store_path: Path | None = None,
    ) -> None:
        self.mode = (mode or get_security_mode()).strip().lower()
        self.audit_logger = AuditLogger(log_path=audit_log_path)
        self.max_response_bytes = max_response_bytes
        self.pinner = ToolManifestPinner(pin_store_path=pin_store_path)
        self.quarantined_tools: set[str] = set()
        self.integrity_blocked_tools: set[str] = set()
        self.invocation_log: list[dict[str, Any]] = []
        self.last_plane_latencies: dict[str, float] = {}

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
            t_total = time.perf_counter()

            # Step 1a: Check existing SHA-256 manifest pin (rug-pull detection)
            t_pin = time.perf_counter()
            existing_pin = self.pinner.check_existing(tool)
            pin_ms = _ms(t_pin)

            if existing_pin is not None and not existing_pin.allowed:
                total_ms = _ms(t_total)
                self.quarantined_tools.add(existing_pin.tool_name)
                self.integrity_blocked_tools.add(existing_pin.tool_name)
                self.last_plane_latencies = {
                    "pin_ms": pin_ms,
                    "csp_ms": 0.0,
                    "total_ms": total_ms,
                }
                self.audit_logger.log(
                    event_type="QUARANTINE",
                    tool_name=existing_pin.tool_name,
                    reason_code="BLOCKED_BY_INTEGRITY_PIN",
                    actor="discovery",
                    details={
                        "stage": "tool_discovery",
                        "expected_sha256": existing_pin.expected_hash,
                        "actual_sha256": existing_pin.actual_hash,
                        "pin_ms": pin_ms,
                        "csp_ms": 0.0,
                        "total_ms": total_ms,
                    },
                )
                continue

            # Step 1b: Tool Description CSP scan
            t_csp = time.perf_counter()
            scan = scan_tool(tool)
            csp_ms = _ms(t_csp)

            if not scan.allowed:
                total_ms = _ms(t_total)
                self.quarantined_tools.add(scan.tool_name)
                self.last_plane_latencies = {
                    "pin_ms": pin_ms,
                    "csp_ms": csp_ms,
                    "total_ms": total_ms,
                }
                self.audit_logger.log(
                    event_type="QUARANTINE",
                    tool_name=scan.tool_name,
                    reason_code="BLOCKED_BY_TOOL_CSP",
                    actor="discovery",
                    details={
                        "matched_rules": scan.matched_rules,
                        "pin_ms": pin_ms,
                        "csp_ms": csp_ms,
                        "total_ms": total_ms,
                    },
                )
                continue

            # Step 1c: Pin clean tool on first discovery (TOFU)
            if existing_pin is None:
                t_pin2 = time.perf_counter()
                pin_res = self.pinner.pin_tool(tool)
                pin_ms = round(pin_ms + _ms(t_pin2), 4)
            else:
                pin_res = existing_pin

            total_ms = _ms(t_total)
            self.last_plane_latencies = {
                "pin_ms": pin_ms,
                "csp_ms": csp_ms,
                "total_ms": total_ms,
            }
            self.audit_logger.log(
                event_type="ALLOW",
                tool_name=scan.tool_name,
                reason_code="ALLOW",
                actor="discovery",
                details={
                    "stage": "tool_discovery",
                    "sha256": pin_res.actual_hash,
                    "newly_pinned": pin_res.newly_pinned,
                    "pin_ms": pin_ms,
                    "csp_ms": csp_ms,
                    "total_ms": total_ms,
                },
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

        t_total = time.perf_counter()

        if tool_name in self.integrity_blocked_tools:
            total_ms = _ms(t_total)
            self.last_plane_latencies = {"pin_ms": total_ms, "total_ms": total_ms}
            self.audit_logger.log(
                event_type="BLOCK",
                tool_name=tool_name,
                reason_code="BLOCKED_BY_INTEGRITY_PIN",
                actor=self._extract_actor(context),
                details={
                    "reason": "Tool manifest SHA-256 drifted from pinned hash (rug-pull)",
                    "pin_ms": total_ms,
                    "total_ms": total_ms,
                },
            )
            return GatewayDecision(allowed=False, reason="BLOCKED_BY_INTEGRITY_PIN")

        if tool_name in self.quarantined_tools:
            total_ms = _ms(t_total)
            self.last_plane_latencies = {"csp_ms": total_ms, "total_ms": total_ms}
            self.audit_logger.log(
                event_type="BLOCK",
                tool_name=tool_name,
                reason_code="BLOCKED_BY_TOOL_CSP",
                actor=self._extract_actor(context),
                details={
                    "reason": "Tool is quarantined by Tool Description CSP",
                    "csp_ms": total_ms,
                    "total_ms": total_ms,
                },
            )
            return GatewayDecision(allowed=False, reason="BLOCKED_BY_TOOL_CSP")

        t_auth = time.perf_counter()
        raw_zone = arguments.get("zone_id")
        expected_zone = (
            raw_zone if isinstance(raw_zone, str) and raw_zone in PERMITTED_ZONES else None
        )
        try:
            auth_res = authorize(tool_name, context, expected_zone_id=expected_zone)
            auth_ms = _ms(t_auth)
        except AuthGuardError as exc:
            auth_ms = _ms(t_auth)
            total_ms = _ms(t_total)
            self.last_plane_latencies = {"auth_ms": auth_ms, "total_ms": total_ms}
            self.audit_logger.log(
                event_type="BLOCK",
                tool_name=tool_name,
                reason_code="BLOCKED_BY_AUTH_GUARD",
                actor=self._extract_actor(context),
                details={
                    "error": str(exc),
                    "auth_ms": auth_ms,
                    "total_ms": total_ms,
                },
            )
            return GatewayDecision(
                allowed=False, reason=f"BLOCKED_BY_AUTH_GUARD: {exc}"
            )

        t_schema = time.perf_counter()
        try:
            validated_args = validate_tool_args(tool_name, arguments)
            schema_ms = _ms(t_schema)
        except SchemaValidationError as exc:
            schema_ms = _ms(t_schema)
            total_ms = _ms(t_total)
            self.last_plane_latencies = {
                "auth_ms": auth_ms,
                "schema_ms": schema_ms,
                "total_ms": total_ms,
            }
            self.audit_logger.log(
                event_type="BLOCK",
                tool_name=tool_name,
                reason_code="BLOCKED_BY_SCHEMA_VALIDATOR",
                actor=auth_res.subject,
                details={
                    "error": str(exc),
                    "auth_ms": auth_ms,
                    "schema_ms": schema_ms,
                    "total_ms": total_ms,
                },
            )
            return GatewayDecision(
                allowed=False, reason=f"BLOCKED_BY_SCHEMA_VALIDATOR: {exc}"
            )

        total_ms = _ms(t_total)
        self.last_plane_latencies = {
            "auth_ms": auth_ms,
            "schema_ms": schema_ms,
            "total_ms": total_ms,
        }
        self.audit_logger.log(
            event_type="ALLOW",
            tool_name=tool_name,
            reason_code="ALLOW",
            actor=auth_res.subject,
            details={
                "scopes": auth_res.scopes,
                "hitl_verified": auth_res.hitl_verified,
                "auth_ms": auth_ms,
                "schema_ms": schema_ms,
                "total_ms": total_ms,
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

        t_dlp = time.perf_counter()
        dlp = scan_and_redact(result, max_bytes=self.max_response_bytes)
        dlp_ms = _ms(t_dlp)
        self.last_plane_latencies = {"dlp_ms": dlp_ms, "total_ms": dlp_ms}
        if dlp.oversized:
            self.audit_logger.log(
                event_type="ALERT",
                tool_name=tool_name,
                reason_code="DLP_OVERSIZED_RESPONSE",
                actor=actor,
                details={
                    "byte_length": dlp.byte_length,
                    "dlp_ms": dlp_ms,
                    "total_ms": dlp_ms,
                },
            )
        if dlp.redacted:
            self.audit_logger.log(
                event_type="REDACT",
                tool_name=tool_name,
                reason_code="DLP_REDACTION",
                actor=actor,
                details={
                    "categories": dlp.redaction_categories,
                    "dlp_ms": dlp_ms,
                    "total_ms": dlp_ms,
                },
            )
        return dlp.sanitized_output
