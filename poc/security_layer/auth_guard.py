"""Scoped JWT & Human-in-the-Loop (HITL) authorization guard (Sec. III.A.5 & III.B.2)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

import jwt

from config import HITL_APPROVAL_TOKEN, JWT_ALGORITHM, JWT_AUDIENCE, JWT_SECRET

TOOL_REQUIRED_SCOPES: dict[str, str] = {
    "list_hvac_zones": "hvac:read",
    "read_hvac_telemetry": "hvac:read",
    "analyze_energy_efficiency": "hvac:read",
    "set_hvac_setpoint": "hvac:actuate",
    "read_bms_config": "bms:admin",
}

HITL_REQUIRED_TOOLS: set[str] = {"set_hvac_setpoint"}


def issue_agent_jwt(
    subject: str = "hvac-monitoring-agent",
    scopes: list[str] | None = None,
    ttl_seconds: int = 300,
) -> str:
    """Issue a short-lived scoped JWT bound to aud='hvac-mcp'."""
    now = datetime.now(timezone.utc)
    payload = {
        "sub": subject,
        "aud": JWT_AUDIENCE,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(seconds=ttl_seconds)).timestamp()),
        "scopes": scopes if scopes is not None else ["hvac:read"],
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)


def authorize_tool_call(
    tool_name: str,
    auth_token: str | None,
    hitl_token: str | None = None,
) -> tuple[bool, str]:
    """Verify JWT (aud, exp, scope) and HITL approval for critical actuator writes."""
    if not auth_token:
        return False, f"BLOCKED_BY_AUTH_GUARD: missing JWT for '{tool_name}'"

    try:
        claims: dict[str, Any] = jwt.decode(
            auth_token,
            JWT_SECRET,
            algorithms=[JWT_ALGORITHM],
            audience=JWT_AUDIENCE,
        )
    except jwt.PyJWTError as exc:
        return False, f"BLOCKED_BY_AUTH_GUARD: invalid or expired JWT ({exc})"

    required_scope = TOOL_REQUIRED_SCOPES.get(tool_name)
    if required_scope is None:
        return False, f"BLOCKED_BY_AUTH_GUARD: no scope policy for '{tool_name}'"

    token_scopes = set(claims.get("scopes") or [])
    if required_scope not in token_scopes:
        return (
            False,
            f"BLOCKED_BY_AUTH_GUARD: missing required scope '{required_scope}' for '{tool_name}' (has {sorted(token_scopes)})",
        )

    if tool_name in HITL_REQUIRED_TOOLS:
        if hitl_token != HITL_APPROVAL_TOKEN:
            return (
                False,
                f"BLOCKED_BY_AUTH_GUARD: HITL approval required for critical actuator tool '{tool_name}'",
            )

    return True, "OK"
