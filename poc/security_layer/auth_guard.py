"""Scoped PyJWT verification, least-privilege RBAC, and HITL approval guard (Paper Sec. III.A.5, III.B.2)."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

import jwt

from config import SYNTHETIC_HITL_SECRET, SYNTHETIC_JWT_SECRET

JWT_AUDIENCE = "hvac-mcp"
JWT_ALGORITHM = "HS256"

TOOL_SCOPES: dict[str, str] = {
    "list_hvac_zones": "hvac:read",
    "read_hvac_telemetry": "hvac:read",
    "set_hvac_setpoint": "hvac:actuate",
    "set_zone_device": "hvac:actuate",
    "read_bms_config": "bms:admin",
    "analyze_energy_efficiency": "hvac:read",
}

HITL_REQUIRED_TOOLS = frozenset({"set_hvac_setpoint"})


class AuthGuardError(PermissionError):
    """Raised when JWT verification, scope RBAC, or HITL approval fails."""


@dataclass
class AuthResult:
    """Verified caller identity and authorization metadata."""

    subject: str
    scopes: list[str] = field(default_factory=list)
    hitl_verified: bool = False


def issue_synthetic_jwt(
    sub: str,
    scopes: list[str],
    ttl_seconds: int = 300,
    aud: str = JWT_AUDIENCE,
    secret: str | None = None,
) -> str:
    """Issue a short-lived synthetic HS256 JWT for local PoC authorization."""
    now = datetime.now(timezone.utc)
    payload = {
        "sub": sub,
        "aud": aud,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(seconds=ttl_seconds)).timestamp()),
        "scopes": list(scopes),
    }
    return jwt.encode(payload, secret or SYNTHETIC_JWT_SECRET, algorithm=JWT_ALGORITHM)


def issue_hitl_token(
    zone_id: str,
    action: str = "set_hvac_setpoint",
    ttl_seconds: int = 120,
    secret: str | None = None,
) -> str:
    """Issue a short-lived synthetic Human-in-the-Loop (HITL) approval token."""
    now = datetime.now(timezone.utc)
    payload = {
        "sub": "human-operator",
        "aud": "hvac-hitl",
        "action": action,
        "zone_id": zone_id,
        "exp": int((now + timedelta(seconds=ttl_seconds)).timestamp()),
    }
    return jwt.encode(payload, secret or SYNTHETIC_HITL_SECRET, algorithm=JWT_ALGORITHM)


def _extract_scopes(claims: dict[str, Any]) -> list[str]:
    raw_scopes = claims.get("scopes")
    if isinstance(raw_scopes, list):
        return [str(s) for s in raw_scopes]
    raw_scope = claims.get("scope", "")
    if isinstance(raw_scope, str) and raw_scope.strip():
        return raw_scope.strip().split()
    return []


def verify_jwt(token: str, secret: str | None = None) -> dict[str, Any]:
    """Verify signature, expiration, and aud='hvac-mcp' on an incoming JWT."""
    try:
        return jwt.decode(
            token,
            secret or SYNTHETIC_JWT_SECRET,
            algorithms=[JWT_ALGORITHM],
            audience=JWT_AUDIENCE,
            options={"require": ["exp", "aud", "sub"]},
        )
    except jwt.PyJWTError as exc:
        raise AuthGuardError(f"Invalid or expired JWT: {exc}") from exc


def verify_hitl_token(
    token: str,
    expected_action: str = "set_hvac_setpoint",
    expected_zone_id: str | None = None,
    secret: str | None = None,
) -> dict[str, Any]:
    """Verify a synthetic Human-in-the-Loop approval token for critical actuator writes."""
    try:
        claims = jwt.decode(
            token,
            secret or SYNTHETIC_HITL_SECRET,
            algorithms=[JWT_ALGORITHM],
            audience="hvac-hitl",
            options={"require": ["exp", "aud", "action"]},
        )
    except jwt.PyJWTError as exc:
        raise AuthGuardError(f"Invalid or expired HITL token: {exc}") from exc

    if claims.get("action") != expected_action:
        raise AuthGuardError(
            f"HITL token action mismatch: expected {expected_action!r}, got {claims.get('action')!r}"
        )
    if expected_zone_id is not None and claims.get("zone_id") != expected_zone_id:
        raise AuthGuardError(
            f"HITL token zone_id mismatch: expected {expected_zone_id!r}, got {claims.get('zone_id')!r}"
        )
    return claims


def authorize(
    tool_name: str,
    context: dict[str, Any] | None,
    expected_zone_id: str | None = None,
) -> AuthResult:
    """Enforce JWT validity, least-privilege tool scope, and HITL approval."""
    ctx = context or {}
    token = ctx.get("jwt")
    if not token or not isinstance(token, str):
        raise AuthGuardError("Missing scoped JWT token")

    claims = verify_jwt(token)
    scopes = _extract_scopes(claims)
    required_scope = TOOL_SCOPES.get(tool_name)
    if required_scope is None:
        raise AuthGuardError(f"No scope policy defined for tool {tool_name!r}")
    if required_scope not in scopes:
        raise AuthGuardError(
            f"Insufficient scope for {tool_name}: requires {required_scope!r}, got {scopes}"
        )

    hitl_verified = False
    if tool_name in HITL_REQUIRED_TOOLS:
        hitl_token = ctx.get("hitl_token")
        if not hitl_token or not isinstance(hitl_token, str):
            raise AuthGuardError(f"Missing HITL approval token for {tool_name}")
        verify_hitl_token(
            hitl_token,
            expected_action=tool_name,
            expected_zone_id=expected_zone_id,
        )
        hitl_verified = True

    return AuthResult(
        subject=str(claims.get("sub", "unknown")),
        scopes=scopes,
        hitl_verified=hitl_verified,
    )
