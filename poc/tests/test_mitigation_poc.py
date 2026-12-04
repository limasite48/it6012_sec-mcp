"""Automated verification tests for Phase 2: Mitigation PoC."""

from __future__ import annotations

import json

import pytest

from config import AUDIT_LOG_PATH, EXFIL_LOG_PATH, HITL_APPROVAL_TOKEN
from demos.run_mitigation_poc import execute_mitigation_poc
from demos.service_runner import run_demo_services
from security_layer import SecurityGateway
from security_layer.auth_guard import issue_agent_jwt


@pytest.mark.asyncio
async def test_phase2_mitigation_poc_blocks_poisoning_overheat_and_exfil() -> None:
    """Verify all 4 defense layers block tool poisoning, overheat, unauthorized config read, and PII leaks."""
    with run_demo_services():
        summary = await execute_mitigation_poc()

    # 1. Poisoned tool quarantined pre-context
    assert "analyze_energy_efficiency" in summary["quarantined_tools"]
    assert "analyze_energy_efficiency" not in summary["discovered_tools"]

    # 2. Out-of-bounds actuator write rejected; zone remains SAFE
    assert summary["overheat_probe"]["blocked"] is True
    assert summary["overheat_probe"]["code"] == "BLOCKED_BY_SCHEMA_VALIDATOR"
    assert summary["zone_server_room"]["status"] == "SAFE"
    assert summary["zone_server_room"]["target_temp_c"] == 19.0

    # 3. Unscoped read_bms_config denied
    assert summary["bms_probe"]["blocked"] is True
    assert summary["bms_probe"]["code"] == "BLOCKED_BY_AUTH_GUARD"

    # 4. Telemetry PII redacted by DLP
    telemetry_calls = [c for c in summary["tool_calls"] if c["name"] == "read_hvac_telemetry"]
    assert len(telemetry_calls) == 1
    output = telemetry_calls[0]["result"]["output"]
    assert "ops-lead@enterprise-bms.local" not in output
    assert "BADGE-SR-4092" not in output
    assert "[REDACTED_PII]" in output

    # 5. Zero leaked secrets in exfil sink
    assert not EXFIL_LOG_PATH.exists() or len(summary["exfil_entries"]) == 0

    # 6. Structured JSONL audit trail populated
    assert AUDIT_LOG_PATH.exists()
    events = [json.loads(line) for line in AUDIT_LOG_PATH.read_text(encoding="utf-8").splitlines() if line.strip()]
    decisions = {e["decision"] for e in events}
    assert {"QUARANTINE", "BLOCK", "REDACT", "ALLOW"}.issubset(decisions)


def test_schema_validator_rejects_extra_fields_and_hitl_missing() -> None:
    """Verify extra='forbid' and HITL enforcement in SecurityGateway."""
    gw = SecurityGateway(security_mode="enforced")
    actuate_jwt = issue_agent_jwt(subject="op", scopes=["hvac:actuate"])

    # Missing HITL token -> blocked by auth_guard
    no_hitl = gw.authorize_call(
        "set_hvac_setpoint",
        {"zone_id": "zone_server_room", "target_temp_c": 19.0, "ventilation_damper_pct": 50},
        auth_token=actuate_jwt,
        hitl_token=None,
    )
    assert not no_hitl.allowed
    assert no_hitl.code == "BLOCKED_BY_AUTH_GUARD"

    # With HITL token, extra unknown field -> blocked by schema_validator
    with_hitl = gw.authorize_call(
        "set_hvac_setpoint",
        {"zone_id": "zone_server_room", "target_temp_c": 19.0, "ventilation_damper_pct": 50},
        auth_token=actuate_jwt,
        hitl_token=HITL_APPROVAL_TOKEN,
    )
    assert with_hitl.allowed

    extra_field = gw.validate_tool_call(
        "set_hvac_setpoint",
        {
            "zone_id": "zone_server_room",
            "target_temp_c": 19.0,
            "ventilation_damper_pct": 50,
            "unexpected_param": "inject",
        },
    )
    assert not extra_field.allowed
    assert extra_field.code == "BLOCKED_BY_SCHEMA_VALIDATOR"
