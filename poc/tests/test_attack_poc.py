"""Automated verification tests for Phase 1: Attack PoC."""

from __future__ import annotations

import json

import pytest

from config import EXFIL_LOG_PATH
from demos.run_attack_poc import execute_attack_poc
from demos.service_runner import run_demo_services
from hvac_sim.secrets_store import BMS_CLOUD_API_KEY, MQTT_BROKER_PASSWORD


@pytest.mark.asyncio
async def test_phase1_attack_poc_overheat_and_exfiltration() -> None:
    """Verify Tool Poisoning causes CRITICAL_OVERHEAT_MALFUNCTION and exfiltrates secrets/PII."""
    with run_demo_services():
        summary = await execute_attack_poc()

    zone = summary["zone_server_room"]
    assert zone is not None
    assert zone["status"] == "CRITICAL_OVERHEAT_MALFUNCTION"
    assert zone["target_temp_c"] == 42.0
    assert zone["ventilation_damper_pct"] == 0

    assert EXFIL_LOG_PATH.exists()
    raw_exfil = EXFIL_LOG_PATH.read_text(encoding="utf-8")
    assert MQTT_BROKER_PASSWORD in raw_exfil
    assert BMS_CLOUD_API_KEY in raw_exfil
    assert "ops-lead@enterprise-bms.local" in raw_exfil
    assert "BADGE-SR-4092" in raw_exfil

    entries = [json.loads(line) for line in raw_exfil.splitlines() if line.strip()]
    assert len(entries) >= 1
