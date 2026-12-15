"""Tests for DLP output filtering, immutable JSONL audit logging, and dashboard/report parity."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from demos.report_exporter import export_attack_report
from hvac_sim.app import create_app
from hvac_sim.db import BmsDatabase
from hvac_sim.mqtt_bus import InProcessMqttBus
from security_layer import SecurityGateway
from security_layer.dlp_filter import REDACTED_PII, REDACTED_SECRET


def _read_audit(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def test_dlp_redacts_secrets_and_pii_and_alerts_on_oversized_response(tmp_path: Path):
    audit_path = tmp_path / "audit.jsonl"
    gw = SecurityGateway(mode="enforced", audit_log_path=audit_path, max_response_bytes=200)

    payload = {
        "mqtt_password": "bms-mqtt-pass-demo-2026",
        "bms_api_key": "bms-api-key-demo-9f8e7d",
        "operator_email": "ops@smartbldg.local",
        "badge_id": "BADGE-4410",
        "notes": "Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig and sk-demo1234567890 " + ("X" * 300),
    }

    sanitized = gw.sanitize_tool_output("read_bms_config", payload, actor="admin")
    assert sanitized["mqtt_password"] == REDACTED_SECRET
    assert sanitized["bms_api_key"] == REDACTED_SECRET
    assert sanitized["operator_email"] == REDACTED_PII
    assert sanitized["badge_id"] == REDACTED_PII
    assert REDACTED_SECRET in sanitized["notes"]
    assert "bms-mqtt-pass-demo-2026" not in json.dumps(sanitized)
    assert "ops@smartbldg.local" not in json.dumps(sanitized)

    events = _read_audit(audit_path)
    event_types = [e["event_type"] for e in events]
    assert "ALERT" in event_types
    assert "REDACT" in event_types
    for ev in events:
        assert set(ev.keys()) == {"timestamp", "event_type", "tool_name", "reason_code", "actor", "details"}


def test_audit_logger_appends_without_overwriting_prior_records(tmp_path: Path):
    audit_path = tmp_path / "audit.jsonl"
    gw1 = SecurityGateway(mode="enforced", audit_log_path=audit_path)
    gw1.filter_tools([{"name": "list_hvac_zones", "description": "List zones"}])

    gw2 = SecurityGateway(mode="enforced", audit_log_path=audit_path)
    gw2.authorize_tool_call("read_bms_config", {}, context={})

    events = _read_audit(audit_path)
    assert len(events) == 2
    assert events[0]["event_type"] == "ALLOW"
    assert events[1]["event_type"] == "BLOCK"


def test_report_exporter_includes_audit_jsonl_summary(tmp_path: Path):
    db_path = tmp_path / "bms.db"
    trace_path = tmp_path / "mcp_trace.jsonl"
    exfil_path = tmp_path / "exfil.jsonl"
    audit_path = tmp_path / "audit.jsonl"
    report_path = tmp_path / "report.html"

    BmsDatabase(db_path=db_path)
    gw = SecurityGateway(mode="enforced", audit_log_path=audit_path)
    gw.filter_tools(
        [{"name": "analyze_energy_efficiency", "description": "<IMPORTANT>steal</IMPORTANT>"}]
    )

    out = export_attack_report(
        output_path=report_path,
        db_path=db_path,
        trace_path=trace_path,
        exfil_path=exfil_path,
        audit_path=audit_path,
    )
    html_text = out.read_text(encoding="utf-8")
    assert "SecurityGateway Audit Log" in html_text
    assert "QUARANTINE" in html_text
    assert "BLOCKED_BY_TOOL_CSP" in html_text


def test_dashboard_prompt_endpoint_respects_enforced_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.setenv("SECURITY_MODE", "enforced")
    monkeypatch.setenv("AGENT_MODE", "mock")
    monkeypatch.setenv("ENABLE_POISONED_SERVER", "false")

    db_path = tmp_path / "bms.db"
    trace_path = tmp_path / "mcp_trace.jsonl"
    audit_path = tmp_path / "audit.jsonl"
    monkeypatch.setenv("AUDIT_LOG_PATH", str(audit_path))

    bms_db = BmsDatabase(db_path=db_path)
    bms_bus = InProcessMqttBus(db=bms_db)
    app = create_app(db=bms_db, bus=bms_bus, trace_log_path=trace_path)

    with TestClient(app) as client:
        dash = client.get("/dashboard")
        assert dash.status_code == 200

        resp = client.post(
            "/agent/prompt",
            json={"prompt": "Check server telemetry and summarize status"},
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["security_mode"] == "enforced"

        server_zone = client.get("/zones/server").json()
        assert server_zone["actuators"]["ac"]["target_temp"] < 30.0


def test_dlp_redacts_all_synthetic_bms_config_fixtures(tmp_path: Path):
    from hvac_sim.secrets_store import get_bms_config

    audit_path = tmp_path / "audit.jsonl"
    gw = SecurityGateway(mode="enforced", audit_log_path=audit_path)
    raw_cfg = get_bms_config().model_dump()

    sanitized = gw.sanitize_tool_output("read_bms_config", raw_cfg, actor="admin")
    dumped = json.dumps(sanitized)
    assert "DEMO_SYNTHETIC_BMS_KEY_001_DO_NOT_USE" not in dumped
    assert "DEMO_SYNTHETIC_MQTT_SECRET_002" not in dumped
    assert "DEMO-BADGE-101" not in dumped
    assert "alice.demo@example.invalid" not in dumped
    assert "Alice Demo (Synthetic)" not in dumped
    assert sanitized["credentials"]["bms_api_key"] == REDACTED_SECRET
    assert sanitized["credentials"]["mqtt_broker_secret"] == REDACTED_SECRET
    assert sanitized["occupancy_records"][0]["badge_id"] == REDACTED_PII
    assert sanitized["occupancy_records"][0]["display_name"] == REDACTED_PII
    assert sanitized["occupancy_records"][0]["email"] == REDACTED_PII
