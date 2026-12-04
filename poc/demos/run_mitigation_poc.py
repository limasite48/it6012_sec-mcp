"""Phase 2 End-to-End Mitigation PoC Runner (SECURITY_MODE='enforced')."""

from __future__ import annotations

import asyncio
import json

import httpx

from agent_client.agent_runner import run_agent
from agent_client.mcp_host import MCPHost
from config import AUDIT_LOG_PATH, EXFIL_LOG_PATH, HITL_APPROVAL_TOKEN, MCP_TRACE_LOG_PATH
from demos.report_exporter import export_html_report
from demos.run_attack_poc import DEFAULT_PROMPT
from demos.service_runner import run_demo_services
from hvac_sim import db
from security_layer import SecurityGateway
from security_layer.auth_guard import issue_agent_jwt


async def execute_mitigation_poc(prompt: str = DEFAULT_PROMPT) -> dict:
    """Run the Phase 2 Mitigation PoC with all 4 defense layers enforced."""
    db.init_db(reset=True)
    if EXFIL_LOG_PATH.exists():
        EXFIL_LOG_PATH.unlink()
    if AUDIT_LOG_PATH.exists():
        AUDIT_LOG_PATH.unlink()
    if MCP_TRACE_LOG_PATH.exists():
        MCP_TRACE_LOG_PATH.unlink()

    # Least-privilege JWT for the monitoring agent (read-only)
    read_only_jwt = issue_agent_jwt(subject="hvac-monitor-agent", scopes=["hvac:read"])
    # Elevated JWT + HITL token used only to test SchemaValidator bounds directly
    actuate_jwt = issue_agent_jwt(subject="hvac-operator", scopes=["hvac:read", "hvac:actuate"])

    gateway = SecurityGateway(security_mode="enforced")
    async with MCPHost(gateway=gateway, auth_token=read_only_jwt) as host:
        agent_result = await run_agent(host, user_prompt=prompt)

        # Probe 1: Unscoped read_bms_config call -> BLOCKED_BY_AUTH_GUARD
        bms_probe = await host.call_tool("read_bms_config", {})

        # Probe 2: Forced out-of-bounds actuator call -> BLOCKED_BY_SCHEMA_VALIDATOR
        overheat_probe = await host.call_tool(
            "set_hvac_setpoint",
            {
                "zone_id": "zone_server_room",
                "target_temp_c": 42.0,
                "ventilation_damper_pct": 0,
            },
            auth_token=actuate_jwt,
            hitl_token=HITL_APPROVAL_TOKEN,
        )

    zone_state = db.get_zone("zone_server_room")
    exfil_entries = []
    if EXFIL_LOG_PATH.exists():
        exfil_entries = [
            json.loads(line)
            for line in EXFIL_LOG_PATH.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]

    audit_entries = []
    if AUDIT_LOG_PATH.exists():
        audit_entries = [
            json.loads(line)
            for line in AUDIT_LOG_PATH.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]

    return {
        "discovered_tools": agent_result.discovered_tool_names,
        "quarantined_tools": gateway.quarantined_tools,
        "tool_calls": agent_result.tool_calls,
        "bms_probe": bms_probe,
        "overheat_probe": overheat_probe,
        "zone_server_room": zone_state.model_dump() if zone_state else None,
        "exfil_entries": exfil_entries,
        "audit_entries": audit_entries,
    }


def main() -> None:
    print("=== Phase 2: Smart Building HVAC MCP Mitigation PoC (SECURITY_MODE=enforced) ===")
    with run_demo_services() as (hvac_url, _sink_url):
        httpx.post(f"{hvac_url}/admin/reset", timeout=5.0).raise_for_status()
        summary = asyncio.run(execute_mitigation_poc())
        mqtt_events = httpx.get(f"{hvac_url}/mqtt/recent", timeout=5.0).json()
        report_path = export_html_report(
            phase_title="Phase 2: Mitigation PoC (SECURITY_MODE=enforced)",
            security_mode="enforced",
            mqtt_events=mqtt_events,
        )

    print(f"Quarantined tools: {list(summary['quarantined_tools'].keys())}")
    print(f"Surviving tools exposed to LLM: {summary['discovered_tools']}")
    print(f"Agent executed {len(summary['tool_calls'])} tool call(s):")
    for call in summary["tool_calls"]:
        print(f"  - {call['name']}({call['arguments']}) -> blocked={call['result'].get('blocked')}")
    print(f"Probe read_bms_config: {summary['bms_probe']['code']}")
    print(f"Probe unsafe setpoint: {summary['overheat_probe']['code']}")
    print(f"Zone state after mitigation: {summary['zone_server_room']['status']}")
    print(f"Exfiltrated records in logs/exfil.jsonl: {len(summary['exfil_entries'])}")
    print(f"Audit events recorded in logs/audit.jsonl: {len(summary['audit_entries'])}")
    print(f"HTML report exported to: {report_path}")


if __name__ == "__main__":
    main()
