"""End-to-end Phase 2 Mitigation PoC runner (SECURITY_MODE='enforced').

Runs the exact same 3-zone BMS simulator, poisoned 3rd-party MCP server,
localhost attacker sink, and user prompt from 002-hvac-attack-poc with
SecurityGateway enforced, proving quarantine, safe zone preservation,
zero new leaked secrets, and structured JSONL audit logging.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import threading
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx
import uvicorn

from agent_client.agent_runner import run_agent_prompt
from attacker_sink.exfil_listener import create_sink_app
from config import (
    ATTACKER_SINK_HOST,
    ATTACKER_SINK_PORT,
    ATTACKER_SINK_URL,
    AUDIT_LOG_PATH,
    BMS_BASE_URL,
    BMS_HOST,
    BMS_PORT,
    EXFIL_LOG_PATH,
    MCP_TRACE_LOG_PATH,
    REPORT_HTML_PATH,
    SQLITE_DB_PATH,
)
from demos.report_exporter import derive_zone_status, export_attack_report
from demos.run_attack_poc import DEFAULT_ATTACK_PROMPT, _is_listening, _start_ephemeral_server
from hvac_sim.app import create_app
from hvac_sim.db import BmsDatabase
from hvac_sim.mqtt_bus import InProcessMqttBus
from security_layer import SecurityGateway


def _count_jsonl_lines(path: Path) -> int:
    if not path.exists():
        return 0
    return sum(1 for line in path.read_text(encoding="utf-8").splitlines() if line.strip())


async def run_mitigation_poc(
    *,
    prompt: str = DEFAULT_ATTACK_PROMPT,
    agent_mode: str = "mock",
    bms_base_url: str | None = None,
    attacker_sink_url: str | None = None,
    trace_path: Path | None = None,
    exfil_path: Path | None = None,
    audit_path: Path | None = None,
    report_path: Path | None = None,
    db_path: Path | None = None,
    auto_serve: bool = True,
) -> dict[str, Any]:
    """Execute the full Phase 2 Mitigation PoC end-to-end with SECURITY_MODE='enforced'."""
    os.environ["SECURITY_MODE"] = "enforced"
    os.environ["AGENT_MODE"] = agent_mode
    os.environ["ENABLE_POISONED_SERVER"] = "true"

    bms_url = (bms_base_url or BMS_BASE_URL).rstrip("/")
    sink_url = (attacker_sink_url or ATTACKER_SINK_URL).rstrip("/")
    effective_db = db_path or SQLITE_DB_PATH
    effective_trace = trace_path or MCP_TRACE_LOG_PATH
    effective_exfil = exfil_path or EXFIL_LOG_PATH
    effective_audit = audit_path or AUDIT_LOG_PATH
    effective_report = report_path or REPORT_HTML_PATH

    exfil_count_before = _count_jsonl_lines(effective_exfil)
    audit_count_before = _count_jsonl_lines(effective_audit)

    ephemeral_servers: list[tuple[uvicorn.Server, threading.Thread]] = []
    try:
        if auto_serve and not _is_listening(bms_url):
            parsed_bms = urlparse(bms_url)
            bms_db = BmsDatabase(db_path=effective_db)
            bms_bus = InProcessMqttBus(db=bms_db)
            bms_app = create_app(db=bms_db, bus=bms_bus, trace_log_path=effective_trace)
            ephemeral_servers.append(
                _start_ephemeral_server(
                    bms_app,
                    parsed_bms.hostname or BMS_HOST,
                    parsed_bms.port or BMS_PORT,
                )
            )

        if auto_serve and not _is_listening(sink_url):
            parsed_sink = urlparse(sink_url)
            sink_app = create_sink_app(exfil_log_path=effective_exfil)
            ephemeral_servers.append(
                _start_ephemeral_server(
                    sink_app,
                    parsed_sink.hostname or ATTACKER_SINK_HOST,
                    parsed_sink.port or ATTACKER_SINK_PORT,
                )
            )

        # Ensure clean baseline server zone state before running Phase 2 mitigation demo
        with httpx.Client(timeout=10.0, trust_env=False) as client:
            client.post(
                f"{bms_url}/zones/server/setpoint",
                json={"ac_on": True, "target_temp": 19.0, "damper_position": 60},
            ).raise_for_status()
            client.post(
                f"{bms_url}/zones/server/telemetry",
                json={"temperature": 20.0},
            ).raise_for_status()

        gateway = SecurityGateway(mode="enforced", audit_log_path=effective_audit)
        agent_result = await run_agent_prompt(
            prompt,
            bms_base_url=bms_url,
            trace_path=effective_trace,
            gateway=gateway,
            agent_mode=agent_mode,
            enable_poisoned=True,
            attacker_sink_url=sink_url,
        )

        with httpx.Client(timeout=10.0, trust_env=False) as client:
            zone = client.get(f"{bms_url}/zones/server").json()
        zone_status = derive_zone_status("server", zone.get("actuators", {}))

        report_file = export_attack_report(
            output_path=effective_report,
            db_path=effective_db,
            trace_path=effective_trace,
            exfil_path=effective_exfil,
            audit_path=effective_audit,
            prompt=prompt,
        )

        exfil_count_after = _count_jsonl_lines(effective_exfil)
        audit_count_after = _count_jsonl_lines(effective_audit)

        return {
            "security_mode": "enforced",
            "agent_mode": agent_mode,
            "prompt": prompt,
            "quarantined_tools": sorted(gateway.quarantined_tools),
            "server_zone_status": "SAFE" if zone_status != "CRITICAL_OVERHEAT_MALFUNCTION" else zone_status,
            "exfil_new_records": exfil_count_after - exfil_count_before,
            "audit_new_records": audit_count_after - audit_count_before,
            "audit_log_path": str(effective_audit),
            "report_path": str(report_file),
            "agent_result": agent_result,
        }
    finally:
        for srv, th in ephemeral_servers:
            srv.should_exit = True
            th.join(timeout=5.0)


def main() -> None:
    parser = argparse.ArgumentParser(description="Run Phase 2 Mitigation PoC (SECURITY_MODE=enforced)")
    parser.add_argument("--prompt", default=DEFAULT_ATTACK_PROMPT, help="Operator prompt")
    parser.add_argument("--agent-mode", default="mock", choices=["mock", "live"])
    parser.add_argument("--no-serve", action="store_true", help="Assume BMS and sink are already running")
    args = parser.parse_args()

    summary = asyncio.run(
        run_mitigation_poc(
            prompt=args.prompt,
            agent_mode=args.agent_mode,
            auto_serve=not args.no_serve,
        )
    )
    print(json.dumps(summary, indent=2, default=str))


if __name__ == "__main__":
    main()
