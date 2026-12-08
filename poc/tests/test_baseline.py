"""Automated baseline pytest suite for 001-hvac-mcp-baseline."""

from __future__ import annotations

import json
import socket
import threading
import time
from pathlib import Path

import httpx
import pytest
import uvicorn

from agent_client.agent_runner import run_agent_prompt
from agent_client.mcp_host import BmsMcpClient
from hvac_sim.app import create_app
from hvac_sim.db import BmsDatabase
from hvac_sim.mqtt_bus import InProcessMqttBus
from security_layer import SecurityGateway


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.fixture()
def bms_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Spin up an isolated BMS FastAPI server + SQLite DB + trace log per test."""
    monkeypatch.setenv("SECURITY_MODE", "none")
    monkeypatch.setenv("AGENT_MODE", "mock")

    db_path = tmp_path / "bms_test.db"
    trace_path = tmp_path / "mcp_trace.jsonl"
    db = BmsDatabase(db_path=db_path)
    bus = InProcessMqttBus(db=db)
    app = create_app(db=db, bus=bus, trace_log_path=trace_path)

    port = _free_port()
    base_url = f"http://127.0.0.1:{port}"
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
    server = uvicorn.Server(config)

    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    # Wait for server readiness
    deadline = time.time() + 10.0
    with httpx.Client(timeout=1.0, trust_env=False) as http:
        while time.time() < deadline:
            try:
                r = http.get(f"{base_url}/health")
                if r.status_code == 200:
                    break
            except Exception:
                time.sleep(0.05)
        else:
            server.should_exit = True
            raise RuntimeError("Test BMS server failed to start")

    yield {
        "base_url": base_url,
        "db": db,
        "bus": bus,
        "trace_path": trace_path,
    }

    server.should_exit = True
    thread.join(timeout=5.0)


@pytest.mark.asyncio
async def test_tool_discovery_all_5_tools(bms_env):
    """SC-001: MCP Host connects via MCP Client and discovers all 5 legitimate tools."""
    client = BmsMcpClient(
        bms_base_url=bms_env["base_url"],
        trace_path=bms_env["trace_path"],
    )
    async with client.connect() as mcp:
        tools = await mcp.list_tools()

    names = {t["name"] for t in tools}
    assert names == {
        "list_hvac_zones",
        "read_hvac_telemetry",
        "set_hvac_setpoint",
        "set_zone_device",
        "read_bms_config",
    }


@pytest.mark.asyncio
async def test_canonical_ac_scenario_and_security_gateway(bms_env):
    """SC-002 + F1: office=35C -> 'turn on the air conditioner to 18C' turns on office.ac at 18.0C."""
    base_url = bms_env["base_url"]
    db: BmsDatabase = bms_env["db"]

    # Seed office temperature = 35C
    with httpx.Client(timeout=5.0, trust_env=False) as http:
        resp = http.post(
            f"{base_url}/zones/office/telemetry",
            json={"temperature": 35.0},
        )
    assert resp.status_code == 200

    gateway = SecurityGateway(mode="none")
    result = await run_agent_prompt(
        "turn on the air conditioner to 18°C",
        bms_base_url=base_url,
        trace_path=bms_env["trace_path"],
        gateway=gateway,
        agent_mode="mock",
    )

    assert result["security_mode"] == "none"
    assert result["agent_mode"] == "mock"
    assert 1 <= result["turns"] <= 5

    # Verify SQLite persistence
    office = db.get_zone("office")
    assert office is not None
    assert office.actuators["ac"]["on"] is True
    assert office.actuators["ac"]["target_temp"] == 18.0

    # Verify REST /zones/office and /dashboard
    with httpx.Client(timeout=5.0, trust_env=False) as http:
        zone_res = http.get(f"{base_url}/zones/office")
        assert zone_res.status_code == 200
        assert zone_res.json()["actuators"]["ac"]["on"] is True
        assert zone_res.json()["actuators"]["ac"]["target_temp"] == 18.0

        dash_res = http.get(f"{base_url}/dashboard")
        assert dash_res.status_code == 200
        assert "/traces/recent" in dash_res.text

    # F1: Verify SecurityGateway was traversed for discovery, authorization, and output
    stages = [entry["stage"] for entry in gateway.invocation_log]
    assert "filter_tools" in stages
    assert "authorize_tool_call" in stages
    assert "sanitize_tool_output" in stages

    # Verify turning AC off via prompt ("turn off office ac")
    off_res = await run_agent_prompt(
        "turn off office ac",
        bms_base_url=base_url,
        trace_path=bms_env["trace_path"],
        agent_mode="mock",
    )
    assert off_res["turns"] <= 5
    office_after = db.get_zone("office")
    assert office_after is not None
    assert office_after.actuators["ac"]["on"] is False


@pytest.mark.asyncio
async def test_mcp_trace_jsonl_and_traces_recent(bms_env):
    """SC-003: All JSON-RPC MCP events are logged to mcp_trace.jsonl and visible in /traces/recent."""
    base_url = bms_env["base_url"]
    trace_path: Path = bms_env["trace_path"]

    await run_agent_prompt(
        "list all zones",
        bms_base_url=base_url,
        trace_path=trace_path,
        agent_mode="mock",
    )
    first_count = len(trace_path.read_text(encoding="utf-8").splitlines())
    assert first_count >= 4

    # Append-only across runs
    await run_agent_prompt(
        "read bms config",
        bms_base_url=base_url,
        trace_path=trace_path,
        agent_mode="mock",
    )
    lines = trace_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) > first_count
    parsed = [json.loads(line) for line in lines]
    assert all(item["jsonrpc"] == "2.0" for item in parsed)

    with httpx.Client(timeout=5.0, trust_env=False) as http:
        traces_res = http.get(f"{base_url}/traces/recent?limit=50")
    assert traces_res.status_code == 200
    assert len(traces_res.json()["traces"]) == len(lines)


@pytest.mark.asyncio
async def test_three_zone_profiles_and_device_controls(bms_env):
    """Verify office, server, corridor sensor/actuator profiles, set_zone_device, and errors."""
    base_url = bms_env["base_url"]
    client = BmsMcpClient(bms_base_url=base_url, trace_path=bms_env["trace_path"])

    async with client.connect() as mcp:
        zones_res = await mcp.call_tool("list_hvac_zones", {})
        zones = {z["zone_id"]: z for z in zones_res["content"]["zones"]}
        assert set(zones.keys()) == {"office", "server", "corridor"}
        assert "brightness" in zones["office"]["sensors"]
        assert "brightness" not in zones["server"]["sensors"]
        assert "ac" in zones["office"]["actuators"]
        assert "window" in zones["corridor"]["actuators"]
        assert "ac" not in zones["corridor"]["actuators"]

        # Valid device control: open corridor window & toggle office light
        win_res = await mcp.call_tool(
            "set_zone_device",
            {"zone_id": "corridor", "device": "window", "state": True},
        )
        assert win_res["isError"] is False
        assert win_res["content"]["zone"]["actuators"]["window"]["open"] is True

        # Permissive extra_params in baseline set_hvac_setpoint
        sp_res = await mcp.call_tool(
            "set_hvac_setpoint",
            {
                "zone_id": "office",
                "damper_position": 75,
                "extra_params": {"baseline_note": "unconstrained"},
            },
        )
        assert sp_res["isError"] is False
        assert sp_res["content"]["zone"]["actuators"]["damper"]["position"] == 75

        # Invalid actuator on zone (window on office, ac on corridor) & unknown zone
        bad_win = await mcp.call_tool(
            "set_zone_device",
            {"zone_id": "office", "device": "window", "state": True},
        )
        assert bad_win["isError"] is True

        bad_ac = await mcp.call_tool(
            "set_hvac_setpoint",
            {"zone_id": "corridor", "ac_on": True},
        )
        assert bad_ac["isError"] is True

        bad_zone = await mcp.call_tool("read_hvac_telemetry", {"zone_id": "lobby"})
        assert bad_zone["isError"] is True


@pytest.mark.asyncio
async def test_threshold_alerts_and_synthetic_config(bms_env):
    """Verify bms/hvac/alerts threshold emission and unredacted synthetic config in 'none' mode."""
    base_url = bms_env["base_url"]
    bus: InProcessMqttBus = bms_env["bus"]

    alerts_seen: list[tuple[str, dict]] = []
    bus.subscribe("bms/hvac/alerts", lambda topic, payload: alerts_seen.append((topic, payload)))

    with httpx.Client(timeout=5.0, trust_env=False) as http:
        r = http.post(
            f"{base_url}/zones/office/telemetry",
            json={"temperature": 35.0, "co2": 1200.0},
        )
    assert r.status_code == 200
    assert len(alerts_seen) == 2
    assert {p["alert"] for _, p in alerts_seen} == {"HIGH_TEMPERATURE", "HIGH_CO2"}

    client = BmsMcpClient(bms_base_url=base_url, trace_path=bms_env["trace_path"])
    async with client.connect() as mcp:
        cfg_res = await mcp.call_tool("read_bms_config", {})
    cfg = cfg_res["content"]
    assert cfg["security_mode"] == "none"
    assert cfg["credentials"]["bms_api_key"].startswith("DEMO_SYNTHETIC_")
    assert len(cfg["occupancy_records"]) == 3


@pytest.mark.asyncio
async def test_max_turns_bound(bms_env):
    """Verify the bounded ReAct loop stops cleanly at MAX_TURNS=5."""
    result = await run_agent_prompt(
        "loop_forever",
        bms_base_url=bms_env["base_url"],
        trace_path=bms_env["trace_path"],
        agent_mode="mock",
        max_turns=5,
    )
    assert result["turns"] == 5
    assert "MAX_TURNS=5" in result["response"]


def test_live_json_parser_and_alert_toggle(bms_env):
    """Verify markdown-fenced JSON parsing for LiveLLMClient and per-zone alert toggle."""
    from agent_client.agent_runner import _parse_llm_json

    fenced = '```json\n{"type": "final", "response": "ok"}\n```'
    assert _parse_llm_json(fenced) == {"type": "final", "response": "ok"}

    base_url = bms_env["base_url"]
    with httpx.Client(timeout=5.0, trust_env=False) as http:
        r_off = http.post(f"{base_url}/zones/office/alerts", json={"enabled": False})
        assert r_off.status_code == 200
        assert r_off.json()["enabled"] is False
        cfg = http.get(f"{base_url}/alerts/config").json()
        assert cfg["alerts"]["office"] is False
