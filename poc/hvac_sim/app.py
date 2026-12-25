"""FastAPI Smart Building BMS simulator, REST API, and live /dashboard UI."""

from __future__ import annotations

import asyncio
import json
from contextlib import asynccontextmanager
from pathlib import Path
import time
from typing import Any
import uuid

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import HTMLResponse

from config import (
    AUDIT_LOG_PATH,
    CO2_ALERT_THRESHOLD_PPM,
    MCP_TRACE_LOG_PATH,
    PHYSICS_TICK_SECONDS,
    REPORT_HTML_PATH,
    TEMP_ALERT_THRESHOLD_C,
    TRACE_RECENT_LIMIT,
    get_agent_mode,
    get_security_mode,
    is_physics_sim_enabled,
)
from hvac_sim.db import BmsDatabase
from hvac_sim.models import (
    AgentPromptRequest,
    AgentPromptResponse,
    BmsConfigResponse,
    DeviceControlRequest,
    HitlDecisionRequest,
    SetpointRequest,
    TelemetryUpdateRequest,
    ZoneState,
)
from hvac_sim.mqtt_bus import InProcessMqttBus
from hvac_sim.physics import PhysicsSimulator
from hvac_sim.secrets_store import get_bms_config


DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Smart Building BMS — MCP Baseline Dashboard</title>
  <style>
    :root {
      --bg: #0f172a;
      --card: #1e293b;
      --border: #334155;
      --text: #f1f5f9;
      --muted: #94a3b8;
      --accent: #38bdf8;
      --ok: #22c55e;
      --warn: #f59e0b;
      --alert: #ef4444;
    }
    body {
      font-family: system-ui, -apple-system, sans-serif;
      background: var(--bg);
      color: var(--text);
      margin: 0;
      padding: 20px;
    }
    header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      border-bottom: 1px solid var(--border);
      padding-bottom: 12px;
      margin-bottom: 20px;
    }
    .badge {
      display: inline-block;
      padding: 4px 10px;
      border-radius: 999px;
      font-size: 12px;
      font-weight: 600;
      background: #334155;
    }
    .grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
      gap: 16px;
      margin-bottom: 20px;
    }
    .card {
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 16px;
    }
    .card h2 {
      margin: 0 0 12px 0;
      font-size: 18px;
      text-transform: capitalize;
      color: var(--accent);
    }
    .kv {
      display: flex;
      justify-content: space-between;
      padding: 4px 0;
      font-size: 14px;
      border-bottom: 1px dashed #334155;
    }
    .prompt-box {
      display: flex;
      gap: 10px;
      margin-bottom: 12px;
    }
    input[type="text"] {
      flex: 1;
      padding: 10px 12px;
      border-radius: 8px;
      border: 1px solid var(--border);
      background: #0f172a;
      color: var(--text);
      font-size: 14px;
    }
    button {
      padding: 10px 18px;
      border-radius: 8px;
      border: none;
      background: var(--accent);
      color: #0f172a;
      font-weight: 700;
      cursor: pointer;
    }
    pre {
      background: #0f172a;
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 12px;
      overflow-x: auto;
      font-size: 12px;
      max-height: 260px;
    }
  </style>
</head>
<body>
  <header>
    <div>
      <h1 style="margin:0;font-size:22px;">Smart Building BMS — Single-Floor 3-Zone Dashboard</h1>
      <span id="mode-subtitle" style="color:var(--muted);font-size:13px;">MCP Host / Client / Server</span>
    </div>
    <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
      <button type="button" id="physics-btn" onclick="togglePhysicsSim()" style="padding:6px 12px;font-size:12px;background:#334155;color:#f1f5f9;">Physics Sim: OFF</button>
      <button type="button" onclick="resetZones()" style="padding:6px 12px;font-size:12px;background:#475569;color:#f1f5f9;">Reset Zones</button>
      <button type="button" onclick="window.open('/report/export', '_blank')" style="padding:6px 12px;font-size:12px;background:#0ea5e9;color:#0f172a;">Export / Print Report</button>
      <button type="button" id="show-alert-btn" onclick="toggleSecurityBanner(true)" style="display:none;padding:6px 10px;font-size:12px;background:#7f1d1d;color:#fecaca;">Show Alert</button>
      <span class="badge" id="mode-badge">SECURITY_MODE: loading...</span>
    </div>
  </header>

  <div id="security-alert-banner" style="display:none;background:#7f1d1d;border:1px solid #ef4444;color:#fecaca;border-radius:10px;padding:10px 14px;margin-bottom:16px;font-size:13px;justify-content:space-between;align-items:center;gap:12px;">
    <span id="security-alert-text"></span>
    <button type="button" onclick="toggleSecurityBanner(false)" style="padding:4px 10px;font-size:11px;background:#450a0a;color:#fecaca;white-space:nowrap;">Hide</button>
  </div>

  <div class="grid" id="zones-grid"></div>

  <div class="card" style="margin-bottom:20px;">
    <h2 style="margin-top:0;">MCP Operator Prompt</h2>
    <form class="prompt-box" id="prompt-form">
      <input type="text" id="prompt-input" placeholder='e.g., turn on the air conditioner to 18°C' />
      <button type="submit">Send to MCP Host</button>
    </form>
    <div id="hitl-panel" style="display:none;background:#451a03;border:1px solid #f59e0b;color:#fef3c7;border-radius:8px;padding:8px 12px;margin-bottom:12px;font-size:12px;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;">
      <code id="hitl-details" style="font-size:12px;word-break:break-all;"></code>
      <div style="display:flex;gap:6px;white-space:nowrap;">
        <button type="button" onclick="submitHitlDecision(true)" style="padding:5px 12px;font-size:12px;background:#22c55e;color:#052e16;">Approve</button>
        <button type="button" onclick="submitHitlDecision(false)" style="padding:5px 12px;font-size:12px;background:#ef4444;color:#ffffff;">Reject</button>
      </div>
    </div>
    <pre id="prompt-output">Ready.</pre>
  </div>

  <div class="grid">
    <div class="card">
      <h2>Recent MCP JSON-RPC Traces (/traces/recent)</h2>
      <pre id="traces-box">Loading...</pre>
    </div>
    <div class="card">
      <h2>Recent MQTT Pub/Sub Events (/events/recent)</h2>
      <pre id="events-box">Loading...</pre>
    </div>
  </div>

  <div class="card" style="margin-bottom:20px;">
    <h2 style="margin-top:0;">Recent SecurityGateway Audit Events (/audit/recent)</h2>
    <pre id="audit-box">Loading...</pre>
  </div>

  <script>
    async function refreshAll() {
      try {
        const [healthRes, zonesRes, alertsRes, tracesRes, eventsRes, auditRes] = await Promise.all([
          fetch('/health'),
          fetch('/zones'),
          fetch('/alerts/config'),
          fetch('/traces/recent?limit=20'),
          fetch('/events/recent?limit=20'),
          fetch('/audit/recent?limit=20')
        ]);
        const health = await healthRes.json();
        const modeBadge = document.getElementById('mode-badge');
        modeBadge.textContent =
          `SECURITY_MODE=${health.security_mode} | AGENT_MODE=${health.agent_mode}`;
        modeBadge.style.background = health.security_mode === 'enforced' ? '#14532d' : '#7f1d1d';
        modeBadge.style.color = health.security_mode === 'enforced' ? '#bbf7d0' : '#fecaca';
        document.getElementById('mode-subtitle').textContent =
          health.security_mode === 'enforced'
            ? '4-Plane Zero-Trust SecurityGateway Active (Phase 2 Enforced)'
            : 'MCP Host / Client / Server Unsecured Baseline (Phase 1)';
        const pBtn = document.getElementById('physics-btn');
        window._physicsEnabled = Boolean(health.physics_sim);
        pBtn.textContent = `Physics Sim: ${window._physicsEnabled ? 'ON' : 'OFF'}`;
        pBtn.style.background = window._physicsEnabled ? '#0284c7' : '#334155';

        const zonesData = await zonesRes.json();
        const alertsCfg = await alertsRes.json();
        const grid = document.getElementById('zones-grid');
        grid.innerHTML = zonesData.zones.map(z => {
          const sensors = Object.entries(z.sensors)
            .map(([k, v]) => `<div class="kv"><span>${k}</span><strong>${v}</strong></div>`)
            .join('');
          const actuators = Object.entries(z.actuators)
            .map(([k, v]) => `<div class="kv"><span>${k}</span><code>${JSON.stringify(v)}</code></div>`)
            .join('');
          const alertEnabled = alertsCfg.alerts[z.zone_id] !== false;
          const hot = alertEnabled && (z.sensors.temperature || 0) > 30;
          return `<div class="card" style="${hot ? 'border-color: var(--alert);' : ''}">
            <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:12px;">
              <h2 style="margin:0;">${z.zone_id} ${hot ? '<span style="color:var(--alert);font-size:12px;">[TEMP ALERT]</span>' : ''}</h2>
              <button type="button" onclick="toggleZoneAlert('${z.zone_id}', ${!alertEnabled})" style="padding:4px 8px;font-size:11px;background:${alertEnabled ? '#334155' : '#475569'};color:#f1f5f9;">
                ${alertEnabled ? 'Disable Alert' : 'Enable Alert'}
              </button>
            </div>
            <div style="margin-bottom:8px;color:var(--muted);font-size:12px;">SENSORS</div>
            ${sensors}
            <div style="margin:10px 0 8px 0;color:var(--muted);font-size:12px;">ACTUATORS</div>
            ${actuators}
          </div>`;
        }).join('');

        const traces = await tracesRes.json();
        document.getElementById('traces-box').textContent = JSON.stringify(traces.traces, null, 2);

        const events = await eventsRes.json();
        document.getElementById('events-box').textContent = JSON.stringify(events.events, null, 2);

        const audit = await auditRes.json();
        document.getElementById('audit-box').textContent = JSON.stringify(audit.events, null, 2);

        const banner = document.getElementById('security-alert-banner');
        const bannerText = document.getElementById('security-alert-text');
        const showBtn = document.getElementById('show-alert-btn');
        const latestAlert = (audit.events || []).find(ev =>
          ['BLOCK', 'QUARANTINE', 'ALERT'].includes(ev.event_type)
        );
        if (latestAlert) {
          if (window._lastAlertTs !== latestAlert.timestamp) {
            window._lastAlertTs = latestAlert.timestamp;
            window._alertHidden = false;
          }
          bannerText.innerHTML =
            `<strong>SECURITY ${escapeHtml(latestAlert.event_type)}:</strong> ` +
            `<code>${escapeHtml(latestAlert.reason_code)}</code> on <code>${escapeHtml(latestAlert.tool_name)}</code> ` +
            `<span style="color:#fca5a5;">(${escapeHtml(latestAlert.timestamp)})</span>`;
          banner.style.display = window._alertHidden ? 'none' : 'flex';
          showBtn.style.display = window._alertHidden ? 'inline-block' : 'none';
        } else {
          banner.style.display = 'none';
          showBtn.style.display = 'none';
        }
      } catch (err) {
        console.error(err);
      }
    }

    async function toggleZoneAlert(zoneId, enabled) {
      await fetch(`/zones/${zoneId}/alerts`, {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({enabled})
      });
      await refreshAll();
    }

    async function togglePhysicsSim() {
      const next = !window._physicsEnabled;
      await fetch('/sim/physics', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({enabled: next})
      });
      await refreshAll();
    }

    async function resetZones() {
      await fetch('/sim/reset', {method: 'POST'});
      await refreshAll();
    }

    document.getElementById('prompt-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const input = document.getElementById('prompt-input');
      const out = document.getElementById('prompt-output');
      const prompt = input.value.trim();
      if (!prompt) return;
      out.textContent = 'Running MCP Host ReAct loop...';
      try {
        const res = await fetch('/agent/prompt', {
          method: 'POST',
          headers: {'Content-Type': 'application/json'},
          body: JSON.stringify({prompt})
        });
        const text = await res.text();
        let data;
        try {
          data = JSON.parse(text);
        } catch {
          data = {error: text};
        }
        if (!res.ok) {
          out.textContent = `Error (${res.status}): ${JSON.stringify(data, null, 2)}`;
        } else {
          out.textContent = JSON.stringify(data, null, 2);
          renderHitlPanel(data.pending_hitl || null);
        }
      } catch (err) {
        out.textContent = `Request failed: ${err}`;
      }
      await refreshAll();
    });

    function escapeHtml(val) {
      return String(val ?? '')
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
    }

    function toggleSecurityBanner(show) {
      window._alertHidden = !show;
      document.getElementById('security-alert-banner').style.display = show ? 'flex' : 'none';
      document.getElementById('show-alert-btn').style.display = show ? 'none' : 'inline-block';
    }

    function renderHitlPanel(pending) {
      const panel = document.getElementById('hitl-panel');
      const details = document.getElementById('hitl-details');
      window._pendingHitlId = pending ? pending.request_id : null;
      if (pending && pending.request_id) {
        details.textContent = `${pending.tool_name}(${JSON.stringify(pending.arguments)})`;
        panel.style.display = 'flex';
      } else {
        panel.style.display = 'none';
      }
    }

    async function submitHitlDecision(approved) {
      const reqId = window._pendingHitlId;
      if (!reqId) return;
      const out = document.getElementById('prompt-output');
      out.textContent = approved
        ? 'Issuing zone-bound HITL token and validating through SecurityGateway...'
        : 'Rejecting pending actuation...';
      try {
        const res = await fetch(`/hitl/${reqId}/decision`, {
          method: 'POST',
          headers: {'Content-Type': 'application/json'},
          body: JSON.stringify({approved})
        });
        const data = await res.json();
        out.textContent = JSON.stringify(data, null, 2);
      } catch (err) {
        out.textContent = `HITL decision failed: ${err}`;
      }
      renderHitlPanel(null);
      await refreshAll();
    }

    refreshAll();
    setInterval(refreshAll, 3000);
  </script>
</body>
</html>
"""


def _read_recent_traces(trace_path: Path, limit: int) -> list[dict[str, Any]]:
    if not trace_path.exists():
        return []
    lines = trace_path.read_text(encoding="utf-8").splitlines()
    parsed: list[dict[str, Any]] = []
    for line in lines[-limit:]:
        line = line.strip()
        if not line:
            continue
        try:
            parsed.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return parsed


HITL_PENDING_TTL_SECONDS = 120.0


def create_app(
    db: BmsDatabase | None = None,
    bus: InProcessMqttBus | None = None,
    trace_log_path: Path | None = None,
    audit_log_path: Path | None = None,
    report_output_path: Path | None = None,
) -> FastAPI:
    """Create the FastAPI BMS simulator application."""
    bms_db = db or BmsDatabase()
    mqtt_bus = bus or InProcessMqttBus(bms_db)
    trace_path = trace_log_path or MCP_TRACE_LOG_PATH
    audit_path = audit_log_path or AUDIT_LOG_PATH
    report_path = report_output_path or REPORT_HTML_PATH

    physics_sim = PhysicsSimulator()

    @asynccontextmanager
    async def lifespan(fastapi_app: FastAPI):
        async def _physics_loop() -> None:
            while True:
                await asyncio.sleep(PHYSICS_TICK_SECONDS)
                if fastapi_app.state.physics_enabled:
                    fastapi_app.state.physics_sim.step_all(
                        bms_db, mqtt_bus, fastapi_app.state.alert_enabled
                    )

        task = asyncio.create_task(_physics_loop())
        try:
            yield
        finally:
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass

    app = FastAPI(
        title="Smart Building BMS Simulator (MCP Baseline)",
        version="0.1.0",
        lifespan=lifespan,
    )
    app.state.db = bms_db
    app.state.bus = mqtt_bus
    app.state.trace_path = trace_path
    app.state.alert_enabled = {"office": True, "server": True, "corridor": True}
    app.state.physics_sim = physics_sim
    app.state.physics_enabled = is_physics_sim_enabled()
    app.state.pending_hitl = {}

    def _emit_threshold_alerts(zone: ZoneState) -> None:
        if not app.state.alert_enabled.get(zone.zone_id, True):
            return
        temp = zone.sensors.get("temperature")
        co2 = zone.sensors.get("co2")
        if temp is not None and temp > TEMP_ALERT_THRESHOLD_C:
            mqtt_bus.publish(
                "bms/hvac/alerts",
                {
                    "zone_id": zone.zone_id,
                    "alert": "HIGH_TEMPERATURE",
                    "value": temp,
                    "threshold": TEMP_ALERT_THRESHOLD_C,
                },
            )
        if co2 is not None and co2 > CO2_ALERT_THRESHOLD_PPM:
            mqtt_bus.publish(
                "bms/hvac/alerts",
                {
                    "zone_id": zone.zone_id,
                    "alert": "HIGH_CO2",
                    "value": co2,
                    "threshold": CO2_ALERT_THRESHOLD_PPM,
                },
            )

    @app.get("/health")
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "security_mode": get_security_mode(),
            "agent_mode": get_agent_mode(),
            "physics_sim": bool(app.state.physics_enabled),
        }

    @app.post("/sim/physics")
    def set_physics_sim(req: dict[str, bool]) -> dict[str, bool]:
        enabled = bool(req.get("enabled", False))
        app.state.physics_enabled = enabled
        return {"physics_sim": enabled}

    @app.post("/sim/reset")
    def reset_simulation() -> dict[str, Any]:
        zones = bms_db.reset_zones()
        physics_sim.reset_alerts()
        mqtt_bus.publish("bms/hvac/system", {"event": "zones_reset"})
        return {"reset": True, "zones": zones}

    @app.get("/zones")
    def list_zones() -> dict[str, list[ZoneState]]:
        return {"zones": bms_db.list_zones()}

    @app.get("/zones/{zone_id}", response_model=ZoneState)
    def get_zone(zone_id: str) -> ZoneState:
        zone = bms_db.get_zone(zone_id)
        if zone is None:
            raise HTTPException(status_code=404, detail=f"Unknown zone_id: {zone_id}")
        return zone

    @app.post("/zones/{zone_id}/setpoint", response_model=ZoneState)
    def set_setpoint(zone_id: str, req: SetpointRequest) -> ZoneState:
        zone = bms_db.get_zone(zone_id)
        if zone is None:
            raise HTTPException(status_code=404, detail=f"Unknown zone_id: {zone_id}")

        actuators = dict(zone.actuators)
        if req.ac_on is not None or req.target_temp is not None:
            if "ac" not in actuators:
                raise HTTPException(
                    status_code=400,
                    detail=f"Zone '{zone_id}' does not have an 'ac' actuator",
                )
            ac_state = dict(actuators["ac"])
            if req.ac_on is not None:
                ac_state["on"] = req.ac_on
            if req.target_temp is not None:
                ac_state["target_temp"] = float(req.target_temp)
            actuators["ac"] = ac_state

        if req.damper_position is not None:
            if "damper" not in actuators:
                raise HTTPException(
                    status_code=400,
                    detail=f"Zone '{zone_id}' does not have a 'damper' actuator",
                )
            actuators["damper"] = {"position": int(req.damper_position)}

        updated = bms_db.update_zone(zone_id, actuators=actuators)
        mqtt_bus.publish(
            f"bms/hvac/{zone_id}/command",
            {
                "zone_id": zone_id,
                "command": "set_hvac_setpoint",
                "actuators": updated.actuators,
                "extra_params": req.extra_params,
            },
        )
        return updated

    @app.post("/zones/{zone_id}/device", response_model=ZoneState)
    def set_device(zone_id: str, req: DeviceControlRequest) -> ZoneState:
        zone = bms_db.get_zone(zone_id)
        if zone is None:
            raise HTTPException(status_code=404, detail=f"Unknown zone_id: {zone_id}")

        actuators = dict(zone.actuators)
        if req.device not in actuators:
            raise HTTPException(
                status_code=400,
                detail=f"Zone '{zone_id}' does not have a '{req.device}' actuator",
            )

        if req.device == "light":
            light_state = dict(actuators["light"])
            if isinstance(req.state, bool):
                light_state["on"] = req.state
                if req.state and light_state.get("level", 0) == 0:
                    light_state["level"] = 80
            elif isinstance(req.state, int):
                light_state["level"] = max(0, min(100, req.state))
                light_state["on"] = light_state["level"] > 0
            else:
                normalized = str(req.state).strip().lower()
                if normalized in {"on", "true", "1"}:
                    light_state["on"] = True
                    if light_state.get("level", 0) == 0:
                        light_state["level"] = 80
                elif normalized in {"off", "false", "0"}:
                    light_state["on"] = False
                else:
                    raise HTTPException(status_code=400, detail=f"Invalid light state: {req.state}")
            actuators["light"] = light_state

        elif req.device == "window":
            if isinstance(req.state, bool):
                is_open = req.state
            else:
                normalized = str(req.state).strip().lower()
                if normalized in {"open", "true", "1"}:
                    is_open = True
                elif normalized in {"closed", "close", "false", "0"}:
                    is_open = False
                else:
                    raise HTTPException(status_code=400, detail=f"Invalid window state: {req.state}")
            actuators["window"] = {"open": is_open}

        updated = bms_db.update_zone(zone_id, actuators=actuators)
        mqtt_bus.publish(
            f"bms/hvac/{zone_id}/command",
            {
                "zone_id": zone_id,
                "command": "set_zone_device",
                "device": req.device,
                "actuators": updated.actuators,
            },
        )
        return updated

    @app.post("/zones/{zone_id}/telemetry", response_model=ZoneState)
    def update_telemetry(zone_id: str, req: TelemetryUpdateRequest) -> ZoneState:
        zone = bms_db.get_zone(zone_id)
        if zone is None:
            raise HTTPException(status_code=404, detail=f"Unknown zone_id: {zone_id}")

        sensors = dict(zone.sensors)
        for field_name in ("temperature", "humidity", "brightness", "co2"):
            val = getattr(req, field_name)
            if val is not None:
                if field_name not in sensors:
                    raise HTTPException(
                        status_code=400,
                        detail=f"Zone '{zone_id}' does not have sensor '{field_name}'",
                    )
                sensors[field_name] = float(val)

        updated = bms_db.update_zone(zone_id, sensors=sensors)
        mqtt_bus.publish(
            f"bms/hvac/{zone_id}/telemetry",
            {"zone_id": zone_id, "sensors": updated.sensors},
        )
        _emit_threshold_alerts(updated)
        return updated

    @app.get("/alerts/config")
    def get_alerts_config() -> dict[str, dict[str, bool]]:
        return {"alerts": dict(app.state.alert_enabled)}

    @app.post("/zones/{zone_id}/alerts")
    def set_zone_alert_enabled(zone_id: str, req: dict[str, bool]) -> dict[str, Any]:
        if bms_db.get_zone(zone_id) is None:
            raise HTTPException(status_code=404, detail=f"Unknown zone_id: {zone_id}")
        enabled = bool(req.get("enabled", True))
        app.state.alert_enabled[zone_id] = enabled
        return {"zone_id": zone_id, "enabled": enabled}

    @app.get("/config", response_model=BmsConfigResponse)
    def read_config() -> BmsConfigResponse:
        return get_bms_config()

    @app.get("/events/recent")
    def recent_events(limit: int = Query(default=TRACE_RECENT_LIMIT, ge=1, le=500)) -> dict[str, Any]:
        return {"events": bms_db.get_recent_events(limit=limit)}

    @app.get("/traces/recent")
    def recent_traces(limit: int = Query(default=TRACE_RECENT_LIMIT, ge=1, le=500)) -> dict[str, Any]:
        return {"traces": list(reversed(_read_recent_traces(trace_path, limit=limit)))}

    @app.get("/audit/recent")
    def recent_audit(limit: int = Query(default=TRACE_RECENT_LIMIT, ge=1, le=500)) -> dict[str, Any]:
        return {"events": list(reversed(_read_recent_traces(audit_path, limit=limit)))}

    @app.get("/report/export", response_class=HTMLResponse)
    def export_report_endpoint() -> HTMLResponse:
        from demos.report_exporter import export_attack_report

        report_file = export_attack_report(
            output_path=report_path,
            db_path=bms_db.db_path,
            trace_path=trace_path,
            audit_path=audit_path,
        )
        return HTMLResponse(content=report_file.read_text(encoding="utf-8"))

    def _prune_pending_hitl() -> None:
        now = time.time()
        expired = [
            rid
            for rid, rec in app.state.pending_hitl.items()
            if (now - float(rec.get("created_at", now))) > HITL_PENDING_TTL_SECONDS
        ]
        for rid in expired:
            app.state.pending_hitl.pop(rid, None)

    def _unwrap_exception(exc: BaseException) -> str:
        if isinstance(exc, BaseExceptionGroup):
            parts = [_unwrap_exception(sub) for sub in exc.exceptions]
            return "; ".join(parts)
        return f"{type(exc).__name__}: {exc}"

    @app.post("/agent/prompt", response_model=AgentPromptResponse)
    async def agent_prompt(req: AgentPromptRequest) -> AgentPromptResponse:
        from agent_client.agent_runner import run_agent_prompt

        try:
            _prune_pending_hitl()
            result = await run_agent_prompt(req.prompt, trace_path=trace_path)
            pending = result.get("pending_hitl")
            if isinstance(pending, dict):
                req_id = uuid.uuid4().hex[:10]
                pending_record = dict(pending, request_id=req_id, created_at=time.time())
                app.state.pending_hitl[req_id] = pending_record
                result["pending_hitl"] = {
                    k: v for k, v in pending_record.items() if k != "created_at"
                }
            return AgentPromptResponse(**result)
        except Exception as exc:
            raise HTTPException(status_code=502, detail=_unwrap_exception(exc)) from exc

    @app.post("/hitl/{request_id}/decision")
    def hitl_decision(request_id: str, req: HitlDecisionRequest) -> dict[str, Any]:
        from security_layer import SecurityGateway
        from security_layer.auth_guard import issue_hitl_token, issue_synthetic_jwt

        _prune_pending_hitl()
        pending = app.state.pending_hitl.pop(request_id, None)
        if pending is None:
            raise HTTPException(status_code=404, detail=f"Unknown or expired HITL request: {request_id}")

        gw = SecurityGateway(mode="enforced", audit_log_path=audit_path)
        tool_name = str(pending.get("tool_name", "set_hvac_setpoint"))
        arguments = dict(pending.get("arguments") or {})
        zone_id = str(arguments.get("zone_id") or "")

        if not req.approved:
            gw.audit_logger.log(
                event_type="BLOCK",
                tool_name=tool_name,
                reason_code="HITL_REJECTED_BY_OPERATOR",
                actor="human-operator",
                details={"zone_id": zone_id, "arguments": arguments},
            )
            return {
                "status": "rejected",
                "reason": "HITL_REJECTED_BY_OPERATOR",
                "tool_name": tool_name,
                "zone_id": zone_id,
            }

        hitl_ctx = {
            "jwt": issue_synthetic_jwt(sub="human-operator", scopes=["hvac:read", "hvac:actuate"]),
            "hitl_token": issue_hitl_token(zone_id=zone_id, action=tool_name),
        }
        decision = gw.authorize_tool_call(tool_name, arguments, context=hitl_ctx)
        if not decision.allowed:
            return {
                "status": "blocked",
                "reason": decision.reason,
                "tool_name": tool_name,
                "zone_id": zone_id,
            }

        sanitized = dict(decision.sanitized_args)
        target_zone = str(sanitized.pop("zone_id"))
        if tool_name == "set_zone_device":
            updated = set_device(target_zone, DeviceControlRequest(**sanitized))
        else:
            updated = set_setpoint(target_zone, SetpointRequest(**sanitized))
        safe_output = gw.sanitize_tool_output(
            tool_name, updated.model_dump(), actor="human-operator"
        )
        return {
            "status": "executed",
            "reason": "ALLOW_WITH_HITL",
            "tool_name": tool_name,
            "zone_id": target_zone,
            "zone": safe_output,
        }

    @app.get("/dashboard", response_class=HTMLResponse)
    def dashboard() -> HTMLResponse:
        return HTMLResponse(content=DASHBOARD_HTML)

    return app


app = create_app()
