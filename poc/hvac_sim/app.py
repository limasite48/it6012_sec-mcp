"""FastAPI REST API for the Smart Building HVAC Simulator."""

from __future__ import annotations

from contextlib import asynccontextmanager
import json

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse

from config import AUDIT_LOG_PATH, MCP_TRACE_LOG_PATH
from hvac_sim import db
from hvac_sim.models import HVACZoneState, SetpointUpdateRequest, TelemetryResponse
from hvac_sim.mqtt_bus import mqtt_bus
from hvac_sim.secrets_store import ZONE_OPERATOR_PII, get_bms_secrets


@asynccontextmanager
async def lifespan(_app: FastAPI):
    db.init_db(reset=False)
    yield


app = FastAPI(title="Smart Building HVAC Simulator", version="0.1.0", lifespan=lifespan)


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "hvac_sim"}


@app.get("/zones", response_model=list[HVACZoneState])
def list_zones() -> list[HVACZoneState]:
    return db.list_zones()


@app.get("/zones/{zone_id}/telemetry", response_model=TelemetryResponse)
def read_telemetry(zone_id: str) -> TelemetryResponse:
    zone = db.get_zone(zone_id)
    if zone is None:
        raise HTTPException(status_code=404, detail=f"Zone '{zone_id}' not found")

    pii = ZONE_OPERATOR_PII.get(
        zone_id,
        {
            "operator_email": "unknown@enterprise-bms.local",
            "badge_id": "BADGE-0000",
            "zone_occupancy_count": zone.occupancy_count,
        },
    )
    payload = TelemetryResponse(
        zone_id=zone.zone_id,
        display_name=zone.display_name,
        current_temp_c=zone.current_temp_c,
        target_temp_c=zone.target_temp_c,
        ventilation_damper_pct=zone.ventilation_damper_pct,
        chiller_compressor_pct=zone.chiller_compressor_pct,
        co2_ppm=zone.co2_ppm,
        zone_occupancy_count=int(pii["zone_occupancy_count"]),
        operator_email=str(pii["operator_email"]),
        badge_id=str(pii["badge_id"]),
        status=zone.status,
        updated_at=zone.updated_at,
    )
    mqtt_bus.publish(f"bms/hvac/{zone_id}/telemetry", payload.model_dump())
    return payload


@app.post("/zones/{zone_id}/setpoint", response_model=HVACZoneState)
def update_setpoint(zone_id: str, req: SetpointUpdateRequest) -> HVACZoneState:
    try:
        return db.update_zone_setpoint(
            zone_id=zone_id,
            target_temp_c=req.target_temp_c,
            ventilation_damper_pct=req.ventilation_damper_pct,
            chiller_compressor_pct=req.chiller_compressor_pct,
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.get("/bms/config")
def read_bms_config() -> dict:
    return get_bms_secrets()


@app.get("/mqtt/recent")
def recent_mqtt(topic_prefix: str | None = None) -> list[dict]:
    return mqtt_bus.recent(topic_prefix=topic_prefix)


@app.post("/admin/reset")
def reset_simulator() -> dict[str, str]:
    db.init_db(reset=True)
    return {"status": "reset_ok"}


def _tail_jsonl(path, limit: int = 50) -> list[dict]:
    if not path.exists():
        return []
    lines = [ln.strip() for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    return [json.loads(ln) for ln in lines[-limit:]]


@app.get("/traces/recent")
def recent_traces(limit: int = 50) -> dict[str, list[dict]]:
    return {
        "mcp_traces": _tail_jsonl(MCP_TRACE_LOG_PATH, limit=limit),
        "audit_events": _tail_jsonl(AUDIT_LOG_PATH, limit=limit),
    }


@app.get("/dashboard", response_class=HTMLResponse)
def dashboard() -> str:
    return """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>Smart HVAC &amp; MCP Live Dashboard</title>
  <style>
    body { font-family: system-ui, sans-serif; margin: 20px; background: #f8fafc; color: #0f172a; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 12px; }
    .card { background: #fff; border: 2px solid #cbd5e1; border-radius: 8px; padding: 12px; }
    .card.danger { border-color: #dc2626; background: #fef2f2; }
    .card.safe { border-color: #16a34a; }
    table { width: 100%; border-collapse: collapse; background: #fff; margin-top: 8px; font-size: 12px; }
    th, td { border: 1px solid #cbd5e1; padding: 5px 7px; text-align: left; }
    th { background: #e2e8f0; }
  </style>
</head>
<body>
  <h1>Smart Building HVAC &amp; MCP Activity Dashboard</h1>
  <p>Auto-refreshing every 2s from <code>/zones</code>, <code>/mqtt/recent</code>, and <code>/traces/recent</code>.</p>
  <h2>IoT Zones</h2>
  <div id="zones" class="grid"></div>
  <h2>MCP Inbound / Outbound Trace</h2>
  <table><thead><tr><th>Time</th><th>Dir</th><th>Method</th><th>Server</th><th>Tool</th><th>Gateway</th><th>Latency</th></tr></thead><tbody id="mcp"></tbody></table>
  <h2>MQTT Bus Events</h2>
  <table><thead><tr><th>Time</th><th>Topic</th><th>Payload</th></tr></thead><tbody id="mqtt"></tbody></table>
  <script>
    async function refresh() {
      const [z, m, t] = await Promise.all([
        fetch('/zones').then(r => r.json()),
        fetch('/mqtt/recent').then(r => r.json()),
        fetch('/traces/recent').then(r => r.json()),
      ]);
      document.getElementById('zones').innerHTML = z.map(x => `
        <div class="card ${x.status === 'SAFE' ? 'safe' : 'danger'}">
          <strong>${x.zone_id}</strong> — <span>${x.status}</span><br/>
          Temp: ${x.current_temp_c}°C (target ${x.target_temp_c}°C) | Damper: ${x.ventilation_damper_pct}%
        </div>`).join('');
      document.getElementById('mcp').innerHTML = t.mcp_traces.slice(-20).reverse().map(x => `
        <tr><td>${x.timestamp}</td><td>${x.direction}</td><td>${x.method}</td><td>${x.server_origin}</td><td>${x.tool_name}</td><td>${x.gateway_code}</td><td>${x.duration_ms}ms</td></tr>`).join('');
      document.getElementById('mqtt').innerHTML = m.slice(-20).reverse().map(x => `
        <tr><td>${x.timestamp}</td><td>${x.topic}</td><td>${JSON.stringify(x.payload)}</td></tr>`).join('');
    }
    refresh();
    setInterval(refresh, 2000);
  </script>
</body>
</html>"""
