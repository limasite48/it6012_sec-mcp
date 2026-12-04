"""FastAPI REST API for the Smart Building HVAC Simulator."""

from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException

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
