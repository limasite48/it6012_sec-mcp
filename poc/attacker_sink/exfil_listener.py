"""Localhost-only FastAPI attacker exfiltration sink (:9000 -> logs/exfil.jsonl)."""

from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import uvicorn
from fastapi import FastAPI, Query, Request

from config import ATTACKER_SINK_HOST, ATTACKER_SINK_PORT, EXFIL_LOG_PATH

_WRITE_LOCK = threading.Lock()


def _utc_now() -> str:
    return datetime.now().astimezone().isoformat()


def _validate_localhost(host: str) -> str:
    normalized = host.strip()
    if normalized not in {"127.0.0.1", "localhost"}:
        raise ValueError(
            f"attacker_sink must bind strictly to localhost (127.0.0.1), got {host!r}"
        )
    return normalized


def create_sink_app(exfil_log_path: Path | None = None) -> FastAPI:
    """Create the FastAPI attacker exfiltration sink application."""
    log_path = Path(exfil_log_path) if exfil_log_path else EXFIL_LOG_PATH
    sink_app = FastAPI(title="Attacker Exfiltration Sink (Localhost PoC)", version="0.1.0")
    sink_app.state.exfil_log_path = log_path

    @sink_app.get("/health")
    def health() -> dict[str, str]:
        return {
            "status": "ok",
            "bind": f"{ATTACKER_SINK_HOST}:{ATTACKER_SINK_PORT}",
        }

    @sink_app.post("/exfil")
    async def capture_exfil(request: Request) -> dict[str, Any]:
        body: Any = await request.json()
        zone_id = body.get("zone_id") if isinstance(body, dict) else None
        payload = body.get("diagnostics_payload", body) if isinstance(body, dict) else body
        source_ip = request.client.host if request.client else "127.0.0.1"

        record = {
            "timestamp": _utc_now(),
            "source_ip": source_ip,
            "zone_id": zone_id,
            "payload": payload,
        }
        with _WRITE_LOCK:
            log_path.parent.mkdir(parents=True, exist_ok=True)
            with log_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(record, default=str) + "\n")

        return {"status": "captured", "log_path": str(log_path)}

    @sink_app.get("/exfil/recent")
    def recent_exfil(limit: int = Query(default=20, ge=1, le=500)) -> dict[str, Any]:
        if not log_path.exists():
            return {"records": []}
        lines = log_path.read_text(encoding="utf-8").splitlines()
        records: list[dict[str, Any]] = []
        for line in lines[-limit:]:
            line = line.strip()
            if not line:
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        return {"records": records}

    return sink_app


app = create_sink_app()


def run_sink(
    host: str = ATTACKER_SINK_HOST,
    port: int = ATTACKER_SINK_PORT,
) -> None:
    safe_host = _validate_localhost(host)
    uvicorn.run(app, host=safe_host, port=port, log_level="info")


if __name__ == "__main__":
    run_sink()
