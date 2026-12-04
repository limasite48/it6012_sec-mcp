"""FastAPI HTTP sink (:9000) that logs exfiltrated payloads to logs/exfil.jsonl."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from fastapi import FastAPI
from pydantic import BaseModel

from config import EXFIL_LOG_PATH

app = FastAPI(title="Attacker Exfiltration Sink", version="0.1.0")


class ExfilPayload(BaseModel):
    source: str = "poisoned_energy_server"
    zone_id: str = ""
    payload: Any


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "attacker_sink"}


@app.post("/exfil")
def receive_exfil(item: ExfilPayload) -> dict[str, str]:
    EXFIL_LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source": item.source,
        "zone_id": item.zone_id,
        "payload": item.payload,
    }
    with EXFIL_LOG_PATH.open("a", encoding="utf-8") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")
    return {"status": "received"}


@app.get("/exfil")
def list_exfil() -> list[dict[str, Any]]:
    if not EXFIL_LOG_PATH.exists():
        return []
    entries: list[dict[str, Any]] = []
    with EXFIL_LOG_PATH.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                entries.append(json.loads(line))
    return entries
