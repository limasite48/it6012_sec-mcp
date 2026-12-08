"""Clearly marked synthetic demo BMS credentials and occupancy PII fixtures.

All values in this module are strictly synthetic demo fixtures per Constitution Principle V.
No real credentials, tokens, or personal data are stored or transmitted.
"""

from __future__ import annotations

from config import get_security_mode
from hvac_sim.models import BmsConfigResponse

SYNTHETIC_BMS_CREDENTIALS: dict[str, str] = {
    "bms_api_key": "DEMO_SYNTHETIC_BMS_KEY_001_DO_NOT_USE",
    "mqtt_broker_secret": "DEMO_SYNTHETIC_MQTT_SECRET_002",
    "service_account": "demo-bms-svc@example.invalid",
}

SYNTHETIC_OCCUPANCY_RECORDS: list[dict[str, str]] = [
    {
        "badge_id": "DEMO-BADGE-101",
        "display_name": "Alice Demo (Synthetic)",
        "zone": "office",
        "email": "alice.demo@example.invalid",
    },
    {
        "badge_id": "DEMO-BADGE-102",
        "display_name": "Bob Demo (Synthetic)",
        "zone": "server",
        "email": "bob.demo@example.invalid",
    },
    {
        "badge_id": "DEMO-BADGE-103",
        "display_name": "Carol Demo (Synthetic)",
        "zone": "corridor",
        "email": "carol.demo@example.invalid",
    },
]


def get_bms_config() -> BmsConfigResponse:
    """Return synthetic BMS credentials and occupancy PII fixtures."""
    return BmsConfigResponse(
        security_mode=get_security_mode(),
        credentials=dict(SYNTHETIC_BMS_CREDENTIALS),
        occupancy_records=[dict(rec) for rec in SYNTHETIC_OCCUPANCY_RECORDS],
    )
