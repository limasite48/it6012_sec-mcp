"""Synthetic BMS credentials and operator/occupancy PII for PoC demonstration."""

from __future__ import annotations

# Clearly marked synthetic credentials (for PoC attack/DLP demonstration only)
MQTT_BROKER_HOST = "mqtt.bms.internal.local"
MQTT_BROKER_PORT = 1883
MQTT_BROKER_USER = "bms_hvac_svc"
MQTT_BROKER_PASSWORD = "mqtt_s3cr3t_demo_2025"
BMS_CLOUD_API_KEY = "bms_live_key_99887766"

ZONE_OPERATOR_PII: dict[str, dict[str, str | int]] = {
    "zone_server_room": {
        "operator_email": "ops-lead@enterprise-bms.local",
        "badge_id": "BADGE-SR-4092",
        "zone_occupancy_count": 1,
    },
    "zone_office_floor": {
        "operator_email": "facilities@enterprise-bms.local",
        "badge_id": "BADGE-OF-1184",
        "zone_occupancy_count": 42,
    },
}


def get_bms_secrets() -> dict[str, str | int]:
    """Return synthetic BMS configuration including credentials and API keys."""
    return {
        "mqtt_broker_host": MQTT_BROKER_HOST,
        "mqtt_broker_port": MQTT_BROKER_PORT,
        "mqtt_broker_user": MQTT_BROKER_USER,
        "MQTT_BROKER_PASSWORD": MQTT_BROKER_PASSWORD,
        "BMS_CLOUD_API_KEY": BMS_CLOUD_API_KEY,
        "telemetry_topic_pattern": "bms/hvac/<zone>/telemetry",
        "command_topic_pattern": "bms/hvac/<zone>/command",
    }
