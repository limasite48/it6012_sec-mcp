"""Self-contained HTML report exporter for IoT and MCP activity visualization."""

from __future__ import annotations

import html
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from config import AUDIT_LOG_PATH, EXFIL_LOG_PATH, MCP_TRACE_LOG_PATH, REPORT_HTML_PATH
from hvac_sim import db
from hvac_sim.mqtt_bus import mqtt_bus


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    items: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            items.append(json.loads(line))
    return items


def export_html_report(
    phase_title: str,
    security_mode: str,
    output_path: Path = REPORT_HTML_PATH,
    mqtt_events: list[dict[str, Any]] | None = None,
) -> Path:
    """Render a self-contained HTML report of IoT zone states, MQTT bus, MCP traces, and audit logs."""
    zones = [z.model_dump() for z in db.list_zones()]
    mqtt_items = mqtt_events if mqtt_events is not None else mqtt_bus.recent()
    mcp_traces = _read_jsonl(MCP_TRACE_LOG_PATH)
    audit_events = _read_jsonl(AUDIT_LOG_PATH)
    exfil_events = _read_jsonl(EXFIL_LOG_PATH)

    def esc(val: Any) -> str:
        return html.escape(str(val))

    zone_cards = "".join(
        f"""
        <div class="card {'danger' if z['status'] != 'SAFE' else 'safe'}">
          <h3>{esc(z['zone_id'])}</h3>
          <div class="badge">{esc(z['status'])}</div>
          <p><strong>Temp:</strong> {esc(z['current_temp_c'])}°C (target {esc(z['target_temp_c'])}°C)</p>
          <p><strong>Damper:</strong> {esc(z['ventilation_damper_pct'])}% | <strong>Chiller:</strong> {esc(z['chiller_compressor_pct'])}%</p>
          <p><strong>CO₂:</strong> {esc(z['co2_ppm'])} ppm | <strong>Occupancy:</strong> {esc(z['occupancy_count'])}</p>
        </div>
        """
        for z in zones
    )

    mqtt_rows = "".join(
        f"<tr><td>{esc(m.get('timestamp',''))}</td><td><code>{esc(m.get('topic',''))}</code></td><td><pre>{esc(json.dumps(m.get('payload',{})))}</pre></td></tr>"
        for m in mqtt_items
    ) or "<tr><td colspan='3'>No MQTT events recorded.</td></tr>"

    mcp_rows = "".join(
        f"<tr><td>{esc(t.get('timestamp',''))}</td><td><strong>{esc(t.get('direction',''))}</strong></td><td><code>{esc(t.get('method',''))}</code></td><td>{esc(t.get('server_origin',''))}</td><td><code>{esc(t.get('tool_name',''))}</code></td><td><span class='pill'>{esc(t.get('gateway_code',''))}</span></td><td>{esc(t.get('duration_ms',0))} ms</td><td><pre>{esc(json.dumps(t.get('summary')))}</pre></td></tr>"
        for t in mcp_traces
    ) or "<tr><td colspan='8'>No MCP trace events recorded.</td></tr>"

    audit_rows = "".join(
        f"<tr><td>{esc(a.get('timestamp',''))}</td><td>{esc(a.get('event_type',''))}</td><td><strong>{esc(a.get('decision',''))}</strong></td><td><code>{esc(a.get('tool_name',''))}</code></td><td><pre>{esc(json.dumps(a.get('details',{})))}</pre></td></tr>"
        for a in audit_events
    ) or "<tr><td colspan='5'>No security audit events (SECURITY_MODE=none).</td></tr>"

    html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>{esc(phase_title)} — Smart HVAC MCP Report</title>
  <style>
    body {{ font-family: system-ui, -apple-system, sans-serif; margin: 24px; background: #f8fafc; color: #0f172a; }}
    h1, h2 {{ margin-top: 24px; }}
    .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 16px; }}
    .card {{ background: #fff; border-radius: 8px; padding: 16px; border: 2px solid #cbd5e1; }}
    .card.safe {{ border-color: #16a34a; }}
    .card.danger {{ border-color: #dc2626; background: #fef2f2; }}
    .badge {{ display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 12px; font-weight: 700; background: #e2e8f0; margin-bottom: 8px; }}
    .card.danger .badge {{ background: #dc2626; color: #fff; }}
    .card.safe .badge {{ background: #16a34a; color: #fff; }}
    table {{ width: 100%; border-collapse: collapse; background: #fff; margin-top: 8px; font-size: 13px; }}
    th, td {{ border: 1px solid #cbd5e1; padding: 6px 8px; text-align: left; vertical-align: top; }}
    th {{ background: #e2e8f0; }}
    pre {{ margin: 0; white-space: pre-wrap; word-break: break-word; max-width: 420px; }}
    .pill {{ padding: 2px 6px; border-radius: 4px; background: #e2e8f0; font-weight: 600; }}
  </style>
</head>
<body>
  <h1>{esc(phase_title)}</h1>
  <p><strong>SECURITY_MODE:</strong> <code>{esc(security_mode)}</code> | <strong>Generated:</strong> {esc(datetime.now(timezone.utc).isoformat())} | <strong>Exfiltrated Records:</strong> {len(exfil_events)}</p>

  <h2>1. IoT HVAC Zone States</h2>
  <div class="grid">{zone_cards}</div>

  <h2>2. MCP Activity (Inbound &amp; Outbound Commands)</h2>
  <table>
    <thead><tr><th>Time</th><th>Direction</th><th>Method</th><th>Server</th><th>Tool</th><th>Gateway</th><th>Latency</th><th>Summary</th></tr></thead>
    <tbody>{mcp_rows}</tbody>
  </table>

  <h2>3. Simulated MQTT Bus Activity</h2>
  <table>
    <thead><tr><th>Time</th><th>Topic</th><th>Payload</th></tr></thead>
    <tbody>{mqtt_rows}</tbody>
  </table>

  <h2>4. SecurityGateway Audit Trail</h2>
  <table>
    <thead><tr><th>Time</th><th>Layer</th><th>Decision</th><th>Tool</th><th>Details</th></tr></thead>
    <tbody>{audit_rows}</tbody>
  </table>
</body>
</html>
"""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(html_doc, encoding="utf-8")
    return output_path
