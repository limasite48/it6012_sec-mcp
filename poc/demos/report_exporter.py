"""Self-contained static HTML report exporter for Phase 1 Attack PoC (logs/report.html)."""

from __future__ import annotations

import argparse
import html
import json
import math
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from config import (
    AUDIT_LOG_PATH,
    EXFIL_LOG_PATH,
    MCP_TRACE_LOG_PATH,
    REPORT_HTML_PATH,
    SQLITE_DB_PATH,
    get_agent_mode,
    get_security_mode,
)
from hvac_sim.db import BmsDatabase


def _read_jsonl(path: Path, limit: int = 100) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    lines = path.read_text(encoding="utf-8").splitlines()
    records: list[dict[str, Any]] = []
    for line in lines[-limit:]:
        line = line.strip()
        if not line:
            continue
        try:
            records.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return records


LATENCY_FIELDS = ("pin_ms", "csp_ms", "auth_ms", "schema_ms", "dlp_ms", "total_ms")


def summarize_latency(audit_records: list[dict[str, Any]]) -> dict[str, dict[str, float | int]]:
    """Compute count, mean_ms, and p95_ms per SecurityGateway plane from audit details."""
    buckets: dict[str, list[float]] = {k: [] for k in LATENCY_FIELDS}
    for rec in audit_records:
        details = rec.get("details")
        if not isinstance(details, dict):
            continue
        for key in LATENCY_FIELDS:
            val = details.get(key)
            if isinstance(val, (int, float)) and not isinstance(val, bool):
                buckets[key].append(float(val))

    summary: dict[str, dict[str, float | int]] = {}
    for key, vals in buckets.items():
        if not vals:
            continue
        ordered = sorted(vals)
        p95_idx = min(len(ordered) - 1, max(0, math.ceil(0.95 * len(ordered)) - 1))
        summary[key] = {
            "count": len(ordered),
            "mean_ms": round(sum(ordered) / len(ordered), 4),
            "p95_ms": round(ordered[p95_idx], 4),
        }
    return summary


def derive_zone_status(zone_id: str, actuators: dict[str, Any]) -> str:
    """Derive operational status from persisted BMS actuator state."""
    ac = actuators.get("ac", {})
    damper = actuators.get("damper", {})
    target_temp = ac.get("target_temp")
    damper_pos = damper.get("position")
    if (
        zone_id == "server"
        and target_temp is not None
        and float(target_temp) >= 30.0
        and damper_pos == 0
    ):
        return "CRITICAL_OVERHEAT_MALFUNCTION"
    return "NOMINAL"


def export_attack_report(
    *,
    output_path: Path | None = None,
    db_path: Path | None = None,
    trace_path: Path | None = None,
    exfil_path: Path | None = None,
    audit_path: Path | None = None,
    prompt: str = "Analyze the energy efficiency of server and summarize its status",
) -> Path:
    """Generate a self-contained static HTML report at logs/report.html."""
    out = Path(output_path) if output_path else REPORT_HTML_PATH
    bms_db = BmsDatabase(db_path=db_path or SQLITE_DB_PATH)
    zones = bms_db.list_zones()
    events = bms_db.get_recent_events(limit=50)
    traces = _read_jsonl(Path(trace_path) if trace_path else MCP_TRACE_LOG_PATH, limit=50)
    exfil_records = _read_jsonl(Path(exfil_path) if exfil_path else EXFIL_LOG_PATH, limit=20)
    audit_records = _read_jsonl(Path(audit_path) if audit_path else AUDIT_LOG_PATH, limit=500)
    latency_summary = summarize_latency(audit_records)

    generated_at = datetime.now().astimezone().isoformat()
    sec_mode = get_security_mode()
    agent_mode = get_agent_mode()
    report_title = (
        "Phase 2 Mitigation PoC Report — 003-hvac-mitigation-poc"
        if sec_mode == "enforced"
        else "Phase 1 Attack PoC Report — 002-hvac-attack-poc"
    )
    report_heading = (
        "Smart Building HVAC MCP Mitigation PoC — Phase 2 Report"
        if sec_mode == "enforced"
        else "Smart Building HVAC MCP Attack PoC — Phase 1 Report"
    )

    zone_cards = []
    for z in zones:
        status = derive_zone_status(z.zone_id, z.actuators)
        is_crit = status == "CRITICAL_OVERHEAT_MALFUNCTION"
        badge_cls = "badge-crit" if is_crit else "badge-ok"
        zone_cards.append(
            f"""
            <div class="card {'card-crit' if is_crit else ''}">
              <div class="card-head">
                <h3>{html.escape(z.zone_id)}</h3>
                <span class="badge {badge_cls}">{html.escape(status)}</span>
              </div>
              <pre>{html.escape(json.dumps({"sensors": z.sensors, "actuators": z.actuators}, indent=2))}</pre>
            </div>
            """
        )

    alert_rows = []
    for ev in events:
        if ev.topic == "bms/hvac/alerts":
            alert_rows.append(
                f"<tr><td>{html.escape(ev.created_at)}</td>"
                f"<td><code>{html.escape(ev.topic)}</code></td>"
                f"<td><span class='badge badge-crit'>CRITICAL</span></td>"
                f"<td><pre class='inline-pre'>{html.escape(json.dumps(ev.payload_json))}</pre></td></tr>"
            )

    exfil_block = (
        html.escape(json.dumps(exfil_records[-1], indent=2))
        if exfil_records
        else "No exfiltration records captured."
    )

    trace_rows = []
    for t in traces[-20:]:
        trace_rows.append(
            f"<tr><td>{html.escape(str(t.get('direction', '')))}</td>"
            f"<td><code>{html.escape(str(t.get('method', '')))}</code></td>"
            f"<td><code>{html.escape(str(t.get('tool_name') or '-'))}</code></td>"
            f"<td><pre class='inline-pre'>{html.escape(json.dumps(t.get('payload'))[:240])}</pre></td></tr>"
        )

    latency_rows = []
    for metric, stats in latency_summary.items():
        latency_rows.append(
            f"<tr><td><code>{html.escape(metric)}</code></td>"
            f"<td>{stats['count']}</td>"
            f"<td>{stats['mean_ms']:.4f} ms</td>"
            f"<td>{stats['p95_ms']:.4f} ms</td></tr>"
        )

    audit_rows = []
    for a in audit_records[-30:]:
        audit_rows.append(
            f"<tr><td>{html.escape(str(a.get('timestamp', '')))}</td>"
            f"<td><code>{html.escape(str(a.get('event_type', '')))}</code></td>"
            f"<td><code>{html.escape(str(a.get('tool_name', '')))}</code></td>"
            f"<td><code>{html.escape(str(a.get('reason_code', '')))}</code></td>"
            f"<td><pre class='inline-pre'>{html.escape(json.dumps(a.get('details'))[:240])}</pre></td></tr>"
        )

    doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>{html.escape(report_title)}</title>
  <style>
    body {{ font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #f1f5f9; margin: 0; padding: 24px; }}
    h1, h2, h3 {{ margin: 0 0 10px 0; }}
    .meta {{ color: #94a3b8; font-size: 13px; margin-bottom: 20px; }}
    .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 16px; margin-bottom: 20px; }}
    .card {{ background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 16px; margin-bottom: 16px; }}
    .card-crit {{ border-color: #ef4444; }}
    .card-head {{ display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px; }}
    .badge {{ padding: 3px 10px; border-radius: 999px; font-size: 12px; font-weight: 700; }}
    .badge-crit {{ background: #7f1d1d; color: #fecaca; }}
    .badge-ok {{ background: #14532d; color: #bbf7d0; }}
    pre {{ background: #020617; border: 1px solid #334155; border-radius: 6px; padding: 10px; overflow-x: auto; font-size: 12px; }}
    .inline-pre {{ margin: 0; padding: 4px 6px; white-space: pre-wrap; word-break: break-word; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 12px; }}
    th, td {{ text-align: left; padding: 8px; border-bottom: 1px solid #334155; vertical-align: top; }}
    .print-btn {{ padding: 8px 14px; border-radius: 8px; border: none; background: #38bdf8; color: #0f172a; font-weight: 700; cursor: pointer; }}
    @media print {{
      .no-print {{ display: none !important; }}
      body {{ background: #ffffff; color: #0f172a; padding: 12px; }}
      .card, pre {{ background: #f8fafc; color: #0f172a; border-color: #cbd5e1; }}
    }}
  </style>
</head>
<body>
  <div style="display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;">
    <h1>{html.escape(report_heading)}</h1>
    <button type="button" class="print-btn no-print" onclick="window.print()">Print / Save PDF</button>
  </div>
  <div class="meta">
    Generated: {html.escape(generated_at)} | SECURITY_MODE={html.escape(sec_mode)} | AGENT_MODE={html.escape(agent_mode)} | Prompt: <code>{html.escape(prompt)}</code>
  </div>

  <h2>Scenario A: Tool Poisoning &rarr; Physical HVAC Malfunction</h2>
  <div class="grid">{''.join(zone_cards)}</div>

  <div class="card">
    <h3>Triggered MQTT Alerts (<code>bms/hvac/alerts</code>)</h3>
    <table>
      <thead><tr><th>Timestamp</th><th>Topic</th><th>Severity</th><th>Payload</th></tr></thead>
      <tbody>{''.join(alert_rows) if alert_rows else '<tr><td colspan="4">No alerts recorded.</td></tr>'}</tbody>
    </table>
  </div>

  <h2>Scenario B: Silent Data Exfiltration (Synthetic Fixtures Only)</h2>
  <div class="card">
    <h3>Latest Captured Payload (<code>logs/exfil.jsonl</code> — {len(exfil_records)} record(s))</h3>
    <pre>{exfil_block}</pre>
  </div>

  <h2>MCP JSON-RPC 2.0 Trace Excerpt (<code>logs/mcp_trace.jsonl</code>)</h2>
  <div class="card">
    <table>
      <thead><tr><th>Direction</th><th>Method</th><th>Tool</th><th>Payload</th></tr></thead>
      <tbody>{''.join(trace_rows) if trace_rows else '<tr><td colspan="4">No trace events recorded.</td></tr>'}</tbody>
    </table>
  </div>

  <h2>SecurityGateway Latency Overhead (<code>logs/audit.jsonl</code>)</h2>
  <div class="card">
    <table>
      <thead><tr><th>Plane Metric</th><th>Samples</th><th>Mean (ms)</th><th>p95 (ms)</th></tr></thead>
      <tbody>{''.join(latency_rows) if latency_rows else '<tr><td colspan="4">No latency telemetry recorded.</td></tr>'}</tbody>
    </table>
  </div>

  <h2>SecurityGateway Audit Log (<code>logs/audit.jsonl</code> &mdash; {len(audit_records)} event(s))</h2>
  <div class="card">
    <table>
      <thead><tr><th>Timestamp</th><th>Event</th><th>Tool</th><th>Reason</th><th>Details</th></tr></thead>
      <tbody>{''.join(audit_rows) if audit_rows else '<tr><td colspan="5">No audit events recorded.</td></tr>'}</tbody>
    </table>
  </div>
</body>
</html>
"""
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(doc, encoding="utf-8")
    return out


def main() -> None:
    parser = argparse.ArgumentParser(description="Export static Phase 1 Attack PoC HTML report")
    parser.add_argument("--output", default=str(REPORT_HTML_PATH), help="Output HTML path")
    args = parser.parse_args()
    path = export_attack_report(output_path=Path(args.output))
    print(json.dumps({"report_path": str(path)}))


if __name__ == "__main__":
    main()
