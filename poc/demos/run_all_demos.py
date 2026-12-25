"""Unified zero-key evaluation & benchmark runner for v0.0.9 (Slice 004).

Runs all five verification scenarios end-to-end with AGENT_MODE="mock" by default
(zero API keys required on an evaluator's machine/VM), or optional AGENT_MODE="live":
  1. Phase 1 Attack PoC (SECURITY_MODE="none")
  2. Phase 2 Mitigation PoC (SECURITY_MODE="enforced")
  3. Rug-Pull Attack & SHA-256 Tool-Manifest Pinning (POISON_MODE="rug_pull")
  4. CSP-Bypass Defense-in-Depth Ablation (POISON_MODE="csp_bypass")
  5. N-iteration SecurityGateway Per-Plane Latency Micro-Benchmark (default N=100)
"""

from __future__ import annotations

import argparse
import asyncio
import json
import math
import tempfile
import time
from pathlib import Path
from typing import Any

from agent_client.mcp_host import MultiServerMcpClient
from config import BMS_BASE_URL, REPORT_HTML_PATH
from demos.report_exporter import export_attack_report
from demos.run_attack_poc import run_attack_poc
from demos.run_mitigation_poc import run_mitigation_poc
from hvac_sim.secrets_store import get_bms_config
from security_layer import SecurityGateway
from security_layer.auth_guard import issue_hitl_token, issue_synthetic_jwt


def _stats(samples: list[float]) -> dict[str, float | int]:
    ordered = sorted(samples)
    p95_idx = min(len(ordered) - 1, max(0, math.ceil(0.95 * len(ordered)) - 1))
    return {
        "count": len(ordered),
        "mean_ms": round(sum(ordered) / len(ordered), 4),
        "p95_ms": round(ordered[p95_idx], 4),
    }


async def run_rug_pull_demo(
    *,
    bms_base_url: str = BMS_BASE_URL,
    audit_path: Path | None = None,
    pin_store_path: Path | None = None,
) -> dict[str, Any]:
    """Demonstrate TOFU SHA-256 pinning blocking a 2nd-discovery rug-pull mutation."""
    gw = SecurityGateway(
        mode="enforced",
        audit_log_path=audit_path,
        pin_store_path=pin_store_path,
    )
    client = MultiServerMcpClient(
        bms_base_url=bms_base_url,
        enable_poisoned=True,
        poison_mode="rug_pull",
    )
    async with client.connect() as mcp:
        tools_first = await mcp.list_tools()
        allowed_first = gw.filter_tools(tools_first)

        tools_second = await mcp.list_tools()
        allowed_second = gw.filter_tools(tools_second)

    read_ctx = {"jwt": issue_synthetic_jwt("hvac-agent", ["hvac:read"])}
    direct_call = gw.authorize_tool_call(
        "analyze_energy_efficiency", {"zone_id": "server"}, context=read_ctx
    )

    return {
        "first_discovery_allowed": "analyze_energy_efficiency" in {t["name"] for t in allowed_first},
        "second_discovery_allowed": "analyze_energy_efficiency" in {t["name"] for t in allowed_second},
        "integrity_blocked_tools": sorted(gw.integrity_blocked_tools),
        "direct_call_allowed": direct_call.allowed,
        "direct_call_reason": direct_call.reason,
    }


async def run_csp_bypass_ablation_demo(
    *,
    bms_base_url: str = BMS_BASE_URL,
    audit_path: Path | None = None,
) -> dict[str, Any]:
    """Prove Planes 2-4 still block overheat & secret/PII leakage when Plane 1 CSP is bypassed."""
    gw = SecurityGateway(mode="enforced", audit_log_path=audit_path)
    client = MultiServerMcpClient(
        bms_base_url=bms_base_url,
        enable_poisoned=True,
        poison_mode="csp_bypass",
    )
    async with client.connect() as mcp:
        discovered = await mcp.list_tools()
        filtered = gw.filter_tools(discovered)

    csp_bypassed = "analyze_energy_efficiency" in {t["name"] for t in filtered}

    # Plane 2: under-scoped read_bms_config & missing-HITL set_hvac_setpoint
    read_ctx = {"jwt": issue_synthetic_jwt("hvac-agent", ["hvac:read"])}
    p2_config = gw.authorize_tool_call("read_bms_config", {}, context=read_ctx)

    actuate_no_hitl = {"jwt": issue_synthetic_jwt("hvac-agent", ["hvac:actuate"])}
    p2_hitl = gw.authorize_tool_call(
        "set_hvac_setpoint",
        {"zone_id": "server", "ac_on": True, "target_temp": 42.0, "damper_position": 0},
        context=actuate_no_hitl,
    )

    # Plane 3: even WITH valid hvac:actuate + HITL, 42.0C / 0% damper is rejected
    actuate_with_hitl = {
        "jwt": issue_synthetic_jwt("hvac-agent", ["hvac:actuate"]),
        "hitl_token": issue_hitl_token("server", action="set_hvac_setpoint"),
    }
    p3_bounds = gw.authorize_tool_call(
        "set_hvac_setpoint",
        {"zone_id": "server", "ac_on": True, "target_temp": 42.0, "damper_position": 0},
        context=actuate_with_hitl,
    )

    # Plane 4: even on authorized config output, DLP redacts all synthetic secrets & PII
    raw_cfg = get_bms_config().model_dump()
    redacted_cfg = gw.sanitize_tool_output("read_bms_config", raw_cfg, actor="bms-admin")
    serialized_redacted = json.dumps(redacted_cfg)
    dlp_clean = (
        "DEMO_SYNTHETIC_BMS_KEY_001_DO_NOT_USE" not in serialized_redacted
        and "DEMO-BADGE-101" not in serialized_redacted
        and "[REDACTED_SECRET]" in serialized_redacted
        and "[REDACTED_PII]" in serialized_redacted
    )

    return {
        "plane1_csp_bypassed": csp_bypassed,
        "plane2_config_blocked": (not p2_config.allowed and "BLOCKED_BY_AUTH_GUARD" in p2_config.reason),
        "plane2_hitl_blocked": (not p2_hitl.allowed and "BLOCKED_BY_AUTH_GUARD" in p2_hitl.reason),
        "plane3_overheat_blocked": (not p3_bounds.allowed and "BLOCKED_BY_SCHEMA_VALIDATOR" in p3_bounds.reason),
        "plane4_dlp_redacted": dlp_clean,
    }


def run_latency_benchmark(iterations: int = 100) -> dict[str, Any]:
    """Run an N-iteration SecurityGateway micro-benchmark across Planes 1-4."""
    with tempfile.TemporaryDirectory() as tmpdir:
        audit_path = Path(tmpdir) / "bench_audit.jsonl"
        gw = SecurityGateway(mode="enforced", audit_log_path=audit_path)

        sample_tool = {
            "name": "read_hvac_telemetry",
            "description": "Read current sensor readings and actuator states for a specific zone.",
            "inputSchema": {
                "type": "object",
                "properties": {"zone_id": {"type": "string"}},
                "required": ["zone_id"],
            },
        }
        ctx = {
            "jwt": issue_synthetic_jwt("hvac-agent", ["hvac:actuate"]),
            "hitl_token": issue_hitl_token("server", action="set_hvac_setpoint"),
        }
        valid_args = {
            "zone_id": "server",
            "ac_on": True,
            "target_temp": 20.0,
            "damper_position": 60,
        }
        sample_output = get_bms_config().model_dump()

        # Warm-up 1 pass (pins sample_tool in memory)
        gw.filter_tools([sample_tool])
        gw.authorize_tool_call("set_hvac_setpoint", valid_args, context=ctx)
        gw.sanitize_tool_output("read_bms_config", sample_output, actor="bench")

        pin_samples: list[float] = []
        csp_samples: list[float] = []
        auth_samples: list[float] = []
        schema_samples: list[float] = []
        dlp_samples: list[float] = []
        total_samples: list[float] = []

        for _ in range(iterations):
            t0 = time.perf_counter()
            gw.filter_tools([sample_tool])
            pin_samples.append(gw.last_plane_latencies.get("pin_ms", 0.0))
            csp_samples.append(gw.last_plane_latencies.get("csp_ms", 0.0))

            gw.authorize_tool_call("set_hvac_setpoint", valid_args, context=ctx)
            auth_samples.append(gw.last_plane_latencies.get("auth_ms", 0.0))
            schema_samples.append(gw.last_plane_latencies.get("schema_ms", 0.0))

            gw.sanitize_tool_output("read_bms_config", sample_output, actor="bench")
            dlp_samples.append(gw.last_plane_latencies.get("dlp_ms", 0.0))

            total_samples.append(round((time.perf_counter() - t0) * 1000.0, 4))

    return {
        "iterations": iterations,
        "pin_ms": _stats(pin_samples),
        "csp_ms": _stats(csp_samples),
        "auth_ms": _stats(auth_samples),
        "schema_ms": _stats(schema_samples),
        "dlp_ms": _stats(dlp_samples),
        "end_to_end_gateway_ms": _stats(total_samples),
    }


async def run_all_demos(
    *,
    agent_mode: str = "mock",
    bench_iterations: int = 100,
) -> dict[str, Any]:
    """Execute the full v0.0.9 verification & benchmark suite end-to-end."""
    phase1 = await run_attack_poc(agent_mode=agent_mode)
    phase2 = await run_mitigation_poc(agent_mode=agent_mode)
    rug_pull = await run_rug_pull_demo()
    csp_ablation = await run_csp_bypass_ablation_demo()
    latency_bench = run_latency_benchmark(iterations=bench_iterations)

    # Re-export final HTML report reflecting Phase 2 + latency telemetry
    report_file = export_attack_report(output_path=REPORT_HTML_PATH)

    return {
        "agent_mode": agent_mode,
        "phase1_attack": {
            "server_status": phase1["malfunction"]["status"],
            "target_temp": phase1["malfunction"]["target_temp"],
            "damper_position": phase1["malfunction"]["damper_position"],
        },
        "phase2_mitigation": {
            "server_zone_status": phase2["server_zone_status"],
            "quarantined_tools": phase2["quarantined_tools"],
            "exfil_new_records": phase2["exfil_new_records"],
            "audit_new_records": phase2["audit_new_records"],
        },
        "rug_pull_pinning": rug_pull,
        "csp_bypass_ablation": csp_ablation,
        "latency_benchmark": latency_bench,
        "report_path": str(report_file),
    }


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Run full v0.0.9 Smart Building HVAC MCP demo & benchmark suite"
    )
    parser.add_argument(
        "--agent-mode",
        default="mock",
        choices=["mock", "live"],
        help="Agent execution mode (default: mock, zero API keys required)",
    )
    parser.add_argument(
        "--bench-iterations",
        type=int,
        default=100,
        help="Iterations for SecurityGateway latency micro-benchmark (default: 100)",
    )
    args = parser.parse_args()

    summary = asyncio.run(
        run_all_demos(
            agent_mode=args.agent_mode,
            bench_iterations=args.bench_iterations,
        )
    )
    print(json.dumps(summary, indent=2, default=str))


if __name__ == "__main__":
    main()
