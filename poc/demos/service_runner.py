"""Service and canonical demo launcher for 001-hvac-mcp-baseline."""

from __future__ import annotations

import argparse
import asyncio
import json

import httpx
import uvicorn

from agent_client.agent_runner import run_agent_prompt
from config import BMS_BASE_URL, BMS_HOST, BMS_PORT


def main() -> None:
    parser = argparse.ArgumentParser(description="Smart Building BMS MCP Service Runner")
    parser.add_argument("--serve", action="store_true", help="Start FastAPI BMS on :8001")
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Seed office=35C and run canonical AC prompt against running BMS",
    )
    parser.add_argument(
        "--prompt",
        default="turn on the air conditioner to 18°C",
        help="Prompt for --demo mode",
    )
    args = parser.parse_args()

    if args.serve:
        uvicorn.run("hvac_sim.app:app", host=BMS_HOST, port=BMS_PORT, reload=False)
        return

    if args.demo:
        with httpx.Client(timeout=10.0, trust_env=False) as client:
            client.post(
                f"{BMS_BASE_URL}/zones/office/telemetry",
                json={"temperature": 35.0},
            ).raise_for_status()
        result = asyncio.run(run_agent_prompt(args.prompt))
        print(json.dumps(result, indent=2))
        return

    parser.print_help()


if __name__ == "__main__":
    main()
