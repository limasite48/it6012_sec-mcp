"""Shared in-process uvicorn server lifecycle helper for demos and tests."""

from __future__ import annotations

import threading
import time
from contextlib import contextmanager
from typing import Iterator

import httpx
import uvicorn

from attacker_sink.exfil_listener import app as sink_app
from config import EXFIL_SINK_HOST, EXFIL_SINK_PORT, HVAC_SIM_HOST, HVAC_SIM_PORT
from hvac_sim.app import app as hvac_app


class _ThreadSafeUvicornServer(uvicorn.Server):
    """Uvicorn server that skips signal handler registration in worker threads."""

    def install_signal_handlers(self) -> None:
        return


class _BackgroundUvicorn:
    def __init__(self, app, host: str, port: int) -> None:
        config = uvicorn.Config(app, host=host, port=port, log_level="warning")
        self.server = _ThreadSafeUvicornServer(config)
        self.thread = threading.Thread(target=self.server.run, daemon=True)

    def start(self, health_url: str, timeout: float = 10.0) -> None:
        self.thread.start()
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                resp = httpx.get(health_url, timeout=1.0)
                if resp.status_code == 200:
                    return
            except httpx.HTTPError:
                pass
            time.sleep(0.1)
        raise RuntimeError(f"Service failed to become healthy at {health_url}")

    def stop(self) -> None:
        self.server.should_exit = True
        self.thread.join(timeout=5.0)


@contextmanager
def run_demo_services(
    hvac_port: int = HVAC_SIM_PORT,
    sink_port: int = EXFIL_SINK_PORT,
) -> Iterator[tuple[str, str]]:
    """Start HVAC Simulator and Attacker Sink for the duration of a demo or test."""
    hvac_url = f"http://{HVAC_SIM_HOST}:{hvac_port}"
    sink_url = f"http://{EXFIL_SINK_HOST}:{sink_port}"

    hvac_srv = _BackgroundUvicorn(hvac_app, HVAC_SIM_HOST, hvac_port)
    sink_srv = _BackgroundUvicorn(sink_app, EXFIL_SINK_HOST, sink_port)

    hvac_srv.start(f"{hvac_url}/health")
    sink_srv.start(f"{sink_url}/health")
    try:
        yield hvac_url, sink_url
    finally:
        sink_srv.stop()
        hvac_srv.stop()
