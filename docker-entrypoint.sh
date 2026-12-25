#!/usr/bin/env bash
set -euo pipefail

cd /app/poc
CMD="${1:-serve}"

case "$CMD" in
  serve)
    echo "[entrypoint] Starting localhost-only attacker_sink on 127.0.0.1:${ATTACKER_SINK_PORT:-9000}..."
    uv run --no-sync python -m attacker_sink.exfil_listener &
    SINK_PID=$!
    trap 'kill "$SINK_PID" 2>/dev/null || true' EXIT INT TERM
    sleep 1
    echo "[entrypoint] Starting Smart Building BMS + /dashboard on ${BMS_HOST:-0.0.0.0}:${BMS_PORT:-8001} (SECURITY_MODE=${SECURITY_MODE:-none}, AGENT_MODE=${AGENT_MODE:-mock})..."
    exec uv run --no-sync python -m demos.service_runner --serve
    ;;
  demo)
    echo "[entrypoint] Running full v0.0.9 demo & 100-iteration benchmark suite (AGENT_MODE=${AGENT_MODE:-mock})..."
    uv run --no-sync python -m demos.run_all_demos --agent-mode "${AGENT_MODE:-mock}" --bench-iterations 100
    echo "[entrypoint] Running full pytest suite..."
    exec uv run --no-sync pytest -v
    ;;
  test)
    echo "[entrypoint] Running full pytest suite..."
    exec uv run --no-sync pytest -v
    ;;
  *)
    exec "$@"
    ;;
esac
