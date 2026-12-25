#!/usr/bin/env bash
# Native Linux / Ubuntu VM plug-and-play launcher (no Docker required)
# Usage:
#   ./run.sh demo     # Run all 5 v0.0.9 demos + 100-iter benchmark + pytest (zero API keys needed)
#   ./run.sh serve    # Start localhost attacker_sink (:9000) + BMS /dashboard (:8001)
#   ./run.sh test     # Run full pytest suite (28 tests)
#   SECURITY_MODE=enforced ./run.sh serve
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR/poc"

if ! command -v uv >/dev/null 2>&1; then
  echo "[run.sh] 'uv' not found — installing uv..."
  curl -LsSf https://astral.sh/uv/install.sh | sh
  export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"
fi

uv sync

CMD="${1:-demo}"
export AGENT_MODE="${AGENT_MODE:-mock}"
export SECURITY_MODE="${SECURITY_MODE:-none}"
export ENABLE_POISONED_SERVER="${ENABLE_POISONED_SERVER:-true}"
export ENABLE_PHYSICS_SIM="${ENABLE_PHYSICS_SIM:-true}"

case "$CMD" in
  demo)
    echo "[run.sh] Running full v0.0.9 demo & benchmark suite (AGENT_MODE=$AGENT_MODE)..."
    uv run python -m demos.run_all_demos --agent-mode "$AGENT_MODE" --bench-iterations 100
    echo "[run.sh] Running full pytest suite..."
    uv run pytest -v
    echo "[run.sh] Done! Open poc/logs/report.html in a browser."
    ;;
  serve)
    echo "[run.sh] Starting attacker_sink on 127.0.0.1:9000..."
    uv run python -m attacker_sink.exfil_listener &
    SINK_PID=$!
    trap 'kill "$SINK_PID" 2>/dev/null || true' EXIT INT TERM
    sleep 1
    echo "[run.sh] Starting BMS /dashboard at http://127.0.0.1:8001/dashboard (SECURITY_MODE=$SECURITY_MODE, AGENT_MODE=$AGENT_MODE)"
    uv run python -m demos.service_runner --serve
    ;;
  test)
    uv run pytest -v
    ;;
  *)
    echo "Usage: ./run.sh [demo|serve|test]"
    exit 1
    ;;
esac
