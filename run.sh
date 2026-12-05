#!/bin/bash
# run.sh — eBPF Container Guard unified startup entrypoint (v0.3.11)
#
# Usage:
#   ./run.sh           Start guard (background) + panel (foreground)
#   ./run.sh --guard   Start guard only (background)
#   ./run.sh --ui      Start panel only (foreground)
#   ./run.sh --stop    Stop all services
#
# To switch the frontend, simply update the UI_CMD variable.

set -e
cd "$(dirname "$0")"

PROJECT_ROOT="$(pwd)"
GUARD_PID_FILE="/tmp/ebpf-guard.pid"

# Frontend startup command (v0.5.6: FastAPI + Vue3 panel, default port 8000)
# Must use --workers 1: in-memory sessions + one-time tokens would be lost across multiple workers
# Only expose /docs (Swagger) when ENABLE_DOCS=1 — zero exposed surface by default for a security product
UI_CMD="python3 -m uvicorn server.app:app --host 0.0.0.0 --port 8000 --workers 1"

start_guard() {
    if [ -f "$GUARD_PID_FILE" ] && kill -0 $(cat "$GUARD_PID_FILE") 2>/dev/null; then
        echo "⚠️  Guard is already running (PID $(cat "$GUARD_PID_FILE"))"
        return
    fi
    echo "🔵 Starting Guard detection engine..."
    sudo PYTHONUNBUFFERED=1 python3 main.py &
    echo $! > "$GUARD_PID_FILE"
    echo "✅  Guard started (PID $(cat "$GUARD_PID_FILE"))"
}

start_ui() {
    echo "🟢 Starting security panel (FastAPI + Vue3)..."
    echo "   Panel URL: http://localhost:8000"
    echo "   Check the terminal for the initial password on first startup"
    echo ""
    eval "$UI_CMD"
}

stop_all() {
    echo "🛑 Stopping all services..."
    # 1) Preferred: lockfile PID (guard started by run.sh) — graceful exit + wait up to 5s
    if [ -f "$GUARD_PID_FILE" ]; then
        local pid
        pid=$(cat "$GUARD_PID_FILE")
        if kill -0 "$pid" 2>/dev/null; then
            sudo kill "$pid" 2>/dev/null || true
            for _ in 1 2 3 4 5; do
                kill -0 "$pid" 2>/dev/null || break
                sleep 1
            done
        fi
        rm -f "$GUARD_PID_FILE"
    fi
    # 2) Fallback (v0.6.4 M4b): clean up only if guard instances are still alive —
    #    narrows pkill blast radius (avoids killing systemd / manual sudo instances not started by run.sh)
    if pgrep -f "python3 main.py" > /dev/null 2>&1; then
        echo "⚠️  Detected guard instance without lockfile, running fallback cleanup..."
        sudo pkill -f "python3 main.py" 2>/dev/null || true
        sleep 1
    fi
    # 3) UI panel: target precisely by port (kill only the process holding it)
    local ui_pid
    ui_pid=$(lsof -ti:8000 2>/dev/null || true)
    [ -n "$ui_pid" ] && kill $ui_pid 2>/dev/null || true
    echo "✅ Stopped"
}

case "${1:-all}" in
    --guard|guard)
        start_guard
        ;;
    --ui|ui)
        start_ui
        ;;
    --stop|stop)
        stop_all
        ;;
    --help|help|-h)
        sed -n '3,9p' "$0"
        ;;
    *)
        start_guard
        start_ui
        ;;
esac