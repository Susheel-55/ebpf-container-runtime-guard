#!/bin/bash
# entrypoint.sh — All-in-one container entrypoint (v0.6.1, ADR-048)
# guard detection engine in background + FastAPI/Vue3 panel in foreground; coordinated exit on SIGTERM
set -e

cleanup() {
    echo "[entrypoint] Received exit signal, stopping guard..."
    if [ -n "$GUARD_PID" ]; then
        kill "$GUARD_PID" 2>/dev/null || true
        wait "$GUARD_PID" 2>/dev/null || true
    fi
    exit 0
}
trap cleanup SIGTERM SIGINT

# Start guard in background (runtime args pass through, e.g. --runtime k8s; v0.6.1 docker mode defaults to auto)
echo "[entrypoint] Starting guard detection engine..."
python3 -u main.py "$@" &
GUARD_PID=$!

# Panel in foreground — workers must be 1: in-memory sessions + one-time tokens would be lost across multiple workers
echo "[entrypoint] Starting security panel http://0.0.0.0:8000 ..."
echo "[entrypoint] Initial credentials on first launch are printed in the log output below"
# -u: panel password print goes to stdout, which defaults to block buffering under pipes — after PID map noise was fixed
# (v0.6.3), output volume dropped sharply so the buffer is no longer flushed by log spam and the initial password line gets stuck;
# adding -u ensures [Panel] initial credentials are written to logs immediately (required by README workflow)
PYTHONUNBUFFERED=1 python3 -u -m uvicorn server.app:app --host 0.0.0.0 --port 8000 --workers 1