#!/bin/bash
# lib.sh — Scenario test common helpers (v0.3.9)
#
# Usage: source lib.sh; start_guard; trigger_attack; wait_and_assert; cleanup
#
# Expected log output:
#   Terminal (guard stdout): colored alerts (🚨 Security Alert - <SEVERITY> + rule/container/matrix confidence)
#   events.log: JSONL one event per line, containing rule/severity/state/tier2_confidence/
#               action/action_status, etc.

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
GUARD_LOG="/tmp/guard_test.log"

PASS=0
FAIL=0
TOTAL=0

print_result() {
    echo ""
    echo "=========================================="
    echo "  Scenario Test: $1"
    echo "=========================================="
}

print_test() {
    TOTAL=$((TOTAL + 1))
    echo "[TEST $TOTAL] $1..."
}

print_pass() {
    PASS=$((PASS + 1))
    echo "✅ PASS"
}

print_fail() {
    FAIL=$((FAIL + 1))
    echo "❌ FAIL: $1"
}

# -----------------------------------------------------------
# guard lifecycle
# -----------------------------------------------------------

reset_environment() {
    # Clear blocklist (written by guard as root, needs sudo) + logs + rules
    sudo tee "$PROJECT_ROOT/config/blocklist.yaml" > /dev/null << 'EOF'
blocked_images: []
EOF
    sudo pkill -f "python3 -u main.py" 2>/dev/null
    sleep 2
    sudo iptables -F FORWARD 2>/dev/null
    sudo ip link set docker0 xdp off 2>/dev/null
    rm -f "$PROJECT_ROOT"/events.log "$PROJECT_ROOT"/decisions.log \
       "$PROJECT_ROOT"/ai_results.log
}

start_guard() {
    echo "--- Starting guard ---"
    cd "$PROJECT_ROOT"
    sudo python3 -u main.py > "$GUARD_LOG" 2>&1 &
    GUARD_PID=$!
    sleep 8
    if ! kill -0 $GUARD_PID 2>/dev/null; then
        echo "❌ guard failed to start"
        tail -5 "$GUARD_LOG"
        return 1
    fi
    echo "✅ guard running (PID $GUARD_PID)"
    return 0
}

stop_guard() {
    sudo kill $GUARD_PID 2>/dev/null
    sleep 1
}

# -----------------------------------------------------------
# Assertions
# -----------------------------------------------------------

# wait_for_rule <rule_name> <wait_seconds>
wait_for_rule() {
    local rule="$1"
    local wait_sec="${2:-8}"
    local found=0
    for i in $(seq 1 $wait_sec); do
        if grep -q "\"rule\": \"$rule\"" "$PROJECT_ROOT/events.log" 2>/dev/null; then
            found=1
            break
        fi
        sleep 1
    done
    return $((1 - found))
}

# print_event_log <rule_name> — print JSON records for this rule in events.log
print_event_log() {
    local rule="$1"
    echo "--- $rule records in events.log ---"
    grep "\"rule\": \"$rule\"" "$PROJECT_ROOT/events.log" 2>/dev/null \
        | head -1 | python3 -m json.tool 2>/dev/null || echo "  (no records)"
}

# print_guard_alerts — print guard terminal alert summary
print_guard_alerts() {
    echo "--- guard terminal alerts ---"
    grep -E "🚨|Rule:|Attack Vector:|Container:|Confidence:|RESPONSE|NETBLOCK" \
        "$GUARD_LOG" | head -12 || echo "  (no alert output)"
}

# -----------------------------------------------------------
# Cleanup
# -----------------------------------------------------------

cleanup() {
    stop_guard 2>/dev/null
    sudo pkill -f "python3 -u main.py" 2>/dev/null
    sleep 1
    # Remove containers created by this scenario (specified via $TEST_CONTAINERS)
    if [ -n "${TEST_CONTAINERS:-}" ]; then
        docker rm -f $TEST_CONTAINERS 2>/dev/null
    fi
    sudo iptables -F FORWARD 2>/dev/null
    sudo ip link set docker0 xdp off 2>/dev/null
    echo ""
    echo "=== Scenario Test Summary ==="
    echo "Total: $TOTAL  Passed: $PASS  Failed: $FAIL"
    [ $FAIL -eq 0 ] && echo "🎉 All passed" || echo "⚠️ Failures detected"
}
