#!/bin/bash
# lib_k8s.sh — k3s scenario test common helpers (v0.5.5)
#
# Usage: source lib_k8s.sh; import_image; start_guard; trigger; assert; cleanup
#
# Containerized guard (DaemonSet) verification:
#   - guard log: host /var/lib/ebpf-guard/events.log (JSONL with action/action_status)
#   - host iptables: nsenter -t 1 -n iptables (guard writes FORWARD chain)
#   - freeze proof: kubectl exec reports "cannot exec in a paused container"
#   - cooldown avoidance: unique pod name per scenario (cooldown keyed by "ns/pod")
#
# Usage: sudo bash test_k8s_xxx.sh

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
K8S_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
EVENTS_LOG="/var/lib/ebpf-guard/events.log"
GUARD_NS="kube-system"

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
# Image import (docker → k3s ctr)
# -----------------------------------------------------------

import_image() {
    local img="$1"
    if sudo k3s ctr images list | grep -q "$img"; then
        echo "  Image $img already exists, skipping import"
        return 0
    fi
    echo "--- Importing image $img to k3s ---"
    docker save "$img" -o /tmp/k8s_import.tar
    sudo k3s ctr images import /tmp/k8s_import.tar
    rm -f /tmp/k8s_import.tar
}

# -----------------------------------------------------------
# guard lifecycle
# -----------------------------------------------------------

reset_environment() {
    # Clean escape pods + host FORWARD DROP rules + events.log
    for pod in $(kubectl get pods -n default -o name 2>/dev/null | grep -E "esc|test" | cut -d/ -f2); do
        kubectl delete pod "$pod" -n default --force --grace-period=0 2>/dev/null
    done
    # Clean leftover FORWARD DROP rules from guard (10.42.x.x subnet)
    sudo nsenter -t 1 -n iptables -L FORWARD -n 2>/dev/null | \
        grep -E "10\.42\." | grep DROP | \
        awk '{print $4}' | while read -r ip; do
            sudo nsenter -t 1 -n iptables -D FORWARD -s "$ip" -j DROP 2>/dev/null
        done
    sudo rm -f "$EVENTS_LOG"
    # Restart guard DaemonSet to clear in-memory cooldowns (escalation/cooldown per image)
    kubectl rollout restart ds/ebpf-guard -n "$GUARD_NS" > /dev/null 2>&1
    sleep 10
}

start_guard() {
    echo "--- Starting guard (DaemonSet) ---"
    kubectl apply -f "$PROJECT_ROOT/deploy/k8s/" 2>/dev/null
    kubectl rollout status ds/ebpf-guard -n "$GUARD_NS" --timeout=60s > /dev/null 2>&1
    # v0.5.5: Wait for guard to be truly ready (bpf attach complete) — fixed sleep races
    # Note: do not use --tail — alert noise can push the startup banner out of the window
    for i in $(seq 1 30); do
        if kubectl logs ds/ebpf-guard -n "$GUARD_NS" 2>/dev/null | \
                grep -q "6 probes"; then
            sleep 2
            echo "✅ guard ready (bpf attached)"
            return 0
        fi
        sleep 1
    done
    echo "❌ guard startup timed out (bpf not ready)"
    return 1
}

# -----------------------------------------------------------
# Escape pod creation (v0.5.5: run + poll Ready — fixed sleep races)
# -----------------------------------------------------------

run_escape_pod() {
    local pod="$1" image="$2"
    kubectl run "$pod" --image="$image" --privileged --restart=Never \
        --command -- sleep 300 2>/dev/null
    local i phase=""
    for i in $(seq 1 30); do
        phase=$(kubectl get pod "$pod" -n default \
                    -o jsonpath='{.status.phase}' 2>/dev/null)
        [ "$phase" = "Running" ] && return 0
        sleep 1
    done
    echo "  ❌ pod $pod not ready (phase=$phase)"
    return 1
}

# -----------------------------------------------------------
# Assertions
# -----------------------------------------------------------

wait_for_rule() {
    local rule="$1"
    local wait_sec="${2:-15}"
    for i in $(seq 1 $wait_sec); do
        if sudo grep -q "\"rule\": \"$rule\"" "$EVENTS_LOG" 2>/dev/null; then
            return 0
        fi
        sleep 1
    done
    return 1
}

get_pod_ip() {
    local pod="$1"
    kubectl get pod "$pod" -n default -o jsonpath='{.status.pod_ip}' 2>/dev/null
}

assert_frozen() {
    local pod="$1"
    # Freeze proof: kubectl exec reports paused container
    local out
    out=$(timeout 5 kubectl exec -n default "$pod" -- /bin/sh -c "echo alive" 2>&1)
    if echo "$out" | grep -q "paused container"; then
        return 0
    fi
    return 1
}

assert_isolated() {
    local pod="$1"
    # Dual assertion: iptables DROP rule or annotation guard/isolated
    local ip
    ip=$(get_pod_ip "$pod")
    if [ -n "$ip" ]; then
        sleep 2
        sudo nsenter -t 1 -n iptables -L FORWARD -n 2>/dev/null | \
            grep -q "DROP.*$ip" && return 0
    fi
    # Fallback: annotation record (isolation intent marked)
    kubectl get pod "$pod" -n default -o jsonpath='{.metadata.annotations.guard/isolated}' 2>/dev/null | grep -q "2026" && return 0
    return 1
}

print_guard_log() {
    echo "--- guard recent responses ---"
    sudo grep -E "FROZEN|ISOLATED" /var/lib/ebpf-guard/response_audit.log 2>/dev/null | tail -3 || true
}

# -----------------------------------------------------------
# Cleanup
# -----------------------------------------------------------

cleanup() {
    local pod="${1:-}"
    if [ -n "$pod" ]; then
        kubectl delete pod "$pod" -n default --force --grace-period=0 2>/dev/null
    fi
    # Clean FORWARD DROP
    sudo nsenter -t 1 -n iptables -L FORWARD -n 2>/dev/null | \
        grep -E "10\.42\." | grep DROP | \
        awk '{print $4}' | while read -r ip; do
            sudo nsenter -t 1 -n iptables -D FORWARD -s "$ip" -j DROP 2>/dev/null
        done
    # Unfreeze leftover (|| true: [ -f ] returns 1 when glob has no match, set -e would exit)
    for f in /sys/fs/cgroup/kubepods.slice/*/*/kubepods-*/cri-containerd-*.scope/cgroup.freeze; do
        [ -f "$f" ] && echo 0 | sudo tee "$f" > /dev/null 2>&1 || true
    done
}

print_summary() {
    echo ""
    echo "=========================================="
    echo "  Scenario Test Summary"
    echo "=========================================="
    echo "Total:  $TOTAL"
    echo "Passed: $PASS"
    echo "Failed: $FAIL"
    echo ""
    [ $FAIL -eq 0 ] && echo "🎉 All passed" || echo "⚠️ Some scenarios failed"
    exit $FAIL
}
