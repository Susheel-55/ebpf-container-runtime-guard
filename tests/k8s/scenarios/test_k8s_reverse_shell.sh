#!/bin/bash
# test_k8s_reverse_shell.sh — k3s scenario (v0.5.5)
# Trigger: echo CONNECT
# Assert: reverse_shell
set -e
cd "$(dirname "$0")"
source lib_k8s.sh

POD="esc-rsh"
IMAGE="ebpf-test:net"

print_result "k3s reverse shell / C2 outbound (reverse_shell)"

print_test "Import image $IMAGE"
import_image "$IMAGE"
print_pass

reset_environment
start_guard || exit 1

print_test "Create escape pod + trigger"
if ! run_escape_pod "$POD" "$IMAGE"; then
    print_fail "pod not ready"
    cleanup "$POD"
    print_summary
fi
kubectl exec -n default "$POD" -- /bin/sh -c "curl -m 3 -s http://1.0.43.10/ > /dev/null 2>&1; echo CONNECT" 2>/dev/null || { print_fail "exec trigger failed"; cleanup "$POD"; print_summary; }
print_pass

print_test "Detected reverse_shell"
if wait_for_rule "reverse_shell"; then
    print_pass
else
    print_fail "No reverse_shell in events.log"
fi

print_test "C2 traffic blocked (FORWARD DROP)"
if assert_isolated "$POD"; then
    print_pass
else
    print_fail "C2 traffic block (FORWARD DROP) failed"
fi

print_guard_log
cleanup "$POD"
print_summary
