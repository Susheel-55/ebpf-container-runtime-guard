#!/bin/bash
# test_k8s_sensitive_file.sh — k3s scenario (v0.5.5)
# Trigger: cat /etc/shadow > /dev/null 2>&1
# Assert: sensitive_file_access
set -e
cd "$(dirname "$0")"
source lib_k8s.sh

POD="esc-sensitive"
IMAGE="ebpf-test:sensitive"

print_result "k3s sensitive file access (sensitive_file_access)"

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
kubectl exec -n default "$POD" -- /bin/sh -c "cat /etc/shadow > /dev/null 2>&1; echo READ" 2>/dev/null || { print_fail "exec trigger failed"; cleanup "$POD"; print_summary; }
print_pass

print_test "Detected sensitive_file_access"
if wait_for_rule "sensitive_file_access"; then
    print_pass
else
    print_fail "No sensitive_file_access in events.log"
fi

print_test "Container network isolated (FORWARD DROP)"
if assert_isolated "$POD"; then
    print_pass
else
    print_fail "Container network isolation (FORWARD DROP) failed"
fi

print_guard_log
cleanup "$POD"
print_summary
