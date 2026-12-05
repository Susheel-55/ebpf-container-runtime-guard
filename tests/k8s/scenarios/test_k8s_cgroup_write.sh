#!/bin/bash
# test_k8s_cgroup_write.sh — k3s scenario (v0.5.5)
# Trigger: mkdir -p /tmp/cgrp && echo 1 > /tmp/cgrp/notify_on_release && echo x > /tmp/cgrp/release_agent
# Assert: cgroup_release_agent_write
set -e
cd "$(dirname "$0")"
source lib_k8s.sh

POD="esc-cgroup"
IMAGE="ebpf-test:cgroup"

print_result "k3s cgroup release_agent write (cgroup_release_agent_write)"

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
kubectl exec -n default "$POD" -- /bin/sh -c "mkdir -p /tmp/cgrp && echo 1 > /tmp/cgrp/notify_on_release && echo x > /tmp/cgrp/release_agent; echo WRITTEN" 2>/dev/null || { print_fail "exec trigger failed"; cleanup "$POD"; print_summary; }
print_pass

print_test "Detected cgroup_release_agent_write"
if wait_for_rule "cgroup_release_agent_write"; then
    print_pass
else
    print_fail "No cgroup_release_agent_write in events.log"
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
