#!/bin/bash
# test_k8s_procfs_mount.sh — k3s procfs mount escape (v0.5.5)
# Trigger: mount -t proc inside pod → CRITICAL → pause → cgroup.freeze
# Assert: FROZEN (events.log) + exec hangs (paused container proof)
set -e
cd "$(dirname "$0")"
source lib_k8s.sh

POD="esc-procfs"
IMAGE="ebpf-test:mount"

print_result "k3s procfs mount escape (procfs_mount_escape)"

print_test "Import image $IMAGE"
import_image "$IMAGE"
print_pass

reset_environment
start_guard || exit 1

print_test "Create escape pod + trigger mount"
if ! run_escape_pod "$POD" "$IMAGE"; then
    print_fail "pod not ready"
    cleanup "$POD"
    print_summary
fi
kubectl exec -n default "$POD" -- /bin/sh -c "mkdir -p /tmp/host_proc && mount -t proc proc /tmp/host_proc && echo MOUNTED" 2>/dev/null || { print_fail "exec trigger failed"; cleanup "$POD"; print_summary; }
print_pass

print_test "Detected procfs_mount_escape"
if wait_for_rule "procfs_mount_escape"; then
    print_pass
else
    print_fail "No procfs_mount_escape in events.log"
fi

print_test "Container frozen (paused container proof)"
if assert_frozen "$POD"; then
    print_pass
else
    print_fail "Container not frozen"
fi

print_guard_log
cleanup "$POD"
print_summary
