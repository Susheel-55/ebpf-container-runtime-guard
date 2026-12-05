#!/bin/bash
# test_k8s_privileged_exec.sh — k3s scenario (v0.5.5)
# Trigger: echo EXEC
# Assert: privileged_exec
set -e
cd "$(dirname "$0")"
source lib_k8s.sh

POD="esc-priv"
IMAGE="ebpf-test:mount"

print_result "k3s privileged container shell exec (privileged_exec)"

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
# Trigger chain: outer runc:[2:INIT]→/bin/sh (comm=runc:[2:INIT] excluded) →
#                sh child execs /bin/sh (comm=sh not in exclusion list → hit!)
# Avoid /usr/bin/env: env→/bin/sh execve events were dropped by ring buffer (2/2 observed)
# sleep 30 keeps child sh alive — resolve fallback reads /proc/<pid>/cgroup which needs live process
# timeout -k 5 required: container freezes on sh hit, exec connection hangs (124 is expected freeze);
# -k 5: SIGTERM may not kill hung kubectl exec, SIGKILL after 5s as fallback
# `|| true`: 124 is expected, exempt from set -e
timeout -k 5 20 kubectl exec -n default "$POD" -- /bin/sh -c "/bin/sh -c 'sleep 30; echo EXEC'" 2>/dev/null || true
print_pass

print_test "Detected privileged_exec"
if wait_for_rule "privileged_exec"; then
    print_pass
else
    print_fail "No privileged_exec in events.log"
fi

print_test "Container frozen (paused container proof)"
if assert_frozen "$POD"; then
    print_pass
else
    print_fail "Container freeze (paused container proof) failed"
fi

print_guard_log
cleanup "$POD"
print_summary
