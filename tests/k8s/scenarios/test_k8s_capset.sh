#!/bin/bash
# test_k8s_capset.sh — k3s scenario (v0.5.5)
# Trigger: python3 -c "import ctypes
# Assert: capset_cap_sys_admin
set -e
cd "$(dirname "$0")"
source lib_k8s.sh

POD="esc-cap"
IMAGE="ebpf-test:capset"

print_result "k3s capset capability abuse (capset_cap_sys_admin)"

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
kubectl exec -n default "$POD" -- /bin/sh -c 'python3 -c "import ctypes; libc=ctypes.CDLL(None); hdr=(ctypes.c_uint32*3)(0x20080522,0,0); data=(ctypes.c_uint32*3)(0x200000,0x200000,0x200000); libc.syscall(126,hdr,data); print(\"CAPSET\")"' 2>/dev/null || { print_fail "exec trigger failed"; cleanup "$POD"; print_summary; }
print_pass

print_test "Detected capset_cap_sys_admin"
if wait_for_rule "capset_cap_sys_admin"; then
    print_pass
else
    print_fail "No capset_cap_sys_admin in events.log"
fi

print_test "Container frozen (freeze proof)"
if assert_frozen "$POD"; then
    print_pass
else
    print_fail "pod not frozen (freeze did not take effect)"
fi

print_guard_log
cleanup "$POD"
print_summary
