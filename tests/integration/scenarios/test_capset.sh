#!/bin/bash
# test_capset.sh — capset capability abuse scenario test (v0.4.2)
#
# Scenario: Container calls capset to set CAP_SYS_ADMIN (0x200000)
#           → capability abuse detection (capset_cap_sys_admin)
# Expected:
#   Terminal: 🚨 Security Alert - MEDIUM / Rule: capset_cap_sys_admin
#   events.log: {"rule":"capset_cap_sys_admin","severity":"MEDIUM",...}
#
# Note: tracepoint fires before syscall permission check, so both succeeded and failed capset are reported;
#       negative test: clearing caps (dropping privilege) must NOT trigger an alert.
#
# Usage: sudo bash test_capset.sh

set -e
cd "$(dirname "$0")"
source lib.sh

IMAGE="ebpf-test:capset"
CONTAINER="test_capset"
TEST_CONTAINERS="$CONTAINER"

# Remove leftover containers (from prior failed runs, to avoid docker run conflicts)
docker rm -f $TEST_CONTAINERS 2>/dev/null || true

print_result "capset capability abuse (capset_cap_sys_admin)"

# 1. Build image
print_test "Build test image $IMAGE"
bash ./build_image.sh "$IMAGE"
print_pass

# 2. Reset environment + start guard
reset_environment
start_guard || exit 1

# 3. Trigger attack (ctypes syscall capset with CAP_SYS_ADMIN)
print_test "Set CAP_SYS_ADMIN via capset inside container"
docker run -d --privileged --name "$CONTAINER" "$IMAGE" > /dev/null
sleep 3
docker exec "$CONTAINER" python3 -c "
import ctypes, sys
libc = ctypes.CDLL(None)
SYS_capset = 126  # x86_64
# header: cap_version(_LINUX_CAPABILITY_VERSION_3) / pid
hdr = (ctypes.c_uint32 * 3)(0x20080522, 0, 0)
# data[0]: effective / permitted / inheritable — CAP_SYS_ADMIN = 0x200000
data = (ctypes.c_uint32 * 3)(0x200000, 0x200000, 0x200000)
ret = libc.syscall(SYS_capset, hdr, data)
print(f'capset ret={ret}')
"
print_pass

# 4. Assert
print_test "Detected capset_cap_sys_admin"
if wait_for_rule "capset_cap_sys_admin" 12; then
    print_pass
else
    print_fail "No capset_cap_sys_admin record in events.log"
fi

# 5. Negative: clearing capset (dropping privilege) must not alert
print_test "Negative: clearing capset does not alert"
COUNT_BEFORE=$(grep -c '"capset_cap_sys_admin"' "$PROJECT_ROOT/events.log" 2>/dev/null || echo 0)
docker exec "$CONTAINER" python3 -c "
import ctypes
libc = ctypes.CDLL(None)
hdr = (ctypes.c_uint32 * 3)(0x20080522, 0, 0)
data = (ctypes.c_uint32 * 3)(0, 0, 0)   # Cleared, no CAP_SYS_ADMIN
ret = libc.syscall(126, hdr, data)
print(f'capset clear ret={ret}')
"
sleep 3
COUNT_AFTER=$(grep -c '"capset_cap_sys_admin"' "$PROJECT_ROOT/events.log" 2>/dev/null || echo 0)
if [ "$COUNT_AFTER" -le "$COUNT_BEFORE" ]; then
    print_pass
else
    print_fail "Clearing capset triggered an alert (count $COUNT_BEFORE → $COUNT_AFTER)"
fi

# 6. Print expected logs
print_guard_alerts
print_event_log "capset_cap_sys_admin"

# 7. Cleanup
cleanup
