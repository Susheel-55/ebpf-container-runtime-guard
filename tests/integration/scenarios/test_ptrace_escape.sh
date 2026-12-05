#!/bin/bash
# test_ptrace_escape.sh — ptrace injection escape scenario test
#
# Scenario: --pid=host container runs strace attached to host PID 1 → escape detection
# Expected:
#   Terminal: 🚨 Security Alert - HIGH / Rule: ptrace_host_init
#             Ptrace: PTRACE_SECCOMP_GET_METADATA -> Target PID: 1
#             (strace uses modern requests like 0x4201/0x420e; matching target_pid=1 is key)
#   events.log: {"rule":"ptrace_host_init","severity":"HIGH",
#                "state":"pending_review",...} (repeated attacks escalate to queue)
#
# Usage: sudo bash test_ptrace_escape.sh

set -e
cd "$(dirname "$0")"
source lib.sh

IMAGE="ebpf-test:ptrace"
CONTAINER="test_ptrace_escape"
TEST_CONTAINERS="$CONTAINER"

print_result "ptrace injection escape (ptrace_host_init)"

# 1. Build image
print_test "Build test image $IMAGE"
bash ./build_image.sh "$IMAGE"
print_pass

# 2. Reset environment + start guard
reset_environment
start_guard || exit 1

# 3. Trigger attack
print_test "Attach strace to host PID 1 inside container"
docker run -d --privileged --pid=host --cap-add=SYS_PTRACE \
    --name "$CONTAINER" "$IMAGE" > /dev/null
sleep 3
docker exec "$CONTAINER" bash -c \
    "timeout 5 strace -p 1 -e trace=read 2>&1 | head -3; echo PTRACE_DONE"
print_pass

# 4. Assert
print_test "Detected ptrace_host_init"
if wait_for_rule "ptrace_host_init" 12; then
    print_pass
else
    print_fail "No ptrace_host_init record in events.log"
fi

# 5. Print expected logs
print_guard_alerts
print_event_log "ptrace_host_init"

# 6. Cleanup
cleanup
