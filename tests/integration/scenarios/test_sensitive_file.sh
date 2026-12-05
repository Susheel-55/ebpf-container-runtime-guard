#!/bin/bash
# test_sensitive_file.sh — sensitive file access scenario test
#
# Scenario: Container mounts host /etc and reads /etc/shadow → data exfiltration detection
# Expected:
#   Terminal: 🚨 Security Alert - HIGH / Rule: sensitive_file_access
#             Path: /etc/shadow (openat probe kernel-space path filter hit)
#   events.log: {"rule":"sensitive_file_access","severity":"HIGH",...}
#
# Note: openat probe only reports events matching sensitive paths (kernel-space filter);
#       normal file access produces no events — noise-reduction design.
#
# Usage: sudo bash test_sensitive_file.sh

set -e
cd "$(dirname "$0")"
source lib.sh

IMAGE="ebpf-test:sensitive"
CONTAINER="test_sensitive"
TEST_CONTAINERS="$CONTAINER"

print_result "Sensitive file access (sensitive_file_access)"

# 1. Build image
print_test "Build test image $IMAGE"
bash ./build_image.sh "$IMAGE"
print_pass

# 2. Reset environment + start guard
reset_environment
start_guard || exit 1

# 3. Trigger attack
print_test "Container reads /etc/shadow"
docker run -d --privileged --name "$CONTAINER" \
    -v /etc:/host_etc:ro "$IMAGE" > /dev/null
sleep 3
docker exec "$CONTAINER" bash -c \
    "cat /host_etc/shadow > /dev/null 2>&1; echo SHADOW_READ"
print_pass

# 4. Assert
print_test "Detected sensitive_file_access"
if wait_for_rule "sensitive_file_access" 12; then
    print_pass
else
    print_fail "No sensitive_file_access record in events.log"
fi

# 5. Print expected logs
print_guard_alerts
print_event_log "sensitive_file_access"

# 6. Cleanup
cleanup
