#!/bin/bash
# test_nsenter.sh — nsenter namespace escape scenario test
#
# Scenario: --pid=host container runs nsenter to enter host namespaces → escape detection
# Expected:
#   Terminal: 🚨 Security Alert - CRITICAL / Rule: nsenter_escape
#             Attack Vector: nsenter_escape
#   events.log: {"rule":"nsenter_escape","severity":"CRITICAL",...}
#
# Note: nsenter detection is based on execve probe binary path matching.
#       Real attacks may use `nsenter -t 1 -m -u -i -n sh` to enter all namespaces.
#
# Usage: sudo bash test_nsenter.sh

set -e
cd "$(dirname "$0")"
source lib.sh

IMAGE="ebpf-test:nsenter"
CONTAINER="test_nsenter"
TEST_CONTAINERS="$CONTAINER"

print_result "nsenter namespace escape (nsenter_escape)"

# 1. Build image
print_test "Build test image $IMAGE"
bash ./build_image.sh "$IMAGE"
print_pass

# 2. Reset environment + start guard
reset_environment
start_guard || exit 1

# 3. Trigger attack
print_test "Run nsenter inside container to enter host namespaces"
docker run -d --privileged --pid=host --name "$CONTAINER" "$IMAGE" > /dev/null
sleep 3
docker exec "$CONTAINER" bash -c \
    "timeout 3 nsenter -t 1 -m -u -i -n true 2>/dev/null; echo NSENTER_DONE"
print_pass

# 4. Assert
print_test "Detected nsenter_escape"
if wait_for_rule "nsenter_escape" 12; then
    print_pass
else
    print_fail "No nsenter_escape record in events.log"
fi

# 5. Print expected logs
print_guard_alerts
print_event_log "nsenter_escape"

# 6. Cleanup
cleanup
