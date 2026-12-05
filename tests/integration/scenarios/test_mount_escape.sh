#!/bin/bash
# test_mount_escape.sh — procfs mount escape scenario test
#
# Scenario: Privileged container mounts host procfs → escape detection
# Expected:
#   Terminal: 🚨 Security Alert - CRITICAL / Rule: procfs_mount_escape
#             Attack Vector: procfs_mount / Filesystem: proc -> /tmp/host_proc
#             Confidence: 88% 🔴 Auto-Response / RESPONSE: CRITICAL → pause_container
#   events.log: {"rule":"procfs_mount_escape","severity":"CRITICAL",
#                "state":"resolved","action":"pause_container",
#                "action_status":"executed",...}
#
# Usage: sudo bash test_mount_escape.sh

set -e
cd "$(dirname "$0")"
source lib.sh

IMAGE="ebpf-test:mount"
CONTAINER="test_mount_escape"
TEST_CONTAINERS="$CONTAINER"

print_result "procfs mount escape (procfs_mount_escape)"

# 1. Build image
print_test "Build test image $IMAGE"
bash ./build_image.sh "$IMAGE" "../images/Dockerfile.${IMAGE##*:}"
print_pass

# 2. Reset environment + start guard
reset_environment
start_guard || exit 1

# 3. Trigger attack
print_test "Mount procfs in privileged container"
docker run -d --privileged --name "$CONTAINER" "$IMAGE" > /dev/null
sleep 3
docker exec "$CONTAINER" bash -c \
    "mkdir -p /tmp/host_proc && mount -t proc proc /tmp/host_proc && echo MOUNT_OK"
print_pass

# 4. Assert: procfs_mount_escape appears in events.log
print_test "Detected procfs_mount_escape"
if wait_for_rule "procfs_mount_escape"; then
    print_pass
else
    print_fail "No procfs_mount_escape record in events.log"
fi

# 5. Print expected logs
print_guard_alerts
print_event_log "procfs_mount_escape"

# 6. Cleanup
cleanup
