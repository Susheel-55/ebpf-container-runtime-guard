#!/bin/bash
# test_socket_mount.sh — Docker socket mount escape scenario test
#
# Scenario: Privileged container mounts host docker.sock → pre-escape step
# Expected:
#   Terminal: 🚨 Security Alert - CRITICAL / Rule: docker_socket_mount
#             Attack Vector: docker_socket_mount
#             (socket mount is a pre-escape step, high priority)
#   events.log: {"rule":"docker_socket_mount","severity":"CRITICAL",...}
#
# Usage: sudo bash test_socket_mount.sh

set -e
cd "$(dirname "$0")"
source lib.sh

IMAGE="ebpf-test:mount"   # Reuse mount image (includes util-linux mount)
CONTAINER="test_socket_mount"
TEST_CONTAINERS="$CONTAINER"

print_result "Docker socket mount (docker_socket_mount)"

# 1. Build image (skip if already exists)
print_test "Prepare test image $IMAGE"
if bash ./build_image.sh "$IMAGE"; then
    print_pass
else
    print_fail "Image unavailable"
    exit 1
fi

# 2. Reset environment + start guard
reset_environment
start_guard || exit 1

# 3. Trigger attack
print_test "Privileged container mounts docker.sock"
docker run -d --privileged --name "$CONTAINER" -v /var/run/docker.sock:/var/run/docker.sock \
    "$IMAGE" > /dev/null
sleep 3
docker exec "$CONTAINER" bash -c \
    "mount --bind /var/run/docker.sock /var/run/docker.sock && echo SOCKET_OK"
print_pass

# 4. Assert
print_test "Detected docker_socket_mount"
if wait_for_rule "docker_socket_mount"; then
    print_pass
else
    print_fail "No docker_socket_mount record in events.log"
fi

# 5. Print expected logs
print_guard_alerts
print_event_log "docker_socket_mount"

# 6. Cleanup
cleanup
