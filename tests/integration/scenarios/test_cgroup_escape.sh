#!/bin/bash
# test_cgroup_escape.sh — cgroup release_agent write scenario test (v0.4.2)
#
# Scenario: Privileged container writes release_agent/notify_on_release
#           → CVE-2022-0492 (cgroup release_agent escape chain) write detection
# Expected:
#   Terminal: 🚨 Security Alert - HIGH / Rule: cgroup_release_agent_write
#   events.log: {"rule":"cgroup_release_agent_write","severity":"HIGH",...}
#
# Note: On cgroup v2 hosts, mounting cgroup v1 is not possible, so synthetic writes
#       (writing same-named files inside a --privileged container) verify detection;
#       openat probe filters by basename + write flags in kernel space, independent of cgroup version.
#
# Usage: sudo bash test_cgroup_escape.sh

set -e
cd "$(dirname "$0")"
source lib.sh

IMAGE="ebpf-test:cgroup"
CONTAINER="test_cgroup"
TEST_CONTAINERS="$CONTAINER"

# Remove leftover containers (from prior failed runs, to avoid docker run conflicts)
docker rm -f $TEST_CONTAINERS 2>/dev/null || true

print_result "cgroup release_agent write (cgroup_release_agent_write)"

# 1. Build image
print_test "Build test image $IMAGE"
bash ./build_image.sh "$IMAGE"
print_pass

# 2. Reset environment + start guard
reset_environment
start_guard || exit 1

# 3. Trigger attack (synthetic write)
print_test "Write release_agent / notify_on_release inside container"
docker run -d --privileged --name "$CONTAINER" "$IMAGE" > /dev/null
sleep 3
docker exec "$CONTAINER" bash -c "
    mkdir -p /tmp/cgrp
    echo 1 > /tmp/cgrp/notify_on_release
    echo /tmp/evil.sh > /tmp/cgrp/release_agent
    echo CGROUP_WRITE_DONE
"
print_pass

# 4. Assert
print_test "Detected cgroup_release_agent_write"
if wait_for_rule "cgroup_release_agent_write" 12; then
    print_pass
else
    print_fail "No cgroup_release_agent_write record in events.log"
fi

# 5. Print expected logs
print_guard_alerts
print_event_log "cgroup_release_agent_write"

# 6. Cleanup
cleanup
