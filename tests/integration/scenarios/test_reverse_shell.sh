#!/bin/bash
# test_reverse_shell.sh — reverse shell / C2 outbound scenario test
#
# Scenario: Container connects to external non-standard port → network attack detection + traffic block
# Expected:
#   Terminal: 🚨 Security Alert - HIGH / Rule: reverse_shell
#             🚫 [NETBLOCK] DROP <ip>:<port> (C2/reverse shell blocked, business traffic preserved)
#   events.log: {"rule":"reverse_shell","severity":"HIGH",
#                "netblocked":true,...}
#   iptables:   DROP rule appears in FORWARD chain (outbound block)
#   XDP map:    entry in block_port_map (inbound block, mixed backend)
#
# Note: Default target 192.168.65.1:7890 (host proxy in dev env);
#       override with env vars for any reachable external non-standard port:
#         sudo TARGET_HOST=1.2.3.4 TARGET_PORT=5555 bash test_reverse_shell.sh
#       Subsequent events to the same target after first block have netblocked=false (already blocked).
#
# Usage: sudo bash test_reverse_shell.sh

set -e
cd "$(dirname "$0")"
source lib.sh

IMAGE="ebpf-test:net"
CONTAINER="test_reverse_shell"
TEST_CONTAINERS="$CONTAINER"
TARGET_HOST="${TARGET_HOST:-192.168.65.1}"  # v0.6.4 M4b: overridable via env var
TARGET_PORT="${TARGET_PORT:-7890}"

print_result "Reverse shell / C2 outbound (reverse_shell)"

# 1. Build image
print_test "Build test image $IMAGE"
bash ./build_image.sh "$IMAGE"
print_pass

# 2. Reset environment + start guard
reset_environment
start_guard || exit 1

# 3. Trigger attack
print_test "Container connects to external non-standard port $TARGET_HOST:$TARGET_PORT"
docker run -d --privileged --name "$CONTAINER" "$IMAGE" > /dev/null
sleep 3
docker exec "$CONTAINER" bash -c \
    "timeout 3 bash -c 'echo > /dev/tcp/$TARGET_HOST/$TARGET_PORT' 2>/dev/null; echo CONNECT_ATTEMPT"
print_pass

# 4. Assert
print_test "Detected reverse_shell"
if wait_for_rule "reverse_shell" 12; then
    print_pass
else
    print_fail "No reverse_shell record in events.log"
fi

print_test "Traffic block triggered (NETBLOCK)"
if grep -q "NETBLOCK" "$GUARD_LOG"; then
    print_pass
else
    print_fail "No NETBLOCK output from guard"
fi

# 5. Print expected logs
print_guard_alerts
print_event_log "reverse_shell"
echo "--- iptables outbound DROP rules ---"
sudo iptables -L FORWARD -n 2>/dev/null | grep DROP | head -2

# 6. Cleanup
cleanup
