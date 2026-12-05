#!/bin/bash
# run_all_scenarios.sh — Run all escape scenario tests
#
# Usage: sudo bash run_all_scenarios.sh [scenario_name]
#   No args: run all scenarios
#   With arg: run only the specified scenario (e.g. test_mount_escape)
#
# Scenarios:
#   test_mount_escape.sh      procfs mount escape (CRITICAL)
#   test_socket_mount.sh      Docker socket mount (CRITICAL)
#   test_ptrace_escape.sh     ptrace injection (HIGH)
#   test_sensitive_file.sh    sensitive file access (HIGH)
#   test_reverse_shell.sh     reverse shell / C2 (HIGH)
#   test_nsenter.sh           nsenter namespace escape (CRITICAL)
#   test_cgroup_escape.sh     cgroup release_agent write (HIGH, v0.4.2)
#   test_capset.sh            capset capability abuse (MEDIUM, v0.4.2)

set -e
cd "$(dirname "$0")"

SCENARIOS=(
    test_mount_escape.sh
    test_socket_mount.sh
    test_ptrace_escape.sh
    test_sensitive_file.sh
    test_reverse_shell.sh
    test_nsenter.sh
    test_cgroup_escape.sh
    test_capset.sh
)

if [ $# -gt 0 ]; then
    SCENARIOS=("$1")
fi

echo "=============================================="
echo "  eBPF Container Guard — Escape Scenario Test Suite"
echo "=============================================="
echo ""

TOTAL_PASS=0
TOTAL_FAIL=0

for s in "${SCENARIOS[@]}"; do
    echo ""
    echo "##############################################"
    echo "# Running scenario: $s"
    echo "##############################################"
    if sudo bash "$s"; then
        TOTAL_PASS=$((TOTAL_PASS + 1))
    else
        TOTAL_FAIL=$((TOTAL_FAIL + 1))
    fi
done

echo ""
echo "=============================================="
echo "  Scenario Suite Summary"
echo "=============================================="
echo "  Passed: $TOTAL_PASS  Failed: $TOTAL_FAIL"
[ $TOTAL_FAIL -eq 0 ] && echo "  🎉 All scenarios passed" || echo "  ⚠️ Some scenarios failed"
exit $TOTAL_FAIL
