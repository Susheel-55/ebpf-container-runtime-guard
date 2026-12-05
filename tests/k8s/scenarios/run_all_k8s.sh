#!/bin/bash
# run_all_k8s.sh — k3s escape scenario test suite runner (v0.5.5)
#
# Usage: sudo bash run_all_k8s.sh [scenario_name]
#   No args: run all 6 scenarios
#   With arg: run only the specified scenario (e.g. test_k8s_procfs_mount.sh)
set -e
cd "$(dirname "$0")"

SCENARIOS=(
    test_k8s_procfs_mount.sh
    test_k8s_sensitive_file.sh
    test_k8s_reverse_shell.sh
    test_k8s_privileged_exec.sh
    test_k8s_cgroup_write.sh
    test_k8s_capset.sh
)

if [ $# -gt 0 ]; then
    SCENARIOS=("$1")
fi

echo "=============================================="
echo "  eBPF Container Guard — k3s Escape Scenario Test Suite"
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
