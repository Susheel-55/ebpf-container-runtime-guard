#!/bin/bash
# parity_check.sh — BCC vs CO-RE dual-backend field parity check (v0.4.1 M6)
# Requires bcc to still be installed (for comparison); can be removed after migration.
set -e
cd "$(dirname "$0")/../.."

# Check out BCC probe source from v0.4.0 baseline (temporary, gitignored)
BCC_FILE="tests/parity/.bcc_v040.c"
git show 8d64a5b:src/ebpf/escape-detect.bpf.c > "$BCC_FILE" 2>/dev/null || {
    echo "❌ git show failed — requires v0.4.0 commit (8d64a5b)"; exit 1
}

echo "=== Dual-Backend Field Parity Check (BCC vs CO-RE) ==="
sudo python3 tests/parity/parity_check.py
