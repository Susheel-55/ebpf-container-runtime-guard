#!/bin/bash
# demos/demo-script.sh — Reproducible 3-minute demo execution script (v3)
#
# Corresponds to post-460f418 demo fix batch (including unifying temperature to 0)
# Usage (run from any directory, script cds to project root):
#
#   sudo ./demos/demo-script.sh check      # Static self-check (no docker / eBPF required)
#   sudo ./demos/demo-script.sh prepare    # Prepare env (restart guard / tag images / start containers / warmup / blocklist check)
#   sudo ./demos/demo-script.sh rehearse   # Dry run: 3x cat /etc/shadow to verify verdict stability before recording
#   sudo ./demos/demo-script.sh shot2      # Shot 2: 6 tracepoints
#   sudo ./demos/demo-script.sh shot3      # Shot 3: normal operation triggers no alert
#   sudo ./demos/demo-script.sh shot4      # Shot 4: clean single mount → conf 85 → T3 triggered → pause auto-executed
#   sudo ./demos/demo-script.sh shot5      # Shot 5: sensitive file read → conf 75 → T3 triggered
#   sudo ./demos/demo-script.sh shot6      # Shot 6: second hit on same image → kill queued for human review
#   sudo ./demos/demo-script.sh shot8      # Shot 8: hash-chain tamper verification (copy-protected)
#   sudo ./demos/demo-script.sh cleanup    # Clean up containers and temporary files
#
# Start the panel in another terminal via ./run.sh --ui (foreground blocking, not in prepare).
# Three key pitfalls: --privileged / direct binary exec (no bash -c) / log copy protection.

set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$(pwd)"

BASE_IMAGE="ubuntu:22.04"
TAGS=("demo-mount:v1" "demo-ai:v1" "demo-resp:v1")
CONTAINERS=("cg-normal" "cg-mount" "cg-ai" "cg-resp-a" "cg-resp-b")
WARMUP_SECONDS=12   # Warm up identity mapping (cold container's first mount falls back to host and is silently dropped)
AI_WAIT_SECONDS=20  # Reasoning models emit reasoning_content first; ~18s in practice before writing ai_results.log

info() { printf '\n>>> %s\n' "$*"; }
die()  { printf '\n[ERROR] %s\n' "$*" >&2; exit 1; }

check_root() {
    [ "$EUID" -eq 0 ] || die "Root required: sudo ./demos/demo-script.sh <cmd>"
}

check_deps() {
    command -v docker   >/dev/null 2>&1 || die "docker not installed"
    command -v bpftool  >/dev/null 2>&1 || die "bpftool not installed"
    [ -f "$ROOT/main.py" ]              || die "Invalid project root: $ROOT"
    [ -f "$ROOT/tools/verify_chain.py" ] || die "Verifier missing"
}

# ---------------------------------------------------------------------------
cmd_check() {
    info "Static self-check (no docker / eBPF required)"
    command -v bash >/dev/null && echo "  [ok] bash"
    [ -f "$ROOT/tools/verify_chain.py" ] && echo "  [ok] verify_chain.py"
    [ -f "$ROOT/config/rules.yaml" ] && echo "  [ok] rules.yaml"
    grep -q '"procfs_mount_escape"' "$ROOT/config/rules.yaml" && echo "  [ok] procfs_mount_escape rule exists"
    grep -q '"sensitive_file_access"' "$ROOT/config/rules.yaml" && echo "  [ok] sensitive_file_access rule exists"
    grep -q '/etc/passwd' "$ROOT/config/rules.yaml" && echo "  [warn] /etc/passwd in sensitive path list: bash -c self-pollutes, avoid it"
    grep -q 'COMBINATION_WINDOW = 10' "$ROOT/src/detector/attack_matrix.py" && echo "  [ok] combination window = 10s"
    grep -q '60 <= final_conf <= 85' "$ROOT/src/detector/attack_matrix.py" && echo "  [ok] T3 trigger is closed interval [60,85]"
    grep -q 'IRREVERSIBLE_ACTIONS' "$ROOT/src/responder/docker_responder.py" && echo "  [ok] irreversible actions go to human queue"
    t_count=$(grep -c '"temperature": 0' "$ROOT/src/detector/ai_analyzer.py" || true)
    [ "$t_count" -ge 2 ] \
        && echo "  [ok] AI temperature is 0 on both paths (initial + retry)" \
        || echo "  [warn] temperature not unified: initial and retry should both be 0"
    echo "  [ok] Script syntax check"
    bash -n "$0" && echo "  [ok] syntax OK"
}

# ---------------------------------------------------------------------------
cmd_prepare() {
    check_root
    check_deps

    info "1/5 Check blocklist (persistent file; demo-* must not be present)"
    if [ -f "$ROOT/config/blocklist.yaml" ]; then
        cat "$ROOT/config/blocklist.yaml"
        if grep -Eq 'demo-(mount|ai|resp)' "$ROOT/config/blocklist.yaml"; then
            die "demo-* already in blocklist; clear it first"
        fi
    else
        echo "  config/blocklist.yaml does not exist — OK (created at runtime)"
    fi

    info "2/5 Restart guard (clear in-memory escalation counter _image_hits)"
    "$ROOT/run.sh" --stop
    "$ROOT/run.sh" --guard
    sleep 3

    info "3/5 Prepare image tags"
    docker image inspect "$BASE_IMAGE" >/dev/null 2>&1 || docker pull "$BASE_IMAGE"
    for t in "${TAGS[@]}"; do
        docker tag "$BASE_IMAGE" "$t"
        echo "  tagged: $t"
    done

    info "4/5 Start containers (all --privileged, required for mount)"
    docker run -d --privileged --name cg-normal   demo-mount:v1 sleep infinity
    docker run -d --privileged --name cg-mount    demo-mount:v1 sleep infinity
    docker run -d --privileged --name cg-ai       demo-ai:v1    sleep infinity
    docker run -d --privileged --name cg-resp-a   demo-resp:v1  sleep infinity
    docker run -d --privileged --name cg-resp-b   demo-resp:v1  sleep infinity

    info "5/5 Warm up ${WARMUP_SECONDS}s (cold-start identity mapping)"
    sleep "$WARMUP_SECONDS"

    echo
    echo "Preparation complete. Start the panel in another terminal: cd $ROOT && ./run.sh --ui"
    echo "Then follow the shot list in README-demo.md."
}

# ---------------------------------------------------------------------------
cmd_rehearse() {
    check_root
    check_deps
    [ -f "$ROOT/config/ai_config.yaml" ] \
        || die "config/ai_config.yaml missing — copy from ai_config.yaml.example and set API key"

    info "Dry run: 3x cat /etc/shadow on independent images to verify T3 verdict stability"
    echo "  Using three separate images to avoid polluting escalation counts; results written to /tmp/demo-rehearse.txt"
    local out=/tmp/demo-rehearse.txt
    : > "$out"
    printf 'rehearse at %s\n' "$(date -Is)" >> "$out"

    local results="$ROOT/logs/ai_results.log"
    [ -f "$results" ] || die "$results does not exist — start guard and trigger an alert first"

    for i in 1 2 3; do
        local tag="rehearse-$i:v1" c="cg-rehearse-$i" before after verdict
        docker tag "$BASE_IMAGE" "$tag"
        docker run -d --privileged --name "$c" "$tag" sleep infinity >/dev/null
        sleep "$WARMUP_SECONDS"
        before=$(wc -l < "$results")

        docker exec "$c" /usr/bin/cat /etc/shadow >/dev/null 2>&1 || true
        info "Run $i/3 triggered, waiting ${AI_WAIT_SECONDS}s"
        sleep "$AI_WAIT_SECONDS"

        after=$(wc -l < "$results")
        if [ "$after" -le "$before" ]; then
            verdict="NO_RESULT"
        else
            verdict=$(tail -n "$((after - before))" "$results" \
                | python3 -c '
import sys, json
last = None
for line in sys.stdin:
    try:
        r = json.loads(line)
        if r.get("rule") == "sensitive_file_access":
            last = r
    except ValueError:
        pass
print((last["ai_verdict"] + " " + str(last["ai_confidence"])) if last else "NO_RESULT")
')
        fi
        printf 'run %d: %s\n' "$i" "$verdict" | tee -a "$out"
        docker rm -f "$c" >/dev/null 2>&1 || true
        docker image rm "$tag" >/dev/null 2>&1 || true
    done

    echo
    echo "Results written to $out"
    if grep -qE '(NO_RESULT|false_positive)' "$out"; then
        echo "[WARN] Unstable verdicts detected — consider re-running rehearse or using neutral narration"
    else
        echo "[OK] All three runs returned true_positive — ready to record Shot 5"
    fi
}

cmd_shot2() {
    info "Shot 2: Filtered tracepoints (~57 BPF programs on system, must grep)"
    sudo bpftool prog list | grep tracepoint
}

cmd_shot3() {
    info "Shot 3: Normal operation triggers no alert — direct exec, no shell wrapper"
    docker exec cg-normal /usr/bin/ls /tmp
    echo "(Switch to panel Alert Stream: count should remain unchanged)"
}

cmd_shot4() {
    info "Shot 4: Clean single mount — conf 85 (upper bound of closed interval, T3 triggers)"
    echo "  Avoid pitfall: do NOT use bash -c (bash reads /etc/passwd → combo boost to 88 → skips T3)"
    docker exec cg-mount /usr/bin/mount -t proc proc /mnt
    echo "(Expected: procfs_mount_escape conf 85 → T3 triggered → pause_container auto-executed)"
    info "Waiting ${AI_WAIT_SECONDS}s for T3 result in logs/ai_results.log"
    sleep "$AI_WAIT_SECONDS"
}

cmd_shot5() {
    info "Shot 5: Sensitive file read — conf 75 (no combo boost, T3 triggers)"
    echo "  Note: temperature=0 is not strictly deterministic for reasoning models; say 'AI gives verdict and confidence'"
    docker exec cg-ai /usr/bin/cat /etc/shadow
    info "Waiting ${AI_WAIT_SECONDS}s"
    sleep "$AI_WAIT_SECONDS"
}

cmd_shot6() {
    info "Shot 6(1): First hit on fresh image → pause_container auto-executed"
    docker exec cg-resp-a /usr/bin/mount -t proc proc /mnt
    sleep 2
    info "Shot 6(2): Second container with same image → count=2 → kill_container queued for human review"
    docker exec cg-resp-b /usr/bin/mount -t proc proc /mnt
    echo "(Switch to panel Review Queue: pending item should be visible)"
}

cmd_shot8() {
    info "Shot 8: Hash-chain tamper verification (copy-protected, never modify real logs)"
    local logdir=/tmp/cg-evidence
    rm -rf "$logdir" && mkdir -p "$logdir"
    cp "$ROOT"/logs/behaviors.log* "$logdir"/ 2>/dev/null || true
    local live="$logdir/behaviors.log"
    [ -f "$live" ] || die "$live does not exist — run shots 4/5/6 first to generate logs"

    info "1) Initial verification passes (pause 2s)"
    python3 "$ROOT/tools/verify_chain.py" "$logdir"
    sleep 2

    info "2) Inject one tampered line into the copy"
    local n line
    n=$(wc -l < "$live")
    line=$((n / 2))
    sed -i "${line}s/\"version\":2/\"version\":9/" "$live"
    echo "  Tampered line ${line}/${n}"

    info "3) Re-verify (should report HASH_MISMATCH + file + line number, pause 3s)"
    # Verification after tampering returns 1; expected failure, do not let set -e abort script
    python3 "$ROOT/tools/verify_chain.py" "$logdir" || true
    sleep 3
    rm -rf "$logdir"
}

cmd_cleanup() {
    info "Cleaning up demo containers and temporary directory"
    for c in "${CONTAINERS[@]}"; do
        docker rm -f "$c" >/dev/null 2>&1 && echo "  removed: $c" || true
    done
    rm -rf /tmp/cg-evidence
    echo "Done. Note: manually clean config/blocklist.yaml if it was written to."
}

case "${1:-}" in
    check)    cmd_check ;;
    prepare)  cmd_prepare ;;
    rehearse) cmd_rehearse ;;
    shot2)    cmd_shot2 ;;
    shot3)    cmd_shot3 ;;
    shot4)    cmd_shot4 ;;
    shot5)    cmd_shot5 ;;
    shot6)    cmd_shot6 ;;
    shot8)    cmd_shot8 ;;
    cleanup)  cmd_cleanup ;;
    *) sed -n '2,18p' "$0" ;;
esac
