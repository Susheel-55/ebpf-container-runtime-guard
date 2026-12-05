# ADR-044: Full K8s E2E Scripting — Six-Bug Fix and Verification Discipline

## Status
Accepted (v0.5.5)

## Context
The K8s adaptation loop from v0.5.1–0.5.4 (discovery/identity → responder → DaemonSet → real network isolation) was ready, but escape scenario verification had been manual + verbal confirmation. Goal for v0.5.5: make all scenarios scripted and reproducible. During this process, `privileged_exec` assertions repeatedly failed, and debugging uncovered **6 deep bugs**—mostly "silent detection pipeline failure" types (events dropped, mislabeled, or swallowed), which are harder to spot than missing features.

## Verification (Six Bugs and Fixes)

1. **Guard self-triggering self-noise**: Guard's own `os.system` running `iptables` → `/bin/sh -c` → captured by `execve` probe → self-matched `privileged_exec` (all 16 events in `events.log` pointed to guard's own container; prior "passes" were actually false positives mistaken for passes). Fix: self-exemption (dual-form matching on `ns/pod` + short container ID). **Pitfall: under `hostNetwork`, `HOSTNAME` env = node name, requiring downward API `POD_NAME`**
2. **PID map mismatch**: `_pids_in_cgroup` ignored the `cgroup_path` parameter, scanning all of `/proc` and assigning any `cri-containerd` scope to the current container → 252 PIDs all mixed up (exec processes labeled as other containers or host). Fix: exact match on the container's own scope name (18-20 PIDs / 14-16 containers, 0 mismatches)
3. **`openat` filter prefix bug (root cause of event storm)**: `path[6]=='s'` intended to match `/proc/kallsyms`, but allowed `/proc/self/*` and `/proc/stat`; `/proc/self/mem|cmdline` prefix matching allowed `mountinfo`/`cgroup`—host desktop processes read these paths at high frequency → storm filled the 1MB ringbuf → **`execve` events randomly dropped** (`env→/bin/sh` succeeded 2/2 times while `execve` was dropped). Fix: exact full-path matching
4. **TEST 2 false PASS**: `kubectl run` returned asynchronously + fixed `sleep 8` + `exec` failure swallowed by `2>/dev/null` → trigger never occurred. Fix: `run_escape_pod` polls until pod `Ready` and fails loudly
5. **`set -e` false kill**: `timeout` exit 124 (expected for frozen container) triggered `set -e` exit → scenario all PASS but `run_all` recorded FAIL; empty glob `[ -f ]` behaved similarly. Fix: `|| true` exemption
6. **Short-lived processes labeled as host**: `mount`/`cat`/`echo` from `exec` exited before userspace processed them, making `/proc` unreadable → fallback resolution failed and labeled them as `host` → rules skipped them. Fix: `resolve_by_cgroup` uses `cgroup_id` (eBPF atomically captures inode; cgroup v2 kernfs `ino == st_ino`) to scan scopes via `stat` without relying on process survival

## Decision
- **E2E scripting as a first-class citizen**: `tests/k8s/scenarios/` scenario suite + `run_all_k8s.sh` one-click runner; assertions check hard behavioral evidence (paused container / `iptables DROP` / `FROZEN`), not just status checks
- **Trigger chain design**: Rules exclude `comm ∈ {bash, dash, runc, runc:[2:INIT]}`; `kubectl exec` pre-exec `comm=runc` is excluded, image `/bin/sh=dash` is excluded; **`comm=sh/env` can hit**. Use `/bin/sh -c "/bin/sh -c 'sleep 30...'"` (outer shell excluded, inner `sh` hits); after freeze, `exec` hangs, `timeout -k 5 20` (exit 124 is proof of freeze)
- **Self-exemption + `cgroup_id` reverse lookup as product capabilities** (not test-only): self-exemption prevents self-freeze/self-remediation; `cgroup_id` reverse lookup solves missed detections on all short-lived processes
- **`events.log` records actual executed action** (responder writes back `executed_action`), matrix recommendation is fallback only

## Consequences
- ✅ All 6 scenarios × 4 assertions green (`procfs` freeze, `sensitive` isolate, `reverse_shell` netblock, `privileged_exec` freeze, `cgroup` write, `capset`), unit tests 105/105, self-noise 0
- ✅ Trigger chain / assertion patterns codified into `lib_k8s.sh` for easy reuse in future scenarios
- ✅ Fixed three real product bugs causing silent detection pipeline failure (PID map mismatch, `openat` storm dropping events, missed short-lived processes)—not just test issues
- ❌ Root cause of `env→/bin/sh` `execve` drop (`ringbuf_reserve` failure path) not isolated; currently bypassed with `comm=sh` chain
- 📝 Verification discipline codified: **"Test passed" must be traced to behavioral evidence; if events vanish, check ring storm (`openat` filter) first; if identities are scrambled, check PID map population first** (same family of lesson as v0.5.2's "verification must trace to behavioral evidence")

## Related
- ADR-041 (k8s responder), ADR-042 (DaemonSet), ADR-043 (nsenter netblock)
- Decision #41 (verification discipline) → this ADR is its full K8s scripted realization