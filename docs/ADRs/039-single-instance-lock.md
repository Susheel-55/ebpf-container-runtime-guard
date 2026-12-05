# ADR-039: Single-Instance Lock — Foundation for Mutually Exclusive Deployment Modes

## Status
Accepted (v0.5.0)

## Context
After releasing systemd deployment in v0.4.3, it became clear that systemd and the upcoming K8s DaemonSet are **mutually exclusive deployment modes**—running both simultaneously causes conflicts (exclusive XDP on the same NIC, interleaved writes to the same log path, iptables overwrites, duplicate eBPF events). Moreover, existing startup methods had dual-launch risks: `run.sh` used `pkill` (unreliable), systemd `Type=simple` double-start needed verification, and manual vs. systemd launches could collide.

## Verification
- First instance holds the lock and runs; second instance is rejected (exit 0)
- **systemd double-start on the same service is a no-op** (`Type=simple` does not start another process when already active) — systemd prevents same-service double-start natively
- **Cross-mode mutual exclusion**: manually starting a second guard while systemd guard is running → rejected (the core value of the single-instance lock)
- Lock is released after `systemctl stop` (`flock` semantics), allowing restart
- Finding: when the `flock` lock file is held by a systemd process, `ps` may not show the process in the same view, but the lock remains effective (cgroup isolation)

## Alternatives
- **Option A (Selected)**: `fcntl.flock` on `/var/run/ebpf-guard.pid` — **agnostic to deployment mode** (rejects if any guard is running), unifying mutual exclusion across `run.sh` / systemd / DaemonSet
- Option B: Detect "whether running under systemd" at startup to decide exclusion logic — complex and fragile (detecting deployment mode itself is unreliable)
- Option C: Each launch method handles its own guard (`run.sh` `pkill` + systemd dependencies + K8s singleton) — fragmented and misses cross-mode collisions

## Decision
Adopted Option A. On lock failure, print "Another instance is already running" and **exit 0**—avoiding a systemd `Restart=on-failure` infinite loop (if it exited non-zero, systemd would repeatedly restart the lock-failing instance in an infinite loop). The lock is automatically released when the process exits.

## Consequences
- ✅ Unified mutual exclusion across all three launch methods; prevents unreliable `run.sh` `pkill`, systemd double-start, and systemd/DaemonSet cross-mode collisions
- ✅ Serves as the foundational mechanism for "mutually exclusive deployment modes" in K8s DaemonSet deployments (residual systemd guard on the same node is blocked by the lock)
- ❌ Lock file requires `/var/run` to be writable (already satisfied by root privileges); leftover lock file is harmless (`flock` does not depend on file contents)
- 📝 Spiral progression: new feature (foundation for mutually exclusive deployment modes) + fixing legacy pitfalls along the way

## Related
- [ADR-036](036-systemd-deployment.md): systemd deployment mode (one of the mutually exclusive targets of this decision)
- [ADR-033](033-libbpf-core.md): CO-RE migration, XDP attach mechanism (one of the dual-instance conflict points)
- [ADR-014](014-graded-automation.md): Consistency in deployment reliability design