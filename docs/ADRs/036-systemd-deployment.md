# ADR-036: systemd Deployment Model and Clean Shutdown

## Status
Accepted (v0.4.3)

## Context
"Production deployment" for the thesis requires two modes—in-cluster uses DaemonSet (planned for v0.4.4), but in **air-gapped government/enterprise intranets or single-node edge machines without a K8s cluster** (e.g., cybersecurity regulator / banking on-site scenarios), systemd is the only viable deployment. Implementing systemd revealed three real gaps:
- **XDP pin does not auto-detach on process exit**: `bpftool prog load` pins to `/sys/fs/bpf/guard_xdp_block` + `net attach pinned`; the pin reference + netdev attachment are independent of the process—after process exit, XDP blocking remains active (tracepoints use libbpf fds which auto-unload on exit, XDP does not)
- **`cleanup_expired()` had no caller**: iptables blocking's "10-min auto-expiry" did not actually exist—shutdown must actively unblock
- `main.py` originally only had `KeyboardInterrupt` (`SIGINT`) cleanup; `systemd stop` sends `SIGTERM` and performed no cleanup at all

## Verification
- `systemctl start/stop` ×3 cycles: after `stop`, `journald` showed `"Deactivated successfully"`, `bpftool net show dev docker0` was empty, pin file disappeared, and `iptables FORWARD` had no guard remnants
- The first stop cycle showed a transient `"failed"` state—this was because querying 2s after `stop` caught the service still shutting down; the final log showed `Deactivated successfully` (transient state misread, not a bug)

## Alternatives
- **Option A**: `SIGTERM` handler reuses the `SIGINT` path (`signal.raise_signal(SIGINT)`) — zero duplicate cleanup code
- Option B: Separate `SIGTERM` handler duplicating the full cleanup — duplicates `KeyboardInterrupt`
- Option C: `ExecStop=` standalone cleanup command — bypasses in-app cleanup, scattering XDP/iptables logic into the service file

## Decision
Chose Option A + `_shutdown()` (idempotent: identity/executor/ai stop + `netblocker.detach` + full unblock + `bpf.close`). systemd service uses `Type=simple / User=root / WorkingDirectory=<project_root> / journald / on-failure / TimeoutStopSec=20`. `SIGKILL` may still leave XDP attached—documented manual detach command (optional `ExecStopPost` fallback).

## Consequences
- ✅ `systemctl stop` exits cleanly (≤200ms, main thread executes handler after `poll` returns)
- ✅ No XDP/iptables remnants (both the pin lifecycle gap and missing auto-expiry are covered)
- ❌ `SIGKILL` can still leave XDP attached (manual cleanup command documented)
- 📝 Lesson: eBPF resource cleanup must distinguish lifecycles—fds follow the process, pins do not; benchmarking also revealed that the guard main PID is a child of the `sudo` wrapper process, so `ps aux` must pick the child

## Related
- [ADR-033](033-libbpf-core.md): CO-RE migration, XDP attach via `bpftool` (origin of pin mechanism)
- [ADR-014](014-graded-automation.md): Reversibility design of blocking actions (consistent with active unblock on shutdown)
- [ADR-037](037-performance-benchmark.md): PID/IO lessons exposed by the benchmark tool