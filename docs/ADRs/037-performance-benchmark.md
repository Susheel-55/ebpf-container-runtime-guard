# ADR-037: Performance Benchmark Methodology and Measurement Artifact Fix

## Status
Accepted (v0.4.3) · Amended (v0.4.3, data credibility fix)

## Context
An external evaluation specifically noted "CPU overhead < 2% lacks benchmark data"—the thesis evaluation chapter requires reproducible benchmarks. The project previously had no performance measurement code.

## Verification
`tools/bench_openat.py` injects `os.open('/etc/shadow', O_RDONLY)` and measures loss rate, latency, and CPU.

**Pitfalls exposed during benchmarking (two rounds)**:
1. **The guard main PID is a child of `sudo python3 -u main.py`**—reading `/proc/<pid>/stat` on the `sudo` wrapper PID yields 0 CPU (the wrapper does no work). Must use `ps aux | grep main.py` to pick the child process
2. **Initial latency measurement was an artifact** (key lesson): The initial version used `"disk flush time − injection window start"`—but 1000 events were injected uniformly over 2 seconds, so each event averaged 1s from the window start. The measured `p50 ≈ 1.67s ≈ injection distribution (1s) + processing queue (0.67s)`, **not true latency**. CPU `"≈0%"` was also sampling noise (idle 0.5% → benchmark 0.3% is a negative delta; 4-core jitter exceeded the signal)

## Alternatives
- Injection method: `openat('/etc/shadow')` (filtered in kernel and reported on hit, most realistic) vs. mount flood (interferes with `docker0`) — chose `openat`
- Latency measurement: **per-event pairing** (record wall-clock timestamp per event on injection, pair in order with `behaviors.log`) vs. window-start approximation — **chose pairing** (fixes the artifact)
- Limit testing: ladder ramp-up (flushes JSON per tier so crashes don't lose prior data) vs. single high-rate burst — **chose ladder**; ringbuf overflow drops events rather than crashing (guard drops events, not the process), so limit testing is safe

## Decision
Adopted `bench_openat.py` v2 (per-event pairing + ladder mode + `ulimit` on injector process). Results:
- **Zero loss up to 40K ev/s** (1MB ringbuf drains ~2400 events per `poll(100ms)`; at 20K/s, 2000 events per 100ms window < limit)
- **True drop threshold ≈50K ev/s** (0.09%)—far above actual container escape event rates (<100/s)
- **True latency p50 52-58ms** (dominated by 100ms poll granularity; probes themselves are microsecond-level)
- **CPU delta <1% (within noise)**—even at high rates it stays below the noise floor, proving overhead is genuinely small

## Consequences
- ✅ Credible benchmark data for the thesis evaluation chapter (`docs/performance-report.md` corrected edition); ready for comparison after multi-node K8s
- ✅ Confirmed detection reliability (zero loss to 40K) and resource usage (<1%)
- ✅ **`behavior_log` I/O optimization landed** (v0.4.4): buffered writer + daily rotation—0 loss at 40K ev/s, p50 latency 52ms, matching per-event `open('a')` while eliminating per-event syscalls (see [ADR-038](038-behavior-logger-io.md))
- 📝 **Measurement methodology can pollute results**: benchmark latency must use per-event pairing, as window-start approximations introduce injection distribution bias; when sampling noise exceeds the signal, conclusions can only state `"< noise ceiling"` rather than exact numbers
- 📝 Latency lower bound is governed by `poll(100ms)` granularity, so `p50 ≈ 50-100ms` is expected; ringbuf overflow drops packets rather than crashing—limit testing will not crash guard

## Related
- [ADR-036](036-systemd-deployment.md): PID acquisition lesson exposed by the benchmark tool
- [ADR-014](014-graded-automation.md): Relationship between real-time detection performance and graded response