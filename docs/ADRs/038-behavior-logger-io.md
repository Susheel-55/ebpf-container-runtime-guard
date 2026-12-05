# ADR-038: BehaviorLogger Buffered Writer + Daily Rotation

## Status
Accepted (v0.4.4)

## Context
Benchmarking (ADR-037) exposed that `behavior_logger` performed `open('a')+write+close` per event (2 syscalls/event), causing I/O queuing to become a bottleneck at 50K ev/s. Marked as an optional optimization and landed in v0.4.4, simultaneously addressing the production requirement to separate behavior logs by date.

## Verification
Initial `flush_interval=2s` → **27% loss at 10K+ ev/s** (20K ev/s): large synchronous batch writes (~4MB) every 2s blocked the guard event loop, causing ringbuf overflow during the stall. Tuning to `0.5s` → **0 loss at 40K ev/s**, p50 latency 52ms (on par with per-event `open('a')`).

**Incidental finding**: with buffering enabled, if the file was externally removed via `rm -f`, it wasn't recreated (continued writing to the unlinked inode, invisible on disk)—`_maybe_rotate` now checks file existence and recreates it.

## Alternatives
- **Option A (Selected)**: Buffered writer + rename rotation — the active file is always `behaviors.log`, renamed to `behaviors.YYYY-MM-DD.log` on day rollover or >50MB. **Zero changes on the read side** (panel/benchmark always reads `behaviors.log` for the latest data)
- Option B: Date-named files `behaviors.YYYY-MM-DD.log` — read side must scan and merge multiple files, requiring major changes
- Option C: Keep per-event `open('a')` — no syscall optimization and no daily separation

## Decision
Adopted Option A: buffered writer (flush every 0.5s) + daily/size rotation (rename) + 7-day retention auto-cleanup + flush on guard exit. **0.5s flush granularity** is the sweet spot between normal load (<100 ev/s) and extreme load (40K ev/s)—rarer flushes mean larger single writes and longer stalls.

## Consequences
- ✅ Eliminated 2 syscalls per event; behavior logs traceable by day; bounded disk usage (7-day retention)
- ✅ 0 loss at 40K ev/s, p50 latency 52ms (matching per-event `open('a')`)
- ❌ Crash data loss window ≤0.5s (main audit chain `events.log` is never lost; acceptable for behavior logs)
- 📝 **Flush granularity is inversely proportional to throughput**—batch write stall duration grows linearly with flush interval; benchmarks must match the flush cycle (15s drain in bench prevents batch-effect false positives)

## Related
- [ADR-037](037-performance-benchmark.md): I/O bottleneck exposed by benchmarking; this decision implements the optimization
- [ADR-014](014-graded-automation.md): Behavior logs serve as the evidence chain for manual analysis (daily traceability strengthens forensics)