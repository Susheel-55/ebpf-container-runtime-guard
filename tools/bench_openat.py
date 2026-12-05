#!/usr/bin/env python3
"""bench_openat.py — Performance stress test v2 (v0.4.3 verifiable metrics)

Injects openat('/etc/shadow') sensitive-path events and measures:
  1. Loss rate: injected N vs matched events in behaviors.log (per-event pairing)
  2. Latency:   per-event pairing — disk flush timestamp - injection time (fixes 1.67s measurement artifact)
  3. CPU:       /proc/<pid>/stat utime+stime delta (guard main PID!)

Ladder mode: --ladder 1K->3K->5K->8K->10K, flushing JSON after each tier
  (so even if the next tier crashes, completed tier data is preserved)

Resource limits: ulimit -v / -n limits the injector process (if it runs out of resources, only the injector crashes, leaving the system intact)

Usage (sudo):
  sudo python3 tools/bench_openat.py --pid <guard_main_PID> --ladder
  sudo python3 tools/bench_openat.py --pid <guard_main_PID> --count 3000 --rate 2000
"""
import argparse
import json
import os
import resource
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _resolve_behaviors_log():
    """Since v0.4.4, behavior logger writes to logs/ and rotates historical files daily.

    Supports both new and legacy layouts, preferring the new path (logs/behaviors.log);
    the legacy path (ROOT/behaviors.log) is only a fallback for pre-v0.4.4.
    """
    candidates = [ROOT / "logs" / "behaviors.log", ROOT / "behaviors.log"]
    for path in candidates:
        if path.exists():
            return path
    return candidates[0]


BEHAVIORS_LOG = _resolve_behaviors_log()
LADDER = [1000, 3000, 5000, 8000, 10000]
RESULTS_PATH = Path("/tmp/bench_ladder.json")


def read_cpu_ticks(pid):
    try:
        with open(f"/proc/{pid}/stat") as f:
            parts = f.read().split()
            return int(parts[13]) + int(parts[14])
    except Exception:
        return None


def sample_cpu(pid, duration, interval=0.5):
    ticks_per_sec = os.sysconf(os.sysconf_names['SC_CLK_TCK'])
    samples = []
    t0 = time.time()
    prev_ticks, prev_t = read_cpu_ticks(pid), t0
    while time.time() - t0 < duration:
        time.sleep(interval)
        cur_ticks, cur_t = read_cpu_ticks(pid), time.time()
        if prev_ticks is not None and cur_ticks is not None:
            delta = cur_ticks - prev_ticks
            elapsed = cur_t - prev_t
            cpu = (delta / ticks_per_sec / elapsed) * 100.0
            samples.append((cur_t - t0, cpu))
        prev_ticks, prev_t = cur_ticks, cur_t
    return samples


def parse_behaviors():
    """Parse behaviors.log -> [(ts_ms, comm, path)], in order of appearance"""
    events = []
    if not BEHAVIORS_LOG.exists():
        return events
    with open(BEHAVIORS_LOG) as f:
        for line in f:
            try:
                d = json.loads(line)
            except Exception:
                continue
            if d.get('event_type') != 'openat':
                continue
            if d.get('comm') != 'python3':
                continue
            if not str(d.get('target_path', '')).endswith('shadow'):
                continue
            events.append((ts_to_ms(d.get('timestamp')), d.get('comm'),
                           d.get('target_path', '')))
    return events


def ts_to_ms(ts):
    if not ts:
        return 0
    try:
        dt = time.strptime(ts[:19], '%Y-%m-%dT%H:%M:%S')
        ms = int(ts[20:23]) if len(ts) > 20 and ts[19] == '.' else 0
        return int(time.mktime(dt) * 1000) + ms
    except Exception:
        return 0


def percentile(values, p):
    if not values:
        return 0
    values = sorted(values)
    idx = int(len(values) * p / 100)
    return values[min(idx, len(values) - 1)]


def inject(count, rate):
    """Inject N openat('/etc/shadow') calls, returning [injection wall_ms timestamps] in order"""
    interval = 1.0 / rate
    inject_wall_ms = []
    for i in range(count):
        t0 = time.time()
        try:
            fd = os.open('/etc/shadow', os.O_RDONLY)
            os.close(fd)
        except OSError:
            pass
        inject_wall_ms.append(int(t0 * 1000))
        if i < count - 1:
            wait = interval - (time.time() - t0)
            if wait > 0:
                time.sleep(wait)
    return inject_wall_ms


def run_bench(count, rate, pid, save_path=None):
    """Run a single tier and return the result dict"""
    # Limit resources (if the injector process crashes, it won't affect the system)
    resource.setrlimit(resource.RLIMIT_AS, (256 * 1024 * 1024,) * 2)   # 256MB
    resource.setrlimit(resource.RLIMIT_NOFILE, (2048,) * 2)            # 2048 fd

    # Idle CPU baseline (short, 2s)
    idle = sample_cpu(pid, 2)
    idle_cpu = sum(c for _, c in idle) / len(idle) if idle else 0

    # Inject
    t_inj_start = time.time()
    inject_wall_ms = inject(count, rate)
    t_inj_end = time.time()

    # Drain (guard 10Hz poll + 2s buffered flush period + consumer lag:
    # v0.4.4 needs 15s for all buffered & consumed events to flush to disk, otherwise batching causes false loss reports)
    time.sleep(15)

    # Analyze: per-event pairing (behaviors order == injection order, same comm & path)
    events = parse_behaviors()
    # Only take events within the injection window (window: 0.5s before start ~ 15s after end)
    win_start_ms = int((t_inj_start - 0.5) * 1000)
    win_end_ms = int((t_inj_end + 15) * 1000)
    matched = [e for e in events if win_start_ms <= e[0] <= win_end_ms]

    lost = max(0, count - len(matched))

    # Per-event latency: matched[i] disk flush time - inject[i] injection time
    delays = []
    for i, (ev_ms, _, _) in enumerate(matched[:count]):
        if i < len(inject_wall_ms):
            delays.append(ev_ms - inject_wall_ms[i])

    # CPU sampling (post-injection)
    cpu_samples = sample_cpu(pid, 3)
    load_cpu = (sum(c for _, c in cpu_samples) / len(cpu_samples)
                if cpu_samples else 0)

    result = {
        'count': count, 'rate': rate, 'pid': pid,
        'lost': lost, 'loss_rate': round(lost / count * 100, 2),
        'delay_p50_ms': percentile(delays, 50) if delays else None,
        'delay_p95_ms': percentile(delays, 95) if delays else None,
        'delay_max_ms': max(delays) if delays else None,
        'delay_n': len(delays),
        'cpu_idle': round(idle_cpu, 2), 'cpu_load': round(load_cpu, 2),
        'cpu_delta': round(load_cpu - idle_cpu, 2),
    }
    # Immediate disk flush (save each tier first so data is preserved even if the next tier crashes)
    if save_path:
        data = []
        if save_path.exists():
            try:
                data = json.loads(save_path.read_text())
            except Exception:
                data = []
        data.append(result)
        save_path.write_text(json.dumps(data, ensure_ascii=False, indent=1))

    print(f"  Injected {count} | Matched {len(matched)} | Lost {lost} "
          f"({result['loss_rate']}%) | Latency p50={result['delay_p50_ms']}ms "
          f"p95={result['delay_p95_ms']}ms max={result['delay_max_ms']}ms | "
          f"CPU delta {result['cpu_delta']}%")
    return result


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--pid', type=int, required=True, help='guard main PID')
    ap.add_argument('--count', type=int, default=3000)
    ap.add_argument('--rate', type=int, default=2000)
    ap.add_argument('--ladder', action='store_true',
                    help='Ladder mode: 1K->3K->5K->8K->10K, flushing each tier to disk')
    args = ap.parse_args()

    if args.ladder:
        print(f"=== Ladder stress test ({LADDER}) pid={args.pid} ===")
        results = []
        for count in LADDER:
            rate = max(2000, count // 2)   # Finish injecting each tier within 2s
            print(f"[Tier] count={count} rate={rate}/s ...")
            r = run_bench(count, rate, args.pid, save_path=RESULTS_PATH)
            results.append(r)
            if r['loss_rate'] > 0:
                print(f"  ⚠️ Loss threshold: started dropping at tier {count} ({r['loss_rate']}%)")
                break
        print(f"\n✅ Ladder complete, results saved to: {RESULTS_PATH}")
    else:
        print(f"=== bench: count={args.count} rate={args.rate}/s pid={args.pid} ===")
        run_bench(args.count, args.rate, args.pid)


if __name__ == '__main__':
    main()
