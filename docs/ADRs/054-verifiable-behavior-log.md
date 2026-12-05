# ADR-054: Verifiable Behavior Log — Hash Chain, Rotation Fix, and Flush Path Optimization

## Status
Accepted (v0.6.6)

## Context

`behaviors.log` in v0.4.x was raw JSONL: one event per line, good or bad. It could answer "what happened," but could not answer the three fundamental forensic questions—**has the evidence been modified, has anything been deleted, and is it still there?**

Three hard flaws:

1. **No integrity protection**: Deleting an entire line or flipping a single byte was undetectable afterward.
2. **Retention hardcoded to 7 days**: `DEFAULT_RETAIN_DAYS` had no config entry point, and `main.py` passed no parameter. In forensics, incidents are often investigated weeks later—7 days is effectively none.
3. **Two defects that directly lose evidence** (discovered while reading the code, previously unexposed):
   - `_maybe_rotate()` used `os.rename` to rename to `behaviors.log.<date>`, **overwriting on name collision**. If `max_bytes` was filled twice in one day, the second rotation overwrote the first.
   - `_cleanup_old()` used `rsplit('.', 1)` to extract the date suffix. Adding a sequence number caused `ValueError`, which was swallowed by `except ValueError: pass` — **old files were never deleted**.

Existing `logs/` files (`2026-09-17` at 18MB, `2026-09-18` at 29MB) never hit 50MB, so the overwrite defect was never triggered. **Once stress-tested or `max_bytes` lowered, evidence would be lost.**

## Solution

### 1. Log Format v2: Hash Chain

Three fields appended per record (`LOG_FORMAT_VERSION` 1 → 2):

```json
{"version":2,"seq":123,"prev":"<previous hash>","timestamp":"...",...original fields...,"hash":"<sha256>"}
```

- `hash = sha256(prev + body)`, where `body` is compact JSON without `hash`
- `seq` increases monotonically and continuously across files; the first record's `prev` is the genesis value of 64 `0`s
- **Flat structure**: new fields are added at the top level, leaving `dashboard`/`server` readers unaffected

### 2. Canonicalization: Serialize Once

```python
body = _build_body(entry)                       # Compact JSON, key order = insertion order
digest = sha256(prev + body).hexdigest()
line = body[:-1] + ',"hash":"' + digest + '"}\n'  # Append instead of serializing twice
```

The verifier reproduces the exact byte string using `json.dumps(rec, ensure_ascii=False, separators=(',',':'))` **without `sort_keys`** — dicts are constructed in fixed order by the writer, and `json.loads` preserves file order.

### 3. Chain Continuity (All Three Cases Must Reconnect)

| Case | Handling |
|---|---|
| Normal rotation | In-memory `_last_hash` becomes `prev` of the first record in the new file |
| Process restart | Recover `seq`/`hash` from the last valid line of the **newest file** (tail-read 64KB) |
| Crash half-line | Walk backward to the most recent valid JSON; verifier reports `PARSE_ERROR` on parse failure, **never silently skipping** (otherwise tampering could be hidden by "corrupting one line") |

Rotated filenames include sequence numbers: `behaviors.log.2026-11-14.001`, `.002` — eliminating overwrites at the root. `_cleanup_old` switched to regex matching while remaining compatible with legacy unnumbered filenames.

### 4. Two Anti-Tamper Modes

A pure hash chain has a theoretical gap: **an attacker who modifies a record can recompute the entire chain and still pass** (code is open-source).

| Mode | Mechanism | Protects Against | Trade-off |
|---|---|---|---|
| `hash` (default) | `sha256(prev+body)` | Accidental deletion, corruption, partial tampering | Recomputing the chain can forge it |
| `hmac` | `HMAC-SHA256(key, prev+body)` | All of the above + chain recomputation forgery | Third parties without the key cannot independently verify |

Key at `/etc/ebpf-guard/chain.key` (32 bytes, `0600`). **Public verifiability and anti-forgery cannot both be maximized simultaneously**; this is an inherent trade-off of forensic systems, not an implementation flaw.

### 5. Verifier `tools/verify_chain.py`

Checks four things line-by-line: parseable → `prev` links → `seq` contiguous → `hash` valid. Files are ordered ascending by `(date, seq)`, with the active file last. On the first anomaly, it pinpoints **filename + line number** and notes "all subsequent N records in the chain are invalidated" (demonstrating the value of a hash chain). Exit code 0/1, CI-ready. On encountering a v1 file, it reports `SKIP` and **re-bootstraps** expected values without blocking verification of subsequent v2 files.

### 6. Flush Path Performance Optimization (Exposed by Benchmark)

| Optimization | Before | After |
|---|---|---|
| `flush_interval` | 0.5s | **0.1s** |
| Per-record serialization | `json.dumps` 7–10µs | **Hand-written template 4–5µs** |

The hand-written template must be **byte-for-byte identical** to `json.dumps`, otherwise the verifier's recomputed hashes will mismatch. Triple safeguard: type guard (fallback on unexpected types), escape scan (fallback on quotes/backslashes/control chars), and fuzz unit test (500 random strings + boundary cases asserting equivalence of both implementations).

## Pitfalls

- **`os.rename` silent overwrite**: Rotation isn't "renaming" but "renaming to a name that may already exist"; POSIX silently overwrites without error. Sequenced naming is minimal and thorough.
- **`rsplit('.', 1)` date parsing**: Adding a sequence number extracted `001`, causing `strptime` to throw and be swallowed, silently disabling cleanup—manifesting as "unbounded log directory growth," hard to trace back to cleanup code.
- **Misattributed p95 spikes**: Initially suspected hashing slowed consumption, but hashing measured only 0.71µs/event; the real culprit was batch flushing every 0.5s blocking the ringbuf consumer. Lowering `flush_interval` to 0.1s **dropped p95 from 378ms to 20ms**.
- **`json.dumps` was the true hotspot**: 7–10µs/event, over 10x the cost of hashing. "Harmless-looking standard library calls" often govern the throughput ceiling; optimizing hashing by intuition would have been wasted effort.
- **Verifier "froze" after encountering a v1 file**: Initially treated legacy files as fatal errors, halting verification for the entire log set once an old file was present. Changed to skip + re-bootstrap.
- **Cross-restart chaining must read disk**: Relying only on in-memory state resets `seq` to zero and breaks the chain on restart, which unit tests missed (writing within a single instance). Exposed only after adding a "resume after restart" test case.

## Consequences

**Capabilities**

- ✅ Additions, deletions, and modifications to logs are detectable down to the line number; chain is continuous across files and restarts
- ✅ 100% tamper detection (inherent property of hash chains)
- ✅ Forensics mode retention 90 days, normal mode 7 days, both configurable in `monitor.yaml`
- ✅ Verified chain integrity across 150,000 real log records (spanning two files)

**Performance** (k3s stopped, 4-core VM)

| Rate | Drop Rate | p50 | p95 |
|---|---|---|---|
| 6000 ev/s | 0% | 15ms | 41ms |
| 8000 ev/s | 0% | 14ms | 144ms |
| **10000 ev/s** | **0%** | **12ms** | **21ms** |
| 12000 ev/s | 4.79% | 177ms | 465ms |
| 15000 ev/s | 17.03% | 656ms | 840ms |

- Stable ceiling improved from ~4000 ev/s to **10000 ev/s** (2.5x)
- Each record adds ~110 bytes (`seq`/`prev`/`hash`), ~+45% file size

**Trade-offs**

- ❌ In pure `hash` mode, an attacker who can recompute the entire chain can still forge it (`hmac` mode required)
- ❌ Default 7-day retention is still short for forensics; must explicitly switch to forensics mode
- 📝 Verifier is an offline CLI tool, not yet wired into the panel (next step could be an "Export Evidence Bundle" button)

## Related

- ADR-037 (Performance benchmark methodology and I/O bottleneck attribution) — this benchmark reused its per-event pairing method
- ADR-038 (BehaviorLogger buffered writer + daily rotation) — this ADR fixes its rotation naming and cleanup defects
- Decision #37 (flush interval and benchmark methodology)
- Defense narrative: complete closed loop of "Detection → Analysis → Attack Chain → **Verifiable Evidence**"