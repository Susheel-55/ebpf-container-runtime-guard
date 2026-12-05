#!/usr/bin/env python3
"""verify_chain.py — Verify behavior log hash chain integrity.

Usage:
    python3 tools/verify_chain.py                       # Verify logs/ by default
    python3 tools/verify_chain.py logs/
    python3 tools/verify_chain.py logs/ --key /etc/ebpf-guard/chain.key
    python3 tools/verify_chain.py logs/ --quiet

Checks (line by line):
    1. The line is valid JSON
    2. prev equals the previous record's hash
    3. seq equals the previous record's seq + 1
    4. hash equals sha256(prev + body) (or HMAC-SHA256 in hmac mode)

Exit code: 0 = passed, 1 = integrity issue or format error found.
"""

import argparse
import glob
import hashlib
import hmac
import json
import os
import re
import sys

LOG_NAME = "behaviors.log"
GENESIS = '0' * 64


def discover(log_dir):
    """Return file list in chain order: rotated files sorted ascending by (date, seq), live file last."""
    rotated = []
    for path in glob.glob(os.path.join(log_dir, LOG_NAME + ".*")):
        name = os.path.basename(path)
        m = re.match(r'^' + re.escape(LOG_NAME) + r'\.(\d{4}-\d{2}-\d{2})(?:\.(\d{3}))?$', name)
        if m:
            rotated.append(((m.group(1), int(m.group(2) or 0)), path))
    rotated.sort(key=lambda x: x[0])
    files = [p for _, p in rotated]
    live = os.path.join(log_dir, LOG_NAME)
    if os.path.exists(live) and os.path.getsize(live) > 0:
        files.append(live)
    return files


def body_of(record):
    """Remove the hash field and re-serialize preserving key order (exact match with writer)."""
    record.pop('hash')
    return json.dumps(record, ensure_ascii=False, separators=(',', ':'))


def digest(prev_hex, body, key=None):
    payload = (prev_hex + body).encode('utf-8')
    if key:
        return hmac.new(key, payload, hashlib.sha256).hexdigest()
    return hashlib.sha256(payload).hexdigest()


def verify(files, key=None, quiet=False):
    expect_seq = None
    expect_hash = None
    total = 0
    reseed = True          # Expected values unknown (chain start / after v1 file), bootstrapped from next record
    failures = []          # (file, lineno, kind, description)
    legacy = []
    frozen = False         # Collapse subsequent details after first failure
    fail_pos = None        # Global 0-based index of failed record, used to count trailing records

    for path in files:
        name = os.path.basename(path)
        count = 0
        bad_before = len(failures)

        with open(path, 'r', encoding='utf-8', errors='replace') as f:
            for lineno, line in enumerate(f, 1):
                if not line.strip():
                    continue
                try:
                    rec = json.loads(line)
                except ValueError:
                    failures.append((name, lineno, 'PARSE_ERROR', 'Line is not valid JSON'))
                    frozen = True
                    continue

                if 'seq' not in rec or 'hash' not in rec:
                    # v1 file has no chain info: record and skip; reseed on next file (chain breaks here)
                    legacy.append(name)
                    reseed = True
                    break

                count += 1
                total += 1
                pos = total - 1

                if reseed:
                    expect_seq = rec['seq']
                    expect_hash = rec['prev']
                    if rec['prev'] != GENESIS and total == 1 and not quiet:
                        print(f"[NOTE] Chain start is not genesis (prev={rec['prev'][:16]}...), "
                              f"possibly a continuation after retention cleanup")
                    reseed = False

                if frozen:
                    continue

                claimed = rec['hash']
                prev = rec.get('prev')
                seq = rec.get('seq')
                calc = digest(prev or '', body_of(dict(rec)), key)

                if seq != expect_seq:
                    failures.append((name, lineno, 'SEQ_GAP',
                                     f'expected seq={expect_seq}, got {seq} (missing record)'))
                    fail_pos = pos
                    frozen = True
                elif prev != expect_hash:
                    failures.append((name, lineno, 'CHAIN_BROKEN',
                                     f'prev does not match previous hash (previous record modified or deleted)'))
                    fail_pos = pos
                    frozen = True
                elif calc != claimed:
                    failures.append((name, lineno, 'HASH_MISMATCH',
                                     f'content modified (expected {claimed[:16]}..., got {calc[:16]}...)'))
                    fail_pos = pos
                    frozen = True
                else:
                    expect_seq = seq + 1
                    expect_hash = claimed

        if count and len(failures) == bad_before and not quiet:
            print(f"[OK]   {name:<40s} {count:>8,d} records")

    # ---------------- Report ----------------
    if failures:
        name, lineno, kind, desc = failures[0]
        print()
        print(f"[FAIL] {name}  line {lineno}")
        print(f"       Type: {kind}")
        print(f"       Detail: {desc}")
        if frozen and fail_pos is not None and total > fail_pos + 1:
            print(f"       All subsequent records invalidated ({total - fail_pos - 1:,d} records, "
                  f"stopped per-record comparison after this line)")
        if len(failures) > 1:
            print(f"       {len(failures) - 1} additional error(s) collapsed")
        print("-" * 52)
        print(f"Total {total:,d} records, issues found, verification failed.")
        return 1

    if legacy:
        print(f"[SKIP] {len(legacy)} file(s) in v1 format (no hash chain), skipped: "
              f"{', '.join(sorted(set(legacy)))}")
        if not total:
            print("-" * 52)
            print("No verifiable v2 records found.")
            return 0

    if not quiet:
        print("-" * 52)
    print(f"Total {total:,d} records, chain intact, verification passed.")
    return 0


def main():
    ap = argparse.ArgumentParser(description="Verify behavior log hash chain integrity")
    ap.add_argument("log_dir", nargs="?", default="logs",
                    help="Log directory (default: logs/)")
    ap.add_argument("--key", help="Key file path for hmac mode")
    ap.add_argument("--quiet", action="store_true", help="Output only the final verdict")
    args = ap.parse_args()

    if not os.path.isdir(args.log_dir):
        print(f"[FAIL] Directory does not exist: {args.log_dir}", file=sys.stderr)
        return 1

    key = None
    if args.key:
        with open(args.key, 'rb') as f:
            key = f.read()

    files = discover(args.log_dir)
    if not files:
        print(f"[FAIL] No {LOG_NAME} found under {args.log_dir}", file=sys.stderr)
        return 1

    return verify(files, key=key, quiet=args.quiet)


if __name__ == "__main__":
    sys.exit(main())
