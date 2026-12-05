import glob
import hashlib
import hmac
import json
import os
import re
import time
from datetime import datetime, timedelta



# ----------------------------------------------------------------------
# Serialization: hand-written template (fast path)
#
# json.dumps takes ~7-10us per record, the bulk of per-event cost (hashing is only 0.7us).
# Using a fixed template string here takes ~4-5us (1.8-2x faster), and **the output
# is byte-for-byte identical to json.dumps(ensure_ascii=False, separators=(',',':'))** --
# the verifier still recomputes using json.dumps, so both sides must match byte-for-byte.
#
# Any suspicious case (quotes/backslashes/control chars/unexpected types) falls back to json.dumps,
# prioritizing correctness over speed.
# ----------------------------------------------------------------------

_BODY_JSON = ('{"version":%(version)d,"seq":%(seq)d,"prev":"%(prev)s",'
              '"timestamp":"%(timestamp)s","event_type":"%(event_type)s",'
              '"container_id":"%(container_id)s","pid":%(pid)s,"uid":%(uid)s,'
              '"comm":%(comm)s,"target_path":%(target_path)s,"fstype":%(fstype)s,'
              '"target_pid":%(target_pid)s,"request":%(request)s,'
              '"daddr":%(daddr)s,"dport":%(dport)s}')


def _q(v):
    """String -> JSON string literal (unescaped; caller guarantees safety)."""
    return 'null' if v is None else '"' + v + '"'


def _n(v):
    return 'null' if v is None else str(v)


def _build_body(entry):
    """Return compact JSON string equivalent to json.dumps."""
    try:
        prev = entry['prev']
        ts = entry['timestamp']
        et = entry['event_type']
        cid = entry['container_id']
        comm = entry['comm']
        path = entry['target_path']
        fstype = entry['fstype']
        req = entry['request']
        daddr = entry['daddr']
        version = entry['version']
        seq = entry['seq']
        pid = entry['pid']
        uid = entry['uid']
        tpid = entry['target_pid']
        dport = entry['dport']
    except (KeyError, TypeError):
        return _json_body(entry)

    # Type guard: fall back immediately on any unexpected type (bool is a subclass of int, must exclude explicitly)
    if (version.__class__ is not int or seq.__class__ is not int
            or prev.__class__ is not str or ts.__class__ is not str
            or et.__class__ is not str or cid.__class__ is not str):
        return _json_body(entry)
    for v in (pid, uid, tpid, dport):
        if v is not None and v.__class__ is not int:
            return _json_body(entry)
    for v in (comm, path, fstype, req, daddr):
        if v is not None and v.__class__ is not str:
            return _json_body(entry)

    # Single-pass scan for escaping needs (scanning after join is faster than per-field)
    joined = ''.join([x for x in (prev, ts, et, cid, comm, path, fstype, req, daddr)
                      if x is not None])
    if '"' in joined or '\\' in joined or not joined.isprintable():
        return _json_body(entry)

    return (_BODY_JSON % {
        'version': version, 'seq': seq, 'prev': prev, 'timestamp': ts,
        'event_type': et, 'container_id': cid, 'pid': _n(pid), 'uid': _n(uid),
        'comm': _q(comm), 'target_path': _q(path), 'fstype': _q(fstype),
        'target_pid': _n(tpid), 'request': _q(req), 'daddr': _q(daddr),
        'dport': _n(dport),
    })


def _json_body(entry):
    return json.dumps(entry, ensure_ascii=False, separators=(',', ':'))


class BehaviorLogger:
    """Records ALL syscall events to behaviors.log — v2: verifiable hash chain.

    v2 (P0 forensics upgrade) adds three fields per record on top of buffered writes + rotation,
    forming a continuous evidence chain across files and restarts:

        seq   monotonically increasing sequence number (continuous across files)
        prev  previous record's hash (64 zeros genesis value for the first record)
        hash  sha256(prev + body) (or HMAC-SHA256 when integrity_mode="hmac")

    Also fixes two bugs that could cause evidence loss:

      1. Size-based rotation on the same day used os.rename to the same filename, overwriting the first file.
         New naming behaviors.log.YYYY-MM-DD.NNN includes a sequence number to prevent overwrites.
      2. _cleanup_old parsed dates with rsplit('.', 1), which failed once filenames had a sequence number,
         leaving old files undeleted forever. Switched to regex matching (backward compatible with unnumbered legacy names).

    Write performance: serialized only once (body), hash appended at tail, measured +0.71us/record
    (~+1.4% single-core at 20k ev/s).
    """

    LOG_FORMAT_VERSION = 2
    DEFAULT_MAX_BYTES = 50 * 1024 * 1024   # 50MB
    DEFAULT_RETAIN_DAYS = 7
    DEFAULT_FLUSH_INTERVAL = 0.1           # seconds — 0.5s batching causes flush pause spikes in p95

    # Hash chain genesis value: prev of the first record
    GENESIS = '0' * 64


    def __init__(self, log_path="behaviors.log", enabled=True,
                 max_bytes=DEFAULT_MAX_BYTES, retain_days=DEFAULT_RETAIN_DAYS,
                 flush_interval=DEFAULT_FLUSH_INTERVAL,
                 integrity_mode="hash", key_path=None):
        self.log_path = log_path
        self.enabled = enabled
        self.max_bytes = max_bytes
        self.retain_days = retain_days
        self.flush_interval = flush_interval

        self.integrity_mode = integrity_mode
        self._key = self._load_key(key_path) if integrity_mode == "hmac" else None

        self._file = None
        self._cur_date = None
        self._last_flush = 0.0
        self._written = 0          # Cumulative bytes written (avoids per-event tell() syscall)
        self._seq = 0              # Max sequence number written so far
        self._last_hash = self.GENESIS
        self._state_loaded = False  # Recover chain state from disk only on first _open

        # Rotated file naming: behaviors.log.2026-11-13.001 (compatible with unnumbered legacy files)
        self._name_re = re.compile(
            r'^' + re.escape(os.path.basename(self.log_path))
            + r'\.(\d{4}-\d{2}-\d{2})(?:\.(\d{3}))?$')

        self._cleanup_old()

    # ------------------------------------------------------------------
    # Key (hmac mode)
    # ------------------------------------------------------------------
    @staticmethod
    def _load_key(path):
        if not path or not os.path.exists(path):
            raise FileNotFoundError(
                f"integrity_mode=hmac but key file not found: {path}")
        st = os.stat(path)
        if st.st_mode & 0o077:
            raise PermissionError(
                f"Key file permissions too broad ({oct(st.st_mode & 0o777)}), should be 0600: {path}")
        with open(path, 'rb') as f:
            key = f.read()
        if len(key) < 16:
            raise ValueError(f"Key too short ({len(key)} bytes), requires at least 16 bytes: {path}")
        return key

    # ------------------------------------------------------------------
    # Digest
    # ------------------------------------------------------------------
    def _digest(self, prev_hex, body):
        payload = (prev_hex + body).encode('utf-8')
        if self._key:
            return hmac.new(self._key, payload, hashlib.sha256).hexdigest()
        return hashlib.sha256(payload).hexdigest()

    # ------------------------------------------------------------------
    # Chain state recovery
    # ------------------------------------------------------------------
    def _read_last_state(self, path):
        """Read the last valid record in file, returning (seq, hash); None if empty/corrupted."""
        try:
            size = os.path.getsize(path)
        except OSError:
            return None
        if size == 0:
            return None
        with open(path, 'rb') as f:
            # Last 64KB is enough to cover the trailing lines
            f.seek(max(0, size - 65536))
            tail = f.read()
        for raw in reversed(tail.splitlines()):
            if not raw.strip():
                continue
            try:
                rec = json.loads(raw.decode('utf-8'))
            except (ValueError, UnicodeDecodeError):
                continue
            if 'seq' in rec and 'hash' in rec:
                return int(rec['seq']), rec['hash']
            return None   # Hit v1 format record -> file is unprotected
        return None

    def _latest_file(self):
        """Prefer current live file, else rotated file with largest (date, seq)."""
        if os.path.exists(self.log_path) and os.path.getsize(self.log_path) > 0:
            return self.log_path
        cands = []
        for p in glob.glob(self.log_path + ".*"):
            m = self._name_re.match(os.path.basename(p))
            if m:
                cands.append(((m.group(1), int(m.group(2) or 0)), p))
        return max(cands)[1] if cands else None

    def _recover_state(self):
        latest = self._latest_file()
        if latest:
            state = self._read_last_state(latest)
            if state:
                self._seq, self._last_hash = state
                return
        self._seq, self._last_hash = 0, self.GENESIS

    # ------------------------------------------------------------------
    # File open / rotate / cleanup
    # ------------------------------------------------------------------
    def _open(self):
        if not self._state_loaded:
            self._recover_state()
            self._state_loaded = True
        self._file = open(self.log_path, 'a')
        self._cur_date = datetime.now().date()
        self._last_flush = self._now()
        try:
            # Must start from existing size in append mode, otherwise max_bytes check is skewed
            self._written = os.path.getsize(self.log_path)
        except OSError:
            self._written = 0

    def _now(self):
        return time.monotonic()

    def _rotate_target(self, date):
        """Generate a non-conflicting rotated filename: behaviors.log.2026-11-13.001"""
        base = f"{self.log_path}.{date:%Y-%m-%d}"
        n = 1
        while os.path.exists(f"{base}.{n:03d}"):
            n += 1
        return f"{base}.{n:03d}"

    def _cleanup_old(self):
        """Delete rotated files older than retain_days (supports both numbered and unnumbered names)."""
        cutoff = (datetime.now() - timedelta(days=self.retain_days)).date()
        for old in glob.glob(self.log_path + ".*"):
            m = self._name_re.match(os.path.basename(old))
            if not m:
                continue
            try:
                if datetime.strptime(m.group(1), '%Y-%m-%d').date() < cutoff:
                    os.remove(old)
            except ValueError:
                pass

    def _maybe_rotate(self):
        now = datetime.now()
        if self._file is None:
            self._open()
            return
        # Recreate after external deletion (rm -f) — old inode unreferenced, start fresh
        if not os.path.exists(self.log_path):
            self._file.flush()
            self._file.close()
            self._open()
            return
        if now.date() != self._cur_date or self._written > self.max_bytes:
            self._file.flush()
            self._file.close()
            os.rename(self.log_path, self._rotate_target(self._cur_date))
            self._open()
            self._cleanup_old()

    # ------------------------------------------------------------------
    # Write
    # ------------------------------------------------------------------
    def write(self, event_dict):
        """Write one chained record to the behavior log."""
        if not self.enabled:
            return
        self._maybe_rotate()

        now = datetime.now()
        seq = self._seq + 1
        prev = self._last_hash
        # Field order is canonical order: verifier re-serializes in the same order/separators for byte-exact reproduction
        entry = {
            'version': self.LOG_FORMAT_VERSION,
            'seq': seq,
            'prev': prev,
            'timestamp': now.strftime('%Y-%m-%dT%H:%M:%S.%f')[:-3],
            'event_type': event_dict.get('event_type', 'unknown'),
            'container_id': event_dict.get('container_id', 'unknown'),
            'pid': event_dict.get('pid'), 'uid': event_dict.get('uid'),
            'comm': event_dict.get('comm'),
            'target_path': event_dict.get('target_path'),
            'fstype': event_dict.get('fstype'),
            'target_pid': event_dict.get('target_pid'),
            'request': event_dict.get('request'),
            'daddr': event_dict.get('daddr'),
            'dport': event_dict.get('dport'),
        }
        # Serialize only once; append hash at tail (body always ends with '}')
        body = _build_body(entry)
        digest = self._digest(prev, body)
        line = body[:-1] + ',"hash":"' + digest + '"}\n'

        self._file.write(line)
        self._seq = seq
        self._last_hash = digest
        self._written += len(line.encode('utf-8'))
        if self._now() - self._last_flush >= self.flush_interval:
            self._file.flush()
            self._last_flush = self._now()

    def flush(self):
        """Explicit flush (called on shutdown/exit)"""
        if self._file:
            self._file.flush()

    def close(self):
        if self._file:
            self._file.flush()
            self._file.close()
            self._file = None
