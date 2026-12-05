#!/usr/bin/env python3
"""bpf_smoke.py — Standalone CO-RE loader smoke test (v0.4.1 M2)

Without touching the main pipeline: load .bpf.o -> attach tracepoints -> trigger events ->
ringbuf poll -> parse struct event -> print raw fields.
Verifies: libbpf.py ctypes wrapper ABI + args[N] index mapping + ringbuf reserve/submit.

Usage: sudo python3 tools/bpf_smoke.py
"""
import ctypes
import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT))

from core.libbpf import BpfObject, RingBuffer, LibbpfError  # noqa: E402


# Byte-for-byte identical to struct event in src/ebpf/escape-detect.bpf.c
class Event(ctypes.Structure):
    _fields_ = [
        ("event_type", ctypes.c_uint32),
        ("pid", ctypes.c_uint32),
        ("uid", ctypes.c_uint32),
        ("cgroup_id", ctypes.c_uint64),
        ("comm", ctypes.c_char * 16),
        ("container_id", ctypes.c_char * 64),
        ("target_path", ctypes.c_char * 256),
        ("fstype", ctypes.c_char * 32),
        ("target_pid", ctypes.c_uint32),
        ("request_raw", ctypes.c_uint64),
        ("daddr", ctypes.c_uint32),
        ("dport", ctypes.c_uint16),
    ]


TYPE_NAMES = {1: "mount", 2: "ptrace", 3: "openat", 4: "execve", 5: "connect",
              6: "capset"}


def main():
    obj_path = ROOT / ".build" / "escape-detect.bpf.o"
    if not obj_path.exists():
        print("❌ Missing .build/escape-detect.bpf.o — run make build first")
        sys.exit(1)

    print(f"Loading {obj_path}")
    obj = BpfObject(str(obj_path))

    traces = [
        ("tracepoint__syscalls__sys_enter_mount", "syscalls", "sys_enter_mount"),
        ("tracepoint__syscalls__sys_enter_ptrace", "syscalls", "sys_enter_ptrace"),
        ("tracepoint__syscalls__sys_enter_execve", "syscalls", "sys_enter_execve"),
        ("tracepoint__syscalls__sys_enter_connect", "syscalls", "sys_enter_connect"),
        ("tracepoint__syscalls__sys_enter_openat", "syscalls", "sys_enter_openat"),
        ("tracepoint__syscalls__sys_enter_capset", "syscalls", "sys_enter_capset"),
    ]
    for prog_name, cat, tp in traces:
        obj.attach_tracepoint(prog_name, cat, tp)
        print(f"  ✅ attach {cat}/{tp}")

    events_map = obj.map("events")
    print(f"  ✅ events map fd={events_map.fd} max_entries={events_map.max_entries}")

    seen = []
    rb = RingBuffer(events_map.fd, lambda data: seen.append(data))

    # ---- Trigger events ----
    time.sleep(0.5)
    # openat: read /etc/passwd (hits sensitive path filter)
    subprocess.run(["python3", "-c", "open('/etc/passwd').read(10)"],
                   capture_output=True)
    # openat: cgroup release_agent write (v0.4.2 basename+flags detection)
    from pathlib import Path as _Path\n    cg = str(_Path(__file__).resolve().parent.parent / "bpf_testdir")  # project-level sandbox
    os.makedirs(cg, exist_ok=True)
    subprocess.run(["sh", "-c", f"cd {cg} && echo x > release_agent"],
                   capture_output=True)
    # execve: execute /bin/ls
    subprocess.run(["/bin/ls", "/tmp"], capture_output=True)
    # mount: mount tmpfs
    mnt = "/mnt/smoke_mnt"
    os.makedirs(mnt, exist_ok=True)
    subprocess.run(["mount", "-t", "tmpfs", "tmpfs", mnt], capture_output=True)
    time.sleep(0.3)
    subprocess.run(["umount", mnt], capture_output=True)
    # connect: connect to local port
    subprocess.run(["python3", "-c",
                    "import socket; s=socket.socket(); "
                    "s.settimeout(0.2); "
                    "s.connect(('127.0.0.1', 1))"],
                   capture_output=True)
    # capset: set CAP_SYS_ADMIN (v0.4.2; reported on trigger regardless of success/failure)
    subprocess.run(["python3", "-c",
                    "import ctypes, os; "
                    "libc=ctypes.CDLL(None); "
                    "SYS_capset=126; "
                    "hdr=(ctypes.c_uint32*3)(0x20080522,0x20080522,0); "
                    "data=(ctypes.c_uint32*3)(0x200000,0x200000,0x200000); "
                    "libc.syscall(SYS_capset, hdr, data)"],
                   capture_output=True)

    # ---- poll & consume ----
    n = rb.poll(500)
    print(f"\nring_buffer__poll returned {n} batches, received {len(seen)} events total")

    got = set()
    for data in seen:
        if len(data) < ctypes.sizeof(Event):
            print("  ⚠️ short event:", len(data))
            continue
        ev = Event()
        ctypes.memmove(ctypes.byref(ev), data, ctypes.sizeof(Event))
        tname = TYPE_NAMES.get(ev.event_type, f"type{ev.event_type}")
        got.add(ev.event_type)
        path = ev.target_path.decode(errors="replace").rstrip("\x00")[:40]
        fstype = ev.fstype.decode(errors="replace").rstrip("\x00")[:16]
        print(f"  [{tname}] pid={ev.pid} comm={ev.comm.decode(errors='replace').rstrip(chr(0))} "
              f"container={ev.container_id.decode(errors='replace').rstrip(chr(0))} "
              f"path={path!r} fstype={fstype!r} target_pid={ev.target_pid} "
              f"dport={ev.dport}")

    ok = got == {1, 3, 4, 5, 6}  # mount/openat/execve/connect/capset
    print("\n✅ Smoke test passed (mount+openat+execve+connect+capset events all present)" if ok
          else f"\n❌ Smoke test failed: received types {sorted(got)}, missing {sorted({1,3,4,5,6}-got)}")
    obj.close()
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
