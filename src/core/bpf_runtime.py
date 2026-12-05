#!/usr/bin/env python3
"""BpfRuntime — BCC-compatible facade (v0.4.1, CO-RE migration)

Original BCC usage in main.py / identity.py:
  bpf = BPF(src_file=...)          ->  BpfRuntime(obj_path)
  bpf['events'].event(data)        ->  MapView.event(data)   (parse ctypes struct)
  bpf['events'].open_ring_buffer(cb) -> MapView.open_ring_buffer(cb)
  bpf.ring_buffer_poll()           ->  BpfRuntime.ring_buffer_poll()
  bpf['container_map'].Leaf        ->  MapView.Leaf (ctypes value type)
  bpf['container_map'][key] = val  ->  __setitem__
  bpf['container_map'].keys()/get()/del -> iterate/read/delete

All implemented via core.libbpf (ctypes wrapping libbpf.so.1), zero BCC dependency.
"""

import ctypes
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

from core.libbpf import (BpfObject, RingBuffer, LibbpfError,  # noqa: E402
                         bpf_xdp_attach, bpf_xdp_detach,
                         bpf_program__fd)


# ================================================================
# Event struct (byte-for-byte identical to src/ebpf/escape-detect.bpf.c)
# ================================================================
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
        # v0.4.2: appended at tail (capset/openat only)
        ("cap_effective", ctypes.c_uint32),
        ("cap_permitted", ctypes.c_uint32),
        ("open_flags", ctypes.c_uint32),
    ]


class ContainerId(ctypes.Structure):
    _fields_ = [("id", ctypes.c_char * 64)]


class BlockIpKey(ctypes.Structure):
    _fields_ = [("ip", ctypes.c_uint32)]


class BlockIpPortKey(ctypes.Structure):
    _fields_ = [("ip", ctypes.c_uint32),
                ("port", ctypes.c_uint16),
                ("__pad", ctypes.c_uint16)]


_LEAF_TYPES = {
    "events": Event,
    "container_map": ContainerId,
    "block_ip_map": ctypes.c_uint32,
    "block_port_map": ctypes.c_uint32,
}

# Corresponds 1-to-1 with SEC sections in escape-detect.bpf.c
_TRACEPOINTS = [
    ("tracepoint__syscalls__sys_enter_mount", "syscalls", "sys_enter_mount"),
    ("tracepoint__syscalls__sys_enter_ptrace", "syscalls", "sys_enter_ptrace"),
    ("tracepoint__syscalls__sys_enter_execve", "syscalls", "sys_enter_execve"),
    ("tracepoint__syscalls__sys_enter_connect", "syscalls", "sys_enter_connect"),
    ("tracepoint__syscalls__sys_enter_openat", "syscalls", "sys_enter_openat"),
    ("tracepoint__syscalls__sys_enter_capset", "syscalls", "sys_enter_capset"),
]


class MapView:
    """BCC-style map access (both key and value are ctypes objects)."""

    def __init__(self, name, bpf_map, leaf_type):
        self._name = name
        self._map = bpf_map
        self._leaf_type = leaf_type
        self._ringbuf = None

    @property
    def Leaf(self):
        return self._leaf_type

    def __getitem__(self, key):
        value = self._leaf_type()
        if not self._map.lookup(key, value):
            raise KeyError(f"{self._name}[{key}] does not exist")
        return value

    def __setitem__(self, key, value):
        if not self._map.update(key, value):
            raise RuntimeError(f"{self._name}[{key}] update failed")

    def __delitem__(self, key):
        self._map.delete(key)

    def get(self, key):
        """BCC-compatible: return None if absent"""
        value = self._leaf_type()
        return value if self._map.lookup(key, value) else None

    def keys(self):
        """BCC-compatible: container_map key type is fixed to u32"""
        return self._map.keys(ctypes.c_uint32)

    def event(self, data):
        """Parse ringbuf event data (bytes or pointer) -> Event struct"""
        if isinstance(data, (bytes, bytearray)):
            buf = bytes(data)
        else:
            buf = ctypes.string_at(data, ctypes.sizeof(self._leaf_type))
        ev = self._leaf_type()
        ctypes.memmove(ctypes.byref(ev), buf, ctypes.sizeof(self._leaf_type))
        return ev

    def open_ring_buffer(self, callback):
        """BCC-compatible: callback(cpu, data, size) — data passed as bytes"""
        def _handler(raw):
            callback(0, raw, len(raw))
        self._ringbuf = RingBuffer(self._map.fd, _handler)

    def poll(self, timeout_ms=100):
        return self._ringbuf.poll(timeout_ms) if self._ringbuf else 0


class BpfRuntime:
    """Load .bpf.o + attach tracepoints/maps/ringbuf/XDP access."""

    def __init__(self, obj_path=None, auto_build=True, attach_tracepoints=True):
        obj_path = obj_path or str(ROOT / ".build" / "escape-detect.bpf.o")
        if auto_build and not Path(obj_path).exists():
            print("[BpfRuntime] .bpf.o missing, running make build...")
            subprocess.run(["make", "build"], cwd=str(ROOT), check=True)
        self._obj_path = str(obj_path)
        self._obj = BpfObject(obj_path)
        if attach_tracepoints:
            for prog_name, cat, tp in _TRACEPOINTS:
                self._obj.attach_tracepoint(prog_name, cat, tp)
        self._views = {}
        self._xdp_iface = None
        # Pre-create main probe object map views — first access inside ring_buffer_poll
        # callback triggers __getitem__ modifying _views, causing crash during iteration (fixed in v0.4.2).
        # XDP objects have no events/container_map; skip if missing (fault-tolerant).
        for name in ("events", "container_map"):
            try:
                self[name]
            except LibbpfError:
                pass

    def attach_xdp(self, iface, prog_name="xdp_block"):
        """Attach XDP program to NIC (bpftool, generic mode — virtual NICs only support skb mode).

        libbpf 1.8's bpf_xdp_attach has no flags parameter and only supports native XDP,
        which inevitably fails on bridge NICs like docker0; bpftool net attach automatically
        uses generic mode. Returns True/False (does not raise on failure; caller falls back to iptables).
        """
        try:
            obj_path = self._obj_path
            pin = "/sys/fs/bpf/guard_xdp_block"
            subprocess.run(["bpftool", "prog", "load", obj_path, pin,
                            "type", "xdp"], check=True,
                           capture_output=True)
            subprocess.run(["bpftool", "net", "attach", "xdp", "pinned",
                            pin, "dev", iface], check=True,
                           capture_output=True)
            self._xdp_iface = (iface, pin)
            return True
        except Exception as e:
            print(f"  [!] XDP attach {iface} failed: {e}", file=sys.stderr)
            return False

    def remove_xdp(self):
        """Detach XDP program (bpftool)"""
        if self._xdp_iface:
            iface, pin = self._xdp_iface
            subprocess.run(["bpftool", "net", "detach", "xdp", "dev", iface],
                           capture_output=True)
            subprocess.run(["rm", "-f", pin])
            self._xdp_iface = None

    def __getitem__(self, name):
        if name not in self._views:
            bpf_map = self._obj.map(name)
            leaf = _LEAF_TYPES.get(name)
            if leaf is None:
                raise LibbpfError(f"Unknown map {name} (missing Leaf type registration)")
            self._views[name] = MapView(name, bpf_map, leaf)
        return self._views[name]

    def ring_buffer_poll(self, timeout_ms=100):
        n = 0
        for view in list(self._views.values()):  # Snapshot to guard against new views added in callback
            n += view.poll(timeout_ms)
        return n

    def close(self):
        self.remove_xdp()
        for view in self._views.values():
            if view._ringbuf:
                view._ringbuf.close()
        self._views = {}
        self._obj.close()


def _ifindex(iface: str) -> int:
    """NIC name -> ifindex (SIOCGIFINDEX)"""
    import fcntl
    import socket
    import struct
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        return struct.unpack(
            "i", fcntl.ioctl(sock.fileno(), 0x8933,  # SIOCGIFINDEX
                             struct.pack("256s", iface.encode()))[16:20])[0]
    finally:
        sock.close()
