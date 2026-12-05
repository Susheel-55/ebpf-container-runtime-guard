#!/usr/bin/env python3
"""Network isolation backend interface and implementation (v0.6.0) — ADR-043 blueprint.

IsolationBackend (ABC):
    isolate(ns, pod, pod_ip) -> bool   # Block traffic for this pod
    unisolate(ns, pod, pod_ip) -> bool  # Restore traffic

Two implementations:
  - NsenterIptablesBackend: nsenter + host iptables FORWARD DROP (current)
  - NetworkPolicyBackend: K8s NetworkPolicy deny-all (declarative, see k8s_network_policy.py)

v0.6.4 (review fix H2): replaced bare os.system calls with subprocess.run(shell=False) argv list,
returning the actual execution status — no more silent failures reporting "isolation succeeded" when iptables fails.
"""
import os
import subprocess
import sys
from abc import ABC, abstractmethod


class IsolationBackend(ABC):
    """Network isolation backend interface."""

    @abstractmethod
    def isolate(self, ns: str, pod: str, pod_ip: str) -> bool:
        ...

    @abstractmethod
    def unisolate(self, ns: str, pod: str, pod_ip: str) -> bool:
        ...


class NsenterIptablesBackend(IsolationBackend):
    """nsenter + host iptables FORWARD DROP (current implementation, v0.5.4).

    In-cluster: nsenter -t 1 -m -n iptables (host glibc compatibility);
    Host: direct iptables (PATH).
    """

    def __init__(self):
        self._in_cluster = os.path.exists(
            '/var/run/secrets/kubernetes.io/serviceaccount')

    def _argv(self, *args) -> list:
        """Build iptables argv — prepend nsenter in-cluster, all as list (no shell)."""
        if self._in_cluster:
            return ['nsenter', '-t', '1', '-m', '-n', 'iptables', *args]
        return ['iptables', *args]

    def _run(self, argv: list) -> bool:
        """Execute iptables argv. Returns actual result; logs actionable warning to stderr on failure."""
        try:
            subprocess.run(argv, check=True, capture_output=True, timeout=10)
            return True
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired,
                OSError) as e:
            print(f"  [!] Isolation command failed: {' '.join(argv)} — {e}",
                  file=sys.stderr)
            return False

    def _rule_exists(self, pod_ip: str) -> bool:
        """Probe via -C whether the FORWARD DROP rule already exists (idempotency check)."""
        return self._run(self._argv('-C', 'FORWARD', '-s', pod_ip,
                                    '-j', 'DROP'))

    def isolate(self, ns: str, pod: str, pod_ip: str) -> bool:
        """Block traffic for this pod. Returns True only if rule is confirmed active (existing or newly inserted)."""
        if not pod_ip:
            return False
        if self._rule_exists(pod_ip):
            return True  # Already isolated (idempotent)
        return self._run(self._argv('-I', 'FORWARD', '1', '-s', pod_ip,
                                    '-j', 'DROP'))

    def unisolate(self, ns: str, pod: str, pod_ip: str) -> bool:
        """Restore traffic. Missing rule is treated as already restored (idempotent)."""
        if not pod_ip:
            return False
        if not self._rule_exists(pod_ip):
            return True  # Already restored (idempotent)
        return self._run(self._argv('-D', 'FORWARD', '-s', pod_ip,
                                    '-j', 'DROP'))
