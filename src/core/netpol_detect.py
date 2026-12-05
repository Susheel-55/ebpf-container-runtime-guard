#!/usr/bin/env python3
"""Autonomous network mode adaptation (v0.6.0) — ADR-043 blueprint.

Detects K8s CNI type -> autonomously selects isolation implementation:
  flannel/unused  -> NsenterIptablesBackend (nsenter host iptables, current)
  kube-router     -> NetworkPolicyBackend (declarative, K8s API)
  calico          -> NetworkPolicyBackend (declarative, K8s API)
  cilium          -> NetworkPolicyBackend (declarative, K8s API)

detect_cni() uses multi-signal voting:
  1. /etc/cni/net.d/ config filenames (10-flannel.conflist / 10-calico.conflist)
  2. Host interfaces (flannel.1 / tunl0 / cilium_host)
  3. iptables chain (KUBE-ROUTER-FORWARD present -> kube-router)
"""
import os
import subprocess
from enum import Enum
from typing import Optional


class CNIMode(Enum):
    FLANNEL = "flannel"
    CALICO = "calico"
    KUBE_ROUTER = "kube-router"
    CILIUM = "cilium"
    UNKNOWN = "unknown"


def _check_cni_config() -> Optional[CNIMode]:
    """/etc/cni/net.d/ config filename -> CNI type."""
    conf_dir = "/etc/cni/net.d"
    if not os.path.isdir(conf_dir):
        return None
    try:
        for f in sorted(os.listdir(conf_dir)):
            low = f.lower()
            if "flannel" in low:
                return CNIMode.FLANNEL
            if "calico" in low:
                return CNIMode.CALICO
            if "cilium" in low:
                return CNIMode.CILIUM
    except PermissionError:
        pass
    return None


def _check_host_interfaces() -> Optional[CNIMode]:
    """Host network interfaces -> CNI type."""
    try:
        with open("/proc/net/dev") as f:
            data = f.read()
    except (FileNotFoundError, PermissionError):
        return None
    if "flannel." in data:
        return CNIMode.FLANNEL
    if "tunl0" in data:  # calico IPIP
        return CNIMode.CALICO
    if "cilium_" in data:
        return CNIMode.CILIUM
    return None


def _check_iptables_chain() -> Optional[CNIMode]:
    """iptables chain -> kube-router (KUBE-ROUTER-FORWARD unique signature)."""
    try:
        result = subprocess.run(
            ["iptables", "-L", "KUBE-ROUTER-FORWARD"],
            capture_output=True, text=True, timeout=5
        )
        if result.returncode == 0:
            return CNIMode.KUBE_ROUTER
    except (FileNotFoundError, PermissionError, subprocess.TimeoutExpired):
        pass
    return None


def detect_cni() -> CNIMode:
    """Multi-signal voting: config filename + interface + iptables chain."""
    # iptables chain is the highest-confidence signal (unique to kube-router)
    mode = _check_iptables_chain()
    if mode:
        return mode

    # Cross-check config file + interface
    conf_mode = _check_cni_config()
    iface_mode = _check_host_interfaces()

    if conf_mode and iface_mode:
        # Consistent -> return; conflict -> prefer interface over config
        return conf_mode if conf_mode == iface_mode else iface_mode
    if conf_mode:
        return conf_mode
    if iface_mode:
        return iface_mode

    return CNIMode.UNKNOWN


def get_isolation_backend(cni_mode: Optional[CNIMode] = None):
    """Return isolation backend based on CNI mode.

    Auto-detects if cni_mode is not provided.
    """
    if cni_mode is None:
        cni_mode = detect_cni()

    if cni_mode in (CNIMode.CALICO, CNIMode.CILIUM, CNIMode.KUBE_ROUTER):
        from responder.k8s_network_policy import NetworkPolicyBackend
        return NetworkPolicyBackend()
    # FLANNEL / UNKNOWN → iptables
    from responder.isolation_backend import NsenterIptablesBackend
    return NsenterIptablesBackend()