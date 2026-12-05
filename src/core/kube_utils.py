#!/usr/bin/env python3
"""kubeconfig loading utility (v0.5.3).

Inside DaemonSet container: in_cluster (serviceaccount token);
Host debugging: fall back to kubeconfig file.
"""
from kubernetes import config


def load_kubeconfig(kubeconfig="/etc/rancher/k3s/k3s.yaml"):
    """Prefer in_cluster; fall back to kubeconfig file on failure."""
    try:
        config.load_incluster_config()
        return 'in_cluster'
    except Exception:
        config.load_kube_config(config_file=kubeconfig)
        return 'kubeconfig'
