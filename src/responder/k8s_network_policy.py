#!/usr/bin/env python3
"""K8s NetworkPolicy isolation backend (v0.6.0) — ADR-043 blueprint.

NetworkPolicyBackend:
  - isolate: create deny-all NetworkPolicy (empty Ingress+Egress lists = deny all)
  - unisolate: delete NetworkPolicy

Fallback on error: API failure -> fallback to NsenterIptablesBackend.
"""
from datetime import datetime
from kubernetes import client

from core.kube_utils import load_kubeconfig
from responder.isolation_backend import IsolationBackend, NsenterIptablesBackend


class NetworkPolicyBackend(IsolationBackend):
    """Declarative persistent isolation based on K8s NetworkPolicy."""

    def __init__(self, kubeconfig="/etc/rancher/k3s/k3s.yaml"):
        load_kubeconfig(kubeconfig)
        self._networking_v1 = client.NetworkingV1Api()
        self._core_v1 = client.CoreV1Api()
        self._fallback = NsenterIptablesBackend()
        self._isolated: set = set()  # {(ns, pod)} deduplication

    def isolate(self, ns: str, pod: str, pod_ip: str) -> bool:
        key = (ns, pod)
        if key in self._isolated:
            return True  # Already isolated

        policy_name = f"guard-isolate-{pod[:63]}"
        policy = client.NetworkingV1NetworkPolicy(
            api_version="networking.k8s.io/v1",
            kind="NetworkPolicy",
            metadata=client.V1ObjectMeta(
                name=policy_name[:253],  # K8s name max length is 253
                labels={
                    "managed-by": "ebpf-container-guard",
                    "guard/action": "isolate",
                    "guard/version": "0.6.0",
                },
                annotations={
                    "guard/created-at": datetime.utcnow().strftime(
                        "%Y-%m-%dT%H:%M:%SZ"),
                    "guard/restore-hint":
                        f"kubectl delete networkpolicy {policy_name[:253]} -n {ns}",
                    # v0.6.3 (ADR-050): store full pod name — policy name only uses pod[:63]
                    # which truncates (pod names can be >63), sweeper uses annotation to check if pod still exists
                    "guard/pod": pod,
                }
            ),
            spec=client.NetworkingV1NetworkPolicySpec(
                pod_selector=client.V1LabelSelector(
                    match_labels={"app": pod}  # Exact match for target pod
                ),
                policy_types=["Ingress", "Egress"],
                ingress=[],   # Empty list = deny all ingress
                egress=[],    # Empty list = deny all egress
            )
        )
        try:
            self._networking_v1.create_namespaced_network_policy(
                namespace=ns, body=policy)
            self._isolated.add(key)
            return True
        except client.rest.ApiException as e:
            print(f"[NetworkPolicy] creation failed ({e.status}): "
                  f"falling back to iptables")
            return self._fallback.isolate(ns, pod, pod_ip)

    def unisolate(self, ns: str, pod: str, pod_ip: str) -> bool:
        key = (ns, pod)
        policy_name = f"guard-isolate-{pod[:63]}"
        try:
            self._networking_v1.delete_namespaced_network_policy(
                name=policy_name[:253], namespace=ns)
            self._isolated.discard(key)
            return True
        except client.rest.ApiException as e:
            if e.status == 404:
                self._isolated.discard(key)
                return True  # Already absent
            return self._fallback.unisolate(ns, pod, pod_ip)

    def sweep_orphaned(self) -> int:
        """v0.6.3 (ADR-050): Reclaim guard isolation netpols for destroyed pods.

        Leak scenario: container is destroyed while isolated (without unisolate) — deny-all
        netpol remains, blocking pods with the same name prefix in that namespace. Sweeper checks
        managed-by label + guard/pod annotation accurately, called every 30s by responder.
        """
        deleted = 0
        try:
            policies = self._networking_v1 \
                .list_network_policy_for_all_namespaces(
                    label_selector="managed-by=ebpf-container-guard").items
        except Exception as e:
            print(f"  [NetPolSweep] list failed: {e}", file=__import__('sys').stderr)
            return 0
        for p in policies:
            ns = p.metadata.namespace
            pod = (p.metadata.annotations or {}).get("guard/pod")
            if not pod:
                # Legacy policy without annotation — infer from name prefix (may be truncated, best-effort)
                name = p.metadata.name or ""
                if name.startswith("guard-isolate-"):
                    pod = name[len("guard-isolate-"):]
                else:
                    continue
            # pod still exists -> skip; pod is gone (404) -> reclaim
            try:
                self._core_v1.read_namespaced_pod(name=pod, namespace=ns)
                continue
            except client.rest.ApiException as e:
                if e.status != 404:
                    continue
            except Exception:
                continue
            try:
                self._networking_v1.delete_namespaced_network_policy(
                    name=p.metadata.name, namespace=ns)
                self._isolated.discard((ns, pod))
                deleted += 1
                print(f"  [NetPolSweep] Reclaimed orphaned isolation policy {ns}/{p.metadata.name} "
                      f"(pod {pod} destroyed)")
            except Exception as e:
                print(f"  [NetPolSweep] delete failed {ns}/{p.metadata.name}: {e}",
                      file=__import__('sys').stderr)
        return deleted