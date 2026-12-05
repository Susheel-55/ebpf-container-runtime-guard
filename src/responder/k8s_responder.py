#!/usr/bin/env python3
"""
K8s active defense response engine (v0.5.2) — same interface as docker_responder, dual-track.

Action mapping (decision #41):
  pause_container  -> cgroup.freeze (kernel v2 freezer, same mechanism as docker pause)
                      + patch annotation guard/frozen=true
  isolate_network  -> IsolationBackend (v0.6.0: CNI detection -> NetworkPolicy / iptables)
                      + patch annotation guard/isolated=true
  kill_process     -> kept as-is (host PID os.kill, runtime-agnostic)
  kill_container   -> delete pod (scale Deployment/RS to 0 first to prevent controller recreation)
  log_only         -> kept
  block_image      -> log only + human queue (admission webhook deferred to v0.5.3)

IRREVERSIBLE_ACTIONS check kept as-is (ADR-014 graded automation).
"""
import json
import os
import signal
import sys
import time
from datetime import datetime

import yaml
from kubernetes import client, config


class K8sResponseEngine:
    """K8s response engine — same interface as ResponseEngine."""

    IRREVERSIBLE_ACTIONS = ('kill_container', 'block_image')

    def __init__(self, responses_file='responses.yaml',
                 kubeconfig="/etc/rancher/k3s/k3s.yaml"):
        with open(responses_file, 'r') as f:
            self.config = yaml.safe_load(f).get('responses', [])

        self.policy = {}
        for rule in self.config:
            self.policy[rule['threat_level']] = rule['action']

        from core.kube_utils import load_kubeconfig
        load_kubeconfig(kubeconfig)
        self._client = client.CoreV1Api()
        self._apps = client.AppsV1Api()
        print(f"[K8sResponseEngine] Loaded {len(self.policy)} response policies")

        self.cooldown = {}
        self.cooldown_period = 600

        # v0.6.0: network isolation backend (CNI detection + auto-selection)
        from core.netpol_detect import detect_cni, get_isolation_backend
        cni_mode = detect_cni()
        self._isolation_backend = get_isolation_backend(cni_mode)
        print(f"  [K8sResponseEngine] CNI={cni_mode.value}, "
              f"isolation_backend={type(self._isolation_backend).__name__}")

    # -----------------------------------------------------------
    # Helpers
    # -----------------------------------------------------------

    def _parse_ns_pod(self, container_id):
        """'ns/pod' -> (ns, pod); short ID -> reverse-lookup ns/pod (identity cold-start fallback)"""
        if not container_id or container_id in ('host', 'unknown'):
            return None, None
        parts = container_id.split('/')
        if len(parts) == 2 and parts[0] and parts[1]:
            return parts[0], parts[1]
        # Short ID (12-char hex) -> glob scope -> reverse-lookup pod
        if len(container_id) == 12 and container_id.isalnum():
            return self._short_id_to_ns_pod(container_id)
        return None, None

    def _short_id_to_ns_pod(self, short_id):
        """Short ID -> (ns, pod): cgroup scope -> pod uid -> k8s name lookup.

        scope creation may be delayed — retry once (2s).
        field_selector does not support metadata.uid (400) — list and match in memory.
        """
        import glob
        import re
        import time
        for attempt in range(2):
            matches = glob.glob(
                f"/sys/fs/cgroup/kubepods.slice/**/cri-containerd-{short_id}*.scope",
                recursive=True)
            for m in matches:
                mm = re.search(r'-pod([0-9a-f_]+)\.slice', m)
                if not mm:
                    continue
                uid = mm.group(1).replace('_', '-')
                try:
                    pods = self._client.list_pod_for_all_namespaces()
                    for p in pods.items:
                        if p.metadata.uid == uid:
                            return p.metadata.namespace, p.metadata.name
                except Exception:
                    continue
            if attempt == 0:
                time.sleep(2)
        return None, None

    @staticmethod
    def _pod_cgroup_path(pid):
        """event pid -> host cgroup scope path (v2, kubepods.slice)"""
        try:
            with open(f"/proc/{pid}/cgroup") as f:
                for line in f:
                    if 'cri-containerd-' in line and '.scope' in line:
                        # 0::/kubepods.slice/.../cri-containerd-<id>.scope
                        path = line.strip().split('::', 1)[-1]
                        return f"/sys/fs/cgroup{path}"
        except (FileNotFoundError, PermissionError):
            pass
        return None

    def _set_freeze(self, pid, freeze, ns=None, pod=None, container_id=None):
        """Write cgroup.freeze (1=freeze, 0=unfreeze).

        Three-tier lookup (v0.5.5): event pid cgroup -> pod main container ID -> short ID glob.
        container_id may itself be a short ID (identity cold-start) — glob with it directly.
        Self-preservation: reject if resolved scope belongs to the guard container itself.
        """
        path = self._pod_cgroup_path(pid)
        if path is None and ns and pod:
            path = self._pod_cgroup_path_by_uid(ns, pod)
        if path is None:
            # Short ID direct glob (during identity cold-start window, container_id may be short ID)
            path = self._pod_cgroup_path_by_shortid(ns, pod, container_id)
        if not path or not os.path.exists(path):
            return False
        # Self-preservation: own cgroup's container ID
        try:
            with open('/proc/self/cgroup') as f:
                self_cg = f.read()
            self_cid = ''
            if 'cri-containerd-' in self_cg:
                start = self_cg.index('cri-containerd-') + 15
                self_cid = self_cg[start:start + 12]
            if self_cid and self_cid in path:
                print(f"⚠️ Self-preservation: freeze target {path} is guard itself, rejected")
                return False
        except (FileNotFoundError, PermissionError, ValueError):
            pass
        freeze_file = os.path.join(path, 'cgroup.freeze')
        try:
            with open(freeze_file, 'w') as f:
                f.write('1' if freeze else '0')
            return True
        except (PermissionError, FileNotFoundError):
            return False

    def _pod_cgroup_path_by_shortid(self, ns, pod, container_id=None):
        """Short ID -> scope (identity cold-start fallback).

        container_id first (may be short ID or full ID); otherwise look up pod name in k8s.
        """
        import glob
        candidates = []
        # container_id itself may be a short ID (12 chars) or full ID
        if container_id and container_id not in ('host', 'unknown'):
            candidates.append(container_id)
        if ns and pod:
            # Try ns/pod name -> query k8s for container ID
            try:
                p = self._client.read_namespaced_pod(pod, ns)
                cid = (p.status.container_statuses[0].container_id
                       if p.status.container_statuses else '')
                full_id = cid.split('//')[-1]
                if full_id:
                    candidates.append(full_id)
            except Exception:
                pass
        # Direct short ID try (pod arg itself is a short ID)
        if pod and len(pod) == 12 and pod.isalnum():
            candidates.append(pod)
        for cid in candidates:
            matches = glob.glob(
                f"/sys/fs/cgroup/kubepods.slice/**/cri-containerd-{cid[:12]}*.scope",
                recursive=True)
            if matches:
                return matches[0]
        return None

    def _pod_cgroup_path_by_uid(self, ns, pod):
        """Locate cgroup by pod main container ID (exact, rather than scanning /proc by luck).

        Previously scanning /proc could match short-lived exec helper scopes and freeze the wrong target.
        Changed to fetching main container ID from k8s API directly.
        """
        try:
            p = self._client.read_namespaced_pod(pod, ns)
            cid = (p.status.container_statuses[0].container_id
                   if p.status.container_statuses else '')
            # containerID format: containerd://<64-char-ID>
            full_id = cid.split('//')[-1]
            if not full_id:
                return None
            import glob
            matches = glob.glob(
                f"/sys/fs/cgroup/kubepods.slice/**/cri-containerd-{full_id}.scope",
                recursive=True)
            return matches[0] if matches else None
        except Exception:
            return None

    def _pod_ip(self, ns, pod):
        try:
            p = self._client.read_namespaced_pod(pod, ns)
            return p.status.pod_ip
        except Exception:
            return None

    def _patch_annotation(self, ns, pod, key, value):
        body = {"metadata": {"annotations": {key: value}}}
        try:
            self._client.patch_namespaced_pod(pod, ns, body)
            return True
        except Exception:
            return False

    def _owner_controller(self, ns, pod):
        """pod -> controller (Deployment/StatefulSet/RS); returns None for bare pod"""
        try:
            p = self._client.read_namespaced_pod(pod, ns)
            for ref in (p.metadata.owner_references or []):
                kind = ref.kind
                name = ref.name
                if kind == 'ReplicaSet':
                    # RS -> Deployment (ownerRef chain)
                    try:
                        rs = self._apps.read_namespaced_replica_set(name, ns)
                        for rref in (rs.metadata.owner_references or []):
                            if rref.kind == 'Deployment':
                                return 'Deployment', rref.name
                    except Exception:
                        pass
                    return 'ReplicaSet', name
                if kind in ('Deployment', 'StatefulSet'):
                    return kind, name
            return None, None
        except Exception:
            return None, None

    # -----------------------------------------------------------
    # Main entry point (same interface as ResponseEngine)
    # -----------------------------------------------------------

    def handle_alert(self, alert, forced_action=None, ai_confidence=None):
        severity = alert.get('severity', 'LOW').lower()
        container_id = alert['event'].get('container_id', '')
        event_pid = alert['event'].get('pid', 0)

        # Skip host processes
        if container_id in ['', 'host', 'unknown']:
            print(f"[INFO] Skipping host event (PID={event_pid}), no response executed")
            return 'skipped_host'

        # Determine response action: forced_action takes priority, else look up by severity
        if forced_action and forced_action != 'log_only':
            action = forced_action
        else:
            action = self.policy.get(severity, 'log_only')
        # v0.5.5: write back actual executed action (events.log previously recorded matrix suggestion, misleading debugging)
        alert['executed_action'] = action

        # ADR-014: irreversible actions always go to human queue
        if action in self.IRREVERSIBLE_ACTIONS:
            print(f"\n⏳ [QUEUE] {action} requires human confirmation "
                  f"(AI confidence={ai_confidence or 'N/A'})")
            return 'queued_human'

        # Cooldown check
        now = time.time()
        if container_id in self.cooldown:
            if now - self.cooldown[container_id] < self.cooldown_period:
                remaining = int(self.cooldown_period
                                - (now - self.cooldown[container_id]))
                print(f"[SKIP] {container_id} in cooldown ({remaining}s remaining)")
                return 'skipped_cooldown'

        print(f"\n🛡️  [RESPONSE] Triggering auto-defense: {severity.upper()} -> {action}")
        ns, pod = self._parse_ns_pod(container_id)

        try:
            success = True
            if action == 'pause_container':
                success = self._set_freeze(event_pid, True, ns, pod,
                                           container_id)
                if success:
                    self._patch_annotation(
                        ns, pod, 'guard/frozen',
                        datetime.now().isoformat())
                    print(f"✅ Pod {container_id} FROZEN (cgroup.freeze)")
            elif action == 'isolate_network':
                # ns/pod may have failed to resolve due to short ID — re-resolve (short ID reverse lookup)
                if not ns or not pod:
                    ns, pod = self._parse_ns_pod(container_id)
                pod_ip = self._pod_ip(ns, pod)
                success = self._isolation_backend.isolate(ns, pod, pod_ip)
                if success:
                    self._patch_annotation(
                        ns, pod, 'guard/isolated',
                        datetime.now().isoformat())
                    backend_name = type(self._isolation_backend).__name__
                    print(f"✅ Pod {container_id} ISOLATED "
                          f"({backend_name})")
                else:
                    # Also write annotation on backend fallback (so Dashboard can see it)
                    self._patch_annotation(
                        ns, pod, 'guard/isolated',
                        datetime.now().isoformat())
                    print(f"⚠️ Pod {container_id} isolation degraded "
                          f"(annotation-only)")
            elif action == 'kill_process':
                self.kill_process(container_id, event_pid)
            elif action == 'kill_container':
                self.kill_container(container_id)
            elif action == 'log_only':
                self.log_only(alert)

            self.cooldown[container_id] = now
            return 'executed' if success else 'error'
        except Exception as e:
            print(f"[ERROR] Response execution failed: {e}", file=sys.stderr)
            return 'error'

    # -----------------------------------------------------------
    # Action implementations
    # -----------------------------------------------------------

    def kill_process(self, container_id, pid):
        """Terminate suspicious process (host PID, consistent with Docker version)"""
        try:
            os.kill(pid, signal.SIGTERM)
            time.sleep(0.5)
            try:
                os.kill(pid, 0)
                os.kill(pid, signal.SIGKILL)
                print(f"🔥 Process {pid} FORCE KILLED (SIGKILL)")
            except ProcessLookupError:
                print(f"✅ Process {pid} TERMINATED (SIGTERM)")
            self._audit_log(container_id, "KILL_PROCESS",
                            f"Process {pid} terminated")
        except (ProcessLookupError, PermissionError) as e:
            print(f"⚠️  Failed to terminate process {pid}: {e}")

    def kill_container(self, container_id):
        """Delete Pod (bare pod deleted directly; Deployment/RS scaled to 0 first)"""
        ns, pod = self._parse_ns_pod(container_id)
        if not ns or not pod:
            return
        kind, name = self._owner_controller(ns, pod)
        if kind in ('Deployment', 'StatefulSet'):
            # Scale to 0 first to prevent controller from recreating in seconds (recovery handled manually)
            body = {"spec": {"replicas": 0}}
            try:
                if kind == 'Deployment':
                    self._apps.patch_namespaced_deployment(name, ns, body)
                else:
                    self._apps.patch_namespaced_stateful_set(name, ns, body)
                print(f"⏸️  Controller {kind} {name} scaled to 0 (preventing recreation)")
            except Exception as e:
                print(f"⚠️  scale failed: {e}", file=sys.stderr)
        self._client.delete_namespaced_pod(pod, ns)
        print(f"🔥 Pod {container_id} DELETED")
        self._audit_log(container_id, "KILL_CONTAINER", "Pod deleted")

    def log_only(self, alert):
        log_entry = {
            'timestamp': datetime.now().isoformat(),
            'severity': alert['severity'],
            'rule': alert['rule_name'],
            'description': alert['description'],
            'container': alert['event'].get('container_id', 'unknown'),
            'process': alert['event'].get('comm', 'unknown'),
            'pid': alert['event'].get('pid', 'unknown')
        }
        with open('audit.log', 'a') as f:
            f.write(json.dumps(log_entry) + '\n')
        print(f"📝 AUDIT LOG written to audit.log")

    def _audit_log(self, container_id, action, details):
        log_entry = {
            'timestamp': datetime.now().isoformat(),
            'container_id': container_id,
            'action': action,
            'details': details
        }
        with open('response_audit.log', 'a') as f:
            f.write(json.dumps(log_entry) + '\n')

    # ---------------------------------------------------------------
    # v0.6.3 (ADR-050): NetworkPolicy orphan sweeper (leak prevention)
    # ---------------------------------------------------------------

    def start_netpol_sweep(self, interval: float = 30.0):
        """Background thread periodically sweeps orphaned isolation policies (container destroyed

        while isolated -> leftover deny-all netpol). Daemon thread exits with process, no explicit stop needed."""
        import threading
        sweeper = threading.Thread(
            target=self._netpol_sweep_loop, args=(interval,),
            name="netpol-sweep", daemon=True)
        sweeper.start()
        print(f"  [NetPolSweep] Orphan sweeper started (every {interval}s)")

    def _netpol_sweep_loop(self, interval: float):
        import time as _t
        while True:
            _t.sleep(interval)
            try:
                if hasattr(self._isolation_backend, 'sweep_orphaned'):
                    self._isolation_backend.sweep_orphaned()
            except Exception as e:
                print(f"  [NetPolSweep] sweep error: {e}", file=sys.stderr)
