#!/usr/bin/env python3
"""
eBPF Container Guard - Main Entry Point (v0.6.0)

Real-time container escape detection and response system based on eBPF.
3-tier detection: rule engine → attack matrix → AI judge
Copyright (c) 2026 chenjx12
Licensed under the Apache License, Version 2.0 (since v0.6.0).
See LICENSE for details. (Earlier versions were MIT.)
"""

import argparse
import os
import re
import shutil
import subprocess
import sys
import time
import threading
from datetime import datetime
from pathlib import Path
from socket import htons

import docker

# Add src to path for module imports
sys.path.insert(0, str(Path(__file__).parent / 'src'))

# v0.4.1: BCC → libbpf CO-RE (custom ctypes loader layer)
from core.bpf_runtime import BpfRuntime

from detector.engine import EscapeDetector, print_alert
from detector.attack_matrix import AttackMatrix
from detector.ai_analyzer import AsyncAIAnalyzer
from responder.docker_responder import ResponseEngine
from core.identity import ContainerIdentity
from core.event_log import EventLogger
from core.behavior_logger import BehaviorLogger
from core.scope import ContainerScope
from core.escalation import EscalationManager
from core.netblock import NetBlocker, ip_int_to_str
from core.netblock_xdp import XDPNetBlocker, CompositeNetBlocker
from core.decision_executor import DecisionExecutor


# ============================================================
# ptrace request constant mapping table
# ============================================================
PTRACE_MAP = {
    0: "PTRACE_TRACEME",
    1: "PTRACE_PEEKTEXT",
    2: "PTRACE_PEEKDATA",
    3: "PTRACE_PEEKUSER",
    4: "PTRACE_POKETEXT",
    5: "PTRACE_POKEDATA",
    6: "PTRACE_POKEUSER",
    7: "PTRACE_CONT",
    8: "PTRACE_KILL",
    9: "PTRACE_SINGLESTEP",
    12: "PTRACE_GETREGS",
    13: "PTRACE_SETREGS",
    14: "PTRACE_GETFPREGS",
    15: "PTRACE_SETFPREGS",
    16: "PTRACE_ATTACH",
    17: "PTRACE_DETACH",
    24: "PTRACE_SYSCALL",
    0x4200: "PTRACE_SECCOMP_GET_FILTER",
    0x4201: "PTRACE_SECCOMP_GET_METADATA",
    0x4206: "PTRACE_SECCOMP_GET_METADATA",
    0x420e: "PTRACE_GET_SYSCALL_INFO",
    0x1000: "PTRACE_SEIZE",
    0x1001: "PTRACE_INTERRUPT",
    0x1002: "PTRACE_LISTEN",
}


class _NsenterNetBlocker:
    """K8s containerized netblocker (v0.5.4): nsenter into host netns to run host iptables.

    Containers lack iptables and have isolated netns — nsenter -t 1 -m -n uses host commands
    to manipulate the host FORWARD chain, genuinely blocking C2 traffic.
    v0.6.3: persist_path — synchronous block/unblock snapshot + replay() on restart
    (same snapshot file format as NetBlocker, used by a separate instance).
    """

    _IPT_PREFIX = ["nsenter", "-t", "1", "-m", "-n", "iptables"]

    def __init__(self, persist_path=None):
        self.blocked = {}  # "ip:port" -> ts (kept compatible with NetBlocker)
        self._persist_path = persist_path

    def _run(self, argv):
        """Execute iptables argv (list-based, no shell). Prints actionable warning to stderr on failure."""
        try:
            subprocess.run(argv, check=True, capture_output=True, timeout=10)
            return True
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired,
                OSError) as e:
            print(f"  [!] nsenter iptables failed: {' '.join(argv)} — {e}",
                  file=sys.stderr)
            return False

    def _drop_exists(self, ip, port):
        """Probe with -C whether FORWARD DROP already exists (idempotent; non-existence is not an error, no warning)."""
        try:
            r = subprocess.run(
                self._IPT_PREFIX + ["-C", "FORWARD", "-d", ip, "-p", "tcp",
                                    "--dport", str(port), "-j", "DROP"],
                capture_output=True, timeout=10)
            return r.returncode == 0
        except (subprocess.TimeoutExpired, OSError) as e:
            print(f"  [!] nsenter iptables -C probe failed: "
                  f"{ip}:{port} — {e}", file=sys.stderr)
            return False

    def _insert_drop(self, ip, port):
        return self._run(self._IPT_PREFIX +
                         ["-I", "FORWARD", "1", "-d", ip, "-p", "tcp",
                          "--dport", str(port), "-j", "DROP"])

    def _delete_drop(self, ip, port):
        return self._run(self._IPT_PREFIX +
                         ["-D", "FORWARD", "-d", ip, "-p", "tcp",
                          "--dport", str(port), "-j", "DROP"])

    def block(self, ip, port):
        if port <= 0:
            return False
        key = f"{ip}:{port}"
        if key in self.blocked:
            return False
        if not self._drop_exists(ip, port) and not self._insert_drop(ip, port):
            return False  # Actual block failed → do not falsely report as blocked (v0.6.4 H2)
        self.blocked[key] = time.time()
        print(f"  [NetBlock] nsenter DROP {ip}:{port}")
        self._persist()
        return True

    def unblock(self, ip, port):
        key = f"{ip}:{port}"
        if self._drop_exists(ip, port) and not self._delete_drop(ip, port):
            return False  # Deletion failed: keep snapshot for retry (v0.6.4 H2)
        self.blocked.pop(key, None)
        self._persist()
        return True

    def _persist(self):
        if not self._persist_path:
            return
        import json
        try:
            with open(self._persist_path, 'w') as f:
                json.dump({"version": 1, "blocks": self.blocked}, f)
        except OSError as e:
            print(f"  [!] NetBlock snapshot failed: {e}", file=sys.stderr)

    def load_persisted(self):
        if not self._persist_path or not os.path.exists(self._persist_path):
            return 0
        import json
        try:
            with open(self._persist_path, 'r') as f:
                data = json.load(f)
            blocks = data.get('blocks', {}) if isinstance(data, dict) else {}
            self.blocked = {k: float(v) for k, v in blocks.items()}
            print(f"  [NetBlock] Snapshot restored: {len(self.blocked)} rules "
                  f"({self._persist_path})")
            return len(self.blocked)
        except (OSError, ValueError, TypeError) as e:
            print(f"  [!] Failed to read NetBlock snapshot: {e}", file=sys.stderr)
            return 0

    def replay(self):
        count = self.load_persisted()
        ok = 0
        for key, ts in list(self.blocked.items()):
            try:
                ip, port = key.rsplit(':', 1)
                port = int(port)
                if port <= 0:
                    continue
                if not self._drop_exists(ip, port) and \
                        not self._insert_drop(ip, port):
                    print(f"  [!] NetBlock replay failed ({key}): "
                          f"iptables insert failed", file=sys.stderr)
                    continue
                ok += 1
                print(f"  [NetBlock] ⏪ Replayed DROP {ip}:{port} "
                      f"(snapshot {time.strftime('%m-%d %H:%M', time.localtime(ts))})")
            except Exception as e:
                print(f"  [!] NetBlock replay failed ({key}): {e}", file=sys.stderr)
        if count:
            print(f"  [NetBlock] Restart recovery: {ok}/{count} rules replayed")
        return ok

    def cleanup_expired(self):
        return 0

    def is_blocked(self, ip, port):
        return f"{ip}:{port}" in self.blocked

    def list_blocks(self):
        return [(k.rsplit(':', 1)[0], int(k.rsplit(':', 1)[1]), ts)
                for k, ts in self.blocked.items()]

    def list_iptables(self):
        return []

    def detach(self):
        pass


class _NoopNetBlocker:
    """K8s containerized fallback netblocker (v0.5.3): no-op when iptables is unavailable in container."""

    def block(self, ip, port):
        print(f"  [NetBlock] (no-op) No iptables in container, skipping DROP {ip}:{port}")
        return False

    def unblock(self, ip, port):
        return False

    def cleanup_expired(self):
        return 0

    def is_blocked(self, ip, port):
        return False

    def list_blocks(self):
        return []

    def list_iptables(self):
        return []

    def detach(self):
        pass


class ContainerEscapeMonitor:
    """Container escape detection and active defense system"""

    def __init__(self, rules_file="config/rules.yaml",
                 responses_file="config/responses.yaml",
                 verbose=False, runtime="auto"):
        self.verbose = verbose
        self._runtime_pref = runtime

        # Resolve paths relative to this script
        script_dir = Path(__file__).parent.resolve()
        ebpf_obj_file = str(script_dir / ".build" / "escape-detect.bpf.o")

        # 1. Load eBPF program (CO-RE, precompiled via make build)
        print("[1/8] Loading eBPF program (CO-RE)...")
        self.bpf = BpfRuntime(ebpf_obj_file)

        # 2. Load detection rules
        print("[2/8] Loading detection rules...")
        self.detector = EscapeDetector(rules_file)

        # 3. Load response strategies
        print("[3/8] Loading response strategies...")
        # v0.5.3: Do not initialize Docker responder before runtime detection
        # (missing docker.sock in container calls sys.exit); step 10 initializes by runtime branch
        self.responder = None
        # 4. Initialize attack matrix (Tier 2: behavior → CVE)
        print("[4/8] Initializing attack matrix...")
        self.matrix = AttackMatrix()
        from detector.attack_matrix import BEHAVIOR_MATRIX, COMBINATION_BOOSTS
        print(f"  [Matrix] {len(BEHAVIOR_MATRIX)} vectors, "
              f"{len(COMBINATION_BOOSTS)} combination rules")

        # 5. Initialize AI analyzer (Tier 3: async DeepSeek judge)
        print("[5/8] Initializing AI analyzer...")
        self.ai = AsyncAIAnalyzer(
            config_path=str(script_dir / "config" / "ai_config.yaml"),
            results_path=str(script_dir / "logs" / "ai_results.log"))
        self.ai.start()

        # 6. Detect container runtime (v0.5.1: Docker/K8s dual-track)
        print("[6/8] Detecting container runtime...")
        from core.identity import RuntimeDetector, K8sBackend
        self.runtime = getattr(self, '_runtime_pref', 'auto')
        self.docker_client = None
        try:
            self.backend = RuntimeDetector.detect(prefer=self.runtime)
            self.k8s_mode = isinstance(self.backend, K8sBackend)
            print(f"  [Runtime] backend={self.backend.__class__.__name__} "
                  f"k8s_mode={self.k8s_mode}")
        except Exception as e:
            print(f"[!] Runtime detection failed: {e}", file=sys.stderr)
            sys.exit(1)

        # 7. Initialize container identity + event log
        print("[7/8] Initializing container identity + event log...")
        self.identity = ContainerIdentity(self.bpf, self.backend)
        self.identity.start()
        self.logger = EventLogger(str(script_dir / "logs" / "events.log"))

        # 8. Initialize monitoring scope (include/exclude filters)
        print("[8/8] Initializing monitoring scope...")
        self.scope = ContainerScope(str(script_dir / "config" / "monitor.yaml"))

        # 9. Initialize response escalation + network blocker
        self.escalation = EscalationManager(
            str(script_dir / "config" / "blocklist.yaml"))

        # v0.3.9: netblock backend
        #   iptables — outbound blocking (FORWARD, default, reliable)
        #   xdp      — inbound blocking (NIC ingress, kernel-level)
        #   mixed    — both: XDP inbound + iptables outbound (recommended)
        # v0.5.2: Disable XDP in K8s mode (docker0 absent, and -s Pod IP semantics mismatch) → force iptables
        # v0.5.4: K8s containerized mode uses nsenter into host netns for host iptables (real blocking)
        backend = self._get_netblock_backend()
        if self.k8s_mode:
            backend = 'iptables'
        self.netblock_backend = backend
        # v0.6.3 (ADR-050): Persist block rule snapshots to logs/ (mounted dir,
        # persists across container recreation) — replay() restores iptables FORWARD DROP on startup
        netblock_persist = str(script_dir / "logs" / "netblock_rules.json")
        if self.k8s_mode and shutil.which('nsenter'):
            self.netblocker = _NsenterNetBlocker(persist_path=netblock_persist)
            print("  [NetBlock] K8s containerized — nsenter host iptables (real blocking)")
        elif backend == 'mixed':
            xdp = XDPNetBlocker(iface=self._get_xdp_iface())
            self.netblocker = CompositeNetBlocker(
                xdp, NetBlocker(persist_path=netblock_persist))
        elif backend == 'xdp':
            self.netblocker = XDPNetBlocker(iface=self._get_xdp_iface())
            if not self.netblocker.enabled:
                print("  [NetBlock] XDP load failed, falling back to iptables")
                self.netblocker = NetBlocker(persist_path=netblock_persist)
        else:
            self.netblocker = NetBlocker(persist_path=netblock_persist)
        self.netblocker.replay()

        # 10. Initialize decision executor (human verdicts → runtime actions)
        if self.k8s_mode:
            # v0.5.2: K8s responder + executor (detection → response closed loop)
            print("  [Executor] K8s mode response engine starting (v0.5.2)")
            from responder.k8s_responder import K8sResponseEngine
            from core.k8s_decision_executor import K8sDecisionExecutor
            self.responder = K8sResponseEngine(responses_file)
            self.executor = K8sDecisionExecutor(
                str(script_dir / "logs" / "decisions.log"))
            self.executor.start()
            # v0.6.3 (ADR-050): NetworkPolicy orphan sweep (30s interval) —
            # prevents leftover deny-all policies when isolated containers are destroyed
            self.responder.start_netpol_sweep(interval=30)
        else:
            self.responder = ResponseEngine(responses_file)
            self.executor = DecisionExecutor(
                str(script_dir / "logs" / "decisions.log"),
                self.docker_client)
            self.executor.start()

        # 11. Start rules hot-reload watcher (v0.3.3)
        self._rules_path = Path(rules_file)
        self._rules_mtime = self._rules_path.stat().st_mtime \
            if self._rules_path.exists() else 0
        self._rules_watcher = threading.Thread(
            target=self._rules_watch_loop, daemon=True)
        self._rules_watcher.start()

        # 12. Start AI config hot-reload watcher (v0.3.6)
        self._ai_cfg_path = script_dir / "config" / "ai_config.yaml"
        self._ai_cfg_mtime = self._ai_cfg_path.stat().st_mtime \
            if self._ai_cfg_path.exists() else 0
        self._ai_cfg_watcher = threading.Thread(
            target=self._ai_cfg_watch_loop, daemon=True)
        self._ai_cfg_watcher.start()

        # 13. Initialize BehaviorLogger (v0.3.12)
        _bl_cfg = self._get_behavior_log_config()
        self.behavior_logger = BehaviorLogger(
            log_path=str(script_dir / "logs" / "behaviors.log"),
            enabled=_bl_cfg['enabled'],
            retain_days=_bl_cfg['retain_days'],
            integrity_mode=_bl_cfg['integrity_mode'],
            key_path=_bl_cfg['key_path'])
        print(f"  [Behavior] enabled: {self.behavior_logger.enabled}"
              f" | integrity: {_bl_cfg['integrity_mode']}"
              f" | retain: {_bl_cfg['retain_days']} days")

        print("\n========================================")
        print("  eBPF Container Guard v0.6.0")
        print("  6 probes | 12 rules | 3-tier detection")
        print("  Press Ctrl+C to stop")
        print("========================================\n")

    # ================================================================
    # Event processing pipeline
    # ================================================================

    def _self_container_ids(self) -> set:
        """Identify guard's own container IDs for self-exemption (prevent self-trigger/self-response).

        Two runtime modes:
        - K8s (k8s_mode): BPF map value stores ns/pod (display), cold-start window resolve
          may fall back to short ID — match both forms.
        - Docker standalone (v0.6.1): multi-signal self short-ID detection —
          1) /proc/self/mountinfo: /var/lib/docker/overlay2/<64hex>
             (works for docker v1/v2/rootless)
          2) /proc/self/cgroup: v1 "/docker/<64hex>" | v2 "docker-<64hex>.scope"
          3) HOSTNAME == 12-hex short ID (standard docker run)
          All signals missing → empty set (fallback: user can exclude own container in monitor.yaml,
          see README image section).
        """
        if getattr(self, '_self_ids', None) is not None:
            return self._self_ids
        ids = set()
        if not self.k8s_mode:
            try:
                with open('/proc/self/mountinfo') as f:
                    for line in f:
                        # overlay2/<id> (image layer) or containers/<id>/ (bind files
                        # resolv.conf/hosts — standard docker behavior, v1/v2/rootless)
                        m = re.search(
                            r'/var/lib/docker/(?:overlay2|containers)/'
                            r'([0-9a-f]{64})', line)
                        if m:
                            ids.add(m.group(1)[:12])
                            break
            except OSError:
                pass
            try:
                with open('/proc/self/cgroup') as f:
                    for line in f:
                        m = re.search(r'/docker/([0-9a-f]{64})', line)
                        if not m:
                            m = re.search(
                                r'docker-([0-9a-f]{64})\.scope', line)
                        if m:
                            ids.add(m.group(1)[:12])
            except OSError:
                pass
            hostname = os.environ.get('HOSTNAME', '')
            if re.fullmatch(r'[0-9a-f]{12}', hostname):
                ids.add(hostname)
            self._self_ids = ids
            return ids
        ns = 'kube-system'
        try:
            with open('/var/run/secrets/kubernetes.io/serviceaccount/namespace',
                      'r') as f:
                ns = f.read().strip()
        except OSError:
            pass
        # Under hostNetwork, HOSTNAME env is the node name — prefer downward API POD_NAME
        pod = os.environ.get('POD_NAME') or os.environ.get('HOSTNAME', '')
        if pod:
            ids.add(f"{ns}/{pod}")
        try:
            with open('/proc/self/cgroup') as f:
                for line in f:
                    if 'cri-containerd-' in line and '.scope' in line:
                        ids.add(line.split('cri-containerd-', 1)[1]
                                .split('.scope', 1)[0])
        except OSError:
            pass
        self._self_ids = ids
        return ids

    def handle_event(self, cpu, data, size):
        """Ring buffer callback: parse -> detect -> respond"""
        try:
            event = self.bpf['events'].event(data)

            # Map numeric event type to string
            event_type_map = {1: 'mount', 2: 'ptrace', 3: 'openat',
                              4: 'execve', 5: 'connect', 6: 'capset'}

            # Resolve container identity (3-tier fallback)
            raw_cid = event.container_id.decode(
                'utf-8', errors='replace').rstrip('\x00')
            raw_cid = self.identity.resolve(
                event.pid, event.cgroup_id, raw_cid)

            # v0.5.5: Short-lived process resolve fallback to host — reverse-lookup container
            # by cgroup_id (atomic event value), independent of process liveness (e.g. mount/cat/echo)
            if raw_cid == 'host':
                raw_cid = self.identity.resolve_by_cgroup(event.cgroup_id)

            # v0.5.5: Exempt guard's own container — do not detect or respond (prevent self-triggering)
            if raw_cid in self._self_container_ids():
                return

            # Apply monitoring scope filter (include/exclude)
            if not self.scope.should_monitor(raw_cid,
                                             self.identity.get_name(raw_cid)):
                return  # container excluded from monitoring scope

            # Build event dict for rule engine
            event_dict = {
                'event_type': event_type_map.get(event.event_type, 'unknown'),
                'pid': event.pid,
                'uid': event.uid,
                'comm': event.comm.decode('utf-8', errors='replace').strip('\x00'),
                'container_id': raw_cid,
                'timestamp': time.time()
            }

            # Add event-type-specific fields
            if event.event_type == 1:  # MOUNT
                event_dict['fstype'] = event.fstype.decode(
                    'utf-8', errors='replace').rstrip('\x00')
                event_dict['target_path'] = event.target_path.decode(
                    'utf-8', errors='replace').rstrip('\x00')
            elif event.event_type == 2:  # PTRACE
                event_dict['target_pid'] = event.target_pid
                request_val = event.request_raw
                mapped_req = PTRACE_MAP.get(
                    request_val,
                    PTRACE_MAP.get(request_val & 0xFFFFFFFF)
                )
                event_dict['request'] = (
                    mapped_req if mapped_req
                    else f"UNKNOWN(0x{request_val:x})"
                )
            elif event.event_type == 3:  # OPENAT
                event_dict['target_path'] = event.target_path.decode(
                    'utf-8', errors='replace').rstrip('\x00')
            elif event.event_type == 4:  # EXECVE
                event_dict['target_path'] = event.target_path.decode(
                    'utf-8', errors='replace').rstrip('\x00')
            elif event.event_type == 5:  # CONNECT
                event_dict['daddr'] = event.daddr
                event_dict['dport'] = event.dport
            elif event.event_type == 6:  # CAPSET (v0.4.2)
                event_dict['cap_effective'] = event.cap_effective
                event_dict['cap_permitted'] = event.cap_permitted

            # === Behavior Log (v0.3.12): ALL syscall events recorded ===
            self.behavior_logger.write(event_dict)

            # === Tier 1: Rule Engine ===
            matched_rules = self.detector.check_event(event_dict)
            # v0.6.3 (ADR-050): Host processes only go to behavior log —
            # rule evaluation only keeps ptrace_host_init (host ptrace attacking container is a real
            # vector, existing v0.5.x decision); all other host events are excluded from evaluation/alerts
            # (dev-host noise: k3s-server/agent/iptables, etc.).
            if raw_cid == 'host':
                matched_rules = [r for r in matched_rules
                                 if r.get('attack_vector') == 'ptrace_host_init']
            if matched_rules:
                for rule in matched_rules:
                    attack_vector = rule.get('attack_vector', '')

                    alert = self.detector.generate_alert(rule, event_dict)

                    # === Tier 2: Attack Matrix ===
                    attack_vector = rule.get('attack_vector', 'unknown')
                    if attack_vector != 'unknown':
                        matrix_result = self.matrix.analyze(
                            attack_vector, raw_cid)
                        alert['attack_vector'] = attack_vector
                        alert['cve_refs'] = rule.get('cve_refs', [])
                        alert['matrix_confidence'] = matrix_result.final_confidence
                        alert['suggested_action'] = matrix_result.suggested_action

                        # Print enriched alert
                        self._print_alert_v2(alert, matrix_result)

                        # === Tier 3: AI Judge (async, v0.3.2) ===
                        # Log event + matrix-driven response first (non-blocking); AI result is
                        # asynchronously backfilled to ai_results.log for panel display (AI is advisor, not decider)
                        ai_result = None
                        event_ts = datetime.now().strftime(
                            '%Y-%m-%dT%H:%M:%S.%f')[:-3]
                        if matrix_result.escalate_to_ai:
                            context = self.matrix.get_context_events(raw_cid)
                            self.ai.submit(
                                alert, context,
                                matrix_result.final_confidence,
                                event_ts)
                        action = matrix_result.suggested_action

                        # === v0.2.5: Escalation + Network Blocking ===
                        container_image = self.identity.get_image(raw_cid)

                        # Blocked image → immediate critical alert, queue kill
                        if self.escalation.is_image_blocked(container_image):
                            print(f"\n🚫 [BLOCKLIST] Image is blocked: "
                                  f"{container_image} (container {raw_cid})")
                            alert['event']['container_id'] = raw_cid
                            status = self.responder.handle_alert(
                                alert, forced_action='kill_container',
                                ai_confidence=100)
                            self.logger.write(alert, matrix_result,
                                              ai_result, 'block_image',
                                              action_status=status)
                            continue

                        # Escalation: repeated attacks from same image
                        esc_action = self.escalation.decide(container_image)
                        if esc_action in ('kill_container', 'block_image'):
                            print(f"\n⏫ [ESCALATION] Image {container_image} "
                                  f"repeated attacks → {esc_action}")
                            alert['escalation'] = esc_action
                            forced = esc_action
                            # v0.3.2: AI is async; irreversible action confidence reference
                            # uses matrix confidence (AI result backfilled later, non-blocking)
                            conf = matrix_result.final_confidence
                        else:
                            forced = None
                            conf = None

                        # Network attack → block malicious traffic (reversible)
                        netblocked = False
                        if attack_vector == 'reverse_shell' and \
                                event_dict.get('daddr'):
                            ip = ip_int_to_str(event_dict['daddr'])
                            port = htons(event_dict.get('dport', 0))
                            if self.netblocker.block(ip, port):
                                netblocked = True
                                print(f"🚫 [NETBLOCK] DROP {ip}:{port} "
                                      f"(C2/reverse shell blocked, business traffic preserved)")

                        # === Response (graded automation) ===
                        alert['severity'] = alert.get('severity', 'LOW')
                        status = self.responder.handle_alert(
                            alert, forced_action=forced, ai_confidence=conf)

                        # === Event Log ===
                        # v0.5.5: Prefer actual executed action (written back by responder); matrix suggestion as fallback
                        self.logger.write(alert, matrix_result,
                                          ai_result,
                                          alert.get('executed_action', action),
                                          action_status=status,
                                          netblocked=netblocked,
                                          event_ts=event_ts)
                    else:
                        # No attack vector → basic alert only
                        print_alert(alert)
                        status = self.responder.handle_alert(alert)
                        self.logger.write(alert, action_status=status)
            else:
                # Normal event — green output (verbose mode)
                if self.verbose:
                    self._print_verbose(event_dict)

        except Exception as e:
            print(f"[ERROR] Event processing failed: {e}", file=sys.stderr)
            import traceback
            traceback.print_exc(file=sys.stderr)

    # ================================================================
    # Enriched alert printing
    # ================================================================

    def _print_alert_v2(self, alert, matrix_result):
        """Print alert with attack matrix enrichment."""
        RED = '\033[91m'; RESET = '\033[0m'; BG_RED = '\033[101m'
        YELLOW = '\033[93m'; CYAN = '\033[96m'; WHITE = '\033[97m'

        sev = alert.get('severity', 'HIGH')
        color = BG_RED if sev == 'CRITICAL' else RED

        print(f"\n{color}🚨 Security Alert - {sev} {RESET}")
        print(f"{RED}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━{RESET}")
        print(f"{RED}Rule: {alert['rule_name']}{RESET}")
        print(f"{RED}Attack Vector: {alert.get('attack_vector', 'unknown')}{RESET}")
        evt = alert.get('event', {})
        print(f"{RED}Container: {evt.get('container_id', 'unknown')}{RESET}")
        print(f"{RED}Process: {evt.get('pid')} ({evt.get('comm')}){RESET}")

        if 'fstype' in evt:
            print(f"{RED}Filesystem: {evt['fstype']} → {evt.get('target_path', '')}{RESET}")
        if 'target_pid' in evt:
            print(f"{RED}Ptrace: {evt.get('request', '?')} → Target PID:{evt['target_pid']}{RESET}")
        if evt.get('event_type') in ('execve', 'openat') and 'target_path' in evt:
            print(f"{RED}Path: {evt['target_path']}{RESET}")
        if 'daddr' in evt:
            from socket import htons
            ip = evt['daddr']
            port = htons(evt['dport'])
            print(f"{RED}Connection: {(ip>>24)&0xFF}.{(ip>>16)&0xFF}.{(ip>>8)&0xFF}.{ip&0xFF}:{port}{RESET}")

        # Matrix enrichment
        print(f"{YELLOW}━━━ Behavior Matrix Analysis ━━━{RESET}")
        if matrix_result.boosted:
            print(f"{YELLOW}🔗 Combination hit: {matrix_result.combination_narrative}{RESET}")
        print(f"{YELLOW}Related CVEs: {', '.join(alert.get('cve_refs', [])) or 'none'}{RESET}")
        print(f"{YELLOW}Techniques: {', '.join(matrix_result.techniques)}{RESET}")
        conf = matrix_result.final_confidence
        conf_color = BG_RED if conf > 85 else (RED if conf > 60 else CYAN)
        print(f"{YELLOW}Confidence: {conf_color}{conf}%{RESET} "
              f"{'🔴 Auto-Response' if conf > 85 else '🟡 AI Analysis' if conf >= 60 else '🔵 Log Only'}")
        print(f"{color}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━{RESET}\n")

    def _print_ai_report(self, ai_result):
        """Print the AI analysis report."""
        CYAN = '\033[96m'; RESET = '\033[0m'; GREEN = '\033[92m'
        print(f"{CYAN}🤖 AI Analysis Report:{RESET}")
        print(f"{CYAN}   Verdict: {'✅ Attack' if ai_result.is_attack else '⚠️ False Positive'}{RESET}")
        print(f"{CYAN}   Technique: {ai_result.technique}{RESET}")
        print(f"{CYAN}   Confidence: {ai_result.confidence}%{RESET}")
        print(f"{CYAN}   Analysis: {ai_result.report}{RESET}")
        print(f"{CYAN}   Suggestion: {ai_result.suggested_action}{RESET}")
        if ai_result.suggested_rule:
            print(f"{GREEN}   🔧 AI suggested new rule: {ai_result.suggested_rule.get('name', '')}{RESET}")
        print()

    def _print_verbose(self, event_dict):
        """Print normal event in verbose mode."""
        etype = event_dict['event_type']
        pid = event_dict['pid']
        comm = event_dict['comm']
        cid = event_dict['container_id']
        if etype == 'execve':
            print(f"\033[92m[INFO] execve - PID:{pid} Comm:{comm} "
                  f"CID:{cid} Path:{event_dict.get('target_path', '')}\033[0m")
        elif etype == 'connect':
            print(f"\033[92m[INFO] connect - PID:{pid} Comm:{comm} "
                  f"CID:{cid}\033[0m")
        elif etype == 'ptrace':
            print(f"\033[92m[INFO] ptrace - PID:{pid} Comm:{comm} "
                  f"CID:{cid} Req:{event_dict.get('request', '')} "
                  f"Target:{event_dict.get('target_pid', '')}\033[0m")
        elif etype == 'mount':
            print(f"\033[92m[INFO] mount - PID:{pid} Comm:{comm} "
                  f"CID:{cid} FS:{event_dict.get('fstype', '')} "
                  f"Path:{event_dict.get('target_path', '')}\033[0m")
        # openat is filtered in kernel space; if it reaches here, print it

    # ================================================================
    # Netblock backend config (v0.3.9)
    # ================================================================

    def _get_netblock_backend(self) -> str:
        """Read netblock_backend from monitor.yaml: 'iptables' | 'xdp'."""
        try:
            import yaml
            with open(Path(__file__).parent / "config" / "monitor.yaml",
                      'r') as f:
                cfg = yaml.safe_load(f) or {}
            backend = cfg.get('netblock_backend', 'mixed')
            print(f"  [NetBlock] backend: {backend}")
            return backend if backend in ('iptables', 'xdp', 'mixed') \
                else 'iptables'
        except Exception:
            return 'iptables'

    def _get_behavior_log_enabled(self) -> bool:
        """Read behavior_log toggle from monitor.yaml (v0.3.12)."""
        return self._get_behavior_log_config()['enabled']

    def _get_behavior_log_config(self) -> dict:
        """Behavior log config (v2 forensics): toggle / retention / integrity mode.

        monitor.yaml keys:
            behavior_log: true
            behavior_log_integrity: hash | hmac   (hmac requires behavior_log_hmac_key)
            behavior_log_hmac_key: /etc/ebpf-guard/chain.key
            behavior_log_retain_days: 7           (standard retention)
            behavior_log_retain_days_forensic: 90 (forensic mode retention)

        Forensic mode = automatically enables extended retention when integrity=hmac;
        can also be explicitly overridden via behavior_log_retain_days.
        """
        try:
            import yaml
            with open(Path(__file__).parent / "config" / "monitor.yaml",
                      'r') as f:
                cfg = yaml.safe_load(f) or {}
        except Exception:
            cfg = {}
        mode = (cfg.get('behavior_log_integrity') or 'hash').lower()
        retain = cfg.get('behavior_log_retain_days', 7)
        if mode == 'hmac':
            retain = cfg.get('behavior_log_retain_days_forensic', retain)
        return {
            'enabled': cfg.get('behavior_log', True),
            'retain_days': int(retain),
            'integrity_mode': mode,
            'key_path': cfg.get('behavior_log_hmac_key'),
        }

    def _get_xdp_iface(self) -> str:
        """XDP attach interface — docker0 (container traffic) or eth0."""
        import subprocess
        try:
            out = subprocess.run(
                ["ip", "link", "show", "docker0"],
                capture_output=True, text=True, timeout=5)
            if out.returncode == 0:
                return "docker0"
        except Exception:
            pass
        return "eth0"

    # ================================================================
    # AI config hot-reload (v0.3.6)
    # ================================================================

    def _ai_cfg_watch_loop(self):
        """Watch ai_config.yaml mtime — dashboard settings take effect
        without restarting guard."""
        while True:
            time.sleep(3)
            try:
                if self._ai_cfg_path.exists():
                    mtime = self._ai_cfg_path.stat().st_mtime
                    if mtime != self._ai_cfg_mtime:
                        print("[AI] ⚡ AI configuration change detected, hot-reloading...")
                        self.ai.reload()
                        self._ai_cfg_mtime = mtime
            except Exception as e:
                print(f"  [!] AI config watcher error: {e}", file=sys.stderr)

    # ================================================================
    # Rules hot-reload (v0.3.3)
    # ================================================================

    def _rules_watch_loop(self):
        """Watch rules.yaml mtime — reload rules without restarting."""
        while True:
            time.sleep(3)
            try:
                if self._rules_path.exists():
                    mtime = self._rules_path.stat().st_mtime
                    if mtime != self._rules_mtime:
                        print("[Detector] ⚡ Rules file change detected, hot-reloading...")
                        self.detector.reload()
                        self._rules_mtime = mtime
            except Exception as e:
                print(f"  [!] Rules watcher error: {e}", file=sys.stderr)

    # ================================================================
    # Main loop
    # ================================================================

    def _shutdown(self):
        """Clean shutdown (v0.4.3 systemd): idempotently clean up all resources"""
        if getattr(self, '_shutdown_done', False):
            return
        self._shutdown_done = True
        try:
            self.identity.stop()
            self.executor.stop()
            self.ai.stop()
        except Exception:
            pass
        # XDP pin does not auto-detach on process exit (bpftool prog load + net attach pinned),
        # must be explicitly cleaned up; iptables blocks have no self-healing caller (cleanup_expired), so unblock on stop
        try:
            if hasattr(self.netblocker, 'detach'):
                self.netblocker.detach()
            for ip, port in self.netblocker.list_blocks():
                self.netblocker.unblock(ip, port)
        except Exception:
            pass
        try:
            self.bpf.close()
        except Exception:
            pass
        # v0.4.4: flush behavior log buffer (prevent losing last 2s of events on exit)
        try:
            self.behavior_logger.flush()
        except Exception:
            pass

    def run(self):
        """Start monitoring loop"""
        self.bpf['events'].open_ring_buffer(self.handle_event)

        try:
            while True:
                self.bpf.ring_buffer_poll()
                # v0.5.5: Shorter sleep — reduces ring accumulation window under bursts from ~200ms to ~70ms,
                # reducing bpf_ringbuf reserve failures and dropped events (privileged_exec chain used to drop)
                time.sleep(0.02)
        except KeyboardInterrupt:
            print("\n[i] Shutting down...")
            self._shutdown()
            print("👋 eBPF Container Guard stopped.")


# ================================================================
# CLI entry point
# ================================================================

def main():
    parser = argparse.ArgumentParser(
        description='🛡️  eBPF Container Guard - '
                    'Real-time container escape detection and response'
    )
    parser.add_argument(
        '--rules',
        default='config/rules.yaml',
        help='Path to detection rules YAML (default: config/rules.yaml)'
    )
    parser.add_argument(
        '--responses',
        default='config/responses.yaml',
        help='Path to response strategies YAML (default: config/responses.yaml)'
    )
    parser.add_argument(
        '--verbose', '-v',
        action='store_true',
        help='Enable verbose logging (print all normal events)'
    )
    parser.add_argument(
        '--runtime',
        default='auto',
        choices=['auto', 'docker', 'k8s'],
        help='Container runtime backend: auto|docker|k8s (v0.5.1, default auto)'
    )

    args = parser.parse_args()

    # Resolve config paths relative to project root
    script_dir = Path(__file__).parent.resolve()
    rules_path = script_dir / args.rules
    responses_path = script_dir / args.responses

    if not rules_path.exists():
        print(f"❌ Error: Rules file not found: {rules_path}")
        sys.exit(1)

    if not responses_path.exists():
        print(f"❌ Error: Responses file not found: {responses_path}")
        sys.exit(1)

    # v0.5.0: Single-instance lock — prevent dual startup (unified mutual exclusion across run.sh/systemd/DaemonSet)
    # Exit 0 on lock failure (avoid systemd Restart=on-failure infinite loop);
    # lock file held while running, automatically released on exit (flock semantics).
    import fcntl
    lock_path = Path("/var/run/ebpf-guard.pid")
    lock_fd = open(lock_path, 'w')
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        print(f"❌ Another instance is already running ({lock_path} is locked) — refusing to start")
        sys.exit(0)
    lock_fd.write(f"{os.getpid()}\n")
    lock_fd.flush()

    # Start monitor
    monitor = ContainerEscapeMonitor(
        rules_file=str(rules_path),
        responses_file=str(responses_path),
        verbose=args.verbose,
        runtime=args.runtime,
    )

    # v0.4.3 systemd: SIGTERM → reuse KeyboardInterrupt cleanup path
    # (systemd stop sends SIGTERM by default; raise_signal reuses existing except branch)
    import signal
    signal.signal(signal.SIGTERM,
                  lambda sig, frm: signal.raise_signal(signal.SIGINT))

    monitor.run()


if __name__ == '__main__':
    main()
