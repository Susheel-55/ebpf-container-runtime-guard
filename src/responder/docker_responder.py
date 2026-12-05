#!/usr/bin/env python3
"""
Active defense response engine - based on Docker SDK
"""
import docker
import yaml
import sys
import os
import signal
import time
import json
from datetime import datetime


class ResponseEngine:
    """Active defense response engine"""
    
    def __init__(self, responses_file='responses.yaml'):
        # Load response policy configuration
        with open(responses_file, 'r') as f:
            self.config = yaml.safe_load(f).get('responses', [])
        
        # Build threat_level -> action mapping table
        self.policy = {}
        for rule in self.config:
            self.policy[rule['threat_level']] = rule['action']
        
        # Initialize Docker client
        try:
            self.docker_client = docker.from_env()
            print(f"[ResponseEngine] Loaded {len(self.policy)} response policies")
        except docker.errors.DockerException as e:
            print(f"[!] Docker connection failed: {e}", file=sys.stderr)
            sys.exit(1)
        
        # Cooldown mechanism (prevents duplicate responses)
        self.cooldown = {}  # container_id -> last_response_time
        self.cooldown_period = 600  # 10-minute cooldown
    
    def _resolve_container_id(self, container_id, pid):
        """When PID map misses, reverse-lookup container ID via /proc/<pid>/cgroup"""
        if container_id not in ['', 'host', 'unknown']:
            return container_id

        cgroup_path = f"/proc/{pid}/cgroup"
        try:
            with open(cgroup_path, 'r') as f:
                for line in f:
                    # Docker container cgroup path format:
                    # 0::/system.slice/docker-<64-char-id>.scope/...
                    if 'docker-' in line and '.scope' in line:
                        start = line.index('docker-') + 7
                        end = line.index('.scope', start)
                        full_id = line[start:end]
                        return full_id[:12]  # Return short ID
        except (FileNotFoundError, PermissionError):
            pass
        return container_id  # Unable to resolve, return original value

    # Actions that require human approval — never auto-executed
    IRREVERSIBLE_ACTIONS = ('kill_container', 'block_image')

    def handle_alert(self, alert, forced_action=None, ai_confidence=None):
        """Handle an alert event and execute automated response.

        Graded automation (decision record #14):
        - Reversible actions (pause/isolate) -> auto-execute
        - Irreversible actions (kill/block) -> queued for human review,
          unless forced_action explicitly overrides with AI confidence >= 85

        Args:
            alert: Alert dict (severity, event, ...).
            forced_action: AI-suggested action to execute instead of policy.
            ai_confidence: AI confidence score (for kill guardrail).

        Returns:
            str: 'executed' / 'skipped_host' / 'skipped_cooldown' /
                 'queued_human' / 'error'
        """
        severity = alert.get('severity', 'LOW').lower()
        container_id = alert['event'].get('container_id', '')
        event_pid = alert['event'].get('pid', 0)

        # Attempt reverse-lookup of container ID via cgroup (handles stale PID map edge cases)
        container_id = self._resolve_container_id(container_id, event_pid)

        # Skip host processes
        if container_id in ['', 'host', 'unknown']:
            print(f"[INFO] Skipping host event (PID={event_pid}), no response executed")
            return 'skipped_host'

        # Determine response action: forced_action takes priority (AI suggestion), else look up by severity
        if forced_action and forced_action != 'log_only':
            action = forced_action
        else:
            action = self.policy.get(severity, 'log_only')
        # v0.5.5: write back actual executed action (events.log previously recorded matrix suggestion, misleading debugging)
        alert['executed_action'] = action

        # Decision record #14: irreversible actions always go to human queue (even at 95% AI confidence)
        # Reversible actions (pause/isolate/netblock) auto-execute to close the time gap;
        # kill/blocklist are final dispositions and must be confirmed by a human button click
        if action in self.IRREVERSIBLE_ACTIONS:
            print(f"\n⏳ [QUEUE] {action} requires human confirmation "
                  f"(AI confidence={ai_confidence or 'N/A'})")
            print(f"  Queued for pending verdict, awaiting dashboard confirmation")
            return 'queued_human'

        # Check cooldown
        now = time.time()
        if container_id in self.cooldown:
            last_time = self.cooldown[container_id]
            if now - last_time < self.cooldown_period:
                remaining = int(self.cooldown_period - (now - last_time))
                print(f"[SKIP] Container {container_id[:12]} in cooldown ({remaining}s remaining)")
                return 'skipped_cooldown'

        print(f"\n🛡️  [RESPONSE] Triggering auto-defense: {severity.upper()} -> {action}")

        # Execute response action
        try:
            success = True
            if action == 'pause_container':
                self.pause_container(container_id)
            elif action == 'isolate_network':
                success = self.isolate_network(container_id)
            elif action == 'kill_process':
                self.kill_process(container_id, alert['event']['pid'])
            elif action == 'kill_container':
                self.kill_container(container_id)
            elif action == 'log_only':
                self.log_only(alert)

            # Record cooldown time
            self.cooldown[container_id] = now
            return 'executed' if success else 'error'

        except Exception as e:
            print(f"[ERROR] Response execution failed: {e}", file=sys.stderr)
            return 'error'
    
    def pause_container(self, container_id):
        """Freeze container (recommended for CRITICAL severity, preserves forensics scene)"""
        try:
            container = self.docker_client.containers.get(container_id)
            container.pause()
            print(f"✅ Container {container_id[:12]} PAUSED - frozen, awaiting human forensics")
            
            # Write audit log
            self._audit_log(container_id, "PAUSE", "Container frozen for forensics")
        except docker.errors.APIError as e:
            print(f"❌ Failed to pause container: {e}")
    
    def isolate_network(self, container_id):
        """Network isolation (blocks C2 callback or lateral movement)

        Note: docker-py 7.x removed Container.disconnect() — use
        Network.disconnect(container) instead.
        """
        try:
            container = self.docker_client.containers.get(container_id)
            networks = container.attrs['NetworkSettings']['Networks']
            disconnected = []
            failed = []

            for network_name in list(networks.keys()):
                if network_name == 'none':
                    continue
                try:
                    network = self.docker_client.networks.get(network_name)
                    network.disconnect(container)
                    disconnected.append(network_name)
                    print(f"✅ Container {container_id[:12]} DISCONNECTED from {network_name}")
                except docker.errors.APIError as e:
                    failed.append(f"{network_name}: {e}")

            if disconnected:
                self._audit_log(container_id, "ISOLATE", f"Disconnected: {disconnected}")
            if failed:
                print(f"⚠️  Partial network disconnect failed: {'; '.join(failed)}")
                return False  # Partial failure -> report error
            return True
        except docker.errors.APIError as e:
            print(f"❌ Network isolation failed: {e}")
            return False
    
    def kill_process(self, container_id, pid):
        """Terminate suspicious process (medium threat level)

        Note: the pid captured by eBPF is the host PID.
        Since this system runs on the host, call os.kill() directly to send signals,
        avoiding the issue where docker exec cannot find the process in the container PID namespace.
        """
        try:
            # Try graceful termination (SIGTERM) first, then force SIGKILL
            os.kill(pid, signal.SIGTERM)
            time.sleep(0.5)
            try:
                os.kill(pid, 0)  # Check if process is still alive
                os.kill(pid, signal.SIGKILL)  # Still alive, force kill
                print(f"🔥 Process {pid} FORCE KILLED (SIGKILL)")
            except ProcessLookupError:
                print(f"✅ Process {pid} TERMINATED (SIGTERM)")

            self._audit_log(container_id, "KILL_PROCESS", f"Process {pid} terminated")
        except ProcessLookupError:
            print(f"⚠️  Process {pid} does not exist or has exited")
        except PermissionError as e:
            print(f"❌ Insufficient permissions to terminate process {pid}: {e}")
    
    def kill_container(self, container_id):
        """Kill the entire container (highest threat level)"""
        try:
            container = self.docker_client.containers.get(container_id)
            container.kill()
            print(f"🔥 Container {container_id[:12]} KILLED - container terminated")
            
            # Write audit log
            self._audit_log(container_id, "KILL_CONTAINER", "Container killed")
        except docker.errors.APIError as e:
            print(f"❌ Failed to kill container: {e}")
    
    def log_only(self, alert):
        """Write audit log only"""
        log_entry = {
            'timestamp': datetime.now().isoformat(),
            'severity': alert['severity'],
            'rule': alert['rule_name'],
            'description': alert['description'],
            'container': alert['event'].get('container_id', 'unknown'),
            'process': alert['event'].get('comm', 'unknown'),
            'pid': alert['event'].get('pid', 'unknown')
        }
        
        # Append to audit log file
        with open('audit.log', 'a') as f:
            f.write(json.dumps(log_entry) + '\n')
        
        print(f"📝 AUDIT LOG written to audit.log")
    
    def _audit_log(self, container_id, action, details):
        """Write structured audit log"""
        log_entry = {
            'timestamp': datetime.now().isoformat(),
            'container_id': container_id,
            'action': action,
            'details': details
        }
        
        with open('response_audit.log', 'a') as f:
            f.write(json.dumps(log_entry) + '\n')


def print_response_banner(severity, action):
    """Print response banner (visual effect)"""
    colors = {
        'critical': '\033[101m',  # Red background
        'high': '\033[91m',       # Red foreground
        'medium': '\033[93m',     # Yellow
        'low': '\033[94m'         # Blue
    }
    RESET = '\033[0m'
    color = colors.get(severity.lower(), RESET)
    
    print(f"\n{color}{'═' * 60}")
    print(f"🛡️  Auto-defense activated: {severity.upper()} -> {action}")
    print(f"{'═' * 60}{RESET}\n")
