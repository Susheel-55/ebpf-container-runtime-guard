"""
eBPF Container Guard — FastAPI server common utilities (v0.5.6)

Reusable data loading / actions for the API layer.
Migrated from dashboard/common.py:
  - paths unified to logs/ (matches main.py — fixes the events.log
    split that made the old Streamlit panel read nothing)
  - streamlit stripped (st.cache_data / st.error removed)
"""

import json
import sys
import time
from pathlib import Path

import pandas as pd

# ================================================================
# Paths (unified to logs/ — main.py writes here since v0.5.2)
# Can be overridden by GUARD_LOGS_DIR: in k8s DaemonSet deployments, logs live in /var/lib/ebpf-guard
# ================================================================
import os as _os
SCRIPT_DIR = Path(__file__).parent.parent.resolve()
LOGS_DIR = Path(_os.environ.get(
    "GUARD_LOGS_DIR", str(SCRIPT_DIR / "logs")))
EVENTS_LOG = LOGS_DIR / "events.log"
DECISIONS_LOG = LOGS_DIR / "decisions.log"
AI_RESULTS_LOG = LOGS_DIR / "ai_results.log"
BEHAVIORS_LOG = LOGS_DIR / "behaviors.log"

RULES_PATH = SCRIPT_DIR / "config" / "rules.yaml"
RULES_AUDIT_LOG = SCRIPT_DIR / "rules_audit.log"
AI_CONFIG_PATH = SCRIPT_DIR / "config" / "ai_config.yaml"
AUTH_AUDIT_LOG = SCRIPT_DIR / "auth_audit.log"

REFRESH_SECONDS = 3

# ================================================================
# Data loading (no cache — file volumes are small; frontend polls)
# ================================================================


def _read_jsonl(path, tail_lines: int = None) -> pd.DataFrame:
    """Read JSONL into DataFrame. tail_lines: only parse the last N lines (for large-file performance).

    path can be a str (glob for rotated files) or Path.
    """
    if isinstance(path, str):
        path = Path(path)
    if not path.exists():
        return pd.DataFrame()
    rows = []
    try:
        if tail_lines:
            # Tail window: deque keeps only the last N lines to avoid full parsing
            from collections import deque
            with open(path, 'r') as f:
                tail = deque(f, maxlen=tail_lines)
            for line in tail:
                line = line.strip()
                if line:
                    rows.append(json.loads(line))
        else:
            with open(path, 'r') as f:
                for line in f:
                    line = line.strip()
                    if line:
                        rows.append(json.loads(line))
    except Exception:
        return pd.DataFrame()
    return pd.DataFrame(rows)


def load_events(limit: int = 0) -> pd.DataFrame:
    """Load events.log (JSONL). v0.5.6: limit>0 only parses the last N lines (15MB+ speedup)."""
    df = _read_jsonl(EVENTS_LOG, tail_lines=limit or None)
    if not df.empty and 'timestamp' in df.columns:
        df['timestamp'] = pd.to_datetime(df['timestamp'], errors='coerce')
    return df


def load_decisions() -> pd.DataFrame:
    """Load decisions.log (human verdicts)."""
    return _read_jsonl(DECISIONS_LOG)


def load_ai_results() -> pd.DataFrame:
    """Load ai_results.log (async AI verdicts, v0.3.2)."""
    return _read_jsonl(AI_RESULTS_LOG)


def load_behavior_log(limit: int = 0) -> pd.DataFrame:
    """Load behaviors.log tail (v0.3.10 — ALL syscall events).

    v0.5.6 performance: file can reach tens of MB; full pandas load takes ~2s each time.
    When limit>0, only parse the last N lines (deque window), sufficient for panel polling.
    """
    df = _read_jsonl(BEHAVIORS_LOG, tail_lines=limit or None)
    if not df.empty and 'timestamp' in df.columns:
        df['timestamp'] = pd.to_datetime(df['timestamp'], errors='coerce')
    return df


def load_behavior_rotated(limit: int = 0) -> pd.DataFrame:
    """Load behaviors.log including rotated files (for v0.5.8 attack-chain).

    Behaviors rotate daily (behaviors.log.YYYY-MM-DD) — attack chain queries may span days,
    so both the current file and recent rotated files must be read. limit=0 loads all (attack chain
    is low-frequency and needs the full time window); limit>0 takes the last N lines per file.
    """
    import glob as _glob
    files = [BEHAVIORS_LOG] + sorted(
        _glob.glob(str(BEHAVIORS_LOG) + ".*"), reverse=True)[:7]
    frames = [_read_jsonl(p, tail_lines=limit or None) for p in files]
    frames = [f for f in frames if not f.empty]
    if not frames:
        return pd.DataFrame()
    df = pd.concat(frames, ignore_index=True)
    if 'timestamp' in df.columns:
        df['timestamp'] = pd.to_datetime(df['timestamp'], errors='coerce')
    return df


def load_rules() -> list:
    """Load current rules from rules.yaml for display (list of dicts)."""
    try:
        import yaml
        with open(RULES_PATH, 'r') as f:
            return yaml.safe_load(f).get('rules', [])
    except Exception:
        return []


def update_rule(rule_name: str, new_rule: dict, source: str = "manual",
                user: str = "") -> tuple:
    """Replace an existing rule by name (v0.6.4). Rewrites rules.yaml.

    Returns (ok, err_or_None). Audits to rules_audit.log; hot-reload within 3s.
    Keeps rule list order; reuses append_rule_to_yaml's schema validation.
    """
    try:
        import sys as _sys
        src_dir = str(SCRIPT_DIR / "src")
        if src_dir not in _sys.path:
            _sys.path.insert(0, src_dir)
        from detector.rule_schema import normalize_ai_rule, validate_rule
        if source == "ai_suggestion" and 'condition' in new_rule:
            new_rule['condition'] = _map_falco_fields(new_rule['condition'])
        norm, err = normalize_ai_rule(new_rule)
        if err is not None:
            return False, f"Invalid rule schema: {err}"
        try:
            validate_rule(norm)
        except ValueError as e:
            return False, f"Rule validation failed: {e}"
        new_rule = norm
        new_rule['name'] = rule_name  # Keep original name to avoid rename mismatch

        import yaml
        import json as _json
        import tempfile as _tmp
        data = yaml.safe_load(open(RULES_PATH).read()) or {}
        rules = data.get('rules') or []
        idx = next((i for i, r in enumerate(rules)
                    if r.get('name') == rule_name), None)
        if idx is None:
            return False, f"Rule {rule_name} does not exist"
        rules[idx] = new_rule
        data['rules'] = rules
        out = yaml.safe_dump(data, allow_unicode=True, sort_keys=False,
                             default_flow_style=False)
        d = RULES_PATH.parent
        fd, tmp = _tmp.mkstemp(dir=str(d), suffix='.yaml')
        import os as _os
        with _os.fdopen(fd, 'w') as f:
            f.write(out)
        _os.replace(tmp, RULES_PATH)
        log_rule_audit("update_rule", rule_name, source, new_rule, user)
        _sync_rules_to_configmap()
        return True, None
    except Exception as e:
        return False, f"Failed to update rule: {e}"


def remove_rule(rule_name: str, user: str = "") -> tuple:
    """Remove a rule by name (v0.6.4). Rewrites rules.yaml.

    Returns (ok, err_or_None). Audits to rules_audit.log; hot-reload within 3s.
    """
    try:
        import yaml
        import os as _os
        import tempfile as _tmp
        import json as _json
        data = yaml.safe_load(open(RULES_PATH).read()) or {}
        rules = data.get('rules') or []
        removed = [r for r in rules if r.get('name') == rule_name]
        if not removed:
            return False, f"Rule {rule_name} does not exist"
        data['rules'] = [r for r in rules if r.get('name') != rule_name]
        out = yaml.safe_dump(data, allow_unicode=True, sort_keys=False,
                             default_flow_style=False)
        d = RULES_PATH.parent
        fd, tmp = _tmp.mkstemp(dir=str(d), suffix='.yaml')
        with _os.fdopen(fd, 'w') as f:
            f.write(out)
        _os.replace(tmp, RULES_PATH)
        log_rule_audit("remove_rule", rule_name, "manual", removed[0], user)
        _sync_rules_to_configmap()
        return True, None
    except Exception as e:
        return False, f"Failed to delete rule: {e}"


def load_rule_audit() -> pd.DataFrame:
    """Load rules_audit.log (rule change history)."""
    return _read_jsonl(RULES_AUDIT_LOG)


def load_auth_audit() -> pd.DataFrame:
    """Load auth_audit.log (token grants/uses/revokes)."""
    return _read_jsonl(AUTH_AUDIT_LOG)


def load_ai_config() -> dict:
    """Load ai_config.yaml (masked api_key)."""
    try:
        import yaml
        with open(AI_CONFIG_PATH, 'r') as f:
            cfg = yaml.safe_load(f) or {}
        if cfg.get('api_key'):
            cfg['api_key_masked'] = cfg['api_key'][:4] + "****"
            cfg.pop('api_key', None)
        return cfg
    except Exception:
        return {}


# ================================================================
# AI Profiles (v0.5.7) — Multi-profile management (Option B: profiles as source of truth,
# ai_config.yaml is active snapshot only, zero changes to guard hot-reload)
# ================================================================

AI_PROFILES_PATH = SCRIPT_DIR / "config" / "ai_profiles.yaml"


def _load_profiles_raw() -> dict:
    if not AI_PROFILES_PATH.exists():
        return {}
    try:
        import yaml
        with open(AI_PROFILES_PATH, 'r') as f:
            return yaml.safe_load(f) or {}
    except Exception:
        return {}


def _save_profiles_raw(data: dict):
    import yaml
    AI_PROFILES_PATH.parent.mkdir(parents=True, exist_ok=True)
    with open(AI_PROFILES_PATH, 'w') as f:
        yaml.safe_dump(data, f, allow_unicode=True, sort_keys=False)


def load_ai_profiles() -> dict:
    """Return {active, profiles: [{name, base_url, model, thresholds, api_key_masked}]}"""
    data = _load_profiles_raw()
    active = data.get('active', '')
    profiles = data.get('profiles', {})
    out = []
    for name, cfg in profiles.items():
        entry = dict(cfg)
        if entry.get('api_key'):
            entry['api_key_masked'] = entry['api_key'][:4] + "****"
            entry.pop('api_key', None)
        entry['name'] = name
        entry['active'] = (name == active)
        out.append(entry)
    return {'active': active, 'profiles': out}


def get_profile_api_key(name: str = "") -> str:
    """Return plaintext api_key for the given profile (default: active); '' if not found.

    When fetching models in the panel, the frontend only holds the masked value (ai.api_key is empty),
    so it needs to fall back to the saved profile to call /models.
    """
    try:
        data = _load_profiles_raw()
        profiles = data.get('profiles', {}) or {}
        target = name or data.get('active', '') or next(iter(profiles), '')
        return (profiles.get(target, {}) or {}).get('api_key', '') or ''
    except Exception:
        return ''


def save_ai_profile(name: str, cfg: dict) -> tuple:
    """Save named profile (preserves existing key if api_key is left empty)."""
    if not name or not cfg.get('base_url'):
        return False, "Profile name and base_url are required"
    data = _load_profiles_raw()
    profiles = data.setdefault('profiles', {})
    old = profiles.get(name, {})
    merged = dict(cfg)
    if not merged.get('api_key'):
        merged['api_key'] = old.get('api_key', '')
    merged.pop('name', None)
    merged.pop('active', None)
    profiles[name] = merged
    if not data.get('active'):
        data['active'] = name
    _save_profiles_raw(data)
    return True, None


def delete_ai_profile(name: str) -> tuple:
    data = _load_profiles_raw()
    profiles = data.get('profiles', {})
    if name not in profiles:
        return False, f"Profile {name} does not exist"
    del profiles[name]
    if data.get('active') == name:
        data['active'] = next(iter(profiles), '')
    _save_profiles_raw(data)
    return True, None


def activate_ai_profile(name: str, thresholds: dict = None) -> tuple:
    """Switch profile: update active + write ai_config.yaml snapshot (guard hot-reload).

    thresholds (v0.5.7): optional {auto_response_threshold, pending_review_threshold}
    — if provided, save back to profile storage (user-confirmed); otherwise keep profile's existing values.
    """
    data = _load_profiles_raw()
    profiles = data.get('profiles', {})
    if name not in profiles:
        return False, f"Profile {name} does not exist"
    data['active'] = name
    if thresholds:
        for k in ('auto_response_threshold', 'pending_review_threshold'):
            if k in thresholds and thresholds[k] is not None:
                profiles[name][k] = thresholds[k]
    _save_profiles_raw(data)
    cfg = dict(profiles[name])
    cfg.pop('name', None)
    ok, err = save_ai_config(cfg)
    if not ok:
        return False, f"Failed to write snapshot: {err}"
    return True, None


def sync_ai_snapshot():
    """Startup consistency (v0.5.7): profiles is source of truth, ai_config.yaml is snapshot only.

    - No profiles and ai_config.yaml exists -> migrate to default profile
    - profiles has active -> overwrite ai_config.yaml (converges even if empty or manually edited)
    """
    data = _load_profiles_raw()
    profiles = data.get('profiles', {})
    active = data.get('active', '')
    if not profiles:
        # Legacy migration: ai_config.yaml -> default profile
        cfg = load_ai_config()  # masked — need raw key
        raw = {}
        try:
            import yaml
            with open(AI_CONFIG_PATH, 'r') as f:
                raw = yaml.safe_load(f) or {}
        except Exception:
            pass
        if raw.get('base_url') or raw.get('api_key'):
            raw.pop('api_key_masked', None)
            raw.setdefault('model', 'deepseek-chat')
            data['profiles'] = {'default': raw}
            data['active'] = 'default'
            _save_profiles_raw(data)
            print("[AI Profiles] Migrated from ai_config.yaml to default profile")
        return
    if active not in profiles:
        active = next(iter(profiles))
        data['active'] = active
        _save_profiles_raw(data)
    ok, err = activate_ai_profile(active)
    if ok:
        print(f"[AI Profiles] Snapshot synced: active={active} -> ai_config.yaml")


def fetch_models(base_url: str, api_key: str) -> tuple:
    """GET {base_url}/models (OpenAI-compatible, Bearer auth) -> list of model IDs.

    Returns (models_list, error_msg).
    """
    import urllib.request
    base = (base_url or '').rstrip('/')
    if not base:
        return [], "base_url is required"
    try:
        req = urllib.request.Request(
            f"{base}/models",
            headers={"Authorization": f"Bearer {api_key}"})
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read())
        models = [m.get('id') for m in data.get('data', []) if m.get('id')]
        return models, None
    except Exception as e:
        return [], f"Failed to fetch models: {e}"


# ================================================================
# Actions
# ================================================================

CONDITION_OPS = ["==", "neq", "startswith", "endswith", "contains", "glob"]


def parse_condition_rows(rows) -> list:
    """Form condition rows -> list of condition nodes (v0.4.0).

    Each row (field, op, value): skip empty rows; comma-separated values = OR list; == for exact match.
    (identical to dashboard/common.py — dashboard tests cover this)
    """
    nodes = []
    for field, op, value in rows:
        if not field or not value:
            continue
        values = ([v.strip() for v in value.split(",")]
                  if "," in value else value.strip())
        if op == "==":
            nodes.append({field: values})
        else:
            nodes.append({field: {op: values}})
    return nodes


# Falco -> custom field mapping (AI suggested rule compatibility layer, v0.5.6)
# AI outputs Falco-style field names, while the engine registry uses custom fields — map before ingestion or validation fails
FALCO_FIELD_MAP = {
    'proc.name': 'comm',
    'proc.cmdline': 'target_path',
    'proc.pid': 'pid',
    'proc.uid': 'uid',
    'container.id': 'container_id',
    'container.name': 'container_id',  # No separate name field, map to container ID
    'fd.name': 'target_path',
    'fd.type': 'fstype',
    'fd': 'target_path',  # Bare fd -> target_path (approximate; fallback on validation failure)
}
# Falco fields unknown to the engine — drop this condition node (prefer simplifying over failing ingestion)
FALCO_DROP_FIELDS = ('evt.type', 'evt.arg', 'proc.anomaly', 'user.name',
                     'user.uid', 'group.name', 'group.uid')


def _map_falco_fields(node):
    """Recursively map Falco field names in the condition tree to engine fields.

    v0.5.6: drop nodes with unmappable fields (e.g., fd.startswith("0:") has no semantics
    for connect events) — prefer simplifying AI suggested rules over blocking ingestion on validation failure.
    """
    if not isinstance(node, dict):
        return node
    out = {}
    for k, v in node.items():
        if k in ('all', 'any'):
            mapped = [_map_falco_fields(x) for x in v]
            out[k] = [x for x in mapped if x is not None]
        elif k == 'not':
            mapped = _map_falco_fields(v)
            out[k] = mapped if mapped is not None else {}
        else:
            field = FALCO_FIELD_MAP.get(k, k)
            if field in FALCO_DROP_FIELDS or (k != field and field not in
                    ('comm', 'target_path', 'pid', 'uid', 'container_id',
                     'fstype', 'daddr', 'dport', 'target_pid', 'request',
                     'open_flags', 'cap_effective', 'cap_permitted',
                     'timestamp', 'event_type')):
                continue  # Drop unknown field
            out[field] = _map_falco_fields(v) if isinstance(v, dict) else v
    return out if out else None


def append_rule_to_yaml(rule: dict, source: str = "ai_suggestion",
                        user: str = "") -> tuple[bool, str | None]:
    """Append a rule to rules.yaml (guard hot-reloads within 3s).

    Returns (ok, error_msg). Audits to rules_audit.log.
    """
    try:
        src_dir = str(SCRIPT_DIR / "src")
        if src_dir not in sys.path:
            sys.path.insert(0, src_dir)
        from detector.rule_schema import normalize_ai_rule, validate_rule

        # v0.5.6: AI suggested field mapping (Falco -> engine fields)
        if source == "ai_suggestion" and 'condition' in rule:
            rule['condition'] = _map_falco_fields(rule['condition'])

        norm, err = normalize_ai_rule(rule)
        if err is not None:
            return False, f"Invalid rule schema: {err}"
        try:
            validate_rule(norm)
        except ValueError as e:
            return False, f"Rule validation failed: {e}"
        rule = norm

        import yaml
        import os as _os
        import tempfile as _tmp
        # Consistent with update_rule/remove_rule: full read-modify-dump rewrite,
        # ensuring consistent entry style (prevents trailing append from being parsed
        # as a nested block of the previous rule in a column-0 rewritten file -> YAML corruption).
        data = yaml.safe_load(open(RULES_PATH).read()) or {}
        rules = data.get('rules') or []
        rules.append(rule)
        data['rules'] = rules
        out = yaml.safe_dump(data, allow_unicode=True, sort_keys=False,
                             default_flow_style=False)
        d = RULES_PATH.parent
        fd, tmp = _tmp.mkstemp(dir=str(d), suffix='.yaml')
        with _os.fdopen(fd, 'w') as f:
            f.write(out)
        _os.replace(tmp, RULES_PATH)
        log_rule_audit("add_rule", rule.get('name', 'unnamed'), source,
                       rule, user)
        # v0.5.6: sync configmap in k8s deployment — container guard reads configmap,
        # writing only local rules.yaml has no effect (architecture gap)
        _sync_rules_to_configmap()
        return True, None
    except Exception as e:
        return False, f"Failed to write rule: {e}"


def _sync_rules_to_configmap():
    """Sync to k8s configmap + restart guard after adding rules in the panel.

    configmap updates use atomic symlink replacement, so file mtime stays unchanged ->
    guard's mtime watch won't detect it -> rollout restart is required for new rules to take effect.
    Automatically skipped on local deployments (no kubectl / non-k8s).
    """
    try:
        import subprocess
        import json as _json
        rules = open(RULES_PATH).read()
        patch = _json.dumps({"data": {"rules.yaml": rules}})
        r = subprocess.run(
            ['kubectl', 'patch', 'configmap', 'ebpf-guard-config',
             '-n', 'kube-system', '--type', 'merge', '-p', patch],
            capture_output=True, text=True, timeout=30)
        if r.returncode != 0:
            print(f"[Panel] configmap sync failed: {r.stderr.strip()[:120]}")
            return
        r2 = subprocess.run(
            ['kubectl', 'rollout', 'restart', 'ds/ebpf-guard',
             '-n', 'kube-system'],
            capture_output=True, text=True, timeout=30)
        if r2.returncode == 0:
            print("[Panel] Rules synced to configmap + guard restarted")
    except Exception as e:
        print(f"[Panel] configmap sync failed (ignorable for local deployment): {e}")


def log_rule_audit(action: str, rule_name: str, source: str,
                   rule_content: dict, user: str = ""):
    """Record a rule change to rules_audit.log (audit trail).

    v0.5.6: user field — records operator (passed from login session by API), for rule page provenance
    "who allowed the rule into the repo and when"; initial built-in rules without audit entries show '-'.
    """
    entry = {
        'timestamp': time.strftime('%Y-%m-%dT%H:%M:%S'),
        'action': action,
        'rule_name': rule_name,
        'source': source,
        'user': user,
        'rule': rule_content,
    }
    with open(RULES_AUDIT_LOG, 'a') as f:
        f.write(json.dumps(entry, ensure_ascii=False) + '\n')


def save_ai_config(cfg: dict) -> tuple:
    """Atomic write ai_config.yaml: backup → write → yaml validate → rollback.

    Returns (ok, error_msg).
    """
    try:
        import yaml
        import shutil
        backup = AI_CONFIG_PATH.with_suffix('.yaml.bak')
        if AI_CONFIG_PATH.exists():
            shutil.copy2(AI_CONFIG_PATH, backup)
        with open(AI_CONFIG_PATH, 'w') as f:
            yaml.safe_dump(cfg, f, allow_unicode=True, sort_keys=False)
        # validate round-trip; rollback on failure
        with open(AI_CONFIG_PATH, 'r') as f:
            yaml.safe_load(f)
        return True, None
    except Exception as e:
        try:
            if backup.exists():
                shutil.copy2(backup, AI_CONFIG_PATH)
        except Exception:
            pass
        return False, f"Failed to write AI config: {e}"


def record_decision(container_id: str, decision: str, event_count: int = 1,
                    scope: str = "container", note: str = "", mode: str = "manual",
                    event_ts: str = None):
    """Append a verdict to decisions.log (DecisionExecutor polls it every 2s).

    v0.5.6: returns (ok=False, err) on write failure — panel process may lack permission to write
    k8s log directory (owned by root); catch to avoid 500 and let caller notify the user.
    v0.6.4: added note (ignore/allow reason) + mode (manual/whitelist) — audit trail fields
    for AI baseline learning to distinguish the three verdict types (confirmed/dismissed/ignored).
    """
    entry = {
        'timestamp': time.strftime('%Y-%m-%dT%H:%M:%S'),
        'container_id': container_id,
        'decision': decision,
        # v0.6.7: with event_ts = event-level verdict (dismiss/confirm only this event),
        # without = container-level (entire batch); consumers distinguish by scope
        'scope': 'event' if event_ts else scope,
        'event_count': event_count,
        'mode': mode,
        'note': note,
    }
    if event_ts:
        entry['event_ts'] = event_ts
    try:
        DECISIONS_LOG.parent.mkdir(parents=True, exist_ok=True)
        with open(DECISIONS_LOG, 'a') as f:
            f.write(json.dumps(entry, ensure_ascii=False) + '\n')
        return True, None
    except PermissionError as e:
        return False, (f"No permission to write decision log {DECISIONS_LOG} — "
                       f"for k8s deployment, start the panel with sudo or chmod the directory")
    except Exception as e:
        return False, f"Failed to write decision: {e}"


def get_container_profile(container_id: str):
    """Container metadata for human review (None if unavailable/deleted).

    v0.5.6: dual-runtime support — k8s (ns/pod) queries pod via Kubernetes API,
    Docker queries container via docker API. Previously only Docker was supported, so k8s
    escaped containers always had None profile (panel showed "Profile unavailable").
    """
    if not container_id:
        return None
    # k8s format: display = ns/pod
    if '/' in container_id and not container_id.startswith(('sha256:', 'http')):
        return _k8s_pod_profile(container_id)
    return _docker_container_profile(container_id)


def _k8s_pod_profile(container_id: str):
    """k8s pod profile: ns/pod -> query main container metadata via Kubernetes API."""
    try:
        ns, pod = container_id.split('/', 1)
        import sys as _sys
        import os as _os
        if str(SCRIPT_DIR) not in _sys.path:
            _sys.path.insert(0, str(SCRIPT_DIR))
        if str(SCRIPT_DIR / "src") not in _sys.path:
            _sys.path.insert(0, str(SCRIPT_DIR / "src"))
        from kubernetes import client as k8s_client
        # v0.5.6: cache k8s client — doing load_kubeconfig + creating a new client
        # on every call was the main bottleneck under high-frequency polling
        v1 = getattr(_k8s_pod_profile, '_v1', None)
        if v1 is None:
            from core.kube_utils import load_kubeconfig
            # k3s.yaml is root 600, unreadable by panel process -> prefer ~/.kube/config copy
            home_cfg = str(Path.home() / ".kube" / "config")
            load_kubeconfig(home_cfg if _os.path.exists(home_cfg)
                            else "/etc/rancher/k3s/k3s.yaml")
            v1 = k8s_client.CoreV1Api()
            _k8s_pod_profile._v1 = v1
        p = v1.read_namespaced_pod(pod, ns)
        if not p.spec.containers:
            return None
        c = p.spec.containers[0]
        status = p.status.phase
        # Main container runtime status (Created/Running/Terminated)
        cstatus = None
        for cs in (p.status.container_statuses or []):
            if cs.name == c.name:
                cstatus = cs.state
                break
        # v0.5.8: creation_timestamp is UTC — convert to local timezone for display
        created = str(p.metadata.creation_timestamp or '')[:19]
        try:
            from datetime import datetime as _dt
            created = (_dt.fromisoformat(created + '+00:00')
                       .astimezone().strftime('%Y-%m-%d %H:%M:%S'))
        except Exception:
            pass
        privileged = False
        if c.security_context:
            privileged = bool(c.security_context.privileged)
        pod_ip = p.status.pod_ip or ''
        return {
            'name': pod,
            'image': c.image or 'unknown',
            'status': status,
            'created': created,
            'privileged': privileged,
            'ports': pod_ip or 'None',
            'pid': '—',  # k8s API has no host PID (requires hostPID), placeholder
            'runtime': 'k8s',
        }
    except Exception:
        return None


def _docker_container_profile(container_id: str):
    """Docker container profile (original logic, v0.3.x)."""
    try:
        import docker
        client = docker.from_env()
        c = client.containers.get(container_id)
        ports = c.attrs['NetworkSettings'].get('Ports') or {}
        port_str = ", ".join(
            f"{k}->{v[0]['HostPort']}" for k, v in ports.items() if v
        ) if ports else "None"
        return {
            'name': c.name,
            'image': c.image.tags[0] if c.image.tags
            else (c.image.short_id or 'unknown'),
            'status': c.status,
            'created': str(c.attrs.get('Created', ''))[:19],
            'privileged': c.attrs['HostConfig'].get('Privileged', False),
            'ports': port_str,
            'pid': c.attrs['State'].get('Pid', 0),
            'runtime': 'docker',
        }
    except Exception:
        return None


# ================================================================
# Auth singleton (authoritative module: server/auth.py — no streamlit dep;
# dashboard/auth.py is a re-export shim since v0.6.4)
# ================================================================
from server.auth import AuthManager, TokenManager  # noqa: E402

AUTH = AuthManager(str(SCRIPT_DIR / "config" / "users.yaml"))
TOKENS = TokenManager(str(SCRIPT_DIR / "config" / "tokens.yaml"),
                      str(AUTH_AUDIT_LOG), auth=AUTH)


def ensure_initial_users() -> dict:
    """Create built-in accounts on first startup (when users.yaml is empty), returning {username: password}.

    admin = administrator, test = security operator (v0.5.6 user-specified; ops not preset).
    Passwords are randomly generated and printed to the panel terminal; forced password change on first login (is_initial=True).
    """
    if AUTH.users:
        return {}
    import secrets
    pwd_admin = secrets.token_urlsafe(12)
    pwd_test = secrets.token_urlsafe(12)
    AUTH.create_user('admin', pwd_admin, 'admin', is_initial=True)
    AUTH.create_user('test', pwd_test, 'analyst', is_initial=True)


# ================================================================
# v0.6.4 (CSAI baseline learning): Temporary whitelist — suppresses alerts during validity period
# Whitelist is a manageable subsection of the "Detection Rules" page (with valid_until expiration),
# audited to rules_audit.log; expiration is handled automatically by guard's TTL cleanup thread to resume alerts.
# Semantic distinction (for AI/facts panel learning):
#   dismissed (false positive) and ignored (allowed/known attack) whitelists are recorded separately,
#   each with a note reason — baseline learning can distinguish "this behavior is normal for this container" vs "known risk exemption".
# ================================================================
WHITELIST_PATH = LOGS_DIR / "whitelist.yaml"


def whitelist_parse_until(valid_until: str) -> tuple:
    """Parse valid_until -> (ok, epoch_or_None).

    - Empty string = **permanent** -> (True, None)
    - Valid `YYYY-MM-DDTHH:MM:SS` -> (True, epoch)
    - Invalid format -> (False, None) — caller treats as "expired" (fail-closed,
      so a malformed timestamp cannot permanently suppress alerts, v0.6.5.1 fix P2)
    """
    import time as _t
    s = (valid_until or '').strip()
    if not s:
        return True, None
    try:
        return True, _t.mktime(_t.strptime(s, '%Y-%m-%dT%H:%M:%S'))
    except Exception:
        return False, None


def _wl_load():
    """whitelist.yaml → list[dict]: {id, kind, match, valid_until, note, created}"""
    try:
        if not WHITELIST_PATH.exists():
            return []
        import yaml as _y
        data = _y.safe_load(WHITELIST_PATH.read_text(encoding='utf-8'))
        items = data.get('whitelist', []) if isinstance(data, dict) else []
        return [i for i in items if isinstance(i, dict)]
    except Exception:
        return []


def _wl_save(items):
    import time as _t
    import yaml as _y
    WHITELIST_PATH.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "version": 1,
        "updated_at": _t.strftime('%Y-%m-%dT%H:%M:%S'),
        "whitelist": items,
    }
    tmp = WHITELIST_PATH.with_suffix('.yaml.tmp')
    tmp.write_text(_y.safe_dump(payload, allow_unicode=True, sort_keys=False),
                   encoding='utf-8')
    tmp.replace(WHITELIST_PATH)


def whitelist_add(kind: str, match: str, valid_until: str, note: str,
                  user: str = "") -> tuple:
    """Add a temporary white-list entry (suppress alerts for match until valid_until).

    kind: 'comm' | 'container'. valid_until: ISO datetime (auto-expires when due).
    Audits to rules_audit.log (same trail as rule add/remove).
    Returns (ok, err_or_id).
    """
    try:
        import time as _t
        import uuid as _u
        if kind not in ('comm', 'container'):
            return False, "kind must be comm or container"
        if not match:
            return False, "match cannot be empty"
        ok_fmt, _ = whitelist_parse_until(valid_until)
        if not ok_fmt:
            return False, ("Invalid valid_until format "
                           "(requires YYYY-MM-DDTHH:MM:SS, or leave empty for permanent)")
        items = _wl_load()
        now = _t.time()
        # Same match is idempotent only while **still active**; if expired, renew (overwrite TTL/note).
        # Otherwise an expired entry would permanently block re-whitelisting (v0.6.5.1 fix P1).
        for it in items:
            if it.get('kind') == kind and it.get('match') == match:
                ok_e, exp = whitelist_parse_until(it.get('valid_until', ''))
                if ok_e and (exp is None or exp > now):
                    return True, it.get('id')
                it['valid_until'] = valid_until
                it['note'] = note
                it['user'] = user
                it['created_at'] = _t.strftime('%Y-%m-%dT%H:%M:%S')
                _wl_save(items)
                log_rule_audit("renew_whitelist", f"{kind}={match}",
                               "whitelist", it, user)
                return True, it.get('id')
        item = {
            'id': _u.uuid4().hex[:12],
            'kind': kind,
            'match': match,
            'valid_until': valid_until,
            'note': note,
            'user': user,
            'created_at': _t.strftime('%Y-%m-%dT%H:%M:%S'),
        }
        items.append(item)
        _wl_save(items)
        log_rule_audit("add_whitelist", f"{kind}={match}", "whitelist",
                       item, user)
        return True, item['id']
    except Exception as e:
        return False, f"Failed to write whitelist: {e}"


def whitelist_list(active_only: bool = True) -> list:
    """List white-list entries; active_only drops expired ones.

    Invalid valid_until is treated as **expired** (fail-closed, v0.6.5.1 fix P2).
    """
    import time as _t
    now = _t.time()
    items = _wl_load()
    out = []
    for it in items:
        ok_e, exp = whitelist_parse_until(it.get('valid_until', ''))
        active = ok_e and (exp is None or exp > now)
        if not active_only or active:
            out.append({**it, 'active': active})
    return out


def whitelist_remove(wid: str, user: str = "") -> tuple:
    """Remove a white-list entry by id. Audits to rules_audit.log."""
    items = _wl_load()
    target = next((i for i in items if i.get('id') == wid), None)
    if target is None:
        return False, "Whitelist entry does not exist"
    items = [i for i in items if i.get('id') != wid]
    _wl_save(items)
    log_rule_audit("remove_whitelist",
                   f"{target.get('kind')}={target.get('match')}",
                   "whitelist", target, user)
    return True, None


def whitelist_active_until(kind: str, match: str) -> str:
    """Query whether a matcher is currently in an active whitelist -> returns valid_until or ''.
    Called by guard detection layer: matching an active entry suppresses alerts for that event."""
    now = __import__('time').time()
    for it in whitelist_list(active_only=True):
        if it.get('kind') == kind and it.get('match') == match:
            return it.get('valid_until', '')
    return ''
    return {'admin': pwd_admin, 'test': pwd_test}
