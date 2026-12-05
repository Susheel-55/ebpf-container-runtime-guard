#!/usr/bin/env python3
"""
Asset classifier + state store (v0.6.3, ADR-050).

AssetClassifier — Asset grading:
  - Configurable rules in config/assets.yaml: namespace(fnmatch) / labels(exact match) / image(regex)
  - First match determines level; fallback to medium if none match (honest labeling, no inflation)

AssetStore — Asset state machine + 3-part audit trail:
  - State machine: PENDING_REVIEW -> CONFIRMED / OVERRIDDEN
  - Atomic flush to logs/assets.yaml (tmp+rename) — persists across container recreations (logs/ = mounted dir)
  - logs/assets_audit.log 3-part audit trail JSONL:
      auto_inference (initial inference) / human_decision (confirm/override: user+reason)
      status_transition (state change) — ready for v0.6.7 6-layer audit transcription
"""

import json
import os
import re
import fnmatch
import tempfile
import time
import uuid
from datetime import datetime
from pathlib import Path


# ---------------------------------------------------------------------------
# AssetClassifier
# ---------------------------------------------------------------------------

class AssetClassifier:
    """Rule-based asset grading. First matching rule wins; fallback medium."""

    DEFAULT_LEVEL = "medium"
    LEVELS = ("critical", "high", "medium", "low")

    def __init__(self, rules_file="config/assets.yaml"):
        self.rules_file = rules_file
        self.rules = []
        self.default_level = self.DEFAULT_LEVEL
        self._load()

    def _load(self):
        import yaml
        try:
            with open(self.rules_file, 'r') as f:
                cfg = yaml.safe_load(f) or {}
        except (OSError, yaml.YAMLError):
            print(f"  [!] AssetClassifier: unable to read {self.rules_file}, "
                  f"using empty ruleset + fallback {self.DEFAULT_LEVEL}", file=__import__('sys').stderr)
            self.rules = []
            self.default_level = self.DEFAULT_LEVEL
            return
        self.rules = [r for r in cfg.get('rules', []) if isinstance(r, dict)]
        self.default_level = cfg.get('default_level', self.DEFAULT_LEVEL)
        if self.default_level not in self.LEVELS:
            self.default_level = self.DEFAULT_LEVEL
        print(f"  [Assets] Classifier loaded: {len(self.rules)} rules, "
              f"fallback {self.default_level}")

    def reload(self):
        self._load()

    def classify(self, asset: dict):
        """asset: {id, name, image, namespace?, labels?} ->
        (level, rule_name, note) — fallback (default_level, None, None)."""
        image = asset.get('image') or ''
        namespace = asset.get('namespace') or ''
        labels = asset.get('labels') or {}
        for rule in self.rules:
            if not self._match(rule, image, namespace, labels):
                continue
            level = rule.get('level', self.DEFAULT_LEVEL)
            if level not in self.LEVELS:
                level = self.DEFAULT_LEVEL
            return (level, rule.get('name'), rule.get('note'))
        return (self.default_level, None, None)

    @staticmethod
    def _match(rule, image, namespace, labels):
        if rule.get('namespace'):
            n = rule['namespace']
            if namespace != n and not fnmatch.fnmatch(namespace, n):
                return False
        if rule.get('labels'):
            for k, v in rule['labels'].items():
                if labels.get(k) != v:
                    return False
        if rule.get('image'):
            try:
                if not re.search(rule['image'], image, re.IGNORECASE):
                    return False
            except re.error:
                return False
        # At least one matching dimension required; otherwise treat as empty rule (no match)
        return bool(rule.get('namespace') or rule.get('labels') or rule.get('image'))


# ---------------------------------------------------------------------------
# AssetStore
# ---------------------------------------------------------------------------

class AssetStore:
    """Asset state machine + 3-part audit trail. states: PENDING_REVIEW /
    CONFIRMED / OVERRIDDEN; restores from state_file on init (restart recovery)."""

    def __init__(self, state_file="logs/assets.yaml",
                 audit_file="logs/assets_audit.log",
                 classifier=None):
        self.state_file = Path(state_file)
        self.audit_file = Path(audit_file)
        self.classifier = classifier
        self.assets = {}   # asset_id -> record
        self._load()

    # ---- persistence ----

    def _load(self):
        import yaml
        if self.state_file.exists():
            try:
                with open(self.state_file, 'r') as f:
                    cfg = yaml.safe_load(f) or {}
                self.assets = cfg.get('assets', {}) or {}
                print(f"  [Assets] State restored: {len(self.assets)} assets "
                      f"({self.state_file})")
                return
            except (OSError, yaml.YAMLError) as e:
                print(f"  [!] Assets state file corrupted, resetting: {e}",
                      file=__import__('sys').stderr)
        self.assets = {}

    def save(self):
        """Atomic flush (tmp+rename) — prevents partial write on crash from corrupting state file."""
        payload = {"version": 1, "updated_at":
                   datetime.now().isoformat(timespec='seconds'),
                   "assets": self.assets}
        try:
            self.state_file.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp = tempfile.mkstemp(dir=str(self.state_file.parent),
                                       prefix="assets-", suffix=".tmp")
            try:
                with os.fdopen(fd, 'w') as f:
                    import yaml
                    yaml.safe_dump(payload, f, allow_unicode=True,
                                   sort_keys=False)
                os.replace(tmp, self.state_file)
            except BaseException:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
                raise
        except OSError as e:
            print(f"  [!] Assets state flush failed: {e}", file=__import__('sys').stderr)

    # ---- audit trail (3-part JSONL) ----

    def _audit(self, asset_id, atype, detail: dict, event_id=None):
        """Write one audit trail entry.

        v0.6.4: a single human decision (confirm/override) produces multiple entries —
        human_decision + status_transition (state) + status_transition (level source).
        Semantically they are **different facets of the same decision event**, which previously rendered flat
        on the frontend looking like 3 separate events (user feedback). Introduced event_id: shared across
        one operation so frontend groups them into one "Decision Card". Legacy data without this field falls back to ts grouping.
        """
        row = {
            "ts": datetime.now().isoformat(timespec='milliseconds'),
            "type": atype,       # auto_inference | human_decision | status_transition
            "asset": asset_id,
            "detail": detail,
        }
        if event_id:
            row["event_id"] = event_id
            row["detail"] = {**detail, "event_id": event_id}
        try:
            self.audit_file.parent.mkdir(parents=True, exist_ok=True)
            with open(self.audit_file, 'a') as f:
                f.write(json.dumps(row, ensure_ascii=False) + "\n")
        except OSError as e:
            print(f"  [!] Assets audit write failed: {e}", file=__import__('sys').stderr)
        return row

    def audit_log(self, asset_id=None, limit=100):
        """Queryable 3-part audit trail: all or filtered by asset (v0.6.4 frontend integration)."""
        rows = []
        if self.audit_file.exists():
            try:
                with open(self.audit_file, 'r') as f:
                    for line in f:
                        line = line.strip()
                        if not line:
                            continue
                        try:
                            rows.append(json.loads(line))
                        except json.JSONDecodeError:
                            continue
            except OSError:
                pass
        if asset_id:
            rows = [r for r in rows if r.get('asset') == asset_id]
        return rows[-limit:]

    # ---- state machine ----

    def ensure_asset(self, asset: dict) -> dict:
        """First seen -> auto_inference + PENDING_REVIEW + audit entry.
        Existing -> update only name/image (dynamic info); state and level remain unchanged."""
        aid = asset.get('id')
        if not aid:
            return {}
        rec = self.assets.get(aid)
        if rec is None:
            level, rule, note = (self.classifier.classify(asset)
                                 if self.classifier else
                                 ('medium', None, None))
            rec = {
                'id': aid,
                'name': asset.get('name', ''),
                'image': asset.get('image', ''),
                'namespace': asset.get('namespace', ''),
                'level': level,
                'level_source': 'auto',
                'rule': rule,
                'state': 'PENDING_REVIEW',
                'first_seen': datetime.now().isoformat(timespec='seconds'),
                'updated_at': datetime.now().isoformat(timespec='seconds'),
                'audit_count': 0,
            }
            self.assets[aid] = rec
            self._audit(aid, 'auto_inference', {
                'level': level, 'rule': rule, 'note': note,
                'name': rec['name'], 'image': rec['image'],
            })
            rec['audit_count'] += 1
            self.save()
            return rec
        # Existing: sync dynamic fields; log name changes too (rename is a state-relevant fact)
        changed = False
        for k in ('name', 'image'):
            v = asset.get(k)
            if v and rec.get(k) != v:
                rec[k] = v
                changed = True
        if changed:
            rec['updated_at'] = datetime.now().isoformat(timespec='seconds')
            self._audit(aid, 'auto_inference', {
                'action': 'metadata_sync',
                'reason': 'Dynamic metadata update (runtime snapshot)',
            })
            rec['audit_count'] += 1
            self.save()
        return rec

    def get(self, asset_id):
        return self.assets.get(asset_id)

    def list(self):
        return list(self.assets.values())

    def confirm(self, asset_id, by_user, reason) -> dict:
        """PENDING_REVIEW -> CONFIRMED — human confirms asset is authentic and trusted."""
        rec = self.assets.get(asset_id)
        if rec is None:
            raise KeyError(f"Asset not found: {asset_id}")
        if rec['state'] == 'CONFIRMED':
            return rec
        old = rec['state']
        rec['state'] = 'CONFIRMED'
        rec['updated_at'] = datetime.now().isoformat(timespec='seconds')
        # Share event_id for the same confirmation -> frontend aggregates into one decision card
        eid = uuid.uuid4().hex[:12]
        self._audit(asset_id, 'human_decision',
                    {'action': 'confirm', 'by': by_user, 'reason': reason},
                    event_id=eid)
        self._audit(asset_id, 'status_transition',
                    {'from': old, 'to': 'CONFIRMED', 'by': by_user},
                    event_id=eid)
        rec['audit_count'] += 2
        self.save()
        return rec

    def override(self, asset_id, level, by_user, reason) -> dict:
        """Level override — asset state transitions to OVERRIDDEN, human level takes precedence."""
        if level not in AssetClassifier.LEVELS:
            raise ValueError(f"Invalid level: {level}")
        rec = self.assets.get(asset_id)
        if rec is None:
            raise KeyError(f"Asset not found: {asset_id}")
        old_state = rec['state']
        old_level = rec['level']
        rec['level'] = level
        rec['level_source'] = 'override'
        rec['state'] = 'OVERRIDDEN'
        rec['updated_at'] = datetime.now().isoformat(timespec='seconds')
        # Share event_id for the same override (3 audit entries = 1 decision event)
        eid = uuid.uuid4().hex[:12]
        self._audit(asset_id, 'human_decision',
                    {'action': 'override', 'level': level, 'by': by_user,
                     'reason': reason}, event_id=eid)
        self._audit(asset_id, 'status_transition',
                    {'from': old_state, 'to': 'OVERRIDDEN', 'by': by_user},
                    event_id=eid)
        self._audit(asset_id, 'status_transition',
                    {'from': 'auto', 'to': 'override', 'field': 'level',
                     'old_level': old_level, 'by': by_user}, event_id=eid)
        rec['audit_count'] += 3
        self.save()
        return rec

    def revert(self, asset_id, by_user, reason) -> dict:
        """Revert confirm/override -> back to PENDING_REVIEW (undo accidental operation).

        Semantics: only applies to **decided** states (CONFIRMED / OVERRIDDEN); after reverting,
        the asset re-enters the pending review queue and flashes again awaiting re-confirmation.
        Level is **not rolled back** — a human-overridden level is valuable information,
        and blindly reverting to auto would lose human judgment; revert only rolls back "confirmation status".
        """
        rec = self.assets.get(asset_id)
        if rec is None:
            raise KeyError(f"Asset not found: {asset_id}")
        old = rec['state']
        if old == 'PENDING_REVIEW':
            raise ValueError('Asset is already in PENDING_REVIEW state, nothing to revert')
        rec['state'] = 'PENDING_REVIEW'
        rec['updated_at'] = datetime.now().isoformat(timespec='seconds')
        eid = uuid.uuid4().hex[:12]
        self._audit(asset_id, 'human_decision',
                    {'action': 'revert', 'from_state': old,
                     'by': by_user, 'reason': reason}, event_id=eid)
        self._audit(asset_id, 'status_transition',
                    {'from': old, 'to': 'PENDING_REVIEW', 'by': by_user},
                    event_id=eid)
        rec['audit_count'] += 2
        self.save()
        return rec