#!/usr/bin/env python3
import fnmatch
from datetime import datetime

import yaml

from detector.rule_schema import (
    RuleValidationError,
    validate_rules,
)


def _op_glob(actual, pattern):
    # Exact match first — fnmatch treats [2:INIT] as a character class (fixed in v0.3.11)
    if actual == pattern:
        return True
    return fnmatch.fnmatch(actual, pattern)


# Leaf operators (v0.4.0): inputs are str(actual) and validated operator value
_LEAF_OPS = {
    "neq": lambda a, v: a not in v if isinstance(v, list) else a != v,
    "startswith": lambda a, v: a.startswith(v),
    "endswith": lambda a, v: a.endswith(v),
    "contains": lambda a, v: v in a,
    "glob": _op_glob,
}


class EscapeDetector:
    def __init__(self, rules_file):
        self.rules_file = rules_file
        self.rules = []
        self.rule_index = {}
        self.reload()
        print(f"[Detector] Loaded {len(self.rules)} rules")

    def reload(self):
        """Hot-reload rules file (v0.3.3) — no restart needed after editing rules.yaml

        v0.4.0: validate schema before loading; keep existing ruleset on failure to avoid clearing rules
        """
        with open(self.rules_file, 'r') as f:
            new_rules = yaml.safe_load(f).get('rules', [])
        errors = validate_rules(new_rules)
        if errors:
            idx, msg = errors[0]
            if not self.rules:
                raise RuleValidationError(f"Rule validation failed (rule #{idx}): {msg}")
            print(f"[Detector] ⚠️ Rule validation failed, keeping {len(self.rules)} existing rules: "
                  f"{len(errors)} error(s), e.g. rule #{idx} {msg}")
            return
        self.rules = new_rules
        self.rule_index = self._build_rule_index(new_rules)
        print(f"[Detector] Rules reloaded: {len(self.rules)} rules")

    def _build_rule_index(self, rules):
        index = {}
        for rule in rules:
            event_type = rule.get('event_type')
            if event_type not in index:
                index[event_type] = []
            index[event_type].append(rule)
        return index

    def check_event(self, event_dict):
        event_type = event_dict.get('event_type')
        if not event_type or event_type not in self.rule_index:
            return []
        matched = []
        for rule in self.rule_index[event_type]:
            if self._eval_node(rule['condition'], event_dict):
                matched.append(rule)
        return matched

    def _eval_node(self, node, event):
        """Recursively evaluate condition tree. Node is a single-key dict (guaranteed by rule_schema)."""
        (key, val), = node.items()
        if key == 'all':
            return all(self._eval_node(n, event) for n in val)
        if key == 'any':
            return any(self._eval_node(n, event) for n in val)
        if key == 'not':
            return not self._eval_node(val, event)
        return self._match_leaf(key, val, event)

    def _match_leaf(self, field, spec, event):
        """Leaf match: scalar exact | list OR (elements can be scalar or operator) | single-key operator"""
        if isinstance(spec, dict):
            (op, v), = spec.items()
            if op == 'exists':
                return (field in event) == v
            if op == 'bitand':
                # Bitwise inclusion check (v0.4.2): value must be int, event field & mask != 0
                return isinstance(v, int) and isinstance(
                    event.get(field), int) and (v & event[field]) != 0
            if field not in event:
                return False
            return _LEAF_OPS[op](str(event[field]), v)
        if field not in event:
            return False
        if isinstance(spec, list):
            actual = event[field]
            for item in spec:
                if isinstance(item, dict):
                    (op, v), = item.items()
                    if op == 'exists':
                        if (field in event) == v:
                            return True
                    elif op == 'bitand':
                        if isinstance(v, int) and isinstance(
                                actual, int) and (v & actual) != 0:
                            return True
                    elif _LEAF_OPS[op](str(actual), v):
                        return True
                elif actual == item:
                    return True
            return False
        return event[field] == spec

    def generate_alert(self, rule, event):
        return {
            'timestamp': datetime.now().isoformat(),
            'rule_name': rule['name'],
            'severity': rule['severity'],
            'description': rule['description'],
            'event': event
        }


def print_alert(alert):
    RED = '\033[91m'
    RESET = '\033[0m'
    BG_RED = '\033[101m'
    sev = alert['severity']
    color = BG_RED if sev == 'CRITICAL' else RED
    print(f"\n{color}🚨 Security Alert - {sev} Level {RESET}")
    print(f"{RED}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━{RESET}")
    print(f"{RED}Rule: {alert['rule_name']}{RESET}")
    print(f"{RED}Description: {alert['description']}{RESET}")
    evt = alert['event']
    print(f"{RED}Container: {evt.get('container_id', 'unknown')}{RESET}")
    print(f"{RED}Process: {evt.get('pid')} ({evt.get('comm')}){RESET}")
    if 'fstype' in evt:
        print(f"{RED}Filesystem: {evt['fstype']} -> Target: {evt.get('target_path')}{RESET}")
    if 'request' in evt:
        print(f"{RED}Ptrace Request: {evt['request']} -> Target PID: {evt.get('target_pid')}{RESET}")
    # Extension: display openat path in alert
    if evt.get('event_type') == 'openat' and 'target_path' in evt:
        print(f"{RED}Access Path: {evt['target_path']}{RESET}")

    print(f"{color}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━{RESET}\n")


def log_alert(alert, log_file="detection.log"):
    evt = alert['event']
    with open(log_file, 'a') as f:
        f.write(f"[{alert['timestamp']}] {alert['severity']} | "
                f"{alert['rule_name']} | "
                f"Container={evt.get('container_id','?')} "
                f"PID={evt.get('pid','?')} "
                f"Comm={evt.get('comm','?')}\n")
