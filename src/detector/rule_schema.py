#!/usr/bin/env python3
"""Rule schema validation and normalization (v0.4.0 rule engine refactor)

condition is a nested condition tree:
- Each node is a single-key dict, key in {all, any, not, field_name}
- all / any: value is a list of condition nodes
- not: value is a single condition node
- field_name: leaf, value is scalar(exact) | scalar_list(OR exact) | single-key operator dict
- operators: neq / startswith / endswith / contains / glob / exists / bitand
"""

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
EVENT_TYPES = ("mount", "ptrace", "execve", "connect", "openat", "capset")

# Synchronized with main.py event_dict construction; update this registry when adding new probe fields
KNOWN_FIELDS = {
    "event_type", "pid", "uid", "comm", "container_id", "timestamp",
    "fstype", "target_path", "target_pid", "request", "daddr", "dport",
    "cap_effective", "cap_permitted", "open_flags",
}

CONDITION_KEYS = ("all", "any", "not")
OPS = ("neq", "startswith", "endswith", "contains", "glob", "exists", "bitand")
MAX_DEPTH = 5


class RuleValidationError(ValueError):
    """Rule validation failed"""


def validate_rules(rules):
    """Batch validate, returning [(index, error_msg)] list; returns [] if all valid"""
    errors = []
    for i, rule in enumerate(rules):
        try:
            validate_rule(rule)
        except RuleValidationError as e:
            errors.append((i, str(e)))
    return errors


def validate_rule(rule):
    """Validate a single rule, raising RuleValidationError if invalid"""
    if not isinstance(rule, dict):
        raise RuleValidationError("Rule must be a YAML map")
    for required in ("name", "event_type", "severity", "condition"):
        if required not in rule:
            raise RuleValidationError(f"Missing required field: {required}")
    name = rule["name"]
    if not isinstance(name, str) or not name:
        raise RuleValidationError("name must be a non-empty string")
    event_type = rule["event_type"]
    if not isinstance(event_type, str) or event_type not in EVENT_TYPES:
        raise RuleValidationError(
            f"event_type must be one of {list(EVENT_TYPES)}, got {event_type!r}")
    severity = rule["severity"]
    if not isinstance(severity, str) or severity.upper() not in SEVERITIES:
        raise RuleValidationError(
            f"severity must be one of {list(SEVERITIES)}, got {severity!r}")
    if "exclude" in rule:
        raise RuleValidationError(
            "exclude was removed (v0.4), please use 'not' inside condition")
    _validate_node(rule["condition"], "condition", depth=1)


def _validate_node(node, path, depth):
    """Validate a condition node (single-key dict)"""
    if not isinstance(node, dict):
        raise RuleValidationError(f"{path}: condition node must be a map, got {type(node).__name__}")
    if len(node) != 1:
        raise RuleValidationError(f"{path}: condition node must have exactly 1 key, got {sorted(node)}")
    if depth > MAX_DEPTH:
        raise RuleValidationError(f"{path}: nesting depth exceeds {MAX_DEPTH}")
    (key, val), = node.items()
    if key == "event_type":
        raise RuleValidationError(f"{path}: event_type must be at rule top-level, not inside condition")
    if key in CONDITION_KEYS:
        _validate_combinator(key, val, path, depth)
    elif key in KNOWN_FIELDS:
        _validate_leaf(key, val, path)
    else:
        raise RuleValidationError(
            f"{path}: unknown field {key!r} (registry: {sorted(KNOWN_FIELDS)})")


def _validate_combinator(key, val, path, depth):
    if key == "not":
        if not isinstance(val, dict):
            raise RuleValidationError(f"{path}.not: must be a single condition node")
        _validate_node(val, f"{path}.not", depth + 1)
        return
    if not isinstance(val, list) or not val:
        raise RuleValidationError(f"{path}.{key}: must be a non-empty list of condition nodes")
    for i, item in enumerate(val):
        _validate_node(item, f"{path}.{key}[{i}]", depth + 1)


def _validate_leaf(field, spec, path):
    if isinstance(spec, dict):
        if len(spec) != 1:
            raise RuleValidationError(f"{path}.{field}: operator node must have exactly 1 key")
        (op, v), = spec.items()
        if op not in OPS:
            raise RuleValidationError(
                f"{path}.{field}: unknown operator {op!r}, available {list(OPS)}")
        _validate_op_value(op, v, f"{path}.{field}")
    elif isinstance(spec, list):
        if not spec:
            raise RuleValidationError(f"{path}.{field}: list cannot be empty")
        for item in spec:
            if isinstance(item, list):
                raise RuleValidationError(f"{path}.{field}: list elements cannot be nested lists")
            _validate_leaf(field, item, path)  # element: scalar or operator dict
    elif not isinstance(spec, (str, int, bool)):
        raise RuleValidationError(
            f"{path}.{field}: leaf value must be scalar/list/operator map")


def _validate_op_value(op, v, path):
    if op == "exists":
        if not isinstance(v, bool):
            raise RuleValidationError(f"{path}.exists: value must be true/false")
        return
    if op == "bitand":
        if not isinstance(v, int) or isinstance(v, bool):
            raise RuleValidationError(f"{path}.bitand: value must be an integer (bitmask)")
        return
    if isinstance(v, (str, int, bool)):
        return
    if isinstance(v, list) and v and all(isinstance(x, (str, int, bool)) for x in v):
        return
    raise RuleValidationError(f"{path}.{op}: value must be scalar or list of scalars")


def normalize_ai_rule(rule):
    """Normalize AI-suggested rule to the new schema.

    Compatible with legacy flat conditions (hoists event_type to top-level, wraps multi-fields in all, converts exclude to not/any).
    Returns (rule, error); when error is not None, rule is unusable.
    """
    if not isinstance(rule, dict):
        return None, "rule must be a map"
    out = {k: v for k, v in rule.items() if k != "exclude"}
    condition = out.get("condition")
    nodes = []

    if condition is not None:
        if not isinstance(condition, dict):
            return None, "condition must be a map"
        condition = dict(condition)
        if "event_type" in condition:  # Legacy: event_type inside condition -> hoist to top-level
            if out.get("event_type") is None:
                out["event_type"] = condition.pop("event_type")
            else:
                del condition["event_type"]  # top-level takes precedence
        if any(k in CONDITION_KEYS for k in condition):
            nodes = [condition]  # already a condition tree
        else:
            nodes = [{k: v} for k, v in condition.items()]  # legacy flat multi-field

    if "exclude" in rule:
        exc = rule["exclude"]
        if not isinstance(exc, dict) or not exc:
            return None, "exclude must be a non-empty map"
        nodes.append({"not": {"any": [{k: v} for k, v in exc.items()]}})

    if not nodes:
        return None, "condition cannot be empty (rule would always match)"
    if len(nodes) == 1:
        out["condition"] = nodes[0]
    else:
        out["condition"] = {"all": nodes}
    if out.get("event_type") is None:
        return None, "missing event_type"
    return out, None
