#!/usr/bin/env python3
"""One-time migration: flat condition in rules.yaml → v0.4 nested condition tree (Falco-style AND/OR/not)

Mapping rules (strictly preserves semantics; new operators are for new rules only):
- Lift event_type out of condition → top level (for indexing + implicit AND)
- Multiple fields → all
- List → OR exact match (kept as-is)
- exclude → not: {any: [...]}  (original exclude was cross-field OR)

Usage:
  python3 scripts/migrate_rules_v04.py [rules.yaml] [--out OUT] [--no-backup]
"""
import argparse
import shutil
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
for p in (ROOT, ROOT / "src"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from detector.rule_schema import validate_rules  # noqa: E402


def _exclude_item(value):
    """exclude value item: contains fnmatch wildcard (*?) → glob operator (preserves legacy wildcard semantics),
    otherwise keep exact (bracket patterns like runc:[2:INIT] are handled by exact match first, no glob needed)"""
    if isinstance(value, str) and any(c in value for c in "*?"):
        return {"glob": value}
    return value


def migrate_rule(rule):
    """Convert single legacy rule → new schema (does not mutate original dict)"""
    out = {k: v for k, v in rule.items() if k not in ("condition", "exclude")}
    cond = rule.get("condition", {})
    out["event_type"] = rule.get("event_type") or cond.get("event_type")
    if not out["event_type"]:
        raise ValueError(f"Rule {rule.get('name')!r}: missing event_type")

    nodes = [{k: v} for k, v in cond.items() if k != "event_type"]
    exc = rule.get("exclude")
    if exc:
        if not isinstance(exc, dict) or not exc:
            raise ValueError(f"Rule {rule.get('name')!r}: exclude must be a non-empty map")
        any_nodes = [
            {k: [_exclude_item(x) for x in v] if isinstance(v, list) else _exclude_item(v)}
            for k, v in exc.items()
        ]
        nodes.append({"not": {"any": any_nodes}})
    if not nodes:
        raise ValueError(f"Rule {rule.get('name')!r}: condition is empty after migration (rule would always be true)")

    out["condition"] = nodes[0] if len(nodes) == 1 else {"all": nodes}
    return out


def main():
    parser = argparse.ArgumentParser(description="Migrate rules.yaml to v0.4 schema")
    parser.add_argument("rules_file", nargs="?", default="config/rules.yaml")
    parser.add_argument("--out", help="Output file (default: backup and overwrite in place)")
    parser.add_argument("--no-backup", action="store_true", help="Do not back up original file")
    args = parser.parse_args()

    path = Path(args.rules_file)
    data = yaml.safe_load(path.read_text())
    old_rules = data.get("rules", [])
    print(f"Loaded {len(old_rules)} rules: {path}")

    migrated = []
    for rule in old_rules:
        try:
            migrated.append(migrate_rule(rule))
        except ValueError as e:
            print(f"❌ {e}", file=sys.stderr)
            sys.exit(1)

    errors = validate_rules(migrated)
    if errors:
        for i, msg in errors:
            print(f"❌ Rule #{i} failed post-migration validation: {msg}", file=sys.stderr)
        sys.exit(1)

    dump = yaml.dump({"rules": migrated}, allow_unicode=True, sort_keys=False)
    if args.out:
        Path(args.out).write_text(dump)
        print(f"✅ Wrote {args.out} ({len(migrated)} rules, schema validation passed)")
    else:
        if not args.no_backup:
            backup = path.with_suffix(path.suffix + ".v03.bak")
            shutil.copy2(path, backup)
            print(f"Original file backed up to: {backup}")
        path.write_text(dump)
        print(f"✅ Migrated {path} ({len(migrated)} rules, schema validation passed)")


if __name__ == "__main__":
    main()
