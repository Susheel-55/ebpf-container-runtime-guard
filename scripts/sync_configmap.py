#!/usr/bin/env python3
"""sync_configmap.py — Sync config/rules.yaml to deploy/k8s/configmap.yaml (v0.6.4, H3)

Background (audit fix): ConfigMap is the rule source for K8s deployments, while
config/rules.yaml is always the authoritative source. An audit found that configmap
had drifted for a long time (embedded v0.4.0/10 rules, reverse_shell exclusion
list missing cluster components added in v0.5.6) — deploying with a stale
configmap in production would alert on outdated rules and cause false negative /
false positive regressions.

Usage:
  python scripts/sync_configmap.py           # Sync rules block in place
  python scripts/sync_configmap.py --check   # Drift check (exit 1 on drift)

Only modifies the data.rules.yaml block (line-level 4-space indent replacement);
does not affect responses.yaml / monitor.yaml / blocklist.yaml / ai_config.yaml.
"""
import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RULES_SRC = ROOT / "config" / "rules.yaml"
CONFIGMAP = ROOT / "deploy" / "k8s" / "configmap.yaml"
MARKER = "  rules.yaml: |"


def split_rules_block(lines):
    """Locate the rules.yaml block. Returns (marker_idx, end_idx) — block content lines [marker+1, end)."""
    for i, ln in enumerate(lines):
        if ln.rstrip() == MARKER:
            j = i + 1
            while j < len(lines):
                if lines[j].strip() == "":
                    j += 1
                    continue
                indent = len(lines[j]) - len(lines[j].lstrip(" "))
                if indent < 4:  # Next top-level / 2-space key (e.g. "  responses.yaml: |")
                    break
                j += 1
            return i, j
    raise SystemExit(f"Error: block marker {MARKER!r} not found in {CONFIGMAP}")


def render_block(rules_text):
    """config/rules.yaml → configmap block lines (uniform 4-space indent, no indent on blank lines)."""
    out = []
    for ln in rules_text.splitlines():
        out.append("    " + ln if ln.strip() else "")
    while out and out[-1].strip() == "":  # Trim trailing blank lines in block
        out.pop()
    return out


def normalize(line):
    """Normalize before comparison (blank line indent differences are not treated as drift)."""
    return "" if line.strip() == "" else line


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check", action="store_true",
                    help="Check for drift only without syncing (exit 1 on drift)")
    args = ap.parse_args()

    rules_text = RULES_SRC.read_text(encoding="utf-8")
    cm_lines = CONFIGMAP.read_text(encoding="utf-8").splitlines()

    marker_idx, end_idx = split_rules_block(cm_lines)
    new_block = render_block(rules_text)
    old_block = cm_lines[marker_idx + 1:end_idx]

    # Normalized comparison (rule semantic lines must match; blank line indent ignored)
    drifted = len(new_block) != len(old_block) or \
        any(normalize(a) != normalize(b)
            for a, b in zip(new_block, old_block))

    if not drifted:
        print(f"✅ No drift: {CONFIGMAP} rules.yaml block matches {RULES_SRC}")
        return 0

    print(f"⚠️ Drift detected: {CONFIGMAP} rules.yaml block is behind {RULES_SRC}")
    if args.check:
        print(f"   Fix: python {Path(__file__).name}")
        return 1

    out = cm_lines[:marker_idx + 1] + new_block + cm_lines[end_idx:]
    CONFIGMAP.write_text("\n".join(out) + "\n", encoding="utf-8")
    print(f"✅ Synced {len(old_block)} lines → {len(new_block)} lines to {CONFIGMAP}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
