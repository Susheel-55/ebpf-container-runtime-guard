"""Matcher unit tests (v0.4.0 rule engine refactoring)

- Leaf/combinator table-driven: operator matrix + nested evaluation + edge cases
- Migration equivalence: fixture old rules vs config new rules, event pool checked item-by-item (safety net)
- Migration script output matches config structure
- Reload validation semantics: invalid rules preserve old ruleset, initial load failure raises immediately
"""
import fnmatch
from pathlib import Path

import pytest
import yaml

from detector.engine import EscapeDetector
from detector.rule_schema import RuleValidationError
from scripts.migrate_rules_v04 import migrate_rule

FIXTURES = Path(__file__).parent / "fixtures"
CONFIG_RULES = Path(__file__).resolve().parents[2] / "config" / "rules.yaml"

# Synthetic event pool: covers all rules x edge cases (whitelisted comm, wildcard paths, missing fields)
EVENT_POOL = [
    # mount
    {"event_type": "mount", "pid": 100, "comm": "attacker", "container_id": "c1", "fstype": "proc", "target_path": "/tmp/host_proc"},
    {"event_type": "mount", "pid": 100, "comm": "attacker", "container_id": "c1", "fstype": "proc", "target_path": "/mnt/x"},
    {"event_type": "mount", "pid": 1, "comm": "runc:[2:INIT]", "container_id": "c1", "fstype": "proc", "target_path": "/proc"},
    {"event_type": "mount", "pid": 1, "comm": "dockerd", "container_id": "c1", "fstype": "proc", "target_path": "/proc"},
    {"event_type": "mount", "pid": 100, "comm": "attacker", "container_id": "c1", "fstype": "proc", "target_path": "/proc/thread-self/fd/3"},
    {"event_type": "mount", "pid": 100, "comm": "attacker", "container_id": "c1", "fstype": "cgroup", "target_path": "/tmp/cg"},
    {"event_type": "mount", "pid": 1, "comm": "containerd", "container_id": "c1", "fstype": "cgroup", "target_path": "/sys/fs/cgroup"},
    {"event_type": "mount", "pid": 100, "comm": "attacker", "container_id": "c1", "fstype": "ext4", "target_path": "/mnt/data"},
    {"event_type": "mount", "pid": 100, "comm": "attacker", "container_id": "c1", "target_path": "/var/run/docker.sock"},
    {"event_type": "mount", "pid": 100, "comm": "attacker", "container_id": "c1", "fstype": "tmpfs", "target_path": "/run/docker.sock"},
    {"event_type": "mount", "pid": 100, "fstype": "proc", "target_path": "/tmp/host_proc"},  # missing comm
    # ptrace
    {"event_type": "ptrace", "pid": 200, "comm": "gdb", "container_id": "c1", "target_pid": 1, "request": "PTRACE_ATTACH"},
    {"event_type": "ptrace", "pid": 200, "comm": "gdb", "container_id": "c1", "target_pid": 42, "request": "PTRACE_ATTACH"},
    {"event_type": "ptrace", "pid": 200, "comm": "gdb", "container_id": "c1", "request": "PTRACE_ATTACH"},  # missing target_pid
    # execve
    {"event_type": "execve", "pid": 300, "comm": "nsenter", "container_id": "c1", "target_path": "/usr/bin/nsenter"},
    {"event_type": "execve", "pid": 300, "comm": "nsenter", "container_id": "c1", "target_path": "/usr/bin/other"},
    {"event_type": "execve", "pid": 300, "comm": "attacker", "container_id": "c1", "target_path": "/bin/sh"},
    {"event_type": "execve", "pid": 300, "comm": "bash", "container_id": "c1", "target_path": "/bin/bash"},
    {"event_type": "execve", "pid": 300, "comm": "dash", "container_id": "c1", "target_path": "/usr/bin/dash"},
    {"event_type": "execve", "pid": 300, "comm": "curl", "container_id": "c1", "target_path": "/usr/bin/curl"},
    {"event_type": "execve", "pid": 300, "comm": "attacker", "container_id": "c1", "target_path": "/usr/bin/wget"},
    {"event_type": "execve", "pid": 300, "comm": "attacker", "container_id": "c1", "target_path": "/usr/bin/python3"},
    {"event_type": "execve", "pid": 300, "comm": "attacker", "container_id": "c1"},  # missing target_path
    # connect
    {"event_type": "connect", "pid": 400, "comm": "nc", "container_id": "c1", "daddr": 3232235521, "dport": 4444},
    {"event_type": "connect", "pid": 400, "comm": "dockerd", "container_id": "c1", "daddr": 3232235521, "dport": 443},
    {"event_type": "connect", "pid": 400, "comm": "docker-proxy", "container_id": "c1", "daddr": 3232235521, "dport": 80},
    {"event_type": "connect", "pid": 400, "comm": "curl", "container_id": "c1", "daddr": 3232235521, "dport": 443},
    {"event_type": "connect", "pid": 400, "comm": "attacker", "container_id": "c1", "dport": 4444},  # missing daddr
    {"event_type": "connect", "pid": 400, "comm": "nc", "container_id": "c1"},  # missing dport
    {"event_type": "connect", "pid": 400, "daddr": 3232235521, "dport": 443},  # missing comm
    # openat
    {"event_type": "openat", "pid": 500, "comm": "attacker", "container_id": "c1", "target_path": "/etc/shadow"},
    {"event_type": "openat", "pid": 500, "comm": "runc:[2:INIT]", "container_id": "c1", "target_path": "/etc/shadow"},
    {"event_type": "openat", "pid": 500, "comm": "attacker", "container_id": "c1", "target_path": "/etc/passwd"},
    {"event_type": "openat", "pid": 500, "comm": "attacker", "container_id": "c1", "target_path": "/proc/kcore"},
    {"event_type": "openat", "pid": 500, "comm": "attacker", "container_id": "c1", "target_path": "/host_etc/shadow"},
    {"event_type": "openat", "pid": 500, "comm": "attacker", "container_id": "c1", "target_path": "/host_proc/kcore"},
    {"event_type": "openat", "pid": 500, "comm": "attacker", "container_id": "c1", "target_path": "/etc/hosts"},
    {"event_type": "openat", "pid": 500, "comm": "attacker", "container_id": "c1", "target_path": "/run/docker.sock"},
    {"event_type": "openat", "pid": 500, "comm": "attacker", "container_id": "c1", "target_path": "/host_sys/block"},
    {"event_type": "openat", "pid": 500, "comm": "attacker", "container_id": "c1", "target_path": "/home/user/notes.txt"},
]


@pytest.fixture(scope="module")
def detector():
    return EscapeDetector(str(CONFIG_RULES))


@pytest.fixture(scope="module")
def old_rules():
    data = yaml.safe_load((FIXTURES / "rules_v03_flat.yaml").read_text())
    return data["rules"]


@pytest.fixture(scope="module")
def new_rules():
    data = yaml.safe_load(CONFIG_RULES.read_text())
    return data["rules"]


# ---- v0.3 reference implementation (migration equivalence baseline, verbatim match with historical engine.py) ----

def _legacy_match(event, condition):
    for key, expected in condition.items():
        if key not in event:
            return False
        actual = event[key]
        if isinstance(expected, list):
            if actual not in expected:
                return False
        elif actual != expected:
            return False
    return True


def _legacy_is_excluded(event, exclude):
    for key, patterns in exclude.items():
        if key not in event:
            continue
        actual = str(event[key])
        if isinstance(patterns, str):
            patterns = [patterns]
        for pattern in patterns:
            # Exact match first — fnmatch treats [2:INIT] as a character class (fixed in v0.3.11)
            if actual == pattern:
                return True
            if fnmatch.fnmatch(actual, pattern):
                return True
    return False


def _legacy_check(rule, event):
    """Single-rule logic of legacy check_event (without event_type index)"""
    if not _legacy_match(event, rule["condition"]):
        return False
    return not _legacy_is_excluded(event, rule.get("exclude", {}))


class TestLeafMatch:
    @pytest.mark.parametrize("cond,event,expected", [
        # Scalar exact match
        ({"comm": "bash"}, {"comm": "bash"}, True),
        ({"comm": "bash"}, {"comm": "zsh"}, False),
        ({"target_pid": 1}, {"target_pid": 1}, True),
        ({"target_pid": 1}, {"target_pid": 2}, False),
        # List OR exact match
        ({"comm": ["bash", "dash"]}, {"comm": "dash"}, True),
        ({"comm": ["bash", "dash"]}, {"comm": "fish"}, False),
        ({"comm": ["bash", "dash"]}, {"pid": 1}, False),  # missing field
        # neq
        ({"comm": {"neq": "runc"}}, {"comm": "bash"}, True),
        ({"comm": {"neq": "runc"}}, {"comm": "runc"}, False),
        ({"comm": {"neq": ["dockerd", "containerd"]}}, {"comm": "runc"}, True),
        ({"comm": {"neq": ["dockerd", "containerd"]}}, {"comm": "dockerd"}, False),
        # startswith / endswith / contains
        ({"target_path": {"startswith": "/etc/"}}, {"target_path": "/etc/shadow"}, True),
        ({"target_path": {"startswith": "/etc/"}}, {"target_path": "/tmp/x"}, False),
        ({"target_path": {"endswith": ".sh"}}, {"target_path": "evil.sh"}, True),
        ({"target_path": {"endswith": ".sh"}}, {"target_path": "evil.py"}, False),
        ({"comm": {"contains": "dock"}}, {"comm": "dockerd"}, True),
        ({"comm": {"contains": "dock"}}, {"comm": "runc"}, False),
        # glob (including exact-first regression: runc:[2:INIT])
        ({"target_path": {"glob": "/proc/thread-self/fd/*"}}, {"target_path": "/proc/thread-self/fd/3"}, True),
        ({"target_path": {"glob": "/proc/thread-self/fd/*"}}, {"target_path": "/tmp/x"}, False),
        ({"comm": {"glob": "runc:[2:INIT]"}}, {"comm": "runc:[2:INIT]"}, True),
        ({"comm": {"glob": "runc:[2:INIT]"}}, {"comm": "runc"}, False),
        # exists
        ({"fstype": {"exists": True}}, {"fstype": "proc"}, True),
        ({"fstype": {"exists": True}}, {"comm": "runc"}, False),
        ({"fstype": {"exists": False}}, {"fstype": "proc"}, False),
        ({"fstype": {"exists": False}}, {"comm": "runc"}, True),
        # Embedded operator elements inside list (OR semantics)
        ({"target_path": ["/etc/shadow", {"endswith": "docker.sock"}]}, {"target_path": "/run/docker.sock"}, True),
        ({"target_path": ["/etc/shadow", {"endswith": "docker.sock"}]}, {"target_path": "/etc/hosts"}, False),
        ({"comm": [{"glob": "runc:[2:INIT]"}, "bash"]}, {"comm": "runc:[2:INIT]"}, True),
        # bitand (v0.4.2)
        ({"cap_effective": {"bitand": 2097152}}, {"cap_effective": 2097152}, True),   # CAP_SYS_ADMIN
        ({"cap_effective": {"bitand": 2097152}}, {"cap_effective": 1048576}, False),  # CAP_SYS_RAWIO
        ({"cap_effective": {"bitand": 2097152}}, {"cap_effective": 2097152 | 1}, True),
        ({"cap_effective": {"bitand": 2097152}}, {"comm": "x"}, False),  # missing field
        ({"cap_effective": {"bitand": "2097152"}}, {"cap_effective": 2097152}, False),  # non-int value
        ({"cap_effective": [{"bitand": 2097152}, 0]}, {"cap_effective": 2097152}, True),  # embedded in list
    ])
    def test_leaf(self, detector, cond, event, expected):
        (field, spec), = cond.items()
        assert detector._match_leaf(field, spec, event) == expected

    @pytest.mark.parametrize("cond,event,expected", [
        # all / any / not
        ({"all": [{"fstype": "proc"}, {"comm": "mount"}]},
         {"fstype": "proc", "comm": "mount"}, True),
        ({"all": [{"fstype": "proc"}, {"comm": "mount"}]},
         {"fstype": "proc", "comm": "dockerd"}, False),
        ({"any": [{"fstype": "proc"}, {"comm": "mount"}]},
         {"fstype": "ext4", "comm": "mount"}, True),
        ({"any": [{"fstype": "proc"}, {"comm": "mount"}]},
         {"fstype": "ext4", "comm": "bash"}, False),
        ({"not": {"comm": ["dockerd"]}}, {"comm": "attacker"}, True),
        ({"not": {"comm": ["dockerd"]}}, {"comm": "dockerd"}, False),
        # Nested 3 levels
        ({"all": [{"fstype": "proc"},
                  {"not": {"any": [{"comm": ["dockerd", "containerd"]},
                                   {"fstype": "cgroup"}]}}]},
         {"fstype": "proc", "comm": "attacker"}, True),
        ({"all": [{"fstype": "proc"},
                  {"not": {"any": [{"comm": ["dockerd", "containerd"]},
                                   {"fstype": "cgroup"}]}}]},
         {"fstype": "proc", "comm": "dockerd"}, False),
        ({"all": [{"fstype": "proc"},
                  {"not": {"any": [{"comm": ["dockerd", "containerd"]},
                                   {"fstype": "cgroup"}]}}]},
         {"fstype": "cgroup", "comm": "attacker"}, False),
        # not with missing field (comm missing -> leaf False -> not -> True)
        ({"not": {"comm": ["dockerd"]}}, {"pid": 1}, True),
        # Empty list semantics (rejected at validation layer, fallback at eval layer)
        ({"all": []}, {"comm": "x"}, True),
        ({"any": []}, {"comm": "x"}, False),
    ])
    def test_combinators(self, detector, cond, event, expected):
        assert detector._eval_node(cond, event) == expected

    def test_runc_bracket_regression(self, detector):
        """v0.3.11 regression: runc:[2:INIT] must not be misclassified as an fnmatch character class"""
        cond = {"not": {"any": [{"comm": ["dockerd", "containerd", "runc:[2:INIT]", "runc"]}]}}
        assert detector._eval_node(cond, {"comm": "runc:[2:INIT]"}) is False
        assert detector._eval_node(cond, {"comm": "bash"}) is True


class TestMigrationEquivalence:
    def test_migration_output_matches_config(self, old_rules, new_rules):
        """Migration script output matches same-named rules in config/rules.yaml one by one (migration fidelity)

        Since v0.4.2, config contains new rules (12 rules); only compare the 10 rules covered by migration.
        v0.5.6: reverse_shell exclusion list was manually expanded (coredns/traefik etc. system
        components to prevent false positives) — rule enhancement rather than migration output;
        special-cased to verify only the migrated subset matches.
        """
        migrated = [r for r in new_rules if r["name"] in {o["name"]
                                                          for o in old_rules}]
        assert len(migrated) == len(old_rules)
        for old, new in zip(old_rules, migrated):
            assert old["name"] == new["name"]
            if old["name"] == "nsenter_escape":
                # v0.6.6 empirical fix: original condition comm=nsenter AND target_path=/usr/bin/nsenter
                # never co-occurred in the same execve record (see config/rules.yaml comments),
                # causing false negatives. Manually removed comm condition and expanded paths to
                # common install locations — rule enhancement rather than migration output;
                # special-cased to verify "paths are a superset + comm removed".
                migrated_cond = migrate_rule(old)["condition"]
                old_paths = migrated_cond["all"][1]["target_path"]
                new_cond = new["condition"]
                assert set(old_paths) <= set(new_cond["target_path"]), \
                    f"nsenter_escape paths should be a superset: {old_paths} not subset of {new_cond['target_path']}"
                assert "comm" not in new_cond, "nsenter_escape should no longer depend on comm"
                continue
            if old["name"] == "reverse_shell":
                # Manual enhancement: exclusion list expanded; migration logic itself should match (exclusion is a superset)
                migrated_cond = migrate_rule(old)["condition"]
                new_cond = new["condition"]
                old_excl = migrated_cond["not"]["any"][0]["comm"]
                new_excl = new_cond["not"]["any"][0]["comm"]
                assert set(old_excl) <= set(new_excl), \
                    f"reverse_shell exclusion list should be a superset (migration+enhancement): {old_excl} not subset of {new_excl}"
                continue
            assert migrate_rule(old) == new, f"Rule {old['name']} migration output does not match config"

    def test_old_vs_new_semantics_equivalent(self, old_rules, detector):
        """Semantic equivalence: legacy check vs new evaluator, consistent across event pool"""
        new_rules = detector.rules
        mismatches = []
        for old in old_rules:
            new = next(r for r in new_rules if r["name"] == old["name"])
            if old["condition"].get("event_type") != new["event_type"]:
                mismatches.append((old["name"], "event_type mismatch", old, new))
                continue
            for ev in EVENT_POOL:
                if ev.get("event_type") != old["condition"].get("event_type"):
                    continue
                old_hit = _legacy_check(old, ev)
                new_hit = detector._eval_node(new["condition"], ev)
                if old_hit != new_hit:
                    mismatches.append((old["name"], ev, old_hit, new_hit))
        assert mismatches == []

    def test_runc_init_exclusion_still_works(self, detector):
        """Regression: procfs_mount_escape does not alert on runc:[2:INIT] mounts (whitelisted)"""
        rule = next(r for r in detector.rules if r["name"] == "procfs_mount_escape")
        base = {"event_type": "mount", "fstype": "proc", "target_path": "/proc"}
        assert detector._eval_node(rule["condition"], {**base, "comm": "runc:[2:INIT]"}) is False
        assert detector._eval_node(rule["condition"], {**base, "comm": "mount"}) is True

    def test_glob_exclusion_preserved(self, detector):
        """Regression: /proc/thread-self/fd/* wildcard exclusion semantics preserved"""
        rule = next(r for r in detector.rules if r["name"] == "procfs_mount_escape")
        base = {"event_type": "mount", "fstype": "proc", "comm": "mount"}
        assert detector._eval_node(rule["condition"], {**base, "target_path": "/proc/thread-self/fd/3"}) is False
        assert detector._eval_node(rule["condition"], {**base, "target_path": "/tmp/x"}) is True


VALID_RULE = {
    "name": "ok_rule",
    "event_type": "mount",
    "severity": "LOW",
    "condition": {"fstype": "proc"},
}
INVALID_RULE = {
    "name": "bad_rule",
    "event_type": "mount",
    "severity": "LOW",
    "condition": {"fstype": "proc", "comm": "x"},  # dual-key node
}


class TestReloadValidation:
    def test_first_load_raises_on_invalid(self, tmp_path):
        rules_file = tmp_path / "rules.yaml"
        rules_file.write_text(yaml.dump({"rules": [INVALID_RULE]}))
        with pytest.raises(RuleValidationError):
            EscapeDetector(str(rules_file))

    def test_reload_keeps_old_rules_on_invalid(self, tmp_path):
        rules_file = tmp_path / "rules.yaml"
        rules_file.write_text(yaml.dump({"rules": [VALID_RULE]}))
        d = EscapeDetector(str(rules_file))
        assert len(d.rules) == 1
        rules_file.write_text(yaml.dump({"rules": [VALID_RULE, INVALID_RULE]}))
        d.reload()
        assert len(d.rules) == 1, "Invalid rules must not clear the ruleset"

    def test_reload_applies_valid_changes(self, tmp_path):
        rules_file = tmp_path / "rules.yaml"
        rules_file.write_text(yaml.dump({"rules": [VALID_RULE]}))
        d = EscapeDetector(str(rules_file))
        extra = {**VALID_RULE, "name": "ok_rule_2"}
        rules_file.write_text(yaml.dump({"rules": [VALID_RULE, extra]}))
        d.reload()
        assert len(d.rules) == 2
