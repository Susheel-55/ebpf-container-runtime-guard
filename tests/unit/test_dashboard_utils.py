"""Unit tests for form condition parsing (v0.4.0 rule engine refactoring -- dashboard side)"""
import yaml
import pytest

# After v0.5.6 dashboard migration, tests point to server.common (no streamlit dependency);
# legacy dashboard.common is deprecated and kept only for rollback comparison.
from server.common import parse_condition_rows, CONDITION_OPS


class TestParseConditionRows:
    def test_exact_match_scalar(self):
        assert parse_condition_rows([("fstype", "==", "proc")]) == [
            {"fstype": "proc"}]

    def test_exact_match_list(self):
        assert parse_condition_rows([("comm", "==", "curl, wget, nc")]) == [
            {"comm": ["curl", "wget", "nc"]}]

    def test_operator_row(self):
        assert parse_condition_rows(
            [("comm", "neq", "dockerd, containerd")]) == [
            {"comm": {"neq": ["dockerd", "containerd"]}}]
        assert parse_condition_rows([("target_path", "startswith", "/etc/")]) == [
            {"target_path": {"startswith": "/etc/"}}]
        assert parse_condition_rows([("target_path", "glob", "/proc/*")]) == [
            {"target_path": {"glob": "/proc/*"}}]

    def test_empty_rows_skipped(self):
        assert parse_condition_rows([("", "==", "x"), ("fstype", "==", "")]) == []

    def test_multiple_rows_all(self):
        nodes = parse_condition_rows(
            [("fstype", "==", "proc"), ("comm", "neq", "dockerd")])
        assert nodes == [{"fstype": "proc"}, {"comm": {"neq": "dockerd"}}]

    def test_ops_cover_schema(self):
        # Form operators must be a subset of rule_schema.OPS (== is the form's representation of exact match)
        from detector.rule_schema import OPS
        assert set(CONDITION_OPS[1:]) <= set(OPS)


class TestAppendRuleToYaml:
    def test_old_style_rule_normalized_and_written(self, monkeypatch, tmp_path):
        """Legacy flat condition normalized and persisted validly via append (consumable by hot reload)"""
        from server import common
        from detector.rule_schema import validate_rules

        rules_file = tmp_path / "rules.yaml"
        audit_file = tmp_path / "audit.log"
        rules_file.write_text("rules:\n")  # block style, consistent with real rules.yaml
        monkeypatch.setattr(common, "RULES_PATH", rules_file)
        monkeypatch.setattr(common, "RULES_AUDIT_LOG", audit_file)

        ok, err = common.append_rule_to_yaml({
            "name": "test_append",
            "severity": "LOW",
            "condition": {"event_type": "execve", "comm": "curl"},
            "action": "alert_and_log",
        }, source="manual")
        assert ok, err
        data = yaml.safe_load(rules_file.read_text())
        assert validate_rules(data["rules"]) == []
        rule = data["rules"][0]
        assert rule["event_type"] == "execve"
        assert "event_type" not in rule["condition"]
        assert rule["condition"] == {"comm": "curl"}
        assert audit_file.exists()

    def test_invalid_rule_rejected(self, monkeypatch, tmp_path):
        """Invalid rules (unknown fields) are rejected without writing to rules file or audit log"""
        from server import common

        rules_file = tmp_path / "rules.yaml"
        audit_file = tmp_path / "audit.log"
        rules_file.write_text(yaml.dump({"rules": []}))
        monkeypatch.setattr(common, "RULES_PATH", rules_file)
        monkeypatch.setattr(common, "RULES_AUDIT_LOG", audit_file)

        ok, err = common.append_rule_to_yaml({
            "name": "bad_rule",
            "severity": "LOW",
            "condition": {"event_type": "execve", "not_a_field": "curl"},
        }, source="manual")
        assert not ok, err
        data = yaml.safe_load(rules_file.read_text())
        assert data["rules"] == []
        assert not audit_file.exists()

    def test_append_after_existing_rules_keeps_yaml_valid(self, monkeypatch, tmp_path):
        """v0.6.5 regression: appending to a **non-empty** rules.yaml (real scenario) no longer corrupts YAML.

        The previous implementation appended `  - name:` (indented) at EOF; for files already rewritten
        at column 0 by update_rule/remove_rule, this was parsed as a nested block under the previous rule,
        making the entire file unreadable and breaking all detection rules. After the fix, read-modify-dump
        rewrites the full file so old and new rules coexist.
        """
        from server import common
        from detector.rule_schema import validate_rules

        rules_file = tmp_path / "rules.yaml"
        audit_file = tmp_path / "audit.log"
        # Matches real config/rules.yaml: existing rules in indented list style
        rules_file.write_text(
            "rules:\n"
            "  - name: existing_one\n"
            "    severity: CRITICAL\n"
            "    event_type: mount\n"
            "    condition:\n"
            "      any:\n"
            "      - target_path: [/proc]\n"
            "    action: alert_and_log\n"
            "  - name: existing_two\n"
            "    severity: HIGH\n"
            "    event_type: execve\n"
            "    condition:\n"
            "      all:\n"
            "      - comm: [dockerd]\n"
            "    action: alert_and_log\n"
        )
        monkeypatch.setattr(common, "RULES_PATH", rules_file)
        monkeypatch.setattr(common, "RULES_AUDIT_LOG", audit_file)

        ok, err = common.append_rule_to_yaml({
            "name": "new_rule",
            "severity": "LOW",
            "condition": {"event_type": "execve", "comm": "curl"},
            "action": "alert_and_log",
        }, source="manual")
        assert ok, err
        # Whole file must be parseable, old and new rules coexist
        data = yaml.safe_load(rules_file.read_text())
        assert validate_rules(data["rules"]) == []
        names = [r["name"] for r in data["rules"]]
        assert names == ["existing_one", "existing_two", "new_rule"]
        # Original rule fields remain intact
        assert data["rules"][0]["severity"] == "CRITICAL"
        assert audit_file.exists()

