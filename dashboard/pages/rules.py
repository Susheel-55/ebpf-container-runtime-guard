"""📜 Rule Management — View (all roles) / Add (admin+operator, analyst via token) / Audit (v0.3.8)

v0.4.0: Multi-row condition form (field + operator + value), event_type as top-level key.
"""

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))

import yaml
import streamlit as st

from common import (load_rules, load_rule_audit, append_rule_to_yaml, TOKENS,
                    CONDITION_OPS, parse_condition_rows)


def run():
    username = st.session_state.get('username', '')
    role = st.session_state.get('role', '')

    st.title("📜 Rule Management")
    st.caption("View existing detection rules and add rules manually — all changes are audited "
               "and hot-reload takes effect within 3 seconds. "
               "(Analysts can view rules to assist triage; adding rules requires admin/operator or a temp token)")

    # ---- View rules: all roles ----
    rules_df = load_rules()
    if not rules_df.empty:
        show_cols = [c for c in ['name', 'severity', 'description',
                                 'attack_vector', 'event_type']
                     if c in rules_df.columns]
        st.dataframe(rules_df[show_cols], use_container_width=True,
                     hide_index=True)
        with st.expander("🔍 Rule Condition Details (YAML)"):
            for _, r in rules_df.iterrows():
                st.markdown(f"**{r.get('name')}** "
                            f"`{r.get('event_type', '?')}`")
                st.code(yaml.dump(r.get('condition', {}), allow_unicode=True),
                        language="yaml")

    # ---- Add rule: direct for admin/operator; token-gated for analyst ----
    can_add = role in ('admin', 'operator')
    if not can_add:
        with st.expander("🔑 Add Rule (requires temporary token)"):
            st.caption("Request an add_rule temporary token from admin/operator")
            with st.form("analyst_rule_token"):
                token = st.text_input("Temporary Token", type="password")
                if st.form_submit_button("Verify Token"):
                    if TOKENS.verify(token, 'add_rule', username):
                        st.session_state['rule_token_ok'] = True
                        st.success("✅ Token valid")
                        st.rerun()
                    else:
                        st.error("❌ Token invalid or expired")
        can_add = st.session_state.get('rule_token_ok', False)

    # Manual rule form
    with st.expander("➕ Add Rule Manually", expanded=can_add):
        if not can_add:
            st.caption("⛔ Permission denied — requires admin/operator or temporary token")
        with st.form("manual_rule_form"):
            c1, c2 = st.columns(2)
            rule_name = c1.text_input("Rule Name (letters + underscores)",
                                      placeholder="manual_rule_1")
            severity = c2.selectbox("Severity", ["CRITICAL", "HIGH",
                                                 "MEDIUM", "LOW"])
            description = st.text_input("Description")
            c3, c4 = st.columns(2)
            event_type = c3.selectbox("Event Type", ["mount", "ptrace",
                                                     "openat", "execve",
                                                     "connect"])
            attack_vector = c4.text_input("Attack Vector (optional)",
                                          placeholder="my_vector")
            st.caption("Condition rows: field + operator + value. "
                       "Multiple rows are ANDed; comma-separated values = OR list; "
                       "operators: neq/startswith/endswith/contains/glob")
            cond_rows = []
            for i in range(3):
                fc1, fc2, fc3 = st.columns([2, 2, 3])
                field = fc1.text_input(
                    "Field", key=f"cond_f{i}",
                    placeholder="e.g. fstype / comm / target_path")
                op = fc2.selectbox("Operator", CONDITION_OPS, key=f"cond_o{i}")
                value = fc3.text_input(
                    "Value", key=f"cond_v{i}",
                    placeholder="e.g. proc / nsenter / /etc/shadow, /tmp/x")
                cond_rows.append((field, op, value))
            submitted = st.form_submit_button("✅ Add Rule")

            if submitted:
                if not can_add:
                    st.error("⛔ Permission denied to add rules")
                elif not rule_name:
                    st.error("Rule name is required")
                else:
                    nodes = parse_condition_rows(cond_rows)
                    if not nodes:
                        st.error("Fill in at least one condition row (field + value)")
                    else:
                        rule = {
                            'name': rule_name,
                            'description': description or f"Manual rule: {rule_name}",
                            'severity': severity,
                            'event_type': event_type,
                            'condition': (nodes[0] if len(nodes) == 1
                                          else {"all": nodes}),
                            'action': 'alert_and_log',
                        }
                        if attack_vector:
                            rule['attack_vector'] = attack_vector
                        if append_rule_to_yaml(rule, source='manual'):
                            load_rules.clear()
                            st.toast(f"✅ Rule {rule_name} added and active")
                            st.rerun()

    # Rule change audit history
    audit_df = load_rule_audit()
    if not audit_df.empty:
        with st.expander(f"📋 Rule Change Audit ({len(audit_df)} entries)"):
            acols = [c for c in ['timestamp', 'action', 'rule_name',
                                 'source'] if c in audit_df.columns]
            st.dataframe(audit_df[acols].sort_values(
                'timestamp', ascending=False), use_container_width=True,
                hide_index=True)


run()
