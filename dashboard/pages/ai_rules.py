"""🧠 AI Suggested Rules — Unknown attack discovery review (v0.3.7)"""

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))

import yaml
import streamlit as st

from common import (load_ai_results, load_decisions, load_rules,
                    load_rule_audit, append_rule_to_yaml, record_decision)


def run():
    st.title("🧠 AI Suggested Rules")
    st.caption("New rules suggested by AI when discovering unknown attack patterns — "
               "one-click add after human review (takes effect automatically via hot-reload)")

    ai_results = load_ai_results()
    decisions = load_decisions()

    # Processed suggestions
    processed_suggestions = set()
    if not decisions.empty and 'scope' in decisions.columns:
        processed_suggestions = set(
            decisions[decisions['scope'] == 'suggested_rule']
            ['container_id'].astype(str))

    suggestions = []
    if not ai_results.empty and 'suggested_rule' in ai_results.columns:
        for _, ar in ai_results.iterrows():
            if ar.get('suggested_rule'):
                suggestions.append(ar)

    if not suggestions:
        st.success("No AI suggested rules — AI has not discovered any unknown attack patterns")
        return

    for ar in suggestions:
        key = str(ar['event_ts'])
        if key in processed_suggestions:
            continue
        rule = ar['suggested_rule']
        with st.container(border=True):
            st.markdown(f"**🤖 AI Suggested Rule**: "
                        f"`{rule.get('name', 'unnamed')}`")
            st.markdown(f"Description: {rule.get('description', '-')} · "
                        f"Severity: {rule.get('severity', '-')} · "
                        f"Event Type: `{rule.get('event_type', '?')}`")
            st.code(yaml.dump(rule, allow_unicode=True,
                              sort_keys=False), language="yaml")
            st.caption(f"Source Event: {key} · Attack Vector: "
                       f"{ar.get('attack_vector', '?')}")
            b1, b2 = st.columns(2)
            with b1:
                if st.button("✅ Approve & Add",
                             key=f"rule_confirm_{key}",
                             use_container_width=True,
                             help="Append to rules.yaml; takes effect immediately via hot-reload"):
                    if append_rule_to_yaml(rule):
                        record_decision(key, 'confirmed',
                                        scope='suggested_rule')
                        st.toast(f"✅ Rule {rule.get('name')} added and active")
                        st.rerun()
                    else:
                        st.error("Failed to write rule")
            with b2:
                if st.button("❌ Dismiss",
                             key=f"rule_dismiss_{key}",
                             use_container_width=True,
                             help="Dismiss this suggested rule"):
                    record_decision(key, 'dismissed', scope='suggested_rule')
                    st.toast(f"❌ Dismissed rule {rule.get('name')}")
                    st.rerun()


run()
