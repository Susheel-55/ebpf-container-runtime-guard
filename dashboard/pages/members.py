"""👥 Member Management — admin adds members; admin + operator can view (v0.3.8)"""

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))

import streamlit as st

from common import AUTH, TOKENS

ROLE_LABELS = {'admin': 'Admin', 'operator': 'Operator', 'analyst': 'Analyst'}


def run():
    username = st.session_state.get('username', '')
    role = st.session_state.get('role', '')

    if role not in ('admin', 'operator'):
        st.error("⛔ Permission denied for member management")
        return

    st.title("👥 Member Management")
    st.caption("Each member has one role; password (≥6 chars) is required on creation")

    # ---- Member list (visible to admin + operator) ----
    st.subheader("Current Members")
    users = AUTH.list_users()
    if users:
        import pandas as pd
        df = pd.DataFrame(users, columns=['Username', 'Role', 'Created'])
        df['Role'] = df['Role'].map(lambda r: ROLE_LABELS.get(r, r))
        st.dataframe(df, use_container_width=True, hide_index=True)

    # ---- Add member (direct for admin; token-gated for operator) ----
    st.subheader("Add Member")
    if role == 'admin':
        _show_add_form(bypass_token=True)
    else:
        # operator: token-gated
        st.caption("🔑 Adding a member requires a temporary token issued by an admin")
        with st.form("op_token_form"):
            token = st.text_input("Temporary Token", type="password",
                                  placeholder="Request from admin")
            submit = st.form_submit_button("Verify Token")
            if submit:
                if TOKENS.verify(token, 'add_member', username):
                    st.session_state['member_token_ok'] = True
                    st.success("✅ Token valid — you can now add a member")
                    st.rerun()
                else:
                    st.error("❌ Token invalid or expired")

        if st.session_state.get('member_token_ok', False):
            _show_add_form(bypass_token=True)


def _show_add_form(bypass_token=True):
    """Add member form (for admin or after token verification)"""
    with st.form("add_member_form"):
        c1, c2 = st.columns(2)
        new_user = c1.text_input("Username", placeholder="e.g. analyst_2")
        new_role = c2.selectbox("Role", ["analyst", "operator"],
                                format_func=lambda r:
                                ROLE_LABELS.get(r, r))
        new_pw = st.text_input("Initial Password (required, ≥6 chars)",
                               type="password")
        submit = st.form_submit_button("✅ Create Member")

        if submit:
            if not new_user or len(new_pw) < 6:
                st.error("Username is required and password must be at least 6 characters")
            elif AUTH.create_user(new_user, new_pw, new_role):
                st.toast(f"✅ Created {new_user} ({ROLE_LABELS.get(new_role)})")
                st.rerun()
            else:
                st.error("Creation failed (username already exists or invalid role)")


run()
