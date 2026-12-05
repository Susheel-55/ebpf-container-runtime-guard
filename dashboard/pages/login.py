"""🔐 Login — Authentication before entering the panel (v0.3.8)"""

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))

import streamlit as st

from auth import AuthManager
from common import AUTH

ROLE_LABELS = {'admin': 'Admin', 'operator': 'Operator', 'analyst': 'Analyst'}


def run():
    st.title("🔐 Sign In to eBPF Container Guard")
    st.caption("Roles: Admin > Operator > Analyst")

    with st.form("login_form"):
        username = st.text_input("Username")
        password = st.text_input("Password", type="password")
        submitted = st.form_submit_button("Sign In", use_container_width=True)

        if submitted:
            if not username or not password:
                st.error("Please enter username and password")
            elif AUTH.verify(username, password):
                role = AUTH.get_role(username)
                st.session_state['username'] = username
                st.session_state['role'] = role
                st.session_state['logged_in'] = True
                # v0.3.10: force password change for initial passwords
                if AUTH.is_initial_password(username):
                    st.session_state['must_change_pw'] = True
                    st.rerun()
                st.toast(f"✅ Welcome, {username} ({ROLE_LABELS.get(role, role)})")
                st.rerun()
            else:
                st.error("❌ Invalid username or password")


run()
