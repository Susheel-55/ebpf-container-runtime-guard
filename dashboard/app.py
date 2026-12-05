#!/usr/bin/env python3
"""
eBPF Container Guard — Security Monitoring Dashboard (v0.3.12, RBAC)

Multi-page dashboard with role-based access control:
  - Login required (admin / operator / analyst)
  - Navigation filtered by role
  - Temporary tokens for privileged ops (v0.3.8)
  - First-login forced password change (v0.3.12)

Run:  streamlit run dashboard/app.py
"""

import sys
from pathlib import Path

import streamlit as st

sys.path.insert(0, str(Path(__file__).parent))

from common import REFRESH_SECONDS, AUTH, TOKENS

ROLE_LABELS = {'admin': 'Admin', 'operator': 'Operator', 'analyst': 'Analyst'}

st.set_page_config(
    page_title="eBPF Container Guard",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ================================================================
# Initial admin bootstrap (first start — password printed to terminal)
# ================================================================
initial_pw = AUTH.ensure_initial_admin()
if initial_pw:
    print("=" * 60)
    print("🔐 First Startup — Initial admin account created")
    print(f"   Username: admin")
    print(f"   Initial Password: {initial_pw}")
    print("   Please log in and change the password immediately!")
    print("=" * 60)

# ================================================================
# Sidebar (user info / logout)
# ================================================================
st.sidebar.title("🛡️ eBPF Container Guard")
st.sidebar.caption("v0.3.12 · Real-time Detection · AI Analysis · Human-in-the-Loop")

logged_in = st.session_state.get('logged_in', False)
if logged_in:
    username = st.session_state['username']
    role = st.session_state['role']
    st.sidebar.markdown(f"👤 **{username}** · "
                        f"{ROLE_LABELS.get(role, role)}")

    # v0.3.12: logout only — password change moved to forced page
    if st.sidebar.button("🚪 Logout"):
        for k in ['username', 'role', 'logged_in']:
            st.session_state.pop(k, None)
        st.rerun()
else:
    st.sidebar.caption("Not logged in")

st.sidebar.divider()

# ================================================================
# First-login: forced password change (v0.3.12)
# ================================================================
if logged_in and st.session_state.get('must_change_pw', False):
    st.title("🔄 First Login — Please Change Initial Password")
    st.warning("You are logged in with the initial password. Please change it immediately for security.")

    with st.form("force_change_pw", clear_on_submit=True):
        new_pw = st.text_input("New Password (≥6 chars)", type="password",
                               key="fc_new")
        confirm_pw = st.text_input("Confirm New Password", type="password",
                                   key="fc_confirm")
        submitted = st.form_submit_button("Change Password & Re-login",
                                          use_container_width=True)

        if submitted:
            if not new_pw or not confirm_pw:
                st.error("Please fill in both password fields")
            elif len(new_pw) < 6:
                st.error("Password must be at least 6 characters")
            elif new_pw != confirm_pw:
                st.error("Passwords do not match")
            elif AUTH.change_password(username, new_pw):
                # Clear session to force re-login
                for k in ['username', 'role', 'logged_in', 'must_change_pw']:
                    st.session_state.pop(k, None)
                st.success("✅ Password updated; please log in again with your new password")
                st.rerun()
            else:
                st.error("Failed to change password")

    st.stop()  # Don't render navigation below

# ================================================================
# Navigation (role-filtered)
# ================================================================

# Pages visible to all roles
common_pages = [
    st.Page("pages/overview.py", title="Overview", icon="📊", default=True),
    st.Page("pages/behavior_log.py", title="Behavior Log", icon="📋"),
    st.Page("pages/review_queue.py", title="Review Queue", icon="⏳"),
    st.Page("pages/ai_rules.py", title="AI Rules", icon="🧠"),
    st.Page("pages/rules.py", title="Rules", icon="📜"),
    st.Page("pages/alerts.py", title="Live Alerts", icon="📡"),
]

admin_pages = [
    st.Page("pages/members.py", title="Members", icon="👥"),
]

settings_pages = [
    st.Page("pages/settings.py", title="Settings", icon="⚙️"),
]

if not logged_in:
    # Only login page visible before authentication
    pages = [st.Page("pages/login.py", title="Login", icon="🔐",
                     default=True)]
else:
    role = st.session_state['role']
    pages = list(common_pages)
    if role in ('admin', 'operator'):
        pages += settings_pages
    if role == 'admin':
        pages += admin_pages

pg = st.navigation(pages)
pg.run()

st.sidebar.divider()
st.sidebar.caption("Data sources: events.log · decisions.log · "
                   "ai_results.log · rules.yaml")
