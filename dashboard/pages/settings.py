"""⚙️ Settings — AI Config (admin+operator) / Password (all) / Temp Tokens (admin+operator) (v0.3.8)"""

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))

import yaml as _yaml
import streamlit as st

from common import AI_CONFIG_PATH, AUTH, TOKENS

ROLE_LABELS = {'admin': 'Admin', 'operator': 'Operator', 'analyst': 'Analyst'}


def run():
    username = st.session_state.get('username', '')
    role = st.session_state.get('role', '')

    st.title("⚙️ Settings")

    # ================================================================
    # Change own password — all roles
    # ================================================================
    st.subheader("🔑 Change Password")
    with st.form("change_pw_form"):
        old_pw = st.text_input("Current Password", type="password")
        new_pw = st.text_input("New Password (≥6 chars)", type="password")
        if st.form_submit_button("Change Password"):
            if not AUTH.verify(username, old_pw):
                st.error("❌ Current password is incorrect")
            elif len(new_pw) < 6:
                st.error("New password must be at least 6 characters")
            elif AUTH.change_password(username, new_pw):
                st.toast("✅ Password updated")
                st.rerun()

    st.divider()

    # ================================================================
    # AI Config — admin + operator
    # ================================================================
    if role in ('admin', 'operator'):
        st.subheader("🤖 AI Configuration")
        st.caption("Click save after editing — guard hot-reloads within 3 seconds without restart. "
                   "API Key is stored only in local ai_config.yaml (gitignored)")

        ai_cfg = {}
        if AI_CONFIG_PATH.exists():
            try:
                with open(AI_CONFIG_PATH, 'r') as f:
                    ai_cfg = _yaml.safe_load(f) or {}
            except Exception:
                pass

        has_key = bool(ai_cfg.get('api_key'))
        ai_status = "✅ Enabled" if has_key else "⚠️ Not Configured (AI analysis disabled)"
        st.markdown(f"**Status**: {ai_status} · "
                    f"Model: `{ai_cfg.get('model', 'deepseek-chat')}` · "
                    f"Base URL: `{ai_cfg.get('base_url', 'https://api.deepseek.com/v1')}`")

        with st.form("ai_config_form"):
            base_url = st.text_input(
                "Base URL (OpenAI-compatible endpoint)",
                value=ai_cfg.get('base_url', 'https://api.deepseek.com/v1'),
                placeholder="https://api.deepseek.com/v1")
            model = st.text_input(
                "Model", value=ai_cfg.get('model', 'deepseek-chat'))
            key_placeholder = ("Configured (sk-...%s)" % ai_cfg['api_key'][-4:]
                               if has_key else "sk-...")
            api_key = st.text_input(
                "API Key (leave blank to keep existing)",
                type="password", placeholder=key_placeholder)
            c1, c2 = st.columns(2)
            auto_th = c1.number_input(
                "Auto-Response Threshold (%)",
                value=int(ai_cfg.get('auto_response_threshold', 85)),
                min_value=0, max_value=100)
            review_th = c2.number_input(
                "Human Review Threshold (%)",
                value=int(ai_cfg.get('pending_review_threshold', 60)),
                min_value=0, max_value=100)
            save_ai = st.form_submit_button("💾 Save AI Config")

            if save_ai:
                new_cfg = {
                    'api_key': api_key if api_key else ai_cfg.get('api_key', ''),
                    'model': model,
                    'base_url': base_url,
                    'auto_response_threshold': int(auto_th),
                    'pending_review_threshold': int(review_th),
                }
                try:
                    with open(AI_CONFIG_PATH, 'w') as f:
                        _yaml.safe_dump(new_cfg, f, allow_unicode=True,
                                        sort_keys=False)
                    st.toast("✅ AI config saved — guard hot-reload active")
                    st.rerun()
                except Exception as e:
                    st.error(f"Save failed: {e}")

        st.divider()

        # ================================================================
        # Temporary auth token — admin issues add_member/add_rule; operator issues add_rule
        # ================================================================
        st.subheader("🔑 Temporary Authorization")
        st.caption("Issue one-time temporary tokens to lower-privilege roles (e.g. analyst) "
                   "for elevated operations (add rule/member). "
                   "Valid for 1–5 minutes, invalidated after use, fully audited.")

        grantable = ['add_rule'] if role == 'operator' \
            else ['add_member', 'add_rule']
        purpose_labels = {'add_member': 'Add Member', 'add_rule': 'Add Rule'}

        with st.form("grant_token_form"):
            c1, c2 = st.columns(2)
            purpose = c1.selectbox(
                "Purpose",
                grantable,
                format_func=lambda p: purpose_labels.get(p, p))
            ttl = c2.slider("TTL (minutes)", 1, 5, 3)
            if st.form_submit_button("🎫 Generate Temp Token"):
                token = TOKENS.generate(purpose, username, ttl=ttl * 60)
                if token:
                    st.session_state['generated_token'] = token
                    st.session_state['token_purpose'] = purpose
                    st.rerun()
                else:
                    st.error("Generation failed (invalid permission or purpose)")

        if st.session_state.get('generated_token'):
            t = st.session_state['generated_token']
            p = st.session_state['token_purpose']
            st.code(t)
            st.caption(f"Purpose: {purpose_labels.get(p, p)} · "
                       f"TTL {ttl} min · Single-use")
            if st.button("🎫 Done, clear display"):
                st.session_state.pop('generated_token', None)
                st.session_state.pop('token_purpose', None)
                st.rerun()

        # Active tokens + revoke
        active = TOKENS.list_active()
        if active:
            with st.expander(f"📋 Active Tokens ({len(active)})"):
                for t in active:
                    st.markdown(
                        f"- `{t['token']}` · {purpose_labels.get(t['purpose'], t['purpose'])}"
                        f" · Grantor {t['grantor']} · "
                        f"{int((t['expires'] - __import__('time').time()) / 60)} min left")
                    if st.button(f"Revoke {t['token']}", key=f"revoke_{t['token']}"):
                        TOKENS.revoke(t['token'], username)
                        st.toast("Revoked")
                        st.rerun()

        # Auth audit
        import json as _json
        audit_path = Path(__file__).parent.parent / "auth_audit.log"
        if audit_path.exists():
            with st.expander("📋 Authorization Audit"):
                rows = []
                for line in open(audit_path):
                    line = line.strip()
                    if line:
                        try:
                            rows.append(_json.loads(line))
                        except Exception:
                            pass
                if rows:
                    import pandas as pd
                    df = pd.DataFrame(rows)
                    cols = [c for c in ['timestamp', 'action', 'grantor',
                                         'used_by', 'purpose']
                            if c in df.columns]
                    st.dataframe(df[cols].sort_values(
                        'timestamp', ascending=False).head(50),
                        use_container_width=True, hide_index=True)
    else:
        st.info("AI config and temporary tokens are only available to admin/operator — you can change your password above")


run()
