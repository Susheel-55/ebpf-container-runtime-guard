"""📊 Overview — System metrics + container filter (v0.3.7)"""

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))

import pandas as pd
import streamlit as st

from common import load_events, load_decisions, load_ai_results


def run():
    st.title("🛡️ Container Security Monitor")

    events = load_events()
    decisions = load_decisions()
    ai_results = load_ai_results()

    if events.empty:
        st.warning("⚠️ No event data yet")
        st.info("Detection system is running — events will appear here automatically when attacks are detected.\n"
                "If no data appears for a long time, verify that the detection service has been started.")
        return

    # ---- Overview stats ----
    c1, c2, c3, c4, c5 = st.columns(5)
    c1.metric("Total Alerts", len(events))
    c2.metric("Pending Review",
              int((events['state'] == 'pending_review').sum())
              if 'state' in events.columns else 0)
    c3.metric("Quarantined",
              int((events['state'] == 'quarantine').sum())
              if 'state' in events.columns else 0)
    netblocked = events.get('netblocked') if 'netblocked' in events.columns \
        else pd.Series(dtype=bool)
    c4.metric("Network Blocked", int(netblocked.fillna(False).sum()))
    fp = events.get('tier3_ai_verdict') if 'tier3_ai_verdict' in events.columns \
        else pd.Series(dtype=str)
    c5.metric("AI False Positives", int((fp == 'false_positive').sum()))

    # ---- AI status ----
    import yaml as _yaml
    ai_cfg = {}
    ai_path = Path(__file__).parent.parent / "config" / "ai_config.yaml"
    if ai_path.exists():
        try:
            ai_cfg = _yaml.safe_load(open(ai_path)) or {}
        except Exception:
            pass
    ai_status = "✅ Enabled" if ai_cfg.get('api_key') else "⚠️ Not Configured"
    st.caption(f"AI Analysis: {ai_status} · Model `{ai_cfg.get('model', 'deepseek-chat')}` · "
               f"{len(ai_results) if not ai_results.empty else 0} AI records")

    # ---- Container filter ----
    containers = sorted(events['container_id'].dropna().unique().tolist())
    selected = st.selectbox("Filter by Container", ["All"] + containers,
                            key="container_filter")
    if selected != "All":
        events = events[events['container_id'] == selected]

    # ---- Recent events preview ----
    st.subheader("Recent Events")
    cols = [c for c in ['timestamp', 'severity', 'rule', 'container_id',
                        'state'] if c in events.columns]
    st.dataframe(events[cols].sort_values('timestamp', ascending=False)
                 .head(10), use_container_width=True, hide_index=True)


run()
