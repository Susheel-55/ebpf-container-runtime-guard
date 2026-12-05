"""📡 Live Alert Stream + 🚫 Network Block Records (v0.3.7)"""

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))

import pandas as pd
import streamlit as st

from common import load_events, load_decisions


def run():
    st.title("📡 Live Alert Stream")

    events = load_events()
    decisions = load_decisions()

    if events.empty:
        st.info("No events yet — alerts will appear here once guard detects attacks")
        return

    # Container-level decision join
    if not decisions.empty and 'container_id' in decisions.columns:
        dec_map = dict(zip(decisions['container_id'].astype(str),
                           decisions['decision']))
        events['human_decision'] = events['container_id'].astype(str).map(
            dec_map).fillna('')
    else:
        events['human_decision'] = ''

    display_cols = ['timestamp', 'severity', 'rule', 'container_id',
                    'event_type', 'state', 'tier2_confidence',
                    'tier3_ai_verdict', 'netblocked', 'human_decision']
    existing = [c for c in display_cols if c in events.columns]
    st.dataframe(
        events[existing].sort_values('timestamp',
                                     ascending=False).head(50),
        use_container_width=True,
        hide_index=True,
    )

    # Network block records
    st.header("🚫 Network Block Records")
    blocked = events[
        events.get('netblocked', pd.Series(dtype=bool)).fillna(False) == True
    ] if 'netblocked' in events.columns else events.iloc[0:0]
    if blocked.empty:
        st.caption("No network block records")
    else:
        cols = [c for c in ['timestamp', 'container_id', 'rule']
                if c in blocked.columns]
        st.dataframe(blocked[cols], use_container_width=True,
                     hide_index=True)


run()
