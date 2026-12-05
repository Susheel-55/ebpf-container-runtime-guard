"""Behavior Log — Full syscall event search (v0.3.10)

Read-only analyzer: filter by event_type / container / comm / time range.
Loads from behaviors.log written by BehaviorLogger.
"""

import streamlit as st
import pandas as pd
from datetime import datetime, timedelta

from common import load_behavior_log

# ================================================================
# Sidebar: filter controls
# ================================================================
st.sidebar.header("🔍 Filters")

# --- Time range ---
TIME_OPTIONS = {
    "Last 1 min": timedelta(minutes=1),
    "Last 5 min": timedelta(minutes=5),
    "Last 30 min": timedelta(minutes=30),
    "All": None,
    "Custom": "custom",
}
time_label = st.sidebar.selectbox(
    "Time Range", list(TIME_OPTIONS.keys()), index=2
)
time_delta = TIME_OPTIONS[time_label]

custom_start = custom_end = None
if time_label == "Custom":
    col1, col2 = st.sidebar.columns(2)
    custom_start = col1.date_input("Start Date", datetime.now().date())
    custom_end = col2.date_input("End Date", datetime.now().date())

# --- Event type ---
EVENT_TYPES = ["mount", "ptrace", "execve", "connect", "openat", "capset"]
selected_types = st.sidebar.multiselect(
    "Event Types", EVENT_TYPES, default=EVENT_TYPES,
    help="Empty = no filter"
)

# --- Container filter ---
st.sidebar.markdown("**Container / Host**")
host_filter = st.sidebar.radio(
    "Scope", ["All", "Containers Only", "Host Only"], horizontal=True,
    label_visibility="collapsed"
)

# --- Page size ---
page_size = st.sidebar.selectbox("Rows per page", [50, 100, 200, 500], index=0)

# ================================================================
# Main area
# ================================================================
st.title("📋 Full Behavior Log")
st.caption("Raw records of all eBPF syscall events. Filter to inspect; high-frequency events do not auto-scroll.")

# Load data (in fragment so it auto-refreshes)
@st.fragment(run_every=5)
def _render():
    df = load_behavior_log()
    if df.empty:
        st.info("behaviors.log is empty or missing; confirm guard is running with behavior_log enabled.")
        return

    # Apply filters
    filtered = df.copy()

    # Time filter
    if custom_start and custom_end:
        start_dt = datetime.combine(custom_start, datetime.min.time())
        end_dt = datetime.combine(custom_end, datetime.max.time())
        filtered = filtered[
            (filtered["timestamp"] >= start_dt) & (filtered["timestamp"] <= end_dt)
        ]
    elif time_delta is not None:
        cutoff = datetime.now() - time_delta
        filtered = filtered[filtered["timestamp"] >= cutoff]

    # Event type filter
    if selected_types:
        filtered = filtered[filtered["event_type"].isin(selected_types)]

    # Host filter
    if host_filter == "Containers Only":
        filtered = filtered[filtered["container_id"] != "host"]
    elif host_filter == "Host Only":
        filtered = filtered[filtered["container_id"] == "host"]

    if filtered.empty:
        st.info("No matching records under current filters.")
        return

    # Sort newest first
    filtered = filtered.sort_values("timestamp", ascending=False)

    # Extract container dropdown from filtered data
    container_ids = sorted(filtered["container_id"].dropna().unique())
    with st.sidebar:
        sel_containers = st.multiselect(
            "Container ID", container_ids, default=[],
            help="Empty = no filter"
        )

    if sel_containers:
        filtered = filtered[filtered["container_id"].isin(sel_containers)]

    # Build display columns
    display_cols = {
        "timestamp": "Time",
        "event_type": "Event Type",
        "container_id": "Container",
        "comm": "Process",
        "pid": "PID",
        "uid": "UID",
        "target_path": "Path",
        "fstype": "Filesystem",
        "target_pid": "Target PID",
        "request": "Request",
    }
    # Add daddr:dport composite
    has_net = filtered["daddr"].notna().any()
    if has_net:
        filtered["Target Address"] = filtered.apply(
            lambda r: (
                f"{((int(r['daddr'])>>24)&0xFF)}."
                f"{((int(r['daddr'])>>16)&0xFF)}."
                f"{((int(r['daddr'])>>8)&0xFF)}."
                f"{int(r['daddr'])&0xFF}"
                f":{int(r['dport']) if pd.notna(r['dport']) else ''}"
            ) if pd.notna(r["daddr"]) else "",
            axis=1,
        )
        display_cols["Target Address"] = "Target Address"

    available = [c for c in display_cols if c in filtered.columns]
    shown = filtered[available].rename(columns=display_cols)

    # Pagination
    total = len(shown)
    total_pages = max(1, (total + page_size - 1) // page_size)
    page = st.number_input(
        f"Page ({total} total)", min_value=1, max_value=total_pages,
        value=1,
    )
    start = (page - 1) * page_size
    end = min(start + page_size, total)

    st.dataframe(
        shown.iloc[start:end],
        use_container_width=True,
        hide_index=True,
        height=min(45 * (end - start) + 10, 600),
    )

    st.caption(f"Page {page}/{total_pages} · {total} matching records")

_render()
