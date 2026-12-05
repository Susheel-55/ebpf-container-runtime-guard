"""⏳ Human Review Queue — Container-level verdict + evidence view (v0.3.7)"""

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))

import streamlit as st

from common import (load_events, load_decisions, load_ai_results,
                    get_container_profile, record_decision)


def run():
    st.title("⏳ Human Review Queue")
    st.caption("Decision granularity = **container** (response actions apply to the container). "
               "Confirm = true attack → kill/blocklist container (all its events marked); "
               "Dismiss = false positive / benign → lift isolation. "
               "AI verdicts are advisory; humans hold final authority.")

    events = load_events()
    decisions = load_decisions()
    ai_results = load_ai_results()

    if events.empty:
        st.info("No events yet — alerts will appear here once guard detects attacks")
        return

    # AI async result mapping (v0.3.2)
    ai_map = {}
    if not ai_results.empty and 'event_ts' in ai_results.columns:
        for _, ar in ai_results.iterrows():
            ai_map[str(ar['event_ts'])] = ar

    # Already-decided containers
    decided_containers = set()
    if not decisions.empty and 'container_id' in decisions.columns:
        decided_containers = set(decisions['container_id'].astype(str))

    pending = events[events['state'] == 'pending_review'] \
        if 'state' in events.columns else events.iloc[0:0]

    if pending.empty:
        st.success("✅ Queue is empty — no events awaiting human review")
        return

    for cid, group in pending.groupby('container_id'):
        if str(cid) in decided_containers:
            continue

        with st.container(border=True):
            # Container header + profile summary
            profile = get_container_profile(cid)
            if profile:
                priv = "✅ Privileged" if profile['privileged'] else "Normal"
                st.markdown(f"**📦 Container `{cid}`** — "
                            f"`{profile['name']}` · "
                            f"Image `{profile['image']}` · "
                            f"{profile['status']} · {priv}")
            else:
                st.markdown(f"**📦 Container `{cid}`** — ⚠️ Removed")

            n_pending = len(group)
            st.caption(f"{n_pending} pending events for this container — "
                       f"action applies to the whole container")

            # All pending events for this container
            for _, ev in group.sort_values('timestamp').iterrows():
                sev = ev.get('severity', 'INFO')
                sev_color = {"CRITICAL": "🔴", "HIGH": "🟠",
                             "MEDIUM": "🟡", "LOW": "🔵"}.get(sev, "⚪")
                st.markdown(
                    f"- {sev_color} `{str(ev['timestamp'])[11:19]}` "
                    f"**{ev.get('rule', '?')}** · "
                    f"{ev.get('event_type', '?')} · "
                    f"Matrix Confidence {ev.get('tier2_confidence', '?')}%")
                ai_row = ai_map.get(str(ev['timestamp']))
                if ai_row is not None:
                    vstr = ("✅ Attack" if ai_row['ai_verdict']
                            == "true_positive" else "⚠️ False Positive")
                    st.markdown(f"  🤖 AI: {vstr} "
                                f"({ai_row['ai_confidence']}%) — "
                                f"{ai_row.get('ai_report', '')[:80]}")
                else:
                    conf2 = ev.get('tier2_confidence')
                    if ev.get('action') == 'block_image':
                        st.markdown("  🚫 Image blocklisted — AI review skipped")
                    elif conf2 and conf2 >= 85:
                        st.markdown("  🔴 High matrix confidence — AI review not triggered")
                    else:
                        st.markdown("  ⏳ AI analyzing… (async backfill)")
                if ev.get('escalation'):
                    st.markdown(f"  ⏫ Escalation: {ev['escalation']}")

            # Evidence view
            with st.expander(f"🔍 Evidence — Container {cid} Behavior Timeline"):
                cid_events = events[
                    events['container_id'] == cid].sort_values('timestamp')
                if cid_events.empty:
                    st.caption("No other event records for this container")
                else:
                    st.caption(f"{len(cid_events)} total events for this container "
                               f"(attack chain):")
                    for _, ce in cid_events.iterrows():
                        sev_c = {"CRITICAL": "🔴", "HIGH": "🟠",
                                 "MEDIUM": "🟡"}.get(
                                     ce.get('severity', ''), "")
                        st.markdown(
                            f"- `{str(ce['timestamp'])[11:19]}` "
                            f"{sev_c} **{ce.get('rule', '?')}** · "
                            f"{ce.get('event_type', '?')} · "
                            f"Confidence {ce.get('tier2_confidence', '?')}%"
                            f" · {ce.get('state', '?')}")

            # Decision buttons
            b1, b2 = st.columns(2)
            with b1:
                if st.button("✅ Confirm Action (kill/blocklist container)",
                             key=f"confirm_{cid}",
                             use_container_width=True,
                             help="Confirm true attack → execute irreversible action; "
                                  "marks all events for this container"):
                    record_decision(cid, 'confirmed', event_count=n_pending)
                    st.toast(f"✅ Confirmed action for container {cid} — "
                             f"{n_pending} events marked")
                    st.rerun()
            with b2:
                if st.button("❌ Dismiss (False Positive, Lift Isolation)",
                             key=f"dismiss_{cid}",
                             use_container_width=True,
                             help="Mark false positive / benign → no action; "
                                  "marks all events for this container"):
                    record_decision(cid, 'dismissed', event_count=n_pending)
                    st.toast(f"❌ Dismissed container {cid} — "
                             f"{n_pending} events marked")
                    st.rerun()


run()
