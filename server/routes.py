"""
eBPF Container Guard — API routes (v0.5.6 → v0.6.3)

All endpoints organized by dashboard page. RBAC:
  admin     — everything
  operator  — everything except member management
  analyst   — read-only + own password change

File-channel linkage with main.py:
  - POST /api/review/decision → decisions.log (DecisionExecutor polls 2s)
  - POST /api/rules → rules.yaml (guard hot-reloads 3s)
  - PUT /api/config/ai → ai_config.yaml (guard hot-reloads 3s)

v0.6.3 (ADR-050) Asset Classification + State Machine:
  - GET /api/assets — k8s pod grouping (kept from v0.5.7) with level/state/rule;
    docker mode adds container inventory (previously only reported k8s API error)
  - POST /api/assets/{id}/confirm|override — human decisions (3-stage audit trail)
  - GET /api/assets/{id}/audit — auto_inference/human_decision/
    status_transition audit trail queryable (v0.6.4 frontend integration)
"""

import math
import sys
import threading
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException

import pandas as pd

from server import common
from server.deps import require_role

router = APIRouter(prefix="/api")

# Inject src/ — common.py injects inside functions, so module-level core.* imports need it first
_SRC_DIR = Path(__file__).resolve().parent.parent / "src"
if str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))
from core.assets import AssetClassifier, AssetStore  # noqa: E402

# v0.6.3 (ADR-050): Asset classifier + state store (singleton; logs/ = persistent mount dir,
# state survives container recreation; 3-stage audit trail → logs/assets_audit.log)
_ASSET_CLASSIFIER = AssetClassifier(str(common.SCRIPT_DIR / "config" / "assets.yaml"))
_ASSET_STORE = AssetStore(
    state_file=str(common.LOGS_DIR / "assets.yaml"),
    audit_file=str(common.LOGS_DIR / "assets_audit.log"),
    classifier=_ASSET_CLASSIFIER)

# Role dependencies
read_any = Depends(require_role("analyst"))
write_op = Depends(require_role("operator"))
admin_only = Depends(require_role("admin"))


def _row_to_dict(r) -> dict:
    """pandas Series → JSON-safe dict.

    Three things: convert timestamps to strings, convert NaN/NaT to None (otherwise json.dumps
    raises "Out of range float values are not JSON compliant" → 500), keep everything else as-is.
    """
    out = {}
    for k, v in r.to_dict().items():
        if v is None:
            out[k] = None
        elif isinstance(v, float) and math.isnan(v):
            out[k] = None
        elif v is pd.NaT:
            out[k] = None
        elif hasattr(v, 'isoformat'):
            out[k] = str(v)
        else:
            out[k] = v
    return out


def _norm_ts(ts) -> str:
    """Normalize timestamps: unify events.log (space + microseconds) and ai_results (T + milliseconds)
    to comparable 'YYYY-MM-DDTHH:MM:SS.mmm' format."""
    s = str(ts).strip()
    s = s.replace(' ', 'T')
    if '.' in s:
        head, frac = s.split('.', 1)
        return head + '.' + frac[:3]
    return s


def _df_records(df, **fill):
    """pandas DataFrame → JSON-safe records (NaN/Inf → None).

    v0.5.6 fix: fillna({"value": None}) failed to fill missing columns; leftover NaN/Inf caused
    ValueError: Out of range float values are not JSON compliant (behaviors 500).
    """
    if df.empty:
        return []
    df = df.replace([float('inf'), float('-inf')], float('nan'))
    # astype(object) first: where(None) on float columns coerces None back to nan
    return df.astype(object).where(pd.notna(df), None).to_dict(orient="records")


# ================================================================
# Overview
# ================================================================


@router.get("/overview/stats")
def overview_stats(user: dict = read_any):
    # v0.5.6: Tail window stats (full 15MB takes ~0.4s each time; tail 2000 covers
    # recent state distribution and is much faster)
    events = common.load_events(limit=2000)
    decisions = common.load_decisions()
    ai = common.load_ai_results()

    total = len(events)
    pending = int((events.get('state') == 'pending_review').sum()) \
        if total and 'state' in events.columns else 0
    # v0.6.4: Exclude whitelist-matched pending events (consistent with review queue)
    wl = common.whitelist_list(active_only=True)
    if wl and pending > 0 and 'event' in events.columns:
        pend_rows = events[events['state'] == 'pending_review'].to_dict('records')
        wl_hit = 0
        for r in pend_rows:
            ev = r.get('event') or {}
            comm = ev.get('comm') if isinstance(ev, dict) else None
            cid_v = str(r.get('container_id', ''))
            for it in wl:
                if it.get('kind') == 'comm' and comm == it.get('match'):
                    wl_hit += 1; break
                if it.get('kind') == 'container' and cid_v == it.get('match'):
                    wl_hit += 1; break
        pending = max(0, pending - wl_hit)
    frozen = int(events.get('state').eq('frozen').sum()) \
        if total and 'state' in events.columns else 0
    netblocked = int(events.get('netblocked').fillna(False).astype(bool).sum()) \
        if total and 'netblocked' in events.columns else 0
    ai_fp = 0
    if len(ai) and 'ai_verdict' in ai.columns:
        ai_fp = int((ai['ai_verdict'] == 'false_positive').sum())

    recent = _df_records(events.sort_values('timestamp', ascending=False)
                         .head(10)) if total else []

    return {
        "total_alerts": total,
        "pending_review": pending,
        "frozen": frozen,
        "netblocked": netblocked,
        "ai_false_positives": ai_fp,
        "ai_config": common.load_ai_config(),
        "recent_events": recent,
    }


# ================================================================
# Alerts
# ================================================================


@router.get("/alerts")
def alerts(limit: int = 50, filter: str = "all", container: str = "",
           rule: str = "", severity: str = "", user: dict = read_any):
    events = common.load_events(limit=2000)
    if events.empty:
        return {"events": [], "netblocks": []}
    # v0.5.6: KPI drill-down filter — netblocked / aifp / all
    if filter == "netblocked" and 'netblocked' in events.columns:
        events = events[events['netblocked'].fillna(False).astype(bool)]
    elif filter == "aifp":
        # v0.5.6 fix: tier3_ai_verdict in events.log is always null (AI results are written
        # asynchronously to ai_results.log without backfilling events) — filter must join
        # ai_results.log by event_ts to match KPI count (previously mismatched KPI 39)
        ai = common.load_ai_results()
        fp_ts = set()
        if not ai.empty and 'ai_verdict' in ai.columns and 'event_ts' in ai.columns:
            fp_ts = {_norm_ts(t) for t in
                     ai[ai['ai_verdict'] == 'false_positive']['event_ts']}
        if fp_ts:
            events = events[events['timestamp'].astype(str).map(_norm_ts)
                            .isin(fp_ts)]
        else:
            events = events.iloc[0:0]
    # v0.5.6: Page filters — container / rule / severity
    if container and 'container_id' in events.columns:
        events = events[events['container_id'].astype(str).str.contains(
            container, na=False)]
    if rule and 'rule' in events.columns:
        events = events[events['rule'].astype(str) == rule]
    if severity and 'severity' in events.columns:
        events = events[events['severity'].astype(str).str.upper() ==
                        severity.upper()]
    events = events.sort_values('timestamp', ascending=False).head(limit)
    records = _df_records(events)
    # join human decision (latest per container)
    decisions = common.load_decisions()
    if not decisions.empty and 'container_id' in decisions.columns:
        latest = decisions.sort_values('timestamp').groupby(
            'container_id').last()['decision'].to_dict()
        for r in records:
            r['human_decision'] = latest.get(r.get('container_id'))
    return {"events": records, "netblocks": []}


def _run_manual_ai(norm_ts: str, row: dict):
    """Background thread: perform AI review on a single event, appending result using ai_results.log schema.

    Never raises — frontend polls ai_results.log; writes trigger=manual to distinguish
    automatic gate triggers from manual triggers (tracked separately in evaluation).
    """
    import json as _json
    import time as _time
    try:
        from detector.ai_analyzer import AIAnalyzer  # src/ already injected at module level
        evt = {
            'container_id': row.get('container_id', ''),
            'event_type': row.get('event_type', ''),
            'comm': row.get('comm') or (row.get('event') or {}).get('comm'),
            'pid': row.get('pid') or (row.get('event') or {}).get('pid'),
            'target_path': row.get('target_path') or (row.get('event') or {}).get('target_path'),
            'fstype': row.get('fstype'), 'target_pid': row.get('target_pid'),
            'request': row.get('request'), 'daddr': row.get('daddr'),
            'dport': row.get('dport'),
        }
        alert = {
            'rule_name': row.get('rule') or row.get('event_type', ''),
            'attack_vector': row.get('tier2_vector') or row.get('rule') or 'unknown',
            'severity': row.get('severity', ''),
            'suggested_action': row.get('action') or 'log_only',
            'event': evt,
        }
        try:
            base_conf = int(float(row.get('tier2_confidence') or 0))
        except (TypeError, ValueError):
            base_conf = 0

        analyzer = AIAnalyzer(str(common.AI_CONFIG_PATH))
        result = analyzer.analyze(alert, [], base_conf)
        if result is None:
            return

        entry = {
            'timestamp': _time.strftime('%Y-%m-%dT%H:%M:%S'),
            'event_ts': norm_ts,
            'container_id': evt['container_id'],
            'rule': alert['rule_name'],
            'attack_vector': alert['attack_vector'],
            'ai_verdict': 'true_positive' if result.is_attack else 'false_positive',
            'ai_confidence': result.confidence,
            'ai_technique': result.technique,
            'ai_report': result.report,
            'ai_suggested_action': result.suggested_action,
            'suggested_rule': result.suggested_rule,
            'trigger': 'manual',
        }
        with open(common.AI_RESULTS_LOG, 'a', encoding='utf-8') as f:
            f.write(_json.dumps(entry, ensure_ascii=False) + '\n')
    except Exception as e:  # Background thread must not propagate exceptions to request
        print(f"[Panel] manual AI analysis failed: {e}", file=sys.stderr)


@router.get("/alerts/detail")
def alert_detail(ts: str = "", container_id: str = "", user: dict = read_any):
    """Single event detail + associated AI analysis (v0.5.6).

    AI results live in ai_results.log (async, not written back to events.log) —
    joined by normalized event_ts, matching the aifp filter.
    """
    if not ts:
        raise HTTPException(status_code=400, detail="Missing ts")
    events = common.load_events(limit=5000)
    if events.empty:
        return {"event": None, "ai": None}
    norm_ts = _norm_ts(ts)
    row = None
    for _, r in events.iterrows():
        if _norm_ts(r.get('timestamp')) == norm_ts:
            row = _row_to_dict(r)
            break
    ai = None
    if row:
        ai_df = common.load_ai_results()
        if not ai_df.empty and 'event_ts' in ai_df.columns:
            m = ai_df[ai_df['event_ts'].map(_norm_ts) == norm_ts]
            if len(m):
                ai = _row_to_dict(m.iloc[-1])
    return {"event": row, "ai": ai}



# ================================================================
# Review queue
# ================================================================



@router.post("/alerts/analyze")
def analyze_alert(body: dict, user: dict = write_op):
    """Request on-demand AI review (v0.6.7).

    Rationale: T3 only auto-triggers for alerts whose T2 confidence falls in [60, 85];
    high-confidence (>85, e.g. procfs mount 88) and low-confidence (<60) events never get
    an AI opinion — yet high-confidence events are often most worth reviewing. This endpoint
    provides the manual entry point.

    - If analysis already exists for event_ts → return cached immediately (no duplicate billing)
    - Otherwise start background thread (takes ~18s), return pending immediately; frontend polls detail
    """
    ts = (body.get("ts") or "").strip()
    if not ts:
        raise HTTPException(status_code=400, detail="Missing ts")
    norm_ts = _norm_ts(ts)

    ai_df = common.load_ai_results()
    if not ai_df.empty and 'event_ts' in ai_df.columns:
        m = ai_df[ai_df['event_ts'].map(_norm_ts) == norm_ts]
        if len(m):
            return {"status": "cached", "ai": _row_to_dict(m.iloc[-1])}

    events = common.load_events(limit=5000)
    if events.empty:
        raise HTTPException(status_code=404, detail="Event not found")
    row = None
    for _, r in events.iterrows():
        if _norm_ts(r.get('timestamp')) == norm_ts:
            row = _row_to_dict(r)
            break
    if row is None:
        raise HTTPException(status_code=404, detail="Event not found (may have rotated out of latest 5000)")

    threading.Thread(target=_run_manual_ai, args=(norm_ts, row), daemon=True).start()
    return {"status": "pending"}

@router.get("/review/queue")
def review_queue(user: dict = read_any):
    """Queue group headers omit profiles by default (v0.5.6: k8s API is slow, zero calls when collapsed);
    frontend calls /review/profile on expand."""
    events = common.load_events(limit=2000)
    ai = common.load_ai_results()
    # v0.6.7 fix: event timestamps from pandas are ...ss.uuuuuu (microseconds),
    # while ai_results has ...ss.uuu (milliseconds) — direct key lookup never matched,
    # causing the queue "AI Analysis" column to always show —. Normalize both sides with _norm_ts.
    ai_by_ts = {}
    if not ai.empty and 'event_ts' in ai.columns:
        # Must use _df_records: direct to_dict leaks NaN into the response,
        # causing JSON serialization error "Out of range float values are not JSON compliant"
        for r in _df_records(ai):
            if r.get('event_ts'):
                ai_by_ts[_norm_ts(r['event_ts'])] = r

    if events.empty or 'state' not in events.columns:
        return {"groups": []}
    pend = events[events['state'] == 'pending_review']
    # v0.6.0: Exclude already-decided containers (no longer shown if recorded in decisions.log)
    decisions = common.load_decisions()
    decided_cids = set()
    decided_events = set()
    if not decisions.empty and 'container_id' in decisions.columns:
        # Container-level decision → entire group disappears; event-level (with event_ts) → remove only that row
        ev_col = decisions['event_ts'] if 'event_ts' in decisions.columns else None
        if ev_col is not None:
            by_container = decisions[ev_col.isna()]
            by_event = decisions[ev_col.notna()]
        else:
            by_container, by_event = decisions, decisions.iloc[0:0]
        decided_cids = set(by_container['container_id'].dropna().astype(str))
        for _, d in by_event.iterrows():
            decided_events.add((str(d['container_id']), _norm_ts(d['event_ts'])))
    if decided_cids:
        pend = pend[~pend['container_id'].astype(str).isin(decided_cids)]
    if decided_events and not pend.empty:
        pend = pend[[(str(r.get('container_id')),
                      _norm_ts(r.get('timestamp')))
                     not in decided_events for r in pend.to_dict('records')]]
    # v0.6.4: Whitelist filter — events matching an active whitelist (comm/container) stay out of queue
    # (alerts allowed per user intent; panel-level filtering takes effect immediately, guard suppression later)
    wl = common.whitelist_list(active_only=True)
    if wl and not pend.empty:
        def _wl_hit(ev, cid_v):
            if not isinstance(ev, dict):
                return False
            comm = ev.get('comm')
            for it in wl:
                if it.get('kind') == 'comm' and comm == it.get('match'):
                    return True
                if it.get('kind') == 'container' and cid_v == it.get('match'):
                    return True
            return False
        pend_records = pend.to_dict('records')
        pend = pend[[not _wl_hit((r.get('event') or {}), str(r.get('container_id', '')))
                    for r in pend_records]] if pend_records else pend
    groups = []
    for cid, grp in pend.groupby('container_id'):
        items = []
        for _, row in grp.iterrows():
            evt = row.to_dict()
            ts = evt.get('timestamp')
            ts_str = ts.isoformat() if hasattr(ts, 'isoformat') else str(ts)
            items.append({
                **evt,
                'event_ts': ts_str,
                'ai': ai_by_ts.get(_norm_ts(ts_str)),
            })
        groups.append({
            "container_id": cid,
            "event_count": len(items),
            "profile": None,  # lazy-loaded
            "events": items,
        })
    return {"groups": groups}


@router.get("/review/profile")
def review_profile(container_id: str, user: dict = read_any):
    """Single container profile (loaded on expand to avoid slowing down polling)."""
    return {"profile": common.get_container_profile(container_id)}


@router.post("/review/decision")
def review_decision(body: dict, user: dict = write_op):
    """Human decision (v0.6.4): tri-state confirmed/dismissed/ignored + required note audit trail.

    - confirmed: true attack → trigger response (consumed by DecisionExecutor)
    - dismissed: false positive / benign → for AI baseline learning (behavior is normal)
    - ignored:   confirmed attack but business-exempted → for AI baseline learning (known risk)
    note is required; mode is tagged by frontend as manual|whitelist.
    """
    cid = body.get("container_id") or ""
    ts = (body.get("ts") or "").strip()
    decision = body.get("decision") or ""
    if decision not in ('confirmed', 'dismissed', 'ignored'):
        raise HTTPException(status_code=400,
                            detail="decision must be confirmed/dismissed/ignored")
    if decision in ('dismissed', 'ignored') and not (body.get("note") or "").strip():
        raise HTTPException(status_code=400, detail="Reason is required for ignore/dismiss")
    ok, err = common.record_decision(
        cid, decision, int(body.get("event_count", 1)),
        note=(body.get("note") or "").strip(),
        mode=(body.get("mode") or "manual"),
        event_ts=_norm_ts(ts) if ts else None)
    if not ok:
        raise HTTPException(status_code=500, detail=err)
    return {"ok": True}


# ================================================================
# Whitelist — v0.6.4 temporary allowlist (Rules page subsection, with valid_until TTL)
# ================================================================

@router.get("/whitelist")
def whitelist_list(user: dict = read_any):
    """List whitelist entries (including expired, for cleanup/renewal on Rules page). @active status."""
    return {"whitelist": common.whitelist_list(active_only=False)}


@router.post("/whitelist")
def whitelist_add(body: dict, user: dict = write_op):
    """Add temporary whitelist entry.

    body: {kind: 'comm'|'container', match, valid_until (ISO expiration),
           note (reason)}. Alerts resume automatically in guard detector after expiration.
    """
    kind = (body.get("kind") or "").strip()
    match = (body.get("match") or "").strip()
    valid_until = (body.get("valid_until") or "").strip()
    note = (body.get("note") or "").strip()
    if kind not in ('comm', 'container'):
        raise HTTPException(status_code=400, detail="kind must be comm/container")
    if not match:
        raise HTTPException(status_code=400, detail="match cannot be empty")
    if not note:
        raise HTTPException(status_code=400, detail="Please provide a whitelist reason")
    ok_fmt, _ = common.whitelist_parse_until(valid_until)
    if not ok_fmt:
        raise HTTPException(
            status_code=400,
            detail="Invalid valid_until format (requires YYYY-MM-DDTHH:MM:SS, or leave blank for permanent)")
    ok, err = common.whitelist_add(kind, match, valid_until, note,
                                   user.get("username", ""))
    if not ok:
        raise HTTPException(status_code=500, detail=err)
    return {"ok": True, "id": err if isinstance(err, str) else None}


@router.delete("/whitelist/{wid}")
def whitelist_remove(wid: str, user: dict = write_op):
    """Remove a whitelist entry (immediately resumes alerts for that matcher)."""
    ok, err = common.whitelist_remove(wid, user.get("username", ""))
    if not ok:
        raise HTTPException(status_code=404, detail=err or "Whitelist entry not found")
    return {"ok": True}


# ================================================================
# Assets (v0.5.7)
# ================================================================


def _k8s_client_v1():
    """Reuse k8s client cache from common._k8s_pod_profile."""
    from server.common import _k8s_pod_profile
    v1 = getattr(_k8s_pod_profile, '_v1', None)
    if v1 is None:
        _k8s_pod_profile('kube-system/dummy-nonexistent')
        v1 = getattr(_k8s_pod_profile, '_v1', None)
    return v1


@router.get("/assets")
def assets(user: dict = read_any):
    """Asset Management (v0.6.3 ADR-050; v0.6.5.2 runtime coexistence).

    - k8s: pods grouped by node + service association (v0.5.7) — each pod includes
      level (auto/override) / state (PENDING_REVIEW → CONFIRMED/OVERRIDDEN) / rule /
      audit_count; first listing auto-infers into inventory + audit trail
    - docker (added v0.6.3): container list + same classification fields
    - v0.6.5.2: **both** tracks collected and merged — previously if k8s was readable
      only pods were returned, hiding docker containers when both coexisted on the same host.
      Now failure on either track only records an error without affecting the other;
      frontend filters visibility by runtime (all shown by default).
    """
    result = {"runtimes": [], "total": 0, "runtime": "",
              "nodes": [], "services": [], "containers": []}
    errors = []

    # ---------------- k8s track ----------------
    v1 = _k8s_client_v1()
    if v1 is not None:
        try:
            pods = v1.list_pod_for_all_namespaces().items
            svcs = v1.list_service_for_all_namespaces().items
            svc_list = []
            for s in svcs:
                sel = dict(s.spec.selector or {})
                svc_list.append({
                    'name': s.metadata.name,
                    'namespace': s.metadata.namespace,
                    'cluster_ip': s.spec.cluster_ip or '',
                    'type': s.spec.type,
                    'ports': [f"{p.port}/{p.protocol}" for p in (s.spec.ports or [])],
                    'selector': sel,
                })
            node_map = {}
            for p in pods:
                if p.spec.node_name is None:
                    continue
                containers = [c.image for c in (p.spec.containers or [])]
                labels = dict(p.metadata.labels or {})
                pod_services = []
                for s in svc_list:
                    sel = s['selector']
                    if sel and all(labels.get(k) == v for k, v in sel.items()):
                        pod_services.append(s['name'])
                # v0.6.3: Auto-classification + state machine (first listing → PENDING_REVIEW + audit trail)
                rec = _ASSET_STORE.ensure_asset({
                    'id': str(p.metadata.uid)[:12],
                    'name': p.metadata.name,
                    'namespace': p.metadata.namespace,
                    'image': containers[0] if containers else '',
                    'labels': labels,
                })
                entry = {
                    'name': p.metadata.name,
                    'namespace': p.metadata.namespace,
                    'node': p.spec.node_name,
                    'pod_ip': p.status.pod_ip or '',
                    'status': p.status.phase,
                    'images': containers,
                    'privileged': bool(
                        (p.spec.containers[0].security_context.privileged
                         if p.spec.containers and p.spec.containers[0].security_context
                         else False)),
                    'labels': labels,
                    'created': str(p.metadata.creation_timestamp or '')[:19],
                    'services': pod_services,
                    # v0.6.3 (ADR-050): classification + state + audit count
                    'asset_id': rec.get('id'),
                    'level': rec.get('level'),
                    'level_source': rec.get('level_source'),
                    'asset_state': rec.get('state'),
                    'asset_rule': rec.get('rule'),
                    'audit_count': rec.get('audit_count'),
                }
                node_map.setdefault(p.spec.node_name, []).append(entry)
            result["nodes"] = [
                {"name": n, "pods": sorted(ps, key=lambda x: x['namespace'])}
                for n, ps in sorted(node_map.items())]
            result["services"] = svc_list
            result["runtimes"].append("k8s")
            result["total"] += len(pods)
        except Exception as e:
            errors.append(f"k8s API call failed: {e}")

    # ---------------- docker track ----------------
    try:
        import docker as _docker
        dclient = _docker.from_env()
        containers = dclient.containers.list()
        items = []
        for c in containers:
            image = c.image.tags[0] if c.image.tags else \
                (c.image.short_id or 'unknown')
            rec = _ASSET_STORE.ensure_asset({
                'id': c.id[:12], 'name': c.name, 'namespace': '',
                'image': image, 'labels': dict(c.labels or {}),
            })
            privileged = False
            try:
                privileged = bool(c.attrs.get('HostConfig', {})
                                  .get('Privileged', False))
            except Exception:
                pass
            # Container creation time: Docker returns RFC3339 UTC (...Z), truncate to seconds
            # to match k8s metadata.creation_timestamp format for unified panel display
            created = str(c.attrs.get('Created') or '')[:19]
            # Container IP / labels: docker also has both dimensions (unified asset panel shouldn't leave blank).
            #   Prefer NetworkSettings.IPAddress; docker often puts it under each network,
            #   so fall back to the first non-empty IP in Networks; labels show compose metadata
            ip = ''
            try:
                nets = c.attrs.get('NetworkSettings', {})
                ip = nets.get('IPAddress') or ''
                if not ip:
                    for _n, _v in (nets.get('Networks') or {}).items():
                        if _v and _v.get('IPAddress'):
                            ip = _v['IPAddress']
                            break
            except Exception:
                pass
            items.append({
                'id': c.id[:12], 'name': c.name, 'image': image,
                'status': c.status, 'privileged': privileged,
                'created': created, 'ip': ip,
                'labels': dict(c.labels or {}),
                'asset_id': rec.get('id'),
                'level': rec.get('level'),
                'level_source': rec.get('level_source'),
                'asset_state': rec.get('state'),
                'asset_rule': rec.get('rule'),
                'audit_count': rec.get('audit_count'),
            })
        result["containers"] = items
        result["runtimes"].append("docker")
        result["total"] += len(items)
    except Exception as e:
        errors.append(f"docker API unavailable: {e}")

    result["runtime"] = "+".join(result["runtimes"]) if result["runtimes"] else "none"
    if errors:
        result["error"] = "; ".join(errors)
    return result


# ================================================================
# v0.6.3 (ADR-050): Asset Confirm / Override / 3-Stage Audit Trail
# ================================================================


@router.post("/assets/{asset_id}/confirm")
def asset_confirm(asset_id: str, body: dict, user: dict = write_op):
    """Confirm asset: PENDING_REVIEW → CONFIRMED (operator+) —
    human_decision + status_transition audit trail (ADR-050)."""
    reason = (body.get('reason') or '').strip()
    try:
        rec = _ASSET_STORE.confirm(asset_id, user['username'], reason)
    except KeyError as e:
        raise HTTPException(status_code=404, detail=str(e))
    return {'asset_id': asset_id, 'state': rec['state'],
            'level': rec['level']}


@router.post("/assets/{asset_id}/revert")
def asset_revert(asset_id: str, body: dict, user: dict = admin_only):
    """Revert confirm/override: CONFIRMED|OVERRIDDEN → PENDING_REVIEW (admin) —
    safety undo. Asset returns to pending queue with blinking indicator; level keeps manual value."""
    reason = (body.get('reason') or '').strip()
    try:
        rec = _ASSET_STORE.revert(asset_id, user['username'], reason)
    except KeyError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    return {'asset_id': asset_id, 'state': rec['state'],
            'level': rec['level']}


@router.post("/assets/{asset_id}/override")
def asset_override(asset_id: str, body: dict, user: dict = admin_only):
    """Override level: asset transitions to OVERRIDDEN, manual level takes precedence (admin) —
    human_decision + status_transition audit trail."""
    level = (body.get('level') or '').strip()
    reason = (body.get('reason') or '').strip()
    if not reason:
        raise HTTPException(status_code=400, detail="Reason is required for override")
    try:
        rec = _ASSET_STORE.override(asset_id, level, user['username'], reason)
    except KeyError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    return {'asset_id': asset_id, 'state': rec['state'],
            'level': rec['level'], 'level_source': rec['level_source']}


@router.get("/assets/{asset_id}/audit")
def asset_audit(asset_id: str, user: dict = read_any):
    """Query 3-stage audit trail: auto_inference / human_decision / status_transition."""
    return {'asset_id': asset_id,
            'audit': _ASSET_STORE.audit_log(asset_id)}


# ================================================================
# Behavior log
# ================================================================


@router.get("/behaviors")
def behaviors(container: str = "", syscall: str = "", host_only: bool = False,
              limit: int = 500, user: dict = read_any):
    # v0.5.6: Read only tail limit lines — parsing full 58MB file takes ~2s
    df = common.load_behavior_log(limit=limit)
    if df.empty:
        return {"events": []}
    if container:
        df = df[df.get('container_id', '').astype(str).str.contains(
            container, na=False)]
    if syscall:
        df = df[df.get('event_type', '').astype(str) == syscall]
    if host_only:
        df = df[df.get('container_id', '') == 'host']
    df = df.sort_values('timestamp', ascending=False).head(limit)
    records = _df_records(df)
    # daddr int → IP
    for r in records:
        d = r.get('daddr')
        if isinstance(d, int) and d > 0:
            r['daddr'] = (f"{(d >> 24) & 0xFF}.{(d >> 16) & 0xFF}."
                          f"{(d >> 8) & 0xFF}.{d & 0xFF}")
    return {"events": records}


# ================================================================
# Attack Chain (v0.5.8) — Behavior time window → phase aggregation (flowchart)
# ================================================================

# Phase heuristics: event type/target → attack phase
_PHASE_RULES = [
    # (phase_name, matcher_fn) — ordered by priority, first match wins
    ('Exfiltration', lambda e: e.get('event_type') == 'openat' and
        any(k in str(e.get('target_path', '')) for k in
            ('shadow', 'kcore', 'kallsyms', 'docker.sock', 'host_'))),
    ('C2 Outbound', lambda e: e.get('event_type') == 'connect' and
        e.get('daddr', 0) not in (0,)),
    ('Execution', lambda e: e.get('event_type') == 'execve' and
        e.get('comm') in ('sh', 'bash', 'dash', 'curl', 'wget', 'nc',
                          'ncat', 'python3', 'nsenter', 'mount')),
    ('Privilege Escalation', lambda e: e.get('event_type') in ('mount', 'capset') or
        (e.get('event_type') == 'ptrace')),
    ('Reconnaissance', lambda e: e.get('event_type') == 'openat' and
        any(str(e.get('target_path', '')).startswith(p) for p in
            ('/etc', '/proc', '/var/run'))),
]
_PHASE_COLORS = {
    'Reconnaissance': '#4a7dbd', 'Privilege Escalation': '#c25e5e', 'Execution': '#c98a3d',
    'C2 Outbound': '#8b6bbd', 'Exfiltration': '#4a9e8a',
}


@router.get("/attack-chain")
def attack_chain(container: str = "", ts: str = "", window: int = 600,
                 user: dict = read_any):
    """Attack chain: container lifecycle behaviors → phased steps (v0.5.8).

    container (ns/pod) required; ts optional — if omitted, uses the container's latest alert
    as anchor, time window = [latest_alert - window, latest_alert]. Returns:
      {steps: [{phase, rel, events}], alerts: [{ts, rule}], window}
    """
    if not container:
        return {"steps": [], "alerts": [], "error": "Missing container"}
    import datetime as _dt
    # Look up container's latest alert (events.log) — locate anchor when ts is omitted
    alerts_df = common.load_events(limit=5000)
    alerts = []
    if not alerts_df.empty and 'container_id' in alerts_df.columns:
        mine = alerts_df[alerts_df['container_id'].astype(str) == container]
        for _, r in mine.sort_values('timestamp').iterrows():
            alerts.append({'ts': _norm_ts(r.get('timestamp')),
                           'rule': str(r.get('rule') or '')})
    if ts:
        norm_alert = _norm_ts(ts)
    elif alerts:
        norm_alert = alerts[-1]['ts']  # latest alert
    else:
        return {"steps": [], "alerts": [], "error": f"No alerts for container {container}"}

    # v0.5.8: Scan across rotated files (attack chain needs full time window, low frequency)
    df = common.load_behavior_rotated(limit=0)
    if df.empty:
        return {"steps": [], "alerts": alerts, "error": "No behavior data"}
    try:
        alert_dt = _dt.datetime.fromisoformat(norm_alert)
    except ValueError:
        return {"steps": [], "alerts": alerts, "error": "Invalid timestamp format"}

    # Filter by container + time window + system comms (runc init / containerd noise)
    df = df[df.get('container_id', '').astype(str) == container]
    if df.empty:
        return {"steps": [], "alerts": alerts, "error": f"No behavior data for container {container}"}

    _SYS_COMMS = ('runc', 'runc:[2:INIT]', 'containerd', 'containerd-shim',
                  'k3s-server', 'kubelet', 'pause', 'systemd', 'coredns',
                  'flannel', 'traefik', 'local-path-prov', 'metrics-server')
    df = df[~df.get('comm', '').astype(str).isin(_SYS_COMMS)]

    def _to_dt(s):
        try:
            return _dt.datetime.fromisoformat(_norm_ts(s))
        except Exception:
            return None

    df = df.sort_values('timestamp')
    rows = []
    for _, r in df.iterrows():
        t = _to_dt(r.get('timestamp'))
        if t is None:
            continue
        delta = (t - alert_dt).total_seconds()
        if delta > 0 or delta < -window:  # Full window: window seconds prior to latest alert
            continue
        # daddr int → IP (v0.5.8: connect events show target IP)
        daddr = r.get('daddr')
        if isinstance(daddr, int) and daddr > 0:
            daddr = (f"{(daddr >> 24) & 0xFF}.{(daddr >> 16) & 0xFF}."
                     f"{(daddr >> 8) & 0xFF}.{daddr & 0xFF}")
        rows.append({
            'ts': str(r.get('timestamp'))[:23],
            'rel': int(round(delta)),
            'event_type': str(r.get('event_type') or ''),
            'comm': str(r.get('comm') or ''),
            'target': str(r.get('target_path') or daddr or ''),
            'pid': int(r.get('pid') or 0),
        })

    # Phase aggregation: merge consecutive same-phase steps; deduplicate & count by comm+target (v0.5.8)
    def _merge_ev(steps, ev):
        """Merge ev into step's event list (aggregate count for identical comm+target)."""
        evs = steps['events']
        for e in evs:
            if e['comm'] == ev['comm'] and e['target'] == ev['target'] \
                    and e['event_type'] == ev['event_type']:
                e['count'] += 1
                return
        evs.append({'event_type': ev['event_type'], 'comm': ev['comm'],
                    'target': ev['target'], 'rel': ev['rel'], 'count': 1})

    steps = []
    for ev in rows:
        phase = next((p for p, fn in _PHASE_RULES if fn(ev)), 'Other')
        if steps:
            last = steps[-1]
            # Adjacent: same phase, or (previous was Other and one before matches current), or (current Other and previous matches)
            merge = False
            if last['phase'] == phase:
                merge = True
            elif last['phase'] == 'Other' and len(steps) >= 2 and \
                    steps[-2]['phase'] == phase and \
                    ev['rel'] - last['end_rel'] <= 3:
                merge = True
            elif phase == 'Other' and last['phase'] != 'Other' and \
                    ev['rel'] - last['end_rel'] <= 3:
                merge = True
            if merge:
                _merge_ev(steps[-1], ev)
                steps[-1]['end_rel'] = ev['rel']
                steps[-1]['abs_end'] = ev['ts']
                if phase != 'Other':
                    steps[-1]['phase'] = phase
                continue
        steps.append({
            'phase': phase,
            'color': _PHASE_COLORS.get(phase, '#64748b'),
            'rel': ev['rel'], 'end_rel': ev['rel'],
            'abs_start': ev['ts'], 'abs_end': ev['ts'],
            'events': [{'event_type': ev['event_type'], 'comm': ev['comm'],
                        'target': ev['target'], 'rel': ev['rel'], 'count': 1}],
        })
    # Drop pure "Other" steps
    steps = [s for s in steps if s['phase'] != 'Other']
    return {"steps": steps, "alerts": alerts, "window": window, "error": None}


# ================================================================
# Rules
# ================================================================


@router.get("/rules")
def rules(user: dict = read_any):
    rule_list = common.load_rules()
    # v0.5.6: join audit — source/operator/timestamp per rule (built-in rules without audit → '-')
    audit = common.load_rule_audit()
    by_name = {}
    if not audit.empty and 'rule_name' in audit.columns:
        for _, r in audit.iterrows():
            name = r.get('rule_name')
            if name:
                by_name.setdefault(name, []).append(r.to_dict())
    for rule in rule_list:
        name = rule.get('name')
        entries = by_name.get(name, [])
        latest = entries[-1] if entries else {}
        rule['added_by'] = latest.get('user') or '-'
        rule['added_at'] = latest.get('timestamp') or '-'
        rule['added_source'] = latest.get('source') or '-'
    return {"rules": rule_list}


@router.get("/rules/audit")
def rules_audit(user: dict = read_any):
    return {"audit": _df_records(common.load_rule_audit())}


@router.post("/rules")
def add_rule(body: dict, user: dict = write_op):
    rule = body.get("rule")
    source = body.get("source", "manual")
    if not rule:
        raise HTTPException(status_code=400, detail="Missing rule")
    ok, err = common.append_rule_to_yaml(rule, source, user['username'])
    if not ok:
        raise HTTPException(status_code=400, detail=err)
    return {"ok": True}


@router.put("/rules/{rule_name}")
def update_rule(rule_name: str, body: dict, user: dict = write_op):
    """v0.6.4: Update existing rule (by name). body: {rule: new_rule, source}.
    Rewrites rules.yaml (preserving order), hot-reloads in 3s, audits to rules_audit.log.
    """
    new_rule = body.get("rule")
    if not new_rule:
        raise HTTPException(status_code=400, detail="Missing rule")
    ok, err = common.update_rule(rule_name, new_rule,
                                 body.get("source", "manual"),
                                 user['username'])
    if not ok:
        raise HTTPException(status_code=400, detail=err)
    return {"ok": True}


@router.delete("/rules/{rule_name}")
def delete_rule(rule_name: str, user: dict = write_op):
    """v0.6.4: Delete existing rule (by name). Rewrites rules.yaml, hot-reloads, audits."""
    ok, err = common.remove_rule(rule_name, user['username'])
    if not ok:
        raise HTTPException(status_code=404, detail=err or "Rule not found")
    return {"ok": True}


# ================================================================
# AI suggested rules
# ================================================================


@router.get("/ai-rules")
def ai_rules(user: dict = read_any):
    ai = common.load_ai_results()
    decisions = common.load_decisions()
    if ai.empty or 'suggested_rule' not in ai.columns:
        return {"suggestions": []}
    decided = set()
    if not decisions.empty and 'scope' in decisions.columns:
        decided = set(decisions[decisions['scope'] == 'suggested_rule']
                      ['container_id'].dropna())
    out = []
    for r in ai.to_dict(orient='records'):
        if not r.get('suggested_rule'):
            continue
        key = r.get('event_ts') or r.get('timestamp')
        if key in decided:
            continue
        out.append({"event_ts": key, **r})
    return {"suggestions": out}


@router.post("/ai-rules/decision")
def ai_rule_decision(body: dict, user: dict = write_op):
    event_ts = body.get("event_ts") or ""
    decision = body.get("decision") or ""
    rule = body.get("rule")
    if decision not in ('confirmed', 'dismissed'):
        raise HTTPException(status_code=400, detail="decision must be confirmed/dismissed")
    if decision == 'confirmed':
        if not rule:
            raise HTTPException(status_code=400, detail="Missing rule")
        ok, err = common.append_rule_to_yaml(rule, "ai_suggestion",
                                             user['username'])
        if not ok:
            raise HTTPException(status_code=400, detail=err)
    # Deduplication marker (scope=suggested_rule, container_id=event_ts — consistent with streamlit)
    ok, err = common.record_decision(event_ts, decision, 1, scope="suggested_rule")
    if not ok:
        raise HTTPException(status_code=500, detail=err)
    return {"ok": True}


# ================================================================
# AI config
# ================================================================


@router.get("/config/ai")
def get_ai_config(user: dict = read_any):
    return common.load_ai_config()


@router.put("/config/ai")
def put_ai_config(body: dict, user: dict = write_op):
    # Merge semantics: preserve existing api_key if omitted (avoid blank input overwriting key → disabling AI)
    merged = dict(body)
    if not merged.get('api_key'):
        try:
            import yaml
            with open(common.AI_CONFIG_PATH) as f:
                old_key = (yaml.safe_load(f) or {}).get('api_key')
            if old_key:
                merged['api_key'] = old_key
        except Exception:
            pass
    ok, err = common.save_ai_config(merged)
    if not ok:
        raise HTTPException(status_code=400, detail=err)
    return {"ok": True}


# ================================================================
# AI Profiles (v0.5.7) — Multi-profile management
# ================================================================


@router.get("/ai/profiles")
def ai_profiles(user: dict = read_any):
    return common.load_ai_profiles()


@router.post("/ai/profiles")
def save_profile(body: dict, user: dict = write_op):
    name = (body.get("name") or "").strip()
    cfg = {k: body.get(k) for k in
           ('base_url', 'api_key', 'model', 'auto_response_threshold',
            'pending_review_threshold')}
    ok, err = common.save_ai_profile(name, cfg)
    if not ok:
        raise HTTPException(status_code=400, detail=err)
    return {"ok": True}


@router.delete("/ai/profiles/{name}")
def delete_profile(name: str, user: dict = write_op):
    ok, err = common.delete_ai_profile(name)
    if not ok:
        raise HTTPException(status_code=400, detail=err)
    return {"ok": True}


@router.post("/ai/models")
def fetch_ai_models(body: dict, user: dict = write_op):
    """Fetch model list.

    Falls back to the saved key in the active config when api_key is blank —
    the panel only displays a masked key (sk-a****), so the frontend has no plaintext
    and would always 401 without this fallback.
    """
    key = (body.get("api_key") or "").strip()
    if not key:
        key = common.get_profile_api_key(body.get("profile") or "")
    if not key:
        raise HTTPException(
            status_code=400,
            detail="No API Key provided, and no saved Key found in current config")
    models, err = common.fetch_models(body.get("base_url", ""), key)
    if err:
        raise HTTPException(status_code=400, detail=err)
    return {"models": models}


@router.post("/ai/activate")
def activate_profile(body: dict, user: dict = write_op):
    name = (body.get("name") or "").strip()
    thresholds = body.get("thresholds") or None
    ok, err = common.activate_ai_profile(name, thresholds)
    if not ok:
        raise HTTPException(status_code=400, detail=err)
    return {"ok": True, "active": name}


# ================================================================
# Members
# ================================================================


@router.get("/members")
def members(user: dict = read_any):
    return {"users": [
        {"username": u, "role": r, "created": c}
        for u, r, c in common.AUTH.list_users()
    ]}


@router.post("/members")
def add_member(body: dict, user: dict = admin_only):
    username = (body.get("username") or "").strip()
    password = body.get("password") or ""
    role = body.get("role") or ""
    if role not in ('admin', 'operator', 'analyst'):
        raise HTTPException(status_code=400, detail="Invalid role")
    if not common.AUTH.create_user(username, password, role, is_initial=True):
        raise HTTPException(status_code=400, detail="Creation failed (username exists or password too short)")
    return {"ok": True}


# ================================================================
# Tokens (temporary authorization, audited)
# ================================================================


@router.post("/tokens/issue")
def issue_token(body: dict, user: dict = admin_only):
    purpose = body.get("purpose") or ""
    ttl = int(body.get("ttl", 180))
    note = (body.get("note") or "").strip()[:100]
    for_user = (body.get("for_user") or "").strip()
    # v0.5.7: Grantee check — can only grant to roles strictly lower than grantor's
    if for_user:
        from server.auth import ROLE_RANK
        grantor_role = common.AUTH.get_role(user['username'])
        for_role = common.AUTH.get_role(for_user)
        if not for_role:
            raise HTTPException(status_code=400, detail=f"Grantee {for_user} does not exist")
        if ROLE_RANK.get(for_role, 0) >= ROLE_RANK.get(grantor_role, 0):
            raise HTTPException(status_code=403,
                                detail="Cannot grant token to self, equal, or higher-privilege account")
    token = common.TOKENS.generate(purpose, user['username'], ttl, note,
                                   for_user)
    if not token:
        raise HTTPException(status_code=403, detail="Not authorized to issue token for this purpose")
    return {"token": token, "purpose": purpose, "note": note,
            "for_user": for_user}


@router.post("/tokens/consume")
def consume_token(body: dict, user: dict = read_any):
    token = body.get("token") or ""
    purpose = body.get("purpose") or ""
    if not common.TOKENS.verify(token, purpose, user['username']):
        raise HTTPException(status_code=400, detail="Token invalid, expired, or already used")
    return {"ok": True}


@router.get("/tokens/list")
def list_tokens(user: dict = admin_only):
    return {"tokens": common.TOKENS.list_active()}


@router.post("/tokens/revoke")
def revoke_token(body: dict, user: dict = admin_only):
    common.TOKENS.revoke(body.get("token", ""), user['username'])
    return {"ok": True}


# ================================================================
# Auth audit (admin)
# ================================================================


@router.get("/auth/audit")
def auth_audit(user: dict = admin_only):
    return {"audit": _df_records(common.load_auth_audit())}
