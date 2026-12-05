# ⚠️ DEPRECATED — Legacy Streamlit Dashboard (deprecated since v0.5.6)

This directory holds the v0.3.x Streamlit dashboard, which was migrated to **FastAPI + Vue3**
in v0.5.6 (see `server/`). Kept only for rollback comparison and planned for removal
(complete auth module migration before cleanup, see below).

- New panel: `make panel` / `./run.sh --ui` → http://localhost:8000
- Legacy dashboard: `streamlit run dashboard/app.py` (rollback/comparison only)

**v0.6.4 Architecture Update**: The authoritative auth module has moved to `server/auth.py`
(`AuthManager` / `TokenManager` / `ROLE_RANK`, no streamlit dependency).
`auth.py` in this directory is now a re-export compatibility shim; `server/` no longer
depends on this directory. Before removing this directory, simply update the import paths in
`tests/unit/test_api_auth.py` and `tests/unit/test_dashboard_utils.py`.

**Known Issue (Fixed in Migration)**: `common.py` in this directory reads `events.log` and
other files from the project root, which does not match the `logs/` subdirectory written by
`main.py` since v0.5.2 — so the legacy dashboard cannot read event logs. The new
`server/common.py` unifies this and supports the `GUARD_LOGS_DIR` environment variable for
containerized guard logs in K8s.
