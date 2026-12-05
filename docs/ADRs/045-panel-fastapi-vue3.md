# ADR-045: Panel Migration — Streamlit → FastAPI + Vue3 (API-First + Exposure Control)

## Status
Accepted (v0.5.6)

## Context
Since v0.3.0, the panel was built with Streamlit (`dashboard/`, 9 pages), communicating with `main.py` via file channels (`decisions.log` polling + 3s YAML hot-reload). The user requested an architecture upgrade: standard backend API, decoupled frontend, ready for nginx. Investigation also uncovered an **existing bug**: `dashboard/common.py` read `events.log` from the project root, whereas `main.py` had been writing to the `logs/` subdirectory since v0.5.2—the live panel was actually unable to read event logs.

## Tech Stack Decisions
- **Backend: FastAPI** (vs. Flask): built-in `/docs` interactive documentation (great for thesis defense), declarative pydantic validation; low migration cost from Flask, adds a modern framework to the resume
- **Frontend: Vue3 + Element Plus CDN** (vs. React build pipeline): zero build/bundle step, local `vendor` copy as offline fallback, ~30 lines of custom hash routing
- **Authentication**: Server-side in-memory sessions (`secrets.token_urlsafe(32)` cookie, `HttpOnly+Lax`, 8h), **no JWT**—security products require immediate logout invalidation + single-use token atomicity; single-worker constraint documented in `run.sh`
- **Path fix**: Unified to `logs/` (fixing the existing bug), with `GUARD_LOGS_DIR` env var supporting containerized k8s guard's log directory (`/var/lib/ebpf-guard`)

## Exposure Control (Secure Defaults)
- **`/docs` (Swagger) disabled by default**, mounted only when `ENABLE_DOCS=1`—from a pentesting perspective, API docs are an information disclosure vector, so a security product should minimize its own attack surface
- Cookie `HttpOnly` + `SameSite=Lax` mandatory; `Secure` enabled in production, disabled locally
- 3-tier RBAC (`admin`/`operator`/`analyst`), with single-use token gating (`add_member`/`add_rule`) preserving original `auth.py` logic

## Verification
- Unit tests 121/121 (added 16 API auth/RBAC tests, using temporary `users.yaml` + isolated log paths)
- Full API endpoint curl regression (including 401/403 negative cases)
- **End-to-end linkage verified**: API writes verdict → k8s guard `DecisionExecutor` consumes within 2s (`[K8sExecutor] Unable to resolve api-link-test-1`, fake ID had no side effects)
- Path override verified: `GUARD_LOGS_DIR` pointed to `/var/lib/ebpf-guard` read 5,473 real alerts from k8s guard
- Test side-effect lesson: `PUT` config endpoint test once overwrote the real `ai_config.yaml` API key—backup mechanism (`save_ai_config .bak`) restored it immediately, and unit tests were isolated to temporary paths

## Consequences
- ✅ Standard REST API (15+ endpoints) + Vue3 SPA, ready for nginx reverse proxy deployment
- ✅ Fixed the legacy bug where the old panel could not read events
- ✅ `/docs` secure default + env var toggle (defense talking point: attack surface control on the security product itself)
- ❌ In-memory sessions expire on restart (single worker + re-login on restart, accepted)
- ❌ Legacy `dashboard/` kept until v0.6.0 (marked deprecated, rollback safety net)
- 📝 Pure file-channel linkage verified: writing to the same files lets `main.py`'s `DecisionExecutor`/hot-reload work naturally with **zero changes to `main.py`**

## Related
- ADR-014 (graded automation), Decision #14 (verdict granularity = container), Decision #17 (custom frontend panel)
- `server/` code: `server/app.py` (wiring + sessions), `server/routes.py` (API), `server/common.py` (data layer), `server/static/` (Vue3 SPA)