# ADR-050: Asset Inference + State Persistence (`PENDING_REVIEW` State Machine + 3-Stage Audit Trail + Restart Recovery)

## Status
Accepted (v0.6.3) — Promoted on 2026-09-02 after standalone Docker smoke tests passed all green (CHANGELOG v0.6.3 Verified): asset state machine / 3-stage audit trail / real blocking / restart recovery all verified end-to-end. K8s `NetworkPolicy` orphan cleanup is implemented + unit-tested, but not yet E2E-tested on a live K8s cluster (dev machine is in k3s host mode; honestly noted for verification in a later version).

## Context
`bp_v06x` v0.6.3 acceptance anchor: "**New assets automatically land in `PENDING_REVIEW`; asset states and blocking rules persist across restarts**." Current gaps:
- `/api/assets` only had a K8s pod grouped view (Docker mode directly returned `"k8s API unavailable"`), with no classification, no state machine, and no audit trail
- `netblock` blocking rules were **in-memory only** (shutdown relied on `_shutdown` actively unblocking; after an abnormal exit or container recreation, rules were lost)
- After isolating and destroying a container in K8s, the `deny-all` `netpol` was never garbage-collected (leak risk)
- Host event rule evaluation only had partial exemption (via `attack_vector` whitelist), lacking structural expression and test coverage

## Solution

### Asset Inference (Server-side, without touching the guard engine pipeline)
- `src/core/assets.py`:
  - `AssetClassifier(rules_file=config/assets.yaml)` — configurable rules: `namespace` (`fnmatch`) / `labels` (exact match, all keys must match) / `image` (regex); **first match determines level**; no match → **fallback `medium`**
  - `AssetStore(state_file=logs/assets.yaml, audit_file=logs/assets_audit.log)`: state machine `PENDING_REVIEW → CONFIRMED / OVERRIDDEN`; atomic YAML persistence (`tmp+rename`); **3-stage JSONL audit trail**: `auto_inference` (initial inference) / `human_decision` (confirm/override, including actor and reason) / `status_transition` (state change)—the manual decision layer of v0.6.7's 6-layer audit directly transcribes this file
- **State file location = `logs/` mounted directory** (`/app/logs` inside container, persisting across container recreations)—contrasting with the `users.yaml` lesson (`config/` writable layer, lost on rebuild, v0.6.2.1/Decision #51): **data that must survive container recreation must live in `LOGS_DIR`**

### API (`server/routes.py`)
- `GET /api/assets` — enhanced without breaking existing panel structure:
  - K8s mode: pod grouping unchanged, each pod gains `level / asset_state / asset_rule / audit_count`
  - Docker mode (added in v0.6.3): container list + same classification fields (no longer errors out)
- `POST /api/assets/{asset_id}/confirm` — `{reason}` (`operator+`)
- `POST /api/assets/{asset_id}/override` — `{level, reason}` (`admin`)
- `GET /api/assets/{asset_id}/audit` — queryable 3-stage audit trail (integrated into frontend in v0.6.4)

### Piggybacked Improvements (Same Theme: "No State Loss Across Restarts")
1. **`netblock` restart recovery**: `NetBlocker(persist_path=logs/netblock_rules.yaml)` — syncs snapshot on `block`/`unblock`; replays `iptables FORWARD DROP` via `replay()` on startup; XDP layer is not in the image (known `bpftool` absence limitation) → replay covers the active `iptables` layer
2. **`NetworkPolicy` cleanup safety net**: `NetworkPolicyBackend.sweep_orphaned()` — finds `netpol`s created by guard via `managed-by=ebpf-container-guard` label and deletes them if the pod no longer exists; background sweep every 30s in K8s mode
3. **Host events logged only without alerting (formalized)**: `handle_event` structural expression — rule evaluation only retains `ptrace_host_init` (host `ptrace` attacking a container is a real vector, existing v0.5.x decision); all other host events go only to `behaviors.log`

## Consequences
- ✅ Defensible asset classification: configurable classifier rules, honest fallback (unmatched = `medium`, no inflated severity)
- ✅ Auditable state machine + 3-stage trail: confirmations/overrides record actor, reason, and timeline
- ✅ Restart recovery loop closed: both asset states and blocking rules persist (acceptance anchor), and `netpol`s do not leak
- ❌ Asset state is maintained server-side and not yet consumed by the guard engine (tiered enforcement deferred to later v0.6.x / v0.7 Guard Agent)
- 📝 Panel rendering must pass render-level acceptance (linked to Decision #51: `/api/assets` changes also require render verification)

## Related
- ADR-043 (`nsenter` netblock), ADR-045 (Panel migration), ADR-048/049 (Image supply chain), Decision #51 (Render-level acceptance), Decision #52 (local, decision record for this ADR)