# ADR-051: Asset Confirmation Loop (Unified Asset List + Revert + Render-Level Gate)

## Status
Accepted (v0.6.4) — Promoted on 2026-09-07 after standalone Docker manual acceptance passed + 66 render-level self-checks all green. K8s side was **verified with mock data** (no cluster in dev environment) and not E2E-tested on a live K8s cluster; honestly noted for follow-up verification.

## Context
`bp_v06x` v0.6.4 = "**Frontend Asset Confirmation Loop**." v0.6.3 (ADR-050) had already built the asset state machine and 3-stage audit trail on the backend, but the frontend was not wired up:
- The Assets page was **split into two tables** (K8s pod table / Docker container table), with verbatim-duplicated templates for "Grade / Asset State / Actions"—users could not perceive a "unified asset model"
- Docker containers had **no detail modal**, no `row-click` on table rows, and clicking did nothing
- Once confirmed, **assets could not be modified again**, with no entry point for admin secondary override
- Multiple audit entries from a single decision (`human_decision` + `status_transition`×N) were **displayed flat**, making it look like the asset was operated on multiple times
- **Filters only affected the topology graph, leaving the list below unchanged**
- Classification labels used **Critical / High / Medium / Low**—which are vulnerability severity levels (CVSS), semantically confused with "asset business criticality"

## Solution

### Unified Asset List (Core)
Added `unifiedAssets` computed property: normalizes K8s pods and Docker containers into **isomorphic objects**, leaving runtime-specific fields empty. The UI only needs one column template:

```
Type | Name | Namespace/Node | Image | Status | IP Address | Services | Labels | Privileged | Grade | Asset State | Actions
```

- **Type column** (`Pod` / `Container`) distinguishes data source—both belong to the same asset class (discoverable / confirmable / overridable / auditable), differing only in origin
- Backfilled previously missing dimensions on the Docker side: `created` / `ip` (`NetworkSettings.IPAddress` with per-network fallback) / `labels` (including compose metadata)
- Downstream benefit: **integrating v0.6.7's 6-layer audit will only require changing one place**

### Filter Semantics Fix
- **Multi-select union** (OR semantics): grade/image/namespace/node are all arrays, allowing e.g. `Core + Important`
- **Stage + Apply**: dropdowns bind to `draftFilter`, and only commit to `topoFilter` and redraw when clicking "Apply Filters"—redrawing on every single checkbox click under multi-select caused the topology to jump repeatedly
- **Removed Asset State filter**: pending items already have a top banner + direct detail entry; "Overridden" is simply a subtype of "Confirmed + manually changed grade," not a parallel dimension
- **Removed "Show local containers" toggle** → Docker grouped under the `docker` **pseudo-namespace**. Docker containers can only come from the monitored host itself; there is no "Docker on other machines"
- Renamed classification labels to **Core / Important / General / Edge**; underlying data values remain `critical/high/medium/low` (compatible with `config/assets.yaml` and existing `logs/assets.yaml`, no migration needed)

### Revert (Anti-Misoperation)
- `AssetStore.revert()` — `CONFIRMED|OVERRIDDEN → PENDING_REVIEW`, returning the asset to the pending-review queue and restoring the blinking indicator
- **Grade is not rolled back**: a manually overridden grade is valuable human judgment; blindly reverting to `auto` would discard it. Revert only rolls back the "confirmation status"
- Permission = **admin** (same as override): reverting overturns an active decision, so it is not exposed to `operator`
- Reason is mandatory, and audit entries still group by `event_id`

### Event-Grouped Audit Trail
`AssetStore._audit(event_id=)`: the 2 entries from a `confirm` / 3 entries from an `override` **share the same ID**; frontend `auditGroups` aggregates them into a "Decision Card" (primary entry + indented side-effects), with `ts+type` fallback for legacy entries without `event_id`.

### Render-Level Gate Codified (Decision #51 Implementation)
Added `scripts/panel_render_check.js` + `make panel-check`:
1. `node --check` syntax gate
2. **Per-page template compilation**: iterates the `pages` registry and runs `createApp().mount()` on all 9 components
3. **Behavioral assertions**: mock data + ECharts stub, asserting container graph inclusion / pending-review badges / filter union / detail modal field completeness
4. K8s side independently mounted and verified with mock data (best available option without a cluster)

## Consequences
- ✅ Assets page unified from two tables into one, eliminating template duplication and aligning K8s/Docker behavior
- ✅ Misoperations are revertible, and the revert itself is audited (complete audit loop)
- ✅ Decision #51 promoted from "verbal discipline" to an executable gate (66 checks)
- ❌ K8s side not verified on a live cluster (no cluster in dev environment); only normalization logic verified with mock data
- 📝 `docker` pseudo-namespace is a hardcoded constant `DOCKER_NS`; if a K8s namespace with the same name ever appears, they would collide (very low probability; can add a prefix if needed)
- 📝 `jsdom` installed in `/tmp` (dev-only), keeping `requirements.txt` / CI clean

## Related
- ADR-050 (Asset inference + state persistence), Decision #51 (Render-level acceptance)