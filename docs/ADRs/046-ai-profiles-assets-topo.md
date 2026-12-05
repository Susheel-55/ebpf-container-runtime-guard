# ADR-046: Multi-Profile AI Management + Asset Topology Visualization

## Status
Accepted (v0.5.7)

## Context
① AI configuration was singular (manual model entry); the user wanted multi-profile management inspired by `cc-switch`: fetch model list (`base_url+key → /models`), named profiles, and one-click switching. ② The Assets page only had a table; the user wanted a topology graph showing service relationships.

## Multi-Profile AI: Option B (Profiles + Active Snapshot)

**Alternatives**:
- A: Guard directly reads `active` from `ai_profiles.yaml` — "clean," but k8s deployment would require mounting profiles + merging key Secrets, increasing complexity
- **B (Selected)**: `ai_profiles.yaml` is the single storage + editing source, while `ai_config.yaml` is only the active snapshot (zero changes to guard hot-reload). Fully K8s-compatible, zero regression

**Startup Consistency** (requested by user): On panel startup, `sync_ai_snapshot()` overwrites `ai_config.yaml` with the active profile. Deleting `ai_config` auto-recreates it; manual edits are overwritten back to `active`; legacy configs auto-migrate to the `default` profile.

**Model Fetching**: `POST /api/ai/models` (`base_url+key → {base_url}/models`, OpenAI-compatible Bearer) → model dropdown. Tested with DeepSeek returning v4 models (`deepseek-v4-flash`/`pro`), newer than the old `deepseek-chat` in config—demonstrating the value of multi-profile management.

## Asset Topology: ECharts Graph + Node Glow

**Pitfalls**:
1. **`graphic circle` service rings**: Coordinate system did not sync with `graph roam` transforms → rings didn't follow pods. Abandoned
2. **Dashed node border**: Hugs the node, failing the requirement of "a ring larger than the node without touching it"
3. **Node glow (Selected)**: `itemStyle.shadowColor/shadowBlur` moves with the node and syncs with `roam`—naturally "one size larger without touching"

**Layout**: `force` layout recalculated on every `setOption` → laggy interaction + constant jitter; switched to **`layout: 'none'` manual circular layout** (note: `x`/`y` are pixels, not percentages—once bunched in the top-left corner) + polling deduplication (don't rebuild if data is unchanged).

**Service Ring Controls**: Independent toggles for public/private services (both off by default) + private service filter dropdown (highlights on selection). Legend (`graphic text`) appears with toggles—incremental `graphic` `setOption` does not clear old elements, requiring `replaceMerge: ['graphic']`.

## Token Authorization Constraint
Tokens can only be granted to roles lower than the grantor's: frontend `eligibleUsers` filter (UX) + backend `ROLE_RANK` check (prevents tampering with `for_user` via request interception).

## Consequences
- ✅ Multi-profile AI: `profiles` single source + startup consistency + model fetching + bottom-left quick switcher
- ✅ Asset topology: clustered by physical node + service glow + filtering + legend
- ✅ Token authorization restricted to lower-privilege roles (enforced on both frontend and backend)
- ❌ K8s container-side AI switching still requires ConfigMap + Secret (`profiles` is host panel-side only, noted)
- 📝 ECharts `graphic` coordinate system / merge strategy are pitfalls; pre-login API 401 requires reload after login

## Related
- ADR-045 (panel migration), Decision #43 (network adapter blueprint — traffic direction graph awaits its implementation)