# ADR-053: Asset List Runtime Coexistence + Runtime Filter

## Status
Accepted (v0.6.5.2) — Verified on 2026-09-17 with live co-debugging (guard `sudo`+BPF and panel running concurrently; `/api/assets` returned 9 K8s pods + 4 Docker containers; 71/71 gate checks, 186 unit tests).

## Context
v0.6.4 (ADR-051) introduced a unified frontend asset list normalizing pods and containers into the same table, but the backend `/api/assets` remained **either/or**: if `_k8s_client_v1()` was readable, it only returned K8s pods, falling back to Docker containers only otherwise. When the dev machine ran both k3s (`learning-ebpf`) and rootless Docker simultaneously, the Assets page only showed pods while local containers were completely invisible—seeing containers required changing `HOME` to make kubeconfig fail to load and "trick" runtime detection (a debugging workaround, unacceptable as product behavior).

The root cause was treating runtime as a **deployment mode** (DaemonSet = K8s / standalone = Docker) rather than a **data source**: on a real hybrid node, both can coexist, and the panel has no reason to hide one of them.

## Decision
- **Backend independent dual-path collection, merged response**: K8s and Docker each run in their own `try/except`; on success, results merge into the same response (`nodes`/`services` from K8s, `containers` from Docker), adding `runtimes: ['k8s','docker']` and the combined `total`; single-path failure only appends to `error`, **without affecting the other path**.
- **Frontend runtime filter**: Added a "Runtime" multi-select (`k8s Pod` / `Docker Container`) to the Assets filter bar, defaulting to empty = show all; the filter predicate **applies to both the topology graph and the asset list**, avoiding separate filtering (lesson from v0.6.4: filters only affected topology while the list stayed static).
- **Counts and badge**: Top bar displays `k8s N · Docker M`, with a "Coexisting on host" badge when both are present.
- **Backward compatibility**: Only adds new fields (`runtimes`, `asset_id` on Docker items) without removing existing fields, so older frontends can still read `nodes`/`containers`.

## Alternatives
- **Keep either/or + manual toggle**: Still treats runtimes as mutually exclusive deployment modes; users on hybrid nodes have to toggle back and forth to see everything and remember "which half they are currently viewing."
- **Frontend makes two requests and merges**: `/api/assets?runtime=k8s` + `?runtime=docker`. More "RESTful," but initial render waits for two independent round-trips, failure semantics scatter to the client, and existing `total`/`services` aggregation would split. Merging on the backend converges cleanly in one place.

## Consequences
- ✅ Pods and containers are simultaneously visible on hybrid nodes without environment tricks
- ✅ Single-path fault isolation (if the K8s API goes down, local containers remain visible, and vice versa)
- ✅ Topology / list / counts share one runtime predicate, preventing "gone from graph, still in table"
- ❌ Each Assets page refresh hits two external dependencies (K8s API + Docker socket), slightly increasing initial load latency
- 📝 "Exposed Services" table still comes only from K8s (Docker has no Service concept, remains empty)
- 📝 Docker side still lists only **running** containers (`containers.list()` default); whether exited containers should be included in the asset list is deferred (related to lifecycle semantics, out of scope for this decision)

## Related
- ADR-051 (Asset confirmation loop / unified asset list), ADR-050 (Asset inference + state persistence)
- Decision #51 (Render-level acceptance), Decision #55 (local, decision record for this ADR)