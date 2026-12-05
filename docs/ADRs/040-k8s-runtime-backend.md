# ADR-040: K8s Adaptation Step 1 — Dual-Track RuntimeBackend Abstraction

## Status
Accepted (v0.5.1)

## Context
When migrating to K8s, all existing code depended on the Docker API (container discovery via `docker events`, identity via `docker-{id}.scope`, responses via Docker actions). However, the thesis already had 6 Docker E2E scenarios—**switching directly to K8s would break the existing verification suite**. We needed "dual-track coexistence with auto-detection," with v0.5.1 focusing only on container discovery + identity resolution (leaving responses for v0.5.2).

## Verification
- K8s host-side cgroup path: `kubepods.slice/kubepods-<qos>.slice/kubepods-<qos>-pod<uid(underscores)>.slice/cri-containerd-<64-char-ID>.scope`—middle slice varies by QoS class (covered by glob wildcards); **inside containers, `/proc/self/cgroup` is `0::/`** (masked by cgroup namespace), so resolution must happen on the host side
- **eBPF map value 64B limit**: `ns/pod/container` triplet exceeded the limit (pod names with hash suffixes can be up to 91B) → switched to compact `ns/pod` format (e.g., `default/client`)
- **Docker `cgroup_path` requires full 64-char ID** (short IDs cannot construct the path) → glob prefix wildcard
- Tested: K8s mode mapped 12 containers / 192 processes; k3s pod reading `/etc/shadow` → `sensitive_file_access` hit with container identity `default/client`; Docker mount scenario regression passed

## Alternatives
- **Option A (Selected)**: `RuntimeBackend` interface + parallel Docker/K8s implementations + `--runtime auto|docker|k8s` auto-detection — preserves Docker E2E with minimal regression risk
- Option B: Switch directly to K8s (delete all Docker API code) — breaks all 6 E2E scenarios, losing the thesis's Docker evidence chain
- Option C: CRI gRPC interface (`containerd.sock`) — complete info, but heavy `grpcio` dependency and requires secondary pod name inference; lower ROI than `k8s watch`

## Decision
Adopted Option A. `K8sBackend`: `kubernetes` client watches pods (full info: ns/pod/container name/image) + cgroup glob scan fallback. `container_id` (eBPF map value, 64B) stores `ns/pod` (e.g., `default/client`, human-readable). `DockerBackend` migrated existing code with zero logic changes.

## Consequences
- ✅ All 6 Docker E2E scenarios remain intact (dual-track); thesis can deliver both Docker and K8s evidence chains
- ✅ Guard detects escapes under k3s (`sensitive_file_access` hit, identity `default/client`)
- ❌ K8s mode responses are no-op (K8s responder implemented in v0.5.2)
- ❌ Added `+kubernetes` dependency (pure Python, lightweight); `k8s watch` permissions require RBAC in DaemonSet deployment (v0.5.3)
- 📝 Spiral progression: new capability (K8s discovery/identity) + compatibility with existing verification suite

## Related
- [ADR-039](039-single-instance-lock.md): Foundation for mutually exclusive deployment modes (v0.5.0)
- [ADR-036](036-systemd-deployment.md): Single-node mode (K8s is the cluster mode)
- [ADR-033](033-libbpf-core.md): CO-RE migration (zero changes on eBPF side; this adaptation is entirely in userspace)