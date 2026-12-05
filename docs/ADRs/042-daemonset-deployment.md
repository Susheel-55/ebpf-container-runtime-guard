# ADR-042: Containerized DaemonSet Deployment — `in_cluster` + Degradation

## Status
Accepted (v0.5.3)

## Context
The final piece of the K8s adaptation trio—containerizing guard as a DaemonSet on k3s. Differences between container and host environments: no `docker.sock`, no `iptables` (netns isolation), and no `k3s.yaml` (kubeconfig).

## Verification
- DaemonSet pod `Running`; `in_cluster` active (`K8sBackend k8s_mode=True`)
- **Containerized E2E**: `esc-deploy` pod mounts procfs → `procfs_mount_escape` → `FROZEN` + `cannot exec in a paused container` (true freeze, identical to host) → unfreeze recovers
- Degradation active: `[NetBlock] (no-op) no iptables in container`
- Finding: `/bin/sh` processes spawned by `kubectl exec` inside a container run in a different cgroup scope than the main container (continuation of freezing by main container ID)

## Alternatives
- **`in_cluster`**: `serviceaccount` first + `kubeconfig` fallback (unified in `kube_utils.py`) vs. `in_cluster` only (breaks host debugging) → former
- **`iptables`**: `COPY iptables` into container + `nsenter` into host netns vs. degrade to annotation-only/no-op → **degrade** (fragile `COPY` chain + complex netns semantics, aligned with ADR-041 degradation path)
- **Logs**: `/app/logs` `hostPath` persistence vs. `emptyDir` vs. `subPath` file mount → **directory mount** (`subPath` file mount has the "file becomes directory" pitfall)

## Decision
Adopted: `in_cluster` kubeconfig (unified in `kube_utils.py`); `iptables` degradation (`isolate` → annotation-only, `netblock` → no-op, C2 blocking handled by deployer); logs `/app/logs` → `hostPath /var/lib/ebpf-guard`; Docker responder initialization deferred until after runtime detection (otherwise missing `docker.sock` inside container triggers `sys.exit`).

## Consequences
- ✅ Guard fully containerized and deployed to k3s (detect → respond loop works inside container)
- ✅ Dual-track intact (host `kubeconfig` fallback still works for debugging); logs visible on host (thesis demo)
- ❌ Containerized `isolate` degraded (actual `iptables` blocking deferred to deployer / future v0.5.4)
- ❌ k3s deployment workflow depends on `docker build --network host` + `ctr import` (network-restricted environment)
- 📝 Secret hygiene reiterated: `configmap` previously contained an AI key by mistake and was removed (use Secret or omit)

## Related
- [ADR-040](040-k8s-runtime-backend.md): Dual-track `RuntimeBackend` (detection foundation for containerization)
- [ADR-041](041-k8s-responder.md): Action mapping and degradation path (basis for `isolate` degradation)
- [ADR-039](039-single-instance-lock.md): Mutually exclusive deployment modes (DaemonSet is the cluster mode)