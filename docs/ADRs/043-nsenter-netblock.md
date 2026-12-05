# ADR-043: Network Blocking Completion — `nsenter` Host `iptables` + Network Mode Adapter Blueprint

## Status
Accepted (v0.5.4)

## Context
In v0.5.3, containerized guard's `isolate` degraded to annotation-only (no `iptables` in container + netns isolation). The user asked, "Is there really no way to control network traffic?"—in fact there is a solution, and real blocking needed to be completed.

## Verification
- **Running host `iptables` binary inside container failed**: glibc incompatibility (host 2.38 vs. container Python image)—mounting host `/usr/sbin` or `/lib` overwrites container `libc` (Python fails to start) or causes dynamic linking failures
- **`nsenter -t 1 -m -n` verified**: enters host mount+netns to run host `iptables`; container can see host `FORWARD` chain (`KUBE-ROUTER` rules visible)
- **Isolation truly effective**: `ISOLATED (iptables DROP 10.42.x)` rules are actually inserted into the host `FORWARD` chain
- k3s `flannel` has no `NetworkPolicy` controller; switching to `kube-router` requires restarting the cluster (touches production, deferred to future)

## Alternatives
- **A (Selected)**: `hostNetwork: true` + `nsenter -t 1 -m -n iptables` — container shares host netns and executes host `iptables` in the host environment
- C: Mount host `iptables` binary into container — fails due to glibc incompatibility
- B: `NetworkPolicy` (`kube-router`) — declarative and idiomatic, but requires cluster restart and takes over `iptables` (clearing guard rules); deferred to future

## Decision
Adopted A: DaemonSet `hostNetwork: true`; `k8s_responder` and `netblocker` both use `nsenter -t 1 -m -n iptables` (uses `nsenter` when `serviceaccount` is detected inside container, direct `iptables` on host). **B retained as blueprint** (`src/core/netpol_detect.py` design): detect CNI → `flannel` uses `iptables` / `kube-router`/`calico` uses `NetworkPolicy`, switching via an `IsolationBackend` interface in the future.

## Consequences
- ✅ Containerized guard's `isolate` genuinely cuts network traffic (`iptables DROP` inserted into host chain)
- ✅ Blueprint design: autonomous network mode discovery and adaptive isolation implementation (thesis defense highlight)
- ❌ `hostNetwork` exposes host network to guard (acceptable for a privileged monitoring tool)
- ❌ Future `kube-router` takeover will clear guard rules (degradation path retained)
- 📝 Containerizing host binaries = glibc compatibility trap; `nsenter -m` avoids it by using the host environment

## Related
- [ADR-041](041-k8s-responder.md): `isolate` action (this decision completes its containerized implementation)
- [ADR-042](042-daemonset-deployment.md): Containerized deployment (context for `isolate` degradation)
- [ADR-024](024-xdp-ingress-limit.md): XDP semantic limitation (reason for using `iptables` under K8s)