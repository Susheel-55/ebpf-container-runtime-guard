# ADR-041: K8s Responder — Action Mapping and Graceful Degradation

## Status
Accepted (v0.5.2)

## Context
In v0.5.1, K8s mode lacked the detect → respond loop (responses were no-op). K8s has no direct equivalents for Docker's `pause` or `disconnect`, so action mappings had to be designed while keeping the ADR-040 promise (zero changes to the 6 Docker E2E scenarios).

## Verification
- **`cgroup.freeze` write verified** (kernel v2 freezer is writable, same mechanism as `docker pause`)
- **`esc-test2` pod reading `/etc/shadow`** → `sensitive_file_access` → `isolate_network` → **`iptables FORWARD DROP 10.42.0.41` + `annotation guard/isolated` took effect**
- **Cold-start identity window discovered**: events from brand-new pods used short IDs → responder could not resolve `ns/pod` → added backend fallback in `_short_to_display`
- **Docker mount scenario regression passed** (dual-track intact)

## Alternatives
- **`pause` equivalent**: `cgroup.freeze` (same mechanism as `docker pause`, reversible) vs. `SIGSTOP` (requires enumerating PIDs, fragile) vs. `scale 0` (destroys forensic state) → **`cgroup.freeze`**
- **`isolate` equivalent**: `iptables FORWARD DROP Pod IP` (available immediately) vs. `NetworkPolicy deny-all` (requires `kube-router`, not enabled) → **`iptables` first, `NetPolicy` deferred until enabled**
- **Architecture**: Dual-track parallel (`k8s_responder` with same interface) vs. branching in `main.py` (bloats action methods) → **Dual-track**

## Decision
Adopted dual-track parallel design. Action mapping: `pause` → `cgroup.freeze` + annotation; `isolate` → `iptables FORWARD DROP Pod IP` + annotation; `kill_process` → kept as-is (host `os.kill`); `kill_container` → delete pod (for Deployment/RS, scale to 0 first to prevent controller recreation within seconds); `block_image` → log + queue only (admission webhook deferred to v0.5.3). `IRREVERSIBLE_ACTIONS` check retained (ADR-014). **XDP disabled in K8s** (`docker0` does not exist + `-s Pod IP` semantics mismatch) → forced to `iptables`.

## Consequences
- ✅ K8s detect → respond loop complete (`isolate` verified in practice); zero changes to Docker 6 E2E
- ✅ Reversible/irreversible distinction preserved (manual queue)
- ❌ `NetworkPolicy` not yet enabled (`kube-router` requires restart); once `kube-router` is enabled, `iptables` rules may be flushed (degrades to annotation-only + warning)
- ❌ `block_image` only logs in K8s (image blocklisting requires admission webhook, v0.5.3)
- 📝 Insight on K8s lacking `pause`: `cgroup.freeze` is an elegant equivalent using the exact same underlying mechanism as `docker pause` (v2 freezer)

## Related
- [ADR-040](040-k8s-runtime-backend.md): Dual-track `RuntimeBackend` (container discovery foundation for this decision)
- [ADR-014](014-graded-automation.md): Graded automation (automatic reversible / manual irreversible)
- [ADR-024](024-xdp-ingress-limit.md): XDP semantic limitations (reason it is disabled under K8s)