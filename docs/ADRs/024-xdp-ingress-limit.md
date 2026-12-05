# ADR-024: XDP Network Blocking Ingress Limitation and Hybrid Backend

## Status
Accepted (v0.3.9)

## Context
Planned to replace iptables with kernel-level XDP blocking, but verification showed that XDP has no effect on outbound traffic.

## Verification
End-to-end test: outbound `curl` from a container remained `CONNECTED` after XDP blocking—baseline/blocked/unblocked were all `CONNECTED`. After ruling out test issues, confirmed it was a directional limitation.

**Technical conclusion**: **XDP only processes the interface ingress (inbound) direction**. Outbound container traffic (reverse shell / C2) traverses `veth → docker0 egress → routing → eth0 egress`, bypassing `docker0`'s XDP hook. `iptables FORWARD` handles forwarded traffic bidirectionally, so it works.

## Alternatives
- **Option A** (User choice): Hybrid backend — XDP inbound (kernel-level microsecond drop) + iptables outbound (`FORWARD`, primary C2 scenario)
- Option B: Pure XDP — outbound blocking fails, leaving the primary C2 scenario unprotected
- Option C: Pure iptables — loses kernel-level low-latency benefits

## Decision
Adopted the hybrid backend (`CompositeNetBlocker`): `netblock_backend: mixed|iptables|xdp` (default `mixed`).

## Consequences
- ✅ Kernel-level blocking for inbound attacks (microsecond-level), bidirectional iptables coverage for outbound C2/lateral movement
- ❌ Dual-backend configuration complexity; after migrating to CO-RE in v0.4.1, XDP attaches via `bpftool` generic mode (bridge NICs do not support native XDP)
- 📝 Technical narrative: "Inbound XDP kernel-level blocking, outbound bidirectional iptables coverage"—truthfully presenting the division of labor between the two mechanisms, as this is a hardware/kernel-level constraint rather than a bug

## Related
- [ADR-014](014-graded-automation.md): Blocking is part of reversible automated actions
- [ADR-033](033-libbpf-core.md): XDP program migrated with CO-RE, changing the attach method