# ADR-003: Fall Back Probe Mechanism from kprobe to tracepoint

## Status
Accepted (v0.1.1) · Superseded by [ADR-033](033-libbpf-core.md) (v0.4.1, CO-RE migration)

## Context
During real privileged container testing, `docker exec ... mount -t proc proc` events could not be captured, whereas `runc`'s mount events worked normally. Suspected that `mount` used a new syscall path under kernel 6.8.

## Verification
Tested separately using a kprobe counter:
- kprobe triggered (0 → 22)
- However, all parameters read via `PT_REGS_PARM` were empty

## Alternatives
- **Option A**: Switch to kprobe `__x64_sys_mount` + `PT_REGS_PARM` (pattern from study note 17-daemonset)
- **Option B**: Fall back to tracepoint (already verified for mount escape detection in v0.1.1)

## Decision
Chose Option B. Observed in testing that `PT_REGS_PARM` fails under the kernel 6.8 syscall wrapper; the kprobe approach was deprecated and recorded in CHANGELOG.

## Consequences
- ✅ Compatibility: tracepoints work reliably on kernel 5.15+, with parameter structures defined by the kernel
- ❌ Flexibility: tracepoint parameters are fixed and cannot hook arbitrary kernel functions like kprobe
- 📝 Lesson: Kernel version differences are first-hand experience; reference code may not fit the current kernel. After migrating to CO-RE in v0.4.1, tracepoints were still retained (see ADR-033), and the kprobe route was permanently abandoned

## Related
- [ADR-033](033-libbpf-core.md): CO-RE migration, superseding the BCC implementation carrier of this decision
- ADR-001 (Dual-repo strategy, reserved): Separation of study notes and product repo; this decision originated from study note experiments