# ADR-033: BCC → libbpf CO-RE Migration

## Status
Accepted (v0.4.1)

## Context
When planning new probes (cgroup write detection, `capset`), extending BCC hit roadblocks:
- **Bounded loop compilation bug**: BCC embeds C source for in-kernel compilation (`bpf2c`); any bounded loop inside a tracepoint (`for (int i=0; i<256; i++)`) fails to load (reporting `"too large (455 insns), at most 4096"`), which is a BCC `bpf2c`-specific bug rather than a verifier limit
- **512B stack limit**: after `struct event` grew to ~420B, the `openat` probe blew the stack, forcing a per-CPU array buffer hack
- **Parameters were BCC-synthesized fake names** (`args->type`, etc.), not real kernel structs

## Verification
- Verified local environment: kernel 6.8 BTF ✓, libbpf 1.8.0 (compiled from source to `/usr/lib64`) ✓, bpftool v7.4.0 ✓, clang 14 `-target bpf` compilation passed
- Migration success criteria: **all 6 E2E escape scenarios pass + dual-backend field parity** (`tests/parity/`: same trigger fed to both BCC and CO-RE, field-by-field JSON diff, all 85 events identical)
- During XDP migration, discovered that libbpf 1.8's `bpf_xdp_attach` only supports native mode (no `flags` parameter), which inevitably fails on `docker0` bridge NICs → switched to `bpftool` generic mode (`subprocess`)

## Alternatives
- **Option A**: libbpf CO-RE — clang-precompiled `.bpf.o` + `vmlinux.h` + kernel BTF, compile once run anywhere
- **Option B**: Aya (Rust) — modern eBPF framework, but the project's core is Python (rule engine / panel / AI analysis), which would require rewriting userspace in Rust + cross-language integration, far more work than ctypes

## Decision
Chose Option A, with a **custom Python ctypes wrapper around `libbpf.so.1`** (19 APIs, zero new dependencies). Supporting decisions:
- **Migration order: CO-RE first, K8s second** — K8s DaemonSet deployment almost certainly requires CO-RE (cluster nodes cannot be expected to have BCC + `linux-headers` preinstalled); doing K8s first = building a deployment destined to be rewritten
- **Probe mapping**: `TRACEPOINT_PROBE` → `SEC("tracepoint/syscalls/sys_enter_<name>")`, `ctx` is `struct trace_event_raw_sys_enter *`, arguments read by index from `ctx->args[6]` (`mount`: `dir_name`→`args[1]`, `type`→`args[2]`; `openat`: `filename`→`args[1]`, `flags`→`args[2]`; etc.). **Excluded `raw_tp`** (`sys_enter_*` `raw_tp` args are a `regs` pointer requiring `PT_REGS_PARM`—the fragile route already rejected in ADR-003)
- **Event buffer**: per-CPU array hack → `bpf_ringbuf_reserve/submit` (pointer directly into ringbuf memory, naturally bypassing the 512B stack limit); Ring Buffer 4096B → 1MB
- **`struct event` field order/types preserved byte-for-byte** — relied upon by ctypes parsing, `handle_event` reused with zero changes
- **Pure migration first**: v0.4.1 only ports the existing 6 probes + XDP; new features deferred to v0.4.2 (bounded loops work normally under clang+CO-RE, naturally unlocking extensions)

## Consequences
- ✅ Zero runtime compilation dependencies (precompiled `.bpf.o` + BTF relocation) — K8s DaemonSet prerequisite satisfied
- ✅ BCC `bpf2c` loop bug eliminated; 512B stack limit bypassed; parameter structs are real and inspectable (`vmlinux.h`)
- ❌ Build chain introduced (`bpftool` generates `vmlinux.h` + clang compilation); ~200 lines of ctypes loader layer to maintain
- 📝 Lessons: (1) BCC's tracepoint loop limitation is a real pitfall—evaluate CO-RE directly when extending complex logic; (2) the biggest migration risk is argument index misalignment—parity tests are more sensitive than E2E tests; (3) although the custom ctypes loader is ~200 lines, it has zero dependencies and is fully controllable

## Related
- [ADR-003](003-probe-tracepoint.md): Supersedes its BCC implementation carrier (probes still use tracepoints)
- [ADR-024](024-xdp-ingress-limit.md): XDP program migrated here, attach switched to `bpftool` generic
- [ADR-032](032-rule-engine-conditions.md): Rule layer refactor and probe layer migration completed concurrently (v0.4.0/v0.4.1)