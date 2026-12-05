// escape-detect.bpf.c — Container escape detection eBPF probes (v0.4.2, libbpf CO-RE)
// Probes: mount + ptrace + execve + connect + openat(filtered) + capset
// Kernel 6.8 verified. Migrated from BCC: TRACEPOINT_PROBE -> SEC("tracepoint/..."),
// args read by index from struct trace_event_raw_sys_enter args[6],
// events submitted via bpf_ringbuf_reserve/submit (bypasses 512B stack limit).
// v0.4.2: +capset probe, openat +cgroup release_agent write detection (CVE-2022-0492)
// Build: make build (clang -target bpf + vmlinux.h)
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

// Event type definitions (matches user-space event_type_map)
#define EVENT_MOUNT    1
#define EVENT_PTRACE   2
#define EVENT_OPENAT   3
#define EVENT_EXECVE   4
#define EVENT_CONNECT  5
#define EVENT_CAPSET   6   // v0.4.2: capability set detection

// Generic event struct (field order/types byte-for-byte identical — user-space ctypes parsing depends on this;
// v0.4.2 appends capset/open_flags fields at tail for backward compatibility)
struct event {
    u32 event_type;
    u32 pid;
    u32 uid;
    u64 cgroup_id;
    char comm[16];
    char container_id[64];

    // Shared by mount / openat / execve: file path or command path
    char target_path[256];
    // mount only: filesystem type
    char fstype[32];

    // ptrace only
    u32 target_pid;
    u64 request_raw;

    // connect only
    u32 daddr;
    u16 dport;

    // v0.4.2: capset only — capability sets (effective/permitted from data[0])
    u32 cap_effective;
    u32 cap_permitted;
    // v0.4.2: openat only — open flags (for forensics, rules do not depend on it)
    u32 open_flags;
};

// Container ID struct
struct container_id_t {
    char id[64];
};

// Ring Buffer: 1MB (upgraded in v0.4.1; old BCC 4096B ~= 9 events was too small)
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 20);
} events SEC(".maps");

// PID -> Container ID map (populated periodically by user space)
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __type(key, u32);
    __type(value, struct container_id_t);
} container_map SEC(".maps");

// Helper function to get container ID
static inline void get_container_id(struct event *evt) {
    u32 pid = evt->pid;
    struct container_id_t *cid = bpf_map_lookup_elem(&container_map, &pid);
    if (cid) {
        __builtin_memcpy(evt->container_id, cid->id,
                         sizeof(evt->container_id));
    } else {
        evt->container_id[0] = 'h';
        evt->container_id[1] = 'o';
        evt->container_id[2] = 's';
        evt->container_id[3] = 't';
        evt->container_id[4] = '\0';
    }
}

// ==========================================
// 1. mount probe: filesystem mount detection
//    sys_enter_mount(dir_name=args[1], type=args[2])
// ==========================================
SEC("tracepoint/syscalls/sys_enter_mount")
int tracepoint__syscalls__sys_enter_mount(
    struct trace_event_raw_sys_enter *ctx)
{
    struct event *evt = bpf_ringbuf_reserve(&events, sizeof(*evt), 0);
    if (!evt)
        return 0;
    evt->event_type = EVENT_MOUNT;
    evt->pid = bpf_get_current_pid_tgid() >> 32;
    evt->uid = bpf_get_current_uid_gid();
    evt->cgroup_id = bpf_get_current_cgroup_id();
    bpf_get_current_comm(evt->comm, sizeof(evt->comm));

    bpf_probe_read_user_str(evt->fstype, sizeof(evt->fstype),
                            (void *)ctx->args[2]);
    bpf_probe_read_user_str(evt->target_path, sizeof(evt->target_path),
                            (void *)ctx->args[1]);

    get_container_id(evt);
    bpf_ringbuf_submit(evt, 0);
    return 0;
}

// ==========================================
// 2. ptrace probe: process injection detection
//    sys_enter_ptrace(request=args[0], pid=args[1])
// ==========================================
SEC("tracepoint/syscalls/sys_enter_ptrace")
int tracepoint__syscalls__sys_enter_ptrace(
    struct trace_event_raw_sys_enter *ctx)
{
    struct event *evt = bpf_ringbuf_reserve(&events, sizeof(*evt), 0);
    if (!evt)
        return 0;
    evt->event_type = EVENT_PTRACE;
    evt->pid = bpf_get_current_pid_tgid() >> 32;
    evt->uid = bpf_get_current_uid_gid();
    evt->cgroup_id = bpf_get_current_cgroup_id();
    bpf_get_current_comm(evt->comm, sizeof(evt->comm));

    evt->request_raw = (u64)ctx->args[0];
    evt->target_pid = (u32)ctx->args[1];

    get_container_id(evt);
    bpf_ringbuf_submit(evt, 0);
    return 0;
}

// ==========================================
// 3. execve probe: program execution detection
//    sys_enter_execve(filename=args[0])
// ==========================================
SEC("tracepoint/syscalls/sys_enter_execve")
int tracepoint__syscalls__sys_enter_execve(
    struct trace_event_raw_sys_enter *ctx)
{
    struct event *evt = bpf_ringbuf_reserve(&events, sizeof(*evt), 0);
    if (!evt)
        return 0;
    evt->event_type = EVENT_EXECVE;
    evt->pid = bpf_get_current_pid_tgid() >> 32;
    evt->uid = bpf_get_current_uid_gid();
    evt->cgroup_id = bpf_get_current_cgroup_id();
    bpf_get_current_comm(evt->comm, sizeof(evt->comm));

    bpf_probe_read_user_str(evt->target_path, sizeof(evt->target_path),
                            (void *)ctx->args[0]);

    get_container_id(evt);
    bpf_ringbuf_submit(evt, 0);
    return 0;
}

// ==========================================
// 4. connect probe: network connection detection
//    sys_enter_connect(uservaddr=args[1])
// ==========================================
SEC("tracepoint/syscalls/sys_enter_connect")
int tracepoint__syscalls__sys_enter_connect(
    struct trace_event_raw_sys_enter *ctx)
{
    struct event *evt = bpf_ringbuf_reserve(&events, sizeof(*evt), 0);
    if (!evt)
        return 0;
    evt->event_type = EVENT_CONNECT;
    evt->pid = bpf_get_current_pid_tgid() >> 32;
    evt->uid = bpf_get_current_uid_gid();
    evt->cgroup_id = bpf_get_current_cgroup_id();
    bpf_get_current_comm(evt->comm, sizeof(evt->comm));

    struct sockaddr_in sin = {};
    bpf_probe_read_user(&sin, sizeof(sin), (void *)ctx->args[1]);

    // v0.6.1: only report IPv4 (AF_INET=2) network connections — first exposed in single-host docker mode:
    // guard's own AF_UNIX connect (docker.sock) was misread as sockaddr_in,
    // producing random daddr/dport -> reverse_shell false positive storm.
    // AF_INET6(10) parsing left for v0.6.x (IPv6 was previously also misread as garbage IPv4, so no regression).
    if (sin.sin_family != 2) {   // AF_INET (vmlinux.h lacks this macro; literal + comment)
        bpf_ringbuf_discard(evt, 0);
        return 0;
    }

    evt->daddr = sin.sin_addr.s_addr;
    evt->dport = sin.sin_port;

    get_container_id(evt);
    bpf_ringbuf_submit(evt, 0);
    return 0;
}

// ==========================================
// ==========================================
// 5. capset probe: capability setting detection (v0.4.2)
//    sys_enter_capset(data=args[1]) — data[0]: effective/permitted
//    Report all calls (capset is low-frequency); bit check (CAP_SYS_ADMIN) left to user-space rules
// ==========================================
SEC("tracepoint/syscalls/sys_enter_capset")
int tracepoint__syscalls__sys_enter_capset(
    struct trace_event_raw_sys_enter *ctx)
{
    struct event *evt = bpf_ringbuf_reserve(&events, sizeof(*evt), 0);
    if (!evt)
        return 0;
    evt->event_type = EVENT_CAPSET;
    evt->pid = bpf_get_current_pid_tgid() >> 32;
    evt->uid = bpf_get_current_uid_gid();
    evt->cgroup_id = bpf_get_current_cgroup_id();
    bpf_get_current_comm(evt->comm, sizeof(evt->comm));

    // data[0]: effective (offset 0) / permitted (offset 4) — same layout in v1/v3
    // Must cast to (char*) before +4, otherwise struct pointer arithmetic adds 48 bytes
    bpf_probe_read_user(&evt->cap_effective, sizeof(evt->cap_effective),
                        (void *)ctx->args[1]);
    bpf_probe_read_user(&evt->cap_permitted, sizeof(evt->cap_permitted),
                        (void *)((char *)ctx->args[1] + 4));

    get_container_id(evt);
    bpf_ringbuf_submit(evt, 0);
    return 0;
}

// ==========================================
// 6. openat probe: sensitive file access (kernel-space path filtering)
//    sys_enter_openat(filename=args[1], flags=args[2])
// ==========================================
SEC("tracepoint/syscalls/sys_enter_openat")
int tracepoint__syscalls__sys_enter_openat(
    struct trace_event_raw_sys_enter *ctx)
{
    struct event *evt = bpf_ringbuf_reserve(&events, sizeof(*evt), 0);
    if (!evt)
        return 0;
    evt->event_type = EVENT_OPENAT;
    evt->pid = bpf_get_current_pid_tgid() >> 32;
    evt->uid = bpf_get_current_uid_gid();
    evt->cgroup_id = bpf_get_current_cgroup_id();
    bpf_get_current_comm(evt->comm, sizeof(evt->comm));

    // Return value is read length (including '\0'), used in v0.4.2 for cgroup suffix matching
    int plen = bpf_probe_read_user_str(evt->target_path,
                                       sizeof(evt->target_path),
                                       (void *)ctx->args[1]);
    evt->open_flags = (u32)ctx->args[2];

    // Kernel-space path filter: only report events accessing sensitive paths
    // Significantly reduces Ring Buffer pressure (from ~50K/s to < 10/s)
    char *path = evt->target_path;
    int match = 0;

    // /etc/shadow, /etc/passwd — credential theft
    if (path[0] == '/' && path[1] == 'e' && path[2] == 't' && path[3] == 'c' &&
        path[4] == '/' &&
        (path[5] == 's' || path[5] == 'p')) match = 1;

    // /proc/kcore, /proc/kallsyms — kernel info leak
    // v0.5.5 fix: original condition `path[6] == 'k' || path[6] == 's'` let /proc/self/*,
    // /proc/stat, /proc/swaps, /proc/sys/* all through -> openat event storm filled ring,
    // randomly dropping execve events (privileged_exec trigger chain was dropped). Should only match kcore/kallsyms.
    if (path[0] == '/' && path[1] == 'p' && path[2] == 'r' && path[3] == 'o' &&
        path[4] == 'c' && path[5] == '/' &&
        path[6] == 'k') match = 1;

    // /var/run/docker.sock — Docker socket access
    if (path[0] == '/' && path[1] == 'v' && path[2] == 'a' && path[3] == 'r' &&
        path[4] == '/' && path[5] == 'r' && path[6] == 'u' && path[7] == 'n' &&
        path[8] == '/' && path[9] == 'd') match = 1;

    // /run/docker.sock — Docker socket access (symlink)
    if (path[0] == '/' && path[1] == 'r' && path[2] == 'u' && path[3] == 'n' &&
        path[4] == '/' && path[5] == 'd') match = 1;

    // /proc/self/exe — process's own executable (runc escape probe)
    // v0.5.5: prefix check falsely matched /proc/self/mountinfo (/mem prefix) / /proc/self/cgroup
    // (/cmdline prefix) -> openat storm; match full filename exactly
    if (path[0] == '/' && path[1] == 'p' && path[2] == 'r' && path[3] == 'o' &&
        path[4] == 'c' && path[5] == '/' && path[6] == 's' && path[7] == 'e' &&
        path[8] == 'l' && path[9] == 'f' && path[10] == '/' && path[11] == 'e' &&
        path[12] == 'x' && path[13] == 'e') match = 1;

    // /proc/self/mem — process's own memory (process injection/modification)
    if (path[0] == '/' && path[1] == 'p' && path[2] == 'r' && path[3] == 'o' &&
        path[4] == 'c' && path[5] == '/' && path[6] == 's' && path[7] == 'e' &&
        path[8] == 'l' && path[9] == 'f' && path[10] == '/' && path[11] == 'm' &&
        path[12] == 'e' && path[13] == 'm') match = 1;

    // /proc/self/cmdline — process command line (reconnaissance/probing)
    if (path[0] == '/' && path[1] == 'p' && path[2] == 'r' && path[3] == 'o' &&
        path[4] == 'c' && path[5] == '/' && path[6] == 's' && path[7] == 'e' &&
        path[8] == 'l' && path[9] == 'f' && path[10] == '/' && path[11] == 'c' &&
        path[12] == 'm' && path[13] == 'd' && path[14] == 'l' &&
        path[15] == 'i' && path[16] == 'n' && path[17] == 'e') match = 1;

    // /host_* — host directory mount points
    if (path[0] == '/' && path[1] == 'h' && path[2] == 'o' && path[3] == 's' &&
        path[4] == 't' && path[5] == '_') match = 1;

    if (match) {
        get_container_id(evt);
        bpf_ringbuf_submit(evt, 0);
        return 0;
    }

    // v0.4.2: cgroup release_agent write detection (CVE-2022-0492 escape chain)
    // Attackers often chdir into the cgroup directory and open via relative path ("release_agent"),
    // so absolute prefix matching misses it. Use returned length for "suffix matching":
    // relative ("release_agent") / absolute (".../release_agent") / v2 prefix
    // ("cgroup.release_agent" ends with "release_agent", automatically covered) all match.
    // Zero loops (unroll exceeds 4096 insns); validate plen range first so verifier propagates bounds
    // (indexing plen-14 would otherwise be rejected as unbounded memory access).
    if (plen <= 0 || plen > 256) {
        bpf_ringbuf_discard(evt, 0);
        return 0;
    }
    // plen in [1,256] (incl. '\0'); "release_agent"(13) suffix start = plen-14,
    // "notify_on_release"(17) = plen-18
    int is_release = 0;
    if (plen >= 14) {
        char *t = evt->target_path + plen - 14;
        is_release = t[0] == 'r' && t[1] == 'e' && t[2] == 'l'
            && t[3] == 'e' && t[4] == 'a' && t[5] == 's' && t[6] == 'e'
            && t[7] == '_' && t[8] == 'a' && t[9] == 'g' && t[10] == 'e'
            && t[11] == 'n' && t[12] == 't';
    }
    int is_notify = 0;
    if (plen >= 18) {
        char *t = evt->target_path + plen - 18;
        is_notify = t[0] == 'n' && t[1] == 'o' && t[2] == 't'
            && t[3] == 'i' && t[4] == 'f' && t[5] == 'y' && t[6] == '_'
            && t[7] == 'o' && t[8] == 'n' && t[9] == '_' && t[10] == 'r'
            && t[11] == 'e' && t[12] == 'l' && t[13] == 'e'
            && t[14] == 'a' && t[15] == 's' && t[16] == 'e';
    }

    // Write flags: O_WRONLY(1) | O_RDWR(2) — matches echo redirect, ignores read-only access
    if ((is_release || is_notify) && (ctx->args[2] & 3)) {
        get_container_id(evt);
        bpf_ringbuf_submit(evt, 0);
    } else {
        bpf_ringbuf_discard(evt, 0);
    }
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
