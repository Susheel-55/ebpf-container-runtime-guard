// xdp-block.bpf.c — Network traffic blocking XDP program (v0.4.1, libbpf CO-RE)
//
// Inspects each packet at NIC ingress; if it matches the blocklist (ip / ip:port),
// returns XDP_DROP to drop the packet at the driver layer (microsecond latency),
// leaving legitimate business traffic unaffected.
//
// Migrated from BCC (v0.3.9): BPF_HASH -> SEC(".maps"), map lookup via
// bpf_map_lookup_elem. vmlinux.h has no #define macros, so required constants are defined manually.
// Build: make build
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

// vmlinux.h has no macros (BTF only has types); define manually
#define ETH_P_IP 0x0800
#define IPPROTO_TCP 6
#define IPPROTO_UDP 17

// Blocklist: whole-IP blocking (all ports)
struct key_ip {
    u32 ip;    // Network byte order (matches iphdr->daddr)
};

// Blocklist: IP:port blocking
struct key_ip_port {
    u32 ip;
    u16 port;  // Network byte order (matches tcp->dest)
    u16 __pad;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, struct key_ip);
    __type(value, u32);
} block_ip_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __type(key, struct key_ip_port);
    __type(value, u32);
} block_port_map SEC(".maps");

SEC("xdp")
int xdp_block(struct xdp_md *ctx)
{
    void *data     = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    // 1. Ethernet header
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return XDP_PASS;

    // 2. IPv4 only
    if (eth->h_proto != ETH_P_IP)
        return XDP_PASS;

    // 3. IP header
    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end)
        return XDP_PASS;

    // 4a. Whole-IP blocking (all ports)
    struct key_ip kip = {};
    kip.ip = ip->daddr;
    u32 *blocked = bpf_map_lookup_elem(&block_ip_map, &kip);
    if (blocked && *blocked == 1)
        return XDP_DROP;

    // 4b. TCP/UDP only
    u16 dport = 0;
    if (ip->protocol == IPPROTO_TCP) {
        struct tcphdr *tcp = (void *)(ip + 1);
        if ((void *)(tcp + 1) > data_end)
            return XDP_PASS;
        dport = tcp->dest;
    } else if (ip->protocol == IPPROTO_UDP) {
        struct udphdr *udp = (void *)(ip + 1);
        if ((void *)(udp + 1) > data_end)
            return XDP_PASS;
        dport = udp->dest;
    } else {
        return XDP_PASS;
    }

    // 5. Lookup ip:port blocklist
    struct key_ip_port kp = {};
    kp.ip = ip->daddr;
    kp.port = dport;
    blocked = bpf_map_lookup_elem(&block_port_map, &kp);
    if (blocked && *blocked == 1)
        return XDP_DROP;

    return XDP_PASS;
}

char LICENSE[] SEC("license") = "GPL";
