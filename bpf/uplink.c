// SPDX-License-Identifier: GPL-2.0-only
#include <linux/bpf.h>
#include <linux/pkt_cls.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

struct relay_config {
    __u32 main, host, tap;
    __u8 l2[12];
};
const volatile struct relay_config config;

// Socket-local storage makes a lease specific to this relay and the actual
// bound socket. A new socket with the same 4-tuple cannot inherit the lease.
struct {
    __uint(type, BPF_MAP_TYPE_SK_STORAGE);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, int);
    __type(value, __u32);
} leases SEC(".maps");

// A nonzero representative port enables the address for fragment collection.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 256);
    __type(key, __u32);
    __type(value, __u16);
} local_ips SEC(".maps");

static __always_inline int held(struct __sk_buff *skb, __u32 addr, __u16 port)
{
    struct bpf_sock_tuple t = {};
    t.ipv4.daddr = addr;
    t.ipv4.dport = port;
    struct bpf_sock *sk = bpf_sk_lookup_udp(skb, &t, sizeof(t.ipv4),
                                             BPF_F_CURRENT_NETNS, 0);
    if (!sk)
        return 0;
    __u32 *value = bpf_sk_storage_get(&leases, sk, 0, 0);
    int ok = value && *value;
    bpf_sk_release(sk);
    return ok;
}

struct ipv4 {
    __u8 ver, tos;
    __be16 len, id, fragment;
    __u8 ttl, protocol;
    __be16 checksum;
    __be32 src, dst;
};

static __always_inline int receive(struct __sk_buff *skb, int peer)
{
    struct ipv4 ip;
    if (skb->ifindex != config.main ||
        bpf_skb_load_bytes(skb, 14, &ip, sizeof(ip)) ||
        ip.ver < 0x45 || ip.ver > 0x4f || ip.protocol != 17)
        return TC_ACT_UNSPEC;
    __u16 *anchor = bpf_map_lookup_elem(&local_ips, &ip.dst);
    if (!anchor)
        return TC_ACT_UNSPEC;
    if (ip.fragment & bpf_htons(0x3fff)) {
        if (!held(skb, ip.dst, *anchor))
            return TC_ACT_UNSPEC;
        return bpf_redirect(config.tap, 0);
    }
    __be16 dport;
    if (bpf_skb_load_bytes(skb, 16 + 4 * (ip.ver & 15), &dport, 2) ||
        !held(skb, ip.dst, dport))
        return TC_ACT_UNSPEC;

    __u8 eth[12];
    #pragma unroll
    for (int i = 0; i < 12; i++)
        eth[i] = config.l2[i];
    if (bpf_skb_store_bytes(skb, 0, eth, sizeof(eth), 0))
        return TC_ACT_SHOT;
    skb->mark = 0;
    if (peer)
        return bpf_redirect_peer(config.host, 0);
    return bpf_redirect(config.host, 0);
}

SEC("classifier")
int from_main(struct __sk_buff *skb) { return receive(skb, 0); }

SEC("classifier")
int from_main_peer(struct __sk_buff *skb) { return receive(skb, 1); }

// AF_PACKET taps a private VPP receive device before clsact. Prevent
// a second delivery to the host IP stack.
SEC("classifier")
int after_packet(struct __sk_buff *skb) { return TC_ACT_SHOT; }

SEC("classifier")
int reinject(struct __sk_buff *skb)
{
    return bpf_redirect(config.main, BPF_F_INGRESS);
}

// Both Geneve directions use the receiver's locator as UDP destination.
// Never put a packet on the wire after surrendering that locator.
SEC("classifier")
int to_main(struct __sk_buff *skb)
{
    struct ipv4 ip;
    __be16 port;
    if (skb->ifindex != config.host ||
        bpf_skb_load_bytes(skb, 14, &ip, sizeof(ip)) ||
        ip.ver < 0x45 || ip.ver > 0x4f || ip.protocol != 17 || ip.src == ip.dst ||
        (ip.fragment & bpf_htons(0x3fff)) ||
        !bpf_map_lookup_elem(&local_ips, &ip.src))
        return TC_ACT_SHOT;
    __u32 len = 14 + 4 * (ip.ver & 15);
    if (bpf_skb_load_bytes(skb, len + 2, &port, 2) ||
        !held(skb, ip.src, port) || bpf_skb_pull_data(skb, len))
        return TC_ACT_SHOT;
    void *data = (void *)(long)skb->data, *end = (void *)(long)skb->data_end;
    if (data + len > end)
        return TC_ACT_SHOT;
    // Reject local, wrong-interface and over-MTU routes. A missing
    // neighbour is allowed: redirect_neigh will initiate resolution.
    struct bpf_fib_lookup fib = {
        .family = 2, .ifindex = config.host, .l4_protocol = ip.protocol,
        .ipv4_src = ip.src, .ipv4_dst = ip.dst, .tos = ip.tos,
        .tot_len = bpf_ntohs(ip.len),
    };
    int result = bpf_fib_lookup(skb, &fib, sizeof(fib), 0);
    if ((result != BPF_FIB_LKUP_RET_SUCCESS && result != BPF_FIB_LKUP_RET_NO_NEIGH) ||
        fib.ifindex != config.main)
        return TC_ACT_SHOT;
    skb->mark = 0;
    return bpf_redirect_neigh(config.main, 0, 0, 0);
}
char _license[] SEC("license") = "GPL";
