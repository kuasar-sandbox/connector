// SPDX-License-Identifier: GPL-2.0-only
#include <linux/bpf.h>
#include <linux/pkt_cls.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

struct relay_config {
    __u32 main, host, tap, pool;
    __u8 l2[12];
    __be32 next_hop, gateway_ip;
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

static __always_inline __u32 held(struct __sk_buff *skb, __u32 addr, __u16 port)
{
    struct bpf_sock_tuple t = {};
    t.ipv4.daddr = addr;
    t.ipv4.dport = port;
    struct bpf_sock *sk = bpf_sk_lookup_udp(skb, &t, sizeof(t.ipv4),
                                             BPF_F_CURRENT_NETNS, 0);
    if (!sk)
        return 0;
    __u32 *value = bpf_sk_storage_get(&leases, sk, 0, 0);
    __u32 ok = value ? *value : 0;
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

// Echo IDs and delegated protocols share the lifetime of a live Pool
// reservation. There is one address per Pool relay.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536 + 256);
    __type(key, __u32);
    __type(value, __u32);
} delegated SEC(".maps");

struct fragment_id {
    __u32 src, dst;
    __u16 id;
    __u8 protocol, pad;
};
struct owner {
    __u64 until;
    __u32 lease;
    __be16 port;
};
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 8192);
    __type(key, struct fragment_id);
    __type(value, struct owner);
} outgoing SEC(".maps");

static __always_inline __u32 claimed(struct __sk_buff *skb, __u32 addr,
                                   __u8 proto, __be16 port, __be16 anchor)
{
    if (proto == 17)
        return held(skb, addr, port);
    if (proto == 6) {
        struct bpf_sock_tuple tuple = {};
        tuple.ipv4.daddr = addr;
        tuple.ipv4.dport = port;
        struct bpf_sock *sk = bpf_sk_lookup_tcp(skb, &tuple, sizeof(tuple.ipv4),
                                                  BPF_F_CURRENT_NETNS, 0);
        if (!sk)
            return 0;
        __u32 *value = bpf_sk_storage_get(&leases, sk, 0, 0);
        __u32 ok = value ? *value : 0;
        bpf_sk_release(sk);
        return ok;
    }
    __u32 key = ((__u32)proto << 16) | bpf_ntohs(port);
    __u32 *value = bpf_map_lookup_elem(&delegated, &key);
    __u32 lease = value ? *value : 0;
    return lease && held(skb, addr, anchor) ? lease : 0;
}

static __always_inline int return_path(struct __sk_buff *skb, struct ipv4 *ip,
                                        __be16 anchor)
{
    __u32 off = 14 + 4 * (ip->ver & 15);
    __be16 port = 0;
    __u8 proto = ip->protocol;
    if (proto == 17 || proto == 6) {
        if (bpf_skb_load_bytes(skb, off + 2, &port, 2))
            return 0;
    } else if (proto == 1) {
        __u8 type;
        if (bpf_skb_load_bytes(skb, off, &type, 1))
            return 0;
        if (type == 0) {
            if (bpf_skb_load_bytes(skb, off + 4, &port, 2))
                return 0;
        } else if (type == 3 || type == 11 || type == 12) {
            struct ipv4 inner;
            off += 8;
            if (bpf_skb_load_bytes(skb, off, &inner, sizeof(inner)) ||
                inner.ver < 0x45 || inner.ver > 0x4f || inner.src != ip->dst ||
                (inner.fragment & bpf_htons(0x1fff)))
                return 0;
            off += 4 * (inner.ver & 15);
            proto = inner.protocol;
            if (proto == 1) {
                if (bpf_skb_load_bytes(skb, off, &type, 1) || type != 8)
                    return 0;
                off += 4;
            }
            if ((proto == 1 || proto == 17 || proto == 6) &&
                bpf_skb_load_bytes(skb, off, &port, 2))
                return 0;
        } else {
            return 0;
        }
    }
    return claimed(skb, ip->dst, proto, port, anchor);
}

// VPP can return fragmentation-needed to the external sender. Validate
// the pre-NAT quote in the opposite direction to a received ICMP error.
static __always_inline int feedback(struct __sk_buff *skb, struct ipv4 *ip,
                                    __be16 anchor, __u32 off)
{
    __u8 code;
    struct ipv4 inner;
    if ((ip->fragment & bpf_htons(0x3fff)) ||
        bpf_skb_load_bytes(skb, off + 1, &code, 1) || code != 4)
        return 0;
    off += 8;
    if (bpf_skb_load_bytes(skb, off, &inner, sizeof(inner)) ||
        inner.ver < 0x45 || inner.ver > 0x4f ||
        inner.src != ip->dst || inner.dst != ip->src ||
        (inner.fragment & bpf_htons(0x3fff)) != 0 ||
        !(inner.fragment & bpf_htons(0x4000)))
        return 0;
    __u32 h = 4 * (inner.ver & 15);
    off += h;
    if (off + 8 > skb->len || off + 8 > 14 + bpf_ntohs(ip->len) ||
        h + 8 > bpf_ntohs(inner.len))
        return 0;
    __be16 port = 0;
    if (inner.protocol == 1) {
        __be16 type_code;
        if (bpf_skb_load_bytes(skb, off, &type_code, 2) || type_code != 0 ||
            bpf_skb_load_bytes(skb, off + 4, &port, 2))
            return 0;
    } else if (inner.protocol == 6 || inner.protocol == 17) {
        if (bpf_skb_load_bytes(skb, off + 2, &port, 2))
            return 0;
    }
    return claimed(skb, ip->src, inner.protocol, port, anchor);
}

static __always_inline int send_path(struct __sk_buff *skb, struct ipv4 *ip,
                                     __be16 anchor, __u32 off)
{
    __be16 port = 0;
    if (!config.pool)
        return ip->protocol == 17 && !(ip->fragment & bpf_htons(0x3fff)) &&
               !bpf_skb_load_bytes(skb, off + 2, &port, 2) &&
               held(skb, ip->src, port);

    struct fragment_id key = {ip->src, ip->dst, ip->id, ip->protocol, 0};
    if (ip->fragment & bpf_htons(0x1fff)) {
        struct owner *first = bpf_map_lookup_elem(&outgoing, &key);
        if (!first || bpf_ktime_get_ns() >= first->until)
            return 0;
        struct owner saved = *first;
        return saved.lease && saved.lease == claimed(skb, ip->src, ip->protocol,
                                                      saved.port, anchor);
    }
    if (ip->protocol == 1) {
        __u8 type;
        if (bpf_skb_load_bytes(skb, off, &type, 1))
            return 0;
        if (type == 3)
            return feedback(skb, ip, anchor, off);
        if (type != 8)
            return 0;
        off += 4;
    }
    if ((ip->protocol == 6 || ip->protocol == 17 || ip->protocol == 1) &&
        bpf_skb_load_bytes(skb, off, &port, 2))
        return 0;
    __u32 lease = claimed(skb, ip->src, ip->protocol, port, anchor);
    if (!lease)
        return 0;
    if (ip->fragment & bpf_htons(0x2000)) {
        struct owner first = {bpf_ktime_get_ns() + 2000000000ULL, lease, port};
        if (bpf_map_update_elem(&outgoing, &key, &first, BPF_ANY))
            return 0;
    }
    return 1;
}

// A gateway relay has exactly one local IPv4 address. While a fragment
// traverses its private TAP use that redundant field as a generation stamp.
// This keeps the original Ethernet header and works even at full MTU.
// The original IP checksum is checked in userspace after restoring daddr.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} fragment_epoch SEC(".maps");

static __always_inline int stamp_fragment(struct __sk_buff *skb, int returning)
{
    if (!config.gateway_ip)
        return 0;
    const __u32 key = 0, offset = 14 + __builtin_offsetof(struct ipv4, dst);
    __u32 *epoch = bpf_map_lookup_elem(&fragment_epoch, &key);
    if (!epoch)
        return -1;
    __u32 stamp = *epoch;
    if (returning) {
        __u32 received;
        if (bpf_skb_load_bytes(skb, offset, &received, sizeof(received)) ||
            received != stamp)
            return -1;
        stamp = config.gateway_ip;
    }
    return bpf_skb_store_bytes(skb, offset, &stamp, sizeof(stamp), 0);
}

static __always_inline int receive(struct __sk_buff *skb, int peer)
{
    struct ipv4 ip;
    if (skb->ifindex != config.main ||
        bpf_skb_load_bytes(skb, 14, &ip, sizeof(ip)) ||
        ip.ver < 0x45 || ip.ver > 0x4f || (!config.pool && ip.protocol != 17))
        return TC_ACT_UNSPEC;
    __u16 *anchor = bpf_map_lookup_elem(&local_ips, &ip.dst);
    if (!anchor)
        return TC_ACT_UNSPEC;
    if (ip.fragment & bpf_htons(0x3fff)) {
        if (!held(skb, ip.dst, *anchor))
            return TC_ACT_UNSPEC;
        if (stamp_fragment(skb, 0))
            return TC_ACT_SHOT;
        return bpf_redirect(config.tap, 0);
    }
    if (!return_path(skb, &ip, *anchor))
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
    if (stamp_fragment(skb, 1))
        return TC_ACT_SHOT;
    return bpf_redirect(config.main, BPF_F_INGRESS);
}

// A relay has one private ingress and a fixed public address. Keep
// only failed destinations, never packet data. The controller rechecks
// each entry against the live FIB before applying any smaller budget.
struct mtu_path {
    __be32 src, dst;
    __u8 tos, protocol;
    __u16 pad;
};
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 16);
    __type(key, struct mtu_path);
    __type(value, __u32);
} mtu_paths SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} publishing SEC(".maps");

struct relay_drops {
    __u64 reload, mtu;
};
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct relay_drops);
} egress_drops SEC(".maps");

static __always_inline void count_drop(struct ipv4 *ip, int mtu)
{
    if (!config.gateway_ip || ip->src != config.gateway_ip)
        return;
    __u32 key = 0;
    if (mtu) {
        struct mtu_path path = {ip->src, ip->dst, ip->tos, ip->protocol, 0};
        __u32 seen = bpf_ntohs(ip->len);
        bpf_map_update_elem(&mtu_paths, &path, &seen, BPF_ANY);
    } else {
        __u32 *active = bpf_map_lookup_elem(&publishing, &key);
        if (!active || !*active)
            return;
    }
    struct relay_drops *drops = bpf_map_lookup_elem(&egress_drops, &key);
    if (drops) {
        if (mtu)
            __sync_fetch_and_add(&drops->mtu, 1);
        else
            __sync_fetch_and_add(&drops->reload, 1);
    }
}

// Run only through BPF_PROG_TEST_RUN, never attached. The XDP variant
// checks tot_len against the forwarding route MTU even on Linux 5.10,
// where the TC helper only checks the size of the test skb.
SEC("xdp")
int transit_route(struct xdp_md *ctx)
{
    struct route_query {
        __u32 index, src, dst;
        __u16 required;
        __u8 family, protocol, tos, pad[3];
    } *query = (void *)(long)ctx->data;
    if ((void *)(query + 1) > (void *)(long)ctx->data_end)
        return 0;
    struct bpf_fib_lookup fib = {
        .family = 2, .ifindex = query->index,
        .l4_protocol = query->protocol, .tos = query->tos,
        .ipv4_src = query->src, .ipv4_dst = query->dst,
        .tot_len = query->required,
    };
    int result = bpf_fib_lookup(ctx, &fib, sizeof(fib), 0);
    if (result == BPF_FIB_LKUP_RET_FRAG_NEEDED) {
        query->required = fib.mtu_result;
        return 2;
    }
    if ((result != BPF_FIB_LKUP_RET_SUCCESS && result != BPF_FIB_LKUP_RET_NO_NEIGH) ||
        (fib.family != 2 && fib.family != 10))
        return 0;
    query->index = fib.ifindex;
    query->family = fib.family;
    query->dst = fib.ipv4_dst;
    return 1;
}

// Require current ownership on the private send path too.
SEC("classifier")
int to_main(struct __sk_buff *skb)
{
    struct ipv4 ip;
    if (skb->ifindex != config.host ||
        bpf_skb_load_bytes(skb, 14, &ip, sizeof(ip)) ||
        ip.ver < 0x45 || ip.ver > 0x4f || ip.src == ip.dst)
        return TC_ACT_SHOT;
    __u16 *anchor = bpf_map_lookup_elem(&local_ips, &ip.src);
    __u32 len = 14 + 4 * (ip.ver & 15);
    if (!anchor || !send_path(skb, &ip, *anchor, len)) {
        count_drop(&ip, 0);
        return TC_ACT_SHOT;
    }
    if (bpf_skb_pull_data(skb, len))
        return TC_ACT_SHOT;
    void *data = (void *)(long)skb->data, *end = (void *)(long)skb->data_end;
    if (data + len > end)
        return TC_ACT_SHOT;
    // Reject local, wrong-interface and over-MTU routes. A missing
    // neighbour is allowed: redirect_neigh will initiate resolution.
    struct bpf_fib_lookup fib = {
        .family = 2, .ifindex = config.host, .l4_protocol = ip.protocol,
        .ipv4_src = ip.src, .ipv4_dst = ip.dst, .tos = ip.tos,
        // A Geneve skb may represent many segments. Ask the kernel for
        // skb-aware forwarding checks instead of treating the full GSO
        // buffer as one IPv4 datagram. Keep explicit route MTU checks
        // for individual packets, including all VPP Pool traffic.
        .tot_len = !config.pool && skb->gso_size ? 0 : bpf_ntohs(ip.len),
    };
    int result = bpf_fib_lookup(skb, &fib, sizeof(fib), 0);
    if (result == BPF_FIB_LKUP_RET_FRAG_NEEDED) {
        count_drop(&ip, 1);
        return TC_ACT_SHOT;
    }
    if ((result != BPF_FIB_LKUP_RET_SUCCESS && result != BPF_FIB_LKUP_RET_NO_NEIGH) ||
        fib.ifindex != config.main)
        return TC_ACT_SHOT;
    skb->mark = 0;
    // Keep the neighbour chosen by this exact forwarding lookup.
    // Passing NULL would repeat the lookup as locally generated traffic.
    struct bpf_redir_neigh nh = {.nh_family = fib.family};
    if (fib.family == 2) {
        if (config.next_hop && fib.ipv4_dst != config.next_hop)
            return TC_ACT_SHOT;
        nh.ipv4_nh = fib.ipv4_dst;
    } else if (fib.family == 10 && !config.next_hop) {
        __builtin_memcpy(nh.ipv6_nh, fib.ipv6_dst, sizeof(nh.ipv6_nh));
    } else {
        return TC_ACT_SHOT;
    }
    return bpf_redirect_neigh(config.main, &nh, sizeof(nh), 0);
}
char _license[] SEC("license") = "GPL";
