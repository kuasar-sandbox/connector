[English](vswitch.md) | [简体中文](vswitch_zh.md)

# vSwitch architecture and network contracts

An eBPF/TC virtual switch providing isolated management and external-network paths for up to **4096 configured sandbox ports** on one host. The CLI is `connector-ctl vswitch`; the same binary also provides `connector-ctl tapfd get` for TAP descriptor handoff. The compiled port capacity is not a guarantee that every host/workload sustains 4096 active MicroVMs.

The forwarding path runs in kernel TC ingress programs. One-shot configuration commands can exit while TC references, pinned maps and network devices retain the data plane. `serve` remains a control/health/TAPFD-provider process; it does not relay forwarded packets. Slot selection uses ingress ifindex, floating IP or the configured GENEVE locator, rather than trusting a sandbox-supplied source IP/MAC as port identity. The local program has no direct port-to-port branch, answers ARP itself and rewrites Ethernet source addresses. These properties can be audited in the source; external gateway and management-service policy remain separate boundaries.

In TAP mode, `SCM_RIGHTS` passes the queue descriptor to a VMM such as Cloud Hypervisor or Firecracker. The independent provider/consumer contract is in [tapfd.md](tapfd.md).

CLI, configuration, deployment and troubleshooting are covered by [vSwitch operations](vswitch-operations.md).

## Overview

### Problem

The target is networking for thousands of MicroVMs on one host: in-kernel forwarding without a userspace packet relay, local sandbox isolation, roughly 4K port capacity, and separation of control-process failure from forwarding. A bridge plus netfilter, OVS/OVN, or per-VM veth orchestration can implement other valid designs, but their isolation, broadcast, routing and lifecycle policies must be configured appropriately. This project chooses a smaller dedicated forwarding model; it does not establish a universal per-port rule count or measured performance disadvantage for those alternatives.

Forwarding decisions are concentrated in [bpf/switch_kern.c](../bpf/switch_kern.c), with control operations updating BPF configuration and devices. The eBPF/TC design provides:

- Forwarding in the kernel without a userspace packet relay. This does not guarantee zero memory copies or context switches across the complete guest/VMM/network path.
- TC references retaining programs and bpffs pins retaining maps after a control process exits, as long as the underlying resources remain intact.
- One dedicated forwarding implementation to review, rather than a policy assembled across bridge forwarding tables and multiple firewall chains.
- Kernel-lock-protected per-port counters and bpftool inspection. The current
  ARRAY/generation ABI and old PERCPU_ARRAY recreation requirement are owned by
  [the stats contract](vswitch-operations.md#connector-ctl-vswitch-stats).

### Design principles

1. **Local isolation:** no direct port-to-port forwarding branch; ARP replies and output MAC addresses are controlled by the switch.
2. **Stateless forwarding:** no connection table; decisions use slot configuration and IP/UDP/GENEVE locator arithmetic, with optional static management-service translation.
3. **Independent process lifecycle:** `start`, `attach` and `detach` return while the in-kernel data plane continues.
4. **Concurrent ownership:** mmap and atomic CAS establish per-slot ownership. Ordinary PORT_F_UP-capable Attach/Detach calls use no switch-wide lock. Independent slots proceed concurrently, including while a management command holds its control flock.
5. **Observability:** per-port, per-direction, management/transit packet and byte counters; status uses Kubernetes-style Conditions.
6. **systemd integration:** `Type=notify`, watchdog keepalives and reopening pinned resources after restart.

### Boundaries

- One transit uplink device. Upstream networking owns ECMP or link bonding.
- No data-plane rate limiting/QoS; deployments can use VMM, TC qdisc or appropriate cgroup-BPF mechanisms.
- No connection tracking, stateful NAT table or L7 filtering. Management IP/port rewriting is static and stateless.
- `--mgmt-extract` / `--mgmt-service` are fixed at start; changing them requires switch recreation.
- Extraction CIDRs classify traffic only. Deployment owns management-interface addresses, local routes, service listeners and relevant sysctls.
- `MAX_PORTS=4096` is compiled into BPF and tied to the 12-bit slot-locator layout ([GENEVE tunnels](#geneve-tunnels)).
- Control is local to a host; there is no cross-host state synchronization.

### Deployment shape

```mermaid
flowchart TD
  VM["MicroVMs: TAP or veth ports"] --> TC["Switch netns: shared TC ingress"]
  TC --> MG["Management peer: metadata/service netns or host"]
  TC --> TR["Transit device"]
  TR --> GW["External GENEVE gateway"]
  MG --> TC
  GW --> TR
  TC --> VM
```

This fits a single-host MicroVM platform using Firecracker, Cloud Hypervisor or QEMU/KVM where each VM needs controlled egress and configured port capacity stays within 4096. It is not a distributed SDN control plane, a fine-grained L4+ multi-tenant policy manager or a connection-tracking/L7 security gateway.

## Network architecture

### Topology and device names

```mermaid
flowchart TD
  P["Sandbox netns: sw1-pX"] <--> N
  V["VMM: TAP queue via SCM_RIGHTS"] <--> T
  subgraph SW["Switch netns"]
    N["sw1-nX: veth peer"] --> TC["Shared port TC ingress, block 100"]
    T["sw1-tX: persistent TAP"] --> TC
    A["sw1-dummy: block anchor"] -.-> TC
    TC --> M["sw1-m0: management veth"]
    TC --> U["Transit device"]
  end
  M <--> MG["Management peer: eth0; service 169.254.169.254"]
  U <--> G["GENEVE gateway"]
```

Device names follow `<switch>-{p,n,m,t}<id>`: `sw1-p7` is the sandbox veth peer, `sw1-n7` its switch peer, `sw1-m0` the switch-side management device, and `sw1-t7` a persistent TAP. The addressless `<sw>-dummy` anchors the BPF filter on shared TC block 100, keeping it referenced even before any port device attaches; StartReserved creates it and Stop removes it. Port ingress devices share `ingress_block=100`; `skb->ingress_ifindex` identifies the slot. Management/transit ingress use their corresponding programs.

### Namespace layout

| Namespace | Purpose | Devices |
|---|---|---|
| `netns_switch` | Internal switch networking. | `<sw>-nX`, `<sw>-mX`, `<sw>-tX` in TAP mode, `<sw>-dummy`, transit. |
| `netns_ports` | Initial veth peer location. | `<sw>-pX`, later moved into a sandbox namespace by attach. |
| `netns_mgmt` | Management service networking. | Management peer, such as eth0. Optional: an empty namespace leaves it in the caller/host namespace. |
| Sandbox namespace | A sandbox's veth peer. | `<sw>-pX`, moved from port-netns. TAP mode instead hands a queue descriptor to the VMM. |

### Packet paths

CIDRs from `--mgmt-extract` populate each slot's destination classifiers; they do not assign addresses to the management peer. Connector creates the pair, sets MAC/MTU, brings it up, attaches TC, records extraction matches and installs floating-IP return routes. Deployment supplies interface addresses, local routes, service listeners and sysctls, ensuring the selected destination is local or otherwise reachable in the management namespace. The service template uses MGMT_ADDRS for explicit address assignment ([systemd integration](vswitch-operations.md#systemd-integration)).

**Attachment identity:** each Attach accepts a caller-supplied `generation`. FloatingIP encodes `(generation << 12) | slot_id`; the slot stores the same generation. A stale generation is not a separate error class: it resolves exactly like any FloatingIP that does not identify the current attachment and follows the existing non-match path. `generation_bits=0` accepts generation 0 only and is wire-compatible with `floating_ip_base + slot_id`. A typical `generation_bits=4` provides 16 generations per slot.

**Sandbox → management service**, for example 169.254.169.254:

| Stage | Packet/action |
|---|---|
| Sandbox and port ingress | `src=169.254.1.1, dst=169.254.169.254`; veth path `sw-pX` → `sw-nX` (TAP enters its corresponding port ingress). |
| TC management match | Match `mgmt_cidrs[]`; SNAT source to floating_ip; increment mgmt_tx. |
| Management veth and service | `sw-mX` → management eth0; the service sees the floating source, such as `100.100.96.X`. |

**Management service → sandbox:**

| Stage | Packet/action |
|---|---|
| Management return | `src=169.254.169.254, dst=floating_ip`; eth0 → `sw-mX`. |
| TC management ingress | Decode `generation|slot_id` from `dst-floating_ip_base`, resolve the current attachment, then DNAT destination to inner_ip; set destination MAC to the selected port MAC; increment mgmt_rx. |
| Port delivery | Switch port → sandbox veth peer or TAP queue. |

**Return routes:** replies addressed to floating IP must reach management-side TC for DNAT. Start installs routes for the complete attachment-identity span. The low 12 bits remain the fixed 4096-slot index; `generation_bits` adds caller-supplied high bits. The return prefix is `/20-generation_bits`, using the containing block and metric `100+index`, rather than replacing the namespace's default route:

```text
ip route add <floating_identity_range> dev <mgmt-dev> metric <100+index>
```

If the floating base is not aligned to the derived prefix, the identity window crosses two adjacent blocks and both routes are installed. `generation_bits=0` is the legacy /20 layout; `generation_bits=4` uses /16-sized coverage while the slot count remains 4096. Addresses captured by those routes but outside the configured floating range reach the management device. With no matching slot, `tc_ingress_mx` returns `TC_ACT_OK` without sandbox DNAT/redirect, leaving further processing to the switch namespace stack and its filtering policy. This is not a TC-enforced drop. An empty management namespace means these routes are in the caller/host namespace; they still do not replace its default route.

**Optional management-service translation:** without `--mgmt-service`, extraction changes inner↔floating addressing while retaining the requested service destination IP/port. Deployment must make the VIP reachable and listen appropriately. `--mgmt-service=<VIP>:<vport>:<targetIP>:<targetPort>` adds deterministic stateless TCP/UDP translation:

| Direction | Rewrites and result |
|---|---|
| Outbound | After management classification, SNAT inner→floating source. A forward-map hit DNATs `VIP:vport` to `targetIP:targetPort`. The backend sees the floating source. |
| Inbound | Floating destination identifies the slot and is DNATed to inner_ip. A reverse-map hit SNATs `targetIP:targetPort` to `VIP:vport`, so the sandbox sees the expected service endpoint. |

The static start-time maps are `mgmt_svc_fwd` (`{VIP,vport,proto}` → `{targetIP,targetPort}`) and `mgmt_svc_rev` (the reverse key/value). These are hash lookups without connection tracking. A service-table miss and non-TCP/UDP traffic follow the original management path. VIP must match an extraction route, target IP/port pairs must be globally unique for reverse lookup, and the service mapping is IPv4-only. Deployment owns backend reachability. A loopback target requires route_localnet on the management device; otherwise the kernel can reject it as martian traffic.

**Sandbox → external network:** a non-management destination, such as 8.8.8.8, enters port TC. TC encapsulates it in GENEVE and increments transit_tx. The outer IPv4 source is transit_ip, destination is gateway_ip, and the UDP source is derived from selected inner packet fields ([GENEVE tunnels](#geneve-tunnels)). The configured locator encodes the zero-based slot; opaque options travel only in this outbound direction. Ether-over-GENEVE sets the inner source to the generation alias when fencing is enabled, otherwise the selected port MAC; the inner destination is transit MAC. IP-over-GENEVE has no inner Ethernet header. The transit device sends the packet to the gateway.

**External network → sandbox:** the gateway sends a packet satisfying the configured strict locator contract. Transit TC recovers the slot, verifies allocation, ifindex, outer gateway-source IP and VNI, removes encapsulation, rewrites the destination MAC for the port and increments transit_rx before delivery.

Two invariants govern slot selection and delivery:

- Slot identity comes from ingress ifindex, floating destination arithmetic or the configured locator, not from a sandbox-claimed source IP/MAC.
- Return delivery uses the selected fixed/derived port MAC, matching the device/VMM receive configuration.

## Data plane

### eBPF attachment points

| Device | Attachment | Program | Function |
|---|---|---|---|
| `<sw>-nX` / TAP port | TC ingress, shared block 100. | `tc_ingress_nx` | ARP replies; management extraction/SNAT and optional service DNAT; GENEVE encapsulation; mgmt_tx/transit_tx. |
| `<sw>-mX` | TC ingress. | `tc_ingress_mx` | ARP replies; floating→inner DNAT and optional reverse service SNAT; mgmt_rx and delivery. |
| Transit | TC ingress. | `tc_ingress_transit` | GENEVE decapsulation, source-IP/VNI validation, transit_rx and delivery. |

GENEVE inner traffic can be IPv4 or IPv6; management translation and slot.inner_ip are IPv4.

### Pinned maps (`/sys/fs/bpf/<sw>/`)

| Pin name | Type | Shape | nx | mx | transit | Contents |
|---|---|---|---|---|---|---|
| `slots_v2` | ARRAY + MMAPABLE | 4096 × 108-byte value, 112-byte mmap stride. | R | R | R | Slot configuration; userspace CAS on inner_ip allocates/releases ownership ([Slot allocation and state machine](#slot-allocation-and-state-machine)). |
| `config` | ARRAY | 1 × 40 bytes. | R | R | R | Switch MAC, port count, floating base, GENEVE locator/encapsulation, transit nexthop, port MAC and publication capability (`features`). |
| `metadata` | ARRAY | 1 × 4096 bytes. | — | — | — | JSON SwitchMetadata for userspace only; additive fields do not alter BPF layout. |
| `stats` | ARRAY | 4096 × 80 bytes. | W | W | W | Management/transit receive/transmit packet/byte counters. Attach confirms a reset in `slots.stats_ready`; reset failure is nonfatal for attach but prevents Stats from publishing retained counters. Detach retains stored counters without publishing them as a current attachment. |
| `ifindex_to_slot` | HASH | Ingress-device mapping. | R | — | — | ifindex→slot lookup on outbound port ingress. |
| `geneve_opts` | ARRAY | 4096 × 68 bytes. | R | — | — | Complete serialized opaque options; automatic TLV locator is not stored here. |
| `mgmt_svc_fwd` | HASH | Static service entries. | R | — | — | `{VIP,vport,proto}` → `{targetIP,targetPort}`, TCP and UDP entries per service. |
| `mgmt_svc_rev` | HASH | Static reverse entries. | — | R | — | `{targetIP,targetPort,proto}` → `{VIP,vport}`. |

The kernel map and the JSON `switch_maps` key are still named `slots`; the current pin is `/sys/fs/bpf/<sw>/slots_v2`. A legacy `slots` pin is readable for inspection and management cleanup, not Attach/Detach.

New switches create/pin the service maps even when no service mapping is configured. Slot lookup on inbound traffic uses arithmetic or the fixed locator layout, without a generic inbound slot-index hash or TLV search. Management-service translation still has its separate hash maps.

Stats takes a nonblocking shared lock on the existing pin-directory control flock and verifies the current pinned slots map ID before and after reading counters, so force cleanup that bypasses flock also invalidates the observation. Ordinary Attach/Detach calls do not take this flock. Stats brackets atomic slot-identity reads with locked counter-generation reads and rejects changed or unconfirmed observations; management operations retain their own exclusive lock. A busy control operation, replaced map, unconfirmed reset or failed map read produces an error for the entire requested batch. Shared readers can proceed concurrently. Explicit free/reserved ports return `ErrPortNotAttached`; an omitted port list selects only allocated slots. A confirmed reset makes zero valid; reset failure leaves attach successful and reports `ErrStatsUnavailable` until a later successful attach. No second ownership table is introduced.

The slot remains 108 bytes with a 112-byte mmap stride. Only the winning owner CAS clears `stats_ready`; the slot remains dataplane-down until Attach has attempted the current counter reset and completed all other preparation. The `stats` map is an ARRAY with one 80-byte value per slot, including `bpf_spin_lock` and an internal 64-bit counter generation. TC captures that generation before reading attachment fields, then checks it under the same kernel lock when updating counters. Attach attempts a `BPF_F_LOCK` counter reset and generation advance before publishing `PORT_F_UP`. A successful reset prevents an already-executing old packet from writing retained values into the new instance; a failed reset leaves Stats unavailable but does not prevent ordinary Attach from publishing up. Queries require both up and stats-ready and use `BPF_F_LOCK` for coherent packet/byte pairs. Generation exhaustion or reset failure makes statistics unavailable without changing Attach success.

This map ABI requires recreating switches that use the old PERCPU_ARRAY. Maps are not hot-swapped and there is no compatibility statistics path. Legacy instances remain available for inspection and management cleanup. Attach/Detach reject instances without the publication ABI, and instances without `geneve_opts` cannot provide coherent Stats. Counter generation is not published as sandbox identity, a public field or a lifecycle ledger. Existing forwarding, NAT, GENEVE and device handoff semantics are preserved.

### Data-plane ABI

Go code that directly reads/writes these C structures by byte offset is isolated in `pkg/internal/` ([Internal organization](../CONTRIBUTING.md#internal-organization)). Changing an offset is an ABI change and requires synchronized Go and BPF updates.

```c
struct slot_item {                          // 108 bytes, cache-line layout
    // Cache line 0 (hot path)
    __u32 ifindex;                          // offset  0
    __u32 inner_ip;                         // offset  4 — 0=Free, 0xFFFFFFFF=Reserved, other valid IP=Allocated
    __u32 transit_ifindex;                  // offset  8
    __u32 transit_ip;                       // offset 12
    __u32 transit_gateway_ip;               // offset 16
    __u32 transit_geneve_vni;               // offset 20
    __u8  transit_mac[6];                   // offset 24
    __u8  mode;                             // offset 30 — 0=veth, 1=tap (userspace metadata, not read by BPF)
    __u8  geneve_opts_len;                  // offset 31 — opaque bytes only; 0 skips geneve_opts lookup
    __u32 mgmt_cidr_count;                  // offset 32
    struct mgmt_cidr mgmt_cidrs_0;          // offset 36 (20B) — first inline CIDR (hot path)
    __u32 generation;                       // offset 56 — caller-supplied attachment generation
    __u32 flags;                            // offset 60 — PORT_F_UP dataplane publication
    // Cache line 1 (cold path)
    struct mgmt_cidr mgmt_cidrs_ext[MAX_MGMT_CIDR_EXT]; // offset 64 (40B)
    __u32 stats_ready;                      // offset 104 — userspace confirmed current-attach reset
};   // 108 bytes; 8-byte mmap alignment gives 112 bytes/slot, 448 KiB for 4096 slots

struct switch_config {                      // 40 bytes
    __u8  switch_mac[6];
    __u16 _pad;
    __u32 n_ports;
    __u32 floating_ip_base;
    __u32 geneve_port_base;
    __u8  geneve_encap_eth;
    __u8  _pad3[3];
    __u32 transit_nexthop;
    __u8  port_mac[6];                      // all zero: derive; nonzero: fixed
    __u8  generation_bits;                  // high FloatingIP identity bits; 0 = legacy
    __u8  features;                         // offset 35 — SWITCH_F_PORT_UP publication capability
    __u8  geneve_locator;                   // 0=port,1=vni,2=tlv
    __u8  geneve_tlv_type;                  // exact 8-bit wire type
    __u16 geneve_tlv_class;
};

struct geneve_opts_value {                  // 68 bytes
    __u8  len;                              // opaque wire bytes
    __u8  critical;                         // whether any opaque type has bit 0x80
    __u16 reserved;
    __u8  data[64];                         // option header + opaque data
};

struct slot_stats {                         // 80 bytes, one locked instance per slot
    struct bpf_spin_lock lock;
    __u32 _pad;
    __u64 generation;                       // internal counter instance; not a public identity
    __u64 mgmt_rx_packets, mgmt_rx_bytes;
    __u64 mgmt_tx_packets, mgmt_tx_bytes;
    __u64 transit_rx_packets, transit_rx_bytes;
    __u64 transit_tx_packets, transit_tx_bytes;
};
```

`slot_item.geneve_opts_len` is an opaque-option lookup hint; it excludes the eight-byte automatic TLV locator. Attach/show JSON reports total wire length instead ([`connector-ctl vswitch attach`](vswitch-operations.md#connector-ctl-vswitch-attach)). The slot's mmap stride is 112 bytes, not its C value size of 108.

Program paths check packet bounds and slot validity before use: Ethernet and relevant IP/header bounds, decapsulation extent, allocated inner_ip (neither Free nor Reserved), nonzero ifindex and `slot_id<n_ports`. **The outer transit IPv4 decoder** requires `ihl==5`; this must not be generalized to every management/inner-IP parsing path. Transit return also checks configured gateway source IP and VNI.

A new switch pins `slots_v2` and the mandatory `geneve_opts` map, and advertises `SWITCH_F_PORT_UP`. A missing `geneve_opts` pin on this ABI is an error, not permission to downgrade. `Open` can read an old `slots` pin for status/show and explicit management cleanup; only for that legacy pin may an absent options map (`ENOENT`) be accepted. **Attach and Detach reject old instances without the publication capability, even for empty options and the port locator, before changing state or acquiring a lock.** Retire and recreate those instances through the management boundary before using attachment operations. No map is added to an active old switch and no attached TC program is replaced in place.

## Key mechanisms

### MAC derivation

ARP and derived device MACs share a namespace based on switch_mac, with format `SS:SS:SS:SS:BB:LL`:

- Bytes 0–3 retain `switch_mac[0..3]`.
- Byte 4 is `((switch_mac[4] ^ 0x80) & 0x80) | (id >> 8)`.
- Byte 5 is `id & 0xFF`.

Port IDs are zero-based slot IDs, `0x000..0xFFF`; management IDs are `0x7FF0+mgmt_idx`. The high bit of derived byte 4 is the inverse of switch_mac byte 4's high bit, preventing collision with the switch MAC. The lower four bits encode the high four slot bits, supporting 4096 ports. The formula imposes no additional byte-4 collision constraint, but the input still must be a valid six-byte MAC usable for the deployment's network devices. Go and BPF compute the same formula and must change together.

`--port-mac-addr` selects the port MAC:

| Mode | MAC | Use |
|---|---|---|
| `fixed` (default) | Derive with slot_id=1 and use that MAC for every port. | Snapshot relocation into a different free slot without reconfiguring the guest MAC. |
| `per-port` | Derive from each actual slot ID. | Tests or gateway-side MAC distinction. |
| Explicit MAC | Same user-supplied address on all ports. | Specific compatibility requirements. |

### GENEVE tunnels

Connector runs on the sandbox host; an external GENEVE gateway provides access to external networks. Their contract covers framing, slot location and return validation. Locators encode **zero-based slot_id=0..4095**, not the CLI's one-based `port=slot_id+1`. Opaque option semantics belong to the caller and gateway: Connector does not define tenant/sandbox/policy schemas or interpret their data.

Encapsulation modes; return decoding recognizes geneve proto_type:

| Mode | proto_type | Inner packet | Purpose |
|---|---|---|---|
| **IP-over-GENEVE** (default) | ETH_P_IP / ETH_P_IPV6 | Bare IP. | Saves an inner 14-byte Ethernet header; suitable for switch-to-switch integration. |
| **Ether-over-GENEVE** | ETH_P_TEB (0x6558) | Full Ethernet frame. | Linux GENEVE devices and gateway bridges. |

Locator wire contract:

| Locator | Outbound UDP destination | Outbound VNI | Automatic locator | Configured VNI range | Strict return |
|---|---|---|---|---|---|
| `port` (default) | geneve_port_base + slot_id | Full transit_geneve_vni. | None. | 0..0xffffff | OptLen=0, C=0; recover slot from UDP destination. |
| `vni` | 6081 | `(slot_id << 12) \| transit_geneve_vni`. | High 12 VNI bits. | 0..0x0fff | UDP destination 6081, OptLen=0, C=0; recover high 12 bits and verify low 12 bits. |
| `tlv` | 6081 | Full transit_geneve_vni. | First eight-byte option. | 0..0xffffff | UDP destination 6081; options consist of exactly the one eight-byte locator. |

The VNI locator has a fixed 12/12 split:

| VNI bits | Width | Meaning |
|---|---|---|
| 23..12 | 12 | slot_id |
| 11..0 | 12 | transit_geneve_vni |

`--geneve-tlv-locator=CLASS:TYPE` is an exact wire class/type. For `0102:81`, type is raw byte 0x81, including its critical bit; Connector does not silently set or clear 0x80. The generated option is Class=configured class, Type=configured type, Length=1, Data=be32(slot_id), eight bytes total, always first. New protocols may choose a critical type, but the two peers must agree.

[`connector-ctl vswitch attach`](vswitch-operations.md#connector-ctl-vswitch-attach) contains the complete attach command example. The wire contract follows.

Class, type and data are hex; type is the exact eight-bit wire value. Data length must be a multiple of four bytes, including zero (`0102:02:`). Input order, data byte order and duplicates are preserved. In TLV mode, an opaque option cannot share the locator's class and low seven type bits, even with a different critical bit. The GENEVE base C bit is one if the locator or any opaque option has `type & 0x80 != 0`, otherwise zero.

Total wire options are limited to **64 bytes**, including every four-byte option header, opaque data and the TLV locator's eight bytes. Port/vni modes permit 64 bytes of opaque options; TLV permits 56. Opaque options are outbound Connector→gateway only and are not delivered back to the sandbox. Attach sets them; `SetPortUp` can replace them while the attachment is allocated/down, before activation. An already-up port does not support live option updates.

Return decoding is deliberately strict. Port/vni reject options or C=1. TLV requires exactly one first/only locator with matching class/type, length=1, in-range big-endian slot ID, zero locator-option reserved bits and a base C bit matching the locator type's critical bit. The gateway must **not echo outbound opaque options** on return. After recovering the slot, all modes check allocation, ifindex, gateway source IP and configured VNI.

A tuple-derived hash selects an outer UDP source in **49152–65535** for underlay
ECMP/RSS. IPv4 mixes source/destination addresses and protocol, adding the two
in-bounds port words at the computed L4 offset for TCP/UDP. IPv6 mixes only the
first and last 32-bit words of each address and the immediate next-header value;
it adds ports only for immediate TCP/UDP and does not walk extension headers.
The XOR-combined fields use a Jenkins finalizer, not a full generic five-tuple
hash. This does not guarantee distinct ports or balanced distribution for every
flow set. An omitted locator means port. With no opaque options, default
port-mode framing retains the legacy wire encoding for equivalent inputs.

For outer L2 delivery, bpf_redirect_neigh uses the kernel neighbor subsystem; the BPF program maintains no ARP cache. In Ether-over-GENEVE, the inner destination is transit-mac-addr or broadcast. With `generation_bits=0`, the inner source remains the selected port MAC. With fencing enabled, the source is `02:fe:<big-endian 32-bit attachment generation>`, including generation zero. The [native Egress gateway](egress.md) retains that immutable alias for returns. Transit TC rejects a tagged destination alias whose generation differs from the current slot; untagged legacy returns retain compatibility. Delivery restores the actual port MAC, so the Guest/VMM receive configuration does not change. IP encapsulation has no generation alias; late-packet fencing there remains limited by its existing wire identity.

Packet-capture commands and field inspection belong to [GENEVE packet capture](vswitch-operations.md#geneve-packet-capture).

### Slot allocation and state machine

Separate BPF Lookup and Update syscalls permit a TOCTOU race: two processes can observe a free slot and overwrite each other. The slots array uses BPF_F_MMAPABLE; userspace maps it and uses atomic.CompareAndSwapUint32 on inner_ip for atomic ownership. Ordinary Attach/Detach calls use this ownership CAS without a switch-wide flock; coordination between management commands is separate ([Control-operation concurrency](#control-operation-concurrency)).

| inner_ip | State | Meaning |
|---|---|---|
| 0x00000000 | Free | Available after provisioning. |
| 0xFFFFFFFF | Reserved | Explicit StartReserved/reserve/provision state. |
| Valid real inner IPv4 | Allocated | Attached port. |

```mermaid
stateDiagram-v2
  [*] --> Reserved: StartReserved
  Reserved --> Free: ProvisionPorts
  Free --> Allocated: Attach CAS
  Allocated --> Free: Detach CAS
  Free --> Reserved: reserve
  Allocated --> Reserved: reserve --force
```

| Operation | Transition | CAS |
|---|---|---|
| Attach | Free→Allocated. | CAS(inner_ip, 0, innerIP). |
| Detach | Allocated→Free. | Publish dataplane-down and clear the options hint first, then CAS(inner_ip, currentIP, 0) last. No old-owner writes occur after the release CAS. |
| Reserve | Free→Reserved; force can replace Allocated. | CAS to 0xFFFFFFFF. |
| Provision complete | Reserved→Free. | CAS(inner_ip, 0xFFFFFFFF, 0). |

Failed operations attempt to undo their own claim or device movement, without overwriting a different owner. A CAS claim is not an atomic publication of every data-plane field, and rollback/device operations can themselves fail. Callers must use operation results and inspect/reconcile state after an error ([Known limitations](#known-limitations)).

### Control-operation concurrency

**Ordinary Attach/Detach calls take no switch-wide flock.** They require the publication-aware switch ABI; unsupported old instances are rejected before mutation and must be rebuilt. CAS arbitrates per-slot ownership, and a management LOCK_EX does not gate these fast paths.

| Operation | flock | Ownership boundary |
|---|---|---|
| Start / StartReserved / Stop / ReleasePorts | Exclusive among management operations. | Reserve ports before global cleanup. |
| ProvisionPorts | Exclusive among management operations. | Prepare Reserved ports; publish Free last. |
| Ordinary Attach / Detach | None. | Attach acquires by CAS first; Detach releases by CAS last. |
| Explicit `Detach --from-netns` on a Reserved shared veth | Exclusive management lock. | Return the verified peer and keep the slot Reserved. Only this return may tolerate a missing reverse entry. Provision restores it before reuse. A conflicting entry always blocks the move. |
| Reserve / Reserve --force | Existing exclusive management lock. | CAS to Reserved first, then control-owned cleanup. |
| Pre-capability switches, with or without `geneve_opts` | Attach/Detach rejected without locking or mutation. | Rebuild before attachment operations; reads and management cleanup remain available. |

Management takeover during an in-progress Attach/Detach is intentional. Such calls are not guaranteed uninterrupted success, and an observed takeover is not undone. **Reserved→Free is a management action with strict entry/exit boundaries**, not an arbitrary step interleaved with old requests and immediate reallocation. Handling an old request that survives that entire management reopening/reallocation sequence is outside this contract; no owner-token table or lifecycle shared lock is introduced for it.

Ordinary per-attachment calls are ordered by the caller: wait for Attach to return its port handle before using or detaching that attachment, and wait for Detach to finish before reusing the handle. Detach is not cancellation of a still-running Attach, including when an explicit port was requested. Competing allocation requests still use CAS to select one winner; independent slots remain concurrent. Exceptional administrative takeover follows the separate management boundary above and does not wait for these calls.

Only an Attach CAS winner may initialize per-slot configuration. The previous four-byte padding at offset 60 holds `PORT_F_UP`. The slot remains down through preparation; ordinary Attach publishes up last. Detach completes fallible device work, clears publication and the options hint, then releases Free by CAS, with no writes after release. Rollback releases its own claim without late cleanup writes. Reserve first acquires control ownership by CAS. Provision initializes the Reserved port and clears up before publishing Free.

New switches advertise `SWITCH_F_PORT_UP` and pin the slot map as `slots_v2` (reported under the logical `slots` key). New userspace can open the legacy `slots` pin for inspection and management cleanup, but Attach/Detach reject instances without `SWITCH_F_PORT_UP` and require a managed rebuild; old userspace cannot silently open new publication-aware switches. Management/Stats identity checks support both pin names. Do not hot-swap the data plane or mix unsupported old clients into a new switch.

### Two-phase startup

Startup is split to support Type=notify and early control-plane availability.

**Phase 1, StartReserved:** validate configuration; load BPF objects and pin maps; write config/metadata, with transit auto-address DHCP in this phase; mmap slots and CAS them to Reserved; create the dummy block anchor; create management veth/TC and return routes, and populate service maps; move/configure/bring up transit, including MTU/IP. Programs are retained by TC references. This phase includes network/RTNL work and has no universal 100 ms duration. Status becomes available while slots remain Reserved.

**Phase 2, ProvisionPorts:** for each Reserved slot, create its veth pair or persistent TAP, attach shared port ingress, write device/management/transit fields and CAS Reserved→Free. Free/Allocated slots are skipped; a failed slot stays repairable with `provision --port=X`.

`serve` orders its work as follows:

1. StartReserved, or reopen the compatible existing switch.
2. Start the optional TAPFD listener; listener startup failure prevents normal readiness.
3. Send `sd_notify(READY=1)` and report initial status.
4. Provision ports asynchronously.
5. Run health checks and watchdog keepalives; handle listener/provision failure and termination signals. SIGTERM/SIGINT exits the process without tearing down the switch data plane.

Dependent services can start after READY=1, before every port is provisioned. They must handle temporary unavailability and retry; readiness of the systemd process is not proof that all ports are Free. The `Ready` Condition also excludes Reserved slots from device checks, so inspect capacity or the selected slot as described in [`connector-ctl vswitch status`](vswitch-operations.md#connector-ctl-vswitch-status). A Reserved slot can reject the ownership CAS before the later unprovisioned-device check; callers must handle that allocation failure too.

### Port modes: veth and TAP

Each slot records its kind in slot_item.mode. This is userspace metadata; BPF does not read it. Both kinds enter the same port TC program and select their slot by ifindex. Their control and descriptor lifecycles differ:

| | **veth** (mode=0) | **TAP** (mode=1, CLI default) |
|---|---|---|
| Switch device | `<sw>-nX`. | Persistent `<sw>-tX`, using TUNSETPERSIST. |
| Sandbox side | `<sw>-pX`, moved to sandbox-netns by attach. | No moved netdev; the VMM receives a queue descriptor through SCM_RIGHTS. |
| port-netns | Required for veth provisioning. | Not needed; TAP stays in switch-netns. |
| Attach | Slot claim/control updates plus optional peer movement. | Slot claim/control updates; reject missing provisioned ifindex. |
| Detach | Release claim and return/check peer, unless skipped. | Release claim without moving the TAP. |
| Descriptor access | Not applicable. | open-port or attach --open-port ([`connector-ctl vswitch open-port`](vswitch-operations.md#connector-ctl-vswitch-open-port)). |

For a Reserved slot, `provision --mode=<new>` creates the new-kind device before committing its ifindex, then removes the old-kind device. Names differ, allowing temporary coexistence.

Attach/detach do not create or delete port devices. Provision creates them; normal/forced Stop removes owned devices. The `ForceCleanup` API only unpins maps and can leave devices/filter references. CLI `stop --force-clean` first attempts normal Stop and uses that fallback only for a recognized corrupted-switch error ([stop and recovery](vswitch-operations.md#connector-ctl-vswitch-stop)). `--skip-device` controls permitted movement/checks; it does not turn attachment into a device-provisioning operation.

### TAP descriptor handoff

[tapfd.md](tapfd.md) independently defines the vendor-neutral SCM_RIGHTS, NUL-terminated key=value metadata and TAPFD_SOCKET contract. This section records Connector's provider choices.

**Metadata:** in addition to mandatory `fd=`, send `mac` (selected port MAC, to mirror into the VMM's virtio-net receive configuration), `ip` (real sandbox inner IP), and diagnostic `port` (one-based; a consumer may ignore it). Slot dispatch uses ifindex, not the supplied MAC:

```text
port=1 mac=02:00:00:00:80:01 ip=169.254.1.1 fd=1\0
```

If requested through TAPFD_WANT_NETNS, append the switch namespace descriptor after the TAP queue and set netns_fd=1, allowing a capable consumer to setns and operate on the device ([requesting a netns descriptor](tapfd.md#requesting-a-netns-descriptor-tapfd_want_netns)).

**Provider helper:** resolve TAPFD_SOCKET as fd=N or a path, enter switch-netns, open /dev/net/tun and attach with IFF_TAP|IFF_NO_PI|IFF_VNET_HDR by default. [Raw Ethernet](tapfd.md#tun-flags-on-transferred-descriptors) requires an explicit request. The vnet header is a property of this queue attachment; do not infer it solely from persistent-device creation flags. After sending, close local descriptors and exit. Persistence keeps the TAP device alive, but queues still follow descriptor lifetimes. A later consumer can request a fresh handoff subject to the provider contract.

`attach --open-port` combines allocation and transfer. If transfer fails, the CLI attempts Detach with SkipDevice to undo the claim while retaining the provisioned TAP. Cleanup errors are not a guarantee of a clean slot; callers should inspect/reconcile status before retry. Stop/close the previous VM/queue consumer before reusing its slot.

**Preflight:** before socket/TAP access, require TAP mode, provisioned ifindex and an attached real inner IP. Missing switch yields exit code 3.

**Consumers:** third parties can implement [Descriptor handoff wire protocol (normative)](tapfd.md#descriptor-handoff-wire-protocol-normative). The repository supplies [pkg/tapfd](../pkg/tapfd) with RecvFd, RecvFds and RecvFdsWithNetns, and [examples/tapfd_receiver](../examples/tapfd_receiver). A generic Unix byte-stream listener alone does not implement descriptor reception.

### Borrowing a Linux uplink

Select `--transit-dev=eth0 --transit-dev-mode=shared` on a Worker or set `transit_dev_mode: shared` in its file. Keep the default `managed` for dedicated devices, switches without Transit and local `egress link` pairs. Start with an UP Ethernet device already assigned IPv4 in the caller's network namespace and use a separate switch namespace. Run start, attach, set-port-up, status and stop from the uplink namespace.

- Omit `transit_dev_addr` or use `auto` to select the source by Gateway at Attach and SetPortUp. The return tunnel must use the source address selected for that port. A static value constrains the existing address, prefix and next hop. If the route switches to another next hop, forwarding stops for affected ports and `vswitch status` lists them. Restoring the route resumes forwarding. Linux retains the interface, neighbors, routes, addresses, MTU and offloads.
- `transit_dev_mtu` caps the uplink budget. Shared TAP and veth ports default to the smaller of 1500 and the available budget. An explicit `--mtu` can lower the port MTU. A 1500-byte Ethernet uplink gives 1436 bytes with Ether encapsulation, or 1428 with TLV. Allow extra room for a smaller route MTU or opaque options. Before Attach or SetPortUp publishes a port, an XDP program run only through `BPF_PROG_TEST_RUN` checks the forwarding device and the complete encapsulated size with the private input interface and selected source. It never attaches to an interface. A fixed next hop must also match. Only published paths affect route readiness. Status checks each port's actual MTU, encapsulation and options again, even when ports share a Gateway.
- Source route metrics cap the port budget. For a route selected **only** by the private input interface, Linux forwarding determines the effective MTU. With the default `ip_forward_use_pmtu=0`, an unlocked `mtu 1300` on that route alone does not reduce a 1500-byte link budget. `mtu lock 1300` does. With `ip_forward_use_pmtu=1` both apply. To set a predictable upper bound, use `transit_dev_mtu` or lock the route MTU. Connector leaves the host setting unchanged.
- `status --ready` requires carrier on the borrowed link even with no guests. A transient loss of carrier keeps UDP leases and existing Slots. The `bpf_redirect` fallback also requires a receive MTU of 65535 on the private switch endpoint. If startup stopped during activation, confirm there are no guests before running `stop --force` to recover the recorded pair. Keep the original namespaces available. Both release phases check the owner namespace and the opened switch namespace before removing any ports. A reused namespace name is insufficient. Restore the original handle if the namespace changed. The initial record identifies the block anchor and management links even on a reserved switch that has never provisioned a port. Attach and SetPortUp recheck the receive program and fallback MTU when publishing a Transit gateway.
- A shared Worker marks each persistent TAP with a switch-generation alias. For veth pairs it assigns a generation-specific switch-side MAC, preserving the guest MAC. It checks device identity and the veth peer before reuse or removal. Return a moved peer with `detach --from-netns` before releasing it. If the name, index, marker, group, peer or management/anchor identity conflicts, restore the original device or remove the confirmed foreign occupant before retrying. `--force` cannot override these checks. Drain any older shared switch with its original binary before upgrading if it lacks port markers.
- Provision verifies the reverse interface-to-Slot mapping before publishing a port. After an interruption, retry provision for the Reserved port. It repairs missing entries and rejects a mapping to another Slot. A published port with a missing or conflicting mapping fails readiness.
- Readiness and admission check the switch end for administrative UP and the expected TC ingress block with the recorded IngressNX program. Carrier is optional. Retrying provision can bring a verified Reserved port back up. Drain and recreate older shared switches that lack the program ID before admitting new attachments. Restore a conflicting qdisc before retrying. A safe release that encounters an in-flight Attach returns `ErrPortsInUse` without deleting devices. Drain outstanding operations before stopping.
- If a forced reservation takes over after the veth peer moved, `detach --from-netns` can return the verified peer to the original port namespace. The port remains Reserved until provisioned again. Resolve any conflicting name first.
- Reserve UDP `geneve_port_base + slot_id` or fixed 6081 per uplink address. Budget file descriptors for these sockets and their startup handoff. Exclude these ports from any other same-address NAT. Keep `connector-uplink-guardian` alive for the switch lifetime, including service manager restarts. Budget one extra descriptor per switch for the release signal. Stop waits for the owner to release both UDP sockets and fragment ownership even if the TAP was renamed. Losing the owner invalidates the TC leases. Drain, stop and recreate an unhealthy switch. Stop shared switches with the creating version before switching to an older binary.
- Requirements include TC, BPF socket local storage, `redirect_neigh`, veth, `/dev/net/tun` and permission to enable IPv4 forwarding on the private veth for route checks. Cross-namespace forwarding uses `redirect_peer` when available and ordinary redirect on kernels without it. Existing TC filters stay in place and unowned traffic continues classification. Coordinate priorities with any earlier terminating filters.
- Only one independent Connector instance can reassemble fragments for the same network namespace, ifindex and IPv4 address, even with disjoint port ranges. Allow one extra file descriptor per address for an unconnected abstract Unix socket. One gateway can still share the address across its Geneve and Pool roles.
- A private TAP reassembles UDP fragments for shared local IPs and reinjects them on the original device. Each uplink bounds reassembly to 128 datagrams, about 8 MiB of payload and two seconds. Overlaps, invalid bounds and excess datagrams are dropped.

### MTU validation

The implementation uses the following encapsulation budget:

`transit_mtu >= port_mtu + base_overhead + wire_options_len`

| Mode | Base overhead used by the check |
|---|---|
| IP-over-GENEVE | ETH(14) + IPv4(20) + UDP(8) + GENEVE(8) = **50 bytes**. |
| Ether-over-GENEVE | The above plus inner Ethernet(14) = **64 bytes**. |

These are the implementation's configured MTU budgets. TLV always adds at least eight option bytes, even with no opaque options. **In managed mode, two-phase provisioning does not carry the requested `--mtu` into new TAP/veth port devices**: the BPF SwitchConfig has no MTU field and provision creates ports with kernel defaults. The requested value is used for management-device setup and initial transit-budget checks. Inspect actual port MTUs rather than assuming the flag configured them.

A new managed switch needs an IPv4 prefix and next hop in
`transit_dev_addr` or explicit `auto` for DHCP before it can take a dedicated
device. A retained switch can reuse an existing lease. Readiness checks the
forwarding classifier on the port block and on the dedicated Transit device.
A statistics filter alone cannot make either ready.

In managed mode `--transit-dev-mtu` has three paths:

- Omitted: leave transit MTU unchanged and validate fixed-locator overhead.
- `auto`: set `port_mtu + base_overhead + 64`, reserving the full permitted options budget so later valid Attach options do not require changing the active uplink.
- Numeric: set that MTU and validate fixed overhead.

When reopening a retained managed switch, a numeric request must match the
actual Transit MTU. For `auto`, the device must accommodate the full option
budget including provisioned ports. Omit the setting to keep the current
MTU. Drain and recreate the switch to change it.

An explicit requested MTU enables fixed-budget validation before resource creation. Without it, startup uses discovered devices or the default while Reserved ports do not yet exist. Because the requested value may differ from the later provisioned port MTU, initial validation alone is insufficient. Validate the actual port/transit pair before use; if deployment changes a port MTU explicitly, keep its peer/guest receive configuration consistent. The physical underlay still must carry the chosen frames; setting an interface MTU does not enlarge the upstream network.

When Attach's total wire options are nonzero, including the generated TLV locator, it reads the selected port and transit MTUs again before moving veth or handing off TAP. Failure keeps the options hint zero and attempts to release the CAS claim. The error reports every component, for example:

```text
transit device eth1 MTU 1570 is too small for port sw0-n1:
  port MTU 1500 + base GENEVE overhead 64 + options overhead 12 = required MTU 1576
```

### DHCP gateway inference

For transit auto-addressing, StartReserved runs DHCP after bringing transit up. Router Option 3 is used when present. Otherwise the implementation infers the subnet's first usable address, for example 192.168.1.100/24 → 192.168.1.1, and logs that fallback. This supports DHCP servers that omit a router, but the heuristic does not prove a router actually exists there; configure an explicit gateway when the network differs.

### Deferred port activation

The existing up bit is read once and masked to 0/1. After the down branch returns, inline baseline BPF arithmetic derives each published map-value pointer as `pointer + up - 1`: its address is unchanged for up=1 but retains a real load-to-address dependency. Both slot fields and the separate GENEVE-options value use dependent pointers, and management DNAT reloads InnerIP after the gate. Inline assembly prevents LLVM from folding the dependency to a constant; generated and kernel-rewritten instruction tests guard it. This pairs the user's release publication with dependent reads on AMD64/ARM64; it is not a general acquire barrier. No read-modify-write instruction, extra lock, or Linux baseline increase is needed. See [Linux dependency ordering](https://www.kernel.org/doc/html/latest/core-api/wrappers/memory-barriers.html). No new slot field or attachment lock is added. The existing config capability byte advertises `SWITCH_F_DEFERRED_UP`; AdminDown/SetPortUp reject older readers (including a retained #81 switch) before mutation and require managed recreation. Ordinary Attach on a #81-compatible switch is unchanged.

`AttachOptions.AdminDown` defaults to false. With true, Attach still allocates the port, prepares its complete initial configuration, initializes its statistics instance and returns the normal resources, but leaves `PORT_F_UP` clear. This is **Allocated/down**, not Free or Reserved. The provisional InnerIP must be IPv4 and cannot be either ownership sentinel (0.0.0.0 or 255.255.255.255).

After Attach returns, the owner may hand off the TAP FD, then call `SetPortUp(PortUpOptions)` to replace the complete final InnerIP/transit/GENEVE configuration and publish up last. Nil gateway/MAC, VNI zero and empty options replace/clear provisional values rather than retaining them. GENEVE locator/VNI/options and nonzero wire-option MTU constraints are the same as Attach. An up port is rejected; there is no live-update or SetPortDown operation.

InnerIP may change A→B without changing the slot, ifindex, TAP device/FD, port MAC, caller attachment generation, or statistics counter generation/readiness. FloatingIP remains `floating_ip_base + (generation << 12) + slot_id`. `SetPortUp` never resets statistics. Down traffic is not counted; the existing Stats API reports unavailable while down, not fabricated zeros. A failed Attach counter reset remains unavailable after SetPortUp.

Same-attachment calls are sequential: wait for Attach, then SetPortUp, then Detach; do not overlap two SetPortUp calls or use Detach to cancel one. Different slots remain concurrent. SetPortUp takes no EX/SH/per-slot lock and adds no CONFIGURING state or owner token. Administrative takeover remains allowed, and Reserved→Free retains its strict management boundary. Checks detect observed takeover; they are not an atomic transaction with management.

Validation/map/MTU failures leave the attachment down for retry or Detach. A lost response after successful up publication is not rollback: inspect `show slots` (`admin_down: true` only while an allocated port is down) before deciding how to recover. The FD metadata is a handoff-time snapshot; updating connector InnerIP does not configure the guest. The owner must align guest configuration through its runtime channel before enabling traffic, not through the blocked management path. Old pinned switches remain rejected for attachment operations; old TAPFD providers are not supported by this deferred flow.

## Security and isolation

### Threat model

Connector is a defense-in-depth layer outside the MicroVM; the VMM remains the primary guest isolation boundary. Sandbox code may be malicious. Host control-plane callers, management services and the external gateway must be governed by deployment policy.

| ID | Threat | Mechanism and scope |
|---|---|---|
| T1 | Sandbox forges source IP/MAC as port identity. | Slot selection derives from ifindex, floating destination or configured locator; output MACs are controlled. This is not an external-network anti-spoofing policy for every inner packet field. |
| T2 | Direct local sandbox-to-sandbox forwarding. | No port-to-port TC branch; local outbound paths are management or transit. Gateway/management-mediated access needs its own policy. |
| T3 | Unexpected GENEVE return source. | Verify configured outer gateway IP, locator and VNI. IP/VNI matching is not cryptographic peer authentication; the underlay/gateway remains trusted. |
| T4 | ARP broadcast crosses local ports. | Switch handles port ARP requests and returns replies locally instead of bridging requests to another sandbox port. |
| T5 | Control-process crash stops forwarding. | TC references, pinned maps and intact network resources outlive the process; serve can reopen them ([Resource lifecycle and crash recovery](#resource-lifecycle-and-crash-recovery)). |
| T6 | Concurrent attach claims one slot twice. | mmap CAS gives one owner; management operations use their separate flock; ordinary Attach/Detach calls do not take it. |

### Isolation invariants

1. **No direct port-to-port path:** the dedicated local forwarding program has no branch bridging one sandbox ingress to another sandbox ingress.
2. **Switch-owned ARP replies:** port ARP requests are consumed and answered back to that port, not broadcast to other ports.
3. **Controlled source MACs:** forwarded Ethernet headers use switch/selected port MACs or the generation alias, without trusting the sandbox's source MAC as slot identity.
4. **Restricted transit return:** recover the slot using the configured locator and refuse sandbox decapsulation/delivery for invalid allocation/ifindex, gateway-source IP or VNI. Current nonmatching paths return `TC_ACT_OK` to the namespace stack; they do not promise a drop at the TC hook.
5. **Management address translation:** outbound source becomes floating IP and inbound destination becomes inner IP. This describes packet-header NAT, not concealment of IP values an application might put in payloads.

These are local data-plane properties. They do not authorize arbitrary traffic through the management backend or gateway, and they do not replace those systems' access controls.

The distinction between sandbox delivery and `TC_ACT_OK` follows [tc_ingress_mx / tc_ingress_transit](../bpf/switch_kern.c). Namespace-stack routing and filtering remain deployment responsibilities.

### Required privileges

The supported privileged test/deployment baseline is root with the required capabilities. Exact reduced-capability execution depends on kernel, BPF policy, namespace ownership and pin-file permissions; this table describes relevant operations rather than a proven minimal capability set:

| Operation | Privilege considerations | Why |
|---|---|---|
| start / serve | CAP_SYS_ADMIN for namespace entry/setup and older BPF paths; CAP_NET_ADMIN for network/TC work. Modern BPF loading has its own CAP_BPF-related checks. | Load BPF, pin maps, enter namespaces, create/configure links and TC. |
| attach / detach / provision / open-port | Namespace-entry and network-device privileges, plus map/pin access as used by the path. | mmap/CAS, move/configure links, open TAP queues. |
| stop | CAP_NET_ADMIN plus namespace-entry privileges, normally CAP_SYS_ADMIN, and map/pin access. | Remove TC/devices and return transit through setns. CAP_BPF alone does not authorize setns. |
| status / stats / show | Appropriate pinned-map and kernel-BPF access; namespace/device inspection may impose additional checks. | Open/read maps and inspect state. |

Linux 5.8+ separates some BPF privileges into CAP_BPF, but this does not replace every CAP_SYS_ADMIN check. TC/device administration still needs the relevant network privileges.

### Known limitations

| ID | Limitation | Handling |
|---|---|---|
| L1 | CAS owns inner_ip before all retained transit fields/options are updated. The complete attachment is not one atomic data-plane transaction; no bounded 1 µs window or unconditional packet-drop guarantee is established. | Stop/close the prior consumer before slot reuse; wait for successful attachment before exposing the new consumer. Treat errors as requiring state inspection, and allow protocol retry for transient loss. |
| L2 | External destruction of a sandbox namespace before detach can leave an allocated slot after its device disappears. | Confirm the old consumer is gone and reconcile ownership/device state; deliberate detach --skip-device or forced stop can recover depending on the remaining state. Capacity remains bounded by MAX_PORTS. |
| L3 | Physical transit failure. | Upstream redundancy can help only where configured; Connector itself has one transit device. Managed startup requires DOWN to avoid taking over an active interface. |
| L4 | MAX_PORTS=4096. | Increasing capacity requires synchronized BPF/Go bounds and the fixed 12-bit locator ABI, not merely editing one constant. |
| L5 | Broad extraction CIDRs admit unintended management traffic; the slot stores only three CIDRs total. | Prefer narrow routes such as /32 and inspect the actual programmed slots. |
| L6 | Unreachable management-service target, especially loopback. | Validate VIP/extraction and target uniqueness; deployment still supplies routing/listeners and route_localnet for loopback. |
| L7 | Legacy switch lacks the publication ABI, or a current switch is missing its required geneve_opts map. | Attach/Detach reject it before mutation; inspect and retire/recreate through management. No old attachment fallback or online map/program migration. |
| L8 | In managed mode, requested --mtu is not propagated into newly provisioned TAP/veth ports. | Check actual device MTUs and the full underlay budget ([MTU validation](#mtu-validation)); initial startup validation and CLI help from older versions are not proof of the port value. |

## Reliability

### Resource lifecycle and crash recovery

| Resource | Lifetime mechanism | After control-process exit |
|---|---|---|
| BPF program | TC filter references. | Retained while those references exist. |
| BPF maps | bpffs pins under `/sys/fs/bpf/<sw>/`. | Retained while pinned/referenced. |
| veth / TAP / dummy / transit | Kernel devices/namespaces; persistent TAP where configured. | Retained while the owning resources remain intact. |
| flock | Released when the process closes/exits. | Does not permanently block the next control operation. |

After a serve crash, systemd Restart=on-failure launches a process that reopens compatible pinned state, skips already Free/Allocated ports during provisioning and resumes control/provider service. Existing forwarding can continue during this **process-only** restart. Deleted namespaces/devices, damaged maps, host reboot or incompatible ABI are different failures and are not covered by that guarantee.

## Performance characteristics

Data-plane measurements must record source/binary revision, host and guest kernel, CPU/NUMA placement, NIC and veth topology, MTU, offloads/GRO/GSO, packet sizes, flows, offered load and failures. Small-packet packet-rate and bulk-TCP throughput measure different costs. Isolate BPF, namespace/veth and tunnel work before attributing overhead.

Control-plane measurements must identify Start/StartReserved/Provision/Attach/Detach/Stop, requested and available ports, kernel/RTNL conditions and their actual completion signals. Determine readiness from the lifecycle ordering and Conditions in [Two-phase startup](#two-phase-startup), not elapsed delays.

Use the maintained [test entry points](../CONTRIBUTING.md#tests) and the [project performance methodology](https://github.com/kuasar-sandbox/kuasar-sandbox/blob/main/docs/performance.md). Historical figures without pinned inputs and raw evidence are not a current capacity or latency baseline.

## See also

- [tapfd.md](tapfd.md): full provider/consumer descriptor-handoff contract.
- [Sandboxer Runtime](https://github.com/kuasar-sandbox/sandboxer/blob/main/docs/runtime.md): sandbox-ctl consumption through TAPFD helpers.
- [RFC 8926](https://www.rfc-editor.org/rfc/rfc8926): GENEVE framing.
- [Linux commit fc9702273e2e](https://github.com/torvalds/linux/commit/fc9702273e2edb90400a34b3be76f7b08fa3344b): mmap support for BPF_MAP_TYPE_ARRAY.
- [sd_notify](https://www.freedesktop.org/software/systemd/man/sd_notify.html): systemd Type=notify integration.
- [cilium/ebpf](https://github.com/cilium/ebpf) and [vishvananda/netlink](https://github.com/vishvananda/netlink): Go libraries used by the implementation.

Development, test layers and source organization are in [Contributing](../CONTRIBUTING.md).
