[English](egress.md) | [简体中文](egress_zh.md)

# Geneve Egress operations

Egress is a file-configured IPv4 Geneve forwarding gateway with ordered ACLs, TCP/UDP DNAT, longest-prefix Pool selection and native NAT44-ED. Valid traffic creates forwarding state automatically. Native protocol inactivity timers release NAT mappings, followed by safe reclamation of idle contexts. Egress has no sandbox registration, token, lease, renew or release protocol and exposes no management API.

Local and remote deployments use the same Area/Pool configuration and wire contract. The gateway does not provide DNS/domain policy, an application proxy, IPv6 forwarding or automatic Pool failover. [Proposal #117](https://github.com/kuasar-sandbox/connector/issues/117) is the design baseline.

## Deployment and ownership

### Choose the deployment owner

| Deployment | Start here | Owner of switch/transit lifecycle |
|---|---|---|
| Platform node with local Egress | [node-infra deployment](https://github.com/kuasar-sandbox/kuasar-sandbox/blob/main/docs/node-infra.md) and its `examples/local-egress` files | node-infra preparation and normal vSwitch service; Egress has its own unit. |
| Independently deployed vSwitch with local Egress | The standalone sequence below | `connector-ctl egress link` owns the dedicated pair and wraps switch start/stop. |
| Remote Egress shared by nodes | The remote deployment section below | Deployment owner supplies the routed underlay; no local-pair wrapper. |

An independent Egress deployment uses the matching `bin/connector-ctl`, `bin/connector-vpp`, `bin/vpp-runtime.json` and Egress templates from one Connector release. The node-infra image includes these binaries and `connector-egress.service`; configure a site deployment with its local-Egress example. Follow [platform installation](https://github.com/kuasar-sandbox/kuasar-sandbox/blob/main/docs/installation.md) to select and verify matching assets and guides. [Source build and acceptance](../egress/README.md) is for producing or changing the component.

Install both executables from the same component version. The default `connector-vpp` lookup is beside the actual `connector-ctl` executable, after resolving its symlink; neither the working directory nor `PATH` determines the dataplane path. Keep the complete `bin/` directory. The optional `vpp` field provides an absolute override. The static dataplane needs no separate VPP package, shared-library directory or externally loaded plugin set.

On dedicated interfaces VPP owns the configured gateway and SNAT addresses. Linux must not hold the same addresses on those interfaces. Unrelated Linux IPv4 addresses are permitted. The external-network owner provides the uplink, MTU, UP state, reachable next hop and return routing for the selected SNAT addresses. The host default route is not an implicit Pool exit. The dataplane normalizes AF_PACKET checksum and TCP segmentation metadata without changing borrowed devices or external peers.

### Standalone local gateway

Use [link.json](../dist/egress/link.json), [switch.json](../dist/egress/switch.json), [gateway.yaml](../dist/egress/gateway.yaml) and [area7.yaml](../dist/egress/area7.yaml) as one configuration set. Example addresses are documentation ranges; replace them with the addresses and devices owned by your deployment. This procedure assumes a fresh deployment with unused `egress-owner`, `egress-local`, `switch`, `ports` and `sw0` names. Run privileged commands as root.

1. Extract the component archive into `/opt/connector`. Copy the examples to `/etc/connector-egress`, naming the gateway file `egress-local.yaml` for the service template. Keep its relative `area_files` next to it. Install [connector-egress@.service](../dist/connector-egress@.service) under `/etc/systemd/system/`.
2. Edit the whole set before starting. Validate policy and prepare the owned pair:

   ```bash
   /opt/connector/bin/connector-ctl egress validate --config /etc/connector-egress/egress-local.yaml \
     --local-link /etc/connector-egress/link.json --switch-config /etc/connector-egress/switch.json
   /opt/connector/bin/connector-ctl egress link prepare --config /etc/connector-egress/link.json
   ip netns add switch
   ip netns add ports
   ```

   `validate` prints `{"valid":true}` for this dedicated gateway. A shared gateway also reports `shared_interfaces` in name order. This checks the configuration without testing network reachability. `prepare` creates or verifies the owner/gateway namespaces and records pair ownership. The switch and port namespaces are separate prerequisites.
3. Have the external-network owner place `egress-uplink` in `egress-local`, set its configured MTU and bring it UP. Provide an on-link Pool next hop and return routing for every selected SNAT address. Do not assign VPP-owned addresses to Linux. This is site-specific network provisioning, not a requirement to run a Docker gateway or add a second host NAT layer.
4. Start the gateway and the TAP switch, then inspect their state:

   ```bash
   systemctl daemon-reload
   systemctl start connector-egress@egress-local.service
   /opt/connector/bin/connector-ctl egress link start \
     --config /etc/connector-egress/link.json \
     --switch-config /etc/connector-egress/switch.json --mode tap
   /opt/connector/bin/connector-ctl egress link check --config /etc/connector-egress/link.json
   /opt/connector/bin/connector-ctl egress status --runtime-dir /var/lib/connector-egress/egress-local
   ```

   `tap` is also the default and is the MicroVM path. Choose `veth` only for a consumer that deliberately uses namespace ports. If directly supervising Egress instead of systemd, run `ip netns exec egress-local /opt/connector/bin/connector-ctl egress serve --config /etc/connector-egress/egress-local.yaml` in its own foreground service or terminal before starting the switch.
5. Attach through the owning runtime or [vSwitch/TAPFD workflow](vswitch-operations.md). Set the attachment's transit gateway and logical VNI to match the gateway configuration, then verify real request/reply traffic through each intended Pool. No Egress registration is involved.

The bundled example has the following matching fields:

| Side | Value | Meaning |
|---|---|---|
| vSwitch `transit_dev_addr` | `198.18.0.2/24:198.18.0.1` | Switch underlay address and next hop. |
| Gateway interface / attachment | `198.18.0.1/24`, `peer: 198.18.0.2`, `locator: port` | Gateway ingress and admitted switch source. |
| Each sandbox attachment | `transit_gateway_ip: 198.18.0.1`, `transit_geneve_vni: 7` | Select this gateway and Area `vni: 7`; these are not the Guest's default-router address or subnet. |
| vSwitch | `generation_bits: 4`, `geneve_encap_eth: true` | Enable the existing generation MAC fencing on Ether Geneve. The caller advances attachment generation on identity reuse. |

There is no switch-wide default Area/VNI or separate `TransitMACFencing` setting. CLI consumers pass `--transit-gateway-ip` and `--transit-geneve-vni` to `vswitch attach`; TAPFD consumers use the corresponding underscore fields. Orchestrator supplies these through the Create/Build network specification or an inherited template; see [request configuration](https://github.com/kuasar-sandbox/orchestrator/blob/main/docs/sandbox-lifecycle.md#request-configuration) and the [Build client workflow](https://github.com/kuasar-sandbox/orchestrator/blob/main/docs/node-build.md#client-workflow). Merely defining Area 7 at the gateway does not select it for a sandbox. Do not add `generation_bits` or encapsulation fields to an Egress attachment.

Repeated prepare verifies and reuses the owned pair. It rejects foreign names, changed namespace identities and damaged installed pairs. Each local vSwitch uses a dedicated pair; multiple pairs may share an Egress instance. Distinct gateway IPs use distinct ingress addresses. The same peer, locator and inner IP may access each gateway independently. Existing vSwitch `transit_dev_mtu:auto` may lower its endpoint below the provisioned gateway MTU; this does not change pair ownership.

### Remote gateway

Use externally owned transit devices instead of `egress link prepare/start`. Route each switch's outer source to the configured Egress ingress address, admit that source with an attachment, and set the sandbox gateway/VNI as above. Configure each Pool's exit separately from the return path to switches.

`peer` accepts an IPv4 address, CIDR, inclusive IP range, or a list of these, for example `["198.18.0.2", "203.0.113.0/24"]`; omission or an empty list adds no source filter. The actual peer always comes from the outer source IP. An omitted `next_hop` uses the actual peer as a directly reachable next hop; routed peers require an on-link router. Packet VNI selects a configured Area without per-attachment Area registration. Overlapping source ranges for the same ingress/gateway must agree on decoding, MTU and return routing or the complete candidate is rejected. The same gateway/source range cannot select different return devices; disjoint peer ranges may reuse a gateway address across devices. Remote transit and Pool exits may share an interface when their Geneve gateway and SNAT addresses are distinct; the local dedicated veth remains separate. Geneve access fields and the opaque return MAC are not cryptographic authentication; underlay ownership must prevent sender impersonation.

#### Shared Geneve ingress

On an UP Linux device with one existing IPv4 address, omit both `address` and `mtu`. Omit `next_hop` for shared attachments. Linux routes the return tunnel and resolves its neighbor. Pools can still use separate dedicated interfaces. Example gateway fragment follows.

```yaml
interfaces:
  - name: eth0
attachments:
  - name: workers
    interface: eth0
    peer: 198.18.1.0/24
    locator: port
    geneve_ports: [61000, "61002-61005"]
```

Shared `port` attachments require `geneve_ports`. Dedicated attachments accept all nonzero ports when omitted. `vni` and `tlv` use UDP 6081 and reject the field. Only attachments matching the actual source contribute ports. Narrowing a set revokes affected contexts. The last use of a port must end before release. See [Borrowing a Linux uplink](vswitch.md#borrowing-a-linux-uplink) for exclusive binds, TC and fragmentation. `egress validate` checks the declarations offline. `serve` verifies device identity and acquires sockets. Stop the service before replacing the primary interface.

#### Shared Pool egress

Extend the interface in the example above and refer to it in the Area. A shared uplink may serve a Pool alone or both roles. It requires one usable Linux IPv4 address.

```yaml
# gateway.yaml
interfaces:
  - name: eth0
    snat_ports: ["40000-40999", "42000-42999"]
# area.yaml
pools:
  - name: public
    interface: eth0
    max_connections: 256
```

Omit `addresses` and `next_hop` on a shared Pool. VPP applies SNAT once in the selected Pool. Separate private interfaces and routing tables isolate Geneve from business replies. Linux retains the IP, ARP, neighbors and routes. The borrowed IP stays outside the global NAT address list.

- Partition explicit TCP and UDP ranges with any other NAT sharing this IP. Exclusive sockets cannot exclude other NATs. A conflict rejects the candidate. Without other NATs on this IP, omit `snat_ports` to acquire up to 1024 ports per protocol automatically. Budget one FD per resource plus spare descriptors for reload, runtime and diagnostics.
- Ping sockets reserve up to 256 Echo IDs separately. Check `echo_error` for permission failures. Portless protocols are disabled by default. Set `exclusive_protocols: [47]` on the interface only if the operator reserves all GRE traffic on that IP for Egress. Only one GRE mapping can use the same remote and external address. Use a dedicated exit for other portless protocols.
- `shared_uplinks["eth0/pool"]` in `status.json` shows capacities, draining resources, receive capacity and effective MTU. A search probes at most 128 candidates. Probe limits and exhaustion are counted separately. Narrowing the set or moving the last Pool to another configured interface preserves established mappings on their original exit. While draining, the old exit retains one UDP socket for fragment and protocol ownership even when only TCP, Echo or GRE mappings remain. Wait for `draining` to reach zero before transferring those UDP ports to Geneve. Restart to change interface roles.
- `up`, `carrier` and `ifindex` under `shared_uplinks` describe the borrowed Linux device for each role. The private receiver may remain up while the external link is down. An independent shared exit can remain declared across reload and restart after its last Pool moves. Once drained, it holds no SNAT ports. Adding or removing a shared interface requires a restart even when it has no Pool. A rejected reload keeps the previous generation and connections. For an interface that also carries Geneve, keeping `snat_ports` preserves the idle exit across restarts. No ports are reserved after the last Pool and its mappings have drained. Adding this role to a Geneve-only interface requires a restart.
- `uplink_mtu` is the lower bound across the link and all IPv4 unicast routes through it in all policy tables. It applies to new and existing flows, including DNAT. An uncertain route pauses that exit until confirmation. The private receive capacity never increases the send MTU.
- For `nhid` routes, the MTU bound follows the next hop or its group members. An unresolved member temporarily applies the lower bound to all shared exits. A smaller cached destination MTU in Linux can cause TC to drop the first oversized packet. Each role remembers up to 16 failed paths. Route changes and the one-second health check repeat the original forwarding lookup and verify the selected exit. Each probe uses at least the original failing length and the link MTU. The route ceiling is applied afterwards, so a temporary reduction on another route cannot mask a live exception. A confirmed lower value bounds all traffic on that role until the path recovers or the exception expires.
- Learning a destination MTU on first failure requires the TC `bpf_fib_lookup` helper to check nonzero `tot_len` against the route MTU and return `FRAG_NEEDED`. Upstream [5.10.19](https://github.com/gregkh/linux/blob/v5.10.19/net/core/filter.c#L5547-L5582) only checks the device in this path. [5.10.20](https://github.com/gregkh/linux/blob/v5.10.20/net/core/filter.c#L5559-L5586) added the route check. Distribution kernels may backport it. Verify with an empty `mtu_paths` map, a 1500-byte device and a 1300-byte destination exception. A 1400-byte non-GSO datagram should trigger a drop and a reduction to 1300. On kernels lacking this feedback, set an explicit route MTU or interface ceiling.
- Each `shared_uplinks` entry reports two independent outbound counters. `mtu_egress_drops` counts packets rejected when forwarding requires fragmentation. `reload_egress_drops` counts private sends rejected by lease checks during native configuration commit and TC lease publication. Preflight and staging failures are excluded, as are inbound packets passed to Linux. Both counters reset when the process restarts.
- A shared Geneve attachment uses the same conservative route bound as a shared Pool. The return budget also respects the configured ceiling and subtracts the actual encapsulation overhead. Oversized DF replies cause ICMP fragmentation-needed feedback through the original sending table. Other replies can be fragmented before encapsulation.
- Only one independent Connector instance can reassemble fragments for the same network namespace, ifindex and IPv4 address, even with disjoint port ranges. Allow one extra file descriptor per address for an unconnected abstract Unix socket. One gateway can still share the address across its Geneve and Pool roles.
- The egress device and neighbour come from the same forwarding lookup, including rules for the private input interface. If the private veth loses receive capacity or the reassembly TAP fails, the gateway stops interception for that relay and disables its VPP interface. Other exits keep forwarding. If isolation fails, the gateway stops.
- Incoming IPv4 fragments use bounded reassembly. A successful reload discards partial datagrams and queued fragments from the previous generation. A rejected reload keeps them. Outbound fragments remain valid while the same reservation drains and expire when it is released. Linux and VPP choose IPv4 IDs independently. Concurrent fragmented datagrams with the same source, destination and protocol can collide, even if only a downstream hop fragments them. Use separate addresses or a dedicated exit when concurrent fragments must be reliable, or cap packet size and set DF.

## Files and reload

The main and Area files use YAML, including its JSON subset. `areas` may contain inline Area objects; `area_files` lists files containing one Area object each, resolved relative to the main file. Both sources form one validated set. Unknown fields, duplicate members, duplicate Areas, invalid references, and trailing values are rejected.

Complete all file edits, then trigger reload:

```bash
systemctl reload connector-egress@egress-local.service
# For a directly supervised process:
kill -HUP "$(cat /var/lib/connector-egress/egress-local/pid)"
```

Each reload reads the main file and all referenced Area files, validates and stages the complete candidate, then publishes all Areas and attachment profiles under one worker barrier. A parse, reference or preparation error retains the previous configuration. No independently writable online policy store exists. Use atomic file replacement and send SIGHUP after the complete file set is ready.

Reload supports Areas, ACL/DNAT/routes/Pools, source admission, peer return routing and inactivity timeouts. Pool `interface`, `next_hop` and `addresses` may change on already admitted devices: existing mappings retain their original exit resources until reclamation while new mappings use the new definition. A new ingress address that overlaps a retained SNAT mapping rejects the entire reload; retry after those mappings expire. Update the Area-file list when removing an Area. Executable paths, CPU/preallocated memory, physical device takeover and namespace changes require maintenance restart; these changes are rejected before publication with the running configuration retained. An ambiguous native publication acknowledgement stops the gateway rather than reporting an unproven rollback.

Ordinary route, DNAT and SNAT selection changes affect new mappings. Existing mappings retain their original public tuple, destination translation and exit. Lower Pool quotas limit new mappings without evicting existing mappings. ACL revocation, removed Pools/Areas and unavailable original paths invalidate only affected mappings. Incompatible attachment wire/gateway changes retire affected contexts; an existing mapping's saved opaque return MAC is never replaced by one from later traffic.

A process restart reads the files again and does not restore NAT state. Subsequent valid traffic automatically creates new forwarding state. No controller re-registration is required.

## Configuration and resources

| Object | Meaning |
|---|---|
| Interface | Linux device name. Specify the IPv4 `address` prefix and physical L3 `mtu` together for a dedicated device. Omit both for a shared one. |
| Attachment | `name`, `interface`, optional `peer` source list and return `next_hop`, `locator` and TLV decoding fields. The default locator is `port`; `inner_mtu` defaults to 1500 and `mtu` to the interface MTU. Ether/IP encapsulation is determined from the packet; an Ether source MAC is retained as opaque return information. |
| Area | Logical `vni`, ordered `acl`, ordered TCP/UDP `dnat`, longest-prefix `routes` and Pools. |
| Pool | Area-local unique `name`, with its own `interface`. Dedicated exits require `next_hop` and `addresses`. Routes and DNAT refer to its name. `max_connections` limits live NAT mappings for each outer access in that Pool. Zero or omission removes that business quota. |
| Match | Destination IP/CIDR/range sets, protocol values and port sets as described below; ports require TCP/UDP. `any` also covers other ordinary IPv4 protocols. |

ACL first-match/default-allow applies to the original destination before DNAT. A DNAT match selects its Pool directly; otherwise routing uses longest-prefix selection. A single Pool with omitted `routes` is the default exit. Explicit `routes: []` disables ordinary routing but permits DNAT. Multiple Pools require explicit routes; an Area with no Pools has no exit. `routes: null` is invalid. A missing route, exhausted selected Pool or unavailable exit fails without choosing another Pool. Portless IPv4 protocols require distinct public addresses for overlapping remote/protocol tuples because they have no translated port to disambiguate returns.

Address fields `addresses` (Pool), `destination` (rule) and `peer` accept one value or a list: `192.0.2.10`, `192.0.2.0/28`, or `192.0.2.10-192.0.2.30`. Intervals include both endpoints. Pool ranges contain every supplied unicast address, including CIDR endpoints; they do not silently subtract subnet network/broadcast addresses. The operator must own and route every selected address. Duplicates and overlapping sets are normalized. Explicit route CIDR lengths retain their LPM precedence; duplicate identical routes are removed, conflicting identical prefixes are rejected.

`ports` accepts `443`, `"8000-8100"`, or `[80, 443, "8000-8100"]`; endpoints must be 1..65535. `protocol` accepts one of `any`, `icmp`, `tcp`, `udp`, or a list. Omitted destination matches any address. Omitted protocol means `any`, except a port constraint or DNAT implies TCP/UDP. Omitted ports matches any port; port constraints require TCP/UDP. Empty match lists and null values are rejected; omit the field to express any value. ACLs may contain only `action`. Omitted or empty ACL allows unmatched traffic; add a final `action: deny` for an allowlist. No `cidrs`, `protocols`, `port_first` or `port_last` aliases are accepted.

```yaml
acl:
  - destination: [203.0.113.0/24, 198.51.100.10-198.51.100.20]
    protocol: [tcp, udp]
    ports: [443, "8000-8100"]
    action: allow
  - action: deny
```

| Resource setting | Default and meaning |
|---|---|
| `heap_size` | `4G` native main heap reservation, configurable using an integer followed by `M` or `G`. Actual resident memory depends on load. |
| `stats_size` | `1G` native statistics heap reservation, configurable using `M` or `G`. This is needed for per-context native interface counters even with the statistics listener disabled. |
| `context_idle_seconds` | 1 second after the context has no live mapping; pending graph/handoff/reassembly references must also be safely drained. |
| `timeouts.udp` | 300 seconds of connection inactivity. |
| `timeouts.tcp_transitory` | 240 seconds. |
| `timeouts.tcp_established` | 7440 seconds. |
| `timeouts.icmp` | 60 seconds. |

The main configuration has no `max_contexts` or `max_connections`, and the dataplane has no hidden equivalent independent admission ceiling. Initial memory allocation does not cap admission. `main_core` and `workers` select distinct available CPUs; omitting workers uses native single-thread mode. Areas, attachments, Pools, addresses and rules use dynamic storage. The native statistics segment has no listener but still needs memory for forwarding state counters. Available memory, CPU, addresses and ports remain finite; an unlimited Pool quota does not make gateway resources unlimited.

Size each gateway from measured concurrent accesses, mappings, packet rate and resident memory. The developer [acceptance matrix](../egress/README.md#native-acceptance) tests 12288 active contexts and 196608 bidirectional mappings with two workers; those are validation workloads, not deployment defaults or throughput/latency guarantees.

## Wire identity and MTU

| Locator | Existing vSwitch contract |
|---|---|
| `port` | The received destination UDP port is an opaque locator and is preserved on return. Egress accepts the full nonzero UDP destination-port field, independently of the sender’s `port_base` or slot allocation. Area VNI is 24 bits. |
| `vni` | UDP 6081; VNI is `(slot << 12) | area`, with a 12-bit logical Area. |
| `tlv` | UDP 6081; configured class/type identify the first locator option, with a 24-bit Area. Unknown critical options fail; noncritical metadata is accepted without reflection. |

Egress imposes no slot range. It preserves locator values within their wire fields, including the complete 32-bit TLV value; context storage is keyed by source and locator rather than sized by the numeric slot. Egress does not configure `port_base`.

Access identity is the outer source IP + Geneve destination port or SlotID + VNI/logical Area + outer destination IP (gatewayIP). Inner IPs participate in routing and connection lookup; multiple inner IPs share this access’s Pool quota. The inner MAC is return information, not an additional access identity or Pool quota.

With Ether encapsulation, Egress preserves the received inner source MAC as opaque return information and uses it unchanged as the inner destination MAC in that mapping’s replies. Later traffic cannot replace an existing mapping’s saved return MAC. Egress does not decode fencing prefixes, generation values or generation widths. [vSwitch](vswitch.md) owns the fencing checks, Guest MAC restoration and existing legacy compatibility.

There is no inner `gateway` field. ICMP errors use the ingress data-plane address as their source; this neither changes the Guest default gateway nor constrains its inner IP.

IP encapsulation and legacy Ether add no new wire identity. Their existing inability to distinguish arbitrary late traffic after identity reuse remains; no Egress lease protocol is added to disguise that limitation.

Return encapsulation respects the smaller of the configured outer budget and inner MTU plus overhead. Inner and outer IPv4 fragments are reassembled natively. Returns may fragment within the tunnel budget; DF errors and related ICMP quotes retain the original context. Coordinate real path and vSwitch MTUs; the outer tunnel does not implement active PMTU discovery.

## Diagnostics and recovery

The private runtime directory contains `pid`, `startup.conf`, `owner.lock` and an atomically replaced `status.json`. The status file reports configuration generation, reload error, outer accesses (`accesses`), internal return versions (`contexts`), NAT counts, named Area/Pool counters, native packet errors, native PID and interface/carrier state. It is output only and is never restored as configuration. No HTTP, Unix CLI, binary API, statistics listener or named shared-memory API transport is exposed. The supervisor uses an unnamed parent/child descriptor pair.

For the standalone unit, inspect both the service and the saved gateway snapshot:

```bash
systemctl status connector-egress@egress-local.service
journalctl -u connector-egress@egress-local.service -n 100 --no-pager
/opt/connector/bin/connector-ctl egress status --runtime-dir /var/lib/connector-egress/egress-local
```

Before requesting reload, record `snapshot.configuration_generation` and `updated_at`. A successful `systemctl reload` means the signal was delivered; acceptance is asynchronous. Repeat the status command and wait for a newer snapshot that reports an advanced generation with an empty `snapshot.reload_error`, then test affected traffic. A nonempty reload error means the candidate was not accepted; diagnose the reported configuration or interface error before retrying. An unchanged generation or timestamp alone is not proof of acceptance. If no result appears, inspect the service and journal. For node-infra, run `systemctl reload connector-egress` inside the node container and inspect its snapshot with `connector-ctl egress status --runtime-dir /run/connector-egress/local`.

### Read a saved snapshot with the CLI

`egress status` reads the saved snapshot and reports its age. It does not contact the gateway or act as a health probe:

```bash
connector-ctl egress status --config /etc/connector-egress/egress-local.yaml
# Inspect the retained running configuration's snapshot even if edited files are invalid:
connector-ctl egress status --runtime-dir /var/lib/connector-egress/egress-local
```

Provide exactly one nonempty selector. `--config` loads the whole candidate file set to locate `runtime_dir`; `--runtime-dir` reads that directory directly. JSON output wraps the unchanged native object in `snapshot` and adds its absolute `path`, UTC file modification time `updated_at`, and `age_seconds`. The timestamp is the file's metadata, not an independently verified collection time. Retained or copied files can outlive a gateway; the command neither contacts nor signals a process and does not claim it is running. Missing, unreadable or malformed snapshots return an error. Use the unit and real traffic checks above to assess operation.

### Wiring and repair

For a local pair, pass `--local-link` and `--switch-config` together to `egress validate` and `egress serve`. Set `transit_dev_addr` to a static IPv4 configuration or explicit `auto`. The sender and receiver addresses must differ. Startup and reload check the retained switch and its actual source. Use `nsenter --net=/run/netns/egress-local` to preserve the switch bpffs mount when entering the Gateway network namespace. Drain and rebuild the switch before changing the sender address or wire format. Both `link start` and `link repair` check the port range, device mode and namespaces before changing resources. The resolved Transit MTU must be at least 128 bytes and fit the link. The Gateway MTU must equal the link MTU. Keep management device names distinct from pair devices in every namespace where they coexist. The same name in a separate namespace is allowed. Start and repair also reserve the switch anchor, management links and the devices generated for the selected port mode.

The sender must use the receiver address as its next hop. Omit the attachment’s `next_hop` or set it to the sender address. With `auto`, an explicit return hop must satisfy the same attachment’s `peer` selector. A peer set containing only the receiver cannot match any lease. The Gateway checks the actual addresses once the switch is running. For both static and automatic addressing, `status.json` reports `local_receiver_lease` with the current sender CIDR and next hop, or an error while waiting for a compatible lease. A rejected reload keeps the previous generation’s rules. At least one attachment must accept a possible slot, matching the locator, port and any known source together. Partial coverage is allowed. Restart the service after changing the sender. Independent Gateways, including the generic service template without these flags, can still remove all attachments.

With the port locator, offline validation and new switches use 50000 when `geneve_port_base` is omitted. Startup and reload use the retained base for an existing switch. A historical zero base allows slots 1 and higher to reach the receiver. Slot 0 sends to UDP port zero and cannot match a receiver. An explicit 50000 requires a matching base.

Keep the pair's `state_dir` and the Gateway's `gateway_runtime_dir` clear of each other's files. For example, a directory named `owner.lock` under the runtime directory prevents the Gateway from taking its lock. Preparation resolves existing parents, including symlinks and bind mounts by device and inode, before comparing both paths. Use private directories owned by the service user. Keep both paths away from the named namespace files. The saved configuration retains the original spelling. For an older pair under `owner.lock`, stop the services and uninstall with the original configuration. Uninstall locks the existing directory and preserves it. Select a non-conflicting directory before starting again.

`egress link check --config link.json` reports pair ownership/placement and existing vSwitch conditions. Runtime checks cover the gateway process, configuration, deployment-owned wiring and interface state. Controlled end-to-end tests verify bidirectional Geneve forwarding and Pool return. External network/target probes, probe-target configuration and external-reachability startup gates are outside this deployment capability.

After an interrupted initial installation of a local pair, stop the associated services, keep the original namespace handles and run `egress link check`. If it confirms ownership and reports recovery required, run `egress link uninstall` before preparing again. Standalone deployments create a new namespace anonymously and persist its device number and inode before publishing the name with `ip netns attach`. New records persist the planned hardware addresses before link creation. An incomplete install rejects `repair`. If a matching address or marker remains under a different name, restore the original names before uninstalling. Removing a partial pair requires both namespace identities, matching device markers and reciprocal peer indices. Unverified devices and records remain in place.

Management peer names must fit in 15 bytes and cannot use `lo`. Validation reserves space in the 4096-byte switch metadata for the block anchor, management links and any DHCP address. Shared Transit also checks the selected uplink and its address list before pinning maps. The number of services that fit depends on their encoded size and the rest of the configuration. A newly reserved switch can verify and remove its management pairs before provisioning a port. An older switch may have published only some management indices. If any live management pair lacks ownership evidence, verify the remaining devices before retrying cleanup.

Run direct vSwitch start, readiness and stop commands in the original owner namespace when the management peer has no explicit namespace. Port provisioning can still run from the host. `egress link check` and `egress link repair` select that namespace automatically. Startup remains incomplete until the management links, service maps and Transit are configured. An automatic address is published only after installation and ingress setup. Readiness verifies the committed IPv4 address and prefix on the managed Transit interface even when all ports are reserved. Additional addresses are allowed. Restart checks explicit MAC addresses, management extractions and services, and static Transit settings against the retained switch. If installation reports an existing address, the device must already have the same address and prefix length.

A provisioning retry verifies the device in the selected namespace before changing its ingress block. New switches mark a TAP before making it persistent. If provisioning stops before publishing the slot, retrying can recover that device and stopping can remove it. The generation, name, type, group, MAC and any published index must agree. Older managed TAPs still require the recorded slot and index. Readiness checks the ingress block on each provisioned port. For an interrupted startup, stop or repair the switch before trying to reuse it. Repair can recreate a missing namespace created by the local pair after verifying that its recorded links disappeared. It refuses a changed identity or a missing borrowed namespace.

A forced reservation can leave the peer of a managed veth in its sandbox. Automatic attachment to another namespace skips a peer confirmed absent from the port namespace. An explicit move still reports the missing device. For in-place repair, specify the port and use `--skip-device`.

Before starting or repairing a local pair, make sure the switch namespace, any external management namespaces and, in veth mode, the port namespace are available. Repair checks these and the replacement management device names before releasing ports. TAP does not need a port namespace. The owner and Gateway namespaces managed by the pair can be recreated.

Losing or replacing one physical interface disables that interface pending controlled repair; unrelated paths continue. A same-name replacement is not adopted automatically. Reload rejects new or changed Pools and attachments on a disabled dedicated interface, even if Linux reports it as healthy again. A reload cannot direct additional traffic to a disabled Pool, even by removing a more specific route, reordering DNAT rules or relaxing an ACL. While an exit is disabled, the gateway limits policy comparison work across all Areas in one reload. If it reports a comparison limit, the previous configuration stays active. Move traffic off the disabled Pools before making other changes. Appending only healthy routes or removing all references to disabled Pools avoids the comparison. If only the shared exit role is isolated, keep its interface declaration and move its remaining Pools to healthy exits. Existing references drain. Reusing that exit or recovering an isolated Geneve ingress on the same device requires a controlled restart. An unconfirmed native commit stops the gateway without claiming that the previous configuration was retained. For local repair, stop affected traffic, drain allocated vSwitch ports through normal Detach, stop Egress before replacing its endpoint, run `egress link repair --config link.json --switch-config switch.json --mode tap` (or the original `veth` mode), restart Egress and verify traffic. A shared gateway restart loses its NAT state. The repair wrapper refuses active ports and does not force-delete sandboxes.

Normal `link stop` returns the switch endpoint to its stable owner and keeps the pair. Explicit uninstall follows Detach and stopping both sides, then `egress link uninstall --config link.json`. Only owned resources are removed; borrowed namespaces and Pool interfaces are retained. A namespace still containing processes or other devices is retained for a retry. No sandbox-specific notification is sent to Egress during these operations.

Use the file model and bundled examples above. The main file has no `exits`; Pools have no numeric `id`; attachments have no `area`, `port_base`, `encapsulation`, `generation_bits` or inner `gateway`. Strict validation rejects these fields.

### Keeping shared gateway ownership across container replacement

For each deployment generation, choose an absolute `$state` file in a private directory owned by the service user. Retain this directory outside the container and keep a handle to the gateway network namespace. Use a separate directory per instance. Run these commands in the original gateway namespace with the same Connector version.

```bash
connector-ctl egress shared prepare --config "$config" --state "$state"
connector-ctl egress shared check --config "$config" --state "$state"
connector-ctl egress serve --config "$config" --shared-state "$state"
# After the service has exited
connector-ctl egress shared cleanup --state "$state"
```

Preparation records the namespace, interface name, ifindex, MAC and IPv4 prefix. Each service start verifies these before reclaiming old bindings or attaching programs. Cleanup checks the recorded program ID, TC priority and device identities and works without the old configuration or runtime directory. It keeps the original owners for the next restart. Retire the file only after successful cleanup of the generation. If identity changed or creation stopped before the pair was fully recorded, preserve the file and inspect the original devices. Never remove devices by name alone.

Use a separate journal file such as `record.json`. The Gateway reserves `owner.lock`, `status.json`, `pid`, `startup.conf`, `shared.json` and their descendants. This also covers paths through bind mounts and symlink aliases.

Without `--shared-state` the service uses runtime-local ownership. Retain that runtime directory if the borrowed network namespace can outlive the service.

## Component delivery and node-infra

The same-version Connector release places `connector-ctl`, `connector-vpp`, and `vpp-runtime.json` directly under `bin/`. The dataplane includes VPP, its six built-in plugins and libc in one fully static executable. The archive also includes native license materials, `deploy/connector-egress@.service`, and `deploy/egress` examples. Keep the complete directory when installing or copying the component. In node-infra these files are under `/opt/node-infra/bin`; the gateway uses `/opt/node-infra/bin/connector-vpp`.

For a managed local gateway, mount the main/Area files and `link.json` at `/etc/connector-egress`, and use the platform's `node-infra/examples/local-egress` example. The existing node preparation owns the shared link; `owner_netns: ""` refers to its retained primary network namespace, whose inode is checked on every operation. vSwitch still starts and stops through its unchanged node service. Do not also run standalone `egress link start/stop` against that managed switch. Egress has a separate forwarding process unit and SIGHUP reload, with no sandbox lifecycle coupling. Ordinary service stops retain the pair; final owner cleanup removes it only after the gateway and switch stop. Borrowed gateway namespaces and Pool interfaces remain with their external owner.
