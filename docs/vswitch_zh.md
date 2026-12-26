[English](vswitch.md) | [简体中文](vswitch_zh.md)

# vSwitch 架构与网络契约

基于 eBPF/TC 的虚拟交换机,为单台 Host 上最多 **4096 个已配置沙箱端口**提供管理
与外部网络通道。CLI 为 `connector-ctl vswitch`,同一二进制还提供
`connector-ctl tapfd get`。编译期端口容量不代表任意 Host/负载都能承载 4096 个活跃 MicroVM。

转发由内核 TC ingress eBPF 完成。一次性配置命令可退出,TC 引用、pinned maps
及内核设备维持数据面;`serve` 是常驻控制/健康检查/TAPFD provider,不转发数据包。
slot 定位来自入口 ifindex、floating IP 或 configured GENEVE locator,不把沙箱
自报的源 IP/MAC 当端口身份。程序没有直接 port→port 分支,ARP 由交换机代答,
出口以太网源地址受控。这些局部性质可审计;外部 gateway 与管理服务策略仍是独立边界。

TAP 模式用 SCM_RIGHTS 把队列 fd 交给 Cloud Hypervisor、Firecracker 等 VMM。
完整 provider/consumer 契约见 [tapfd_zh.md](tapfd_zh.md)。

CLI、配置、部署与故障排查见 [vSwitch 运维](vswitch-operations_zh.md).

## 概述

### 业务问题

目标是在单机为数千个 MicroVM 提供网络:内核转发、无需用户态包中继、局部沙箱
隔离、约 4K 端口容量,并把控制进程故障与转发解耦。bridge+netfilter、OVS/OVN
或逐 VM veth 编排都可用于其他设计,但需正确配置隔离、广播、路由和生命周期策略。
本项目选择专用转发模型,不据此声称其他方案必然每端口一条规则或存在已测得的性能劣势。

转发决策集中在 [bpf/switch_kern.c](../bpf/switch_kern.c),控制操作更新 BPF 配置
与设备。eBPF/TC 的收益包括:

- 包转发在内核中完成,没有用户态数据包中继;不保证完整 Guest/VMM/网络路径零拷贝或零上下文切换。
- 程序由 TC 引用保留,map 由 bpffs pin 保留;底层资源完整时,控制进程退出不删除它们。
- 专用转发实现可集中评审,无需把行为分散在 bridge FDB 与多条防火墙链中推理。
- 内核锁保护的逐端口计数器与 bpftool 检查。当前 ARRAY/generation ABI 及旧
  PERCPU_ARRAY 重建要求见[stats 契约](vswitch-operations_zh.md)。

### 设计原则

1. **本地隔离**：没有直接的本地 port→port 转发路径；ARP 回复和出口 MAC 由交换机控制。
   经 gateway/管理服务的访问仍由相应系统的策略约束。
2. **无状态转发**:不维护连接表,采用 slot 配置和 IP/UDP/GENEVE locator 算术,
   并可选用静态管理服务地址转换。
3. **进程生命周期与数据面解耦**:`start`/`attach`/`detach` 返回后用户态退出,转发由
   内核 eBPF 持续执行。
4. **并发安全**:slot 所有权由 mmap + 原子 CAS 判定;支持 `PORT_F_UP` 的 Attach/Detach
   不持有任何 switch-wide lock,不同 slot 可并发,也不因管理命令持有 EX 锁而等待。
   旧 switch 可供查询和管理清理;缺少发布能力时 Attach/Detach 直接报错,不保留错误的锁分支。
5. **可观测**:per-port、per-direction、per-class(mgmt/transit)流量计数;状态查询用
   Kubernetes Conditions 风格。
6. **systemd-native**:`Type=notify` 集成,watchdog keepalive,崩溃重启后经 bpffs
   重新挂接。

### 边界

- 单 transit 上行设备;外部 ECMP/链路绑定由上游网络处理。
- 不做数据面限速/QoS,委托给 VMM、TC qdisc 或 cgroup BPF。
- 不做连接跟踪/NAT 状态表/L7 过滤,只做无状态二层/三层封装与代答。
- 管理平面(`--mgmt-extract`/`--mgmt-service`)在 `start` 时固化,变更需重建交换机。
- `--mgmt-extract` CIDR 只定义流量提取范围;管理接口地址、local route、服务监听与
  相关 sysctl 由部署系统负责。
- `MAX_PORTS = 4096` 在 BPF C 中固定,并与 12-bit slot locator 布局绑定([GENEVE 隧道](#geneve-隧道))。
- 单机控制面,不做跨宿主机同步;每台宿主一个独立实例。

### 部署形态

```mermaid
flowchart TD
  VM["MicroVM: TAP 或 veth 端口"] --> TC["Switch netns: 共享 TC ingress"]
  TC --> MG["管理 peer: metadata/service netns 或 Host"]
  TC --> TR["Transit 设备"]
  TR --> GW["外部 GENEVE gateway"]
  MG --> TC
  GW --> TR
  TC --> VM
```

适用于单 Host 的 Firecracker、Cloud Hypervisor、QEMU/KVM 等 MicroVM 平台:
各 VM 需要受控出口,端口数不超过 4096。不承担跨 Host SDN 控制面、细粒度
L4+ 多租户策略管理或连接跟踪/L7 安全网关。

## 网络架构

### 拓扑与设备命名

```mermaid
flowchart TD
  P["Sandbox netns: sw1-pX"] <--> N
  V["VMM: SCM_RIGHTS 交付的 TAP 队列"] <--> T
  subgraph SW["Switch netns"]
    N["sw1-nX: veth peer"] --> TC["共享端口 TC ingress, block 100"]
    T["sw1-tX: 持久 TAP"] --> TC
    A["sw1-dummy: block anchor"] -.-> TC
    TC --> M["sw1-m0: 管理 veth"]
    TC --> U["Transit 设备"]
  end
  M <--> MG["管理 peer: eth0; 服务 169.254.169.254"]
  U <--> G["GENEVE gateway"]
```

设备命名约定 `<switch-name>-{p,n,m,t}<id>`:`sw1-p7`(沙箱端 veth)/`sw1-n7`(交换机端
veth)/`sw1-m0`(管理端)/`sw1-t7`(持久 tap)。`<sw>-dummy` 是一个无 IP 的 dummy
设备,持有 TC shared block 100 上的 BPF filter 引用(StartReserved 创建、Stop 删除),
让 filter 在所有端口设备都未挂载时仍存活。所有沙箱端设备共用 `ingress_block=100`,
BPF 程序经 `skb->ingress_ifindex` 在程序内部分派 slot。

### netns 布局

| netns | 用途 | 包含的设备 |
| --- | --- | --- |
| `netns_switch` | 交换机内部网络 | `<sw>-nX`、`<sw>-mX`、`<sw>-tX`(tap 模式)、`<sw>-dummy`、transit 设备 |
| `netns_ports` | 沙箱端口的初始位置(veth 模式) | `<sw>-pX`,attach 后移入沙箱 netns |
| `netns_mgmt` | 管理服务所在网络 | 管理网卡(如 `eth0`);可省略——mgmt veth peer 留在调用方/主机 netns |
| 沙箱 netns | 沙箱自身 | `<sw>-pX`(veth 模式,从 `netns_ports` 移入) |

### 数据包流向

`--mgmt-extract` 的 CIDR 写入 slot 目的流量分类条件,不是管理 peer 的接口地址。
Connector 创建 veth、设置 MAC/MTU、拉起、挂 TC、写 extraction 并安装 floating
回程路由。接口地址、local route、服务 listener 和 sysctl 由部署负责,确保目标在
管理 namespace 内本地持有或经路由可达。systemd 示例用 MGMT_ADDRS 显式配址([systemd 集成](vswitch-operations_zh.md#systemd-集成))。

**Attachment identity:** 每次 Attach 接受调用方提供的 `generation`。FloatingIP 编码 `(generation << 12) | slot_id`,slot 同时保存该 generation。generation 不匹配不引入独立失败策略,而与 FloatingIP 未解析到当前 attachment 使用同一既有 non-match 路径。`generation_bits=0` 只接受 generation 0,与 `floating_ip_base + slot_id` 完全兼容;通常建议 `generation_bits=4`,即每 slot 16 个 generations。

**沙箱 → 管理服务**(如 169.254.169.254):

| 阶段 | 报文/动作 |
|---|---|
| 沙箱与端口入口 | `src=169.254.1.1, dst=169.254.169.254`;veth 经 sw-pX→sw-nX,TAP 经对应 ingress。 |
| TC 管理匹配 | 匹配 mgmt_cidrs,SNAT 源到 floating_ip,增加 mgmt_tx。 |
| 管理 veth 与服务 | sw-mX→管理 eth0;服务看到 floating 源,如 100.100.96.X。 |

**管理服务 → 沙箱**:

| 阶段 | 报文/动作 |
|---|---|
| 管理回程 | `src=169.254.169.254, dst=floating_ip`;eth0→sw-mX。 |
| TC 管理入口 | 从 `dst-floating_ip_base` 解码 `generation|slot_id`,解析当前 attachment 后 DNAT 目的到 inner_ip,目的 MAC 设为选定端口 MAC,增加 mgmt_rx。 |
| 端口交付 | switch 端口→沙箱 veth peer 或 TAP 队列。 |

**回程路由**:发往 floating IP 的回包必须到管理侧 TC 才能 DNAT。start 覆盖完整 attachment identity 范围:低 12 bit 始终是固定 4096-slot 索引,`generation_bits` 增加调用方 generation 高位;回程前缀为 `/20-generation_bits`,metric=100+index,不替换默认路由:

```text
ip route add <floating_identity_range> dev <mgmt-dev> metric <100+index>
```

floating base 不对齐派生前缀时 identity window 最多跨两个相邻块,两条都装。`generation_bits=0` 保持 legacy /20;`generation_bits=4` 使用 /16 范围而 slot 数仍固定 4096。被路由捕获但不属于实际
floating 范围的地址到达管理设备后,`tc_ingress_mx` 因无匹配 slot 返回 `TC_ACT_OK`,
不执行 sandbox DNAT/redirect;后续由 switch namespace 协议栈及其过滤策略处理,
不是 TC 强制丢包。管理 namespace 留空时,路由位于 caller/Host netns,
仍不替换 Host 默认路由。

**可选管理服务转换**:没有 --mgmt-service 时,extraction 只转换 inner↔floating,
服务目的 IP/端口不变,部署须保证 VIP 可达并正确监听。
`--mgmt-service=<VIP>:<vport>:<targetIP>:<targetPort>` 增加确定性、无状态 TCP/UDP 转换:

| 方向 | 转换与结果 |
|---|---|
| 出向 | 管理匹配后 SNAT inner→floating;forward map 命中则 DNAT VIP:vport→targetIP:targetPort;backend 看到 floating 源。 |
| 入向 | floating 目的定位 slot,DNAT 到 inner_ip;reverse map 命中则 SNAT targetIP:targetPort→VIP:vport;沙箱看到预期服务端点。 |

静态 start 配置形成 mgmt_svc_fwd(`{VIP,vport,proto}`→`{targetIP,targetPort}`)和
mgmt_svc_rev(反向 key/value),使用 hash lookup,无连接跟踪。未命中服务表或非
TCP/UDP 流量走原管理路径。VIP 须匹配 extraction,所有 target IP/port 对全局唯一,
映射仅 IPv4。部署保证 backend 可达;loopback target 需管理设备 route_localnet,
否则内核可能按 martian 丢弃。

**沙箱 → 外部网络**:非管理目的(如 8.8.8.8)进入 port TC 后封装 GENEVE,增加
transit_tx。外层 IPv4 源为 transit_ip、目的为 gateway_ip,UDP 源端口取 inner
选定字段的 hash（见 [GENEVE 隧道](#geneve-隧道)）；locator 编码零基 slot，opaque options 仅随出向发送。
Ether-over-GENEVE 在启用代际隔离时使用 generation 别名作为 inner 源 MAC，否则使用选定端口 MAC，目的为 transit MAC；
IP-over-GENEVE 没有 inner Ethernet header。transit 设备发往 gateway。

**外部网络 → 沙箱**:gateway 返回满足严格 locator 契约的报文。transit TC 恢复
slot,检查分配、ifindex、外层 gateway 源 IP 与 VNI,解封装,按端口重写目的 MAC,
增加 transit_rx 后交付。

两条不变量:

- slot 身份来自 ingress ifindex、floating 目的算术或 configured locator,不来自沙箱自报源 IP/MAC。
- 回程使用选定的 fixed/derived port MAC,与设备/VMM 接收配置一致。

## 数据面

### eBPF 程序挂载点

| 设备 | 挂载点 | 程序 | 功能 |
| --- | --- | --- | --- |
| `<sw>-nX` | TC ingress(shared block 100) | `tc_ingress_nx` | ARP 代答;管理流量提取 + SNAT(含可选 service DNAT);GENEVE 封装;统计 mgmt_tx/transit_tx |
| `<sw>-mX` | TC ingress | `tc_ingress_mx` | ARP 代答;floating→inner DNAT(含可选 service 反向 SNAT);投递;统计 mgmt_rx |
| transit 设备 | TC ingress | `tc_ingress_transit` | GENEVE 解封装;外层源 IP 与 VNI 校验;投递;统计 transit_rx |

GENEVE 内层同时识别 IPv4 与 IPv6(管理平面与 `slot.inner_ip` 为 IPv4)。

### Pinned maps(`/sys/fs/bpf/<sw>/`)

| pin 名称 | 类型 | 规格 | nx | mx | transit | 内容 |
| --- | --- | --- | --- | --- | --- | --- |
| `slots_v2` | ARRAY + MMAPABLE | 4096 × 108 B value(112 B mmap stride) | R | R | R | per-slot 配置;用户态 mmap 后对 `inner_ip` 做原子 CAS 完成分配/释放([slot 分配与状态机](#slot-分配与状态机)) |
| `config` | ARRAY | 1 × 40 B | R | R | R | `switch_mac`/`n_ports`/`floating_ip_base`/Geneve locator/`geneve_encap_eth`/`transit_nexthop`/`port_mac`/发布能力 `features` |
| `metadata` | ARRAY | 1 × 4096 B | – | – | – | JSON 编码的 `SwitchMetadata`,仅用户态读写;新增字段无需重编译 BPF |
| `stats` | ARRAY | 4096 × 80 B | W | W | W | per-slot `mgmt_{rx,tx}` + `transit_{rx,tx}` 包/字节计数,沙箱视角;attach 在 `slots.stats_ready` 中确认清零;清零失败不使 attach 失败,但 Stats 不发布保留的旧计数;detach 保留存储值,不作为当前 attachment 发布 |
| `ifindex_to_slot` | HASH | – | R | – | – | 入口 ifindex → slot_id 反查,仅出方向无法用 IP/UDP 推导时使用 |
| `geneve_opts` | ARRAY | 4096 × 68 B | R | – | – | per-slot 完整序列化 opaque options;TLV locator 不存入此 map |
| `mgmt_svc_fwd` | HASH | 静态 service entries | R | – | – | `{VIP,vport,proto}→{targetIP,targetPort}`,每条 service 按 TCP/UDP 各一条 |
| `mgmt_svc_rev` | HASH | 静态 reverse entries | – | R | – | `{targetIP,targetPort,proto}→{VIP,vport}` |

内核 map 名和 JSON `switch_maps` 的逻辑键仍为 `slots`,当前 pin 路径为 `/sys/fs/bpf/<sw>/slots_v2`。旧 `slots` pin 仅保留查询和管理清理能力,不允许 Attach/Detach。

新 switch 即使没有 service 配置也会创建并 pin 两张 service map。入站 slot 定位
使用算术或固定 locator 布局,不需要通用 slot-index hash/TLV 搜索;管理服务转换
仍有独立 hash lookup。

Stats 在现有 pin 目录 control flock 上取得非阻塞共享锁,并在计数读取前后核验当前 pinned slots map ID,因此绕过 flock 的 force cleanup 也会使本次读取失败. 常规 Attach/Detach 不参与这把锁;Stats 用两次受内核锁保护的计数代次读取包围原子身份读取,发生变化或准备未完成时返回不可用;管理命令保留自己的排他锁. 控制操作占用、map 被替换、清零未确认或 map 读取失败时,整个请求批次返回错误. 多个共享读取可以并发. 显式查询 Free/Reserved 端口返回 `ErrPortNotAttached`;省略端口列表时仅选择 Allocated 槽. 确认清零后的 0 是有效观测;清零失败仍允许 attach 成功,但在后续成功 attach 前返回 `ErrStatsUnavailable`. 不新增第二份归属表.

slot 仍为 108 字节,mmap stride 仍为 112 字节. 只有赢得 owner CAS 的 Attach 才清 `stats_ready`;在尝试当前计数实例 reset 并完成其它准备前，slot 一直保持 dataplane-down。 `stats` 为每槽一个 80 字节 ARRAY value,包含 `bpf_spin_lock` 和内部 64-bit 计数代次. TC 在读取 attachment 字段前取得代次,更新计数时在同一内核锁内验证代次. Attach 在发布 `PORT_F_UP` 前尝试通过 `BPF_F_LOCK` 清零并推进代次；重置成功后，此前已经执行的旧包不能把旧值写回新计数。重置失败使 Stats 不可用，但不阻止普通 Attach 发布 up。 查询要求 up 且 stats-ready,并使用 `BPF_F_LOCK` 保证每对包数/字节数的一致读取. 代次耗尽或重置失败仅使统计不可用,不改变 Attach 的成功条件.

此 map ABI 要求重新创建使用旧 PERCPU_ARRAY 的交换机;不会热替换旧 map 或添加兼容统计路径. 旧实例仍可查询和管理清理;缺少发布 ABI 时 Attach/Detach 明确拒绝,缺少 `geneve_opts` 时不能提供一致 Stats. 计数代次不作为沙箱身份、公开字段或生命周期账本发布. 转发、NAT、GENEVE 和设备交付规则保持现有语义.

### 数据面 ABI

直接以字节偏移读写下列 C 结构的 Go 代码全部隔离在 `pkg/internal/`([内部组织](../CONTRIBUTING_zh.md#内部组织)):字段偏移
变动等同 ABI 变更,Go 与 BPF 两侧必须同步。

```c
struct slot_item {                          // 108 字节,cache-line 优化
    // ── cache line 0 (hot path) ─────────────────────────────────
    __u32 ifindex;                          // offset  0
    __u32 inner_ip;                         // offset  4 — 0=Free, 0xFFFFFFFF=Reserved, 其他=Allocated
    __u32 transit_ifindex;                  // offset  8
    __u32 transit_ip;                       // offset 12
    __u32 transit_gateway_ip;               // offset 16
    __u32 transit_geneve_vni;               // offset 20
    __u8  transit_mac[6];                   // offset 24
    __u8  mode;                             // offset 30 — 0=veth, 1=tap(用户态元数据,BPF 不读)
    __u8  geneve_opts_len;                  // offset 31 — 0 跳过 geneve_opts lookup
    __u32 mgmt_cidr_count;                  // offset 32
    struct mgmt_cidr mgmt_cidrs_0;          // offset 36 (20B) — 内联第一条(热路径)
    __u32 generation;                       // offset 56 — 调用方提供的 attachment generation
    __u32 flags;                            // offset 60 — PORT_F_UP dataplane publication
    // ── cache line 1 (cold path) ────────────────────────────────
    struct mgmt_cidr mgmt_cidrs_ext[MAX_MGMT_CIDR_EXT]; // offset 64 (40B)
    __u32 stats_ready;                      // offset 104 — userspace confirmed current-attach reset
};   // 108 字节;mmap 后按 8 对齐 → 112 字节/槽 → 4096 槽 = 448 KiB

struct switch_config {                      // 40 字节
    __u8  switch_mac[6];
    __u16 _pad;
    __u32 n_ports;
    __u32 floating_ip_base;
    __u32 geneve_port_base;
    __u8  geneve_encap_eth;
    __u8  _pad3[3];
    __u32 transit_nexthop;
    __u8  port_mac[6];                      // 全零 → 派生;非零 → 固定
    __u8  generation_bits;                  // FloatingIP identity 高位;0=legacy
    __u8  features;                         // offset 35 — SWITCH_F_PORT_UP 发布能力
    __u8  geneve_locator;                   // 0=port,1=vni,2=tlv
    __u8  geneve_tlv_type;                  // 精确 8-bit wire type
    __u16 geneve_tlv_class;
};

struct geneve_opts_value {                  // 68 字节
    __u8  len;                              // opaque wire bytes
    __u8  critical;                         // opaque type 中是否存在 0x80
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

原始 slot.geneve_opts_len 只统计 opaque options,不含自动生成的 8-byte TLV locator;
attach/show JSON 则报告总 wire 长度。slot mmap stride 是 112 bytes,C value 是 108。

程序路径检查 Ethernet、相关 IP/header 与 decap 边界,以及 slot 已分配(inner_ip
既非 Free 也非 Reserved)、ifindex 非零、slot_id<n_ports。**外层 transit IPv4**
要求 ihl==5,不能泛化为全部管理/inner-IP 解析路径。transit 回程还校验 gateway 源 IP 与 VNI。

新 switch 使用 `slots_v2` pin,创建必需的 `geneve_opts` map,并声明 `SWITCH_F_PORT_UP`。此 ABI 缺少 `geneve_opts` pin 时直接报错,不能降级为旧实例。`Open` 可以读取旧 `slots` pin 供 status/show 和显式管理清理使用;仅这种旧 pin 允许 options map 为 ENOENT。**缺少发布能力的旧实例不能执行 Attach/Detach,即使使用空 options 和 port locator 也会在修改状态或加锁前报错。** 必须经过管理边界停止、重建后才能执行 attachment 操作。本实现不向活动旧 switch 临时添加 map,也不替换已挂载的 TC program。

## 关键机制

### MAC 派生

交换机使用统一 MAC 命名空间,所有 ARP 代答 MAC 和设备 MAC 都从用户提供的
`switch_mac` 派生。派生公式 `SS:SS:SS:SS:BB:LL`:

- byte0..3 = `switch_mac[0..3]`
- **byte4 (BB)** = `((switch_mac[4] ^ 0x80) & 0x80) | (id >> 8)`
- **byte5 (LL)** = `id & 0xFF`

其中沙箱端口 `id = slot_id`(`0x000`–`0xFFF`),管理网卡 `id = 0x7FF0 + mgmt_idx`。
派生 MAC 的 byte4 MSB 始终是 `switch_mac[4]` MSB 的反位,故派生 MAC 与 `switch_mac`
不冲突,无需额外的 byte4 防碰撞约束;输入仍须是部署设备可用的合法 6-byte MAC。
slot_id 高 4 位放在 byte4 低 4 位,正好支撑
4096 端口。Go 与 BPF 按相同公式各自重算,改公式两侧必须同步。

`--port-mac-addr` 决定端口设备 MAC:

| 模式 | 端口 MAC | 适用场景 |
| --- | --- | --- |
| `fixed`(默认) | 按 `slot_id=1` 派生,所有端口共享同一 MAC | 快照恢复:microVM 可落到任意空闲 slot,无需在 VM 内重配网络 |
| `per-port` | 按各自 `slot_id` 派生,每端口唯一 | 测试/需要网关侧按 MAC 区分 |
| 显式 MAC | 用户指定,所有端口共享 | 特殊兼容需求 |

### GENEVE 隧道

Connector 部署在沙箱 host,外部 Geneve gateway 负责与外部网络互通。两者只约定
Geneve framing、slot locator 与返程验证;locator 标识零基 `slot_id=0..4095`,不是用户
可见的一基 `port=slot_id+1`。opaque options 的业务含义完全属于调用方与 gateway,
Connector 不定义 policy、sandbox 或 tenant schema,也不解析其 data。

封装模式(解封装按 `geneve->proto_type` 自动识别,无须配置):

| 模式 | `proto_type` | 内层 | 用途 |
| --- | --- | --- | --- |
| **IP-over-GENEVE**(默认) | `ETH_P_IP`/`ETH_P_IPV6` | 裸 IP 报文 | 省 14 字节;适合 vswitch-to-vswitch |
| **Ether-over-GENEVE** | `ETH_P_TEB`(0x6558) | 完整以太网帧 | 兼容标准 Linux GENEVE 设备/网关桥接 |

`geneve_locator` 的 wire contract:

| locator | 出站 UDP dst | 出站 VNI | 自动 locator | configured VNI 范围 | 严格返程 |
| --- | --- | --- | --- | --- | --- |
| `port`(默认) | `geneve_port_base + slot_id` | 完整 `transit_geneve_vni` | 无 | `0..0xffffff` | `OptLen=0,C=0`,由 UDP dst 恢复 slot |
| `vni` | `6081` | `(slot_id << 12) \| transit_geneve_vni` | VNI 高 12 bits | `0..0x0fff` | UDP dst=6081,`OptLen=0,C=0`;高 12 bits 恢复 slot,低 12 bits 校验 VNI |
| `tlv` | `6081` | 完整 `transit_geneve_vni` | 首个 8-byte option | `0..0xffffff` | UDP dst=6081,options 恰为唯一 8-byte locator |

VNI locator 固定采用 12/12 layout:

| VNI bits | 宽度 | 内容 |
|---|---|---|
| 23..12 | 12 | slot_id |
| 11..0 | 12 | transit_geneve_vni |

TLV locator 的 `--geneve-tlv-locator=CLASS:TYPE` 是精确 wire class/type。例如
`0102:81` 中 type 是原始 8-bit `0x81`,包含 critical bit;Connector 不自动设置或
清除 `0x80`。locator wire option 固定为 `Class=configured class`,`Type=configured
type`,`Length=1`,`Data=be32(slot_id)`,总长 8 bytes,且始终排在 options 首位。新定义
可优先选用 critical type,但是否设置 critical bit 由协议双方决定。

完整 attach 命令示例见 [`connector-ctl vswitch attach`](vswitch-operations_zh.md#connector-ctl-vswitch-attach);以下维护 wire 契约。

class/type/data 均为十六进制;type 同样是精确 8-bit wire value;data 长度必须是 4
字节整数倍,协议合法的零长度写作 `0102:02:`。Connector 保持 option 输入顺序、data
字节序和重复项,不排序、不去重。TLV 模式禁止 opaque option 与 locator 使用相同 class
及相同低 7-bit type,避免 critical bit 不同但逻辑 type 重复。Geneve base `C` 在 locator
或任一 opaque option 的 `type & 0x80 != 0` 时置 1,否则置 0。

全部 wire options 的固定上限是 64 bytes,包含每个 4-byte option header、opaque data
以及 TLV locator 的 8 bytes。因此 port/vni 可使用 64 bytes opaque options;TLV 模式
最多使用 56 bytes opaque options。opaque options 只用于 Connector→gateway 出站;
不回传给 sandbox。Attach 设置这些选项；`SetPortUp` 可在绑定仍为 allocated/down、
尚未启用时替换它们。已经 up 的端口不支持在线更新选项。

返程采用严格而非通用 TLV parser:port/vni 拒绝任何 option 或 `C=1`;TLV 要求 locator
是第一个且唯一 option,class/type 精确匹配,length=1,data 是范围内 `be32(slot_id)`,
locator option 的 reserved bits 为 0，且 base `C` 与 locator type critical bit 一致。gateway 不得在返程
镜像 opaque options。恢复 slot 后统一校验 slot 已分配、ifindex、gateway source IP 与
configured VNI。

外层 UDP source port 使用从报文字段派生的 hash，映射到 **49152–65535**，
供底层网络做 ECMP/RSS。IPv4 混合源/目的地址和 protocol；TCP/UDP 还加入计算出的
L4 offset 处、通过边界检查的两个 port 字段。IPv6 仅混合每个地址的首尾 32-bit word
及紧邻的 next-header；仅在紧邻头是 TCP/UDP 时加入 ports，不遍历扩展头。
这些字段经 XOR 合并后使用 Jenkins finalizer，并非通用的完整五元组 hash，
也不保证所有流集合都得到不同端口或均匀分布。未配置 locator 等价 `port`；
未配置 opaque options 时，相同输入的默认 port 模式保留旧版 wire 编码。

L2 寻址:外层以太网由 `bpf_redirect_neigh` 经内核邻居子系统解析,eBPF 程序不维护
ARP 缓存；内层（仅 Ether-over-GENEVE）目标 MAC 取 `--transit-mac-addr`（未指定则广播）。
`generation_bits=0` 时，源 MAC 仍为选定端口 MAC。启用代际隔离时，源为
`02:fe:<大端 32-bit attachment generation>`，包括 generation 零。
[原生 Egress 网关](egress_zh.md) 为回程保留该不可变别名。Transit TC 丢弃目的别名中
generation 与当前 slot 不匹配的带标签回包；无标签旧回包保持兼容。交付时恢复实际
端口 MAC，因此 Guest/VMM 接收配置不变。IP 封装没有 generation 别名，其迟到报文
隔离能力仍受现有 wire 身份限制。

抓包命令与字段检查见 [GENEVE 抓包](vswitch-operations_zh.md#geneve-抓包)。

### slot 分配与状态机

并发 attach 下,BPF map 的 Lookup + Update 是两次 syscall,经典 TOCTOU:两个进程同时
读到 slot 空闲,后写者覆盖先写者。解决:`slots` map 启用 `BPF_F_MMAPABLE`,用户态把
整个 array mmap 进进程,对 inner_ip 做 atomic.CompareAndSwapUint32。原子 claim
及常规 Attach/Detach 路径均不持有全局 flock;管理命令之间的协调独立处理([控制操作并发](#控制操作并发))。

| inner_ip | 状态 | 含义 |
|---|---|---|
| 0x00000000 | Free | provision 完成后可分配。 |
| 0xFFFFFFFF | Reserved | 显式 StartReserved/reserve/provision 状态。 |
| 合法真实 inner IPv4 | Allocated | 已 attach。 |

```mermaid
stateDiagram-v2
  [*] --> Reserved: StartReserved
  Reserved --> Free: ProvisionPorts
  Free --> Allocated: Attach CAS
  Allocated --> Free: Detach CAS
  Free --> Reserved: reserve
  Allocated --> Reserved: reserve --force
```

| 操作 | 语义 | CAS |
| --- | --- | --- |
| Attach | Free → Allocated | `CAS(inner_ip, 0, innerIP)` |
| Detach | Allocated → Free | 先发布 dataplane-down 并清零 options hint,最后执行 `CAS(inner_ip, currentIP, 0)`;release CAS 后旧 owner 不再写 slot;不经过 Reserved |
| Reserve | Free → Reserved | `CAS(inner_ip, 0, 0xFFFFFFFF)` |
| Provision 完成 | Reserved → Free | `CAS(inner_ip, 0xFFFFFFFF, 0)` |

失败操作尝试撤销自己的 claim/设备移动,不会覆盖其他 owner。CAS 不等于全部
数据面字段的原子发布,而回滚/设备操作本身也可能失败。调用方应依据操作结果,
在出错后检查并协调实际状态([已知限制](#已知限制))。

### 控制操作并发

**常规 Attach/Detach 不获取全局 flock**。缺少新数据面能力的旧实例在修改状态前报错,必须通过管理流程重建。单个 slot 的归属仍由 CAS 判定,管理 EX 锁不阻塞正常发放/释放路径。

| 操作 | flock | 所有权边界 |
|---|---|---|
| Start / StartReserved / Stop / ReleasePorts | 管理操作之间排他 | 先 reserve 端口,再做全局处理 |
| ProvisionPorts | 管理操作之间排他 | 完成 Reserved 端口准备后,最后发布 Free |
| 常规 Attach / Detach | 无 | Attach 先 CAS 获取;Detach 最后 CAS 释放 |
| 对 Reserved 共享 veth 显式执行 `Detach --from-netns` | 管理排他锁 | 核验两端后归还，保留 Reserved。仅该分支允许反向映射缺失，由下次预置补齐。冲突时拒绝移动。 |
| Reserve / Reserve --force | 沿用管理排他锁 | 先 CAS 到 Reserved,成功后再清理 |
| 缺少新能力的旧 switch,无论是否有 `geneve_opts` | Attach/Detach 直接拒绝,不加锁、不改状态 | 先通过管理流程重建;仍可查询和执行管理清理 |

Reserve/Stop/Provision 在 Attach/Detach 执行期间接管是设计预期,不通过共享锁阻止,也不保证被接管的操作正常完成。观察到接管后不撤销管理状态。**Reserved→Free 是具有严格进出边界的管理动作**,不是可与旧请求、立即复用任意交错的步骤。本合同不扩展处理旧请求跨越整个管理重新开放/再分配过程的序列,不为此新增 owner token、epoch 表或 lifecycle shared lock。

普通 attachment 调用由调用方按同一归属的生命周期排序:Attach 返回端口句柄后才使用或 Detach,Detach 完成后才复用该句柄。Detach 不是取消仍在执行的 Attach,即使 Attach 指定了端口号也一样。多个分配请求仍由 CAS 选出一个胜者;不同 slot 继续并发。非常规管理接管遵守上述独立管理边界,不等待这些调用。

只有 Attach 的 CAS 胜者才写 attachment 配置。原 offset 60 的四字节 padding 保存 `PORT_F_UP`;准备期间保持 down,普通 Attach 最后发布 up。Detach 完成可失败的设备操作,清 publication/options hint,最后 CAS→Free;释放后不再写 slot。Attach 回滚只释放自己的 CAS claim,不执行迟到清理。Reserve 先 CAS 获取管理归属再清理。Provision 在 Reserved 状态完成准备,清 up 后最后发布 Free。

新 switch 通过 `SWITCH_F_PORT_UP` 声明能力,slot map pin 使用 `slots_v2`(输出逻辑键仍为 `slots`)。新 userspace 可打开旧 `slots` 用于查询和管理清理,但 Attach/Detach 对缺少 `SWITCH_F_PORT_UP` 的实例明确报错、要求重建;旧 userspace 不会静默操作新 switch。管理/Stats 的实例检查支持两种 pin 名称。不热替换数据面,不混用不支持新语义的旧客户端。

### 两阶段启动

为支持 Type=notify 与较早提供控制面入口,启动拆成两阶段。

**阶段 1,StartReserved**:校验配置,加载 BPF 并 pin maps,写 config/metadata;
transit auto 寻址的 DHCP 在该阶段执行。mmap slots 并 CAS 置 Reserved;建立 dummy
block anchor、管理 veth/TC/回程路由并写 service maps;移动、配置并拉起 transit
(MTU/IP)。程序由 TC 引用保留。该阶段包括网络/RTNL 操作,没有普适 100 ms 保证。
此时可以查询 status,但 slot 仍处于 Reserved。

**阶段 2,ProvisionPorts**:逐 Reserved slot 创建 veth pair 或持久 TAP,挂共享
port ingress,写设备/管理/transit 字段,再 CAS Reserved→Free。Free/Allocated
跳过;失败 slot 可用 `provision --port=X` 单点修复。

`serve` 的顺序:

1. StartReserved,或重新 Open 兼容的已存在 switch。
2. 启动可选 TAPFD listener;listener 启动失败不能正常发布 readiness。
3. 发送 sd_notify(READY=1),报告初始 status。
4. 异步 provision 端口。
5. 健康检查、watchdog keepalive,处理 listener/provision 失败与终止信号。
   SIGTERM/SIGINT 退出进程,不拆除 switch 数据面。

依赖服务可在 READY=1 后启动,但必须处理端口暂不可用并重试;systemd 进程就绪
不等于所有端口已经 Free。`Ready` Condition 同样跳过 Reserved slot 的设备检查,
应按 [`connector-ctl vswitch status`](vswitch-operations_zh.md#connector-ctl-vswitch-status) 检查容量或目标 slot。Reserved slot 可能在后续未 provision 设备检查之前
就因所有权 CAS 失败而拒绝分配,调用方也须处理这种分配失败。

### 端口模式:veth 与 tap

每个 slot 在 `slot_item.mode` 记录端口类型。该字段纯属用户态元数据,BPF 数据面不读——
两种模式数据路径完全相同(同样的 TC ingress 程序,同样按 ifindex 路由),差别只在
控制面走哪条 attach/detach/open-port 逻辑。

|  | **veth**(`mode=0`) | **tap**(`mode=1`,CLI 默认) |
| --- | --- | --- |
| 交换机端设备 | `<sw>-nX`(veth 对端) | `<sw>-tX`(持久 tap,`TUNSETPERSIST`) |
| 沙箱端 | `<sw>-pX`(attach 时移入沙箱 netns) | 无设备——沙箱经 `SCM_RIGHTS` 拿 fd |
| `--port-netns` | 必需 | 不需要(tap 留在 switch netns) |
| attach | slot claim/control 更新，并可把 `<sw>-pX` 移入沙箱 netns | slot claim/control 更新；没有已 provision 的 ifindex 时拒绝 |
| detach | 释放 claim，按配置检查/移回 peer；可显式跳过 | 释放 claim，不移动 TAP |
| 取 fd | n/a | `open-port`([`connector-ctl vswitch open-port`](vswitch-operations_zh.md#connector-ctl-vswitch-open-port))或 `attach --open-port` |

模式切换:`provision --mode=<new>` 在 Reserved slot 上先创建新模式设备 → commit 新
`slot.ifindex` → 再删旧模式设备(新旧设备名不冲突,可短暂共存)。

**核心不变量**:attach 和 detach 永远不创建/删除设备(两种模式皆然)。设备生命周期由
`provision`（创建）与 `stop`/`stop --force`（删除）拥有；`ForceCleanup` API 仅
unpin maps，可能留下设备/TC 引用。CLI `stop --force-clean` 先尝试正常 Stop，
只在识别到交换机损坏错误后采用该兜底（见[stop 与恢复](vswitch-operations_zh.md#connector-ctl-vswitch-stop)）。`--skip-device` 控制允许的设备移动/检查，不会把 attach 变为设备 provision 操作。

### tap fd 交接

交接遵循 [tapfd_zh.md](tapfd_zh.md) 的厂商无关协议(`SCM_RIGHTS` + NUL 结尾 `key=value`
元数据 + `TAPFD_SOCKET` 获取契约),协议规格独立可读,第三方 VMM 据此即可对接。本节
只记录 connector 作为 provider 实现的具体取舍。

**元数据字段**([Metadata payload](tapfd.md#metadata-payload)):除必填 fd= 外,发送 mac(选定端口 MAC,须 mirror
到 VMM virtio-net 接收配置)和 ip(真实 inner IP)。slot 分派使用 ifindex,不靠
该 MAC 识别。还附扩展
字段 `port`(1-based slot 编号,仅供诊断,consumer 可忽略):

```
port=1 mac=02:00:00:00:80:01 ip=169.254.1.1 fd=1\0
```

consumer 经 `TAPFD_WANT_NETNS` 请求时([Requesting a netns descriptor: `TAPFD_WANT_NETNS`](tapfd.md#requesting-a-netns-descriptor-tapfd_want_netns)),在 tap fd 之后追加 switch
netns 的 fd 并置 `netns_fd=1`,供 consumer `setns(2)` 进入该 netns 操作设备本体。

**provider helper 行为**:`open-port` 读 `TAPFD_SOCKET`(`fd=N` 或路径),进入 switch
netns，默认使用 `open(/dev/net/tun)` + `TUNSETIFF(IFF_TAP|IFF_NO_PI|IFF_VNET_HDR)`——fd 带
virtio-net header,主流 virtio VMM 的预期帧格式;vnet_hdr 是本次 attach 的属性,与
持久设备的创建标志无关。显式指定 `TAPFD_FRAMING=ethernet` 时交付[原始以太网帧](tapfd_zh.md#fd-的-tun-flags)。发送后关闭本地 fd 并退出;TUNSETPERSIST 保留设备,
队列仍随 descriptor 引用生灭,后续 consumer 可按 provider 契约请求新交接。
attach --open-port 在 transfer 失败后尝试以 SkipDevice detach,保留已 provision 的
TAP。清理出错时不能保证 slot 干净;重试前应检查/协调状态。复用 slot 前应先停止
并关闭之前的 VM/队列 consumer。

**前置校验**(触碰 socket/tap 之前即拒绝):slot 必须是 tap 类型、已
provision(`ifindex != 0`)、已 attach(inner IP 为真实 IP,故 `ip` 字段总是真实值)。
交换机未运行 → 退出码 `3`。

**接收方**:第三方实现 [Descriptor handoff wire protocol (normative)](tapfd.md#descriptor-handoff-wire-protocol-normative) 即可;本仓提供 Go 参考库 `pkg/tapfd`
(`RecvFd`/`RecvFds`/`RecvFdsWithNetns`)与源码树示例 `examples/tapfd_receiver/`。
普通 Unix 字节流 listener 并不等于实现了 SCM_RIGHTS 接收。

### 借用 Linux 主口

在 Worker 上使用 `--transit-dev=eth0 --transit-dev-mode=shared`，或在配置文件中写 `transit_dev_mode: shared`。保留默认 `managed` 可继续使用专用设备、无 Transit 或本地 `egress link`。共享模式要求主口在调用方网络命名空间中已启用并配置 IPv4，交换机位于独立命名空间。启动、挂接、启用端口、查询状态和停止时都要使用主口所在的命名空间。

- `transit_dev_addr` 省略或设为 `auto` 时，每次 Attach 和 SetPortUp 按实际 Gateway 选路。回程外层目的地址必须匹配该端口选用的源地址。静态值核对现有地址、前缀和下一跳。实际下一跳改变时，仅受影响的端口停止发送，`vswitch status` 会列出端口。路由恢复后即可继续转发。Linux 继续管理主口、邻居、地址、路由、MTU 和卸载设置。
- `transit_dev_mtu` 只限制上限。共享模式创建的 TAP 和 veth 默认使用 1500 与链路预算中的较小值，也可用 `--mtu` 指定更小的值。1500 字节上联使用 Ether 封装时默认端口 MTU 为 1436，TLV 为 1428。目的路由 MTU 更小或携带额外 options 时，须提前调小端口。Attach 和 SetPortUp 发布端口前，以私有入接口、所选源地址及完整封装长度检查转发设备和路由 MTU。检查使用仅通过 `BPF_PROG_TEST_RUN` 运行的 XDP 程序，不挂载到网卡。固定模式还要核对下一跳。只有已发布的端口参与路由健康检查。即使多个端口共用同一 Gateway，状态检查也会按各自的实际 MTU、封装和选项长度重新核算。
- 源地址查路由得到的 MTU 会限制端口预算。对于**仅按私有入接口**命中的策略路由，额外限制遵循 Linux 转发语义。默认 `ip_forward_use_pmtu=0` 时，在这条路由上单独配置普通 `mtu 1300` 不会将 1500 字节链路的转发上限降至 1300，`mtu lock 1300` 会生效。若系统已设为 1，两者都生效。需要确定上限时可配置 `transit_dev_mtu` 或锁定路由 MTU。Connector 不修改宿主全局设置。
- 即使没有来宾，`status --ready` 也会检查借入主口的载波。短暂断链期间保留 UDP 租约和已有 Slot。`bpf_redirect` 兼容路径还要求交换机内私有接收端的 MTU 为 65535。若启动在激活阶段中断，保留原命名空间，确认没有来宾后再用 `stop --force` 回收已记录的设备对。释放端口和最终清理均先核验调用方和实际打开的交换机命名空间。名称复用时保留记录，恢复原句柄后重试。首份记录标识块锚点和管理链路，即使只预留端口也能回收。Attach 和 SetPortUp 在发布带 Transit 网关的端口前复查接收程序及兼容路径的 MTU。
- 共享 Worker 按交换机代次为持久 TAP 设置别名，为 veth 的交换机端设置 MAC，来宾 MAC 保持不变。复用和删除前核验设备身份及 veth 对端。已移入来宾空间的对端请先用 `detach --from-netns` 归还。名称、索引、标记、组、对端或管理口及锚点身份冲突时，先恢复原设备，或移除已确认无关的占用设备，再重试。`--force` 也会执行核验。若旧版共享交换机缺少端口标记，升级前请用原版本排空和停止。
- 预置时先核对接口索引到 Slot 的反向映射，再发布端口。中断后可对仍处于 Reserved 的端口重试预置，缺失的映射会补齐，指向其他 Slot 的映射会保留并报错。已发布端口的映射缺失或冲突时，就绪检查失败。
- 就绪与准入会核对共享端口交换机端的管理状态 UP、TC 入口块和记录的 IngressNX 程序，无需已有载波。重试预置可拉起归属已核实的 Reserved 端口。没有记录程序 ID 的旧共享交换机需排空并重建后再接收新挂接。若现有 qdisc 冲突，先恢复正确绑定再重试。普通回收发现仍有在途挂接占用端口时，返回 `ErrPortsInUse` 并保留设备。停止前应等待在途操作完成。
- 若强制预留在 veth 对端已移动后接管了端口，可用 `detach --from-netns` 将核验通过的对端归还原端口命名空间。端口保持 Reserved，重新预置后才可使用。归还位置存在同名设备时应先解决冲突。
- 接收端独占 `geneve_port_base + slot_id` 或固定的 UDP 6081。为每个主口地址和端口预留 socket 和文件描述符，避免与同址 NAT 共用端口。启动期间还需为跨进程交接预留文件描述符，每台交换机另需一个描述符用于确认释放。即使 TAP 已改名，Stop 仍会等待 UDP 端口及分片归属释放。持有进程 `connector-uplink-guardian` 与交换机同寿命，服务管理器须保留它。持有者退出后端口可归还 Linux，旧 TC 规则失效。状态显示不可用时先排空并 stop，再重建交换机。升级或降级经过共享模式时也应先用创建版本 stop。
- 需要 TC、BPF socket local storage、`redirect_neigh`、veth、`/dev/net/tun` 和私有 veth 的 IPv4 转发开关写权限。只在这个私有设备上启用转发以检查出站路由。跨命名空间优先使用 `redirect_peer`，内核明确缺少该 helper 时使用普通重定向。保留主口已有 TC 规则，未归属流量继续后续分类。已有规则若提前终止处理，须先协调优先级。
- 同一网络命名空间、ifindex 和 IPv4 地址只允许一个独立的 Connector 实例负责分片重组，即使端口集合互不相交。每个地址需为未连接的抽象 Unix 套接字额外预留一个文件描述符。同一网关内 Geneve 和 Pool 仍可复用该地址。
- 共享主 IP 的 UDP 分片经私有 TAP 重组后从原主口重新分类。每个上联最多 128 个并发数据报，载荷缓冲区约 8 MiB，超时两秒。重叠、越界和超限报文丢弃。

### MTU 校验

GENEVE 封装增加报文长度,必须保证
`transit_mtu >= port_mtu + base_overhead + wire_options_len`:

| 模式 | overhead |
| --- | --- |
| IP-over-GENEVE | ETH(14) + IP(20) + UDP(8) + GENEVE(8) = **50** |
| Ether-over-GENEVE | 上述 + 内层 ETH(14) = **64** |

新建 managed 交换机接管专用 Transit 前，须在 `transit_dev_addr` 中填写 IPv4 地址、
前缀和下一跳，或显式选择 `auto` 通过 DHCP 获取地址。复用交换机时可以沿用已有租约。
就绪检查会核对端口入口块和专用 Transit 入口的转发程序，仅有统计程序不能通过检查。

复用时，指定的数值必须与 Transit 的实际 MTU 一致。选择 `auto` 时，实际 MTU 必须
覆盖已预置端口和完整选项开销。省略该项沿用现值。需要修改时，先排空再重建。

上述是实现采用的配置校验 budget。TLV 即使没有 opaque options 也至少多 8 bytes。
**managed 模式下两阶段 provision 不把 --mtu 传给新建 TAP/veth 端口**:BPF SwitchConfig 无
MTU 字段,provision 以 kernel defaults 创建设备。请求值用于管理设备与初始 transit
budget 检查;必须读取实际端口 MTU,不能假定 flag 已设置端口。`--transit-dev-mtu`:未指定——不改 transit
MTU,启动时至少校验 fixed locator overhead;`auto`——自动设为
`port_mtu + base_overhead + 64`,保证之后任意合法 Attach 不需调整活动设备;数字——设为
该值并验证 fixed overhead。显式请求值可用于资源创建前的固定 budget 检查;
未给时,Reserved 端口尚不存在,启动使用已发现设备或默认值。请求值可能与之后
的实际端口值不同,不能只依赖初始检查。使用前核对实际 port/transit MTU;部署若
显式修改端口 MTU,还须同步 peer/Guest 配置。接口 MTU 设置也不会扩大物理 underlay。

Attach 的 total wire options 非零时,在移动 veth 或交付 tap fd 前再次读取所选端口与
transit 设备的实际 MTU,按本次总长校验;TLV 模式的固定 8-byte locator 也包含在内。
失败时保持 options hint 为零并尝试释放 CAS claim。错误同时给出 port MTU、transit MTU、
base overhead、options overhead 与 required MTU,例如:

```
transit device eth1 MTU 1570 is too small for port sw0-n1:
  port MTU 1500 + base GENEVE overhead 64 + options overhead 12 = required MTU 1576
```

### DHCP 网关推算

`--transit-dev-addr=auto` 时,StartReserved 阶段在 transit 设备 up 之后执行 DHCP:
响应含 Router Option(3)则直接采用;不含网关则推算子网首个可用 IP 作为网关(如
`192.168.1.100/24` → `192.168.1.1`)并打印提示——处理私有 DHCP 服务器只下发 IP 不
下发网关的情况。但推算不证明该地址确有 router;网络不符合该假设时应配置显式 gateway。

### 延迟启用端口

数据面单次读取现有 up 位并掩码为 0/1。down 分支退出后,使用基础 BPF 指令计算 `pointer + up - 1`: up=1 时地址不变,但读取地址实际依赖 up 的读取结果。slot 字段和独立的 GENEVE-options value 都通过依赖指针读取,管理 DNAT 在 gate 后重新读取 InnerIP。内联汇编防止 LLVM 将依赖折叠为常量,测试同时检查生成指令和内核重写后的指令。该机制在 AMD64/ARM64 上与用户态 release 发布配对,属于依赖读序,不是通用 acquire 屏障;不需要原子读改写、额外锁或提高 Linux 基线。参见 [Linux 地址依赖说明](https://www.kernel.org/doc/html/latest/core-api/wrappers/memory-barriers.html)。没有新增 slot 字段或 attachment 锁。现有 config capability byte 增加 `SWITCH_F_DEFERRED_UP`;AdminDown/SetPortUp 在修改前拒绝旧读侧(包括未重建的 #81 switch),要求管理重建。#81 实例上的普通 Attach 不变。

`AttachOptions.AdminDown` 默认 false。为 true 时,Attach 仍分配端口、完成初始配置、初始化本 attachment 的统计实例并返回正常资源,但不发布 `PORT_F_UP`。它是 **Allocated/down**,不是 Free 或 Reserved。初始 InnerIP 必须是 IPv4,且不能为表示归属状态的 0.0.0.0 或 255.255.255.255。

Attach 返回后,owner 可先交付 TAP FD,再调用 `SetPortUp(PortUpOptions)` 完整替换最终 InnerIP/transit/GENEVE 配置,最后发布 up。nil gateway/MAC、VNI=0 和空 options 表示替换/清空初始值,不是保留旧值的补丁。复用 Attach 的 locator/VNI/options 及非零 wire-option MTU 约束。已 up 端口直接拒绝,不提供在线更新或 SetPortDown。

InnerIP A→B 不改变 slot、ifindex、TAP 设备/FD、端口 MAC、调用方 attachment generation,也不改变统计 counter generation/readiness。FloatingIP 仍为 `floating_ip_base + (generation << 12) + slot_id`。SetPortUp 不重置统计;down 流量不计数,现有 Stats 在 down 时返回不可用,而非伪造零值。Attach 统计重置失败时,SetPortUp 不会将旧计数变成有效观测。

同一 attachment 由 owner 顺序调用:等待 Attach 返回,再 SetPortUp,再 Detach;不能重叠两个 SetPortUp 或用 Detach 取消执行中的 SetPortUp。不同 slot 可并发。SetPortUp 不持 EX/SH/per-slot 锁,不增加 CONFIGURING 或 owner token。管理接管仍允许,Reserved→Free 仍有严格管理边界;归属检查用于检测已观察到的接管,不是与管理操作组成原子事务。

参数/map/MTU 失败保留 down,可重试或 Detach。成功发布后响应丢失不是回滚:可通过 `show slots` 检查(已分配且 down 时输出 `admin_down: true`)。已交付 FD metadata 是交付时快照,修改 connector InnerIP 不会自动配置 guest。owner 应通过 runtime 通道先使 guest 配置与最终地址一致,不能依赖被阻断的管理网络。旧 pinned switch 仍不支持 attachment 操作;延迟启用流程不支持旧 TAPFD provider。

## 安全与隔离

### 威胁模型

Connector 是 MicroVM 外的纵深防御层,VMM 仍是 Guest 的主要隔离边界。沙箱代码
可能恶意;Host 控制调用方、管理服务与外部 gateway 必须受部署策略约束。

| # | 威胁 | 机制与边界 |
|---|---|---|
| T1 | 沙箱伪造源 IP/MAC 作为端口身份 | slot 来自 ifindex、floating 目的或 locator,出口 MAC 受控;不等于对全部 inner 字段实现外网 anti-spoofing 策略。 |
| T2 | 本地直接 sandbox→sandbox 转发 | 无 port→port TC 分支;出向只进入 mgmt/transit,经 gateway/管理服务的访问另需策略。 |
| T3 | 非预期 GENEVE 回程来源 | 校验 gateway 源 IP、locator、VNI;IP/VNI 匹配不是密码学认证,仍需信任 underlay/gateway。 |
| T4 | ARP 广播穿越本地端口 | port ARP request 被交换机消费并回复本端口,不桥接给其他 sandbox。 |
| T5 | 控制进程崩溃导致转发停止 | TC 引用、pins 和完整内核网络资源超越进程生存;serve 可重新 Open([资源生命周期与崩溃恢复](#资源生命周期与崩溃恢复))。 |
| T6 | 并发 attach 重复分配 | mmap CAS 决定 owner；管理操作使用独立的 flock，常规 Attach/Detach 不取得该锁。 |

### 隔离不变量

1. **无直接 port→port 路径**:本地程序没有将一个 sandbox ingress 桥接到另一个的分支。
2. **交换机拥有 ARP 回复**:消费端口 ARP request,构造回复交回本端口,不向其他端口广播。
3. **源 MAC 受控**：转发 Ethernet header 使用 switch/选定 port MAC 或 generation 别名，不把沙箱源 MAC 当 slot 身份。
4. **回程受限**:按 locator 恢复 slot;未分配/无 ifindex、gateway 源 IP 或 VNI 不匹配时,
   不进行 sandbox 解封装/投递。当前不匹配分支返回 `TC_ACT_OK` 给 namespace 协议栈,
   不承诺在 TC hook 丢包。
5. **管理 NAT**:出向源改 floating,入向目的改 inner。该性质指 packet header,不隐藏应用可能写在 payload 中的 IP。

这些是局部数据面性质,不授权任意 gateway/管理 backend 流量,也不代替它们的访问控制。

sandbox 投递与 `TC_ACT_OK` 的区别见
[tc_ingress_mx / tc_ingress_transit](../bpf/switch_kern.c)。namespace 协议栈的
路由/过滤仍由部署负责。

### 所需权限

特权测试/部署基线是具有所需能力的 root。精确能力裁剪取决于内核、BPF 策略、
namespace 所有权和 pin 文件权限;下表描述相关检查,不是已证明的最小能力集合。

| 操作 | 权限考虑 | 原因 |
|---|---|---|
| start/serve | namespace 进入/设置与旧 BPF 路径需要 CAP_SYS_ADMIN;网络/TC 需要 CAP_NET_ADMIN,现代 BPF 加载还有 CAP_BPF 相关检查。 | 加载、pin、setns、配置 links/TC。 |
| attach/detach/provision/open-port | 相关 namespace/设备权限及 map/pin 访问。 | mmap/CAS、移动/配置设备、打开 TAP 队列。 |
| stop | CAP_NET_ADMIN,以及通常为 CAP_SYS_ADMIN 的 namespace 权限和 map/pin 访问。 | 清理 TC/设备并 setns 移回 transit;CAP_BPF 单独不授权 setns。 |
| status/stats/show | pinned-map 与内核 BPF 访问;namespace/设备检查还可能有额外要求。 | 读 map、检查状态。 |

Linux 5.8+ 将部分 BPF 权限分离到 CAP_BPF,但不替代所有 CAP_SYS_ADMIN 检查。
TC/设备管理仍需对应网络权限。

### 已知限制

| # | 限制 | 处理 |
|---|---|---|
| L1 | inner_ip CAS 早于全部 transit/options 更新,不是数据面多字段原子事务;没有有界 1µs 窗口或无条件丢包保证。 | 复用前停止/关闭原 consumer,新 consumer 等 attach 成功再使用;失败后核对状态,协议处理暂态丢包。 |
| L2 | detach 前外部销毁 sandbox netns,可能设备已消失但 slot 仍 Allocated。 | 确认旧 consumer 已退出并核对所有权/设备;按剩余状态使用明确的 detach --skip-device 或 forced stop。容量受 MAX_PORTS 限制。 |
| L3 | 物理 transit 故障 | 仅在已有上游冗余时可依赖它;Connector 自身只有单 transit。managed 启动要求 DOWN,防止接管活跃网卡。 |
| L4 | MAX_PORTS=4096 | 扩大容量需同步 BPF/Go 边界和固定 12-bit locator ABI,不只是修改一个常量。 |
| L5 | 宽 extraction CIDR 引入非预期管理流量,slot 合计只容纳三个 CIDR。 | 使用 /32 等窄匹配并检查实际 slots。 |
| L6 | mgmt-service target 不可达,特别是 loopback。 | 校验 VIP/extraction 与 target 唯一性,部署仍需路由/listener/loopback route_localnet。 |
| L7 | 旧 switch 缺少发布 ABI,或当前 switch 缺少必需的 geneve_opts map | Attach/Detach 在修改状态前拒绝;经管理流程查询、停止并重建。无旧 attachment 回退、无在线 map/program 迁移。 |
| L8 | managed 模式的 --mtu 不传播到新 provision 的 TAP/veth 端口 | 检查实际设备 MTU 与完整 underlay budget([MTU 校验](#mtu-校验));初始检查或旧版帮助文字不证明端口值已生效。 |

## 可靠性

### 资源生命周期与崩溃恢复

| 资源 | 持久化机制 | 控制面进程崩溃后 |
| --- | --- | --- |
| BPF 程序 | TC filter refcount | 保留 |
| BPF maps | bpffs pin `/sys/fs/bpf/<sw>/` | 保留 |
| veth / tap / dummy / transit | 内核 netns | 保留 |
| flock | 进程退出自动释放 | 不阻塞下次 start/stop |

`serve` 崩溃 → systemd `Restart=on-failure` → 新进程 `Open(switchName)` 经 bpffs
重新挂接现有 maps + programs → ProvisionPorts 跳过已 Free/Allocated 的 slot →
继续控制/provider 服务。只有控制进程重启、底层资源完整时,既有转发可继续。
namespace/设备删除、map 损坏、Host 重启或 ABI 不兼容是其他故障,不在此保证内。

## 性能特征

数据面测量需记录源码/二进制版本、宿主及 Guest kernel、CPU/NUMA 放置、NIC/veth 拓扑、MTU、offload/GRO/GSO、包大小、流数、负载和失败。小包包速与大块 TCP 吞吐衡量不同成本；归因前应区分 BPF、namespace/veth 与隧道开销。

控制面测量需明确 Start/StartReserved/Provision/Attach/Detach/Stop、请求/可用端口数、kernel/RTNL 条件及真实完成信号。就绪由 [两阶段启动](#两阶段启动) 的生命周期顺序与 Conditions 判定，不能依赖固定延迟。

使用[维护中的测试入口](../CONTRIBUTING_zh.md#测试)与 [项目性能方法](https://github.com/kuasar-sandbox/kuasar-sandbox/blob/main/docs/performance_zh.md)；缺少固定输入与原始证据的历史数字不构成当前容量或时延基线。

## See Also

- [tapfd_zh.md](tapfd_zh.md):完整 provider/consumer fd 交接契约。
- [Sandboxer Runtime](https://github.com/kuasar-sandbox/sandboxer/blob/main/docs/runtime_zh.md):
  sandbox-ctl 经 TAPFD helper 消费网络队列。
- [RFC 8926](https://www.rfc-editor.org/rfc/rfc8926):GENEVE framing。
- [Linux commit fc9702273e2e](https://github.com/torvalds/linux/commit/fc9702273e2edb90400a34b3be76f7b08fa3344b):
  BPF_MAP_TYPE_ARRAY 的 mmap 支持。
- [sd_notify](https://www.freedesktop.org/software/systemd/man/sd_notify.html):systemd Type=notify 集成。
- [cilium/ebpf](https://github.com/cilium/ebpf)、[vishvananda/netlink](https://github.com/vishvananda/netlink):实现使用的 Go 库。

开发、测试层次与源码组织见[贡献指南](../CONTRIBUTING_zh.md)。
