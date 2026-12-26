[English](tapfd.md) | [简体中文](tapfd_zh.md)

# TAPFD 文件描述符交接协议

某些虚拟化网络方案中,网络接口(一个 tap 设备)由 **provider**(交换机/网络后端)创建并
管理,而 **consumer**(VMM/编排器:cloud-hypervisor、Firecracker、QEMU 等)需要拿到它来
驱动 virtio-net。本协议让 provider 通过一次**文件描述符交接(fd handoff)**,把已绑定该
tap 的队列 fd 连同必要元数据经 unix 套接字交给 consumer,免去"按名打开 + 另行查询配置"。

协议自洽:双方据此对接,无需了解对方的内部实现。[句柄交接](#句柄交接-wire-协议normative)、[动态获取](#动态获取契约normative)与[持久 provider 请求](#持久-provider-socketnormative)为 **normative**;规范性关键词**必须/禁止/应当/不应/可**对应 RFC 2119 的
MUST / MUST NOT / SHOULD / SHOULD NOT / MAY。consumer 如何在自身配置中建模网络
(YAML/JSON 格式、L3/路由/DNS 等字段)是 consumer 的实现细节,不属于本协议。

参考实现:`connector-ctl vswitch open-port` 与`connector-ctl tapfd get` 子命令 是 provider 实现
([open-port](vswitch-operations_zh.md#connector-ctl-vswitch-open-port)、[tapfd provider](vswitch-operations_zh.md#connector-ctl-tapfd-get));Go 参考库
`github.com/kuasar-sandbox/connector/pkg/tapfd` 覆盖收发两侧;可运行的
consumer 示例见源码树 `examples/tapfd_receiver/`。

## 概述

### 角色

- **provider**(发送方/sender/helper):打开 tap 队列 fd 并经套接字发出的一方。
- **consumer**(接收方/receiver/VMM):接收 fd 并据元数据配置网卡的一方。
- **runtime**:consumer 侧负责建立套接字、按 [动态获取契约(normative)](#动态获取契约normative) exec helper 的编排逻辑。

### 分层

| 层次 | 职责 |
|---|---|
| FD 交接 | 已连接 Unix stream；一次 SCM_RIGHTS 传输同时携带以 NUL 结尾的元数据。 |
| 动态获取 | Runtime 执行 helper 并提供 `TAPFD_SOCKET`；结合 helper 退出状态与超时判断操作完成。 |
| 持久 provider | 常驻 listener 接受版本化请求，返回状态、元数据及适用的 FD。 |

直接交接使用 **FD 交接层**。执行 helper 的 consumer 还须实现**动态获取层**；
连接常驻 provider 的 consumer 还须实现其[请求/状态封装](#持久-provider-socketnormative)。
listener 常驻不免除该封装要求。

## 当前参考实现的限制

下文规范定义互操作契约，不表示当前每个 helper/parser 都完整执行了每项要求：

| Provider | 当前行为 |
|---|---|
| `vswitch open-port` | 发送交换机选定的 MAC/IP，将 queue 设为非阻塞，并支持按请求追加 netns FD。 |
| `tapfd get` | 使用非阻塞队列，不处理 `TAPFD_WANT_NETNS`。MAC/IP 来自可选的调用者参数，IP 可为 CIDR 文本。这些差异不重新定义推荐的 wire 字段或 queue 模式。 |

`pkg/tapfd.ParsePayload` 采用宽松解析：接受缺失 NUL、缺失/为零的 `fd`、
任意空白，以及未校验的 MAC/IP 字符串。接收器只在 `fd` 非零时校验声明计数。
ancillary 缓冲区容纳**总共八个描述符**，包括可选 netns FD。接收器拒绝辅助数据截断或缺少 NUL 的交接，并在这些错误以及元数据或计数错误时关闭已收集的 FD。

不要把这些 helper 当作面向不可信 peer 的严格校验器。严格接收器须落实帧/计数
要求，拒绝不完整或截断输入，并在失败时关闭全部已收引用。下文单次调用约定
不代表 `SOCK_STREAM` 普遍保证消息边界；当前库不重组分段到达的元数据记录。
见[接收器源码](../pkg/tapfd/recv.go)与[payload parser](../pkg/tapfd/payload.go)。

## 句柄交接 wire 协议(normative)

### 传输

- provider 与 consumer 之间**必须**为一个已连接的 `AF_UNIX`、`SOCK_STREAM` 套接字。
- 一次成功交接由**单个** `sendmsg(2)`/`recvmsg(2)` 完成:携带 fd 的 ancillary 数据与
  元数据 payload 在同一条消息中。
- 套接字的建立方向(谁监听、谁拨号、或是否为 `socketpair` 继承)不属于本层,见 [动态获取契约(normative)](#动态获取契约normative)。

### fd 传递

- provider **必须**通过 `SCM_RIGHTS` 携带**至少 1 个** tap 队列 fd,并在 payload 的
  `fd=` 中声明个数。一次交付多个 tap fd 即多队列:consumer 收取全部 N 个。
- 被传递的 tap fd **必须**是对 `/dev/net/tun` 按[协商的 TUN flags](#fd-的-tun-flags) 绑定到目标 tap 设备得到的队列 fd。
- provider **应当**以非阻塞模式(`O_NONBLOCK`)交付该 fd:tap 队列只有在 `TUNSETIFF`
  之后才被内核登记进 poll,使用带运行时轮询的语言(如 Go)的 consumer 依赖此点。
- **可选的 netns fd**:provider **可**在全部 tap fd **之后**再追加 netns fd(个数由
  payload 的 `netns_fd=` 声明,0 或 1),交给需要进入 tap 所在 network namespace 的
  consumer(见 [元数据 payload](#元数据-payload)、[netns fd(可选)](#netns-fd可选))。netns fd 永远排在 ancillary 的**末尾**,故 ancillary 内
  fd 总数 = `fd` + `netns_fd`。
- 交接成功后,provider **应当**关闭其本地 fd;consumer 此时持有这些引用
  (生命周期见 [生命周期与幂等](#生命周期与幂等))。

### 元数据 payload

payload 为单行 ASCII 文本,由空格分隔的 `key=value` 组成,**必须**以单个 `NUL`(`0x00`)
结尾:

```
port=1 mac=02:00:00:00:80:01 ip=169.254.1.1 fd=1\0
```

**帧规则**:

- consumer **必须**扫描第一个 `NUL`,仅解析其之前的字节,并**必须**忽略其后的任何字节。
- token 内以**第一个** `=` 分隔 key 与 value;value 可包含其后的 `=`;不含 `=` 的
  token 为非法。
- payload(含结尾 `NUL`)**不应**超过 **512 字节**;consumer **应当**以 ≥512 字节缓冲区
  执行 `recvmsg`。
- consumer **必须**按 key 解析、**不应**依赖字段顺序。

**字段**:

- **必填** —— `fd`:本条消息 `SCM_RIGHTS` 携带的 **tap 队列 fd** 个数(十进制,≥1)。
  它既满足内核"`SCM_RIGHTS` 须伴随非空数据"的要求,也供 consumer 交叉校验(见 [接收方算法(参考)](#接收方算法参考))。
- **推荐可选** —— provider 需要传达下列信息时**应当**使用这些约定名称,consumer 识别后
  **应当**采用:

  | key | 格式 | 含义 |
  | --- | --- | --- |
  | `mac` | `xx:xx:xx:xx:xx:xx` | provider 为该接口分配的 MAC。provider 可能据此识别该接口的流量,consumer 与之不一致可能导致丢包。 |
  | `ip` | IPv4 点分四段 | 接口的 L3 地址。 |
  | `port` | 十进制整数 | provider 侧端口/槽位标识,仅供诊断/回查(扩展字段,consumer 可忽略)。参考实现(`pkg/tapfd`)总是把它作为元数据行的**首个** token 发出。 |
  | `netns_fd` | 十进制整数(0 或 1) | 紧跟在 tap fd **之后**追加的 netns fd 个数;缺省/`0` 表示未附带。非 0 时,ancillary 的**最后** `netns_fd` 个 fd 为 tap 设备所在 netns 的引用(见 [netns fd(可选)](#netns-fd可选))。consumer 据此把 ancillary 切分为前 `fd` 个 tap fd 与后 `netns_fd` 个 netns fd。 |

- **扩展** —— provider **可**加入任何其他 key;consumer **必须**忽略其无法识别的 key。
  `netns_fd` 是一个可选特性:consumer 在需要跨 netns 操作时请求它,provider 按自身实现
  决定是否提供(见 [netns fd(可选)](#netns-fd可选))。

### 接收方算法(参考)

1. 以 ≥512 字节的数据缓冲区与可容纳预期 fd 数的 ancillary 缓冲区执行一次 `recvmsg`
   (ancillary 至少应能容纳 8 个 `int`,以兼容多队列 + 末尾 netns fd)。
2. 从所有 `SOL_SOCKET / SCM_RIGHTS` 控制消息中**收集全部** fd——即使预期只有 1 个,
   也要全收以免泄漏。
3. 在数据缓冲区中扫描首个 `NUL`,解析其前的元数据行。
4. 若实际收到的 fd 总数与 `fd` + `netns_fd`(缺省视 `netns_fd=0`)之和不一致,**必须**
   视为错误并关闭全部已收 fd。
5. 按位置切分:前 `fd` 个为 tap 队列 fd,末尾 `netns_fd` 个为 netns fd。
6. 任意一步出错时,**必须**关闭所有已收 fd 后再返回,避免描述符泄漏。

tap fd 是对 tun 队列的内核引用,跨 network namespace 有效;consumer **无需**与 tap
设备处于同一 netns(见 [生命周期与幂等](#生命周期与幂等))。

### netns fd(可选)

`netns_fd` 是一个**可选支持**的特性。当 payload 含 `netns_fd=K`(K≥1,目前上限 1)时,
ancillary 末尾的 K 个 fd 是 tap 设备所在 network namespace 的打开引用(provider 侧
通常来自 `/proc/<pid>/ns/net` 或 `/run/netns/<name>`)。

- **请求与提供**:consumer 在需要跨 netns 对设备做额外操作时**请求**它(如进入 netns
  读取 tap 元数据/抓包/读统计;参考实现的请求方式见 [请求 netns fd:`TAPFD_WANT_NETNS`](#请求-netns-fdtapfd_want_netns))。provider 按自身实现决定
  是否**提供**:tap 处于独立 netns 时提供其 netns fd;若 provider 的 tap 没有 netns
  隔离,则无需提供(仍可正常完成 [句柄交接 wire 协议(normative)](#句柄交接-wire-协议normative) 的 tap fd 交接)。
- consumer **可**对收到的 netns fd 执行 `setns(2, CLONE_NEWNET)`，但仍须通过内核的命名空间进入权限检查；持有 FD 不免除这些检查。
- 收发帧本身无需 netns fd(tap fd 跨 netns 可用,[生命周期与幂等](#生命周期与幂等));netns fd 仅服务于需要**进入**
  该 netns 操作设备本体的 consumer。
- netns fd 同样是一种能力(capability,见 [安全考量](#安全考量)):它是用于进入该网络命名空间的引用,
  provider 与 consumer 都应按此对待其传递与持有。
- consumer 不需要 netns fd 时**应当**关闭它以免泄漏。

### fd 的 TUN flags

每次打开队列时由消费方选择帧格式。省略格式时，请求与响应均保持原有字节布局。

| 格式 | exec 子进程 | socket OPEN 字段 | 队列标志 |
|---|---|---|---|
| 默认 virtio | 未设置或 `TAPFD_FRAMING=virtio` | 省略或 `framing=virtio` | `IFF_TAP`、`IFF_NO_PI`、`IFF_VNET_HDR` |
| 原始以太网帧 | `TAPFD_FRAMING=ethernet` | `framing=ethernet` | `IFF_TAP`、`IFF_NO_PI` |

exec 模式只在子进程中设置或清除该环境变量。常驻服务只读取 OPEN 字段。格式重复或未知时拒绝请求，消费方拼接请求时须防止用户输入覆盖该字段。显式选择格式后，提供方在 NUL 结尾的元数据中回传 `framing`。

virtio 消费方按来宾能力协商校验和及分段卸载，并按需通过 `TUNSETVNETHDRSZ` 设置包头长度。选择 ethernet 时，提供方在取得独占队列后须用 `TUNSETOFFLOAD(0)` 清空卸载。变更格式必须等上一使用者释放队列。

ethernet 消费方**必须**检查元数据为 `framing=ethernet`、队列数为 1，且 `TUNGETIFF` 标志匹配并且没有 `IFF_VNET_HDR` 或 `IFF_MULTI_QUEUE`。可用 `tapfd.CheckFraming` 检查内核标志。任何不匹配，包括旧提供方未确认 ethernet 时，都应关闭所有收到的 FD 并报错。旧版 virtio 提供方可省略确认字段。

## 动态获取契约(normative)

当 consumer 不直接连接 provider,而是以子进程方式 **exec 一个 provider helper** 来获取
fd 时,适用本契约:runtime 负责建立套接字并经 `TAPFD_SOCKET` 告知 helper,由 helper 经
该套接字执行 [句柄交接 wire 协议(normative)](#句柄交接-wire-协议normative) 交接。

### runtime(consumer 侧)职责

1. 建立一个已连接的 `AF_UNIX SOCK_STREAM` 套接字([套接字提供方式(二选一)](#套接字提供方式二选一))。
2. 在 helper 的环境中设置 `TAPFD_SOCKET`([套接字位置的通告:`TAPFD_SOCKET`](#套接字位置的通告tapfd_socket)),然后 exec helper 命令。
3. 等待 helper 经该套接字发出**恰好一条** [句柄交接 wire 协议(normative)](#句柄交接-wire-协议normative) 消息,随后 helper **必须**以退出码 `0`
   退出。
4. **必须**对整个过程施加超时;helper 非零退出或超时**必须**视为失败,此时 runtime
   **不应**启用该网卡。关闭已收到但未转移所有权的 TAP/netns FD；仅收到描述符不表示获取成功。

### 套接字提供方式(二选一)

- **R1 — 继承的 socketpair fd(推荐)**:runtime `socketpair(AF_UNIX, SOCK_STREAM)`
  建对,将其中一端通过 fd 继承交给 helper、自己读另一端。无文件系统对象、无路径竞争、
  生命周期随进程。
- **R2 — 监听路径**:runtime 在某 unix 套接字路径上监听,由 helper 拨号回连。适合
  helper 与 runtime 非父子关系的场景。

### 套接字位置的通告:`TAPFD_SOCKET`

runtime **必须**在 helper 的环境变量 `TAPFD_SOCKET` 中告知套接字位置,helper **必须**
读取它并据此发送交接消息:

```
TAPFD_SOCKET=fd=<N>     # R1: inherited fd N of a connected unix socket
TAPFD_SOCKET=<path>     # R2: filesystem path the helper dials
```

值以 `fd=` 前缀时,`<N>` 为 helper 继承到的已连接套接字字 fd;否则整个值为一个路径,
helper **必须**拨号连接之。该约定与具体 provider 无关:任意 helper 只要读取
`TAPFD_SOCKET` 并完成 [句柄交接 wire 协议(normative)](#句柄交接-wire-协议normative),即可被任意 runtime 驱动,exec 命令中**无需**为某个 helper
硬编码套接字参数。

### 请求 netns fd:`TAPFD_WANT_NETNS`

需要 tap 所在 netns fd([netns fd(可选)](#netns-fd可选))的 runtime **可**在 helper 环境中设置 `TAPFD_WANT_NETNS`
为真值(`1`/`true`/`yes`/`on`,大小写不敏感);helper 识别后,若其实现的 tap 处于独立
netns,则**应当**在 tap fd 之后追加该 netns fd 并置 `netns_fd=1`。该变量缺省/为空/为
假值时,helper **禁止**追加 netns fd。runtime 设置它即表示自己会按 [接收方算法(参考)](#接收方算法参考) 正确切分末尾的
netns fd。

### helper(provider 侧)职责

被 exec 的 helper **必须**:

1. 读取 `TAPFD_SOCKET`(缺失则以非零退出)。
2. 在打开 tap 或写套接字之前,**应当**校验目标接口处于可服务状态;若不可服务,**必须**
   以非零退出且**不**发送任何 fd。
3. 按 [句柄交接 wire 协议(normative)](#句柄交接-wire-协议normative) 经该套接字发送 fd + 元数据;若 `TAPFD_WANT_NETNS` 为真值且其 tap 处于独立
   netns,则按 [请求 netns fd:`TAPFD_WANT_NETNS`](#请求-netns-fdtapfd_want_netns) 追加 netns fd。
4. 成功后**应当**关闭本地 fd 并以退出码 `0` 退出;任何失败**必须**以非零退出。

若 helper 在一次调用中既分配接口又交接 fd,交接失败时**应当**回滚其分配,避免"已分配但
未交付"的中间态。退出码约定见附录 B。

## 持久 provider socket(normative)

为避免每次交接都 fork/exec helper,provider 可长期监听一个 `AF_UNIX SOCK_STREAM`
套接字。consumer 连接该 socket，发送一行请求，provider 在同一连接上返回一条响应。
参考服务随后关闭该连接：“持久”指 listener/switch handle 常驻，不是同一连接可处理
多条请求。每次操作都须重新连接。

请求行:

```text
TAPFD/1 PREPARE VSWITCH=sw0 GENERATION=3 INNER_IP=169.254.0.21\n
TAPFD/1 PREPARE VSWITCH=sw0 GENERATION=3 INNER_IP=169.254.0.21 TRANSIT_GATEWAY_IP=10.0.0.2 TRANSIT_GENEVE_VNI=42 TRANSIT_GENEVE_OPTS=0102:02:0000002a,0102:83:1122334455667788\n
TAPFD/1 OPEN want_netns=1 VSWITCH=sw0 PORT=3\n
TAPFD/1 RELEASE VSWITCH=sw0 PORT=3\n
```

- `TAPFD/1` 是协议版本。操作包括 `INFO`、`PREPARE`、`OPEN`、`SET_PORT_UP`、`RELEASE`。
- `INFO` 为只读能力查询,当前返回 `generation_bits=<n>`,不分配或修改 slot。
- `PREPARE` 分配并配置一个后续可 `OPEN` 的 port slot。`connector-ctl vswitch serve`
  接受 `INNER_IP`、调用方可选 `GENERATION` 以及可选 `TRANSIT_GATEWAY_IP`、`TRANSIT_GENEVE_VNI`、
  `TRANSIT_GENEVE_OPTS`、`TRANSIT_MAC`。`transit_geneve_opts` 是逗号分隔的
  `CLASS:TYPE:DATA` 序列,与 CLI `--transit-geneve-opt` 复用同一个 parser;class/type/data
  为十六进制,data 长度须为 4 字节整数倍,空值表示无 options。调用方顺序被原样保留,
  options 仅用于 connector→gateway 的 Geneve 出站封装,不会在返程或 tap fd payload
  中出现。
- `OPEN` 打开已分配 port 的 tap queue fd 并经 `SCM_RIGHTS` 返回。`want_netns=1`
  与 [请求 netns fd:`TAPFD_WANT_NETNS`](#请求-netns-fdtapfd_want_netns) 语义相同:consumer 请求 provider 追加 tap 所在 netns fd。
- `RELEASE` 释放已分配 port slot。
- 其余 `key=value` token 是 provider 私有字段。`connector-ctl vswitch serve` 接受
  `switch`/`vswitch`/`VSWITCH` 与 `port`/`PORT`。
- 行最大 512 字节,不得包含 NUL 或内嵌换行。包括 option header 在内最多 64-byte 的
  opaque Geneve options 规范字符串可放入该上限;超长请求明确返回 `BAD_REQUEST`。

`OPEN` 成功响应在 [句柄交接 wire 协议(normative)](#句柄交接-wire-协议normative) metadata 前加版本化状态前缀,并与 fd 一起通过 `SCM_RIGHTS` 返回:

```text
TAPFD/1 OK port=3 mac=02:00:00:00:80:01 ip=169.254.3.1 fd=1 netns_fd=1\0
```

consumer **应当**接受该 `TAPFD/1 OK` 前缀;为兼容 exec helper,也可接受裸 [句柄交接 wire 协议(normative)](#句柄交接-wire-协议normative) metadata。

`INFO`/`PREPARE`/`RELEASE` 成功响应不携带 fd:

```text
TAPFD/1 OK generation_bits=4\n
```

`PREPARE`/`RELEASE` 示例:

示例使用 `floating_ip_base=100.100.96.0`、`generation_bits=4`、generation 3 与 port 3（slot 2），因此 FloatingIP 为 `100.100.144.2`。

```text
TAPFD/1 OK port=3 generation=3 floating_ip=100.100.144.2 mac=02:00:00:00:80:01 ip=169.254.0.21 mode=tap\n
TAPFD/1 OK port=3 released=1\n
```

失败响应不携带 fd:

```text
TAPFD/1 ERR code=PORT_UNAVAILABLE message=port_not_attached\n
```

错误码建议使用 `BAD_REQUEST`、`SWITCH_MISMATCH`、`PORT_INVALID`、
`PORT_UNAVAILABLE`、`PROVIDER_INTERNAL`。收到 `ERR` 时 consumer **不得**启用网卡。

`connector-ctl vswitch serve --tapfd-listen /run/kuasar/connector/sw0/tapfd.sock`
是本模式的参考 provider。它在同一个常驻 switch handle 上完成 `INFO`/`PREPARE`/`OPEN`/`SET_PORT_UP`/`RELEASE`,避免热路径反复 fork/exec 和重新打开 pinned BPF maps。

### 延迟启用请求

当前 provider 支持在同一 attachment 上顺序执行，每条请求使用一个新连接：

```text
TAPFD/1 PREPARE VSWITCH=sw0 INNER_IP=169.254.1.1 ADMIN_DOWN=1
TAPFD/1 OPEN VSWITCH=sw0 PORT=3
TAPFD/1 SET_PORT_UP VSWITCH=sw0 PORT=3 INNER_IP=169.254.2.2 TRANSIT_GATEWAY_IP=10.0.0.2 TRANSIT_GENEVE_VNI=42
TAPFD/1 RELEASE VSWITCH=sw0 PORT=3
```

实际 PORT 使用 PREPARE 返回值,此处以 3 举例。`ADMIN_DOWN`/`admin_down` 接受 1/true、0/false 等明确布尔值,省略默认 false,非法值和空值报错。延迟 PREPARE 响应附带 `admin_down=1`。down 时 OPEN 仍交付已有 TAP FD;metadata 的 `ip` 是交付时快照,之后不会自动修改。

SET_PORT_UP 必须包含 PORT 和最终 INNER_IP,支持 PREPARE 的 transit gateway/VNI/options/MAC 参数。网络字段为完整替换,省略的 transit 值会清空;GENERATION 与 ADMIN_DOWN 不是 SET_PORT_UP 字段。成功返回 `TAPFD/1 OK port=3 admin_down=0`,不交付 FD。状态/校验失败返回 ERR,不释放端口;成功提交后响应丢失也不回滚。owner 不得重叠同 attachment 请求,管理接管仍允许。guest 的最终网络配置由 owner 在 up 前通过独立 runtime 通道完成。成功的 SET_PORT_UP 不能幂等重放：已 up 端口会返回错误。响应结果不确定时应检查绑定状态，不要把重试错误当作首次调用失败的证据。

此流程要求使用支持它的 provider,不支持旧 TAPFD server,也不增加能力协商或回退。特别是不能把 ADMIN_DOWN 发送到可能静默忽略未知字段的旧 server。

## 生命周期与幂等

- **设备与 fd 生命周期有别**：交接的 fd 是一个 TAP 队列引用。如果 provider 独立管理的设备必须在 fd 关闭后继续存在，provider **应当**使用持久 TAP（`TUNSETPERSIST`）。consumer 关闭 fd 不会删除这样的持久设备。`tapfd get --new` 也可能打开既有 TAP，不改变其持久性策略。非持久 TAP（包括 `connector-ctl tapfd get --new` 新创建的设备）会在最后一个引用关闭时消失。
- **重新获取**：consumer 退出会关闭其队列 fd 并解绑队列。如果 provider 管理的 TAP 仍存在，consumer **可**再次请求交接以获取新的队列 fd。已经消失的非持久 TAP 必须先重建再交接；本协议并不使设备重建或网络资源分配自动具备幂等性。
- **fd 跨 netns**:tap 设备可能位于 provider 的某个 network namespace,但队列 fd 是
  内核引用,consumer **无需**进入该 netns 即可使用。

## 安全考量

- **套接字访问即网络访问授权**:任何能读到该 unix 套接字的进程都会收到 tap 队列 fd。
  runtime **应当**严格限制套接字(如 `0600` 与受限父目录权限);R1(继承 fd)天然不
  暴露文件系统对象,优于 R2。
- **持久 socket 还授予交换机控制能力**：访问参考 listener 可执行 PREPARE、SET_PORT_UP、RELEASE，不限于 OPEN。handler 没有逐请求的归属授权。socket 设置为 `0660`，缺失父目录以请求模式 `0750` 创建（受 umask 影响），不会收紧既有父目录权限。须核对 socket/group 所有权和父目录权限；上文 `0600` 是部署建议，不是随附默认值。
- **fd 是能力(capability)**:持有该 fd 即可在该接口收发任意 L2 帧。请按"等同于授予
  该接口网络接入"来对待 fd 的传递与持有。
- **隔离/防伪由 provider 保证,而非 consumer**:L2 隔离、源地址防伪等安全属性应由
  provider 的数据面保证(例如在出口改写源 MAC、按受信任的端口标识而非报文自带地址转发、
  代答 ARP 等)。即便 guest 伪造源地址,隔离性仍由 provider 维持;consumer 只需如实
  采用 [元数据 payload](#元数据-payload) 中 provider 给出的 `mac`。

## 扩展方式

[句柄交接 wire 协议(normative)](#句柄交接-wire-协议normative) 的基础元数据帧无显式版本字段,靠"固定帧 + 扩展 key"演进;[持久 provider socket(normative)](#持久-provider-socketnormative) 的持久 provider
请求与状态封装则使用独立的 `TAPFD/1` 版本前缀。基础交接帧结构(`SOCK_STREAM` + 单条
`recvmsg` + `SCM_RIGHTS` + NUL 结尾文本)本身不变,扩展分两类:

- **纯文本 key**:provider 增加新的 `key=value`;consumer **必须**忽略其无法识别的
  key(**禁止**因此失败)。无需协商即可加入。
- **会改变 fd 计数的 key**(如 `netns_fd`,[netns fd(可选)](#netns-fd可选)):因为会改变 ancillary 中的 fd 数,
  provider **仅在 consumer 请求时**才发送(参考实现用 [请求 netns fd:`TAPFD_WANT_NETNS`](#请求-netns-fdtapfd_want_netns) 的 `TAPFD_WANT_NETNS`)。
  consumer 既然请求,就应按 [接收方算法(参考)](#接收方算法参考) 的 `fd + netns_fd` 切分;未请求的 consumer 不会收到
  额外 fd。此类 key 缺省值**必须**为"不追加 fd"(如 `netns_fd` 缺省为 0)。

## 交接示例

R2(监听路径)一次握手的时序:

| 步骤 | Consumer/runtime | Provider helper |
|---|---|---|
| 建立传输 | 在私有 `/run/vm5.sock` 监听，设置 `TAPFD_SOCKET` 并执行 helper。 | 读取 `TAPFD_SOCKET`，检查接口可服务。 |
| 打开 queue | 在有限超时内等待。 | 打开 `/dev/net/tun`，以规定 TAP flags 绑定 queue。 |
| 交接 | 调用 `recvmsg`，验证元数据及所有收到的 FD。 | 在一次交接中发送元数据与 SCM_RIGHTS。 |
| 完成 | 将提供的 MAC 写入 virtio-net 配置，并将 queue FD 交给 VMM；要求 helper 以 0 退出。 | 成功后关闭本地 FD，以 0 退出。 |
| 释放 | 拥有该 queue 的 VMM 不再使用时关闭 consumer 引用。 | 按独立生命周期管理 persistent 设备。 |

以下是使用 Go 参考库的 FD 交接层片段，不是完整动态 runtime：调用者仍须实现 helper 执行、退出状态检查及 accept/read/全过程超时，并落实[当前实现限制](#当前参考实现的限制)，使用私有且访问受控的 socket 路径。

```go
ln, err := net.Listen("unix", "/run/vm5.sock")
if err != nil { log.Fatal(err) }
defer ln.Close()
c, err := ln.Accept()
if err != nil { log.Fatal(err) }
defer c.Close()
tapFile, meta, err := tapfd.RecvFd(c.(*net.UnixConn)) // 收 1 个 tap fd + 解析元数据
if err != nil { log.Fatal(err) }
defer tapFile.Close() // VMM 获得所需引用之前保持打开。
// 若 meta.MAC 非空,必须镜像到 virtio-net;tapFile.Fd() 交给 VMM 的 tap 后端
fmt.Printf("mac=%s ip=%s\n", meta.MAC, meta.InnerIP)
```

若 provider 还会附带 netns fd([netns fd(可选)](#netns-fd可选)),改用 `RecvFdsWithNetns` 把它取出(`RecvFd`/
`RecvFds` 会丢弃并关闭 netns fd):

```go
tapFiles, netnsFile, meta, err := tapfd.RecvFdsWithNetns(c.(*net.UnixConn))
if err != nil { log.Fatal(err) }
// tapFiles[0] 交给 VMM;netnsFile(可能为 nil)可用于 setns(CLONE_NEWNET)
```

每个返回的 TAP file 及非 nil 的 netns file 都必须关闭，除非所有权已经转移；第二个片段省略了这部分由应用决定的所有权处理。

不依赖参考库时,可按 [接收方算法(参考)](#接收方算法参考) 直接基于 `recvmsg(2)` + `SCM_RIGHTS` 实现。Go 示例见
源码树 `examples/tapfd_receiver/`;发布包中的 `network.tap.sh` 使用内嵌 Python receiver,
不要求现场构建该示例。

## 附录 A:元数据 payload ABNF

```abnf
message     = line NUL *OCTET        ; 接收方扫描首个 NUL,其后字节忽略
line        = pair *( SP pair )
pair        = key "=" value          ; 以首个 "=" 分隔;value 可含其后的 "="
key         = 1*( ALPHA / DIGIT / "_" )
value       = 1*VCHAR-no-SP          ; 可见 ASCII,不含 SP 与 NUL
VCHAR-no-SP  = %x21-7E
SP          = %x20
NUL         = %x00
```

## 附录 B:helper 退出码约定

| 码 | 含义 |
| --- | --- |
| `0` | 成功,已交付 fd |
| 非零 | 失败:`TAPFD_SOCKET` 缺失/接口不可服务/打开 tap 失败/`SCM_RIGHTS` 交接失败等。helper 失败时**不得**发送 fd;若为组合操作,应回滚已做的接口分配。 |

描述符交付与 helper 退出是两个独立的观察结果。helper 可能在传递描述符后终止，
因此 runtime 仍须在非零退出或超时时拒绝本次获取并关闭已收引用，不能仅凭
SCM_RIGHTS 推断整个操作已经完成。

## See Also

- [vSwitch 运维](vswitch-operations_zh.md) — connector 命令参考；`open-port` 与 [`connector-ctl tapfd get`](vswitch-operations_zh.md#connector-ctl-tapfd-get) 是本协议的 provider 实现；[vSwitch 设计](vswitch_zh.md#tap-fd-交接) 记录交接实现取舍。
- `pkg/tapfd` — Go 参考库:provider 侧 `OpenTap`/`SendFd`,consumer 侧
  `RecvFd`/`RecvFds`/`RecvFdsWithNetns`,建连 `ConnectUnix`/`UnixConnFromFd`。
- 源码树 `examples/tapfd_receiver/` — 可运行的 consumer 示例。
- unix(7)、cmsg(3) — `SCM_RIGHTS` 文件描述符传递。
