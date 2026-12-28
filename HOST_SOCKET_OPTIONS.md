<!-- SPDX-License-Identifier: GPL-2.0-or-later -->
<!-- Copyright (C) 2026 unkernel contributors -->

# host socket 选项对照表

本表适用于 Native 模式下由 `kwsock` 接管的 IPv4、IPv6 TCP/UDP socket，假设使用`libunkernel` 内置的完整 socket 回调表。按**运行 host 库的平台**选列。例如，用 WSL2 编译内核、用 Windows DLL 运行时，查 Windows 列。选项名取自 guest Linux 7.3.4 的 UAPI 头文件，并列出常用别名。guest 自己的网络栈和自定义 host 回调不在此表内。

| 查什么 | Linux x64 / ARM64 | Windows、macOS、iOS |
| --- | --- | --- |
| [普通选项及非 Linux 拒绝原因](#linux-字节透传清单) | 默认字节透传 | 默认拒绝 |
| [兼容选项](#静默忽略) | 部分字节透传，部分静默忽略 | 按同一张表静默忽略 |
| [常用选项和本地状态](#常用选项和本地状态) | 字节透传、host适配或由 guest 处理 | 三端共用策略，唯一例外是 iOS 禁用 UDP 的 `SO_BROADCAST` |
| [依赖其他资源的选项](#依赖其他资源的选项) | 按读写方向处理 | 拒绝 |

## 如何读表

发往 host 的选项查询共用 `getopt` 回调，设置共用 `setopt` 回调。两者都按 Linux 的 `optval` 字节和 `optlen` 传参，包括单个整数和结构体。回调在发起调用的 vCPU 线程上同步执行，直接访问 guest 内核中转区。表中按请求的实际处理方式分类。

| 分类 | 处理方式 | 示例 |
| --- | --- | --- |
| 字节透传 | host 按 Linux 的 `level` 和 `optname` 调用本机接口。设置时原样传递选项字节和长度，查询时传入输出容量，返回实际字节和长度。 | Linux 的 `SO_BROADCAST` 和 `TCP_INFO` |
| host适配 | host 从字节缓冲区解析参数，按需映射编号、转换值或结构体、维护状态，并按 Linux 布局写回结果。 | 各平台的 `SO_ERROR` 查询、TCP `SO_LINGER`，以及 Windows 和 macOS 的 UDP `SO_BROADCAST` |
| guest 处理 | guest 内核直接处理指定操作，不调用 host 的选项回调。 | `SO_TYPE` 查询、`SO_RCVTIMEO` 读写 |

字节透传的结果由 host 内核决定。协议、读写方向、内核版本、权限或参数都可能导致调用失败。

**静默忽略**表示有效的 `setsockopt` 返回成功，但功能没有开启。除表中特例外，`getsockopt` 返回 0。**拒绝**表示实现主动拦截，默认返回 `ENOPROTOOPT`。表格假设 fd、地址族、协议、参数和缓冲区均有效，未标方向时同时适用于设置和查询。

拒绝原因描述的是项目当前的实现和策略。某个 host 即使提供同名选项，也可能缺少与 guest Linux 语义一致的转换。

## 常用选项和本地状态

| guest 选项 | Linux | Windows、macOS、iOS | 条件和回读 |
| --- | --- | --- | --- |
| `SO_REUSEADDR`（TCP） | 字节透传 | host适配 | Linux 原样传递选项字节和长度。macOS 和 iOS 映射本机选项并将布尔值归一化。Windows 记录并回读请求值，绑定前使用 `SO_EXCLUSIVEADDRUSE`，不承诺与 Linux 完全相同的重绑行为。 |
| `SO_REUSEADDR`（UDP） | 字节透传 | 拒绝 | 三端尚未统一同端口绑定和报文分配规则。若允许复用，数据报可能被另一个 socket 接收。 |
| `SO_BROADCAST`（UDP） | 字节透传 | Windows、macOS 使用 host适配，**iOS 拒绝** | iOS 广播需要额外签名授权，因此只在 iOS 上禁用，查询、开启和关闭均返回 `ENOPROTOOPT`。其他平台默认关闭，非零开启，回读 0 或 1。 |
| `SO_BROADCAST`（TCP） | 字节透传 | 拒绝 | TCP 没有广播发送语义。 |
| `SO_KEEPALIVE`（TCP） | 字节透传 | host适配 | 按布尔值设置和回读。 |
| `SO_KEEPALIVE`（UDP） | 字节透传 | 静默忽略 | UDP 没有 TCP 连接保活探测。非 Linux 允许应用共用初始化代码，回读 0。 |
| `SO_LINGER`（TCP） | host适配 | host适配 | host 读取 Linux `struct linger` 的两个 32 位整数字段，校验后构造本机结构体。允许关闭或启用零秒中止式关闭。 |
| `SO_LINGER`（UDP） | host适配 | 静默忽略 | UDP 没有 TCP 式连接关闭和确认过程。非 Linux 对允许的设置不执行中止式关闭，回读关闭。 |
| `SO_SNDBUF`、`SO_RCVBUF` | 字节透传 | host适配 | Linux 内核决定如何处理负值。其他平台只接受非负的缓冲区容量，负值返回 `EINVAL`，避免各端采用不同的数值转换。回读 host 实际值。 |
| `TCP_NODELAY` | 字节透传 | host适配 | Linux 内核检查协议。其他平台仅支持 TCP，UDP 没有可关闭的 Nagle 算法。 |
| `IPV6_V6ONLY` | 字节透传 | host适配 | Linux 内核检查地址族和绑定状态。其他平台仅支持 IPv6。此开关决定绑定时是否一并接收 IPv4 映射地址，绑定后不能更改，返回 `EINVAL`。 |
| `SO_ERROR` | 查询为 host适配，设置拒绝 | 查询为 host适配，设置拒绝 | 待取错误由收发和连接状态产生，同一错误只消费一次。拒绝写入以免覆盖尚未交付的错误。 |
| `SO_TYPE`、`SO_DOMAIN`、`SO_PROTOCOL`、`SO_ACCEPTCONN` | 查询由 guest 处理，设置为字节透传 | 查询由 guest 处理，设置拒绝 | 类型、域和协议取决于创建参数，监听状态由 `listen()` 改变。这些只读属性不能通过设置选项修改。 |
| `SO_RCVTIMEO`、`SO_SNDTIMEO` | guest 处理 | guest 处理 | 同时覆盖 `SO_RCVTIMEO_OLD`、`SO_RCVTIMEO_NEW`、`SO_SNDTIMEO_OLD`、`SO_SNDTIMEO_NEW`。由 guest 控制阻塞等待。 |
| `SO_RCVLOWAT` | guest 处理 | guest 处理 | guest 的阻塞读取和 `poll` 尚未按自定义字节阈值协调唤醒。只接受默认值 1，其他值返回 `EOPNOTSUPP`。查询返回 guest 低水位。 |

设置 `SO_LINGER` 时，host 库先检查参数。若 `l_onoff != 0` 且 `l_linger != 0`，返回 `EOPNOTSUPP`，包括 UDP。带超时的关闭可能让 vCPU 或事件监控线程阻塞等待对端确认，当前关闭路径不能承担这种等待。`TCP_LINGER2` 是独立的 TCP 选项，在 Linux 上按字节透传处理。

Linux、Windows 和 macOS 上，guest 应用在 UDP socket 上调用 `setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &one, sizeof(one))`，其中 `one` 是值为 1 的 `int`，然后用 `sendto` 指定 IPv4 广播地址和端口。实际发送受 host 路由和权限约束。IPv6 没有广播地址。

iOS 的局域网广播依赖 Apple 的 [Multicast Networking 授权](https://developer.apple.com/documentation/technotes/tn3179-understanding-local-network-privacy)。项目自带的 host 库在 iOS 编译时禁用该选项，不根据应用签名或本地网络权限切换行为。普通 UDP 单播不受影响。

## 静默忽略

下表列出兼容提示。非 Linux 的 UDP `SO_KEEPALIVE` 和 `SO_LINGER` 另见上表。

| guest 选项 | Linux | Windows、macOS、iOS | 约束与影响 |
| --- | --- | --- | --- |
| `IP_RECVERR`、`IP_RECVERR_RFC4884` | 静默忽略 | 静默忽略 | IPv4 层接受整数。长度为 1 至 3 时读取首字节，长度为 0 表示关闭。 |
| `IPV6_RECVERR`、`IPV6_RECVERR_RFC4884` | 静默忽略 | 静默忽略 | 仅 IPv6 socket，至少传一个整数。两种地址族的 RFC 4884 开关均只接受 0 或 1。 |
| `SO_RXQ_OVFL` | 字节透传 | 静默忽略 | Linux 可回读 host 开关。guest 收不到丢包计数控制消息。 |
| `UDP_GRO` | 静默忽略 | 静默忽略 | 仅 UDP。guest 收不到分段大小控制消息，无法把聚合包还原成独立数据报，因此保持逐包接收。 |
| `SO_BSDCOMPAT` | 字节透传 | 静默忽略 | 旧程序可能请求旧版 BSD 行为。当前 UDP 错误交付规则固定，不启用额外兼容模式。 |
| `SO_BUSY_POLL` | 字节透传 | 静默忽略 | 非 Linux 使用 host 事件通知，未实现忙轮询。忽略只影响等待开销和延迟，设置负值返回 `EINVAL`。 |
| `SO_CNX_ADVICE` | 字节透传 | 设置静默忽略，查询拒绝 | 该项用于提示路由可能失效，host 仍可自行选择路由。它是一次性建议，没有可回读的开关，非 Linux 查询返回 `ENOPROTOOPT`。 |
| `TCP_CORK`、`TCP_QUICKACK` | 字节透传 | 静默忽略 | 仅 TCP。两项只影响字节流的发送和确认时机，忽略后仍保留字节顺序，由 host 决定时机。 |
| `TCP_THIN_DUPACK` | 字节透传 | 静默忽略 | 仅 TCP。该提示涉及低流量连接的快速重传，非 Linux 保留 host 重传策略，只接受 0 或 1。 |

guest 没有接收扩展错误队列及 RFC 4884 附加信息的通道。静默接受这些开关后，Debian 解析器等依赖设置成功的应用仍能发送 UDP DNS 查询。所有平台的 `MSG_ERRQUEUE` 仍返回 `EAGAIN`，已连接 UDP 的普通错误和 `SO_ERROR` 仍可使用。除 IPv4 扩展错误选项外，静默忽略的设置至少需要 4 字节，过短返回 `EINVAL`。

## 依赖其他资源的选项

Windows、macOS、iOS 没有实现下表所需的资源转换或状态管理，设置和查询均返回 `ENOPROTOOPT`。Linux 仅拦截表中标为拒绝的方向。其余方向仍由内核检查是否合法，包括只读选项的写入。guest 向 host 发起通用查询时只传输出容量，无法传入筛选条件，另见[仅设置支持字节透传的选项](#仅设置支持字节透传)。

| 选项 | Linux 设置 | Linux 查询 | 无法直接传递的原因 |
| --- | --- | --- | --- |
| `SO_ATTACH_FILTER`（`SO_GET_FILTER`） | 拒绝 | 拒绝 | 设置含 guest 指针，查询按指令条数计长，通用接口按字节计长。 |
| `SO_ATTACH_REUSEPORT_CBPF` | 拒绝 | 字节透传 | 参数含 guest 指针。 |
| `SO_ATTACH_BPF`、`SO_ATTACH_REUSEPORT_EBPF` | 拒绝 | 字节透传 | guest 程序 fd 不能直接作为 host fd 使用。 |
| `SO_PASSPIDFD` | 拒绝 | 字节透传 | 接收 pidfd 需要跨系统传递描述符。 |
| `SO_PEERPIDFD` | 字节透传 | 拒绝 | 返回的 host pidfd 无法直接交给 guest。 |
| `IPV6_ADDRFORM` | 拒绝 | 字节透传 | 转换地址族还需同步 guest socket 和 host 地址转换状态。 |
| `TCP_ZEROCOPY_RECEIVE` | 字节透传 | 拒绝 | 依赖调用进程的地址空间和内存映射。 |
| `TCP_AO_GET_KEYS` | 字节透传 | 拒绝 | 查询需要调用方提供筛选信息和数组容量。 |

### Linux 网络控制操作

下表按协议层、编号和方向列出通用接口无法表达的操作。非 Linux 三端没有适配这些 Linux 网络控制接口，读写均拒绝。其余高编号按通用规则处理，例如 Linux 对 IPv4 编号 80（`SO_ORIGINAL_DST`）使用字节透传。

| 协议层 | 编号 | Linux 拒绝的操作 | 原因 |
| --- | --- | --- | --- |
| IPv4、IPv6 | 64 | 替换过滤表 | 设置参数含用于写回原计数器的 guest 指针，host 无法直接使用。 |
| IPv4、IPv6 | 64、65 | 查询过滤表信息或表项 | 内核需要先读取表名，查询表项还需指定容量。 |
| IPv4 | 66、67 | 查询匹配规则或目标的修订版本 | 内核需要先读取扩展名称和待检查的版本。 |
| IPv6 | 68、69 | 查询匹配规则或目标的修订版本 | 与 IPv4 相同，编号不同。 |
| IPv4 | 83 | 查询 IP 集合 | 查询缓冲区需要预先写入操作码及相应参数。 |
| IPv4 | 1154–1156 | 查询 IPVS 服务列表、单个服务或目的服务器 | 查询需要预先指定条目数、服务标识或两者。 |

## Linux 字节透传清单

下列选项在 **Linux 上按字节透传处理，在 Windows、macOS、iOS 上拒绝**。某些选项仅支持一个方向或某种 socket，例如 `TCP_INFO` 用于查询，`IP_ADD_MEMBERSHIP` 用于设置。

非 Linux 三端不能直接套用 Linux 的选项编号、参数布局和返回值。表中列出当前 host 库缺少的具体适配，以及忽略请求可能造成的影响。未列入[静默忽略](#静默忽略)的提示仍走默认拒绝路径。

**Linux 上也有交付限制。** 例如 host 可以接受并回读 `SO_TIMESTAMP`、`IP_PKTINFO`、`TCP_INQ`，但 guest `recvmsg` 收不到对应的 host 控制消息。`SO_ZEROCOPY` 设置成功后，guest 仍不能使用 `MSG_ZEROCOPY`。需要限制这些功能的 host 可以包装 `getopt`、`setopt` 回调。

按协议查找　[SOL_SOCKET](#sol_socket) · [IPv4](#ipv4) · [IPv6](#ipv6) · [IPv4 和 IPv6 组播](#ipv4-和-ipv6-组播) · [TCP](#tcp) · [UDP](#udp) · [仅设置支持字节透传](#仅设置支持字节透传)

### SOL_SOCKET

| 选项名 | Windows、macOS、iOS 拒绝的原因 |
| --- | --- |
| `SO_DEBUG` | 共享实现没有为单个 socket 开启、读取 host 协议调试状态的接口。返回成功会让调用者误以为已经开始记录。 |
| `SO_DONTROUTE`、`SO_MARK` | 两者分别要求绕过网关和设置路由标记。当前没有统一的出口策略映射，忽略后流量可能走错路由。 |
| `SO_BINDTODEVICE`、`SO_BINDTOIFINDEX` | guest 和 host 的网卡名、索引可能不同。当前没有把绑定请求和回读值双向映射到同一接口。 |
| `SO_REUSEPORT` | 同一端口上的监听分流和 UDP 报文归属需要一致的规则。现有实现没有模拟 Linux 的复用组，Windows 还会独占绑定 TCP 端口。 |
| `SO_OOBINLINE` | guest 收发路径没有处理 TCP 紧急数据和带外事件。忽略此项可能改变应用在普通字节流中读到的内容。 |
| `SO_PEEK_OFF` | 当前 `MSG_PEEK` 只从队首读取，没有维护多次预读和正常读取之间的偏移量。 |
| `SO_SNDLOWAT` | 发送低水位会影响阻塞写和可写通知。当前等待路径没有按指定阈值判断，也没有提供统一的查询值。 |
| `SO_SNDBUFFORCE`、`SO_RCVBUFFORCE` | 强制设置要求绕过普通缓冲区上限。现有适配只支持受 host 限制的普通缓冲区设置。 |
| `SO_BUF_LOCK`、`SO_RESERVE_MEM` | 当前不能禁止 host 自动调整缓冲区，也不能预留指定内存。仅设置缓冲区大小无法保证这两项要求。 |
| `SO_MEMINFO` | 查询需要按 Linux 字段顺序返回多类 socket 内存计数。仅凭收发缓冲区容量无法重建这些计数。 |
| `SO_PRIORITY`、`SO_MAX_PACING_RATE` | 排队优先级和发送速率上限尚未映射到各 host 的调度机制。静默成功会掩盖未落实的调度要求。 |
| `SO_NO_CHECK`、`SO_NOFCS` | 分别涉及 UDP 校验和与链路帧校验。当前 TCP/UDP 接口没有统一控制这两类校验的能力。 |
| `SO_PASSCRED`、`SO_PASSSEC`、`SO_PASSRIGHTS`、`SO_RIGHTS_NOTRUNC` | 需要通过控制消息传递身份、安全标签或描述符，并处理截断。当前 INET 路径没有这些传递机制。 |
| `SO_PEERCRED`、`SO_PEERGROUPS`、`SO_PEERSEC` | 没有把对端身份、组和安全标签映射到 guest 的机制。远端 IP 地址无法提供这些身份信息。 |
| `SO_PEERNAME` | 此查询需要按 Linux 约定返回对端地址。现有地址转换只接入了 `getpeername()` 等专用路径。 |
| `SO_SECURITY_AUTHENTICATION`、`SO_SECURITY_ENCRYPTION_TRANSPORT`、`SO_SECURITY_ENCRYPTION_NETWORK` | 没有实现这些旧式认证和加密策略。返回成功可能让应用误认为通信已受到相应保护。 |
| `SO_DETACH_FILTER`（`SO_DETACH_BPF`）、`SO_LOCK_FILTER`、`SO_BPF_EXTENSIONS`、`SO_DETACH_REUSEPORT_BPF` | 没有跨平台的 Linux socket 过滤器及复用组程序管理，无法解绑、锁定或报告实际支持的扩展。 |
| `SO_COOKIE`、`SO_NETNS_COOKIE` | 查询需要稳定的 socket 或网络命名空间标识。当前 host 句柄不能替代这两种标识，固定返回 0 会混淆不同对象。 |
| `SO_INCOMING_CPU`、`SO_INCOMING_NAPI_ID` | host 接收队列、CPU 和 guest vCPU 没有对应关系，无法按 Linux 语义指定接收亲和性或报告队列标识。 |
| `SO_PREFER_BUSY_POLL`、`SO_BUSY_POLL_BUDGET` | 没有实现 Linux NAPI 忙轮询的中断控制和处理预算。现有兼容规则只接受普通忙轮询提示。 |
| `SO_TXREHASH` | TCP 重传时的发送哈希由 host 网络栈选择，当前无法控制或查询是否重新计算哈希。 |
| `SO_TIMESTAMP_OLD`（`SO_TIMESTAMP`）、`SO_TIMESTAMPNS_OLD`（`SO_TIMESTAMPNS`）、`SO_TIMESTAMPING_OLD`（`SO_TIMESTAMPING`）、`SO_TIMESTAMP_NEW`、`SO_TIMESTAMPNS_NEW`、`SO_TIMESTAMPING_NEW` | 需要接收时间戳控制消息，部分发送时间戳还需读取错误队列。guest 没有接收这些记录或转换新旧时间结构的通道。 |
| `SO_WIFI_STATUS`、`SO_RCVMARK`、`SO_RCVPRIORITY` | 无线发送状态、接收标记和优先级需要逐包交付。当前 guest 收不到对应的控制消息。 |
| `SO_SELECT_ERR_QUEUE` | 需要将错误队列的就绪状态映射为异常事件。当前只处理普通待取错误，没有可读的扩展错误队列。 |
| `SO_ZEROCOPY`、`SO_TXTIME` | 零拷贝发送需要跟踪缓冲区和完成通知，定时发送需要逐包传递发送时间。当前发送路径不支持这些操作。 |
| `SO_DEVMEM_LINEAR`、`SO_DEVMEM_DMABUF`、`SO_DEVMEM_DONTNEED` | 设备内存收发需要传递内存片段、关联缓冲区和归还资源。当前收发通过普通字节缓冲区复制。 |
| `SO_INQ` | 该编号用于 Unix 域的队列信息通知。当前只接管 INET socket，也没有转发对应控制消息。 |

### IPv4

| 选项名 | Windows、macOS、iOS 拒绝的原因 |
| --- | --- |
| `IP_PKTINFO`、`IP_ORIGDSTADDR`（`IP_RECVORIGDSTADDR`） | 缺少逐包返回接收接口、目的地址或原始目的地址的控制消息。通配绑定时，本地 socket 地址无法替代每个包的目的地址。 |
| `IP_RECVOPTS`、`IP_RETOPTS`（`IP_RECVRETOPTS`）、`IP_RECVTTL`、`IP_RECVTOS`、`IP_CHECKSUM`、`IP_RECVFRAGSIZE` | guest 收包路径没有传递 IP 选项、剩余跳数、服务类型、校验和或分片大小等逐包信息。 |
| `IP_PASSSEC` | 没有将 host 包的安全上下文作为控制消息交给 guest。 |
| `IP_TOS` | 缺少服务等级和显式拥塞通知（ECN）位的统一映射。忽略可能让应用误判实际发送的拥塞标记。 |
| `IP_TTL`、`IP_MINTTL` | 尚未适配发送跳数上限与接收最小跳数。忽略可能扩大传播范围或接收本应过滤的报文。 |
| `IP_HDRINCL`、`IP_NODEFRAG`、`IP_ROUTER_ALERT` | 这些操作依赖原始 IP 报文、分片处理或路由器告警。当前后端只接管 TCP 和 UDP。 |
| `IP_OPTIONS`、`IP_PKTOPTIONS` | 没有转换 IPv4 首部选项或按 Linux 的控制消息布局返回包选项。普通收发数据中不含这些首部。 |
| `IP_MTU_DISCOVER`、`IP_MTU` | 缺少路径 MTU 探测模式和当前路径 MTU 的统一映射。伪造结果会干扰应用对包长和分片的判断。 |
| `IP_FREEBIND`、`IP_TRANSPARENT` | 需要允许绑定非本地地址或使用透明代理的地址语义。普通绑定不能兑现这些要求。 |
| `IP_IPSEC_POLICY`、`IP_XFRM_POLICY` | 没有把 Linux 的逐 socket IPsec 策略结构转换为 host 策略，无法保证所要求的认证或加密。 |
| `IP_BIND_ADDRESS_NO_PORT`、`IP_LOCAL_PORT_RANGE` | 当前按 host 规则分配端口，没有模拟推迟端口分配或限定单个 socket 的临时端口范围。 |
| `IP_UNICAST_IF` | 未将 guest 接口索引映射到 host 单播出口。忽略后可能从其他网卡发出。 |
| `IP_PROTOCOL` | 当前没有适配这个 IPv4 层查询。Linux 在此读取 `inet_num` 字段，不能直接套用通用的 socket 协议号查询。 |

### IPv6

| 选项名 | Windows、macOS、iOS 拒绝的原因 |
| --- | --- |
| `IPV6_2292PKTINFO`、`IPV6_2292HOPOPTS`、`IPV6_2292DSTOPTS`、`IPV6_2292RTHDR`、`IPV6_2292HOPLIMIT`、`IPV6_2292PKTOPTIONS` | 旧版 RFC 2292 接口使用特定的控制消息和选项布局。当前未转换这些结构，也没有对应的逐包交付路径。 |
| `IPV6_RECVPKTINFO`、`IPV6_RECVHOPLIMIT`、`IPV6_RECVTCLASS`、`IPV6_FLOWINFO`、`IPV6_ORIGDSTADDR`（`IPV6_RECVORIGDSTADDR`） | 未向 guest 交付接收接口、跳数、流量类别、流信息或原始目的地址等逐包控制消息。 |
| `IPV6_RECVHOPOPTS`、`IPV6_RECVRTHDR`、`IPV6_RECVDSTOPTS`、`IPV6_RECVFRAGSIZE` | 接收路径没有提取并转交 IPv6 扩展首部和分片大小。 |
| `IPV6_RECVPATHMTU`、`IPV6_MTU_DISCOVER`、`IPV6_MTU`、`IPV6_PATHMTU`、`IPV6_DONTFRAG`、`IPV6_USE_MIN_MTU` | 没有统一适配路径 MTU 通知、查询结构、探测模式和分片策略。应用不能据此确定安全的发送长度。 |
| `IPV6_CHECKSUM`、`IPV6_HDRINCL` | 需要控制原始 IPv6 报文的校验位置或自行提供首部，超出 TCP/UDP 数据接口的范围。 |
| `IPV6_NEXTHOP`、`IPV6_PKTINFO`、`IPV6_UNICAST_IF`、`IPV6_ADDR_PREFERENCES` | 下一跳、源地址偏好和接口选择依赖 host 路由及接口索引，当前没有对应的统一转换。 |
| `IPV6_UNICAST_HOPS`、`IPV6_HOPLIMIT`、`IPV6_MINHOPCOUNT` | 未适配默认发送跳数、逐包跳数或接收最小跳数。忽略会改变报文可达范围或接收条件。 |
| `IPV6_ROUTER_ALERT`、`IPV6_ROUTER_ALERT_ISOLATE` | 路由器告警需要处理特定转发报文及其隔离范围，普通 TCP/UDP 后端没有接管这条路径。 |
| `IPV6_FLOWINFO_SEND`、`IPV6_AUTOFLOWLABEL` | 没有适配发送流信息和自动生成流标签的策略。不能保证发出的包携带应用指定的流标签。 |
| `IPV6_IPSEC_POLICY`、`IPV6_XFRM_POLICY`、`IPV6_AUTHHDR` | 未实现 IPv6 安全策略和认证首部处理，无法保证应用请求的认证或加密生效。 |
| `IPV6_HOPOPTS`、`IPV6_RTHDRDSTOPTS`、`IPV6_RTHDR`、`IPV6_DSTOPTS` | 没有为逐跳、路由和目的地扩展首部提供 Linux 布局与 host 接口之间的转换。 |
| `IPV6_TCLASS` | 未统一处理流量类别中的服务等级、ECN 位和恢复默认值的语义。忽略可能改变拥塞信号。 |
| `IPV6_TRANSPARENT`、`IPV6_FREEBIND` | 需要透明代理或非本地地址绑定语义。普通 IPv6 绑定不能保证成功使用指定源地址。 |
| `IPV6_JOIN_ANYCAST`、`IPV6_LEAVE_ANYCAST` | 没有按接口管理 IPv6 任播成员关系。假成功会让应用误判本机是否接收该地址的流量。 |

### IPv4 和 IPv6 组播

| 选项名 | Windows、macOS、iOS 拒绝的原因 |
| --- | --- |
| `IP_MULTICAST_IF`、`IPV6_MULTICAST_IF` | 未统一转换组播出口所用的地址和接口索引。忽略后流量可能从错误的网卡发出。 |
| `IP_MULTICAST_TTL`、`IPV6_MULTICAST_HOPS` | 尚未适配组播的传播范围。忽略跳数限制可能让本应局限于本地的包跨越路由器。 |
| `IP_MULTICAST_LOOP`、`IPV6_MULTICAST_LOOP` | 当前未统一组播回环的控制位置。例如 IPv4 在 [Winsock](https://learn.microsoft.com/en-us/windows/win32/winsock/ipproto-ip-socket-options) 上由接收端控制，在 POSIX 上由发送端控制。直接套用会改变本机收到的报文。 |
| `IP_MULTICAST_ALL`、`IPV6_MULTICAST_ALL` | 未模拟 Linux 在系统范围的组成员关系与单个 socket 加入的组之间选择接收范围的行为。 |
| `IP_ADD_MEMBERSHIP`、`IP_DROP_MEMBERSHIP`、`IPV6_ADD_MEMBERSHIP`（`IPV6_JOIN_GROUP`）、`IPV6_DROP_MEMBERSHIP`（`IPV6_LEAVE_GROUP`）、`MCAST_JOIN_GROUP`、`MCAST_LEAVE_GROUP` | 加入或退出组需要转换组地址、接口和成员关系结构。忽略后可能一直收不到流量，或退出后仍继续收包。 |
| `IP_UNBLOCK_SOURCE`、`IP_BLOCK_SOURCE`、`IP_ADD_SOURCE_MEMBERSHIP`、`IP_DROP_SOURCE_MEMBERSHIP`、`MCAST_BLOCK_SOURCE`、`MCAST_UNBLOCK_SOURCE`、`MCAST_JOIN_SOURCE_GROUP`、`MCAST_LEAVE_SOURCE_GROUP` | 没有实现按组、源地址和接口维护包含或排除列表的统一逻辑。假成功会导致漏收或接收被屏蔽来源的报文。 |

### TCP

| 选项名 | Windows、macOS、iOS 拒绝的原因 |
| --- | --- |
| `TCP_MAXSEG`、`TCP_WINDOW_CLAMP` | 尚未统一设置和回读最大报文段长度及通告窗口上限。缓冲区容量不能代替这两个限制。 |
| `TCP_KEEPIDLE`、`TCP_KEEPINTVL`、`TCP_KEEPCNT` | 当前只适配了保活总开关。空闲时间、探测间隔和次数还没有统一的单位转换与回读，忽略会改变断线检测时间。 |
| `TCP_SYNCNT`、`TCP_USER_TIMEOUT`、`TCP_LINGER2` | 分别控制建连重试次数、数据长期未确认时的超时和孤立连接在 FIN-WAIT-2 的寿命。现有 guest 收发超时或关闭开关不能代替这些条件。 |
| `TCP_RTO_MAX_MS`、`TCP_RTO_MIN_US`、`TCP_DELACK_MAX_US`、`TCP_TX_DELAY` | 没有统一控制 TCP 重传计时器、延迟确认上限和额外发送延迟的接口。静默成功会让应用误判时序。 |
| `TCP_THIN_LINEAR_TIMEOUTS` | 低流量连接的重传退避由 host 控制。当前没有实现线性退避，忽略后丢包恢复时间可能明显不同。 |
| `TCP_DEFER_ACCEPT`、`TCP_NOTSENT_LOWAT` | 分别影响监听唤醒条件和可写通知。当前事件路径未按首批数据到达或未发送字节数调整就绪状态。 |
| `TCP_INQ`（`TCP_CM_INQ`） | 需要在接收数据时同步交付剩余可读字节数。另一次独立查询可能遇到并发收发，无法替代该控制消息。 |
| `TCP_INFO`、`TCP_CC_INFO` | 没有把 host 连接统计或特定拥塞算法的统计转换为 Linux 的返回结构。全零数据可能被当成真实测量值。 |
| `TCP_CONGESTION` | 没有按 Linux 算法名选择和回读 host 拥塞控制算法的映射。假成功会阻止应用在算法不可用时回退。 |
| `TCP_REPAIR`、`TCP_REPAIR_QUEUE`、`TCP_QUEUE_SEQ`、`TCP_REPAIR_OPTIONS`、`TCP_REPAIR_WINDOW` | 连接恢复需要读取或重建 TCP 队列、序列号、协商选项和窗口。host 的连接状态记录不包含这些内核状态。 |
| `TCP_TIMESTAMP` | 查询需要真实的 TCP 时间戳状态，写入还依赖连接修复模式。普通系统时间无法替代。 |
| `TCP_SAVE_SYN`、`TCP_SAVED_SYN` | 监听端没有保存初始 SYN 首部，也无法在已接受的连接上提供对应首部数据。 |
| `TCP_FASTOPEN`、`TCP_FASTOPEN_CONNECT` | 没有统一实现监听端提前接收数据或客户端延迟到首次写入再发起握手的逻辑。当前连接和就绪通知按常规握手处理。 |
| `TCP_FASTOPEN_KEY`、`TCP_FASTOPEN_NO_COOKIE` | 未接入 Fast Open 的密钥管理或免 Cookie 策略，不能承诺指定的握手条件生效。 |
| `TCP_MD5SIG`、`TCP_MD5SIG_EXT`、`TCP_AO_ADD_KEY`、`TCP_AO_DEL_KEY`、`TCP_AO_INFO`、`TCP_AO_REPAIR` | 未实现 TCP 签名与认证选项的密钥、状态查询及恢复。忽略后应用可能误以为连接已经通过认证。 |
| `TCP_ULP` | 没有统一加载或查询 Linux TCP 上层协议的机制。普通 TCP 收发不能代替所请求的协议处理。 |
| `TCP_IS_MPTCP` | 未实现多路径 TCP 状态查询，仅凭 socket 类型无法确定该连接是否使用多路径 TCP。 |

### UDP

| 选项名 | Windows、macOS、iOS 拒绝的原因 |
| --- | --- |
| `UDP_ENCAP` | 没有映射 UDP 隧道封装类型和解封装处理。普通 UDP socket 交付的载荷可能与隧道端点期望的不同。 |
| `UDP_CORK` | 需要先缓存多次写入，在解除时发成一个数据报。逐次发送的 `MSG_MORE` 在最后一片触发发送，无法代替通过 socket 选项解除缓存。忽略会把一个数据报拆成多个。 |
| `UDP_SEGMENT` | 需要按指定段长把一次写入拆成多个数据报。当前没有做发送分段，忽略后可能只发出一个大包或遇到包长错误。 |
| `UDP_NO_CHECK6_TX`、`UDP_NO_CHECK6_RX` | 未统一适配 IPv6 UDP 零校验和的发送与接收规则。忽略后依赖该模式的隧道可能无法互通。 |

### 仅设置支持字节透传

以下三项在 Linux 上仅对设置请求做字节透传。查询时，内核需要先从输出缓冲区读取调用方指定的条件。当前通用查询只传输出容量，无法传入这些条件，因此 host 库在调用内核前返回 `ENOPROTOOPT`。

| 协议层 | guest 选项 | Linux 设置 | Linux 查询 | Windows、macOS、iOS 读写均拒绝的原因 |
| --- | --- | --- | --- | --- |
| IPv4 | `IP_MSFILTER` | 字节透传 | 拒绝 | 没有转换 IPv4 组地址、接口地址、过滤模式及变长源地址列表。 |
| IPv4、IPv6 | `MCAST_MSFILTER` | 字节透传 | 拒绝 | 没有映射接口索引及不同地址族的组播源过滤结构。 |
| IPv6 | `IPV6_FLOWLABEL_MGR` | 字节透传 | 拒绝 | 没有实现 Linux 流标签的申请、共享、续期和释放，无法报告标签的归属与剩余寿命。 |

## 如何判断未列出的编号

1. 先按 guest Linux 的 `level` 和 `optname` 查表。同一个数字在不同层含义不同，例如 TCP 的 1 是 `TCP_NODELAY`，UDP 的 1 是 `UDP_CORK`。
2. 若上表列出了对应的选项和读写方向，优先按表中规则处理。
3. Linux 对其余 `level` 和 `optname` 默认采用字节透传，包括未知协议层和高编号。其他 host 默认拒绝，因为相同编号可能指向不同功能，参数长度和结构布局也可能不同。按原编号调用可能设置错误的选项，静默成功则会让能力探测产生误判。即使 Linux 返回 `ENOPROTOOPT`，也可能是 host 内核不认识该编号。
4. 所有发往 host 的选项都使用字节缓冲区。设置长度或查询容量由调用方给出，guest 内核按需提供完整的连续缓冲区，无法分配时返回 `ENOMEM`。复制参数遇到非法地址返回 `EFAULT`。查询成功只写回实际返回的字节及 `optlen`。权限错误、资源不足和参数错误会原样报告或映射为 Linux errno。

## 实现和测试

- [guest 内核分流](https://github.com/vproxy-tools/unkernel-linux/blob/linux-7.3.4/net/kwsock.c) 中的 `kwsock_setsockopt` 和 `kwsock_getsockopt` 决定哪些选项在 guest 处理，哪些交给 host。
- [host 库选项策略](hosts/syscall/socket/socket.c) 中的 `option_call` 统一处理选项字节，`linux_flat_option` 列出 Linux 字节透传例外。具体适配见 [POSIX](hosts/syscall/socket/posix.c) 和 [Winsock](hosts/syscall/socket/win32.c)。
- 回归用例见 [guest 选项测试](guest/src/test/kwsock_options.h)、[UDP 测试](guest/src/test/kwsock_udp.h) 和 [host 接口测试](hosts/syscall/tests/options.py)。接口约定见 [HOST_SYSCALL.md](HOST_SYSCALL.md#socket-选项分流)。
