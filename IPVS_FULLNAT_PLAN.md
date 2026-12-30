<!-- SPDX-License-Identifier: GPL-2.0-or-later -->
<!-- Copyright (C) 2026 unkernel contributors -->

# IPVS 原生 Full NAT 实施计划

**状态**　方案 C 已在本地 unkernel-linux 7.3.4 实现，默认构建的 Linux 固定版本未变。2026-12-30，WSL2 和 OrbStack 的软件功能与回退验证通过，性能目标部分达成。双 VIP 普通 TUN 的空表回归集中在动态扩容阶段。unkernel 默认采用[固定连接表](native/tests/ipvs/tables.md)。参见[接口和启动](native/tests/ipvs/README.md)、[验收结果与限制](native/tests/ipvs/acceptance.md)和[逐轮数据](native/tests/ipvs/acceptance-2026-12-30.csv)。以下保留设计和验收标准。

**目标**　由 Guest Linux IPVS 在一条连接中保存双向映射。路由决定到真实服务器的出口和默认源地址，IPVS 从该出口带指定 `IFA_PROTO` 标记的本地地址中分配 LIP 和端口。多个 VIP 共享出口池。数据流无需依赖 nf_conntrack、nf_nat 或 POSTROUTING SNAT 规则。保留管理网的连接跟踪及普通 NAT。

**改动边界**　通用内核改动集中在 `net/netfilter/ipvs/` 和两个 IPVS 头文件。以现有 skb、路由、Netfilter hook、地址通知和 IPVS 哈希表为基础。首版预计涉及约 10～14 个内核文件，新增及修改约 1,500～2,500 行，其中已有文件约 400～900 行。估算不含用户态工具、测试及文档。各阶段按实际 diff 单独统计已有文件和新增文件。

## 1. 范围和选择

| 项目 | 首版范围 |
| --- | --- |
| 数据面 | IPv4，远端客户端与远端真实服务器（RS），TCP、UDP，双向地址和端口转换，相关 ICMP 差错、PMTU、IPv4 分片、软件及卸载校验和 |
| 配置 | 独立 `CONFIG_IP_VS_FULLNAT`，按 IPVS destination 选择转发方式，按网络命名空间设置地址标记和端口范围，按实际出口共享池。使用现有 rtnetlink 配置本地地址 |
| 并发 | UP 和 SMP，任意 CPU 建连、收回包和回收。支持 RX/TX worker 相同、部分重叠、完全分离以及队列数不对称。不要求对称 RSS |
| 兼容 | 保留现有调度器和 TCP/UDP 状态机。普通 MASQ、DR、TUN 和管理流量继续工作。FNAT 编译关闭或未配置时保持现有接口和行为 |
| 验证 | Guest 内虚拟网络和 DPDK `net_ring`，WSL2 x86-64 和 OrbStack Linux AArch64。无需物理网卡、VFIO 或宿主防火墙变更。环境参考 [DPDK_PLAN.md](DPDK_PLAN.md) |
| 暂缓 | IPv6、SCTP、TOA、SYNPROXY、FTP/SIP 等应用辅助、FNAT 主备同步、本机客户端或本机 RS、跨地址族、跨 VRF、复杂多路径策略、官方 ipvsadm/keepalived 扩展 |

首版明确拒绝 FNAT 与未实现的持久化模板、单包 UDP、应用辅助、主备恢复等组合。按服务校验时同时检查新增、编辑和反向操作顺序。已有普通服务不受限制。后续扩展需为每个组合补齐连接生命周期、查询和回归测试。后端只看到 LIP 和转换后的端口，获取真实客户端地址需另行设计。

### 1.1 可参考的实现

- [Alibaba/LVS](https://github.com/alibaba/LVS) 和 [LVS 发布的补丁](https://kb.linuxvirtualserver.org/wiki/IPVS_FULLNAT_and_SYNPROXY) 基于 Linux 2.6.32。参考其 [连接与 LIP 绑定](https://github.com/alibaba/LVS/blob/master/kernel/net/netfilter/ipvs/ip_vs_conn.c)、[双向发送和 ICMP](https://github.com/alibaba/LVS/blob/master/kernel/net/netfilter/ipvs/ip_vs_xmit.c) 及转发编号。保留 7.3.4 的可扩容连接表、RCU、路由缓存和协议处理，避免整包移植旧版 IPVS、SYNPROXY、TOA 及工具。
- [DPVS 地址管理](https://github.com/iqiyi/dpvs/blob/master/src/ipvs/ip_vs_laddr.c) 可参考多核地址和端口分配思路。通用 IPVS 代码不能引用 EAL、lcore、ukdpdk 或 unkernel 运行时。
- [IPVS 开发列表讨论](https://archive.linuxvirtualserver.org/html/lvs-devel/2020-10/msg00028.html) 提到 conntrack 及主备协议的兼容问题。现有同步报文没有 FNAT 所需的 LIP、LPORT 及端口占用状态，首版必须防止错误恢复。

## 2. 路由与多 LIP 配置（方案 C）

### 2.1 预期行为

1. IPVS 先按现有服务和调度器选出 RS。针对 RIP 查路由，取实际出接口、下一跳和首选源地址。IPv4 路由的 [src 属性](https://man7.org/linux/man-pages/man8/ip-route.8.html) 可以指定首选源地址，一次解析只返回一个源地址。不能把路由选源当成多地址轮询。
2. 以网络命名空间、地址族及出口设备标识查找候选池。设备重建须识别不同生命周期，不能只凭复用的 ifindex 恢复旧池。地址取自该三层出口的 `in_ifaddr.ifa_local`，按 `ifa_proto` 筛选。首版只支持普通单播、本地有效、可回程的 IPv4 地址。排除未标记的管理地址、VIP、广播、组播、回环和不可用地址。标记地址与 VIP 冲突时拒绝配置或隔离该地址并报告原因。
3. 将选定的 LIP 带入最终路由校验。若源地址、mark 或策略规则会改变出口，重新查路由并限定重试次数。不得从 A 设备取地址却从 B 设备发出。无法稳定选路时拒绝该新连接，记录原因。路由只影响新连接的地址选择，已建连接始终保留原 LIP:LPORT。
4. 先完成 LIP:LPORT 预留，再发布双向连接。后续包直接使用连接保存的映射，仍按正常路由失效机制更新转发路径。新路径无法承载原地址时记录错误，禁止中途换源。

| 模式（拟按 destination 配置） | 有合格的标记地址 | 没有标记地址 | 地址池耗尽或异常 |
| --- | --- | --- | --- |
| `auto`，默认 | 在出口池内分配 | 使用路由默认源地址 | 已有池耗尽、排空、失效或刷新失败时拒绝新建，禁止悄悄借用管理地址 |
| `pool-only` | 在出口池内分配 | 拒绝新建 | 拒绝新建，适合严格隔离的数据口 |
| `route-only` | 仅用路由选源 | 仅用路由选源 | 默认地址无效或无端口时拒绝新建 |

路由选源也必须经过地址合法性、端口冲突和保留范围检查。空池与失效池分别记录。最后一个地址进入排空时保留池状态，排空结束且确认无标记地址后 `auto` 才允许回退。要求永不回退的服务使用 `pool-only`。池的回退策略不得退化为普通 MASQ 或 POSTROUTING。

### 2.2 Guest 配置示意

以下假设 `dpdk1` 已启动且后端位于直连网段。地址标记 **200 是拟定的本地约定**，与 IP 报文的协议号、路由的 `proto`、fwmark 分开。使用前核对 Guest 的 iproute2 版本和地址协议编号占用。只在隔离的 Guest 测试网络中配置。

```sh
ip addr add 10.1.0.1/24 dev dpdk1
ip addr add 10.1.0.32/32 dev dpdk1 proto 200
ip addr add 10.1.0.33/32 dev dpdk1 proto 200
ip addr add 10.1.0.34/32 dev dpdk1 proto 200
ip addr add 10.1.0.35/32 dev dpdk1 proto 200
ip -details -4 addr show dev dpdk1
ip route get 10.1.0.2
ip route get 10.1.0.2 from 10.1.0.32
```

| VIP | RS | 实际出口 | 选择结果 |
| --- | --- | --- | --- |
| 10.0.0.100 | 10.1.0.2、10.1.0.3 | dpdk1 | 共享 10.1.0.32～35 |
| 10.0.0.101 | 10.1.0.2 | dpdk1 | 复用同一池及端口占用状态 |
| 10.0.0.100 | 10.2.0.2 | dpdk2 | 使用 dpdk2 独立标记的地址 |

普通 `ip addr` 仍是地址配置入口，禁止另建每 VIP 的 LIP 增删列表。若基础镜像的 BusyBox `ip` 缺少该参数，测试工具直接发送 `RTM_NEWADDR` 和 `IFA_PROTO`，再通过 `RTM_GETADDR` 回读确认。配置 FNAT 转发方式仍需能识别新方式的 IPVS Generic Netlink 客户端。

### 2.3 地址同步和在线排空

- 初始化时扫描已有地址，覆盖先配地址后启用 IPVS。注册 IPv4 地址及 netdevice 通知，按 netns 处理新增、删除、接口上下线、设备卸载、迁移、重命名和命名空间退出。通知注册与首轮扫描之间不可漏事件。
- **7.3.4 的特殊情况**　`net/ipv4/devinet.c::inet_rtm_newaddr()` 的已有地址替换分支会更新 `ifa_proto` 并发送 `RTM_NEWADDR`，未同时调用普通 `inetaddr_chain` 的增删通知。仅监听 `register_inetaddr_notifier()` 会漏掉只改标记的 `ip addr replace`。有效期、弃用等状态变化也需复核。
- 采用通知触发增量更新、可显式触发的全量刷新和低频后台核对。首版建议仅在启用 FNAT 的 netns 中每 5 秒核对一次，设最大正常收敛目标 10 秒。提供刷新完成的代次和错误状态，运维切换以确认的新代次为准。数据路径不得逐包遍历网卡地址。刷新失败时禁止使用未经确认的新池，避免把失败解释为无池。
- 控制面在适当的 RTNL/网络命名空间锁下构建池快照，经 RCU 发布。旧连接持有稳定的地址及端口资源引用，地址列表重建不得重置分配位图。读侧不保存裸 `in_ifaddr *`。销毁时停止新分配，取消工作项，等待连接释放、RCU 读者及回调结束。核对 RTNL、IPVS 控制锁、分配器锁和桶锁顺序。
- 正常下线先去掉 FNAT 标记并保留本机地址，显式刷新并确认停止分配，等活跃数和待回收端口归零后再删地址。路由首选源不应指向正在排空的地址。需要保证无回退时先切到 `pool-only`。强删地址或设备可能导致已有连接失去回程，不能承诺无损。此时停止新分配、保留旧占用直到安全回收并提供告警。重加同一 IP 也不得提前复用。

## 3. 连接模型和端口资源

### 3.1 双向索引

示例中 CIP 为客户端、VIP 为虚拟服务、RIP 为后端、LIP 为 FNAT 的本地地址。每条映射还包含 netns、地址族和传输层协议。

| 方向 | IPVS 接收的元组 | 改写后发出的元组 |
| --- | --- | --- |
| 请求 `hn0` | 192.168.1.10:45678 → 10.0.0.100:9000 | 10.1.0.32:30001 → 10.1.0.2:9001 |
| 回包 `hn1` | 10.1.0.2:9001 → 10.1.0.32:30001 | 10.0.0.100:9000 → 192.168.1.10:45678 |

- 沿用 `ip_vs_conn.hn0/hn1`、现有 SipHash、RCU 查找和可扩容表。普通 MASQ 的反向键仍为 RIP:RP → CIP:CP。FNAT 反向键换为 RIP:RP → LIP:LP。哈希构造、最终比较、扩容重哈希和卸载必须使用同一规则。不要新增第三张逐连接索引。
- 在 `ip_vs_conn_hash()` 之前固定映射。检查重复 SYN、并发首包和冲突。在桶锁及扩容并发保护下保证同一原始流只有一个胜出的连接，失败者撤销端口、引用、连接数与 RS 计数。仅在插入前无锁查一次不足以防重。检查与普通 NAT 反向键及池外流量的冲突。
- 保持已建连接的映射和转发方式不可变。修改 RS 转发方式时拒绝不安全的原地切换，或通过旧连接排空后重建处理。不能仅因 MASQ 和 FNAT 都用双哈希就跳过反向键调整。
- 优先利用现有布局空隙或按需扩展。测量 `sizeof(struct ip_vs_conn)`、实际 slab 对象大小和每百万条增量。比较内联字段和独立扩展的缓存代价，避免普通 IPVS 连接无条件分配第二个对象。

### 3.2 端口分配和释放

1. 首版按 `(netns, AF, protocol, LIP)` 共享端口占用状态，同一 LIP 的多个服务、出口、CPU、路由选源和池选源不能重复分配同一端口。TCP、UDP 可独立分配。暂不按 RIP:RP 放宽复用。出口决定候选集合，分配器负责全局唯一性。
2. 每个 LIP、协议使用位图或等价结构，先实现可证明正确的分片同步，再增加 per-CPU 游标和按需借用的端口块。无空闲时遍历其他合格 LIP 并回收空闲缓存块，限制尝试次数。禁止全局逐连接大锁、按包分配、只在原 CPU 上释放或按固定 worker 数永久切割容量。
3. 端口范围可配置。建议测试默认值 16384～32767，部署前核对本机临时端口范围、监听服务、显式绑定和其他 NAT 规则。FNAT 专用地址与端口段须隔离，必要时通过 `ip_local_reserved_ports` 防止自动选端口，并保留已有设置。该 sysctl 无法排除显式 bind。首版要求独占所配置的范围，冲突配置需报告并避免截获本机业务，特别测试 `route-only` 共享主地址的场景。
4. 可用容量上限为各 LIP 可用端口数之和，扣除预留、隔离期和缓存占用。128 个 LIP × 16,384 个端口约 210 万个同协议映射。1024～65535 全范围理论上每地址 64,512 个端口，仅用于独占地址容量估算。单地址小池只做相应规模测试。
5. TCP 重传沿用已有映射。覆盖半开超时、FIN、RST、TIME_WAIT、客户端元组复用和延迟报文。UDP 按 IPVS 超时回收。明确延迟复用规则，验证连接摘链、最后引用释放和端口再分配之间的顺序。RCU 只保证内存生命周期，不能替代网络迟到包保护。
6. 端口耗尽时不发布半成品连接，不回退到未标记地址。按出口、LIP 和协议记录容量、在用、待回收、分配重试、冲突、耗尽和回滚。验证跨核释放、CPU 上下线、地址删除重建及 netns 销毁时无泄漏。

## 4. Linux 通用代码改动清单

以下路径相对于 [unkernel-linux](https://github.com/vproxy-tools/unkernel-linux/tree/linux-7.3.4)。表中 `ip_vs_*.c`、`Kconfig`、`Makefile` 位于 `net/netfilter/ipvs/`。函数名定位到当前源码，新增接口名均为提议。

| 文件 | 需要实施的改动 | 关键检查 |
| --- | --- | --- |
| `Kconfig`、`Makefile` | 新增默认关闭的 `IP_VS_FULLNAT`，随 IPVS 编译，按 TCP/UDP 配置裁剪。单独编译地址池和转发文件 | 不依赖 `NF_CONNTRACK`、`NF_NAT`、DPDK 或特定架构。关闭时没有残留符号、分配及通知 |
| `include/uapi/linux/ip_vs.h` | 拟用 `IP_VS_CONN_F_FULLNAT = 0x0005`，当前 `FWD_MASK=0x0007`，已用 0～4。追加模式、能力、池状态和统计所需的 Netlink 枚举 | 不改旧枚举值和 legacy 结构大小。确认编号无冲突。新工具先探测能力，旧内核或关闭配置时拒绝操作 |
| `include/net/ip_vs.h` | 扩充 `ip_vs_conn`、`ip_vs_dest`、`netns_ipvs` 的必要字段。增加 FNAT 判定、映射访问、生命周期和禁用时的内联实现 | 更新 `ip_vs_conn_use_hash2()`、`ip_vs_fwd_tag()`。模板不持有端口。避免全局替换所有 MASQ 判断 |
| `ip_vs_ctl.c` | 在 destination 创建/编辑、Generic Netlink policy、解析与 dump、proc 输出中接入 FNAT。检查 `NOOUTPUT`、RS 哈希、源地址策略、端口范围及并发编辑 | FNAT 必须接收回包。逐处核对 `ip_vs_rs_hash`、RS 查找和 FTP 特例，不能顺带开启反向主动建连或辅助模块。旧 sockopt 对不支持的设置明确报错 |
| `ip_vs_laddr.c`（新增） | 按第 2、3 节实现地址发现、刷新、排空、共享端口分配、跨核回收及统计 | 不修改 `devinet.c` 或给 rtnetlink 增加私有地址属性。数据面使用稳定快照 |
| `ip_vs_fnat.c`（新增） | 集中处理新连接选路和预留、映射提交或撤销、正反向转换、回包重路由及独立计数 | 路由、端口、skb 和连接引用具有明确的成功转移与失败释放路径 |
| `ip_vs_conn.c` | 修改 `ip_vs_conn_new()`、`ip_vs_conn_hashkey_conn()`、`ip_vs_conn_out_get()`、`ip_vs_conn_hash()`、`ip_vs_bind_xmit()`。检查 `ip_vs_conn_change_fwd_mask()`、延迟填充 cport、扩容、摘链、过期和 RCU 释放 | 反向比较改用 LIP:LP。FNAT 不继承 `IP_VS_CONN_F_NFCT`。覆盖所有构造入口、分配失败和并发销毁，释放恰好一次 |
| `ip_vs_core.c` | 在 `ip_vs_schedule()` 选定 RS 后接入预选路。检查 `ip_vs_out_hook()`、`handle_response()`、`ip_vs_in_hook()`、ICMP 解析与 per-net 初始化/清理、模块退出回滚 | 回包通常进入 `LOCAL_IN`。命中 FNAT 后完成状态更新及发送，不能继续递交本机 TCP/UDP。保留普通报文、非相关 ICMP 及其他服务的原行为 |
| `ip_vs_xmit.c` | 提取或复用 `do_output_route4()`、`__ip_vs_get_out_rt()`、`ip_vs_nat_xmit()`、`ip_vs_nat_send_or_cont()` 的选路、MTU、写时复制、校验和及发送逻辑 | 地址选择早于入表。核对 `dest_dst` 的缓存键、失效和引用。处理 early demux、TTL、邻居解析、重入和 skb 所有权 |
| `ip_vs_proto_tcp.c` | 从现有 `tcp_dnat_handler()`、`tcp_snat_handler()` 和增量校验和辅助函数中复用适用部分，增加两端改写 | 保留序号、选项、负载和原状态机。应用辅助不重复执行。普通 NAT 无行为变化 |
| `ip_vs_proto_udp.c` | 对应 UDP 双端改写，处理伪首部、零校验和和部分校验和 | IPv4 原始零校验和保持语义，计算结果为零时按协议编码。双向数据及超时验证 |
| `ip_vs_sync.c` | 发送和接收端均防止把 FNAT 当普通连接同步。能力未实现时拒绝受影响组合或显式跳过并提供计数 | 核查 v0/v1 和 backup mask。不能在备机还原缺少 LIP:LP 的连接，普通服务同步继续可用 |

**只核对，原则上不修改**　`ip_vs_nfct.c`、`ip_vs_ftp.c`、`ip_vs_app.c` 及调度器。FNAT 从入口避开依赖 conntrack 的分支。保留 `net/netfilter/nf_conntrack*`、`nf_nat*`、`net/ipv4/{route,fib_semantics,devinet}.c`、TCP/UDP 栈、skb 布局、SMP 调度、ukdpdk、kwnet 和 Go runtime。若后续发现必须越界，先记录具体调用路径、复现和最小替代方案，单独评审改动。

**项目侧**　通用代码稳定后，在 `arch/wasm/configs/kw_defconfig` 按需启用并检查实际生成的 `.config`。主仓库增加 Guest 配置/验证工具和可重跑的隔离测试，复用 [DPDK 测试入口](hosts/go/dpdk_linux_test.go) 及两端口运行方式。开发时用 `KSRC="$HOME/unkernel-linux"`，按[内核协作约定](.agents/kernel.md)在两个仓库本地提交、整理历史或调整 `LINUX_COMMIT`，验收无需推送。

## 5. 数据面和路由约束

### 5.1 请求

- 现有 `ip_vs_conn_new()` 末尾已经调用 `ip_vs_conn_hash()`，普通 NAT 在之后的 `ip_vs_nat_xmit()` 才调用 `__ip_vs_get_out_rt()`。FNAT 需要把首次路由解析放在连接发布前，不能先按 CIP 插入再换成 LIP。优先拆出不修改 skb 的查询函数，首包复用已验证的路由引用。
- `do_output_route4()` 当前以目的地址为主构造 `flowi4`，可返回 `fl4.saddr`，现有 `ip_vs_dest_dst` 缓存 `dst_cache/dst_cookie/dst_saddr`。同一 RS 存在多 LIP、mark、策略路由或 ECMP 时，单一 destination 缓存可能不适用。按实际路由输入校验缓存，不能证明等价时绕过共享缓存。覆盖路由更新、源地址变更、下一跳失效、出口切换和无路由。
- 转换前检查 IP 头长度、L4 最小长度、可写区域和非线性 skb。一次性处理双端地址、端口与校验和。普通包采用增量更新，`CHECKSUM_PARTIAL` 正确调整伪首部，核对 `CHECKSUM_COMPLETE`、`CHECKSUM_UNNECESSARY`、GSO 和软件分段。不得因载荷变大而无条件全包复制。

### 5.2 回包

- LIP 是 Guest 本机地址，RS 回包通常到达 IPv4 `LOCAL_IN`，此处已有 `ip_vs_out_hook` 早于 `ip_vs_in_hook`。优先复用现有 hook。普通 `ip_vs_route_me_harder()` 对 `LOCAL_IN` 直接返回，单纯改写目的地址后 `NF_ACCEPT` 会继续走本地投递。
- 通过反向键找到连接，改写为 VIP:VP → CIP:CP，清除不再有效的本机 socket 关联和旧 dst，用转换后的元组查到客户端的路由。复用 IPVS 发送约定、`skb->ipvs_property` 和必要的 untracked 标记。发送接管 skb 时返回 `NF_STOLEN`，失败时只释放一次。核对 `LOCAL_OUT`、`POST_ROUTING` 重入和 FORWARD 过滤语义，避免重复调度、计数或减 TTL。
- 状态、统计、超时刷新和连接引用在每个方向各执行一次。未命中流量不得误投已有连接。对专用 FNAT 地址段的迟到回包与同机正常 socket 流量分别验证。

### 5.3 ICMP 和 PMTU

复用现有 `ip_vs_out_icmp()`、`ip_vs_in_icmp()`、`ip_vs_nat_icmp()`、`ip_vs_icmp_xmit()` 等入口。按 ICMP 引用的原始报文反向定位连接，恢复接收端认识的内层地址和端口，处理外层路由与必要的校验和。保留中间路由器来源及正确的下一跳 MTU。覆盖两个方向的 fragmentation needed、目的不可达、TTL 超时、短引用、分片及非相关 ICMP。无完整传输层头时不得越界或凭不完整元组改写。

## 6. conntrack 隔离和控制面

### 6.1 两种验证环境

| 环境 | 配置和要求 | 如何证明 |
| --- | --- | --- |
| 常规 Guest，默认部署 | 保留 conntrack 和管理网 NAT。FNAT 连接不设置 NFCT 标志，不执行 `ip_vs_update_conntrack()`，移除对应 POSTROUTING SNAT。对需要避开跟踪的流量在 conntrack 前用 raw 优先级 NOTRACK，限制到测试数据网、VIP 服务以及 RS → LIP 端口段，核对相关 ICMP 和重新注入的输出路径 | 同时建立管理连接和数据连接。检查数据流的双向规则命中、未跟踪状态、conntrack 新建/确认事件或分配路径计数，管理连接仍能被跟踪和 NAT |
| 精简 Guest，独立对照 | `CONFIG_NF_CONNTRACK=n`、`CONFIG_NF_NAT=n`、`CONFIG_IP_VS_NFCT=n`，关闭会反选这些选项的 FTP、SIP 等依赖，保留 IPVS 所需的 Netfilter 基础能力 | 核对最终 `.config`，编译、启动并通过同一套 TCP/UDP/ICMP 和回收测试，证明功能没有隐藏的 conntrack 依赖 |

`net.ipv4.vs.conntrack=0` 只控制 IPVS 如何处理跟踪状态。若已注册 IPv4 conntrack hook，`PRE_ROUTING` 可早于 IPVS 的 `LOCAL_IN` 分配临时条目。只看测试结束时 `nf_conntrack_count=0` 不足以证明没有分配开销。分别测量保留跟踪、双向早期 NOTRACK、精简内核三种情形。开启全局 `vs.conntrack=1` 时也要确认 FNAT 的行为与普通 MASQ 相互独立。不得对所有接口或整个 Guest 一刀切关闭跟踪。

### 6.2 拟提供的配置和可观测性

- IPVS Generic Netlink 复用现有 service/destination 接口，`IPVS_DEST_ATTR_FWD_METHOD` 选择 FNAT，追加模式属性。提供能力探测和参数回读。验证未知值、越界端口、保留地址标记、混合转发模式和不支持的配置，返回明确错误。旧工具不认识 FNAT 时不能静默写成 MASQ。
- 标记值、端口上下限和刷新策略按 netns 管理。首版在存在活跃池时禁止直接缩减在用端口范围或切换标记编号，先排空再变更。配置需相应网络命名空间的管理权限。
- 提供池快照、刷新请求和代次查询。至少列出 netns 内的接口、LIP、协议、状态、容量、在用、待回收、耗尽、冲突、借用、地址刷新失败、路由错误和丢包原因。连接查询可同时看到 CIP、VIP、RIP、LIP 及四个端口，保留既有 proc 输出格式或使用单独视图。
- 测试工具只负责 IPVS 配置、地址回读、统计和校验，数据包转发不能依赖用户态守护进程。以标准 iproute2 或等价 rtnetlink 调整地址，保留已有 IPVS 工具的普通服务操作。

## 7. 实施顺序和阶段验收

每阶段保留独立、可回退的内核改动和对应测试。阶段通过以实际运行、计数及配置回读为准。计划中的功能不能仅凭编译成功标记完成。

| 阶段 | 实施步骤 | 阶段验收 |
| --- | --- | --- |
| P0 基线 | 固化原有 ring 对端、Guest 配置、地址回读和采样。检查当前配置、结构大小、缓存布局、路由和 hook 路径。确认 `IFA_PROTO` 新增、替换和删除行为 | 未改内核能重跑普通 IPVS NAT、conntrack 规则未命中、POSTROUTING SNAT 三组。能分别观察地址 proto、路由 src、后端实际源地址和 conntrack 分配 |
| P1 接口与开关 | 加 Kconfig、UAPI、能力探测、参数校验及最小 Guest 工具，未接通数据面前拒绝启用实际 FNAT 服务 | 开关两态、TCP/UDP 裁剪、常规和无 conntrack 配置可编译。新旧工具对普通服务增删查一致，非法配置无残留 |
| P2 选路和池 | 提取首次选路，接入地址通知、初始扫描、刷新、快照与排空，完成三种模式和容量查询 | 同一 VIP 跨两个后端网络选对出口；两个 VIP 共享同池。覆盖地址先于服务、纯 proto 替换、接口重建、最后一个地址移除及路由变化 |
| P3 连接与分配 | 先做小池精确占用和回收，再接双向哈希、重哈希、并发首包去重、失败回滚及跨核释放 | 小池填满后下一条按预期失败，旧连接无损，回收后容量恢复。并发重复 SYN 只占一条映射。扩容、删 RS、清服务和销毁 netns 后无重复或遗留 |
| P4 IPv4 TCP | 完成请求和回包改写、重新选路、状态机、计数、校验和及不跟踪路径。先用单 VIP、单 LIP、单 CPU 验证，再放大到 SMP | 从模拟后端和真实 Guest socket 两端验证三次握手、双向负载、FIN/RST、超时和复用。没有递交本机的错误回包，无重复发送 |
| P5 UDP、ICMP 和异常路径 | 加 UDP 双向映射、零校验和、分片、ICMP 引用翻译、PMTU、GSO、错误注入和回收保护 | 第 8 节协议项通过。无路由、MTU 变化、分配失败或强删地址不会破坏其他服务，不会泄漏端口及引用 |
| P6 SMP 和兼容 | 增加 per-CPU 端口块、跨核归还与借用。覆盖软件网卡和 DPDK 队列矩阵，验证 kwnet 与 conntrack 并存、无 conntrack 构建和同步保护 | 双平台功能矩阵通过，错误计数符合预期。单热点 CPU 可使用剩余容量，不依赖固定 CPU 编号。普通 MASQ、DR、TUN 无功能回归 |
| P7 性能与交付 | 按第 9 节同机交错复测，检查 CPU、内存、回收、性能回归和实际 diff。整理复现步骤及故障诊断 | 交付原始采样、逐轮校验、对照表、限制和版本配置。按第 10 节检查回退。发布时再核对固定版本能否从远端取得 |

## 8. 必测矩阵和判定条件

### 8.1 选路、分配及生命周期

| 测试 | 判定条件 |
| --- | --- |
| 三种模式 × 无标记、单 LIP、多 LIP、主地址加别名 | 选源符合第 2 节，实际后端抓到的源地址和池占用一致。单个客户端用大量不同源端口时能利用多个 LIP |
| 多 VIP → 同一 RS，同一 VIP → 两个出口，多个 netns 使用相同 IP | 同池端口全局唯一，跨 netns 互不影响。不会串到另一个出口或管理网。不同协议可复用数值相同的端口 |
| 两个 LIP 各 8 个可用端口 | 单协议可成功占用 16 个，保持存活时第 17 条失败且耗尽计数增加。释放并结束保护期后再次建满 16 条。多核并发重复执行 |
| 动态加地址、去标记、只改 proto、排空、删后重加 | 显式刷新完成后新连接立即使用新代次，后台核对在目标时间内收敛。旧连接元组不变、同地址重加不重复占用。强删可被诊断 |
| 切换路由 src、出口、mark、路由撤销、设备 down/up、重建和迁移 | 路由缓存正确失效。已建连接不改 LIP，无法继续转发时有可区分的错误。无错误出口发包或跨设备复用旧池 |
| CPU 并发首包、重传、哈希表扩缩、连接淘汰、内存分配失败 | 每个已接纳原始流仅一条映射，正反查始终一致。无端口双重释放、负引用、空连接残留或死锁。单个 CPU 负载偏高时仍可借用空闲端口 |
| 大量建连、关闭和重建，反复清服务及销毁网络命名空间 | 至少 10 轮建满、排空和重建。等待超时、隔离期和 RCU 完成后连接、端口与对象引用回到基线。无随轮次持续增长的内存占用 |

### 8.2 协议、共存和转发

- TCP 覆盖 SYN 重传、乱序、半开、双向数据、大包、选项、双向 FIN、RST、超时及相同客户端四元组快速重用。验证旧报文不会被投递给错误客户端。另用实际 socket 做短连接及长连接回归。
- UDP 覆盖双向多报文、零/非零校验和、超时前续期、超时后新映射和晚到报文。相关 ICMP 和 PMTU 需在两个方向校验外层与引用内容，改变 MTU 后能按反馈恢复数据传输。
- 对非线性、分片、GSO 与各类 checksum 状态，在线路对端完成分段和校验后判定。无硬件时使用软件分段及合成 skb 测试，硬件 offload 留待独立验证。
- 同时跑普通 MASQ、DR、TUN、FNAT 和 kwnet 管理连接。确认原有服务的报文、统计和路由保持一致。FNAT 规则不误伤未命中的 VIP、RS、本机服务及其他命名空间。负例覆盖持久化、辅助模块、单包 UDP、同步导入及非法转发方式。
- 调试构建在平台可用时开启 lockdep、KASAN、KCSAN 等检查，分别记录实际可用项。性能构建关闭调试插桩。所有正常用例无 panic、WARN、锁死、错误重入、无故丢包或未归还的 mbuf。

### 8.3 网卡与 CPU 拓扑

至少在 WSL2 x86-64 和 OrbStack Linux AArch64 用软件 PMD 跑通本核、跨核两种双口场景。多核机器追加不对称和完全分离场景。表内为示例 Guest CPU 集合，0、1 保留给管理和对端。每个 worker 仍只有一个轮询线程。

| 场景 | dpdk0 RX / TX | dpdk1 RX / TX | 重点 |
| --- | --- | --- | --- |
| 双核本核 TX | 2 / 3 | 3 / 2 | 请求和回复各自直接发送 |
| 双核跨核 TX | 2 / 2 | 3 / 3 | 两个方向均通过跨核 ring |
| 部分重叠和队列不等 | 2,3 / 3 | 3 / 2,4 | 本核优先及非本核映射同时发生 |
| 收发完全分离 | 2,3 / 4,5 | 2,3 / 4,5 | 连接创建、回包查找、TX 和释放可分属不同 CPU |

另用单 CPU 和不启用 DPDK 的普通 Linux 虚拟网卡验证相同的 FNAT 功能。记录各核新建数和每端口 RX、TX、direct、ring、full、wrong、short、drops、回收及错误计数。按流量方向核对直发和跨核比例，不能只依据配置推断实际路径。

## 9. 性能基线和验收

### 9.1 已测对照，2026-12-30

WSL2 x86-64 Hybrid，4 vCPU，1 GiB Guest，worker 2、3，CPU 1 运行内存对端，两个 DPDK ring 端口，64 字节输入帧，每方向最多 96 条在途握手。每轮从空表建至 100 万条活跃连接，模拟后端收到并校验最终 ACK 后计数。每组 3 轮中位数，单位为 CPS。双 VIP 两侧各建 50 万条，数值为合计。该测试不含关闭及应用层处理。

| 场景 | 普通 IPVS NAT，2 MiB | 开 conntrack，规则未命中，2 MiB | POSTROUTING SNAT，普通页 | POSTROUTING SNAT，2 MiB |
| --- | ---: | ---: | ---: | ---: |
| 单 VIP 本核 TX | 414,869 | 207,834 | 156,573 | 187,454 |
| 单 VIP 跨核 TX | 352,702 | 未测 | 154,715 | 179,771 |
| 双 VIP 本核 TX | 587,507 | 316,371 | 252,227 | 283,776 |
| 双 VIP 跨核 TX | 463,841 | 未测 | 235,774 | 273,386 |

普通 NAT 来自单独一批测试，不能把差异全部归因于某个函数。启用 conntrack 后百万连接的 Guest Slab 从约 324 MiB 增至约 577～578 MiB。POSTROUTING 试跑中，32 个地址实际使用 25 个，完成 965,123 条后记录 96 次 conntrack 插入失败。扩大至每出口 128 个地址后，正式 24 轮均完成。这些数据用于制定目标。原生 FNAT 实测使用同批交错跑的对照数据。

### 9.2 复测方法

1. 固定内核、编译选项、CPU 亲和性、Guest 内存、PMD、队列、后端 RR、客户端和端口分布。IPVS `conn_tab_bits=19`，动态扩容对照显式传入 `ip_vs.conn_tab_fixed=0`，记录实际起始和结束桶数。conntrack 对照使用 524,288 桶、上限 1,572,864，POSTROUTING 每出口 128 个地址。原生池按出口打标，确认地址容量足够。记录地址绑定位置和端口范围差异。
2. 同机交错跑普通 NAT、conntrack 开启但规则未命中、POSTROUTING SNAT、原生 FNAT 早期 NOTRACK。补测保留前置跟踪开销及无 conntrack 构建。各测普通页/2 MiB、单/双 VIP、本核/跨核。每组至少 3 次独立启动，换序并输出中位数、最小/最大值、逐轮数据及相对当批基线的比例。
3. 记录 1 万、10 万、50 万、100 万连接时的累计与区间 CPS。每轮预期正好 100 万次握手、300 万个已校验转发报文，核对两个方向的 IP、端口、TCP 标志、序号、校验和、IPVS ActiveConn、LIP 分配和 per-CPU 统计。FNAT 不得命中 POSTROUTING SNAT。仅在端口耗尽等专门负例中允许预期失败。
4. 记录对端 CPU、供包和入队重试、worker 忙碌情况、内存水位、Slab、对象大小、端口冲突及丢包。调整窗口、对端并行度或使用独立收发核验证发包能力。若对端饱和或重试限制吞吐，将结果标为端到端下界，不能据此宣布内核上限。
5. 补测长连接 TCP/UDP 转发 PPS、含 FIN/RST 的持续新建回收、热点单 RS 和多 RS 扩展。将空表突发、满表稳态和回收压力分列。对比关闭 FNAT 配置和编译开启但未使用两个普通 IPVS 版本。测试后恢复宿主大页预留和临时资源。

### 9.3 判定和交付

- **正确性门槛**　正式轮次全数完成，无地址越界、重复映射、错误回包、端口泄漏和非预期丢包。精简内核、普通内核的管理网共存及地址动态变更均通过。任何失败轮必须保留并说明，不得只报告成功样本。
- **性能目标**　WSL2 两 worker、2 MiB、本核 TX 的单/双 VIP 分别争取 33～39 万和 47～55 万 CPS。以同期普通 NAT 的约 80% 及以上、POSTROUTING SNAT 的约 1.7 倍及以上作为优化目标。百万条连接 Guest Slab 争取控制在 340～400 MiB 或更低，另列位图、端口缓存和非 Slab 内存。跨平台报告相对值，避免将该绝对目标套到不同机器上。
- **回归检查**　普通 NAT、DR、TUN 同条件重复出现超过 5% 的下降时增加轮次并排查。未达到目标时提供对端、路由缓存、哈希扩容、锁竞争、校验和、前置 conntrack 与端口回收的分项证据，区分功能通过和性能通过。
- **交付物**　内核改动清单、Guest 配置示例、自动化测试、带日期的环境和复测命令、原始 CSV、失败样本、覆盖矩阵、已知限制及回退记录。未运行项目标为未验证。

## 10. 上线与回退

先在隔离服务启用 `pool-only` 并观察地址池、回包和管理链路，再按需启用 `auto`。回退时停止 FNAT 新建并保留旧 LIP、路由和对应 NOTRACK 条件，排空现有连接及延迟回收端口。确认无旧映射后移除专用规则，恢复普通 MASQ 与所需的 conntrack、POSTROUTING 配置，再切换流量。旧连接无法直接迁移到另一套 NAT 状态。最后可关闭编译选项复查普通 IPVS 行为。
