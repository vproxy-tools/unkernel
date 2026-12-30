<!-- SPDX-License-Identifier: GPL-2.0-or-later -->
<!-- Copyright (C) 2026 unkernel contributors -->

# IPVS IPv4 Full NAT 验证记录

2026-12-30 在 WSL2 x86-64 Hybrid 和 OrbStack Linux AArch64 上使用 Guest 虚拟网卡和 DPDK 26.11 软件 ring。测试本身不需要物理网卡、VFIO、宿主防火墙或宿主 netns。每轮启动全新的 Guest。[实施计划](../../../IPVS_FULLNAT_PLAN.md) 列出完整验收范围。

[完整验收与复现](acceptance.md) 汇总两平台的 376 轮样本、普通服务回归、故障注入、资源释放和回退验证。下文保留独立的基础测试和窗口对照。默认 Linux 固定版本未包含本地 FNAT 实现，运行时请指定匹配的源码和镜像。

## 连接表容量

unkernel 的 `kw_defconfig` 默认启用 `CONFIG_IP_VS_TAB_FIXED=y` 和 `CONFIG_IP_VS_TAB_BITS=21`。每个网络命名空间首次创建 IPVS 服务时分配 2,097,152 个桶（16 MiB，内存较小的 Guest 可能下调）。可在 Guest 内核命令行追加 `ip_vs.conn_tab_bits=19` 节省内存，或通过 `ip_vs.conn_tab_fixed=0` 恢复自动扩缩容。见[容量、内存限制与 WSL2 基准](tables.md)。

连接对象默认按需分配。在 Guest 内核命令行追加 `ip_vs.conn_pool_size=1250000`，可为整个实例预留 125 万个连接对象。用 `bash native/tests/ipvs/run.sh pool` 测试耗尽和回收，见[对象池配置和 WSL2 对比](pool.md)。

[百万连接查找与转发对照](stages.md)记录查找遍历次数、缓存布局、候选连接预取和正向桶预取的分阶段测试。

## 运行

使用带 `CONFIG_IP_VS_FULLNAT=y` 的本地 unkernel-linux 7.3.4 和匹配的 UAPI 头文件。按 [Native 构建说明](../../README.md) 和 [DPDK 环境](../../../DPDK_PLAN.md) 第 5 节准备 LLVM、Zig、Go、CMake、libdpdk 和 ring PMD，确认 `pkg-config --modversion libdpdk` 正常。从主仓库根目录执行。

```sh
export KSRC="$HOME/unkernel-linux"
if [ "$(uname -m)" = x86_64 ]; then export KW_NATIVE_HYBRID=1; fi
kernel/build.sh native-smp
KW_BASE_OUT="$PWD/native/build/initramfs" KW_NATIVE_TESTS=1 KW_RELEASE=0 KW_VA=0 KW_VK=0 guest/build.sh base
export UK_IPVS_INITRD="$PWD/native/build/initramfs/base.cpio"
UK_DPDK=ON node native/build.mjs dll
node native/build.mjs go
export UK_IPVS_OUT="$(mktemp -d)"
bash native/tests/ipvs/run.sh
bash native/tests/ipvs/run.sh table
bash native/tests/ipvs/run.sh lifecycle
bash native/tests/ipvs/run.sh pressure
bash native/tests/ipvs/ring.sh --layouts local cross --count 100000
python3 native/tests/ipvs/ring.py "$UK_IPVS_OUT" --layouts shared --duplicate-syn
```

可用 `UK_IPVS_KERNEL`、`UK_IPVS_HOST`、`UK_IPVS_DLL` 指定镜像、Go 宿主及 socket 测试库的绝对路径。单核测试传入 UP 镜像并设 `UK_IPVS_CPUS=1`。socket 日志写入 `$UK_IPVS_OUT/guest.log`，重复执行会覆盖，需保留时每次换目录。ring.sh 在独立构建目录启用 `UK_IPVS_RING_TEST`，只替换软件对端。ring.py 打印各轮日志目录和 CSV 路径，校验失败立即退出并保留日志。不同测试进程应使用独立输出目录。

### Guest 内配置

`fnatctl` 是测试用的静态 AArch64 客户端，使用 rtnetlink 和 IPVS Generic Netlink。下面假设已有前端地址、VIP、到 RS 的路由及回程，且端口段已经独占。首次启用前检查 Guest 的临时端口范围、监听、绑定、保留端口和 NAT 规则。

```sh
/u/fnatctl info
/u/fnatctl pool dpdk1 10.1.0.32 200 4
/u/fnatctl addr dpdk1
echo config 200 16384 32767 >/proc/net/ip_vs_fnat
/u/fnatctl service tcp 10.0.0.100 9000
/u/fnatctl dest tcp 10.0.0.100 9000 10.1.0.2 9001 pool-only
/u/fnatctl list tcp 10.0.0.100 9000
echo refresh >/proc/net/ip_vs_fnat
cat /proc/net/ip_vs_fnat
head /proc/net/ip_vs_fnat_conn
```

- `IPVS_INFO_ATTR_FNAT` 返回最高支持模式 2。转发方式为 5，`IPVS_DEST_ATTR_FNAT_MODE` 的值依次为 0 自动、1 仅标记池、2 仅路由选源。旧 setsockopt 入口拒绝创建 FNAT。一个服务的所有 RS 需要统一使用 FNAT，可单独修改地址选择模式。
- `config PROTO LOW HIGH` 在当前 netns 内生效。标记范围 4～255，端口范围 1024～65535，默认使用 200 和 16384～32767。仍有连接或隔离中的端口时更改范围会返回 EBUSY。已有 socket 冲突会跳过候选端口，单个地址最多连续检查 64 次冲突。部署方仍须防止后续显式 bind 或其他 NAT 并发抢占。
- 先按 RIP 查出口，再带选定 LIP 和端口复查。出口不同则回滚，当前不重试其他出口。连接共享 IPVS 双向索引和状态机。每个 LIP 的 TCP 和 UDP 分开计数，端口按 CPU 优先使用最多 8 个分区，允许借用其他分区。IPVS 摘链后再经过两次位图轮换才允许复用，正常约 5～10 秒。默认每地址六个位图共 12 KiB，另有分配器开销。
- 下线时先去标记，刷新后核对代次、`stale`、设备 `invalid`、`tagged` 和 `draining`。待 `active`、`pending` 都清零后再删地址。后台约每 5 秒核对一次，覆盖单独替换 IFA_PROTO 的情形。强删地址可能导致旧连接中断。严格隔离使用 `pool-only`。
- `exhausted` 表示候选均未分配成功，包含因 VIP 冲突而排除全部候选的情况。`unavailable` 包括无可用池、快照失效及排空时拒绝回退。`route_failed` 和 `rollbacks` 分别帮助检查选路与预留撤销。现有 `/proc/net/ip_vs_conn` 格式保留，`ip_vs_fnat_conn` 依次显示协议、客户端、VIP、RS 和 LIP 四组地址端口。

## 功能覆盖

| 用例 | 实测结果 |
| --- | --- |
| 两平台 socket | TCP 双向 8 KiB、FIN、RST 后复用同一四元组并更换映射，UDP 双向、关闭发送校验和、8 KiB 分片，ICMP 端口不可达及 MTU 1200 反馈均通过 |
| 两平台 lifecycle | 无标记自动回退、仅池拒绝、路由主地址与已绑定 UDP 端口冲突、只替换 proto 后自动收敛、在线去标记、旧 TCP 继续传输、强删重加、VIP 排除、双 VIP 共享、两个出口独立、设备 down/up、同名重建、不同 netns 独立计数均通过 |
| 两平台 pressure | 2 个 LIP 各 8 端口。每轮 16 条 UDP 双向可用，第 17 条失败。活跃期配置更改被拒绝，等待回收后再填满，共 10 轮 |
| 重复 SYN | WSL2 两组、OrbStack 四组，每组 10 万流。在两个 RX 队列提交相同 SYN，两份转发都需命中相同 RS 和 LIP 端口。每组校验 40 万帧和 10 万个唯一映射 |
| WSL2 构建 | UP、SMP、去掉 NF_CONNTRACK、NF_NAT 及 IP_VS_NFCT 的 SMP 均启动并通过 socket 测试。精简内核另跑 100 万 FNAT 握手。关闭 FULLNAT 的 SMP 跑通 100 万普通 NAT 握手。单独裁掉 IPVS TCP 或 UDP 时只编译了 IPVS 子目录 |
| 兼容性 | 普通 MASQ、DR、TUN 的配置、回读及删除通过。拒绝混合目的端转发方式、非法模式、本机 RS、持久化及单包 UDP。普通 MASQ 另有实际转发对照 |

## TCP 新建性能

WSL2 4 vCPU、1 GiB Guest、2 MiB HugeTLB、两个轮询 worker、CPU 1 为软件对端。每个 VIP 使用两个 RR 后端，每方向最多 96 个在途握手。单 VIP 建 100 万条，双 VIP 两侧各建 50 万条。每轮检查后端最终 ACK、300 万个转发报文、IPVS 状态和各 CPU 计数、端口映射、校验和与 mbuf 回收。连接表实际从 256 桶扩到 524288 桶。没有关闭阶段或应用层处理。

| 场景 | 普通 NAT | POSTROUTING SNAT | 原生 FNAT 加 NOTRACK | 相对 NAT | 相对 SNAT |
| --- | ---: | ---: | ---: | ---: | ---: |
| 单 VIP 本核 | 382,748 | 189,397 | 328,601 | 85.9% | 1.73 倍 |
| 单 VIP 跨核 | 374,154 | 186,585 | 303,526 | 81.1% | 1.63 倍 |
| 双 VIP 本核 | 485,886 | 293,758 | 429,654 | 88.4% | 1.46 倍 |
| 双 VIP 跨核 | 448,630 | 264,728 | 409,211 | 91.2% | 1.55 倍 |

表中为同期交错 36 轮的中位数，单位 CPS。FNAT 的 Guest Slab 为 333.9～336.4 MiB，普通 NAT 为 331.7～331.9 MiB，SNAT 为 576.0～576.5 MiB。x86-64 的 `struct ip_vs_conn` 开关两态均为 296 字节。FNAT 双向 NOTRACK 规则合计命中 300 万次，SNAT 规则零命中，结束时 conntrack 计数为 0。测试规则仅用于无外部流量的独立 Guest。

每轮后端收齐，双 VIP 的软件对端有 11.9 万～196.8 万次发送前重试，逐轮等于共享 RX 缓冲池暂时耗尽的次数。将窗口减至 48 后，6 轮均无重试，本核和跨核中位数分别为 419,032 和 362,253 CPS。对端使用忙轮询，窗口变化还会影响并发和批量。这些数字仅反映端到端吞吐。双 VIP 本核未达到计划的 47 万 CPS 和 1.7 倍 SNAT 目标。

复测前按 [DPDK 计划](../../../DPDK_PLAN.md) 准备大页和使用权限，确认 1 GiB Guest 有足够的可用页。脚本不修改宿主配置。此节的测量采用动态连接表，下列命令显式选用该模式。本次环境第一次只分配到 130 个大页，Guest 启动失败，整理可回收缓存和内存后预留 512 个再跑，结束时恢复原值 0。

```sh
python3 native/tests/ipvs/ring.py "$UK_IPVS_OUT" --table-mode dynamic --table-bits 19 --layouts cross local --pages 2M \
  --paths nat notrack snat --count 1000000 --rounds 3
python3 native/tests/ipvs/ring.py "$UK_IPVS_OUT" --table-mode dynamic --table-bits 19 --lanes 2 --pages 2M \
  --paths notrack --window 48 --count 1000000 --rounds 3
# OrbStack 需要至少 6 个可用 CPU
python3 native/tests/ipvs/ring.py "$UK_IPVS_OUT" --table-mode dynamic --table-bits 19 --layouts local cross partial split --count 1000000
python3 native/tests/ipvs/ring.py "$UK_IPVS_OUT" --table-mode dynamic --table-bits 19 --layouts shared split --duplicate-syn
```

[逐轮 CSV](samples-2026-12-30.csv) 前两行为许可证注释。`wsl2-2m` 对应性能表，`wsl2-window48` 为缩小窗口，`wsl2-off` 和 `wsl2-noct` 分别关闭 FULLNAT 和 conntrack。`wsl2-controls` 为普通页单次对照，`miss` 开启跟踪但不命中 SNAT，`tracked` 让 FNAT 经过前置跟踪，`fnat` 使用默认无规则环境。`orbstack` 为普通页单轮队列验证，8 组各 100 万握手。`duplicate` 表示双队列重复 SYN。`wsl2-preliminary` 为开发过程中的 24 轮本核对照，单独保留，未混入表中。`cps_*` 是累计值，`interval_*` 是两个采样点间的值。`directory` 为临时日志目录名。

## 内核改动范围

FNAT 本身的内核通用部分仅涉及两个 IPVS 头文件和 `net/netfilter/ipvs/`，共 11 个文件。两个新文件增加 948 行，原有 9 个文件增加 336 行、删除 15 行。另有 `kw_defconfig` 一行。TCP/UDP 协议模块、路由、Netfilter 核心、conntrack、skb 和网卡驱动保持原样。

内核变更集中在 IPVS 的 Kconfig、Makefile、两个头文件、ip_vs_ctl.c、ip_vs_conn.c、ip_vs_core.c、ip_vs_xmit.c、ip_vs_sync.c 和新增的 ip_vs_laddr.c、ip_vs_fnat.c。故障注入、同步负例和计时由测试目录中的 Clang 覆盖实现。固定桶数由 IPVS 启动参数控制。当前限制及未验证项见[验收边界](acceptance.md#证据边界)。
