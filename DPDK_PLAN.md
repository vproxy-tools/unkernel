<!-- SPDX-License-Identifier: GPL-2.0-or-later -->
<!-- Copyright (C) 2026 unkernel contributors -->

# Native SMP 的 DPDK 接入计划

**状态**　WSL2 x86-64 和 OrbStack Linux ARM64 已通过 P0–P7 软件 PMD 验收。构建和复测方法见第 5.1、5.3 节，分项结果见第 6 节和[性能报告](DPDK_RESULTS.md)。当前数据口仅支持 `net_ring`，未验证硬件 DMA。

**目标**　在 Linux 宿主的 Native SMP 上保留 `kwnet` 管理网卡，新增独立的 DPDK 数据网卡。每个 worker vCPU 持续轮询分配给自己的 RX 和/或 TX 队列。Go、普通 Guest 进程和管理网络留在非 worker 核。第一个 worker 兼任 EAL main lcore，省去专用 master 核。

**调试约束**　从首次启动到合并验收，全程可在没有物理网卡的 WSL2 或 Linux CI 上完成。使用真实 DPDK EAL、软件 PMD 和内存中的对端。默认测试不需要 PCI 设备、VFIO、宿主大页、TAP、外网、宿主网卡重绑或修改宿主网络配置。硬件验证单独记录，不阻塞软件验收。

## 1. 范围与可复用能力

| 项目 | 本计划的选择 |
| --- | --- |
| 平台 | Linux x86-64、AArch64 Native SMP。先用 x86-64 Hybrid 调试，再验证 Native-Only 和 AArch64 支持的组合。不开启 DPDK 时保持现有 UP、SMP、Wasm、其他宿主和多实例行为 |
| 管理面 | `eth0` 沿用 kwnet、Go NAT 或现有后端，保留现有启动配置、管理连接、统计、XDP 和 AF_XDP 回归 |
| 数据面 | 每个 PMD 端口注册一个 `dpdk%d`，通过 Linux `net_device`、NAPI、XDP、skb、qdisc 和协议栈工作。收发直接走同一 vCPU 的 C Runtime，绕开 Go 设备分发与 CPU 0 代理 |
| 并发 | 支持单 worker 和多 worker。每个端口分别按 RX、TX 的 worker 数分配队列。各端口分别校验能力，禁止两个轮询者并发访问同一个非线程安全的 PMD 队列 |
| 内存 | 优先一次映射符合条件的可写 Guest RAM，支持只映射报文池。共享数据页，分别维护 mbuf、skb 的描述符和引用。保留按包复制回退 |
| 依赖 | 优先使用公开 DPDK API 和 Linux 现有网络机制。首选只改 Native 运行时、架构适配层和新驱动，避免修改通用网络栈、调度器及 DPDK 源码 |
| 暂不扩展 | 不改造 kwnet 多队列，不引入独立用户态 TCP/IP 栈，不恢复原生用户程序的 BPF/XSK 代理，不要求 AF_XDP 零拷贝、跨进程共享 EAL 或带在途 DMA 的快照 |

### 1.1 现有实现与验证边界

- [Native 线程启动](native/runtime/vm.c)为每个从核创建独立 pthread。Guest `arch/wasm/kernel/irq.c` 通过每核 pending word 和轮询点处理 IPI 与定时器。接收者处于 DPDK 轮询状态时，普通 IPI 可省略 `uk_futex_wake()`。
- [Go CPU 0 事件循环](hosts/go/internal/runtime/vm.go)默认启用 C Idle Wait。DPDK worker 通过 C 路径通知管理核处理 Console、Panic、Halt，其他从核仍可直接调用 `vm_notify()` 进入 Go。
- Linux `drivers/net/kwnet.c` 和 `kwnet_xdp.h` 将设备 IRQ、NAPI 和实际宿主发送集中在 CPU 0。[Go 网络后端](hosts/go/internal/netdev/netdev.go)只有一条 RX 队列，按帧复制，继续用于管理面。
- [内存接口](include/unkernel.h)的单实例配置上限为 64 GiB。[arena](native/memory/arena.c) 起始 64 KiB 是保护区，[ELF 加载器](native/memory/elf_loader.c)还设置代码段和只读段权限。通过 `uk_arena_retain()` 获取基址、长度和 `rw_start`，不把整个地址范围假设为可 DMA。
- **2026-12-29 前置实验**　WSL2 x86-64 的四核 Hybrid 实例以 `isolcpus=domain,2-3` 启动。PID 1 和 shell 的允许列表为 0–1，两个 veth NAPI 线程分别绑定 2、3 并持续满载。并发的 12 次 kwnet HTTP 请求均成功，新增 52 次 kwnet IRQ 都在 CPU 0。另一次 6 GiB 实例验证了 4 GiB 以上 GPA 的读写。以上实验没有运行 DPDK，不能作为 PMD、DMA 或 64 GiB 实机验证结果。

## 2. CPU 和线程模型

| 宿主逻辑 CPU | Guest vCPU | 主要任务 | 空载行为 |
| --- | --- | --- | --- |
| 0 | 0 | 内核管理、kwnet IRQ/NAPI、宿主设备代理、Go | 允许休眠 |
| 1 | 1 | 普通应用、管理服务、Go、EAL 辅助线程 | 允许休眠 |
| 2 | 2 | EAL main + worker 0、各端口 Queue 0、NAPI/XDP | 端口运行时持续轮询 |
| 3 | 3 | worker 1、各端口 Queue 1、NAPI/XDP | 端口运行时持续轮询 |

四核示例采用一对一映射。单 worker 可以只指定 CPU 2，由它同时承担 main、RX 和 TX。双核最小布局为 CPU 0 管理、CPU 1 轮询。保留至少一个非 worker 核和 Guest CPU 0。明确区分宿主 CPU ID、Guest vCPU ID、EAL lcore ID 与队列 ID，不用其中一个直接索引其他表。

### 2.1 入口和配置

本地软件测试用法，`--dpdk-port` 的值是项目测试后端名称。软件端口依次为 `ring:pair0` 和可选的 `ring:pair1`，每个端口单独传一次参数。

```sh
unkernel --cpus 4 --memory 1024 \
  --dpdk-workers 2-3 --dpdk-port ring:pair0 --dpdk-dma auto
```

每个端口可用 `,workers=` 单独指定 Guest vCPU 集合，支持区间和离散值，如 `workers=2,4-5`。端口之间可以完全重叠、部分重叠或完全分离。下面的两个端口各有 4 对 RX/TX 队列，共用 6 个轮询线程。

```sh
unkernel --cpus 8 --memory 1024 \
  --dpdk-port ring:pair0,workers=2-5 \
  --dpdk-port ring:pair1,workers=4-7
```

| Guest vCPU | 2 | 3 | 4 | 5 | 6 | 7 |
| --- | --- | --- | --- | --- | --- | --- |
| dpdk0 队列 | 0 | 1 | 2 | 3 | — | — |
| dpdk1 队列 | — | — | 0 | 1 | 2 | 3 |

同一端口的收发集合也可以独立配置。下例中 dpdk0 有 3 RX、2 TX，dpdk1 有 2 RX、3 TX。vCPU 2–5 共用四个轮询线程，vCPU 0–1 留给管理面。

```sh
unkernel --cpus 6 --memory 1024 \
  --dpdk-port ring:pair0,rx-workers=2-4,tx-workers=4-5 \
  --dpdk-port ring:pair1,rx-workers=4-5,tx-workers=2-4
```

- 每个端口的 RX、TX 各按 Guest vCPU 编号升序从 0 分配队列。每个方向至少一个 worker，单个列表内禁止重复。允许仅收、仅发、同核收发和跨端口复用。宿主 CPU 由全局 `--dpdk-cpu-map` 按 vCPU 顺序映射。
- 未指定的方向继承本端口的 `workers=`，再继承 `--dpdk-workers`。全局集合可省略，显式传入时必须等于所有方向的并集。C 接口 `uk_dpdk_config_t` 的 `rx_workers[2]`、`tx_workers[2]` 掩码为 0 时依次继承 `port_workers[2]`、`workers`。
- 宿主绑核、Guest 隔离和 EAL 注册按并集处理。每个 CPU 仅有一个轮询线程，分别处理各端口的本地队列。软件对端将源 TX 队列号对目标端口当前 RX 队列数取模。
- 默认关闭。由 worker 列表生成 Guest 隔离参数、NAPI 绑定和宿主亲和性。默认 Go CPU 为剩余管理核，允许 `--go-cpus 0-1` 显式缩小。宿主可用 CPU 编号不连续时提供显式映射。输出最终映射、main 所在 TID、端口、队列、DMA 模式及回退原因。
- 检查可用 CPU、cgroup 限制、重复绑定、CPU 0 被占用、空管理集合、Worker 超出 vCPU 范围、UP 镜像、队列不足、命令行冲突与 ABI 版本。不静默重分配到管理核。保留 [Go 启动参数](hosts/go/native_boot.go)中的根文件系统、init、权限等设置，合并已有 `isolcpus` 或明确报错。
- 每个宿主进程只初始化一次 EAL，普通 VM 可共存。端口停启复用现有 EAL 和 worker 线程。销毁 DPDK VM 时退出 EAL，进程内拒绝再次初始化。重新启动 DPDK VM 需要新进程。

### 2.2 两层隔离

1. **宿主**　在 Go runtime 创建线程前通过启动器或一次受控 re-exec 设置管理核 affinity，配合 `GOMAXPROCS`。保留完整允许集合供指定 C 线程绑定 worker。不能把整个进程的 cgroup 硬限制为 0–1。嵌入式 SDK 由调用方提供等效启动环境，避免擅自修改其他 VM 的调度策略。
2. **线程**　CPU 0 的 Go goroutine 已锁定 OS 线程，另设其宿主 affinity。每个从核在进入 Guest 前绑定 pthread。Go GC、sysmon、EAL 辅助线程、Native 进程启动器及实际在宿主执行的原生用户进程都要检查继承掩码。记录并核对 `/proc/<pid>/task/<tid>/status`。WSL2 中只承诺虚拟逻辑 CPU 亲和性。
3. **Guest**　固定布局先用 `isolcpus=domain,2-3`。保持 CPU 2–3 online，普通服务用 cgroup v2 cpuset 限制到 0–1，避免应用主动扩展 affinity。检查默认 unbound workqueue 掩码。需要运行期重分配时再评估 isolated cpuset partition。允许必要的 per-CPU 任务、IPI、RCU 和定时器。
4. **NAPI**　每个 worker 有一个 threaded busy-poll NAPI，统一处理各端口分给它的队列。驱动用未注册的内部 net_device 承载该上下文，因此两个端口共享同核 NAPI ID，不能按端口独立配置轮询线程。第一个队列启用时绑定线程并校验掩码，每个队列通过首轮 poll 确认实际 CPU 后才放流量。最后一条队列停用时暂停该核轮询，下次启用时复用线程。
5. **网络**　数据面优先使用 RSS 和本地队列，默认禁用 RPS/RFS，XPS 或驱动选队列保持同核。kwnet 保留 CPU 0 处理，`rps_cpus=0` 或仅含管理核。检查 TC、路由、bridge 和 BPF CPUMAP/重定向，避免跨面导流。宿主 IRQ 隔离属于部署优化，软件测试不修改宿主全局配置。

### 2.3 EAL main 与 Worker 的线程归属

- Guest RX 缓冲池按各端口的 RX 队列数依次分配。宿主软件 PMD 的 EAL 内存预算为 `max(128, 32 + 12 × Σ max(RX, TX)) MiB`，每个端口独立取较大值。双口各 6 队列需要 176 MiB。
- 优先由首个数据面 vCPU 的宿主 C 线程执行 `rte_eal_init()` 并持有 main 身份，在同一线程上完成每个批次的 PMD 操作。其余数据面 vCPU pthread 通过 `rte_thread_register()` 注册并在退出前注销。只配置必要的 EAL lcore，避免额外创建一组与 vCPU 抢核的 EAL workers。验证 TLS、per-lcore cache、CPU 掩码、PMD 支持及 EAL 内部线程的实际放置。
- EAL 会根据初始化线程的初始允许集合放置辅助线程。四核原型应让初始化线程在 EAL 选核前可见 CPU 0、1、2，明确指定 main 为 2，保留 0、1 给控制线程；CPU 3 由外部注册线程使用。检查 EAL 初始化前后的实际掩码，避免辅助线程退回 main 或抢占 CPU 3。尚未注册的对端线程不能假设自己有合法 lcore ID。
- 先用独立原型验证启动顺序。EAL 初始化、从核上线与 Guest 驱动 probe 之间通过就绪状态协调，防止 CPU 0 等待从核上线时从核又等待 CPU 0。若外部线程注册与选定 PMD 不兼容，备选由 EAL 启动线程执行现有从核入口，保持一队列一所有者。
- Main 参与轮询。仅需 main 执行的操作按队列批次间隙处理。耗时重配置先停止相关队列，控制调用方不得持有 worker 所需的锁同步等待。避免在运行期调用会持续自旋等待其他核退出的 `rte_eal_wait_lcore()`。
- 控制面使用 Linux netdev、rtnetlink、ethtool 和现有 BPF 接口。只为跨宿主边界的 PMD 操作定义精简请求，不另建管理 RPC 服务。DPDK 控制线程保持在管理核。

## 3. 两个仓库的改动清单

以下新增路径为建议落点。内核优先复用 `~/unkernel-linux`，开发时通过 `KSRC` 指向它。按[内核协作约定](.agents/kernel.md)在两个仓库本地提交、整理历史或调整 `LINUX_COMMIT`，发布时再验证远端可复现构建。

| 仓库与位置 | 需要做的改动 |
| --- | --- |
| 主仓库 [native/CMakeLists.txt](native/CMakeLists.txt)、[native/build.mjs](native/build.mjs) | 新增可选 Linux DPDK 构建开关，锁定已验证的 DPDK 版本和构建参数。用 pkg-config 检测 libdpdk、ring PMD 与所需符号。支持离线复用依赖，默认构建不链接 DPDK |
| [include/unkernel.h](include/unkernel.h)、[include/uk_runtime_abi.h](include/uk_runtime_abi.h) | 扩展配置、能力协商、启动元数据、批量操作和队列描述。公共 ABI 与 Runtime ABI 分别按变化升版，增加尺寸、偏移及版本拒绝测试 |
| [native/tools/gen_device_abi.mjs](native/tools/gen_device_abi.mjs)、[Go ABI](hosts/go/internal/abi) | 更新版本常量、FFI 镜像、静态断言及生成物。保持 kwnet 现有设备号和请求不变。避免变更 `kw_emu.h`，若确实改变其语义或布局须另升 `KW_ABI_VERSION` |
| [native/runtime/vm.c](native/runtime/vm.c)、[native/internal.h](native/internal.h)、[native/dpdk/](native/dpdk/) | 从核绑核、EAL/端口生命周期、每核批量收发、等待与通知、计数和资源清理。区分 VM、端口和队列代次。异常不能跨线程直接调用 Go |
| [native/memory/arena.c](native/memory/arena.c)、[elf_loader.c](native/memory/elf_loader.c) | 增加可选的对齐、大页及低地址选址能力。登记可映射区间、保留页和映射引用。保护区、代码和只读权限不变。原有 ELF 分段 mprotect 与大页冲突时拆分映射或退回普通页 |
| [hosts/go/config.go](hosts/go/config.go)、[native_boot.go](hosts/go/native_boot.go)、[CLI](hosts/go/cmd/unkernel/main.go)、[VM](hosts/go/internal/runtime/vm.go) | 配置解析、亲和性、启动协商、统计和失败回滚。kwnet 与 DPDK 分别配置，关闭 kwnet 时也可单独启动数据面。保留普通 VM 的现有默认值 |
| `unkernel-linux/arch/wasm/{Kconfig,configs/,include/asm/native.h,kernel/native.c}` | 增加 Native SMP 驱动选项、与主仓库一致的能力及批量调用入口，复核实际生成的两种 SMP `.config`。避免无条件把 DPDK 依赖引入其他构建 |
| `unkernel-linux/arch/wasm/kernel/{irq.c,wait.c,smp.c}` | 保留必须的跨核同步。对明确处于持续轮询状态的核优化 wake，按核控制锁等待策略，覆盖启动、停机和故障切换 |
| `unkernel-linux/drivers/net/{Kconfig,Makefile,ukdpdk/}` | 新增网卡注册、NAPI、多队列、RX/TX、页回收、XDP、ethtool、状态机。kwnet 继续独立工作，不复用其单个 bounce buffer |
| `native/tests/dpdk/`、[现有 XDP 测试](native/tests/xdp-tutorial)、Go 测试 | 新增无硬件 PMD 对端、故障注入、Guest 流量程序、绑核校验与报告。复用 kwnet、SMP、ping、BPF 与生命周期回归 |

### 3.1 宿主与 Guest 的调用边界

```text
Guest dpdk0 / NAPI q0                   Host C / 同一个 worker pthread
  取 RX 批次、提交 TX、回收完成项  <-->   rte_eth_rx_burst / rte_eth_tx_burst
  skb / xdp_buff                        rte_mbuf / PMD / 外部引用
                 共享 Guest RAM 中的报文数据
```

- 优先复用现有 Native 的 yield / 恢复机制，新增专用批量操作，在当前 vCPU 的 Host C 栈执行 PMD。一次往返可合并 RX、上一批 TX、补充缓冲、回收完成项。禁止逐包 cgo、跨 CPU 0 的通用 `uk_host_device()` 或从 Guest 内核栈直接调用宿主 libc。统计每批切栈次数；必要时再优化空轮询，不默认创建额外 PMD 线程。
- 共享描述符至少含端口、队列、代次、缓冲区 ID、GPA、偏移、段长、总长、段数和必要的卸载元数据。GPA、IOVA、区间长度和边界计算用 64 位；写入 mbuf 或硬件窄字段前检查。使用不透明 token 关联宿主对象，Guest 不解引用宿主指针。逐段验证范围、对齐、所有权、整数溢出和重复完成。
- 队列按 cache line 分隔，单写者优先，跨核发布用 release/acquire。明确 producer/consumer、容量、满队列策略及计数。每个 TX 队列为每个来源 vCPU 设置一个 512 项的无锁 SPSC ring。生产者短暂关闭本地中断以防嵌套，TX 轮询线程轮转消费，ring 满时拒收并累计 `ring_full`。批量输出和回收都受 budget 限制，低流量下也要按时清空尾批。

### 3.2 轮询、IPI 与宿主调用

- 复用 Linux `net/core/dev.c` 的 threaded NAPI busy poll。每个 worker 每轮最多接收 64 帧，每个端口最多 32 帧，交替选择起始端口。各 RX 队列独立注册 `xdp_rxq_info`，保留真实设备和队列号。每个端口处理后分别完成 XDP flush 和 GRO 交付。关闭端口时先撤下队列，等在途轮询退出后再注销 RXQ 并排空 PMD。其他端口仍在使用该 worker 时继续轮询。
- 禁止永久 `local_irq_disable()`。保留定时器、STOP、同步 call-function、TLB shootdown 和 reschedule IPI。当前配置为 `PREEMPT_NONE`、`TREE_RCU`、`HZ=100`、`NO_HZ_IDLE`，无须依赖 `NO_HZ_FULL`。测量批次耗时与 IPI 响应上界，持续空轮询也必须检查系统事件。
- 对稳定轮询的**目标核**，发送者先写 pending bits，目标核主动检查，省掉 `UK_YIELD_FUTEX_WAKE`。只有在接收者承诺不阻塞且能及时处理事件时才跳过唤醒。离开轮询时先撤销标志，配合内存屏障再次检查 pending 和等待条件。等待者公布睡眠意图与发送者发布事件必须成对排序。启动、等待锁、队列暂停和退出时恢复可靠唤醒，STOP 要能打断所有等待路径。
- 检查 `wait.c` 的锁和 CSD 等待。现有 `kw_spin_us=0` 为全局设置，先作为对照项。仅对专用核考虑禁止转入 futex 等待，保留计时与让其他核推进的条件。不得使持锁者被调度走时全机卡死。
- **允许低频唤醒 CPU 0 和其他休眠的管理核**。保留 C Idle Wait、futex 与必要的 Native Ring wake。Worker 的日志、异常和停止状态先写 C 缓冲区，再由管理核转交 Go。核查 `sec_io_pending`、`sec_halt_state`、`vm_notify()`、`UKN_RING_WAIT` 与关闭屏障，不能一删回调就丢失最后一条日志或停机通知。
- 正常每包处理不引入宿主 syscall。分开统计 Guest yield、真实宿主 syscall 和 Go callback。对照空载与流量，允许必要的系统维护、同步以及真实 socket 消费者唤醒。不能用纯 XDP 转发的指标要求跨核应用收包。

## 4. 内存、DMA 与报文所有权

### 4.1 三种映射策略

| 配置 | 行为 | 失败处理 |
| --- | --- | --- |
| `full` | 将可稳定映射的可写 RAM 按区间注册给目标设备，含专用 RX 池和普通 skb 数据页 | 覆盖不足则撤销已成功部分并明确报错，不能悄悄切到 pool |
| `pool` | 仅注册专用报文池，普通 TX 按每个片段检查，池外数据复制到可用缓冲 | 池不可用则数据端口不可启动，管理面保留 |
| `auto` | 真设备优先 full，受资源或地址范围限制时回滚并尝试 pool | 输出选中模式、覆盖字节数、失败阶段和原因。软件 PMD 明示 `software/no-dma`，另测模拟 full/pool |

1. Guest 启动前或早期按协商布局预留报文页。先保证 `struct page` 有效、线性映射可达、页面不会被 buddy 或宿主回收路径重新分配。普通 full 区域中未用于报文池的页继续由 Linux 正常分配。保留 `uk_phys_base + GPA` 语义，首选单次映射。mbuf 头、mempool、普通软件 ring 和 PMD 私有数据可留在 Guest RAM 外。
2. 检查 `[rw_start, size)` 内每个区间的实际权限、页大小和映射稳定性。排除 guard、代码、只读段、BPF JIT 区及可能换页重映射的冲突范围。映射存活期禁止替换 backing。优先考虑宿主 2 MiB 大页，Guest 仍用原有页大小。普通页必须能走软件测试。
3. 区分 Guest GPA、宿主 VA 和设备 IOVA。只有选定 EAL 模式、PMD 和实际映射都允许时才用 IOVA=VA。检查最高地址、DMA mask、IOMMU 空洞、与 EAL 已用区间冲突、memlock、VFIO 映射条数及 MR 大小/数量。高地址失败优先尝试合适的 arena 选址，独立 IOVA 方案须经对应后端验证，不能只改 mbuf 数值。
4. 按需 `rte_extmem_register()`，再按设备要求 `rte_dev_dma_map()` 或走 PMD 规定的注册路径。记录每个映射域、设备、区间与引用数，避免重复注册和重复解除。单块过长可按允许粒度切分，物理页数与映射请求数分别计量。普通 ring、元数据不要求网卡可见；硬件描述符由 PMD 管理。
5. full 会扩大设备可访问的内存范围，长期锁页可能使按需分配失效。启用前展示覆盖范围和锁页预算，隔离要求高时可强制 pool。禁止将未映射地址、模拟 IOVA 或 `RTE_BAD_IOVA` 交给实际 DMA 设备。

### 4.2 RX 和 XDP

- C 侧用 `rte_pktmbuf_pool_create_extbuf()` 绑定 Guest 报文区。按 VA/IOVA 连续区间分别描述 `buf_ptr`、`buf_iova`、`buf_len`、`elt_size`。先以每个 Guest 页一个缓冲和标准 MTU 验证。计算 XDP headroom、对齐、PMD 默认 data offset、可写 data room、尾部对齐的 `skb_shared_info`。必要时偏移外部缓冲起点，保证 NIC 写入不覆盖 Linux 尾部。用保护字节逐帧检查。
- 先实现复制基线，再实现共享页。状态依次为可用、PMD 持有、驱动接收、Linux/XDP 持有、最后引用释放、归还原池。用每页 token、代次和明确的持有引用跟踪。优先验证可复用的 page_pool/页引用回收路径，必要时保留驱动基准引用并按批检查归还条件。禁止仅依靠 `skb->destructor` 判断最后一个数据引用。不能证明 clone、GRO、分片或重定向路径正确时，先复制并计数。
- 收包先执行驱动级 XDP。PASS 构造 skb 并交给 GRO，DROP/ABORTED 回收并计数，TX 进入对应 TX 队列，REDIRECT 在正确的 NAPI/RCU 上下文执行并按批 flush。验证 `ndo_xdp_xmit` 的部分接收、失败归属及外部 XDP frame 归还。只发布已验证的能力。首版单段 XDP，超界 MTU 或多段包明确拒绝、线性化或走已验证的路径，不能绕过已挂载的程序。
- 遵循 [EBPF_PLAN.md](EBPF_PLAN.md) 的用户程序边界。Hybrid 中用模拟用户程序验证解释器与可用的 JIT、TC 和 XSKMAP/AF_XDP 复制路径。Native-Only 由内核驱动负责轮询，保留现有可用控制接口。不得假定原生用户进程能直接加载 Guest BPF 或操作 XSK。

### 4.3 TX 与回收

本核 TX 轮询线程直接填充发送批次，满 32 帧或本轮处理完毕时进入宿主 `rte_eth_tx_burst()`。跨核发送以及本核其他线程或中断上下文通过 ring 提交，只有队列所属的轮询线程访问 PMD。仅负责 TX 的线程也会持续轮询 ring 和回收在途帧。

`XDP_TX` 按本口 RX 到本口 TX 映射，端口间 `XDP_REDIRECT` 按源口 RX 到目标口 TX 映射。优先使用同核队列，剩余源核依次使用未匹配的队列，再循环分配。两条发送路径直接传递 `xdp_frame`，保留到共享 TX 完成或复制结束。进入协议栈的 `XDP_PASS` 仍构造 skb。

1. 标准 `ndo_start_xmit` 接收 skb。检查 head、frags 和受支持的 frag_list，验证数据范围可 DMA、IOVA 连续性、每段长度、最大段数、总长度、MTU 和 offload。用独立的 mbuf 头和 `rte_pktmbuf_attach_extbuf()` 引用数据。共享信息和完成记录独立分配，不能覆盖 skb 中的有效数据。
2. 支持多段时构建 mbuf chain。未映射、PMD 限制、段数超限、校验和或 TSO 不可用时，分别做软件校验、分段或复制，并记录原因。未验证前关闭不兼容的 fast-free、向量路径及相关卸载。TX 零拷贝指 skb 到 PMD 的数据复用，普通 `send()` 仍可能先从用户态复制。
3. `rte_eth_tx_burst()` 返回已接收的前缀长度，已接收部分只能在 PMD 释放后归还。未接收部分按有界重试、背压或明确丢弃处理。返回 `NETDEV_TX_BUSY` 时 skb 归上层，已消费的 skb 不得再返回 BUSY。队列停止和唤醒防止丢失通知。
4. 每个共享发送的 skb 或 XDP frame 建立一个完成记录，含提交中的临时引用和每个外部段的引用。回调可能同步、延迟、跨核或乱序发生。最后引用归零后仅发布一次完成 token，由正确的 Guest 上下文释放 skb 或 XDP frame。回调不能进入 Go 或在宿主线程直接调用 Guest 释放函数。无新流量也要回收尾批，处理 PMD 不提供主动清理 API 的情况。

### 4.4 停机与重配置

端口按 `准备 → 运行 → 停止接收新提交 → 排空 → 停止 → 释放` 管理。关闭时先阻止新 TX 和新轮询，等在途 poll 退出，保留必要回收路径。按 PMD 合约停止设备、取回描述符、清理软件对端和完成队列，等待 Linux 最后引用。只有确认设备不再访问、所有持有者已释放后，才解除设备映射、注销外部内存并释放 arena。超时要报告剩余 token 和持有者，保留仍在使用的内存，不能强制释放。用代次阻止旧完成项污染重开的端口。局部故障不主动关闭 kwnet。

软件端口仅在 down 时接受 ethtool 队列数修改和 `ETH_RESET_DMA`，运行中返回 `EBUSY`。收发集合相同的端口保留 `combined`，集合不同的端口分别设置 `rx`、`tx`。每个方向的队列数范围为 1 到该方向启动时的 worker 数，依次启用前 N 条队列，保留队列归属和历史统计。其他端口继续使用自己的队列和轮询线程。软件复位停启 ring ethdev，保留预分配资源，不涉及硬件复位。宿主控制锁每次获取最多等待 2 秒。销毁时先等其他 worker 注销、停止软件对端，按逆序关闭 PMD 和缓冲池。排空失败时记录错误并保留 EAL 和 arena 到进程退出，避免释放仍被引用的内存。

## 5. 无物理网卡的调试环境

### 5.1 已验证的独立 DPDK 环境

**2026-12-29 实测**　两个环境均使用 DPDK 26.11.0 LTS 的 Linux 原生构建。PCAP 双向转发和 Ring 双队列回环均通过。测试只运行 `dpdk-testpmd`，不启动 Guest。第 6 节 P0 仍需验证 unkernel 的线程模型和自建 ring 对端。

下列 `~/dpdk-lab` 脚本分别保存在两台测试机上，仓库检出不包含这些文件。Windows 端可直接用 PowerShell 调用。先确认已有环境，再按需重建。每次 `smoke.sh` 会覆盖该环境的 `results/` 下同名日志和 PCAP 文件。

#### WSL2 x86-64

```powershell
wsl.exe -d Ubuntu-WSL2 -- bash -lc 'source ~/dpdk-lab/env.sh && uname -m && pkg-config --modversion libdpdk'
wsl.exe -d Ubuntu-WSL2 -- bash -lc '~/dpdk-lab/rebuild.sh'
wsl.exe -d Ubuntu-WSL2 -- bash -lc '~/dpdk-lab/smoke.sh'
```

在 Ubuntu 26.04 的 WSL2 内也可直接执行 `~/dpdk-lab/rebuild.sh` 和 `~/dpdk-lab/smoke.sh`。两者自行加载 `env.sh`。手工运行或编译其他程序前先执行 `source ~/dpdk-lab/env.sh`，再用 `command -v dpdk-testpmd` 和 `pkg-config --cflags --libs libdpdk` 检查路径。

- 源码和构建目录分别为 `~/dpdk-lab/dpdk-26.11`、`~/dpdk-lab/dpdk-26.11/build`。可执行文件、头文件和库安装在 `~/dpdk-lab/install/`。
- 现有环境使用系统 GCC、Ninja、Python 3、pkg-config 和运行库。Meson、pyelftools、NUMA 和 libpcap 开发文件由 Ubuntu 包解到本地 `deps/`，`env.sh` 同时设置本地 `pkgconfig/`、头文件和库的搜索路径。运行测试无需 root。

#### Mac 上的 OrbStack Linux ARM64

Windows 通过已有 SSH 别名 `mac` 调用 macOS 上的包装脚本。DPDK 在 OrbStack 的 Ubuntu 26.04 ARM64 容器内执行。先确保 OrbStack 已启动，Docker 使用 `orbstack` 上下文。

```powershell
ssh mac '~/dpdk-lab/rebuild.sh'
ssh mac '~/dpdk-lab/smoke.sh'
ssh mac 'cd ~/dpdk-lab && ./run.sh -c "source /lab/env.sh && uname -m && pkg-config --modversion libdpdk"'
```

- `run.sh` 用 `docker run --rm --network none --cap-drop ALL` 启动临时容器。Mac 的 `~/dpdk-lab` 挂到 `/lab`，Docker 卷 `dpdk-lab-2611-arm64-src` 挂到 `/src`。源码在 `/src/dpdk-26.11`，构建目录在其下的 `build/`，安装到 `/lab/install`。编译选用 Generic ARMv8、单 NUMA 节点。
- `rebuild.sh` 和 `smoke.sh` 分别调用容器中的 `/lab/rebuild-linux.sh` 和 `/lab/smoke-linux.sh`。重建脚本核验源码包，首次解压后复用卷内源码。构建日志在 Mac 的 `~/dpdk-lab/{setup,build,install}.log`。
- 如需重建依赖镜像，在 Mac 的 `~/dpdk-lab` 目录执行 `docker build -t dpdk-lab:26.11-arm64 container`。现有 `container/Dockerfile` 依赖本地 `unkernel-arm64:latest` 基础镜像，通过 Ubuntu Ports 安装开发工具。仅准备镜像和下载依赖需要联网。

#### 从源码构建

若没有上述本地脚本，可在 Ubuntu x86-64 或 ARM64 容器内按下面的 Bash 步骤构建。准备 GCC/G++、Python 3、`python3-pyelftools`、`meson`、`ninja-build`、`pkg-config`、`libpcap0.8-dev`、`curl`、`xz-utils`，x86-64 另准备 `libnuma-dev`。ARM64 容器中通过 `/lab` 和 `/src` 保留产物。已有环境优先用包装脚本。

```bash
set -euo pipefail
lab="$HOME/dpdk-lab"
src="$lab"
arch_args=()
if [[ $(uname -m) == aarch64 ]]; then
    lab=/lab
    src=/src
    arch_args=(-Dplatform=generic -Dmax_numa_nodes=1)
fi
mkdir -p "$lab" "$src"
cd "$lab"
archive=dpdk-26.11.tar.xz
[[ -f $archive ]] || curl -fSL "https://fast.dpdk.org/rel/$archive" -o "$archive"
echo "392b7be5d830ecd6842ce12f5dbd530f8211c20efebc65e7992dfe15ee32ed33  $archive" | sha256sum -c -
[[ -f $src/dpdk-26.11/VERSION ]] || tar -xf "$archive" -C "$src"
cd "$src/dpdk-26.11"
meson setup build --prefix="$lab/install" --libdir=lib "${arch_args[@]}" \
  -Dbuildtype=release -Dtests=false -Denable_apps=test-pmd \
  -Denable_drivers=net/ring,net/null,net/pcap,mempool/ring,bus/vdev,bus/pci \
  -Denable_libs=cmdline,pci,ethdev -Dexamples=l2fwd
ninja -C build -j4
meson install -C build --no-rebuild
export PATH="$lab/install/bin:$PATH"
export PKG_CONFIG_PATH="$lab/install/lib/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
export LD_LIBRARY_PATH="$lab/install/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
pkg-config --modversion libdpdk
```

期望版本为 `26.11.0`。检查 Meson 汇总包含 `test-pmd` 和 `ring`、`pcap`、`null` 网络驱动。`-Dtests=false` 关闭 DPDK 自身的单元测试构建，仍构建 `testpmd` 和 `l2fwd`。这是软件 PMD 构建，未选择物理网卡驱动。

#### 手工运行与结果判定

在已加载环境的 Linux Bash 中执行。示例要求允许使用逻辑 CPU 1、2、3。独立 `testpmd` 使用 lcore 1 作为命令线程，lcore 2、3 分别转发一条流。第 2 节的 main 兼任 worker 需要单独验证。在 OrbStack 中，`run.sh` 不转发交互式标准输入，可将下列命令存为 Mac 上的 Bash 脚本，在脚本开头加载 `/lab/env.sh`，再用 `./run.sh /lab/脚本名` 调用。

```bash
set -euo pipefail
eal=(dpdk-testpmd -l 1,2,3 --main-lcore=1 --no-huge --no-pci --no-shconf
     --no-telemetry --iova-mode=va -m 128)
args=(--no-numa --no-mlockall --no-flush-rx --no-lsc-interrupt --disable-rss
      --total-num-mbufs=8192 --nb-cores=2 --forward-mode=io -i)
run_pmd() {
    local start="$1"
    shift
    { echo "$start"; sleep 1; printf 'stop\nshow port stats all\nquit\n'; } |
        timeout 15s "${eal[@]}" "$@" 2>&1
}
run_pmd 'start tx_first 1' --vdev=net_ring0 -- "${args[@]}" \
    --port-topology=loop --rxq=2 --txq=2 | tee ring.log
```

Ring 回环无需输入文件。PCAP 测试在包含 `rx0.pcap`、`rx1.pcap` 的目录中接着执行，已有环境可先运行 `smoke.sh` 生成样本，再进入 `$HOME/dpdk-lab/results` 或容器的 `/lab/results`。也可使用自备的两个以太网 PCAP 文件。保留 `--no-flush-rx`，避免转发启动前清空有限的输入。

```bash
run_pmd start --vdev=net_pcap0,rx_pcap=rx0.pcap,tx_pcap=tx0.pcap \
    --vdev=net_pcap1,rx_pcap=rx1.pcap,tx_pcap=tx1.pcap \
    -- "${args[@]}" --port-topology=paired | tee pcap.log
```

| 用例 | 两个环境的通过条件 |
| --- | --- |
| PCAP 双向转发 | 自带样本每个方向 4,096 帧，覆盖 60、64、128、512、1,024、1,514 字节。按帧比较 `rx0.pcap → tx1.pcap` 和 `rx1.pcap → tx0.pcap`，忽略时间戳。共 8,192 帧，数据与顺序一致，RX/TX 丢包和错误均为 0 |
| Ring 双队列 | 队列 0、1 均有 RX，`TX-dropped=0`。每队列初始注入 32 帧，因此 `TX = RX + 32`。循环次数随运行时间变化，不能折算成物理网卡吞吐 |

现有 `smoke.sh` 自动比对 PCAP 帧内容和顺序并检查两条 ring 队列统计。正常输出两条 `PASS pcap`、两条 `PASS ring`，退出码为 0。核对 `results/pcap.log` 和 `results/ring.log` 的端口与队列计数。手工运行只产生输出文件和统计，仍需做内容检查。两套环境均不要求大页、PCI 设备或物理端口。

### 5.2 集成测试拓扑

```text
同一宿主进程，独立 C 测试对端，运行在管理核
  构造帧 → RX ring[q] → net_ring PMD → Guest dpdk0
  校验帧 ← TX ring[q] ← net_ring PMD ← Guest dpdk0 或 dpdk1

Guest eth0 → kwnet → Go NAT → 宿主 loopback 临时 HTTP 服务
```

1. 开发默认使用 DPDK Ring PMD。EAL 参数基线为 `--no-pci --no-huge --no-shconf --iova-mode=va`，使用单进程模式和显式内存预算。确认运行时只枚举测试虚拟端口。按选定版本检查 PMD 链接和参数兼容性。没有 DPDK 依赖时普通构建照常通过，专用测试明确失败并指出缺失项。
2. 使用 `rte_eth_from_rings()` 从 RX/TX ring 数组构建真实 ethdev。每队列两条单向 ring，测试对端持有相反的生产者和消费者角色。需要精确放置共享 ring 时用 `rte_ring_get_memsize()` 和 `rte_ring_init()`；使用 PMD 支持的创建路径管理名称查找和销毁。普通对象池可用 `rte_mempool_create_empty()` 和 `rte_mempool_populate_iova/virt()`。不能依赖软件 PMD 自动用驱动的 RX 池填充数据，测试对端必须从指定池分配 mbuf 再入队。
3. 对端按五元组和固定种子分流，构造带队列、流号、序号及校验值的帧。可固定单队列、按流分配、多队列偏斜或双端口回环。提供 ARP、IPv4/IPv6、ICMP、UDP 和 TCP 对端，使用本地连接或第二个 Guest 网络命名空间完成协议栈往返。分开测试 XDP 转发、Linux 路由和本地 socket。
4. 消费 TX 后逐段核对内容、长度、顺序和数据地址。故意延迟释放、暂停消费、填满 ring、释放乱序、注入短发和设备错误。net_ring 接受指针不代表已经完成发送，测试对端释放 mbuf 才触发完成。可用 `net_null` 做空轮询对照，不能用丢包端口替代双向内容校验。
5. 独立的模拟映射后端维护区间表和操作日志，校验每个描述符、映射覆盖、解除顺序和越界。可注入任意第 N 段失败、IOVA 空洞、宽度限制、配额不足及重复回调。可用合成区间覆盖 64 GiB 边界，无需本机实际锁定 64 GiB。模拟结果与真实 DPDK 软件 PMD 的收发结果分开报告。
6. 所有测试只使用临时目录、独立 Guest 和本机 loopback。对端限时运行，超时收集日志并清理。固定 WSL2 四逻辑核即可执行双 worker 测试；CPU 较少的 CI 跑单 worker，双 worker 项明确标为未覆盖，由四核环境补齐。Native-Only 若依赖匹配的宿主模块，单列对应环境，基础 Hybrid 套件不要求加载模块。

### 5.3 仓库内测试入口

加载第 5.1 节的 Linux 环境后，从仓库根目录运行。Linux 的 `libunkernel.so` 默认支持按需加载插件，本身不依赖 DPDK。指定 `-DUK_DPDK=ON` 或 `UK_DPDK=ON node native/build.mjs dll` 时检查 libdpdk 26.11.0 和 ring PMD，额外构建 `libunkernel_dpdk.so`。将插件放在主库的实际文件旁，使用系统动态库路径或第 5.1 节的 `LD_LIBRARY_PATH` 提供 DPDK 运行库及其间接依赖，并保留匹配的 PMD 目录。普通启动无需安装插件或 DPDK。只有指定有效 DPDK 配置时才加载插件，缺少依赖或 ABI 不匹配时启动失败。原型脚本自行开启选项，使用独立构建目录，输出日志与 JSON 结果路径。缺失 PMD 用例会故意请求不存在的 `net_uk_missing`。

```sh
native/tests/dpdk/run.sh --suite prototype --cpus 2 --workers 1
native/tests/dpdk/run.sh --suite prototype --cpus 4 --workers 2-3
```

隔离测试需要使用同一份 ABI 构建 Native SMP 内核、base.cpio、libunkernel 和 Go 宿主。开发时指定带有 `CONFIG_KW_DPDK` 的本地内核树。下面的命令在两个 Linux 环境内分别执行，依赖 Native 的 Zig、LLVM、pahole 和 Go 工具链。x86-64 使用 Hybrid，ARM64 使用默认 SMP 镜像。测试脚本会编译宿主库和测试程序，并通过 `uk_dpdk_trace` 构建标签记录回调 TID。

```sh
export KSRC="$HOME/unkernel-linux" KW_NATIVE_HYBRID=1
kernel/build.sh native-smp
KW_BASE_OUT="$PWD/native/build/initramfs" KW_NATIVE_TESTS=1 KW_RELEASE=0 KW_VA=0 KW_VK=0 guest/build.sh base
export UK_DP_BASE="$PWD/native/build/initramfs/base.cpio"
native/tests/dpdk/run.sh --suite plugin --cpus 4 --workers 2-3
native/tests/dpdk/run.sh --suite isolation --cpus 2 --workers 1
native/tests/dpdk/run.sh --suite isolation --cpus 4 --workers 2
native/tests/dpdk/run.sh --suite isolation --cpus 4 --workers 2-3
```

CLI 用 `--dpdk-cpu-map 1,0,3,2` 按 Guest vCPU 顺序指定宿主 CPU，`--go-cpus` 指定宿主管理核的子集。CLI 在进入 VM 前设置 affinity 并重新执行自身。嵌入式 Go SDK 通过 `Config.DPDK` 指定拓扑，调用方应在启动进程时限制管理线程的允许掩码。使用 kwinit 的应用进入 cgroup v2 的 `/uk-apps`。同一进程启动 EAL 后不能再次初始化，普通 VM 可继续使用。

独立的原生用户进程检查需要宿主加载匹配的 `unkernel.ko`，普通用户可写 `/proc/unkernel`。在上述构建后运行 `env -u KW_NATIVE_HYBRID kernel/build.sh native-smp` 和 `native/tests/dpdk/native.sh`。没有该模块时单列为未测。

P2 复用上面的内核与 initramfs。单端口由宿主 C 对端回环，双端口按队列互联。使用 `--no-net` 可只关闭管理网卡。数据口默认 down，通过 Guest 的 `ip link set dpdk0 up` 启动。对端在管理核上运行，拷贝传递帧，两个端口的 mbuf 池独立。测试目录内的 `network.json` 记录命令与各队列计数。

```sh
native/tests/dpdk/run.sh --suite smoke --cpus 2 --workers 1
native/tests/dpdk/run.sh --suite smoke --cpus 4 --workers 2-3
native/tests/dpdk/run.sh --suite coexist --cpus 4 --workers 2-3
native/tests/dpdk/run.sh --suite polling --cpus 4 --workers 2-3
native/tests/dpdk/run.sh --suite buffers --cpus 4 --workers 2-3
native/tests/dpdk/run.sh --suite faults --cpus 4 --workers 2-3
native/tests/dpdk/run.sh --suite xdp --cpus 2 --workers 1
native/tests/dpdk/run.sh --suite xdp --cpus 4 --workers 2-3
```

轮询套件通过 `/proc/uk_dpdk_ipi` 对比目标核、IPI 原因、跳过的唤醒与最大观测延时。启动参数 `kw_dpdk_suppress=0` 关闭省略唤醒的优化。宿主在 worker 退出时输出 yield、PMD 调用、futex、CPU 0 唤醒成功次数和回调统计。`polling.json` 汇总每次启动的样本。附加系统调用检查可在 `strace -ff -o /tmp/uk-trace` 下运行 CLI，按 `DPDK vcpu=` 行的 TID 读取对应文件。跟踪包含 EAL 初始化和退出，CPU 占用单独在无跟踪时测量。

`buffers` 要求可预留 4.5 GiB 的虚拟地址空间。默认每个端口每个 RX 队列在 Guest 启动时预留 1 MiB，直到 VM 销毁。报文头留出 256 字节，独立的 mbuf 头和 skb 共享同一页上的载荷。测试参数 `kw_dpdk_copy_rx=1` 可切回复制基线。软件对端从发端到收端的传输仍需拷贝。选择 `--dpdk-dma full|pool|auto` 切换软件映射模型，`net_ring` 不会发起硬件 DMA。

`faults` 在独立进程中用 net_ring 测试 1–8 段 TX 与受控完成顺序，然后在 Guest 的两个独立网络命名空间之间经 veth、路由和 DPDK 数据口转发。TX 默认允许共享，`kw_dpdk_copy_tx=1` 强制复制。完成位图由队列的轮询线程读取，端口关闭时在软件对端停止访问后统一确认剩余 token。

`xdp` 在共享 RX 页上运行驱动级 XDP。每种布局先关闭 JIT 再通过 `--allow-bpf-jit` 与 `net.core.bpf_jit_enable=1` 启用 JIT，逐一查询程序的 `jited_prog_len`。复制 RX 基线明确拒绝挂载驱动级 XDP。Native-Only 的 `native.sh` 只检查原生进程允许的网络和控制接口，不加载 Guest BPF。

四核布局也可以通过 [Native 构建入口](native/build.mjs)运行。无参数时依次运行 prototype、isolation、smoke、coexist、buffers、faults、xdp、lifecycle、polling。性能测试单独指定。结果写入每套测试打印的 `DPDK test report` 目录。容器销毁后仍需保留日志时，将 `TMPDIR` 设为已挂载卷中可执行文件的目录。

```sh
node native/build.mjs test-dpdk
node native/build.mjs test-dpdk lifecycle
node native/build.mjs test-dpdk perf
```

- `smoke` 从 EAL 和单队列环回开始，再启动 Guest。先检查空队列能持续 poll，随后送入一帧、一个 burst 和跨 ring 尾部的序列。若失败要能区分 EAL、队列启动、首次调度和回收阶段。
- 四核及以上的 `smoke` 还覆盖双口分离、部分重叠、非连续 CPU 和两种方向的非对称队列数。检查双向流量、队列归属、轮询线程 PID 和亲和性，以及单口停启和复位对另一端口的影响。`xdp` 用 BPF 记录实际入口 CPU 和队列号，验证同核在两个端口可对应不同队列。分离收发的用例还检查仅收、仅发、队列缩减与恢复，并按队列核对 `direct`、`ring`、`xdp_frames` 和 `ring_full`。
- `coexist` 先用 veth 复现第 1.1 节作为调度对照，再换为两个真实 ring PMD 队列。通过 kwnet 请求临时本机服务，用不同载荷标记两套网络，覆盖无流量、单队列、双队列、过载、关闭一个数据端口和重开。对照成功不能代替 PMD 成功。
- `buffers` 和 `faults` 输出首个失败的端口、队列、包序号、代次、映射序号、预期与实际状态。注入点分别覆盖初始化、运行中和排空。相同种子可重放注入顺序。
- `lifecycle` 检查双口依次启停时每个 worker 的 NAPI 线程数、PID 和亲和性，并在一个端口重配时验证另一个端口的各条队列持续轮询。随后强制终止三个已启动端口的实例，再在同一 VM 内执行 100 次带流量的停启、复位和队列重配。在端口关闭后采样宿主 FD、线程和常驻内存，保存 `resources.json`。结合退出日志核对端口、队列、引用、模拟映射、EAL 清理和最终 munmap 结果。
- `perf` 先单测管理核生成和校验报文的 ring 回环，随后每轮单独启动 VM，核对 Guest、PMD、对端的收发计数与逐帧内容。输出 `peer.log`、`perf.json` 和各轮的 `vm.log`、`control.log`、`data.log`。可用 `UK_DP_SECONDS=1 UK_DP_ROUNDS=1 node native/build.mjs test-dpdk perf` 快速自检，正式测量使用默认设置。

### 5.4 观测与判定

| 类别 | 每轮必须留存的证据 |
| --- | --- |
| 拓扑 | 架构、内核配置、DPDK 版本、PMD 名称、端口和队列能力、映射策略、Guest CPU 列表、TID 和 affinity，实际运行 CPU 的采样分布 |
| 收发 | 每队列注入、接收、交栈、XDP 各动作、发送接受、完成、丢弃原因、重试、队列深度、最大在途数和回收延迟 |
| 复制 | 各方向零拷贝包数和字节数、复制原因、原始与最终页 ID 及偏移。测试模式检查地址或 token，不能仅凭吞吐推断零拷贝 |
| 调度 | Guest `/proc/interrupts`、`/proc/stat`、`/proc/softirqs`、NAPI 线程亲和性、宿主线程 CPU 时间、每源核到目标核的 IPI 和 futex 计数、等待原因、最大 IPI 延迟 |
| 宿主调用 | 按 worker 统计 `vm_notify`、所有 Go callback、设备代理、yield、DMA map/unmap、futex wait/wake、ioctl。短时用 `strace -ff` 对照 TID；性能测量关闭追踪 |
| 正确性 | 端口代次、未归还 token、页和 mbuf 引用、重复完成、池存量、线程、FD、映射区间、泄漏、内核告警和控制面响应时间 |

计数按队列本地更新，管理核读取快照。对无丢包用例要求逐流内容正确且无遗漏、重复、乱序；主动丢弃和过载用例必须账目闭合。停止并清空缓存后，每个已消费 skb 恰好释放一次，每个已接受 TX 都有终态，所有在途引用清零。GRO/GSO 改变包数时按原始序列和字节流核对。

## 6. 实施步骤与逐项验收

以下数值为建议的第一版软件验收门槛，所有测试均使用第 5 节环境。先建立可工作的复制基线，再逐项启用共享页、批处理和唤醒优化。每阶段保留上一阶段回归。

### P0　构建和软件 PMD 原型

- [x] **实施**　增加可选构建和依赖检测。先在独立 C 测试中启动 EAL，验证单 main 自收发，再验证 main 加一个注册 pthread。构建 ring 对端、定长分配池和确定性报文生成器。
- [x] **验收**　2026-12-29 两端默认构建与 SMP kwnet XDP 冒烟通过。无 PCI、无大页下单队列和双队列每队列往返 10 万帧，内容、顺序、线程和回收校验通过。单 worker 由 main 独占 CPU 1，控制线程允许 CPU 0。双 worker 由 main 和注册线程分别独占 CPU 2、3，控制线程允许 CPU 0–1。
- [x] **失败用例**　依赖缺失、PMD 未加载、队列数非法、两次 EAL 初始化和外部线程注册失败均按预期拒绝。

### P1　配置、ABI 和双层绑核

- [x] **实施**　接入 CLI、Go SDK、C 配置与 Guest 能力协商。按第 2 节建立 vCPU 拓扑、EAL 所有权和 Guest 隔离参数。增加每线程追踪与严格隔离检查。
- [x] **验收**　2026-12-29 两端通过 2 核单 worker、4 核单 worker、4 核双 worker 三种布局，各运行 61 秒。持续触发 Go GC 并执行 Guest fork、exec、socket 和主动扩大 CPU 掩码测试。worker 上的 Go 回调均为 0，管理线程与普通应用未采样到 worker 核。另在 WSL2 的 Native-Only 下完成 2,246 轮原生进程测试，宿主允许掩码为 0–1。OrbStack 容器没有匹配的宿主模块，未测 Native-Only。
- [x] **失败用例**　不相容 ABI、非法掩码、绑核失败、宿主 cpuset 不足、额外辅助线程占用 worker，均禁止以错误拓扑悄悄启动。关闭功能后恢复原有行为。

### P2　新驱动和复制收发基线

- [x] **实施**　注册 `dpdk0`、`dpdk1`，完成 open/stop、MAC、MTU、链路状态、统计、NAPI、选队列、RX/TX 复制和短发回收。关闭未经验证的硬件卸载，提供 ethtool 队列与统计查询。
- [x] **验收**　2026-12-29 两端均覆盖仅 kwnet、仅 DPDK、两者共存和两个数据端口。单队列与双队列各自验证空轮询、接口名、ifindex、统计和 MTU 边界，每队列核对 1,101 帧，包含 60、64、128、512、1,514 字节。跨 netns 验证 ARP、IPv4/IPv6、双向 UDP 与 TCP 数据。
- [x] **管理面**　2026-12-29 两端先用 veth 做隔离对照，再用双 worker 持续收发。并发的 100 次 kwnet HTTP 请求全部成功，worker 上的 kwnet IRQ 增量为 0。另在数据口 down/up、改变 carrier、调整 MTU 和通用 XDP 全丢包时分别验证管理连接。驱动级 XDP 见 P6。

### P3　持续轮询和跨核通知优化

- [x] **实施**　持续轮询时发布每核状态。发送方设置 pending 后检查目标，STOP 始终唤醒。阻塞前撤销状态并用屏障和 futex 比较覆盖入睡窗口。保留定时器、IPI 和管理核休眠。2026-12-29 两端各 20 次端口停启，发向 worker 的 120 次 IPI 中，关闭优化时跳过 0 次，启用后跳过 40 次。
- [x] **验收**　2026-12-29 两端各 20 次冷启通过绑核检查。10 秒空队列两个 worker 分别占用 WSL2 99.88%、99.98%，OrbStack 99.98%、99.98%，超过 95% 门槛。端口关闭后两秒内各 worker 平均占用不超过 0.5%。
- [x] **系统调用**　2026-12-29 固定两队列，每次突发 16 帧，4 秒从 4,000 增至 40,000 帧，worker 全程对 CPU 0 的唤醒尝试/成功从 WSL2 12/11 变为 17/15，OrbStack 从 16/15 变为 13/12。独立 strace 对照中两 worker 的 futex 系统调用合计分别从 145 到 149、137 到 146，包含启动和退出。持续发送另测 688,928 和 601,200 帧。稳定轮询期间无 worker 互唤、设备代理和 Go 通知回调。软件 PMD 不执行真实 DMA。
- [x] **活性**　两端并发 mprotect、分配释放、同步跨核调用和端口停启，通过超时强停持续发送的 VM。未见丢失唤醒、死锁或 RCU stall。2026-12-29 开启优化的停启用例中，worker 的 IPI 最大观测延时分别为 260 和 64 微秒，含宿主调度影响，不保证实时上界。

### P4　映射策略与 RX 共享页

- [x] **实施**　增加软件区间检查器、pool/full/auto 策略与逆序回滚。通过真实 ring PMD 传递外部 mbuf，用页基准引用和带代次的 token 跟踪 Linux 持有与归还。
- [x] **验收**　2026-12-29 两端均通过低地址、高基址、4 GiB 两侧、64 GiB 合成边界、非连续 IOVA、双设备共享、对齐、掩码、配额以及逐段故障 1–64。映射从可写段或独立池开始，排除 guard、只读段和代码区。4.5 GiB 实例两个队列的实际起始 GPA 分别为 4,829,741,056 和 4,830,789,632，每队列核验 1,101 帧。
- [x] **生命周期**　两端单段 RX 额外复制为 0，核验页地址、尾部保护字和回收平衡。通过 GRO 入口跑双向 TCP/UDP。两个跨核消费者分别持有同一批报文，释放一份引用后池仍耗尽，每队列 8 次分配失败。最后一个消费者验证全部 256 帧后释放，恢复收发并归还全部页。

### P5　TX 零拷贝与背压

- [x] **实施**　线性 skb 和最多 8 段的共享 TX 使用独立 mbuf 头，每个 TX 队列最多同时持有 512 个未完成的共享 skb 或 XDP frame。按接收前缀确认，未接收部分计入丢包。启用 SG，硬件 checksum 与分段卸载保持关闭。完成槽位占用时暂停消费 ring，无法直接提交的帧按拒收或丢弃处理。
- [x] **验收**　2026-12-29 两端通过逐段地址、偏移、载荷和 IOVA 校验，full 模型下双向 IPv4/IPv6 TCP、UDP 含多段 TX 的额外复制为 0。独立 netns 路由测试验证丢弃首个连接请求后的 TCP 重传、4,096 字节 UDP 分片和 UDP GSO 软件分段。pool 模型的池外发送全部命中复制计数。复制基线、段数超限和 frag_list 回退分别校验。
- [x] **故障**　2026-12-29 两端分别强制每批接受 0、1、13 和 32 帧，覆盖同步释放、延迟克隆、逆序、满队列、低流量尾批、停止时未完成及旧 token 拒绝。各自接受 1,473 个共享报文，其中 1,472 个经完成位图归还，1 个迟到完成在排空时确认。所有引用和池计数平衡。

### P6　XDP、eBPF 和 Linux 网络功能

- [x] **实施**　按队列注册 RXQ，采用 PAGE_ORDER0 和 RCU 替换程序。接入 XDP TX、REDIRECT 与批量 flush，支持目标端口 `ndo_xdp_xmit`。复用 Guest BPF、XSK 和网络测试工具，按队列核对 ethtool 计数。
- [x] **验收**　2026-12-29 两端通过单、双队列的 PASS、DROP、ABORTED、TX、REDIRECT、双端口 devmap 更新、TC、XSKMAP 复制及负载下 40 次替换。双队列每组核验 52 次程序加载，解释器机器码长度均为 0，JIT 组分别为 21–99 和 44–140 字节。ringbuf 核对实际 ifindex、队列 0/1 和 CPU 2/3，错误路径覆盖不存在的目标和超长 TX。两端原有 kwnet XDP、XSK 的解释器与 JIT 回归均通过。WSL2 Hybrid 与 Native-Only 的原生进程通过 UDP、IPv4/IPv6 回环 ping、权限、链路和统计检查。OrbStack 容器未加载原生进程代理模块。
- [x] **隔离**　两端将两个数据口移入独立 netns。管理 HTTP 请求期间数据口计数保持不变，数据口收发时管理口计数保持不变，测试后仍能访问管理入口。

### P7　生命周期、回归与性能报告

- [x] **实施**　接入 `node native/build.mjs test-dpdk`，支持 ethtool 队列调整、端口软复位、控制锁超时、停止时的逆序释放与最终 arena 解除映射检查。
- [x] **验收**　2026-12-29 两端各强制终止 3 个已启动的实例，再在同一 VM 内完成 100 次端口停启、队列重配与复位。检查带在途流量停机、接口统计连续性、初始化失败、旧 token、控制锁超时及退出日志。正常销毁后无未解除的模拟映射，EAL 与 arena 均清理成功。关闭 DPDK 后通过 Native UP/SMP、ABI、IRQ、kwnet XDP/XSK、Go 和 transport 回归。
- [x] **报告**　2026-12-29 两端各 6 组配置、每组 3 轮，每轮预热 2 秒后连续测量至少 30 秒。合计 115,257,968 次往返，丢包与队列收包数偏差均为 0。[性能报告](DPDK_RESULTS.md)给出每轮吞吐、CPU、延迟、调用频率、资源采样和平台限制。Native-Only 单列原生进程功能验证结果。

## 7. 交付边界和参考

软件验收通过的依据是实际运行上面的无网卡用例、保留可重放命令和分项报告。缺失环境标为未测，不能将模拟结果填入硬件能力栏。实际 DMA、IOMMU 页表和 IOTLB、VFIO 锁页、PMD 硬件卸载、硬件 RSS、NUMA 性能、真实 TX completion 与网卡线速均需将来在目标设备上单独确认。调试和 CI 不以这些设备为前提。

- [DPDK Ring PMD 与 rte_eth_from_rings](https://github.com/DPDK/dpdk/blob/main/drivers/net/ring/rte_eth_ring.c) · [EAL 参数](https://doc.dpdk.org/guides/linux_gsg/linux_eal_parameters.html) · [EAL 线程与外部内存](https://doc.dpdk.org/guides/prog_guide/env_abstraction_layer.html)
- [lcore 与非 EAL 线程注册](https://doc.dpdk.org/api/rte__lcore_8h.html) · [main 参与收发的示例](https://github.com/DPDK/dpdk/blob/main/examples/l2fwd/main.c) · [Ethdev 收发合约](https://doc.dpdk.org/api/rte__ethdev_8h.html)
- [Mbuf 与外部数据](https://doc.dpdk.org/api/rte__mbuf_8h.html) · [外部内存登记](https://doc.dpdk.org/api/rte__memory_8h.html) · [设备 DMA 映射](https://doc.dpdk.org/api/rte__dev_8h.html) · [VFIO 资源限制](https://doc.dpdk.org/guides/linux_gsg/linux_drivers.html)
- [Linux threaded NAPI busy polling](https://docs.kernel.org/networking/napi.html#threaded-napi-busy-polling) · [CPU 隔离](https://docs.kernel.org/admin-guide/cpu-isolation.html) · [cgroup v2 cpuset](https://docs.kernel.org/admin-guide/cgroup-v2.html)
