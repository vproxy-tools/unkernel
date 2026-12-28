# unkernel Native 化架构评估与实施计划（NATIVE_PLAN）

> **当前实现**　Windows x86_64、Linux x86_64 / AArch64 和 macOS AArch64 均支持 Native UP/SMP 内核、Node.js 绑定与 Go SDK/CLI。下文保留各阶段的设计和验收目标。实际构建与测试步骤见 [Native 构建说明](native/README.md)。
>
> **第一阶段 M0–M5**　`libunkernel` 通过统一 C ABI 加载 host 架构的 `vmlinux.elf` 或 `vmlinux-smp.elf`，由 kwemu 执行 AArch64 用户程序。Node.js 使用 N-API 绑定并复用 JS 设备栈。
>
> **第二阶段 G0–G3**　Go 1.26 实现独立的设备栈、SDK 与 CLI。Windows 用 Win32 调用动态库，Linux 和 macOS 通过 cgo 调用。网络协议与 `server/` 共用 `transport/framing`。
>
> **桌面 AArch64**　Apple Silicon 上由 OrbStack 的 Linux arm64 容器构建内核和 `base.cpio`。两端共用同一套 ELF，分别编译 host 动态库、Node.js 插件及 Go CLI。ELF 段按链接器最大页大小对齐，加载器按 host 页大小设置权限，guest 页保持 4 KiB。详见 [macOS 与 OrbStack](native/README.md#apple-silicon-and-orbstack)。
>
> **iOS AArch64**　[构建脚本](hosts/ios/build.sh) 打包签名内核和 Go host。[Swift SDK](hosts/ios/SDK/) 与[示例应用](hosts/ios/App/) 支持 Alpine 终端和 IPv4 NAT，见[第 9 节](#9-ios-aarch64-适配方案)。
>
> **Go CLI 交互终端**　默认登录 shell 退出后，在同一 VM 中重新打开 kwtty PTY。`--console` 直接连接 hvc0 的输入输出，由 guest init 重启 shell。两种模式均在启动时设置终端尺寸，Unix 用 `SIGWINCH` 更新，Windows 每 150 ms 查询窗口。用 `poweroff` 正常关机，用 Ctrl-] 立即停止。显式程序和 `--exec` 只执行一次并返回退出码。见[交互终端验收](native/tests/check-terminal.py)。

> **host 系统调用**　桌面 `libunkernel` 内置 socket 和文件实现，iOS 将其与 Runtime 链接在一起。`uk_host_syscalls_init_all(&table)` 一次填入生命周期和两组全部回调。调用方清空未启用的组，启用文件时复制文件子表并指定目录导出。`uk_create()` 默认关闭直连。UP 和 SMP 继续分别提供 `vmlinux.elf`、`vmlinux-smp.elf`。guest 内核、Runtime 和预置实现共用仓库内的结构定义，按结构大小和必需回调校验。见[系统调用注册与启动](HOST_SYSCALL.md#系统调用注册与启动)及[文件身份、目录定位和网络收发验收](HOST_SYSCALL.md#文件身份目录定位和网络收发验收2026-12-21)。
>
> **host 网络和目录入口（2026-12-21）**　Go CLI 用 `--syscall-netns=hostnet` 创建名为 `hostnet` 的网络命名空间。默认命令仍在初始 netns，普通用户可通过 `nsenter --net=/run/netns/hostnet` 进入。仅在启用网络组的 Native VM 放宽 nsfs 网络 fd 的切换权限。用可重复的 `--syscall-mount HOST_DIR:/guest/path[:ro]` 导出目录，`--mount` 继续使用 9P。两组按需独立注册。四个桌面目标的 UP/SMP 已通过 [CLI 验收](native/tests/check-mounts.py)。iOS 真机通过 C 测试应用验证同一接口，见[多平台结果](HOST_SYSCALL.md#netns-和-kwfilefs-验收2026-12-21)。
>
> **host 共享完成环**　socket 和文件各有一个 64 槽的[共享完成环](HOST_SYSCALL.md#共享完成环)。host 发布记录后按组通知 CPU 0。内核工作项直接读环，socket 按 token 唤醒等待者重试，文件按请求 ID 交付最终结果。环满时 host 保留待发布记录，内核腾出空间后才需要回调通知。见[五平台验收与分发计数](HOST_SYSCALL.md#共享完成环验收2026-12-21)。
>
> **host socket 收发**　首次创建统一异步初始化。TCP 按剩余请求长度申请连续缓冲区，分配失败时逐级缩小，等待就绪前释放。UDP 支持 `MSG_MORE` 合包，Linux 使用原生实现，Windows、macOS 和 iOS 由 host 按 socket 缓存首片目的地址和数据。guest 根据实收长度和报文原长处理截断。
>
> **host socket 选项**　所有发往 host 的选项统一使用字节缓冲区，由当前 vCPU 线程同步调用。按 `optlen` 提供完整缓冲区，无法分配时返回 `ENOMEM`。Linux x86_64 和 AArch64 默认使用字节透传，覆盖整数选项、所有协议层和高编号。`SO_ERROR` 查询和允许的 `SO_LINGER` 操作使用 host适配。注册方可包装 `getopt`、`setopt` 回调实施限制。依赖 guest 状态、错误队列、描述符、地址映射或查询输入的操作按方向单独处理。Windows、macOS、iOS 共用支持、拒绝和静默忽略规则。唯一例外是 UDP 的 `SO_BROADCAST`，Windows 和 macOS 使用 host适配，iOS 读写均返回 `ENOPROTOOPT`。各平台行为见 [host socket 选项对照表](HOST_SOCKET_OPTIONS.md)，实现约定见 [HOST_SYSCALL 的选项分流](HOST_SYSCALL.md#socket-选项分流)。
>
> **host 文件线程池**　全进程按需创建最多 128 个 worker，各 VM 轮流领取执行机会，单个 VM 可以用满线程池。每 VM 有 136 个普通请求槽，关闭另行预留。见[文件线程池验收](HOST_SYSCALL.md#文件线程池验收2026-12-20)。
>
> **host 句柄**　每个 VM 动态索引存活的文件和 socket，库内无固定句柄预算。事件和关闭按队列处理，栈空间与句柄数无关。实际容量取决于 OS、内存和嵌入方策略。见[动态句柄表验收](HOST_SYSCALL.md#动态句柄表验收2026-12-20)。
>
> **host 文件身份**　各卷按需领取 guest 匿名设备号。Linux、macOS 和 iOS 直接沿用 host 的 64 位 inode。Windows 按最高位分区，文件 ID 在 `1..2^63−1` 时直接用作 inode，跨 VM 重启保持稳定，不分配逐文件表项。其余 ID 映射到最高位为 1 的区间，按卷检测冲突并保留表项至 VM 关闭。见 [Windows 文件身份与 Git 索引验收](HOST_SYSCALL.md#windows-文件身份与-git-索引验收2026-12-21)。每 VM 的导出表固定目录身份，`kwfilefs` 用导出 ID 取得根目录 token。guest 路径查找在挂载边界处分流，后续读写沿用已打开的 fd。内联元数据最多 4 KiB，读写和目录枚举单独使用共享缓冲区。

> **符号链接**　`kwfilefs` 支持通过 `symlinkat` 和 `ln -s` 创建链接。Linux、macOS、iOS 允许悬空链接。Windows 由 guest 先查目标类型，目标不存在时返回 `ENOENT`。相对目标采用 Windows 分隔符，Linux 绝对目标原样保留，便于 WSL 复用。见[平台策略](HOST_SYSCALL.md#创建符号链接)和[验收方法](HOST_SYSCALL.md#netns-和-kwfilefs-验收2026-12-21)。

> **运行导出目录中的程序**　`kwfilefs` 支持跟随符号链接和启动动态链接的 AArch64 Linux ELF。绝对链接从 guest 根解析。加载器可通过 `$ORIGIN` 查找挂载中的库。只支持私有文件映射，缺页沿用 host 文件读取，写时复制由 guest 处理。见[执行范围与限制](HOST_SYSCALL.md#启动动态链接程序)。
>
> **host 目录枚举**　`getdents64` 按剩余容量申请共享缓冲区，最少 4 KiB，最大 `KMALLOC_MAX_SIZE`，大块分配失败时逐级降级。未交付的完整记录保留到下一次读取。向前跳转按条目扫描到目标或 EOF，扫描中可取消。应用按常规方式调用 `readdir` 或 `getdents64`。见[目录枚举验收](HOST_SYSCALL.md#目录枚举自适应缓冲区验收2026-12-20)。
>
> **host 文件读写**　guest 内核与 host 共享读写及目录枚举缓冲区。顺序、定位和向量读写按请求长度申请连续内存，最大为 `KMALLOC_MAX_SIZE`。分配失败时逐级缩小并复用同一块缓冲区。追加写需一次提交，无法完整分配时在写入前返回 `ENOMEM`。用户态复制和元数据交付保持独立。`uk_destroy` 无需等待磁盘，在途读写和枚举完成后才释放各自的 Arena 引用。iOS 可以延迟到旧映射释放后重建 VM。见 [文件读写共享缓冲区](HOST_SYSCALL.md#文件读写共享缓冲区)和[五平台验收](HOST_SYSCALL.md#文件读写共享缓冲区验收2026-12-20)。

---

## 0. 已敲定的核心决策（Locked Decisions）

| 决策项 | 最终选型 | 关键说明 |
| --- | --- | --- |
| **1. 内核镜像构建环境** | 在 Linux 环境构建 `vmlinux.elf` 和 `base.cpio`，在目标 host 工具链下构建运行库和绑定 | Windows 使用 WSL2，macOS 可使用 Linux arm64 容器。内核源码和 Kbuild 输出放在支持 POSIX 语义的 Linux 文件系统中。 |
| **2. Windows 首选工具链** | **MSVC (`cl.exe` + `ml64.exe`) 或 Clang-MSVC** | 与 Windows Node.js `24.19.0` N-API 原生 100% 兼容；配合 VEH 诊断 + `llvm-symbolizer` 定位内核 ELF 符号 |
| **3. 内核树架构目录** | 在现有 **`arch/wasm`** 下新增 **`CONFIG_KW_NATIVE`**（命令行传 `KW_NATIVE=x86_64` 或 `KW_NATIVE=aarch64`） | 最大复用 arm64 uapi/signal/ptrace/mm 与现有补丁；`KW_NATIVE=` 确保 Kconfig 探测前即切好 `--target` |
| **4. 跨平台上下文切换** | **零 Boost 依赖双层极简汇编**（覆盖 `win-x64` / `linux-x64` / `linux-aarch64` / `macos-aarch64`） | **已取消 `-ffixed-r15` 依赖**（实测 Clang 21.1.8 不支持）；`__switch_to_asm` 正常保存/恢复全部 ABI 非易失寄存器 |
| **5. 内核镜像交付方式** | 桌面平台通过 `uk_create()` 指定外置 ELF 路径。iOS 方案在构建时将 ELF 转为随应用签名的 Framework。 | 两种路径均校验内部 ABI 和镜像能力。桌面平台可独立替换 UP/SMP/Debug 镜像。 |
| **6. Per-CPU / `current` 寻址** | **UP：实例私有全局 `uk_boot_cpu`；SMP：对齐内核栈底 `+0x08` 定位**（保留 `+0x00` 给 Linux `STACK_END_MAGIC`） | 零编译器特殊 flag、零 Zig/汇编冲突，兼容 Linux 原生栈溢出检测，x86_64 与 aarch64 通用 |
| **7. 设备与三层 ABI** | **三层严格契约**：`unkernel.h`（host↔DLL）+ **`uk_runtime_abi.h`（DLL↔ELF）** + `kw_emu.h`（ELF↔kwemu） | `uk_device_req_t`（`args[8]`）抽取公共定义直接嵌入 `uk_yield_req` union（附 `sizeof`/`offsetof` 静态断言），覆盖全部 64 个驱动接口（含 7 参 `kwcam`），由声明文件代码生成 |
| **8. 内存上限与基址模型** | **单实例 guest RAM `≤ 4 GiB`**，**host `arena_base` 支持任意 64 位地址（含 `> 4 GiB`）** | 所有 GPA 偏移天然落在 32 位以内，无需扩宽现有 64 个驱动与 JS 层的 `u32` 偏移语义；同时兼容 Windows 高熵 ASLR、V8 指针压缩笼与多实例并发 |

---

## 1. 固定架构约束与性能预期

### 1.1 固定架构约束
1. **Core 与 host 严格解耦**：`libunkernel.dll` 零 V8 / Node / libuv / Go 依赖；跨线程唤醒统一经 `host_ops.notify()` 抽象（由 `hosts/node/` 内部映射到 `uv_async_send()`，第二阶段由 Go 映射到带缓冲 `chan struct{}` 非阻塞发送）。
2. **host 与 CPU 0 同线程 1:1**：CPU 0 与 Node.js host 事件循环运行在同一 OS 线程，通过 `uk_resume()` 协程让出交还事件循环。
3. **每任务独立 Native Stack**：复用 `task_stack_page(task)`（顶留 848B `pt_regs`，**初期取 64 KiB `THREAD_SIZE_ORDER = 4`**，底保留 `+0x00` `STACK_END_MAGIC`、`+0x08` `task_struct *self`、`+0x10` 64-bit Native Canary，实测高水位线后再评估是否收紧）。
4. **host 代码始终运行在 Central Stack**：任何同步回调（N-API/V8/Win32/UCRT）与异步让出均切回 host 原生 Central Stack 执行；**禁止在同步回调中重入 `uk_resume()` 或直接同步释放 `uk_destroy()`**（明确状态机与重入保护）。
5. **Arena 内存生命周期与受保护页隔离**：通过引用计数 + `napi_detach_arraybuffer` + N-API finalizer 管理底层内存，防止 JS 持有的视图（如 `display.ts:249`、`shm.ts:434`、`block.ts:218`）在 `destroy()` 后触发 UAF；**对外公开的零拷贝视图必须基于独立的区间受限 External `ArrayBuffer`（或提供副本）**，阻断通过 `view.buffer` 反查全量 Arena 触碰 Guard/RX/RO 受保护页的风险。

### 1.2 诚实的性能预期与基线目标（基于仓库实测数据）
仓库历史微基准（`.agents/a64/performance.md:115`，2026-11-17/18，guest MIPS）表明，**在禁用 JIT 的前提下，Native 解释器在纯计算密集型循环上慢于 WASM JIT**：

| 基准项 | Native decoded tier | WASM JIT | Native / WASM JIT |
| --- | ---: | ---: | ---: |
| `sieve + fib` | 525.7 | 1204 | 44% |
| `mem` | 522.4 | 1164 | 45% |
| `fib` | 565.0 | 804 | 70% |
| `fp` | 151.5 | 98 | **155%** |
| `sha` | 547.5 | 1748 | 31% |
| `interp` | 406.5 | 1184 | 34% |

- **Native 化的核心收益**：彻底脱离 V8/WASM/JSPI、消除每个从核 ~100 MiB 的 V8 Isolate 开销、更低的 RSS 与更快的冷启动、原生 host I/O、以及可被 Node/Go/JVM 平级复用的统一 `libunkernel` 动态库。
- **第一阶段内置低成本提速杠杆**：
  1. 保留现有 `kwemu` decoded-op tier（不退回 reference 解释器）；
  2. **高频基础 host 调用（`clock_monotonic` / `clock_realtime` / `random_get`）默认直接由 `libunkernel.dll` 原生实现**（Win32 `QueryPerformanceCounter` / `BCryptGenRandom`），仅当 host 显式注入覆写回调（如需要虚拟时间偏移）时才进入 JS，避免每次 slice 结束或 `sched_clock()` 穿越 N-API；
  3. M4 建立系统级基准（启动时间、磁盘吞吐、网络吞吐、syscall 延迟、RSS、Node 事件循环延迟、`kwbench`）并与 WASM 解释器/JIT 横向对比。

---

## 2. 源码真实性核查与已确认缺陷清单

以下 **12 处源码级问题** 均经代码核查或 WSL2 实测确认，全部纳入对应里程碑修复：

| # | 优先级 | 涉及位置 | 核查事实与风险 | 锁定处理方案 |
| :-: | :-: | --- | --- | --- |
| 1 | **P0** | `NATIVE_PLAN` 旧方案 | WSL2 下 `clang 21.1.8` 实测 `-ffixed-r15` 直接报错 `unknown argument`。 | 取消固定寄存器假设；UP 用 `uk_boot_cpu`，SMP 用对齐内核栈底（`sp & ~(THREAD_SIZE - 1)`）取 `current` 与 `cpu`。 |
| 2 | **P0** | ELF ↔ DLL 边界 | 实测 ELF 直接调用 DLL 的 `uk_arch_yield` 会报 `undefined symbol`；缺少内部版本/能力校验。 | 新增 `include/uk_runtime_abi.h`，通过 `uk_boot_info->yield_entry` 函数指针注入切出入口，并在 ELF 中嵌入能力元信息节（`.note.unkernel`）。 |
| 3 | **P0** | `js/core/display.ts:249`<br>`shm.ts:434` / `block.ts:218` | JS 设备与调用方可能跨 `destroy()` 持有外部 `ArrayBuffer` 视图；且实测 `new Uint8Array(arena, rwStart, len).buffer` 仍可反查完整底层 `ArrayBuffer` 并触碰 Guard/`RX`/`RO` 页导致进程崩溃。 | `uk_arena_t` 引用计数与 `uk_vm_t` 分离 + N-API finalizer 释放 + `destroy()` 时调用 `napi_detach_arraybuffer()`；内部设备使用全量 Arena，**对外零拷贝接口必须构造绑定 RW 子区间的独立 External `ArrayBuffer`（共享 Arena 引用计数并纳入 detach），无法做到时返回副本**。 |
| 4 | **P0** | `wasm-kwcam...patch:262` | 扫描全部补丁共 **64 个** `wasm_driver_*` 导入，含 2 个 6 参和 **1 个 7 参**（`wasm_driver_camera_stream`），6 参数接口无法覆盖。 | 改为结构化 `uk_device_req_t`（`args[8]`），并由一份声明式设备清单自动生成 C 包装、TS 分发与第二阶段 Go 绑定。 |
| 5 | **P0** | `page.h:2009` / `wasi.h:3694`<br>`prof.c:7761` / `kwblk.c:301`<br>`fault.c:10528` / `tlb.c:10797`<br>`kwshm.c:404` / `kwusb.c:569` | 方案 B（`VA = PA + uk_phys_base`）下的完整地址转换清单：`virt_addr_valid` 比较范围错、`wasi_ptr` 4GiB panic、`kw_prof` 截断 `u32`、**`kwblk_reap()` 异步返回的 GPA 须 `__va()` 还原且保留 `0 → NULL`**、`fault.c:10528` 缺 `__va()`、`tlb.c` 硬编码 `phys_base=0`、`kwshm` 截断 `u32`、`kwblk`/`kwusb` 需统一传 `__pa()`。 | 统一封装带边界检查的 `uk_ptr_to_gpa()` 与 `uk_gpa_to_ptr()`；在 M1/M2 增加强制 `arena_base > 4 GiB` 的专项回归测试。 |
| 6 | **P0** | `arch/wasm/include/asm/string.h:3117` | `memset`/`memcpy`/`memmove` 调 `__builtin_mem*`，Native x86_64 下会导致无限递归。 | Native 下取消 `__HAVE_ARCH_MEM*`，复用 Linux `lib/string.c`。 |
| 7 | **P0** | `vmlinux.lds.S` + `mm/init.c` | `DISCARDS` 会吞掉 `.dynamic`/`.rela.dyn`；未定义 `__weak` 可能生成 `R_X86_64_GLOB_DAT`；`free_initmem()` 毒化 `PAGE_EXECUTE_READ` 页会触发 `EXCEPTION_ACCESS_VIOLATION`。 | 显式保留 `.dynamic`/`.rela.dyn`/`.got`；Loader 同时支持 `RELATIVE` 与 `GLOB_DAT`（`SHN_UNDEF`+`STB_WEAK` 填 0）；`CONFIG_KW_NATIVE` 下定义空 `free_initmem()`。 |
| 8 | **P1** | `arch/wasm/kernel/irq.c:5732` | UP 下 `wasm_host_irqs` 用非原子 `READ_ONCE`+`WRITE_ONCE(0)`，与跨线程 `uk_raise_irq()` 存在丢中断竞态；且位编号与位掩码语义易混。 | Native 下 UP 与 SMP 均统一用原子 `xchg(&wasm_host_irqs, 0)`；C API 明确命名为 `uk_raise_irq_mask(vm, uint32_t mask)`。 |
| 9 | **P1** | `js/core/virtio.ts:117` | `virtio.ts` 通过 `buffer instanceof SharedArrayBuffer` 判断是否走原子读写，普通外部 `ArrayBuffer` 在 SMP 下会退化为非原子。 | M5（SMP）中将跨线程共享队列索引/同步控制字收口到 Native 层原子辅助函数，JS 仅保留设备业务逻辑。 |
| 10 | **P1** | `src/cpu/core.zig:18`<br>`build.zig:282`<br>`src/a64/tier.zig:176` | `core.smp` 限死 `isWasm()`、`.single_threaded = true`；`tier.zig:177` 对 `code_epoch` 用普通 `volatile` 读而非 `@atomicLoad(..., .acquire)`，在 ARM64 弱内存序下不安全。 | M1 新增 freestanding PIC + no-red-zone `libkwemu.a`；M5 全面审计并修复 `core.smp`、`code_epoch`、`irq_pending`、`pair_lock`、`excl.zig`、`lse.zig` 内存序。 |
| 11 | **P1** | `scripts/Makefile.clang:11357`<br>`arch/wasm/Kconfig:463`<br>`scripts/mod/modpost.c` | `CLANG_TARGET_FLAGS_wasm` 早于 `.config` 求值；`KW_PARK` 为不可配 `def_bool y`；Native ELF 首次真正触发 `modpost` section mismatch 检查。 | 命令行传 `KW_NATIVE=x86_64` 或 `KW_NATIVE=aarch64`；`KW_PARK` 改为 `bool`；M1 顺手清理 `modpost` 报出的 `__init` 标注。 |
| 12 | **P1** | Windows CET / 栈溢出 / 重入 / VEH | 开启 CET Shadow Stack 时自切栈存在兼容性风险；16/32 KiB 栈高水位未实测；VEH 仅可用于诊断不能承诺任意崩溃安全恢复；JS 回调重入 `resume()`/`destroy()` 风险。 | M0 独立验证 CET 与切栈；M1 初期用 64 KiB 栈 + Canary 实测水位；`uk_vm` 状态机显式禁止重入（返回 `-EBUSY` / 延迟释放）；VEH 定位为诊断转储。 |

---

## 3. 核心架构与三层 ABI 设计

### 3.1 总体分层图

```text
┌─────────────────────────────────────────────────────────────────────────┐
│                    Node.js 24 Process (Windows x64)                     │
│  ┌───────────────────────────────────────────────────────────────────┐  │
│  │ Existing SDK (js/core/, js/node/) —— 最大限度复用                  │  │
│  │  Kernel / WasiHost / BlockHost / NetDevice(WebTransport) /        │  │
│  │  VsockDevice / 9P(mounts.ts) / kwtty / Display / Input / ...      │  │
│  └──────────────────────────┬────────────────────────────────────────┘  │
│                             │ N-API (Refcounted External ArrayBuffer)   │
│  ┌──────────────────────────▼────────────────────────────────────────┐  │
│  │ hosts/node/ (unkernel_node.node — 纯 C Node-API)                  │  │
│  │  • 实现 host_ops.notify() -> uv_async_send()（libuv 仅限本层！）   │  │
│  │  • 驱动 while { uk_resume() -> idle/yield/halt } 事件循环         │  │
│  │  • 持有 Arena 引用 + napi_detach_arraybuffer 安全释放              │  │
│  └──────────────────────────┬────────────────────────────────────────┘  │
│                             │ Layer 1: include/unkernel.h (公开 C ABI)  │
│  ┌──────────────────────────▼────────────────────────────────────────┐  │
│  │ libunkernel.dll (Windows x64 PE DLL — MSVC / Clang-MSVC)          │  │
│  │  • 零 V8 / Node / libuv 依赖；内置高频时钟与随机快路径             │  │
│  │  • ELF64 PIE Loader (外置加载、.note.unkernel 校验、RELATIVE+GLOB) │  │
│  │  • 边界 2 切栈与 ABI 跳板 (win64_x86_64.asm / linux / aarch64)     │  │
│  │  • Refcounted Arena (uk_arena_t) + VEH 诊断转储 + SMP 线程管理     │  │
│  │                          │ Layer 2: include/uk_runtime_abi.h (内部)│  │
│  │  ┌───────────────────────▼──────────────────────────────────────┐ │  │
│  │  │ Per-Instance Contiguous RAM Arena (VirtualAlloc, 64K+ 对齐)  │ │  │
│  │  │  [0x00000..0x10000)  Guard (NOACCESS，绝不暴露给应用层)       │ │  │
│  │  │  [0x10000.._end)     vmlinux.elf (LP64 SysV PIE: RX/R/RW)    │ │  │
│  │  │                      └─ Layer 3: include/kw_emu.h (ABI v4)   │ │  │
│  │  │                         └─ libkwemu.a (freestanding PIC)     │ │  │
│  │  │  [_end..ram_size)    Buddy/Slab/User Pages + 64K 对齐 Task 栈 │ │  │
│  │  └──────────────────────────────────────────────────────────────┘ │  │
│  └───────────────────────────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────────────────────┘
```

### 3.2 跨平台双层上下文切换设计（零 Boost 依赖、无固定寄存器假设）

严格解耦为 **两层边界**，覆盖 `windows-x64`、`linux-x64`、`linux-aarch64`、`macos-aarch64` 全部 4 平台：

1. **边界 1：`vmlinux.elf` 内部 `Task A ↔ Task B`（与 host OS 无关，仅 2 套 ISA）**
   - `x86_64`（`win-x64` 与 `linux-x64` 共用同一份 `vmlinux-x86_64.elf`）：~35 行 `__switch_to_asm` + `ret_from_fork_asm`，正常保存/恢复全部 SysV callee-saved 寄存器（`rbp, rbx, r12..r15`），写 `prev->thread.sp`，返回 `prev` 作为 `last`。
   - `aarch64`（Linux 与 macOS 共用 ELF）由 `switch-arm64.S` 切换内核任务栈，保存并恢复 `x19..x30` 和 `d8..d15`。内核和 Zig 的 `libkwemu.a` 都保留 macOS 平台寄存器 `x18`。
   - **Per-CPU / `current` 定位（无 `-ffixed-r15`，兼容 Linux `STACK_END_MAGIC`）**：
     - **UP**：直接访问每实例私有全局 `uk_boot_cpu`（零开销）；
     - **SMP**：`arena_base` 按 `≥ THREAD_SIZE`（64 KiB）对齐，Linux buddy 分配的 `task_stack_page` 天然 `THREAD_SIZE` 对齐。因启用 `CONFIG_THREAD_INFO_IN_TASK=y` 时 Linux `fork.c` 仍会在栈底偏移 `+0x00` 写入 `STACK_END_MAGIC`，故栈底布局避开 `+0x00`：
       ```text
       栈底 +0x00 : unsigned long      STACK_END_MAGIC  (Linux 原生栈溢出哨兵，保持不动)
            +0x08 : struct task_struct *self            (get_current() 读取处)
            +0x10 : uint64_t           native_canary    (Native 额外栈溢出哨兵)
            +0x18 : uint64_t           reserved         (维持 16 字节对齐)
            ...     Native Kernel Stack（向下增长）
       栈顶 -848B : struct pt_regs                      (task_pt_regs)
       ```
       任意时刻 `get_current()` 只需 `*(struct task_struct **)((sp & ~(THREAD_SIZE - 1)) + 8)`（2 条指令），再由 `current_thread_info()->cpu` 索引 `&uk_cpu_ctxs[cpu]`，**彻底消除编译器固定寄存器依赖并保留 Linux 原生栈溢出检查**。

2. **边界 2：`libunkernel` 的 `Central Stack ↔ Kernel Task Stack`（4 平台仅 3 个小文件 ~140 行）**
   - `native/arch/win64_x86_64.asm`（MASM，~70 行，M0 实现）：
     - `uk_arch_enter(uk_vcpu_t *vcpu)`（MS x64 `rcx = vcpu`）：保存 MS x64 全部 callee-saved（`rbx, rbp, rdi, rsi, r12..r15` + **`XMM6..XMM15`、`MXCSR`、`x87 FCW`**，防止 `libkwemu.a` 破坏 Node/V8 浮点状态），存 `rsp → vcpu->central_sp`，切 `rsp ← vcpu->kernel_sp`（首次冷启动传入 `rdi = boot_info_va` 并跳转 `_start`；恢复时 pop SysV callee-saved 并把 `vcpu->yield_ret` 放 `rax` 后 `ret`）。
     - `uk_arch_yield(void *host_vcpu, struct uk_yield_req *req)`（SysV x64 `rdi = vcpu, rsi = req`，通过 `uk_boot_info->yield_entry` 指针调用）：保存 SysV callee-saved，存 `rsp → vcpu->kernel_sp`、`rsi → vcpu->active_req`，切 `rsp ← vcpu->central_sp`，恢复 `FCW`/`MXCSR`/`XMM6..15` 与 MS x64 callee-saved，返回 `uk_resume()`！
   - `native/arch/linux_x86_64.S`（GAS）：保存 SysV callee-saved，切换 `central_sp` ↔ `kernel_sp`。
   - `native/arch/unix_aarch64.S` 在 host 栈与内核栈之间切换，保存并恢复 `x19..x30`、`d8..d15`、`FPCR` 和 `FPSR`，保留 `x18`，保持栈指针 16 字节对齐。

3. **Central Stack 协程分发与状态机防重入**：
   - `uk_vm_t` 维护显式原子状态：`IDLE → RUNNING → IN_HOST_CALLBACK → IDLE` / `HALTED` / `DESTROYING`。
   - 在 `IN_HOST_CALLBACK` 期间，若 JS 回调试图重入 `uk_resume()`，直接返回 `UK_EXIT_BUSY`；若调用 `uk_destroy()`，仅置位 `stop_requested` 标志，待当前 `uk_resume()` 退出后再执行真正销毁。

### 3.3 三层 ABI 契约定义

#### Layer 1：公开 host ABI（`include/unkernel.h`，host ↔ `libunkernel.dll`）
> 所有接口严禁使用 `long` / `size_t` / `ssize_t`，全定宽以保证 LP64 / LLP64 / Go / JVM 二进制一致。

```c
/* include/unkernel.h —— libunkernel 对外统一纯 C ABI */
#pragma once
#include <stdint.h>

#ifdef _WIN32
#  ifdef UK_BUILD_DLL
#    define UK_API __declspec(dllexport)
#  else
#    define UK_API __declspec(dllimport)
#  endif
#else
#  define UK_API __attribute__((visibility("default")))
#endif

#define UK_PUBLIC_ABI_VERSION 4

typedef struct uk_vm uk_vm_t;

typedef enum {
    UK_EXIT_IDLE  = 1, /* 内核进入 idle，timeout_ns 为下次定时到期 (-1 表示无限) */
    UK_EXIT_YIELD = 2, /* 内核主动让出 (20ms slice)，host 跑一轮事件循环后继续 resume */
    UK_EXIT_HALT  = 3, /* 正常关机/重启/panic: exit_code = 0/1/2/253 */
    UK_EXIT_BUSY  = 4, /* 禁止在同步回调中重入 uk_resume() */
    UK_EXIT_ERROR = 5, /* 状态错误或致命异常 */
} uk_exit_kind_t;

typedef struct {
    uint32_t kind;        /* uk_exit_kind_t */
    int32_t  exit_code;   /* UK_EXIT_HALT 时有效 */
    int64_t  timeout_ns;  /* UK_EXIT_IDLE 时有效 */
} uk_exit_t;

/* 结构化设备请求（由 include/uk_device_req.h 公共定义，Layer 1 与 Layer 2 共享同一类型，
 * 避免手工平铺字段造成布局偏移）：覆盖全部 64 个设备导入（含 7 参 kwcam_stream） */
typedef struct {
    uint32_t device_id;   /* 1=blk, 2=net, 3=vsock, 4=fb, 5=input, 6=snd, 7=cam, ... */
    uint32_t op_id;       /* 设备内操作号 (由协议清单自动生成) */
    uint32_t argc;        /* 有效参数个数 (0..8) */
    uint32_t flags;       /* 保留位 */
    uint64_t args[8];     /* 标量值或 guest 物理偏移 gpa [0..ram_size) */
    int64_t  result;      /* host 写回返回值 (-19 = -ENODEV) */
} uk_device_req_t;        /* 静态断言: sizeof == 88, offsetof(result) == 80 */

typedef struct {
    void *user_data;

    /* 跨线程唤醒通知：由具体 host 实现 (Node -> uv_async_send, Go -> non-blocking chan signal) */
    void (*notify)(void *ud);

    /* 高频基础服务：传 NULL 时由 libunkernel.dll 使用原生 Win32/POSIX 快路径，不进 JS！ */
    uint64_t (*clock_monotonic)(void *ud);
    uint64_t (*clock_realtime)(void *ud);
    int32_t  (*random_get)(void *ud, uint64_t dst_gpa, uint64_t len);

    /* 控制台与诊断 */
    int64_t  (*console_write)(void *ud, uint64_t src_gpa, uint64_t len);
    int64_t  (*console_read)(void *ud, uint64_t dst_gpa, uint64_t len); /* 非阻塞 */
    uint32_t (*console_size)(void *ud);                                 /* rows<<16 | cols */
    void     (*panic_write)(void *ud, uint64_t src_gpa, uint64_t len);

    /* 统一结构化同步设备分发 (全部在 Central Stack 上调用) */
    int32_t  (*device_call)(void *ud, uk_device_req_t *req);
} uk_host_ops_t;

typedef struct {
    uint32_t       abi_version;
    uint32_t       nr_cpus;          /* >= 1 (M1-M4 仅支持 1，M5 开放 SMP) */
    uint64_t       memory_bytes;     /* 单实例 guest RAM 大小，上限 4 GiB (如 512 MiB / 2048 MiB) */
    const char    *kernel_path;      /* 必填：外置 vmlinux.elf 路径 (UTF-8，不嵌入) */
    const char    *initrd_path;      /* 可选：外置 initrd 文件路径 */
    const uint8_t *initrd_bytes;     /* 可选：内存中的 initrd（与 initrd_path 二选一） */
    uint64_t       initrd_len;
    const char    *cmdline;          /* 如 "console=hvc0 rdinit=/init ..." */
    const uk_host_ops_t *ops;
    uint32_t       flags;            /* UK_CFG_FLAG_* (如 FORCE_HIGH_ARENA) */
    uint32_t       _reserved;
    const uint8_t *boot_spec;
    uint64_t       boot_spec_len;
} uk_config_t;                       /* sizeof == 88 */

UK_API uk_vm_t *uk_create(const uk_config_t *cfg, char *err_buf, uint64_t err_cap);
UK_API void     uk_request_stop(uk_vm_t *vm); /* 线程安全：请求尽快退出，可从回调内调用 */
UK_API void     uk_destroy(uk_vm_t *vm);      /* 停止并释放 VM 对象（Arena 随引用计数归零释放） */

/* Arena 引用计数与内存访问（供 N-API External ArrayBuffer Finalizer 绑定） */
UK_API uint8_t *uk_arena_retain(uk_vm_t *vm, uint64_t *out_size, uint64_t *out_rw_start);
/* 为对外公开的零拷贝视图构造独立受限切片：校验 [offset, offset+len) 落在 [rw_start, ram_size)，
 * 返回 arena_base + offset 并递增 Arena 引用计数（供独立的 range-scoped External ArrayBuffer 使用） */
UK_API uint8_t *uk_arena_retain_rw_slice(uk_vm_t *vm, uint64_t offset, uint64_t len, void **out_handle);
UK_API void     uk_arena_release_handle(void *arena_handle);
UK_API void     uk_arena_release(uint8_t *arena_base);

UK_API uint64_t    uk_irq_word_offset(uk_vm_t *vm);
UK_API const char *uk_linux_banner(uk_vm_t *vm);

/* 驱动 CPU 0 执行直到 idle / yield / halt / busy（必须在 Central Stack 上调用） */
UK_API uk_exit_t uk_resume(uk_vm_t *vm);

/* 线程安全注入 host IRQ 位掩码（例如 1U << IRQ_NET）；自动原子 OR 并按需唤醒 */
UK_API void uk_raise_irq_mask(uk_vm_t *vm, uint32_t irq_mask);
```

#### Layer 2：内部 ELF Runtime ABI（`include/uk_runtime_abi.h`，`libunkernel.dll` ↔ `vmlinux.elf`）
> 彻底消除 `vmlinux.elf` 对外部符号的未定义引用（验证 `--no-undefined` 零未定义符号），并在加载期强制校验内核镜像兼容性。

```c
/* include/uk_runtime_abi.h —— libunkernel.dll 与外置 vmlinux.elf 内部二进制契约 */
#pragma once
#include <stdint.h>

#define UK_RUNTIME_ABI_VERSION 6
#define UK_ELF_NOTE_NAME       "UNKERNEL"
#define UK_ELF_NOTE_TYPE_INFO  0x4B570001U

/* 嵌入 vmlinux.elf 的 .note.unkernel 节：Loader 加载前先校验，拒绝不兼容镜像 */
struct uk_image_info {
    uint32_t runtime_abi_version;
    uint32_t device_abi_version;
    uint32_t arch;            /* 1 = x86_64, 2 = aarch64 */
    uint32_t flags;           /* bit 0 = SMP, bit 1 = DEBUG, bit 2 = REL_STACK, bit 3 = PAGE_REPORTING */
    uint32_t thread_size;     /* 如 65536，REL_STACK 允许相对基址对齐 */
    uint32_t _reserved;
};

/* Kernel -> DLL 切出请求（全部通过指针传入 uk_boot_info->yield_entry） */
enum uk_yield_kind {
    UK_YIELD_REGISTER   = 1,  /* 内核早期启动注册 host_irqs / banner / secondary_entry */
    UK_YIELD_CLOCK_MONO = 2,
    UK_YIELD_CLOCK_REAL = 3,
    UK_YIELD_RANDOM     = 4,
    UK_YIELD_CON_WRITE  = 5,
    UK_YIELD_CON_READ   = 6,
    UK_YIELD_CON_SIZE   = 7,
    UK_YIELD_PANIC_MSG  = 8,
    UK_YIELD_DEVICE     = 9,  /* 携带 struct uk_device_req */
    UK_YIELD_IDLE       = 10,
    UK_YIELD_SLICE      = 11,
    UK_YIELD_HALT       = 12,
    UK_YIELD_CPU_START  = 13, /* M5 SMP */
    UK_YIELD_FUTEX_WAIT = 14, /* M5 SMP */
    UK_YIELD_FUTEX_WAKE = 15, /* M5 SMP */
    UK_YIELD_REPORT_FREE = 16,
};

struct uk_kernel_reg {
    uint64_t host_irqs_gpa;       /* __pa(&wasm_host_irqs) */
    uint64_t linux_banner_gpa;    /* __pa(linux_banner) */
    uint64_t prof_gpa;            /* __pa(&kw_prof) */
    uint64_t secondary_entry_va;  /* M5 SMP: kw_secondary_entry */
};

/* 直接嵌入公共 uk_device_req_t，消除两层布局偏差；DLL 与 ELF 两侧均编译期静态断言 sizeof/offsetof */
struct uk_yield_req {
    uint32_t kind;                /* enum uk_yield_kind */
    uint32_t flags;               /* 保留位 */
    union {
        struct {
            uint64_t a0, a1, a2;  /* 基础调用参数 / timeout_ns / exit_code */
            int64_t  ret;         /* DLL 写回结果 */
        } basic;
        uk_device_req_t device;   /* UK_YIELD_DEVICE 时使用，直接将 &req->device 传给 ops->device_call */
    };
};
/* 编译期强制校验（MSVC & Clang 均开启）:
 * _Static_assert(sizeof(uk_device_req_t) == 88, "uk_device_req_t size");
 * _Static_assert(offsetof(uk_device_req_t, result) == 80, "uk_device_req_t result offset");
 * _Static_assert(sizeof(struct uk_yield_req) == 96, "uk_yield_req size");
 * _Static_assert(offsetof(struct uk_yield_req, device) == 8, "uk_yield_req device offset");
 */

/* DLL 在 _start(const struct uk_boot_info *boot) 时传入（位于 Arena 内只读区） */
struct uk_boot_info {
    uint32_t runtime_abi_version;
    uint32_t struct_size;
    uint32_t nr_cpus;
    uint32_t flags;              /* UK_BOOT_FLAG_* */
    uint64_t arena_base;          /* uk_phys_base */
    uint64_t ram_size;
    uint64_t initrd_gpa;          /* 0 表示无 initrd */
    uint64_t initrd_size;
    uint64_t cmdline_gpa;         /* 以 '\0' 结尾的启动命令行 */
    uint64_t host_vcpu;           /* CPU 0 的 uk_vcpu_t*（内核不透明保存，原样回传） */
    uint64_t host_page_size;
    uint64_t yield_entry;         /* SysV 可调用函数指针: int64_t (*)(uint64_t host_vcpu, struct uk_yield_req *) */
};
```

---

## 4. 地址转换与 Node.js 内存安全规范

### 4.1 统一地址转换助手（内核侧，强制范围检查）
```c
static inline uint64_t uk_ptr_to_gpa(const void *p)
{
    unsigned long a = (unsigned long)p;
    if (!p)
        return 0;
    BUG_ON(a < uk_phys_base + memory_start || a >= uk_phys_base + memory_end);
    return a - uk_phys_base;
}

static inline void *uk_gpa_to_ptr(uint64_t gpa)
{
    if (!gpa)
        return NULL;
    BUG_ON(gpa < memory_start || gpa >= memory_end);
    return (void *)(uk_phys_base + gpa);
}
```
全部需修复/核查的地址点：
- `arch/wasm/include/asm/page.h`：`PAGE_OFFSET = uk_phys_base`、`__va`/`__pa`、`virt_addr_valid(kaddr)` 校验 `[uk_phys_base + memory_start, uk_phys_base + memory_end)`；
- `arch/wasm/mm/fault.c:10528`：`kw_user_addr()` 补 `__va(...)`；
- `arch/wasm/mm/tlb.c:10797,10813`：`cpu->phys_base = uk_phys_base`；
- `arch/wasm/include/asm/wasi.h:3694`：Native 模式下移除 `wasi_ptr()` 4 GiB 限制；
- `arch/wasm/kernel/prof.c:7761-7765`：`kw_prof.irq_word[]` 与 `kw_prof.files` 改为 `__pa(...)`（防 32 位截断）；
- `drivers/block/kwblk.c:263,301`：`submit` 中 `req` 与 `segs[].addr` 经 `uk_ptr_to_gpa()`，**`reap()` 返回的非零 GPA 必须经 `uk_gpa_to_ptr()` 还原为内核 `struct kwblk_req *`**（`0 → NULL`）；
- `drivers/misc/kwshm.c:404` & `drivers/usb/host/kwusb.c:569,575`：统一用 `uk_ptr_to_gpa()`。

### 4.2 Node.js 外部 `ArrayBuffer` 生命周期与保护边界
1. **双引用计数释放**：`uk_create()` 初始化 `arena->refcnt = 1`（归 `uk_vm_t` 所有）；N-API 绑定调用 `uk_arena_retain()` 使 `refcnt = 2` 后通过 `napi_create_external_arraybuffer()` 创建内部缓冲区并注册 `finalizer` 调用 `uk_arena_release()`。
2. **安全销毁序列**：`Kernel.stop()` / 退出 → 停止事件循环调度 `uk_resume()` → 等待在途异步磁盘/网络/9P 回调结清 → 调用 `napi_detach_arraybuffer()` 使残留 JS 视图立即失效（避免静默踩内存）→ 调用 `uk_destroy(vm)`（`refcnt--`）→ V8 GC 触发 `finalizer` 时释放对应引用。若有在途 host 文件读写或目录枚举，还需等这些引用释放。最后一个引用归零时才释放 Arena。
3. **受保护区域硬隔离（防 `view.buffer` 越界逃逸）**：
   - 内部全量 Arena `ArrayBuffer` 严格私有于 `NativeKernelBackend` 与受信任的 `js/core/` 内部设备驱动，**绝不直接构造子视图暴露给应用层**（因 JS 中 `new Uint8Array(arena, rwStart, len).buffer` 仍会返回整个底层 `ArrayBuffer`，调用方可通过 `new Uint8Array(view.buffer)` 触碰 Guard/`RX`/`RO` 受保护页导致进程崩溃）。
   - 对外公开的零拷贝视图（如 `display.ts:249` framebuffer、`shm.ts:434` 共享内存）必须经 `uk_arena_retain_rw_slice()` 校验 `[offset, offset + len)` 严格落在 `[rw_start, ram_size)` 后，创建**独立的区间受限 External `ArrayBuffer`**（绑定同一 Arena 引用计数与 finalizer，并登记到 VM 的 detach 列表中在 `destroy()` 时统一 detach），确保 `view.buffer.byteLength === len`。无法满足独立受限视图的公开接口，直接返回数据副本。

---

## 5. 项目目录结构与修改清单

```text
unkernel/
├── kernel/patches/linux/          # [改] arch/wasm 下新增 CONFIG_KW_NATIVE 补丁
│   # 含：Kconfig (KW_NATIVE, KW_PARK=bool), Makefile, vmlinux.lds.S (保留 .note.unkernel/.dynamic/.rela.dyn/.got),
│   # asm/{asm,current,irqflags,linkage,page,processor,string,thread_info,wasi,wasm}.h,
│   # kernel/{asm-offsets.c,head.S,entry.S,process.c,setup.c,host.c,irq.c(全原子 xchg),irqflags.c,random.c,prof.c,smp.c,wait.c,traps.c},
│   # mm/{fault.c,init.c(空 free_initmem),tlb.c}, scripts/Makefile.clang (KW_NATIVE=x86_64),
│   # drivers/{block/kwblk.c(submit __pa + reap __va), misc/kwshm.c, usb/host/kwusb.c, 其余 kw* 驱动薄封装}
├── build.zig & src/cpu/core.zig   # [改] M1: freestanding PIC no-red-zone libkwemu.a；M5: core.smp + tier.zig 内存序审计
├── include/
│   ├── uk_device_req.h            # [新] Layer 1 & Layer 2 共享的 uk_device_req_t 公共定义与静态断言
│   ├── unkernel.h                 # [新] Layer 1: libunkernel 公开纯 C ABI
│   └── uk_runtime_abi.h           # [新] Layer 2: DLL <-> vmlinux.elf 内部 ABI (.note.unkernel / boot_info / yield_req)
├── native/                        # [新] 构建 libunkernel.dll (.so/.dylib)
│   ├── CMakeLists.txt             # Windows 首选 MSVC (cl+ml64) / Clang-MSVC，同时支持 Linux/macOS
│   ├── tools/gen_device_abi.mjs   # [新] 由声明式清单自动生成 64 个设备导入的 C/TS/Go 包装与 op_id
│   ├── arch/                      # 边界 2 切栈与 ABI 跳板（4 平台仅 3 文件 ~140 行）
│   │   ├── win64_x86_64.asm       # [M0] MSVC ml64: Central↔Kernel + MS↔SysV + XMM6..15/MXCSR/FCW
│   │   ├── linux_x86_64.S         # Linux x64 GAS
│   │   └── unix_aarch64.S         # Linux & macOS ARM64 共用 GAS (保存 d8..d15、避开 x18)
│   ├── memory/                    # Refcounted uk_arena_t (VirtualAlloc/Protect) + ELF64 PIE Loader (.note + RELATIVE + GLOB_DAT)
│   ├── runtime/                   # uk_vm 状态机(防重入)、uk_resume 协程循环、原生时钟/随机快路径、VEH 诊断、M5 SMP 线程
│   ├── api/                       # unkernel.h 导出实现
│   └── tests/                     # [M0] 最小 freestanding 测试 ELF + Windows 原生切栈/CET/__chkstk/双实例验证程序
├── hosts/
│   ├── node/                      # [新 - M2/M3] 纯 C Node-API Addon (binding.c + uv_async_t + detach/finalizer)
│   └── go/                        # [第二阶段] Go Native host (纯 Go 网络/WebTransport + 零 cgo Windows FFI)
└── js/                            # [微改 - M2/M3] js/core/ 设备内存类型放宽为 { buffer: ArrayBufferLike } + js/node/native.ts
```

---

## 6. 构建环境预检

先运行 `node native/build.mjs check`，按[构建说明](native/README.md)检查目标平台所需的工具。

| 范围 | 检查项 |
| --- | --- |
| 内核与基础镜像 | 在 Linux 构建环境中检查 Clang、LLD、LLVM 工具、`make`、`bc`、`flex`、`bison` 和 Zig 0.16。确认非交互式构建也能找到这些工具。 |
| Windows x86_64 | 检查 MSVC、`ml64.exe`、Windows SDK 和 CMake。构建脚本自动选择 WSL2 发行版，可通过 `WSL_DISTRO` 覆盖。使用 Linux 文件系统保存内核源码和 Kbuild 输出，向 host 复制构建产物。 |
| Linux 与 macOS | 检查 host C 编译器、汇编器和 CMake。跨环境构建时核对内核架构、host 架构及加载段对齐。 |
| host 绑定 | 按需检查 Node.js 24 和 Go 1.26 工具链。 |

---

## 7. 第一阶段细分实施里程碑（M0 → M5）

将第一阶段拆为 6 个可独立回归、风险前置隔离的里程碑；**M4 即为首个可发布的 UP Native 生产版本，M5（SMP）作为独立高风险里程碑验收**：

| 里程碑 | 核心工作内容 | 强制验收标准 |
| :-: | --- | --- |
| **M0** *(已验证)*<br>基础机制隔离验证 | 实现 `include/uk_device_req.h`、`include/unkernel.h`、`include/uk_runtime_abi.h`（含 `sizeof`/`offsetof` 静态断言）、ELF64 PIE Loader（`.note.unkernel` + `RELATIVE` + `GLOB_DAT`）、`win64_x86_64.asm`、Refcounted Arena 与一个 **50 行最小 freestanding 测试 ELF**（含双任务切换、模拟 `yield_entry`、结构化 `uk_device_req_t` 传参写回、内核栈高水位 + Canary 校验、XMM6..15 破坏检测）。 | **已于 2026-12-16 实测通过**：① Windows MSVC `19.44` + `ml64` 零告警编译 `libunkernel.dll`（`dumpbin /dependents` 仅依赖 `KERNEL32`/`bcrypt`/CRT）；② 同进程双线程双实例 `arena_base > 4 GiB` 共 20 万次 Central↔Kernel 切栈 + 512 轮双任务切换通过；③ host MSVC 同步回调 16 KiB `call __chkstk`、7/8 参 `uk_device_req_t`、硬件级 `XMM6..15`/`MXCSR` 校验、`UK_EXIT_BUSY` 重入保护及 `rw_slice` 受保护页隔离全通过；④ VEH 捕获 Guard 页故障并由 `llvm-symbolizer` 还原 `m0_trigger_fault` 源码行号。<br>**尚未验证硬件强制开启 CET User Shadow Stack（`EnableUserShadowStack=1`）的场景。** |
| **M1**<br>UP 内核 + `kwemu` + Console | ① `build.zig` 新增 `x86_64-freestanding-none` PIC/no-red-zone `libkwemu.a`；② `arch/wasm` 新增 `CONFIG_KW_NATIVE`（`KW_NATIVE=x86_64`、`kw_native_min_defconfig`、64 KiB 栈 + Canary、空 `free_initmem`、全原子 `xchg` IRQ、方案 B 地址转换）；③ 在 WSL2 编出 `vmlinux.elf`（确认零未定义符号、`modpost` 零告警）；④ Windows 极简 C 冒烟程序加载 `vmlinux.elf` + `base.cpio`。 | ① `abitest` 全用例 PASS；② `rdinit=/init` 成功进入交互式 `/bin/sh`，执行 `uname -a`（`aarch64`）、管道、子进程并干净 `poweroff`；③ 打印并记录实测内核栈最高水位线（Canary 无损坏）。<br>**2026-12-16 实测通过**。WSL2 构建的 x86_64 PIE 无未定义符号，modpost 零告警。Windows MSVC 的 `uk_m1_test` 使用 512 MiB RAM，强制 Arena 基址高于 4 GiB。`abi` 模式 17/17 通过，栈峰值 2768 B。`shell` 模式从 `/init` 进入交互式 shell，`uname -a` 返回 `aarch64 Linux`，管道输出 `M1_PIPE`，子进程输出 `child=42`，栈峰值 3192 B。两次均以 `halt=0` 关机，Canary 完好。峰值按 64 KiB 栈扣除 848 B 的 `pt_regs` 和 32 B 栈底保留区后的 64656 B 统计。 |
| **M2** *(已验证)*<br>Node N-API + 内存生命周期 + 事件循环 | 实现 `hosts/node/` 纯 C Node-API Addon（Refcounted External `ArrayBuffer`、`napi_detach_arraybuffer`、`host_ops.notify → uv_async_send`、状态机防重入、`uk_resume()` 异步驱动循环）；`js/core/` 放宽 `KernelMemory` TS 类型并在 `js/node/native.ts` 接入 `NativeKernelBackend`。 | Windows Node.js 24 启动 `createKernel({ native: true, kernel: "vmlinux.elf", ... })`：终端交互、Ctrl-C、`SIGWINCH` 正常；循环 50 次 `boot → stop → destroy → gc` 无崩溃、无 `VirtualAlloc` 内存泄漏；重入测试准确返回 `UK_EXIT_BUSY`。<br>**2026-12-16 实测通过**（`node --expose-gc --test test/native-m2.test.ts` 3/3 PASS，`npx tsc -p .` 零错误）：① MSVC `/W4 /WX` 零告警编出 `hosts/node/build/Release/unkernel_node.node`；② 交互终端、`stty size`（`24 80`→`43 132`）+ `SIGWINCH`、Ctrl-C 中断 `sleep`、干净 `poweroff` 及 `ArrayBuffer` detach 全通过；③ 回调重入返回 `UK_EXIT_BUSY`（4）、`onConsoleWrite` 内延迟销毁安全、`retainRwSlice` 拒绝 Guard/RX/RO 越界并在 `destroy()` 后统一 detach；④ 50 轮 `boot → stop → destroy → gc` 用时 2.46s，`liveVms=0`、`liveBuffers=0`、`privateMiB=49.0`（`delta=0.3 MiB`）。 |
| **M3** *(已验证)*<br>全设备复用（Block/Net/vsock/9P） | 编写 `native/tools/gen_device_abi.mjs` 自动生成 64 个设备导入的 `uk_device_req_t` C/TS 胶水；完成 `kwblk`（含 `reap __va()`）、`kwnet`、`kwvsock`、`kwshm`、`kwusb` 偏移对齐；切回完整 `kw_defconfig`。 | 通过现有 `node js/cli.ts --native` 启动 **Alpine 与 Debian**：① erofs 根盘 + ext4 数据盘读写与 `sync()` 正常；② `NetStack` 与本仓库 `WebTransport` 联网正常；③ `vm.spawn()`/`vm.exec()`（`kwtty` over vsock）与 9P 目录挂载读写正常；④ `kwtest` 非快照项全绿。<br>**2026-12-16 实测通过**（完整 `kw_defconfig` 编出 `native/build/vmlinux.elf`，零未定义符号、`modpost` 零告警；`node --test --test-force-exit test/native-m3.test.ts` 5/5 PASS）：① `node js/cli.ts --native` 启动 Alpine（erofs + ext4 `--data` + `sync()` + 跨重启持久化）与 Debian（`--distro debian` + glibc + `apt`）全通过；② `NetStack` 直连 + `vm.spawn()` PTY + `vm.exec()` + `vm.fetch()` + 9P（`MemoryFs` 与 Windows `nodeFs`）全通过；③ 真实 HTTP/3 `WebTransportNetDevice`（QUIC Datagrams 连接 WSL2 `unkernel-net-server` + TAP 接口）ICMP `ping` 与 TCP HTTP 全通过；④ `abitest` 0 失败、`kwtest --display --shm` 全部非快照项绿灯（仅跳过无 `/proc/kwpark`），Canary 完好。 |
| **M4** *(已验证，首个可发布 UP Native 版)*<br>多实例 + 性能基线 | 跑通现有 `test/api.test.ts` 并发多实例与全量 SDK 核心测试；验证 `dumpbin /dependents libunkernel.dll` 零 WASM/V8/Node/libuv 依赖；完成系统级性能基准采集。 | ① 同进程并发 ≥ 4 个 Native 实例稳定通过；② 长时间运行无句柄/Arena/内存泄漏；③ 产出完整基线报告（启动时间、磁盘/网络吞吐、syscall 延迟、RSS、Node 事件循环延迟、`kwbench` 对比 WASM interp/JIT）。<br>**2026-12-16 实测通过**：① `UNKERNEL_TEST_NATIVE=1 UNKERNEL_TEST_CONCURRENCY=4 node --expose-gc --test test/api.test.ts` **67/67 PASS**（0 失败，25.0s；17 项 WASM/worker/snapshot 专用用例跳过），涵盖 display/evdev/sound/sound-in/camera(I420+NV12+YUYV+H.264)/shm(隔离视图)/vsock/NetStack/9P/kwtty/kwcmd/Alpine/GC；② `test/native-m4.test.ts` 3/3 PASS：`libunkernel.dll` 仅依赖 `bcrypt.dll`/`KERNEL32.dll`/`VCRUNTIME140.dll` 及 4 个 CRT DLL（零 WASM/V8/Node/libuv）；同进程 **6 并发 Native 实例**（2×Alpine+Net+9P、2×FileDisk+sync、2×CPU/vsock）1.66s 全通；长稳压测 12 轮×4 并发 = **48 VM 生命周期**（6.9s）`liveVms=0`、`liveBuffers=0`、`privateMiB=95.3`（`delta=-3.8 MiB`）、Win32 `handles=236`（`delta=0`）；③ 完整系统级性能基线见下节 7.1。 |
| **M5** *(已验证)*<br>*(独立高风险里程碑)*<br>Native SMP 多核 | ① 启用对齐栈底 `current`/`cpu` 定位（`+0x08` 放 `task_struct *self`、`+0x18` 放 `cpu` id、`arch/wasm/include/asm/topology.h` 提供 `MC` 调度域、`user_mode_loop` 跨核迁移重读 `wasm_kw_cpu`、PID 1 initcall 绑核与跨核设备调用经 `kw_host_call` 转发至 CPU 0）；② 全面审计修复 `kwemu`（`build.zig` `-Dkwemu-atomics=true` 关闭 `.single_threaded`、`core.zig` `smp` 开关、`tier.zig` `code_epoch` `.acquire` 与 `irq_pending` 原子加载、`run.zig`、`excl.zig` 128B 对齐 `pair_lock`、`kwemu.zig` 原子 PTE 读取；`llvm-objdump` 实测生成 114 条 `lock`/`xchg` 指令）；③ `libunkernel.dll` 原生 Win32 `CreateThread` 承载从核 + `WaitOnAddress`/`WakeByAddressAll`（`Synchronization.lib`）+ 从核 console/panic 缓冲与停机 `KW_IPI_STOP` 安全回收；④ 新增 `uk_atomic_{load,store}_{u16,u32}` 与 `uk_atomic_and_u32` 修复 `virtio.ts`/`profile.ts`/`kernel.ts` 在 External `ArrayBuffer` 上的共享队列与 IRQ 原子访问；支持 `kernel/build.sh native-smp` 产出 `native/build/vmlinux-smp.elf`。 | `--cpus 2` 与 `--cpus 4` 下稳定通过并发 `fork`、`mprotect` TLB shootdown 压测、并发磁盘/网络/vsock I/O 与多核 `kwtest`，无死锁、无丢中断、无内存破坏。<br>**2026-12-16 实测通过**：① `node --expose-gc --test test/native-m5.test.ts` **9/9 PASS**（38.6s）：`.note.unkernel` 准确拦截 UP 内核 `--cpus > 1`，`--native --cpus 2/4` 干净启动；`kwtest -- smp`（LSE/exclusives/move/signals/IC-IVAU/mprotect TLB shootdown，Arena > 4 GiB）在 2 核与 4 核均 **0 失败**（栈峰值 2960~3080 / 64656 B，Canary 完好）；完整 `kwtest --display --shm` 在 4 核全部非快照项绿灯；2 核与 4 核 Alpine 并发 `fork` 风暴 + ext4 `FileDisk` + `NetStack` HTTP + 9P + `kwtty` PTY 全通（`/proc/kwmove` 迁移 126/298 次，各从核 `/proc/stat` 均活跃）；Virtio/Virtqueue 原子共享队列验证 `virtio0 status=0xf`；6 轮 4 核满载自旋中途强停 `vm.stop()`：`liveVms=0`、`liveBuffers=0`、`privateMiB=96.1`（`delta=-0.6 MiB`）、Win32 `handles=236`（`delta=0`）、`threads=17`（`delta=0`）；4 核 `reboot`（`halt/2`）与 `rdinit=/bin/true` `panic`（`panic/253`）从核回收无泄漏；`cpus=17` 正确截断至 `MAX_CPUS=16`（`stats().cpuLimit` + 16 核实测 `nproc=16`）；4 核 inline 本地 Wisp 连通（`echo.test:80`）。② `UNKERNEL_TEST_NATIVE=1 UNKERNEL_TEST_CPUS=2` 与 `UNKERNEL_TEST_CPUS=4` 跑通全量 `test/api.test.ts` 均 **67/67 PASS**（0 失败，37.6~37.8s）。③ UP 回归全绿：`test/native-m2.test.ts` 3/3、`native-m3.test.ts` 5/5、`native-m4.test.ts` 3/3（`libunkernel.dll` 仍零 WASM/V8/Node/libuv 依赖，仅新增 `api-ms-win-core-synch-l1-2-0.dll`）、UP `test/api.test.ts` **67/67 PASS**、`npx tsc -p .` 零错误。 |

### 7.1 M4 系统级性能基线（2026-12-16）

以下为 Windows x86_64 与 Node.js `v24.19.0` 下的对照结果，仅用于比较同一环境中的执行模式。
测试命令：`node --experimental-wasm-jspi --expose-gc native/tests/bench_m4.ts`（3 轮交替轮转顺序取中位数，`memoryMiB: 256`；RSS/PrivateBytes 通过独立子进程 `GetProcessMemoryInfo` 采集）。

| 指标 | Native (decoded tier) | WASM interp (`--no-jit`) | WASM JIT (默认) | Native vs WASM interp | Native vs WASM JIT |
| --- | ---: | ---: | ---: | ---: | ---: |
| Base 冷启动至 `exec("true")` | **135.5 ms** | 219.9 ms | 157.9 ms | **1.62× 更快** | **1.17× 更快** |
| Alpine 冷启动至 `exec` | **269.4 ms** | 266.7 ms | 286.7 ms | ~1.0× | **1.06× 更快** |
| `kwbench` int loop (~MIPS) | **641 MIPS** | 425 MIPS | 3664 MIPS | **+51%** | 解码解释层 vs JIT |
| `kwbench` mem loop (64 MiB rw) | **478 MB/s** | 328 MB/s | 2349 MB/s | **+46%** | 解码解释层 vs JIT |
| `kwbench` fp loop | **16.5 Miter/s** | 11.5 Miter/s | 58.3 Miter/s | **+43%** | 解码解释层 vs JIT |
| `kwbench` syscall (`getppid`) | **0.04 µs** | 0.06 µs | 0.10 µs | **1.50× 更快** | **2.50× 更快** |
| `kwbench` `clock_gettime(MONOTONIC)` | **147 ns** | 257 ns | 265 ns | **1.75× 更快** | **1.80× 更快** |
| `kwbench` `clock_gettime(REALTIME)` | **153 ns** | 252 ns | 264 ns | **1.65× 更快** | **1.73× 更快** |
| `kwbench` `fork+exit+wait` | **0.08 ms** | 0.07 ms | 0.08 ms | ~1.0× | ~1.0× |
| 磁盘顺序写 (16 MiB `FileDisk` + `sync`) | **459.8 MB/s** | 346.3 MB/s | 403.3 MB/s | **+33%** | **+14%** |
| 磁盘顺序读 (16 MiB, `drop_caches` 后) | **1929.6 MB/s** | 1314.8 MB/s | 1493.3 MB/s | **+47%** | **+29%** |
| 网络吞吐 (`NetStack` direct HTTP 16 MiB) | **188.9 MB/s** | 147.3 MB/s | 127.2 MB/s | **+28%** | **+49%** |
| Node 事件循环延迟 p50 / p99 / max | **20.5 / 22.2 / 22.3 ms** | 20.6 / 22.7 / 23.1 ms | 20.3 / 21.3 / 21.3 ms | 持平（20 ms 调度片） | 持平（20 ms 调度片） |
| 内存占用：1 Alpine (WorkingSet / Private) | **131.6 / 320.0 MiB** | 148.7 / 413.4 MiB | 153.7 / 419.3 MiB | **-12% WS / -23% Priv** | **-14% WS / -24% Priv** |
| 内存占用：4 并发 VM (WorkingSet / Private) | **221.1 / 1089.5 MiB** | 249.5 / 1536.8 MiB | 256.7 / 1544.5 MiB | **-11% WS / -29% Priv** | **-14% WS / -29% Priv** |

---

## 8. 第二阶段规划（Go Native host：`hosts/go/`）

> **边界约束**：保持 `libunkernel` 核心实现与现有 `include/unkernel.h`（Layer 1 C ABI）向后兼容（仅追加向后兼容辅助导出 `uk_resume_out()` 简化无 `cgo` 结构体返回）；64 个设备接口号与公开结构体布局校验统一由 `native/tools/gen_device_abi.mjs` 生成（`device_abi_gen.go`），不手工维护重复协议号。
>
> **核心选型原则**：**全纯 Go 设备生态，彻底规避 C 依赖链（零 `libslirp`、零 GLib、零 `vcpkg`、零 Windows MinGW `cgo`）**；通用网络/传输/9P 协议全部采用成熟纯 Go 组件，并通过独立模块 `transport/framing` 与本仓库 `server/` 共享分片协议。
>
> **工具链与实测基线（2026-12-17 复审实测）**：
> - `hosts/go/go.mod` 直接声明 **`go 1.26.0`**：`os.Root` 的完整 9P 所需方法（`Rename`/`Chmod`/`Chown`/`Chtimes`/`Link`/`Symlink`/`Readlink`）于 Go 1.25 引入，且 `gvisor-tap-vsock v0.9.1`、`hugelgupf/p9 v0.5.1`、`webtransport-go v0.14.0` 最低要求 Go 1.26。
> - **零 `cgo` 启动可行性已实测通过**：使用现有 `libunkernel.dll` + `vmlinux.elf` / `vmlinux-smp.elf` + `base.cpio`（零修改 DLL/内核），在 `Go 1.24.6` 与 `Go 1.27.4`（`CGO_ENABLED=0`）下均实测通过动态加载 DLL、`syscall.NewCallback`、512 MiB 高址 Arena（`> 4 GiB`）零拷贝、Console 读写、单核与 **4 核 SMP 启动**（`/sys/devices/system/cpu/online 0-3`、96 次跨线程 `notify`、运行中主动 GC、栈峰值 `3320/64656 B` Canary OK）及干净 `poweroff`；同时四项核心 Go 依赖均在 Windows 零 `cgo` 编译通过。

### 8.1 核心交付范围、技术选型与审阅修正项

**核心交付能力（G0–G3 全部纳入主线）**：
1. **双模式纯 Go 网络**：**HTTP/3 WebTransport L2 桥（G2a 优先）**（`quic-go/webtransport-go`，经公共 `transport/framing` 包与本仓库 `server/` 互通）**+ 直连 IPv4 NAT（G2b）**（基于 `gvisor/pkg/tcpip` + 修复生命周期回收后的 `gvisor-tap-vsock`，含 host→guest 端口转发与自研 `AllowHostLoopback` 访问策略）。
2. **9P host 文件访问（G3）**：`hugelgupf/p9 v0.5.1`（9P2000.L over `kwvsock:564`）+ 显式 `ExportRouter`（按首次 `Tattach` `aname` 独占绑定 Export）+ Go `os.Root` 目录防逃逸、`:ro` 只读挂载与 Windows 保留名过滤。
3. **友好交互 TTY 与结构化 `Exec`（G1）**：`kwtty` over `kwvsock`（同时承载 `kw9p` 挂载命令）+ `golang.org/x/term`（raw mode、Ctrl-C、分平台窗口尺寸自适应、异常/退出强制 `defer term.Restore`）。
4. **持久化块存储与严格生命周期（G0–G1）**：`kwblk`（`erofs` 根盘 + `ext4` 可写数据盘 + `Sync`）、多核 SMP（`--cpus N` 自动加载 `vmlinux-smp.elf`）、`context.Context` 取消、区分主动停止与 guest 正常关机/重启/panic、同进程多 VM 并发与零泄漏（Arena/Win32 句柄/线程/goroutine）。

| 模块 | 选型方案 | 里程碑 | 关键说明与审阅修正 |
| --- | --- | :---: | --- |
| **Native FFI 绑定** | **Windows**：零 `cgo`，`syscall.NewLazyDLL` + `syscall.NewCallback`<br>**Linux / macOS**：`cgo` 或 `github.com/ebitengine/purego` | **G0** | Windows `syscall.NewCallback` 强制要求单一 `uintptr` 大小返回值（统一包装为 `func(...) uintptr`）；全进程静态注册一次，`user_data` 仅传整数 VM ID，回调入口必须使用 **`defer func() { if r := recover(); r != nil { ... } }()`**（不可裸写 `defer recover()`）记录堆栈、返回错误码并阻断 panic 跨 FFI，且**禁止在回调内同步调用 `Close()`**；对齐实际 [include/unkernel.h](include/unkernel.h) 并加编译期尺寸校验（`uk_config_t=72B`、`uk_host_ops_t=80B`、`uk_device_req_t=88B`、`uk_exit_t=16B`）；同期修复 `native/runtime/vm.c` SMP `sec_halted`/`sec_halt_code` 退出码竞态。 |
| **设备 ABI 代码生成** | 扩展 `native/tools/gen_device_abi.mjs` 生成 `device_abi_gen.go` | **G0** | 生成 64 个设备接口号及 ABI 布局校验；未实现的图形/多媒体/外设统一返回 `-ENODEV`。 |
| **调度与时钟/随机** | 专用 CPU 0 goroutine + `runtime.LockOSThread()` + 缓冲 `chan struct{}`；Clock/Random 传 `NULL` | **G0** | `host_ops.notify()` 非阻塞唤醒 CPU 0；Clock/Random 走 `libunkernel.dll` 内置原生快路径；`libunkernel.dll` 进程级常驻加载不反复卸载（匹配进程级 VEH）。 |
| **Block（持久化磁盘）** | 标准库 `os.File.ReadAt` / `WriteAt` + `Sync()` | **G1** | 原生跨平台定位并发读写与刷盘保序，承载 `erofs` 根盘与 `ext4` 可写数据盘；SDK 区分 `Shutdown(ctx)`（优雅刷盘卸载）与 `Close()`（强停回收）。 |
| **Vsock（`kwvsock`）** | 薄 Go 适配层（参考 `js/core/vsock.ts`，实现 `net.Conn` / `net.Listener`） | **G1** | 44B virtio-vsock 包头 + credit 流控；向上同时支撑 `kwtty`（端口 1022）与 9P（端口 564）。 |
| **TTY & Exec（`kwtty`）** | `kwtty` 协议适配 + `golang.org/x/term`（raw mode / Ctrl-C / 分平台 resize + `defer term.Restore`） | **G1** | Windows 无 `syscall.SIGWINCH`：Windows 侧采用 `term.GetSize()` 定时轮询（100–200 ms，变化时发 `kwtty` RESIZE 帧）或 Win32 控制台事件，Unix 侧用 `signal.Notify(SIGWINCH)`；同时提供结构化 `vm.Exec(ctx, ...)`。 |
| **Network（WebTransport）** | **`github.com/quic-go/webtransport-go`** + 零重依赖公共包 **`transport/framing`** | **G2a（优先）** | `server/go.mod` 当前为 `quic-go v0.43.0` + `webtransport-go v0.8.0`（Draft-02 / `0x2b603742`），与 `v0.14.0`（Draft-16 / `0x2c7cf000`）协议不兼容，且 `quic-go v0.43.0` 受 `GO-2025-4233` / `GO-2026-5676` 影响。G2a 先抽离纯标准库 `transport/framing`（不依赖 `quic-go`/gVisor）并完成兼容互通验证，**在发布前（紧随 G2a 验证后，不必等到 G4）** 协同升级 `server/` 与 `hosts/go/` 依赖并通过 `govulncheck` 及浏览器/Node 回归。`InitCaps()` 返回 `0`。 |
| **Network（直连 NAT）** | **`gvisor.dev/gvisor/pkg/tcpip` + `containers/gvisor-tap-vsock` 生命周期修复层** | **G2b** | 上游 `gvisor-tap-vsock v0.9.1` `Close()` 仅关 `portsForwarder`，实测存在 DNS/DHCP/TCP dispatcher goroutine 泄漏，且默认仅注册 IPv4/ARP/TCP/UDP/ICMPv4、无 `AllowHostLoopback` 字段。G2b 维护生命周期修复层完整关闭并等待 DNS/DHCP/TCP/UDP/Stack，通过预热+20 轮压测+`goleak` 验证零泄漏；**自研 `AllowHostLoopback`（默认关闭）**；首版支持 IPv4 NAT + ARP/DHCP/DNS + TCP/UDP + host→guest 端口转发，IPv6 NAT 独立验证后再启用；`InitCaps()` 返回 `KWNET_INIT_CAPS | 1500`。 |
| **9P 文件系统（`fs9p`）** | **`github.com/hugelgupf/p9 v0.5.1`** + 显式 **`ExportRouter`** + Go 1.26 **`os.Root`** | **G3** | **P1-2 修正**：`hugelgupf/p9` 原生 `Attacher.Attach()` 不接收 `aname`（上游在 attach 后将 `aname` 当路径 walk），须显式在 `kwvsock:564` 连接层实现 `ExportRouter`，按首次 `Tattach.aname` 独占绑定对应 `os.Root`（拒绝同 Export 二次连接 `EBUSY`，对齐 `js/core/9p.ts:592`），支持 `:ro` 与 Windows 保留名过滤。 |
| **跨平台与周边增强** | Linux/macOS `libunkernel` 汇编 + `lib_unix.go`、镜像下载缓存与 `.kwsparse` 解包 | **G4（扩展）** | Linux/macOS 已支持原生构建，镜像管理可单独扩展。 |

**明确非目标（长期不做，控边界）**：
- 图形与外设虚拟设备：`kwfb`、`kwinput`、`kwsnd`、`kwcam`、`kwusb`、`kwbt`、`kwshm`、WebGL/Vulkan/VA-API（统一返回 `-ENODEV`）。
- 重型上层扩展：VM 快照/恢复、CoW 9P 工作区、TLS MITM 审计、VMI 进程监控、MCP Server、OCI 镜像转换。

### 8.2 Go 接入 `libunkernel.dll` 关键底层规范

1. **OS 线程锁定、短路径回调与 panic 防护规范**：
   - CPU 0 goroutine 全程调用 `runtime.LockOSThread()`，运行于固定 OS 线程的 `g0` 栈（Central Stack）；回调经 `cgocallback` 切回 Go 栈执行。
   - Windows `syscall.NewCallback` 统一包装为 `func(...) uintptr` 返回单 `uintptr`；全进程仅注册一套静态回调函数指针，通过 `user_data` 传递整数 VM ID 查表定位实例，绝不向 DLL 传入裸 Go 指针。
   - **panic 防护**：按 Go 规范必须使用 **`defer func() { if r := recover(); r != nil { ... } }()`**（裸 `defer recover()` 无法捕获 panic！），记录原始异常与完整调用栈、返回错误码（如 `-EIO`），对致命异常调用非阻塞 `uk_request_stop()`；**严禁在回调内重入 `uk_resume()` 或同步调用 `Close()`**（防止 CPU 0 等待回调与回调等待 CPU 0 互锁）。
   - **回调短路径与按设备缓冲生命周期规则**：同步回调不得执行慢 I/O 或长阻塞。异步投递必须立即拷贝 `uk_device_req_t` 元数据，严禁跨回调返回持有临时 `uk_device_req_t *` 指针，同时严格区分各设备数据缓冲的有效期：
     - **Block (`kwblk`)**：请求 `reap()` 完成前内核保持数据页固定，异步 I/O 可直接零拷贝读写 Arena；Info 同步、Submit 异步、Reap 同步读完成队列；
     - **Network TX (`kwnet`) / Vsock TX (`kwvsock`) / Console Write**：回调返回后内核立即释放或复用 skb/缓冲区，**必须在回调内同步拷贝帧/包数据后再入有界队列**；
     - **Network RX / Vsock RX / Console Read**：非阻塞，回调内直接写入 guest 提供的接收缓冲区，数据就绪后经 `uk_raise_irq_mask()` 唤醒内核。
2. **ABI 精确对齐、`uk_resume_out()` 与 SMP 退出码竞态修复**：
   - Go 侧结构体字段严格对齐实际 [include/unkernel.h](include/unkernel.h)（含 `uk_config_t` 末尾 `boot_spec`/`boot_spec_len` 共 88 B），内建编译期 `unsafe.Sizeof`/`unsafe.Offsetof` 断言测试（`uk_config_t=72`, `uk_host_ops_t=80`, `uk_device_req_t=88`, `uk_exit_t=16`）。
   - 在 `include/unkernel.h` 末尾向后兼容追加 `UK_API void uk_resume_out(uk_vm_t *vm, uk_exit_t *out);`，消除零 `cgo` FFI 的 16B sret 隐式约定差异。
   - **G0 顺带修复 M5 SMP 退出码竞态**：将 [native/runtime/vm.c:298-302](native/runtime/vm.c#L298-L302) 与 [vm.c:712-725](native/runtime/vm.c#L712-L725) 中分离的 `sec_halted` / `sec_halt_code` 合并为单个 64 位原子状态 `sec_halt_state`（`0` = 未退出，`(1LL << 32) | (uint32_t)code` 一次 CAS 原子发布，支持任意 `int32_t` 退出码且零 C ABI 变更）；**且 CPU 0 在观察到 `stop_requested != 0` 后必须再次重读 `sec_halt_state`**（或统一在从核退出并 flush 日志后判定），确立“guest 真实 `halt`/`reboot`/`panic` 优先级高于 `Close()`/`stop_requested`”，彻底消除从核 panic 被误报为 `exit_code=0` 的双重竞态窗口。
3. **三段式 SDK 生命周期与严格幂等 `Close()`**：
   - SDK 明确区分三个方法：`Shutdown(ctx)`（通过 `kwtty` 触发 guest `poweroff`，直接复用 [guest/base/rootfs/usr/lib/kw/shutdown](guest/base/rootfs/usr/lib/kw/shutdown) 完成进程终止、`data-stop`、`/data` 清理与 `sync`；忽略关机途中 `kwtty` 预期断连，以 VM 最终退出事件为准）、`Close()`（幂等强制停止并回收 host 资源）、`Wait()`（返回 `ExitResult`，区分调用方主动停止与 guest 正常 `poweroff`/`reboot`/`panic`）。
   - `uk_arena_retain()` + `unsafe.Slice((*byte)(base), size)` 提供零拷贝访问；`libunkernel.dll` 保持进程级常驻加载不卸载。`Close()` 必须严格幂等并按以下顺序执行：
     ```text
     Close() (幂等，严禁在同步回调内直接调用)
       -> 拒绝新 Exec / I/O / Mount 请求，并标记 callerStopped
       -> cancel context
       -> uk_request_stop(vm)
       -> 等待 CPU 0 退出 uk_resume 循环
       -> 停止并等待全部设备 goroutine 退出（此后禁止任何 uk_raise_irq_mask 调用）
       -> uk_destroy(vm)（此时 VM 已稳态退出，同步完成从核回收，且回调期间 VM ID 始终有效）
       -> 注销整数 VM ID
       -> uk_arena_release(arenaBase)
     ```
4. **Windows VEH 共存**：
   - 已在 Go 1.24.6 / 1.27.4 零 `cgo` 实测正常启动与主动 GC；G0 补充并发与异常场景回归确认与 Go 运行时 VEH 无冲突。

### 8.3 目标目录结构与分阶段实施里程碑（G0 → G4）

```text
unkernel/
├── include/                    # [微改 G0] unkernel.h 追加向后兼容 uk_resume_out()
├── native/                     # [微改 G0] 导出 uk_resume_out + gen_device_abi.mjs 生成 Go 绑定
├── transport/                  # [新 G2a] 零重依赖公共纯 Go 传输协议模块（hosts/go 与 server 单向依赖它）
│   ├── go.mod                  # module unkernel-transport（仅标准库，不依赖 quic-go/gVisor）
│   └── framing/                # 从 server/chunk.go 抽离的 [0x00]/[0x01] 分片、重组、限额超时与测试向量
├── server/                     # [微改 G2a] 导入 transport/framing，消除双端分片协议漂移
└── hosts/go/
    ├── go.mod                  # module unkernel-host (go 1.26.0, GOTOOLCHAIN=auto)
    ├── unkernel.go             # 对外公开 Go SDK (VM / Exec / Interactive / Mount / Shutdown / Close / Wait)
    ├── config.go               # VM / Network / Mount / PortForward 配置与策略定义
    ├── cmd/unkernel/main.go    # 独立 Native CLI（交互 TTY / exec / 网络 / 9P / 端口转发）
    └── internal/
        ├── abi/
        │   ├── lib_windows.go  # 零 cgo: syscall.NewLazyDLL + 进程级静态 NewCallback + VM ID 表
        │   ├── lib_unix.go     # [G4] Linux/macOS (cgo)
        │   └── device_abi_gen.go # [自动生成] 64 设备号 + ABI 布局编译期校验
        ├── runtime/vm.go       # CPU 0 LockOSThread 循环、幂等 Close 状态机、Arena 生命周期、SMP
        ├── disk/file.go        # os.File ReadAt/WriteAt/Sync 块设备 (erofs + ext4)
        ├── vsock/vsock.go      # kwvsock 44B 包传输、连接状态机、credit 流控 (net.Conn)
        ├── kwtty/
        │   ├── kwtty.go        # kwtty over vsock (Exec / PTY 流)
        │   ├── term_windows.go # golang.org/x/term raw mode / 100-200ms GetSize resize / defer Restore
        │   └── term_unix.go    # [G4] golang.org/x/term raw mode / signal.Notify(SIGWINCH) / defer Restore
        ├── netdev/
        │   ├── netdev.go       # NetDevice 接口 (L2 帧 + kwnet InitCaps)
        │   ├── webtransport/   # [G2a] quic-go/webtransport-go + transport/framing 对接 server/
        │   └── nat/            # [G2b] gVisor netstack / gvproxy 生命周期修复版 + 端口转发 + 访问策略
        └── fs9p/
            ├── router.go       # [G3] kwvsock:564 ExportRouter (aname 独占绑定 + EBUSY)
            └── rootfs.go       # [G3] hugelgupf/p9 + Go 1.26 os.Root 沙箱 + :ro + Windows 保留名过滤
```

| 里程碑 | 核心目标 | 强制验收标准 |
| :-: | --- | --- |
| **G0**<br>零 `cgo` FFI、SMP 竞态修复与生命周期 | ① `unkernel.h` 追加 `uk_resume_out()`，修复 `native/runtime/vm.c` SMP `sec_halt_state` 单次原子 CAS 退出码竞态并重编 `libunkernel.dll`，扩展 `gen_device_abi.mjs` 生成 `device_abi_gen.go` 与结构体布局校验；② `hosts/go/go.mod` 指定 `go 1.26.0`，实现进程级静态 `syscall.NewCallback` + 整数 VM ID + `defer func(){ recover() }()` + 严格幂等 `Close()` + `Wait()`；③ 启动 `base.cpio` + Console（UP & 4 核 SMP）。 | `CGO_ENABLED=0 go test ./...` 全绿：① ABI 尺寸/偏移校验、回调 panic 捕获不跨 FFI、重入拦截、主动停止 vs `poweroff`/`reboot`/`panic` 退出码区分；② 运行中高频 `runtime.GC()` 压测 + 同进程 ≥ 4 VM 并发；③ 预热 2 轮后循环 20 轮 `boot → stop/poweroff → Close`，经 `goleak` + Win32 句柄/线程/内存检查零泄漏（异常时打印 goroutine profile）。 |
| **G1**<br>磁盘 + Vsock + 友好交互 TTY & `Exec` | 实现 `disk/file.go`（erofs + ext4 + Flush 保序）、`vsock/vsock.go`、`kwtty/`（结构化 `vm.Exec(ctx)` + `golang.org/x/term` 交互式 PTY、raw mode、Ctrl-C、Windows `GetSize()` 定时轮询 resize 与 `defer term.Restore`）、SDK `Shutdown(ctx)` 优雅关机及独立 `cmd/unkernel` CLI。 | 独立 Go CLI 启动 Alpine/Debian：① 交互 Shell 支持颜色/编辑/Ctrl-C/`stty size` 自适应，`ctx` 取消或异常退出后 Windows 终端必定恢复；② `Shutdown(ctx)` 优雅关机与 ext4 持久盘 Flush 顺序/跨重启持久化验证通过；③ 4 核 SMP 并发 `Exec` + 磁盘 I/O 稳定无泄漏。 |
| **G2a**<br>WebTransport L2 桥与依赖安全升级 | ① 抽离 `server/chunk.go` 为零重依赖公共模块 `transport/framing`（含协议测试向量）；② 在 `hosts/go/` 实现 `NetDevice` 与 `netdev/webtransport/`，先固定 `webtransport-go v0.8.0`/`quic-go v0.43.0` 基线完成与 `server/` 互通；③ 互通通过后（发布前，不推迟至 G4）协同升级 `server/` 与 `hosts/go/` 至无已知高危漏洞版本并跑 `govulncheck` + 浏览器/Node 兼容回归。 | Go CLI 连接 WSL2 `unkernel-net-server` + TAP：① 大包分片重组、ICMP `ping` 与 TCP HTTP/IPv6 帧转发全通；② 服务端断线/重连/VM `Close()` 后经 `goleak` 检查无 goroutine 泄漏；③ 升级后 `govulncheck` 无 `GO-2025-4233`/`GO-2026-5676` 且 `server/` 既有测试与浏览器/Node 零回退。 |
| **G2b**<br>直连纯 Go NAT + 端口转发 + 访问策略 | 实现 `netdev/nat/`（基于 `gvisor/pkg/tcpip` + 修复 `gvisor-tap-vsock` 生命周期回收，完整关闭并等待 DNS/DHCP/TCP/UDP/Stack），支持 IPv4 NAT、ARP/DHCP/DNS、host→guest 端口转发及自研 `AllowHostLoopback` 策略。 | ① guest 可 `apk`/`curl` 访问外网、host 经端口转发访问 guest HTTP 服务；② 默认拦截 guest 访问 host loopback，显式开启后放行；③ **硬门禁**：预热 2 轮建立稳定基线后，循环 20 轮创建→联网→`Close()` + 等待退出 + GC，经 `goleak` + 句柄/内存检查零泄漏（异常时自动输出 goroutine profile）。 |
| **G3**<br>9P host 文件访问（`os.Root` 沙箱） | 实现 `fs9p/`：`hugelgupf/p9 v0.5.1` + `kwvsock:564` `ExportRouter`（按首次 `Tattach.aname` 独占绑定 Export，拒绝同 Export 二次连接 `EBUSY`）+ Go 1.26 `os.Root`（含 `Rename`/`Chmod`/`Symlink`/`Readlink` 等完整能力）+ `:ro` 与 Windows 保留名过滤；经 `kwtty` 执行 `kw9p`。 | ① 多挂载点并发挂载进 Alpine/Debian，读写/创建/重命名/删除与 host 实时同步；② `:ro` 拒绝写入（`EROFS`），重复 attach 同一 Export 返回 `EBUSY`；③ `../`、符号链接越界、Windows 保留名均被拦截；④ 4 核并发读写与反复挂载/卸载经 `goleak` 验证零泄漏。 |
| **G4**<br>跨平台与周边完善 | Linux/macOS 的汇编、动态库加载与终端支持已实现。镜像管理可独立扩展。 | 在 Linux/macOS 原生运行 G0–G3 验收套件，构建各平台 CLI。 |

---

## 9. iOS AArch64 适配方案

**目标**是在应用内运行 Native Linux 和 kwemu，首版必须提供**可交互终端和 guest 联网**。保留连续的 guest 物理地址空间（Arena），允许同一份签名镜像在创建 VM 时选择 RAM 大小，并将 Linux 不再使用的完整 host 页归还给 iOS。内核补丁与签名打包已接入，运行库和应用接入见下文。

**应用标识与真机迭代。** 原型验证、日常开发和正式应用统一使用 Bundle ID `io.vproxy.unkernel`，显示名称为 `unkernel`。真机始终覆盖安装，测试结束后保留应用，不另建测试 ID、不卸载。首次联网由用户授权，后续自动化不依赖用户在场。测试数据盘与用户数据盘分开存放。

### 9.1 构建与加载签名内核

1. **构建时转换格式。** 复用 AArch64 Native 内核构建，检查 ELF 架构、`.note.unkernel`、入口、加载段和重定位表。按 ELF 虚拟偏移布置 Mach-O，低地址预留镜像头和加载命令，代码放在只读可执行的 `__TEXT`，只读数据和可写数据放在不可执行的 `__DATA`，再用零填充区延伸至容量上限。`__LINKEDIT` 位于 Arena 之外。将生成的 Framework 嵌入应用并签名。
2. **应用启动后先加载内核，再初始化 Go。** 应用包内的 `Kernel.framework` 和 `UKHost.framework` 均签名嵌入，均不作为启动依赖。应用串行调用 `dlopen`，先为内核取得完整的连续地址区间，成功后再加载 host。通过 `_dyld_get_image_name` 匹配内核完整路径，用 `_dyld_get_image_header` 取得 Mach-O 头，遍历 `LC_SEGMENT_64` 校验各段的偏移、范围和权限。以映射后的镜像头作为 `arena_base`，用构建时记录的入口偏移定位内核。
3. **避免依赖内核导出符号。** 上限恰为 4 GiB 时，`__LINKEDIT` 从偏移 `0x100000000` 开始。原型观察到使用 32 位镜像相对偏移的 dyld 导出查找路径会截断该偏移。使用镜像头和经校验的段布局即可定位内核，无需 `dlsym` 或链接到内核数据符号。
4. **仅重定位数据。** 原型仅接受目标位于已装载数据区的 `R_AARCH64_RELATIVE`。校验后写入重定位结果，再用 `mprotect` 恢复只读区权限。运行时只执行随应用签名的内核代码，无需修改代码页或申请可写可执行映射。两种加载路径复用 [ELF 加载器](native/memory/elf_loader.c) 的启动参数、initramfs 和启动栈布局逻辑。

### 9.2 连续内存与实例生命周期

**构建时决定容量上限，创建 VM 时决定有效大小。** 同一种内核配置只需一份 Framework。沿用 [`uk_config_t.memory_bytes`](include/unkernel.h)，要求容量和有效大小按 host 页对齐，且有效范围能容纳镜像、启动数据和 guest 所需内存。

```text
GPA 0                 镜像末尾                 memory_bytes       capacity ≤ 4 GiB
  | 头、代码、数据、BSS | 启动数据及 Linux 可用 RAM |   PROT_NONE    | __LINKEDIT
  ^ arena_base                              ^ 交给 Linux 的上界
```

- 将有效大小写入 `uk_boot_info.ram_size`，用 `mprotect` 将有效范围与容量上限之间的尾部设为 `PROT_NONE`。地址转换仍为 `host_va = arena_base + gpa`。范围检查使用 64 位长度，先检查起点，再检查 `len <= limit - gpa`，允许右开区间上界等于 4 GiB。
- 零填充区预留连续虚拟地址，实际写入会增加物理内存占用。禁用尾部不参与分配。运行时选定大小不涉及在线扩缩容，也不保证应用能实际写满容量上限。
- dyld 给出的基址可能只按 host 页对齐。保留 64 KiB 任务栈，统一按 `base + ((sp - base) & ~(THREAD_SIZE - 1))` 定位栈底。启动校验、`current`、CPU 编号和 AArch64 切栈汇编必须使用相同规则。通过[内部 Runtime ABI](include/uk_runtime_abi.h) 明确标识该能力，旧镜像仍须满足原有基址对齐约束。
- 同一进程内重复加载同一 Framework 可能复用已有映射及其可写数据。首版按每份映射同时运行一个 VM 设计。Arena 借用 dyld 映射，禁止沿用桌面端整段释放逻辑。重启前先停止所有 vCPU 和设备访问，等待 host 视图释放，再恢复初始数据、清空可复用 RAM 并重新定位。重复调用 `dlopen` 不能用作多实例隔离。

### 9.3 通过 Free Page Reporting 归还空闲页

Linux 将页面放回伙伴分配器后，host 仍可能保留其物理内存。采用 **Linux 隔离并报告空闲块，host 同步原址重映射** 的方式，保持 GPA 和 host 虚拟地址不变。

**在途文件读写。** guest 内核保留对应的内核缓冲区，避免在 I/O 期间将页面归还分配器。Runtime 另为每个已接受的读写块保留 Arena 引用，确保 VM 销毁后映射仍有效。iOS 上旧映射仍被占用时创建返回 `kernel mapping busy`。应用可在最后一个引用释放后重试。若底层 I/O 持续阻塞，映射回收和重建时间没有固定上限。

**启动配置。** 构建内核时通过 `CONFIG_PAGE_REPORTING` 编入空闲页报告支持。创建 VM 时，host 通过 [`uk_boot_info`](include/uk_runtime_abi.h) 中的 `UK_BOOT_FLAG_PAGE_REPORTING` 配置位决定是否启用回收。iOS 默认开启，Windows、Linux 和 macOS 默认关闭。加载时通过 `UK_RUNTIME_ABI_VERSION` 校验接口兼容性，内核无需发送 yield 请求探测 host。

1. **内核报告。** 仅当内核已编入报告支持且 host 设置了启动配置位时，内核才调用 `page_reporting_register()`。guest 页为 4 KiB、host 页为 16 KiB 时，最小报告阶数取 `order = 2`。按实际页大小验证这一条件，只接受覆盖完整 host 页的空闲块。
2. **跨层传递。** Linux 在回调期间隔离这些空闲块。将散列表转为有数量上限的 `(gpa, length)` 数组，通过内部 yield 请求传递数组 GPA 和条目数。[Runtime](native/runtime/vm.c) 的主、从 vCPU 路径使用同一处理函数。
3. **验证所有权和边界。** host 先校验并复制描述数组，再校验整批范围。拒绝零长度、越界、未对齐或与内核镜像、描述数组、受保护区重叠的请求。异步 I/O、共享视图和设备仍在访问的页必须保持占用，直至引用释放。仅凭 GPA 合法无法判断页面能否丢弃。
4. **原址回收。** 对验证通过且由 VM 独占的空闲块，用 `mmap` 配合 `MAP_FIXED | MAP_PRIVATE | MAP_ANON` 原址替换为可读写、不可执行的匿名映射。后续访问由 host 按需提供零页。检查返回地址并向内核返回处理结果。**所有丢弃操作必须在回调返回前完成**，否则 Linux 可能已把页面重新分配给其他任务。

**碎片边界。** 同一个 16 KiB host 页内只要还有一个 4 KiB 活页，剩余 12 KiB 就不能单独归还。禁止向外取整覆盖活页。报告还受内核延迟调度、空闲水位和扫描预算影响。若碎片成为主要开销，再评估集中分配或迁移可移动页。

### 9.4 验证结果与接入条件

2026-12-18，在 iPhone SE 第三代（iOS 27.0.1，host 页 16 KiB）上复测开发签名原型，未附加调试器。双核内存对照实验使用同一份容量上限为 4 GiB 的 Framework，分别以 256 MiB 和 512 MiB 有效 RAM 启动。应用通过 `dlopen` 主动加载，连续启动 7 次，每次完成 3 轮分配、释放和重用，共 21 轮。7 次均通过数据校验，栈 Canary 完好，正常关机。

| 验证项 | 方法与结果 |
| --- | --- |
| host 实际回收 | 每轮写满 128 MiB 伪随机数据。512 MiB 原址重映射组首轮全部解除映射后，应用的 `phys_footprint` 在 3 秒内从 184.0 降至 54.1 MiB，驻留内存从 212.1 降至 82.3 MiB，压缩内存未增加。`mincore` 显示处理后的范围内无驻留页。3 秒仅为采样窗口。 |
| 机制对照 | 同一负载下，关闭报告、只统计报告、使用 `MADV_FREE` 三组在首轮全部释放 3 秒后仍分别占用 183.2、185.5、184.1 MiB。`vm_copy` 组降至 56.3 MiB，但部分处理范围仍有驻留页。首选原址重映射。 |
| 碎片与数据完整性 | 512 MiB 原址重映射组同样保留 32 MiB，按每四页保留一页和保留连续区间两种方式分配。`/proc/self/pagemap` 显示保留页分别分布在 8192 和 2049 个 host 页上，3 秒后应用分别占用 184.0 和 99.1 MiB。两组均通过保留内容和重新分配后清零检查。 |

**真机扩展验证**

- **同进程冷重启与容量边界。** UP 和双核各自加载一次对应的 Framework，在同一进程内依次以 512 → 256 → 512 → 4096 → 256 MiB 启动，各正常关机 5 次。每次重置均确认 Arena 引用已释放、尾字节哨兵已清零。4 GiB 有效 RAM 下两种内核均通过 `abitest`，偏移 `0xffffffff` 可写，`0x100000000` 处的 `__LINKEDIT` 只读。缩回 256 MiB 后原尾页恢复为 `PROT_NONE`。未验证实际写满 4 GiB 的工作负载。
- **栈对齐。** 双核原型的 Arena 基址除以 64 KiB 的余数分别为 0、16、32、48 KiB 时，采用第 9.2 节的相对寻址均通过 `kwtest -- smp`，栈 Canary 完好。
- **部分回收失败。** UP 和双核各在首批 32 段中处理完第 1 段后模拟一次 `-EIO`。Linux 后续继续报告空闲页，数据校验和关机正常。该测试未模拟 `mmap` 失败后原映射损坏的情形。

**发现的问题与接入要求**

| 来源 | 问题与处理要求 |
| --- | --- |
| 真机启动 | 将 Framework 声明为启动依赖时，dyld 曾在进入应用前映射失败（`errno=13`），启动器仍可能返回 0。回归测试须同时检查应用启动标记、Linux 测试结果和 `halt=0`。 |
| 真机低地址保护 | 主动加载后实测 GPA 0 为可读可执行的 Mach-O 头，Linux 的 Normal 区从 `0x10000` 开始。host 处理 guest GPA 时须显式拒绝对低 64 KiB 保留区的读写请求，不能依赖[桌面端的不可访问保护](native/memory/arena.c)。 |
| 加载器与生命周期代码审阅 | 原型仅按路径子串和部分段属性识别镜像。正式加载器须核对完整路径、镜像标识及构建记录中的段、入口和重定位范围。修改映射前须取得独占权。[`uk_destroy()`](native/runtime/vm.c) 在回调中可能延迟销毁，必须等所有 vCPU、设备访问和 host 视图退出后才能重置或复用映射。 |
| macOS arm64 兼容性复测 | 实验 UP 内核向现有 [Runtime](native/runtime/vm.c) 发送探测请求 `0x465052` 时，主 vCPU 返回 `UK_EXIT_ERROR`（`-ENOSYS`，-38），启动中止。按第 9.3 节使用启动配置和 ABI 版本校验，关闭回收时不发送报告请求。 |
| macOS arm64 合成回收请求 | [`uk_arena_retain_rw_slice()`](native/runtime/vm.c) 只增加 Arena 引用计数。持有切片时向原型提交覆盖同一 16 KiB 页的合成请求，引用计数保持为 2，首字节仍从 `0xa5` 变为 0。该请求由测试程序构造，未经过 Linux 空闲页报告路径。异步 I/O 和共享视图须在访问期间持有 guest 页，无法保证时应复制数据。仅跳过 host 重映射也无法阻止 Linux 重用已释放的页。 |

**Go host 真机复测（2026-12-18）。** 在同一台 iPhone SE 上，将 [Go host](hosts/go/) 编为 iOS arm64 静态库，改用静态绑定的 C Runtime，主动加载签名内核。双核、512 MiB 有效 RAM、开启空闲页回收，启动 Alpine 3.24.4，挂载独立的 ext4 测试数据盘。以下结果来自实验应用。

| 验证项 | 结果与限制 |
| --- | --- |
| 连续地址空间 | Go 静态链接进应用时，4 GiB 上限组加载成功 4/7，1 GiB 组 7/7。增加地址布局探针后，4 GiB 组再次失败 3/12。三次失败时，单独申请同样大小的匿名映射也返回 `KERN_NO_SPACE`（3）。 |
| 终端 | 1 GiB 组 7 次均通过 `OpenPTY` 打开 Alpine shell，确认 `/dev/pts/*`、`TERM=xterm-256color`、中文读写、`stty size` 从 24×80 变为 43×132。发送 Ctrl-C 中断 `sleep 30`，shell 返回 130 并继续响应。输入由测试程序发送，尚未验证屏幕渲染和软键盘操作。 |
| NAT 与访问策略 | guest 通过 DHCP 获得 `10.0.2.15/24`，网关为 `10.0.2.2`，DNS 为 `10.0.2.3`。默认拒绝 host 回环访问。测试时显式放行后，通过 host 别名访问 HTTP 服务，UDP 回显内容一致。 |
| 公网与软件源 | 1 GiB 组的 3 次公网测试均解析成功，只有 1 次在 14 秒内从 PTY 收到 HTTPS 成功标记。另做两次 host 与 guest 对照，均成功下载 `example.com` 和 Alpine 镜像站页面。补测中通过 PTY 下载并检查 HTTPS 响应内容，通过 `Exec` 运行 `apk update` 成功，随后原 PTY 仍可交互并正常关机。此前超时原因待定位。 |

**4 GiB 加载失败定位（2026-12-18）。** Go 1.26.0 的 arm64 `c-archive` 由全局构造器启动运行时，静态链接进主程序时，即使推迟调用 Go 接口，Go 也可能在内核加载前随机选址建堆。该机实测高地址区为 `[0x7000000000, 0x7180000000)`，共 6 GiB。一次失败中，Go 堆对象位于 `0x70ca684000`，所在 4 MiB 映射将该区分成 3236 和 2904 MiB 两段。dyld 需要连续的 4 GiB 加 48 KiB（含 `__LINKEDIT`），两段均不足。此时尚未配置 guest RAM，调低 `memory_bytes` 无效。此故障与启动依赖方式下的 `errno=13` 分开跟踪。

**加载顺序对照。** 将 Go 静态库和 C Runtime 链入独立的签名 `UKHost.framework`，保留 Go 默认堆地址随机化。同一次安装交替冷启动，只切换两个框架的加载顺序。先初始化 Go 时成功 28/30，两次失败均在阻塞区间内定位到 Go 堆对象。先加载内核时成功 30/30，均完成 Go 初始化。另在主程序静态链接组关闭 Go 堆基址随机化，加载成功 20/20，仅用于验证成因。正式方案采用内核优先，其他机型及系统版本仍需复测。

**内核优先的完整启动复测（2026-12-18）。** `io.vproxy.unkernel` 使用 4 GiB 容量上限、512 MiB 有效 RAM 和双核。初次请求公网时 host 返回离线（`-1009`），guest 解析失败。随后同一次安装连续 8 次冷启动均通过 Alpine、自动化 PTY、测试盘读写和关机检查，栈 Canary 完好，空闲页回收无错误。4 次检查默认回环拦截，3 次放行受控 TCP/UDP，另 1 次通过公网 DNS、PTY 内 HTTPS 下载和内容校验、`apk update` 及原会话继续输入检查。该组未测试写满 4 GiB。

**正式接入验证。** [回归脚本](hosts/ios/regression.sh) 覆盖真机并发 I/O 与共享视图、同一镜像的并发创建和销毁、映射失败处理及应用前后台切换。默认跳过 I5，显式设置 `IOS_I5=1` 可加跑 30 分钟混合负载和 20 轮启停，记录映射数量、回收延迟和吞吐变化。Windows 的桌面回归由 [desktop.sh](hosts/ios/desktop.sh) 在对应主机上运行。

### 9.5 iOS 正式接入里程碑（I0 → I5）

首版按每份签名内核映射同时运行一个 VM 设计。以下阶段按顺序验收。第 9.4 节的原型数据用于对照，验收使用仓库中的正式构建、内核补丁和 Runtime。真机验收统一使用开发签名，每次测试记录机型、系统版本、镜像哈希及 VM 配置。正常关机用例须同时取得应用启动标记、预期的 Linux 测试结果、完好的栈 Canary 和 `halt=0`，任一缺失即判失败。

#### I0 · 内核构建、启动配置与签名打包

将相对栈寻址和空闲页报告纳入内核补丁，更新[内部 Runtime ABI](include/uk_runtime_abi.h) 的版本、镜像标志和启动配置位。接入 AArch64 ELF 到 Mach-O Framework 的转换与校验。

**验收标准**

- 从干净构建目录生成 UP、SMP 两种内核、测试 initramfs 和对应的签名 Framework，无需复制独立实验产物。应用和内嵌 Framework 均通过签名校验，应用的启动依赖中不含内核 Framework。
- 签名后复核段偏移、权限、入口和重定位表。4 GiB 镜像的 `__LINKEDIT` 起点为 `0x100000000`，代码段重定位为 0。错误架构、损坏的 note、越界段和指向代码页的重定位均被拒绝。
- ABI 不匹配时在进入内核前报错。桌面平台默认关闭回收，使用配套 ELF 通过 `node native/build.mjs test-c`，探测和报告请求数均为 0。

#### I1 · 主动加载与单核启动

接入包内 Framework 加载器和借用 dyld 映射的 Arena，复用现有启动参数、initramfs 和启动栈布局。先关闭回收，单独验证加载路径。

**验收标准**

- 同一次安装后，开发签名真机无调试器连续冷启动应用 7 次，交替使用 256 和 512 MiB。两种内存配置均覆盖 `abitest` 和 shell 启动用例，要求 `abitest` 为 0 失败，`uname -m` 输出 `aarch64`，管道和子进程结果正确。
- 完整路径、镜像标识或段布局不符时，在写入重定位前拒绝加载。实测代码区 RX、重定位后的只读区 R、可写区 RW、禁用尾部 `PROT_NONE`，全程无可写可执行映射。
- 拒绝未对齐、容量不足和超过上限的 RAM 配置。host 拒绝低 64 KiB 保留区读写、跨越有效上界和长度溢出的请求，恰好结束于上界的合法 RW 切片可用。

#### I2 · SMP、镜像独占与冷重启

统一按 Arena 相对地址定位任务栈，接入从核唤醒与停机。将镜像独占期延长至所有 vCPU、回调和外部引用释放完毕。

**验收标准**

- 在真机上运行双核 VM，覆盖 Arena 基址对 64 KiB 取模为 0、16、32、48 KiB 的四种情况，逐次记录实际基址，`kwtest -- smp` 均为 0 失败。缺少相对寻址标志的镜像在基址不满足原对齐约束时拒绝启动。
- UP 和双核各在同一进程内加载一次，按 512 → 256 → 512 → 4096 → 256 MiB 完成 5 次启动和关机。每次重置后旧数据哨兵清零，4 GiB 时末字节可写且 `__LINKEDIT` 只读，缩回后原尾页不可访问。
- 两个有效的创建请求同时竞争同一空闲映射时，恰好一个成功，另一个返回占用错误。覆盖回调内销毁、持有切片时销毁和启动中途失败。旧引用存续期间不能重置，最后一个引用释放后可再次启动，无残留 vCPU 或重复释放。

#### I3 · 空闲页回收与页面所有权

主、从 vCPU 共用同步回收处理函数，落实第 9.3 节的启动配置、整批校验和页面保护。通过以下检查后在 iOS 默认开启回收。

**验收标准**

- 未编入报告支持或启动配置关闭时，不注册报告器、不发送回收请求。开启时只处理完整 host 页，回调返回后无待执行的重映射。批次中混入零长度、未对齐、越界或覆盖镜像、描述数组、仍被引用页面的范围时，整批拒绝，首段内容保持不变。
- UP 和双核均注入首段处理后返回 `-EIO` 的故障，后续报告、保留页校验、重新分配清零和关机均通过。另测原址映射失败，无法确认原范围仍可读写时须停止 VM 并报告错误。
- 真机按第 9.4 节复测关闭、只统计、原址重映射三组。512 MiB 双核分散组每轮写满 128 MiB，连续 3 轮，记录全部释放时和 3 秒后的 `phys_footprint`。以第 9.4 节机型为基准，原址重映射组降幅中位数至少 64 MiB，且高于两个对照组各自的中位数。每次重映射后立即用 `mincore` 检查该范围，驻留页数须为 0。另测 256 MiB 和连续保留组，数据校验均须通过。3 秒仅作对照采样窗口。

#### I4 · iOS host、交互终端与联网

**host 选型。** 复用 [`hosts/go`](hosts/go/) 的 VM 生命周期、块设备、vsock、PTY 和网络栈。iOS 目标通过 `go build -buildmode=c-archive` 生成静态库，借助 cgo 直接绑定 [C Runtime](include/unkernel.h)，与 `libresolv` 一同链接到 `UKHost.framework`。按第 9.1 节顺序主动加载，仅在 host 句柄内查找 C 接口，进程内保持加载。包内资源和沙箱数据盘路径由应用传入，保留桌面端的动态库和 ELF 加载路径。

- **应用接口。** Swift 通过薄 C 接口管理 VM 和 PTY 会话，使用不透明句柄和有界字节队列。启动、阻塞读写、等待和关机在后台执行，主线程负责界面。异步访问期间持有 guest 页，无法保证生命周期时使用副本。
- **交互终端。** 启动日志和故障诊断走 `hvc0`。日常操作使用 [`VM.OpenPTY`](hosts/go/unkernel.go) 经 `kwvsock` 连接 guest `kwtty:1022`，将 [`Read / Write / Resize / Close`](hosts/go/internal/kwtty/kwtty.go) 接到支持 ANSI 转义序列和 UTF-8 的终端视图。`Exec` 用于自动化测试。终端在断网时仍须可用。
- **guest 网络。** 默认启用 [`kwnet`](hosts/go/internal/netdev/netdev.go) 和 [gVisor IPv4 NAT](hosts/go/internal/netdev/nat/)，提供 DHCP、DNS 转发、TCP 和 UDP 出站，无需外部桥接服务器。显式传入 `Config.NAT`，默认禁止访问 host 回环地址，不自动监听入站端口。NAT 使用 IPv4 地址和 tcp4/udp4 出站，依赖 host 的 IPv4 可达性。仅 IPv6 的 host 网络仍需单独验证 DNS 和出站连接。

**验收标准**

- **启动与存储。** 示例应用只使用 SDK 公开接口，能配置内存和 CPU 数、启动 Alpine、停止并重启。检查启动依赖中不含两个框架，主程序未静态链接 Go。使用 4 GiB 上限的签名内核和完整 host，同一次安装连续冷启动 7 次均成功，日志确认内核加载先于 Go 初始化。向独立测试数据盘写入文件并执行 `sync`，重启后校验内容一致。
- **终端必测。** 在真机界面使用软键盘输入命令，检查中文粘贴、方向键、Tab、Esc 和 Ctrl-C。在 `vi` 中编辑、保存并退出，确认光标和屏幕恢复。旋转屏幕或收起键盘后 `stty size` 与视图行列数一致。关闭会话后可重新打开，VM 持续运行。
- **网络必测。** 检查 DHCP 地址、默认路由和 DNS 解析。受控端点完成 TCP 请求与 UDP 回显，默认策略拒绝访问 host 回环服务。在 PTY 中通过 HTTPS 下载并校验已知文件，运行 `apk update` 成功。断网期间仍能执行本地命令和中断等待，恢复联网后无需重启 VM 即可再次下载。失败时分别记录 host 对照、guest DNS、TCP 连接和 HTTPS 请求结果。
- 双核开启回收，并发执行磁盘读写、共享视图访问和内存分配释放。人为延迟 I/O 完成并触发回收和停机，数据校验无误，完成或取消后无悬挂请求、销毁后回调或未释放视图。
- 在空闲、CPU 满载和 I/O 进行中分别切换前后台并触发停止。返回前台后可继续交互或按已记录的停止状态重新启动，无死锁、重复启动或数据盘损坏。

#### I5 · 稳定性与回归验收

将前述用例纳入可重复运行的回归流程，归档构建配置、日志及结果。

**验收标准**

- 真机持续运行混合负载至少 30 分钟，覆盖内存压力，并另做 20 轮创建、运行、停止和销毁。记录映射数量、`phys_footprint`、回收延迟及启用与关闭回收时的吞吐差异。每轮结束后活动 VM、vCPU、外部视图和未完成 I/O 计数归零，无崩溃、死锁、数据错误或逐轮累积的残留映射。
- Windows、Linux、macOS 运行适用的 Native C、Node.js 和 Go 回归测试，外置 ELF 加载、UP/SMP 启动及多实例用例均通过。
- 在未附加调试器的真机上复测主动加载、双核启动、交互终端、guest 联网与断网恢复、空闲页回收、数据盘持久化和冷重启，全部通过。
