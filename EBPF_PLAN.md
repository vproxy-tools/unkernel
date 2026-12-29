<!-- SPDX-License-Identifier: GPL-2.0-or-later -->
<!-- Copyright (C) 2026 unkernel contributors -->

# Native eBPF 与上游 JIT 接入计划

**状态**　P0 至 P7e 已完成。第 9 节记录各里程碑的实测结果，P7e 列出最终 30 组执行矩阵。Native 默认解释执行。桌面宿主可选择开启 JIT，iOS 真机仅使用解释器。

**下一阶段已选方案 C，尚未实施。** 按[第 10 节](#10-方案-c移除-linux-原生用户程序的-ebpfxdp-代理)移除 Linux 原生用户程序的 eBPF/XDP 代理。本轮为原生程序新增的网络接口只保留 ping socket 和 ethtool 统计查询。第 6 至 9 节中的原生代理要求和实测数据适用于移除前的版本，后续验收以第 10 节为准。

**目标**　在 Native x86-64 和 AArch64 内核中启用 Linux 通用 eBPF，直接复用上游对应架构的 JIT，在 `kwnet` 实现驱动级 Native XDP，并支持 guest 用户程序通过 AF_XDP 复制模式收发帧。首版同时交付第 8.6 节的 Map、程序测试与统计、网络扩展、内核 BTF、CO-RE、调试输出、双向事件通道和 kfunc。保留解释器，覆盖 UP 和 SMP。仅涉及 Native 构建，保持 Wasm 构建及 kwemu JIT 不变。

**建议**　先打通解释器和可执行内存管理，再分别接入两个后端。以两份上游 `bpf_jit_comp.c` 零修改为首选。若必须改变生成的指令，优先提取小型架构接口，避免复制整份后端或在构建期间替换源码文本。

## 1. 当前实现与验证边界

[kernel/build.sh](kernel/build.sh) 的 `build_native()` 使用 `ARCH=wasm` 和 `KW_NATIVE=x86_64|aarch64`。前者选择 Linux 的架构接口，后者选择真实机器码目标。Native 内核是宿主进程加载的 PIE，运行在用户态。分配给内核的连续内存提供 guest 物理地址空间，宿主仍管理执行权限、线程寄存器和异常处理。

JIT 跟随内核的机器码目标。x86-64 Hybrid 即使运行 AArch64 用户程序，也应选择 x86-64 JIT。避免用 guest ELF、`uname` 或 `CONFIG_KW_X64_ABI` 推断 JIT 目标。

Native UP 和 SMP 均启用通用 `CONFIG_BPF_SYSCALL` 与 `CONFIG_CGROUP_BPF`，保留 seccomp。x86-64 与 AArch64 均选择 `HAVE_EBPF_JIT`，默认编译 JIT，运行时默认关闭。桌面宿主须提供代码池，guest 再开启 sysctl。iOS 仅使用解释器。Wasm 继续使用原始配置，SMP 的 `CONFIG_BPF_CGDEV_ONLY` 仅提供容器设备过滤所需的有限接口。

### 首版交付后的能力边界

第 8.6 节列出首版交付项目，下表说明适用范围和限制。

| 能力 | 首版边界 | 对应用的影响 |
| --- | --- | --- |
| 内核与用户态跟踪 | 不提供 kprobe/kretprobe、uprobe/uretprobe、tracepoint、raw tracepoint、perf event 和 fentry/fexit 的完整执行路径 | 缺少探针、事件源和 trampoline 等依赖。不能指望 bpftrace、BCC 跟踪脚本或教程 tracing 系列直接运行 |
| 事件通道 | `BPF_MAP_TYPE_RINGBUF` 向用户态输出，`BPF_MAP_TYPE_USER_RINGBUF` 向 BPF 程序下发。两者都保留 libbpf 接口 | 正向输出兼容解释器。反向环创建、映射和写入无需 JIT，执行 drain 回调必须 JIT。iOS 下发命令使用 Queue 或其他普通 Map |
| 调试与特殊 Map | 支持 `bpf_printk` 输出到 guest 日志。暂缓覆盖模式和 Arena，当前无 `BPF_EVENTS` 和 `PERF_EVENTS` | 不提供 `trace_pipe`、perf buffer 或 Stack Trace Map。AF_XDP 四环单独验收 |
| 内核 BTF、CO-RE 和 kfunc | 提供目标内核 BTF、libbpf CO-RE 重定位，以及第 8.6 节规定的 kfunc 调用 | 重定位本身无需 JIT。调用 kfunc 要求加载时启用 JIT 且实际编译成功，iOS 禁止此类调用 |
| BPF LSM、struct_ops、freplace | 未纳入首版。LSM 还缺少安全框架和事件支持，后两项依赖额外的类型信息和动态代码能力 | 不能从基础 JIT 成功推断支持这些程序。libxdp 多程序调度单独验证，优先用单程序挂载 |
| JIT 专用功能 | 不承诺故障修复、异常展开、私有栈或运行中改写机器码。iOS 固定解释执行 | 允许解释执行的程序可回退。必须 JIT 的程序在缺少能力时拒绝加载 |
| 网络覆盖 | kwnet 仅支持队列 0 和单缓冲区线性帧。AF_XDP 仅支持复制模式，UMEM 必须在 guest 物理内存中连续 | 大块 UMEM 可能注册失败。宿主直连流量绕过 kwnet 的 XDP 和 TC。原生进程另需 P4、P6b 的代理与共享映射 |
| 网络扩展 | 交付 SOCKMAP/SOCKHASH、SK_MSG、SK_SKB、流解析、Flow Dissector、AF_UNIX cgroup、TUN/TAP、LWT、SEG6、netkit 和 xt_bpf | 基础路径均支持解释器。通过 kfunc 改写 AF_UNIX 路径单独按 JIT 验收 |

### 试编译记录（2026-12-28）

在项目锁定的 Linux 7.3.4 源码和独立的 Kbuild 输出目录中，使用 Clang 21 对两个 Native SMP 目标进行了以下检查。

| 检查项 | x86-64 | AArch64 |
| --- | --- | --- |
| 临时 Kconfig 声明 `HAVE_EBPF_JIT`，启用 `BPF_SYSCALL`、`CGROUP_BPF`、`BPF_JIT` | 生效 | 生效 |
| 通用 `core.o`、`trampoline.o`、`dispatcher.o`、`bpf_struct_ops.o` | 通过 | 通过 |
| 直接编译上游 JIT | 缺少 `asm/set_memory.h`、`asm/nospec-branch.h` 等 | 缺少 `asm/asm-extable.h`，汇编符号宏不兼容 |
| 使用临时兼容头编译原版 `bpf_jit_comp.c` 和 `bpf_timed_may_goto.S` | 生成目标文件 | 生成目标文件 |
| 复用 `arch/arm64/lib/insn.c` | 不适用 | 生成目标文件 |
| 与通用 BPF 对象及 `execmem.o` 做 `ld.lld -r` 部分链接 | 通过 | 通过 |

试验用声明和临时寄存器结构只用于定位依赖。两边都有异常处理函数原型告警，AArch64 另有页面权限调用返回值告警。部分链接允许未解析符号，未验证可执行内存、异常处理、指令正确性或并发安全。正式实现不得沿用模拟的异常帧或用空函数假报成功。

### 解释器与扩展功能复核（2026-12-28）

使用未修改的 Linux 7.3.4 和 Clang 21，在 x86-64、AArch64 的 Native SMP 独立输出目录中，从 `kw_defconfig` 和 `kw_smp.config` 生成第 3.1 节的解释器配置，另启用 `XDP_SOCKETS` 和第 3.1 节的网络扩展配置。两边均得到以下结果。

- `kernel/bpf/built-in.a` 各含 56 个对象，`net/bpf/test_run.o` 和第 8.6 节涉及的网络对象通过编译。未启用 JIT，未使用临时架构兼容头。尝试开启 `PERF_EVENTS`、`FTRACE`、`BPF_EVENTS` 后，最终配置均未启用这三项。
- 独立 BTF 试验使用临时安装目录中的 pahole 1.31，启用 `DEBUG_KERNEL`、`DEBUG_INFO_DWARF5`、`DEBUG_INFO_BTF`。两边 `btf.o`、`sysfs_btf.o`、`net/core/filter.o` 均编译通过，预处理后的链接脚本包含 `__start_BTF`、`__stop_BTF` 和 `.BTF_ids`。pahole 可从各自的 `filter.o` 生成独立 BTF。仍需完整链接、解析 BTF ID、启动并验证应用重定位，单个对象的 BTF 不能充当目标内核 BTF。
- 另将网络扩展和 BTF 配置合并，在两个架构的 UP 和 SMP 共四组解释器构建中运行 `olddefconfig`。四组最终配置均通过 `kernel/build.sh` 的 `check_config` 检查，保留第 3.1 节的扩展选项和 `XDP_SOCKETS`，未启用 `BPF_CGDEV_ONLY` 和 `BPF_JIT`。这一步仅检查配置。

## 2. 代码归属与上游复用策略

下文的 `arch/`、`mm/` 和 `kernel/bpf/` 路径均相对于外部 [unkernel-linux](https://github.com/vproxy-tools/unkernel-linux/tree/linux-7.3.4) 的 `linux-7.3.4` 分支。内核改动在独立开发克隆中完成，通过 `KSRC` 测试。保持共享源码缓存干净。内核变更可从上游取得后，再更新本仓库的内核版本固定值。

| 位置 | 工作 | 上游改动目标 |
| --- | --- | --- |
| `arch/wasm/Kconfig`、`arch/wasm/Makefile`、`arch/wasm/configs/` | Native 专用配置片段和后端选择 | 仅修改本端口 |
| `arch/wasm/net/`（建议新增） | 后端编译入口、局部兼容头、能力声明、代码发布接口 | 集中适配逻辑 |
| `arch/x86/net/`、`arch/arm64/net/` | 直接编译目标架构原文件，复用指令选择、寄存器分配、跳转收敛与重定位 | 优先原样复用 |
| `arch/arm64/lib/insn.c` 及指令编码头 | 复用 A64 编码器 | 原样复用 |
| `kernel/bpf/` | 复用验证器、解释器、Map、程序生命周期和 JIT 选择逻辑 | 优先使用现有架构钩子 |
| `kernel/bpf/ringbuf.c` | Native flat 内存下适配分配、释放、计费、双向跨尾处理和用户映射 | 保留 helper、记录格式、并发控制、通知机制和 libbpf 接口 |
| `mm/execmem.c`、`mm/vmalloc-flat.c` | 处理 flat vmalloc 下的代码分配和回收 | 优先在端口提供专用实现 |
| `drivers/net/kwnet.c` | RX 队列注册、驱动级 XDP、发送与重定向、统计 | 改动集中在 kwnet，复用网络核心和现有宿主帧接口 |
| `net/xdp/xdp_umem.c`、`xsk_queue.c`、`xsk.c` | AF_XDP 只接受 guest 物理连续的 UMEM，四环使用独占页 | 复用上游地址运算、XSKMAP、复制收发及 flat 映射，注册时核对页帧 |
| 本仓库 [native/memory/](native/memory/)、[native/runtime/](native/runtime/) | 宿主代码内存、权限和指令缓存管理 | 按宿主平台实现 |
| 本仓库 [native/module/](native/module/) 和内核 `arch/wasm/kernel/native_user.c`、`native_socket.h` | 原生进程系统调用转发 | 独立于 JIT 后端 |

### 如何控制补丁范围

1. 只对 JIT 目标文件设置专用头文件搜索路径。禁止把整个 x86 或 arm64 的 `asm/` 搜索路径置于 `arch/wasm` 之前，也不全局定义 `CONFIG_X86_64` 或 `CONFIG_ARM64`。
2. 优先使用现有弱符号和能力查询。部分后端自行提供强符号并固定返回 `true`。这类能力不能靠再定义一个弱符号关闭，需在后端编译入口隔离，或给上游增加小型条件接口。
3. 对硬编码的指令序列、栈布局和地址构造，先验证能否通过调用约定或分配策略满足原有假设。做不到时，提取窄接口并保留标准 Linux 默认实现。避免全局宏替换寄存器类型、伪造编译配置或用脚本重写函数体。
4. 每次升级内核都重新核对能力查询、helper 内联、异常表、代码发布和新增指令。将不可避免的上游改动按用途分成独立补丁。

## 3. 两种架构共用的工作

### 3.1 配置与解释器

由 [kernel/build.sh](kernel/build.sh) 仅为 Native 构建追加 [native-bpf.config](kernel/native-bpf.config)。SMP 片段先合并，eBPF 片段最后覆盖设备过滤精简配置。运行 `olddefconfig` 后由 `check_config` 检查所有片段在 `$out/.config` 中的最终取值。

```kconfig
CONFIG_BPF_SYSCALL=y
CONFIG_BPF_UNPRIV_DEFAULT_OFF=y
CONFIG_CGROUP_BPF=y
# CONFIG_BPF_CGDEV_ONLY is not set
CONFIG_NET_CLS_BPF=y
CONFIG_NET_ACT_BPF=y
```

上述片段用于 P0 基线。在交付配置中继续合并以下选项，并合入第 7.4 节的 AF_XDP 配置。构建机提供 pahole 和 resolve_btfids 所需依赖，验证 `STREAM_PARSER`、`IPV6_SEG6_BPF`、`NET_SOCK_MSG`、`NETFILTER_XTABLES`、`INET`、`IPV6`、`UNIX`、`TUN`、`PRINTK`、`SYSFS` 均为 `y`。缺项时构建检查失败。

```kconfig
CONFIG_BPF_STREAM_PARSER=y
CONFIG_NETKIT=y
CONFIG_LWTUNNEL=y
CONFIG_LWTUNNEL_BPF=y
CONFIG_IPV6_SEG6_LWTUNNEL=y
CONFIG_NETFILTER_XT_MATCH_BPF=y
CONFIG_DEBUG_KERNEL=y
# CONFIG_DEBUG_INFO_NONE is not set
CONFIG_DEBUG_INFO_DWARF5=y
CONFIG_DEBUG_INFO_BTF=y
```

先保留不带 JIT 的基线构建。后端可用时由架构在对应 Native 目标上选择 `HAVE_EBPF_JIT`，再开启 `CONFIG_BPF_JIT=y`。保持 `CONFIG_BPF_JIT_ALWAYS_ON` 关闭。区分编译支持与运行时 `net.core.bpf_jit_enable`。

#### Linux 与 iOS 共用 AArch64 内核

目标是每种 UP/SMP 配置各构建一份同时包含解释器和 JIT 后端的 AArch64 ELF。Linux 直接加载对应 ELF，iOS 复用该 ELF，经 [hosts/ios/build.sh](hosts/ios/build.sh) 转换并签名为 Mach-O Framework。iOS 固定使用解释器，避免维护 iOS 专用内核分支。

1. **宿主决定上限。** [启动 ABI](include/uk_runtime_abi.h) 使用可选的 `UK_BOOT_FLAG_BPF_JIT` 能力位。桌面 Runtime 收到 `UK_CFG_FLAG_BPF_JIT` 请求且成功创建代码池后才传此位。iOS 和旧 Runtime 不授予该能力。结构布局保持不变。
2. **内核尽早应用策略。** 保持 `CONFIG_BPF_JIT_DEFAULT_ON` 关闭，在首次分配 BPF 程序前读取宿主能力。允许 JIT 的 VM 可用 [Linux sysctl](https://docs.kernel.org/admin-guide/sysctl/net.html#bpf-jit-enable) 控制后续加载。无能力的 VM 固定 `net.core.bpf_jit_enable=0`，拒绝写入非零值，即使 guest 具备管理权限也不允许开启。
3. **禁止创建动态代码。** 无能力时跳过代码池预留和可执行映射，拒绝 BPF 可执行内存分配、代码发布及动态修补，覆盖 dispatcher 和 trampoline 等路径。普通程序走解释器，依赖 JIT 的程序明确返回不支持。iOS 的启动和基础 BPF 功能不得依赖任何 JIT 专用宿主接口成功。
4. **运行时切换只影响新程序。** `kernel/bpf/core.c` 在分配程序时记录 `jit_requested`。关闭 sysctl 不会撤销已有机器码，重新开启也不会自动编译已有的解释执行程序。要切换已挂载程序，需重新加载并替换挂载，按生命周期释放旧引用。宿主能力在 VM 生命周期内保持不变。

### 3.2 可执行内存、发布与回收

现有 [arena.c](native/memory/arena.c) 为物理内存创建 RW 映射，[elf_loader.c](native/memory/elf_loader.c) 为静态 ELF 段设置权限。JIT 需要单独的动态代码生命周期。

- `arch/wasm/include/asm/pgtable.h` 的 `VMALLOC_START` 和 `VMALLOC_END` 均为 0。默认 `execmem_validate()` 无法接受该范围，默认 JIT 配额也会算成 0。AArch64 后端还自行实现了 `bpf_jit_alloc_exec_limit()`。需给出真实代码区和非零配额。
- `mm/vmalloc-flat.c` 的范围分配忽略地址范围和保护参数，`find_vm_area()` 返回空。试链接还发现 `__get_vm_area_node` 依赖。仅实现 `execmem_arch_setup()` 不足以保证可执行内存可用。检查完整链接所需的分配、释放和权限接口。
- 优先在内核代码附近预留独立、按宿主页对齐的代码区。由 Runtime 校验区域、长度和所有权，禁止对任意 guest 地址授予执行权限。按 VM 限额计费，释放和销毁 VM 时回收。
- 适配 `bpf_jit_binary_pack_alloc/finalize/free`、`bpf_arch_text_copy` 和 `bpf_arch_text_invalidate`。上游可在同一页打包多个程序。若该页已有程序正在执行，不能直接把整页从 RX 切回 RW。评估受控写入映射或按独立页发布，保证没有同时可写可执行的映射。
- 首版尽量让已发布代码保持不变。写入完成后按平台同步指令缓存，再发布入口。卸载遵守 BPF 引用计数和 RCU 生命周期，等待在途调用结束后复用内存。另测分配失败、发布失败、重复卸载及并发回收。
- 宿主拒绝动态代码或无法满足权限约束时，保留解释执行。对验证器已标记 `jit_required` 的程序明确返回不支持，避免错误回退。

### 3.3 能力与异常边界

先用普通 socket filter、TC、cgroup 和基础 Map 建立基线，再覆盖第 8.6 节的回调和 kfunc。逐项核实 `bpf_jit_supports_*`、`bpf_jit_inlines_helper_call()` 和安全缓解相关钩子，能力声明须与实际执行路径一致。

两套后端都直接依赖各自的 `pt_regs` 和 `exception_table_entry`。当前 Native 的 `pt_regs` 保存 guest 上下文，宿主进程遭遇的访问异常不会自动进入上游内核的异常处理路径。初期禁止依赖故障修复的 probe 访存、Arena、异常展开和未经适配的 trampoline。不能只屏蔽异常处理函数而继续生成可能依赖它的代码。

## 4. x86-64 后端

主要文件为 `arch/x86/net/bpf_jit_comp.c` 和 `bpf_timed_may_goto.S`。

| 检查点 | 上游假设 | Native 处理方式 |
| --- | --- | --- |
| `emit_patch()`、`emit_call()` | 直接调用使用有符号 32 位相对位移 | 代码池靠近内核正文，检查 helper、子程序和跳转均在约 ±2 GiB 内。超范围先拒绝 JIT，必要时增加近端跳板 |
| `BPF_PSEUDO_FUNC` | 上游首轮使用接近最终入口的占位地址，短立即数能缩短指令 | flat 的 `VMALLOC_START` 为 0。Native 对回调指针两轮都使用完整的 64 位立即数，保持分支偏移不变 |
| `emit_prologue()`、`do_jit()` | 上游 x86 内核按 8 字节栈对齐编译，BPF 栈和保存寄存器数量会改变对齐 | Native 按 [AMD64 调用约定](https://www.ucw.cz/~hubicka/papers/abi/node10.html) 保证调用前 16 字节对齐。验证奇偶数量的保存寄存器、子调用和栈上传参。优先评估调用桥，否则小改栈布局 |
| `emit_priv_frame_ptr()`、`insn_is_mov_percpu_addr()` | SMP 通过 `GS:this_cpu_off` 取得 per-CPU 偏移 | 初期关闭 per-CPU 指令优化与私有栈，允许支持的 Map 操作走普通 helper。后续复用 Native 的 `current` 和 vCPU 数据，避免占用宿主 GS |
| `emit_bpf_tail_call_direct()`、`bpf_tail_call_direct_fixup()` | 动态修改已发布的五字节跳转，依赖 `smp_text_poke_single()` | 首版使用间接尾调用。同步检查 `kernel/bpf/fixups.c` 的 poke 描述符生成与后端处理。若需改动，增加显式能力判断，禁止用普通复制替代并发补丁 |
| `emit_cfi()`、间接跳转及 CPU 特性 | 依赖 x86 NOP 表、IBT、CFI、retpoline、BHI、BMI2 等架构设施 | 复用可独立编译的编码数据。按实际宿主能力和运行环境选择指令及缓解措施，禁止假报支持 |
| `ex_handler_bpf()`、探测访存 | 使用 x86 异常帧、异常表和内核地址范围 | 将不支持的路径隔离并在加载阶段拒绝。不要修改全局 `pt_regs` 来迁就 JIT |

**优先验证栈对齐。** 试编译的 Native x86-64 `core.o` 已出现对栈使用 `movaps` 的指令。仅测试无 helper 的常量返回程序无法覆盖这个问题。测试还需覆盖 `arch_bpf_timed_may_goto` 的汇编调用边界。

## 5. AArch64 后端

主要文件为 `arch/arm64/net/bpf_jit_comp.c`、`bpf_jit.h`、`bpf_timed_may_goto.S` 和 `arch/arm64/lib/insn.c`。

| 检查点 | 上游假设 | Native 处理方式 |
| --- | --- | --- |
| `emit_addr_mov_i64()` | 用 `MOVN/MOVK/MOVK` 构造高 16 位全为 1 的 Linux 内核地址 | 优先增加固定长度、保留完整 64 位地址的 Native 实现。同步核对两遍代码布局、跳转偏移和固定长度假设 |
| `should_emit_indirect_call()`、`BPF_PSEUDO_FUNC` | 直接 `BL` 范围约 ±128 MiB，远调用与伪函数地址会进入上述地址构造路径 | 近端池可减少远调用，仍须测试远调用和函数指针。普通 64 位立即数已有独立的通用编码路径 |
| `emit_percpu_ptr()`、per-CPU 指令 | 读取 `TPIDR_EL1/EL2` | 首版关闭私有栈与 per-CPU 指令优化，后续通过 Native 的 per-CPU 实现获取偏移 |
| `build_insn()`、`bpf_jit_inlines_helper_call()` | 对获取 CPU ID、当前任务及其 BTF 版本的 helper 内联 `MRS SP_EL0` | 同时关闭能力声明和对应特殊分支，让通用修正流程解析真实 helper 地址。核对最终反汇编，避免仅修改其中一处 |
| 原子操作、屏障和缓解措施 | 依赖 LSE、SB、BTI、PAC 及内核固件调用路径 | 从宿主获取真实能力，基础路径验证 LL/SC。避免生成需要 EL1 的系统寄存器访问和固件调用，保持平台保留寄存器约束 |
| `aarch64_insn_copy/set/read/patch_text_nosync` | 依赖内核代码写入和多核指令同步 | 由 Runtime 负责发布和缓存同步。初期禁用运行中改写指令的功能，在 AArch64 真机做跨核执行与回收测试 |

**最值得保留的小补丁是地址构造。** 即使把全部 JIT 分配限制在直接调用范围内，`BPF_PSEUDO_FUNC` 等路径仍可构造错误指针。修复前拒绝受影响的程序。交付反向环回调前必须保证函数地址完整，并用实际回调验证。

## 6. 用户程序与网络接入

JIT 性能、原生进程能否加载程序、数据包是否经过挂载点需要分别验证。

- **模拟执行的用户程序**　可先用 x86-64 Hybrid 或 AArch64 Native 的 AArch64 用户程序直接调用 guest `bpf()`，独立验证内核后端。
- **原生进程**　按 [Native 系统调用设计](NATIVE_SYSCALL.md) 扩展转发。按命令处理 `union bpf_attr`、指令数组、许可证、嵌套指针、Map 键值、日志长度和输出。保持 guest FD 的创建、复制、关闭与资源归属语义。联合检查 `SO_ATTACH_BPF` 等选项和 guest 文件映射。
- **guest 网络栈**　将 Generic XDP 作为对照，按第 7 节交付 `kwnet` Native XDP。第 8 节分别验收 TC、socket、cgroup、Netfilter 等挂载点。
- **宿主直连**　`kwsock` 流量绕过 guest 网卡收发路径。内置宿主实现拒绝将 guest BPF FD 作为宿主 FD 使用，详见 [Host socket 选项](HOST_SOCKET_OPTIONS.md)。保持该边界，单独测试直连路径。
- **扩展能力**　第 8.6 节逐项规定实施步骤、解释器与 JIT 的适用范围以及验收标准。

### 6.1 内核向用户态输出事件

`BPF_MAP_TYPE_RINGBUF` 可用于上报丢包原因、策略命中或连接事件。用户态通过 libbpf 的 `ring_buffer__new()` 和 `ring_buffer__poll()` 批量读取。常规统计使用普通 Map，需要收发完整帧时使用 AF_XDP。事件通道无需 JIT 或 `PERF_EVENTS`，也不会补齐缺失的跟踪挂载点。

[上游 Ring Buffer](https://docs.kernel.org/bpf/ringbuf.html) 将同一批数据页连续映射两次，使跨过环尾的记录能按连续内存访问。`mm/vmalloc-flat.c` 的 `vmap()` 只接受物理页号逐页递增的序列。即使先分配连续页，第二遍映射仍会跳回第一页。模拟用户程序使用独立的 guest 页表，可以在用户地址空间保留双重映射，内核写入端另行处理跨尾记录。

#### Native 实现

1. **分配与释放**　在 Native flat 路径为容量为 `N` 的环分配页对齐、清零的连续区域，依次放置元数据、`N` 字节真实数据和 `N` 字节内核临时区。临时区按最大合规记录预留，保证 `reserve` 返回连续指针。检查长度溢出，按实际分配量计费并匹配释放。连续内存不足时创建 Map 返回 `-ENOMEM`。先验证 64 KiB 和 256 KiB 环，记录分配器取整后的实际开销。
2. **写入与发布**　保留上游 `reserve`、`pending_pos` 和 8 字节对齐的记录头。仅在 `bpf_ringbuf_commit()` 提交跨尾记录时，将越界的有效载荷从临时区复制到真实环开头，再用原有 `xchg` 清除 `BUSY`。未跨尾和 `discard` 均无额外复制。保持按预留顺序消费和原有唤醒逻辑。环满时立即返回失败，由 BPF 程序计数，保持原转发判决。
3. **用户映射**　在 `ringbuf_map_mmap_kern()` 中校验页偏移和长度。偏移 0 的单页允许读写 `consumer_pos`，从下一页起只读映射 `producer_pos` 和两段相邻的 `N` 字节数据。用 `vm_insert_page()` 将同一批真实数据页按顺序插入两次。禁止映射私有元数据、临时区和相邻内存，保留只读映射禁止提权的约束。
4. **兼容范围**　先验证常规 `reserve/submit/discard`、`output` 和 `query`，单独检查 dynptr。显式拒绝 `BPF_F_RB_OVERWRITE`。`USER_RINGBUF` 走第 6.2 节的反向路径。Linux 原生进程在 P4a 验证实时共享映射、两段数据的页别名及 FD 事件转发。复制一份映射内容无法传递持续更新的读写位置。

#### 验收标准

| 编号 | 测试 | 通过条件 |
| --- | --- | --- |
| RB-01 | 模拟用户程序使用未修改的 libbpf，从 socket filter 上报已知序列，再在 XDP、TC 验证 | 回调收到的序号、长度和内容一致。解释器先测，两种 JIT 接入后复测 |
| RB-02 | 连续多次回卷，覆盖环尾只剩 8 字节、恰好写满至尾端、非对齐载荷、跨尾丢弃和接近容量上限的记录 | 两段映射读取一致，无重复、残缺或已丢弃的记录。SMP 下让后预留的记录先提交，消费者仍按预留顺序读取 |
| RB-03 | 暂停消费者直至满环，恢复后继续上报，覆盖默认、`NO_WAKEUP` 和 `FORCE_WAKEUP` | 失败次数可核对，转发不中断。`poll/epoll` 和主动消费均按标志工作，恢复后可再次读写 |
| RB-04 | 检查映射越界、只读页改写、分配失败、关闭 FD 后继续持有映射、反复卸载 | 非法请求被拒，映射存活期间数据有效，最后一个引用释放后内存和待处理通知回收 |
| RB-05 | Linux 原生进程经代理重复 RB-01 至 RB-04 | 两个别名实时一致，消费者位置更新对内核可见。独立记录结果，未通过时仅声明已验证的模拟用户程序路径 |

### 6.2 用户态向 BPF 程序下发消息

**实施步骤**

1. 在 `kernel/bpf/ringbuf.c` 复用第 6.1 节的连续分配、计费、页别名与释放逻辑。按 Map 类型区分权限。`ringbuf_map_mmap_user()` 只允许用户只读映射偏移 0 的消费者页，生产者页和两段真实数据别名允许读写。保持临时区仅内核可见。
2. 复用 `__bpf_user_ringbuf_peek()` 的位置、长度、对齐、BUSY 和 DISCARD 检查。在取得 `rb->busy` 且记录校验通过后，按载荷起点对环容量取模。若载荷跨尾，将环头的剩余字节复制到线性临时区，再按原长度构造 dynptr。只使用已校验的长度。记录头恰好位于最后 8 字节时，载荷直接从环头开始。
3. 沿用 `bpf_user_ringbuf_drain()` 的单消费者、回调停止条件、消费位置发布、批次上限及唤醒规则。用户提交后由实际挂载点触发 BPF 程序执行 drain。P7d 补齐 Linux 原生进程对反向共享页、可写通知、阻塞预留和关闭的转发。
4. 接入两种 JIT 的 `BPF_PSEUDO_FUNC` 和间接回调。解释器允许创建 Map 和用户态写入，加载含 drain 回调的程序应失败。反向环在无消费者时最终会满，iOS 应用使用 M04 的 Queue 接收命令。

| 编号 | 执行要求 | 验收标准 |
| --- | --- | --- |
| UR01 | 无需 JIT | 用原版 libbpf `user_ring_buffer__new/reserve/submit/discard` 创建并写入，检查两个别名实时一致。消费者页不可写，越界映射失败。无消费者时满环预留失败，阻塞预留按时超时 |
| UR02 | 仅 JIT | 用 socket filter 接收触发包，回调读出序号和载荷并更新 Map。验证正常、跨尾、头在最后 8 字节、丢弃、提前停止和多批消费。核对 drain 返回数、消费位置和顺序，重复触发不重复处理 |
| UR03 | 仅 JIT | 构造未提交记录、错误长度和对齐错误，检查忙记录不消费、非法记录报错。SMP 并发 drain 时验证 `-EBUSY` 及后续恢复。验证消费后 `EPOLLOUT`、阻塞生产者唤醒、通知标志、关闭与回收 |

## 7. kwnet Native XDP

**交付范围**　在 guest 的 `kwnet` 驱动中实现 `XDP_FLAGS_DRV_MODE`，覆盖 PASS、DROP、ABORTED、TX、REDIRECT，并让其他支持 XDP 的 guest 设备能重定向到 `kwnet`。驱动模式只决定程序在收包流程中的位置。解释器与 JIT 共用这条路径，iOS 也要通过解释器验收。首版只接收单缓冲区线性帧。AF_XDP 仅按第 7.4 节交付复制模式。多分片 XDP 和硬件卸载另行评估。

### 7.1 现状、改动边界和数据流

`drivers/net/kwnet.c` 注册一张以太网卡、一个 NAPI 实例和一条 RX 队列。IRQ 2 通知 NAPI。开启通用 BPF 的 Native 构建提供 `ndo_bpf` 和 `ndo_xdp_xmit`。无驱动程序时先分配 skb，挂载后使用 order-0 页。SMP 下宿主设备调用集中在 CPU 0，其他 CPU 的常规发送经 `txq` 和 `tx_work` 转交 CPU 0，重定向使用独立的 64 帧队列。

```text
宿主 RX 队列 → IRQ / NAPI → 查询帧长
  ├─ 未挂驱动程序 → 原 skb 收包路径 → GRO → guest 协议栈
  └─ 已挂驱动程序 → 宿主复制到 RX 页 → xdp_buff → bpf_prog_run_xdp()
       ├─ PASS     → 原页构造 skb → GRO → guest 协议栈
       ├─ DROP     → 归还 RX 页
       ├─ ABORTED  → 记录异常并归还 RX 页
       ├─ TX       → 同一 kwnet 发送修改后的帧
       └─ REDIRECT → xdp_do_redirect() → 本轮 poll 结束前 xdp_do_flush()
```

沿用 `arch/wasm/kernel/native_devices.c` 中的 `net_init/send/rx_len/recv` 四个操作。现有 [Go 网络回调](hosts/go/internal/netdev/netdev.go) 和 [Node 回调](js/core/kernel.ts) 均在发送返回前复制帧，接收时出队并返回原始长度，实际写入受容量限制。首版无需新增宿主操作。驱动可以避免为被丢弃的帧创建 skb，宿主到 guest 的一次复制仍然存在。

### 7.2 实施步骤

**X0　建立基线和测试设备。** 依赖 P0，可与 JIT 并行推进。给 Native 测试增加可注入和捕获二层帧的宿主设备，使用现有 [Go Device 接口](hosts/go/internal/netdev/netdev.go)。guest 测试程序加载自带的最小 BPF 指令和 Map，用 rtnetlink 按 ifindex 指定模式。记录未挂载和 `XDP_FLAGS_SKB_MODE` 的结果。准备同一 guest 内的 veth 对和独立 netns，用于双向重定向。只跑 `BPF_PROG_TEST_RUN` 无法验证驱动收发。

**X1　接入挂载和队列生命周期。**

1. 将新增驱动路径限定在 Native 且开启 `BPF_SYSCALL` 的配置。给 `struct kwnet` 增加 RCU 保护的程序指针、`xdp_rxq_info`、统计和必要的发送队列。首版使用一帧一个 guest order-0 页，配套 `MEM_TYPE_PAGE_ORDER0`。后续若换 page pool，必须同步切换内存模型和回收协议。
2. NAPI 已注册后在 `kwnet_open()`、启用收包前用队列 0 和实际 NAPI ID 调用 `xdp_rxq_info_reg()`、`xdp_rxq_info_reg_mem_model()`。失败按逆序回滚。停机时禁止新提交、停 NAPI、同步发送工作并归还残留帧，再注销 RXQ。接口临时 down 保留已挂程序，重新 up 后恢复。卸载设备和初始化失败时分别检查引用和资源清理。
3. 在 `kwnet_ops.ndo_bpf` 处理 `XDP_SETUP_PROG` 的初装、替换和卸载。参照 `net/core/dev.c:dev_xdp_install()` 与 `drivers/net/tun.c:tun_xdp_set()`。网络核心已为成功交给驱动的新程序增加引用，驱动发布新指针后释放旧引用。失败保留原程序，交由核心撤销新引用。RX 在 NAPI 的 RCU 保护内读取程序，禁止同步回调持有失效指针。
4. 对不支持的请求返回明确错误和 extack。只有四个基础动作全部实现后才公布 `NETDEV_XDP_ACT_BASIC`。分别在 X3、X4 完成后公布 `NETDEV_XDP_ACT_REDIRECT`、`NETDEV_XDP_ACT_NDO_XMIT`。不声明 RX/TX 多分片或硬件卸载。增加 `ndo_bpf` 会改变未显式指定模式时的内核默认选择，测试必须查询实际挂载模式和程序 ID。

**X2　重构 RX，完成基础动作。**

- 保留无程序的 skb 路径。已挂程序时先取 RX 页，用 `xdp_init_buff()` 和 `xdp_prepare_buff()` 建立缓冲区。为 `XDP_PACKET_HEADROOM`、对齐、元数据和尾部 `SKB_DATA_ALIGN(sizeof(struct skb_shared_info))` 留足空间。帧从以太网头开始，`data_end` 不超过 `xdp_data_hard_end()`。在 `eth_type_trans()`、skb 分配和 GRO 前调用 `bpf_prog_run_xdp()`。
- 容量按 guest `PAGE_SIZE` 计算。单帧上限为页大小减实际 headroom 和保留尾部，MTU 上限再扣除以太网头和支持的 VLAN 头。挂载时检查当前 MTU，挂载期间限制 MTU 调大，卸载恢复原上限。对超限帧显式丢弃并计数，禁止截断、绕过程序或把大帧拆成多个独立 XDP 包。保持无程序时原有大 MTU 行为。
- 接收前检查长度，分配失败或长度非法时用 `recv(NULL, 0)` 消费待丢弃帧。接收后验证返回值与预报长度、目标容量一致，已出队的帧不可重复消费。区分队列空、负错误和实际丢弃，防止同一失败请求无限重试。每个实际消费的帧都占 NAPI budget，包括 DROP 和分配失败。现有分配失败分支会跳过 `done++`，应一并修正。budget 为 0 时不取 RX 帧。
- 保留 `napi_complete_done()` 后重新查询宿主队列的防漏唤醒逻辑。确认 busy poll、线程化 NAPI 或重新调度不会把宿主 RX 调用移到其他 CPU。若不能保证，限制该设备的轮询入口或转回 CPU 0，验证 IRQ 和停机竞态。

| 动作 | 实施方式 | 缓冲区归属与失败路径 |
| --- | --- | --- |
| `XDP_PASS` | 校验改包后的 L2 长度，用 `xdp_build_skb_from_buff()` 传递数据偏移、元数据和队列号，随后送 GRO。当前内核该函数已调用 `eth_type_trans()` | 成功由 skb 持有页。构造失败由驱动归还，不能再次解析或剥离以太网头 |
| `XDP_DROP` | 不创建 skb，不送 GRO，不发回宿主 | 驱动调用 `xdp_return_buff()` 一次。策略丢弃与资源不足分开计数 |
| `XDP_ABORTED`、非法动作 | 走异常分支，调用 `trace_xdp_exception()`，非法值另调用 `bpf_warn_invalid_xdp_action()` | 驱动归还一次。无 tracing 时也能通过独立计数观察异常 |
| `XDP_TX` | 用修改后的 `data..data_end` 从原设备发回。CPU 0 可直接调用同步复制接口。检查返回长度，不经过常规 skb/TC egress | 同步复制完成或失败后归还。若排队则转移所有权，禁止保存已经失效的 `xdp_buff` |
| `XDP_REDIRECT` | 按 X3 交给网络核心，分别统计入队与目标端实际发出 | 成功后驱动不再释放，失败由源驱动归还，目标端后续失败不能重复回收 |

**X3　支持从 kwnet 重定向。** 在同一 NAPI 上下文调用 `xdp_do_redirect(dev, &xdp, prog)`，记录本轮是否成功入队。在每个退出路径汇合后按批执行 `xdp_do_flush()`，包括 budget 恰好用尽、最后一个包被丢弃或遇到错误的情况。flush 必须在 `napi_complete_done()` 或返回前完成，遵循 [Linux XDP Redirect 约定](https://docs.kernel.org/bpf/redirect.html)。先验证 DEVMAP 到 veth，再覆盖 DEVMAP_HASH、直接 ifindex 与 SMP 的 CPUMAP。按 veth 的实际能力配置对端并确认其支持目标发送。

**X4　让 kwnet 成为重定向目标。** 实现 `ndo_xdp_xmit`，它与本机 `XDP_TX` 是两条独立入口。检查设备状态、flags、帧长、分片和队列容量。遵循 `kernel/bpf/devmap.c` 的批量约定，仅接收连续前缀，返回已接管的帧数。负值表示没有接管任何帧，未接收的尾部由调用方归还。已接收的帧在同步复制或队列清理后调用 `xdp_return_frame()`，禁止直接释放其他设备的页。

SMP 的目标发送可能来自任意 CPU。复用 CPU 0 工作项或增加有界的 `xdp_frame` 专用队列，明确与普通 `txq` 的调度顺序和公平性。支持 `XDP_XMIT_FLUSH`，无后续批次时也能排空。检查 queue full、发送失败、设备 down 和工作项取消期间的所有权，不能在远端 CPU 调用宿主、无限排队或与普通 TX 共用未加保护的 bounce 缓冲区。

**X5　处理校验和、后端差异和统计。**

- 当前驱动按 `NETIF_F_RXCSUM` 标记 `CHECKSUM_UNNECESSARY`。程序可能改写报文，PASS 后默认使用 `CHECKSUM_NONE` 重新验证。程序负责修复改写后的协议校验和。TX 和 REDIRECT 传输完整二层帧，不能假定 skb 的 TSO 或部分校验和元数据仍存在。
- 分别验证 [Go NAT](hosts/go/internal/netdev/nat/nat.go) 的软件校验和、[Go WebTransport](hosts/go/internal/netdev/webtransport/webtransport.go) 的默认卸载以及 [Node NetDevice](js/core/kernel.ts) 的显式能力组合。若某后端输入依赖跳过校验或超大合并帧，先在宿主规范化，或明确拒绝该组合并给出原因。验证无 XDP 时原有 SG、TSO、大包和校验和行为。
- 增加可读的驱动计数，建议通过 ethtool 统计暴露。至少区分 RX 出队、实际执行、PASS、DROP、ABORTED、非法动作、TX 成功/失败、redirect 入队/失败、目标 xmit 接收/发出/失败、短帧、超限、分配失败和接收错误。记录宿主队列丢包与驱动丢包，避免把宿主接收请求成功当成远端收到。独立 Map 记录程序 ID 对应的命中、动作、ifindex、队列和 CPU。

### 7.3 驱动验收清单

建议每组使用带唯一序号的已知帧，在隔离网络中过滤背景 ARP、ND 等流量。对比宿主注入与捕获、程序 Map、驱动计数和 guest 接收结果。无故障测试逐帧核对，不允许无解释的丢包、重复或旁路。故障测试按注入点核算损失。

取同一轮测试前后的计数差值。RX 出队数应等于执行前丢弃数加程序执行数。每次执行只计入一种返回动作，动作总数应等于程序执行数。PASS 后构造 skb 失败、TX 失败和 redirect 失败另记结果，不能重复算成程序 DROP。用单独的驱动测试计数确认 skb 创建次数，避免仅凭程序返回值判断执行位置。

| 编号 | 用例 | 通过条件 |
| --- | --- | --- |
| XDP-01 | 不挂载、显式 SKB、显式 DRV、未指定模式、硬件模式 | 查询到预期模式及 ID。DRV 运行在 skb 构造前，SKB 仅走通用路径。两个模式互斥，硬件模式被拒绝，测试不接受自动降级 |
| XDP-02 | rtnetlink 及 BPF link 初装、替换、错误旧 FD、关闭 link、卸载、down/up | 失败不改变旧程序。成功替换后新流量仅命中新程序。区分持久的 netlink 挂载与最后一个未固定 link 引用关闭。down/up 保留有效挂载 |
| XDP-03 | PASS、DROP、ABORTED、非法返回值和混合动作 | 逐帧动作与 Map 一致。只有 PASS 到达协议栈。DROP/ABORTED 不创建 skb，异常与非法值可分别观测，后续流量正常 |
| XDP-04 | 调整 head/tail/meta、VLAN、IPv4/IPv6、短帧、MTU 边界及超长帧 | 改包结果和元数据可由后续 TC 读取。有效校验和通过，故意破坏的报文不被当作已校验。超限挂载或 MTU 变更失败且原状态不变 |
| XDP-05 | TX 回环测试，程序交换 MAC 并改写标记，宿主只捕获不回注 | 原设备只发出一份期望的二层帧，guest 协议栈和 TC egress 未命中。模拟宿主短写/失败时不误报成功 |
| XDP-06 | kwnet → veth、veth → kwnet、CPUMAP、空槽、无效目标、目标 down | 目标端按序号核对帧和改写内容。区分 helper 的未命中回退动作、redirect 入队错误与目标发送错误。跨 CPU 入队后宿主发送只发生在 CPU 0 |
| XDP-07 | 设实际 poll budget 为 B，注入 B−1、B、B+1、连续多轮全 DROP/REDIRECT，另测零预算、分配失败和收包长度变化 | 无漏 flush、忙循环、队列滞留、下一帧被误丢或 IRQ 丢失。精确满批后即使无后续包，目标也收到全部帧 |
| XDP-08 | 多核并行普通发送、目标部分接收、队列饱和、换程序、停启网卡与销毁 VM | 每个页或 frame 只回收一次。排空后无悬挂引用、重复发送、持续内存增长、内核告警或死锁 |
| XDP-09 | 解释器、JIT 和 iOS 禁用 JIT；另测未启用通用 BPF 的原配置 | 同一输入动作和内容一致。iOS 挂载、替换和卸载都不创建动态代码，特别检查 `bpf_prog_change_xdp()` 触发的 dispatcher 分配路径。原配置正常收发 |
| XDP-10 | 对照无程序、Generic、DRV PASS、DROP、TX、REDIRECT 和 Map 计数程序 | 固定帧长、批量、vCPU 和宿主后端，记录 pps、CPU、尾延迟、skb 分配数、复制字节数及丢包原因。把未挂载路径的变化单独列出 |

### 7.4 AF_XDP 复制模式

**配置**　[Native 配置片段](kernel/native-bpf.config)启用 `XDP_SOCKETS` 和 `XDP_SOCKETS_DIAG`，沿用上游 XSKMAP、复制模式和唤醒流程。第 9 节按用户程序路径记录验收结果。

**首版范围**　支持 guest 内的 `AF_XDP / SOCK_RAW`、`XDP_COPY`、单设备队列 0、对齐的单缓冲区 UMEM 和 `BPF_MAP_TYPE_XSKMAP`。不包含跨 socket 共享 UMEM、多队列及非对齐 chunk。先用模拟执行的 AArch64 用户程序验证，再打通 Linux 原生进程代理。Generic XDP 可提前验证 socket 与映射，最终必须跑通 kwnet DRV 模式。两种挂载模式都可使用复制模式，均不以 JIT 为前提。参见 [Linux AF_XDP 文档](https://docs.kernel.org/networking/af_xdp.html)。

```text
RX    宿主帧 → kwnet RX 页 → XDP_REDIRECT → XSKMAP → 复制到 FILL 提供的 UMEM 帧 → RX 环
TX    用户填充 UMEM → TX 环 → sendto/poll → xsk_generic_xmit → skb → kwnet → 宿主
回收  用户处理完 RX 后归还到 FILL，TX 完成后从 COMPLETION 取回可复用的地址
```

**UMEM 只接受 guest 物理连续页。** 应用提供页对齐的用户缓冲区，内核在 `XDP_UMEM_REG` 时固定页并检查页帧号是否按用户地址顺序连续递增。满足条件时，现有 `vmap()` 直接返回首页的内核地址，保留上游 `base + offset` 寻址。页帧不连续时注册返回 `ENOMEM`，不另建映射或复制缓冲区。此条件针对 guest 物理页，不要求宿主 RAM 的实际物理页连续。

普通匿名 `mmap()` 只保证用户虚拟地址连续。因此大 UMEM 或内存碎片化时，即使剩余总内存充足，注册也可能失败。该限制在 bind 前生效，`XDP_COPY` 也适用。flat 内核的 `vmalloc()` 可能分配 slab 对象。`xsk_queue.c` 为每个环单独调用 `alloc_pages_exact()`，分配清零、可独立映射的页，经 `xsk_mmap()` 和 `remap_vmalloc_range()` 映射。每个环受伙伴分配阶数限制，环与 UMEM 之间无需相邻。

#### 实施步骤

1. **A0　配置与最小用例。** 在第 3.1 节配置上加 `CONFIG_XDP_SOCKETS=y`，诊断需要时启用 `CONFIG_XDP_SOCKETS_DIAG=y`。先用 guest 原始系统调用和单页 UMEM 验证创建、注册、建环和关闭。用 `XDP_MMAP_OFFSETS` 查询布局，以内核 UAPI 偏移分别映射 RX、TX、FILL、COMPLETION，检查页对齐、映射范围、可见性与生命周期。
2. **A1　连续性检查与失败回收。** 沿用 `xdp_umem_reg()` 的锁页计费和 `pin_user_pages(FOLL_WRITE | FOLL_LONGTERM)`。现有 flat `vmap()` 在不连续时会触发 `WARN_ONCE`。在固定页成功后、调用 `vmap()` 前复用相同的 PFN 连续性判断，按正常资源不足处理。沿用 `out_unpin`、`out_account` 释放页引用并撤销计费。保留其他 `vmap()` 调用者的诊断，不改收发热路径。首版测试 2048 和 4096 字节对齐 chunk，检查四环使用独占、页对齐、清零且可映射的页，并验证部分映射失败后的清理。
3. **A2　RX 和重定向。** 用 `sockaddr_xdp` 显式绑定 kwnet 的 ifindex 和队列 0，填充 FILL 后将 socket FD 放入 XSKMAP。XDP 程序按 `rx_queue_index` 和测试标记选择 `bpf_redirect_map()`，未选流量 PASS。复用 X3 的 redirect 与 flush。验证 XSK 收到的帧只进入 RX 环一次，未被选中的帧仍可送入 guest 栈。分别检查空槽回退、目标队列不匹配、FILL 空和 RX 满。
4. **A3　TX 与唤醒。** 使用 `sendto(MSG_DONTWAIT)` 或 `poll()` 驱动复制模式发送，复用现有 skb TX。处理 `XDP_USE_NEED_WAKEUP`、背压和 COMPLETION 回收，区分描述符完成与远端收包。四环按单生产者、单消费者约定维护索引和内存顺序。
5. **A4　原生进程代理。** `arch/wasm/kernel/native_socket.h` 接受 AF_XDP，代理 `SOL_XDP`、bind、poll/epoll 和唤醒。原生进程的匿名地址属于宿主，不能直接交给 guest 的 `pin_user_pages()`。使用 `/dev/kwumem` 的共享映射，另按 UAPI 大偏移映射四环。第 9 节 P6b 列出限制与释放测试。

#### 验收标准

| 编号 | 用例 | 通过条件 |
| --- | --- | --- |
| XSK-01 | 复制模式绑定 | 分别以显式 `XDP_COPY` 和默认参数绑定 kwnet 队列 0。两次均确认使用复制模式并完成收发 |
| XSK-02 | UMEM 和四环 | 用已核实页帧布局的缓冲区测试。单页和物理连续多页均可注册收发，逐 chunk 验证数据。用户虚拟地址连续而 guest 物理页离散时，注册返回 `ENOMEM`，无内核告警、锁页或计费泄漏。重复失败后换连续缓冲区可成功注册。另测越界、非法环大小和锁页配额不足 |
| XSK-03 | Generic 与 DRV 的 RX | 分别核对实际模式、XSKMAP 命中、帧内容、序号和未选流量 PASS。错误队列、错误设备和空槽按预期处理。无重复交付或静默旁路 |
| XSK-04 | TX 与双向回环 | 分别测试 RX-only、TX-only 和双向 socket。宿主逐帧核对长度与内容。正常 TX 每个地址只完成一次，完成前不复用。多轮环索引回绕无数据损坏 |
| XSK-05 | 背压、唤醒与故障 | 耗尽 FILL、填满 RX/COMPLETION、提交非法描述符，检查 `XDP_STATISTICS`、可读写事件和错误路径。补充空间后恢复，不忙等、不丢唤醒 |
| XSK-06 | 生命周期和平台 | UP/SMP 下反复绑定、换 Map 项、关闭 FD、解除映射、网卡 down/up 及进程异常退出。页引用、配额、队列绑定可回收。Linux 两架构对照解释器/JIT，iOS 验证解释器，单列原生代理结果 |

### 7.5 xdp-tutorial 原程序兼容性

**目标**　用 [xdp-project/xdp-tutorial](https://github.com/xdp-project/xdp-tutorial) 验收公开接口。优先保留应用源码、可执行文件、libxdp 调用和命令行。单独标记需要额外运行环境的情形。第 7.4 节的连续页要求仍然适用。

**构建记录（2026-12-28）**　在 WSL x86-64 和 OrbStack Linux AArch64 上使用教程 main 分支及其指定的 libbpf、xdp-tools 子模块。补齐 libpcap 和多架构开发头，将旧版 libbpf 的 const 限定符编译错误降为告警。未修改上游源码。构建和运行方式见第 9 节 P6c。

#### UMEM 分配方案

[advanced03 用户程序](https://github.com/xdp-project/xdp-tutorial/blob/main/advanced03-AF_XDP/af_xdp_user.c) 调用 `posix_memalign()` 申请 4096 个帧，按 [libxdp 默认帧大小](https://github.com/xdp-project/xdp-tools/blob/main/headers/xdp/xsk.h) 每帧 4096 字节，共 **16 MiB**。应用把原始指针交给 `xsk_umem__create()`，收发时仍以该地址为基准，退出时调用 `free()`。页对齐、预触页和锁页均不能保证物理连续。4 KiB guest 页下该区域需要连续 4096 页，即 order 12。当前默认 `MAX_PAGE_ORDER=10`，一次普通伙伴分配上限为 4 MiB。原程序没有调整帧数的命令行参数。直接用原分配器只能尽力注册，不能承诺稳定成功。

1. **可选的连续页分配入口。** 使用 guest 的 `/dev/kwumem` 和 `mmap(MAP_SHARED)`。启动参数 `kwumem=16M` 请求预留一块连续内存。VM 内存不足 64 MiB 时不预留。大于 4 MiB 的请求需要独占这块池，未预留、耗尽或申请超过 16 MiB 均返回 `ENOMEM`。普通匿名内存的分配策略不变。
2. **证明分配页可以长期固定。** 使用受管理的普通 RAM 页，验证 VMA、写权限和 `pin_user_pages(FOLL_WRITE | FOLL_LONGTERM)`。直接用 `VM_IO` 或 `VM_PFNMAP` 映射会被 `mm/gup.c` 拒绝。检查映射、socket 和页固定引用的不同释放顺序，最后一个引用消失后才允许复用，跨申请清零。原生代理还需 P6b 保证宿主进程映射同一组 guest 页。
3. **动态链接程序按进程加载分配器适配库。** 本次生成的 ELF 静态链接 libxdp/libbpf，动态引用 libc 的 `posix_memalign` 和 `free`。在专用启动环境中用 `LD_PRELOAD` 为指定尺寸和对齐的申请调用上述设备，准确记录映射并配对释放。普通分配透传，禁止只凭大小在系统范围内替换分配。注册后检查用户指针与内核 UMEM 对同一帧双向可见。禁止把应用已有堆缓冲区静默替换为另一块私有内存。
4. **限制与替代。** [适配库](native/tests/xdp-tutorial/umem.c) 的预加载版本面向 glibc，仅处理本程序的 4096 字节对齐、16 MiB 的申请。其他分配透传。禁用预加载时可在重新链接时包装分配和释放函数，保留 AF_XDP API。

#### 兼容验收

先按 [教程测试环境](https://github.com/xdp-project/xdp-tutorial/blob/main/testenv/testenv.sh) 在 guest 准备 netns、veth、IPv6 邻居和 bpffs，确认 `ip`、`tc`、`ethtool`、`ping` 可用。随后在隔离的 kwnet 接口重复，避免把管理流量全部重定向。下列命令是验收用例，前提是 guest 具备相应权限、依赖库和 BPF 对象。

```sh
./af_xdp_user -d veth-adv03
./af_xdp_user -d veth-adv03 --filename af_xdp_kern.o
./af_xdp_user -d eth0 -Q 0 -c -p -N --filename af_xdp_kern.o
./af_xdp_user -d eth0 -Q 0 -c -p -S --filename af_xdp_kern.o
```

| 用例 | 通过条件 |
| --- | --- |
| T01　默认程序 | 保持 16 MiB 申请和教程默认环大小。验证 `RLIMIT_MEMLOCK`、接口索引、`SO_NETNS_COOKIE`、`SIOCETHTOOL` 或 sysfs 队列回退，以及 libxdp 默认 XSK 对象的查找与加载。收包统计增长，未改动的练习程序消耗收到的帧 |
| T02　自定义程序 | [af_xdp_kern.c](https://github.com/xdp-project/xdp-tutorial/blob/main/advanced03-AF_XDP/af_xdp_kern.c) 使用 Per-CPU Array 和 XSKMAP。核验应用主动更新 Map。固定单 RX CPU、排除背景流量后，配对输入中一半 PASS，一半进入 socket。未启用的 IPv6 回包练习分支不计为 TX 失败 |
| T03　模式与清理 | 对比忙轮询和 `-p`，查询实际程序 ID 和挂载模式。教程的 `-N/-S` 设置 `attach_mode`，自定义程序使用它，默认 XSK 加载路径传 `xdp_flags`，不能仅凭参数断定驱动模式。验证 Ctrl+C、卸载和再次启动。单程序可另测 `LIBXDP_SKIP_DISPATCHER=1`，记录是否依赖此选项 |
| T04　其余课程 | basic01–04 验证加载、按名选择、Map 计数和 bpffs 持久化。packet01–03 与 experiment01 验证解析、改写、重定向及尾部扩展。练习占位逻辑单列。依赖 `bpf_printk` 的程序按 D04 核对 guest 日志。advanced01 对照 XDP 到 TC 的元数据传递。tracing 系列依赖第 8.4 节的事件与跟踪设施，暂不承诺完整教程兼容 |

## 8. 其他 eBPF 挂载点的独立测试

### 8.1 选择测试范围

2026-12-28 按第 3.1 节的 P0 基线，在 Linux 7.3.4、Native x86-64 UP 和 SMP 上重新生成配置。两边均启用了 `KWNET`、`VETH`、`TUN`、`NET_NS`、IPv4/IPv6、`NET_XGRESS`、`NET_SCH_INGRESS`、`NET_CLS_ACT`、`NET_SOCK_MSG`、`PAGE_POOL` 和 `NETFILTER_BPF_LINK`。已有的 `kwnet.o`、`xdp.o`、`devmap.o`、`cpumap.o`、`tcx.o`、`sock_map.o`、`nf_bpf_link.o` 均通过独立编译。此项只验证现有依赖，尚未实现或运行第 7 节新增路径。

用 `include/linux/bpf_types.h` 列出候选程序、Map 和 link 类型，再核对最终配置、挂载接口和真实事件触发位置。每项分开记录加载、挂载、命中、外部效果以及卸载后的恢复结果。加载成功但零命中不能判为通过。缺少配置的项目记录具体依赖；必测项目受阻时列为未通过，不用跳过替代。

### 8.2 首版必测项

| 编号 | 点位与独立测试原因 | 触发方式与验收 |
| --- | --- | --- |
| B01 | `bpf()`、验证器、对象生命周期 | 合法与非法程序、日志缓冲区、权限不足、FD 复制与关闭、程序和 Map 查询、bpffs 固定与解除。验证错误码、日志及最后一个引用释放，跨 VM 不可见 |
| B02 | Hash、Array、Per-CPU、PROG_ARRAY | 分别测试用户态读写和程序 helper 读写。以多 vCPU 工作负载核对分 CPU 计数与总和。测试尾调用命中、空槽、替换、深度限制和卸载。单独验证关闭 per-CPU 指令优化后的 helper 路径 |
| B03 | Socket filter 与经典 BPF 转换 | guest UDP 和 AF_PACKET 分别用 `SO_ATTACH_BPF` 测试放行、截断、丢弃、替换和解绑，校验接收长度和内容。用 `SO_ATTACH_FILTER` 对照经典过滤器。分别验证直接 guest 和原生代理传递 FD |
| B04 | TC classifier、action 与 TCX | 在 `clsact` 上分别测试 ingress/egress 的 `cls_bpf` direct-action、独立 `act_bpf` 和 TCX link。按方向核对计数、mark、drop 与重定向。单测 TCX 顺序、替换及释放，验证删除 qdisc 后的状态 |
| B05 | cgroup v2 设备控制 | 用通用 `CGROUP_DEVICE` 替代精简实现后，验证 load/attach/query/detach、父子 cgroup 继承、允许与拒绝设备访问。回归容器运行时的实际设备规则，尤其是 SMP |
| B06 | cgroup socket 生命周期与地址 | 在 guest INET 栈上分 IPv4/IPv6 测试 socket 创建/释放、bind/post-bind、connect、getpeername/getsockname、UDP sendmsg/recvmsg。验证拒绝、地址改写、对端看到的地址和所属 cgroup，分别覆盖 TCP 与 UDP 适用的钩子 |
| B07 | `CGROUP_SKB` 与 `SOCK_OPS` | 用已归入目标 cgroup 的进程新建 socket。分 ingress/egress 核对放行与丢弃，验证 TCP 主动和被动建连回调。无关 cgroup 不应命中。不能用 TC 计数推断这两项 |
| B08 | cgroup sockopt 与 sysctl | 在隔离环境测试 get/set 选项改写、拒绝、边界长度，以及可恢复的 sysctl 读写。核对调用返回值、输出长度和实际状态。把 `kwsock` 列为单独路径，见 8.3 |
| B09 | `SK_REUSEPORT` 与 `SK_LOOKUP` | 同端口建立两个监听者，分别测复用组选择和 netns 级 socket 查找，覆盖 TCP/UDP、指定接收者、无匹配、关 socket、解绑与命名空间隔离 |
| B10 | Netfilter BPF link | 在隔离 netns 分别测 IPv4/IPv6 的 LOCAL_IN、LOCAL_OUT 和路由转发，核对 ACCEPT/DROP、优先级及解绑。检查非法协议族、保留优先级和当前 `nf_bpf_link_update()` 返回不支持。与 xtables 的 BPF match 分开报告 |
| B11 | seccomp 与经典过滤器回归 | 单独测试允许、返回指定 errno、fork/exec 继承及卸载 JIT 程序后的行为。区分 guest seccomp 与宿主原生启动过滤器。沿用 [跨模式 seccomp 用例](native/tests/native-proxy/compat.c) 检查既有约束 |

### 8.3 必须区分的路径和组合

- **guest 栈与宿主直连。** 在初始网络命名空间及 `--syscall-netns` 创建的直连命名空间分别发同一组 TCP/UDP 流。直连流量不会经过 guest 的 `kwnet` XDP 或该接口的 TC。对 `SO_ATTACH_BPF` 和 `SO_ATTACH_REUSEPORT_EBPF` 检查宿主回调拒绝错误及无宿主 FD 副作用。`net/socket.c` 有公共 cgroup sockopt 调用，`net/kwsock.c` 自行实现 bind/connect/sendmsg 等操作，逐项记录实际命中，禁止将 guest INET 栈的策略覆盖结论套到直连。回归 [网络命名空间](native/tests/native-proxy/interfaces.py) 和 [原生套接字](native/tests/native-proxy/sockets.py)。
- **模拟用户程序与原生代理。** 同一测试程序逻辑先通过 guest 直接执行，再验证 P4 的代理路径。分别检查 bpf FD、嵌套用户指针、netlink 属性中的 FD、netns/cgroup 目标和 socket 选项中的 FD。使用无效 FD、关闭后复用的编号、短缓冲区和错误旧程序做负例。区分程序加载失败与挂载参数转发失败。
- **多个挂载点串联。** 使用单个带标记、无分片的 UDP 数据报，分别在 XDP、TC ingress、Netfilter LOCAL_IN 和接收 socket 记录命中。先全部放行，再逐次只在一个点丢弃，核对下游计数和最终接收。另测 guest 主动发包的 TC egress、XDP_TX 和重定向，三者不可共用同一计数预期。打开 GRO/TSO 后按数据内容与字节范围核对，避免假设每层包数相等。
- **JIT 与平台。** 两架构均对 B01–B11 运行解释器和 JIT 对照，程序加载后读取实际 JIT 状态。iOS 复用 AArch64 ELF，跑 guest 侧解释器路径，覆盖 XDP dispatcher、socket filter、TC、cgroup 及 seccomp。原生代理只在有对应运行环境的平台执行。不能把解释器回退记录为 JIT 通过。

### 8.4 补充对照与范围外测试

| 范围 | 单独测试的触发条件与验收 |
| --- | --- |
| veth、bridge | veth 用作 XDP 对照和 redirect 对端。若启用 bridge 转发，核对 ingress ifindex、目的设备和重复命中。TUN/TAP 的独立验收见 N05 |
| 跟踪与 perf | `arch/wasm` 有 `HAVE_SYSCALL_TRACEPOINTS`，缺少 `HAVE_PERF_EVENTS` 等架构支持。`BPF_EVENTS` 还依赖 perf 和 kprobe 或 uprobe 事件。完整跟踪和 Stack Trace Map 暂缓 |
| tracing、perf、BPF LSM、struct_ops、freplace | 逐类核实 BTF、事件源、JIT、trampoline、异常和权限依赖。未支持时验证拒绝，无动态代码副作用 |
| io_uring 与共享映射 | 试验配置中 `IO_URING_BPF=y` 但 `IO_URING` 关闭。启用后分开验证请求过滤和 BPF ops。Arena 受 `VMALLOC_FLAT` 和 JIT 地址访问要求限制，避免从第 6.1 节测试通过推断兼容性 |

### 8.5 测试产物与判定

建议在 [native/tests/](native/tests/) 下集中放置 guest 加载器、宿主二层注入设备、回归脚本和期望结果。每次运行记录配置、架构、vCPU、宿主后端、用户程序模式、挂载类型、接口或 cgroup、程序及 link ID、实际 JIT 状态、输入序号、各层计数、错误码和清理结果。以最小指令程序为基线，另跑 libbpf 工具链兼容性用例，避免把缺少 BTF 或工具误判成驱动问题。

### 8.6 首版新增功能的实施与验收

#### 执行模式与通过条件

| 执行要求 | 交付范围 | 判定方式 |
| --- | --- | --- |
| 无需 JIT | M01–M08、N01–N10、D01–D07、RB-01 至 RB-05、UR01 | Map、映射和构建产物分别在关闭及开启 JIT 的环境验证。能执行 BPF 程序的用例必须用同一对象对比解释器与实际 JIT，iOS 执行解释器组 |
| 仅 JIT | J01–J03、UR02–UR03 | x86-64、AArch64 均须启用 JIT 后重新加载并执行成功。关闭 JIT 或宿主禁止动态代码时，加载相同的必需 JIT 程序应失败，保留验证日志并确认无新代码发布。iOS 跑拒绝用例 |
| 按程序组合判定 | 含回调、子程序和尾调用的自定义程序 | `kernel/bpf/fixups.c` 拒绝最终仍有函数指针回调的解释执行程序，也拒绝同时有子程序和可达尾调用的组合。单独尾调用、普通子程序可解释执行。`bpf_loop` 以优化后是否还需回调为准。`bpf_for_each_map_elem` 和定时器回调属于相关限制，单独记录探测结果 |

两架构均覆盖 UP 和 SMP，跨核断言仅在 SMP 执行。用有权限的 `BPF_OBJ_GET_INFO_BY_FD` 核对 `jited_prog_len` 并检查程序输出。编译了 JIT 后端或 sysctl 非零都不足以判定通过。测试关闭开关后重新加载，旧程序按第 3.1 节保持原状态。JIT 专用程序在代码分配失败时也应拒绝加载。

模拟用户程序先测，Linux 原生进程在 P4 后复跑涉及用户态接口的用例。代理逐命令转换 FD、嵌套指针、批量游标、netlink 属性和 ioctl 参数。对 `MAP_SHARED`、`MAP_FIXED`、poll/epoll 单独验证实时可见性、权限和引用寿命。每组均记录权限不足、错误参数、解除挂载、进程退出和重复运行的结果。任何必测路径未完成都标为未通过。

#### M　Map、程序测试和运行统计

| 编号 | 实施步骤 | 验收标准 |
| --- | --- | --- |
| M01 | 复用 `hashtab.c` 的 LRU Hash、LRU Per-CPU Hash 和 RHASH。创建小容量表，RHASH 使用 `BPF_F_NO_PREALLOC`，跨 CPU 插入、查询、删除 | 超容量插入后 LRU 仍能接收新键，容量受限且未淘汰键的值正确。Per-CPU 值独立。RHASH 扩容和删除后与参考集合一致 |
| M02 | 创建带 `BPF_F_NO_PREALLOC` 的 LPM Trie，按网络字节序写入重叠 IPv4/IPv6 前缀，再从 XDP 或 TC 查询 | 默认、精确和最长前缀匹配均正确。删除最具体前缀后回退到上一级，无匹配时执行默认策略 |
| M03 | 分别以 `ARRAY_OF_MAPS` 和 `HASH_OF_MAPS` 持有同结构内表。填好新规则后替换外表引用，并关闭旧内表 FD | 同一包只查一次外表，所有结果来自同一版本。并发替换无半组规则，布局不兼容的内表被拒，旧引用可回收 |
| M04 | 为两个方向各建定长 Queue 或 Stack。用户态用更新、查找、查找并删除，程序用 `push/pop/peek`。用触发包让程序取命令并返回结果 | FIFO/LIFO 顺序正确，peek 不删除，空满和覆盖行为符合标志。并发核对序号和成功操作数。iOS 能完成一轮命令与响应 |
| M05 | 创建 Bloom Filter，用户态和 BPF 程序分别插入与查询固定集合 | 所有插入成功的值均命中，统计未插入集合的误判率。验证不支持的删除被拒，不以零误判为通过条件 |
| M06 | 为 Hash 和 Array 接入批量查询、更新，为 Hash 增加批量删除和查询并删除。处理 `in_batch/out_batch`、键值数组及双向 `count` | 多批遍历稳定集合无漏项或重复。末批返回 `ENOENT` 时仍处理已返回元素。验证小缓冲区、部分成功数量和不支持的操作 |
| M07 | 接入 [BPF_PROG_TEST_RUN](https://docs.kernel.org/bpf/bpf_prog_run.html) 及其别名 `BPF_PROG_RUN`。为 XDP、TC、socket filter 准备固定报文和适用的上下文，另测带 `BPF_F_SLEEPABLE` 的最小 `BPF_PROG_TYPE_SYSCALL` | 核对各类型支持的返回值、报文、输出长度和 Map 副作用。错误上下文及 syscall 程序缺少必要标志时被拒。显式执行无法替代真实挂载或系统调用跟踪 |
| M08 | 关闭全局统计，在隔离 VM 内以 `CAP_SYS_ADMIN` 调用 `BPF_ENABLE_STATS(BPF_STATS_RUN_TIME)`，保留两个独立统计 FD，分批触发固定次数的 socket filter | `run_cnt` 增量与触发次数一致，足量调用后 `run_time_ns` 增长。关掉一个 FD 仍统计，最后一个引用关闭后停止新增。无权限时被拒 |

#### N　网络程序、设备与路由

先合入第 3.1 节配置，复用 `net/core/`、`net/strparser/`、`drivers/net/` 和对应协议栈实现。每个用例建立独立的 guest 网络环境，先记录未挂载结果，再挂载、触发、核对实际接收端并卸载复测。宿主直连不计入通过。

| 编号 | 实施步骤 | 验收标准 |
| --- | --- | --- |
| N01 | 建立两对 TCP socket，分别按整数槽位和自定义键填充 SOCKMAP、SOCKHASH。挂载 `SK_MSG`，用对应 redirect helper 做放行、拒绝和转发 | 接收端、顺序和字节数符合判决。删除或替换条目、关闭对端、施加背压后无错误转发或引用残留 |
| N02 | 在两类 socket Map 上分别接入 `SK_SKB` 的 stream parser、stream verdict，另建独立 skb verdict 测试。用长度前缀构造拆包和粘包 | 每个完整消息只判决一次，不完整消息等待后续数据。核对放行、丢弃和重定向。冲突的两种 verdict 挂载被拒，解绑后恢复 |
| N03 | 在 netns 挂载 Flow Dissector，先用测试报文核对解析结果，再以实际调用流解析器的分类或哈希操作触发 | 检查 IPv4/IPv6 五元组、VLAN、分片和回退。验证初始与子命名空间挂载冲突，卸载后恢复默认解析 |
| N04 | 在 cgroup v2 挂载 AF_UNIX 的 connect、sendmsg、recvmsg、getsockname、getpeername。用适用的流或数据报 socket，分别测试文件路径和抽象地址 | 各钩子独立命中。对可拒绝的操作验证拒绝及调用方结果，其他钩子核对地址和计数。对照 cgroup 不受影响。路径改写另见 J02 |
| N05 | 建立多队列 TUN 和 TAP，分别用 `TUNSETFILTEREBPF`、`TUNSETSTEERINGEBPF` 传入 socket filter FD，测试应用读取方向。用 `-1` 解绑 | 核对放行、丢弃、截断长度及目标队列，错误程序类型被拒，解绑后恢复。与 kwnet 单队列分开验收 |
| N06 | 通过 rtnetlink 给测试路由挂载 `LWT_IN`、`LWT_OUT`、`LWT_XMIT`，分别触发入站、本地发出与发送路径 | 各方向计数与路由选择一致，实际报文改写和接收结果正确。无关路由不命中，删除路由释放引用 |
| N07 | 启用 IPv6 段路由并配置 `seg6local End.BPF`，挂载 `LWT_SEG6LOCAL`。注入有效 SRH 及不符合路由条件的报文 | 校验命中、活动段、下一跳和最终报文。错误输入不产生成功转发，撤销路由后不再命中 |
| N08 | 创建 netkit 设备对，分别在 primary 和 peer 挂载程序。测试 L2/L3、执行顺序、link 替换和删除 | 双向放行与丢弃均由指定端控制，替换后旧程序不再命中，删除设备后无陈旧挂载 |
| N09 | 通过 xtables `xt_bpf` 匹配加载 socket filter，分别使用程序 FD 和 bpffs 固定路径。对比 B10 的 Netfilter link | 匹配与未匹配流量的规则计数和最终动作正确。非法类型或路径被拒，删规则及解除固定后引用可释放 |
| N10 | 在 XDP 和 TC 测 FIB、MTU、TCP/UDP socket 查找及引用释放。TC 再测校验和修复、`redirect_neigh`、`redirect_peer` | 核对路由结果、实际对端、字节和校验和。无路由、邻居未解析、超 MTU 及查找失败按预期回退或丢弃 |

#### D　共享内存、BTF 与调试接口

| 编号 | 实施步骤 | 验收标准 |
| --- | --- | --- |
| D01 | 为普通 Array 启用 `BPF_F_MMAPABLE`。检查 `arraymap.c` 的 `array_map_mmap_fault()`、flat 页对齐和复合页引用。若分配器不能保证独占完整页，改为专用清零页分配和匹配释放 | 用跨页数组验证用户写入后 BPF 可见，反向更新也可见。越界、只读升权被拒。关闭 FD 后映射仍有效，解除最后映射后回收，无元数据泄露 |
| D02 | 将 pahole、resolve_btfids 和第 3.1 节 BTF 配置接入 Native 构建。检查完整链接、BTF ID 修补、打包和 iOS 转换后内核可读的 BTF。记录镜像和启动内存增量 | 各目标从 guest 读取 `/sys/kernel/btf/vmlinux`，libbpf 可解析并找到已知结构、字段及目标函数。用实际构建的类型布局比对偏移，单个对象 BTF 或外部文件不替代此项 |
| D03 | 通过 libbpf 加载带 `.BTF.ext` 的同一 CO-RE 对象，使用字段偏移、大小、类型存在性重定位。选择不触发故障探测访存的字段常量并把结果写入 Map | 在两架构对照 D02 的目标布局，输出值与重定位一致。用 `btf_custom_path` 的测试夹具验证可选字段缺失时回退、必需字段缺失时失败。独立排除 kfunc 和探针依赖 |
| D04 | 在 Native 且未编入 `bpf_trace.o` 时为 `bpf_get_trace_printk_proto()`、`bpf_get_trace_vprintk_proto()` 提供实现。复用上游参数校验、`bpf_bprintf_prepare()` 与 cleanup，保留 GPL 和权限检查，限速写入 guest 日志 | 原版 `bpf_printk` 宏的短参数、变参及教程用例均可加载并输出正确值。非法格式和权限不足按上游语义拒绝，高频并发有界且不影响转发。验收读取 guest 日志，依赖 `trace_pipe` 的工具仍不支持 |
| D05 | 通过 libbpf skeleton 加载对象自带 BTF 的 `.rodata`、`.data`、`.bss`，实现普通 Array 映射、`MAP_SHARED` 与 `MAP_FIXED` 重映射及冻结 | 加载前设置常量，检查初始化值、零值、双向更新、地址稳定性及冻结后写入失败。退出后重新加载不保留旧状态 |
| D06 | 使用带整型键和对应值 BTF 的 `SK_STORAGE`、`TASK_STORAGE`、`CGRP_STORAGE`，设置 `BPF_F_NO_PREALLOC` 和 `max_entries=0`。分别用 socket FD、pidfd、cgroup FD 读写删除。在 SOCK_OPS 中对完整 socket 用存储 helper 更新值 | 每类对象独立读回，错误 FD 类型或缺失类型信息被拒。核对 socket 两端状态，销毁对象并复用 FD 后无旧值。区分 `CGRP_STORAGE` 与旧 `CGROUP_STORAGE` |
| D07 | 在缺少 `BPF_EVENTS` 时为 `bpf_get_current_task_btf` 的弱原型补齐与上游一致的 helper，保留可信任务类型和权限约束，禁用不适配的架构内联。用当前任务调用 `bpf_task_storage_get/delete`，从当前进程的 pidfd 交叉核对 | 解释器和 JIT 均能在进程上下文中完成创建、更新、删除，其他任务看不到该值。任务退出后释放存储。新式 cgroup 存储若通过 kfunc 取得指针，另按 J03 验收 |

#### J　必须实际启用 JIT 的程序

先通过 P2、P3 的函数地址和调用约定测试。`kernel/bpf/verifier.c` 的 `bpf_add_kfunc_call()` 要求内核 BTF、JIT 请求、后端支持及 GPL 兼容性。两架构上游 `bpf_jit_supports_kfunc_call()` 均返回真。移植时复用上游按程序类型注册和检查 kfunc 的逻辑，核对参数、返回值、栈对齐、远调用与引用释放。只对实际注册且符合第 3.3 节能力边界的函数开放调用。

| 编号 | 实施步骤 | 验收标准 |
| --- | --- | --- |
| J01 | 在 XDP 与 TC 上分别调用已注册的 `bpf_dynptr_from_xdp`、`bpf_dynptr_from_skb`，读取已知报文并回写摘要到 Map | 两架构的实际 JIT 结果与输入一致。错误程序类型、未注册目标及不兼容许可证被拒。这里的 kfunc 与第 6.1 节的 Ring Buffer dynptr helper 分开测试 |
| J02 | 在 N04 的 AF_UNIX connect 钩子调用 `bpf_sock_addr_set_sun_path`，将测试地址改到另一个监听端 | 仅新地址的监听端接受连接，非法长度失败，卸载后恢复。无 JIT 时 N04 的常规判决仍可用 |
| J03 | 在注册了相应 kfunc 的 TC 程序中用 `bpf_cgroup_from_id` 取得 cgroup，调用 `bpf_cgrp_storage_get/delete` 后配对 `bpf_cgroup_release`。另以 `bpf_task_from_pid` 和 `bpf_task_release` 覆盖任务指针 | 用 D06 的 FD 接口交叉验证值。不存在的 ID 走空值路径，遗漏释放的程序被验证器拒绝。并发退出和卸载后无残留引用 |

第 6.2 节的 UR02、UR03 也属于本组。它们依赖函数指针回调，即使程序未调用任何 kfunc 也需要 JIT。D06 的 Map 系统调用和 D07 使用的普通 helper 不受此限制。

## 9. 实施顺序与验收

| 阶段 | 主要任务 | 通过条件 |
| --- | --- | --- |
| P0 | Native 专用配置，解释器基线，最小 guest 测试程序 | 两架构 UP/SMP 完整链接与启动。验证器拒绝非法程序，Hash/Array Map 可读写，socket filter 和 cgroup device 生效，seccomp 回归通过 |
| P0a | 内核向模拟用户程序输出 Ring Buffer 事件，依赖 P0 | 先通过 RB-01 至 RB-04 的解释器和 socket 用例，P5b 补齐网络与 JIT 组合 |
| P1 | 代码池、权限、配额、缓存同步与回收 | 分配、发布、调用、释放均通过。权限拒绝、内存不足、重复装卸和多 VM 隔离可验证 |
| P2 | x86-64 JIT，先 Hybrid 后 Native-Only | 验证真实 JIT 执行、helper 栈对齐、相对调用范围、子程序和间接尾调用。SMP 并发加载、运行、替换和卸载通过 |
| P3 | AArch64 JIT，可在 P1 后与 P2 独立推进 | 真机验证远近调用、函数指针、原子操作、跨核指令可见性。检查生成代码中无不适用的特权指令 |
| P4 | 原生系统调用代理，可在 P0 后独立推进 | 原生程序能创建 Map、加载、查询、挂载和关闭程序。验证无效指针、错误 FD、日志截断及退出清理 |
| P4a | Linux 原生进程消费 Ring Buffer，依赖 P0a 和 P4 | 独立通过 RB-05 |
| P5a | kwnet Native XDP，在 P0 后按 X0–X5 推进，解释器先行 | XDP-01 至 XDP-08 覆盖挂载、所有动作、双向重定向、边界和资源回收。通过后再宣布驱动级支持 |
| P5b | 与 P2/P3/P4 集成，完成网络、平台与性能回归 | XDP-09、XDP-10、B01–B11 和第 8.3 节组合通过。第 8.4 节按配置单列结果。新增必测项按 P7a–P7e 验收。记录加载延迟、吞吐、CPU 和代码池占用 |
| P6a | AF_XDP 复制模式 A0–A3，P0 后可先用 Generic 验证，DRV 依赖 X3 | 模拟用户程序通过 XSK-01 至 XSK-06。使用物理连续多页 UMEM 和 kwnet 队列 0 验证收发，验证离散页注册失败及资源回收 |
| P6b | Linux 原生进程代理 A4，依赖 P4 与 P6a | 证明用户地址、共享环、固定页与释放语义正确，原生进程独立通过 XSK-01 至 XSK-06。列出分配器和兼容性限制 |
| P6c | xdp-tutorial 原程序兼容，按第 7.5 节分用户程序模式验收 | 以 16 MiB 连续 UMEM 验证 T01–T03，明确所需启动环境。T04 按课程列出通过、条件支持和未支持项 |
| P7a | P0 后接入 Map、单测、统计和共享 Array。无需等待 JIT | M01–M08、D01、D06 的用户态访问通过。验证批量参数、FD 生命周期和错误路径 |
| P7b | P0 后接入 BTF 工具链、libbpf 和调试 helper。共享全局变量依赖 D01 | D02–D07 通过，含 D06 的程序侧更新。T04 复用 D04 的调试输出验收 |
| P7c | P0 后合入网络配置，先用 veth 和独立 netns，再与 P5a 的 kwnet 集成 | N01–N10 分别通过。对适用于 kwnet 的 XDP 和 TC 路径核对实际收发 |
| P7d | P0a 后实现反向映射，P2/P3 后接入回调，D02 和 D06 后验证 kfunc | UR01 先独立通过。两架构实际 JIT 通过 UR02、UR03 和 J01–J03，禁用 JIT 后拒绝对应程序 |
| P7e | P2/P3/P4 和 P7a–P7d 集成，完成第 8.6 节全矩阵 | 按架构、UP/SMP、用户程序路径和实际执行模式提交逐项结果。iOS 真机通过无需 JIT 的用例及 JIT 专用程序拒绝测试。不得用模拟用户程序替代 Linux 原生代理结果 |

P7a–P7d 根据依赖提前实施，编号用于跟踪验收，均无需等待 AF_XDP 完成。P7e 是首版交付的必要条件。

### P0　解释器验收

[kwbpf.c](guest/src/test/kwbpf.c) 仅随 Native 测试镜像链接进 `kwtest`。以 `console=hvc0 rdinit=/usr/bin/kwtest -- ebpf` 启动独立 VM，在 PID 1 中用原始 `bpf()` 系统调用验证以下行为。

1. 仅有 `exit` 的非法程序返回 `EACCES`，日志指出 R0 未初始化。Hash 和 Array 更新后读回预期值，删除 Hash 键后查询得到 `ENOENT`。
2. socket filter 挂上后关闭程序 FD，程序仍可通过 helper 查询 Array。更新元素前后分别放行、丢弃数据报，解绑后恢复收包。cgroup v2 device 程序使打开 `/dev/null` 从成功变为 `EPERM`，解绑后恢复。
3. 两个程序分别查询 `BPF_OBJ_GET_INFO_BY_FD`，检查程序类型、ID、翻译长度和 `jited_prog_len=0`。再运行现有 seccomp 的 filter、kill、strict 回归。宿主同时检查用例标记、失败计数、SMP 实际 CPU 数、栈保护和关机状态。

桌面宿主构建库和内核后运行 `node native/build.mjs test-c`。OrbStack 运行 `native/linux-arm64.sh test-c`。iOS 使用同一对 AArch64 ELF，设置开发团队和设备后分别运行 `hosts/ios/build.sh up --reuse-elf`、`hosts/ios/build.sh smp --reuse-elf` 和 `hosts/ios/device.sh ebpf`。x86-64 Native-Only 单独执行 Linux 启动回归，原生进程的 `bpf()` 转发在 P4 验收。

**实测（2026-12-28）**　Linux 7.3.4，Clang 21.1.8，Zig 0.16。每个平台每种配置各启动一次独立的 eBPF 测试 VM。下表 10 组均返回零失败，socket filter 与 cgroup device 的翻译长度分别为 72、16 字节，JIT 长度均为 0。对照组使用未合并 Native 片段的 x86-64 Hybrid 内核，非法程序加载在 UP 上返回 `ENOSYS`，在 SMP 上返回 `EINVAL`，均未进入通用验证器，原有 seccomp 检查均通过。

| 宿主 | 内核 | UP | SMP（2 vCPU） |
| --- | --- | --- | --- |
| WSL2 Ubuntu 26.04、Windows x64 26200 | x86-64 Hybrid | 均通过 | 均通过 |
| OrbStack Linux arm64、macOS 26.6.2 | AArch64 | 均通过 | 均通过 |
| iPhone SE 第三代，iOS 27.0.1，256 MiB guest RAM | 同一 AArch64 ELF 转为签名 Framework | 通过 | 通过 |

三端 AArch64 输入 ELF 的 SHA-256 一致。UP 为 `c01961a2682eea8f333493eb6d2f2deab95346f9f954f2b8939b94269f9b4913`，SMP 为 `b1aff7753754ff715a7fbab200440e45388541afa98ffe40d59808bc7d3f384a`。此时未编入 JIT，运行时禁用策略仍须在 P3 验证。

另在 WSL2 加载匹配宿主的 `unkernel.ko` 后运行 `native/tests/native-proxy/native-only-p3.sh`。x86-64 Native-Only UP 和双核 SMP 完成启动，模式选择、系统调用 ABI、多线程 exec 和 exit_group 回归均通过。六份 Native ELF 均通过最终配置和未解析符号检查。

### P0a　正向 Ring Buffer 验收

使用含 Native flat Ring Buffer 实现的 `KSRC`，构建机需有 libelf 和 zlib 开发头。Native 测试镜像从该树的 `tools/lib/bpf` 编译未修改的 `ringbuf.c`、`bpf.c`、`libbpf.c` 和 `libbpf_utils.c`，只链接测试需要的部分。桌面端运行 `node native/build.mjs test-ebpf`，OrbStack 运行 `native/linux-arm64.sh test-ebpf`，iOS 运行 `hosts/ios/device.sh ebpf`。三者均以 `kwtest -- ebpf-ring` 执行 P0 和 [kwring.c](guest/src/test/kwring.c)。`test-c` 中的 `kwtest -- ebpf` 保留为独立 P0 基线。

**实测（2026-12-28）**　沿用 P0 的五个宿主、编译器和 UP/SMP 配置，每组一次。10 组均通过 RB-01 至 RB-04 的解释器和 socket 用例以及 P0 回归。另在 WSL2 复测 Native-Only UP/SMP 启动和 ABI。AArch64 三端共用的 ELF SHA-256 为 UP `69889be8c3f1c4ccf985bf4eccbd1afc35debeb4fe11e02acbc13b203b844fbe`、SMP `53ad0f90a808d1e555723dd4487aff1e0a644d1d4724179d70a38503a2553ae9`。

- 每个容量验证 32 条 output 和 1 条 dynptr 事件。4 KiB 环验证回卷、非对齐数据、丢弃、接近满环和两次预留后逆序提交，消费顺序与预留顺序一致。逆序提交由同一次程序调用确定性触发。
- 满环测试发送 259 个数据报，均收到。成功上报 255 条，Map 计数 4 次失败，消费后重新写入成功。验证默认、禁止和强制唤醒以及主动消费。
- 覆盖越界映射、写权限提升、子进程写只读页收到预期的 `SIGSEGV`、超出分配阶数、关闭 FD 后读事件。16 次带通知的装卸中，持有最后一个映射时 Map ID 仍有效，解除后查询均返回 `ENOENT`。

按 4 KiB 页计算，`alloc_pages_exact()` 需先分配整块并立即释放多余页。下表的计费值来自 guest 的 `/proc/self/fdinfo`，包含 Map 对象。

| 环容量 | 初始连续块 | 保留页数 | UP 计费字节 | SMP 计费字节 |
| --- | --- | --- | --- | --- |
| 64 KiB | 256 KiB | 35 | 143616 | 143640 |
| 256 KiB | 1 MiB | 131 | 536832 | 536856 |

### P1　宿主代码池验收

[代码池](native/memory/bpf_pool.c) 和 [物理内存](native/memory/arena.c) 一次预留。每个启用的 VM 在物理内存起点之前保留 16 MiB，独立于 guest RAM 和 GPA 范围。预留失败时退回普通内存分配。按宿主页独占分配，运行时在锁内检查所属 VM、块起点、原始长度及状态。只允许从不可访问变为 RW，再由 RW 发布为 RX，发布后同步指令缓存。释放撤销访问。VM 销毁时停止所有 vCPU 再收回代码，即使外部仍持有 RAM 引用。

**实测（2026-12-28）**　同 P0 平台和编译器。运行 `test-ebpf`，桌面四端各通过 UP、双核 SMP 的允许及禁用路径，共 16 组。每个允许路径通过 `kw.bpf_pool_test=1` 在同一地址发布、执行、释放 32 次，各 CPU 均读到当轮预期返回值。[宿主测试](native/tests/uk_bpf_pool_test.c) 同时创建两个启用 VM 和一个禁用 VM，检查宿主实际页权限、配额耗尽、跨 VM 操作拒绝、错误地址与长度、重复发布和释放、64 次复用清零、保留 RAM 引用时销毁 VM。

iOS 真机 UP、SMP 均主动请求该能力，Runtime 仍未创建代码池，内核验证禁用路径。全部 18 组同时通过 P0 与 P0a 回归。WSL2 另通过 Native-Only 启动与 ABI 回归。AArch64 三端输入 ELF 的 SHA-256 为 UP `38cbbc53ddd551a1decd928f41eab05288316c40e9358a47bdc0552fafa3de93`、SMP `17131289b5639342f54aab90df842a02e93498d914e3f950b5cbc9c29c9f241c`。P1 只执行固定测试指令。BPF 程序仍为解释执行，上游二进制分配、发布和 RCU 释放接口随 P2、P3 接入。

### P2　x86-64 JIT 验收

独立内核树的 `arch/wasm/kernel/bpf_jit_x86.c` 和 `bpf_timed_x86.S` 分别包含上游 x86 编译器和计时循环汇编。按 `KW_NATIVE` 选后端。Native 适配保留上游指令生成、分支收敛和子程序重定位。首次估算只计算调用长度，拿到镜像地址后检查有符号 32 位相对距离。根据保存寄存器和栈上传参数量在 BPF 栈下方补齐到 16 字节，间接尾调用使用相同深度恢复栈。

`bpf_memory.c` 接入 P1 的独占页，编译结束后一次性发布，随上游程序引用和 RCU 生命周期释放。关闭直接尾调用修补、私有栈、GS 寻址、Arena、trampoline 和 dispatcher，拒绝需要故障恢复的程序。计时循环的专用汇编调用只在请求 JIT 时生成，该形式要求编译成功。解释器使用普通循环计数。kfunc 按 P7d 单独开放和验收。

x86-64 构建 Hybrid 和 Native-Only 两套 UP/SMP ELF 后运行 `node native/build.mjs test-ebpf`。测试分两层。

- `uk_m1_test … ebpf-core` 在 Native-Only 内核启动时运行 `kw.bpf_jit_test=1`，完成后直接关机。每个在线 CPU 执行 15 个编译后的程序，覆盖保存 0–4 个寄存器的 helper 入口栈对齐、第六和第七个参数及 `arch_bpf_timed_may_goto`。另检查相对位移上下界和越界值。原生用户进程发起的 `bpf()` 仍由 P4 验收。
- Hybrid 的 `ebpf-jit` 同时执行内核自测和 [guest 测试](guest/src/test/kwjit.c)。关闭 JIT 后原有子程序继续执行，随后新加载的过滤器走解释器，重新开启 JIT 后该过滤器仍走解释器。先核对尾调用命中、替换和空槽的截包长度，再由一个进程收包，另一个进程反复加载、替换和关闭目标 FD。双核时分别绑定 CPU 1、CPU 0。对 socket、cgroup device 和每次 RB-01 至 RB-04 挂载读取 `jited_prog_len`。另跑宿主禁用和宿主允许但 sysctl 关闭两组对照。

**实测（2026-12-28）**　Linux 7.3.4、Clang 21.1.8 和 Zig 0.16。四份 x86-64 ELF 的 `bpf_int_jit_compile` 均为后端强符号，未启用 `BPF_JIT_ALWAYS_ON`、`BPF_JIT_DEFAULT_ON` 和通用 `EXECMEM`。各 ELF 均无未解析符号。

| 宿主 | UP 和双核 SMP 验收结果 |
| --- | --- |
| WSL2、Windows x64 | Hybrid 的宿主拒绝、sysctl 关闭和 JIT 开启三组均通过。子程序、尾调用、Map 过滤和 cgroup device 的 JIT 长度分别为 53、103、85、21 字节。每次 JIT 启动的 37 次 ring buffer 挂载都得到非零 JIT 长度。Native-Only 内核自测均通过，WSL2 另通过原生 ABI、多线程 exec 与 exit_group 回归 |
| OrbStack Linux、macOS arm64 | 宿主拒绝、宿主允许两组均通过解释器、代码池和 RB-01 至 RB-04 回归 |
| iOS 真机 | 使用相同的 AArch64 输入 ELF，拒绝代码池并通过解释器、seccomp、RB-01 至 RB-04 回归。输入 SHA-256 为 UP `84af0f5de398d41bfd5fa9a9375fc50418609cc88550e0f6a28516979d350a02`、SMP `92930bef4317c6220439d795682df24da9555b7ee549ea4da48108314250fbcf` |

另在 WSL2 和 Windows 的 Hybrid UP、SMP 各独立启动 5 次。20 次均通过，每次更新程序数组 128 次、删除 32 次。双核并发窗口内 WSL2 每次收到 5,037–9,649 个包，Windows 收到 2,970–3,776 个包。该数据用于确认并发执行，窗口长度随调度变化。

### P3　AArch64 JIT 验收

独立内核树的 `arch/wasm/kernel/bpf_jit_arm64.c`、`bpf_insn_arm64.c` 和 `bpf_timed_arm64.S` 编译上游 arm64 后端、指令编码器和计时循环汇编。专用头文件只对这两个 C 编译单元生效。远调用和 `BPF_PSEUDO_FUNC` 用固定四条指令构造完整 64 位地址。原子操作使用 LL/SC，屏障使用 DSB 和 ISB，获取 CPU 和当前任务的 helper 通过普通调用执行。关闭私有栈、直接 per-CPU 寻址、固件调用、异常恢复和在线修补。发布前逐条检查生成代码，拒绝 MRS、寄存器与立即数形式的 MSR、SMC 和 HVC。

[宿主测试](native/tests/uk_m1_test.c) 的 `ebpf-jit` 使用常规布局，`ebpf-far` 通过 `UK_CFG_FLAG_BPF_FAR_TEST` 在代码池与 RAM 之间额外预留 128 MiB 不可访问的地址空间。代码池仍为 16 MiB。内核自测核对实际调用距离，检查 BL 或 BLR 及一对独占访存指令，将函数指针传给 helper 回调，再在每个 CPU 上各运行 256 次。guest 复用 P2 的动态切换、子程序、尾调用替换、Map、cgroup 和 ring buffer 测试。

**实测（2026-12-28）**　Linux 7.3.4、Clang 21、Zig 0.16。OrbStack Linux 和 macOS arm64 的 UP、双核 SMP 都通过宿主禁用、sysctl 关闭、近调用和远调用四组测试。近、远调用的子程序 JIT 长度分别为 96 和 112 字节，实际目标距离分别为 25,890,684–26,907,524 和 160,108,412–161,125,228 字节。每次 UP 原子计数为 256，SMP 为 512。两类调用的每次 ring buffer 挂载均确认使用 JIT。

iPhone 真机 UP、SMP 使用相同输入 ELF 签名。主动请求代码池仍被拒绝，写入 `bpf_jit_enable=1` 返回 `EPERM`，读回为 0。每次查询的 39 个程序均为解释执行。两个 AArch64 输入 ELF 的 SHA-256 分别为 UP `2560a1cdb95ae2d192ff1471fea09b907723eb63745acd23594670c469626eba`、SMP `0b2ba335a1514188a1ae073761326630af8f76648c06cf95f6f07d1cf5982628`。WSL2 和 Windows 完成 P2 的 Hybrid 与 Native-Only 回归，WSL2 另通过原生 ABI、exec 和 exit_group 检查。六份 ELF 均链接目标架构的 JIT 强符号。

### P4　Linux 原生进程的基础代理验收

[宿主模块](native/module/guest_bpf.h) 复制原生进程的属性和嵌套数据。Map 操作先向 guest 查询键值长度，复制后由 guest 在持锁期间复核并执行。guest 在临时用户映射中重建指针，调用 Linux 的 BPF 系统调用实现。新建 Map 和程序先保留私有文件引用，日志写回成功、两侧预留同号 FD 后才发布。guest 本地 socket 接受 `SO_ATTACH_BPF`。宿主直连仍拒绝使用 guest BPF FD。

支持 Map 创建、冻结、单项读写、删除和下一键，程序加载、挂载、卸载及零初始化的基础对象信息查询。单帧有效数据为 65,248 字节。指令、许可证和函数及行号记录合计、键值输入合计及单次输出分别受此限制。应用可提供更大的日志缓冲区，实际日志超出一帧时按截断处理。程序 Map ID 和 BTF 字节支持二次查询，批量命令见 P7a。CO-RE 由用户态 libbpf 完成，代理不转发 `core_relos` 和 `fd_array`。Go 的 `AllowBPFJIT` 和 CLI 的 `--allow-bpf-jit` 只授予桌面 guest 开启 JIT 的权限，默认关闭。

**实测（2026-12-28）**　在匹配的 Linux 宿主模块、动态库和 Go CLI 构建后运行 `bash native/tests/native-proxy/ebpf.sh`。WSL2 的 Native-Only 和 Hybrid 共 8 组，OrbStack AArch64 共 4 组，均覆盖 UP、双核 SMP 和解释器、JIT 两种模式。OrbStack 一次性容器需要允许加载模块并放行 guest 启动所需的 mount 等系统调用。测试后卸载模块。

- Hash、Array、程序和 Map 元数据、按 Map 放行或丢包及解除挂载均通过。带 Map 的 socket 程序在两架构上解释执行时 JIT 长度均为 0，开启后 x86-64 为 85 字节，AArch64 为 132 字节。
- 非法程序、无效属性与键值地址、失效 FD、错误对象类型、16 字节日志截断与实际长度、1 MiB 缓冲区写回边界、日志写回失败后的 FD 回滚均通过。检查了 CLOEXEC、dup、编号复用、子进程与 PID 1 带未关闭对象退出。
- WSL2、Windows、OrbStack、macOS 和 iOS 真机均通过 P3 的 UP/SMP 回归。Windows、macOS 和 iOS 不运行 Linux 原生代理。iPhone 两次启动各查询 39 个解释执行的程序。AArch64 输入 ELF 的 SHA-256 分别为 UP `bd02293b43b6631918c7f31f9dcd25c770fc25f3ba423fb492e7eccb119a2680`、SMP `cd7a583fca16b3ef72939f514248de9893c8c9e1d009c067a5162c7c27522fb7`。

### P4a　原生 Ring Buffer 验收

Linux 开启原生进程代理时，[加载器](native/memory/elf_loader.c) 在启动前将 ELF 之后的空闲 RAM 设为共享匿名映射，保留私有内核镜像和 JIT 池。guest 用实际 Map 文件执行 mmap 校验，保留文件和可写映射引用。Runtime 校验 GPA 范围，[模块](native/module/guest_mmap.h) 仅固定两个位置页和一份数据页。VMA 将数据页映射两次，仅允许单独映射的消费者页可写。最后一个 VMA 释放时取消固定并通知 guest 释放引用。原生代理要求 Linux 宿主页为 4 KiB。

**实测（2026-12-28）**　[原生测试](native/tests/native-proxy/ebpf.sh) 从 `KSRC`（默认 `~/unkernel-linux`）编译上游 libbpf，复用 [RB-01 至 RB-04](guest/src/test/kwring.c)。WSL2 x86-64 Native-Only 和 Hybrid 8 组、OrbStack Linux AArch64 4 组均通过 RB-05，覆盖 UP、双核 SMP 与解释器、JIT。每组查询 39 个程序的执行模式，其中 37 个用于 ring buffer。两种模式各核对 234 次。

- 64 KiB、256 KiB 环的输出、查询和 dynptr，4 KiB 环的回绕、丢弃、乱序提交、背压及 poll/epoll 唤醒均通过。两个只读窗口实时一致，消费者推进后生产者能继续写入。
- 非法范围、写保护、固定地址映射、禁止追加执行权限及拆分 VMA 均通过。每组重复 16 次保留最后一个 VMA，关闭 Map FD 后按 ID 重新打开，解除映射后确认 ID 消失。
- WSL2 和 OrbStack 的 UP、双核 SMP 均通过普通文件映射和双 VM 生命周期回归。两个 VM 各持有 129 个映射，强制终止其中一个后另一个继续访问，最终活动映射数为 0。
- 五个平台均通过 P3 回归。iPhone 真机 UP、SMP 保持解释执行，输入 ELF 的 SHA-256 分别为 `503278b711c544c0bb19e7f2475f0ea2541831f255ccc803033e99daa0ed0e68`、`f9027ef48d1c99240c839fb2ebbd415bdec845500c09440fdd769f6a5dd3b81d`。

### P5a　kwnet 驱动级 XDP 验收

**实测（2026-12-28）**　[guest 测试](guest/src/test/kwxdp.c) 使用 rtnetlink 和 BPF link，读取真实程序 ID 和 ethtool 统计。[宿主测试设备](native/tests/uk_xdp_device.h) 只在 `xdp` 模式启用，使用 `kwnet.xdp_test=1` 触发一次零预算轮询、65 帧提交及首个 skb 分配失败。正常启动不注入故障。

WSL2、Windows、OrbStack、macOS 和 iPhone 真机 UP、双核 SMP 均通过 XDP-01 至 XDP-08。Windows 双核额外连续通过 8 次。每次出队 743 帧，其中 736 帧执行驱动程序、3 帧走未挂载或 Generic 路径，4 帧分别因分配失败、短帧、超长和长度变化提前丢弃。共创建 13 个 skb。宿主收到 76 次 TX 或重定向发送请求（含短写和失败）、64 帧批次测试和 128 帧并行普通发送。结束时队列为空。

- 实际检查默认模式、SKB 与 DRV 互斥、硬件拒绝、替换时旧 FD 不匹配、关闭 link、停启保留和 16 次停机换程序。非法返回 42 触发预期的单次提示。
- 单页下实测最大 MTU 3500。检查头尾调整、TC ingress 读取元数据、VLAN、IPv6、IPv4 与 UDP 错误校验和、TC egress 阻断普通发送时的 XDP_TX。覆盖 veth 双向重定向、独立 netns、DEVMAP、DEVMAP_HASH、直接 ifindex、空槽、目标 down 和 CPUMAP。双核由 CPU 1 向 CPU 0 转交目标帧。63、64、65 帧按序接收，连续满批 DROP 和长度变化后正常收包。
- 四个桌面环境各通过 [Go Device 测试](hosts/go/internal/netdev/xdp_test.go) 的 6 组 UP/SMP 与卸载配置组合。用绝对路径设置 `UK_XDP_BUILD`，指定当前动态库，执行 `go -C hosts/go test -count=1 ./internal/netdev -run TestXDPDevice`。这些是隔离设备的能力位测试，真实后端、JIT 和原生进程路径留给 P5b。
- iOS 输入 ELF 的 SHA-256 分别为 UP `6a238622ecbfab13519c3ca659339f6eaf86cba219b00af71adfb5859679c250`、SMP `b41470d668cdd596a2b48c8f97fc5a1518e73419bd193d6680e217e57999a802`。两个模式均无动态代码池。

### P5b　挂载点、网络路径和性能验收

2026-12-28，WSL2 和 Windows x86-64、OrbStack Linux 和 macOS AArch64 各跑 UP、双核 SMP 的解释器和实际 JIT。iPhone SE 真机 iOS 27.0.1 跑同一对 AArch64 ELF 的解释器，确认代码池为空。UP 和 SMP 的 SHA-256 分别为 `9436d735e2bfed84ee3b1a1b0c0f3761f80c6ec73b82b75b50a16d9028770aa3`、`b523032f27e63a0f94c41b9e6d520f25694513e3e78f905fb41c69c2a2f77698`。

- [共用挂载点用例](guest/src/test/kwhooks.c)覆盖 B01–B10。原生代理增加 bpffs、link、查询数组、AF_PACKET、经典过滤器和 ethtool 统计。WSL2 的 Native-Only 和 Hybrid 各 4 组、OrbStack 的 AArch64 共 4 组均通过。模拟用户程序绑核核对 Per-CPU 分布，原生代理核对总和。递归尾调用加空槽、替换和删除共计 37 次。关闭监听者后先验证 socket cookie 从 Map 消失，再检查回退。
- TC ingress 和 egress 各测 cls_bpf、act_bpf 和 TCX，检查 mark、实际接收接口、丢弃、程序顺序、错误旧 FD、短数组、替换、删除 qdisc 和释放。桥接单独验证 ingress ifindex。路由测试分离桥接、IPv4 和 IPv6 命名空间，先用独立以太类型确认 veth 收发。Netfilter 三个优先级在 DROP 时计数为 1/1/0，解除中间 link 后累计 2/1/1。xtables BPF match 单独见 P7c 的 N09。
- [XDP 串联测试](guest/src/test/kwxdp.c)在 XDP、TC ingress、Netfilter LOCAL_IN 和 UDP socket 逐层计数。全部放行时收到标记数据，逐一丢弃时只命中丢弃点及其上游。每组桌面和手机完整测试共收 7918 帧，宿主核对 1100 次 TX 或重定向、64 帧批次和 128 帧并行发送。Linux 原生进程另用 [Go 设备](hosts/go/xdp_linux_test.go) 验证 13 帧、link 替换及串联路径。
- 在 `--syscall-netns=worknet` 实测 IPv4 TCP、UDP。直连的 cgroup setsockopt 和 getsockopt 分别命中 3 次和 1 次。创建、bind、connect、UDP sendmsg/recvmsg、SKB 双向和释放计数为零。`SO_ATTACH_BPF` 和 `SO_ATTACH_REUSEPORT_EBPF` 均返回 `ENOPROTOOPT`，原 socket 仍可收发。B11 的 guest seccomp 覆盖 errno、fork 后 exec 继承、终止和严格模式。两套 Linux 环境均通过 interfaces、sockets 和 compat 的 UP/SMP 回归，包括 seccomp 跨执行模式限制。
- 四个桌面环境各通过 Go NAT 和 WebTransport 的实际 ARP 放行、丢弃和解绑，另用 Go Device 与 [Node NetDevice](test/native-xdp.test.ts) 的三组能力位验证 VLAN、IP、校验和与 TX。Node 同时运行两台 VM，以相同 Map ID 写入不同值并独立读回。当前无 BPF_EVENTS、BPF LSM 和 io_uring。kprobe、tracepoint、perf、tracing、LSM 和无目标的 freplace 探测返回 EINVAL，struct_ops 探测返回 524。未据此认定支持跟踪、Arena 或 io_uring。

**XDP-10 测量**　隔离二层设备每组 32 批，每批 32 个 64 字节帧，合计复制进入 guest 65536 字节。每次记录加载耗时、pps、最慢批次、宿主进程 CPU、批次结束时 VM 代码池占用、驱动 skb 分配和策略丢弃数。Windows CPU 使用进程周期，其余平台使用微秒。已挂载的 DRV PASS、Map 计数及 Generic 各分配 1024 个 skb，DROP、TX、REDIRECT 在 kwnet RX 各分配 0 个。DROP 准确丢弃 1024 帧。接收路径等用户态读完，DROP 和 TX 等驱动计数，不同完成条件的吞吐不宜直接比较。

| UP 实测 pps | 原配置无通用 BPF | 新配置未挂载，解释器 | DRV PASS 解释器 | DRV PASS JIT | JIT 加载 µs | JIT 最慢批 µs | JIT CPU | JIT 池 KiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| WSL2 | 1592468 | 1571545 | 1531927 | 1549078 | 38.99 | 30.60 | 663 µs | 12 |
| Windows | 1447349 | 946483 | 1312652 | 1332639 | 14.70 | 31.70 | 3011462 周期 | 12 |
| OrbStack | 1014264 | 175222 | 312111 | 266020 | 123.75 | 172.16 | 3859 µs | 16 |
| macOS | 636024 | 445023 | 416938 | 412570 | 77.00 | 104.00 | 2462 µs | 48 |
| iOS | 1013861 | 158073 | 264462 | 禁用 | — | — | — | 0 |

原配置以未合入 Native BPF 片段的内核运行 `xdp-control`，没有驱动统计，skb 数记为不可用。新配置的未挂载测量在完整测试后执行，重定向对端仍有程序。单轮短样本中 OrbStack 和 iOS 的未挂载吞吐明显低于独立启动的对照，需同一启动状态下多轮复测才能归因。代码池数字包含其他已加载和待回收程序。

复测用 `node native/build.mjs test-ebpf`、`node --test test/native-xdp.test.ts` 和真机 `hosts/ios/device.sh ebpf`。设置 `UK_XDP_BUILD` 为绝对构建路径并选定当前动态库后，执行 `go -C hosts/go test -count=1 -run 'TestXDP(Device|Backends)' . ./internal/netdev`。WebTransport 需要测试 TAP。Linux 加载对应代理模块后执行 `bash native/tests/native-proxy/ebpf.sh`。

### P6a　模拟 AArch64 用户程序的 AF_XDP 复制模式

[kwxsk.c](guest/src/test/kwxsk.c) 使用系统调用和内核 UAPI，桌面由 `node native/build.mjs test-ebpf` 执行 `xsk` 和 `xsk-jit`，真机由 `hosts/ios/device.sh ebpf` 执行 `xsk`。通信对端是隔离的[二层测试设备](native/tests/uk_xdp_device.h)。此项只覆盖模拟用户程序。Linux 原生进程的地址共享和大块 UMEM 分配分别由 P6b 和 P6c 验收。

2026-12-28，XSK-01 至 XSK-06 在 WSL2、Windows、OrbStack Linux 和 macOS 的 UP、双核 SMP 上通过解释器和 JIT 验证。iPhone SE 真机 iOS 27.0.1 在 UP、双核 SMP 上通过解释器验证，无代码池。真机和 OrbStack 使用相同的 AArch64 ELF，UP 的 SHA-256 为 `a40803606a5ea1a09956aa0c597d5c83d3c578b3ae80e3d0f9f6cabbef72b48c`，SMP 为 `b4e16c44b72c73c3d67a223ad20536890eb6679295508a612dec6e0923cb85d0`。测试程序的 `jited_prog_len` 在解释器为 0，x86-64 JIT 为 99，AArch64 JIT 为 128。每轮设备注入 112 帧，收到 90 个 TX，错误和待收均为 0。固定和释放累计数在注册测试后均为 50，整轮结束后均为 80。按 CPU 和执行模式分别重复，WSL2 共 40 轮，Windows 共 48 轮。

- **XSK-01、03**　通过 netlink 核对 Generic 和 DRV 的模式与程序 ID，读取 `jited_prog_len`。显式 `XDP_COPY` 和默认绑定均检查 `XDP_OPTIONS`。程序按协议、标记和接收队列选择 XSKMAP。分别核对空槽、未选流量、错误设备、错误队列、换项和删除后的结果。拒绝共享 UMEM、非对齐 chunk、多缓冲区和强制零拷贝。
- **XSK-02**　测试程序用特权 `pagemap` 选择页帧，以 `mremap` 排列四个连续页和两个倒序页，再读回核实。这只用于构造测试输入。两页锁页配额下，交替提交倒序页和部分不可访问的区间各 16 次，均返回 `ENOMEM`。同一 FD 随后成功注册两页，超过配额返回 `ENOBUFS`。四环检查 UAPI 偏移、初始值、越界和非法长度，另用九页 RX 环验证 TX 映射失败、关闭 FD 后两份共享映射仍然一致。
- **XSK-04、05**　单页和四页 UMEM 分别验证 2048、4096 字节 chunk，遍历每个 chunk，覆盖仅 RX、仅 TX 和双向收发。两项的 RX、TX、COMPLETION 环反复回绕。等待 `XDP_STATISTICS` 报告 FILL 空、RX 满，COMPLETION 满时验证 `EAGAIN`，检查非法描述符、唤醒标志、poll 和 sendto 恢复。宿主逐字节校验实际 TX，用户程序独立核对每次完成地址。
- **XSK-06**　验证网卡 down/up、关闭 FD 后解除映射、子进程被 SIGKILL 后重绑。读取 `/proc/vmstat` 的固定页计数，SMP 先通过 `stat_refresh` 汇总各 CPU 差值。

### P6b　Linux 原生进程的 AF_XDP 验收

原生应用先在 guest 打开 `/dev/kwumem`，使用 `O_RDWR | O_CLOEXEC`。第一次以偏移 0 调用 `mmap(PROT_READ | PROT_WRITE, MAP_SHARED)`，分配一个按页清零的连续区间。一个打开的文件描述对应一块内存，可再映射其中的页对齐子区间。设备节点权限为 0600。默认伙伴分配上限是 4 MiB，碎片化时更小的申请也可能失败。16 MiB 另见 P6c。

注册仍用标准 `XDP_UMEM_REG`，传入用户指针。整个区间须在当前 VM 的同一个可写 UMEM 映射内。普通宿主堆或匿名内存返回 `EOPNOTSUPP`，只读和越界区间返回 `EFAULT`。宿主模块传递映射标识与字节偏移，guest 临时映射同一文件，沿用 Linux 长期固定、配额检查和释放路径。映射与 socket 各自持有引用。四环按实际页数映射，无 BPF Ring Buffer 的数据区别名。UP 也使用跨宿主 CPU 的内存屏障。Linux 传输协议 `UKN_VERSION` 为 22，需要匹配的模块、运行库与内核。

2026-12-28，运行 [原生代理测试](native/tests/native-proxy/ebpf.sh)。[Go 对端](hosts/go/xdp_linux_test.go)在 WSL2 x86-64 的 Native-Only 和 Hybrid 各跑 4 组，OrbStack Linux AArch64 跑 4 组，均包含 UP、双核 SMP、解释器和实际 JIT。每组独立通过 XSK-01 至 XSK-06，设备注入 112 帧，逐字节验证 90 个 TX，覆盖 Generic、DRV、poll、epoll 和 sendto。

- 用两份映射双向读写，注册有偏移的子区间。关闭分配器、解除原始映射后通过第二份映射继续收发，再先解除别名、后关闭 socket。验证越界、匿名内存、只读映射、禁止执行和锁页配额。离散 guest 页在 P6a 直接构造，原生分配器仅返回连续页。
- 映射关闭通知异步到达，等待长期固定页计数平衡后核对空槽回退。注册检查后固定和释放各 3 页，完整收发、SIGKILL 和重新绑定后各 33 页，`/proc/kw_native_maps` 回到 0。再刻意保留 socket 和五个映射退出，检查模块 `active_maps` 恢复。两套 Linux 另通过普通文件映射、SIGBUS、双 VM 并发、运行时退出和批量解除映射。
- Windows、macOS 和 iOS 没有 Linux 原生进程代理。对应平台复测模拟 AArch64 用户程序，iOS 真机仅运行解释器。反向重定向用例以协议和标记隔离 veth 背景流量，并验证其他标记仍可正常接收。

### P6c　xdp-tutorial 验收

2026-12-28，WSL2 和 Windows x86-64、OrbStack Linux 和 macOS AArch64 使用 AArch64 用户程序，各跑 UP/SMP 和解释器/JIT 四组。iPhone SE 真机用相同的 AArch64 内核和教程归档，跑 UP/SMP 解释器两组。Linux 原生代理在 WSL2 的 Native-Only、Hybrid 和 OrbStack 上分别跑四组。每组对 20 个程序检查实际执行模式，真机同时检查无代码池。

**运行条件**　[构建脚本](native/tests/xdp-tutorial/build.sh) 接收已构建的教程目录和专用输出根目录。两套 Ubuntu 26.04 使用 clang 21、GCC、libelf、zlib、libpcap、多架构开发头、iproute2、ethtool、iputils-ping 和支持生成 skeleton 的 bpftool（或提供 P7b 的预生成头文件）。内核样例从 `KSRC` 读取。先在教程目录初始化递归子模块并执行以下命令。

```sh
./configure
make -C lib libbpf LIBBPF_CFLAGS="-O2 -Wno-error=discarded-qualifiers -fPIC"
make -C lib libxdp
make -C advanced03-AF_XDP EXTRA_CFLAGS="-I/usr/include/$(gcc -print-multiarch)"
```

回到本仓库执行 `bash native/tests/xdp-tutorial/build.sh "$TUTORIAL" "$ROOT"`，输出目录需在独立位置。模拟程序在 AArch64 Linux 上打包 `(cd "$ROOT" && find . -print0 | cpio --null -o -H newc --owner=0:0) > tutorial.cpio`。将归档追加到基础 initramfs 的测试副本，向 `uk_m1_test` 传内核、合并归档、`tutorial` 或 `tutorial-jit`，SMP 加 `--smp`。iOS 将归档放到 `native/build/linux-arm64/tutorial.cpio`，构建 UP/SMP 和执行 `hosts/ios/device.sh ebpf` 时设置 `KW_TUTORIAL=1`。原生进程使用当前 Linux ABI 的输出根目录，加载匹配的模块后设置 `UK_XDP_ROOT`、`UK_XDP_BUILD` 和 `UNKERNEL_SO` 为绝对路径，运行 `go -C hosts/go test -count=1 -v -run '^TestNativeTutorial$' .`。

[测试入口](native/tests/xdp-tutorial/runner.c) 启用 `kwumem=16M`，挂载 bpffs，准备独立 netns、veth、双向 IPv6 静态邻居，检查 tc 和 ping。原生路径直接用 `setns(CLONE_NEWNET)` 进入对端，避免 `ip -n` 额外创建挂载命名空间。模拟程序用 ethtool 关闭 VLAN 卸载，原生代理对该工具仅验版本，libxdp 的队列枚举走 sysfs 回退。此处验证测试环境需要的功能，未运行完整的 testenv shell 脚本。

| 用例 | 结果与条件 |
| --- | --- |
| T01 | 原程序使用普通分配器时，模拟路径本轮注册返回 `ENOMEM`，原生堆返回 `EOPNOTSUPP`。对原 glibc 二进制单独指定 `LD_PRELOAD=/tutorial/umem.so` 后默认程序在 veth 和 eth0 各收 8 帧。保持原有帧数、环大小和 memlock 调用。额外验证先解除映射再关 socket，固定期间不能复用，释放后逐页检查清零 |
| T02 | 查询程序引用的 XSKMAP 和 Per-CPU Array。每批 8 帧在一个 CPU 上计数 8，奇数序号的 4 帧 PASS，另外 4 帧由教程接收。veth 使用忙轮询，eth0 使用队列 0、copy 和 poll。各组另由 kwnet 接收 3 个课程测试帧，加上 N10 的 3 帧，宿主核对总计 30 帧 |
| T03 | 用 netlink 读回程序 ID 和实际模式，4 次 DRV、1 次 Generic。每次发送 SIGINT，检查退出码、统计、卸载和下次重绑。预加载版本显式设置 `LIBXDP_SKIP_DISPATCHER=1`、`LIBXDP_OBJECT_PATH=/tutorial`。重新链接版本用 `--wrap` 包装分配和释放，未指定跳过 dispatcher，单程序回退可用。多程序 dispatcher 未通过验收 |
| T04 basic01–04 | [课程加载器](native/tests/xdp-tutorial/lessons.c) 用教程 libbpf 加载原始对象，按函数名选择。验证放行、丢弃、计数和关闭加载器对象后从 bpffs 重开 Map，读回 1 包 64 字节 |
| T04 packet01–03 | packet01 原练习只检查 1 字节，验证器拒绝。用 packet02 提供的解析解答检查 ICMP 偶数丢弃、奇数放行。端口改写练习仅放行，另用 packet-solutions 实测 UDP 目的端口减 1 和校验和加 1。packet03 的 Map 重定向在另一对 veth 收到改写目标 MAC 的帧。`xdp_icmp_echo_func` 实测返回 `XDP_TX` 并打印 `echo_reply: 0`，交换地址和改写 ICMP 的练习函数未填，报文保持原样 |
| T04 experiment01、advanced01 | 以 XDP 类型加载旧节名的 `tailgrow_pass`，kwnet 收到 74 字节，输入 64 字节。advanced01 引用的 Linux 样例使用 `BPF_F_ANY_ALIGNMENT` 加载，TCX ingress 无 XDP 时写入 mark 41，有元数据时写入 42，接收端逐帧核验 |
| T04 tracing01–04 | 跟踪事件和 perf 输出尚不支持。调试打印单列 D04，不能代替完整跟踪 |

libxdp 的默认对象依赖可映射的 Array 全局数据。flat 内核为其分配独占整页，原生路径通过文件 mmap 验权后仅导出值区。代理还支持按调用方容量查询程序 Map ID 和通过 generic netlink 查询设备。完整跨页映射和冻结测试见 P7a。

### P7a　Map、程序测试、统计和对象存储

2026-12-28，[共用用例](guest/src/test/kwmaps.c) 随 `kwtest ebpf` 和 [Linux 原生进程测试](native/tests/native-proxy/ebpf.sh) 执行。WSL2 和 Windows x86-64、OrbStack Linux 和 macOS AArch64 分别通过 UP/SMP 的解释器和 JIT，iPhone SE 真机通过 UP/SMP 的解释器。Linux 原生进程在 WSL2 Native-Only、Hybrid 和 OrbStack 各通过四组。每轮检查 13 个程序的实际 JIT 状态，WSL2 Hybrid 另对四种组合各复跑三轮。

- **M01–M03**　LRU 和 Per-CPU LRU 向 8 个槽位写入 40 个键，核对保留值和各 CPU 的独立更新。RHASH 插入 192 项，删除奇数键后逐项核对。分配器异步补充期间允许有限次数重试。IPv4/IPv6 最长前缀匹配分别验证精确、父前缀、默认和未命中。数组和哈希外表各并发替换内表 32 次，读端检查同一次查询的两个字段始终来自同一版本。
- **M04–M06**　Queue 和 Stack 各验证顺序、满时覆盖、peek 和 32 次并发命令响应。Bloom Filter 核对 65 个已插入值并统计 256 个未插入值的误判。Hash 和 Array 分批读回 31 项，包括末批 `ENOENT` 携带的值，检查部分成功、单项容量、错误指针及拒绝删除 Array。原生批量传输只覆盖这两种 Map，游标为 4 字节，参数和结果各须放入一个 64 KiB 帧（含协议头）。
- **M07–M08**　显式运行 XDP、TC、socket filter 和 sleepable syscall 程序，检查报文、上下文回写、重复执行、副作用及短缓冲区。原生路径不接受 `BPF_F_TEST_XDP_LIVE_FRAMES`。两个统计 FD 依次关闭，三次读数为 64、128、128，运行时间先增长再保持不变。降权后无法启用统计。
- **D01、D06**　共享 Array 第二页由用户写入 17，程序读出后写回 23，只读别名在冻结、关闭 FD 后保持可读。验证初始清零、越界、写入和执行权限。加载整型 BTF，按 ID 重开并比对原始字节。分别用 socket 两端、父子进程 pidfd、两个 cgroup FD 更新和删除本地存储，检查缺失 BTF、错误 FD 和编号复用。Native 的普通 slab 缓存不支持双字比较交换，本地存储在非 NMI 路径使用计入 Map 的非睡眠分配。程序侧存储 helper 见 P7b。
- **兼容性回归**　原生加载同时传递 BTF 函数和行记录。教程测试在两个网络命名空间分别等待 IPv6 地址完成重复地址检测后才发包，避免把初始化期间的丢包计入结果。

### P7b　内核 BTF、CO-RE、调试和存储 helper

Native Kbuild 使用 DWARF5、pahole 和内核树内的 resolve_btfids 生成并修补 BTF。工具链要求见 [Native 构建说明](native/README.md)。实测 pahole 1.31。构建目录保留 DWARF，交付 ELF 使用 `llvm-objcopy --strip-debug`，保留 `.BTF`、`.BTF_ids` 和符号表。验证器的特殊 kfunc 列表沿用 Arena 的编译条件，在 flat 构建中保留两个空槽，避免解析未编入的函数。

[D02–D07 测试](native/tests/xdp-tutorial/core.c) 随 P6c 教程运行。使用内核自带的 bpftool 生成 [CO-RE 程序](native/tests/xdp-tutorial/kwcore.bpf.c) 的 skeleton。`OUT` 为独立的绝对路径，`ROOT` 为 P6c 教程输出根目录。另一架构构建时设置 `KW_CORE_SKEL` 指向同一份 `kwcore.skel.h`，保证嵌入的程序及重定位数据完全一致。

```sh
mkdir -p "$OUT"
make -C "$KSRC/tools/bpf/bpftool" OUTPUT="$OUT/" bootstrap
BPFTOOL="$OUT/bootstrap/bpftool" bash native/tests/xdp-tutorial/build.sh "$TUTORIAL" "$ROOT"
# Copy "$ROOT/tutorial/kwcore.skel.h" to the second build host.
bash native/tests/xdp-tutorial/verify-btf.sh "$KOUT" "$ELF" "$TUTORIAL_LOG"
```

- **D02**　从 guest 的 `/sys/kernel/btf/vmlinux` 解析 `task_struct`、`stack`、`pid` 和函数 `bpf_map_get`。用 [核验脚本](native/tests/xdp-tutorial/verify-btf.sh) 对照 DWARF、Kbuild 的 `TASK_STRUCT_STACK`、ELF 的 BTF 长度和 `btf_tracing_ids` 中修补的任务类型 ID。两架构栈指针偏移为 32，长度为 8。PID 字段长 4 字节，UP 偏移 1048，SMP 偏移 1112。
- **D03、D05**　对象自带 BTF，CO-RE 只重定位布局常量。自定义 BTF 中栈指针移到偏移 16，缺失可选 PID 字段时写回 −1，缺失 `struct file` 时类型存在性为 0。缺失必需字段时核对验证日志中的 `task_struct.stack` 和 `EINVAL`。libbpf skeleton 装载前设置只读增量 11，检查三种全局数据映射地址稳定、初值 3、零初始化、程序更新到 14、用户写入 30 后程序再更新到 41。冻结后拒绝写入、可写重映射和升权。子进程保留已修改的映射退出，重新加载后检查初值。
- **D04、T04**　未启用 `BPF_EVENTS` 时使用 Native helper，保留上游的格式检查和返回值。两个打印入口共用每 5 秒 10 条的限制。通过 `/dev/kmsg` 检查教程程序输出、短参数 37、变参 1/2/3/4 和非法格式返回 `-EINVAL`。并发显式运行 XDP 共 257 次，检查放行和限速。非 GPL 打印程序被拒。撤销有效的 `CAP_PERFMON` 和 `CAP_SYS_ADMIN` 后普通 XDP 仍可加载，打印和当前任务 BTF helper 被拒。未启用 `trace_pipe`。
- **D06、D07**　SOCK_OPS 用完整 socket 的存储记录主动和被动建连事件，分别通过客户端、已接受连接和监听 FD 检查隔离。sleepable syscall 程序用可信当前任务指针创建、更新和删除任务存储，通过 pidfd 读回 34 和 56。子进程独立写入 78，退出前从父进程交叉读回。宿主 `waitpid` 和 guest 处理 `UKN_EXIT` 是异步的，等 guest pidfd 报告 `POLLHUP` 后检查旧任务已不可查，父进程仍读回 56。

2026-12-28，D02–D07 与 T04 共 30 组通过。Windows、WSL2、OrbStack Linux 和 macOS 的模拟用户程序各 4 组，iPhone SE 真机 2 组，WSL2 Native-Only、Hybrid 和 OrbStack Linux 原生进程各 4 组。每组核对 26 个程序的实际执行模式，覆盖 UP、SMP、解释器和 JIT，iOS 仅用解释器。WSL2 Native-Only UP 的 JIT 模式另连续复跑 4 次，检查退出同步。真机应用的基础归档和教程归档与 Linux 构建逐字节相同，两个内核的类型 ID、BTF 长度和字段布局都与转换前一致。

2026-12-28，与 P7a 的同配置镜像比较。统计交付 ELF 的文件字节数，启动时取 WSL2 和 OrbStack 上 512 MiB VM 的 `Memory: … available`，使用同一份基础归档，未附加教程。增量包含本阶段新增的 helper 和对齐开销。AArch64 的 ELF 在 Linux、macOS 和 iOS 打包入口复用。

| 内核 | ELF 增量（字节） | 启动可用内存（KiB，前 → 后） | 减少（KiB） |
| --- | ---: | ---: | ---: |
| x86-64 Hybrid UP | 3,312,768 | 489,152 → 485,888 | 3,264 |
| x86-64 Hybrid SMP | 3,443,960 | 475,300 → 471,908 | 3,392 |
| x86-64 Native-Only UP | 3,312,752 | 491,720 → 488,456 | 3,264 |
| x86-64 Native-Only SMP | 3,378,416 | 477,804 → 474,476 | 3,328 |
| AArch64 UP | 3,314,032 | 489,984 → 486,720 | 3,264 |
| AArch64 SMP | 3,379,800 | 476,068 → 472,740 | 3,328 |

### P7c　网络程序和辅助函数

2026-12-29，[测试驱动](native/tests/xdp-tutorial/network.c) 和 [BPF 程序](native/tests/xdp-tutorial/network.bpf.c) 随教程归档运行。两架构共用一份 `network.skel.h`，可通过 `KW_NETWORK_SKEL` 指向预生成文件。Linux 原生代理增加 netkit 和 AF_UNIX 的 link 类型，支持 TUN/TAP 建队列、设置过滤和选队列程序，以及 IPv4 `IPT_SO_SET_REPLACE` 的旧计数器回传。后者使用独立的 guest 缓冲区，规则和计数器分别受单帧容量限制。

| 编号 | 实测结果 |
| --- | --- |
| N01、N02 | SOCKMAP 和 SOCKHASH 各跑 SK_MSG、stream parser/verdict 和独立 skb verdict。用拆开的长度前缀消息和粘包验证两次判决，检查互斥挂载、放行、拒绝、重定向、删除目标、替换和解绑。限制 TCP 缓冲区直至非阻塞发送返回 `EAGAIN`，恢复后逐字节核对顺序，关闭后查不到条目 |
| N03 | 六个输入覆盖 IPv4、IPv6、VLAN、首片、后续片和回退。验证初始与子 netns 挂载冲突。TC 请求重新计算哈希期间恰好命中一次，解绑后为零 |
| N04、N05 | 文件路径和抽象地址各一轮，connect、sendmsg、recvmsg、getsockname、getpeername 分别命中 4、4、2、2、2 次，对照 cgroup 无增量。TUN 和 TAP 各用两条队列，读到 64、32、0、64 字节，核对队列、程序类型和解绑 |
| N06、N07 | 更具体的本地路由触发 IN、OUT、XMIT 各一次，收到 `Xbc`，无关路由和删路由后收到 `abc`。三个程序 ID 在撤销后均失效。End.BPF 推进到最后一段，下一跳 MAC、目标 IPv6、跳数 63 和标签 `0x7711` 正确。剩余段数为零或删除路由后无转发 |
| N08、N09 | netkit L2 和 L3 双向验证执行顺序、更新 link 后丢弃、解绑和删除设备。xt_bpf 按 FD 和固定路径分别得到 DROP 1 包 29 字节、ACCEPT 1 包 30 字节，检查非法路径、程序类型和规则释放 |
| N10 | kwnet 三帧同时经过驱动 XDP 和 TCX ingress。两处均核对 FIB 出口及下一跳、无路由、MTU 1500 和超限、TCP/UDP 端口 9002 命中及 9003 未命中，释放查询所得引用。TC 修改 TTL 和 UDP 目的端口。静态邻居和跨 netns peer 的接收端逐字节核对含校验和的报文，未解析邻居仅收到 ARP 请求 |

模拟用户程序在 Windows、WSL2、OrbStack Linux 和 macOS 各 4 组，iPhone SE 真机 2 组。Linux 原生进程在 WSL2 Native-Only、Hybrid 和 OrbStack 各 4 组。共 30 组覆盖 UP、SMP 和可用的执行模式，每组核对 73 次程序执行模式和 30 个 kwnet 入站帧。iOS 仅用解释器，签名包内的基础归档、教程归档与 Linux 构建逐字节相同。 netkit 等待两端报告 `IF_OPER_UP` 后才发送首帧，跨 netns 的 IPv4 接收端按协议监听。WSL2 Hybrid 双核 JIT 在此条件下另连续通过 5 轮。

### P7d　用户态生产的 Ring Buffer、回调与 kfunc

2026-12-29，[用户程序](native/tests/xdp-tutorial/commands.c) 使用原版 libbpf 和[同一份 BPF 对象](native/tests/xdp-tutorial/commands.bpf.c)。构建时可设置 `KW_COMMANDS_SKEL` 复用另一架构生成的 `commands.skel.h`。解释器和 JIT 均可创建、映射、写入反向环。消费回调和下列 kfunc 需要加载时允许 JIT、打开 sysctl 并实际编译成功。

反向环沿用连续分配和两段用户页别名。Linux 原生映射使用 `UKN_MMAP_F_USER_PRODUCER` 区分读写方向。内核取得消费权、验证记录并排除 BUSY 和 DISCARD 后，仅在载荷跨尾时将环头相应字节复制到内核专用的线性扩展区。记录头位于最后 8 字节时载荷直接从环头读取。保留上游的单消费者、批次、停止和通知规则。

Native 配置启用 `KALLSYMS`，由上游验证器解析已注册的 kfunc。两个后端都恢复上游的 kfunc 能力声明。x86-64 仅对回调地址固定使用 `movabs`，避免占位地址和最终地址的指令长度不同。AArch64 使用 P3 的完整指针编码。未增加专用函数地址表。

| 用例 | 实测结果 |
| --- | --- |
| UR01 | 64 KiB 环的两个数据别名双向可见。消费者页不可写、不可升权，越界映射失败。提交和丢弃后填满环，立即预留返回 `ENOSPC`，阻塞预留按 60 ms 超时。关闭 FD 后映射可读，解除最后映射后 ID 失效 |
| UR02 | 用两端相连的数据报 socket 触发真实过滤器。核对序号、载荷和消费位置，覆盖跨尾及最后 8 字节处的记录头。提前停止、继续和空环三次分别返回 1、2、0，共消费 6 条有效消息 |
| UR03 | 未提交记录保持原位，错误位置、长度和通知标志返回 `EINVAL`，超容量返回 `E2BIG`。先在新环验证禁止唤醒，再验证强制 `EPOLLOUT` 和默认唤醒阻塞生产者。SMP 使用 guest 的 cpuset 固定消费者，CPU 1 持有消费权时 CPU 0 返回 `EBUSY`，随后第 8 条正常消费。销毁后环 ID 失效 |
| J01 | XDP 和 TC 分别使用 dynptr 读取以太网头后的两个 32 位字，摘要相同。错误程序类型、未注册函数、非 GPL 许可证分别被拒 |
| J02 | AF_UNIX connect 程序以长度 0 改写得到 `EINVAL`，合法改写时只有新地址接收，解绑后只有原地址接收 |
| J03 | TC 程序取得并释放 cgroup 和任务引用，存储值由 FD 接口读到 37，用户改为 5 后再次执行得到 42，删除后返回 `ENOENT`。不存在的 ID 返回空值。子任务退出期间查找 32 次，pidfd 报告退出后确认任务不可查，销毁后程序 ID 失效。遗漏释放的负例得到 `Unreleased reference` |

禁止 JIT 的 VM 和已运行中关闭 JIT 的 VM 均拒绝 5 个程序。回调加载返回 `-EINVAL`，4 个 kfunc 程序分别返回 `-ENOTSUPP`（内核错误号 524）。已编译的 XDP 程序在 sysctl 关闭后仍能重新生成正确摘要，且 `jited_prog_len` 仍非零。iOS 真机的 UP 和 SMP 仅执行 UR01 和拒绝测试，代码池为空。

30 组通过。Windows、WSL2、OrbStack Linux、macOS 的模拟用户程序各 4 组，iOS 真机 2 组，WSL2 Native-Only、Hybrid 和 OrbStack Linux 原生进程各 4 组。每组教程分别核对解释器 73 次或 JIT 79 次执行模式。WSL2 Hybrid 双核原生进程另通过 10 轮消费争用和任务退出测试。OrbStack 和 macOS 各用 `UK_CFG_FLAG_BPF_FAR_TEST` 与 `kw.bpf_jit_test=2` 追加 UP、SMP 的教程验证，实测函数距离约 160–161 MB，均使用远调用并通过。

### P7e　完整执行矩阵

2026-12-29，Linux 7.3.4、Clang 21.1.8、Zig 0.16，使用 [Native 配置](kernel/native-bpf.config)。x86-64 宿主为 Intel Core Ultra X7 358H，运行 Windows 26200 和 Ubuntu-WSL2。AArch64 宿主为 Apple M1 的 macOS 26.6.2 和 OrbStack Linux，另测 iPhone SE 第三代 iOS 27.0.1。原配置对照见 P0 和 P5b。UP 为 1 个 vCPU，SMP 为 2 个。模拟用户程序为 AArch64 ELF，Linux 原生进程使用与宿主匹配的 `unkernel.ko` 和版本 22 的代理接口。

两套 Linux 构建使用相同的 `kwcore`、`network`、`commands` 和 [matrix](native/tests/xdp-tutorial/matrix.bpf.c) skeleton。与 P7b–P7d 相同，新增的头文件可用 `KW_MATRIX_SKEL` 指定。两端 `matrix.skel.h` 的 SHA-256 均为 `3e86bec965210a6239db77cee0e187370587eb5a1fcd9f38ef33bb3a895b73d5`。iOS 签名包中的基础镜像和教程归档逐字节核对。OrbStack、macOS 与真机的 AArch64 输入 ELF 相同，UP 为 `d3615e636ff7da2c022defce056eeff1a898df381555c8deabb8e75b0706b0ad`，SMP 为 `86ec512979a457063647da28e3aea2fccd64215d8e8d77f4e24cda8741544daf`。

[测试程序](native/tests/xdp-tutorial/matrix.c) 在每组教程开始时运行。下表每行独立核对 M01–M08、N01–N10、D01–D07、RB-01 至 RB-04、UR01，均通过。RB-05 单列，仅适用于 Linux 原生。J01–J03、UR02–UR03 和下列四种组合在 JIT 组执行，在解释器组验证拒绝。UR03 的跨核争用仅在双核 JIT 组执行。查询数统计本轮教程对执行模式的核对次数，每次均用 `jited_prog_len` 判定，包含重复查询。字节数为算术程序的机器码长度，持有数为压力测试释放前保留的程序 FD 数。

| 宿主 | 内核 | 用户程序 | CPU | 执行模式 | RB-05 | J01–03、UR02–03、四种组合 | 查询数 | 字节数 | 持有数 |
| --- | --- | --- | --- | --- | --- | --- | ---: | ---: | ---: |
| WSL2 | x64 Hybrid | 模拟 | UP | 解释器 | — | 按预期拒绝 | 74 | 0 | — |
| WSL2 | x64 Hybrid | 模拟 | UP | JIT | — | 通过 | 86 | 283 | 345 |
| WSL2 | x64 Hybrid | 模拟 | SMP | 解释器 | — | 按预期拒绝 | 74 | 0 | — |
| WSL2 | x64 Hybrid | 模拟 | SMP | JIT | — | 通过 | 86 | 283 | 356 |
| Windows | x64 Hybrid | 模拟 | UP | 解释器 | — | 按预期拒绝 | 74 | 0 | — |
| Windows | x64 Hybrid | 模拟 | UP | JIT | — | 通过 | 86 | 283 | 345 |
| Windows | x64 Hybrid | 模拟 | SMP | 解释器 | — | 按预期拒绝 | 74 | 0 | — |
| Windows | x64 Hybrid | 模拟 | SMP | JIT | — | 通过 | 86 | 283 | 356 |
| OrbStack | AArch64 | 模拟 | UP | 解释器 | — | 按预期拒绝 | 74 | 0 | — |
| OrbStack | AArch64 | 模拟 | UP | JIT | — | 通过 | 86 | 372 | 237 |
| OrbStack | AArch64 | 模拟 | SMP | 解释器 | — | 按预期拒绝 | 74 | 0 | — |
| OrbStack | AArch64 | 模拟 | SMP | JIT | — | 通过 | 86 | 372 | 237 |
| macOS | AArch64 | 模拟 | UP | 解释器 | — | 按预期拒绝 | 74 | 0 | — |
| macOS | AArch64 | 模拟 | UP | JIT | — | 通过 | 86 | 372 | 208 |
| macOS | AArch64 | 模拟 | SMP | 解释器 | — | 按预期拒绝 | 74 | 0 | — |
| macOS | AArch64 | 模拟 | SMP | JIT | — | 通过 | 86 | 372 | 208 |
| iOS | AArch64 | 模拟 | UP | 解释器 | — | 按预期拒绝 | 74 | 0 | — |
| iOS | AArch64 | 模拟 | SMP | 解释器 | — | 按预期拒绝 | 74 | 0 | — |
| WSL2 | x64 Native-Only | 原生 | UP | 解释器 | 通过 | 按预期拒绝 | 74 | 0 | — |
| WSL2 | x64 Native-Only | 原生 | UP | JIT | 通过 | 通过 | 86 | 283 | 345 |
| WSL2 | x64 Native-Only | 原生 | SMP | 解释器 | 通过 | 按预期拒绝 | 74 | 0 | — |
| WSL2 | x64 Native-Only | 原生 | SMP | JIT | 通过 | 通过 | 86 | 283 | 356 |
| WSL2 | x64 Hybrid | 原生 | UP | 解释器 | 通过 | 按预期拒绝 | 74 | 0 | — |
| WSL2 | x64 Hybrid | 原生 | UP | JIT | 通过 | 通过 | 86 | 283 | 345 |
| WSL2 | x64 Hybrid | 原生 | SMP | 解释器 | 通过 | 按预期拒绝 | 74 | 0 | — |
| WSL2 | x64 Hybrid | 原生 | SMP | JIT | 通过 | 通过 | 86 | 283 | 356 |
| OrbStack | AArch64 | 原生 | UP | 解释器 | 通过 | 按预期拒绝 | 74 | 0 | — |
| OrbStack | AArch64 | 原生 | UP | JIT | 通过 | 通过 | 86 | 372 | 237 |
| OrbStack | AArch64 | 原生 | SMP | 解释器 | 通过 | 按预期拒绝 | 74 | 0 | — |
| OrbStack | AArch64 | 原生 | SMP | JIT | 通过 | 通过 | 86 | 372 | 237 |

- **共享用例**　Classic BPF 过滤器丢弃第一条数据报，将第二条截为 `xab`。TC 从偏移 15 和 23 加载两个 64 位值，7 组输入覆盖零除、符号位、溢出、移位和 32 位截断。两个分支均命中，子程序返回值、报文和原子加法旧值逐次比对，最终计数为 4294967362。
- **组合限制**　子程序内的尾调用在空槽时返回到外层得到 3，填入目标后得到 1 且命中一次。解释器加载返回 `-EINVAL` 并报告 `mixing of tail_calls`。本次编译的 `bpf_loop`、`bpf_for_each_map_elem` 和定时器均保留回调，解释器返回 `-EINVAL` 和 `callbacks are not allowed`。JIT 的循环累加为 28，Map 遍历累加为 10。
- **定时器**　Native 不具备无锁 slab 分配所需的双字比较交换。异步回调在非 NMI 路径使用非睡眠分配，持久对象计入 Map，命令与回调均配对释放。定时器触发一次，重新启动后取消返回 1，重新绑定回调、启动并关闭仍在等待的定时器后，程序 ID 查询返回 `ENOENT`。
- **代码池耗尽**　普通过滤器回退到解释器。RCU 和工作队列可能在两次加载之间归还代码页，因此保留所有仍能加载的程序并检查机器码长度，直到回调返回 `-EINVAL`、kfunc 返回 `-524`。关闭持有的 FD 后同一 kfunc 程序恢复 JIT。OrbStack 双核 JIT 另重复 3 轮。iOS 禁止创建代码池，不执行耗尽测试，启动和结束时检查代码池为空，禁用状态下无动态代码分配或发布。

**复核**　运行 `python3 native/tests/verify-ebpf.py "$RESULTS"` 校验日志并输出 CSV。目录中按 `wsl`、`windows`、`arm`（OrbStack）和 `mac` 保存 `<平台>-tests.log` 以及 `<平台>-{up,smp}-tutorial[-jit].log`。原生代理和 Go 教程分别存为 `{x64,arm64}-proxy.log` 和 `{x64,arm64}-tutorial.log`，另保留本轮真机的一个 `ebpf-*` 目录。核对时使用 P6c 的完整教程和独立代理输出。

### 构建与测试方法

在 Linux 开发环境从本仓库根目录运行。下面使用已有构建入口，需先在独立内核克隆和构建脚本中完成对应阶段配置。按目标架构分别运行并保存产物，`KW_BUILD` 隔离中间文件，`native/build/` 中的同名最终文件仍会被后续构建覆盖。

```sh
export KSRC="$HOME/unkernel-linux"
export KW_NATIVE=x86_64    # AArch64 测试改为 aarch64
export KW_BUILD="$HOME/unkernel-out/ebpf-$KW_NATIVE"
kernel/build.sh native
kernel/build.sh native-smp

# 仅用于 x86-64 Hybrid，单独隔离中间产物
(
  export KW_NATIVE=x86_64 KW_NATIVE_HYBRID=1
  export KW_BUILD="$HOME/unkernel-out/ebpf-x86_64-hybrid"
  kernel/build.sh native
  kernel/build.sh native-smp
)
```

- [x] 检查生成的 `.config`、构建日志、未解析符号和最终后端符号。确认 `bpf_int_jit_compile` 来自选定架构，未意外链接通用弱实现。
- [x] 在 guest 中分别关闭、开启 `net.core.bpf_jit_enable` 后重新加载同一程序。使用有权限的 `BPF_OBJ_GET_INFO_BY_FD` 检查 `jited_prog_len`，结合实际执行结果和 Map 副作用确认运行路径。不能只看 sysctl 或加载成功。
- [x] 对照第 8.6 节逐项核对 M01–M08、N01–N10、D01–D07、J01–J03 和 UR01–UR03。保留测试输入、预期与实际输出、错误码、验证器日志和释放前后资源计数。
- [x] 对相同输入比较解释器与 JIT 的返回值、Map 内容和数据包结果。覆盖算术边界、分支、非对齐访问、helper、子程序、尾调用、原子操作和 Classic BPF 转换。单列仅支持 JIT 的程序及预期错误。
- [x] 在 UP 和多 vCPU 下重复加载、替换、关闭 FD 和销毁 VM，检查泄漏、悬空入口、内存权限及代码复用。对不支持的程序验证回退或明确拒绝。
- [x] 先在 Linux x86-64 和 Linux AArch64 验证。Windows x86-64、macOS AArch64 单独验证平台内存策略、调用约定和缓存管理。未通过的平台保留解释器。
- [x] 对同一 AArch64 ELF 记录输入哈希，分别验证 Linux 和 iOS 签名包。Linux 加载 A 后关闭 sysctl，再加载 B，确认 A 保持 JIT、B 使用解释器。iOS 真机冷启动后验证非零 sysctl 写入失败、普通 Map 与过滤器可用、`jited_prog_len=0`、动态代码分配和发布次数均为零。UP/SMP 分别验证。
- [x] 记录机器、宿主系统、编译器、日期、内核配置、程序集和样本量。按 [Native 构建说明](native/README.md) 运行对应回归，保留未开启通用 eBPF 的默认构建作对照。

**使用限制**　运行时关闭 JIT 只影响随后加载的程序。部署时还需按第 1 节核实程序类型和 helper，按第 7.4 节为 AF_XDP 预留连续 UMEM。

## 10. 方案 C：移除 Linux 原生用户程序的 eBPF/XDP 代理

### 10.1 范围

仅撤回本轮为 Linux 原生进程经 `unkernel.ko` 使用 guest eBPF/XDP 增加的功能及配套扩展。以两个仓库各自开始接入 eBPF 前的源码为基线。原有的原生程序执行、系统调用转发、文件映射、网络和 seccomp 行为保持不变。

| 路径 | 目标 |
| --- | --- |
| 原生 ping socket | 保留 IPv4、IPv6 的 ICMP 数据报 socket、消息收发和 guest 权限检查 |
| 原生 ethtool | 保留 `SIOCETHTOOL` 的 `ETHTOOL_GSTATS`、嵌套缓冲区复制和长度检查，只查询 guest 设备 |
| 其余原生代理新增内容 | 全部移除，包括 `bpf()`、BPF FD、共享 Map、双向 Ring Buffer、XDP 挂载、AF_XDP、UMEM 映射和注册，以及新增的 `AF_PACKET`、`NETLINK_GENERIC`、Classic BPF、TUN/TAP、iptables 替换和 `RLIMIT_MEMLOCK` 设置扩展。保留基线已有的 `NETLINK_ROUTE` 等能力 |
| 模拟 AArch64 用户程序 | 保留 eBPF、libbpf、libxdp、BTF、CO-RE、Map、双向环、网络挂载点、AF_XDP 复制模式及教程。JIT 专用功能沿用第 8.6 节限制 |
| Native 内核及驱动 | 保留解释器、双架构 JIT、宿主代码池、运行时开关、kwnet 驱动级与 Generic XDP、连续 UMEM 和 `/dev/kwumem`。Wasm 范围不变 |

Hybrid 中由模拟程序加载的策略仍可处理原生程序经 kwnet 收到的流量。宿主直连流量仍按原有路径处理。x86-64 Native-Only 没有模拟用户程序，移除后不提供原生进程直接管理 guest BPF 的入口。

### 10.2 保存与提交

1. 实施前分别记录主仓库和 `~/unkernel-linux` 的完整功能版本，核实主仓库的 `LINUX_COMMIT` 与对应内核一致。可在两仓库各建一个本地保留分支，例如 `codex/keep-native-bpf`，指向这对版本。保留分支用于恢复完整能力，与下文的开发前基线分开。
2. 在现有历史之上新增移除提交。按文件和补丁块区分共享实现与原生代理，避免整笔撤销混合提交。不做 rebase、squash、历史重写或强推。移除提交与无关工作分开，记录两仓库的对应关系，便于日后配对恢复。
3. 先通过 `KSRC="$HOME/unkernel-linux"` 联调并完成下述验收。内核可先本地提交，稳定并在上游分支可用后再更新主仓库的 `LINUX_COMMIT`，取消 `KSRC` 复核固定版本。主仓库的实现、测试、文档和内核版本一起交付。

### 10.3 实施清单

- [ ] **Linux 通用代码**　恢复上游 Map、Program、Link、BTF 和统计 FD 的创建及发布路径，删除 `bpf_anon_fd()`、原生调用入口、代理专用的环地址导出、XSK 队列屏障替换和 memlock 扩展。保留模拟程序需要的平坦内存分配、跨尾处理、用户页别名和 AF_XDP 队列。
- [ ] **Linux 架构代码**　删除两份 `native_bpf.h` 和 `native_maps.h` 中新增的映射、页引用与 UMEM 转换。逐段清理 `native_user.c`、`native_socket.h`、`native_msg.h`，相对基线只留下 ping socket 和 ethtool 所需改动。
- [ ] **宿主模块和运行库**　删除 BPF 参数协议、FD 安装分支、`UKN_STAGE_RING`、专用映射标志及相关页管理。撤回为共享 BPF 页新增的自动启用 `UK_CFG_FLAG_NATIVE_STAGE` 和共享 RAM 重映射。保留基线的普通文件映射、原生请求队列、已有 staging 功能及本轮 JIT 代码池。
- [ ] **ABI**　按基线恢复已移除的字段、保留位、命令号和仅由代理引起的版本变化。核对宿主模块、运行库和 guest 对协议的理解一致，验证完整代理版与精简版混用时按版本拒绝。若同期存在独立 ABI 变更，保留其版本要求。
- [ ] **测试和文档**　删除专为原生 BPF 新增的测试入口、构建依赖、日志要求和共享测试中的原生分支。保留模拟用例、独立的 ping 和 ethtool 验证。同步更新 `NATIVE_SYSCALL.md`、本计划及矩阵校验工具，消除已移除能力的交付声明和失效链接。

### 10.4 净差异验收

**以开发前基线与移除后的最终树做双端比较。** 对已移除的功能，最终 `git diff` 应与从未引入过该功能时一致。不能只检查移除提交自身，也不能通过默认关闭、编译开关、空实现、注释旧代码或跳过测试来达标。

在主仓库根目录确定两份基线。首次加入本计划的提交早于实现，其父提交固定的内核版本就是 Linux 侧基线。实施前确认这两个位置，保存供最终验收使用。

```sh
plan_start=$(git log -1 --diff-filter=A --format=%H -- EBPF_PLAN.md)
main_base=$(git rev-parse "${plan_start}^")
linux_base=$(git show "${main_base}:kernel/build.sh" | sed -n 's/^LINUX_COMMIT=//p')
ksrc="$HOME/unkernel-linux"
git -C "$ksrc" cat-file -e "${linux_base}^{commit}"
```

以下路径本轮只涉及应移除的功能。两仓库分别完成本地提交后，在各自的实施分支上检查最终树。两条命令均须无输出且返回 0。基线中不存在的专用文件应从最终树消失。

```sh
git -C "$ksrc" diff --exit-code "$linux_base" HEAD -- \
  arch/wasm/include/asm/native_bpf.h arch/wasm/kernel/native_bpf.h \
  arch/wasm/kernel/native_maps.h include/linux/bpf.h kernel/bpf/syscall.c \
  kernel/bpf/btf.c kernel/sys.c net/xdp/xsk_queue.h
git diff --exit-code "$main_base" HEAD -- \
  include/uk_native.h include/uk_native_bpf.h native/module/guest_bpf.h \
  native/module/guest_fds.h native/module/guest_mmap.h native/module/unkernel.c \
  native/runtime/native_spawn.c native/runtime/syscall.c \
  native/tests/native-proxy/ebpf.c native/tests/native-proxy/ebpf.sh \
  hosts/go/xdp_linux_test.go NATIVE_SYSCALL.md
```

逐段审查两仓库完整的 `git diff "$base" HEAD`，其中 `base` 分别取对应基线。对混合文件核实每个剩余改动都能归入保留范围。重点检查 `kernel/bpf/ringbuf.c`、原生 socket 和 ioctl、`native/module/guest_socket.h`、`include/uk_runtime_abi.h`、`native/memory/elf_loader.c`、共用测试及校验脚本。检查文件模式、构建引用、未跟踪文件和工作区状态。若有独立变更，单列核实，不覆盖无关工作。

### 10.5 运行验收

- [ ] **模拟程序 18 组**　Ubuntu-WSL2、Windows、经 Windows SSH 连接 Mac 上的 OrbStack Linux 和 macOS 各跑 UP、双核 SMP 的解释器及实际 JIT。iOS 真机跑 UP、双核 SMP 的解释器与 JIT 拒绝测试。复核第 8.6 节模拟路径、kwnet、AF_XDP、连续 UMEM 和 xdp-tutorial。移除 P4、P4a、P6b、RB-05 及原生代理 12 组的成功要求，校验工具须对缺失的模拟组报错。
- [ ] **原生程序**　WSL2 的 x86-64 Native-Only、Hybrid 和 OrbStack 的 AArch64 均跑 UP、SMP。实测 IPv4/IPv6 ping 收发、权限限制、ethtool 统计读回和非法长度。复核普通 socket、seccomp、文件映射、SIGBUS、进程退出和资源释放。用外部验收用例核对撤回的接口恢复基线行为，原生程序无法借代理加载 guest BPF 或注册 AF_XDP，调用不会意外转发给宿主 BPF。
- [ ] **混合运行**　在 Hybrid 中用模拟程序挂载 kwnet XDP，向原生服务注入流量，核对放行、丢弃、计数和解绑后的恢复。另测宿主直连对照。确认两仓库净差异检查和运行验收均通过后再标记完成。
