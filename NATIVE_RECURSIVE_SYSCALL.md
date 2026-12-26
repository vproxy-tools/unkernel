<!-- SPDX-License-Identifier: GPL-2.0-or-later -->
<!-- Copyright (C) 2026 unkernel contributors -->

# Unkernel 无限递归嵌套与架构精简设计

> 本文档描述 ABI v8 直接切片传输（去除共享窗口池）与纯分层递归中继（Layered Recursive Relay）架构及其实施验收结果。当前实现已全面升级至 ABI v8，并在 Linux x86-64（WSL2）与 Linux AArch64（OrbStack）上完成 R0–R3 全阶段双平台验证；单层 Native 代理基础规范见 [NATIVE_SYSCALL.md](NATIVE_SYSCALL.md)。

## 1. 目标与核心原则

### 1.1 目标

在 Linux Host ($L_0$) 上支持任意深度的 Unkernel 递归嵌套：

$$L_0 \to U_0 \to U_1 \to U_2 \to \dots \to U_k \to U_{k+1} \to \dots$$

其中：

- $U_0$ 是直接运行在 Host $L_0$ 上的 Unkernel 实例，通过 Host 内核模块（`unkernel.ko`）提供的 `/proc/unkernel` 以 Native 模式运行子进程（包括 $U_1$）。
- $U_k$（$k \ge 1$）是运行在 $U_{k-1}$ 内部的 Native 进程，通过 $U_{k-1}$ Guest Linux 内核静态内置的 `/proc/unkernel` 中继驱动，以 Native 模式运行其子进程（包括 $U_{k+1}$ 以及 $U_k$ 内的任意普通 Native 应用）。
- 每一层 $U_k$ 均在真实的 Host CPU 上原生执行其 `vmlinux.elf`、Runtime 与子进程，无需回落到软件模拟（kwemu），除非某层显式执行了不在 `--syscall-mount` 下的 Guest 二进制（此时自然回落到该层的 EMU）。

### 1.2 核心设计原则

1. **数学归纳法（真正无限深度，零层数假设）**：
   - 只定义基底 $P(0)$（Host `unkernel.ko` 服务 $U_0$）与归纳步 $P(k) \implies P(k+1)$（$U_k$ 的 Guest 内核内置 `/proc/unkernel` 中继驱动服务 $U_{k+1}$，并对下层完全复用自身的 Native 通道）。
   - 严禁任何“最大嵌套层数”、“多跳 $N$ 步到达 $U_0$”或“判断自己是否嵌套（`if (nested)`）”的特判逻辑。
   - **协议报文大小严格 $O(1)$ 有界**：每跳中继不得向 `meta` 或 `data` 追加随深度线性增长的嵌套头部，确保 $N \to \infty$ 时单次传输帧大小恒定。
2. **先精简整体架构，再自然涌现递归能力**：
   - 不得为了支持嵌套而膨胀 Host `unkernel.ko` 的状态机、锁层级或特权代码面。
   - 每一项底层 ABI/模块改动都必须首先使单层（$L_0 \to U_0$）更简单、更快、内存开销更低。
3. **零逃逸窗口与自然配额封顶**：
   - 任意嵌套层 $U_k$（$k \ge 1$）及其拉起 $U_{k+1}$ 时的 launcher 进程，在整个生命周期内始终处于 Host $S_0$ 的 `BIND_ACTIVE` ftrace 拦截之下，绝不出现“脱离外层拦截”的时间窗口。
   - 所有嵌套层派生出的全部线程和进程均占用 Host $S_0$ 的真实绑定槽位，天然受 $S_0$ 的 `task_limit` 配额封顶，免疫递归 fork 炸弹。

---

## 2. 架构选型与分层中继模型

### 2.1 方案对比：Host 会话树 vs. 纯分层中继

在设计阶段对比了两条路线：

| 维度 | 方案 A：Host `unkernel.ko` 维护会话树（否决） | 方案 B：纯分层递归中继（采用） |
| --- | --- | --- |
| 核心思路 | $U_1$ 直接打开 Host 的 `/proc/unkernel` 并在 Host 内核建立父子会话树；新增内核态原子 `UKN_SPAWN` 与受管 Host FD 透传 | Host 只认识单层会话 $S_0$；每层 $U_k$ 内核静态内置 `/proc/unkernel` 中继驱动；路径与二进制逐层通过 `--syscall-mount` 挂载，执行与系统调用按归纳步逐层中继 |
| Host `unkernel.ko` 复杂度 | 高：需引入跨会话父子锁序、双重身份（既是 $S_0$ 的 binding 又是 $S_1$ 的 owner）、内核态 `kernel_clone` + cred/seccomp/files 构造、跨层配额委派 | 极低：仍只维护平面单层会话模型；仅增加常规 `UKN_*` 控制 ioctl 中继、`UKN_BIND_SLOT` 流同步与 `family` 隔离，反而删除了整个 `MAP_SHARED` 窗口池 |
| 逃逸窗口风险 | 中高：需在 Host 内核精心封闭新会话创建与 `exec` 交接窗口 | **零**：所有嵌套进程自 `fork` 起始终处于 Host $S_0$ 的 `BIND_ACTIVE` 监控下 |
| 文件系统与路径语义 | 需跨层翻译 Host 路径与 Guest 路径，容易泄露 Host 路径或破坏隔离 | **完全自洽**：$U_k$ 只看得到 $U_{k-1}$ 挂载给它的路径，从不直接接触 Host 路径 |
| 纯计算性能 | $O(1)$ | **$O(1)$**（CPU、匿名 `mmap`、`futex`、`clock_gettime` 等由 Host $S_0$ 本地直接放行） |
| I/O 与控制面延迟 | 短路到 Host，但破坏中间层 VFS/策略观测 | $O(N)$ 跳（忠实经过每一层 Unkernel 的 VFS、网络、FD 与权限策略） |
| 无限递归性质 | 需要处理嵌套会话树锁深与内核栈深度 | **严格归纳**：每层运行完全一致的代码与协议，无内核栈递归 |

**结论**：采用**方案 B（纯分层递归中继）**。它与 Unkernel “Host 内核模块负责机制、Unkernel 负责策略”的既有哲学完全一致。

### 2.2 整体架构与分层视图

以 3 层嵌套（$L_0 \to U_0 \to U_1 \to U_2$）为例，任意深度 $U_k$ 完全同构：

```text
Host Linux (L0)
  │
  │  --syscall-mount /host/bin:/bin:rx
  ▼
[ U0 ] (Host 普通进程，持有 Host /proc/unkernel 会话 S0)
  │  内核内置 /proc/unkernel 中继驱动 -> 创建中继会话 S1
  │  --syscall-mount /bin:/bin:rx (把 U0 里的 /bin 挂载进 U1)
  ▼
[ U1 ] (Host S0 的 BIND_ACTIVE 进程；U0 中的普通 Native 任务)
  │  打开 U0 的 /proc/unkernel -> 获得会话 FD s1
  │  内核内置 /proc/unkernel 中继驱动 -> 创建中继会话 S2
  │  --syscall-mount /bin:/bin:rx (把 U1 里的 /bin 挂载进 U2)
  ▼
[ U2 ] (Host S0 的 BIND_ACTIVE 进程；U0 中 S1 的 BIND_ACTIVE 任务；U1 中的普通 Native 任务)
  │  打开 U1 的 /proc/unkernel -> 获得会话 FD s2
  ▼
[ U3 / Native App ] ... (任意深度，完全同构)
```

关键事实：

1. **所有进程都在 Host 上以 Native 模式运行**：$U_1, U_2, \dots, U_k$ 的用户态代码和 `vmlinux.elf` 均直接跑在 Host CPU 上，其匿名内存分配（`mmap`/`mprotect`/`munmap`/`brk`）、线程同步（`futex`）、时钟（`clock_gettime`）、随机数（`getrandom`）、信号掩码（`rt_sigprocmask`/`rt_sigaction`）、同家族等待（`wait4`）等均由 Host `unkernel.ko` 在本地直接放行（[redirect()](native/module/unkernel.c) / [libc_call()](native/module/unkernel.c) / [native_process_direct()](native/module/guest_process.h)），**性能为 $O(1)$，与嵌套深度 $N$ 无关**。
2. **仅需跨层资源的调用走中继链**：VFS 文件、目录、Socket、管道、`clone`、`execve`、文件 `mmap` 缺页、以及 `/proc/unkernel` 控制 `ioctl` 会经由 Host $S_0 \to U_0 \to U_1 \to \dots \to U_{k-1}$ 逐层转发，由所属层 $U_{k-1}$ 的 Guest Linux 内核处理。
3. **Host 不感知嵌套深度**：对 Host `unkernel.ko` 而言，$U_1, U_2, \dots, U_k$ 全都是 $S_0$ 下平等的普通绑定任务，只是彼此通过 `family` 隔离，互不可见。

### 2.3 递归启动与 `execve` 链路（归纳步验证）

以 $U_1$ 启动 $U_2$、以及 $U_2$ 启动 $U_3$ 为例，展示启动流程如何严格满足数学归纳法：

```text
场景 1：U1 启动 U2（k = 1）
  U1 ──open("/bin/unkernel")──▶ U0 VFS（命中 U0 的 --syscall-mount :rx）──▶ 返回 exe_fd
  U1 ──fork()─────────────────▶ 经 Host S0 & U0 派生子进程 L1（Host S0: BIND_ACTIVE；U0: 普通任务）
  L1 ──setsid / close_inherited / prctl(NO_NEW_PRIVS) / prctl(SECCOMP)──▶ 幂等通过
  L1 ──ioctl(s1, UKN_BIND_SLOT, {slot, gen, streams, image_fd=exe_fd})──▶
        ├─ U0 中继驱动：校验 image_fd ELF、在 S1 标记 L1 为 BIND_RESERVED、安装 U0 占位流 0..2
        └─ 返回 0 经 Host S0 时：Host S0 同步 install_streams(L1, streams) 并重置 L1->family = L1->task
  L1 ──execveat(exe_fd, "", argv, envp, AT_EMPTY_PATH)──▶
        ├─ Host S0 拦截为普通 execveat -> 发给 U0
        ├─ U0 见 L1 在 S1 为 BIND_RESERVED（尚未激活），不转发给 S1，而是由 U0 自身执行 native_reexec_call()！
        ├─ U0 识别 exe_fd 在 U0 的 --syscall-mount :rx 上，校验与 BIND_RESERVED 预钉映像一致
        ├─ U0 发起标准 Re-exec：UKN_STAGE_EXEC(host_exe_fd) -> Host S0 执行一次真正的 kernel_execve()
        └─ 提交成功后，U0 将 L1 在 S1 从 BIND_RESERVED 翻转为 BIND_ACTIVE，并向 S1 投递 UKN_EXEC！

场景 2：U2 启动 U3（一般归纳步 k -> k+1）
  L2 ──execveat(exe_fd_in_U1, ...)──▶ Host S0 ─▶ U0(中继给 S1) ─▶ U1(见 L2 在 S2 为 BIND_RESERVED)
        ├─ U1 执行 native_reexec_call()，见 exe_fd_in_U1 在 U1 的 --syscall-mount :rx 上
        ├─ U1 向 S1 发起 ioctl(s1, UKN_STAGE_EXEC, {fd=exe_fd_in_U0, strings})
        ├─ U0 收到 S1 的 UKN_STAGE_EXEC，见 exe_fd_in_U0 在 U0 的 --syscall-mount :rx 上
        ├─ U0 向 Host S0 发起 UKN_STAGE_EXEC({fd=host_exe_fd, strings})
        ├─ Host S0 对物理进程 L2 执行**唯一一次**真正的 Linux kernel_execve()！
        └─ 提交回报沿 Host S0 ─▶ U0(释放 S1 stage) ─▶ U1(翻转 L2 为 S2 的 BIND_ACTIVE 并投递 UKN_EXEC 给 S2)！
```

**回落一致性**：如果在上述 $U_k \to U_{k-1} \to \dots \to U_0$ 链条中，任意一层 $U_j$ 发现待执行的二进制不在其 `--syscall-mount` 下（例如 $U_2$ 启动了一个仅存在于 $U_2$ 根文件系统中的纯 Guest 二进制，或某中间层未开启执行挂载），该层直接发起标准 `UKN_SWITCH_EMU`，经中继逐层传递至 Host $S_0$ 安装 waiter，进程平滑回落至 $U_j$ 的 EMU 执行，**永不崩溃、永不越权**。

---

## 3. 核心架构精简（单层受益，同时解锁递归）

以下四项改动中，第 3.1 节是对单层架构最核心的减法重构（直接消除共享内存窗口池与双重拷贝），同时一举消除嵌套场景下 `MAP_SHARED` 被拒的最大障碍；第 3.2～3.4 节则是极小侵入的机制补齐。

### 3.1 去除 `MAP_SHARED | MAP_FIXED` 共享窗口池，改用直接用户缓冲区 `UKN_TRANSFER`（ABI v8）

#### 现有 v7 设计的痛点（单层 + 嵌套）

在当前 v7（见 [NATIVE_SYSCALL.md 第 13.3 节](NATIVE_SYSCALL.md#133-只在传输期间使用共享窗口)）中，Host 与 Runtime 之间的数据传输需要经过一块按 vCPU 分配的 `MAP_SHARED` 窗口池：

1. **双倍拷贝**：每次同步传输都要经历 `b->data`（内核私有 68 KiB）$\leftrightarrow$ `s->windows[cpu]`（`vmalloc_user` 共享窗口）$\leftrightarrow$ Guest Arena 中的 `frame`（Guest 内核帧），多出一次 68 KiB 内存拷贝。
2. **脆弱的 `MAP_FIXED` 内存打洞**：[map_pool()](native/runtime/native_spawn.c) 用 `mmap(MAP_SHARED | MAP_FIXED)` 覆盖 Guest Arena 顶部并维护 `pool_gpa`；会话关闭时还必须再用 `MAP_ANONYMOUS | MAP_FIXED` 补洞（[native_spawn.c](native/runtime/native_spawn.c)），否则 Arena 会残留映射空洞。
3. **复杂的窗口生命周期与清零**：Host 内核模块需维护 `vmalloc_user(cpus * 68 KiB)`、`s->windows`、`s->dirty[]`、窗口 `memzero_explicit()` 清零，Guest 侧需在 `local_irq_save()` 下关中断借用每 vCPU 窗口（[native_transfer.h](kernel/patches/linux/wasm-proxy-native-range-and-positioned-file-I-O.patch)）。
4. **直接阻塞递归嵌套**：[guest_mmap()](native/module/guest_mmap.h) 出于安全与一致性模型刻意拒绝 `MAP_SHARED`（返回 `-ENODEV`），导致运行在 $U_0$ 内的 $U_1$ 根本无法对 `/proc/unkernel` 的会话 FD 执行 `mmap(MAP_SHARED)`。

#### ABI v8 精简方案：直接用户缓冲区切片传输

将 `UKN_TRANSFER` 从 `_IO('U', 0x91)`（传 vCPU 下标）改为 `_IOW('U', 0x91, struct ukn_transfer)`（直接传入用户态缓冲区地址与切片范围），完全删除共享窗口池：

```c
#define UKN_VERSION 8U

/* ABI v8：直接在内核私有存储（b->data / b->fault）与调用者用户缓冲区 addr 之间
 * 复制目标 slot 的连续切片 [offset, offset + len)。
 * 严格不变量：len <= UKN_DATA_SIZE (65536)，且 offset + len <= UKN_SLOT_SIZE。 */
struct ukn_transfer {
    __u64 id, task, call_id;
    __u64 addr;
    __u32 slot, generation, direction, offset;
    __u32 len, reserved;
}; /* 56 字节 */

#define UKN_TRANSFER _IOW('U', 0x91, struct ukn_transfer)
```

同时，`struct ukn_config` 删除 `cpus` 和 `window_size`（保留字段归零，或精简结构体），`struct ukn_memory` 中 `pool_bytes` 恒为 0（或在 v8 中删除），`struct ukn_slot`（总大小维持 68 KiB = `UKN_PAGE_SIZE + UKN_DATA_SIZE`）将 `meta` 区域的 union 扩展为同时容纳控制 `ioctl` 载荷：

```c
struct ukn_slot {
    __u64 args[6];                      /* 48 B */
    union {
        struct ukn_sock sock;           /* 132 B */
        struct ukn_wait wait;           /* 24 B */
        struct ukn_msg msg;             /* 2232 B（最大成员） */
        struct ukn_transfer xfer;       /* 56 B：中继 UKN_TRANSFER */
        struct ukn_bind bind;           /* 16 B：中继 UKN_BIND_SLOT */
        struct ukn_signal signal;       /* 16 B：中继 UKN_SIGNAL */
        struct ukn_stage_exec stage;    /* 48 B：中继 UKN_STAGE_EXEC */
        struct ukn_config config;       /* 24 B：中继 UKN_CREATE */
        struct ukn_memory memory;       /* 24 B：中继 UKN_MEMORY */
    };                                  /* meta 有效长度 <= 2280 B */
    __u8 reserved[UKN_PAGE_SIZE - 48 - sizeof(struct ukn_msg)];
    __u8 data[UKN_DATA_SIZE];           /* 偏移 4096，65536 B */
};
```

#### 单次与两段传输规则（确保无限递归 $O(1)$ 报文不变量）

- **纯 metadata 传输**（如 `stat`/`close`/`kill`/`fork`）：1 次 `UKN_TRANSFER(offset=0, len=ukn_metadata_size(req))`，`len <= 2280`。
- **纯 data 传输**（如 `UKN_COPY_IN` 拉取、`UKN_RETURN` 写回、`UKN_FAULT` 4 KiB 缺页回填）：1 次 `UKN_TRANSFER(offset=UKN_PAGE_SIZE, len=data_len)`，`len <= 65536`（`UKN_FAULT` 时直接写入 `b->fault` 单页）。
- **metadata + data 同时传输**：
  - 若 `UKN_PAGE_SIZE + data_len <= UKN_DATA_SIZE`（即 `data_len <= 60 KiB`，覆盖 `open`/`path`、`poll`/`select`/`epoll` 与绝大多数 I/O）：**合并为 1 次 `UKN_TRANSFER(offset=0, len=UKN_PAGE_SIZE + data_len)`**。
  - 若 `60 KiB < data_len <= 64 KiB`：自动拆分为 2 次 `UKN_TRANSFER`——`(offset=0, len=ukn_metadata_size(req))` 与 `(offset=UKN_PAGE_SIZE, len=data_len)`，两次均满足 `len <= UKN_DATA_SIZE (65536)`。

**为何必须限制单次 `len <= UKN_DATA_SIZE` 且将 `xfer` 放入 `meta` 而非 `data`？**
假设不采用固定大小 `meta` 承载 `xfer`，而把外层控制头与内层 `meta` 串联打包，则每经过一层中继，包头都会膨胀 $+104$ 字节，递归至约 17 层就会突破 4096 字节页上限。采用上述切片布局后：
- 任意 $U_k$ 发起 `ioctl(s_k, UKN_TRANSFER, &xfer_k)` 时，外层仅把固定 56 字节的 `xfer_k` 放入外层 `slot.xfer`（位于 2280 字节的 `meta` union 内，外层 `meta_len = 48 + 56 = 104 B`，与 $k$ 无关），并将平坦的切片载荷（`len <= 65536 B`）放入外层 `slot.data`。
- 因此无论嵌套 2 层还是 10000 层，**每一跳的 `meta_len <= 2280 B` 且 `data_len <= 65536 B` 严格恒定**。

#### 安全与并发语义检查

- **保留不可回写路径快照规则**（[NATIVE_SYSCALL.md 第 15.21 节](NATIVE_SYSCALL.md#1521-精简-host-本地分派路径快照与打开文件已实施)）：`prepare_transfer()` 在调用 `copy_from_user()` 之前，照常拒绝 `open`/`openat`/`openat2`/`creat` 的任何 `UKN_PUSH`（含零长度），且校验 `offset`/`len` 不得越界修改受保护字段。
- **单拷贝与无窗口锁**：Host 侧 `transfer_payload()` 直接在持有对 `b->data`（或 `b->fault`）引用时执行单次 `copy_to_user(xfer.addr, ...)` / `copy_from_user(..., xfer.addr)`（绝不在自旋锁内执行用户拷贝）；Guest 侧直接把 `frame`（Arena 内虚拟地址）传给 Host `uk_native_transfer(xfer)`，不再需要关中断借用每 vCPU 窗口。
- **净删代码清单**：
  - `native/module/guest_transport.h` & `unkernel.c`：删除 `s->pool`、`s->pool_pages`、`s->pool_size`、`s->windows`、`s->dirty`、`session_mmap()`、`vmalloc_user()`、窗口清零与 vCPU 索引校验。
  - `native/runtime/native_spawn.c` & `vm.c`：删除 `map_pool()`、`MAP_SHARED | MAP_FIXED` 覆盖、关闭时 `MAP_ANONYMOUS | MAP_FIXED` 补洞、`pool_gpa` 与 `pool_size` 传递。
  - Guest `arch/wasm/kernel/native_transfer.h`：删除每 vCPU 共享窗口映射、关中断借用与窗口 $\leftrightarrow$ `frame` 二次 `memcpy`。

### 3.2 中继 `UKN_BIND_SLOT` 时的标准流同步与 `family` 隔离

当 $U_k$（$k \ge 1$）内部的 launcher $L_k$ 为 $U_{k+1}$ 调用 `ioctl(s_k, UKN_BIND_SLOT, &bind)` 时，该 `ioctl` 被 Host $S_0$ 拦截并逐层中继到 $U_{k-1}$ 的 `/proc/unkernel` 驱动。经过逐行审计，此处存在两个**必须由 Host $S_0$ 在 `UKN_BIND_SLOT` 成功返回时同步处理的微妙问题**：

1. **标准流 0/1/2 占位 FD 同步**：
   - `launch()` 在调用 `UKN_BIND_SLOT` 之前会调用 `close_inherited()` 关闭继承的 FD 0、1、2（这些 `close()` 会被同步到 Host $S_0$，从 `outer_b->runtime->files` 中移除 0、1、2）。
   - 随后 $U_{k-1}$ 的 `relay_bind_launcher()` 根据 `bind.streams` 位掩码在 $U_{k-1}$ 的 Guest FD 表中为 $L_k$ 重新安装了标准流 0..2。
   - 若 Host $S_0$ 不知情，当 $U_{k+1}$ 启动后调用 `write(1, ...)` 时，Host $S_0$ 的 [published_file()](native/module/guest_fds.h) 会发现 FD 1 未登记而直接返回 `-EBADF`！
   - **修复**：当 Host $S_0$ 中继 `ioctl(fd, UKN_BIND_SLOT, &bind)` 且收到成功返回值 `0` 时，Host $S_0$ 在返回用户态前对当前 `outer_b` 调用现有的 `install_streams(outer_b, bind.streams)`，重新在 `outer_b->runtime->files` 中登记对应标准流占位 FD。如果 `install_streams()` 失败，则直接将失败错误返回或终止 launcher（此时 $L_k$ 尚未 `execveat`，可干净上报给父 Runtime）。
2. **`family` 隔离（防止子 Unkernel 越权探测或杀死父 Unkernel）**：
   - 因为 $L_k$（即未来的 $U_{k+1}$）是由 $U_k$ 在 Host $S_0$ 下 `fork()` 出来的，Host $S_0$ 默认将 $L_k$ 放入与 $U_k$ 相同的 `b->family`。
   - 查看 [native_process_query()](native/module/guest_process.h) 和 [signal_member()](native/module/guest_process.h)：同一 `family` 内的进程可以在 Host 本地直接调用 `getppid()` 看到父进程 Host PID，并调用 `kill(U_k_pid, SIGKILL)` 直接杀死父 Unkernel $U_k$！
   - **修复**：当 Host $S_0$ 中继 `ioctl(fd, UKN_BIND_SLOT, &bind)` 成功返回 `0` 时，在 `s->lock` 下原子执行 `outer_b->family = outer_b->task`（为 $U_{k+1}$ 及其未来派生子树开启全新隔离 `family`）。
   - **验证无副作用**：
     - $U_{k+1}$ 内部调用 `getppid()` 查不到 $U_k$（返回 `0`，与 $U_1$ 在 Host 上查不到 $U_0$ 行为完全一致）；调用 `kill(U_k_pid)` 返回 `-ESRCH`。
     - $U_k$ 对 $U_{k+1}$ 的 `wait4()` 走 [native_process_direct()](native/module/guest_process.h)（依赖 Linux 真实父子关系，不依赖 `family`），照常 $O(1)$ 本地回收！
     - $U_k$ 终止 $U_{k+1}$ 从不调用裸 `kill(pid)`，而是通过 `ioctl(s_k, UKN_SIGNAL, {UKN_SIGNAL_FORCE})` 或 `UKN_STOP` 经中继链通知 Host $S_0$ 发送 `SIGKILL`；而在 `UKN_BIND_SLOT` 尚未成功前的启动失败清理阶段，两者仍在同一 `family`。
     - $U_{k+1}$ 内部后续 `fork()` 出的所有 Native 子进程均继承 `U_{k+1}->family`，彼此之间仍可 $O(1)$ 本地 `getppid`/`kill`/`wait4`/`setpgid`。

### 3.3 `UKN_*` 控制 `ioctl` 中继规范

Host `unkernel.ko`（[guest_fds.h](native/module/guest_fds.h) / [unkernel.c](native/module/unkernel.c)）需将 `UKN_*` 控制 `ioctl` 纳入标准 `ioctl` 分派表（仅处理 Guest FD，绝不误拦截运行库 FD）：

| `ioctl` 命令 | 参数结构与方向 | Host `unkernel.ko` 中继处理 |
| --- | --- | --- |
| `UKN_CREATE` | `_IOW`, `struct ukn_config`（24 B），返回值 = 新会话 FD | 加入 `can_install` 集合；将 `config` 拷入 `slot.config`；复用现有 `UKN_INSTALL_FD` 两阶段握手（与 `open`/`accept`/`socket` 完全一致），以 `O_CLOEXEC` 安装新会话占位 FD |
| `UKN_TRANSFER` | `_IOW`, `struct ukn_transfer`（56 B）+ 用户切片 `addr[0..len]`（`len <= 65536`） | 将 `xfer` 拷入 `slot.xfer`；若 `direction == UKN_PUSH`，从 `xfer.addr` 拷贝 `len` 字节入 `slot.data`；若 `direction == UKN_PULL`，等待响应 `UKN_RETURN` 携带 `len` 字节后写回 `xfer.addr` |
| `UKN_BIND_SLOT` | `_IOW`, `struct ukn_bind`（16 B） | 将 `bind` 拷入 `slot.bind`；若 Guest 返回 `0`，执行第 3.2 节的 `install_streams(b, bind.streams)` 与 `b->family = b->task` |
| `UKN_STAGE_EXEC` | `_IOW`, `struct ukn_stage_exec`（48 B）+ `strings[0..bytes]`（$\le 2$ MiB） | 将 `stage` 拷入 `slot.stage`；若 `stage.bytes <= UKN_DATA_SIZE`，一次性拷入 `slot.data`（1 次往返）；若更大，首批拷入 `UKN_DATA_SIZE` 字节，后续由 Guest 用现有 `UKN_EXEC_MORE` 按偏移分块拉取（每次 64 KiB，Host 无需 `vmalloc` 2 MiB 缓冲区） |
| `UKN_SIGNAL` | `_IOW`, `struct ukn_signal`（16 B） | 将 `signal` 拷入 `slot.signal` 转发，直接返回结果 |
| `UKN_SLOT_STATE` | `_IOWR`, `__u32`（4 B） | 传入 4 B `slot`，回写 4 B 状态值（0/1/2） |
| `UKN_STOP` | `_IO`, 无参数 | 直接转发，返回 0 或错误码 |
| `UKN_MEMORY` | `_IOR`, `struct ukn_memory`（24 B） | 转发并在 `UKN_RETURN` 时回写 24 B 至用户态 |
| `UKN_SET_WAITER` | `_IOW`, `__u32`（4 B） | 若保留用户态 `memfd_create` waiter，直接按 4 B FD 号转发（或见第 3.5 节内置化后直接废弃） |

> 注：测试专用调试 `ioctl`（`UKN_PAUSE_SUBMISSIONS`、`UKN_FAIL_NEXT_ALLOC`）仅对会话拥有者按需转发或不对外暴露，不影响正常归纳路径。

### 3.4 Launcher 沙箱初始化幂等化（零 `if (nested)` 分支）

检查 [launch()](native/runtime/native_spawn.c) 的全部启动步骤在嵌套层 $U_k$（$k \ge 1$）中的行为：

| `launch()` 步骤 | 在 $U_0$（Host）行为 | 在 $U_k$（嵌套）行为与处理 |
| --- | --- | --- |
| `setsid()` | 在 Host 创建新会话 | 由 Host `native_process_direct()` 本地直接执行，在 Host 创建新会话；Guest 侧 `relay_bind_launcher()` 不要求 Guest `task_session == task_tgid` |
| `close_inherited(session, report, exe)` | 关闭无关 FD（含 0..2） | 经中继关闭，并由 `UKN_BIND_SLOT` 同步恢复 0..2 |
| `inherit_signals()` | 恢复信号掩码与忽略位图 | `rt_sigprocmask` / `rt_sigaction` 由 Host 本地执行，完全一致 |
| `prctl(PR_SET_NO_NEW_PRIVS, 1)` | 设置 Host `no_new_privs = 1` | 未在 `libc_call()` 本地拦截，经中继转发至 $U_{k-1}$ Guest 内核，将 Guest `current->no_new_privs` 也置为 1（同时 Host 任务早已继承 `no_new_privs = 1`），两侧均满足安全校验 |
| `drop_privileges()` | 若 `geteuid() == 0` 降权至 nobody | 非 root 时自动无操作；Guest 内若以 root 运行同样安全降权（`session` 与 `exe` 均已打开为 FD） |
| `prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog)` | 在 Host 安装 64 位架构锁 BPF（禁止 32 位/x32 系统调用） | **关键点**：Host `unkernel.ko` 在 [libc_call()](native/module/unkernel.c) 中识别：若当前任务已是 `BIND_ACTIVE` 且 Host `current->seccomp.mode == SECCOMP_MODE_FILTER`，且用户传入的 `prog` 与标准 4/6 条架构锁 BPF 字节码完全一致，则直接返回 `0`（不叠加 BPF 层数，不放行任意自定义过滤器，真实 Host 缺少 seccomp 时仍 fail-closed） |
| `register_waiter()` / `pidfd_open()` | 可选优化 | 现有实现已对 `memfd_create` 失败（`-ENOSYS`/`-EOPNOTSUPP`）和 `pidfd_open` 失败优雅降级（退化为 50ms `waitpid(WNOHANG)` 轮询），零阻塞 |

通过上述对 `PR_SET_SECCOMP` 的精确识别，**[launch()](native/runtime/native_spawn.c) 本身一行逻辑无需分叉**，$U_0$ 与 $U_{100}$ 执行完全相同的机器码。

### 3.5 正交可选优化（非递归阻塞项，建议后续跟进）

以下改进与递归中继正交，可独立评估实施：

1. **内核侧内置不可变 `shmem_file_setup` waiter 映像**：目前 `native_spawn.c` 的 `register_waiter()` 用 40 余行代码通过 `memfd_create` + `F_SEAL_*` 构造一个仅执行 `pause()` 的极小 ELF 并通过 `UKN_SET_WAITER` 提交给内核。由 `unkernel.ko` 直接内置该数十字节只读 `shmem` 映像，可同时删除 `UKN_SET_WAITER` 与 `register_waiter()`，并消除嵌套时 `memfd_create` 的额外降级差异。
2. **静态链接自包含的 `unkernel` 二进制**：若 $U_k$ 运行的 `unkernel` 可执行文件本身静态链接（含 `libunkernel`、无 `PT_INTERP`），则跨任意不同发行版嵌套（例如 Debian Host $\to$ Alpine $U_0$ $\to$ Debian $U_1$）完全脱离 Host `/usr/lib` 依赖（见第 5.4 节边界说明）。
3. **交互式 Go CLI 补齐少量外设 syscall**：若在嵌套层内直接运行交互式 Go CLI，需补充 `ioctl(TCSETS/TCSETSW)` 终端属性支持，并确认 Go 运行时在 `eventfd2` 不可用时的 `pipe2` 回落路径。

---

## 4. Guest 内核静态内置 `/proc/unkernel` 中继驱动设计

这是归纳步 $P(k) \implies P(k+1)$ 的核心载体。该驱动静态编译进 Guest Linux 内核（`arch/wasm/kernel/native_relay.c`，约 800～1100 行），与 Host `unkernel.ko` 共享 [include/uk_native.h](include/uk_native.h) 与 [include/uk_native_kernel.h](include/uk_native_kernel.h)，向上层用户态（$U_{k+1}$ 的父 Runtime $U_k$）暴露与 Host `unkernel.ko` **字节级一致的 ABI v8 `/proc/unkernel` 接口**。

### 4.1 核心数据结构

在 Guest `arch/wasm` 内核中，将每个已绑定到中继会话的 Guest Task 与一个 `struct relay_binding` 关联（挂接在现有 `struct native_task` / `task_struct` 扩展字段上）：

```c
struct relay_session {
    spinlock_t lock;
    struct pid *owner;                  /* 创建该中继会话的 U_k 进程 TGID */
    u32 task_limit, queue_limit;
    atomic_t stopped;
    struct relay_binding **slots;       /* [0 .. task_limit - 1] */
    struct list_head members;
    struct list_head queue;             /* 待 U_k read() 读取的 struct ukn_request 队列 */
    wait_queue_head_t poll_wq;          /* U_k poll/epoll/read 等待队列 */
    u64 next_task_id, next_req_id;
    struct xarray maps;                 /* 外层 map_id <-> 内层 (binding, inner_map_id) 映射 */
};

enum relay_state {
    RELAY_RESERVED = 1,                 /* 已 UKN_BIND_SLOT，等待 launcher execveat */
    RELAY_ACTIVE   = 2,                 /* execveat 提交成功，全面接管该 task 的系统调用 */
    RELAY_EMU_WAIT = 3,                 /* 已切换回内层 EMU，等待内层返回退出状态 */
};

struct relay_binding {
    struct relay_session *session;
    struct task_struct *task_ptr;       /* 对应的本层 Guest Task */
    u64 task_id;                        /* 在本 relay_session 内的稳定任务 ID */
    u32 slot, generation;
    enum relay_state state;
    struct file *image;                 /* UKN_BIND_SLOT 预钉的可执行文件 */
    /* 当前在途请求状态（供 U_k 通过 UKN_TRANSFER / write 响应驱动） */
    u64 active_req_id, active_call_id;
    struct ukn_slot *cur_slot;          /* 指向本层正在处理的 native frame，实现零多余分配 */
    struct ukn_response resp;           /* U_k 写入的动作响应 */
    bool resp_ready, cancelled;
    wait_queue_head_t resp_wq;          /* 当前 Guest Task 等待 U_k 响应的队列 */
    /* execve 分阶段接力上下文 */
    struct file *staged_file;
    char *staged_strings;
    u32 staged_argc, staged_envc, staged_bytes;
};
```

> **零额外 68 KiB 缓冲分配**：当 $U_k$ 的 `uk_native_user_loop()` 进入中继路径时，当前 Guest Task 已经在栈/堆上持有来自下层的 `frame`（`struct ukn_slot`）。`cur_slot` 直接指向该 `frame`：当 $U_{k+1}$ 的父进程 $U_k$ 调用 `UKN_TRANSFER` 时，直接对该 `frame` 执行 `copy_to_user` / `copy_from_user`，中间层不再额外分配 68 KiB 私有页！

### 4.2 拦截切入点：`uk_native_user_loop()` 中继钩子

在 Guest Linux 内核的 `arch/wasm/kernel/native_user.c` 中，每个运行在 Native 模式的 Guest Task 都停留在 `uk_native_user_loop()` 中循环接收来自下层（Host $S_0$ 或上层中继 $S_{k-1}$）的 `ukn_request`。

只需在分派 `native_call()` 之前插入一个极薄的判断钩子：

```c
struct relay_binding *rb = current_relay_binding();

if (rb && rb->state == RELAY_ACTIVE) {
    /* 该任务已完全移交由本层 /proc/unkernel 会话（即子 Unkernel）代理。
     * 所有来自下层的 UKN_SYSCALL / UKN_FAULT / UKN_CANCEL_SYSCALL / UKN_EXIT
     * 均不进入本层 native_call()，直接进入中继状态机！ */
    return native_relay_handle(rb, req, frame);
}

/* 若 rb->state == RELAY_RESERVED：
 * 说明当前仍是子 Unkernel 的 launcher 进程，尚未完成 execveat。
 * 此时 execveat 照常进入本层 native_reexec_call()，由本层判定 --syscall-mount
 * 并向下一层发起 UKN_STAGE_EXEC！ */
```

这个 `RELAY_RESERVED` $\to$ `RELAY_ACTIVE` 两态切换正是整个递归架构最精妙的支点：
- **`RELAY_RESERVED` 期间**：launcher 的 `close(session)` 与 `execveat(exe)` 由**本层** Guest 内核处理；本层识别 `exe` 属于本层的 `--syscall-mount :rx`，于是把 `execveat` 翻译为向下一层的 `UKN_STAGE_EXEC`。
- **`execveat` 提交瞬间**：本层在收到下层提交成功的 `UKN_EXEC` / 返回点时，将 `rb->state` 原子翻转为 `RELAY_ACTIVE`，同时向本层的 `relay_session` 投递 `UKN_EXEC` 事件唤醒子 Unkernel。
- **`RELAY_ACTIVE` 之后**：该进程及其 `clone` 出的所有后代线程/进程的全部代理事件，均由 `native_relay_handle()` 原样向上中继给子 Unkernel。

### 4.3 完整事件与动作中继状态机

下表覆盖 `include/uk_native.h` 中定义的全部 `ukn_event` 与 `ukn_action`，确保没有任何一类系统调用或边界事件遗漏：

| 事件 / 动作 | 方向与触发场景 | 本层 Guest 中继驱动（$U_{k-1}$）的处理逻辑 |
| --- | --- | --- |
| **`UKN_SYSCALL`（普通调用）** | 下层 $\to$ $U_{k-1}$ $\to$ $U_k$ | 为 `rb` 生成本会话内的新 `req_id`、`call_id`，将 `req`（含 `UKN_REQ_PULL` 标志与元数据摘要）入队 `rb->session->queue` 并唤醒 `poll_wq`；阻塞等待 `resp_wq`。若 $U_k$ 调用 `UKN_TRANSFER(UKN_PULL)`，直接按 `offset/len` 从 `frame` 拷贝到 $U_k$ 用户空间；若 $U_k$ 调用 `UKN_TRANSFER(UKN_PUSH)`，拷贝回 `frame`；收到 `UKN_RETURN` 时，把结果与写回字节向上一层 `UKN_RETURN` |
| **续传动作：`UKN_COPY_IN`、`UKN_CHECK_OUT`、`UKN_COPY_ADDR`、`UKN_MSG_IN`、`UKN_MSG_OUT`、`UKN_PAIR_OUT`、`UKN_EXEC_MORE`** | $U_k$ $\to$ $U_{k-1}$ $\to$ 下层 $\to$ $U_{k-1}$ $\to$ $U_k$ | $U_{k-1}$ 将 $U_k$ 发出的续传动作原样转成对下层的同名动作；待下层返回 `UKN_COPIED` / `UKN_HOST_RESULT` 并更新 `frame` 后，生成对应的内层 `UKN_COPIED` / `UKN_HOST_RESULT` 入队唤醒 $U_k$，循环直至 $U_k$ 返回最终 `UKN_RETURN` |
| **`UKN_INSTALL_FD`（占位 FD 安装）** | $U_k$ $\to$ $U_{k-1}$ $\to$ 下层 | 将 `UKN_INSTALL_FD`（单 FD 或成对 FD 预留）原样向下透传给下层，把下层回报的已安装 Host FD 号通过 `UKN_HOST_RESULT` 回传给 $U_k$；若 $U_k$ 最终返回错误，下层照常自动回滚预留 |
| **`UKN_CONTINUE_REPORT`（运行库文件授权）** | $U_k$ $\to$ $U_{k-1}$ $\to$ 下层 | 当 `arg == 0`（文件生命周期/运行库授权）时，原样向下透传 `UKN_CONTINUE_REPORT`；Host `unkernel.ko` 仍在最底层独立校验 `ukn_runtime_path()` 与固定路径打开，结果经 `UKN_HOST_RESULT` 逐层回传 |
| **`clone` / `fork` / `vfork` / `clone3`（双层槽位链式预留）** | 下层 $\to$ $U_{k-1}$ $\to$ $U_k$ | 1. 下层先将 `clone` 请求上报至 $U_{k-1}$，再中继给 $U_k$。<br>2. $U_k$ 为子任务分配其会话内的 `(child_slot_k, child_gen_k)`，返回 `UKN_CONTINUE_REPORT(slot=child_slot_k, gen=child_gen_k)`。<br>3. $U_{k-1}$ 在自身内核中为该子进程创建一个配对的 Guest `task_struct`（通过本层标准 native `clone` 路径向下一层申请 `(child_slot_{k-1}, child_gen_{k-1})`），并预先挂载处于 `RELAY_ACTIVE` 态的子 `relay_binding`（绑定 `child_slot_k, child_gen_k`）。<br>4. 向下一层发送 `UKN_CONTINUE_REPORT(slot=child_slot_{k-1}, gen=child_gen_{k-1})`；下层完成真实 Linux `clone` 后同时上报 `UKN_CREATE_TASK`（子槽位）与 `UKN_HOST_RESULT`（父槽位），$U_{k-1}$ 分别翻译为内层槽位上报给 $U_k$ |
| **`execve` / `execveat` + `UKN_STAGE_EXEC`（链式重执行）** | $U_k$ 内的 Native 进程执行新程序 | 1. 原始 `execve`/`execveat` 请求经中继到达 $U_k$。<br>2. $U_k$ 检查目标路径：若命中 $U_k$ 的 `--syscall-mount :rx`，则 $U_k$ 对其持有的下层会话 FD $s_k$ 调用 `ioctl(s_k, UKN_STAGE_EXEC, {task, id, slot, gen, fd_in_Uk_1, strings, bytes})`。<br>3. $U_{k-1}$ 的中继驱动收到 `UKN_STAGE_EXEC`：验证 `task/id` 匹配 `rb` 当前在途的 `execve` 请求；检查 `fd_in_Uk_1` 对应的 `struct file *` 是否位于 $U_{k-1}$ 自己的 `--syscall-mount :rx` 上！<br>4. **命中**：$U_{k-1}$ 提取底层 `host_fd`（在 $U_{k-2}$ 中的 FD），向 $U_{k-2}$ 发起 `UKN_STAGE_EXEC`（若 `bytes > 64 KiB` 则经 `UKN_EXEC_MORE` 流式接力），直至 Host $S_0$ 完成一次 `kernel_execve()`。<br>5. **未命中**（例如目标只在 $U_{k-1}$ 内部、未挂载自下层）：`UKN_STAGE_EXEC` 返回 `-EXDEV`（或 `UKN_STAGED` 返回负错误码），$U_k$ 收到后自动触发标准 `UKN_SWITCH_EMU` 回落至 $U_k$ 的 EMU 执行！ |
| **`UKN_SWITCH_EMU` 与 `UKN_EMU_WAIT`（跨层 Native $\to$ EMU 回落）** | $U_k$ $\to$ $U_{k-1}$ $\to$ 下层 | $U_k$ 发送 `UKN_SWITCH_EMU` $\to$ $U_{k-1}$ 向下透传 `UKN_SWITCH_EMU` $\to$ Host $S_0$ 替换为 waiter 并上报 `UKN_EMU_WAIT` $\to$ $U_{k-1}$ 将 `rb->state` 置为 `RELAY_EMU_WAIT` 并向上透传 `UKN_EMU_WAIT` 给 $U_k$；当 $U_k$ 内 EMU 进程退出后通过 `UKN_RETURN(wait_status)` 回复 `UKN_EMU_WAIT` 时，$U_{k-1}$ 向下透传退出码，Host waiter 正常退出 |
| **针对 EMU Waiter 的 `kill` 槽位翻译** | 下层 $\to$ $U_{k-1}$ $\to$ $U_k$ | 当 Host $S_0$ 将某进程对 `emu_waiter` 的 `kill()` 编码为 `UKN_SYSCALL(kill)`（`result = target_task`, `args[0] = target_slot`, `args[2] = target_gen`）并送达 $U_{k-1}$ 时，$U_{k-1}$ 按 `target_slot` 查出对应 `relay_binding`，将 `(result, args[0], args[2])` 翻译为本中继会话的 `(rb_target->task_id, rb_target->slot, rb_target->generation)` 后转发给 $U_k$ |
| **文件 `mmap`、`UKN_FAULT` 与 `UKN_DROP_MAP`** | 双向令牌映射 | 1. 文件 `mmap` 返回正令牌 `inner_token` 时，$U_{k-1}$ 向上下层映射表 `session->maps` 分配唯一 `outer_token` 记录 `(rb, inner_token)` 并返回 `outer_token` 给下层（保留 `arg = 1` noexec 标志）。<br>2. 下层触发 `UKN_FAULT(map_id=outer_token, result=offset)` 时，$U_{k-1}$ 查表翻译为 `inner_token` 上报给 $U_k$；$U_k$ 通过 `UKN_TRANSFER(UKN_PUSH, offset=UKN_PAGE_SIZE, len=4096)` 填入单页并返回 `UKN_RETURN(0)` 后，$U_{k-1}$ 推送回下层。<br>3. 下层异步发出 `UKN_DROP_MAP(outer_token)` 时，$U_{k-1}$ 移除映射表项并异步向 $U_k$ 入队 `UKN_DROP_MAP(inner_token)` |
| **`UKN_SIGNAL` 与 `UKN_CANCEL_SYSCALL`** | 双向异步控制 | 1. $U_k$ 调用 `ioctl(s_k, UKN_SIGNAL, {task, sig, flags})` $\to$ $U_{k-1}$ 查出目标 `rb` 对应的下层 `outer_task`，向下一层发送 `UKN_SIGNAL({outer_task, sig, flags})`。<br>2. 下层上报 `UKN_CANCEL_SYSCALL(req_id)` $\to$ $U_{k-1}$ 标记 `rb->cancelled = true` 并向 $U_k$ 入队 `UKN_CANCEL_SYSCALL(rb->active_req_id)` |
| **`UKN_EXIT` 与 `UKN_STOP` / 会话关闭** | 生命周期终止 | 1. 下层上报 `UKN_EXIT(status)` $\to$ $U_{k-1}$ 释放 `rb`、向 $U_k$ 入队 `UKN_EXIT(status)` 并退出该 Guest Task。<br>2. $U_k$ 调用 `UKN_STOP` 或崩溃关闭会话 FD `s_k`（`release()`）$\to$ $U_{k-1}$ 标记 `s->stopped = 1`，唤醒所有等待 `resp_wq` 的 `rb` 使其退出中继，并遍历 `s->members` 向下一层逐个发送 `UKN_SIGNAL(UKN_SIGNAL_FORCE, SIGKILL)`（纯迭代循环，无内核栈递归） |

### 4.4 进程关闭与崩溃回收的逐层收敛

验证任意中间层异常崩溃（例如 `kill -9` 杀死 $U_1$ 或 $U_0$）时的回收路径：

- **场景 A：最外层 $U_0$ 崩溃**
  - Host Linux 关闭 $U_0$ 的会话 FD $S_0$ $\to$ Host `stop_session(S0)` 遍历 $S_0$ 的全部 `members`（包含 $U_1, U_2, \dots, U_k$ 及其所有子进程），直接一次性向所有物理进程投递 `SIGKILL`，零孤儿进程。
- **场景 B：中间层 $U_k$ 崩溃（$k \ge 1$）**
  - Host $S_0$ 检测到 $U_k$ 退出，向 $U_0 \to \dots \to U_{k-1}$ 逐层上报 `UKN_EXIT`。
  - $U_{k-1}$ 回收 $U_k$ 的 Guest `task_struct`，自动关闭 $U_k$ 打开的 `relay_session` 文件描述符 $s_k$。
  - $s_k$ 的 `release()` 回调在 $U_{k-1}$ 内核触发 `relay_stop_session(S_k)`：标记 `stopped`，唤醒所有在途 `rb`，并对 $S_k$ 下的所有直属子进程（即 $U_{k+1}$ 及其在 $U_k$ 内的 Native 子进程）发出 `UKN_SIGNAL(UKN_SIGNAL_FORCE)` $\to$ 传至 Host $S_0$ 杀死 $U_{k+1}$。
  - $U_{k+1}$ 退出后再按同样归纳步关闭 $S_{k+1}$ 杀死 $U_{k+2}$，直至叶节点全部清空，**每层均在各自任务上下文迭代执行，无递归调用栈溢出风险**。

---

## 5. 正确性、安全性、并发与性能验证

### 5.1 数学归纳法证明

定义命题 $P(k)$：*“$U_k$ 可以作为标准 Native 进程正常运行，且能通过 `/proc/unkernel` 以 Native 模式正常启动并管理任意子进程（含 $U_{k+1}$），单帧协议大小严格受限于 $(2280\text{ B meta}, 65536\text{ B data})$，且纯计算路径直接在 Host CPU 执行。”*

- **基底 $P(0)$**：$U_0$ 运行在 Host $L_0$ 上，使用 Host `unkernel.ko` 提供的 ABI v8 `/proc/unkernel`，挂载 `--syscall-mount :rx`，所有条件由 [NATIVE_SYSCALL.md](NATIVE_SYSCALL.md) 与第 3.1 节保障成立。
- **归纳步 $P(k) \implies P(k+1)$**：假设 $P(k)$ 成立，则 $U_{k+1}$ 是由 $U_k$ 通过 $U_{k-1}$ 的 `/proc/unkernel`（$k=0$ 时为 Host）拉起的 Native 进程。
  1. $U_{k+1}$ 获得的 `/proc/unkernel` 由 $U_k$ 静态内置的中继驱动提供，ABI 与 Host `unkernel.ko` 100% 相同；
  2. $U_{k+1}$ 执行 `UKN_CREATE`、`UKN_TRANSFER`、`UKN_BIND_SLOT`、`UKN_STAGE_EXEC` 等全部由第 3.3 节和第 4.3 节逐层无损中继，且每跳报文严格满足 `meta <= 2280 B`、`data <= 65536 B`；
  3. $U_{k+1}$ 派生的 launcher $L_{k+1}$ 的 `setsid`、`NO_NEW_PRIVS`、`SECCOMP` 均按第 3.4 节幂等通过；`UKN_BIND_SLOT` 成功后由 Host $S_0$ 同步流并隔离 `family`；`execveat` 经 `UKN_STAGE_EXEC` 链最终在 Host $S_0$ 执行唯一一次 `kernel_execve()`；
  4. $U_{k+1}$ 及其子进程均作为 Host $S_0$ 的 `BIND_ACTIVE` 进程运行在真实 Host CPU 上，纯计算 syscall 由 Host 本地放行。
  故 $P(k+1)$ 成立。由数学归纳法，$\forall k \in \mathbb{N}$，$P(k)$ 恒成立。$\blacksquare$

### 5.2 安全不变量

| 安全属性 | 保证机制 |
| --- | --- |
| **零逃逸窗口** | 任意嵌套进程 $U_k$（$k \ge 1$）及其 launcher $L_k$ 自 `fork` 诞生至退出全程处于 Host $S_0$ 的 `BIND_ACTIVE` ftrace 拦截下，不存在 Host 侧的 `BIND_RESERVED` 未拦截空窗 |
| **横向与向上 PID 隔离** | 中继 `UKN_BIND_SLOT` 成功时 Host $S_0$ 重置 `b->family = b->task`，任意子层无法 `getppid()` 探测父层 Host PID，也无法 `kill()` 父层或兄弟层 |
| **权限单调不增（权能收缩）** | $U_k$ 的 `--syscall-mount` 只能挂载 $U_{k-1}$ 挂载给它的只读/可执行子树（或其内部普通文件，后者自动回落 EMU）；任意一层拒绝执行（缺少 `:x`）或校验 ELF 失败即阻断整条 `UKN_STAGE_EXEC` 链 |
| **防递归 Fork 炸弹与内存耗尽** | 所有深度 $1 \dots N$ 的全部进程与线程共同受 Host $S_0$ 的 `task_limit` 与私有页上限封顶；中间层中继复用当前 `frame`，不新增每层 68 KiB 滞留页 |
| **64 位架构锁不退化** | Host 侧在 $U_0 \to U_1$ 时安装的 seccomp 架构锁自动跨 `fork`/`execve` 继承至所有后代层，第 3.4 节仅对相同架构锁去重，绝不放行自定义过滤或解除限制 |

### 5.3 并发、背压与死锁自由证明

多层中继引入了线程间的等待依赖，必须证明在多核与满负载下不会发生跨层死锁：

- **依赖图为严格有向无环图（DAG）**：
  - 设每个 Unkernel 实例 $U_j$ 内部具有独立的异步/多线程 Native 分发循环（`native_user.c` 的 Guest Task 与 Runtime 事件线程解耦，见 [NATIVE_SYSCALL.md 第 12、13 节](NATIVE_SYSCALL.md#13-背压通知和共享内存生命周期)）。
  - 请求流向严格单调：$S_0$（下层）$\to U_0 \to U_1 \to \dots \to U_k$（最内层处理者）；数据拉取/推送（`UKN_TRANSFER`）由 $U_j$ 的 Runtime 线程向 $S_j$（$U_{j-1}$）发起，且 $U_{j-1}$ 在 `relay_ioctl(UKN_TRANSFER)` 中**纯内存拷贝，不等待 $U_j$ 的任何锁或回复**！
  - 因此，等待关系严格满足偏序：正在等待回复的 $U_{j-1}$ Guest Task 只等待 $U_j$；而 $U_j$ 为了服务该请求所发出的 `read(s_j)`、`UKN_TRANSFER(s_j)`、`write(s_j)` 全都在 $U_{j-1}$ 内核中以**无阻塞或仅依赖下层 I/O 完成的短路径**完成，绝不反向等待被阻塞的那个 `rb`！
- **关键防死锁约束（必须遵守）**：
  1. **中继任务与会话服务任务解耦**：在 $U_{j-1}$ 中，服务 $U_j$ 发出的 `ioctl(s_j, UKN_TRANSFER)` / `write(s_j)` 的是 **$U_j$ 自身的 Guest Task**，而被阻塞等待 $U_j$ 响应的是 **$U_{j+1}$ 的 Guest Task**——两者在 $U_{j-1}$ 中是完全不同的 `struct task_struct`！只要 $U_{j-1}$ 分配的 `vCPU` / 调度槽位不被单个阻塞任务独占（Guest Linux 为抢占式/协作式多任务调度，阻塞在 `wait_event_interruptible(rb->resp_wq)` 会主动让出 Guest CPU），就不会出现单 vCPU 饥饿死锁。
  2. **Host $S_0$ 队列容量与阻塞隔离**：`S0` 的 `queue_limit` 应允许同屏活跃的全部嵌套层控制请求入队；同时因 [NATIVE_SYSCALL.md 第 13.2 节](NATIVE_SYSCALL.md#132-分离任务请求和传输容量) 已将传输页与任务数解耦、且不持自旋锁跨用户访问或等待，故不会发生共享窗口耗尽死锁（ABI v8 已彻底移除共享窗口池！）。
  3. **可中断等待**：所有 `wait_event_interruptible(rb->resp_wq, ...)` 必须响应 `s->stopped`、`rb->cancelled` 与致命信号，确保 `UKN_STOP` 或 `SIGKILL` 可随时打断任意深度的在途链条。

### 5.4 已知边界：动态链接二进制（`PT_INTERP`）与静态二进制

必须明确记录一个源于 Linux `load_elf_binary()` 内核机制的客观边界：

- **静态 ELF（无 `PT_INTERP`）**：100% 跨层自包含。无论 Host、$U_0$、$U_1$、$U_2$ 使用何种发行版（Alpine / Debian / 空 initramfs），只要二进制经 `--syscall-mount :rx` 逐层挂载，均可在任意深度以 Native 模式原生运行。
- **动态 ELF（含 `PT_INTERP`）**：Host Linux 的 `kernel_execve()` 在加载 `PT_INTERP`（如 `/lib/ld-musl-x86_64.so.1` 或 `/lib64/ld-linux-x86-64.so.2`）时由 Host 内核直接从 **Host 根文件系统**打开动态链接器；后续 `openat` 经 `UKN_CONTINUE_REPORT` 运行库授权机制打开的 `.so` 同样受限于 Host 侧的 [ukn_runtime_path()](include/uk_native.h)。
  - 这与单层 Native 的动态库边界完全一致（见 [NATIVE_SYSCALL.md 第 11.3 节](NATIVE_SYSCALL.md#113-动态链接库加载)）：只要 Host 上安装了对应的 `ld.so` 与基础运行库，多层嵌套中的动态二进制照常工作；若追求跨异构发行版零依赖的嵌套，则对 `unkernel` 本体及核心工具采用静态链接即可。

### 5.5 性能模型

设递归嵌套深度为 $N$（$U_0$ 为 $N=0$，$U_N$ 为最内层），单跳 Native 系统调用往返耗时为 $t_{\text{hop}}$（按 [NATIVE_SYSCALL.md 第 14.2 节](NATIVE_SYSCALL.md#142-单线程往返耗时2026-12-22) 实测参考量级约为十数至数十微秒）：

| 操作类别 | 耗时复杂度 | 说明 |
| --- | --- | --- |
| 纯 CPU 计算、`vmlinux.elf` 执行、函数调用 | **$O(1)$** | 直接在 Host CPU 原生执行，零额外开销 |
| 匿名 `mmap`/`mprotect`/`munmap`/`brk`、`futex`、`clock_gettime`、`getrandom`、信号掩码、同家族 `wait4`/`getpid`/`kill` | **$O(1)$** | 由 Host `unkernel.ko` 本地直接放行，完全不经过中继链 |
| 普通 Guest I/O（`open`/`read`/`write`/`stat`/Socket） | $O(N \cdot t_{\text{hop}})$ | 逐层经过每一层 Unkernel 的 VFS/协议栈与策略检查 |
| 大块连续 I/O（64 KiB 块传输） | $O(N)$ 次直接单拷贝 | ABI v8 消除每层 68 KiB 共享窗口二次拷贝，带宽损耗减半 |
| 进程创建（`fork` + `execve`） | $O(N)$ 控制往返 + **1 次** Host `kernel_execve` | 无论深度多大，物理进程加载只发生一次 |

---

## 6. 分阶段实施与实测验收（2026-12-23）

全部 4 个阶段（R0–R3）均已实现，并在 Linux x86-64（WSL2 6.6）与 Linux AArch64（OrbStack 7.2）上完成独立验证与全量单层回归。

### 阶段 R0：ABI v8 —— 去除共享窗口池（已验收）

- **实现**：
  - [include/uk_native.h](include/uk_native.h)：升 `UKN_VERSION` 至 `8`，精简 `struct ukn_config`（16 B），以直接用户缓冲区切片 `struct ukn_transfer`（56 B）与 `UKN_TRANSFER _IOW` 替代共享窗口池，元数据并入 `struct ukn_slot`（2280 B `meta` 联合体 + 64 KiB `data`）。
  - [native/module/unkernel.c](native/module/unkernel.c) 与 [native/module/guest_transport.h](native/module/guest_transport.h)：删除 `vmalloc_user` 池、`.mmap`、`s->windows`/`s->dirty`，改为按切片 `copy_to_user`/`copy_from_user`（$\le 60\text{ KiB}$ 单次传输，$60\text{--}64\text{ KiB}$ 两段切片）。
  - [native/runtime/native_spawn.c](native/runtime/native_spawn.c) 与 Guest `arch/wasm/kernel/native_transfer.h` / `native_user.c`：删除 `MAP_SHARED | MAP_FIXED` 窗口映射、补洞与关中断借用。
- **双平台验收（2026-12-23）**：
  - x86-64 与 AArch64 全量 `native/tests/native-proxy/verify.sh`（36 项代理套件、`uk_file_test` 9 模式 × UP/SMP、`interfaces`、`check.sh` 10 模式 × UP/SMP）100% 通过，`pool_bytes == 0`，且 `pressure.py` 确认 Host 与 Guest 的 `transfers` 和 `transfer_bytes` 逐字节一致、零泄漏。

### 阶段 R1–R3：两层自举、Host 中继与 Guest 内核内置 `/proc/unkernel`（已验收）

- **Host 中继与 Launcher 幂等（R2）**：
  - 新增 [native/module/guest_ukn.h](native/module/guest_ukn.h)，并在 [native/module/unkernel.c](native/module/unkernel.c) 与 [native/module/guest_fds.h](native/module/guest_fds.h) 接入：中继 `UKN_CREATE`（复用 `UKN_INSTALL_FD`）、`UKN_TRANSFER`（64 KiB 完整读写）、`UKN_BIND_SLOT`（成功后同步 `install_streams()` 并重置 `b->family = b->task` 隔离父层）、`UKN_STAGE_EXEC`（经 `UKN_EXEC_MORE` 自动分块支持 $>64\text{ KiB}$ 参数）、`UKN_SIGNAL`/`UKN_SLOT_STATE`/`UKN_STOP`/`UKN_MEMORY`/`UKN_SET_WAITER`，以及对精确标准 64 位架构锁 BPF 的 `PR_SET_SECCOMP` 幂等识别（非标准过滤仍转发/拒绝）。
  - 静态单元测试 [ukn-relay-r2.c](native/tests/native-proxy/ukn-relay-r2.c)（含 150 KiB 分块 `UKN_STAGE_EXEC`、64 KiB `UKN_TRANSFER`、`getppid()==0` 与 `kill(parent)==-ESRCH` 家族隔离、部分流同步、标准与非标准 seccomp 过滤验证）在 x86-64 与 AArch64 均 100% 通过。
- **Guest 内核内置 `/proc/unkernel` 中继驱动（R3）**：
  - 在 Guest 内核新增 `arch/wasm/kernel/native_relay.h`（已导出至 `kernel/patches/linux/wasm-upgrade-native-proxy-to-ABI-v8-and-add-proc-unk.patch`），静态提供 `/proc/unkernel` 与匿名会话 FD，完整实现 `RELAY_RESERVED -> RELAY_ACTIVE`（含 `kwfile_native_token` 校验）、`clone` 双槽链式预留、`UKN_STAGE_EXEC` 链式接力、`UKN_FAULT`/`UKN_DROP_MAP` 令牌映射、waiter 槽位翻译、不可回退 EMU 的 `-EXDEV` 保护以及迭代式会话撕毁。
  - 参数化深度 $N$ 测试使用标准 Go CLI 套件 [nest-go.py](native/tests/native-proxy/nest-go.py) 与最内层综合负载 [nest-workload.c](native/tests/native-proxy/nest-workload.c)（在 $U_N$ 内验证 `getppid()==0`、4 线程 `pthread`+`futex`、192 KiB 文件 I/O 与私有 `mmap` 缺页、管道与 Unix `socketpair`+`poll`、80 KiB 超大参数多块 `UKN_STAGE_EXEC` 重执行、`Native -> EMU` 回落 `/bin/busybox`，以及纯 CPU + 匿名 `mmap` 基准）。

### 标准 Go CLI（`unkernel` + `libunkernel.so`）递归套娃补齐与双平台验收（2026-12-23）

为使标准动态链接 Go CLI `unkernel`（含 `dlopen("libunkernel.so")`、纯 Go NAT 与交互式 PTY）无需任何修改即可直接递归嵌套运行，补齐了以下四项内核与模块能力：

1. **`eventfd` / `eventfd2` 代理**（Go 运行时 `netpollinit` 必需）：
   - Host `native/module/`（[unkernel.c](native/module/unkernel.c)、[guest_fds.h](native/module/guest_fds.h)、[guest_wait.h](native/module/guest_wait.h)）与 Guest 内核（`fs/eventfd.c` `uk_native_eventfd_file()`、`arch/wasm/kernel/native_wait.h`、`native_user.c`，已导出至 `kernel/patches/linux/wasm-proxy-native-eventfd-termios-set-and-uname.patch`）统一经 `UKN_INSTALL_FD` 协调安装 Guest `eventfd`，支持 `EFD_CLOEXEC` / `EFD_NONBLOCK` / `EFD_SEMAPHORE` 与跨线程 `epoll` 唤醒。
2. **交互式终端 `TCSETS*` / `TCSETS2*` 与 `uname` 代理**：
   - 在 Host 模块与 Guest `native_ioctl()` 中补齐 `TCSETS`/`TCSETSW`/`TCSETSF`/`TCSETS2`/`TCSETSW2`/`TCSETSF2`，使多层交互式 `unkernel`（`term.MakeRaw` / `term.Restore` 与 `TIOCGWINSZ`）可逐层透传原始终端与窗口尺寸；补齐 `uname()` 代理以返回 Guest `utsname`。
3. **Linux ≥ 6.10 独立伪文件系统支撑可执行 Guest `.so` 私有映射**：
   - Linux 6.13+ / 7.2 为 `anon_inodefs` 强制设置 `SB_I_NOEXEC`，会直接以 `-EPERM` 拦截 `dlopen("/u/libunkernel.so")` 的 `PROT_EXEC` 私有映射。在 [native/module/guest_mmap.h](native/module/guest_mmap.h) 中对 Linux ≥ 6.10 改用模块内部无 `SB_I_NOEXEC` 的 `unkernel_map` 伪文件系统挂载（并配对 `fops_get()` / `flush_delayed_fput()` 保证模块卸载计数严格归零），由 `mapping_mmap()` 按 Guest 挂载自身的 `noexec` 属性执行权限控制。
4. **独立 `UKN_FAULT` 的 `active_call_id` 中继修正**：
   - 修正 `arch/wasm/kernel/native_relay.h` 中非 syscall 上下文触发的独立缺页（如 Go 新建工作线程首次缺页加载 `libunkernel.so` 代码页）时 `rb->active_call_id` 未同步更新导致 `UKN_TRANSFER(PUSH)` 返回 `-ENOENT`（`SIGBUS`）的问题。

- **双平台 Go CLI 套娃验收结果（[nest-go.py](native/tests/native-proxy/nest-go.py) + [eventfd-term.c](native/tests/native-proxy/eventfd-term.c)，2026-12-23）**：

| 验证项 | Linux x86-64（WSL2 6.6） | Linux AArch64（OrbStack 7.2） |
| --- | --- | --- |
| `eventfd` / `eventfd2` + `epoll`、`uname`、`TCSETS*`（UP & SMP） | **PASS** | **PASS** |
| Go CLI 自动发现 `libunkernel.so` 套娃（UP $N = 0, 1, 2, 3$，`--distro none`） | **4/4 PASS**（`2.12s / 4.32s / 7.12s / 11.84s`，CPU 基准 `2.8–3.4 ms`） | **4/4 PASS**（`2.12s / 4.40s / 7.32s / 12.55s`，CPU 基准 `4.4–6.2 ms`） |
| Go CLI SMP 2 vCPU 套娃（$N = 1, 2$） | **2/2 PASS**（`4.64s / 8.18s`） | **2/2 PASS**（`5.13s / 9.73s`） |
| Go CLI 完整 `alpine.erofs` 三层嵌套（$N = 2$） | **PASS**（`2.05s`，`hash=13fa2c5afbdcdef0`） | **PASS**（`2.59s`，`hash=13fa2c5afbdcdef0`） |
| 默认纯 Go NAT 模式（不带 `--no-net`，$U_0 \to U_1$） | **PASS** | **PASS** |
| 三层交互式 PTY（$U_0 \to U_1 \to U_2$，原始模式 + `30×100` `stty size` + 逐层退出与终端恢复） | **PASS** | **PASS** |
| Go CLI 崩溃撕毁（`SIGKILL U0` / `SIGKILL U1`）+ 模块引用计数与零泄漏 | **PASS**（零泄漏） | **PASS**（refcnt `0`，零泄漏） |
| 同步回归（`ukn-relay-r2` + 全量 `verify.sh`） | **100% PASS** | **100% PASS** |

### 动态任务槽位与非 root 启动授权（2026-12-23）

1. **全栈按活跃任务数动态分配，上限大幅提升至 `262144`**：
   - [include/uk_native.h](include/uk_native.h)：将 `UKN_MAX_TASKS` 从 `4096U` 提升至 `262144U`；[native/runtime/native_spawn.c](native/runtime/native_spawn.c) 默认 `UK_NATIVE_TASK_LIMIT` 从 `128` 提升至 `4096`。
   - Host `unkernel.ko`（[unkernel.c](native/module/unkernel.c)、[guest_transport.h](native/module/guest_transport.h)、[guest_process.h](native/module/guest_process.h)）：移除 `s->stop_targets` 与 `kvmalloc_array(s->task_limit)` 预分配，改以 `s->member_count` 动态计算信号数组并按 64 项固定栈批次分批终止；`bindings` 哈希表由 64 桶扩至 1024 桶。
   - Runtime（[native_spawn.c](native/runtime/native_spawn.c)）：`records`（初始 64）与事件队列（初始 256）改为按需倍增至上限；`wait_session()` 使用固定 65 项 `pollfds` 窗口（不再按 `task_limit` 分配）。
   - Guest 内核（`arch/wasm/kernel/native_user.c`，已导出至 `kernel/patches/linux/wasm-scan-native_tasks-xarray-on-shutdown-instead-of.patch`）：将关机阶段的 `0..task_limit` 线性扫描改为 `xa_for_each_start(&native_tasks, ...)` 活跃项遍历。
2. **非 root 启动 `unkernel`（移除运行期 `sudo` 依赖）**：
   - [native/module/unkernel.c](native/module/unkernel.c) 新增 `uid`、`gid`、`mode` 模块参数（默认 `uid=0 gid=0 mode=0600`，校验仅允许 `0600`–`0666` 且属主必有读写），通过 `proc_set_user()` 设置 `/proc/unkernel` 属主；`create_session()` 改以 `FMODE_READ | FMODE_WRITE` 结合 `inode_permission(file_mnt_idmap(file), file_inode(file), MAY_READ | MAY_WRITE)` 校验当前进程凭证，既允许获授权普通用户直接无 `sudo` 启动 `unkernel`，又保留降权后继承控制 FD 不可越权创建会话（`EPERM`）的安全不变量。
3. **双平台验收（[dynamic-limit-nonroot.py](native/tests/native-proxy/dynamic-limit-nonroot.py) + [high-threads.c](native/tests/native-proxy/high-threads.c) + [limits.py](native/tests/native-proxy/limits.py) + 全量回归，2026-12-23）**：

| 验证项 | Linux x86-64（WSL2 6.6） | Linux AArch64（OrbStack 7.2） |
| --- | --- | --- |
| 加载参数 `uid=1000 gid=1000 mode=0600`，未授权用户（`nobody`）打开 `/proc/unkernel` 返回 `EACCES` | **PASS** | **PASS** |
| 非 root 用户（`uid=1000`，无 `sudo`）300 并发 pthread（UP/SMP 默认 `4096` 与 `task_limit=262144`） | **PASS** | **PASS** |
| 非 root 用户（`uid=1000`，无 `sudo`）Go CLI $U_0 \to U_1 \to U_2$ 套娃、交互 PTY、SIGKILL 零泄漏 | **PASS** | **PASS** |
| 默认 root 模式 `limits.py`（默认 `4096` / 上限 `262144` / 拒绝 `262145`）、`waiter-registration` 降权 `EPERM`、`nest-go.py`、`ukn-relay-r2` 与全量 `verify.sh` | **100% PASS** | **100% PASS** |

### 硬编码上限全面审计与嵌套非 root 优化

在完成动态任务槽位与宿主机非 root 授权后，对 Host 模块、Native Runtime、`hosts/syscall`、Guest 内核与 Go CLI 进行了全栈上限审计，制定并实施以下优化：

1. **嵌套层（Guest `/proc/unkernel` 中继驱动）非 root 启动授权**：
   - Guest 内核 `arch/wasm/kernel/native_relay.h` 新增内核启动参数 `unkernel.uid`、`unkernel.gid`、`unkernel.mode`（默认 `uid=0 gid=0 mode=0600`，校验仅允许 `0600`–`0666` 且属主必有读写），在 `native_relay_init()` 通过 `proc_set_user()` 设置 `/proc/unkernel` 属主；同时兼容运行期在 Guest 内直接执行 `chown`/`chmod /proc/unkernel`；Go CLI 的 `DefaultCmdline`（[hosts/go/config.go](hosts/go/config.go)）默认传入 `unkernel.uid=1000 unkernel.gid=1000 unkernel.mode=0600`，使 Alpine/Debian 默认普通用户 `user (uid=1000)` 开箱即可无 `sudo` 递归套娃。
   - `native_relay_ioctl_create()` 移除硬编码 `GLOBAL_ROOT_UID` 检查，改为与 Host `unkernel.ko` 一致的 `FMODE_READ | FMODE_WRITE` + `inode_permission(file_mnt_idmap(f), file_inode(f), MAY_READ | MAY_WRITE)` 校验。
   - 效果：从 Host $L_0$ 到 $U_0 \to U_1 \to U_2 \dots$ 每一层均支持普通非 root 用户无 `sudo` 启动与套娃，同时保留未授权用户 `EACCES` 与降权后继承控制 FD 拒绝 `EPERM` 的安全不变量。
2. **消除 `execve` 固定 2 MiB 内核预分配（[guest_exec.h](native/module/guest_exec.h)）**：
   - 将每次 Native `execve`/`execveat` 固定 `kvmalloc(sizeof(*in) + PATH_MAX + UKN_ARG_MAX)`（约 2.01 MiB）改为初始 16 KiB，仅在 `argv + envp` 超过当前容量时按需倍增至上限 `UKN_ARG_MAX`（2 MiB），大幅降低高频 `fork+exec` 的内核内存与 `vmalloc` 争用。
3. **解除 4 GiB 遗留内存上限（`UK_MAX_MEMORY_BYTES`: `4 GiB` $\to$ `64 GiB`）**：
   - 将 Guest 内核 `arch/wasm/include/asm/native.h` 的 `uk_ptr_to_gpa()` 返回值及 `native.c`/`native_user.c` 调用点由 `u32` 升为 `u64`，将 `uk_start()` 的 `memory_end` 校验与 [unkernel.h](include/unkernel.h)、[arena.c](native/memory/arena.c)、[hosts/go/internal/abi/types.go](hosts/go/internal/abi/types.go) 统一提升至 `64 GiB`（同时在 `drivers/misc/kwshm.c` 对超过 `U32_MAX` 的 folio 显式返回 `-E2BIG` 避免静默截断，保留 `uk_m1_test.c` 的 4 GiB 高地址检查）。
4. **Runtime `pollfds` 与 `vcpus` 动态化及 CPU 上限统一至 `64`**：
   - [native_spawn.c](native/runtime/native_spawn.c)：将 `wait_session()` 的固定 `pollfds[65]` 改为按活跃已退出根子进程数动态扩容，消除超过 64 个根进程并发退出时的 50 ms 轮询回退。
   - [native/internal.h](native/internal.h) 与 [native/runtime/vm.c](native/runtime/vm.c)：将 `UK_MAX_CPUS` 由 `32` 统一至 `64`（对齐 `UKN_MAX_CPUS = 64`），`vm->vcpus` 改为按 `nr_cpus` 动态分配；Guest `arch/wasm/Kconfig` 允许 `CONFIG_NR_CPUS` 范围扩展至 `2..64`。
5. **`hosts/syscall/file` 动态请求槽位（消除 136 并发硬上限）**：
   - [hosts/syscall/file/internal.h](hosts/syscall/file/internal.h)、[worker.c](hosts/syscall/file/worker.c) 与 [win32.c](hosts/syscall/file/win32.c)：将内嵌固定数组 `slots[136]`/`buffers[136]` 改为指针表按需扩容至 `4096`（保持每个 `struct file_job` 地址稳定以兼容 Win32 IOCP 与请求哈希表，同时保留 `UK_FILE_TEST_PRESSURE` 模式 `CAPACITY=8` / `LIMIT=2` 测试契约）。
6. **Go 磁盘数量超限显式报错（[hosts/go/internal/disk/file.go](hosts/go/internal/disk/file.go)、[hosts/go/unkernel.go](hosts/go/unkernel.go)）**：
   - 导出 `disk.MaxDevices = 16`（与 Guest `KWBLK_MAX_DEVS = 16` 一致），在 `unkernel.Start()` 中校验磁盘数超限时显式返回错误，取代静默截断 `disks[:16]`。

> 审阅确认保留的合理边界：`UKN_DATA_SIZE = 64 KiB`（单次传输分片大小，读写/exec 均自动分块并维持无限套娃 $O(1)$ 报文不变量）、`UKN_ARG_MAX = 2 MiB`（对齐 Linux 默认 `ARG_MAX`）、`cache[8]`（Host 空闲帧缓存，非并发上限）、`UK_RING_CAPACITY = 64` / `maxRXQueueFrames = 4096`（批处理与背压流控窗口）。

- **双平台实测验收（[dynamic-limit-nonroot.py](native/tests/native-proxy/dynamic-limit-nonroot.py) + [nested-nonroot-check.c](native/tests/native-proxy/nested-nonroot-check.c) + [hosts/syscall/tests/file.py](hosts/syscall/tests/file.py) + 全量回归，2026-12-23）**：

| 验证项 | Linux x86-64（WSL2 6.6） | Linux AArch64（OrbStack 7.2） |
| --- | --- | --- |
| 全层零 root 嵌套（Host `uid=1000` 无 `sudo` $\to$ $U_0$ $\to$ $U_1$ 以 `uid=1000` 启动 $\to$ $U_2$ 以 `uid=1000` 启动 + `nest-workload`） | **PASS** | **PASS** |
| 嵌套层安全校验：每层 `nobody` 打开 `/proc/unkernel` 返回 `EACCES`、降权继承控制 FD 调用 `UKN_CREATE` 返回 `EPERM` | **PASS** | **PASS** |
| 嵌套层运行期 `chown 1000:1000 /proc/unkernel` 动态授权非 root 启动 $U_1$ | **PASS** | **PASS** |
| `> 4 GiB` 内存启动（`--memory 5120`）+ 动态 `execve` 缓冲倍增（512 KiB `argv`） | **PASS**（`MemTotal=5015 MiB`） | **PASS**（`MemTotal=5016 MiB`） |
| `hosts/syscall/tests/file.py` 动态分块槽位（4096 并发文件请求队列 + 128 workers + 取消重试） | **PASS**（handles `7/7`） | **PASS**（handles `5/5`） |
| `uk_m1_test`（UP & SMP 高地址 Arena）、Go `> 16` 块磁盘显式报错、Go `internal/abi` 单测 | **PASS** | **PASS** |
| 全量回归（`limits.py`、`nest-go.py`、`ukn-relay-r2`、`verify.sh` 含 `check.sh` 零泄漏） | **100% PASS** | **100% PASS** |

---

### 直投会话委派与 ABI v9（突破纯分层中继 $\Omega(2^N)$ 下界，已实施，2026-12-24）

早期 ABI v8 纯分层中继下，所有嵌套进程的系统调用均被迫先进入 $U_0$ 再逐层下传，且每层控制面拆分出约 6.8 次系统调用（实际放大 $O(6.8^N)$，理论下界亦为 $\Omega(2^N)$），嵌套至第 6 层（$U_5$）即触发启动超时。

现已完成**直投会话委派 + ABI v9 `UKN_EXCHANGE` + C 层 `futex` 空闲等待 + Guest `native_irq` 直投**全栈演进（完整架构与分阶段明细见 [NATIVE_SYSCALL.md 第 15.24 节](NATIVE_SYSCALL.md#1524-终极性能架构直投会话委派与-abi-v9-单次复合传输已实施)）：

- **直投会话委派（$L_0 \to U_k$）**：每层 Guest `/proc/unkernel` 校验 `unkernel.uid/gid/mode` 权限后回复 `UKN_DELEGATE_SESSION`，由 $L_0$ 直接向 $U_k$ 签发共享无锁 `ukn_quota` 的真实 `session_fops` 受管 FD（`UKN_RT_SESSION` 本地 0 跳直通）；首次启动通过 `outer_b->pending_handoff` 原子交接并校验 `exe_fd` 防替换；跨层可执行映像通过 `UKN_RESOLVE_EXEC` / `UKN_PROVIDE_EXEC` + `kwfile_resolve_exec()` 沿父链逐层校验 `:rx`（$O(1)$ 内核栈）；模块内置只读 `shmem` waiter 取代 `UKN_SET_WAITER`；Guest `arch/wasm/kernel/native_relay.h` 净删约 1,500 行。层内系统调用彻底降至 **$O(1)$**，跨层 `kwfilefs`/`exec` 为严格线性 **$O(N)$**。
- **ABI v9 `UKN_EXCHANGE` 与调度直投**：`transport` 线程常驻 `UKN_EXCHANGE(RECV | PULL_INLINE)` 配合 4 × 68 KiB 预拉取缓冲池（`UK_YIELD_NATIVE_TAKE_FRAME`），vCPU 线程直发 `UKN_EXCHANGE(REPLY | PUSH_DATA)`（`UK_YIELD_NATIVE_REPLY`），热路径 0 次 `poll()`、0 次 `UKN_TRANSFER`；叠加 `UK_CFG_FLAG_C_IDLE_WAIT` 与 `native_irq` 数据面直投，双平台实测：
  - **WSL2 Linux 6.6 x86-64**：$U_0$ UP `read(/dev/zero)` 由 149 µs 降至 **61.7 µs**、SMP 由 294 µs 降至 **69.4 µs**，$U_5$（第 6 层）**13.43 s** 流畅启动（层内 `54.7 µs`），$U_9$（第 10 层）**23.46 s** 稳定启动且层内仍为 **$48.2\text{ µs}$（$O(1)$ 恒定）**。
  - **OrbStack Linux 7.2.12 AArch64**：$U_0$ UP `read(/dev/zero)` **30.3 µs**（启动 `0.47 s`）、SMP **46.4 µs**（`stat` `23.1 µs`），$U_5$（第 6 层）**3.32 s** 流畅启动（层内 `26.6 µs`），$U_9$（第 10 层）**6.34 s** 稳定启动且层内仍为 **$38.1\text{ µs}$（$O(1)$ 恒定）**、跨层 10 跳 `pread(kwfilefs)` 为 `643.5 µs`（严格线性 $O(N)$），全量 `verify.sh`、`nest-go.py`、`dynamic-limit-nonroot.py` 及安全专项测试 100% 通过、卸载零泄漏。

---

### 扁平 Level-1 PIDNS 与统一 PID/TID（ABI v13，已实施，2026-12-26）

在直投会话委派基础上，ABI v13 将整棵嵌套树共享的 `ukn_quota` 升级为 `ukn_root`，并将全部层（$S_0, S_1, \dots, S_k$）的 Native 进程创建统一收口至根实例 $U_0$ 的专用 Level-0 Spawner 线程（完整设计见 [NATIVE_SYSCALL_PIDNS.md](NATIVE_SYSCALL_PIDNS.md)）：

- **彻底扁平 `L_base + 1` 拓扑**：无论递归深度为几层，任意层 $U_k$ 的每一个 Guest `pid_namespace`（按 Linux 7.3 单调 64 位 `ns.ns_id` 键控）均在 $U_0$ 所在的 `L_base` 下创建为平级兄弟 Level-1 Host pidns（由内嵌无 libc 静态 C ELF `uk-pid1` 占位），彻底消除嵌套外层 PID 撞号，并突破 Linux `MAX_PID_NS_LEVEL=32` 深度限制。
- **消除 `pending_handoff` / `commit_handoff`**：任意子会话 $S_k$ 通过 `UKN_LAUNCH_NATIVE` 经严格无环 DAG（阶段 1 `resolve_exec_file` 沿父链验证 `:rx` $\to$ 阶段 2 入队 `root->spawn_queue` 由 $U_0$ Spawner 一步绑定至 $S_k$ 并注入 `set_tid = [guest_tgid]`）直接拉起，无需再经由外层 `outer_b->pending_handoff` 临时借道；强杀中间层 $U_1$ 仅清空 $S_1$ 下全部 pidns 与进程，强杀 $U_0$ 全树零孤儿零僵尸。
- **双平台全量嵌套验收（2026-12-26）**：在 WSL2 Linux 6.6.114 x86-64 与 OrbStack Linux 7.2.12 AArch64 上，root 与非 root（`uid=1000`）模式下 `nest-go.py`（UP $d=0..3$、SMP $d=1..2$、纯 Go NAT、三层 PTY `U0->U1->U2`、`SIGKILL U0/U1`）、`dynamic-limit-nonroot.py`（全层零 root `U0->U1->U2`）与 `pidns.py`（`U0->U1` 并发零撞号与双层 PID/TID 对齐）全部 100% 通过（`set_tid_collisions=0`、`pidns_active=0`、`bindings=0`、`sessions=0`）。
