<!-- SPDX-License-Identifier: GPL-2.0-or-later -->
<!-- Copyright (C) 2026 unkernel contributors -->

# Unkernel Native 进程扁平 PID Namespace 映射与 PID/TID 对齐可行性分析与设计

> 本文基于仓库 Native Syscall 转发架构（ABI v13，参考 `NATIVE_SYSCALL.md` 与 `NATIVE_RECURSIVE_SYSCALL.md`），记录“按 Guest PID Namespace 映射/复用/回收 Host PID Namespace，并通过 `kernel_clone`（`set_tid`）语义使 Host/Guest 进程 PID 与线程 TID 严格一致”的架构设计、实现要点与双平台验证结果。方案采用**彻底扁平 Level-1 PIDNS + `U0` 统一 Spawner + 内嵌无 libc 静态 C `uk-pid1` ELF + `kernel_clone`**，**P0–P3 已全部实施**并在 WSL2 Linux 6.6 x86-64 与 OrbStack Linux 7.2.12 AArch64 完成全量验收。

---

## 1. 需求与已确认的设计决策

### 1.1 目标调整

当前实现中，Host 与 Guest 的 PID/TID 采用“各算各的”策略：每个 Native 启动树是一个独立的 `family`，Native 进程/线程使用 Host 分配的 PID/TID，EMU 进程使用 Guest 分配的 PID/TID，两侧数值互不对应。

本次调整的 6 项核心目标：

1. Guest 启动 Native 新进程时，检查 Host 侧是否存在与 Guest 当前进程所在 `pid_namespace` 对应的 Host PID namespace。
2. 若不存在则在 Host 侧创建一个新的 PID namespace；若已存在则直接复用该 PID namespace。
3. Host 侧的 PID namespace 中若已没有任何 Native 进程，自动回收该 PID namespace（利用 `sched_process_exit` 事件精确回收，覆盖 `kill -9`；10 秒巡检仅作可选兜底）。
4. 在 Host 侧开启新进程时，使用 `clone3`（`set_tid`）语义指定 PID，与 Guest 侧 PID 相同。
5. 在 Host 侧开启新线程时，也总是使用 `clone3`（`set_tid`）语义指定 TID，与 Guest 侧 TID 相同。
6. 对 Host 侧的进程/线程创建系统调用（`fork` / `vfork` / `clone` / `clone3`）做统一重定向，强制注入 Guest 指定的 `set_tid`。

### 1.2 已确认的设计决策

| # | 决策项 | 最终确认方案 |
| --- | --- | --- |
| 1 | Host PID 1 占位载体 | 在 `libunkernel.so`（仅 Linux 构建）中**内嵌独立极小纯 C 无 libc 静态 ELF `uk-pid1`**（~4–8 KiB，无 `PT_INTERP`，按 x86_64/AArch64 自动对齐，Windows/macOS/iOS 零影响）；根会话初始化时通过 `UKN_SET_PID1_IMAGE` 写入内核只读 `shmem`，彻底避免 Go Runtime 拉起后台线程污染 TID 空间、零磁盘临时文件、原生支持递归嵌套 |
| 2 | Host PIDNS 拓扑 | **彻底扁平（Flat Level-1 PIDNS）**：无论单层多 Guest pidns 还是任意深度递归嵌套（$U_0 \to U_1 \to \dots \to U_k$），所有 Host pidns 全部由根会话 $U_0$ 的专用 Level-0 Spawner 线程在 $U_0$ 所在的 `L_base` 下创建为**平级兄弟 pidns（深度恒为 `L_base + 1`）**，彻底消除嵌套外层 PID 撞号并突破 Linux 32 层 `MAX_PID_NS_LEVEL` 上限 |
| 3 | `unkernel.ko` 内核态提权安全 | 实施严格的多层防滥用限制（仅限 `U0` Spawner / 已校验 `BIND_ACTIVE` 请求、禁指根 pidns、最小单一能力位、极小 `override_creds` 作用域、`on_fork` 原子清零子进程能力，见第 2.4 节） |
| 4 | Guest pidns 标识复用 | 使用 Guest Linux 7.3 内置的 64 位单调不回绕 `pid_ns->ns.ns_id`（替代会被 `proc_alloc_inum()` 立即复用的 32 位 `ns.inum`），叠加 Host `unbind()` 单调锁序下同步 `xa_erase()` 再投递 `UKN_EXIT`，彻底消除连续快速创建/销毁 `CLONE_NEWPID` 命名空间时的表项复用竞争 |
| 5 | 跨 `family` 同 pidns 的 `kill` | 不做额外 Guest UID 权限校验，同 `ukn_pidns` 内 Native 目标按正常 Linux `kill_pid` 执行；非 Native（EMU）目标转发 Guest（且绝不误伤 Anchor） |
| 6 | PID 1 与 `exec` 语义 | `uk-pid1` 常态下**永不 `exec`**（仅占位与 `wait4(-1)` 收割孤儿）；若 Guest 进程本身处于 PID 1 并希望 `exec` 到 Native，则**始终允许**（首次直占 PID 1，或当 `uk-pid1` 已占位时由 `U0` Spawner 经控制 `socketpair` 通知其原地 `execveat` 接管） |
| 7 | Host 侧 clone 重定向实现 | 采用 **`kernel_clone(&kargs)`**（沿用现有 `find_entry()` + `DEFINE_STATIC_CALL_NULL` 机制，替代原 `sys_clone`） |

### 1.3 总体可行性结论

**结论：单层与任意深度嵌套均完全可行，且扁平架构一举消除了传统嵌套 pidns 的外层撞号、32 层深度上限、嵌套 `sys_setns` ftrace 重入、嵌套 `/proc` PID 错位以及 `pending_handoff` 复杂度。**

| 需求项 | 可行性 | 核心依据 |
| --- | --- | --- |
| 1 & 2. 按 Guest pidns 查表创建/复用 Host pidns | **完全可行** | Guest `uk_native_exec` 携带 `pid_ns->ns.inum` 与 `task_tgid_vnr(current)`；每会话维护独立 `pidns_table`，统一由 `U0` Spawner 在 `L_base` 创建/复用平级 Level-1 Host pidns |
| 3. 无进程时自动回收 Host pidns | **可 100% 精确事件驱动实现** | `unkernel.ko` 已挂接 `sched_process_exit` tracepoint，能精确捕获正常退出、`kill -9`、OOM 与 seccomp 击杀；引用计数归零即同步摘除表项并异步终止 `uk-pid1`、通知 `U0` 收尸 |
| 4 & 5. 新进程/新线程按 Guest PID/TID 创建 | **完全可行** | Guest `native_clone()` 的 `copy_process()` 已先于 Host `create_task()` 执行并确定 Guest `pid`/`tid`，直接复用 `ukn_response.result` 回传 `target_tid`；Host 通过 `kernel_clone` 注入 `set_tid = [target_tid]` |
| 6. 进程/线程创建系统调用重定向 | **完全可行** | `prepare_clone()` 将 `fork`/`vfork`/`clone`/`clone3` 统一归一化为 `struct kernel_clone_args`，直调 `kernel_clone()`，零用户态拷贝、零 TOCTOU、零 ftrace 递归重入 |

---

## 2. 基于现有代码的深度可行性分析

### 2.1 现有代码的有利基础

1. **Guest 决定 PID/TID 的时序已就绪**：
   - **EMU $\to$ Native 启动**（`uk_native_exec()`）：调用 `UK_YIELD_NATIVE_EXEC` 时，Guest `current` 已具备确定的 `task_active_pid_ns(current)->ns.inum` 与 `task_tgid_vnr(current)`（非 leader 线程 exec 经 `de_thread()` 后继承原线程组 `tgid`，因此必须取 `task_tgid_vnr(current)` 而非 `task_pid_vnr(current)`）。
   - **Native 内部 `fork`/`vfork`/`clone`/`clone3`**（`native_clone()`）：Guest **先**执行 `copy_process()` 分配好 Guest 子 `task_struct`（此时已拿到精确的 Guest `pid`/`tid`），**后**回复 `UKN_CONTINUE_REPORT` 给 Host `create_task()`，无需调整双侧交互时序。
2. **协议回复字段可零膨胀复用**：
   - `include/uk_native.h` 中 `struct ukn_response` 已包含 `__s64 result`，当前在 clone 场景的 `UKN_CONTINUE_REPORT` 中恒为 0，可直接用于回传 `target_tid`。
3. **退出事件与内核符号机制已成熟**：
   - `native/module/unkernel.c` 已挂接 `sched_process_fork`、`sched_process_exec`、`sched_process_exit`（兼容 Linux 6.6 WSL2 与 6.12+ OrbStack 两套签名）。
   - `find_entry()` + `DEFINE_STATIC_CALL_NULL` 已在 x86_64（含 IBT 校验）与 arm64 上稳定用于 `kernel_execve` 与 `kill_pid_info`。
   - `guest_exec.h` 已验证 `shmem_file_setup` + `dentry_open(O_RDONLY)` + `ukn_check_image()` 机制。
   - `arch/wasm/configs/kw_defconfig` 已启用 `CONFIG_NAMESPACES=y`（默认连带开启 `CONFIG_PID_NS=y`，实施时需核对 `$KOUT/.config`）。
4. **整棵嵌套树已共享根对象**：
   - `native/module/unkernel.c` 中 `S0, S1, ..., Sk` 已经共享同一个 `struct ukn_quota`，天然可升级为 `struct ukn_root` 承接扁平 Spawner 队列与共享 `pid1_image`。

---

### 2.2 彻底扁平 Level-1 PIDNS 拓扑（解决嵌套必撞与 32 层上限）

#### 为什么不能把 `pidns1` 嵌套创建在 `pidns0` 里面？

若嵌套层 $U_1$（运行在 `pidns0` 中，设 PID=50）直接在 `pidns0` 内创建子 pidns `pidns1` 并启动进程 `P1`：
- Linux 会在 `pidns0` 中为 `pidns1` 的 Anchor 和 `P1` 顺延自动分配 **`51`、`52`**；
- 而 $U_0$ 的 Guest 内核完全不知道 `pidns0` 的 `51`、`52` 已被占用，它下一个创建的进程顺延分配的恰好就是 **`51`**，发到 Host 执行 `set_tid=[51]` **立刻必报 `-EEXIST`**！
- 同时，Linux 硬编码 `#define MAX_PID_NS_LEVEL 32`，逐层嵌套会强行锁死递归深度上限，还会引入嵌套层调用 `host_setns` 重入 ftrace、嵌套层 `/proc/<pid>/ns/pid` 编号错位等问题。

#### 扁平 Level-1 方案

设根实例 $U_0$ 运行所在的 Host（或 Docker 容器）pidns 为 **`L_base`**。所有会话（`S0` 以及任意深度的嵌套 `S1..Sk`）的每一个 Guest pidns，全部由 **`U0` 进程内 1 个专用的 Level-0 Spawner 线程**在 `L_base` 下直接创建为**平级兄弟子 pidns（严格深度 = `L_base + 1`）**：

```text
L_base（U0 所在的 Host / 容器 pidns）
 ├─ U0 (Runtime + 1 个专用 Level-0 Spawner 线程)
 ├─ pidns_0_A（属于 S0 / U0 的 Guest init_pid_ns，Level + 1）
 │    ├─ Anchor: uk-pid1 (PID=1)
 │    ├─ U1              (PID=50)
 │    └─ 其他 U0 Native   (PID=51, 52 ...)  <-- 永远不会被 U1 的子进程占号！
 ├─ pidns_0_B（属于 S0 / U0 内 unshare -p 的子 Guest pidns，同样 Level + 1）
 │    └─ ...
 ├─ pidns_1_A（属于 S1 / U1 的 Guest init_pid_ns，同样 Level + 1，与 pidns_0_A 平级！）
 │    ├─ Anchor: uk-pid1 (PID=1)
 │    ├─ P1              (PID=20)
 │    └─ U2              (PID=21)
 └─ pidns_2_A（属于 S2 / U2，同样 Level + 1）
      └─ ...
```

**关键架构优势**：
1. **零外层 PID 碰撞**：`P1` 只在 `pidns_1_A`（PID=20）和 `L_base` 存在，完全不进入 `pidns_0_A`；同 VM 内 `unshare -p` 产生的子 Guest pidns `pidns_0_B` 也同样是平级，不会在 `pidns_0_A` 里占号。
2. **彻底解除 32 层深度上限**：嵌套 100 层，Host 侧 pidns 深度恒为 `L_base + 1`。
3. **不逃逸容器与 cgroup**：Spawner 是 `U0` 自身线程（绝不用宿主机 `kthread`），所有派生出的 pidns 和 Native 进程完全保留在 `U0` 的 Docker 容器、cgroup v2、mount ns、user ns、RLIMIT 与 `/proc` 视图内。
4. **顺手消灭 3 个底层复杂度**：
   - `host_setns` 仅由非 `BIND_ACTIVE` 的 `U0` Spawner 线程调用，**绝不重入 ftrace `redirect()`**，原有的 `b->native_frame` 与 `invoke_native()` 可彻底删除；
   - 打开 `/proc/<pid>/ns/pid` 永远在 `U0` 的 `L_base` 上下文执行，用 `pid_vnr()` 在裸机和 Docker 容器内**均 100% 匹配挂载的 `/proc`**；
   - 嵌套层启动直接由 `U0` Spawner 一步绑定到目标子会话 `S_k`，**彻底淘汰 ABI v9 的 `pending_handoff` / `commit_handoff` 临时借道逻辑**。

---

### 2.3 Linux PID 1 铁律与内嵌静态 C `uk-pid1` 设计

#### 为什么不能复用 Go `unkernel` 二进制，而是内嵌独立纯 C 静态 ELF `uk-pid1`？

核查 [hosts/go/internal/abi/lib_unix.go](unkernel-server-transport/hosts/go/internal/abi/lib_unix.go) 发现：
- Go 版 `unkernel` 在进入 Go `main()` 之后才通过 `dlopen("libunkernel.so")` 加载运行时库，此时 Go Runtime 早已拉起 3～8 个后台 OS 线程，会直接在 Host pidns 中占用 TID 2/3/4 导致 `-EEXIST`；
- 即使改为 C `main()` 链接 Go `-buildmode=c-archive`，Go 仍会在 `.init_array` 中抢先于 C `main()` 启动 Go Runtime 线程；改为 `dlopen(go.so)` 又会破坏 Go 单二进制与 `go build`/`go test` 体系。

因此，最干净、零 hack、全平台隔离的方案是在 `libunkernel.so` 中内嵌一个独立的极小纯 C 静态 ELF **`uk-pid1`**：

1. **多平台构建隔离（`native/CMakeLists.txt`）**：
   - 新增约 100 行的纯 C 文件 `native/runtime/pid1_helper.c`，复用仓库现有 `native/tests/native-proxy/raw.h` 的 23 行 x86_64 / AArch64 裸 syscall 封装（仅使用 `wait4`、`ppoll`、`recvmsg`、`close_range`、`rt_sig*`、`prctl`、`ioctl`、`execveat`、`write`、`exit_group`）。
   - **仅在 `if(CMAKE_SYSTEM_NAME STREQUAL "Linux")` 下编译**：用当前目标平台 `$CC` 加 `-O2 -s -nostdlib -static -fno-stack-protector -fno-asynchronous-unwind-tables -Wl,--build-id=none -Wl,-z,max-page-size=4096 -Wl,-z,noseparate-code`（含汇编 `_start` 16 字节栈对齐跳板）编译出 **~1.5–4.5 KiB、无 libc、无 `PT_INTERP`** 的静态 ELF64（不依赖 `glibc-static` 或 `musl`，Ubuntu/Debian/Alpine/WSL2/OrbStack 均可直接编译；`-Wl,-z,max-page-size=4096` 防止 AArch64 默认 64 KiB 页对齐导致镜像膨胀）。
   - 生成字节数组头 `uk_pid1_bin.h` 编译进 **`libunkernel.so`**：
     - Linux x86_64 的 `libunkernel.so` 内嵌 x86_64 `uk-pid1`；
     - Linux AArch64 的 `libunkernel.so` 内嵌 AArch64 `uk-pid1`；
     - Windows / macOS / iOS 完全不编译、零影响；
     - Go CLI、Go SDK、C 测试程序（`run.c`）自动共用同一份 `libunkernel.so`。
2. **零磁盘运行期释放（`UKN_SET_PID1_IMAGE` + `shmem_file_setup`）**：
   - `U0` 在 `open_session()` 创建根会话 `S0` 后，调用一次 `ioctl(s0, UKN_SET_PID1_IMAGE, { ptr = uk_pid1_elf, len })`；
   - `unkernel.ko` 使用现有 `shmem_file_setup("uk-pid1", len, 0)` + `kernel_write` + `dentry_open(O_RDONLY)` + `ukn_check_image(ro, false)`（强制校验为匹配 `APP_ARCH` 且无 `PT_INTERP` 的静态 ELF64），保存至共享的 `root->pid1_image`；
   - **零磁盘临时文件**（免疫 `/tmp` `noexec`、只读容器根文件系统与崩溃残留），且任意嵌套层 `S1..Sk` 自动复用同一份只读内存镜像。
3. **PID 1 三种场景的完整语义**：

| 场景 | 触发条件 | Host 侧行为 | `exec` 语义 |
| --- | --- | --- | --- |
| **场景 A：常态 Anchor（`uk-pid1`）** | 该 Guest pidns 首个进入 Native 的进程 `guest_pid > 1` | 先创建 Level-1 `pidns_k` 并启动 `uk-pid1`（严格 1 线程，4–8 KiB），再以 `set_tid = [guest_pid]` 启动目标进程 | **`uk-pid1` 常态下永不 `exec`**，循环 `wait4(-1, WNOHANG)` 收割孤儿孙进程并阻塞于 `ppoll()` |
| **场景 B：Guest PID 1 首个进入 Native** | 该 Guest pidns 首个进入 Native 的进程就是 `guest_pid == 1`（如 `unshare --pid --fork /work/app`） | 不创建 `uk-pid1`，直接以 `CLONE_NEWPID` 启动该进程为 Host PID 1（`init_is_native = true`） | 允许自由 `execve` 到任意 Native 程序（`replace_image()` 保持 Host PID 1） |
| **场景 C：`uk-pid1` 已占位后，Guest PID 1 请求 `exec` 到 Native** | 该 Guest pidns 已有存活的非 1 Native 进程（Anchor 占着 PID 1），随后 Guest EMU PID 1 执行 `execve("/work/native_init")` | `U0` Spawner 通过该 Anchor 的控制 `socketpair` 发送 `UKN_PID1_TAKEOVER`（`SCM_RIGHTS` 传 `exe_fd` + `report_fd` + 参数 + `work_id`），`uk-pid1` 原地调用绑定并 `execveat` 变成该 Native 进程 | **允许 Guest PID 1 随时 `exec` 到 Native**，平滑将 `has_anchor = true` 转为 `init_is_native = true`，**不中断**同 pidns 内其他存活 Native 进程；若到达不可回退点前失败，回写 `errno` 并**继续留在 `uk-pid1` 循环中存活**（绝不 `_exit()` 误杀整个 pidns） |

4. **Native PID 1 切回 EMU（`switch_to_emu`）的保护**：
   - 当 `task_pid_vnr(current) == 1` 的 Native 进程（场景 B 或 C）再次 `execve` 回 EMU 程序时，禁止走 `retiring + SIGKILL` 路径（否则 `zap_pid_ns_processes()` 会误杀同 pidns 其他 Native 进程），必须强制转为 `emu_waiter`（`builtin_waiter`）占位保活 Host PID 1 直至 Guest PID 1 真正退出。

---

### 2.4 `unkernel.ko` 内核态提权与防滥用限制（安全红线）

因为 Runtime 允许非 root 普通用户运行，且 Native 进程均降权为 `nobody`（`cap_effective == 0`），`CLONE_NEWPID` / `host_setns`（需 `CAP_SYS_ADMIN`）与 `set_tid`（需 `CAP_CHECKPOINT_RESTORE`）由 `unkernel.ko` 在内核态受控完成。模块强制执行以下 **7 条硬性防滥用约束**：

1. **单一特权入口与严格调用者鉴权**：
   - `CLONE_NEWPID` 与 `host_setns` **仅**允许在根会话 `S0`（`s->is_root == true`）的 `UKN_SPAWN_*` ioctl 中、且 `task_tgid(current) == s0->owner && !READ_ONCE(root->stopped)` 时执行（任何被代理的 Native 进程或嵌套子会话均无权直接调 `CLONE_NEWPID`/`host_setns`）。
   - `create_task()` 的 `set_tid` 提权路径仅对 `lookup(current)` 命中的 `BIND_ACTIVE` 任务开放，且必须经过 `valid_transition()` 验证收到了来自 `b->session->owner` 匹配 `req.id` 的 `UKN_CONTINUE_REPORT`。
2. **严禁目标指向 Host 根 pidns 或 `L_base`**：
   - 在任何 `set_tid` 提权前强制校验（利用 `ns_of_pid()` 与 `ns->level` / `ns->parent`，既无需模块未导出的 `task_active_pid_ns()`/`put_pid_ns()`，又严格约束平级深度）：
     ```c
     if (!pns || !pns->ns || pns->ns->level == 0 ||
         pns->ns == ns_of_pid(root->root_session->owner) ||
         pns->ns->parent != ns_of_pid(root->root_session->owner))
         return -EPERM;
     ```
   - 绝对禁止任何路径在宿主机 `init_pid_ns` 或 `U0` 所在的 `L_base` 中使用 `set_tid`。
3. **禁止用户态控制 `set_tid` 值与 `setns` 目标 FD**：
   - `prepare_clone()` 继续严格拒绝应用自身 `clone3` 传入的任何非零 `a.set_tid` / `a.set_tid_size`（返回 `-EOPNOTSUPP`）；`set_tid` 只能来自 Guest 内核回复的合法标量（`1 <= target_tid < host_pid_max`，Linux `alloc_pid()` 要求严格小于 `pid_max`），且 `kargs.set_tid_size` 硬编码为 `1`。
   - `host_setns()` 仅接受由 `unkernel.ko` 内部打开并保存在 `pns->pidns_file` 中的内核 `struct file *`（校验 `file_inode(f)->i_sb->s_magic == NSFS_MAGIC`），绝不接受用户态任意 FD。
4. **最小单一能力位原则（Least Privilege）**：
   - 临时提权通过 `prepare_creds()` 基于 `current_cred()` 派生 `elevated`，**仅在 `elevated->cap_effective` 中置位当前操作必需的单个位**：
     - `ukn_kernel_clone` 配合 `set_tid`：**仅置 `CAP_CHECKPOINT_RESTORE`**；
     - `CLONE_NEWPID` 与 `host_setns(..., CLONE_NEWPID)`：仅置 `CAP_SYS_ADMIN`；
     - `UKN_SPAWN_ANCHOR` 打开刚创建 Anchor 的 `/proc/<pid>/ns/pid`：仅置 `CAP_SYS_PTRACE`（防止 `U0` 降权后 `dumpable == 0` 或 Yama `ptrace_scope >= 2` 导致 `-EACCES`）；
   - `cap_permitted`、`cap_inheritable`、`cap_ambient`、`cap_bset` 均保持与 `orig_cred` 一致，绝不抬升，也不修改 `uid`/`gid`/`user_ns`/`seccomp`/`no_new_privs`。
   - 跨版本 `override_creds()`/`revert_creds()` 兼容：Linux 6.6 中 `override_creds()` 会增引用、`revert_creds()` 会减引用，而 Linux 6.12+/7.2 改为借用语义；统一采用 `elevated = prepare_creds(); ...; old = override_creds(elevated); ...; revert_creds(old); put_cred(elevated);` 在两代内核上均保持引用计数严格守恒。
5. **极小提权作用域（禁止跨睡眠/跨用户访问）**：
   - `override_creds(elevated)` 与 `revert_creds(old)` 严格紧贴单次 `host_setns()` 或 `ukn_kernel_clone()` 调用前后，绝不跨越 `copy_from_user`/`copy_to_user`、RPC、路径打开或 `exec`；所有错误路径必先 `revert_creds()` + `put_cred(elevated)`。
6. **杜绝 `copy_creds()` 向子进程泄漏能力（核心不变量）**：
   - Linux `copy_creds()` 会把 `current->cred`（被临时覆盖的 `elevated`）复制或共享给新创建的子任务 `task->real_cred` 与 `task->cred`。
   - **强制清除机制**：在 `on_fork` 回调（位于 `kernel_clone()` 内部、`wake_up_new_task(task)` **之前**，子任务尚未执行任何指令）中，立即将子任务凭证原子恢复为保存的原始无特权 `orig_cred`：
     ```c
     const struct cred *old_real = rcu_dereference_protected(task->real_cred, 1);
     const struct cred *old_eff  = rcu_dereference_protected(task->cred, 1);
     rcu_assign_pointer(task->real_cred, get_cred(orig_cred));
     rcu_assign_pointer(task->cred, get_cred(orig_cred));
     put_cred(old_real);
     put_cred(old_eff);
     ```
   - **重点验证项**：`elevated` 与 `orig_cred` 共享同一 `ucounts`/`user_struct`（`RLIMIT_NPROC` 计数精准守恒），Native 进程不允许 `keyctl`（`thread_keyring == NULL`）；验收时须在 Linux 6.6 / 6.12+（含 `cred->non_rcu` 行为与可选 `CONFIG_DEBUG_CREDENTIALS`）上验证，并硬断言所有子进程、子线程与 `uk-pid1` 的 `/proc/self/status` 中 `CapEff == 0`、`CapPrm == 0`、`NoNewPrivs == 1`。
7. **防 FD 跨会话泄漏与配额封顶**：
   - `U0` Spawner 派生的每个 `P_k` 在 `execveat` 前立即 `close_range` 关闭从 `U0` 继承的全部无关 FD（包括 `s0`），仅通过内核 `work_id` 完成对目标会话 `s_k` 的流安装与绑定；
   - Anchor 的创建受配额约束（每会话 `pidns` 活跃数上限 $\le$ `s->task_limit`），防止恶意制造海量空 pidns 耗尽宿主机资源。

---

### 2.5 系统调用重定向：统一迁移至 `kernel_clone(&kargs)`（需求 4、5、6）

采用 `kernel_clone(&kargs)` 替代原有 `WRAPPER "sys_clone"`：

1. **符号解析**：
   ```c
   #ifdef CONFIG_HAVE_STATIC_CALL_INLINE
   DEFINE_STATIC_CALL_NULL(ukn_kernel_clone, kernel_clone);
   #define run_clone static_call(ukn_kernel_clone)
   #else
   static typeof(&kernel_clone) run_clone __ro_after_init;
   #endif
   static native_wrapper host_setns __ro_after_init; /* WRAPPER "sys_setns"，仅由非 BIND_ACTIVE 的 U0 Spawner 调用 */
   ```
   - `kernel_clone` 不在 syscall wrapper 表内，且 `host_setns` 仅由 `U0` Spawner（`lookup(current) == NULL`）调用，**两处均零 ftrace 重入**，原有的 `b->native_frame` 与 `invoke_native()` 可彻底删除！
2. **四类创建调用统一归一化为 `struct kernel_clone_args`（零初始化防未定义字段）**：

| 应用调用 | x86_64 参数布局 | AArch64 参数布局 | 归一化到 `struct kernel_clone_args kargs` |
| --- | --- | --- | --- |
| `fork` | 无参（`__NR_fork`） | 无（统一走 `clone`） | `flags = 0`, `exit_signal = SIGCHLD` |
| `vfork` | 无参（`__NR_vfork`） | 无（统一走 `clone`） | `flags = CLONE_VM \| CLONE_VFORK`, `exit_signal = SIGCHLD` |
| `clone` | `(flags, stack, parent_tid, child_tid, tls)` | `(flags, stack, parent_tid, tls, child_tid)` | `flags = args[0] & ~CSIGNAL`, `exit_signal = args[0] & CSIGNAL`, `stack = args[1]`, `stack_size = 0`, 按架构填 `parent_tid`/`child_tid`/`tls` |
| `clone3` | `(uargs, size)` | `(uargs, size)` | `copy_struct_from_user(&a)` 校验后填 `flags`, `exit_signal`, `stack`, `stack_size`, `parent_tid`, `child_tid`, `tls`（支持 64 位 flags） |

3. **统一注入 `set_tid`**（进程与线程一致）：
   - `pid_t tid = target_tid;`（来自 Guest `UKN_CONTINUE_REPORT.result`）
   - `kargs.set_tid = &tid; kargs.set_tid_size = 1;`
   - 线程创建（`CLONE_THREAD`）时 `kargs.exit_signal == 0`，Linux 精确分配该 `target_tid` 作为新线程 TID，`CLONE_PARENT_SETTID` / `CLONE_CHILD_SETTID` / `CLONE_CHILD_CLEARTID` 自动写回精确的 Guest TID。

---

### 2.6 Host PIDNS 复用、精确自动回收与 `inum` 一致性（需求 1、2、3）

1. **直接复用 Guest `pid_ns->ns.inum`**：
   - 规定严格单调锁序：**`bind_lock` $\to$ `s->lock` $\to$ `pidns_lock`**（`pidns_lock` 为最内层叶锁，内部绝不睡眠、绝不获取其他锁）。
   - 在 `on_exit()` $\to$ `unbind()` 中，持有 `bind_lock` + `s->lock` 时获取叶锁 `pidns_lock` 执行 `pns->active_tasks--`；归零时**立即同步置 `pns->dying = true` 并 `xa_erase(&s->pidns_table, pns->guest_pidns_id)`**，随后再在同一临界区内 `publish_locked(b, UKN_EXIT, ...)`。
   - 由此严格保证：Guest 收到最后一个 Native 任务退出并销毁 Guest `pid_namespace`、未来复用同一 `inum` 之前，Host `s->pidns_table` 的旧表项**早已摘除完毕**，零竞态、零修改 Guest 核心 `struct pid_namespace`。
2. **精确事件驱动回收（覆盖正常退出、`kill -9`、OOM、seccomp、`UKN_STOP`）**：
   - `active_tasks` 统计范围：待启动预留、`BIND_RESERVED`、`BIND_ACTIVE`、`emu_waiter`。
   - 复用查表时在 `pidns_lock` 内检查 `!pns->dying` 并原子 `pns->active_tasks++`，杜绝“复用与销毁并发竞态”。
   - 归零后由 `schedule_work(&pns->teardown_work)` 执行异步清理：
     1. 若 `pns->has_anchor && pns->anchor_tgid`：执行 `kill_pid(pns->anchor_tgid, SIGKILL, 1)`（`priv = 1` 无条件击杀子 pidns PID 1）；向 `root->reap_queue` 投递 `anchor_outer_pid` 并唤醒 `U0` Spawner 立即关闭其控制 `socketpair` 并调用 `waitpid(anchor_outer_pid)` 收尸；
     2. 释放 `pns->pidns_file`（`fput`，由内核 `nsfs` 自动释放 `struct pid_namespace` 引用，不依赖未导出符号 `put_pid_ns`）、`pns->init_tgid` / `pns->anchor_tgid`（`put_pid`）；
     3. Anchor 僵尸被 `U0` 收割且最后一个 `kref` 释放后，Linux 立即释放 `struct pid_namespace` 对象。
   - 进程收尸归属清晰：所有初始 Launcher 与 Anchor（无论属于 `S0` 还是嵌套 `Sk`）的 Host 父进程都是 `U0`，统一由 `U0` Spawner 对**自己登记过的 `outer_pid`** 调用 `waitpid(pid, NULL, WNOHANG)`（绝不盲目 `waitpid(-1)`，避免误收嵌入式 Go SDK 宿主进程自己的子进程）；嵌套层 `U_k` 不再维护 `child` 列表也不调 `waitpid()`。
   - 可选兜底：`U0` Spawner 维护的未收割列表可按 10 秒间隔做一次兜底 `WNOHANG` 巡检。
3. **`pid_max` 对齐与僵尸 `-EEXIST` 缓解**：
   - 会话建立时由 Runtime 读取 `/proc/sys/kernel/pid_max`（因模块未导出 `pid_max` 符号，且 Linux 7.2 改为每 pidns 字段）同步给 Guest，Guest 钳制自身分配上限 $\le$ `host_pid_max`（合法 PID 区间 `[1, host_pid_max - 1]`）。
   - 若 Host `set_tid` 偶遇刚退出尚未 `waitpid()` 完成的同号僵尸（`-EEXIST`），且确认目标号在该 pidns 中处于 `EXIT_ZOMBIE` / `EXIT_DEAD`，做极短退避重试（最多 3 次、`usleep_range(50, 200)`）。

---

### 2.7 跨 `family` 同 pidns 语义与进程信号/查询调整

| 系统调用 | 处理方式 | 说明 |
| --- | --- | --- |
| `getpid` / `gettid` | Host 直接放行 | 零开销，返回值直接等于 Guest PID/TID |
| `tgkill` / `tkill` | Host 本地执行 | 与 Guest TGID/TID 严格一致 |
| `wait4` / `waitid` | Host 本地执行 | Native 进程自身 `fork` 出的子进程保持真实 Host 父子关系，直接本地回收（含 `emu_waiter`） |
| `getppid` | 优先 Host 本地，父在树外时转 Guest | 若 Host `real_parent` 为同 `b->pidns` 内的 `BIND_ACTIVE` 任务，本地直接返回 `pid_vnr`；若父进程是 EMU（Host 父为 `U0` 或 Anchor），转发 Guest 返回真实 EMU 父 PID |
| `kill(pid > 0, sig)` | 同 pidns Native 直接本地执行；非 Native 转 Guest | 1. 若目标 `pid` 是 `b->session` 内且 `other->pidns == b->pidns` 的 `BIND_ACTIVE` 任务（**不限 `family`**，排除 Anchor PID 1）：若是 `emu_waiter` 走 waiter RPC；否则直接执行 Host `kill_pid(pid, sig, 0)`（按正常 Linux 程序语义，不做额外 Guest 权限校验）<br>2. 若目标不在 `b->pidns` 活跃 Native 列表中（如 EMU 进程、其他 Guest pidns 的子进程，或 Guest PID 1 为 EMU 而 Host PID 1 为 Anchor）：转发 Guest 执行，实现跨模式同号发信号且绝不误伤 Anchor |
| `kill(pid <= 0, sig)` | 遍历 `other->pidns == b->pidns` 的活跃 Native 任务 | Anchor 不在 `s->members` 中，天然不会被误伤 |
| `getpgid` / `getsid` | `other->pidns == b->pidns` 本地查询，未命中可转 Guest | 同 pidns 内 Native 进程互相可见 |

---

### 2.8 死锁自由性证明与全路径失败回滚矩阵

#### 死锁自由性（严格有向无环图 DAG）
- 任意层 $U_k$ 的 `launcher` 线程调用 `UKN_LAUNCH_NATIVE` 分为严格解耦的两阶段：
  - **阶段 1（`resolve_exec_file`）**：仅依赖外层 $U_{k-1} \dots U_0$ 的 Guest vCPU 与 `reader` 线程，**绝不等待 `U0` Spawner**；
  - **阶段 2（入队 `root->spawn_queue` 并等待 `work->done`）**：仅依赖 `U0` Spawner，而 `U0` Spawner 只执行纯 Host 本地操作（`host_setns`、`ukn_kernel_clone`、`execveat`），**绝不等待任何 Guest vCPU、`reader` 或会话锁**。
- 依赖图严格无环，任意并发启动与嵌套深度均**不可能死锁**。

#### 全路径失败回滚矩阵

| 失败阶段 | 典型错误码 | 必须执行的回滚动作 | 不变量验证 |
| --- | --- | --- | --- |
| 1. `resolve_exec_file()` 校验失败 | `-EACCES`、`-ENOEXEC`、`-EBADF` | 直接返回错误，尚未触碰 `pidns_table` 或 `spawn_queue` | 零副作用 |
| 2. `UKN_SPAWN_ANCHOR` 创建 `uk-pid1` 失败或打开 `/proc/<pid>/ns/pid` 失败 | `-ENOMEM`、`-EAGAIN`、`-ENOENT` | `revert_creds()` + `put_cred()`；若 Anchor 已派生则 `kill_pid(SIGKILL, 1)` 并由 `U0` `waitpid` 收尸；摘除 `s_k->pidns_table` 占位项并释放 `pns`；关闭 `ctrl[0/1]` 与同步管道；以负 errno 唤醒 `work->done` | `nr_pidns_active` 归原值；无僵尸 Anchor；无提权残留 |
| 3. `UKN_SPAWN_CHILD` 中 `host_setns` 或 `ukn_kernel_clone(set_tid)` 失败 | `-EEXIST`、`-EINVAL`、`-ENOMEM` | **必定**先 `revert_creds()` 并用 `root->owner_pidns_file` 恢复 `spawner` 线程的 `pid_ns_for_children = L_base`；若是场景 B 占位新 pidns 则摘除；否则 `pns->active_tasks--`（归零即触发 `teardown_work` 回收新建的 Anchor）；唤醒 `work->done` | `spawner` 线程还原至 `L_base`；无孤儿 pidns |
| 4. 新派生 Launcher 在 `execveat` 前失败 | `-EACCES`、`-ENOEXEC` | 子进程经 report 管道回写 `errno` 后 `_exit(127)`；`on_exit` $\to$ `unbind()` 同步释放 `BIND_RESERVED`、递减 `pns->active_tasks`（归零即回收 pidns）；`U0` `waitpid` 收尸并调 `UKN_SPAWN_COMPLETE(err)` 唤醒 `U_k` | 防重复减计数；Guest 收到 `UKN_LAUNCH_FAILED` 并干净回滚 |
| 5. 场景 C（`uk-pid1` 原地接管）失败 | `-EACCES`、`-ENOEXEC`、`-EBUSY` | 若未到达 `execveat` 不可回退点，`uk-pid1` 回写 `errno`、关闭收到的临时 FD，**保持在 `uk-pid1` 循环中继续存活**（绝不 `_exit()`）；内核归还接管预留的 `pns->active_tasks` | 同 pidns 内其他存活 Native 进程零受影响 |
| 6. `create_task()` 内部 `copy_runtime()` 或 `ukn_kernel_clone(set_tid)` 失败 | `-EAGAIN`、`-EEXIST`、`-ENOMEM` | `revert_creds()` + `put_cred()`；清空 `b->clone_orig_cred` 与 `b->child`；若曾锁 FD 表则调用 `finish_fd_copy()`；释放 `child` slot、`put_runtime()`、`pidns_put_task(b->pidns)`；向 Guest 回报 `UKN_HOST_RESULT(err)` | Guest 回收 `TASK_NEW` 子任务；父线程恢复原状 |
| 7. 中间层 `U_k` 崩溃或 `UKN_STOP` | `-ESHUTDOWN` | `stop_session(s_k)` 唤醒该会话全部 `work->done`、摘除 `s_k->pidns_table` 并强杀该会话全部 Anchor 与成员；`U0` Spawner 自动丢弃排队中属于 `s_k` 的任务并回收全部死亡子进程 | 不影响 `U0` 与其他兄弟会话 `U_j` |
| 8. 根会话 `U0` 崩溃（`kill -9 U0`） | `-ESHUTDOWN` | `stop_session(s0)` 标记 `root->stopped = true`，唤醒所有等待者并向整棵树所有活跃会话的 Anchor 发 `SIGKILL`（触发每个 Level-1 `pidns_k` 的 `zap_pid_ns_processes()`） | 全树原子清空，零孤儿、零泄漏 |

---

## 3. 详细架构与接口设计

### 3.1 总体架构图

```text
┌─────────────────────────────────────────────────────────────────────────────┐
│                   任意层 Unkernel Guest Kernel (U0 / U1 / ... / Uk)          │
│                                                                             │
│  [EMU Process in Guest pidns G (inum, tgid=P)]                              │
│     │ execve("/work/app")                                                   │
│     ▼                                                                       │
│  uk_native_exec() ──携带 (guest_pidns_id=inum, target_pid=P)──┐             │
│                                                               │             │
│  [Native Task in Guest pidns G]                               │             │
│     │ native_clone(): 先 copy_process() 拿到 Guest child_tid   │             │
│     └──UKN_CONTINUE_REPORT(slot, gen, result=child_tid)────┐  │             │
└────────────────────────────────────────────────────────────┼──┼─────────────┘
                                                             │  │
┌────────────────────────────────────────────────────────────┼──┼─────────────┐
│             U_k Host Runtime (native_spawn.c)              │  ▼             │
│  launcher 线程:                                            │ UKN_EXEC_LAUNCH│
│    ioctl(s_k, UKN_LAUNCH_NATIVE, {exe_fd, g_id, P, ...})   │                │
│    (阶段 1 在本线程完成 resolve_exec_file; 阶段 2 等待完成)  │                │
└────────────────────────────────────────────────────────────┼────────────────┘
                                                             ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                      Host Linux Kernel (unkernel.ko)                        │
│                                                                             │
│  struct ukn_root (整棵嵌套树 S0..Sk 共享)                                     │
│    ├─ owner_pidns_file (/proc/self/ns/pid of L_base)                        │
│    ├─ pid1_image (UKN_SET_PID1_IMAGE 注册的只读 shmem: uk-pid1 静态 ELF)     │
│    ├─ spawn_queue ──────────────▶ 唤醒 U0 的 Level-0 Spawner 线程           │
│    └─ reap_queue  ──────────────▶ 通知 U0 收割死亡的初始 Launcher 与 Anchor  │
│                                                                             │
│  每个 struct session Sk 各自独立:                                            │
│    └─ xarray pidns_table: inum ──▶ struct ukn_pidns (全部平级 Level + 1!)    │
│                                      ├─ pid_namespace *ns                   │
│                                      ├─ file *pidns_file                    │
│                                      ├─ anchor_tgid (uk-pid1)               │
│                                      ├─ u32 active_tasks                    │
│                                      └─ work_struct teardown_work           │
│                                                                             │
│  ┌─ 路径 1: U0 Spawner 线程 (始终在 L_base，非 BIND_ACTIVE，零 ftrace 重入) ──┐ │
│  │  UKN_SPAWN_NEXT -> 按 Sk->pidns_table 查表/创建平级 Level-1 pidns_k      │ │
│  │  ├─ 需 Anchor: kernel_clone(CLONE_NEWPID) -> 父先开 /proc/<vnr>/ns/pid   │ │
│  │  │             -> 放行子进程 execveat(pid1_image) 变为单线程 uk-pid1     │ │
│  │  ├─ 复用 pidns: host_setns(pidns_file) -> kernel_clone(set_tid=[P])      │ │
│  │  │              -> on_fork 还原凭证并直接 BIND_RESERVED 到 Sk             │ │
│  │  │              -> 还原 Spawner pid_ns_for_children = L_base             │ │
│  │  └─ PID 1 接管: 经 Anchor ctrl socket (SCM_RIGHTS) 原地 execveat         │ │
│  └─────────────────────────────────────────────────────────────────────────┘ │
│                                                                             │
│  ┌─ 路径 2: Native 进程内部 fork/vfork/clone/clone3 (已在 pidns_k 内，O(1)) ─┐ │
│  │  prepare_clone() -> struct kernel_clone_args (set_tid=[child_tid])       │ │
│  │  -> override_creds(CAP_CHECKPOINT_RESTORE) -> ukn_kernel_clone()         │ │
│  │  -> on_fork() 原子还原 child->real_cred/cred 为 orig_cred                 │ │
│  └─────────────────────────────────────────────────────────────────────────┘ │
│                                                                             │
│  ┌─ 路径 3: 退出与精确回收 (sched_process_exit -> on_exit -> unbind) ────────┐ │
│  │  锁序 bind_lock -> s->lock -> pidns_lock:                                │ │
│  │  active_tasks-- ; 归零同步 xa_erase() -> 再发 UKN_EXIT                    │ │
│  │  teardown_work: kill_pid(anchor_tgid, SIGKILL, 1) + 通知 U0 收尸          │ │
│  └─────────────────────────────────────────────────────────────────────────┘ │
└─────────────────────────────────────────────────────────────────────────────┘
```

---

### 3.2 协议与接口变更（升级至 `UKN_VERSION 13U`）

#### `include/uk_native.h` 变更草案

1. **Host `pid_max` 同步**：
   - 在 `UK_YIELD_NATIVE_CONFIG` 握手（`struct ukn_config` 或额外返回/参数）中由 Runtime 读取 `/proc/sys/kernel/pid_max` 并同步给 Guest，Guest 限制自身分配上限 $\le$ `host_pid_max`。
2. **扩展 `struct ukn_exec.launch`**：
   ```c
   struct ukn_exec {
       __u64 token, strings_gpa;
       __u32 slot, generation, argc, envc, bytes, kind;
       union {
           struct {
               __u32 streams, target_pid;     /* Guest task_tgid_vnr(current) */
               __u64 blocked, ignored;
               __u64 guest_pidns_id;          /* Guest task_active_pid_ns(current)->ns.inum */
           } launch;
           struct {
               __u64 task, id;
               __u32 arch, nr;
           } replace;
       };
   };
   ```
3. **复用 `struct ukn_response.result` 传递 `target_tid`**：
   - 当 `action == UKN_CONTINUE_REPORT` 且对应请求为 clone 家族时，`resp.result` 携带 Guest `copy_process()` 分配的精确 `target_tid`（`1 <= resp.result < host_pid_max`）。
4. **新增扁平 Spawner 与 `uk-pid1` 会话 ioctl（接续 Stage 2 Ring ioctl `0x97..0x9a`，编号 `0x9b..0xa1`）**：
   ```c
   /* S0 初始化时上传 libunkernel.so 内嵌的 uk-pid1 静态 ELF（仅根会话 s->is_root） */
   struct ukn_pid1_image {
       __u64 addr;
       __u32 len, reserved;
   };

   /* 任意会话 Sk（含 S0 与嵌套 Sk）提交 Native 启动请求 */
   struct ukn_launch_native {
       __u64 guest_pidns_id, strings;
       __u64 blocked, ignored;
       __u32 slot, generation, streams, target_pid;
       __u32 argc, envc, bytes;
       __s32 exe_fd;
   };

   /* U0 Level-0 Spawner 消费 spawn_queue / reap_queue */
   #define UKN_SPAWN_OP_ANCHOR    1U  /* 需先创建 Level-1 pidns + uk-pid1 */
   #define UKN_SPAWN_OP_CHILD     2U  /* 直接 fork 目标进程（新建 PID 1 或 setns 复用） */
   #define UKN_SPAWN_OP_TAKEOVER  3U  /* 经 Anchor ctrl socket 原地接管 PID 1 */
   #define UKN_SPAWN_OP_REAP      4U  /* 通知 U0 收割死亡的 outer_pid（初始 Launcher 或 Anchor） */

   struct ukn_spawn_task {
       __u64 work_id, pns_id;         /* 内核唯一标识 */
       __u64 blocked, ignored;
       __u64 strings_buf;             /* U0 Spawner 提供的用户态接收缓冲 */
       __u32 strings_cap;
       __u32 op, target_pid, argc, envc, bytes;
       __s32 exe_fd;                  /* 仅 TAKEOVER 时由内核安装临时 O_CLOEXEC exe_fd */
       __s32 reap_pid;                /* 仅 REAP 时返回需 waitpid 的 outer_pid */
       __u32 flags, reserved;
   };

   struct ukn_spawn_done {
       __u64 work_id;
       __s32 error;                   /* 0 表示成功，负 errno 表示失败 */
       __u32 reserved;
   };

   #define UKN_SET_PID1_IMAGE _IOW('U',  0x9b, struct ukn_pid1_image)
   #define UKN_LAUNCH_NATIVE  _IOW('U',  0x9c, struct ukn_launch_native)
   #define UKN_SPAWN_NEXT     _IOWR('U', 0x9d, struct ukn_spawn_task)
   #define UKN_SPAWN_ANCHOR   _IOWR('U', 0x9e, struct ukn_spawn_task)
   #define UKN_SPAWN_CHILD    _IOWR('U', 0x9f, struct ukn_spawn_task)
   #define UKN_SPAWN_SETUP    _IOW('U',  0xa0, __u64) /* Launcher / 接管 PID 1 传入 work_id 安装 0..2 流 */
   #define UKN_SPAWN_COMPLETE _IOW('U',  0xa1, struct ukn_spawn_done)
   ```

---

### 3.3 Host 内核模块核心结构（新增 `native/module/guest_pidns.h`）

```c
struct ukn_reap_node {
    struct list_head link;
    u64 pns_id;                    /* 非 0 表示 Anchor 死亡，U0 同步关闭对应 ctrl socket */
    pid_t outer_pid;               /* 在 L_base 中的 PID */
};

struct ukn_root {
    struct kref refs;
    atomic_t tasks;
    u32 task_limit;
    struct session *root_session;  /* S0 */
    struct file *owner_pidns_file; /* S0 启动时打开的 /proc/self/ns/pid (L_base) */
    struct file *pid1_image;       /* UKN_SET_PID1_IMAGE 写入的只读 shmem */
    spinlock_t spawn_lock;
    struct list_head spawn_queue;
    struct list_head reap_queue;
    wait_queue_head_t spawn_wq;
    struct xarray active_works;    /* work_id -> struct ukn_spawn_work * */
    bool stopped;
};

struct ukn_pidns {
    struct kref refs;
    struct session *session;
    u64 pns_id;                    /* 全局唯一 ID（用于 U0 索引 ctrl socket） */
    u64 guest_pidns_id;            /* Guest pid_ns->ns.ns_id（64 位单调不复用的命名空间 ID） */
    struct pid_namespace *ns;      /* get_pid_ns(ns)，严格为 L_base 的 Level + 1 子 ns */
    struct file *pidns_file;       /* /proc/<pid_vnr>/ns/pid，校验 NSFS_MAGIC */
    struct pid *init_tgid;         /* PID 1 的 struct pid（Anchor 或 Native PID 1） */
    struct pid *anchor_tgid;       /* 仅 has_anchor == true 时非空 */
    pid_t anchor_outer_pid;        /* Anchor 在 L_base 中的 PID */
    u32 active_tasks;              /* 活跃 binding + 预留 + emu_waiter */
    bool has_anchor;
    bool init_is_native;
    bool dying;
    struct work_struct teardown_work;
    struct ukn_reap_node reap_node;
};
```

关键细节：
- **Anchor 打开 `/proc/<pid>/ns/pid` 时序防 `-EACCES`**：`UKN_SPAWN_ANCHOR` 创建 Anchor 后，用一对临时同步管道让 Anchor 等待父进程（`U0` Spawner，在 `L_base`）打开完 `/proc/<pid_vnr(anchor_tgid)>/ns/pid` 后，再放行 Anchor 执行 `drop_privileges()` + `execveat(pid1_image)`，彻底避免降权竞态导致 `-EACCES`。
- **原生子进程收尸通知**：初始 Launcher 退出时（`b->reap_outer_pid > 0`），`unbind()` 将其 `outer_pid` 挂入 `root->reap_queue` 唤醒 `U0` Spawner 调用 `waitpid(outer_pid, NULL, WNOHANG)`，全树零僵尸。
- **模块观测指标（`/sys/module/unkernel/parameters/`）**：新增 `nr_pidns_active`、`nr_pidns_created`、`nr_pidns_reclaimed`、`nr_pid1_takeovers`、`nr_set_tid_retries`、`nr_set_tid_collisions`。

---

## 4. 分阶段实施状态（P0–P3 均已实施）

| 阶段 | 状态 | 实施内容 | 核心验收项 |
| --- | --- | --- | --- |
| **P0：`kernel_clone` 迁移与 `uk-pid1` 构建** | **已实施** | 1. `unkernel.ko` 解析 `kernel_clone` 与 `sys_setns`；`prepare_clone`/`create_task` 迁移到 `kernel_clone(&kargs)`，删除 `b->native_frame` 与 `invoke_native()`<br>2. 新增 `native/runtime/pid1_helper.c` 与 Linux-only CMake 静态编入 `uk_pid1_bin.h`（x86_64 约 3.2 KiB / AArch64 约 3.0 KiB，零 `PT_INTERP`） | 1. Linux x86_64/arm64 编出无 `PT_INTERP` 静态 `uk-pid1`；Windows/macOS 构建零影响<br>2. 现有全部 Native 进程/线程/vfork/posix_spawn 回归测试 100% 通过 |
| **P1：扁平 Level-1 PIDNS、单层对齐与安全红线** | **已实施** | 升至 ABI v13；实现 `ukn_root`、`guest_pidns.h`、`UKN_SET_PID1_IMAGE`、`U0` Spawner 线程、`UKN_LAUNCH_NATIVE`、`UK_YIELD_NATIVE_PID_MAX`、`on_fork` 凭证还原与 `on_exit` 精确回收 | 1. 同 Guest `init_pid_ns` 启动多 Native 进程复用同一 Level-1 Host pidns，所有进程 `getpid()` 与线程 `gettid()` 和 Guest `/proc` 严格一致<br>2. `uk-pid1` 严格单线程（`Threads: 1`），无 Go 线程污染 TID，无磁盘临时文件<br>3. 所有 Native 子进程/子线程与 `uk-pid1` 的 `/proc/self/status` 中 `CapEff == 0`、`CapPrm == 0`、`NoNewPrivs == 1`<br>4. 正常退出与 `kill -9` 清空全部 Native 进程后 `pidns_active == 0`，无残留 Anchor 或僵尸 |
| **P2：多 Guest PIDNS、PID 1 执行与跨 `family` `kill`** | **已实施** | 支持 Guest `unshare --pid --fork` / `clone(CLONE_NEWPID)` 多 pidns；实现场景 B（Guest PID 1 直占）、场景 C（`uk-pid1` 原地接管 `execveat` 及失败回滚）、PID 1 `switch_to_emu` `emu_waiter` 保活与 `emu_waiter` 原地 `EMU -> Native` 往返；放开同 pidns 跨 `family` `kill`、完善 `getppid`/`getpgid`/`getsid` 与 Native $\to$ EMU `kill` | 1. 两个独立 Guest pidns 映射为两套平级 Level-1 Host pidns，各自复用与回收互不干扰<br>2. Guest PID 1 无论是首次还是在 `uk-pid1` 占位后，均可顺利 `exec` 到 Native 且不误杀同 pidns 其他进程；接管失败时 `uk-pid1` 保持存活<br>3. 跨 `family` 同 pidns Native 进程可按真实 PID 互相 `kill`，Native 可按 PID `kill` EMU 进程，且无法误伤 `uk-pid1` |
| **P3：多层递归嵌套与全路径失败回滚** | **已实施** | 全面打通 $L_0 \to U_0 \to U_1 \to U_2 \to U_3$ 扁平启动（移除旧 `pending_handoff` / `commit_handoff`），验证外层无撞号、非 root 全层嵌套及 `SIGKILL` 撕毁零泄漏 | 1. `U0` 启动 `U1` 后，`U1` 与 `U0` 并发创建 Native 进程 **0 撞号**（`set_tid_collisions == 0`）<br>2. 嵌套层数不受 32 层 pidns 深度限制，Docker 容器内 `/proc` 与 cgroup 归属正确<br>3. 强杀 `U1` 仅清空 `S1` 下全部 pidns 与进程（不影响 `U0`）；强杀 `U0` 全树零孤儿、零僵尸、`pidns_active == 0`、`bindings == 0` |

---

## 5. 双平台最小原型验证记录（2026-12-26）

在正式改动代码前，已使用独立最小原型（无 libc 静态 `uk-pid1` + 独立内核模块 `pidns_proto.ko` + 降权至 `uid=65534` 且 `NoNewPrivs=1`、`dumpable=0` 的非特权用户态测试程序）在两平台上完成全部核心原语验证：

| 验证项 | WSL2 Linux 6.6.114 x86-64（`CONFIG_X86_KERNEL_IBT=y`） | Mac OrbStack Linux 7.2.12 AArch64 |
| --- | --- | --- |
| 无 libc 静态 `uk-pid1` ELF（零 `PT_INTERP`） | **PASS**（1,560 B，单 `PT_LOAD`） | **PASS**（4,544 B，双 `PT_LOAD`） |
| `find_entry("kernel_clone")` + `sys_setns` 符号解析 | **PASS**（`static_call` 过 IBT 校验） | **PASS** |
| `shmem_file_setup` + `dentry_open(O_RDONLY)` 零磁盘加载 | **PASS** | **PASS** |
| 非特权 `override_creds` + `on_fork` 原子还原凭证 | **PASS**（父、Anchor、子进程、子线程、孙进程均 `CapEff=0, CapPrm=0, NoNewPrivs=1`） | **PASS**（同左，Linux 7.2 借用语义 `override_creds` 引用守恒） |
| 平级 Level-1 兄弟 pidns + `set_tid`（进程 42 / 线程 77 / 孙进程 51 / 双 ns 同号 20 零冲突） | **PASS**（`level=3 == 3`，`Threads=1`） | **PASS**（`level=3 == 3`，`Threads=1`） |
| `uk-pid1` 经 `SCM_RIGHTS` 控制 socket 原地 `execveat` 接管 PID 1 | **PASS**（同 pidns 内 PID 20 存活不受影响，`CapEff=0`） | **PASS**（同左） |
| `sched_process_exit` 事件驱动 `kill -9` 自动回收 + Anchor 收尸 + 干净卸载 | **PASS**（`nr_active_pns=0`） | **PASS**（`nr_active_pns=0`） |

原型阶段提前暴露并固化到设计的 4 项细节：
1. AArch64 链接器默认 64 KiB 页对齐，编译 `uk-pid1` 须加 `-Wl,-z,max-page-size=4096 -Wl,-z,noseparate-code`，且 `_start` 须用极简汇编跳板保证 16 字节栈对齐。
2. 当 `U0` 曾降权（`dumpable == 0`）或启用 Yama 时，`filp_open("/proc/<pid>/ns/pid")` 须在单次调用前后最小范围临时授予 `CAP_SYS_PTRACE`。
3. Linux 6.6 模块未导出 `put_pid_ns`、`task_active_pid_ns`、`pid_max`；改用内联 `ns_of_pid()`、持有 `pns->pidns_file` 由 `nsfs` `fput()` 自动释放 `pid_namespace`、Runtime 读取 `/proc/sys/kernel/pid_max`。
4. 协议版本自当前 ABI v12 升至 **ABI v13**，新增 ioctl 编号为 `0x9b..0xa1`（避开 Stage 2 Ring 的 `0x97..0x9a`）。

---

## 6. 全量实施关键细节与双平台验收结果（2026-12-26）

### 6.1 实施与压测中固化的 5 项关键工程细节

1. **64 位单调 `ns.ns_id` 消除连续 PIDNS 复号竞态**：Linux 7.3 的 `struct ns_common` 内置全局单调递增的 64 位 `ns_id`，在 `ns_tree_add()` 分配且永不复用；改用 `task_active_pid_ns(current)->ns.ns_id` 替代会被 `proc_alloc_inum()` 立即复用的 `ns.inum`，根除了快速连续 `CLONE_NEWPID` 场景中新 pidns 误命中上一代仍在退出的 `ukn_pidns` 表项的问题。
2. **`uk-pid1` FD 避让**：`uk-pid1` 启动时 `0..2` 已关闭，`signalfd4` 与 `recvmsg(SCM_RIGHTS)` 分配的新 FD 会落入 `0..2`；`pid1_helper.c` 通过 `F_DUPFD_CLOEXEC` 将 `sfd` 迁至 `>= 4`、将接管收到的 `exe_fd`/`rep_fd`/`sess_fd` 迁至 `>= 5`，确保 `UKN_SPAWN_SETUP` 安装 Guest stdio `0..2` 时绝不误闭自身 FD，且失败回滚保持 `sfd` 与 `CTRL_FD` 完好。
3. **场景 C Guest 准入放行**：`native_check_cross_state()` 对非 PID 1 或 `Native -> EMU` 仍保持 `!list_empty(&current->children)` 拒绝语义，仅对 Guest PID 1 执行 `EMU -> Native` 接管（`streams_out && task_tgid_vnr(current) == 1`）放行已有子孙进程的场景。
4. **`emu_waiter` 原地 `EMU -> Native` 往返**：子进程或 PID 1 切到 EMU 后，其 Host 进程以 `emu_waiter` 保留原 Host PID `K`；再次 `exec` 回 Native 时，复用原 `emu_waiter` 经 `UKN_EXEC_REPLACE` + `UKN_CONTINUE_REPORT` 原地换像（保持原 `saved_family`，不计入 `nr_reexecs`），既避免 `set_tid=[K]` 撞号，又保持父进程 `waitpid(K)` 语义完整。
5. **`U0` Spawner 收尸顺序与 `RLIMIT_NPROC=1` 防护**：
   - `spawner_state` 维护 `U0` 名下活跃子进程表 `(outer_pid, pns_id, inner_pid)`，在 `UKN_SPAWN_CHILD` 前及 `-EEXIST` 重试间主动 `waitpid(WNOHANG)` 回收同 `(pns_id, target_pid)` 正在退出的旧进程，彻底消除快速 `Native -> EMU -> Native` 往返的自锁碰撞。
   - 收到 `UKN_SPAWN_OP_REAP`（`pns_id != 0`，Anchor 已被 `SIGKILL`）及 `spawner_loop` 退出清理时，**先同步收割该 `pns_id` 下全部非 PID 1 子进程再阻塞 `waitpid` 收割 Anchor**，满足 Linux `zap_pid_ns_processes()` 退出顺序不变量；同时 `spawn_next()` 在新建 pidns 前 `flush_workqueue(pidns_wq)` 并优先投递 `reap_queue`，消除 `prlimit --nproc=1:1` 连续启动场景下的 `PF_NPROC_EXCEEDED`（`-EAGAIN`）。

### 6.2 双平台全量验收矩阵（2026-12-26）

| 验收项 | WSL2 Linux 6.6.114 x86-64（IBT） | Mac OrbStack Linux 7.2.12 AArch64 |
| --- | --- | --- |
| 内嵌静态 `uk-pid1` ELF（无 `PT_INTERP`） | **PASS**（3.2 KiB，4 KiB 页对齐） | **PASS**（3.0 KiB，4 KiB 页对齐） |
| 专项 [pidns.py](native/tests/native-proxy/pidns.py)（Host 凭证/Anchor 不变量、UP/SMP 场景 A/B/C、多 pidns、跨 family 与 Native$\to$EMU `kill`、`kill -9` 回收、`U0->U1` 零撞号嵌套） | **PASS**（root & non-root `uid=1000`，`pidns_created==reclaimed`，`takeovers=2`，`collisions=0`） | **PASS**（root & non-root `uid=1000`，`pidns_created==reclaimed`，`takeovers=2`，`collisions=0`） |
| 全量 [verify.sh](native/tests/native-proxy/verify.sh)（37 项套件含 `pidns`、`libc`、`dynamic`、`pressure`、`uk_file_test`、`interfaces`、`check.sh` UP/SMP） | **100% PASS**（`bindings=0, sessions=0, pidns_active=0`） | **100% PASS**（`pidns_created=435, reclaimed=435, takeovers=4, set_tid_retries=0, collisions=0, bindings=0, sessions=0`） |
| 嵌套 Go CLI [nest-go.py](native/tests/native-proxy/nest-go.py)（UP $d=0..3$、SMP $d=1..2$、NAT、三层 PTY `U0->U1->U2`、SIGKILL `U0`/`U1`） | **100% PASS**（$O(1)$ CPU 4.2–5.0 ms，零泄漏） | **100% PASS**（$O(1)$ CPU 4.2–4.6 ms，`pidns_created=26, reclaimed=26, collisions=0`） |
| 非 root 专项 [dynamic-limit-nonroot.py](native/tests/native-proxy/dynamic-limit-nonroot.py)（`uid=1000 gid=1000 mode=0600`，全层零 root `U0->U1->U2`、运行时 `chown`、>4 GiB 内存、PTY、SIGKILL） | **100% PASS**（10/10，零泄漏） | **100% PASS**（10/10，零泄漏） |
| 模块干净卸载（`rmmod` / `SYS_delete_module`）与 `dmesg` 零告警 | **PASS** | **PASS** |
