<!-- SPDX-License-Identifier: GPL-2.0-or-later -->
<!-- Copyright (C) 2026 unkernel contributors -->

# Unkernel Native 进程与系统调用代理设计

## 1. 目标

在 Linux Host 上，支持直接运行与 Host CPU 架构一致的 Linux ELF 程序，尽量复用 Host Linux 的原生执行能力，同时由 Unkernel 管理程序所使用的 Guest 资源。

Unkernel Kernel 和 Host Runtime 均采用现有 Native 实现。普通 Guest 程序继续通过 kwemu 执行；特殊进程由 Host CPU 直接执行，所需的 Guest 系统调用通过 Host 内核模块转发给 Unkernel。

目标是在无需修改目标程序、libc 和动态链接器的情况下，支持符合当前代理 ABI 和资源访问策略的程序。首版平台限定为 Linux Host。

按应用能力分三阶段交付，每阶段在 Linux AArch64 和 x64 上分别验收，后续阶段累计回归。详细范围和通过条件见[第 15 节](#15-实施顺序与验收)。

| 阶段 | 应用与线程 | Host 直接执行 | Unkernel 代理 |
| --- | --- | --- | --- |
| 1 | 无 libc 的静态 ELF，直接使用 syscall 创建和回收线程 | ELF 加载、匿名内存、线程执行、TLS 和同步 | 进程及线程生命周期、stdin、stdout、stderr |
| 2 | 链接 libc 的 ELF，含动态链接和 pthread | 延续阶段 1，增加经授权的 Host 运行时文件访问 | 延续阶段 1，增加 libc 所需的标准流、信号及运行时 FD 管理 |
| 3 | 使用文件、目录和网络的程序 | 延续前两阶段的放行规则 | 按 [HOST_SYSCALL.md](HOST_SYSCALL.md) 覆盖 Linux 文件与网络能力，Native 入口的限制见第 15.3 节 |

在此基础上，去除共享窗口池（ABI v8 直接切片传输）与任意深度 Unkernel 递归嵌套（$L_0 \to U_0 \to U_1 \to \dots \to U_k$，通过 Guest 内核内置 `/proc/unkernel` 中继驱动实现）的架构设计与双平台实测结果见 [NATIVE_RECURSIVE_SYSCALL.md](NATIVE_RECURSIVE_SYSCALL.md)。

## 2. 整体架构

```text
Linux Native Application
        │ syscall / return
        ▼
Host Linux Kernel
        │
Unkernel Host Kernel Module
        │
        ├── /proc/unkernel → ioctl → anon_inode_getfd() 创建会话 FD
        ├── 会话 FD：请求描述符、响应、同步传输及生命周期事件
        └── 共享内存：每个 vCPU 的临时传输窗口
        │
        ▼
Unkernel Native Host Runtime
        │ 唤醒对应 Guest Task
        ▼
Unkernel Linux Kernel
        │ do_syscall(regs)
        ▼
VFS / FD / Socket / IPC / 进程资源
```

职责划分：

| 组件 | 职责 |
| --- | --- |
| Host Linux | ELF 加载、用户态 CPU 执行、真实地址空间、线程调度、TLS、futex、进程创建与退出 |
| Host 内核模块 | 特殊进程识别、按已配置规则拦截和放行、采集 Host 原始参数、按描述复制字节、共享内存、会话管理、FD 关联、生命周期上报、等待与唤醒 |
| Unkernel Host Runtime | 创建会话、共享内存映射、请求与响应传递、Guest 通知、启动 Native 程序 |
| Unkernel Linux Kernel | 真实 Guest Task、Guest 调度、原生应用与 Guest 之间的全部 ABI 转换、系统调用执行、路径分流、Guest FD 与其他资源管理、Host syscall 执行决策 |

内核模块负责机制，Unkernel 负责策略。路径、挂载和 Guest 资源的处理逻辑保留在 Unkernel 内。

## 3. 实例注册与会话 FD

所有 Linux Host 统一使用 `/proc/unkernel` 作为控制入口。模块通过 `proc_create()` 与 `proc_set_user()` 注册该节点，默认属主为 `uid=0`、`gid=0`、权限 `mode=0600`，加载模块时可通过模块参数 `uid`、`gid`、`mode`（仅允许 `0600`–`0666` 且属主必有读写）授权指定普通用户或用户组直接启动 `unkernel` 而无需 `sudo`。`create_session()` 在检查 `FMODE_READ | FMODE_WRITE` 之外同时对当前进程凭证执行 `inode_permission(..., MAY_READ | MAY_WRITE)` 校验，确保降权后继承或传递的控制 FD 仍不可越权创建会话。部署时需要让 Runtime 能访问该 procfs 节点，无需创建设备节点或配置 Docker `--device`。

1. Runtime 用 `O_RDWR | O_CLOEXEC` 打开 `/proc/unkernel`，取得控制 FD。
2. Runtime 在控制 FD 上调用创建会话的 `ioctl`。模块校验调用者权限和参数，为该实例分配会话上下文、队列与共享内存，调用 `anon_inode_getfd()` 以 `O_RDWR | O_CLOEXEC` 安装独立会话 FD，并将 FD 作为 `ioctl` 的返回值。失败时回收本次分配的资源。
3. Runtime 关闭控制 FD，在会话 FD 上执行 `mmap(MAP_SHARED)`，完成实例配置并开始接收请求。关闭控制 FD 不影响已经创建的会话。

实例记录至少包含：

- Unkernel Host 进程身份（持有 `struct pid` 引用）。
- 实例唯一标识及会话上下文。
- 共享内存及容量。
- 请求队列、等待队列及正在处理的请求。
- 所属特殊进程、线程的绑定关系。

| FD | 接口 | 用途 |
| --- | --- | --- |
| 控制 FD | `ioctl` | 注册实例，返回会话 FD |
| 会话 FD | `ioctl` | 绑定任务、配置直接放行规则、请求关闭会话 |
| 会话 FD | `mmap` | 映射实例共享内存 |
| 会话 FD | `read` | 获取请求及生命周期事件，支持批量读取 |
| 会话 FD | `write` | 提交响应、Host 执行指令及确认消息，支持批量提交 |
| 会话 FD | `poll` | 将请求就绪事件接入 Host poll/epoll |
| 会话 FD | `release` | 最后一个文件引用释放时清理会话持有的资源 |

会话文件的 `private_data` 指向所属实例。模块按文件对象查找会话，协议无需把用户态 FD 数字当作全局身份。会话 FD 供 Runtime 使用，与第 11 节安装到应用 FD 表中的 Guest 资源占位 FD 分开管理。

## 4. 进程执行模式与启动

Unkernel 中保留两种执行模式：

```c
enum kw_exec_mode {
    KW_EXEC_EMULATED,
    KW_EXEC_NATIVE,
};
```

| | EMULATED | NATIVE |
| --- | --- | --- |
| Guest `task_struct` | 有 | 有 |
| Guest 内核栈、`pt_regs` | 有 | 有 |
| Guest FD、进程资源 | 有 | 有 |
| 用户态执行 | kwemu | Host CPU |
| syscall 来源 | kwemu 事件 | Host 内核模块请求 |
| Guest syscall 入口 | `do_syscall()` | `do_syscall()` |

### 4.1 通过 `--syscall-mount` 选择执行模式

[Go CLI](hosts/go/cmd/unkernel/main.go) 的 `--syscall-mount HOST_DIR:/guest/path[:MODE]` 是 Native 程序的常规启动入口。Guest shell 和应用照常调用 `execve` 或 `execveat`，无需为每个程序预先指定 Host 路径，也无需专用启动命令。

| MODE | 导出权限 | 从该导出执行 ELF |
| --- | --- | --- |
| 省略、`rw` | 读写 | EMU |
| `ro`、`r` | 只读 | EMU |
| `rx` | 只读 | Native |
| `x`、`rwx` | 读写 | Native |

`x` 只选择执行模式。未授权 `x` 的 `kwfilefs` 导出在 Hybrid 下走 Guest 的 EMU 加载流程，包括 Host 与 Guest 都是 AArch64 的情况。在 Native-Only 下直接执行此类导出的 ELF 返回 `-EACCES`。文件执行权限、目录搜索权限和 `noexec` 仍然生效。Host 不支持 Native 代理或无法建立会话时，显式请求 `x` 的配置应在启动时失败。

Go SDK、每 VM 的 Host 导出表及 `kwfilefs` 分别传递只读和 Native 执行两个独立属性。Host 按导出 ID 授权，Guest 重新挂载不能扩大权限。同一 Host 目录可以多次导出，分别配置执行策略。`x` 允许 Guest 写入并原生执行程序，适用于受信任的工作目录。Launcher 必须按实例策略设置 Host 身份、权限和 `no_new_privs`，不能把加载模块或创建会话所需的特权直接交给目标程序。

### 4.2 按最终执行对象判定

复用 [kwfilefs 的路径和符号链接解析](HOST_SYSCALL.md#通过---syscall-mount-挂载-host-目录)。在 Guest 的 `exec_binprm()` 流程中，根据当前待加载 ELF 的 `bprm->file` 及其实际导出决定模式。不得按调用者提供的路径前缀、链接所在目录、`argv[0]` 或 Host inode 全局判断。

Hybrid 下，Native 进程执行 Guest tmpfs（含 memfd）、ext4 或普通 9P 挂载上的本机 ELF 时，由 Host 暂存为只读内存文件继续原生执行，仍受 Guest 执行权限和 `noexec` 约束。EMU 调用者在这些文件系统上继续使用 EMU。基础 initramfs 和发行版 overlay 保持 EMU，以便在 AArch64 上区分同架构的两种执行模式。其他架构的目标仍按 Guest 的可执行格式处理。

例如 `--syscall-mount .:/work:rx --syscall-mount ./data:/data`，假设下列目标均可执行且符合所选 ABI。

| Guest 执行路径 | 链接解析结果 | 模式 |
| --- | --- | --- |
| `/work/bin/app` | `/work/bin/app` | Native |
| `/usr/local/bin/app → /work/bin/app` | `/work/bin/app` | Native |
| `/tmp/app → /data/alias → /work/bin/app` | `/work/bin/app` | Native |
| `/opt/tools/app`，其中 `/opt/tools → /work/bin` | `/work/bin/app` | Native |
| `/work/sh → /bin/sh` | Guest 的 `/bin/sh` | EMU |
| `/work/tool → /data/tool` | `/data/tool` | EMU |

相对路径、目录 FD 和多级链接遵循 Guest VFS 语义。通过已打开的 FD 执行时沿用该对象的导出身份。Host 已存在的硬链接按本次打开经过的导出判断，跨挂载创建硬链接仍遵循原有限制。

`#!` 脚本由 Guest 解析解释器，按最终解释器 ELF 选择模式。例如 `/work/build.sh` 指定 `#!/bin/sh` 时运行 Guest shell，指定 `#!/work/bin/sh` 且解释器位于该 Native 导出时原生执行。ELF 的 `PT_INTERP` 不重新选择模式，Native 动态链接按第 11.3 节处理。Native 目标与 Host 架构不匹配时返回 `-ENOEXEC`，不自动回退到 EMU。

### 4.3 首次切换到 Native

```text
Guest shell 或应用执行 execve / execveat
  → Guest 打开并检查目标 ELF，确认最终导出允许 Native
  → Runtime 按当前 VM 的 kwfile token 固定已打开的 Host 文件
  → 创建 Launcher，绑定调用 exec 的 Guest Task
  → Launcher 清理继承的 FD，关闭会话 FD
  → execveat(fd, "", argv, envp, AT_EMPTY_PATH)
  → sched_process_exec 激活绑定，完成 Guest exec 状态同步
  → Host CPU 执行新程序
```

Host 再次校验 token 所属实例、导出权限和文件类型。Launcher 使用同一已打开文件的 FD 执行，避免在权限检查后按路径重开被替换的目标。保留 Guest 的参数、环境、工作目录、父子关系及应继承的 FD。用于执行 ELF 的临时 FD 设置 CLOEXEC，应用不能取得会话 FD。模块持有绑定引用，Runtime 保留会话 FD。首次代理请求须等 Guest 完成切换。

### 4.4 执行模式继承与切换

`fork`、`clone` 继承调用者的执行模式。`execve`、`execveat` 按第 4.2 节重新判定。模式切换由 Unkernel 协调，进程始终属于原 VM，应用不能自行解除绑定或切换实例。

| 当前模式 | 目标模式 | 执行路径 |
| --- | --- | --- |
| EMU | EMU | 沿用 Guest ELF 加载和 kwemu 执行流程 |
| EMU | Native | 按第 4.3 节创建 Host 进程，复用发起 exec 的 Guest Task |
| Native | Native | 在原 Host 进程执行已授权的新 ELF，同步 Guest exec 状态 |
| Native | EMU | Guest 加载新映像。若 Native 父进程仍要等待该子进程，原 Host 子进程保留为等待程序，直到 Guest 线程组退出 |

上表描述当前执行路径。第 15.5 节计划收紧涉及 Native 的 exec，保留双向 `fork + exec`。第 14 节的实测结果对应收紧前的实现。

## 5. Host / Guest Task 身份绑定

每个特殊 Host 线程对应 Unkernel 中一个真实的 Guest `task_struct`。一个多线程进程对应一个 Guest 线程组，遵循标准 Linux 资源共享规则。

模块维护两级关联：

```text
Host TGID 身份 → Unkernel 实例
Host TID 身份  → Guest Task 身份
```

Guest `thread_struct` 保存执行模式及对应 Host 任务身份。身份描述示意：

```c
struct uk_task_identity {
    uint64_t host_task_id;   // 模块分配的生命周期内唯一标识
    uint32_t host_tgid;
    uint32_t host_tid;
};
```

内核内部以持有引用的 `struct pid` 等稳定对象识别进程和线程，协议中使用唯一任务 ID，避免 PID 重用及 PID namespace 编号冲突。自 ABI v13 起，按 Guest 侧 PID namespace 映射平级 Level-1 Host PID namespace，并通过 `kernel_clone(&kargs)` 注入 `set_tid` 使 Host PID/TID 与 Guest PID/TID 严格对齐（详见 [NATIVE_SYSCALL_PIDNS.md](NATIVE_SYSCALL_PIDNS.md) 与第 15.26 节）。

任务状态：

| 状态 | 含义 |
| --- | --- |
| `PENDING` | 尚未完成双方绑定，或者等待首次 exec 激活 |
| `ACTIVE` | 双方 Task 已关联，可以处理代理 syscall |
| `EXITING` | 正在退出，清理在途请求及任务资源 |

Host 子任务的绑定必须在它开始访问代理资源前完成；未激活的子任务在进入需要代理或生命周期同步的 syscall 时等待绑定结果。

每个 Guest `pid_namespace`（按 Linux 7.3 单调 64 位 `ns.ns_id` 标识）映射到一个由根会话 `U0` Spawner 维护的平级 Level-1 Host PID namespace：同 Guest pidns 内所有 Native 进程与线程的 `getpid()`、`gettid()`、`fork`/`clone`/`clone3` 返回值、TID 写回及 `/proc/<pid>/task/<tid>` 与 Guest 侧完全一致；同 pidns 内跨启动树的 Native 进程可按真实 PID 互相 `kill`，查询树外父进程 `getppid()` / `getpgid()` / `getsid()` 及向 EMU 进程发送 `kill` 时自动转发 Guest 侧解析（且 Host Anchor `uk-pid1` 不可被误杀）。跨模式的 `wait`、进程生命周期与模式切换仍由协议中的稳定任务 ID 和绑定记录保障原子性。

## 6. 系统调用拦截与分流

Host 内核模块使用 ftrace IPMODIFY 重定向目标 syscall，识别 `current` 是否属于已注册的特殊任务。

模块初始化时按目标内核的原生 syscall 表核对可过滤入口，处理同址别名，并检查实际注册结果。若策略要求拦截的入口缺失或注册失败，应报告缺口并拒绝激活该策略，避免漏拦截。第 14 节记录了两台 Host 的入口差异。

按内核头文件适配 ftrace 的寄存器访问接口。测试中从 wrapper 的第一个函数参数取得 syscall 的 `struct pt_regs *`，再按架构读取应用参数。OrbStack 的 ARM64 ftrace 上下文只保存部分寄存器，不能当成完整的 syscall 寄存器帧。

拦截回调只完成必要的判断和重定向；可能睡眠的 RPC、内存分配及等待在可睡眠的 syscall 代理执行路径中完成。未注册的进程保持原始 syscall 行为。

模块对特殊任务的 syscall 按以下规则分流：

| 类型 | 处理方式 |
| --- | --- |
| 明确由 Host 管理的匿名内存、TLS、futex 等操作 | Host 直接执行 |
| 仅操作 Host FD、且不涉及资源生命周期同步的调用 | Host 直接执行 |
| 涉及路径的文件操作 | 转发 Unkernel，决定使用 Host 或 Guest 文件系统 |
| Guest FD、Socket、IPC 等资源操作 | 转发 Unkernel |
| FD 创建、复制、关闭及 CLOEXEC 等生命周期操作 | 根据 FD 类型执行并同步双方状态 |
| fork / clone / exec / exit 等 | Host 与 Unkernel 协作，使用执行指令及生命周期事件 |
| 涉及多个不同类型 FD 的调用 | 根据全部 FD 及操作语义处理 |

Unkernel 按应用架构下发放行规则。命中时，Host 用原始编号和参数执行，不经过 Guest ABI 转换或逐次 RPC。阶段 1 放行匿名 `mmap`、`brk` 以及作用于 Host 管理区域的 `mprotect`、`munmap`、`mremap` 和 `madvise`。文件 `mmap` 必须检查 FD 归属。阶段 2 放行已授权的 Host 运行时文件映射，Guest 文件映射另行处理。已有 Guest 映射时，覆盖、移动、改权限和解除映射也需同步其状态。

线程栈和 TLS 指向 Host 真实用户内存。纯 Host 线程同步用的 `futex` 直接放行，`clone`、`clone3`、`exit` 和 `exit_group` 由 Host 执行并同步 Guest 生命周期。线程创建不能因使用了 Host 栈和 TLS 而跳过绑定。

对于已注册任务，无法支持的代理 syscall 返回明确错误（例如 `-ENOSYS` 或 `-EOPNOTSUPP`），不自动退化为 Host 执行。

## 7. 请求与响应协议

Runtime 通过会话 FD 的 `poll`、`read` 和 `write` 收发消息。消息按任务和请求身份路由，只有传输时才用到共享窗口，详见第 13 节。

每次代理 syscall 分配独立的请求上下文。同一个 Host 线程最多有一个尚未结束的顶层同步调用，一次调用可以包含多个 Host 执行与报告阶段。复制期间触发的嵌套缺页使用独立记录。

[协议头](include/uk_native.h)定义三种主要结构。

| 结构 | 用途 |
| --- | --- |
| `ukn_request` | 会话事件。包含绑定索引、代次、稳定任务 ID、调用和轮次编号。`type` 指定事件，`arch` 和 `nr` 标识应用 ABI 及原始调用号，`result` 传递上一阶段的结果或事件附加信息 |
| `ukn_response` | 按唯一轮次编号 `id` 回复，包含结果、操作、参数序号和长度。创建子任务时还指定预留索引及代次 |
| `ukn_transfer` | 映射控制页中的单次复制描述符。包含完整请求身份、方向和长度。会话 ioctl 只接收当前 vCPU 编号 |

Host 模块按照 Unkernel 提供的复制描述，在原调用线程中完成用户内存访问，校验范围和实际复制长度。需要先读取外层结构才能确定内层范围时，协议支持分步复制，由 Unkernel 解析已取得的字节并指定下一批范围。输入、输出均按应用原生布局传输。原始参数与 Guest 执行副本分开保存，Host 执行指令始终使用 Host ABI。

Host 发布 `UKN_SYSCALL`，后续的 `UKN_COPIED` 和 `UKN_HOST_RESULT` 继续同一调用。`UKN_CREATE_TASK`、`UKN_EXEC`、`UKN_EXIT` 和 `UKN_CANCEL_SYSCALL` 通过控制队列传递。下面列出主要响应，省略 `UKN_` 前缀。

| 响应指令 | 行为 |
| --- | --- |
| `RETURN` | 将结果或负 errno 返回给应用，按需写回输出参数 |
| `COPY_IN`、`CHECK_OUT` | 原 Host 线程复制输入或检查输出地址，报告可访问的字节数 |
| `CONTINUE_REPORT` | 执行 Host syscall，向 Unkernel 报告结果，等待最终决策 |
| `INSTALL_FD` | 为 Guest 资源在 Host FD 表安装占位 FD，将安装结果报告给 Unkernel |

Host 执行必须使用正确的调用者上下文，并避免重定向后再次进入相同代理流程。涉及 FD 创建或进程创建的操作需要处理失败及资源回滚；对已经产生不可逆副作用的 Host 操作，不能简单通过修改返回值假装执行失败。

### 7.1 普通 syscall 流程

以 `read(fd, buf, len)` 为例。下图展示第 13 节的共享窗口协议，验证结果见第 14 节。

```text
Host Application 调用 read
  → Host 模块检查 FD 类型，建立请求，保存输出范围
  → 写入请求描述，通知 Unkernel
  → Host 调用线程睡眠等待
  → Unkernel 接收请求，唤醒对应 Guest Task
  → 若 Host 尚未确认输出范围，Guest Task 请求检查
  → Guest Task 直接在请求传输帧（`n->frame`）的 `slot->data` 上通过 native 内核入口执行调用
  → 有实际输出时，通过复合回复将 `slot->data` 写回 Host 请求私有页
  → Unkernel 提交 RETURN 响应
  → Host 模块唤醒原线程
  → copy_to_user，返回 syscall 结果
```

`write` 等输入型调用由原 Host 线程将用户数据复制到请求私有页。Guest 将本次输入拉入请求传输帧后，直接从 `slot->data` 执行内核写入，不再经过任务私有的内核临时缓冲区。短拷贝、错误及数据报边界按第 8.3 节处理。

挂载执行时，Runtime 根据 Guest 能力位向模块请求 `UKN_PREPARED_IO`。双方支持时，长度为 1 至 65,536 字节的标量读写、定位读写、`sendto` 和 `recvfrom` 可以省去一轮 `COPY_IN` 或 `CHECK_OUT`。原线程在提交前尝试无缺页地复制完整输入，或检查输出页可写后立即释放页引用。成功时首条请求的 `prepared` 标明完整长度，控制信息只复制参数和套接字地址所在的前 192 字节。Guest 仍校验 FD、参数及长度，原线程最终写回时仍处理地址失效。未协商、非驻留、部分可访问、向量及其他长度均走原有多轮路径，保留嵌套缺页处理。

## 8. Unkernel Kernel 侧的 Task 与 syscall 执行

Native Task 按正常 Linux Task 管理，复用现有 `task_struct`、`thread_struct`、内核栈、`pt_regs`、`files_struct`、`fs_struct`、`cred`、namespace 和父子关系。

现有 `arch/wasm/kernel/traps.c` 中，`user_mode_loop()` 通过 `kw_run()` 获取事件，并在 `KW_EV_SYSCALL` 时进入 `do_syscall()`。Native Task 在用户态执行循环中改为等待来自 Host 的请求。

逻辑示意：

```c
void native_user_loop(struct pt_regs *regs)
{
    for (;;) {
        struct native_request *req = native_wait_request();

        switch (req->type) {
        case UK_SYSCALL:
            native_prepare_regs(regs, req);
            do_syscall(regs);
            native_complete_request(req, regs);
            break;
        case UK_EXIT:
            do_exit(req->exit_code);
            break;
        }
    }
}
```

生命周期协作及 Host 执行指令可在对应 Task 的处理路径中进行；上述代码仅表示普通 syscall 和退出的基本执行模式。

收到请求后，将目标 Task 置为可运行，由 Guest Scheduler 调度。系统调用必须在目标 Task 自己的内核栈和 `current` 上下文中执行，并遵守现有 syscall entry/exit 的中断、抢占、RCU、信号等约定。需要针对 Native 模式适配用户态返回及信号处理。

阻塞型 syscall 可直接使用 Guest Linux 的调度和等待机制。例如 Guest Task 阻塞在 `epoll_wait()` 时，Guest Scheduler 可以运行其他 Task；Host 对应线程继续等待请求完成。

### 8.1 结构体生命周期

| 结构 | 生命周期 |
| --- | --- |
| `task_struct` / `thread_struct` / 内核栈 / `pt_regs` | 随 Guest 线程创建和销毁 |
| 请求上下文 | 每次代理 syscall 独立建立，全部阶段结束后释放 |
| 请求私有数据 | 按实际需要分配，保存跨阶段仍要使用的参数、输入和待写回结果 |
| 共享传输窗口 | 一次有界复制期间独占，双方结束本次访问即归还，同一请求可多次借用 |

### 8.2 ABI 与用户内存

Unkernel 的 Guest syscall ABI 为 Linux AArch64。**AArch64 Linux 应用直接透传 ABI，x64 Linux 应用按需转换，所有跨架构转换都在 Unkernel 内核内完成。** Host 模块负责读取本机寄存器、复制原始字节、执行 Host 操作及写回结果，Runtime 只传递请求和响应。

| 路径 | 进入 Guest 前 | 返回应用前 |
| --- | --- | --- |
| AArch64 → AArch64 | 直接沿用调用号、参数顺序和数据布局 | 沿用结果布局和返回约定 |
| x64 → AArch64 | 按 x64 调用号识别语义，映射到 Guest 入口，按需调整参数、常量和输入布局 | 按实际返回长度将输出字段、标志及结果转换回 x64 ABI |

两条路径都要做资源身份映射、Host 用户内存访问和长度检查。AArch64 透传仍需把应用 FD 映射到 Guest FD。Host 指针只用于描述传输范围；Guest 直接在当前请求的传输帧（`slot->data`）上以内核指针调用文件、路径、网络、等待和执行等接口，消除额外内核临时缓冲拷贝。对于 Host 执行的 `clone` 等操作，Unkernel 从原生参数中提取 Guest 同步所需的信息，Host 继续用原始参数执行。

以 [syscalls 工具](kernel/tools/syscalls/) 生成的 `linux-x64.txt`、`linux-aarch64.txt`、`linux-diff.txt` 和 `linux-layout.txt` 核对两侧编号、签名及结构布局。报告由 [generate.py](kernel/tools/syscalls/generate.py) 按指定 Linux 源码生成。运行内核的入口覆盖和 Guest 配置需另外核对。

| 阶段 | 对照表中的例子 | Unkernel 处理 |
| --- | --- | --- |
| 1 | `read` 为 0 → 63，`write` 为 1 → 64 | 先按应用 ABI 解码，再填 Guest 调用号，保留短读写计数和负 errno |
| 1 | `clone` 为 56 → 220 | x64 第 4、5 个参数是 `child_tidptr, tls`，AArch64 顺序相反。按源 ABI 解释创建请求，TID 写回和 TLS 安装归 Host |
| 2 | `fstat`、`newfstatat` 的 `struct stat` 在 x64 为 144 字节，在 AArch64 为 128 字节 | 为标准流等 Guest 对象逐字段写回，检查字段顺序、宽度和符号。Host 直接执行的库文件查询保持本机布局 |
| 3 | `epoll_pwait2` 两侧均为 441，`struct epoll_event` 在 x64 为 12 字节，在 AArch64 为 16 字节 | `data` 偏移分别为 4 和 8。转换 `epoll_ctl` 的输入事件，等待调用只逐项写回实际返回的事件 |
| 3 | `fadvise64` 的 `len` 在 x64 为无符号 64 位，在 AArch64 为有符号 64 位 | 核对取值范围和错误语义，避免静默截断 |
| 3 | x64 独有的 `open`、`poll`、`epoll_wait` 等 | 按语义适配到 `openat`、`ppoll`、`epoll_pwait` 等入口，补齐缺省参数并处理超时、信号掩码和返回语义 |

同名、同号或相同的 `sizeof` 都不足以判定可以整块复制。对照表中指针的方括号给出所指类型的大小，实际传输长度由请求和结果决定。`void *`、整数槽中的地址、变长数组以及嵌套指针都需要按具体操作解释。

Native Task 不再为每个任务预分配持久的内核临时缓冲区（`n->buffer`），热点路径直接以当前请求的 68 KiB 传输帧（`n->frame`，即 `struct ukn_slot`）中的 `slot->data` 配合 `ITER_KVEC`、内核 `sockptr_t`、内核路径对象及直接结构体输出在传输帧与 page/skb 之间单次拷贝，不建立模拟的 Guest 用户参数地址；仅 `execve`/`execveat` 的变长参数块按需通过 `kvzalloc()` 独立分配。传统 `.read`、`.write` 和 `.readlink` 等低频文件操作仍使用临时 Guest 用户映射，保留原实现的用户态复制及错误语义。KVEC 路径遇到完全或部分用户访问故障时，也回退到带有效前缀和不可访问页的临时 Guest 用户映射，通用 `iov_iter` 不携带故障状态。正常 kwemu 应用的系统调用仍使用原有用户地址和复制逻辑。Host 模块对应用内存的 `copy_from_user()`、`copy_to_user()` 及缺页处理保持不变。

每个活跃调用按需分配一块页对齐的 68 KiB 传输帧（每 vCPU 缓存 1 个空闲帧），直接作为该调用的输入/输出缓冲区并持有至调用结束；空闲线程和未进入代理调用的线程不占用传输帧，多线程之间各自独立分配。

### 8.3 逐项审查变长参数

**每个阶段在启用代理前，必须对照目标 Linux 内核实现，逐个 syscall、逐个参数核实用户内存访问规则。** AArch64 透传和 x64 转换都要审查，包括对照表标为 `same-params` 的调用。按命令、选项或标志改变语义的参数要分情况记录。

在 Unkernel 的参数描述中记录每个指针的用途、输入或输出方向、长度来源和单位、允许的上限、空指针和零长度语义，以及成功、部分完成、截断或报错时的写回规则。对嵌套指针逐层记录。无法确定访问范围时，明确拒绝该操作，不按指针宽度或方括号中的 `sizeof` 猜测复制长度。

| 参数形式 | 逐项判断示例 |
| --- | --- |
| `void *` 与显式长度 | `sendto` 按 `len` 读取输入。`recvfrom` 的 `size` 是输出容量，`MSG_TRUNC` 下返回的报文长度可能大于实际复制量，不能据此越界写回 |
| `socklen_t` 与 `socklen_t *` | `sendto` 的地址长度按值传入。`accept4`、`recvfrom` 的地址长度指针在内核表中显示为 `int * size=8[4]`。需要返回地址时，先保存调用方提供的容量，地址最多写入该容量，另按接口约定写回实际地址长度。`struct sockaddr * size=8[16]` 不代表地址固定为 16 字节 |
| 向量与嵌套结构 | `readv` 的 `vlen` 是元素数，逐项检查 `iov_len` 和总长度，按实际读取量分段写回。`recvmsg` 分别处理地址、数据向量和控制消息的容量及返回长度 |
| 由操作决定的参数 | `getsockopt` 按 `level/optname` 核对 `optval` 和 `optlen` 的读写语义。`ioctl` 按 FD 类型和 `cmd` 判断整数参数是否承载地址、所指布局及访问方向 |

## 9. fork / clone / pthread_create

Native Task 创建子进程或线程时，Host Linux 负责复制真实地址空间、COW、实际 TLS 和调度；Unkernel 使用真实 Linux Task 创建机制同步创建子任务及继承 Guest 资源。

```text
Host 父线程调用 fork / clone / clone3
  → 模块将创建请求转发给 Unkernel
  → Unkernel 准备 Guest 子 Task、资源继承及关联令牌
  → 返回 CONTINUE_REPORT
  → Host 执行原始创建调用
  → sched_process_fork：取得真实子 TGID/TID，登记 PENDING 绑定
  → 向 Unkernel 发送 CREATE_TASK 事件
  → Unkernel 完成 Guest 子 Task 创建/绑定，确认 ACTIVE
  → 子任务可以继续访问代理资源
  → Host 创建结果与 Guest PID 语义同步
```

`sched_process_fork` 位于 `wake_up_new_task()` 前，可以在子任务运行前取得真实身份并登记。tracepoint 回调只执行允许的非阻塞操作；事件空间和必要的绑定记录应预先准备，不能在回调中等待 RPC。

父线程的 Host syscall 返回并不是建立子任务绑定的唯一时机。尤其对 `vfork` 及使用 `CLONE_VFORK` 的 `posix_spawn`，必须依靠子任务创建事件完成绑定，避免父线程等待子进程 exec/exit，而子进程又等待父线程完成绑定。

Guest 侧准备子任务不能同步等待 Guest vfork 完成；Host 创建失败时，撤销尚未生效的 Guest 子任务及资源引用。Guest 创建和 Host 创建的失败处理需要提前设计，保证双方状态一致。

### 9.1 资源共享

下表描述各标志的作用。第 15.5 节列出计划支持的 Native 创建方式及标志组合。

| clone flag | 处理方式 |
| --- | --- |
| `CLONE_THREAD` | Guest 子 Task 加入对应线程组 |
| `CLONE_FILES` | 共享 Guest FD 表 |
| `CLONE_FS` | 共享 Guest 工作目录等 fs 状态 |
| `CLONE_SIGHAND` | 维护 Guest 对应的信号共享关系 |
| `CLONE_VM` | 维护 Guest 参数地址空间共享关系，Host 管理真实地址空间 |
| `CLONE_SETTLS` | Host 管理真实 TLS |
| `CLONE_CHILD_CLEARTID` | Host 管理真实 TID 写回与 futex 唤醒 |
| `CLONE_VFORK` | Host 负责父任务等待，Guest 创建路径独立完成关联 |

尽量复用 Guest Linux 的 `copy_process()` / `copy_thread()` 等创建逻辑，不在 Unkernel 中复制 Native 应用的真实用户内存。Guest 的 FD 复制、共享文件描述、引用计数、父子关系等遵循 Linux 原有语义。

## 10. exec、线程退出和进程退出

### 10.1 exec

所有 exec 都按第 4 节在 Guest 判定目标模式。Native 调用者的 exec 请求也必须先交给 Guest 解析。目标为 Native 时由 Host Linux 加载程序映像，目标为 EMU 时由 Guest Linux 加载。

模块通过 exec 请求和成功 exec 事件同步 Guest 状态：关闭 Guest CLOEXEC FD、解除必要的 FD 表共享、处理被 exec 销毁的其他线程、更新 Task 信息及身份绑定。非线程组 leader 执行 exec 可能导致 Host TID 发生变化，必须更新对应关系。

exec 成功后，Guest 资源状态的同步必须先于新程序首次访问相关资源。到达不可回退点前失败时，撤销新绑定、Launcher 和临时 FD，保留原进程及其执行模式。不可回退点之后的失败按 Linux exec 失败语义处理。尚未支持的模式切换必须在提交前明确拒绝。

EMU → Native 时，任务如启用了 Guest seccomp、ptrace 或 syscall tracking/audit，当前实现返回 `EOPNOTSUPP`，不会在切换时静默丢弃这些 Guest 限制。Host 自身的 seccomp 等机制仍由 Host 独立执行。

`getrlimit`、`setrlimit` 和当前进程的 `prlimit64` 统一读写 Guest 的资源状态，包括同时设置新值并返回旧值。写入仅支持 Guest 实际执行的 `RLIMIT_NOFILE`、`RLIMIT_NPROC` 和 `RLIMIT_FSIZE`；其他资源返回 `EOPNOTSUPP`，避免把仅修改 Guest 状态误报为 Host 资源约束。所有可能改变文件大小的 kwfile 写入、truncate 和 `O_TRUNC` 在 Host 文件队列的实际执行点串行协调，包括资源限制为无限的请求；尺寸修改资格由队列状态管理，Windows 异步写入直到 IOCP 完成后才释放该资格，不涉及跨线程释放 SRW 锁。Host 仅在自身的 Guest `RLIMIT_FSIZE` 检查失败时标记 `UK_FILE_LIMIT_EXCEEDED`，Guest 只对该标记发送 `SIGXFSZ`。Guest 按预检额度准备 append 输入，同时携带原始 `input_len`；若执行时 EOF 缩小使可写额度增大，Host 以 `UK_FILE_RETRY_INPUT` 返回当前 EOF，且不写入数据，Guest 恢复原始 iterator 并重新准备。部分复制成功的 append 提交该前缀。不经过运行时的外部写入不属于该协调范围。

Native → EMU 时，旧 Host 任务的退出只结束该绑定，不能触发第 10.2 节的 Guest `do_exit()`。通过绑定身份区分旧任务的迟到事件，保持 Guest 进程身份、父子关系和等待语义，父进程只收到新程序最终的退出状态。

若切换会丢失现有子进程的 Host 等待关系，或需要向 EMU 继承未设 `FD_CLOEXEC` 的 Host 运行库 FD，当前实现须在提交前返回 `EOPNOTSUPP`。验收时分别触发两项限制，核对失败后父子关系、FD 标志、文件偏移和信号状态不变，子进程仍可且只能回收一次。当前普通 Guest FD 按 Linux exec 规则继承。第 15.5 节计划将跨模式继承范围缩至标准流。

### 10.2 退出

Host 进程或线程的实际退出事件为 Native Task 退出同步的依据。模块监听 `sched_process_exit`，上报线程身份、退出状态和线程组结束信息（具体字段按目标内核版本适配）。

```text
Host Task 实际退出
  → sched_process_exit
  → 模块发送 EXIT 事件
  → Unkernel 唤醒/通知对应 Guest Task
  → Guest Task 在自身上下文执行 do_exit()
  → Linux 释放资源引用并处理退出、父子关系及僵尸状态
```

线程退出只结束对应 Task；最后一个线程退出时按 Linux 语义释放线程组资源。FD 表等共享对象由 Linux 引用计数自动管理。该流程同时覆盖正常退出、信号导致的退出和异常退出。

### 10.3 在途请求、取消与信号

Host 线程可能在等待 Guest 阻塞 syscall 时被信号中断或终止。模块需要及时发送 `CANCEL_SYSCALL`，Guest 侧在目标 Task 上下文中中断可中断的等待，并完成请求清理或退出。

取消、正常完成和退出可能并发发生。请求及共享内存只有在双方确认不再访问后才能释放。Guest 不可中断等待需按其实际完成情况处理，不能强制回收仍在使用的内存。

Guest 发起的 kill、Host 信号交付、syscall restart、waitpid/wait4 与退出状态通过稳定任务 ID 保持一致的跨侧语义，不做跨侧 PID 数值映射。参照 Linux 跨 PID namespace 发信号的约定，从树外（如 EMU 进程）跨模式转发给 Native 进程的信号不暴露宿主 Runtime 的 PID，发送者身份按匿名（`si_pid = 0`）处理。

## 11. FD 管理与动态链接库

### 11.1 双侧 FD 关联

以 Host FD 表作为 Native 应用可见 FD 编号的分配依据，保证 Host 文件与 Guest 资源不会产生编号冲突。

| 类型 | Host FD 表 | Unkernel FD 表 |
| --- | --- | --- |
| Host FD | 真实 Host FD | 特殊代理 FD / 对应资源记录 |
| Guest FD | 特殊占位 FD | 真实 Guest FD |

Host FD 与 Guest FD 内部编号可以不同，通过关联关系进行转换。FD 归属应与真实 FD 表、文件对象及共享关系关联，而不是只依赖 `(pid, fd)` 数字。

Host FD 通过 `CONTINUE_REPORT` 注册：Unkernel 指示 Host 创建资源，模块执行后报告真实 FD，Unkernel 建立对应特殊 FD。Guest FD 通过 `INSTALL_FD` 在 Host FD 表安装占位 FD，建立双向关联后返回应用可见 FD。

`dup`、`dup2`、`dup3`、`fcntl` 的复制操作、`close`、`close_range`、fork/clone、CLOEXEC 等必须同步关联及引用关系。FD 创建与登记应处理并发可见性，避免共享 FD 表的其他线程在登记完成前误路由，也要避免 FD 复用后的旧关联。

当前 Native 代理在 Guest 为 Host 运行库文件保留同号空位，另用 `native_runtime.flags` 记录归属和 CLOEXEC。第 15.6 节计划改用真实的 Guest 匿名占位文件。第 14 节的代理实测仍对应空位实现。

### 11.2 标准输入、输出和错误

启动时按实例配置分别关联应用的 FD 0、1、2 与 Guest 的 stdin、stdout、stderr。由 Guest Task 持有实际打开对象，Host 应用的 FD 表中安装对应占位 FD。已关闭的流保持关闭，显式重定向或合并的流按配置共享对象。Launcher 在 exec 前完成初始化，保留应跨 exec 继承的标准流，关闭会话 FD。

从阶段 1 开始，`read(0, ...)` 由 Guest 提供输入，`write(1, ...)` 和 `write(2, ...)` 交给各自的 Guest 输出对象。按当前绑定分流，不能把数字 0、1、2 永久写死为标准流。关闭、复制或复用后按新对象处理。阻塞输入只挂起对应的 Host 调用线程和 Guest Task，其他线程仍能输出、退出或解除等待。

### 11.3 动态链接库加载

阶段 2 需要在进入 `main()` 前加载 libc。Native 程序使用 Host Linux 的原生 ELF 加载器、动态链接器和 ABI 兼容的运行时文件。这个阶段只开放加载和运行所需的授权路径及其 FD，通用文件和目录代理在阶段 3 交付。

动态链接器涉及的主要系统调用：

| syscall | 用途 |
| --- | --- |
| `openat` / `open` | 打开动态库、配置和缓存 |
| `read` / `pread64` | 读取 ELF Header 和其他数据 |
| `fstat` / `newfstatat` / `statx` | 获取文件属性 |
| `access` / `faccessat` | 查找候选路径 |
| `readlink` / `readlinkat` | 路径解析 |
| `mmap` | 映射动态库 segment |
| `mprotect` / `munmap` | 设置权限和卸载映射 |
| `close` | 释放库文件 FD |

内存、TLS 等明确属于 Host 的 syscall 直接放行。文件路径操作由 Unkernel 判断是否应使用 Host 运行时路径；允许的 Host 路径访问返回 `CONTINUE_REPORT`（需登记 FD）或相应放行指令。

例如：

```text
openat("/lib/libc.so.6")
  → Unkernel 按路径策略判断为 Host 运行时文件
  → CONTINUE_REPORT
  → Host openat，返回真实 FD
  → 模块上报 FD，Unkernel 注册 Host FD
  → 后续 read / fstat / 文件 mmap 根据 FD 类型直接走 Host
  → close 时同步 FD 生命周期
```

同一机制适用于 libc、libstdc++、其他 `.so` 以及运行中的 `dlopen()`。不依赖调用指令来自哪个库，也不依赖程序是否已经进入 `main()`。

路径策略由 Unkernel 实例及其配置决定，覆盖允许的库目录、动态链接器配置、缓存等运行时文件。需要正确处理相对路径、dirfd、cwd、符号链接及 Host/Guest 路径解析差异，保证实际 Host 执行与 Unkernel 授权的路径语义一致。应用主动访问这些 Host 运行时路径也遵循相同分流规则。

`PT_INTERP` 由 Host Linux 在 exec 内部打开，需事先确保解释器路径在 Host 可访问。仅存在于 Guest 文件系统的 ELF 或共享库，需要有对应 Host 可访问的文件加载机制才能支持。

Guest 文件 mmap 及混合 Host/Guest FD 的 `poll`、`select`、`epoll` 需要专门适配其映射和事件语义。

## 12. 并发接收与 vCPU 调度

每个 Unkernel 实例使用一个会话 FD 和一块共享内存。请求接收和实际执行分离，接收者将请求提交给目标 Guest Task，Guest Scheduler 决定实际执行的 vCPU。

现有 [Native Runtime](native/runtime/vm.c) 中，CPU 0 通过 `uk_resume()` 和 Host 事件循环协作，其他 vCPU 使用独立的 Host 线程执行 `secondary_cpu_run()`。空闲 vCPU 可能在 `vm_handle_futex_wait()` 中等待。会话 FD 变为可读时，等待 futex 的线程不会自动醒来。

[Runtime](native/runtime/native_spawn.c) 用独立通知线程等待会话 FD。线程取得请求并发布到 Guest 可见的队列后，调用 `uk_raise_irq_mask()` 通知 CPU 0，由 Guest 中断处理路径唤醒目标 Task。通知线程只负责接收和通知，不等待单个 Guest syscall 完成。需要验证空闲和忙碌状态下的唤醒、并发入队与中断清除之间的竞态。

```text
会话 FD 可读
  → 通知线程 poll / read
  → 发布请求，调用 uk_raise_irq_mask()
  → Guest IRQ 唤醒目标 Task
  → Guest Scheduler 调度该 Task
  → do_syscall()
```

后续根据吞吐量和排队时间评估多接收者方案。可在 vCPU 的 Host 侧安全执行边界非阻塞地接收请求，模块保证每个请求只被一个接收者取得。仍有可运行 Task 的 vCPU 不能阻塞在会话 FD 的 `read` 上。Guest Task 仍遵循当前 arch/wasm 的调度及迁移约束，不因接收通道而额外绑定到某个 vCPU。

## 13. 背压、通知和共享内存生命周期

### 13.1 容量与死锁条件

[协议 v8](include/uk_native.h) 按 VM 设置 Native Task 上限，默认 `4096`，最大可配至 `UKN_MAX_TASKS`（`262144`）。Host 内核模块（`xarray` + 分批终止 + 动态信号数组 + 1024 桶哈希表）、Runtime（按需倍增 `records` 与事件队列、固定 65 项 `pollfds` 窗口）与 Guest 内核（`xarray` 扫描）均按活跃任务数动态分配，不随 `task_limit` 预分配固定数组。每个 Native 线程和保留 Host 等待关系的 EMU 子进程各占一个绑定。

Runtime 创建会话时读取两个十进制环境变量。`UK_NATIVE_TASK_LIMIT` 可设为 `1`–`262144`（默认 `4096`），`UK_NATIVE_QUEUE_LIMIT` 可设为 `1` 到任务上限，默认等于任务上限。非法值在创建会话前返回 `EINVAL`。`262144` 是配置边界，实际创建数量还受两侧内存、进程数和文件描述符等限制。验收配置见第 15.4 节。

如果只把槽的占用期缩短到一次 syscall，允许任务数超过槽数后就会引入新的死锁。设池有 B 个槽，B 个线程分别在空管道上阻塞读并各持一槽。第 B+1 个线程要写入第一个管道，却必须先等一个读者归还槽。把槽数调大只会推迟触发。为写入预留最后一个槽也无法保证进度，向满管道写入同样会阻塞，释放它又需要读者。按 syscall 名称预测是否会阻塞还会漏掉 FIFO 打开、文件缺页和用户内存访问。

**进度要求。** 在 Host 和 Guest 能继续调度、内存充足且应用确有可执行的解除阻塞操作时，无论已有多少个 syscall 在睡眠，后续请求都能到达对应 Guest Task 并传输数据。协议不依赖超时、取消已有调用、额外启动救援线程或猜测哪个请求能解除阻塞。应用自身的循环等待及真实资源耗尽分别处理。

### 13.2 分离任务、请求和传输容量

| 资源 | 分配与释放 | 容量依据 |
| --- | --- | --- |
| 任务绑定 | 启动或 clone 前预留，双方退出且引用清空后释放。等待程序只保留等待关系及必要引用 | 每 VM 独立的任务上限和实际 Host、Guest 资源 |
| 请求上下文 | 每个同步调用独立持有，跨多轮复制、阻塞、结果回报和取消，最终确认后释放 | 每个已接纳线程可发起一个顶层调用，另有独立的嵌套缺页记录 |
| 事件队列 | 只传小型描述符，接收者交给目标任务后立即释放队列容量 | 排队深度和控制事件预留，与执行中的请求数分开 |
| 共享传输窗口 | 仅在两侧已准备好的一次内存复制期间使用 | 首版按 VM 配置的 vCPU 数分配，每个 vCPU 一个，跨任务复用 |

任务表按需增长，设置独立的可配置上限。创建时先预留轻量绑定、事件节点及必要的回滚资源，再创建另一侧任务。达到任务上限时在创建前返回 `EAGAIN`，分配失败按相应路径返回 `ENOMEM`。部分创建失败撤销预留。已接纳的线程在任务表满时仍可执行普通调用、退出和回收。不得让等待创建名额的父进程占住子进程退出所需的锁。

启动或创建尚无 Host 任务 ID 时，使用会话内唯一的预留令牌关联双方。绑定后按稳定任务 ID 路由，保留第 5 节的独立 PID 域。每次调用有独立的调用编号，各轮交换继续使用唯一请求 ID，嵌套缺页另带父调用编号。窗口号和共享偏移只用于搬运，不能再用 `offset / UKN_SLOT_SIZE` 推导任务身份。表项复用须有代次或不复用的 ID。迟到的响应、取消、启动失败及退出事件不得作用于新绑定。

### 13.3 只在传输期间使用共享窗口

会话 FD 的共享映射位于 Native Arena 顶部的保留 GPA，每个 vCPU 使用 4 KiB 控制页和 64 KiB 数据区。双核共 136 KiB，与线程数无关。选择按 vCPU 划分，是因为同一 vCPU 同时只有一个 Guest 执行流进入同步传输。禁止中断处理程序重入传输。排队、调度、应用内存访问及所有可能睡眠的工作都在窗口外完成。

1. Host 模块先发布请求头。六个原始参数、方向、容量和跨轮状态保存在请求上下文。无需搬运数据的调用及控制事件只传描述符。
2. 传输前，Host 原调用线程完成必要的用户内存访问或备好接收页，Guest 任务按需分配本次调用的 68 KiB 传输帧（`n->frame`）。两侧先取得引用。涉及 Host 用户地址的复制、缺页和内存分配均在传输切片外执行。
3. Guest 通过 ABI v9 `UKN_EXCHANGE`（60–64 KiB 溢出切片回落 `UKN_TRANSFER`）在 Host 私有页与 Guest `n->frame` 之间直接复制切片，不再维护每 vCPU 共享窗口。该路径只做有界校验和内存复制，不等待另一 Task、不访问应用指针、不执行文件或网络 I/O。
4. 普通文件、管道和套接字的读写直接以 `n->frame->data` 作为内核输入/输出缓冲区，无需复制到额外的任务私有内核临时缓冲区。`write`、`writev`、`sendto` 及定位写的输入交给 Guest 后，Host 立即回收私有页或唤醒原线程释放；Guest 在整个调用期间（含阻塞等待）直接持有当前 `n->frame`，回复结束后归还或释放。

每轮传输显式标记准备完成、复制中和复制结束。进入复制前固定两侧页和请求引用，取消或退出只标记正在复制的请求，最后一个访问者负责释放。重复提交同一轮不得重复消费或写回。同步 ioctl 只传窗口编号，控制字段位于预先映射的控制页，避免在持有窗口时再次读取可缺页的用户参数。Runtime 的主、从 vCPU 均须在内部完成该 yield，不能把请求交回外部事件循环等待下一次 `uk_resume()`。

按方向校验会话、任务、调用、轮次、窗口归属、偏移、长度及加法溢出。固定控制字段先取快照，按实际有效字节发布结果，使用 acquire/release 保证可见性。窗口切换所有者时不得暴露旧内容。超过窗口的数据按传输分段处理，保持原 syscall 的原子性、短读写、数据报、向量、超时和信号重启语义。传输分段不能擅自增加应用可见的 syscall 次数。

**内存代价。** 消除任务私有内核临时缓冲区后，空闲线程不再占用 68 KiB 缓冲区，仅活跃或阻塞中的调用按需持有 1 个 68 KiB 传输帧（计入 `private_bytes`）。私有页按需分配，按 VM 统计活跃字节和峰值。Host 每个会话最多缓存 8 个空闲的 68 KiB 请求缓冲区，Guest 每个 vCPU 最多缓存 1 个。两端用 `cached_bytes` 单独统计。缓存耗尽时直接申请新缓冲区，后来者无需等待睡眠者归还。不可逆操作前备齐完成及回滚所需空间，分配失败及时返回，禁止持锁等其他调用释放内存。读取消耗管道数据、接收 FD 后不能因等待传输空间而丢失结果或重复执行。

### 13.4 队列、缺页和退出的进度保证

模块继续用 wait queue、completion 和会话 FD 的 `poll` 通知。普通请求只在提交队列满时进入可中断的 `WAIT_SPACE`，此时不占窗口，也不持有 FD 表、绑定表或发送结果所需的锁。第 12 节的接收路径先把描述符交给已预留的任务记录，随即释放队列位置，再唤醒任务。`WAIT_RESULT` 可以长期等待，不能占提交名额、工作线程或窗口。Runtime 与 Guest 两级队列都遵守此规则。

- **控制事件。** 创建、激活、取消、退出、停止、映射释放及已接纳调用的后续报告有独立的可投递路径。给每个绑定或请求预留所需事件节点，映射释放复用映射对象。tracepoint 中不分配、不睡眠。Runtime 不得因普通队列满而停止读取全部事件。按因果顺序处理同一任务的事件，提前到达的取消要能标记对应待处理请求。公平轮转普通与控制事件，避免饥饿。
- **嵌套缺页。** Host 执行 `copy_from_user` 或 `copy_to_user` 时可能触发 [Guest 文件缺页](native/module/guest_mmap.h)。外层先释放窗口。缺页用独立记录和私有页，Guest 在等待外层回报期间可处理 `UKN_FAULT`。先将文件页读到私有页，I/O 完成后再传输，不能让 `kernel_read` 直接写入共享窗口。缺页结束后恢复外层参数、进度及已复制前缀。
- **跨任务依赖。** `vfork` 父线程等待子进程时不占窗口，子任务可独立绑定、exec 或退出。Host 等待程序在 `UKN_EMU_WAIT` 期间不占用传输资源。审核 `INSTALL_FD`、成对 FD、共享文件表和多轮 exec 的锁顺序，禁止持有对端完成本轮所需的锁再等待对端。
- **取消和关闭。** 入队前中断可直接撤销。入队后按调用及轮次区分取消与完成，已发生的部分成功按 Linux 语义交付一次。停止时拒绝新请求，唤醒所有等待者，停止发布新传输，待在途复制结束后再解除映射。不可中断的 Guest 操作保留必要的私有数据和引用直至实际结束。

正常关闭时，Runtime 先通过会话 FD 请求停止接收新请求，再解除映射并关闭 FD。模块唤醒等待线程、返回明确错误并清理任务关联和在途请求。共享映射和复制的 FD 都可能延长文件引用的生命周期，因此还需检测 Runtime 异常退出，不能仅靠文件的 `release` 回调启动取消流程。共享内存需等所有映射解除且在途访问结束后才能释放。

### 13.5 实现与兼容性

- [共享头](include/uk_native.h)定义绑定索引 `slot`、代次 `generation`、任务 `task`、调用 `call_id` 和本轮 `id`。[Runtime ABI](include/uk_runtime_abi.h) 使用新的内核映像能力位。模块在 `UKN_CREATE` 校验版本、窗口尺寸和数量，Guest 在保留 GPA 前通过 `UK_YIELD_NATIVE_CONFIG` 核对配置。升级时须同时更新模块、Runtime 和 Guest 内核。
- [模块](native/module/guest_transport.h)用 XArray 保存绑定，释放后保留最后一次代次。每个绑定自带激活、请求、取消和退出事件节点。普通队列和控制队列交替消费，先到的取消可以把尚未消费的原请求移至控制队列，在原请求之后投递。映射释放事件复用映射对象。
- [Runtime](native/runtime/native_spawn.c) 按任务上限 T 分配启动索引和描述符队列。接收线程在队列达到 4T 项时等待 Guest 取走描述符，另给启动结果预留 T 项。普通请求每个绑定至多一项，无法单独耗尽接收容量。接收线程分批读取当前就绪的描述符，队列由空变为非空时发出 IRQ。Guest 工作队列连续取出描述符并投递给任务，直到队列为空。整个路径不等待被投递任务的 syscall 返回。
- [Runtime 主 vCPU](native/runtime/vm.c) 在收发 Native 请求后的空闲点短暂轮询 IRQ，单次最多 64 µs，限于同一次 `uk_resume` 首次轮询起的 500 µs 内。轮询时间计入空闲超时。短间隔往返可减少挂起和重新调度，代价是额外的 CPU 占用。
- [Guest 实现](https://github.com/vproxy-tools/unkernel-linux/blob/linux-7.3.4/arch/wasm/kernel/native_user.c)按需分配绑定记录。分组信号在锁外分配目标数组，锁内按进程去重并取得引用。`/proc/kw_native_stats` 中的 `slots` 统计绑定。`/proc/kw_native_transport` 分别统计排队、执行、睡眠、等待程序、每个 vCPU 窗口、传输次数、字节、私有缓冲区、用户映射和缺页。
- [模块计数器](native/module/unkernel.c)位于 `/sys/module/unkernel/parameters/`，跨会话统计。会话所有者可用 `UKN_MEMORY` 单独查询本 VM 的共享池大小、活跃请求申请字节数及峰值。Guest 按 VM 统计。计数不包括分配器的对齐、内核栈和页表。消除任务私有临时内核缓冲区后，`/proc/kw_native_stats` 的 `buffers` 与 `/proc/kw_native_transport` 的 `buffer_bytes` 恒为 0，活跃调用持有的 68 KiB 传输帧统一计入 `private_bytes`（不含独立的 exec 参数块）。

## 14. 验证结果与边界

### 14.1 Host 原型实测（2026-12-22）

两台 Host 均成功编译、加载和卸载自定义模块，完成了指定子进程的 syscall 重定向、用户态响应和结果写回。测试服务直接生成响应，尚未接入 Guest Task、Guest 页表或 `do_syscall()`。

| 项目 | Ubuntu-WSL2 | Mac 上的 OrbStack Docker |
| --- | --- | --- |
| Host 内核 | `6.6.114.1-microsoft-standard-WSL2`，x86-64 | `7.2.12-orbstack-00394-gbecdd6130068`，AArch64 |
| 模块构建 | 匹配版本的 WSL2 源码、运行内核配置及符号版本校验 | 运行内核的 `/sys/kernel/kheaders.tar.xz` 和 ARM64 模块链接布局 |
| 加载权限 | 通过 `sudo` 加载 | 临时容器加 `CAP_SYS_MODULE` 加载 |
| 原型控制入口 | 字符设备 | `/proc/ukverify` |
| 会话接口 | `ioctl` 返回匿名文件 FD，关闭控制 FD 后通信正常 | 同左 |
| IPMODIFY 原型的寄存器选项 | `FTRACE_OPS_FL_SAVE_REGS` | `FTRACE_OPS_FL_SAVE_ARGS` |
| syscall 表与 ftrace 名称匹配 | 349 个有效表项中 330 个直接匹配，19 个需处理同址别名 | 325 个有效表项均直接匹配 |

上述权限用于加载模块。正式部署应单独控制 Runtime 的会话创建权限。测试结束后两台 Host 的模块和控制节点均已移除，内核仍保留树外模块加载标记（`tainted=4096`）。

**控制入口的选择。** OrbStack 中模块能注册字符设备。把节点放入 Docker daemon 可见的临时卷后，`--device` 能把主次设备号正确的节点映射进容器，但 `open()` 返回 `EPERM`。分别测试 `rw`、`rwm` 和 `--privileged` 加 `--device`，结果相同。用同样方式映射的 `/dev/null` 可正常打开。限制来源尚未定位。统一采用第 3 节的 procfs 控制入口后，平台无需依赖自定义字符设备的访问权限。

**入口覆盖。** WSL2 的 `__x64_sys_getpid` 与 `__do_sys_getpid` 同址，ftrace 可过滤列表使用后者，已验证能命中。其他例子包括 `fork`、`vfork` 和 `gettid`。表中统计的是运行内核的原生 syscall 表与可过滤名称的比对结果，实际 IPMODIFY 重定向测试只覆盖 `getcwd`。此外，WSL2 的 `sched_process_exit` 事件只传任务指针，所测 OrbStack 内核还传入 `group_dead`，回调签名需匹配目标内核。

| 验证项 | 两台 Host 的实测结果 |
| --- | --- |
| 生命周期 | `fork` 和 `vfork` 的 `sched_process_fork` 回调均观察到子任务处于 `TASK_NEW`。收到 `sched_process_exec` 后观察到动态链接器的 `openat`，退出时收到 `sched_process_exit` |
| 选择性重定向 | 指定子进程的测试调用返回 `/guest`，父进程用相同参数调用仍返回 Host 目录。子进程未被选中的调用也直接放行 |
| RPC 与共享内存 | 代理路径可睡眠。服务通过会话 FD 执行 `poll/read/write`，将共享页映射到 [Native Arena](native/memory/arena.c) 内的测试偏移 `0x20000`，写入结果并唤醒调用线程。正式布局需单独预留 GPA |
| 占位 FD | 在调用线程中安装匿名文件 FD，验证 `FD_CLOEXEC`、`dup` 后的标志和关闭原 FD 后副本仍有效 |
| 异常路径 | 无效输出指针使 Host `copy_to_user()` 写回失败，调用返回 `EFAULT`。用 `SIGUSR1` 中断可中断等待，调用返回 `EINTR` |

### 14.2 单线程往返耗时（2026-12-22）

最终一轮每台 Host 连续执行 5 组，每组 10,000 次同步 `getcwd` 代理请求，逐次核对请求 ID 和返回内容。直接放行基线使用同一子进程中未被重定向的 `getcwd`。下表单位为 μs/次，范围取五组各自的平均值。

| Host | 直接放行 | 代理平均 | 各组平均范围 |
| --- | ---: | ---: | ---: |
| WSL2 x86-64 | 0.25 | 33.19 | 31.50–35.77 |
| OrbStack AArch64 | 0.22 | 4.77 | 1.59–17.45 |

代理耗时包含 Host 侧通知、调度、等待和 7 字节结果写回。OrbStack 各组差异明显。两台机器的结果都不能用来推算完整 Guest syscall 的延迟。首版应保留高频 Host 操作的直接放行路径，接入 Guest 后再测端到端延迟和并发吞吐量。

### 14.3 Native ELF 验收与回归范围

2026-12-22 在 Ubuntu-WSL2 x64 和 OrbStack AArch64 上，单核和双核 Guest 均通过了[静态 ELF 测试](native/tests/native-proxy/check.sh)和[挂载执行测试](native/tests/native-proxy/mount.py)。[Runtime](native/runtime/native_spawn.c) 通过 `/proc/unkernel` 创建会话。显式启动接口每个 VM 只启动一个程序，挂载执行支持反复启动。每个线程使用一个绑定。默认上限和共享窗口大小见第 13 节。

已验证匿名内存放行、标准流往返、关闭 stdin、阻塞读期间的信号终止、Runtime 停止及异常退出。挂载测试覆盖各权限组合、同源多次导出、链接出入、脚本解释器、目录和文件 FD、文件替换、启动失败回滚、参数和环境、重定向及并发执行。挂载启动器清空附加组，放弃 root 权限，真实 UID 或 GID 为 0 时分别改用 65534，并启用 `no_new_privs`。

[线程测试](native/tests/native-proxy/threads.py)在每种配置下核对了 69 次成功创建、69 次结果确认和 24 次非法参数拒绝，覆盖独立 TLS、TID 写回、futex、并发读写、共享 FD、主线程先退出、组退出和信号终止。[创建失败测试](native/tests/native-proxy/limits.py)另用 `RLIMIT_NPROC` 强制 Host 在 Guest 预留线程后失败 24 次。两侧的任务、参数槽、缓冲区、标准流占位对象和在途请求计数均回到零。OrbStack 的容器默认拒绝 `clone3`，线程验收使用单独的临时容器允许该调用。

同日，两种架构的单核、双核 Guest 均通过[静态 libc](native/tests/native-proxy/libc.py)和[动态链接](native/tests/native-proxy/dynamic.py)测试。glibc 和 musl 的构造、标准流、TLS、线程同步、分离、析构和组退出结果均与原生 Linux 一致。阻塞读在定向信号到达时按 `SA_RESTART` 设置返回 `EINTR` 或重新读取。[标准流 ABI 测试](native/tests/native-proxy/streams.c)另行核对了向量读写的字节范围、`stat` 输出布局、文件标志和非终端查询。

挂载启动时，[解释器和库路径规则](include/uk_native.h)限定为当前架构的系统解释器、`/etc/ld.so.cache` 和标准系统库目录中的 `lib*.so` 及数字版本文件。Host 固定可执行文件并在禁止写入的情况下再检查解释器。运行时文件只读打开，解析链接后再次检查路径及文件权限。动态测试覆盖 `dlopen`、缺库、未授权解释器、越界路径、并发打开和跨线程映射与关闭。

同日，两端 UP/SMP 均通过[文件和 FD 测试](native/tests/native-proxy/files.py)及[路径测试](native/tests/native-proxy/paths.py)。Host 先预留应用 FD 号，Guest 在同一号码上安装真实文件，确认后 Host 才发布占位对象。普通路径交给 Guest VFS，在同一 VM 中验证本地文件、`kwfilefs`、9P、只读导出、跨挂载改名和双向拷贝。导出内创建硬链接、修改时间及查询 `statfs` 按现有约定返回 `EOPNOTSUPP`。挂载执行测试另将 3 到 63 号 FD 指向同一文件，核对 CLOEXEC 空洞和共享偏移。

[文件操作测试](native/tests/native-proxy/file-ops.py)覆盖 `openat2` 的解析约束、定位向量读写、追加、`copy_file_range` 的偏移写回和错误码，以及混合运行库和 Guest FD 的 `close_range` 与 `CLOSE_RANGE_CLOEXEC`。范围内存在尚未发布的 FD 时返回 `EBUSY`。另测了 Guest FD 耗尽时创建、截断和库登记的回滚。Native 进程持有文件时，Guest 普通卸载返回 `EBUSY`，延迟卸载后原 FD 仍可读，新查找已看不到该导出。

下表按[文件接口](include/uk_syscall.h)归类。调用实际命中的后端由 Guest 选择。普通用例经过完成环。提交队列满、完成环满、排队取消、完成后取消和停机均有专项用例。

| 应用入口 | Guest 路径 | 文件槽 | 用例 |
| --- | --- | --- | --- |
| `open`、`creat`、`openat`、`openat2`、`close`、`close_range` | 文件表与 `kwfile_openat` | open、create、close | [files.c](native/tests/native-proxy/files.c)、[file-ops.c](native/tests/native-proxy/file-ops.c) |
| 读写、向量读写、定位读写、截断与同步 | Guest 打开文件对象和偏移 | read、write、truncate、fsync | [files.c](native/tests/native-proxy/files.c)、[file-ops.c](native/tests/native-proxy/file-ops.c) |
| `getdents64`、`lseek` | 目录迭代和游标 | readdir | [files.c](native/tests/native-proxy/files.c) |
| `stat` 系列、`readlink[at]`、访问与权限检查、修改属主 | 路径查找或已开对象 | stat、readlink、access、chmod、chown | [paths.c](native/tests/native-proxy/paths.c) |
| 建目录、删除、改名、切换及读取工作目录、创建符号链接 | 父目录、dirfd 与 Guest cwd | mkdir、unlink、rename、chdir、getcwd、symlink | [paths.c](native/tests/native-proxy/paths.c) |
| 异步文件请求及取消 | `kwfilefs` 完成环、等待与释放 | ring、cancel | [file-hold.c](native/tests/native-proxy/file-hold.c)、[uk_file_test.c](native/tests/uk_file_test.c) |

**文件端到端测量（2026-12-22）**　[单线程测试](native/tests/native-proxy/file-bench.py)每组执行 1,000 次 `getcwd`，再以 64 KiB 为单位定位写入和读取各 8 MiB。下表取 5 组各项中位数。文件位于临时目录，预热后计时，未计入同步落盘。Guest 工作目录为 `/tmp/q`，文件位于 `kwfilefs`。直接运行使用 Host 临时目录。测试结束后逐字节核对完整文件。

| Host | 配置 | getcwd（μs/次） | pwrite（MiB/s） | pread（MiB/s） |
| --- | --- | ---: | ---: | ---: |
| WSL2 x64 | 直接运行 | 0.15 | 15181.4 | 19697.4 |
| WSL2 x64 | UP | 89.57 | 225.8 | 252.0 |
| WSL2 x64 | SMP 双核 | 167.13 | 131.3 | 122.8 |
| OrbStack AArch64 | 直接运行 | 0.18 | 17328.8 | 21975.9 |
| OrbStack AArch64 | UP | 73.06 | 224.6 | 284.5 |
| OrbStack AArch64 | SMP 双核 | 181.72 | 114.6 | 171.6 |

**Guest 文件映射**　[文件映射测试](native/tests/native-proxy/maps.py)覆盖 Guest 本地文件的按需缺页与 `kwfilefs` 的宿主文件映射。挂载允许执行且有有效 Host 句柄时，Native 任务可使用 `MAP_PRIVATE` 和非执行 `MAP_SHARED`。EMU 私有映射在重新映射时刷新干净页，保留已写入的私有页。同一挂载内，Native 与 EMU 按设备号及 inode 共享文件锁。关闭 FD、删除原名、复用同号 FD 后，未访问的页仍能从原文件读出。另验证偏移、末页补零、写时复制、跨线程访问、映射拆分、移动、权限变更及越过 EOF 的整页触发 `SIGBUS`。

[映射生命周期测试](native/tests/native-proxy/map-lifetime.py)在两个 VM 中各建 129 个同路径、不同内容的映射。强制终止其中一个 Runtime 后，另一个仍能读出自己的数据，单次 `munmap` 后在进程退出前确认 Guest 映射数归零。只读 `noexec` 挂载拒绝可执行映射及事后加执行权限。已载入的私有页不会随 Guest 写入或截断自动失效，`MADV_DONTNEED` 丢弃后再访问会重新取页。缺少宿主文件支持的 Guest 普通文件使用 `MAP_SHARED` 返回 `ENODEV`。BPF Ring Buffer 的共享页和权限由[专用映射路径](EBPF_PLAN.md#p4a原生-ring-buffer-验收)处理。

**TCP 与 UDP（2026-12-22）**　Ubuntu-WSL2 x64 和 OrbStack AArch64 的 UP/SMP 均通过[网络命名空间测试](native/tests/native-proxy/sockets.py)。Guest 侧以 UID/GID 65534、无有效 capability 的身份运行，关闭直连时无法接触 Host 回环监听端口。启用后，切换命名空间仅影响调用线程以后创建的套接字，已有套接字保留原网络，新线程和子进程继承创建者的网络。IPv4 和 IPv6 分别验证了父进程先关闭套接字、子进程切回初始网络后，仍能用继承的 TCP 和 UDP 套接字访问 Host 回环。下表列出[套接字接口](include/uk_syscall.h)的调用路径，直连使用 `kwsock`，Guest 本地 TCP/UDP 不经过 Host 接口。

| 应用入口 | Guest 路径 | 套接字槽 | 用例 |
| --- | --- | --- | --- |
| `socket`、`accept[4]`、`close` | 预留双侧 FD，确认地址写回后发布 | create、accept、close | [sockets.c](native/tests/native-proxy/sockets.c)、[socket-signals.c](native/tests/native-proxy/socket-signals.c) |
| `bind`、`listen`、`connect`、本地与对端地址、半关闭 | IPv4/IPv6 回环客户端与服务端 | bind、listen、connect、getname、shutdown | [sockets.c](native/tests/native-proxy/sockets.c) |
| 读写、`sendto`、`recvfrom`、`FIONREAD`、`sendfile`、`splice` | 字节流、数据报、窥读和截断、管道与 TCP | send、recv、readable_bytes | [sockets.c](native/tests/native-proxy/sockets.c)、[splice.c](native/tests/native-proxy/splice.c) |
| `getsockopt`、`setsockopt` | 复用 Guest 选项策略和 Host provider | getopt、setopt | [socket-options.py](native/tests/native-proxy/socket-options.py) |
| 阻塞接收和接受连接 | 订阅就绪事件，消费完成环并唤醒等待者 | arm、ring | [socket-signals.py](native/tests/native-proxy/socket-signals.py) |

两种架构的 EMU 与 Native 入口运行同一组 Linux 选项探针并对比输出。单个选项缓冲区上限为 67584 字节。每个 UP/SMP 配置另核对 8 次信号取消，覆盖 `EINTR`、`SA_RESTART`、接收超时、`SIGPIPE`、`MSG_NOSIGNAL` 及错误地址导致的 accept 回滚。[原有网络回归](native/tests/uk_socket_test.c)在两端各验证了 65 个上下文的 325 个套接字。[联合回归](native/tests/native-proxy/verify.sh)结束时，两端的绑定、会话、在途请求、标准流占位对象和活动文件映射均为零。

**单线程 I/O 测量（2026-12-22）**　[Native 测试](native/tests/native-proxy/io-bench.py)复用[原有负载](guest/src/test/kwfile_perf.h)。每项单独启动 VM，预热 256 次。直连回环 UDP 1 KiB、TCP 4 KiB 各 4096 次，一次发出并收齐算一个样本，按单向字节计吞吐。`kwfilefs` 在 16 MiB 缓存文件内循环定位读或写，每项 1024 次，每次 64 KiB，无 `fsync`。应用用单调时钟计时，计时后核对全部内容。下表每格为吞吐量 MiB/s、延迟 p50 和 p95（微秒）。每项仅测一轮，包含虚拟化与调度开销。

| Host | Guest | UDP | TCP | pread | pwrite |
| --- | --- | --- | --- | --- | --- |
| WSL2 x64 | UP | 2.49 / 338 / 686 | 9.86 / 354 / 657 | 267.72 / 209 / 390 | 231.12 / 255 / 472 |
| WSL2 x64 | SMP 双核 | 1.63 / 535 / 980 | 5.32 / 675 / 1273 | 120.62 / 468 / 819 | 113.65 / 497 / 842 |
| OrbStack AArch64 | UP | 2.63 / 260 / 337 | 9.74 / 264 / 512 | 173.58 / 211 / 909 | 203.12 / 196 / 237 |
| OrbStack AArch64 | SMP 双核 | 1.43 / 407 / 2791 | 6.08 / 402 / 2491 | 31.70 / 1046 / 6062 | 88.61 / 331 / 3460 |

**等待与并发（2026-12-22）**　两端 UP/SMP 均通过[多路复用测试](native/tests/native-proxy/waits.py)。`poll` 和 `select` 系列同时等待只读 Host 运行库文件、Guest 普通文件和套接字。Guest 按运行库 FD 的登记信息合并就绪位，`epoll` 对普通文件返回 `EPERM`。测试覆盖 `ppoll`、`pselect6`、`epoll_pwait`、`epoll_pwait2` 和 x64 的 `poll`、`select`、`epoll_create`、`epoll_wait` 入口，核对 LT、ET、ONESHOT、多事件、超时写回、临时信号掩码恢复及设置 `SA_RESTART` 后等待仍返回 `EINTR`。Host 在 x64 的 12 字节和 AArch64 的 16 字节事件布局之间转换，保留完整 64 位用户数据。

单次 `poll` 最多 8192 项，同时受两侧 `RLIMIT_NOFILE` 限制。`select` 支持最多 65536 位，`epoll` 单次最多返回 4096 个事件。测试在独立进程中将 Guest 上限设为 256，并验证 257 项失败。另将上限提高到 16384 验证传输边界。

[并发退出测试](native/tests/native-proxy/wait-lifetime.py)让两个 VM 各启动五个工作线程，分别阻塞在 TCP 读取、`ppoll`、`pselect6`、`epoll_wait` 与受发送窗口限制的 TCP 写入上。主线程等定时器到期后向各自导出写入 64 KiB。确认十个在途请求后强杀一个 Runtime，验证其连接释放，另一个仍有五个请求。分别唤醒四个读者，最后放开接收窗口并核对 2 MiB 数据。测试结束时两端均无残留绑定或在途请求。

**消息收发、接口与 DNS（2026-12-22）**　两端 UP/SMP 均通过[消息测试](native/tests/native-proxy/messages.py)。`sendmsg`、`recvmsg`、`sendmmsg`、`recvmmsg` 逐条获取向量和控制数据，Guest 在整批调用中持有同一个套接字。测试覆盖 TCP、UDP、零长度消息、窥读、截断、只读头部写回失败、批量部分成功、`MSG_WAITFORONE`、超时写回、信号中断和延迟错误。后续 `SO_ERROR` 或 `recvmmsg` 只消费一次延迟错误。单条消息的传输区为 64 KiB，控制区为 2048 字节。超长数据报拒绝发送。Guest 本地 UDP 支持包信息和 TTL，直连 `kwsock` 沿用原有控制消息限制。

[接口测试](native/tests/native-proxy/interfaces.c)在两个网络命名空间各创建同名虚拟网卡，核对 `NETLINK_ROUTE`、`getifaddrs` 和网卡 ioctl 都观察到 Guest 设备。测试还覆盖只有回环设备时 glibc 的 `AI_ADDRCONFIG`、同端口隔离和直连绑定 Guest 专有地址失败。

[DNS 测试](native/tests/native-proxy/interfaces.py)使用与 Host 架构匹配的 Alpine、Debian 原版客户端和 Host 系统运行库。x64 客户端取自 Alpine 3.21.3 与 Debian 12 镜像，AArch64 客户端取自 [DNS 测试镜像](native/tests/build-dns.sh)。将各自的 `alpine/getent`、`alpine/busybox`、`debian/getent` 置于 `native/build/native-proxy/clients/` 后运行联合回归。检查 Guest 初始未配置解析器后，写入本次测试的回环 DNS 地址。客户端在 Guest 中以无特权用户启动，继承直连网络，用 53 端口访问[本地对端](native/tests/dns_peer.h)。四种配置各观察到一次 Alpine UDP、一次 Debian UDP、一次 Debian 强制 TCP、一次 BusyBox 截断后的 TCP 重试，以及一次内容正确的 HTTP 下载。原有 EMU 接口和 DNS 测试在四种配置下也通过。

**Unix 套接字与描述符传递（2026-12-22）**　两端 UP/SMP 均通过[描述符测试](native/tests/native-proxy/rights.py)，覆盖普通路径和抽象地址、三种 Unix 套接字对、管道、批量传递、共享文件偏移和目录游标、`MSG_PEEK` 与 `MSG_CMSG_CLOEXEC`。接收方先预留两侧的 FD 号，确认控制消息写回后才发布。Guest 的 FD 上限降到 16，剩一个空位时只交付一个 FD，全部占满时只交付数据，两种情况都设置 `MSG_CTRUNC`。运行库 FD 不参与 Guest 文件传递。接收端尚未代理 `SCM_PIDFD`，遇到该请求会报告控制数据截断。

[跨模式传递测试](native/tests/native-proxy/rights-exec.py)由 EMU 父进程创建 Unix 套接字对，子进程执行挂载内的 Native ELF。父进程在一条消息中传出 252 个指向同一文件的引用和一个 UDP 套接字，子进程回传该文件、另一个 UDP 套接字和管道读端。测试核对双方依次读出的字节、管道 EOF、预留号与运行库 FD 互不冲突，以及双方收到的 UDP 套接字在初始网络下仍可访问创建时选择的 Host 回环。

**运行库 FD 复制（2026-12-22）**　[混合 FD 测试](native/tests/native-proxy/runtime-dup.py)在四种配置下各核对了 27 次运行库 FD 登记与释放、12 次 Guest FD 安装与关闭。复制的运行库 FD 保留只读限制，文件偏移和 `O_NONBLOCK`、`O_APPEND` 状态共享，`FD_CLOEXEC` 逐个描述符设置。测试覆盖 `dup`、`dup2`、`dup3`、`F_DUPFD` 和 `F_DUPFD_CLOEXEC`、跨线程访问、两种 FD 相互替换、混合等待和映射保留。Guest 限额耗尽时，复制到空闲号失败，覆盖已打开的号码仍可成功。

**并发测量（2026-12-22）**　[并发测试](native/tests/native-proxy/parallel.py)在同一 VM 内依次使用 1、4、16 个线程。每组依次定位写入和读取同一个 16 MiB 文件，再用各线程独立的直连 UDP 套接字进行回环收发。各项共 1024 个样本，文件块 16 KiB，数据报 1 KiB。每个样本携带线程标识和绝对序号，读取和接收计时包括内容校验。按首个线程开始至最后一个线程结束计算总吞吐量。将任务上限设为 16 并全部占用时，新建第 17 个线程返回 `EAGAIN`，释放槽后创建成功。下表每格为 1 / 4 / 16 线程单轮吞吐量（MiB/s）。

| Host | Guest | pwrite | pread | UDP |
| --- | --- | --- | --- | --- |
| WSL2 x64 | UP | 49.1 / 216.4 / 498.8 | 61.9 / 201.9 / 553.1 | 2.86 / 11.82 / 27.63 |
| WSL2 x64 | SMP 双核 | 20.7 / 141.0 / 391.2 | 39.6 / 125.4 / 591.3 | 1.61 / 7.97 / 22.00 |
| OrbStack AArch64 | UP | 37.3 / 148.7 / 588.0 | 77.3 / 217.1 / 367.5 | 3.43 / 11.51 / 27.11 |
| OrbStack AArch64 | SMP 双核 | 23.0 / 94.8 / 417.5 | 37.2 / 97.5 / 577.8 | 1.41 / 5.16 / 24.09 |

**进程创建与等待（2026-12-22）**　两端 UP/SMP 均通过[进程测试](native/tests/native-proxy/process.py)。每种配置先让 15 个子进程阻塞在管道上，此时再创建子进程返回 `EAGAIN`，回收后可以再次创建。覆盖 glibc 的 `fork` 与 `vfork`、原始 `clone` 和 `clone3`、嵌套创建、文件偏移、独立和共享的文件表与工作目录、映射写时复制以及父进程已解除映射后的子进程缺页。x64 另测原始 `fork` 和 `vfork`。每组 x64 成功创建 29 个子进程，AArch64 为 27 个。

挂载启动的 Native 进程可创建以 `SIGCHLD` 为退出信号的子进程。Host 在唤醒前发布创建事件，Guest 先完成绑定再调度子任务。`vfork` 父进程由 Host 挂起，已测试子进程完成代理写入并退出。复制文件表遇到未完成的 FD 发布时返回 `EAGAIN`。带 `CLONE_CLEAR_SIGHAND` 的 `clone3` 返回 `ENOSYS`，允许 libc 使用兼容路径。

同一 Native 启动树内使用 Host PID，Host 处理 `wait4`、`waitid` 及进程信号，Guest 自动回收对应的子任务。子进程被其他 Guest 进程收养后恢复普通回收路径。树外父进程的 `getppid()` 结果为 0。Native 发起的 `kill` 只选择本树内的活跃进程。[并发测试](native/tests/native-proxy/process-races.py)核对独立启动树互不可见、等待中断和重启、状态写回失败后不可重复回收、并发替换同号 FD 时的 24 次成功快照，以及 24 次 Host 进程数限制触发的双侧回滚。

**Native → EMU（2026-12-22）**　两端 UP/SMP 的[跨模式测试](native/tests/native-proxy/exec-emu.py)每组验证 9 次返回 EMU。覆盖双向跨挂载链接、脚本和 Guest shell、按 FD 执行、连续三轮往返、信号屏蔽集与忽略设置、共享偏移、CLOEXEC、工作目录、参数及环境。旧 Host 绑定退出时，EMU 父进程调用 `waitpid(WNOHANG)` 返回 0。最终只回收一次，取得原 Guest PID 和新程序的退出码或终止信号。

返回 EMU 要求调用者是独占 FD 表的单线程组长。Guest 和 Host 在交接前分别核实子进程、FD 和信号状态。需要保留 Host 等待程序时，Host 必须允许执行已封印的 memfd。

跨模式测试分别在 Native 子进程阻塞时和 `waitid(WNOWAIT)` 确认其退出后尝试切换，两次均返回 `EOPNOTSUPP`。父进程的信号状态、文件偏移和 CLOEXEC 保持不变，`waitpid` 只回收一次，随后立即重试同一 exec 成功。Guest 清理文件表与 Host 回收子进程的顺序不固定，不能用表的引用计数推断父子关系。

**Native 父进程等待 EMU 子进程（2026-12-22）**　子进程切到 EMU 时，Host 在原 PID 上加载模块内置的只读 `shmem` [静态等待程序](native/module/guest_exec.h)，解除 `vfork` 父进程的等待。模块保留该槽，直到 Guest 线程组退出才把退出码或终止信号交给 Host。两端 UP/SMP 的[子进程测试](native/tests/native-proxy/child-emu.py)每组完成 18 次交接，覆盖 `fork`、`vfork`、`posix_spawn`、脚本、双向链接、80 KiB 参数、`waitid(WNOWAIT)`、`wait4`、信号终止及槽位复用。跨模式往返时，父进程仍按原 Host PID 等待，EMU 程序看到的 Guest PID 保持不变。按第 5 节约定，两侧各自保留独立 PID 域，不统一 PID/TID 数值。

[注册测试](native/tests/native-proxy/waiter-registration.c)检查会话所有者、文件封印、入口、指令和重复注册。[并发测试](native/tests/native-proxy/waiter-lifetime.py)同时运行两个 VM，各保留一个 Native 父进程和 15 个已切到 EMU 的子进程。强停其中一个 Runtime 后，另一个 VM 的 16 个绑定仍有效。父进程用 `SIGKILL` 终止一个子进程，按逆序回收其余子进程并核对各自的退出码。另在每个 VM 耗尽 Host 描述符，使交接返回 `EMFILE`，检查原 FD 及其 CLOEXEC 标志，释放一个号码后重试成功。

**跨模式信号（2026-12-22）**　Guest 进程对正 PID 调用 `kill` 时，Guest 先检查发送权限。目标在 Native 模式时，模块按会话和稳定任务编号定位 Host 线程组，再由 Host 检查权限。Native 父进程发给已转入 EMU 的子进程的信号按原等待关系送达。子进程重新转入 Native 后，父进程用原 PID 发送的 `SIGUSR1` 仍能到达新程序。

两端 UP/SMP 的[信号测试](native/tests/native-proxy/emu-signals.py)每组核对 7 次有效交付，覆盖拒绝不同 UID 的发送者、忽略与阻塞、管道读取中断与重启、线程组主线程先退出及信号终止。[交接测试](native/tests/native-proxy/signal-exec.py)分别由 EMU 和 Native 父进程在子进程切换前、切换中和切换后发送 `SIGKILL`，每组核对 96 次单次回收及终止状态，其中 32 次由工作线程发起切换，主线程阻塞在管道读取上。[会话测试](native/tests/native-proxy/signal-session.c)验证其他会话、非所有者和槽位复用后的旧任务编号均无法投递。

按第 10.3 节的独立 PID 域约定，模块转发信号时使用 `kill_pid_info`，保留权限检查和线程组交付。两端 UP/SMP 均在 Native 的 `SA_SIGINFO` 处理器中核对了 `si_code = SI_USER` 和 `si_pid = 0`，覆盖 EMU 父进程直接发送以及子进程经 EMU 再次进入 Native 后由原 Native 父进程发送。同一 Native 启动树内的 [`kill` 测试](native/tests/native-proxy/process-races.py)仍核对发送者的实际 Host PID。

**进程组信号（2026-12-22）**　每个从挂载启动的 Native 进程树由启动器调用 `setsid` 建立独立 Host 会话。树内支持 `getpgrp`、`getpgid`、`getsid`、`setpgid` 和 `setsid`。Native 发起 `kill(0, sig)` 或 `kill(-pgid, sig)` 时，模块在本树内按 Host 进程组选择成员，每个 TGID 只投递一次。对已进入 EMU 的子进程，按原等待关系转发。`kill(-1, sig)` 的范围限于本树内除调用者外的活跃进程。EMU 调用者按 Guest 进程组选择成员，锁内向 EMU 成员投递，固定 Native 成员的 TGID 引用后在锁外转发。Native 的 `setpgid` 在 Host 检查并执行后同步到 Guest，供 Guest 终端向前台进程组转发 Ctrl-C 等信号。

两端 UP/SMP 的[伪终端测试](native/tests/native-proxy/emu-groups.c)由 EMU 父进程配置 Guest 伪终端，子进程把从端作为标准输入和输出后进入 Native。新进程确认自己是 Host 会话和进程组的首进程，`isatty`、`tcgetattr` 和 `TIOCGWINSZ` 仍读到 Guest 设置的原始模式和 37 行、109 列，双向字节传输正确。代理支持 `TCGETS` 和 `TCGETS2` 两种查询。

两端 UP/SMP 的[进程组测试](native/tests/native-proxy/emu-groups.py)分别从 EMU 和 Native 向两个混合进程组发送信号，核对组间隔离、权限不足及部分成功、信号零探测、组长或主线程先退出、同组多个跨模式接收者，以及子进程经 EMU 再次进入 Native 后的匿名发送者。每组确认 7 次转发到 Native，覆盖 3 次进入 EMU 和 2 次 Native 映像替换。[启动树隔离测试](native/tests/native-proxy/process-races.py)核对其他启动树的 PID 和进程组号均不可用于查询和投递。`kill(-1, sig)` 在 Native 测试中只用信号零检查选择范围。

**EMU 持有的 pidfd（2026-12-22）**　EMU 进程可在子进程进入 Native 前打开 `pidfd`，通过 `pidfd_send_signal` 对进程或进程组投递信号。Guest 按描述符持有的 PID 对象检查权限和查找成员，避免旧描述符在数字或任务槽复用后选中新进程。Native 目标的线程定向和调用者提供的 `siginfo` 暂返回 `EOPNOTSUPP`。转回 EMU 后，Linux 可继续处理自定义 `siginfo`。

两端 UP/SMP 的 [pidfd 测试](native/tests/native-proxy/emu-pidfd.py)每组核对 4 次转发到 Native，覆盖信号零、拒绝不同 UID 的发送者、坏指针、无效标志、混合进程组、组长退出后继续向该组发送、`poll`、`waitid(P_PIDFD)` 和回收后的旧句柄。WSL2 的原生 Linux 对照通过 `kill(-pgid, sig)` 验证组信号结果，Guest 使用 `PIDFD_SIGNAL_PROCESS_GROUP`。

**Native → Native（2026-12-22）**　主线程或工作线程均可用 `execve` 和 `execveat` 替换映像。Guest 解析链接和脚本，从最终文件取得执行授权。Host 使用已经打开的文件和 Guest 确定的参数执行，保留原 Host PID 和任务槽。每份参数与环境快照按 64 KiB 分段传输。新程序须等到 Guest 完成映像替换和 CLOEXEC 清理后才能运行。

两端 UP/SMP 的[重执行测试](native/tests/native-proxy/reexec.py)每组验证 9 次成功和 12 次失败，覆盖其余 15 个槽均被占用时连续执行两次、相对链接、目录 FD、空路径、脚本、错误指针、解释器拒绝、`vfork` 和 `posix_spawn`。[并发测试](native/tests/native-proxy/exec-lifetime.py)每组启动 8 个进程，验证 24 次成功和 32 次失败。持有写句柄的程序返回 `ETXTBSY`，原映射仍能首次缺页，原 FD 及其标志保留。已打开的目标被改名替换后，按名称执行新文件返回 `EACCES`，按原 FD 执行仍运行原文件。

**共享文件表与 exec**　[共享表测试](native/tests/native-proxy/exec-shared.py)验证 Native 独立进程不能通过 `CLONE_FILES` 共享文件表。线程组内共享 FD 表，执行失败后原线程和 FD 仍可使用。有未完成的 FD 预留时，Native 替换返回 `EAGAIN`。[并发测试](native/tests/native-proxy/process-races.py)核对重执行时的 FD 继承、关闭和号码复用。

**多线程 exec**　Hybrid 和 Native-Only 共用 Native → Native 的执行路径。Host 用 `execveat(fd, "", argv, envp, AT_EMPTY_PATH)` 加载已固定的文件，由 Linux 结束其余线程。Guest 收齐同组退出通知后再完成自身的 `de_thread()` 和 CLOEXEC 清理。工作线程接替原组长的 PID，绑定跟随执行者。跨模式切换仍要求单线程组长和独占 FD 表。

[多线程测试](native/tests/native-proxy/exec-threads.py)覆盖组长、工作线程、组长退出后仍在运行的工作线程，以及 `pthread_join` 后的替换。每种情况分别由 Guest 和 Native 父进程等待。测试还检查 `ETXTBSY` 回滚、跨模式拒绝、连续交接和最终资源回收。

**独立文件表（2026-12-22）**　[拆表测试](native/tests/native-proxy/unshare.py)在四种配置下各核对 9 次任务创建与 53 次运行库 FD 登记和释放。`CLOSE_RANGE_UNSHARE` 支持与 `CLOSE_RANGE_CLOEXEC` 组合使用，范围内没有打开的文件时仍会拆表。拆表时检查整张表。只要存在未完成的 FD 预留，返回 `EBUSY` 并保留共享状态。另一线程在 `accept` 中预留了号码时，执行 Native 和 EMU 程序均返回 `EBUSY`，随后仍能建立连接并读写。测试还核对了原表与新表独立复用同一号码、共享文件偏移及拆表后再次 `fork` 的继承行为。

**管道与 TCP（2026-12-22）**　[传输测试](native/tests/native-proxy/splice.py)在两端 UP/SMP 分别通过 Guest 本地网络和直连网络验证了 `sendfile` 短写、`EAGAIN` 后恢复、EOF、双向 `splice`、偏移写回及错误地址。数据在 Guest 文件、管道和 TCP 套接字之间传输。Guest 本地普通文件和 `kwfilefs` 均支持双向管道传输，运行库 FD 返回 `EBADF`。

**文件等待、取消与强停（2026-12-22）**　[Native 探针](native/tests/native-proxy/file-hold.c)和原有 EMU 测试共用[文件阻塞用例](guest/src/test/kwfile_hold.h)。两端各通过 14 项 Native 检查。在 UP 和 SMP 下分别拦住工作线程及延迟结果交付。SMP 分别固定到 CPU 0、CPU 1，并读取 Guest 的 `/proc/thread-self/stat` 核对所在 CPU。在解除阻塞前，父进程必须完成 Guest 定时等待及直连 UDP 回环，同时确认子进程仍未退出。Host 看门狗超时会使测试失败。

限为两个工作线程和八个请求槽时，九个子进程并发调用 `getcwd`，观察到队列满后解除阻塞，所有子进程取得正确路径。另将第三个请求排队后向子进程发信号，核对一次取消、`EINTR` 和未改写的输出缓冲区。强停用例在文件操作仍被拦住时销毁 VM，并在同一进程内创建新 VM。解除阻塞后检查上下文归零且无迟到唤醒。两端还分别通过了 76 项原有 EMU 文件检查。

完成环测试延迟文件 IRQ，由同一 VM 的 63 个 EMU 进程完成 `getcwd`，再让两个 Native 进程分别读取 4 字节。第一个结果占用环中最后一项，第二个在环外排队。向两者发送信号后，Host 记录两次 `EALREADY`。恢复 IRQ 后，两个读取均返回正确数据，各自偏移只前进 4 字节，覆盖开启及关闭 `SA_RESTART` 的情况。

**联合回归（2026-12-22）**　[验收脚本](native/tests/native-proxy/verify.sh)在 Ubuntu-WSL2 x64 和 OrbStack AArch64 上各输出 167 条 PASS。结束时会话、绑定、在途请求、队列、窗口、私有缓冲、标准流和活动映射计数均为零，运行库打开和关闭次数相等。两端均在启动 Native 前以 `EOPNOTSUPP` 拒绝旧布局内核。卸载模块后，两端 UP/SMP 使用 `r` 仍可启动 EMU，使用 `rx` 在 VM 启动时返回 `ENOENT`。

**待观察。** OrbStack 单核有一次在等待 8 个并发启动的程序退出时超时，原因未确定。原挂载用例连续复测三轮及整套回归均通过。另在两端 UP/SMP 每种配置下连续执行 40 批，每批并发启动 8 个程序并逐个核对输出。共 1,280 次启动，结束时 Guest 任务、槽位、缓冲区、请求和运行库 FD 计数均为零。

**额外对照（2026-12-22）。** [Go NAT 外网测试](hosts/go/g2b_test.go)分别查询 `www.bing.com` 的 A 记录和运行 `apk update`。OrbStack 两项均通过。WSL2 的两个默认 DNS 上游均超时，单独在测试进程的挂载命名空间内改用 WSL 网关后，Guest 解析成功，Alpine 软件源连接仍被拒绝。WSL2 的 WebTransport 桥接测试在 HTTP 小响应处失败。默认配置下的软件源解析超时和桥接失败在未改动的基线上也能复现。两端 Native 和 EMU 的本地 DNS、TCP 和 UDP 回归均通过。

跨模式进程管理及下列专项纳入后续回归。

| 项目 | 验证重点 |
| --- | --- |
| Host 模块与会话 | 多实例权限与隔离、并发关闭和 Runtime 崩溃清理 |
| Host syscall hook | 必需入口的实际注册与覆盖率、重定向后执行原调用的防重入、`CONTINUE_REPORT` 的结果回报及失败处理 |
| Guest syscall 入口 | 多线程 Native Task 创建、用户态 entry/exit、中断和信号状态 |
| 共享内存 | 共享地址空间内并发 buffer 的分配、隔离和回收 |
| ABI | AArch64 原生透传、Unkernel 内的 x64 双向转换、嵌套结构体及异常指针处理 |
| 双侧 Task | fork/clone/vfork/exec 的同步、失败回滚、TID 变化及退出清理 |
| PID 与信号 | 独立 PID 域隔离、跨模式 wait/kill、信号交付（跨模式 `si_pid = 0`）与 syscall restart |
| FD | 关联的原子性、共享 FD 表、复制及关闭、混合 FD 多路复用、Guest 文件 mmap |
| 动态链接 | Host 解释器及库路径、路径解析一致性、dlopen 和构造函数中的正常业务调用 |
| SMP | 多 vCPU 并发消费、空闲唤醒、现有 Guest Task 迁移约束 |
| 背压与性能 | 队列满、阻塞调用依赖、取消退出、实例崩溃、单线程延迟及多线程吞吐 |

本设计以原生执行和资源代理为目标。进程绑定、路径分流和 syscall hook 本身不构成完整的安全隔离边界；注册权限、Host 资源访问权限、特权 exec 等需要明确的限制策略。

结构体布局、事件编号及 ioctl 命令以[共享头](include/uk_native.h)为准。

### 14.4 任务容量、阻塞与传输开销（2026-12-22）

Ubuntu-WSL2 x64 和 OrbStack AArch64 的 UP、双核 SMP 分别运行[压力测试](native/tests/native-proxy/pressure.py)。任务上限为 128 和 16，普通队列均为 2 项。每阶段由 VM 内的主线程读取 Guest 计数，Host 测试进程只采样。触发解阻前已确认对应调用全部睡眠，普通队列、控制队列、等待入队数和窗口占用均为零。

| 场景 | 128 任务配置下的实测结果 |
| --- | --- |
| 容量 | 127 个线程在 Host futex 上等待，连同主线程共 128 个绑定。在途请求和请求私有页均为零。再建线程得到 `EAGAIN`，已有线程完成管道通信，回收后可补足到 128。另测 125 和 2 个子进程分别接收两种组信号 |
| 管道 | 32 个读者阻塞时，Host 请求私有页合计 2,176 KiB。32 个写者阻塞时为零。各 16 个时为 1,088 KiB。主线程逐一解阻，检查内容及无剩余字节 |
| 混合阻塞 | 32 个调用仍在等待时，子进程携带 80 KiB 参数执行新映像，父子通过两条批量消息交接同一个文件的 FD。核对参数全文、向量读写、CLOEXEC 和共享偏移，再复制管道 FD 解阻 |
| 网络 | Guest 本地和直连网络分别阻塞 10 个调用，覆盖 accept、recv、发送背压、poll、epoll。额外的有限等待按原预算超时，主线程连接、收发后全部完成 |
| 等待程序 | 两个 VM 各保留 127 个已切入 EMU 的子进程。强停一个 Runtime 后，另一 VM 仍保留 128 个绑定并按预期回收。另测同一子进程连续 132 次交接 |

[队列测试](native/tests/native-proxy/queue-session.c)暂停普通消费，确认两项已排队、一项等待入队。原读者的取消和退出均在恢复消费前到达。另测此时强停、绑定预留失败后同令牌重试、请求分配失败和迟到回复。[会话测试](native/tests/native-proxy/signal-session.c)覆盖其他会话、旧代次、重复传输、越界和退出与复制竞争。[文件测试](native/tests/native-proxy/file-hold.c)拦住嵌套缺页的首次文件读取，窗口占用归零后仍完成另一条管道和 UDP 往返，释放后校验跨页 writev、readv 的全部数据及前后缀，共触发四次缺页。

**内存和传输。** v5 固定预留 1,152 KiB 共享池。v6 的共享池为 UP 68 KiB、双核 136 KiB。128 个线程各自的 68 KiB Guest 参数映射共 8.5 MiB 虚拟地址空间。上述 128 任务压力测试中，Host 和 Guest 的请求私有缓冲各自峰值均为 2,244 KiB，包含 32 个读者和一个观察调用。两端统计的请求字节和传输次数逐次运行相符。表中最长时间包含 Host 调度延迟，数值是单次测试的观测值。

| Host | Guest | 同步传输次数 | 传输字节（含元数据） | Guest 窗口最长占用，CPU 0 / 1（µs） |
| --- | --- | ---: | ---: | ---: |
| WSL2 x64 | UP | 5,576 | 23,275,400 | 303.5 |
| WSL2 x64 | 双核 | 5,570 | 23,193,611 | 541.3 / 57.5 |
| OrbStack AArch64 | UP | 5,570 | 23,192,943 | 97.7 |
| OrbStack AArch64 | 双核 | 5,576 | 23,276,120 | 195.6 / 199.5 |

每次运行有 2,093 至 2,094 次调用在首轮完成输入复制或输出检查。与相同配置、未优化的 v6 相比，同步传输次数减少约 28%，含元数据的传输字节减少约 47%。空闲缓存不计入活跃请求峰值。测试结束时 Guest 空闲缓存为 UP 68 KiB、双核 136 KiB，Host 会话销毁后缓存计数归零。

**性能对照。** 在同一台 Host 上运行第 14.3 节的 [file-bench](native/tests/native-proxy/file-bench.py)、[io-bench](native/tests/native-proxy/io-bench.py) 和 [parallel](native/tests/native-proxy/parallel.py)。每格为 v5 留存基线（单轮）→ v6（三轮逐项取中位数）。每轮 getcwd、64 KiB 定位读写先取五组中位数。UDP 为 1 KiB 回环往返。并发测试为 16 线程、每项 1,024 个样本，文件块为 16 KiB。v6 设任务上限 16，普通队列取对应默认深度 16。

| Host | Guest | getcwd（µs） | UDP p50（µs） | 单线程定位写（MiB/s） | 单线程定位读（MiB/s） |
| --- | --- | ---: | ---: | ---: | ---: |
| WSL2 x64 | UP | 96.67 → 55.64 | 279.93 → 83.83 | 206.3 → 438.4 | 227.3 → 435.6 |
| WSL2 x64 | 双核 | 106.56 → 122.36 | 459.59 → 318.01 | 184.3 → 211.4 | 150.7 → 198.2 |
| OrbStack AArch64 | UP | 75.46 → 51.03 | 268.99 → 129.29 | 276.6 → 491.1 | 269.2 → 560.7 |
| OrbStack AArch64 | 双核 | 149.84 → 102.49 | 439.65 → 193.03 | 125.5 → 194.0 | 139.1 → 316.1 |

| Host | Guest | 并发定位写（MiB/s） | 并发定位读（MiB/s） | 并发 UDP（MiB/s） |
| --- | --- | ---: | ---: | ---: |
| WSL2 x64 | UP | 540.4 → 507.4 | 523.5 → 560.1 | 34.71 → 30.13 |
| WSL2 x64 | 双核 | 456.7 → 430.2 | 445.7 → 365.3 | 20.92 → 22.47 |
| OrbStack AArch64 | UP | 502.4 → 713.0 | 516.3 → 784.0 | 26.90 → 40.37 |
| OrbStack AArch64 | 双核 | 450.0 → 659.4 | 497.8 → 691.1 | 22.59 → 30.36 |

**WSL2 同机复测。** WSL2 仅有两个可用逻辑 CPU，v6 双核的 getcwd、并发定位读写和 UP 的并发定位写、UDP 未达到 v5 留存单轮值。为区分版本差异和环境波动，在同一 WSL2 上切回 v5 模块、Runtime 和内核，按相同负载再测三轮。下表为两版各三轮的中位数，延迟用 µs，吞吐用 MiB/s。

| Guest | 版本 | getcwd | UDP p50 | 单线程定位写 | 单线程定位读 | 并发定位写 | 并发定位读 | 并发 UDP |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| UP | v5 | 102.31 | 418.31 | 186.6 | 193.9 | 446.5 | 450.4 | 19.36 |
| UP | v6 | 55.64 | 83.83 | 438.4 | 435.6 | 507.4 | 560.1 | 30.13 |
| 双核 | v5 | 198.30 | 663.03 | 102.1 | 105.9 | 379.1 | 369.9 | 13.69 |
| 双核 | v6 | 122.36 | 318.01 | 211.4 | 198.2 | 430.2 | 365.3 | 22.47 |

双核并发定位读的中位数低 1.2%，v5 三轮为 348.4–411.3 MiB/s，v6 为 352.6–381.2 MiB/s。其余表内指标均有改善。三轮样本不能保证所有负载的尾延迟或 CPU 开销都改善。

另将 v6 普通队列缩到 2 项，其余条件不变，三轮中位数如下。WSL2 在队列较小时的吞吐下降明显。OrbStack 的变化随负载而异。两项队列用于验证背压和阻塞时的进度。

| Host | Guest | 并发定位写（MiB/s） | 并发定位读（MiB/s） | 并发 UDP（MiB/s） |
| --- | --- | ---: | ---: | ---: |
| WSL2 x64 | UP | 456.1 | 462.6 | 21.69 |
| WSL2 x64 | 双核 | 345.4 | 336.9 | 16.86 |
| OrbStack AArch64 | UP | 771.4 | 766.7 | 38.57 |
| OrbStack AArch64 | 双核 | 606.3 | 700.6 | 33.94 |

### 14.5 v7 架构精简实测（2026-12-23）

第 15.3 节和第 15.5–15.22 节的 v7 精简方案已全部实施并在 Ubuntu-WSL2 x64 与 OrbStack AArch64（UP、双核 SMP）完成验证。Guest 内核精简 20 个文件（+1,196 / -1,854，净减 658 行，`native_user.c` 由 2,905 行缩至约 1,300 行），Host 模块、Runtime 与共享头文件净减 245 行（含新增共用验证头 [uk_native_kernel.h](include/uk_native_kernel.h)）。

**128 任务压力测试传输对比（v6 → v7）。** 两端 UP/SMP 运行 `pressure.py --task-limit 128`（普通队列 2 项），受益于 `UKN_REQ_PULL`、精确 `input_len`、`ukn_metadata_size()` 和纯整数返回省去 PUSH，同步传输次数减少约 22.6%，传输总字节减少约 48.4%：

| Host | Guest | 同步传输次数 | 传输字节（含元数据） | Guest 窗口最长占用，CPU 0 / 1（µs） |
| --- | --- | ---: | ---: | ---: |
| WSL2 x64 | UP | 5,576 → 4,310 | 23,275,400 → 11,990,576 | 303.5 → 64.6 |
| WSL2 x64 | 双核 | 5,570 → 4,314 | 23,193,611 → 11,996,497 | 541.3 / 57.5 → 54.3 / 95.9 |
| OrbStack AArch64 | UP | 5,570 → 4,310 | 23,192,943 → 11,990,572 | 97.7 → 50.2 |
| OrbStack AArch64 | 双核 | 5,576 → 4,310 | 23,276,120 → 11,991,230 | 195.6 / 199.5 → 53.0 / 51.1 |

**性能对照（v6 → v7，同第 14.4 节口径：3 轮逐项取中位数）。** 任务上限 16，普通队列 16（默认）。

| Host | Guest | getcwd（µs） | UDP p50（µs） | 单线程定位写（MiB/s） | 单线程定位读（MiB/s） |
| --- | --- | ---: | ---: | ---: | ---: |
| WSL2 x64 | UP | 55.64 → 43.59 | 83.83 → 64.88 | 438.4 → 592.8 | 435.6 → 556.9 |
| WSL2 x64 | 双核 | 122.36 → 70.15 | 318.01 → 162.87 | 211.4 → 299.1 | 198.2 → 268.5 |
| OrbStack AArch64 | UP | 51.03 → 49.73 | 129.29 → 129.00 | 491.1 → 471.6 | 560.7 → 477.6 |
| OrbStack AArch64 | 双核 | 102.49 → 98.90 | 193.03 → 196.00 | 194.0 → 291.2 | 316.1 → 293.9 |

| Host | Guest | 并发定位写（MiB/s） | 并发定位读（MiB/s） | 并发 UDP（MiB/s） |
| --- | --- | ---: | ---: | ---: |
| WSL2 x64 | UP | 507.4 → 742.3 | 560.1 → 807.9 | 30.13 → 46.93 |
| WSL2 x64 | 双核 | 430.2 → 609.0 | 365.3 → 568.1 | 22.47 → 33.06 |
| OrbStack AArch64 | UP | 713.0 → 796.5 | 784.0 → 797.1 | 40.37 → 40.46 |
| OrbStack AArch64 | 双核 | 659.4 → 673.0 | 691.1 → 562.8 | 30.36 → 30.60 |

队列缩至 2 项时（3 轮中位数）：WSL2 UP 为 `648.1 / 749.1 / 40.42 MiB/s`（v6 `456.1 / 462.6 / 21.69`），WSL2 双核为 `504.1 / 518.7 / 27.76 MiB/s`（v6 `345.4 / 336.9 / 16.86`）；OrbStack UP 为 `755.1 / 775.9 / 38.59 MiB/s`，双核为 `453.8 / 683.9 / 33.46 MiB/s`。OrbStack 双核在虚拟化调度下波动较大（如并发读 3 轮 347.1–667.1，队列 2 达 683.9–752.8）。

**回归结果。** 两端 UP/SMP 均通过完整 [verify.sh](native/tests/native-proxy/verify.sh)（含全部 40 余项子套件、16 组 `uk_file_test` 阻塞/取消/强停用例、DNS `interfaces.py`、`check.sh` 与零泄漏计数审计）、`pressure.py`（16 / 128）、`waiter-lifetime.py`（128）、`reexec.py`（128）、`exec-threads.py`（128）以及 EMU `uk_m1_test` UP/SMP `abi`（0 失败）。`dmesg` 无告警或异常，模块编译及 Guest 内核 UP/SMP 编译均为零警告。

## 15. 实施顺序与验收

每个阶段都从同架构的原生 Linux ELF 发起真实调用，分别测试 Linux x64 和 AArch64。用 Host 与 Guest 两侧的调用记录核对路由和调用次数，对照应用可见结果、errno、内存写回及退出后的资源计数。第 14 节的 Host 原型结果只作为基线。

每阶段验收时按第 8.3 节核对新增代理入口的参数描述和边界用例。按适用情况覆盖空指针、零长度、短缓冲、跨页、长度计算溢出及部分成功，分别核对返回值、写回的长度字段和实际改写的字节范围。

**第 15.5–15.22 节的实施顺序。** 第 14 节是现有实现的实测基线。以下计划按依赖实施，同一问题尽量由已有的进程、文件或请求状态决定；能通过删除罕见或历史路径大幅精简架构时优先删减，仅为少复制几个字节而增加协议模式、单独的回滚路径或新的引用规则时保留通用路径。

1. 先用第 15.3 节的正反例固定兼容范围。删除显式启动（`uk_native_spawn`）和阶段策略位，统一为挂载执行；进程创建和 exec 准入生效后删除拆表逻辑；Native 停止传 FD 后再移除消息预留，管道与套接字对继续整对提交。
2. 合并本地查找、校验、信号入口和清理，用 `UKN_REQ_PULL` 统一各轮次是否需要 PULL，并删除新协议中的废弃字段与能力协商开关。涉及协议的改动按第 13.5 节统一升级 Guest、Runtime、模块和直接构造消息的测试。即使尺寸未变也拒绝混用旧端，不为废弃动作保留兼容分支。
3. 每步执行本节列出的专项验收和第 15.4 节的共同回归。

### 15.1 第一阶段，无 libc 的程序与线程

先让一个无 `PT_INTERP`、无 libc 依赖、从 `_start` 直接发起 syscall 的静态 ELF 完成一次标准输入到输出的往返。随后接入挂载策略，由 Guest shell 直接启动，再扩展到多个线程。首个端到端用例是从 Guest stdin 读取数据，原样写入 Guest stdout，并将独立标记写入 Guest stderr。

| 步骤 | 实现与通过条件 |
| --- | --- |
| 1. 会话与程序启动 | 两侧复测 `/proc/unkernel`、会话 FD、入口覆盖和参数池。先用显式 `native_spawn` 验证 Guest Task、Launcher 绑定及 Host exec，步骤 3a 再接入 Guest 的普通 exec。验证 exec 失败回滚、成功后立即生效，应用无法取得会话 FD |
| 2. 内存直接放行 | 按第 6 节在 Host 分配、读写、保护、移动和释放匿名内存，核对真实地址与错误返回。确认放行操作没有产生代理 RPC，文件映射不能命中匿名内存规则 |
| 3. 标准流代理 | 打通通知线程、Guest IRQ、请求传输帧与 native 内核入口。分开捕获 stdout 和 stderr，验证 stdin 阻塞与 EOF、短读写、零长度、跨页、坏指针、关闭和错误 FD。用与 Host 不同的输入输出验证实际归属 |
| 3a. 挂载与 EMU → Native | 在 Ubuntu-WSL2 x64 和 Mac 的 OrbStack Linux AArch64 上分别跑单核、双核 Guest。覆盖第 4.1 节所有模式，核对 `rx` 禁写、`x` 等同 `rwx`、不含 `x` 时无 Native 启动请求。验证 shell 传参、环境、重定向、退出码、同一 VM 重复及并发启动 |
| 3b. 最终目标与失败回滚 | 覆盖第 4.2 节的链接出入、相对链接、目录链接、已有硬链接、同源多次导出、dirfd 和按 FD 执行。验证链接循环、悬空链接、禁止跟随、`noexec`、缺执行位、架构不匹配、越权 token 和并发改名替换。失败不能误执行同名文件或破坏原进程 |
| 4. 线程启动与运行 | 先打通第 9 节的 `CONTINUE_REPORT`，验证防重入、创建失败回滚和子任务先于父线程返回时的绑定。用原生 `clone`、`clone3` 创建共享地址空间和 FD 表的线程，独立设置栈与 TLS。用 TID 写回和 futex 等待线程结束。在线程 A 阻塞读时，线程 B 必须能完成写入，两个在途请求不能覆盖同一参数区 |
| 5. 退出与回收 | 覆盖线程单独 `exit`、最后一个线程退出、`exit_group`、信号终止、创建失败和 Runtime 断开。核对父进程取得的退出状态。重复启动和销毁后，绑定、Guest Task、占位 FD、映射及在途请求均回到基线 |

阶段 1 就需要多个独立的请求上下文、退出和取消通道。单个通知线程可依次分发请求，但不能等前一个 Guest syscall 返回后才接收下一个。先用单 vCPU 验证阻塞期间其他 Task 可运行，再在 SMP 下验证唤醒和回收。

### 15.2 第二阶段，libc 程序与 pthread

复用第一阶段的启动、标准流和线程路径。先用静态链接 libc 的程序区分 libc 初始化问题与动态加载问题，再验收未修改的动态链接程序。按实际调用序列补齐 glibc 和 musl 所需的入口。

| 步骤 | 实现与通过条件 |
| --- | --- |
| 1. libc 初始化与退出 | 覆盖 TLS 初始化（含 x64 的 `arch_prctl`）、`set_tid_address`、`set_robust_list`、`rseq`、信号处理及运行时所需的查询。按操作归属放行或代理，验证初始化、构造函数、`main`、`atexit`、析构及退出码 |
| 2. libc 标准流 | 在第一阶段基础上补齐 `readv/writev`、`fstat`、`newfstatat`、`fcntl`、终端查询等实际使用的操作。验证缓冲刷新、重定向、EOF、非终端和错误返回，检查 x64 的 `struct stat` 写回 |
| 3. 动态链接 | 按第 11.3 节确保 Host 可加载解释器，将 `CONTINUE_REPORT` 扩展到获准的库文件打开，登记运行时 FD，处理映射与关闭。验证启动、构造函数中的代理调用、`dlopen`、缺库及拒绝越界路径。普通应用访问同一路径遵循相同规则 |
| 4. pthread 生命周期 | 验证 `pthread_create`、并行执行、TLS 隔离、mutex/cond、`pthread_join`、detach、`pthread_exit`、线程局部析构和线程组退出。覆盖创建失败、等待中断及线程退出时的资源清理，核对 libc 使用的 TID、信号与 futex 一致 |

### 15.3 第三阶段，文件与网络代理

以下限制只收紧 Native 代理。纯 EMU、原有 Host syscall、SDK 及 Runtime 自身的 Host IPC 保持原语义。

| 边界 | Native 验收范围 |
| --- | --- |
| 启动入口 | 依第 15.10 节仅保留 `--syscall-mount`（`rx`/`x`/`rwx`）挂载启动。删除单程序显式启动接口 `uk_native_spawn` 及阶段策略位，所有 Native 进程统一启用完整代理能力 |
| 进程与继承 | 依第 15.5 节保留双向 fork + exec、pthread 和标准流重定向。Native → Native 支持多线程 exec。跨模式要求单线程组长和独占 FD 表，仅继承 Guest 标准流 |
| Unix 域套接字 | 保留普通数据、地址、单条及批量收发。Native 不收发 FD，接收 Unix 消息时不交付辅助数据，含凭据。拒绝和截断规则见第 15.5 节 |
| 套接字选项 | 第 15.19 节将单个选项限制在 64 KiB 数据区内，超限设置失败，查询只使用上限内的容量 |

**进程管理验收边界。** 按第 5、10.1 和 10.3 节验收独立 PID 域、跨模式投递、失败回滚和单次回收。树外发给 Native 的信号使用 `si_pid = 0`，树内保留真实发送者。无需对齐 PID、TID 或 PGID 数值，也不提供跨树按数字查找的接口。

- 保留 Runtime 用 Host pidfd 监控退出，以及 EMU 通过已有 Guest pidfd 向切换后的目标发信号。两者各自引用本侧的进程对象，旧句柄不能因数字复用而命中新进程。网络命名空间的 pidfd 权限检查仍按 HOST_SYSCALL.md 验收。
- 保留挂载启动器的 `setsid()`，使 Native 树内的进程组操作与 Runtime 隔离。启动器不继承 Runtime 的 Host 控制终端，标准流和终端查询仍走 Guest。Native 任务建立会话时，同时在 Guest 建立相应会话，使其可以取得 Guest PTY 作为控制终端。
- Native 应用主动调用 `pidfd_open`、`pidfd_send_signal`、`waitid(P_PIDFD)`，以及 `SCM_PIDFD`、pidfd 线程定向和自定义信号信息、完整作业控制与广播信号扩展均不列入本阶段必做项。已有支持和明确拒绝的路径保留回归测试。

在上述范围内按 [HOST_SYSCALL.md](HOST_SYSCALL.md) 第 3–9 节验收适用于 Linux 的文件、目录和 Socket 能力。下表用于安排工作。逐项核对 [现有接口表](include/uk_syscall.h) 的 21 个文件槽和 15 个 Socket 槽，包含完成环和取消等内部操作。建立应用 syscall、Guest 路径、后端操作与测试用例的对应关系，覆盖已支持行为、明确拒绝的操作和指定错误码。

本计划将原生应用请求送入 Guest Linux。Guest 按 VFS 挂载和网络命名空间选择后端，命中 Host 导出时复用现有 `kwfilefs`、`kwsock` 和每 VM 注册表。应用 FD、Guest FD 和后端 token 各自独立。即使最终落在 Host 上，也不能绕过 Guest 的路径、netns 或 VM 授权。

| 工作项 | 实现与验收重点 |
| --- | --- |
| FD 与进程继承 | 完成 `INSTALL_FD`、`dup*`、`fcntl`、`close_range`、CLOEXEC、FD 复用、共享偏移和目录游标。覆盖 `fork`、`vfork`、`clone`、`exec`、`posix_spawn`、等待和异常退出，验证两侧原子发布、继承及失败回滚 |
| 跨模式 exec | 补齐 Native → Native 和 Native → EMU，回归第 4.4 节四种转换。覆盖脚本解释器选择、独立 PID 域隔离、跨模式信号、wait、旧绑定退出与新映像并发访问，确认父进程只回收一次 |
| 文件与目录 | 覆盖 `--syscall-mount`、Guest 本地文件系统与 9P 共存、cwd/dirfd、路径和链接解析、只读与可写导出、打开创建、目录枚举、定位与向量读写、追加、截断、同步、元数据、权限属主、链接、改名、删除、卸载和双向拷贝。核对越界、跨挂载、同名路径和失败后不切换后端 |
| 文件映射 | 为 Guest 文件在应用的 Host 地址空间中建立映射。对 `kwfilefs` 至少覆盖 `MAP_PRIVATE`、按偏移缺页读取、末页补零、写时复制及关闭 FD 后继续缺页，按既有约定对不支持的 `MAP_SHARED` 返回 `ENODEV`。验证映射销毁后释放文件引用 |
| 网络 | 覆盖 `--syscall-netns`、Guest 网络与 Host 直连的选择及继承、IPv4/IPv6 双栈、TCP 客户端与服务端、UDP、地址查询、连接与半关闭、消息和批量收发、截断、超时、背压、DNS 和[选项语义](HOST_SOCKET_OPTIONS.md)。检查 `SO_ERROR`、`FIONREAD`、SIGPIPE 和错误交付 |
| 等待与并发 | 覆盖 `select/pselect6`、`poll/ppoll`、`epoll` 系列的实际入口、混合 Host/Guest FD、LT/ET/ONESHOT、信号中断与重启。验证阻塞读写只挂起发起任务，慢文件操作、网络收发、其他任务和定时器可并行推进 |
| 授权与回收 | 复用每 VM 授权、文件和网络独立开关、禁用单项、完成环、队列背压和停止机制。验证取消竞争、迟到完成、句柄复用、多实例隔离、崩溃与强停。未启用代理时保留既有行为 |

按 [HOST_SYSCALL.md 第 9 节](HOST_SYSCALL.md#9-实施顺序与验收) 将适用用例迁移到原生应用入口，在两个架构的 UP/SMP 上实测，并保留现有 Guest 入口的回归。单独记录 x64 专有入口和结构转换、Guest 文件 `mmap`、混合 FD 等待以及端到端延迟和吞吐量。阶段 2 的 Host 库映射不能替代 Guest 文件映射验收。

### 15.4 Native Task 与共享传输窗口解耦验收

第 13 节的改造与第 15.5–15.22 节共用以下回归。在 Ubuntu-WSL2 x64 和通过 `ssh mac` 进入的 OrbStack AArch64 上，分别以 UP、双核 SMP 运行[联合回归](native/tests/native-proxy/verify.sh)和[压力测试](native/tests/native-proxy/pressure.py)，保留第 15.1–15.3 节回归。下列数字为测试配置。UP 用一个窗口，双核用两个窗口，任务上限设为 128，普通提交队列缩到 2 项。另用 16 个任务的配置复测原有耗尽及复用行为。

**判定方法。** 测试用屏障和计数器确认所有指定调用已进入 Guest 等待，普通队列已消费，窗口占用归零，再由同一 VM 内预先创建的 Native 线程执行解除阻塞的操作。测试进程只负责观察。独立 Host 看门狗仅在失败后清理，禁止把超时、外部代写、关闭 VM 或信号打断后的进展算作成功。

| 场景 | 必须观察到的结果 |
| --- | --- |
| 空闲与容量 | 至少 64 个线程在 Host futex 上等待，无在途代理调用。共享池大小不随线程数变化。跨过 64 位边界后分组信号仍准确。任务数达到配置上限时，新建失败且无残留，已有线程仍能通信，回收一个任务后可再创建 |
| 空管道与满管道 | 32 个读者各自在空管道阻塞，第 33 个线程依次写入。反向先填满管道，再阻塞 32 个写者，由后来者读取。另测两类阻塞并存、解除者需先打开文件或复制 FD。逐个检查字节、返回值和单次完成 |
| 网络与等待 | 让 `accept`、`recv`、发送背压和 `poll`、`epoll_wait` 的等待者总数超过窗口数，由同 VM 线程连接、发送、读取或关闭对端。覆盖 Guest 本地及直连网络，检查部分成功、就绪事件和原超时预算 |
| 跨阶段及缺页 | 在输入、输出跨页时触发 Guest 文件嵌套缺页，延迟一次文件读取，确认无关的管道往返可完成。交错执行大参数 exec、向量 I/O、批量消息、成对 FD 与控制消息截断，核对数据、偏移、FD 发布及失败回滚 |
| 控制与故障 | 人为填满普通队列，在恢复普通消费之前确认取消和退出可投递。另测 `vfork` 子进程先执行、EMU 等待程序、`EINTR` 与重启、分配失败、迟到响应、跨 VM 错误令牌、退出与窗口复制竞争、Runtime 崩溃和强停。无重复写回、旧事件串用或资源泄漏 |

分开统计绑定数、已排队和执行中请求数、控制事件积压、各 vCPU 窗口占用与最长持有时间、请求私有页峰值、Guest 参数映射及缺页次数。检查退出后计数回到基线。更新 [并发测试](native/tests/native-proxy/parallel.py)、[进程测试](native/tests/native-proxy/process.c)、[等待程序测试](native/tests/native-proxy/waiter-lifetime.py) 等用例，把写死的 16 槽断言改为按测试配置核对。按第 14.3 节相同负载比较单线程延迟、并发吞吐和两侧实际内存，单独说明增加的复制及同步传输开销。

### 15.5 简化涉及 Native 的 exec 和进程创建，保留双向 fork + exec（已实施）

**进程模型** Native 线程共享 FD 表，创建独立进程时复制 FD 表，运行期间禁止主动拆分共享表。Native → Native 允许任意线程替换映像。跨模式 exec 要求调用者是独占 FD 表的单线程组长。多线程父进程仍可创建子进程，由子进程执行双向跨模式 exec。跨模式再限制额外 FD、子进程和待处理信号。Native 不再通过 UDS 传递 FD。

#### 准入与回滚

按第 4.2 节解析链接和脚本解释器，由最终 ELF 决定目标模式。对不符合下表的请求，在启动新 Host 映像、安装等待程序或越过 Guest exec 不可回退点之前返回 `EOPNOTSUPP`。禁止静默关闭 FD、丢弃信号或改用另一模式执行。

| 路径 | 调用线程与 FD 表 | 继承与等待 |
| --- | --- | --- |
| EMU → EMU | 沿用 Guest Linux | 沿用 Guest Linux |
| EMU → Native | 单线程组长、独占 FD 表 | 仅继承 Guest 标准流，无待回收或存活的子进程，无需迁移待处理信号 |
| Native → EMU | 两侧均为单线程组长、独占 FD 表 | 同上。保留调用者被 Native 父进程等待的身份 |
| Native → Native | 任意线程，同组可共享 FD 表 | 保留普通 FD 继承、`FD_CLOEXEC`、子进程与 wait 关系、待处理信号和 `execveat` |

**跨模式 exec** 检查执行 exec 的任务。即使只剩一个非组长线程，也拒绝直接 exec。多线程父进程的任意线程都可以 fork，由子进程独立接受检查。不得用父进程线程数或 `mm_users` 判断，Host 上的 `vfork` 和常见的 `posix_spawn` 路径会临时共享地址空间。检查实际 FD 表和对应的运行库登记，排除与其他任务共享表、存在未完成的预留或并发改写的情况。

**仅跨模式额外检查以下三项。**

| 检查对象 | 通过条件 |
| --- | --- |
| 调用者自己的子进程 | 两侧均无存活或未回收的子进程。包括 `waitid(WNOWAIT)` 已观察的僵尸。调用者仍需被自己的父进程等待是允许的，已有的外层等待程序也要保留 |
| FD 继承 | 仅允许继承 0、1、2 上的 Guest 对象，保留关闭、重定向和合并状态。FD ≥ 3 须已关闭或设置 `FD_CLOEXEC`。任何编号的 Host 运行库 FD 都须在 exec 时关闭。允许用 CLOEXEC 的目录 FD 或映像 FD 解析 `execveat` 目标 |
| 信号 | 保留屏蔽字和显式忽略规则。源端调用线程或线程组有需迁移的待处理信号时拒绝，覆盖已阻塞信号和实时队列。单纯屏蔽信号可以通过。检查真实的线程和共享 pending 集合，不能只查 `signal_pending()`。保留跨模式路由暂停、在途投递排空及提交或回滚后的重新定位 |

先在源端做资格检查，最终提交前在对应的任务、FD 和信号同步机制下复核。Host 状态不能只凭较早的 `snapshot_exec()` 推断。明确新到信号在交接前后由谁处理，覆盖检查与提交间的竞争，不得持自旋锁等待对端。拒绝后原映像、线程、子进程、FD 共享关系和信号仍可用。不可回退点后的失败沿用第 10.1 节。

#### Native 进程与线程创建

[Host 的 prepare_clone()](native/module/unkernel.c) 负责解析原生 ABI、校验参数并保留执行所需的寄存器快照。按以下三类整理允许的标志组合，先核对 x64 和 AArch64 上 glibc、musl 的实际调用，再固定白名单。

- 普通 `fork` 和等价的 `clone` 创建独立进程，使用 `SIGCHLD`，复制 FD 表和工作目录等 fs 状态。复制后的 FD 仍可共享文件偏移。
- `vfork` 和使用 `CLONE_VM | CLONE_VFORK` 的 `posix_spawn` 在 Host 保留真实的地址空间共享和父线程等待。Guest 按普通 fork 创建独立的参数地址空间和 FD 表，不设置 `CLONE_VM` 或 `CLONE_VFORK`。Host 保留调用方提供的栈、TLS、TID 写回和 libc 兼容路径。`clone3` 的 `CLONE_CLEAR_SIGHAND` 继续返回 `ENOSYS` 供 glibc 回退。
- 只有 `CLONE_THREAD` 线程在 Guest 共享参数地址空间。`pthread_create` 保留 `CLONE_VM`、`CLONE_FS`、`CLONE_SIGHAND`、`CLONE_FILES` 等必需标志。每个线程仍有独立的参数缓冲区。

独立进程请求 `CLONE_FILES`、`CLONE_FS`、`CLONE_SIGHAND` 或其他白名单外组合时，在创建阶段拒绝。保留非法参数原有的 `EINVAL` 等错误，合法但不支持的组合返回 `EOPNOTSUPP`。创建前仍须预留绑定，利用 `sched_process_fork` 在唤醒前发布子任务，失败时撤销预留。不能等 `vfork` 在父线程返回后才绑定子进程。

在[共享头文件](include/uk_native.h)中共用一份 clone 标志校验和分类函数。Host 在解析原生 ABI 后调用，[Guest 的 native_clone()](https://github.com/vproxy-tools/unkernel-linux/blob/linux-7.3.4/arch/wasm/kernel/native_user.c) 对收到的标志再次调用。函数把普通 fork、vfork 和创建进程的 spawn 归为进程，pthread 归为线程。两侧按分类决定复制或共享 FD 表。Guest 据此构造本侧的创建标志，保留进程创建权限检查和 `CLONE_SYSVSEM` 对信号量撤销记录的共享语义。

沿用 `UKN_SYSCALL.result` 中现有的 clone 标志和低位退出信号编码，失败仍传负错误码。分类结果只在本地使用，无需为此增加协议类型或版本分支。保留 `UKN_CREATE_TASK` 的 Host TID、`UKN_HOST_RESULT` 的实际返回值和第 9 节的事件顺序。

#### Native 进程身份与信号路由

复用 [Host 绑定](native/module/unkernel.c)已有的任务编号，按下表区分作用域。编号只在会话内使用，PID 和 TID 仍按第 5 节处理。

| 身份 | 来源与生命周期 | 用途 |
| --- | --- | --- |
| 启动树 | `attach_binding()` 将首次启动的 `task` 赋给 `family`，Guest 从同一条 `UKN_EXEC.task` 取得该值。后代沿用，重新启动的树另取编号 | 校验跨进程信号和等待程序所属的树。无需另发编号或使用槽位 generation |
| 进程 | Guest 在 `signal_struct` 中保存唯一一份 `process_id`，生命周期见第 15.9 节。首次启动取 `UKN_EXEC.task`，fork 子进程取自己的 `UKN_CREATE_TASK.task`，线程共享该编号。组长先退出时编号仍有效 | 进程定向信号。Host 保留对 TGID 对象的引用，直至该进程最后一个有效绑定或等待程序退役 |
| 线程 | 每个绑定各有 `task`，按原协议校验槽位和 generation | 系统调用、取消、退出及绑定清理，继续拒绝迟到事件 |

在 [Guest 信号转发](https://github.com/vproxy-tools/unkernel-linux/blob/linux-7.3.4/arch/wasm/kernel/native_user.c)中用进程编号直接请求投递。Host 按会话和进程编号找到仍有效的 TGID，保留权限检查和交接互斥。先验证组长退出、等待程序接管、切换失败及最后一个线程退出期间的投递，再删 Guest 按槽位选择存活线程及遇到 `ESRCH` 逐线程重试的分支。保留模式切换后重新解析目标的逻辑。进程组信号仍按进程去重。

将 `UKN_KILL_SLOT` 与 `UK_YIELD_NATIVE_KILL` 并入 `UKN_SIGNAL` 与 `UK_YIELD_NATIVE_SIGNAL`。复用 `struct ukn_signal` 原有的 `reserved` 字段作为 `flags`（通过 `UK_YIELD_NATIVE_SIGNAL` 的 `a2` 传入），拒绝未知位。`flags == 0` 按进程编号执行普通信号转发；`flags == UKN_SIGNAL_FORCE` 仅允许 `SIGKILL`，按任务或等待程序编号直接 `kill_pid(tgid, SIGKILL, 1)`，用于 Guest 退出、交接失败和等待程序异常时的强制清理。删除 `UKN_KILL_SLOT`、`UK_YIELD_NATIVE_KILL`、`kill_task()` 及 `vm.c` 的对应分支，按第 13.5 节拒绝旧版信号请求。

将“由 Native 父进程在 Host 等待”移到 Guest `signal_struct` 中受 `CONFIG_KW_NATIVE` 保护的独立标记。新进程默认清零，成功处理进程的 `UKN_CREATE_TASK` 后、唤醒前置位。线程共享该标记，exec 保留，创建失败不置位。跨进程收养时由 `uk_native_reparent()` 清除并恢复 Guest 等待语义。保留 `CLONE_AUTOREAP` 对失败创建的清理。验证收养与创建发布的同步、EMU 多线程 exec 和最终回收后，删除 `TIF_KW_CHILD`、`copy_thread()` 中的继承修正和收养时逐线程清除的循环。

每个 Guest 线程组至多保留一个 Host 等待程序。验证此条件后，在 `signal_struct` 中另存等待程序的 `slot` 和 `generation`，以零 generation 表示无等待程序。进程创建时清空，线程共享，exec 保留。交接成功时在锁内登记，失败时不得留下记录或覆盖外层等待程序。收养只改变父子等待标记，原等待程序仍需最终退出通知。`uk_native_wait_exit()` 在最后一个线程退出时按槽位直接查找，核对 generation、TGID 和请求 ID，清空记录后在锁外完成通知。覆盖等待程序丢失和会话关闭，避免复用槽位收到旧通知。

#### Native 的 close_range

先校验区间和标志，非法参数仍返回 `EINVAL`。Host 和 Guest 都要在修改 FD 前检查 `CLOSE_RANGE_UNSHARE` 的准入条件，依据实际 FD 表及对应运行库登记的共享状态判断，不能仅凭线程数推断。

| 请求 | 处理 |
| --- | --- |
| 不带 `CLOSE_RANGE_UNSHARE` | 维持现有区间关闭或设置 `CLOSE_RANGE_CLOEXEC` 的行为，包括共享表的可见性和已有的预留冲突检查 |
| 带 `CLOSE_RANGE_UNSHARE`，两侧均独占 | 无需拆表，按剩余标志执行普通区间操作。允许 fork 后的子进程在 exec 前关闭额外 FD 或设置 CLOEXEC |
| 带 `CLOSE_RANGE_UNSHARE`，任一侧仍共享 | 返回 `EOPNOTSUPP`。即使区间内没有打开的 FD 或同时指定 `CLOSE_RANGE_CLOEXEC` 也拒绝。不得关闭 FD、改写标志或改变共享关系 |

此约束只适用于 Native 代理。纯 EMU 的 `close_range` 继续由 Guest Linux 处理。

#### 按依赖删除代码

| 时机 | 可删范围 | 保留边界 |
| --- | --- | --- |
| 可直接删，无需收紧行为 | 在 `native_stage_exec()` 中，删除[为 stage.exec.policy 计算标准流](https://github.com/vproxy-tools/unkernel-linux/blob/linux-7.3.4/arch/wasm/kernel/native_reexec.h)的局部变量与赋值，以及[成功后重算 n->streams](https://github.com/vproxy-tools/unkernel-linux/blob/linux-7.3.4/arch/wasm/kernel/native_reexec.h)的赋值 | [Runtime](native/runtime/native_spawn.c) 的 `stage_exec()` 不读取标准流掩码。第 15.10 节删除显式启动后，连同 `n->streams` 及其检查一并删除，仅保留首次启动的 `exec.launch.streams` 与 `native_streams()` |
| 额外 FD 准入生效后 | 将 [Guest 的 native_inherit()](https://github.com/vproxy-tools/unkernel-linux/blob/linux-7.3.4/arch/wasm/kernel/native_user.c) 换成是否存在额外继承项的检查。删除 [Runtime](native/runtime/native_spawn.c) 的 `launch_job.fds`、`submit_exec()` 中 FD 数组分配、复制和排序校验、`inherit_guest()` 与冲突搬移，删除[模块](native/module/unkernel.c)中仅由该路径使用的 `UKN_NEW_PLACEHOLDER` 分支 | 保留 `above_stdio()`、`close_inherited()`、会话和执行 FD 的保护、`install_streams()`、普通打开和复制使用的占位 FD。不能删除通用 `new_placeholder()` |
| 跨模式已验证独占 FD 表且 Native 独立进程不共享表后 | Guest 删除 EMU → Native 的 `dup_fd`、换表和换回，以及 `native_exec_files()` 中的 `native_split_*` 调用和 `split.runtime` 交接。[Host](native/module/guest_exec.h) 删除 `init_exec_files()`、`shared_exec_available`、`dup_fd` 和 `put_files_struct` 的符号查找与调用封装，以及 `replace_image()` 中为共享表复制登记、换表和换回的分支 | 第 15.16 节将 `exec_private_image()` 并入 `replace_image()`，保留映像固定与校验、`execveat`、`prune_exec_files()`、两侧 CLOEXEC 清理及提交前失败回滚 |
| exec 和 `close_range` 都不再拆表后 | Guest 删除[拆表逻辑](https://github.com/vproxy-tools/unkernel-linux/blob/linux-7.3.4/arch/wasm/kernel/native_reexec.h)中的 `struct native_split`、`native_split_*` 和 `native_swap_files()`。[Host](native/module/guest_fds.h) 删除 `unshare_fd_range()`、构造 `UINT_MAX` 空区间的调用及[模块](native/module/unkernel.c)对 `sys_close_range` 的动态查找 | 保留两侧普通区间操作、Host fork 所需的 `copy_runtime()`、`finish_fd_copy()` 及 FD 发布同步。Guest 复制登记和 `uk_native_restore_fds()` 在第 15.6 节完成占位文件替换后删除 |
| Guest 确定最终 ELF 后 | 仅对跨模式交接检查单线程组长资格，Host 在切换时复核 | Native → Native 保留同组 clone 与 exec 互斥、非组长接替和退出通知排空，保留失败后的信号路由恢复 |
| Guest 的 Native 子进程均已使用独立地址空间后 | 按 Guest 实际共享方式分配参数缓冲区，删除仅为保护 vfork 父进程而在成功 exec 前手动解除子进程临时映射的逻辑 | 保留线程退出、创建失败、exec 回滚时的映射清理。按第 15.15 节先统一旧映射失效处理，避免在新地址空间按旧地址解除映射 |
| Host 能保证等待程序是该 TGID 唯一活跃绑定后 | 模块处理第 15.15 节的统一切换请求时，在安装等待程序前也验证该条件。可将 [native_family_member()](native/module/guest_process.h) 和 [signal_task()](native/module/unkernel.c) 中的 `group_waiter()` 二次遍历改成检查已命中的绑定，删除该辅助函数 | 仅检查存活线程计数不足以证明旧绑定已撤销。保留 `emu_waiter`、交接与发信号的互斥、失败撤销及启动树校验。验证 vfork 父进程一恢复就发信号的情况 |

[协议](include/uk_native.h) 中的 `UKN_INHERIT_MAX` 随数组删除。第 15.8 节统一请求格式时删除 `ukn_exec.fds_gpa` 和 `nfds`，禁止将旧 ioctl 编号另作他用。按第 13.5 节拒绝新旧端混用，避免静默漏传 FD。

#### 仍有调用方的特殊处理

| 路径 | 保留原因 |
| --- | --- |
| [fs/exec.c](https://github.com/vproxy-tools/unkernel-linux/blob/linux-7.3.4/fs/exec.c) 与 [切回 EMU](https://github.com/vproxy-tools/unkernel-linux/blob/linux-7.3.4/arch/wasm/kernel/native_reexec.h) | 最终文件选择、提交前检查、Guest 的地址空间切换和接回 kwemu 都仍需要。按第 15.15 节先取得 Host 确认，根进程在 Guest 提交后退役旧 Host 任务。保留迟到 EXIT 隔离，区分地址空间切换与映像成功提交 |
| [kernel/exit.c 与父子关系](https://github.com/vproxy-tools/unkernel-linux/blob/linux-7.3.4/kernel/exit.c) | Host 父进程负责正常 wait。保留 Guest `CLONE_AUTOREAP`、线程组级等待标记、`uk_native_reparent()` 和 `uk_native_exit()`，覆盖父进程先死、收养、失败创建及线程退出 |
| [Host 等待程序](native/module/guest_exec.h) 与 [Guest 最终退出通知](https://github.com/vproxy-tools/unkernel-linux/blob/linux-7.3.4/arch/wasm/kernel/native_reexec.h) | Native 父进程 fork 后子进程切到 EMU，仍由原 Host 子进程实际 exec 模块内置只读 `shmem` 等待程序以释放 vfork 父进程并维持 wait 身份。按第 15.15 节统一请求切换。保留 `UKN_EMU_WAIT`、`uk_native_wait_exit()` 和最终状态回传。子进程再切回 Native 时不得提前完成旧等待。线程组的槽位和 generation 校验通过验收后，删除最终退出时遍历全部绑定的循环 |
| [kernel/signal.c](https://github.com/vproxy-tools/unkernel-linux/blob/linux-7.3.4/kernel/signal.c) 与 [pidfd](https://github.com/vproxy-tools/unkernel-linux/blob/linux-7.3.4/arch/wasm/kernel/native_user.c) | 父进程仍可在子进程 exec 前后发信号。保留两侧权限检查、组信号、等待程序转发、Guest pidfd 和 Runtime Host pidfd。进入 Native 树的跨域信号仍用 `si_pid = 0`，不引入 PID/TID 数值映射 |

不能让原 Host 子进程停在旧映像的阻塞调用里代替 `uk-wait`。`vfork` 父线程要等子进程释放旧地址空间才能恢复，EMU 新程序可能正等父线程写管道，此时双方都会阻塞。

Guest 的 `native_waiter` 只保存 TGID 引用、原 Host 启动树的 `family` 编号和等待请求 ID。`native_waiter_kill()` 校验发送方所属启动树和稳定的 Host 任务身份。子进程切回 Native 时，新启动树不得覆盖外层等待程序的编号。等待程序不持有 `native_runtime` 或 `native_family` 引用。活跃绑定仍按引用计数管理 FD 登记和映射，覆盖最后一个 Native 任务退出、延迟释放映射、等待程序丢失和交接回滚。

#### 取消 Native 代理的 UDS 传 FD

[现有实现](https://github.com/vproxy-tools/unkernel-linux/blob/linux-7.3.4/arch/wasm/kernel/native_msg.h)在接收时截获文件列表，跨两张表预留任意多个号码，再按用户写回结果提交可安装的前缀。只限制跨模式传递仍需整套机制，发送者也无法预测共享端点最终由谁接收。按执行收发调用的一端判定，无需跟踪对端的模式、连接来源或 exec 历史。

- **Native 发送。** Host 在私有快照中检查整条控制消息链，Guest 在调用 `kernel_sendmsg()` 前独立校验。格式合法但含 `SCM_RIGHTS` 的条目返回 `EOPNOTSUPP`，不发送该条数据，不按号码查表。保留畸形输入错误和 `sendmmsg` 的成功前缀。
- **Native 接收。** Guest 对实际持有的 `AF_UNIX` 套接字用 `msg_control = NULL`、`msg_controllen = 0` 接收，直接写回零控制长度，禁止对空指针做减法。保留载荷、地址和内核的截断标志。随附 FD 或凭据时验证 `MSG_CTRUNC`，不得安装文件或 pidfd。`MSG_PEEK` 只释放本次取得的引用，`recvmmsg` 逐条处理。此取舍也放弃 Unix 消息中的 `SCM_CREDENTIALS`，不影响 UDP、Netlink 等其他协议的控制数据。
- **删除范围。** 验证上述路径在进入文件安装前即完成清理，再删除 `net/core/scm.c` 的 Native 接收钩子、`native_task.rights`、`native_rights`、`uk_native_scm_capture()`、`native_rights_prepare/finish()` 和 [Host 消息循环](native/module/guest_message.h)中的预留、确认和撤销。第 15.17 节把剩余的管道和套接字对缩为固定两个号码，第 15.18 节移除协议中的可变 FD 列表。

#### 实施顺序与验收

1. **先固定边界。** 2026-12-22 在 Ubuntu-WSL2 x64 和 OrbStack AArch64 的 UP、双核 SMP 用临时探针复现两处差异。EMU 父进程经 `waitid(WNOWAIT)` 观察子进程退出后切到 Native，`waitpid(-1)` 得到 `ECHILD`。已阻塞且待处理的 `SIGUSR1` 在两种切换方向都变得不可见，EMU → Native → EMU 后又出现。将两项转为永久回归，分别检查存活子进程、僵尸、线程定向及进程定向信号。跨模式拒绝后能回收一次或消费原信号一次，清除限制后可重试。同模式保留成功对照。
2. **双向正例先行。** 覆盖单线程父进程和多线程父进程中的非组长线程，让子进程执行 EMU → Native、Native → EMU。覆盖 `fork`、`vfork`、`posix_spawn`、脚本、链接、标准流重定向及关闭。用管道握手确认 vfork 父进程在新程序退出前已恢复。检查 `WNOHANG`、`WNOWAIT`、信号终止、父进程先退出、跨模式往返后仅回收一次。保留 [waiter-lifetime](native/tests/native-proxy/waiter-lifetime.c) 的容量、失败回滚和强停测试。
3. **验证跨模式 FD 限制。** 每项拒绝用例只违反一条条件。将 [mount-app](native/tests/native-proxy/mount-app.c)、[exec-emu](native/tests/native-proxy/exec-emu.c)、[child-emu](native/tests/native-proxy/child-emu.c) 中的额外 FD 成功场景改为拒绝和清理后重试，保留仅用标准流的正例。把信号、组信号和 pidfd 测试的高号握手 FD 改为标准流或启动后重新打开。
4. **收紧创建和直接 exec，再按依赖删代码。** [process](native/tests/native-proxy/process.c) 和 [exec-shared](native/tests/native-proxy/exec-shared.c) 在 Native 创建独立进程时验证拒绝共享表。另用 EMU 共享表且无额外 FD 的调用者验证 EMU → Native 拒绝。[exec-threads](native/tests/native-proxy/exec-threads.c) 验证多线程或仅剩非组长时可完成 Native → Native 替换，跨模式请求被拒绝后原线程仍可工作。验证单线程 Native → Native 仍可继承高号 FD、等待子进程并消费原待处理信号。保留 EMU → EMU 对照、并发信号和错误回滚。
5. **验证 FD 表和地址空间。** 更新 [unshare](native/tests/native-proxy/unshare.c) 的 exec 预期。共享表上验证 `CLOSE_RANGE_UNSHARE` 拒绝且两线程仍看到相同 FD 和标志，覆盖空区间、组合标志及阻塞中的 `accept`。独占表和 fork 后的子进程验证成功，父进程的 FD 与标志不变。保留普通区间操作的预留冲突回归。对比 Guest 使用独立地址空间前后的 vfork 和 spawn 延迟、内存峰值，检查并发创建、失败重试、映射缺页和回收。验证等待程序存活期间旧树的最后一个 Native 任务退出后可释放资源，槽位复用不会导致跨树误投。
6. **单独验收 UDS。** [rights-exec](native/tests/native-proxy/rights-exec.py) 在 exec 后重连，双向验证普通通信。[rights](native/tests/native-proxy/rights.py) 和 [pressure](native/tests/native-proxy/pressure.py) 覆盖 Native → Native 和 Native → EMU 发送拒绝、EMU → Native 截断、混合控制消息、窥读后再收、批量部分成功、写回故障及引用释放。用管道 EOF 与两侧 FD 数核对无泄漏。另测纯 EMU 传 FD 成功，保留 [Runtime 崩溃测试](native/tests/native-proxy/run.c) 传递 Host 会话 FD 的路径。
7. **验证创建分类与进程身份。** 用 [threads](native/tests/native-proxy/threads.c) 和 [process-races](native/tests/native-proxy/process-races.c) 核对原始标志编码、两侧分类、`CLONE_SYSVSEM`、非法组合、创建失败及子任务先于父线程返回。另测未知标志和原有错误码。用 [emu-signals](native/tests/native-proxy/emu-signals.c)、[emu-groups](native/tests/native-proxy/emu-groups.c)、[emu-pidfd](native/tests/native-proxy/emu-pidfd.c) 和 [signal-exec](native/tests/native-proxy/signal-exec.c) 验证组长先退出、父进程先退出与收养、跨模式往返、交接回滚和槽位复用。核对新树根与外层等待程序的身份，验证旧 generation 不会完成新等待，最后一个线程退出只通知一次。检查信号不丢失、不重复、不跨树误投，树外发送者仍为 `si_pid = 0`，父进程只回收一次。
8. **两端回归。** 另跑 EMU、SDK 回归。确认等待程序、绑定、请求、FD 和映射回到基线。同步更新第 14 节实测结果与 [Native README](native/README.md)。

### 15.6 用 Guest 匿名文件占位 Host 运行库 FD（已实施）

**已接受的取舍。** 允许 Guest 通过 `/proc` 看到匿名占位文件，也允许通过 Linux 权限检查的进程取得该对象的引用。持有它不授予任何 Host 文件访问能力。Guest Linux 负责描述符继承、复制、关闭和就绪判断，Host 继续管理真实的运行库文件及访问权限。

#### 适用范围与对象身份

仅改动第 11 节中已获准直接打开的只读 Host 运行库文件，包括动态链接器使用的缓存。普通 Guest 文件、套接字、管道和设备仍走原路径。Launcher 的会话、报告管道、执行映像及等待程序等内部 FD 不进入此表。

| 应用可见 FD | Host 同号槽位 | Guest 同号槽位 |
| --- | --- | --- |
| Guest 资源 | 已有的会话占位文件 | 真实 Guest 文件 |
| Host 运行库文件 | 已授权并登记的真实 Host 文件 | 专用匿名占位文件 |
| 正在创建或替换 | 预留号码或保护旧对象，等待对端确认 | 新号码可暂时预留。覆盖已有号码时，提交前保留旧对象和标志 |

- 每次成功打开运行库文件时，用 `anon_inode_getfile()` 创建一个独立的 `struct file`。同一次打开产生的 dup 和 fork 副本共享文件引用。不要让 `anon_inode_getfd()` 自行选择号码，应用 FD 号仍由 Host 分配。
- 使用专用、只读的 `file_operations`，按持有引用或在锁内取得的 `file->f_op` 识别。名称仅供诊断，建议显示为 `anon_inode:[uk-native-runtime]`。不能按名称、inode 号、FD 数字或进程号认定归属。
- 占位对象不实现读写、映射、ioctl 或 poll 回调，不保存 Host 路径、FD、文件指针、凭证、会话或进程引用。即使外部引用比原进程活得更久，也不能延长 Host 文件、绑定或映射的寿命。
- [Host 运行库分派](native/module/runtime_files.h)继续核对当前绑定、已发布的登记项和真实文件对象。真实内容、文件偏移、文件状态标志、属性查询和授权映射均由 Host 提供。Guest 占位类型只能用于识别和拒绝错误路由，不能据此创建 Host 登记或把请求转交给同号的其他文件。

#### 安装、替换与回滚

沿用 [Host 的 FD 预留和发布](native/module/guest_fds.h)以及 `CONTINUE_REPORT`、`INSTALL_FD`、`UKN_HOST_RESULT`。本项不新增传输动作。须区分安装期间短暂的空预留位与已提交的匿名文件，只有后者参与正常继承和等待。

1. **准备。** Host 按现有路径和文件类型策略打开文件，固定源对象，选择号码，预留登记空间并标记正在变更的目标。Guest 核对范围、限额和目标状态。新打开先创建匿名文件，复制则取得源对象引用。所有可能失败的分配在替换旧引用前完成。
2. **安装。** 新号码用 `uk_native_reserve_fd()` 精确预留，按请求写入 CLOEXEC，再用 `fd_install()` 安装。指定目标的复制优先复用 `replace_fd()`。目标有未发布的预留时返回 `EBUSY`，不能覆盖正在进行的 open 或 accept。不得用先 close 再安装的方式替换。
3. **确认。** Guest 成功后 Host 才发布新文件和登记。两侧在各自的同步机制下复核源和旧目标身份，防止同号复用。保留 `replacing`、`fd_matches()`、fork 快照与最终发布之间的互斥。不得持自旋锁跨 RPC，也不得让阻塞 I/O 占用另一线程完成发布所需的锁。
4. **失败。** 提交前撤销本次预留，释放新引用，原对象、CLOEXEC、偏移和共享关系不变。保留 `ENOMEM`、`ENFILE`、`EMFILE`、`EBADF` 等实际错误。若 Guest 已替换而 Host 无法完成发布，沿用传输失效处置，停止受影响的执行并清理资源，禁止让应用继续使用两侧归属不一致的号码。测试须分别覆盖提交前失败和提交后失联。

#### 合并两侧的 FD 操作

| 合并位置 | 共用逻辑 | 必须保留的差异 |
| --- | --- | --- |
| [Guest 描述符操作](https://github.com/vproxy-tools/unkernel-linux/blob/linux-7.3.4/arch/wasm/kernel/native_user.c) | 将 `native_runtime_call()` 中的 close 和 `F_SETFD` 并入普通 FD 路径。`native_dup()` 对两类源文件都取得引用，再按目标是否已打开执行安装或替换 | 打开运行库时创建匿名文件。修改前核对请求的资源类型与实际对象，保留 Host 结果确认。真实文件关闭时即使 flush 报错，已摘除的 FD 也不能重试关闭 |
| [Host 普通 FD 更新](native/module/guest_fds.h)与[运行库更新](native/module/runtime_files.h) | 合并 `update_guest_fd()` 和 `runtime_update()` 中的 close、`F_SETFD` 分支，共用加锁、身份复核、修改和结果回报。复制请求统一转入 `install_descriptor()` | 普通 FD 核对已固定的会话占位文件。运行库 FD 还须核对原 `runtime_fd` 登记项，避免同一文件的另一个副本覆盖该号码后被旧请求误关。分别保留真实文件一侧的关闭错误和计数 |
| Host 单个 FD 发布 | 将 `install_library()` 和 `install_descriptor()` 中的号码预留、`UKN_HOST_RESULT`、确认、`finish_install()` 及失败释放收敛到同一流程。每个预留只提交或撤销一次 | 保留运行库路径授权、真实文件打开、源对象和旧目标的校验。`dup2(fd, fd)` 无需发布。`accept` 仍须在地址写回成功后才发布，管道和套接字对保留批量处理 |

**单个与成对 FD 共用提交和撤销。** 从 [finish_install()](native/module/guest_fds.h) 提取持有 `fd_lock` 时处理一项 `guest_install` 的函数。只对新预留的空号调用 `put_unused_fd()`，替换失败保留旧目标。调用方负责加锁、释放旧引用和唤醒。管道与套接字对在同一次加锁内处理两项，发布前完成全部可能失败的校验与写回，具体顺序见第 15.17 节。

保留 Guest 的 `uk_native_close_range()`。它在 Host 确认后直接修改当前表，避免持有 FD 表互斥锁时经过用户态返回和信号处理路径。Host 的真实文件登记、对正在替换的号码的保护及 fork 快照同步也须保留。

#### 双向跨模式 exec 共用 FD 检查

EMU → Native 和 Native → EMU 在 Guest 共用一个检查函数。按第 15.5 节确认独占表、排除未完成的预留和并发改写后，在 `files->file_lock` 保护下读取同一份 fdtable。用 `find_next_andnot_bit(fdt->open_fds, fdt->close_on_exec, fdt->max_fds, 3)` 查找首个会被继承的高号 FD。返回值小于 `fdt->max_fds` 时拒绝切换，返回 `EOPNOTSUPP`。

单独核对 0、1、2。跳过已关闭或带 CLOEXEC 的号码，拒绝其余号码上的运行库占位文件，将可继承的 Guest 对象汇总为标准流掩码供 EMU → Native 启动使用。两次检查共用同一张表，释放自旋锁后才能与对端交互。保留提交前复核和 Host 对真实运行库 FD 的独立检查。Native → Native 和纯 EMU 路径沿用各自规则。

#### 生命周期和可删除的特殊处理

| 路径 | 目标行为 | 验证后可删范围 |
| --- | --- | --- |
| `dup*`、`F_DUPFD*` | 统一复制源文件引用，覆盖普通文件和占位文件相互替换。`dup2(fd, fd)` 保持原标志，`dup3(fd, fd, ...)` 返回 `EINVAL`。新 FD 的 CLOEXEC 按调用设置 | [运行库复制](https://github.com/vproxy-tools/unkernel-linux/blob/linux-7.3.4/arch/wasm/kernel/native_user.c)中的 `uk_native_take_fd()`、空预留位与文件之间的专用转换 |
| `F_GETFD`、`F_SETFD`、close 和 close_range | 每侧以自己的 fdtable 保存逐 FD 的 CLOEXEC。Host 查询已发布的标志，修改在两侧同步。共享表仍按第 15.5 节限制 `CLOSE_RANGE_UNSHARE` | Guest 的 `native_runtime.flags`、`native_runtime_setfd()`、`native_runtime_remove()` 及区间操作后对运行库登记的第二次遍历 |
| fork、vfork、pthread | Guest 的 `dup_fd()` 自动复制已安装文件并跳过空预留位。线程共享表，子进程获得独立表。`process_id` 只保存在第 15.9 节的 `signal_struct` 中。`native_runtime` 保留启动树、映射归属和同步机制 | [Guest 创建路径](https://github.com/vproxy-tools/unkernel-linux/blob/linux-7.3.4/arch/wasm/kernel/native_user.c)中的 `uk_native_restore_fds()` 和逐项复制 FD 的逻辑。第 15.5 节拆表路径移除后，按第 15.14 节删除整个 `native_copy_runtime()`。Host 仍须复制真实运行库登记 |
| Native → Native | 两侧按 CLOEXEC 关闭对应文件，其他 FD 保留。Guest 使用 `do_close_on_exec()`，Host 仍用 `prune_exec_files()` 清理已关闭的登记 | Guest 的 `native_exec_close()` 和手动释放空预留号的逻辑 |
| 跨模式 exec | 按第 15.5 节检查最终要继承的对象。任何编号的运行库占位文件均须关闭或带 CLOEXEC，含 0、1、2。Host 同时核对真实运行库 FD。EMU 拿到的孤立副本也不能作为标准流带进 Native | 用 fdtable 中的对象类型和 CLOEXEC 检查替代 `native_can_emulate()` 对运行库 XArray 的遍历，保留子进程和信号检查 |
| 最后一个引用释放 | 关闭一个副本不影响其余副本或已建立的映射。匿名对象随 Guest 最后一个引用释放，Host 文件和映射按本侧引用独立回收 | 删除依赖运行库 FD 数组销毁的清理逻辑，保留会话断开和失败创建回滚 |

#### 等待、外部引用与 UDS

**等待。** 当前准入的 Host 运行库资源都是没有 poll 方法的普通文件。Guest 匿名文件也不提供 `.poll`，由 `vfs_poll()` 返回默认就绪掩码，由 epoll 对不可轮询的目标返回 `EPERM`。验证后删除 [Guest 等待实现](https://github.com/vproxy-tools/unkernel-linux/blob/linux-7.3.4/arch/wasm/kernel/native_wait.h)中 `native_ppoll()` 的负 FD 替换和结果合并、`native_pselect()` 的运行库专用位图、强制零超时探测及 epoll 的运行库特判。保留高位无效 FD 校验、事件布局转换、超时写回、临时信号掩码、取消和 `EINTR` 处理。以后若授权其他类型的 Host 文件，先单独验证就绪语义。

**外部引用。** `/proc/<pid>/fd`、`fdinfo`、`O_PATH` 和 `pidfd_getfd` 沿用 Guest Linux 的权限检查。第 15.5 节限制 Native 收发 FD。纯 EMU 进程之间可以转发已取得的匿名副本，无需修改 procfs、pidfd 或 `scm_fp_copy()`。副本只能引用 Guest 对象，不能通过重新打开、同号复用或跨模式 exec 取得 Host 数据或登记。按第 15.5 节拒绝将占位文件作为标准流继承。

#### 只统计存活的 Guest 占位对象

删除 Guest 逐表计数和 `/proc/kw_native_stats` 的 `runtime_fds` 字段。改报 `runtime_objects`，在匿名文件创建成功、对外发布前加一，在文件最后一次 `.release` 时减一，安装失败也经正常引用释放。dup、fork 和外部副本只增加引用。读取时不扫描绑定或 FD 表，不临时持有文件表引用。Host 的真实文件登记统计保持独立。

对象数不能发现仍有其他引用时漏关的单个 FD。用测试进程在屏障处逐号核对 `F_GETFD`、CLOEXEC 和继承关系，退出并排空延迟释放后再核对对象数。同步更新解析该字段的测试，不能把对象数继续标成 FD 数。

#### 探针实测与完整代理验收

**临时内核探针（2026-12-22）。** Ubuntu-WSL2 x64 和通过 `ssh mac` 运行的 OrbStack AArch64 均测试 UP、双核 SMP。临时 Guest 内核分别创建空预留位和无读写、poll 回调的只读匿名文件，用普通文件作对照。以下四组结果一致。探针只验证 Guest VFS 行为，未接入双侧代理或新增的 UDS 拒绝逻辑。

| 检查 | 空预留位 | 匿名文件 |
| --- | --- | --- |
| fork 和 exec | fork 后子进程可重新占用预留号 | fork 继承，exec 保留普通副本并关闭 CLOEXEC 副本 |
| `poll` 请求可读和可写，epoll 添加目标 | `POLLNVAL`，`EBADF` | `POLLIN \| POLLOUT`，`EPERM`，与普通文件相同 |
| `/proc/self/fd` 和 `fdinfo` | 查找返回 `ENOENT` | 匿名名称可见，`O_PATH` 可打开，按只读方式重新打开返回 `ENXIO` |
| `pidfd_getfd` 和原生 `SCM_RIGHTS` | 均返回 `EBADF` | 均可复制。父进程取得子进程独有的占位文件后能转发，子进程退出后副本仍有效 |

另已验证匿名文件与普通文件、管道的混合等待，`dup2/dup3` 两种对象相互覆盖，原始 `dup3` 覆盖未发布预留号返回 `EBUSY`，以及 `close_range` 关闭和设置 CLOEXEC。空预留位的 `select` 结果不能作为真实文件就绪的依据。

**实施顺序。** 先加入对象识别、双向跨模式继承检查和 UDS 限制，再合并 Host 的 FD 更新与发布流程。成组切换 Guest 打开、复制、关闭、fork 与 exec，统一两类 FD 的操作。接入对象计数并核对结果后，删除 Guest 运行库 FD 的 XArray、旧计数和等待特判。不要让同一进程同时使用两种已提交的运行库 FD 表示。

**完整代理仍须在两端 UP、双核 SMP 通过以下验收。**

1. 用 [runtime-dup](native/tests/native-proxy/runtime-dup.c)、[file-ops](native/tests/native-proxy/file-ops.c) 和 [process-races](native/tests/native-proxy/process-races.c) 验证重复打开、复制后共享偏移、逐 FD 标志、并发替换、限额耗尽及 fork 快照。覆盖同一打开文件的不同副本互相替换时并发 close 和 `F_SETFD`。注入匿名文件分配失败、预留冲突、关闭错误、`accept` 地址写回失败和确认中断，核对旧对象和引用计数。
2. 用 [reexec](native/tests/native-proxy/reexec.py)、[exec-emu](native/tests/native-proxy/exec-emu.c) 和 [maps](native/tests/native-proxy/maps.py) 覆盖三种涉及 Native 的 exec、0–2 号运行库 FD、失败后重试、关闭后首次缺页及父子映射独立释放。双向测试 FD 3、稀疏高号、全部设置 CLOEXEC 和仅一个未设置的情形，核对标准流掩码及失败后原表不变。
3. 用 [waits](native/tests/native-proxy/waits.c) 对照原生 Linux 核对混合等待、重复 FD、无效高号、超时和信号打断。用 [rights](native/tests/native-proxy/rights.py) 验证 EMU 进程经 pidfd 复制后再转发，接收者仍只能拿到匿名对象。
4. 固定初始状态后依次打开一次、dup、创建线程、fork，核对父子表中的号码、标志和共享偏移，`runtime_objects` 始终只比基线多一。再独立打开同一路径应增加第二个对象。覆盖未安装即失败、组长先退出、并发读统计、同号替换和最后一个线程退出。
5. 让 EMU 父进程持有经 pidfd 取得的副本，关闭子进程中的全部相关 FD 并退出子进程。确认 Native 的 FD 登记已清空，绑定和映射按自身生命周期回落，匿名对象仍存活。再复用相同的 FD 号打开其他文件，确认旧副本不能操作新文件。最后关闭外部副本并排空延迟释放，核对两侧计数回到基线。
6. 对比动态程序启动、fork、批量关闭和混合等待的延迟与内存。记录每次打开新增的 Guest 文件对象成本及减少的登记复制开销，完成后更新第 14 节和 [Native README](native/README.md)。

### 15.7 精简 Native 请求状态与响应查找（已实施）

每个绑定同一时刻只向 Guest 提交一轮需要回复的请求。每轮有唯一的 `id`，同一 syscall 的后续交换仍由 `call_id` 关联。按第 13 节保留独立的控制事件、传输窗口和队列容量管理。

#### Host 每个绑定只保存一份请求

以 [Host 传输层](native/module/guest_transport.h)的 `binding.request.req` 为本轮请求，删除 `pending_id` 和整份 `awaiting` 副本。统一由会话锁保护下的状态转换决定哪些操作有效。等待者仍须能安全读取就绪条件。

| 状态 | 进入条件和允许的操作 |
| --- | --- |
| `IDLE` | 无在途请求。发布时写入本轮描述符并转入 `QUEUED` |
| `QUEUED` | 请求已排队或已进入 `session.peek`，尚未确认交付。允许取消按原有顺序将请求移到控制队列。读取失败保留快照和队列额度，禁止提前传输或回复 |
| `AWAITING` | `take_event()` 确认读取成功，核对任务、代次和本轮 ID 后归还队列额度，重置本轮传输标记并登记等待。允许匹配的 PULL、PUSH、映像准备和响应，复制中拒绝并发响应 |
| `ANSWERED` | [模块](native/module/unkernel.c)校验响应并保存结果，结束等待计数并唤醒调用者。拒绝重复响应，调用者取走结果后恢复 `IDLE`。切回 EMU 时仍须阻止信号投向即将退役的 Host 映像 |

保留 `session.peek` 以支持锁外复制和读取重试。激活、取消、退出事件使用独立节点，不能覆盖本轮描述符。`consumed` 只表示输入页可以释放。致命信号或 STOP 可提前结束请求，按其实际状态撤销排队或等待计数，等待在途复制完成后才能释放私有页或复用记录。已取出的旧快照不得重新激活已撤销的请求。

#### Guest 回复直接使用执行中的请求

删除 [Guest 传输实现](https://github.com/vproxy-tools/unkernel-linux/blob/linux-7.3.4/arch/wasm/kernel/native_transfer.h)的 `native_task.round` 及 `native_pull()` 中的整份复制。让 `native_send()`、`native_reply()` 和续传调用方显式传入当前执行栈上的请求，直接用于 `native_needs_push()` 和 `native_transfer()`。先完成当前轮回复，再用下一轮请求更新局部记录。

保留 `native_task.request` 作为异步接收记录。嵌套 `UKN_FAULT` 和 `UKN_STAGED` 使用各自的局部消息，不能覆盖外层请求。`UKN_EMU_WAIT` 延迟回复使用等待程序保存的槽位、代次和请求 ID，不跨调用保存栈指针。取消仍核对本轮 ID、`call_id` 和 syscall 编号。

#### 按目标槽位直接查找响应

将[共享头文件](include/uk_native.h)中 `ukn_response.reserved` 改为目标 `slot`，保持 40 字节布局。回复携带原请求的槽位，包括正常返回、续传、缺页、exec 和等待程序的最终通知。clone 回复中的目标是父线程，`arg` 和 `generation` 仍描述子任务预留，不能用于查找父线程。`self_signal` 只允许出现在 `UKN_RETURN` 中，由 Host 向当前调用线程投递；其余三个保留字节必须为零。

[Runtime](native/runtime/native_spawn.c)原样转交响应。`answer_locked()` 在会话锁内检查槽位范围，调用 `bound_slot()` 查找当前绑定，确认绑定有效、状态为 `AWAITING`、完整请求 ID 一致，再执行原有的传输互斥和 `valid_transition()` 校验。拒绝越界、空槽、旧响应和重复响应，不得改动其他请求或回退到遍历 `s->members`。其他需要枚举整个会话的操作继续保留成员链表。

槽位 0 合法，不能将零值解释为旧格式。

#### 实施与验收

1. 先在现有协议下分别合并 Host 请求状态、删除 Guest 请求副本，按第 15.11 节验证取消顺序、请求编号和传输阶段。
2. 扩展 [queue-session](native/tests/native-proxy/queue-session.c) 和 [signal-session](native/tests/native-proxy/signal-session.c)，覆盖读取失败重试、取消抢先、输入页提前释放、复制中响应、STOP 和迟到的旧快照。对槽位 0、非零高号、错误槽位、同槽复用、错误 ID、跨会话和重复回复，核对合法请求只完成一次，拒绝后原请求仍可完成。
3. 交错测试多轮复制、嵌套缺页、clone 父子槽位、exec 准备及等待程序延迟回复。核对队列、等待计数、绑定和私有页回到基线，对比 16 和 128 任务配置下的响应延迟与每绑定内存。

### 15.8 精简 Native exec 参数传递与映像准备（已实施）

沿用第 15.5 节的准入与回滚规则。Host 在系统调用入口捕获原始路径和参数，Guest 解析脚本及解释器后生成最终参数。两者内容可能不同，须分别管理这两份快照的生命周期。

#### 只在实际执行映像的一侧构造最终参数向量

[Runtime 的 submit_exec()](native/runtime/native_spawn.c) 在交还 vCPU 前校验请求、参数数量、总字节数和 GPA 范围，防止加法及分配长度溢出。将最终字符串连续复制到 `launch_job` 自有内存。异步工作线程不得回读 Guest 地址。

- 首次启动时，Runtime 在 fork 前解析字符串并构造以 NULL 分隔和结尾的 `argv`、`envp`，供子进程调用 `execveat`。保留空字符串、空环境和精确的数量与末尾校验。
- Native → Native 时，Runtime 直接向 `UKN_STAGE_EXEC` 传递快照首地址，删除这条路径的指针数组分配、逐串扫描和对 `job->args[0]` 的依赖。[模块的 stage_exec()](native/module/guest_exec.h) 固定执行文件，复制字符串后独立校验数量、总长、每串的 NUL 终止和 `MAX_ARG_STRLEN`，拒绝尾随数据，再构造向量。模块拒绝时通过 `UKN_STAGED` 返回错误，Guest 在提交前回滚。

#### 统一首次启动与映像替换请求

第 15.5 节移除额外 FD 列表后，在[共享头](include/uk_native.h)中用一个 64 字节的 `ukn_exec` 替换现有的 72 字节 `ukn_exec` 和 96 字节 `ukn_reexec`。由 `kind` 显式选择联合体成员，`UK_YIELD_NATIVE_EXEC` 只接受固定长度。

```c
struct ukn_exec {
    __u64 token, strings_gpa;
    __u32 slot, generation, argc, envc, bytes, kind;
    union {
        struct {
            __u32 streams, reserved;
            __u64 blocked, ignored;
        } launch;
        struct {
            __u64 task, id;
            __u32 arch, nr;
        } replace;
    };
};
```

首次启动只填写 3 位标准流掩码（`streams`，对应 0–2 号 Guest FD）和信号位图，`launch.reserved` 必须为零。替换映像携带原任务和最后一轮输入请求的完整 ID，校验架构与 `execve`、`execveat` 编号的组合。拒绝未知 `kind`、旧长度、非法 `streams` 和无效槽位或代次。删除按长度推断操作的分支和 `launch_job.staged`。工作线程在释放任务前按请求生成完成事件，首次启动失败发 `UKN_LAUNCH_FAILED`，成功仍由模块发 `UKN_EXEC`，替换映像的准备结果仍发 `UKN_STAGED`。保留 Guest 的 `stage_id`，隔离退出或取消后的迟到事件。

#### 按槽位定位待准备的映像

Runtime 将请求中的 `slot`、`generation` 一并传给模块。`ukn_stage_exec` 从 40 字节扩为 48 字节，保留 `task`、`id`、执行 FD 和字符串参数。与第 15.7 节同步更新协议版本、ioctl 编码及尺寸断言，旧格式不得进入新处理路径。

[映像准备](native/module/guest_exec.h)、[传输](native/module/guest_transport.h)和[响应](native/module/unkernel.c)共用会话锁内的基础查找。检查会话、槽位范围、`bound_slot()` 返回的活跃绑定、`AWAITING` 状态和本轮完整 ID。各入口另行核对自己的字段，传输仍检查 `call_id`，clone 响应中的 `generation` 仍属于子任务。

删除 `stage_exec()` 对 `s->members` 的遍历。文件固定、内存分配及用户复制在锁外进行。发布前在锁内重新查找并核对任务、代次、exec 调用和 `exec_sent == exec_total && exec_total > 0`，排除在途传输。每轮最多发布一次，重复准备返回 `EALREADY`。若响应、退出或 STOP 抢先，释放未发布的文件引用和参数，不得写入复用后的绑定。

#### 最后一块输入复制后释放 Host 快照

[guest_exec()](native/module/guest_exec.h) 共用一个循环发送首块及续块。首轮 `UKN_SYSCALL` 报告总长度或错误，收到合法的 `UKN_EXEC_MORE` 后才继续，后续 `UKN_HOST_RESULT` 报告本块长度。保留 `exec_total`、`exec_sent` 和偏移校验。

最后一块复制到独立的 `slot->data` 后，在进入该轮 `exchange()` 前释放原始快照并清空指针，单块输入同样处理。快照构造失败、提前返回、取消和 STOP 路径只释放仍持有的快照。当前轮传输私有页按第 15.16 节在参数传输结束后释放，已准备的映像独立管理。等待 Guest 解析或准备映像期间不得继续持有约 2 MiB 的原始输入分配。

#### 单线程组长直接检查子进程

Host 在 `switch_to_emu()` 中确认调用者是唯一线程且为组长，再检查 `current->children`。跨模式提交前两侧均需复核，覆盖存活子进程、僵尸和 `waitid(WNOWAIT)` 已观察的退出。Native → Native 仍允许保留子进程。多线程父进程 fork 后按子进程自身状态检查。

#### 实施与验收

1. 可先独立验证参数解析与快照释放。第 15.5 节的 FD 和线程准入分别就绪后再删除旧字段和线程遍历。验证旧端在建立会话或配置检查时失败，直接构造错误长度、操作类型和保留字段的请求也会被拒绝。
2. 扩展 [reexec](native/tests/native-proxy/reexec.c) 和 [exec-lifetime](native/tests/native-proxy/exec-lifetime.c)，覆盖首次启动、连续替换、脚本改写、空参数字符串、空环境、单块、恰好满块、跨块和接近上限的输入。注入数量不符、缺少 NUL、尾随数据、超长字符串及无效 FD，检查错误码、原映像可用和重试成功。
3. 覆盖槽位 0、高号槽、同槽复用、错误代次、任务或轮次不匹配、未传完、重复准备、传输与响应竞争、致命信号及 STOP。确认旧事件不能完成新请求，拒绝错误准备后原合法请求仍可完成。按第 15.5 节验证线程退出时的子进程移交、跨模式拒绝、同模式等待和双向 fork + exec。
4. 用屏障停在末块送出后、映像准备完成前，分别核对 Host 原始快照和 Runtime 替换路径指针数组的在用字节为零。单独记录两侧临时分配峰值，确认失败和强停后文件引用、映像、队列与绑定回到基线。

### 15.9 简化 Guest 进程与线程状态、ELF 校验和统计（已实施）

#### 按线程组管理信号路由

在 Guest 的 `signal_struct` 中用 `CONFIG_KW_NATIVE` 保护进程级信号状态。第 15.5 节的 `process_id` 只在这里保存。将[信号转发实现](https://github.com/vproxy-tools/unkernel-linux/blob/linux-7.3.4/arch/wasm/kernel/native_user.c)中的 `changing`、`signal_epoch`、`signallers` 和 `host_killed` 从每线程绑定移到同一处。在 `native_lock` 下发布路由、登记投递和更新交接状态，等待与 Host 调用放在锁外。

| 时机 | 状态和操作 |
| --- | --- |
| 创建与激活 | 新进程初始清零，pthread 共享原状态。首次启动在交接开始时置 `changing`，成功后发布进程编号。fork 子进程在确认 `UKN_CREATE_TASK` 后、唤醒前发布自己的编号。失败不得继承或清除父进程路由 |
| 发送 | 按目标线程组读取路由。跨越 RCU 读区、等待或 Host 调用时持有稳定的 Guest 任务引用，保证其 `signal_struct` 存活。遇到交接则记录 `signal_epoch`，等待变化后重新解析原 PID 引用和权限。投递前增加一次 `signallers`，所有返回路径都归还计数。成功投递 `SIGKILL` 时先置 `host_killed` 再通知排空 |
| 切换与退出 | 跨模式交接先暂停新投递，等待本组在途计数归零，复核致命信号及退出状态。提交或回滚后更新路由、递增代次并唤醒等待者。Native → Native 保留编号。组长先退出时保留存活线程的路由。切到 EMU 或最后一个 Native 线程退出时撤销旧路由，防止迟到结果影响新映像。外层等待程序和父子等待标记按第 15.5 节独立维护 |

交接和排空的等待条件绑定到线程组状态，避免在锁外引用可能已退役的 `native_task.wait`。删除 `native_signal_target()` 的全表选线程、`native_signal_pause()` 的逐线程排空及 `SIGKILL` 成功后遍历同组绑定的逻辑。保留组信号按进程去重、原始投递范围、pidfd 权限检查和跨域 `si_pid = 0`。确认[绑定引用](https://github.com/vproxy-tools/unkernel-linux/blob/linux-7.3.4/arch/wasm/kernel/native_user.c)没有其他锁外使用者后，删除 `native_task.refs` 和 `native_put()`。仍须等 Guest 所有者、Host 任务及等待程序均已脱离才可释放绑定。

#### 共用 ELF 校验代码，两侧独立读取映像

将 [Guest 的 native_validate()](https://github.com/vproxy-tools/unkernel-linux/blob/linux-7.3.4/arch/wasm/kernel/native_user.c) 和 [Host 的 ukn_check_image()](native/module/image.h) 的共同逻辑提取到两侧内核都能包含的头文件。调用者提供本侧文件、ELF 头、目标架构和解释器策略。共用 ELF 类别、字节序、机器类型、文件类型、程序头尺寸和数量校验。读取程序头表及 `PT_INTERP` 前检查偏移加长度是否溢出，拒绝短读、重复解释器、非法长度、内嵌或缺失的 NUL 和白名单外路径。

Guest 使用 `bprm` 和最终执行文件做提交前校验。Host 保留只读普通文件检查、`deny_write_access()` 和映像固定，在禁止写入后从该文件重读 ELF 头及程序头，独立执行同一套校验（普通执行允许白名单解释器，等待程序禁止 `PT_INTERP`）。不得缓存或传递 Guest 的授权结果。保留各入口的错误码、写入限制和文件引用释放时机。

#### 当前线程直接取得 Native 绑定

在 [Guest 的 thread_struct](https://github.com/vproxy-tools/unkernel-linux/blob/linux-7.3.4/arch/wasm/include/asm/processor.h) 中按 `CONFIG_KW_NATIVE` 增加 `struct native_task *native`。让 [native_current()](https://github.com/vproxy-tools/unkernel-linux/blob/linux-7.3.4/arch/wasm/kernel/native_user.c) 直接读取 `current->thread.native`，删除全局锁下的 XArray 遍历。指针仅供当前线程使用，生命周期由绑定的 `owner` 保证。异步事件继续按槽位、代次和请求身份核对。

- [copy_thread()](https://github.com/vproxy-tools/unkernel-linux/blob/linux-7.3.4/arch/wasm/kernel/process.c) 清空复制来的指针。预留子绑定时不得覆盖创建者的指针。首次激活时在进入 Native 用户循环前建立关联，子任务在唤醒前关联自己的绑定。
- Host 创建失败后若需唤醒 Guest 子任务执行退出清理，也须让它能找到自己的绑定。未创建子任务的回滚只撤销预留。Native → Native 成功或提交前失败均保留原关联。
- 退出或切回 EMU 时，在清除所有者和释放绑定前解除关联，只清除仍指向本绑定的指针。Host 提前退出时保留 Guest 清理所需的关联。等待程序不得占用该指针。

#### 两个 Guest 统计接口共用采集函数

让 [native_stats_show()](https://github.com/vproxy-tools/unkernel-linux/blob/linux-7.3.4/arch/wasm/kernel/native_user.c) 和 [native_transport_show()](https://github.com/vproxy-tools/unkernel-linux/blob/linux-7.3.4/arch/wasm/kernel/native_user.c) 调用同一 `native_collect_stats()`。每次读取在 `native_lock` 下遍历一次绑定并返回计数快照，锁外格式化。除第 15.6 节替换的统计项外，保留 `/proc/kw_native_stats` 和 `/proc/kw_native_transport` 的字段名、单位和输出格式，两次读取各取当时的快照。

统一活跃任务的判断，区分创建者暂持的预留、已关联子任务和脱离所有者的等待程序。`pending` 仍按满足排队、调用中或等待程序任一条件的绑定计一次，传输接口分别报告这些计数。保留 `buffers` 与 `buffer_bytes` 字段名（恒为 0），活跃传输帧计入 `private_bytes`。每 vCPU 指标只在读取传输接口时收集。`runtime_objects` 直接读取第 15.6 节的对象计数。

#### 实施与验收

1. 共享 ELF 校验与统计采集可独立实施。用 [dynamic](native/tests/native-proxy/dynamic.c) 和 [exec-lifetime](native/tests/native-proxy/exec-lifetime.c) 覆盖静态、动态、错误架构、畸形程序头和解释器。注入两次校验之间的原地改写及路径替换，验证 Host 校验固定文件、拒绝未授权映像且失败后释放引用。
2. 先接入线程指针，再与第 15.5 节的稳定进程编号一起切换信号状态，最后核对并删除无调用方的引用计数。覆盖挂载启动、pthread、双向 fork + exec、创建失败唤醒、Host 先退出、切换回滚和同槽复用。用 [emu-signals](native/tests/native-proxy/emu-signals.c)、[emu-groups](native/tests/native-proxy/emu-groups.c)、[emu-pidfd](native/tests/native-proxy/emu-pidfd.c) 和 [signal-exec](native/tests/native-proxy/signal-exec.c) 验证组长先退出、交接期间并发投递、`SIGKILL` 抢先、等待程序接管和强停，无漏投、重复投递、悬空引用或永久等待。
3. 用屏障固定创建、阻塞、等待和退出阶段，交叉核对两个统计接口的公共指标。并发读取期间确认信号投递、FD 独占检查和回收不受影响，结束后在用计数回到基线。

### 15.10 移除显式启动、统一挂载绑定与 Host 会话管理（已实施）

#### 移除 `uk_native_spawn` 与阶段策略位，只保留挂载启动

显式启动（`uk_native_spawn`）仅为阶段 1 引导测试使用，Go CLI、Go SDK 和 JS SDK 均只使用 `--syscall-mount`。保留它迫使三端长期维护两套启动接口、大量 `b->runtime != NULL` / `!n->runtime` 分支和四位阶段策略开关。将其移除后，Native 统一为唯一的挂载执行架构：

- **公开接口与 Runtime ABI**：删除 [unkernel.h](include/unkernel.h) 的 `uk_native_spawn()`，删除 [uk_runtime_abi.h](include/uk_runtime_abi.h) 的 `UK_YIELD_NATIVE_READY`、`UK_IMG_FLAG_NATIVE_MOUNT` 和 `UK_BOOT_FLAG_NATIVE_MOUNT`。`UK_IMG_FLAG_NATIVE` 和 `UK_BOOT_FLAG_NATIVE` 直接表示挂载执行。
- **Runtime**：[native_spawn.c](native/runtime/native_spawn.c) 删除 `n->path`、`n->started` 以及 `launch()`、`start_child()`、`open_session()`、`vm_native_join()`、`vm_native_call()` 中的无 `job` 分支。每个 Native 启动都由 Guest `UK_YIELD_NATIVE_EXEC` 提交 `ukn_exec`，经独立会话、降权、信号继承、seccomp 和 `execveat(AT_EMPTY_PATH)` 执行。
- **Host 模块与 Guest**：删除[协议](include/uk_native.h)的 `UKN_BIND`、`UKN_SET_POLICY`、`UKN_PIN_IMAGE`、`UKN_DIRECT_ANON`、`UKN_DIRECT_THREAD`、`UKN_DIRECT_LIBC`、`UKN_DIRECT_RUNTIME`，删除 Host 的 `session.policy`、`binding.policy`、所有 `b->runtime` 空指针判别、无运行库版 `close`/`fcntl` 分支及 `check_empty_path()`，删除 Guest 的 `native_init_task`、`n->streams` 和 `!n->runtime` 分支。[ukn_pin_image()](native/module/image.h) 的策略参数改为 `bool allow_interp`（普通执行为真，等待程序为假）。
- **测试迁移**：将 [run.c](native/tests/native-proxy/run.c) 和 [check.sh](native/tests/native-proxy/check.sh) 改为通过只读挂载导出（`uk_file_add_export` + `vm_native_mount`）启动原有静态 ELF 和线程探针，完整保留标准流、关闭 stdin、早退、强停和 Runtime 崩溃（含 Host UDS 滞留会话 FD）回归。

#### 首次映像固定并入 `UKN_BIND_SLOT`

将 `ukn_bind` 从 12 字节扩为 16 字节，更新 `UKN_BIND_SLOT` 的 ioctl 编码和布局断言。

```c
struct ukn_bind {
    __u32 slot, generation, streams;
    __s32 image_fd;
};
```

`streams` 只接受 3 位标准流掩码（`0..7`，分别对应 Guest FD 0、1、2），高位非零返回 `EINVAL`。`image_fd` 必须有效，禁止省略。模块在 `bind_launcher()` 内校验 launcher 身份、独立 Host 会话（`task_session(current) == task_tgid(current)`）、槽位占用和代次，一律分配 `b->runtime` 并调用 [ukn_pin_image()](native/module/image.h) 执行第 15.9 节的独立 ELF 校验与写入限制。文件读取与分配放在自旋锁外。保留执行 FD 直至 `execveat`，映像引用和写入限制保持到成功激活或失败清理。只有 `sched_process_exec` 确认启动成功才发布 `UKN_EXEC`。任一步失败或 STOP 抢先时，按已取得的资源撤销预留或解绑，释放映像和运行库引用，沿原启动错误通道报告一次。不得遗留活跃绑定或向复用后的槽位投递旧结果。

删除独立的 `UKN_PIN_IMAGE`、对应的二次 `lookup(current)` 和两次 ioctl 之间的状态判断。Native → Native 继续使用 `UKN_STAGE_EXEC`，等待程序保留独立的密封映像校验。

#### 集中检查会话 ioctl 权限

第 15.5 节删除 `UKN_NEW_PLACEHOLDER` 和 `UKN_KILL_SLOT`、上述绑定合并完成后，在 [session_ioctl()](native/module/unkernel.c) 单独分派 `UKN_BIND_SLOT`。保留 launcher 必须是非 owner、单线程组长、已设置 `no_new_privs`、独立会话首进程、尚未绑定以及 owner 仍存活等检查。

其余会话 ioctl 在读取用户参数或更改状态前统一要求 `task_tgid(current) == s->owner`。新控制命令默认受此限制。删除各分支的重复判断，确认 [transfer_window()](native/module/guest_transport.h) 只有该受检入口后再移除其内部重复判断。保留命令自身的参数、状态、任务身份检查，以及 read、write、poll、mmap 和创建会话入口各自的权限检查。

#### 每个 Session 只登记一次 Runtime 所有者

将 [Host 模块](native/module/unkernel.c) 的 `owner_node` 从 `binding` 移到 `session`。`owners` 继续以持有引用的 Runtime TGID 对象为键，允许同一 owner 对应多个 VM。线程查找仍用原有的 `bindings` 哈希，保留每个会话的成员链表和槽位索引。删除 `attach_binding()` 和 `unbind()` 对所有者哈希的逐线程增删。

- 创建会话时在 FD 对外可见前登记，发布失败撤销登记。以 `bind_lock` 同步登记、撤销和 owner 最后一个线程退出，沿用先 `bind_lock` 后会话锁的顺序。哈希可见期间须保证会话存活。
- owner 最后一个线程退出时，对其每个会话调用一次 `stop_session()`，即使仍有继承 FD 或映射也须停止。显式 STOP、owner 退出和文件释放可竞争，停止操作保持幂等。会话文件释放时撤销登记后再放下文件持有的会话引用，不能等最后一个绑定退出才撤销。
- 保留停止时对存活 TGID 的去重和唤醒。已预留但尚无 TGID 的子任务仍由 `on_fork()` 在唤醒前检查停止状态。不得因当前没有绑定而丢失可再次启动的会话。

#### 移除 `UKN_PREPARED_IO` 能力协商与旧版启动探测

三端按第 13.5 节同步升级且不再有显式启动后，预备 I/O 成为新协议的固定能力。删除 [uk_runtime_abi.h](include/uk_runtime_abi.h) 的 `UK_IMG_FLAG_PREPARED_IO` 和 [uk_native.h](include/uk_native.h) 的 `UKN_PREPARED_IO` 协商开关，`ukn_config.features` 改为必须为零的 `reserved` 字段。删除 [open_session()](native/runtime/native_spawn.c) 针对早期 v6 模块清除 `UKN_PREPARED_IO` 重试的分支、创建后对槽位 0 的 `UKN_SLOT_STATE` 探测，以及模块中全部 `s->features & UKN_PREPARED_IO` 判别。保留单次调用因非驻留、部分可访问、向量或超长自动走 `COPY_IN`/`CHECK_OUT` 的常规路径。配置错误直接返回，版本不匹配在创建会话或 Guest 配置检查时失败。废弃的 ioctl 编号不复用。

保留 `start_child()` 在启动错误管道到达 EOF 后对实际槽位的 `UKN_SLOT_STATE` 查询。CLOEXEC 可能先于映像激活，launcher 也可能在激活前死亡。继续用启动记录和退出事件处理快速退出，保留 pidfd 与非阻塞回收路径。

#### 实施与验收

1. 合并绑定、映像固定与权限检查，同步更新 [signal-session](native/tests/native-proxy/signal-session.c)、[queue-session](native/tests/native-proxy/queue-session.c) 和 [waiter-registration](native/tests/native-proxy/waiter-registration.c)（直接使用 `setsid()` 和有效可执行 `image_fd` 绑定）。验证非 owner 控制命令被拒、owner 不能充当 launcher、非法 `streams`、无效 `image_fd`、非零 `cfg.reserved`、旧代次、重复绑定及预留失败重试。验证旧端混用和非法配置均失败，非驻留页和超长缓冲仍自动走普通 `COPY_IN`/`CHECK_OUT` 路径。
2. 用迁移到挂载导出的 [check.sh](native/tests/native-proxy/check.sh)、[挂载执行](native/tests/native-proxy/mount.py)和 [exec-lifetime](native/tests/native-proxy/exec-lifetime.c) 覆盖标准流关闭或重定向、执行文件校验失败、激活前死亡、激活后立即退出、同槽复用和 STOP 抢先。核对错误与成功事件互斥，映像、写入限制和 FD 均释放。
3. 单独验证 owner 登记。覆盖创建失败、空会话再次启动、同一 Runtime 多 VM、不同 owner、遗留 FD 或映射、并发 fork 与 STOP、Runtime 异常退出。扩展 [map-lifetime](native/tests/native-proxy/map-lifetime.py)，确认只停止目标 owner 的会话，其他 VM 继续运行。核对登记、绑定和会话计数回到基线。

### 15.11 精简取消、启动等待与传输状态（已实施）

以下五项沿用第 15.7 节的请求生命周期，无需新增协议字段。先用测试固定事件顺序和唤醒条件，再逐项删除重复状态。

#### 保证原请求先交付，删除 Guest 提前取消缓存

同一轮的 `UKN_CANCEL_SYSCALL` 只能在原请求之后交付。取消可以先于 Guest 线程开始执行，但此时接收端已登记原请求。按以下路径验证该保证。

1. [Host 的 publish_locked()](native/module/guest_transport.h) 在会话锁内将仍在普通队列的原请求移到控制队列尾部，再追加取消通知。已在控制队列中的请求保持原位置。请求已进入 `session.peek` 时优先完成该快照，读取失败后重试同一条。
2. [Runtime 的 receive_events()](native/runtime/native_spawn.c) 保持批内和跨批的 FIFO 顺序。`UK_YIELD_NATIVE_RECV` 依次出队，[Guest 的 receive_work](https://github.com/vproxy-tools/unkernel-linux/blob/linux-7.3.4/arch/wasm/kernel/native_user.c) 串行调用 `native_deliver()`。SMP 下也须先完成上一条登记再投递下一条。
3. 验证顺序后删除 `native_task.cancel_id`、`cancel_call` 和新请求到达时补匹配取消的分支。只对已登记且可取消的 `pending` 或 `in_call` 请求置 `cancelled`。核对槽位、代次、任务、架构、syscall 编号、`call_id` 及取消通知 `result` 中的原请求 ID。保留执行中线程的信号唤醒。过期、错配或没有对应请求的取消不得影响后续调用。

#### Guest 启动复用任务等待队列

首次启动使用已有的 `native_task.wait`，删除 `struct completion started`、初始化及专用等待和完成调用。只对首次启动设置等待状态。可用 `start_error` 的正值表示启动中，零表示成功，负值表示最终错误，避免合法的 `-EINPROGRESS` 被误认成仍需等待。

在 `native_lock` 下只允许首次完成改变启动结果。`UKN_EXEC` 先按第 15.12 节校验架构并写入任务身份，再发布成功。`UKN_LAUNCH_FAILED`、激活前死亡及会话断开均须发布失败并唤醒。同步更新离线清理对启动中任务的判断。用 release/acquire 或同一把锁保证结果及相关字段可见，等待者每次醒来复查条件。先完成再等待、无关唤醒和成功后紧接 EXIT 均不得丢失结果。

#### Host 按请求所在位置记录队列归属

[native_event](native/module/unkernel.c) 删除 `ordinary`。启动、取消、退出和映射释放事件只走控制队列。只有 `binding.request` 需要在仍挂链时记录队列归属。由 [queue_event() 和 withdraw()](native/module/guest_transport.h) 在会话锁内维护，普通请求因取消改入控制队列时先归还普通额度，再更新归属并排入原请求和取消通知。

[peek_event() 和 take_event()](native/module/guest_transport.h) 用 `last_ordinary` 替换 `peek_ordinary` 和 `prefer_control`。取得新快照时记录实际取自哪个队列。确认交付时按该值归还一次额度，之后保留该值供下一次选择。上次取普通请求且两队列均可用时优先控制事件。保留初始选择、暂停普通队列和激活先于首个 syscall 的规则。

节点离开链表后不再读取绑定上的队列归属。读取失败重试同一快照，确认交付、撤回和 STOP 只能有一处归还对应额度。被取消移入控制队列的 `UKN_SYSCALL` 按实际队列记账。

#### 用 Guest 接收记录校验请求编号

第 15.7 节保留的 `native_task.request` 在取走后仍保存最近一次接收的描述符。以 `request.id` 替代 `last_id`，删除独立字段及各分支的重复赋值。在锁内先对旧记录完成检查，再写入已接受的新记录。普通请求、续传、等待请求和独立或嵌套的 `UKN_FAULT` 均须满足原有的编号递增和调用归属规则。拒绝的消息不得推进编号。

`UKN_STAGED` 沿用准备映像时的请求 ID，须同时匹配当前接收记录的 ID 和非零 `stage_id`，通过任务、架构和 syscall 校验后才消费一次。重复或迟到的通知不能回退编号或清掉新一轮的等待。保留独立的 `call_id` 和 `stage_id`，嵌套事件仍按第 15.7 节保护外层执行栈上的请求。

#### Host 用枚举表示本轮已完成的传输

在 [prepare_transfer() 和 transfer_window()](native/module/guest_transport.h) 中用一个枚举替代 `pulled` 和 `pushed`。仅在确认新一轮进入 `AWAITING` 时重置为 `NONE` 并清零 `pushed_len`。复制完成后在会话锁内复核本轮身份和状态，再推进阶段。

| 已完成阶段 | 传输规则 |
| --- | --- |
| `NONE` | 若本轮置位第 15.12 节的 `UKN_REQ_PULL`，允许一次合法的 PULL，直接 PUSH 返回 `EPROTO`。若未置位 `UKN_REQ_PULL`（含 `UKN_FAULT`、`CHECK_OUT` 和无载荷的 `UKN_HOST_RESULT`），禁止 PULL；仅当本轮允许回写且长度合法时允许直接 PUSH |
| `PULLED` | 拒绝重复 PULL。仅当本轮允许回写且长度合法时接受 PUSH，输入已消费或禁止回写的请求（如 `open`）拒绝 PUSH |
| `PUSHED` | 拒绝再次 PULL 或 PUSH。零字节 PUSH 也属于已完成回写 |

重复传输返回 `EALREADY`，复制中仍返回 `EBUSY`。保留 `transferring` 的并发保护、`consumed` 的输入页释放通知和 `pushed_len` 的有效长度校验。[valid_transition()](native/module/unkernel.c) 按响应动作检查阶段及长度。第 15.19 节只回传元数据时要求 `PUSHED` 且 `pushed_len == 0`，不能只凭长度判断已收到元数据。保留无需传输即可返回错误的路径。取消或 STOP 抢先时仍须等复制结束再释放页面。

#### 实施与验收

1. 扩展 [queue-session](native/tests/native-proxy/queue-session.c)，在普通队列暂停且已满时，取消尚未读取的可取消首轮请求。另测原请求已经进入快照后读取失败、跨批重试及与 STOP 竞争。核对原请求先于对应取消、取消仍能绕过普通队列阻塞、两队列额度各归还一次。用 [socket-signals](native/tests/native-proxy/socket-signals.c) 验证 Guest 已登记未执行、执行中及下一轮开始后收到取消的行为。
2. 用 [check.sh](native/tests/native-proxy/check.sh)、[挂载执行](native/tests/native-proxy/mount.py)和 [exec-lifetime](native/tests/native-proxy/exec-lifetime.c) 覆盖先完成后等待、负错误码、激活前死亡、立即退出和离线唤醒。交错执行映像准备、独立及嵌套缺页、续传和同槽复用，注入重复或迟到的 `UKN_STAGED`，核对合法请求仍可完成。
3. 扩展 [signal-session](native/tests/native-proxy/signal-session.c)，覆盖逆序、重复、零长度、短 PUSH、并发传输、输入提前释放及致命信号。确认没有漏唤醒、重复写回或跨轮取消，队列、等待计数、绑定及在用私有页回到基线。

### 15.12 统一 Native syscall 解码与参数传输（已实施）

#### Guest 共用 syscall 解码入口

按原始 syscall 编号返回 Guest 调用号和分派类别。合并 `native_nr()`、[`native_socket_nr()`](https://github.com/vproxy-tools/unkernel-linux/blob/linux-7.3.4/arch/wasm/kernel/native_socket.h)、[`native_wait_nr()`](https://github.com/vproxy-tools/unkernel-linux/blob/linux-7.3.4/arch/wasm/kernel/native_wait.h)、路径编号映射和 `native_is_mmap()` 的识别逻辑。让 `native_call()` 按类别直接分派，取消、预备 I/O 校验和续传共用同一套映射。解码结果只在本地使用，保留线上原始 `nr` 供请求匹配和诊断。

将[旧版 x86-64 路径调用](https://github.com/vproxy-tools/unkernel-linux/blob/linux-7.3.4/arch/wasm/kernel/native_paths.h)的参数重排与编号识别分开。保留 `open/creat`、`dup2`、`pipe`、旧版等待接口的参数差异及原始输出参数位置。`newfstatat` 仍按路径和 `AT_EMPTY_PATH` 区分处理。保留网络配置及各操作的准入检查。未知调用不得直接按原编号进入 Guest syscall 表。

#### 按构建目标固定 Native 应用架构

[Native 内核构建](kernel/build.sh)已区分 x86-64 和 AArch64。Guest 按构建目标选择 Native 应用 ABI，和 [Host 模块](native/module/unkernel.c)的 `APP_ARCH` 一致。文件标志、stat 布局、epoll 步长和解释器选择使用编译期常量。删除 `native_task.arch` 及其启动赋值和线程间传递。EMU 的 AArch64 用户 ABI 保持不变。

保留 `ukn_request.arch` 和第 15.8 节的 `replace.arch`。Guest 在登记任务、解码或更新请求状态前统一校验携带应用 ABI 的事件，拒绝异构输入。保留无应用架构的启动失败通知。[Runtime](native/runtime/native_spawn.c) 先核对本机架构，再用 `SYS_execve`、`SYS_execveat` 校验映像替换请求，删除两套硬编码调用号。

#### Host 共用有界路径快照函数

让[普通路径](native/module/guest_paths.h)、[打开文件](native/module/runtime_files.h)和 [exec 路径](native/module/guest_exec.h)共用一个接收目标缓冲区、容量和用户地址的函数。用 `strncpy_from_user()` 一次复制，成功返回包含 NUL 的长度，未在上限内终止返回 `ENAMETOOLONG`，保留访问错误。各调用者按原规则处理 NULL、空串、目录 FD 和错误顺序。

普通路径直接写入 `slot->data` 中对应的 `PATH_MAX` 区间，删除临时分配、`strlen()`、二次复制和释放。exec 直接写入自身输入快照。打开文件时保留 `openat2` 的 `open_how` 前缀。第 15.21 节在 Host 复制前禁止 open 回写后，直接用 Host 私有页中的唯一文件名快照完成跨轮授权。在该约束生效前保留独立副本。不得重读用户路径或信任对端回写的名称。

#### Host 指明每轮是否 PULL 及输入数据长度

在[共享请求](include/uk_native.h)中将 `type` 和 `arch` 缩为 8 位，留出 `flags` 与 `pad`（`pad` 必须为零），并在末尾 8 字节按事件类型复用：`UKN_FAULT` 携带第 15.13 节的映射令牌，其他事件使用 `prepared` 和 `input_len`。保留 56 字节总长。

```c
#define UKN_REQ_PULL 1U /* Host populated slot metadata/data for this round */

struct ukn_request {
    __u64 id, task, call_id;
    __u32 slot, generation;
    __s64 result;
    __u8 type, arch, flags, pad;
    __u32 nr;
    union {
        struct {
            __u32 prepared, input_len;
        };
        __u64 map_id;
    };
};
```

Host 在发布本轮请求时，仅当确实向 `slot` 写入了元数据或数据供 Guest 读取时置位 `UKN_REQ_PULL` 并填写 `slot->data` 中有效前缀的长度 `input_len`（详见第 15.17 节）；无需传输任何槽位内容时 `UKN_REQ_PULL` 清零且 `input_len == 0`。元数据另按 `ukn_metadata_size()` 传输，普通元数据的有效前缀见第 15.18 节。`UKN_REQ_PULL` 置位且 `input_len == 0` 的请求（如首轮仅含参数/元数据的 `UKN_SYSCALL`）仍只 PULL 元数据。`prepared` 继续表示已确认可访问的标量 I/O 长度。不得把输出容量、上一轮数据长度或任意正的 `result` 当作本轮输入长度。

| 输入 | `UKN_REQ_PULL` 与 `input_len` |
| --- | --- |
| 首轮 `UKN_SYSCALL`（无载荷，如 close、dup、epoll 等待及仅含元数据调用） | `UKN_REQ_PULL = 1`，`input_len = 0` |
| 预备 I/O 与 `COPY_IN` 后的 `UKN_COPIED` | `UKN_REQ_PULL = 1`，写入和发送取实际输入字节数，读取和接收的可写容量不计入输入 |
| `CHECK_OUT` 后的 `UKN_COPIED`、标量 `UKN_HOST_RESULT`、`UKN_FAULT` 及无数据通知 | `UKN_REQ_PULL = 0`，`input_len = 0`。缺页使用联合体的 `map_id`，不读取 `prepared`/`input_len` |
| poll、select、epoll_ctl | `UKN_REQ_PULL = 1`，poll 数组实际字节数、保留空位的三组位图长度、需要事件时的 16 字节传输结构 |
| 路径与打开文件 | `UKN_REQ_PULL = 1`，到最后一个有效字段末尾为止。计入 NUL、`open_how` 前缀、第二个路径的固定偏移及可选时间戳，空隙清零。open 系列按第 15.21 节仅用 `input_len` 表达输入长度 |
| sendfile、splice、copy_file_range | `UKN_REQ_PULL = 1`，固定为 8、16、16 字节，未提供的偏移位置清零 |
| pipe、pipe2、socketpair | 首轮 `UKN_REQ_PULL = 1`、`input_len = 0`；第 15.17 节号码回报成功时 `UKN_REQ_PULL = 1`、`input_len = 8`，失败和写回确认 `UKN_REQ_PULL = 0` |
| exec、消息及套接字选项 | exec 首块与续块 `UKN_REQ_PULL = 1` 取分块长度，最终确认 `UKN_REQ_PULL = 0`。消息 `UKN_MSG_IN` 回报 `UKN_REQ_PULL = 1` 取本轮发送数据长度，`UKN_MSG_OUT` 确认 `UKN_REQ_PULL = 0`。套接字选项按第 15.19 节只使用数据区，`UKN_REQ_PULL = 1`，设置取完整输入长度，查询为零 |

替换 [Guest 的 native_pull_size()](https://github.com/vproxy-tools/unkernel-linux/blob/linux-7.3.4/arch/wasm/kernel/native_user.c)，删除按 syscall 猜测长度及默认拉取 64 KiB 的分支。Guest 仅在 `req->flags & UKN_REQ_PULL` 置位时执行 `native_pull()`。Host 在发布前检查长度和初始化范围，[传输层](native/module/guest_transport.h)要求 PULL 长度与已发布值一致。Guest 校验上限、固定结构尺寸、分块边界和变长字段范围后才能使用数据。保留短传输后的窗口清理和跨轮仍需使用的私有数据，禁止读取上轮残留字节。

#### Guest 由实际处理函数标记元数据回传

在 Guest 本轮局部结果中增加是否需要回传元数据的标记，每轮初始化为否。处理函数在产生 Host 需要的输出时置位。更新 [native_needs_push()](https://github.com/vproxy-tools/unkernel-linux/blob/linux-7.3.4/arch/wasm/kernel/native_transfer.h)，删除按整个 Socket 或等待类别无条件 PUSH 的判断。该标记不进入共享协议，也不跨轮继承。

- 普通 `UKN_RETURN` 有数据或标记置位时执行一次 PUSH。只有元数据时长度为零。仅返回整数的 bind、listen、shutdown、epoll_ctl 等操作省去回传。
- 即使返回零字节或错误，也要检查地址、选项长度、剩余超时、文件偏移、批量部分成功及延迟错误。等待结果和套接字输出按第 15.19 节区分数据、元数据与用户写回。保留零长度数据报、`MSG_TRUNC`、`SIGPIPE` 和信号中断语义。
- 地址复制及消息写回仍按动作传回所需元数据和数据。成对 FD 按第 15.17 节只拉取初始参数和预留号码。单条与批量消息共用第 15.18 节的传输顺序。保留第 15.11 节的阶段及输出长度校验。输入已消费且禁止 PUSH 的轮次不得额外回传。

#### 实施与验收

1. 先在原协议下统一解码、架构校验和路径复制。对照两个平台的原始编号、参数及输出位置，覆盖旧版接口、未知调用、错误架构和挂载权限差异。用 [paths](native/tests/native-proxy/paths.c) 和 [reexec](native/tests/native-proxy/reexec.c) 检查 NULL、空路径、长度边界、跨页故障、双路径、脚本及快照后改写。
2. 断言请求大小、字段偏移和枚举取值范围。即使总长相同也须拒绝旧版。扩展 [signal-session](native/tests/native-proxy/signal-session.c)，验证短读、越界、错报长度、零长度元数据、长短输入交错和同槽复用。错误传输不得推进阶段或泄露旧数据。
3. 逐类切换元数据标记，用 [sockets](native/tests/native-proxy/sockets.c)、[socket-options](native/tests/native-proxy/socket-options.c)、[messages](native/tests/native-proxy/messages.c) 和 [waits](native/tests/native-proxy/waits.c) 核对返回值、错误码及实际写回内容。验证纯整数结果不再 PUSH，需要回传的空数据结果仍完成一次 PUSH。
4. 按相同负载对比路径、poll、epoll 和套接字调用的传输次数、字节数和延迟，核对 x86-64 旧版系统调用的兼容行为及 EMU 回归。

### 15.13 精简 Host FD 分派、阻塞发送、映射缺页与绑定生命周期（已实施）

#### Host 按同一份 FD 快照选择处理路径

将 [runtime_call()](native/module/runtime_files.h)、[guest_fd_call()](native/module/guest_fds.h) 和 [proxy_call()](native/module/unkernel.c) 对单个 FD 的分类与取引用合并。先按调用确定 FD 参数位置，例如文件映射用 `args[4]`。在 `fd_lock` 保护下沿用 `published_file()` 的发布等待规则，每次分派只取得一份已发布的对象快照。

- 普通 Guest FD 须匹配本会话占位文件。将同一引用交给后续处理，包括 [guest_mmap()](native/module/guest_mmap.h) 和 [guest_ifreq()](native/module/guest_socket.h)，删除先释放再按号码查找的分支。
- 运行库 FD 同时固定 `struct file` 和对应的 `runtime_fd` 登记项。按第 15.21 节，无需路径快照的纯 Host 操作在分配请求页前完成。保留真实文件操作及权限限制。未发布、无效或未授权的 FD 按原调用规则返回错误，禁止换一条路径重新查找同号文件。
- 统一释放快照引用，不持有 `fd_lock` 等待 RPC 或阻塞 I/O。保留 `F_GETFD` 对描述符和 CLOEXEC 位的同步读取、第 15.6 节的 `replacing` 保护及修改前的 `fd_matches()` 和登记项复核。多 FD 操作分别固定各自的对象，路径解析和匿名映射沿用各自的准入规则。

#### sendto 与 write 共用输入提前释放机制

扩展 [input_consumed()](native/module/guest_transport.h)，让预备发送和经 `UKN_COPIED` 续传的 `sendto` 都在最后一次输入 PULL 成功后沿用普通写入的释放逻辑。非预备首轮仍须保留缓冲区供 `UKN_COPY_IN` 使用。Host 将返回值校验所需的可访问长度、标志和参数保存在缓冲区之外，释放后只接受标量结果，禁止再次访问旧 `slot` 或接受 PUSH。

[Guest 发送路径](https://github.com/vproxy-tools/unkernel-linux/blob/linux-7.3.4/arch/wasm/kernel/native_socket.h) 固定套接字，复制目的地址和标志后，直接以 `slot->data` 构造 `ITER_KVEC` 调用 `sock_sendmsg()`（遇到部分可访问故障时仍经临时用户映射回退），不再复制到额外的任务私有内核临时缓冲区；`n->frame` 与套接字引用保留至发送完成并由主循环统一释放（取消、错误和退出同样统一清理）。保持空数据报、TCP 部分发送、数据报完整性、`MSG_NOSIGNAL` 和 `SIGPIPE` 语义。`recvfrom`、消息批次和仍须回传元数据的调用同样直接在 `slot->data` 上操作。

#### 缺页请求直接携带映射令牌

[mapping_fault()](native/module/guest_mmap.h) 将映射令牌随本轮 `UKN_FAULT` 传给发布函数，写入第 15.12 节请求的 `map_id`，且不置位 `UKN_REQ_PULL`。`result` 继续携带文件绝对字节偏移。保留独立请求 ID、`call_id`、槽位和代次，`UKN_DROP_MAP` 仍用 `result` 传递令牌。直接删除 `binding.map_id` 和 `ukn_slot.map_id`（不保留清零占位，第 15.18 节同步收紧元数据前缀）。

1. 两端先判断事件类型再访问联合体。缺页绕过普通请求的 `prepared`、`input_len`、`ukn_metadata_size()`、输入消费及预备 I/O 判断。令牌的高低位均不得影响传输长度或取消条件。
2. [Guest 缺页处理](https://github.com/vproxy-tools/unkernel-linux/blob/linux-7.3.4/arch/wasm/kernel/native_maps.h) 直接从请求读取令牌，核对映射归属、偏移与文件引用。删除获取令牌的 PULL、`native_transfer()` 的令牌输出参数及 [transfer_payload()](native/module/guest_transport.h) 的令牌回传分支。文件读取使用独立私有页，阻塞期间不持有共享窗口。
3. 按第 15.11 节的统一传输规则，`UKN_FAULT` 未置位 `UKN_REQ_PULL`，拒绝 PULL，且只有持有本轮缺页目标页的活跃绑定允许从 `NONE` 直接 PUSH 恰好一页，不复制外层元数据。成功回复必须已有一次完整 PUSH，读取失败可以直接回复负错误码。拒绝短页、重复 PUSH 和过早成功回复，错误传输不推进阶段。保留取消、STOP 和在途复制的互斥。

#### 缺页私有页只清零未读取的尾部

将 [native_fault()](https://github.com/vproxy-tools/unkernel-linux/blob/linux-7.3.4/arch/wasm/kernel/native_maps.h) 的页分配改为 `native_alloc_frame(PAGE_SIZE, false)`。保留 `native_read_fault()` 循环读取和累计有效长度。完整读取覆盖整页，短读后到达 EOF 时只清零剩余尾部。首字节即 EOF、读取错误或令牌无效时不 PUSH，沿用失败处理。任何成功传回的页面必须已逐字节初始化。其他请求缓冲区及共享窗口的清理规则不变。

#### Host 用一个状态表示绑定生命周期

在 [binding](native/module/unkernel.c) 中用枚举替换 `active`、`dead`。该状态独立于第 15.7 节的请求状态和第 15.11 节的传输阶段。会话锁内完成转换，保留重定向入口等锁外读者所需的可见性保证。

| 状态 | 进入和退出条件 | `UKN_SLOT_STATE` |
| --- | --- | --- |
| `RESERVED` | 已占用索引，含尚未取得 TGID 的子任务以及等待首次 exec 的 launcher。创建失败直接撤销，STOP 与 `on_fork()` 仍按第 15.10 节配合 | 1 |
| `ACTIVE` | 首次映像激活或子绑定在唤醒前发布。允许处理匹配请求。同一绑定替换映像时保持激活 | 2 |
| `EXIT_PENDING` | 活跃任务退出后已排入 EXIT，拒绝新请求。读取失败保留事件和槽位，确认交付或 STOP 清理后释放索引并按原有引用计数回收绑定 | 2 |

空槽对外返回 0。保留 XArray 对已用代次的记录、发布前分配失败的回滚和 RCU 释放规则。会话已停止时解绑直接清理，禁止再排入 EXIT。启动查询仍须区分激活前失败与激活后立即退出。

[绑定](native/module/unkernel.c)继续用原有引用计数协调解绑、EXIT 交付和 STOP。`EXIT_PENDING` 限定可接受的操作，绑定的存活期仍须覆盖锁外清理、读取重试和 RCU 读者。

#### 实施与验收

1. 按第 15.6 节的 FD 发布规则，用 [runtime-dup](native/tests/native-proxy/runtime-dup.c)、[file-ops](native/tests/native-proxy/file-ops.c) 和 [process-races](native/tests/native-proxy/process-races.c) 交错测试 mmap、ioctl、close、dup2 和同号复用。验证只使用已固定的对象，迟到的修改不能影响新登记，引用最终释放。
2. 在 [sockets](native/tests/native-proxy/sockets.c)、[socket-signals](native/tests/native-proxy/socket-signals.c) 和 [压力测试](native/tests/native-proxy/pressure.py) 中分别触发预备及非预备发送。用屏障确认发送已阻塞，检查两侧在用请求缓冲区已释放，再由 VM 内线程解除阻塞。覆盖空数据报、部分可访问输入、短发送、取消及断连，核对结果和信号次数。
3. 与第 15.12 节同步升级缺页协议。扩展 [maps](native/tests/native-proxy/maps.py)、[map-lifetime](native/tests/native-proxy/map-lifetime.py) 和 [signal-session](native/tests/native-proxy/signal-session.c)。覆盖高低位均非零的令牌、错误归属、整页、非零填充页上的短读、EOF、嵌套缺页、映射移动与释放、错序传输及强停。隔离单次成功缺页，核对两端只计一次传输和一页数据，外层请求不变。
4. 单独切换绑定状态，用 [queue-session](native/tests/native-proxy/queue-session.c) 和 [exec-lifetime](native/tests/native-proxy/exec-lifetime.c) 覆盖未绑定 TGID 的预留、失败重试、快速退出、EXIT 读取失败、槽位复用及 STOP 竞争。覆盖解绑仍在清理时复用槽位的情形，核对代次和单次回收。

### 15.14 精简占位文件状态、Guest FD 操作与进程创建（已实施）

#### Host 占位文件固定为无状态令牌，删除 `update_stream()`

普通 Guest FD 的 `F_GETFL`、`F_SETFL` 和实际 I/O 共用 Guest 真实文件的状态，Host 侧从未读取占位文件的 `f_flags`。第 15.10 节移除显式启动且不再镜像 `O_NONBLOCK`、`O_APPEND` 后，[update_stream()](native/module/unkernel.c) 已无调用方，直接删除。`new_placeholder(s)` 去掉 `flags` 参数，固定以 `O_RDWR` 创建占位文件。`guest_install` 只保留 `bool cloexec`（或仅传 `O_CLOEXEC`），删除 [Host 复制、套接字、打开和成对路径](native/module/guest_fds.h) 对占位文件 `O_ACCMODE`、`O_RDONLY`/`O_WRONLY` 和 `source->f_flags` 的读取与透传。

保留每个占位文件的身份复核、`O_CLOEXEC` 初始化及 `F_SETFD` 同步。Host 外部读取 `/proc/<pid>/fdinfo` 时，占位文件的状态标志不保证反映 Guest 文件的实时状态。[真实 Host 运行库文件](native/module/runtime_files.h) 仍由 Host 处理 `F_SETFL`，复制后继续共享文件状态。

#### Guest 按创建类型准备 runtime

完成第 15.5 节的创建分类和拆表删除、第 15.6 节的占位文件替换后，[native_clone()](https://github.com/vproxy-tools/unkernel-linux/blob/linux-7.3.4/arch/wasm/kernel/native_user.c) 直接按线程或进程分支，删除独立的 `snapshot` 判断。线程沿用父任务的 runtime 引用。进程在取得父表互斥锁前调用 `native_runtime_alloc(n->runtime->family)`，为独立表分配 runtime 并引用同一启动树。分配失败直接释放预留。

删除 `native_copy_runtime()` 和仅处理 `uk_native_restore_fds()` 失败的 `rollback` 分支。保留 `copy_process()` 失败时的解锁与资源回收。已创建 Guest 子任务但 Host 创建失败时，仍按 `created_tid` 判断，清除创建者关联并唤醒 `TASK_NEW` 子任务一次，让它自行退出。

**保留两侧快照同步。** Guest 从复制 FD 表前持锁，保留 `fork_locked` 和 `uk_native_install_fd()` 的发布互斥。收到 `UKN_CREATE_TASK` 确认创建后即可解锁，不能等到 vfork 父线程收到 `UKN_HOST_RESULT`。失败路径只释放仍持有的锁。Host 保留 `copying` 和 `finish_fd_copy()`，保护运行库登记与真实 FD 表的复制。否则 Guest 跳过空预留位后，另一线程可能在 Host 复制前完成安装，导致子进程仅在 Host 继承该 FD。

#### Guest 共用号码校验和精确预留

将 open、socket、accept 和 epoll 创建中重复的 `UKN_INSTALL_FD` 回报检查合并。负错误码原样返回，超过 `INT_MAX` 返回 `EOVERFLOW`，通过检查后才能缩窄类型。新号码统一由 `uk_native_reserve_fd()` 检查限额并精确预留，禁止改选空号。保留各调用点的顺序和错误语义。

- open 在 `uk_native_openat()` 内校验参数后预留，避免提前改变错误优先级。阻塞的 FIFO 打开和 accept 等待期间释放表互斥锁，最终安装仍与 fork 互斥。
- [pipe 和 socketpair](https://github.com/vproxy-tools/unkernel-linux/blob/linux-7.3.4/arch/wasm/kernel/native_rights.h) 按第 15.17 节分别校验两个号码，再共用精确预留。删除 `native_reserve_number()` 的任务参数和 XArray 查询，保留越界、重复号码检查和整对撤销。
- `dup*` 保留指定号码、下界及协议错误检查。同号操作和覆盖已打开目标按第 15.6 节处理，不能对已打开目标走空号预留。

#### Guest close_range 复用 FD 回报路径

按第 15.5 节校验区间、标志和两侧 `CLOSE_RANGE_UNSHARE` 准入条件。拆表和运行库索引移除后，[native_close_range()](https://github.com/vproxy-tools/unkernel-linux/blob/linux-7.3.4/arch/wasm/kernel/native_user.c) 在表互斥锁内调用 `native_fd_report(n, req, UKN_CONTINUE_REPORT)`。仅在 Host 返回零时直接调用 `uk_native_close_range()`，传入 CLOEXEC 选择。删除 `native_apply_range()`、临时表清理及独立的通信失败分支。正常返回由调用方解锁，传输失败由回报函数解锁并执行退出处理，不能重复解锁或重试关闭。

#### exec 沿用原有互斥范围

删除拆表和运行库索引后，[native_exec_files()](https://github.com/vproxy-tools/unkernel-linux/blob/linux-7.3.4/arch/wasm/kernel/native_reexec.h) 仍在同一临界区内完成继承复核、向 Host 请求提交及 CLOEXEC 清理。保留失败回滚和锁序检查。独占准入无需再派生一套提前解锁规则。

#### 实施与验收

1. 单独移除 Host 占位文件状态镜像。用 [files](native/tests/native-proxy/files.c)、[sockets](native/tests/native-proxy/sockets.c) 和 [runtime-dup](native/tests/native-proxy/runtime-dup.c) 验证复制后交替修改追加和非阻塞状态，核对真实 I/O、逐 FD 的 CLOEXEC 和同号替换后的迟到请求。
2. 用 [process-races](native/tests/native-proxy/process-races.c) 在阻塞打开或 accept、Guest 复制、最终安装和 Host 复制之间设置屏障，验证子进程两侧继承结果一致。覆盖分配失败、Host 创建失败、pthread、fork、vfork 和 spawn，核对单次唤醒、解锁和资源释放。
3. 用 [rights](native/tests/native-proxy/rights.py) 和 [unshare](native/tests/native-proxy/unshare.c) 覆盖越界、限额耗尽、第二个号码预留失败、同号替换、共享表拒绝、独占表成功及通信中断。核对错误码、旧目标和剩余预留。
4. 最后验证 exec 持锁范围。用 [exec-threads](native/tests/native-proxy/exec-threads.c)、[exec-shared](native/tests/native-proxy/exec-shared.c) 和 [signal-exec](native/tests/native-proxy/signal-exec.c) 覆盖准入拒绝、双向 fork + exec、同模式替换、待发布冲突、并发信号和提交前失败。失败后原映像、FD 与信号仍可用。

### 15.15 统一 Native → EMU 交接，精简信号查找和旧映射清理（已实施）

#### 在 Guest 提交前由 Host 确认切换

Native → Native 继续走映像准备和 `UKN_CONTINUE_REPORT`。Native → EMU 分两步完成，先确认线程组条件，再在提交前确认交接。非根进程仍由原 Host 子进程执行模块内置只读 shmem [等待程序](native/module/guest_exec.h)。

1. Guest 解析脚本并确定最终 ELF 后，只对 EMU 目标发送 `UKN_CHECK_EMU`。Host 拒绝有活跃同组线程的请求，等待正在退出的同组线程完成，并将已排队的 EXIT 排在确认之前。Guest 等待相应代理线程退出，在 [begin_new_exec()](https://github.com/vproxy-tools/unkernel-linux/blob/linux-7.3.4/fs/exec.c) 越过不可回退点前暂停本组信号路由，排空在途投递，完成本侧准入和复核。非根进程先固定本次等待所需的 Guest TGID 和原启动树身份，使 vfork 父线程恢复后能立即发信号。不得覆盖外层等待程序。
2. Guest 用成功预检的请求 ID 回复 `UKN_SWITCH_EMU`。[Host](native/module/unkernel.c) 仅在本轮 exec 输入完整且没有已准备的 Native 映像时接受，拒绝错序、重复和携带额外数据的响应。由 [Host 执行 exec 的线程](native/module/guest_exec.h) 复核组长与线程数、FD 表独占、预留及继承限制、子进程、线程和共享 pending 集合。按本会话的 `process_id == family_id` 判断启动树根，Guest 不指定 Host 的处置方式。
3. 按下表交接。Guest 核对绑定、代次、调用和本轮请求 ID，按本侧启动树身份验证结果。任何旧绑定的 EXIT 均不能影响新映像。

| Host 结果 | Guest 和 Host 后续动作 |
| --- | --- |
| 准入拒绝或安装等待程序在可回退阶段失败 | 返回负错误的 `UKN_HOST_RESULT`，按原错误完成调用。两侧撤销本次临时登记，恢复原信号路由和映像，保留原 FD、子进程和待处理信号 |
| 根进程通过 | Host 返回零值 `UKN_HOST_RESULT` 后等待，禁止恢复旧用户代码。Guest 成功安装 EMU 映像后向该轮请求回复 `UKN_RETURN(0)`，Host 退役。根进程无需安装或提前完成任何等待程序 |
| 非根进程通过 | Host 在唤醒 vfork 父线程前发布等待程序的信号路由，成功执行密封映像后发送 `UKN_EMU_WAIT`。Guest 登记本轮等待请求并提交 EMU，直到最后一个线程退出才按第 15.5 节回复终态。切回 Native 不结束外层等待 |

**信号和失败边界。** Host 最终复核与停止向旧映像投递必须同步，不能在两者之间留下投递空隙。交接前已到达的信号纳入复核。交接期间受代理控制的新投递等待结果，按第 15.9 节的 `signal_epoch` 重新定位并复核权限，成功后由 Guest 接收，回滚后由原路由接收。等待期间释放会话锁、信号互斥锁和自旋锁。单独验证 Host 直接到达的信号与致命退出，不能只依靠代理暂停或丢弃已排队信号。

根进程以 Host 成功确认切换、非根进程以 Host 成功替换为等待程序作为不可回退边界。Guest 收到成功结果即标记不可回退，再继续安装映像。成功后安装失败、结果不匹配或通信中断导致提交状态无法确定时，按第 10.1 节终止受影响的执行并解除对端等待，禁止返回旧程序。保留 STOP、等待程序丢失和迟到通知的清理。

#### 删除 exec 输入中的任务状态快照

先验证统一交接及 Host 最终复核，再删除 [ukn_exec_input](include/uk_native.h) 的 `task_state`、`UKN_EXEC_SINGLE`、`UKN_EXEC_CHILDREN` 和 Guest 执行上下文中的副本及判断。保留 `snapshot_exec()` 对路径、参数、信号屏蔽字、显式忽略集合的捕获。仅在跨模式时检查子进程，Guest 仍独立检查本侧状态。输入头从 48 字节缩为 40 字节，同步更新 [Runtime 尺寸断言](native/runtime/native_spawn.c)、分块偏移和边界测试。

#### 等待程序按槽位转发信号

[signal_member()](native/module/guest_process.h) 在锁内从已命中的同树等待绑定一次取出目标 `slot`、`generation` 和完整 `task`，锁外发送。沿用转发 kill 的元数据，`args[0]` 和 `args[2]` 分别携带目标槽位和代次，`args[1]` 保留信号，`result` 保留目标任务编号。请求头的槽位及代次仍属于发送者。普通 Host 本地投递不变。

[native_waiter_kill()](https://github.com/vproxy-tools/unkernel-linux/blob/linux-7.3.4/arch/wasm/kernel/native_reexec.h) 在缩窄字段前检查范围，按槽位查找并核对代次、任务、等待目标和发送者所属启动树，删除全表扫描。允许目标已发布但尚未收到等待请求 ID 的交接窗口。锁内取得稳定的 TGID 引用，锁外沿用 Guest 权限检查和信号路由。过期或跨树目标返回 `ESRCH`，禁止按数值 PID 重查。保留信号零检查和跨域 `si_pid = 0`。

#### 进程组投递沿用原有快照

[进程组投递](https://github.com/vproxy-tools/unkernel-linux/blob/linux-7.3.4/arch/wasm/kernel/native_user.c) 保留现有快照、进程去重和错误合并顺序。按第 15.9 节从线程组取得路由。保持本地投递相对 fork 的顺序，跨域投递与交接等待仍在 `tasklist_lock` 外执行。

#### 集中处理 exec 旧映射失效

先统一 [native_reexec_call()](https://github.com/vproxy-tools/unkernel-linux/blob/linux-7.3.4/arch/wasm/kernel/native_reexec.h) 与退出路径对旧地址空间的判断，再删除为 Guest vfork 共享地址空间而提前执行的 `native_unmap()`。区分映像提交结果和映射归属。`current->mm` 改变只说明旧地址已经失效，不能单凭它认定 exec 成功。

- 仍在原地址空间且可回退时，只用 `kvfree()` 释放本次内核参数块 `ctx.map`。
- 地址空间替换后，`ctx.map` 与 exec 地址空间无关，在各出口统一由 `kvfree()` 释放（任务已不再持有持久的 `n->buffer`）。成功返回、部分安装失败及致命退出均不得按旧地址执行 munmap。保留成功 exec 的入口寄存器，避免走普通 syscall 重启处理。

#### 实施与验收

1. 拒绝旧端混用、旧动作、错误长度、错误分支及重复确认。用 [exec-emu](native/tests/native-proxy/exec-emu.c)、[child-emu](native/tests/native-proxy/child-emu.c) 和 [waiter-lifetime](native/tests/native-proxy/waiter-lifetime.c) 验证根进程、非根进程、跨模式往返、vfork 父线程恢复以及外层等待只完成一次。测量根进程新增往返的延迟。
2. 用 [signal-exec](native/tests/native-proxy/signal-exec.c) 在快照后、最终复核前后、确认后提交前和回滚时分别注入信号、退出及断连。覆盖阻塞信号、实时队列、连续两次 exec、`SIGKILL`、STOP 和等待程序安装失败。核对可回退失败后原信号可消费一次，不可回退失败后没有旧程序继续运行或对端永久等待。
3. 用 [emu-signals](native/tests/native-proxy/emu-signals.c)、[emu-groups](native/tests/native-proxy/emu-groups.c) 和 [emu-pidfd](native/tests/native-proxy/emu-pidfd.c) 验证等待程序刚发布、错代次、同槽复用、跨树、组长先退出、混合模式群发、并发 fork 和容量边界。对照原路径检查投递对象、次数、权限及错误码。
4. 用 [reexec](native/tests/native-proxy/reexec.c) 和 [exec-lifetime](native/tests/native-proxy/exec-lifetime.c) 覆盖切换前失败、切换后失败、新旧映射同址和连续替换。检查新映像及后续 syscall 缓冲区仍可访问。

### 15.16 精简 exec 传输、Host 调用状态和 Runtime 通知（已实施）

#### exec 最终确认只交换描述符

第 15.8 节的原始参数快照、两侧各 68 KiB 的传输缓冲区和已准备的映像分别管理。首块和 `UKN_EXEC_MORE` 请求的续块仍按第 15.12 节传输，核对总长、偏移和实际分块长度。最后一块仍需完整交付。

- [Guest](https://github.com/vproxy-tools/unkernel-linux/blob/linux-7.3.4/arch/wasm/kernel/native_reexec.h) 在 `native_exec_read()` 完成、输入已复制到独立内存后释放并清空 `n->frame`，后续解析不得再引用原槽位。保留局部请求、调用编号和映像准备所需的请求 ID。
- [Host](native/module/guest_exec.h) 在最后一块的 `exchange()` 收到合法的提交或切换动作、确认没有在途传输后调用 `release_private()`，在替换映像或等待 Guest 提交前清空 `b->data`。删除等待程序路径的重复释放。提前失败、取消、断连和 STOP 仍由持有者清理一次。
- Native → Native 和第 15.15 节的 Native → EMU 最终 `UKN_HOST_RESULT` 只携带成功或错误结果，`UKN_REQ_PULL = 0`、`input_len = 0`。按第 15.17 节统一规则，Guest 跳过 PULL，Host 拒绝该轮 PULL（且 `b->data` 已释放，亦拒绝 PUSH）。继续检查预期动作、结果、槽位、代次、调用及请求 ID。参数续块则置位 `UKN_REQ_PULL = 1` 并填写 `input_len`。

#### Host 本地进程查询跳过请求缓冲区，删除 `host_getpgid`/`host_getsid` 符号探测

在 [proxy()](native/module/unkernel.c) 分配私有页前分派由 [Host](native/module/guest_process.h) 独立完成的 `getppid`、`getpgid` 和 `getsid` 查询。保留启动树隔离、稳定 PID 引用和 STOP 退出处理。纯查询不占用 68 KiB 缓冲区，不消耗下一次请求分配的故障注入。将查询与 `kill` 分开，后者可能向等待程序转发，仍须在群发产生副作用前备好传输空间。

`group_query()` 在 `rcu_read_lock()` 内通过 `find_get_pid()` 和 `native_family_member()` 确认目标属于同一启动树（同享已降权凭证）后，直接返回 `pid_vnr(task_pgrp(target))` 或 `pid_vnr(task_session(target))`（`number < 0` 或目标已退出返回 `-ESRCH`），与同文件的 `getppid` 保持一致。删除 `host_getpgid`、`host_getsid`、`init_group_queries()` 的未导出符号探测及 `guest_process.h` 中 `pt_regs` 复制与 `invoke_native()` 调用。

#### 预备 I/O 长度只在本次调用内保存

让 `prepare_resident_io()` 返回完整可用的长度，探测失败或不适用时返回零。普通标量 I/O 和 [sendto、recvfrom](native/module/guest_socket.h) 用局部变量保存该值，随首轮 `UKN_SYSCALL` 写入 `request.prepared`。删除 `binding.prepared` 和代理退出时的清零。保留协议字段及成功预备次数统计。

[发布与等待](native/module/guest_transport.h) 按当前轮的类型和预备长度判断取消及传输范围，调用方用自己的局部长度校验最终结果。续传不能继承首轮的预备长度，嵌套 `UKN_FAULT` 不读取该字段，也不能覆盖外层副本。保留第 15.12 节对 `input_len` 和输出容量的区分，以及最终写回时对用户地址失效的处理。

#### 合并 Host 映像替换路径

[replace_image()](native/module/guest_exec.h) 为 Native 映像和等待程序安装临时 CLOEXEC FD，固定并校验映像，再通过 `execveat` 按 FD 执行。失败时关闭临时 FD 并撤销参数映射。保留跨模式独占检查、`no_new_privs`、[写入限制和 ELF 校验](native/module/image.h)及等待程序注册时的密封文件校验。

失败时只撤销本次仍持有的临时 FD 和映像引用。成功时临时 FD 已由 CLOEXEC 关闭，保留关闭计数、`prune_exec_files()` 和 `sched_process_exec` 的映像身份核对。已安装映像与预期不符时终止执行，不能回到旧映像。首次启动仍按第 15.10 节单独激活。

#### 在绑定时统一验证 Host 会话

launcher 继续在 [launch()](native/runtime/native_spawn.c) 调用 `setsid()`。第 15.10 节移除显式启动后，所有绑定都在发布前验证 `task_session(current) == task_tgid(current)`，失败直接拒绝绑定。后代只能继承隔离或建立自己的会话，删除 `binding.own_session`、`on_fork()` 中的传播和 [进程组调用](native/module/guest_process.h) 中的重复判断。保留启动树成员检查、Linux 的会话和进程组权限检查及同树信号范围。

#### Runtime 入队共用 IRQ 判断

[receive_events() 与 launch_jobs()](native/runtime/native_spawn.c) 共用入队逻辑，在 `n->lock` 内判断队列是否从空变为非空，解锁后再触发 IRQ。批量读取合并为一次通知，启动失败和 `UKN_STAGED` 也遵守同一规则。保留错误通知，溢出、读错误或协议错误不能因队列已非空而漏报。

Guest 接收线程持续取到 `EAGAIN`。最后一次判空与生产者入队由同一把锁串行化，覆盖工作线程即将返回时又有新事件的情况。保留接收上限、为启动结果预留的空间、消费者释放容量时的唤醒和 STOP 处理。保留错误管道 EOF 后对实际槽位的 `UKN_SLOT_STATE` 查询。

#### 删除嵌套缺页专用统计

删除 [Host 绑定](native/module/unkernel.c) 的 `in_proxy`、代理进出时的赋值、`COUNTER(nested_faults)` 和 [mapping_fault()](native/module/guest_mmap.h) 中的条件计数。保留 `guest_faults` 总计数、映射及私有页统计。同步从 [maps.py](native/tests/native-proxy/maps.py) 和 [verify.sh](native/tests/native-proxy/verify.sh) 的采集列表移除 `nested_faults`，用下述行为测试替代专用计数断言。

保留第 13 节和第 15.13 节的嵌套缺页处理。复制应用缓冲区仍可能访问尚未驻留的 Guest 文件映射。保留独立缺页目标页、递归缺页保护、请求与父调用关联、外层等待时处理缺页及恢复原复制进度的逻辑。不得以删除统计为由取消按需分页或在等待文件 I/O 时占用共享窗口。

#### 实施与验收

1. 与第 15.12、15.15 节同步验证 [reexec](native/tests/native-proxy/reexec.c)、[exec-lifetime](native/tests/native-proxy/exec-lifetime.c) 和 [waiter-lifetime](native/tests/native-proxy/waiter-lifetime.c)。覆盖单块、多块、末块恰好填满、准备失败、回滚和强停。在提交等待处检查两侧本次传输私有页已释放、最终确认无额外传输，参数、映像身份和 FD 仍正确。验证错误阶段的传输被拒绝。
2. 用 [process-races](native/tests/native-proxy/process-races.py)、[emu-groups](native/tests/native-proxy/emu-groups.c) 和 [signal-session](native/tests/native-proxy/signal-session.c) 覆盖未建立独立会话的绑定拒绝、后代另建会话、负数与跨树查询、目标退出和同号复用。验证本地查询不分配私有页，向等待程序群发仍可完成。
3. 用 [压力测试](native/tests/native-proxy/pressure.py) 和 [套接字信号测试](native/tests/native-proxy/socket-signals.c) 交错执行预备与非预备读写、短复制、取消、嵌套缺页和同绑定连续调用，核对长度、返回值及信号次数。并发压入普通事件、映像准备结果和启动失败，覆盖空队列边界、接收限额、错误和 STOP，检查无丢失、重复或永久等待。
4. 保留 [maps.py](native/tests/native-proxy/maps.py) 对缺页总数、映射释放及数据的检查。用 [file-hold](native/tests/native-proxy/file-hold.c) 在没有其他文件映射的 VM 中对未驻留映射执行跨页 `writev` 和 `readv`，核对 Guest 的 `/proc/kw_native_transport` 中 `faults` 累计分别为 2 和 4。阻塞首次文件读取时确认窗口空闲，另一条管道和 UDP 往返仍可完成，放行后核对各向量数据及前后缀。

### 15.17 用 `UKN_REQ_PULL` 统一续传传输与成对 FD 安装（已实施）

#### 按 `UKN_REQ_PULL` 统一决定本轮是否 PULL

用第 15.12 节的 `UKN_REQ_PULL` 替代两侧按 syscall 和上一轮动作拼凑的 PULL 判定表。Host 在实际向 `slot` 写入元数据或数据的调用点置位 `UKN_REQ_PULL`，其余轮次清零；[Guest](https://github.com/vproxy-tools/unkernel-linux/blob/linux-7.3.4/arch/wasm/kernel/native_user.c) 在 `native_wait_request()` 中仅检查 `req->flags & UKN_REQ_PULL` 决定是否调用 `native_pull()`，无需保存上轮动作或按 syscall 分类跳过 PULL。[Host 传输层](native/module/guest_transport.h)按同一位检查阶段转换：`UKN_REQ_PULL = 1` 须先 PULL 后可选 PUSH；`UKN_REQ_PULL = 0` 禁止 PULL，允许有输出的轮次直接从 `NONE` 进入 `PUSHED`。

| 轮次来源 | `UKN_REQ_PULL` | 说明 |
| --- | --- | --- |
| 首轮 `UKN_SYSCALL` | 1 | 始终传递 `args[6]` 及本轮元数据/输入（`input_len` 可为 0） |
| `COPY_IN` 后的 `UKN_COPIED` | 1 | 传递输入字节（`input_len = copied`） |
| `UKN_MSG_IN`、`UKN_EXEC_MORE`、成对 FD 预留成功后的 `UKN_HOST_RESULT` | 1 | 分别传递消息头/控制区/发送载荷、exec 分块或 8 字节成对 FD 号码 |
| `CHECK_OUT` 后的 `UKN_COPIED`、`UKN_FAULT`、全部标量 `UKN_HOST_RESULT`（含 `clone`、`close`、`close_range`、`F_SETFD`、`open`、`dup`、`socket`、`epoll_create`、`accept` 含地址与无地址、`UKN_MSG_OUT`、exec 最终确认、成对写回确认） | 0 | 仅交换描述符。`UKN_FAULT`、`CHECK_OUT`、带地址 `accept` 和带超时 `recvmmsg` 可在 `NONE` 阶段按需直接 PUSH，省去此前仅为满足状态机而做的空 PULL；无输出轮次仍由 `valid_transition()` 和 `prepare_transfer()` 拒绝 PUSH |

未置位 `UKN_REQ_PULL` 的轮次要求 `input_len == 0`，拒绝额外 PULL。继续校验任务、槽位、代次、调用与请求 ID、syscall 编号和结果。跳过窗口复制不改变原请求私有页的生命周期，嵌套缺页结束后仍按外层请求继续执行。

#### 成对 FD 固定使用两个号码

第 15.5 节生效后，只有 pipe、pipe2 和 socketpair 一次创建多个 FD，结果始终为两个或失败。删除 [Host](native/module/guest_rights.h) 的 `fd_batch`、动态分配、可发布前缀及 `reserve_fd_batch()/finish_fd_batch()`。`guest_pair()` 用两个局部 `guest_install`，只记录本次成功预留的项数供失败清理。两端都从私有记录提交和撤销。

1. [Guest](https://github.com/vproxy-tools/unkernel-linux/blob/linux-7.3.4/arch/wasm/kernel/native_rights.h) 首次 PULL 取得参数，校验后沿用 `UKN_INSTALL_FD` 请求预留，`arg`、`len` 和 `result` 均为零。由原调用号确定数量，删除 `UKN_RESERVE_FDS`，不允许消息调用发起安装。
2. Host 在同一次加锁内按第 15.6、15.14 节预留两个空号（占位文件统一为 `O_RDWR`，仅保留 `O_CLOEXEC`）。成功时 `UKN_HOST_RESULT.result = 2`，将两个 `__u32` 号码写入 `slot->data`，置位 `UKN_REQ_PULL = 1`、`input_len = 8`。Guest 第二次 PULL 后核对长度、号码范围和互异性，精确预留并创建两个文件。任一侧失败则返回负错误（失败回报 `UKN_REQ_PULL = 0`）并撤销已取得的资源，禁止部分成功。
3. 仅在两项都准备好后允许 `UKN_PAIR_OUT`。Host 核对上一轮结果及两份私有记录，从记录写回号码，回报零或负错误码（`UKN_REQ_PULL = 0`）。两个动作均无需 PUSH，最后的确认无需 PULL。写回期间不持有阻碍缺页、取消或其他 FD 操作的锁。
4. Guest 收到零才安装两项并回复成功，Host 收到成功才整对发布。失败时不得留下半对。Guest 的安装与 fork 快照互斥，禁止子进程只继承一端。提交后失联按第 15.6 节处理。

同步修改 `native_needs_push()` 与 [valid_transition()、valid_pair_reply()](native/module/unkernel.c)。保持单个 FD 安装的号码回报语义，成对请求不能落入单个安装的校验或发布路径。

#### 实施与验收

1. 用 [signal-session](native/tests/native-proxy/signal-session.c)、[process-races](native/tests/native-proxy/process-races.c)、[runtime-dup](native/tests/native-proxy/runtime-dup.c) 和 [sockets](native/tests/native-proxy/sockets.c) 验证 `UKN_REQ_PULL = 0` 轮次拒绝 PULL、允许合法直接 PUSH（`UKN_FAULT`、`CHECK_OUT`、带地址 `accept`、`recvmmsg` 超时）并拒绝无输出轮次的 PUSH，验证嵌套缺页后继续执行。保留 exec 多块输入和 `COPY_IN` 对照。
2. 用 [rights](native/tests/native-proxy/rights.py) 覆盖三种成对调用，隔离无缺页的成功路径，核对两次 PULL、零次 PUSH。注入重复号码、长度不符、第二个号码分配失败、写回故障、并发 fork、断连及同号复用。检查每项只清理一次，子表看到零个或两个号码。

### 15.18 删除窗口 FD 列表，统一单条与批量消息（已实施）

#### 窗口只传有效的元数据前缀

第 15.17 节的号码改走数据区。删除[共享头](include/uk_native.h)中的 `UKN_FD_MAX`、`ukn_slot.fd_count`、`fds[]` 以及第 15.13 节已废弃的 `ukn_slot.map_id`，释放的空间归入 `reserved`。第 15.19 节移除 `sock.copied` 和 `sock.extra` 后，普通元数据由 `args[6]`（48 字节）和以 `ukn_msg`（2232 字节）为最大成员的联合体组成。`ukn_metadata_size()` 取 `offsetof(struct ukn_slot, reserved)`，即 48 + 2232 = 2280 字节（`msg.control` 偏移 232，保持 8 字节对齐）。预备 I/O 取 `offsetof(struct ukn_slot, sock) + sizeof(struct ukn_sock)`，即 48 + 132 = 180 字节。缺页只复制页面。

[Host](native/module/guest_transport.h) 和 [Guest](https://github.com/vproxy-tools/unkernel-linux/blob/linux-7.3.4/arch/wasm/kernel/native_user.c) 共用同一长度计算复制量和 `transfer_bytes`。保持窗口布局、`xfer` 与 `data` 偏移、传输描述符隔离和窗口清零规则。两端不得读取未传输的预留字节，也不得把旧数据带入下一轮。

#### 控制消息只处理值数据

[Host](native/module/guest_rights.h) 直接使用本次调用独占且已对齐的 `slot->msg.control`。发送时只从用户地址复制一次，按第 15.5 节拒绝传 FD。接收时先核对容量、实际长度、各条 `cmsghdr` 的长度及对齐，再写回。拒绝带有 FD 或 pidfd 的异常输出。保留合法的末条无填充、截断与短复制处理，删除额外分配、临时复制、按号码核对和发布步骤。两种 ABI 均断言控制区对齐。

#### 每条消息只确认一次

[Host](native/module/guest_message.h) 和 [Guest](https://github.com/vproxy-tools/unkernel-linux/blob/linux-7.3.4/arch/wasm/kernel/native_msg.h) 沿用同一循环。单条调用的上限为一。整个批次固定同一套接字，逐条取得用户头部和 iovec。只保留 `prepared` 区分本条输入是否已准备，删除 `message_entry.rights`、`reserved`、`pending` 和 [valid_message_reply()](native/module/unkernel.c) 中允许回退最后一条的分支。

1. `UKN_MSG_IN.arg` 必须等于 `done` 且小于 `limit`。Host 只在上一条已结束时准备本条输入。输入失败不能继续输出或取下一条。
2. `UKN_MSG_OUT` 传回本条结果。Host 核对已准备的输入、索引和实际可访问长度后，完成必要的数据、地址、控制信息及批量 `msg_len` 写回。写回全部成功才递增 `done` 并确认。保留单条发送的相同确认流程。
3. `UKN_RETURN` 对单条核对已确认的字节数，对批量核对已确认的条数。首条失败返回错误，部分成功返回前缀，禁止撤销已确认的条目。`recvmmsg` 最终超时写回失败仍可在 Host 返回 `EFAULT`。

所有消息都走相同循环：`UKN_MSG_IN` 回报置位 `UKN_REQ_PULL = 1` 传递本条输入，`UKN_MSG_OUT` 确认统一按第 15.17 节规则取 `UKN_REQ_PULL = 0`（带超时 `recvmmsg` 在最终 `UKN_RETURN` 时直接 PUSH 剩余时间），无需根据超时、条数或发送方向分支选择协议路径或提前归还私有页。保留 `MSG_WAITFORONE`、剩余时间、延迟错误、`SIGPIPE` 和 `MSG_NOSIGNAL`。

#### 实施与验收

1. 用 [signal-session](native/tests/native-proxy/signal-session.c) 验证布局、普通与预备传输交错、长短窗口复用、旧动作、错序及重复确认。注入消息请求安装 FD、缺失写回、虚报或回退条数，均不得推进进度或发布 FD。
2. 用 [rights](native/tests/native-proxy/rights.py)、[messages](native/tests/native-proxy/messages.py) 和 [socket-signals](native/tests/native-proxy/socket-signals.c) 验证第 15.5 节的 UDS 边界、UDP 控制数据、零长消息、TCP 短发送、只读输出、后续输入失败、超时、中断和部分成功后的 `EPIPE`。阻塞时窗口必须空闲，取消或断连后释放所有私有页。

### 15.19 统一等待、套接字和文件操作的长度校验（已实施）

#### 等待保留一种结果布局

[Host](native/module/guest_wait.h) 和 [Guest](https://github.com/vproxy-tools/unkernel-linux/blob/linux-7.3.4/arch/wasm/kernel/native_wait.h) 共用按项数计算长度的纯函数，乘法前检查范围。poll 每项 8 字节，最多 8192 项。select 每组向上取整到 64 位字，三组位置固定，最多 65536 位。epoll 等待没有输入数据，返回事件的传输步长为 16 字节。

- poll 和 select 只要成功就返回同样大小的结果区，包括零就绪。Guest 负责生成完整结果，Host 只写回 `revents` 或非空集合。保留 poll 中断清除 `revents`、select 中断不写集合、epoll 只返回实际事件的差异。
- 沿用 `ukn_wait.timed` 的 0/1 语义。第 15.6 节删除运行库就绪合并后，去掉 `native_wait_run()` 的 `ready` 分支。Guest 保留剩余时间和取消补偿，Host 按原调用、超时指针和 `STICKY_TIMEOUTS` 判断用户写回。保留临时信号掩码恢复、select 微秒规范化和只读超时指针的错误语义。

#### 套接字只保留一份实际数据长度

同步修改 [Host](native/module/guest_socket.h)、[Guest](https://github.com/vproxy-tools/unkernel-linux/blob/linux-7.3.4/arch/wasm/kernel/native_socket.h) 和[协议](include/uk_native.h)。`resp.len` 表示实际输出字节，`resp.result` 保留系统调用返回值。Host 仍用私有请求容量、实际可访问长度和本轮已完成的 PUSH 独立校验，任何不一致均在用户写回前拒绝。

- `recvfrom` 直接删除 `ukn_sock.copied`（不保留预留填充），`struct ukn_sock` 缩为 132 字节（`addrlen` 与 `addr[128]`）。收到数据时要求 `arg == 1`，长度不得超过请求、可写范围或非负返回值。没有 `MSG_TRUNC` 时长度必须等于成功返回值。保留 UDP 截断时返回完整包长及 TCP 丢弃数据的情况。无数据且无地址时省去 PUSH。空数据报仍须实际接收，要求来源地址时仍传回地址和真实长度。`UKN_MSG_OUT` 的 `ukn_msg.copied` 仍用于区分消息数据、返回值和控制信息。
- 单个选项只使用 `slot->data`，删除 `ukn_sock.extra[2048]`、两端分段复制、扩展区清理和长度特判。`setsockopt` 对负长度或超过 `UKN_DATA_SIZE` 的输入返回 `EINVAL`，禁止截短执行。`getsockopt` 对负容量返回 `EINVAL`，有效容量取用户容量和 65536 的较小值。`sock.addrlen` 只传请求容量，实际输出只认 `resp.len`，不得超过有效容量和已传回的字节数。非空要求 `arg == 3`，成功时包括零长度都要写回实际 `optlen`。
- `prepare_socket()` 删除对 accept、accept4、getsockname、getpeername、recvfrom 预填地址容量的分支。Guest 根据本地地址缓冲区大小独立初始化，Host 只在确认本轮收到所需地址元数据后读取 `addrlen`。保留 bind、connect、sendto 的输入长度，输出仍按用户容量截断并写回真实长度。
- [install_descriptor()](native/module/guest_fds.h) 和 `native_accept_copy()` 沿用第 15.17 节的 `UKN_REQ_PULL = 0` 规则：`UKN_INSTALL_FD` 后的 `UKN_HOST_RESULT` 和 `UKN_COPY_ADDR` 后的 `UKN_COPIED` 均只传标量结果、不 PULL。有地址且预留成功时，Guest 在 `UKN_HOST_RESULT` 轮次直接 PUSH 地址并发送 `UKN_COPY_ADDR`。保留取消、号码一致性、嵌套缺页和两侧发布前的失败回滚。普通 I/O 的 `COPY_IN` `UKN_COPIED` 仍置位 `UKN_REQ_PULL = 1` 按第 15.12 节传输。

#### 文件偏移使用固定输入布局

[Host 文件操作](native/module/guest_fds.h)和 [Guest](https://github.com/vproxy-tools/unkernel-linux/blob/linux-7.3.4/arch/wasm/kernel/native_user.c) 沿用固定偏移布局。sendfile 为 8 字节，splice 和 copy_file_range 为 16 字节。缺少指针时对应位置填零，不读取用户地址。输出仍由原始指针和实际结果决定，无偏移指针时禁止回传偏移。

| 调用 | 必须保留的写回与错误顺序 |
| --- | --- |
| sendfile | 有偏移时即使 EOF 或调用失败也保留原有写回。未进入 Guest VFS 时使用已取得的原值 |
| splice | 请求长度为零时直接返回。实际执行后返回零仍可能写回偏移。先输出端后输入端，保留管道 `ESPIPE` 与延迟偏移访问错误的优先级 |
| copy_file_range | 仅正结果写回，首个写回失败仍尝试另一端。无偏移或非正结果拒绝额外偏移输出 |

#### 同类输出共用长度校验

在 [Host 响应校验](native/module/unkernel.c)和[路径操作](native/module/guest_paths.h)中复用简单的长度比较，按调用点传入已知容量、输出参数位置和预期长度。消除 `guest_path_call()` 仅在 `resp.len != 0` 时校验、因而漏过缺失输出的问题。无需增加共享字段或再建一套 syscall 分发表。

- 普通读、向量读的当前传输、getdents64、getcwd、readlink 和 readlinkat 按实际返回字节数核对数据长度，保留各自的容量和分块边界。getcwd 计入末尾 NUL，readlink 不补 NUL。无数据时禁止额外载荷。
- stat 系列、statx、statfs、fstatfs、读取 ifreq 和其他固定大小的输出 ioctl 成功时即使返回值为零，也要求完整的目标 ABI 结构。`stream_output()` 的调用条件按原请求判断，防止零长度响应绕过检查。纯设置操作和无输出错误拒绝额外数据。保留已有的结构转换、参数位置和填充检查。
- 上述等长规则不适用于就绪数、消息条数、截断接收、文件偏移或需要单独写回地址和时间的操作。保留第 15.11 节对响应与实际窗口传输的独立核对。

#### 实施与验收

1. 在 [signal-session](native/tests/native-proxy/signal-session.c) 中注入非法 `timed`、遗漏元数据、错误参数位置、短结构、长度超限及多余传输。断言 `ukn_wait` 为 24 字节，`ukn_sock` 为 132 字节，`reserved`、`xfer`、`data` 偏移分别为 2280、4056、4096。
2. 用 [waits](native/tests/native-proxy/waits.c) 和 [wait-lifetime](native/tests/native-proxy/wait-lifetime.c) 覆盖空集合、零就绪、尾字边界、重复 FD、只读或跨页输出、中断、取消、剩余时间及两种 Host epoll 布局。
3. 用 [sockets](native/tests/native-proxy/sockets.c) 和 [messages](native/tests/native-proxy/messages.py) 覆盖空数据报、截断、无地址、零容量、accept 写回失败与取消、recvmmsg 零时长及部分成功。验证 FD 只发布一次。
4. 保留 [原有选项探针](guest/src/test/kwsock_options.h) 在 EMU 和原 Host 后端的 65537 字节成功用例。[Native 测试](native/tests/native-proxy/socket-options.c) 分开断言边界。用 TCP_CORK 验证 65536 字节设置成功，65537 和 67584 字节设置失败且旧值未变。大容量查询仍可返回实际的短值，尾部哨兵不变。
5. 用 [splice](native/tests/native-proxy/splice.c)、[file-ops](native/tests/native-proxy/file-ops.c) 和 [paths](native/tests/native-proxy/paths.c) 覆盖偏移指针的全部组合、EOF、错误优先级、部分复制、不可写偏移、短路径输出和固定结构缺失。核对每轮实际传输字节、文件位置和用户可见结果。

### 15.20 合并重复 FD 检查和缓冲区初始化（已实施）

#### 保留现有文件引用规则

第 15.6 节完成后，[native_pselect()](https://github.com/vproxy-tools/unkernel-linux/blob/linux-7.3.4/arch/wasm/kernel/native_wait.h) 可逐字合并三个集合以检查号码，每个选中号码只查一次，实际等待仍使用原集合。保留高位无效 FD 和预留未安装号码的 `EBADF`。dup 和 `F_SETFD` 只在最终检查覆盖相同错误和顺序时删除重复预查。

[Host](native/module/guest_fds.h) 沿用 `fget()/fput()` 及原有锁内身份复核。`published_file()` 返回的文件和运行库登记各自持有引用，所有路径由同一入口释放。保留 `O_PATH` 过滤、同号替换、fork 复制和 exec 后的登记清理。无需引入裸指针 RCU 查表或按来源区分借用与持有。

#### Host `alloc_private()` 统一只清零 4 KiB 头部，删除 `scalar_payload()` 白名单

第 15.12 节引入精确的 `input_len` 后，Host 每次 PULL 仅传输 `slot->data` 中 `[0, input_len)` 的有效前缀，PUSH 也由 `pushed_len` 独立校验，不再需要按 syscall 维护 `scalar_payload()` 白名单或对普通请求整块清零 64 KiB 数据区。

- 删除 [guest_transport.h](native/module/guest_transport.h) 的 `scalar_payload()` 及 `alloc_private()` 的 `nr` 参数。`alloc_private(s)` 对新分配和缓存复用统一只清零前 4 KiB 头部（`UKN_PAGE_SIZE`，涵盖 `args` 和整个元数据联合体）。
- 各写入 `slot->data` 的调用方自行保证 `[0, input_len)` 逐字节初始化：保留 `select` 位图和 `epoll_ctl` 事件的局部清零；双路径或 `utimensat` 在存在固定偏移空隙时清零对应空隙。头部内的 `slot->wait`、`slot->sock` 和首轮 `slot->msg` 仍由 4 KiB 头部清零保证，无需依赖 68 KiB 整块清零；批量消息的后续条目仍执行 `memset_after(msg, 0, timeout)`。
- 保留 Guest 现有私有页初始化和共享窗口尾部清理，无需维护一份可跳过清零的 syscall 清单。

#### 实施与验收

1. 用 [waits](native/tests/native-proxy/waits.c)、[runtime-dup](native/tests/native-proxy/runtime-dup.c) 和 [process-races](native/tests/native-proxy/process-races.c) 覆盖稀疏与密集集合、同号跨集合、高位关闭、预留未安装、共享表并发 close、dup2、设置 CLOEXEC 和 fork。核对重复号码只做一次存在性检查，失败不误改复用后的号码。
2. 在测试构建中用非零字节预填新页和缓存页，交错最大与最短输入、空集合、无事件、短地址、路径间隙、批量消息及控制区、成对 FD 失败重试。逐字节核对有效输出与填充，对比清零范围和次数。用 [rights](native/tests/native-proxy/rights.py) 及第 15.19 节用例检查续传、嵌套缺页、取消和断连。无需增加常驻统计字段。

### 15.21 精简 Host 本地分派、路径快照与打开文件（已实施）

#### 先确定是否需要 Guest，再分配请求页

将第 15.16 节的本地查询规则扩展到第 15.13 节已能一次分派的 FD 操作。[proxy() 和 proxy_call()](native/module/unkernel.c) 只取一次原始调用号和六个参数，在局部保存。将 `UKN_FAIL_REQUEST` 检查、`alloc_private()`、页计费和写入 `slot->args` 放在实际需要私有页的入口。复用 [runtime_call()](native/module/runtime_files.h) 的分支，避免在分配前再维护一份 syscall 名单。

| 已确定的路径 | 请求页处理 |
| --- | --- |
| `F_GETFD` | `published_fd_flags()` 在原有锁内检查身份和 CLOEXEC，直接返回。保留替换提交前可见旧标志的规则 |
| 已发布的真实运行库文件 | read、pread64 及向量读、lseek、fstat、文件 mmap、`F_GETFL`、`F_SETFL` 和本侧能直接判定的拒绝分支不分配传输页。保留文件位置锁、映射限制、状态标志和原错误码 |
| 需要两侧同步的操作 | open、close、dup、`F_DUPFD*`、`F_SETFD`、close_range 和普通 Guest 文件操作仍在首个需要页的步骤前分配。kill 仍按第 15.16 节在可能产生群发副作用前准备好空间 |
| 先要保存输入才能确定分派的操作 | 复用本次快照占用的页。不得为试探分派而重复读取路径、导入 iovec 或再次按 FD 查找 |

保持故障注入只由实际分配请求页的路径消费。纯本地操作不计入传输请求，请求页按实际分配计费，仍执行公共的 STOP 检查、引用释放和 iovec 回收。用户内存读取、写回及映射可能触发 [mapping_fault()](native/module/guest_mmap.h)，允许 `b->data == NULL` 时使用并单独计费独立的缺页目标页。已有外层请求时保留其 `call_id`，未发布外层请求时沿用独立缺页编号。不得持 FD 表锁跨用户访问、缺页或 RPC。

#### newfstatat 复用完整路径快照，删除 `check_empty_path()`

`newfstatat` 属于需要路径才能确定分派的操作。非 NULL 名称由 [guest_path_call()](native/module/guest_paths.h) 按第 15.12 节一次复制完整路径，在同一份快照上判断空串。NULL 单独按原规则处理。允许该调用即使最后在 Host 完成也占用一次请求页，避免首字节探测、拼接及第二套长度检查。

[prepare_stream()](native/module/unkernel.c) 和 [runtime_stat()](native/module/runtime_files.h) 复用本次判定，不再访问用户路径。第 15.10 节移除显式启动后，`check_empty_path()` 已无调用方，直接删除。文件和登记引用遵循第 15.20 节。

- 仅非 `AT_FDCWD`、带 `AT_EMPTY_PATH` 且通过标志检查的空名称进入 FD 分派。NULL 不读用户地址，空串仍向 Guest 提供一个 NUL。真实运行库文件只对已固定对象执行 `vfs_getattr()`。普通 Guest FD 使用同一份空名称和原始参数，保留 Guest 的最终校验。
- 非空名称、`AT_FDCWD` 和不适用的标志组合沿用路径处理及原错误顺序。保留绝对路径忽略目录 FD、相对路径检查已发布目录、路径过长和跨页故障语义。

#### open 系列只保留一份不可回写的路径快照

覆盖 open、openat、openat2 及 x86-64 的 creat。先在 [prepare_transfer()](native/module/guest_transport.h) 根据 Host 已发布的请求拒绝这些调用的任何 PUSH，包括零字节 PUSH。拒绝必须发生在向私有页复制之前。[响应校验](native/module/unkernel.c) 只接受该阶段合法的安装、运行库授权、结束或错误动作，拒绝附加输出。首轮成功分派须确实完成 PULL。第 15.17 节的号码确认仍不允许 PULL 或 PUSH。

1. [runtime_open()](native/module/runtime_files.h) 直接把路径复制到 Host 私有的 `slot->data + prefix`。`openat2` 的 `prefix` 为已校验的 24 字节 `open_how`，其余为零。保留用户提供的原始结构长度、扩展字节检查、高位标志、`RESOLVE_IN_ROOT` 与目录引用。删除 `strndup_user()`、`strlen()`、第二次复制及文件名释放。
2. 准备成功时 `result = 0`，`input_len = prefix + 含 NUL 的路径长度`。准备失败时 `result` 保留负错误码，`input_len = 0`，不得触发安装或授权。同步修改 `valid_transition()` 中原来依赖 `req->result > 0` 的 open 判断，不改变运行库 FD 操作、clone 或普通 I/O 对 `result` 的解释。
3. [native_open()](https://github.com/vproxy-tools/unkernel-linux/blob/linux-7.3.4/arch/wasm/kernel/native_user.c) 先处理准备错误，再核对 `prefix < input_len <= prefix + PATH_MAX` 和实际 PULL 长度，之后才能读取结构并相减。要求第一个 NUL 恰好在末尾。保留 Guest 对调用号、原始标志、解释器及运行库名称的独立校验，空串仍交由相应文件系统语义处理。
4. 收到运行库授权请求后，`open_library()` 使用本次调用独占的同一快照。保留原名和解析后路径两次授权、属主、权限、符号链接和同一固定路径上的打开检查。`d_path()` 继续使用独立的临时区，避免将传输页尾部兼作工作区。
5. 两端沿用调用结束时的统一释放路径。覆盖阻塞 FIFO 和失败退出，禁止在首次 PULL 时释放仍可能用于授权的快照。

#### 实施与验收

1. 先完成同一 FD 快照分派和本地调用，再单独验证空路径。用 [runtime-dup](native/tests/native-proxy/runtime-dup.c)、[file-ops](native/tests/native-proxy/file-ops.c)、[maps](native/tests/native-proxy/maps.py) 和 [queue-session](native/tests/native-proxy/queue-session.c) 检查无需路径快照的本地调用无 68 KiB 请求页、下一次真实分配仍触发注入、用户读写触发独立缺页、同号替换和 STOP 后引用回收。
2. 用 [paths](native/tests/native-proxy/paths.c)、[streams](native/tests/native-proxy/streams.c) 和 [dynamic](native/tests/native-proxy/dynamic.c) 覆盖 NULL、空串、错误标志、目录 FD、跨页故障、快照后修改名称、旧版 open/creat、openat2 扩展字节、符号链接及解析后越出允许目录。核对两侧读取同一份原始名称，Host 仍独立检查最终文件。
3. 用 [signal-session](native/tests/native-proxy/signal-session.c) 注入短前缀、缺失或内嵌 NUL、准备失败后申请安装、未 PULL 即请求授权、零长度和带数据的非法 PUSH。验证拒绝时私有快照未改变。固定 FIFO 阻塞阶段，核对路径有效、另一端可正常打开、结束后私有页归还。

### 15.22 区分空号预留和旧目标替换（已实施）

[reserve_install()](native/module/guest_fds.h) 已通过 `op->previous` 知道目标原来是否有文件。`rt->replacing` 的读者只检查是否在变更，未使用其中的新文件指针。将值改为两种非空的 `xa_mk_value()` 标记。新旧文件的引用继续由私有 `guest_install` 持有，无需额外分配或扩展共享协议。

| `replacing` 查询结果 | `published_file()` 行为 |
| --- | --- |
| 无记录 | 按第 15.13、15.21 节取得已发布对象 |
| 空号预留 | 直接按未发布处理。不能等待阻塞 FIFO 的 open、accept、管道或套接字对创建完成 |
| 覆盖已打开的目标 | 释放 `fd_lock` 后等待该号码不再处于替换状态，重新加锁并从头分类。保留致命信号中断路径 |

删除等待分支为判断目标是否已打开而执行的 `fget()/fput()`。等待条件必须能识别旧替换完成后同号立即变为空号预留的情况。只有结束旧目标替换时才需要唤醒这类读者。确认没有其他等待空号发布的调用点后，删除单个及成对空号提交和撤销时的无条件唤醒。保留 `finish_fd_copy()` 对同一等待队列的独立唤醒。

所有修改、精确号码冲突、区间操作和 fork 快照检查仍将两种标记都视作正在变更。`F_GETFD` 保留旧目标在提交前可见的语义。登记变更和撤销继续在 `fd_lock` 下执行，失败后按第 15.6 节恢复旧文件和标志。

#### 实施与验收

用 [runtime-dup](native/tests/native-proxy/runtime-dup.c)、[process-races](native/tests/native-proxy/process-races.c) 和 [file-ops](native/tests/native-proxy/file-ops.c) 验证 FIFO 两端互相解阻、替换完成后立即同号预留、替换失败、多读者等待、close_range 和 fork 竞争。覆盖指定下界、精确目标冲突、分配失败及致命信号，检查没有漏唤醒或泄漏号码。

### 15.23 去除共享窗口池与无限递归嵌套（已实施）

v7 协议在每次同步传输时仍需经过每 vCPU 的 `MAP_SHARED | MAP_FIXED` 共享窗口池（第 13.3 节），既多出一次 68 KiB 拷贝与 Arena 顶部打洞/补洞逻辑，也因 [guest_mmap()](native/module/guest_mmap.h) 拒绝 `MAP_SHARED` 而阻塞 Unkernel 在自身 Native 进程内递归运行子 Unkernel。

在不膨胀 Host 内核模块（不引入 Host 侧会话树）的前提下，已通过两项协同演进同时完成单层架构精简与任意深度递归嵌套（完整设计与双平台验收结果见 [NATIVE_RECURSIVE_SYSCALL.md](NATIVE_RECURSIVE_SYSCALL.md)）：

1. **ABI v8 直接用户缓冲区 `UKN_TRANSFER`**：将 `UKN_TRANSFER` 改为传入 `struct ukn_transfer`（含用户态缓冲区地址与切片 `[offset, offset + len)`，`len <= UKN_DATA_SIZE`），在 Host 私有页与 Guest `frame` 之间直接单次 `copy_to_user` / `copy_from_user`。彻底删除 `vmalloc_user` 共享窗口池、`session_mmap()`、`map_pool()`、`MAP_FIXED` 补洞与每 vCPU 关中断借用，并保证每跳中继报文大小严格 $O(1)$ 有界。
2. **纯分层递归中继**：Host `unkernel.ko` 仅补齐 `UKN_*` 控制 `ioctl` 中继（`UKN_CREATE` 复用 `UKN_INSTALL_FD`、`UKN_STAGE_EXEC` 复用 `UKN_EXEC_MORE` 分块）、中继 `UKN_BIND_SLOT` 成功后的 `install_streams()` 同步与 `b->family = b->task` 隔离，以及 `libc_call()` 对标准 64 位架构锁 `PR_SET_SECCOMP` 的幂等识别；Guest Linux 内核（`arch/wasm`）静态内置与 Host ABI 字节级一致的 `/proc/unkernel` 中继驱动，按数学归纳法支持 $L_0 \to U_0 \to U_1 \to \dots \to U_k$ 任意深度嵌套。

### 15.24 终极性能架构：直投会话委派与 ABI v9 单次复合传输（已实施）

在完成 ABI v8 递归嵌套后，实测发现：纯计算、本地放行 syscall 与匿名内存已达到 $O(1)$ 原生速度，但经由 `/proc/unkernel` 中继的系统调用在单层即有约 149 µs 的往返开销，且在多层嵌套下以每层约 **6.8 倍** 的系数呈指数放大，导致嵌套至第 6 层（$U_5$）时仅启动阶段的 `setupSyscalls` 就触发 45 秒超时。

本节基于实测数据剖析根本原因，提出一套**最彻底、零 hack、严格遵循数学归纳法、且全栈代码净减少**的终极重构设计：**直投会话委派（Direct Session Delegation，彻底消除纯分层中继的指数放大，将嵌套复杂度降为层内 $O(1)$ + 跨层严格 $O(N)$）**，叠加 **ABI v9 单次复合交换（`UKN_EXCHANGE`）+ C 层 `futex` 空闲等待 + Guest `native_irq` 直投（将单跳延迟压至极低）**。

#### 15.24.1 性能实测基线与根因分析（2026-12-23）

在 Linux x86-64（WSL2，Linux 6.6，Go CLI + `alpine.erofs` + `--syscall-mount`）上测得如下基线：

1. **逐层启动耗时（`--exec true`）**：

| 嵌套深度 | 启动链路 | Wall 时间 | 相对上层倍数 | `user + sys` CPU |
| --- | --- | --- | --- | --- |
| depth=0 | $U_0$ | 0.59 s | — | 0.19 s + 0.07 s |
| depth=1 | $U_0 \to U_1$ | 1.26 s | ×2.1 | 0.47 s + 0.16 s |
| depth=2 | $U_0 \to U_1 \to U_2$ | 2.93 s | ×2.3 | 1.25 s + 0.45 s |
| depth=3 | $U_0 \to \dots \to U_3$ | 8.02 s | ×2.7 | 4.41 s + 1.42 s |
| depth=4 | $U_0 \to \dots \to U_4$ | 27.89 s | ×3.5 | — |
| depth=5 | $U_0 \to \dots \to U_5$ | > 45 s 超时 | — | `setupSyscalls` 触发 [unkernel.go](hosts/go/unkernel.go) 45 s 上限 |

2. **逐层微基准（同一静态 ELF 程序分别在 $L_0, U_0, U_1, U_2, U_3$ 内执行）**：

| 层级 | 纯 CPU 循环 | `getpid` ×20k | 匿名 `mmap` 16 MiB | `read(/dev/zero)` ×500 | `stat("/tmp")` ×500 | `pread(kwfilefs)` ×500 | `fork+exit` ×20 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| $L_0$ (Host) | 81.3 ms | 2.8 ms | 6.6 ms | 0.1 ms | 0.2 ms | 0.4 ms | 6.8 ms |
| $U_0$ | 102.8 ms | 4.5 ms | 8.4 ms | 65.3 ms | 95.5 ms | 112.2 ms | 12.6 ms |
| $U_1$ | 98.8 ms | 3.5 ms | 24.0 ms | 608.9 ms (×9.3) | 623.6 ms (×6.5) | 925.0 ms (×8.2) | 45.3 ms |
| $U_2$ | 76.8 ms | 2.1 ms | 12.6 ms | 2,326.5 ms (×3.8) | 1,627.9 ms (×2.6) | 3,862.3 ms (×4.2) | 122.7 ms |
| $U_3$ | 88.8 ms | 2.4 ms | 9.8 ms | 8,391.4 ms (×3.6) | 9,217.5 ms (×5.7) | 11,657.5 ms (×3.0) | 425.1 ms |

3. **在 $U_0$ 会话 FD 边界统计到的请求放大系数（对比 `rz 0` 与 `rz 200`/`rz 20` 增量）**：
   - 在 $U_0$ 执行 200 次 `read(/dev/zero)`：$U_0$ 收到 **200 次** `UKN_SYSCALL`（1.0×）。
   - 在 $U_1$ 执行 200 次 `read(/dev/zero)`：$U_0$ 收到 **1,366 次** `UKN_SYSCALL`（**6.83×**），精确构成：
     - 原请求本身 `read(/dev/zero)`：+200（1.0×）；
     - $U_1$ `receive_events` 的 `poll(s1)`：+209（1.05×）；
     - $U_1$ `receive_events` 的 `read(s1)`：+200（1.0×）；
     - $U_1$ vCPU 的 `ioctl(s1, UKN_TRANSFER, PULL)` 与 `PUSH`：+409（2.05×）；
     - $U_1$ vCPU 的 `write(s1, &resp)`：+200（1.0×）；
     - $U_1$ Go runtime `netpollBreak` 附带产生的 `epoll_pwait`（+73）与 `eventfd` `write`/`read`（+49 / +45）：+167（0.83×）。
   - 在 $U_2$ 执行 20 次 `read(/dev/zero)`：$U_0$ 收到 **1,016 次** `UKN_SYSCALL`（**50.8×**，较 $U_1$ 再放大 **×7.4**）。
   - 仅启动并执行 `rz 0` 时，$U_0$ 侧的 `UKN_SYSCALL` 总数从 $U_1$ 的 **709 次**（传输 43.3 MB）暴增至 $U_2$ 的 **7,485 次**（传输 166.7 MB，×10.6）。

4. **单层 $U_0$ 2,000 次 `read(/dev/zero)` 的微秒级阶段拆解**：

| 阶段 | 平均耗时（1 vCPU） | 平均耗时（2 vCPU SMP） | 说明 |
| --- | --- | --- | --- |
| `read → ioctl(PULL)` | 62.9 µs | 200.3 µs | IRQ 注入 → cgo `ukGoNotify` → Go `cpu0Loop` 唤醒 → Guest `kworker` 调度 |
| `ioctl(PULL)` | 2.0 µs | 3.0 µs | 拉取 48 B 参数 |
| `PULL 完成 → PUSH 开始` | **2.1 µs** | **3.4 µs** | **Guest Linux 实际执行 `read(/dev/zero)` 的全部耗时** |
| `ioctl(PUSH)` | 0.8 µs | 0.9 µs | 推回 4 KiB 数据 |
| `write(resp)` | 10.7 µs | 8.5 µs | 提交响应并唤醒子进程 |
| `write → 下一次 read` | 71.0 µs | 77.9 µs | 子进程恢复 → 下次 syscall → `receive_events` 醒来 |
| 单次合计 | ~149 µs | ~294 µs | 同机裸双线程 `pipe+poll` 往返基线为 105.8 µs |

#### 15.24.2 根因归纳、复杂度定理与架构选型

实测揭示了**拓扑层**与**单跳层**两个相互正交的瓶颈：

1. **拓扑层：纯分层中继存在不可逾越的 $\Omega(2^N)$ 指数下界**
   - 在 ABI v8 纯分层中继下，Host $L_0$ 仅维护唯一会话 $S_0$（属于 $U_0$），所有嵌套进程（无论深度 $N$）的系统调用都被迫先进入 $U_0$ 再逐层下传至 $U_N$。
   - 设任意中间层 $U_k$ 在下传请求与上传响应两方向上合计向父层发出 $m = m_{\text{down}} + m_{\text{up}}$ 次被 $L_0$ 拦截的系统调用，则 $N$ 层嵌套在 $L_0$ 上产生的总往返次数严格满足：
     $$C(N) \approx m^N$$
   - 当前 ABI v8 下 $m \approx 6.8$（$O(6.8^N)$），第 6 层（$N=5$）放大 ~15,000 倍，直接超时；即便把纯分层中继压缩至信息论极限 $m_{\text{down}} = m_{\text{up}} = 1$（$m = 2$），复杂度下界仍为 **$O(2^N)$**，嵌套 15 层以上仍会指数崩塌。
   - **本质解法不是“让 $U_N$ 跳过中间层交给 $U_0$”（$U_0$ 无 $U_N$ 的 VFS/FD/进程状态，且会破坏中间层隔离），而是反过来——让 $L_0$ 把 $U_N$ 内部进程的系统调用直接投递给其直接父层 $U_N$（直投会话委派）**：
     - $U_N$ 内部资源（`/dev/zero`、`/tmp`、pipe、epoll、fork、本层 `alpine.erofs` 与代码缺页）由 $L_0$ **1 跳直达 $U_N$**，复杂度从 $O(6.8^N)$ 降至 **$O(1)$**（100 层与第 0 层同速）；
     - 跨层资源（访问逐层 `--syscall-mount` 的文件或跨层 `exec`）自然沿 $U_N \to U_{N-1} \to \dots \to U_0$ 逐层经过每一层 VFS 与策略检查，复杂度为严格线性 **$O(N)$**。
   - 与早期被否决的“重型 Host 会话树（方案 A）”不同，本节设计的**直投会话委派**不包含任何内核态 `kernel_clone`、路径翻译、父子会话指针或跨会话锁序：级联销毁完全依赖 Linux VFS 自身 FD 关闭链，全局配额使用无锁原子计数，且能**净删约 1,100 行 Guest 中继驱动代码与 Host 侧 9 种控制 `ioctl` 中继代码**。

| 架构方案 | 层内 syscall（`/dev/zero`, `/tmp`, `pipe`, `epoll`, `fork`） | 跨层 I/O（`kwfilefs` / `exec`） | 真正无限套娃 | 中间层策略与隔离 | 全栈代码复杂度 |
| --- | --- | --- | --- | --- | --- |
| 当前 ABI v8（纯分层中继） | $O(6.8^N)$ | $O(6.8^N)$ | 否（第 6 层超时） | 100% 完整 | 基线 |
| 纯分层中继 + `UKN_EXCHANGE` | $O(2^N)$ | $O(2^N)$ | 受限（15+ 层撞 $2^N$） | 100% 完整 | 略减 |
| **直投会话委派 + ABI v9（选定）** | **$O(1)$** | **严格 $O(N)$** | **是（真正无限）** | **100% 完整** | **净删 ~1,000+ 行** |

2. **单跳层：单次往返中 98% 的耗时（147 µs / 149 µs）被非本质开销吞噬**
   - 控制面拆成 5 次零散 syscall（`poll` + `read` + `PULL` + `PUSH` + `write`）；
   - CPU 0 每次 `UK_YIELD_IDLE` 都退回 Go `select` + `idleTimer.Reset()`，`receive_events` 每次经 cgo 回调 `ukGoNotify()` 唤醒，并触发 Go runtime 的 `netpollBreak`（额外 `epoll_pwait` + `eventfd`）；
   - [vm.c](native/runtime/vm.c) 中写死的 64 µs 自旋窗在 WSL2 上 100% 失手（71 µs > 64 µs），白烧 CPU；
   - Guest `native_irq` 经 `system_dfl_wq` 多绕一次 `kworker` 调度（SMP 下更导致跨核 IPI，升至 200 µs）。

---

#### 15.24.3 支柱一：直投会话委派（Direct Session Delegation）

整体拓扑严格满足数学归纳法——基底 $P(0)$ 由 $L_0$ 为 $U_0$ 签发真实 `session_fops` FD；归纳步 $P(k) \implies P(k+1)$ 由 $U_k$ 审批 $U_{k+1}$ 对 `/proc/unkernel` 的 `UKN_CREATE` 请求，并通知 $L_0$ 为 $U_{k+1}$ 签发完全同构的真实 `session_fops` FD。

```text
Host Linux (L0) + unkernel.ko（平面会话集合，零父子指针，零跨会话锁序，共享无锁 ukn_quota）
  │
  ├── S_0（owner = U_0，持有 root ukn_quota）
  │     └── 绑定：U_1（普通 syscall ──▶ S_0 ──▶ U_0）
  │           └── 受管 runtime_fd s_1（真实 Host session_fops，对 s_1 的操作 0 跳本地直通）
  │
  ├── S_1（owner = U_1，共享同一 ukn_quota）
  │     └── 绑定：U_2 / App_1（层内 syscall 1 跳直达 S_1 ──▶ U_1，O(1)！）
  │           └── 受管 runtime_fd s_2 ...
  │
  └── S_k（owner = U_k，共享同一 ukn_quota）
        └── 绑定：U_{k+1} / App_k ...（任意深度，零层数假设、零 if (nested)）
```

##### 1. 无锁共享根配额 `struct ukn_quota`（防递归 fork 炸弹，零跨会话锁序）

```c
struct ukn_quota {
    struct kref refs;
    atomic_t tasks;      /* S_0 及其全部子孙会话当前活跃绑定总数 */
    u32 task_limit;      /* 继承自根会话 S_0 的 task_limit（<= UKN_MAX_TASKS） */
};
```

- `struct session` 新增 `struct ukn_quota *quota`；根会话 $S_0$ 在 `create_session()` 分配新 `ukn_quota`；所有委派子会话通过 `kref_get(&parent_s->quota->refs)` 共享同一对象。
- `reserve_binding()` 预留槽位前以无锁 `atomic_try_cmpxchg` 递增 `s->quota->tasks`（达到 `task_limit` 返回 `-EAGAIN`）；`release_index()` 释放槽位时 `atomic_dec(&s->quota->tasks)`。
- 任意深度嵌套树均受根配额 $S_0$ 硬封顶，且**无需获取任何父会话锁**。

##### 2. 经父层审批的真实会话签发（`UKN_DELEGATE_SESSION`）与自动级联销毁

1. **审批与签发流程**：
   - $U_k$（绑定在 $S_{k-1}$ 下）打开 $U_{k-1}$ 内的 `/proc/unkernel` 并调用 `ioctl(ctrl_fd, UKN_CREATE, &cfg)`。
   - $L_0$ 拦截该 `ioctl`（`guest_fds.h` 仅保留 `UKN_CREATE` 这一条 `UKN_*` 控制中继，其余 8 条全部删除），将 `cfg` 拷入 `slot.config` 发给 $U_{k-1}$。
   - $U_{k-1}$ Guest 内核 `/proc/unkernel` 驱动检查 `FMODE_READ | FMODE_WRITE` 与 `inode_permission(file_mnt_idmap(f), file_inode(f), MAY_READ | MAY_WRITE)`（完整保留 `unkernel.uid/gid/mode` 启动参数与运行期 `chown`/`chmod` 非 root 授权语义），校验 `cfg.version == UKN_VERSION`、`task_limit`、`queue_limit`，通过后回复动作 **`UKN_DELEGATE_SESSION`**（携带生效的 `task_limit` 与 `queue_limit`，以 `slot.config` 回传）。
   - $L_0$ 收到 `UKN_DELEGATE_SESSION` 后，以当前进程 $U_k$ 为 `owner`、复用 `alloc_session(current, &cfg, b->session->quota)` 创建真实 Host `struct session *child_s` 与 `anon_inode_getfile("[unkernel]", &session_fops, child_s, O_RDWR | O_CLOEXEC)`。
   - 复用现有 `runtime_fd` 基础设施（`reserve_install` + `install_runtime_fd`），在 $U_k$ 的 FD 表中安装该 `struct file *` 并标记为受管类型 `UKN_RT_SESSION`（同时在 $U_{k-1}$ 的 Guest FD 表登记对应的占位 FD，保持双侧 FD 号一致）。
2. **`UKN_RT_SESSION` 本地直通规则**：
   - 当 `published_file()` 识别到目标 FD 为 `UKN_RT_SESSION` 时：
     - `read`、`write`、`poll` 以及 `ioctl` 中的 `UKN_EXCHANGE`、`UKN_TRANSFER`、`UKN_BIND_SLOT`、`UKN_STAGE_EXEC`、`UKN_PROVIDE_EXEC`、`UKN_SIGNAL`、`UKN_SLOT_STATE`、`UKN_STOP`、`UKN_MEMORY`、`UKN_PAUSE_SUBMISSIONS`、`UKN_FAIL_NEXT_ALLOC` **全部直接本地放行给 Host `session_fops`**（0 跳中继）。
     - `close`、`dup`/`dup2`/`dup3`、`fcntl(F_DUPFD*/F_GETFD/F_SETFD)`、`close_range` 照常走现有 `runtime_fd` 同步路径，保持与 $U_{k-1}$ 的 FD 视图一致。
3. **自动级联销毁（零父子指针、零跨会话锁序）**：
   - 当任意层 $U_j$ 退出、崩溃（`SIGKILL`）或调用 `UKN_STOP` 时：`stop_session(S_j)` 向 $S_j$ 的直接成员（$U_{j+1}$）发送 `SIGKILL`；
   - $U_{j+1}$ 终止时，Host Linux 内核 `exit_files()` 自动关闭其 FD 表中的 `s_{j+1}`，触发 `release_session(S_{j+1})` → `stop_session(S_{j+1})` → 终止 $U_{j+2}$ → 递归至最深层。
   - 整个销毁链**无需在 `unkernel.ko` 内维护任何父子会话指针或跨会话锁序**。

##### 3. 首次启动的原子交接（`outer_b->pending_handoff`）

[launch()](native/runtime/native_spawn.c) 代码**一行不改**，严格保持基底 $P(0)$ 与归纳步 $P(k)$ 的同构性：

1. **$U_k$ `fork()` 派生 launcher $L_k$**：$L_k$ 继承 $U_k$ 的绑定，作为 `outer_b`（`BIND_ACTIVE`）全程受父会话 $S_{k-1}$ 监控，同时继承 `O_CLOEXEC` 的 `s_k` 与报告管道 `p[1]`。
2. **$L_k$ 执行沙箱准备并调用 `ioctl(s_k, UKN_BIND_SLOT, &bind)`**：
   - `s_k` 是 `UKN_RT_SESSION`，本地直通进入 `bind_launcher(S_k, &bind)`。
   - 检查 `outer_b = lookup(current)`：
     - **基底 $P(0)$（`outer_b == NULL`）**：沿用现有路径，`ukn_pin_image(&image, bind->image_fd, true)` 固定 Host ELF，挂入 `bindings` 哈希表，安装标准流。
     - **归纳步 $P(k)$（`outer_b != NULL`）**：
       - 拒绝 `outer_b->pending_handoff != NULL`（防重复绑定）；
       - 校验 `bind->image_fd` 指向的 `f = published_file(outer_b, bind->image_fd, NULL)` 是 $S_{k-1}$ 的合法 Guest 占位 FD（`is_placeholder(outer_b->session, f)`），**绝不信任其作为真实 Host 文件**；
       - 在目标会话 $S_k$ 中预留槽位创建 `new_b`（`state = BIND_RESERVED`、`session = S_k`、`new_b->runtime = new_runtime()`、`new_b->handoff_placeholder = get_file(f)`、`new_b->handoff_streams = bind->streams`），并将 `outer_b->pending_handoff = new_b`（暂不替换 `bindings` 哈希表中的 `outer_b`）；
       - 此时 `ioctl(s_k, UKN_SLOT_STATE)` 即可观察到槽位为 `1`（`BIND_RESERVED`），完全兼容 `start_child()`。
3. **$L_k$ 关闭 `s_k` 并调用 `execveat(exe_fd, "", argv, envp, AT_EMPTY_PATH)`**：
   - 因 `lookup(current)` 仍为 `outer_b`，本次 `execveat` 被 $L_0$ 拦截并发往父会话 $S_{k-1}$（即 $U_{k-1}$）。
   - **$L_0$ 防替换校验**：进入 `execveat` 时，若 `outer_b->pending_handoff != NULL`，必须验证传入的 `exe_fd` 对应的当前打开文件与 `new_b->handoff_placeholder` 为同一 `struct file *`（且 `AT_EMPTY_PATH`、空路径）；不匹配直接返回 `-EACCES`，彻底封堵 `UKN_BIND_SLOT` 与 `execveat` 之间的 FD 替换攻击。
   - $U_{k-1}$ 校验 `exe_fd` 位于其 `--syscall-mount :rx` 导出上，调用 `UKN_STAGE_EXEC`（若 $k > 1$ 则通过下文第 4 点的 `UKN_RESOLVE_EXEC` 沿父链逐层校验 `:rx` 直到 $U_0$ 交出真实 Host `struct file *`），由 $L_0$ 对 $L_k$ 执行唯一一次真实 `execveat()`。
   - 若沿途任一层拒绝执行，$L_k$ 收到错误并向 `p[1]` 写回 `errno` 后 `_exit(127)`；`on_exit()` 见未激活的 `outer_b->pending_handoff`，释放 `new_b`（归还 $S_k$ 槽位与配额，不发 `UKN_EXEC`）并正常向 $S_{k-1}$ 投递 `outer_b` 的 `UKN_EXIT`。
4. **`execveat()` 成功提交瞬间的原子交接（`on_exec` + `exec` 后处理）**：
   - Linux `execveat()` 先关闭全部 `O_CLOEXEC` Host FD（`p[1]`、`exe_fd`），此时 Host FD 表已干净为空（非 CLOEXEC FD 早已在 `close_inherited()` 中关闭）。
   - 在 `bind_lock` 下执行原子交接（按严格顺序，避免任意竞态）：
     1. 将 `bindings` 哈希表中 `current` 的条目从 `outer_b` 原子替换为 `new_b`（`new_b->thread = current`、`new_b->tgid = get_pid(task_tgid(current))`、`new_b->family = new_b->task` 全新隔离家族、`new_b->state = BIND_ACTIVE`）；
     2. 释放 `new_b->handoff_placeholder`；安装 `new_b->runtime` 的标准流占位 FD 0..2（按 `new_b->handoff_streams`）；
     3. 锁 $S_k$ 投递 **`UKN_EXEC`** 并唤醒 `S_k->readable`；
     4. 锁 $S_{k-1}$ 将 `outer_b` 标记为已移交并投递 **`UKN_EXIT(0)`**（释放 `outer_b` 槽位与 1 份 `ukn_quota`——**每个存活嵌套进程全局只占 1 份配额**！）。
   - **时序闭环验证（`start_child()` 零等待）**：
     - 步骤 3 先于步骤 4 将 `new_b->state` 置为 `BIND_ACTIVE (2)`；
     - 步骤 4 的 `UKN_EXIT(0)` 令 $U_{k-1}$ Guest 内核结束 `L_k` 的虚拟 `task_struct` 并自动关闭 `L_k` 在 $U_{k-1}$ 中的管道写端 `p[1]`；
     - $U_k$ 的 `start_child()` 阻塞在 `read(p[0])` 上随即收到 EOF，紧接着查询 `ioctl(s_k, UKN_SLOT_STATE)` 必然首次即命中 `state == 2` 并立即返回 `0`；
     - 此后 $U_k$ 回收 $L_k$ 依赖真实 Linux 父子关系的 `waitpid()`（由 $L_0$ `native_process_direct()` 本地 $O(1)$ 处理），终止 $L_k$ 经 `ioctl(s_k, UKN_SIGNAL)` 本地 $O(1)$ 直达 $S_k$；而 $L_k$ 因 `new_b->family = new_b->task` 与 $U_k$ 完全隔离，无法 `getppid()` 或 `kill(U_k)`。

##### 4. 跨层 `exec` 可执行映像解析（`UKN_RESOLVE_EXEC` + `UKN_PROVIDE_EXEC`）

无论是首次启动交接还是已激活进程在 $S_k$ 内的 Re-exec，当任意嵌套层 $U_k$（绑定在 $S_{k-1}$ 下）调用 `ioctl(s_k, UKN_STAGE_EXEC, &stage)` 时，其传入的 `stage.fd` 是 $S_{k-1}$ 的 Guest 占位 FD（而非 Host 真实文件）。

采用**单一递归对称原语**完成真实 Host `struct file *` 的逐层校验与获取：

```c
/* 新增事件类型与控制 ioctl */
#define UKN_RESOLVE_EXEC  13U /* req.nr = caller_fd（在父层中的 Guest FD 号），请求父层校验 :rx 并提供其进程内可执行 FD */
#define UKN_PROVIDE_EXEC  _IOW('U', 0x96, struct ukn_provide_exec)

struct ukn_provide_exec {
    __u64 task;
    __u64 id;
    __u32 slot;
    __u32 generation;
    __s32 fd;       /* 正数/0：父层进程内通过 vm_native_exec_fd 打开的 FD；负值：-errno 拒绝 */
    __u32 reserved;
}; /* 32 字节 */
```

- **解析状态机（严格归纳，无内核栈递归）**：
  1. $L_0$ 在 `stage_exec(S_k, &input)` 或 `provide_exec(S_j, &prov)` 中取得调用者进程内的 `f = fget(fd)`：
     - **基底 $P(0)$（`caller_b = lookup(current)` 为 `NULL`，或 `f` 不是 `caller_b->session` 的占位 FD）**：对 `f` 执行 `ukn_pin_image(&pinned, fd, true)`（`deny_write_access` + ELF 校验），直接交付给等待方！
     - **归纳步 $P(k)$（`caller_b != NULL` 且 `is_placeholder(caller_b->session, f)`）**：
       - 阻塞当前调用者线程（注意：该调用发生在 $U_k$ 独立的 `launch_jobs` 线程中，**绝不阻塞任何 vCPU 或 `transport` 线程**！），向 `caller_b->session`（即父层 $U_{k-1}$）投递同步请求 `UKN_RESOLVE_EXEC`（`req.nr = fd`），并可被 `fatal_signal_pending` 或会话停止打断；
       - $U_{k-1}$ Guest 内核收到 `UKN_RESOLVE_EXEC(fd)`：
         1. 在对应的 Guest `task_struct` 中查 `guest_f = fget(fd)`；
         2. 校验 `guest_f` 属于 $U_{k-1}$ 的 **`--syscall-mount :rx` 导出**（含常规文件、非 `noexec`、执行权限检查——**100% 强制执行每一层的 `:rx` 挂载策略**）；若不符合，直接通过 `UKN_PROVIDE_EXEC(fd = -EACCES)` 拒绝；
         3. 校验通过则取出 `kwfile_native_token(guest_f)`，投递给 $U_{k-1}$ 自身的 `launch_jobs` 线程，调用现有 `vm_native_exec_fd(vm, token)` 打开得到 $U_{k-1}$ 进程内的 FD `parent_fd`，随即调用 `ioctl(s_{k-1}, UKN_PROVIDE_EXEC, {..., fd = parent_fd})` 并关闭 `parent_fd`；
       - $L_0$ 在 `provide_exec()` 收到 `parent_fd` 后按同样规则判断基底/归纳步，直至 $U_0$ 交出唯一真实的 Host `struct file *` 并逐层唤醒返回！
  2. **安全性与进度保证**：
     - **零内核栈递归**：每层仅在各自独立 Host 进程的 `launch_jobs` 线程内核栈上占 1 帧（$O(1)$ 内核栈深），嵌套 1,000 层亦无栈溢出风险；
     - **零 TOCTOU**：全链通过已打开的 `kwfile` token 与 `struct file *` 传递，不按路径重开；
     - **回落一致性**：任一中间层拒绝 `:x` 或文件不在其 `--syscall-mount` 下时，`stage_exec()` 返回负错误码，发起层 $U_k$ 的 `native_reexec_call()` 平滑回落至 $U_k$ 自己的 EMU 执行（使用下文第 5 点的内置 waiter），绝不越权。

##### 5. 内核内置不可变 `shmem` Waiter 映像

在 `unkernel.ko` 模块初始化阶段（`module_init`），直接通过 `shmem_file_setup("unkernel-waiter", size, 0)` 构造唯一一份全局只读、封存（`F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL`）的极小 `exit_group` ELF 映像（数十字节，架构对应 x86-64 / AArch64），由全部会话 $S_0 \dots S_k$ 共享引用：
- 任意嵌套层 $U_k$ 执行 `UKN_SWITCH_EMU` 回落 EMU 时开箱即用，无需嵌套层调用 `memfd_create`；
- 同步删除 `UKN_SET_WAITER` `ioctl`、`set_waiter()`、`waiter_image()` 校验代码与 [native_spawn.c](native/runtime/native_spawn.c) 中的 `register_waiter()`（约 90 行净删除）。

##### 6. 全栈边界审计矩阵

| 场景 | 在直投会话委派下的行为 | 复杂度 |
| --- | --- | --- |
| 层内 `read(/dev/zero)` / `/tmp` / `pipe` / `epoll` / `fork` | $L_0$ 直接投递给 $S_k$（$U_k$）处理 | **$O(1)$** |
| 动态链接库加载（`/lib/.../libc.so.6`） | $S_k$ 经 $U_k$ `ukn_runtime_path()` 审批后由 $L_0$ 本地打开安装 `runtime_fd` | **$O(1)$** |
| 本地 `alpine.erofs` / tmpfs 文件 `mmap` 缺页（`UKN_FAULT`） | $L_0$ 直接投递给 $S_k$（$U_k$）回填 | **$O(1)$** |
| 跨层 `--syscall-mount` 文件读写及 `.so` `UKN_FAULT` | $S_k \to U_k \text{ (kwfilefs)} \to S_{k-1} \to U_{k-1} \to \dots \to U_0$ | **严格 $O(N)$** |
| 跨层 `execve` / 启动 $U_{k+1}$ | `UKN_RESOLVE_EXEC` 沿父链逐层校验 `:rx` 并交由 $U_0$ 提供真实 Host 文件 | **严格 $O(N)$** |
| 回落本层 EMU（`UKN_SWITCH_EMU`） | $S_k$ 直接切换至模块内置只读 shmem waiter，由 $U_k$ 接管 EMU | **$O(1)$** |
| 任意层 `SIGKILL` / `UKN_STOP` | `stop_session` 杀直接成员 → Linux `exit_files()` 自动关闭子会话 FD 级联清理 | 零锁序、零泄漏 |
| 嵌套层非 root `/proc/unkernel` 授权 | 每层 Guest 内核校验 `unkernel.uid/gid/mode` + `inode_permission` 后才回复 `UKN_DELEGATE_SESSION` | 完整保留 |

---

#### 15.24.4 支柱二：ABI v9 单次复合交换原语 `UKN_EXCHANGE`（单跳 5 次 syscall → 1 次）

在直投会话委派将拓扑复杂度压至层内 $O(1)$ + 跨层 $O(N)$ 之后，再将每一跳本身的控制面开销压缩到极致。升级 `UKN_VERSION` 至 `9U`，新增 `UKN_EXCHANGE`，将 `PUSH + write(reply) + poll + read(request) + PULL` 五步统一为单次 `ioctl`（与 `io_uring_enter` / `KVM_RUN` 同构）：

```c
#define UKN_VERSION  9U
#define UKN_EXCHANGE _IOWR('U', 0x95, struct ukn_exchange)

/* 输入标志（flags） */
#define UKN_EX_REPLY       (1U << 0) /* 提交 resp（及可选输出切片） */
#define UKN_EX_RECV        (1U << 1) /* 取回下一条 ukn_request（及可选内联输入切片） */
#define UKN_EX_NONBLOCK    (1U << 2) /* 队列为空时不阻塞等待 */
#define UKN_EX_PUSH_DATA   (1U << 3) /* 附带 push_addr[0..push_len) 写入 slot[push_offset..] */
#define UKN_EX_PULL_INLINE (1U << 4) /* 若新请求置 UKN_REQ_PULL 且切片 <= pull_cap，则内联拷入 pull_addr */

/* 输出标志（out_flags） */
#define UKN_EX_GOT_REQ     (1U << 0) /* req 已填充有效事件 */
#define UKN_EX_PULLED      (1U << 1) /* 已将 [pull_offset, pull_offset + pull_len) 拷入 pull_addr + pull_offset */
#define UKN_EX_STOPPED     (1U << 2) /* 会话已停止（等价 read 返回 0） */

struct ukn_exchange {
    __u32 flags;
    __u32 out_flags;
    /* 提交阶段（仅当 flags & UKN_EX_REPLY 时有效） */
    struct ukn_response resp;         /* 40 B */
    __u64 push_addr;                  /* 调用方用户态缓冲区首址（含 push_len 字节切片） */
    __u32 push_offset;                /* 目标 slot 偏移，满足 push_offset + push_len <= UKN_SLOT_SIZE */
    __u32 push_len;                   /* 满足 push_len <= UKN_DATA_SIZE */
    /* 接收阶段（仅当 flags & UKN_EX_RECV 时有效） */
    struct ukn_request req;           /* 56 B */
    __u64 pull_addr;                  /* 调用方提供的槽位缓冲区基址（至少 UKN_SLOT_SIZE 字节） */
    __u32 pull_cap;                   /* 单次允许内联拷贝的最大字节数（上限 UKN_DATA_SIZE） */
    __u32 pull_offset;                /* 输出：内核实际拷贝的 slot 起始偏移 */
    __u32 pull_len;                   /* 输出：内核实际拷贝的字节数（<= pull_cap） */
    __u32 reserved;
}; /* 严格 144 字节，零隐式填充，8 字节对齐 */
```

##### 关键语义与不变量

1. **执行顺序与错误原子性（绝不重复提交回复）**：
   - `flags` 至少设置 `UKN_EX_REPLY` 或 `UKN_EX_RECV` 之一，未定义标志位及 `reserved != 0` 返回 `-EINVAL`。
   - **阶段 1（Submit）**：若置 `UKN_EX_REPLY`，先校验并执行可选的 `UKN_EX_PUSH_DATA`（完全复用 `prepare_transfer()` / `transfer_payload()` 的全部安全检查，包括拒绝 `open`/`openat`/`openat2`/`creat` 的任何 `PUSH`、校验越界、绝不在自旋锁内执行 `copy_from_user`），再提交 `resp` 唤醒目标任务。阶段 1 任一步失败即返回负错误码，不进入阶段 2。
   - **阶段 2（Receive）**：若置 `UKN_EX_RECV`，在 `s->reader` 互斥锁保护下取出队首事件（仅当队列空且未置 `UKN_EX_NONBLOCK` 时阻塞等待 `s->readable`）。
     - **原子规则**：只要阶段 1（`UKN_EX_REPLY`）已成功提交，无论阶段 2 因 `NONBLOCK` 队列空、信号中断还是会话停止而未取到新事件，`ioctl` **必须返回 `0`**（将 `ex` 写回用户态，通过 `out_flags` 区分 `UKN_EX_GOT_REQ` / `UKN_EX_STOPPED` / 均未置位）。仅当未携带 `UKN_EX_REPLY`（纯 `RECV`）时，信号中断才返回 `-ERESTARTSYS`、非阻塞空队列返回 `-EAGAIN`。
2. **内联 `PULL` 与 >60 KiB 溢出回落规则**：
   - 当 `UKN_EX_PULL_INLINE` 与 `req.flags & UKN_REQ_PULL` 同时置位时：
     - `req.type == UKN_COPIED && req.input_len > 0`：内联拷 `[UKN_PAGE_SIZE, UKN_PAGE_SIZE + req.input_len)` 至 `pull_addr + UKN_PAGE_SIZE`；
     - 其他常规请求：设 `meta = ukn_metadata_size(&req)`、`data = req.input_len`；若 `data == 0` 拷 `[0, meta)`；若 `UKN_PAGE_SIZE + data <= pull_cap`（`data <= 60 KiB`，覆盖 99.9% 的请求）一次性拷 `[0, UKN_PAGE_SIZE + data)`；若 `60 KiB < data <= 64 KiB`，先内联拷 `[0, meta)`，剩余数据段由 Guest 按需发 1 次现有 `UKN_TRANSFER(PULL, UKN_PAGE_SIZE, data)` 补齐；
     - 输出侧 `need_meta && resp.len > 60 KiB` 同理：先发 1 次 `UKN_TRANSFER(PUSH, 0, meta)`，再以 `UKN_EXCHANGE(REPLY | PUSH_DATA, UKN_PAGE_SIZE, resp.len)` 提交。
   - 缺页回退：若内联 `copy_to_user` 失败，不推进 `take_event()`、保留 `s->peek`（与现有 `session_read()` 缺页重试安全语义完全一致）。
3. **移除热路径 `poll()` 与 `pollfds`**：
   - [native_spawn.c](native/runtime/native_spawn.c) 删除 `wait_session()`、`n->pollfds`、`n->pollfds_cap`。
   - 收到 `UKN_EXIT` 时先尝试一次非阻塞 `waitpid(pid, NULL, WNOHANG)`，仅对少数尚未可回收的多线程组长挂入 `n->exited`，交由 `launcher` 线程在其空闲定时等待或 `pidfd` 可读时异步收割。热路径彻底零 `poll()`。
4. **兼容性**：`UKN_TRANSFER` 保留用于 60–64 KiB 溢出切片；`read`/`write`/`poll` 保留用于会话单元测试（[queue-session.c](native/tests/native-proxy/queue-session.c)、[signal-session.c](native/tests/native-proxy/signal-session.c)）与标准文件接口兼容；`libunkernel` 运行时热路径统一走 `UKN_EXCHANGE`。

---

#### 15.24.5 支柱三：预拉取帧池与 vCPU 直发复合回复（实测最优 3 唤醒链路）

在协议层，Host `unkernel.ko` 的 `UKN_EXCHANGE` 完整支持 5 合 1 的 `REPLY | PUSH_DATA | RECV | PULL_INLINE`（已由 [exchange-session.c](native/tests/native-proxy/exchange-session.c) 覆盖全部边界与原子性验证）。在 Runtime 多线程调度层，经实测对比“vCPU 将回复延迟转交 `transport` 线程发出（1 次 `UKN_EXCHANGE`/调用，但引入 `App → transport → vCPU → transport → App` 共 4 次串行 OS 线程唤醒，WSL2 实测 66–107 µs）”与“vCPU 侧直发复合回复（`App → transport → vCPU → App` 仅 3 次串行 OS 线程唤醒，WSL2 实测 48–62 µs）”后，Runtime 采用更简洁、零死锁且实测更快的直发模型：

1. **接收端（`transport` 线程）**：常驻阻塞在 `UKN_EXCHANGE(RECV | PULL_INLINE)`，维护 4 × 68 KiB 槽位预拉取缓冲池（`UKN_PREFETCH_SLOTS = 4`）。收到新请求时连同输入数据一次性内联拉入空闲预拉取槽位并注入 `UKN_IRQ`，热路径彻底零 `poll()`、零额外 `UKN_TRANSFER(PULL)`。
2. **消费端（Guest `native_user.c`）**：`native_pull()` 优先通过 `UK_YIELD_NATIVE_TAKE_FRAME` 将已预拉取槽位进程内 `memcpy` 至 `frame` 并归还槽位（0 次 Host syscall）；仅对 60–64 KiB 溢出切片回落 1 次 `UKN_TRANSFER(PULL)`。若遇 OOM 或丢弃事件，`native_deliver()` 同样显式回收预拉取槽位防泄漏。
3. **回复端（vCPU 线程）**：Guest `native_transfer.h` 与 `native_maps.h`（含 4 KiB 缺页回填）通过 `UK_YIELD_NATIVE_REPLY` 将输出切片与 `ukn_response` 合并，由 vCPU 线程直接发一次非阻塞 `UKN_EXCHANGE(REPLY | PUSH_DATA)` 唤醒目标进程（不持 `s->reader` 锁，与 `transport` 并发安全，热路径 0 次 `UKN_TRANSFER(PUSH)`）。无需修改 Guest `__switch_to` 或引入 `DRAIN` 协议，天然无死锁、无饿死。

---

#### 15.24.6 支柱四：C 层 `futex` 空闲等待、去除盲目自旋与 Guest `native_irq` 直投

1. **CPU 0 在 `uk_resume()` 内直接 C 层 `futex_wait` 休眠**：
   - 新增配置位 `UK_CFG_FLAG_C_IDLE_WAIT`（Go Runtime 在 `runtime.Start` 默认开启，兼容自管事件循环的宿主）。
   - 在 [vm.c](native/runtime/vm.c) `UK_YIELD_IDLE` 中，开启该标志且 `irq = uk_irq_word_offset(vm) != 0` 时，CPU 0 原子置 `vm->cpu0_c_waiting = 1`，复查 `host_irqs == 0 && !stop_requested` 后直接调用 `uk_futex_wait_ns(a->base + irq, 0, timeout)` 休眠（与 `secondary_cpu_run` 完全统一），收到 IRQ 或 `stop_requested` 立即返回 `uk_arch_enter`。
   - **Go GC 安全性**：`cpu0Loop` 绑定 `runtime.LockOSThread()`，进入 `uk_resume_out` 时 Go cgo 已 `entersyscall()` 脱离 `P`，睡眠期间零 `P` 占用、绝不阻塞 Go GC STW。
   - **消除 `ukGoNotify()` 与 `netpollBreak`**：`uk_raise_irq_mask()` 在 `vm->cpu0_c_waiting != 0` 时仅需 `uk_futex_wake_all(word)`，**不再跨 cgo 回调 `vm_notify(vm)`**；`uk_request_stop()` 补齐对 `host_irqs` 的 `uk_futex_wake_all()`。稳态下 Go `idleTimer.Reset`、`ukGoNotify` cgo 回调及 `netpollBreak`（`epoll_pwait` + `eventfd`）全部归零。
2. **彻底删除 64 µs / 500 µs 盲目忙等自旋**：
   - 删除 [vm.c](native/runtime/vm.c) `UK_YIELD_IDLE` 中写死 `64000 ns` / `500000 ns` 的忙等循环，消除失手时的 `user` CPU 空烧。
3. **Guest `native_irq` 数据面直投（绕过 `system_dfl_wq` kworker）**：
   - 在 `arch/wasm/kernel/native_user.c` 的 `native_irq()` 中直接循环 `UK_YIELD_NATIVE_RECV`：对中断安全的常规数据面事件（`UKN_SYSCALL`、`UKN_COPIED`、`UKN_FAULT`、`UKN_HOST_RESULT`、`UKN_CANCEL_SYSCALL`）直接执行 `native_deliver_fast()` 唤醒目标 `native_task`（并递增 `native_runnable_calls`）；仅对控制/清理事件（`UKN_EXIT`、`UKN_DROP_MAP`、`UKN_EXEC`、`UKN_CREATE_TASK`、`UKN_LAUNCH_FAILED`、`UKN_STAGED`、`UKN_EMU_WAIT`、`UKN_RESOLVE_EXEC`）入控制队列交 `receive_work`。
   - 每次 syscall 省去一次 `idle → kworker → native_task` 调度切换，并消除 SMP 下 `kworker` 跨核唤醒导致的额外 IPI 延迟。

---

#### 15.24.7 正交可选后续：`UKN_FAULT` 64 KiB 批量预取与只读页缓存

以下两项与主架构完全正交，可在主方案落地实测后独立评估：

1. **只读可执行映射 `UKN_FAULT` 多页预取**：一次 `UKN_FAULT` 在 VMA 与文件边界内按需回填最多 64 KiB（16 页）对齐块，将启动 `unkernel` + `libunkernel.so` 的 ~328 次跨层代码缺页压缩至 ~25–40 次。
2. **`kwfilefs` 只读导出 Guest 页缓存**：对显式只读导出（`:ro` / `:rx`）评估启用标准 Linux page cache，避免多层或多次启动反复跨层重读 14 MB 的 `vmlinux.elf` / `base.cpio` / `alpine.erofs`。

---

#### 15.24.8 净精简代码清单、预期性能与分阶段双平台验收计划

##### 全栈净精简清单（直投会话委派 + ABI v9 带来的大幅减法）

| 模块 | 删除 / 大幅精简的代码 |
| --- | --- |
| Guest 内核 `arch/wasm/kernel/native_relay.h` | 删除 ~1,100 行虚拟会话队列/传输/映射/信号/取消中继状态机，精简至 ~120 行（仅 `/proc/unkernel` 权限校验 + `UKN_DELEGATE_SESSION` + `UKN_RESOLVE_EXEC`） |
| Host `native/module/guest_fds.h` & `unkernel.c` | 删除 8 种 `UKN_*` 控制 `ioctl` 中继代码（仅留 `UKN_CREATE` 权限审批），删除 `UKN_SET_WAITER` / `set_waiter()` / `waiter_image()` |
| [include/uk_native.h](include/uk_native.h) | 从 `struct ukn_slot` union 中移除为中继添加的 `xfer`、`bind`、`signal`、`stage`、`memory` 字段（仅保留 `config`） |
| [native/runtime/native_spawn.c](native/runtime/native_spawn.c) | 删除 `wait_session()`、`pollfds` 动态数组、热路径 `poll()` 与 `register_waiter()` |
| [native/runtime/vm.c](native/runtime/vm.c) | 删除写死的 64 µs / 500 µs 忙等自旋 |

##### 实测性能对比与双平台分阶段验收结果（2026-12-24）

阶段 A（`UK_CFG_FLAG_C_IDLE_WAIT` + 去除忙等自旋 + `native_irq` 数据面直投）、阶段 B（内置不可变 `shmem` waiter + 直投会话委派 + `ukn_quota` + `pending_handoff` + `UKN_RESOLVE_EXEC` / `kwfile_resolve_exec()`，Guest `native_relay.h` 净删约 1,500 行）与阶段 C（ABI v9 `UKN_EXCHANGE` + 4 × 68 KiB 预拉取缓冲池 + `UK_YIELD_NATIVE_REPLY` / `UK_YIELD_NATIVE_TAKE_FRAME` + 删除热路径 `poll()`，并补齐 Host `libc_call()` 对 `__NR_restart_syscall` 与 `FUTEX_WAKE_OP` 的本地放行、内置 waiter `dentry_open` 只读 accounting 与 Linux 7.x `vma_flags_t` 兼容）均已落地并在 **WSL2 Linux 6.6 x86-64** 与 **OrbStack Linux 7.2.12 AArch64** 双平台通过全量验收。

1. **深度 $U_0 \sim U_9$（10 层嵌套）与 SMP 实测对比（同一静态微基准 + Go CLI `alpine.erofs`）**：

| 层级 / 指标 | WSL2 x86-64 ABI v8 基线（2026-12-23） | WSL2 x86-64 ABI v9 实测（2026-12-24） | OrbStack AArch64 ABI v9 实测（2026-12-24） |
| --- | --- | --- | --- |
| 热路径控制面调用（`read(/dev/zero)`） | 5 次（`poll+read+PULL+PUSH+write`） | **2 次 `UKN_EXCHANGE`（0 `poll`、0 `UKN_TRANSFER`）** | **2 次 `UKN_EXCHANGE`（0 `poll`、0 `UKN_TRANSFER`）** |
| $L_0$（Host）`read_zero / stat / pread` | `0.2 / 0.4 / 0.8 µs` | `0.2 / 0.5 / 0.2 µs` | `0.4 / 0.3 / 0.3 µs` |
| $U_0$（UP） | `149 / 191 / 224 µs` | **`61.7 / 64.0 / 104.6 µs`**（启动 `2.21 s`） | **`30.3 / 22.5 / 74.7 µs`**（启动 `0.47 s`） |
| $U_0$（2 vCPU SMP） | `294 µs` / — / — | **`69.4 / 90.5 / 99.8 µs`**（启动 `2.31 s`） | **`46.4 / 23.1 / 86.8 µs`**（启动 `0.59 s`） |
| $U_1$（第 2 层） | `1,218 / 1,247 / 1,850 µs` | **`48.0 / 51.0 / 178.6 µs`**（启动 `4.35 s`） | **`33.2 / 33.5 / 135.7 µs`**（启动 `0.99 s`） |
| $U_2$（第 3 层） | `4,653 / 3,256 / 7,725 µs` | **`54.3 / 58.6 / 316.5 µs`**（启动 `6.58 s`） | **`35.6 / 30.8 / 216.7 µs`**（启动 `1.50 s`） |
| $U_3$（第 4 层） | `16,783 / 18,435 / 23,315 µs` | **`51.7 / 55.3 / 386.5 µs`**（启动 `8.81 s`） | **`19.3 / 28.0 / 262.0 µs`**（启动 `2.03 s`） |
| $U_5$（第 6 层 `alpine.erofs`） | **> 45 s 超时失败** | **启动 `13.43 s`，`54.7 / 54.9 / 573.8 µs`** | **启动 `3.32 s`，`26.6 / 21.0 / 413.3 µs`** |
| $U_9$（第 10 层 `alpine.erofs`） | 不可行（$6.8^9 \approx 3\times 10^7$） | **启动 `23.46 s`，`48.2 / 50.6 / 1040.1 µs`** | **启动 `6.34 s`，`38.1 / 38.5 / 643.5 µs`** |

2. **双平台回归与专项安全验收清单（2026-12-24）**：

| 验证项 | WSL2 x86-64（Linux 6.6） | OrbStack AArch64（Linux 7.2.12） |
| --- | --- | --- |
| 全量 [verify.sh](native/tests/native-proxy/verify.sh)（含 `exchange-session`、`ukn-relay-r2`、36 项套件、`pressure`、`uk_file_test`、`interfaces`、`check.sh`） | **100% PASS**（零泄漏，`runtime_opens == closes == 3823`） | **100% PASS**（零泄漏，`runtime_opens == closes == 1752`） |
| [nest-go.py](native/tests/native-proxy/nest-go.py)（UP $d=0..3$、SMP $d=1..2$、`alpine.erofs`、纯 Go NAT、三层 PTY、SIGKILL） | **13/13 PASS**（`d=0..3: 2.10/4.26/6.44/8.65 s`） | **13/13 PASS**（`d=0..3: 2.12/4.28/6.45/8.64 s`，`alpine d=2: 1.40 s`） |
| [dynamic-limit-nonroot.py](native/tests/native-proxy/dynamic-limit-nonroot.py)（`--require-nonroot --threads 200`）+ `uk_m1_test` + `go test` | **PASS**（11/11 + UP/SMP） | **PASS**（11/11 + UP/SMP） |
| 专项安全：中层 `:ro` 阻断原生并回落 EMU、全局 `ukn_quota` 跨层封顶、`pending_handoff` 篡改 `-EACCES`、$U_0 \sim U_5$ `SIGKILL` 零泄漏 | **PASS**（零泄漏） | **PASS**（零泄漏，`opens == closes == 105`） |
| 模块反复加载/卸载（`insmod`/`rmmod`、`kernel.panic_on_oops=1`） | **PASS**（零报错、refcnt 0） | **PASS**（零报错、refcnt 0） |

### 15.25 热路径低延迟三阶段演进计划（已实施）

在消除 Guest 任务级临时内核缓冲（提交 `6eae0eb`）后，WSL2 x86-64 实测显示：4 线程并发打满单 vCPU 时 `getcwd` 仅需 **10.2 µs**（~98 kops/s）、64 KiB `read(/dev/zero)` / `write(/dev/null)` 达 **~5.4 GiB/s**，但单线程串行 `getcwd` 往返仍需 **~52 µs**（OrbStack AArch64 约 **~22 µs**）。拆解可见：真正执行 Guest syscall 仅占 ~1–2 µs，其余 **>95%** 消耗在：

1. **3 次串行 OS 线程唤醒**（`App → transport → vCPU0 → App`，占单线程延迟 >80%）；
2. **控制面与拷贝冗余**：`ex.pull_cap = UKN_DATA_SIZE`（64 KiB）导致 60–64 KiB 写/发送溢出触发额外一次 `UKN_TRANSFER` ioctl；`prefetch_buf → Guest frame` 多余拷贝；`uk_raise_irq_mask()` 无条件调用 `uk_futex_wake_all()`；Host `alloc_private()` 固定清零整页 4 KiB；
3. **Guest 侧调度往返**：单线程高频调用下每次都要经历 `IRQ → wake_up_process → context_switch(idle → task) → context_switch(task → idle)`。

本节分三阶段推进热路径优化，**每阶段独立完成双平台（WSL2 Linux 6.6 x86-64 与 OrbStack Linux 7.2.12 AArch64）全量正确性回归（`verify.sh` + `nest-go.py` + `rmmod` 零泄漏）与同口径性能基准测试，留存实测数据并验收提交后再进入下一阶段**。

#### 15.25.1 阶段 1：热路径微优化与 Arena 零拷贝预拉取

1. **放宽 `UKN_EXCHANGE` 组合切片上限至 `UKN_SLOT_SIZE`（68 KiB）**：
   - 将 [unkernel.c](native/module/unkernel.c) 与 [native_spawn.c](native/runtime/native_spawn.c) 中 `UKN_EX_PULL_INLINE` 的 `pull_cap` 及 `UKN_EX_PUSH_DATA` 的 `push_len` 上限由 `UKN_DATA_SIZE`（64 KiB）放宽至 `UKN_SLOT_SIZE`（68 KiB），并在 [native_transfer.h](https://github.com/vproxy-tools/unkernel-linux/blob/linux-7.3.4/arch/wasm/kernel/native_transfer.h) 中放宽组合推送判断条件；`copy_transfer_user()` 仍只拷贝 `[0, meta)` 与 `[UKN_PAGE_SIZE, UKN_PAGE_SIZE + data_len)`（`data_len <= UKN_DATA_SIZE`），不传输预留空隙。由此 **64 KiB `write`/`pwrite`/`sendto` 全部一次内联拉取**，彻底消除溢出的二次 `UKN_TRANSFER` ioctl。同步更新 [exchange-session.c](native/tests/native-proxy/exchange-session.c) 边界校验。
2. **消除 `uk_raise_irq_mask()` 的无条件 `futex_wake` 系统调用**：
   - 在 `uk_vm_t` 中维护 `cpu0_sleeping`（及次级 vCPU 休眠标记）原子计数，进入 `uk_futex_wait_*` 前置 1 + 全内存屏障重查 `host_irqs` / `stop_requested`；[uk_raise_irq_mask()](native/runtime/vm.c) 在置位中断位后仅当存在休眠中的 vCPU 时才执行 `uk_futex_wake_all(word)`，彻底消除活跃期的无效 `SYS_futex(FUTEX_WAKE)`。
3. **Host `alloc_private()` 仅清零有效元数据前缀**：
   - 将 [guest_transport.h](native/module/guest_transport.h) 中 `alloc_private()` 的整页清零 `memset(frame, 0, UKN_PAGE_SIZE)`（4096 B）收缩至 `offsetof(struct ukn_slot, reserved)`（2280 B，覆盖 `args[6]` 与全部 union 元数据），减少 L1 cache 污染并严格保持所有元数据零初始化不变量。
4. **Guest Arena 零拷贝预拉取池（消除 `prefetch → frame` 的 64 KiB `memcpy`）**：
   - Guest 启动时预分配 `UKN_PREFETCH_SLOTS`（4 × 68 KiB）帧，通过 `UK_YIELD_NATIVE_CONFIG`（或 `UK_YIELD_NATIVE_REG_POOL`）将其 GPA 数组注册给 Runtime；`transport` 线程直接让 `unkernel.ko` 将内联输入 `copy_to_user` 到 Guest Arena 内的空闲槽位；Guest `native_pull()` 通过 `UK_YIELD_NATIVE_TAKE_FRAME` **零拷贝**接管该槽位指针作为 `n->frame`，syscall 结束后通过 `UK_YIELD_NATIVE_PUT_FRAME` 归还槽位池（同时省去热路径 `alloc_pages_exact`/`free_pages_exact` 与 `memcpy`）。

#### 15.25.2 阶段 2：Arena 共享无锁 Ring，彻底消灭 `transport` 中转线程

1. **匿名页固定注册（`UKN_REGISTER_RING`，100% 兼容任意深度递归嵌套）**：
   - 在 Guest Arena 中划分会话级共享环形缓冲区（含控制头 `struct ukn_ring_hdr`、固定数量 `struct ukn_ring_slot` 数据槽、SQ/CQ 索引与 `irq_word` 指针），通过 `ioctl(s, UKN_REGISTER_RING, &cfg)` 注册给 `unkernel.ko`。
   - Host 模块通过 `pin_user_pages_fast()` 固定这些普通匿名页（不依赖 `MAP_SHARED` `session_mmap`，与第 15.24.3 节直投会话委派的 `UKN_RT_SESSION` 本地直通天然兼容，任意深度递归嵌套零阻碍）。`stop_session()` 与 `release_session()` 保证先终止全部活跃成员并等待在途访问结束后再 `unpin_user_pages()`，零悬空页引用。
2. **直接交接（3 次唤醒 → 2 次唤醒，零 `transport` 线程）**：
   - `App` 拦截数据面 syscall 后，直接在 `App` 线程内申请空闲 Ring 槽位、写入 `ukn_request` 与输入切片（`open` 路径快照仍保留 Host 私有副本，杜绝 TOCTOU），原子推进 `sq_tail` 并置位 pinned `*irq_word` 的 `UKN_IRQ`；若 `vCPU0` 正休眠于 `UKN_RING_WAIT`，直接 `wake_up(&s->vcpu_wq)`。
   - `vCPU0` 在 `UK_YIELD_IDLE` 时直接等待 `ioctl(n->fd, UKN_RING_WAIT, &wait)`（同时监听 `sq_head != sq_tail`、`*irq_word != 0`、`s->stopped` 与超时；非 native 中断由 `uk_raise_irq_mask()` 在 `vcpu0_in_ring_wait` 为真时调用轻量 `UKN_WAKE_VCPU` 唤醒）。唤醒后 Guest 直接在 Arena 共享槽位上原地执行 syscall 并写回输出，原子提交 CQE 并通知 `App`；`App` 醒来后快照 `resp` 执行完整 `valid_transition()` 与长度/权限校验再写回用户态。
   - 保留传统 `UKN_EXCHANGE` / `read` / `write` / `poll` 路径以完全兼容未注册 Ring 的宿主与协议单元测试（`signal-session`、`queue-session`、`exchange-session`、`ukn-relay-r2`、`run.c`），并新增 `ring-session` 协议与并发单测。

#### 15.25.3 阶段 3：双向动态自适应短自旋（`halt_poll`）+ Guest 连续快路径免切换

1. **KVM 式动态自适应短自旋（突发期 0 唤醒、0 热路径 `ioctl`，空闲期 0% CPU）**：
   - Host `App` 等待 Ring 回复与 Runtime `vCPU0` 进入 `UKN_RING_WAIT` 前，均引入 KVM `halt_poll_ns` 风格的自适应短自旋（默认上限 `50 µs`，可通过模块参数 `poll_ns` / 环境变量 `UK_NATIVE_POLL_NS` 配置，`0` 关闭）：命中则倍增窗口、超时则收缩归零；自旋中每步检查 `need_resched()`、`signal_pending()`、`stop_requested` 与 `host_irqs`，绝不阻塞调度或信号投递。
   - 突发 syscall 期间，共享 Ring 直接内存可见交接，`App ↔ vCPU0` **彻底 0 次 OS 唤醒、0 次热路径 `ioctl`**。
2. **Guest 侧连续同任务请求免调度切换（`uk_native_user_loop` fast-recycle）**：
   - 在 `uk_native_user_loop()` 提交完一次 Ring 回复后、释放上下文切回 `idle` 之前，非阻塞检查共享 Ring 队首：若下一条请求仍属于当前 `native_task` 且 `!need_resched() && !signal_pending(current)`，直接原地消费下一条请求，跳过 `schedule() → idle → IRQ → try_to_wake_up → context_switch` 整套 Guest 调度往返（附带合理连续批处理上限保证公平调度）。

#### 15.25.4 分阶段双平台性能与验收实测汇总

> 下表在每阶段验收通过后回填真实数据（统一测试口径：同机 WSL2 Linux 6.6 x86-64 与 OrbStack Linux 7.2.12 AArch64，单线程端到端延迟与 4 线程并发饱和吞吐各取多轮独立 VM 运行中位数）。

| 阶段 / 提交 | 平台 | 单线程 `getcwd` | 单线程 `read_zero_64k` | 单线程 `tmpfs_pw_64k` | 单线程 `unix_sr_64k` | 单线程 `tcp_lo_64k` | 4 线程 `getcwd` | 4 线程 `read_zero_64k` | 4 线程 `tmpfs_pw_64k` | 4 线程 `unix_sr_64k` | 验收结果 |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| 基线 (`6eae0eb`) | WSL2 x86-64 | 50.74 µs | 59.25 µs | 60.12 µs | 123.79 µs | 134.48 µs | 128.4 kops/s | 5649 MiB/s | 4692 MiB/s | 2372 MiB/s | 已通过 |
| 基线 (`6eae0eb`) | OrbStack AArch64 | 32.33 µs | 40.76 µs | 34.39 µs | 82.94 µs | 89.41 µs | 76.6 kops/s | 3951 MiB/s | 3888 MiB/s | 1938 MiB/s | 已通过 |
| 阶段 1 (`a7f00b8`) | WSL2 x86-64 | 50.30 µs | 60.48 µs | 64.54 µs | 131.77 µs | 134.77 µs | 96.2 kops/s | 5451 MiB/s | 4061 MiB/s | 2400 MiB/s | **PASS**（`verify.sh` + `nest-go.py`） |
| 阶段 1 (`a7f00b8`) | OrbStack AArch64 | 35.05 µs | 42.62 µs | 42.29 µs | 85.94 µs | 85.20 µs | 78.2 kops/s | 4060 MiB/s | 3730 MiB/s | 1874 MiB/s | **PASS**（`verify.sh` + `nest-go.py`） |
| 阶段 2 (`166e998`) | WSL2 x86-64 | 32.96 µs | 40.83 µs | 43.52 µs | 82.62 µs | 86.71 µs | 124.6 kops/s | 6822 MiB/s | 6035 MiB/s | 3171 MiB/s | **PASS**（`verify.sh` + `nest-go.py`） |
| 阶段 2 (`166e998`) | OrbStack AArch64 | 26.91 µs | 35.34 µs | 33.78 µs | 72.03 µs | 76.73 µs | 110.5 kops/s | 6737 MiB/s | 6390 MiB/s | 3104 MiB/s | **PASS**（`verify.sh` + `nest-go.py`） |
| 阶段 3 | WSL2 x86-64 | **0.75 µs** (-98.5%) | **10.90 µs** (-81.6%) | **9.13 µs** (-84.8%) | **17.57 µs** (-85.8%) | **18.29 µs** (-86.4%) | **293.3 kops/s** (+128.5%) | **6319 MiB/s** (+11.9%) | **5844 MiB/s** (+24.5%) | **3631 MiB/s** (+53.1%) | **PASS**（`verify.sh` + `nest-go.py`，空闲 CPU ≤ 0.5%） |
| 阶段 3 | OrbStack AArch64 | **0.87 µs** (-97.3%) | **7.69 µs** (-81.1%) | **5.51 µs** (-84.0%) | **11.12 µs** (-86.6%) | **12.35 µs** (-86.2%) | **135.1 kops/s** (+76.3%) | **6847 MiB/s** (+73.3%) | **5835 MiB/s** (+50.1%) | **3071 MiB/s** (+58.5%) | **PASS**（`verify.sh` + `nest-go.py`，空闲 CPU ≤ 0.5%） |

### 15.26 扁平 Level-1 PIDNS 与 Guest/Native PID/TID 统一（ABI v13，已实施，2026-12-26）

针对早期隔离 PID 域下 Native 与 EMU 进程 PID/TID 数值不互通、`getppid()` 返回 `0`、跨启动树无法按 PID 互相发信号的问题，已完成 ABI v13 全栈重构（完整架构与双平台验证明细见 [NATIVE_SYSCALL_PIDNS.md](NATIVE_SYSCALL_PIDNS.md)）：

1. **`kernel_clone` 迁移与 `set_tid` 对齐**：[unkernel.c](native/module/unkernel.c) 全面迁移至 `kernel_clone(&kargs)`（移除 `sys_clone` wrapper、`b->native_frame` 与 `invoke_native()`），由 Guest `native_clone()` 经 `UKN_CONTINUE_REPORT.result` 回传精确 Guest TID，Host 注入 `set_tid = [target_tid]`（最小范围临时 `CAP_CHECKPOINT_RESTORE`，`on_fork` 原子还原凭证），实现进程 PID 与线程 TID 100% 一致；Guest 启动时通过 `UK_YIELD_NATIVE_PID_MAX` 将 `init_pid_ns.pid_max` 钳制至 Host `/proc/sys/kernel/pid_max`。
2. **扁平 Level-1 Host PIDNS + `U0` Spawner + 内嵌无 libc `uk-pid1`**：新增 [guest_pidns.h](native/module/guest_pidns.h) 与 [pid1_helper.c](native/runtime/pid1_helper.c)（x86-64 约 3.2 KiB / AArch64 约 3.0 KiB，零 `PT_INTERP`），经 `UKN_SET_PID1_IMAGE`（`0x9b`）加载至 `ukn_root` 只读 `shmem`。所有会话（含任意深度嵌套 `S1..Sk`）的 Guest `pid_namespace`（按 64 位单调 `ns.ns_id` 键控）统一由 `U0` Spawner 线程在 `L_base` 下创建为平级 Level-1 Host pidns（新增 ioctl `0x9c..0xa1`），淘汰旧 `pending_handoff` / `commit_handoff`，彻底消除嵌套外层撞号与 32 层深度上限；`sched_process_exit` 事件精确驱动空 pidns 自动回收与 Anchor 收尸。
3. **PID 1 执行、跨 `family` 信号与 `emu_waiter` 原地往返**：支持 Guest PID 1 直接占位（场景 B）及 `uk-pid1` 经 `AF_UNIX` `SCM_RIGHTS` 原地 `execveat` 接管与失败回滚（场景 C）；PID 1 `Native -> EMU` 强制以 `emu_waiter` 保活防 `zap_pid_ns_processes` 误杀子进程；`emu_waiter` 再次 `EMU -> Native` 原地经 `UKN_EXEC_REPLACE` 换像避免 `set_tid` 撞号。[guest_process.h](native/module/guest_process.h) 按同 `ukn_pidns` 判定本地 `kill`/`getppid`/`getpgid`/`getsid`，非同 pidns Native 目标转发 Guest，保护 Anchor 不被误伤。
4. **双平台验收**：WSL2 Linux 6.6.114 x86-64 与 OrbStack Linux 7.2.12 AArch64 上全量 [verify.sh](native/tests/native-proxy/verify.sh)（含新增 [pidns.py](native/tests/native-proxy/pidns.py) 与 `check.sh` UP/SMP）、[nest-go.py](native/tests/native-proxy/nest-go.py) 及非 root `uid=1000` [dynamic-limit-nonroot.py](native/tests/native-proxy/dynamic-limit-nonroot.py) + `pidns.py` 全部 100% 通过，`set_tid_collisions=0`、`pidns_active=0`、`bindings=0`、`sessions=0`，模块干净卸载。

## 源码参考

- [Unkernel arch/wasm：`__ret_from_fork()`、`copy_thread()` 与 Task 用户态入口](https://github.com/vproxy-tools/unkernel-linux/blob/linux-7.3.4/arch/wasm/kernel/process.c)
- [Unkernel arch/wasm：`do_syscall()`](https://github.com/vproxy-tools/unkernel-linux/blob/linux-7.3.4/arch/wasm/kernel/traps.c)
- [Unkernel Native Runtime：`secondary_cpu_run()`](https://github.com/vproxy-tools/unkernel/blob/native/native/runtime/vm.c#L474-L585)
- [Unkernel Native Runtime：`uk_resume()`](https://github.com/vproxy-tools/unkernel/blob/native/native/runtime/vm.c#L948)
- [Linux 进程创建：kernel/fork.c](https://github.com/torvalds/linux/blob/master/kernel/fork.c)
- [Linux 进程退出：kernel/exit.c](https://github.com/torvalds/linux/blob/master/kernel/exit.c)
- [Linux ftrace callback 文档](https://docs.kernel.org/trace/ftrace-uses.html)
- [glibc 动态库加载：elf/dl-load.c](https://sourceware.org/git/?p=glibc.git;a=blob;f=elf/dl-load.c;hb=HEAD)
- [musl 动态链接器：ldso/dynlink.c](https://git.musl-libc.org/cgit/musl/tree/ldso/dynlink.c)
