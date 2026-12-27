<!-- SPDX-License-Identifier: GPL-2.0-or-later -->
<!-- Copyright (C) 2026 unkernel contributors -->

# Native 模式下的 host Socket 与文件操作

**使用入口。** Native Go CLI 用 `--syscall-netns=NAME` 自动创建指定名称的网络命名空间，用 `--syscall-mount` 导出指定的 host 目录。两者可独立启用或组合使用。普通 guest 用户通过标准 Linux 网络命名空间和文件路径使用 host 服务。`--mount` 继续走社区的 9P 实现。

**实现与验收。** [网络补丁](kernel/patches/linux/wasm-route-user-INET-sockets-in-marked-network-names.patch)和[文件补丁](kernel/patches/linux/wasm-mount-native-file-exports-with-kwfilefs.patch)使用 Linux 的网络命名空间、挂载和 fd。启动配置见[第 3 节](#3-通过-netns-选择-host-网络)和[第 8 节](#8-host-文件与目录)，测试入口见[第 9 节](#9-实施顺序与验收)。

**host 直连默认关闭。** [libunkernel](native/CMakeLists.txt) 同时提供 VM 运行时和 [C11 预置实现](hosts/syscall/)。桌面只需分发一个动态库。host 在创建 VM 时注册函数表，可整组关闭网络或文件，也可把单项业务函数置为 `NULL`。现有 Node host 继续使用 `uk_create`，无需修改插件。第 5 节给出 C 接口和注册示例。

> **授权范围是整个 VM。** 初始用户进程仍使用 guest 网络和文件系统。加载动态库不授予权限。host 按 VM 注册允许的操作，并控制网络目的地和文件导出范围。

1. 在 Linux 创建 socket 时选一次后端，把 host 句柄关联到 `struct socket` 对应的协议私有对象。保留 `socket_file_ops`，由专用 `proto_ops` 分发。无需给所有 `struct file` 加字段，收发和等待沿用 Linux socket 分发。
2. 沿用 [NATIVE_PLAN.md](NATIVE_PLAN.md) 第 1、3、9 节的切栈和三层 ABI。`yield_entry` 切回 host 栈后，`libunkernel` 按本 VM 的表调用 C 函数。事件线程、句柄和 I/O 都由 host 库管理。支持 C FFI 的语言可直接传入导出函数地址，继续用 `uk_resume()` 和 `ops.notify` 驱动 VM，无需另外实现网络或文件回调。
3. host socket 始终非阻塞。host 事件线程报告就绪，guest Linux 负责挂起和恢复任务。**Windows 采用 AFD Poll + IOCP 监听就绪，实际收发走非阻塞 Winsock。**
4. **同步调用只让发起调用的 guest 任务等待，文件和网络 I/O 都不能阻塞 vCPU。** host 文件 fd 向 guest 提供同步接口。**Windows 每个 VM 按需创建一个 IOCP**，共用一条事件线程接收 AFD Poll 就绪、普通文件 `OVERLAPPED` 读写完成和控制唤醒。唯一的同步数据写入例外是需要更新共享偏移的追加写，由 host 文件工作线程执行，见第 8 节。

**实施规则。** 每个子步骤必须在 Windows x64 上验收通过，才能继续同阶段的下一步。阶段顺序为 H0–H4 → F1 → F2 → H5。每个阶段结束时，Windows x64、Linux x64、Linux AArch64、macOS AArch64 和 iOS ARM64 都必须通过全量验收，才能进入下一阶段或完成交付。见第 9 节。

## 1. 调用路径

```text
AArch64 应用 → KW_EV_SYSCALL → do_syscall → sys_call_table
  ├─ socket() → 按当前 netns 选择 guest TCP/IP 或 kwsock_ops → yield → Runtime 查表 → host TCP/IP
  ├─ 路径操作 → guest 路径查找命中 kwfilefs 挂载
  │                → kwfile → yield → Runtime 查表 → host 库 → 文件工作队列
  ├─ 其他路径 → guest 原有文件系统（含 9P）
  └─ 已有 fd → Linux fd 表 → 打开时绑定的 file_operations
网络就绪或 socket 关闭完成 → socket 共享完成环 → CPU 0 IRQ 15 → 内核工作项 → 唤醒 guest 任务
文件操作完成（IOCP 或文件工作线程） → 文件共享完成环 → CPU 0 IRQ 16 → 内核工作项 → 唤醒原任务
```

现有 [kwnet](kernel/patches/linux/wasm-kwnet-an-Ethernet-device-backed-by-the-JavaScri.patch) 传的是帧。这条路径上的连接状态、监听端口和 fd 由 guest 协议栈管理。新路径下，guest `bind(127.0.0.1, 0)` 成功后，`getsockname` 返回 host 分配的端口，host 进程可直接连接，无需端口转发。即使没有 kwnet 网卡，这条路径也要能工作。

范围限于 `CONFIG_KW_NATIVE`。支持 TCP/UDP、普通文件和目录，不把任意系统调用号或原生 host 句柄暴露给 guest。Wasm、浏览器、host 程序执行和活句柄快照不纳入。

### 代码核对依据

下文的 Linux 路径相对 `$KSRC`。已核对 Linux 7.3.4 的通用源码与仓库 [补丁序列](kernel/patches/linux/series)。接口定义见 [注册表](include/uk_syscall.h)、[请求类型](include/uk_syscall_types.h) 和 [host 库](include/uk_host_syscall.h)。内核模块参照 `kwnet` 和 [kwvsock](kernel/patches/linux/wasm-kwvsock-an-AF_VSOCK-transport-to-the-JavaScript.patch) 命名为 `kwsock`，专指 host TCP/UDP 后端。`kwvsock` 继续负责 `AF_VSOCK`。文件与目录用 `kwfile_*`。

| 代码入口 | 对设计的约束 |
| --- | --- |
| [arch/wasm](kernel/patches/linux/wasm-add-the-Wasm-WebAssembly-architecture.patch) 的 `kernel/traps.c`、`syscall_table.c` 和 Linux `scripts/syscall.tbl` | 入口已执行 arm64 系统调用分发。应用的 `send/recv`、`poll/select/epoll_wait` 要覆盖实际的 `sendto/recvfrom`、`ppoll/pselect6/epoll_pwait` 等入口。保留系统调用分发，另修正 Native UP 的 IRQ 读取，见第 6 节。 |
| `net/socket.c` 的 `sock_from_file`、`sock_read_iter`、`sock_write_iter`、`sock_poll` | `sock_from_file` 校验 `file->f_op == &socket_file_ops`。自制普通文件会在 socket 系统调用处得到 `ENOTSOCK`。保留 socket 文件即可复用向量读写和 poll 分发。 |
| `net/socket.c` 的 `__sys_listen_socket`、`do_accept`、`do_sock_{get,set}sockopt`，`net/core/sock.c` | 通用路径访问 `sock->sk`、网络命名空间和 `sk_prot_creator`。只存 handle 或只替换收发函数都不够。 |
| [Native SMP 补丁](kernel/patches/linux/wasm-add-native-x86-64-SMP-support.patch) 和 [vm.c](native/runtime/vm.c) | `uk_host_device` 会把从核的普通设备调用转给 CPU 0。`UK_YIELD_DEVICE` 进入公开的 `device_call`。独立的 C socket 后端可以像 [空闲页报告](kernel/patches/linux/wasm-support-native-AArch64-UP-and-SMP-kernels.patch) 一样从当前 vCPU 切回其 host 栈。 |
| [内部 ABI](include/uk_runtime_abi.h) 和 [公开 ABI](include/unkernel.h) | 已有 `uk_boot_info.yield_entry` 与 `uk_host_ops_t`。后者属于 SDK 与库之间的公开接口。直接在内核任务栈调用 libc、Winsock 或 SDK 回调会破坏栈和调用约定，尤其是 Windows x64 上的 SysV 与 MS ABI 边界。 |

## 2. 阻塞点与解除条件

| 优先级 | 问题与后果 | 解除条件 |
| --- | --- | --- |
| P0 构建基线 | 2026-12-19 本机 WSL2 的 `kw-arm64-user` 有 44 个基线后提交，仓库有 45 个补丁。缓存树停在 x86-64 SMP，缺末项 AArch64 和页回收支持。仅用缓存树推断当前 ABI 会出错。 | H0.1 使用独立的 `KSRC` 和输出目录构建 UP/SMP，并核对完整补丁导出内容。 |
| P0 验证环境 | Windows x64 无法运行会阻塞当前子步骤。其他目标缺少构建环境、设备、签名或测试入口会阻塞阶段验收。 | H0.1 在 Windows x64 构建并启动基线。H0 结束时在五个目标上分别完成基线及本阶段全部验证，后续各阶段按第 9 节验收。 |
| P0 能力协商 | 向未启用对应组的 Runtime 发送请求可能导致未知 yield。 | 启动取镜像、Runtime 和本 VM 注册表的能力交集。缺少支持时切换到 host 返回错误，不发送未知 yield，普通网络照常工作。见第 3、5 节。 |
| P0 授权与分发 | 只检查 netns 或挂载点 或只禁用单个 Linux 入口，可能经已有 fd、别名或组合操作访问未授权功能。 | H0.2 验证默认空表、每 VM 独立复制和分发前判空。F1、F2 验证组合操作在任何 host 副作用前完成全部检查。 |
| P0 Linux 对象 | `listen/accept` 需要真实 `sk`。`SOL_SOCKET` 的 get/set 分发不对称，易出现连接失败却读到 `SO_ERROR=0`。 | 验证真实 socket 的创建、失败回滚、拒连错误读取和最后引用释放。见第 4 节。 |
| P0 调度与事件 | 网络就绪和文件完成都可能在 CPU 0 进入 idle 时到达。 | H0 验证 IRQ 原子操作的跨线程作用域。H2 在无周期轮询时验证 UP/SMP 首次等待、重新布防与关闭。见第 6 节。 |
| P0 内存与停机 | guest 用户地址不是 host 指针。fd 复用、异步事件和强停可导致误投、悬挂访问或句柄泄漏。 | 网络请求同步借用内核缓冲区。文件读写和目录枚举由 guest 请求和 Arena 引用共同保护缓冲区。网络事件和文件请求携带唯一标识。停机时先断开 host 线程对 VM 的通知，迟到的结果由 host 回收。见第 5、6、8 节。 |
| P0 Windows 事件后端 | AFD Poll 依赖 Windows 内部接口，目标系统或 Winsock 提供程序可能不兼容。同步成功、取消和关闭竞态都可能产生延迟到达的完成包。 | H2 验证 AFD 设备与 IOCP 关联、事件映射、请求回收和半关闭。F1、F2 验证与文件共用端口时的分流和停机。能力不足时明确报错，禁止静默切换后端。见第 7 节。 |
| P1 应用兼容 | 虚拟 DNS、host 地址、IPv6、套接字选项和各平台错误语义不同。仅跑通回显不能证明普通应用可用。 | 明确支持矩阵，分别验收数字地址、域名、选项、权限及各平台差异。见第 7、8 节。 |
| P0 文件路径与权限 | 挂载点上下的同名路径可以指向两份不同数据。错误回退可能写错或删错文件。 | 路径只选一次后端，明确 dirfd、当前目录和双路径规则。host 出错直接返回。见第 8 节。 |
| P0 文件等待与调度 | 同步文件 API 在 vCPU 上执行或等待工作线程返回，都会让 UP guest 停顿。 | F1.1 在文件操作尚未返回时验证同一 vCPU 上的其他任务、定时器及 socket 均能推进。见第 8、9 节。 |
| P0 Windows 权限互通 | Windows 只读属性表达不了 Linux 的 mode、UID 和 GID。 | 在支持扩展属性的卷上读写 WSL 元数据，逐项核对 Windows、WSL 和 guest 的可见结果。见第 8 节。 |

## 3. 通过 netns 选择 host 网络

### 启动与使用

Native Go CLI 通过 `--syscall-netns=NAME` 指定要创建的网络命名空间。省略选项时关闭，指定选项时必须提供非空名称。下例使用 `hostnet`，名称由调用者选择。默认 shell、`--exec` 和其他进程仍在初始 netns。普通 guest 用户可选择让单条命令或整个 shell 使用 host TCP/UDP。

```sh
# 在 host 启动 VM
unkernel --syscall-netns=hostnet

# 在 guest 以普通用户运行
nsenter --net=/run/netns/hostnet sh
# 退出这个 shell 即回到原 shell 的网络环境
```

上例中的应用也可用 `open("/run/netns/hostnet", O_RDONLY | O_CLOEXEC)` 后调用 `setns(fd, CLONE_NEWNET)`。要在同一线程返回，先打开 `/proc/thread-self/ns/net` 保存原 netns fd。每次检查返回值，进入失败不得继续执行目标命令。切换只影响调用线程，其他线程留在原 netns。新线程和子进程按 Linux 规则继承，`execve` 保留所在 netns。已有 socket 的后端不变。

### 自动创建指定的 netns

1. [CLI](hosts/go/cmd/unkernel/main.go) 将名称传给 [Config](hosts/go/config.go) 的 `SyscallNetNS string`，字段为空表示未启用。CLI 须在解析时拒绝缺值或显式空值。名称必须是 `/run/netns` 下的单个文件名，拒绝 `.`、`..`、包含 `/` 或 NUL 的名称及超长名称。[Start](hosts/go/unkernel.go) 按第 8 节的 Go 创建路径调用 `uk_host_syscalls_init_all(&table)` 并保留网络组。与 `--syscall-mount` 同时使用时合并到同一张表，只调用一次 `uk_create_with_syscalls`。两个选项独立，不自动启用另一组。现有 guest 网络、9P 和 kwtty 不变。
2. guest 启动后、返回 VM 或运行用户命令之前，由 `VM.Exec` 以 **guest root** 调用一次 `kwbox syscall-netns NAME`。名称通过独立的 argv 参数传入，工具再次校验后使用。特权只用于准备环境，调用 CLI 的 host 用户和使用网络的 guest 应用均无需 root。不要给应用或 `nsenter` 安装额外 capability。与挂载工具一样，该启动方式需要 kwtty/vsock。
3. 在 [kwbox](guest/src/kwbox.c) 和 [base 构建](guest/base/build.sh) 加入工具。单独的辅助进程执行 `unshare(CLONE_NEWNET)`，启用 `lo`，通过 `NETLINK_ROUTE` 新建主名精确为 `host_syscall0`、类型为 `dummy` 的设备，收到成功 ACK 后立即删除并再次确认 ACK。[启动工具](guest/src/kwnetns.c)与网络探针共用[创建和删除逻辑](guest/src/kwnetns.h)。无需配置 dummy 地址、路由或保留网卡。无需依赖发行版的 iproute2。
4. 工具仅切换自己的网络命名空间，保留与用户会话共用的挂载命名空间。准备完成后把 `/proc/self/ns/net` 绑定挂载到 `/run/netns/NAME`，父目录允许普通用户遍历，nsfs 文件可只读打开。确认目标与当前 netns 身份一致后退出，挂载引用保持 netns 存活。拒绝覆盖预先存在的同名入口或链接。缺库、镜像不支持、注册或 IRQ 初始化失败、工具不可用、创建或删除失败、发布失败均中止启动。只撤销本次创建的资源并关闭 VM，不把半成品留给用户。

以 `--syscall-netns=hostnet` 为例，在带 iproute2 的 guest 中，准备流程的操作效果等价于由管理员执行以下命令。

```sh
ip netns add hostnet
ip -n hostnet link set lo up
ip -n hostnet link add host_syscall0 type dummy
ip -n hostnet link del host_syscall0
```

### 普通用户切换权限

创建和删除网卡由启动工具承担，需要相应的 `CAP_NET_ADMIN`。普通用户切换网络命名空间遇到的是另一项检查。Linux 7.3.4 的 `net/core/net_namespace.c::netns_install` 在调用者和目标 netns 所属的用户命名空间分别检查 `CAP_SYS_ADMIN`，见 [setns(2)](https://man7.org/linux/man-pages/man2/setns.2.html)。

- 对开启 host socket 的 Native VM，普通用户持有合法的网络命名空间 fd 时，允许仅切换 netns，免去上述两项 capability 检查。支持显式 `CLONE_NEWNET` 和由 nsfs fd 推断类型的 `0`。范围包括可访问的其他 netns 以及切回原 netns，不按 netns 名称鉴权。管理员应将这类 VM 中可取得 fd 的网络命名空间视为用户可加入的网络环境。
- 在 `kernel/nsproxy.c::setns` 区分直接传入的 nsfs fd 与 pidfd，将适用条件传给 `netns_install`。保留 fd 获取、类型、访问控制、seccomp、引用交接和错误检查。pidfd、组合切换、其他命名空间、建网卡、修改路由、创建命名空间和挂载的权限保持原样。未启用网络组以及 Wasm 的行为不变。
- 普通用户使用 `nsenter --net=/run/netns/NAME`，其中 `NAME` 与启动参数一致。[ip netns exec](https://man7.org/linux/man-pages/man8/ip-netns.8.html) 还会创建挂载命名空间并调整挂载，单独放开网络切换不足以运行它。保留这些挂载权限检查。`nsenter` 不自动替换 `/etc/resolv.conf` 或重挂 `/sys`。

### 标志位与 socket 创建

在 `include/net/net_namespace.h::struct net` 增加 Native 专用的 `bool kw_host_socket`。初始 `init_net` 永不置位。`copy_net_ns` 创建新对象时从零开始，即使创建者已在启用的 netns 中。共享同一对象的线程观察同一个标志。

| 操作 | 标志变化 |
| --- | --- |
| 在非初始 netns 成功新建 `dummy`，设备主名为 `host_syscall0` | 只将创建目标 netns 置为 true，重复创建幂等 |
| 创建失败、其他设备类型、其他名称、改名、删除、上下线 | 不变 |
| 把已有设备移入或移出某个 netns | 源和目标都不变 |
| 删除命名入口、进程退出 | 只释放相应引用，仍存活的 netns 保持原值 |
| netns 最后一个引用释放并销毁 | 标志随对象消失，重建同名 netns 不继承 |

在 `net/core/rtnetlink.c::rtnl_newlink_create` 成功路径，等注册、`rtnl_configure_link` 和可选的 master 设置全部成功后，再对 `tgt_net` 执行 `WRITE_ONCE`。检查 `ops->kind` 和最终 `dev->name`，只处理新建分支。不要使用 `NETDEV_REGISTER` 通知，`__dev_change_net_namespace` 移动设备时也会发出它。启用请求必须有有效的网络组、创建槽和可工作的完成环。Runtime 在创建 VM 时通过镜像能力位校验该功能。

`net/socket.c::__sys_socket_create` 取一次 `current->nsproxy->net_ns`，传给 `kwsock_selected` 和实际创建函数。用 `READ_ONCE` 读取标志，`kwsock_create` 按传入的 netns 初始化 socket。仅接管用户创建的 IPv4/IPv6 TCP、UDP。网络组统一管理 VM 内的句柄、完成环和 IRQ 15。已选 host 后的错误直接返回，不尝试 guest TCP/IP。未启用 IPv6 时返回 `EAFNOSUPPORT`。路径型 `AF_UNIX` 由文件挂载决定后端，独立于 IP 网络设置。`AF_VSOCK`、`AF_NETLINK`、原始套接字、`socketpair` 和内核自用 socket 保持原路径。

### 网络验收

按第 9 节在五个目标的 UP/SMP 上验证。桌面覆盖 Go CLI 的四种选项组合和启动失败回收，iOS 由测试 host 注册相同的表并在 guest 运行相同的准备逻辑。验收至少包括以下场景。

- 分别用 `--syscall-netns=hostnet` 和 `--syscall-netns=worknet` 启动，验证只创建指定名称的入口，标记网卡始终名为 `host_syscall0`。覆盖省略选项、缺值、空值、非法名称和同名冲突。
- 在 Alpine、Debian 和 base 验证入口可读、标记设备已删除、初始 netns 未启用。以非零 UID、`CapEff=0` 进入和返回，用真实 host TCP/UDP 对端及 host 句柄计数证明切换效果。核对普通用户依然无法管理网卡或挂载。
- 覆盖创建失败回滚、跨 netns 指定目标创建、改名和移动、销毁重建、切换与并发建 socket、跨 netns 的 `accept`、fd 传递及强停。按原用例回归 DNS、IPv6、混合等待和 VM 隔离。无网络组时保持普通 Linux 切换权限。
### 直连改变的网络语义

- **地址和权限。** `127.0.0.1` 指向 host 进程所在环境。Windows 上运行 DLL 访问 Windows 网络，WSL 只负责编译时不会接管连接。虚拟网卡的 NAT、代理和端口转发规则不约束直连。host OS 决定本地服务访问、通配地址监听和特权端口绑定的权限。host 库校验地址族、长度、端口和 scope，保留 host 的访问拒绝错误。
- **DNS。** guest 的 `10.0.2.15`、网关别名 `10.0.2.2`、DNS `10.0.2.3` 来自虚拟网络。host socket 不会自动解析这些别名，也不能假定 host 有该网卡。先用数字地址验收。在指定 netns 内使用 host 可达的 DNS，核对只有 `lo` 时 glibc `AI_ADDRCONFIG` 的结果。覆盖 UDP 和 TCP，缺少配置时明确报告。单独验证 Alpine 和 Debian 的 `getaddrinfo`。
- **接口发现。** `AF_NETLINK`、`getifaddrs()` 和网卡 ioctl 仍描述 guest。应用把 `10.0.2.15` 用于 host 绑定可能得到 `EADDRNOTAVAIL`。服务端需配置 host 可绑定地址，禁止静默改成通配监听。
- **隔离。** 保留 syscall 入口、LSM 和 fd 权限检查。guest netns、路由、netfilter、抓包及 `/proc/net/tcp` 不会自动反映 host 协议栈。多个启用的 netns 共享 host 的地址和端口空间，监听同一地址可能冲突。切换回 guest 不会撤销已有 fd 的访问能力。

## 4. Linux socket 接入与资源所有权

### 创建和分发

1. 在 `net/socket.c::__sys_socket_create` 确定是否走 host，把显式选择传给内部创建辅助函数。可把 `__sock_create` 的主体提取为带选择参数的实现，现有公开入口默认走原路径。只在原 `pf->create` 位置分流，保留 `security_socket_create/post_create`、族查找、模块引用、`sock_map_fd` 和失败清理。仅判断 `!kern` 无法区分所有内部调用者。
2. 在 `net/kwsock.c` 注册专用的 `struct proto kwsock_proto`，通过 `sk_alloc`、`sock_init_data` 建立 socket 与等待队列。`struct kwsock` 首成员为 `struct inet_sock inet`，后接 token 和同步状态。按实际大小设置 `proto.obj_size`。仅在开放 IPv6 时为 IPv6 对象提供 `struct ipv6_pinfo`，设置 `ipv6_pinfo_offset` 和 `inet.pinet6`，用布局断言检查偏移。参照 `include/net/inet_sock.h`、`include/linux/ipv6.h` 和 `net/ipv6/af_inet6.c`，创建与 accept 共用初始化函数。
3. 保留 INET 前缀是防御性选择。`net/socket.c::kernel_sock_ip_overhead` 按地址族直接调用 `inet_sk/inet6_sk`，仅嵌入 `struct sock` 需要先证明此类入口均不可达。该前缀仍不保证 TCP/UDP 私有布局。`include/net/sock.h` 中 `sk_is_tcp()` 和 `sk_is_udp()` 根据族、类型和协议判定，专用 `ops` 无法阻止强转。检查 `net/core/sock.c` 的时间戳、忙轮询，以及诊断、过滤和析构路径。禁止将 host 对象放进 guest TCP/UDP 哈希表，无法保证安全的入口要在强转前拒绝。
4. 创建期间同步发出 `UK_HOST_SOCKET_OP_CREATE` 请求，成功才发布 fd。将 `sock->ops` 指向 `kwsock_ops`，分发 `bind/listen/connect/accept/getname/sendmsg/recvmsg/shutdown/poll/release`。提供明确拒绝 `mmap` 的回调。`ioctl` 和 splice 分别按下表处理。

| 入口 | 首版行为 |
| --- | --- |
| `FIONBIO` | `fs/ioctl.c` 修改 guest 文件的 `O_NONBLOCK`，与 `fcntl` 一致。host 始终保持非阻塞。 |
| `FIONREAD/SIOCINQ` | 经 `sock_do_ioctl → ops->ioctl` 发专用 `READABLE_BYTES` 请求，校验结果再用 `put_user` 写回 int。TCP 查询可读字节数，UDP 按 `net/ipv4/udp.c` 返回首个报文的长度。0 也可能表示零长度报文，不能据此清除可读位。 |
| 其他 ioctl | 通用网卡查询仍反映 guest 网络。未支持的 host 操作直接拒绝。注意 `sock_do_ioctl` 会对 `-ENOIOCTLCMD` 尝试网卡分发，禁止借此把任意命令传给 host。 |
| TCP `sendfile/splice` | `fs/splice.c::splice_to_socket` 用 bvec 迭代器和 `MSG_SPLICE_PAGES` 进入 `sendmsg`。首版复制数据，按实际发送量推进，保留非阻塞语义。`MSG_MORE` 仅作提示，不缓存待发尾部，故无需 `splice_eof` 刷新。读方向可让 `sock_splice_read` 走 `copy_splice_read`。验证短写和 EOF，禁止向 host 传页指针。 |

### 派生与关闭

| 情况 | 处理 |
| --- | --- |
| `accept/accept4` | `do_accept` 已从监听者复制 `ops`，先分配新文件再调 `ops->accept`。为新连接分配独立 token 和 `sk`，沿用监听者的 `sock_net(sk)`。监听 fd 的非阻塞状态决定是否等待，子 fd 的 `NONBLOCK/CLOEXEC` 由 accept4 参数决定。 |
| `dup*`、`F_DUPFD*`、`fork`、共享文件表 | 复用同一 `struct file` 和 host 对象。`O_NONBLOCK` 是共享文件状态，`FD_CLOEXEC` 属于单个描述符。无需在 host 再 dup 一次。 |
| `close`、退出、覆盖旧 fd | `fs/file_table.c::__fput → sock_close → __sock_release → ops->release` 负责最终释放。关闭某个数字 fd 不能取消其他引用上的 I/O。`shutdown` 改变共享连接的方向状态，唤醒受影响的等待者。 |
| 失败回滚 | 创建失败时清空 `sock->sk` 并回收未移交的 token。`release` 容忍尚无 `sk` 的空壳。覆盖 fd 耗尽、post-create 拒绝、accept 后地址写回 `EFAULT` 等路径，避免与 `sock_alloc_file` 或 `fput` 重复关闭。 |

### Socket 选项分流

各平台的字节透传、host适配、guest 处理、拒绝和静默忽略规则见 [host socket 选项对照表](HOST_SOCKET_OPTIONS.md)。

`do_sock_setsockopt` 会检查 `SOCK_CUSTOM_SOCKOPT`，置位后所有 `SOL_SOCKET` 写入都交给协议。读取侧 `do_sock_getsockopt` 仍直接调用 `sk_getsockopt`。创建和 accept 都要设置标志，读取侧仅对 host 增加分支，保留安全钩子和长度检查。按下列规则成对处理读写。

- **统一字节接口。** 所有发往 host 的选项共用 `getopt`、`setopt` 回调。guest 保留 Linux `optval` 字节和 `optlen`，包括 `SO_REUSEADDR`、`SO_KEEPALIVE`、`SO_SNDBUF`、`SO_RCVBUF`、`TCP_NODELAY` 和 `IPV6_V6ONLY` 等整数选项。
- **Linux 字节透传。** x86_64 和 AArch64 上，[host 库](hosts/syscall/socket/socket.c) 对未单独处理的请求按 Linux 的 `level`、`optname`、选项字节和长度调用 host `setsockopt/getsockopt`，包括未知协议层和高编号。host 内核决定参数是否合法、返回长度和 errno。调用使用 host 进程的权限和网络命名空间。需要限制选项时，注册方可以复制 [socket 回调表](include/uk_syscall.h)，包装 `getopt`、`setopt`，再将允许的请求转交给原回调。
- **字节透传的边界。** 单向字节缓冲区不能表达内嵌指针、跨系统 fd、host 内存映射或需要输入选择器的查询。`linux_flat_option` 按方向排除这些操作，并保留 guest 负责的错误、等待、关闭与地址族状态。例如 `IPV6_ADDRFORM` 可查，但设置需要同步两端地址族。`TCP_REPAIR`、`TCP_ULP`、`UDP_ENCAP`、`SO_TIMESTAMP` 和 `IP_PKTINFO` 等选项均支持字节透传。设置成功只表示 host 接受了选项，guest 消息接口仍不转发 host 控制消息，仍不支持 `MSG_ZEROCOPY`。
- **非 Linux 平台的统一策略。** Windows、macOS 和 iOS 对相同地址族、socket 类型、状态、选项和参数使用同一套读写规则，唯一例外是 iOS 禁用 UDP 的 `SO_BROADCAST`。共享代码决定支持、拒绝或静默忽略。平台适配层负责实现和错误映射，不得自行改变分类。支持的选项可由各端原生实现或模拟，保留实际权限错误和资源限制。只有确认忽略不影响应用正确性时才静默接受，查询不得声称已生效。三端使用相同的用例验证返回值、错误码和回读语义。
- **兼容提示。** 非 Linux host 静默接受 `SO_BSDCOMPAT`、`SO_BUSY_POLL`、`SO_CNX_ADVICE`、`SO_RXQ_OVFL`，TCP 还接受 `TCP_CORK`、`TCP_QUICKACK`、`TCP_THIN_DUPACK`。查询返回 0，只有写入语义的 `SO_CNX_ADVICE` 查询返回 `ENOPROTOOPT`。保留整数长度检查，`SO_BUSY_POLL` 要求非负，`TCP_THIN_DUPACK` 只允许 0 和 1。所有 host 都静默接受 UDP 的 `UDP_GRO`，回读为 0。当前不交付分段大小控制消息，必须保留单个数据报的边界。
- **guest Linux 本地状态。** guest Linux 负责查询域、类型、协议和监听状态。对这四项的设置请求，Linux 使用字节透传，其他平台拒绝。本地超时白名单直接调用 `sock_setsockopt/sk_getsockopt`，避免递归回到 `do_sock_setsockopt`。覆盖 `SO_RCVTIMEO` 和 `SO_SNDTIMEO` 的 OLD/NEW 表示，阻塞路径实际使用相应的剩余时间。
- **host适配。** 查询 `SO_ERROR` 时，host 按第 6 节的规则消费一次待取错误，并按查询容量写回 Linux `int`。设置请求一律拒绝。`SO_LINGER` 使用 Linux 的两个 32 位整数字段。host 校验长度和超时，转换为本机结构体，允许关闭或启用零秒中止式关闭，拒绝启用非零超时。非 Linux 平台对支持的整数选项映射本机编号，统一布尔值和参数检查。Windows 还单独维护 TCP 的 `SO_REUSEADDR` 状态。
- **非 Linux 平台的 UDP。** 对 `SO_KEEPALIVE` 和上述允许的 `SO_LINGER` 设置静默忽略，查询返回关闭。UDP 端口复用可能改变报文归属，`SO_REUSEADDR` 的读写均返回 `ENOPROTOOPT`。Linux 对 `SO_KEEPALIVE` 和 `SO_REUSEADDR` 使用字节透传，对 `SO_LINGER` 使用 host适配。
- **UDP 广播。** Linux 对 `SO_BROADCAST` 使用字节透传。Windows 和 macOS 在字节路径上做 host适配，将 guest `SOL_SOCKET` 的编号 6 映射到原生 `SO_BROADCAST`，以非零整数开启，回读归一化为 0 或 1。iOS 的局域网广播需要额外签名授权，host 库编译时禁用该选项，设置和查询均返回 `ENOPROTOOPT`。非 Linux 三端对 TCP 都返回 `ENOPROTOOPT`。普通 UDP 发送仍走 host 路径。IPv6 没有广播地址。
- **可选的扩展错误报告。** guest 内核对 `IP_RECVERR`、`IPV6_RECVERR` 和各自的 `_RFC4884` 选项校验参数后静默接受设置，不向 host 提交。查询返回 0，`MSG_ERRQUEUE` 仍返回 `EAGAIN`。已连接 UDP 的常规错误交付和 `SO_ERROR` 保持原有语义。
- **低水位和未知编号。** 在等待和 poll 能正确匹配低水位前，拒绝非默认 `SO_RCVLOWAT`。对未单独列出的编号，Linux 默认使用字节透传，其他 host 返回 `ENOPROTOOPT`。

## 5. libunkernel 与每 VM 系统调用表

### 分层命名

| 层次 | 建议命名 |
| --- | --- |
| Linux 内核 | 文件操作用 `kwfile_*`，socket 协议回调沿用 `proto_ops` 的成员名，如 `kwsock_sendmsg()`、`kwsock_recvmsg()` 和 `kwsock_poll()`。内核等待函数也用 `kwsock_*`。 |
| Native 入口与 Runtime | 内核侧入口为 `uk_host_socket()`、`uk_host_file()`。[vm.c](native/runtime/vm.c) 用 `vm_handle_syscall()` 和 `dispatch_socket()`、`vm_handle_host_file()` 解码和分发。host 库的业务符号用 `uk_host_socket_*`、`uk_host_file_*`，例如 `uk_host_socket_recv()` 和 `uk_host_file_read()`。 |
| 内部 ABI | [uk_runtime_abi.h](include/uk_runtime_abi.h) 中的请求和事件分别用 `struct uk_host_socket_req` 和 `struct uk_host_socket_event`。操作码用 `UK_HOST_SOCKET_OP_*`，事件种类用 `UK_HOST_SOCKET_EVENT_*`。两者均独立于 [设备操作码](include/uk_device_ids.h)。 |

### 创建 VM 时注册

[公开 C 头](include/unkernel.h) 增加一个创建入口 `uk_create_with_syscalls`，原 `uk_create(cfg, err, cap)` 等价于传入空表。采用创建时注册，便于在第一个 vCPU 启动前确定 boot 位。每个 VM 保存独立、只读的表副本，运行中不替换。需要改变授权时重新创建 VM。没有进程全局注册表，也不复用设备表或 Linux 的 `sys_call_table`。

[uk_syscall.h](include/uk_syscall.h) 定义仓库内共用的系统调用表。[unkernel.h](include/unkernel.h) 前置声明表类型并声明新创建入口，host 实现不依赖 Runtime 私有头。下列布局包含第 8 节的导出配置，生命周期函数和业务函数都使用目标平台的 C 调用约定。请求、响应和环境通过指针传递，结构体不按值跨库返回。

```c
typedef struct uk_syscall_env uk_syscall_env_t;
typedef struct uk_syscall_req uk_syscall_req_t;
typedef int64_t (*uk_syscall_fn)(void *ctx, uk_syscall_req_t *req);

typedef struct uk_socket_syscalls {
    uint32_t struct_size;
    uk_syscall_fn create, accept, close, bind, listen, connect, getname;
    uk_syscall_fn shutdown, send, recv, readable_bytes, getopt, setopt;
    uk_syscall_fn arm, ring;
} uk_socket_syscalls_t;

typedef struct uk_file_export {
    uint64_t id;
    const char *host_path;
    uint32_t read_only; /* UK_FILE_EXPORT_READ_ONLY | UK_FILE_EXPORT_NATIVE_EXEC */
} uk_file_export_t;

typedef struct uk_file_syscalls {
    uint32_t struct_size;
    uint32_t export_count;
    const uk_file_export_t *exports;
    uk_syscall_fn open, create, close, read, write, truncate, fsync;
    uk_syscall_fn readdir, stat, readlink, access, chmod, chown;
    uk_syscall_fn mkdir, unlink, rename, chdir, getcwd, symlink, ring, cancel;
} uk_file_syscalls_t;

typedef struct uk_syscall_table {
    uint32_t struct_size;
    int32_t (*attach)(const uk_syscall_env_t *env, void **out_ctx);
    void (*request_stop)(void *ctx);
    void (*detach)(void *ctx);
    const uk_socket_syscalls_t *socket;
    const uk_file_syscalls_t *file;
} uk_syscall_table_t;

UK_API uk_vm_t *uk_create_with_syscalls(const uk_config_t *cfg,
    const uk_syscall_table_t *table, char *err_buf, uint64_t err_cap);
```

**预置回调。** [uk_host_syscall.h](include/uk_host_syscall.h) 通过 `UK_API` 从 `libunkernel` 导出以下 C 接口。初始化只写调用方的结构体，不打开目录、不分配 VM 上下文、不启动线程。两个子表是库内共享的只读模板。需要修改时复制相应子表，避免影响其他 VM。

| 导出符号 | 用途 |
| --- | --- |
| `int32_t uk_host_syscalls_init_all(uk_syscall_table_t *out)` | 一次填入结构大小、生命周期回调和完整的 socket、file 两组。成功返回 0，空指针返回 `-EINVAL`。文件导出默认为空。 |
| `int32_t uk_host_syscalls_init(uk_syscall_table_t *out, uint32_t size)` | 校验输出大小，填入结构大小和生命周期函数，两组指针均置为 `NULL`。只初始化调用方的表，不启动线程。 |
| `const uk_socket_syscalls_t *uk_host_socket_ops(void)` | 取得库内只读的网络函数表。 |
| `const uk_file_syscalls_t *uk_host_file_ops(void)` | 取得库内只读的文件函数表。 |
| `uk_host_socket_*`、`uk_host_file_*` | 按子表字段名一一导出业务函数，签名统一为 `uk_syscall_fn`。可按名称解析单个符号，也可复制子表后裁剪。 |

初始化全部回调后，调用方提供本 VM 的目录导出。下例同时启用网络与文件，`exports` 和非零的 `count` 见第 8 节。

```c
#include "uk_host_syscall.h"

uk_syscall_table_t table;
if (uk_host_syscalls_init_all(&table) != 0)
    return NULL;
uk_file_syscalls_t files = *table.file;
files.exports = exports;
files.export_count = count;
table.file = &files;
return uk_create_with_syscalls(cfg, &table, err_buf, err_cap);
```

仅启用网络时，初始化后直接设 `table.file = NULL`，省略文件子表复制和目录配置。保留文件组却未提供导出时，创建 VM 会失败。仅启用文件时设 `table.socket = NULL`。若需禁止删除、改名或修改属主，在创建前把副本中的 `files.unlink`、`files.rename`、`files.chown` 置为 `NULL`。自定义实现也可以用 `uk_host_syscalls_init` 只取生命周期回调，再自行组合子表。

**Windows 接口对照（2026-12-20）。** 用 MSVC x64 `/std:c11 /W4 /WX` 将上述声明和当前 `unkernel.h` 一起编译到两个临时 DLL。Python `ctypes` 取得导出函数地址，向模拟分发器传入空表和两份不同的文件表。核对了表尺寸、部分字段偏移和符号地址。原表随后置空不改变已复制的表，禁用 `unlink` 的副本仍可调用 `read`，另一副本仍可调用两者。实验仅验证 FFI、复制和判空，未接入 VM、生命周期或真实文件操作。

### 表校验和分发

1. **创建时复制。** Runtime 校验顶层表和非空子表的结构大小及必需回调，逐层复制结构并把内部指针指向 VM 副本。在五个 64 位目标上校验顶层 48 字节、网络 128 字节、含导出配置的文件子表 184 字节和各字段偏移。原表可在创建返回后释放。仅授权表中明确提供的操作。
2. **空表不启动后端。** 顶层指针为 `NULL` 或两组指针都为 `NULL` 时不调用 `attach`。非空组需要 `attach/request_stop/detach`。网络组需要 `close/arm/ring`，文件组需要 `close/ring/cancel`，缺少这些回收或通知函数时创建失败，host 应将不用的组整体置空。其余业务槽可分别为 `NULL`。通过校验但不含任何业务槽的子表先按未注册处理，无需控制函数。
3. **逐项检查。** CPU 0 和从核共用分发器，按已复制的请求类型与操作码查固定映射，先校验范围，再检查本 VM 的组和槽。文件 `SUBMIT` 继续按内部操作分派，不能给所有文件操作共用一个绕过检查的提交入口。已知但禁用的操作返回 `-EOPNOTSUPP`，不分配句柄、不入队、不触碰 host 对象。缺项不查找同名符号，不调用默认实现。伪造 boot 位或绕开 guest 分流直接发送未授权 yield 也必须被拒绝。
4. **组合操作。** 在产生任何副作用前，用同一份参数快照检查主槽与全部前置槽。任一为空就拒绝。通过后只调用一次主槽，前置槽仅检查是否非空。已有 fd、继承、dup 和命名空间切换都不能绕过检查。
5. **自定义策略。** 只替换前置槽不会拦截其他主槽。例如包装 `file.open` 不会检查 `O_CREAT`，包装 `file.truncate` 不会检查 `O_TRUNC`，包装 `socket.create` 不会检查 `accept`。需要路径或地址限制时，在所有相关主槽调用同一策略函数，并检查组合标志及已打开对象的身份。

| 请求 | 实际调用的主槽 | 额外检查的前置槽 |
| --- | --- | --- |
| 不带 `O_CREAT` 的打开 | `file.open` | 可写时要求 `file.write`，带 `O_TRUNC` 还要求 `file.truncate` |
| 带 `O_CREAT` 打开，含已有文件 | `file.create` | `file.open`，再按同样规则检查写入与截断 |
| 文件上的 `write/writev/pwrite`、向量定位写 | `file.write` | 无，限可写文件 fd |
| `truncate/chmod/chown/chdir` 及其 fd、适用的 `*at` 变体 | 分别调用 `file.truncate`、`file.chmod`、`file.chown`、`file.chdir` | 无，`fchdir` 同样必须调用 `file.chdir` |
| `symlinkat` | `file.symlink` | Windows 通过 `file.stat`、`file.chdir` 查询名称、固定父目录，展开已有链接时还需要 `file.readlink` |
| `unlinkat` 含空目录、`renameat2` | 分别调用 `file.unlink`、`file.rename` | 无 |
| `sendto/sendmsg`、网络 fd 上的普通写 | `socket.send` | 无 |
| `accept/accept4` | `socket.accept` | `socket.create`，并核对监听对象 |

**权限边界。** 置空 `unlink` 只禁止删除调用，仍可通过已授权的 `rename` 覆盖目标。置空 `connect` 也不禁止 UDP 直接发送。只读用例从空业务表显式列出允许的打开、读取、查询和目录操作，保留必要的控制槽。host 需要限制目录、地址或某类标志时，在实现中另行校验。所有回调共享同一 VM 上下文和句柄约定。

### Runtime 与回调的调用约定

- **环境。** `uk_syscall_env_t` 含结构大小、有效组掩码、Runtime 提供的通知函数 `void (*raise_irq)(void *cookie, uint32_t mask)` 和不透明的 `cookie`。Runtime 只接受已授权组的 IRQ 位。预置实现在 `attach` 内复制必要字段，为该 VM 创建一个上下文，两个组共享。没有 guest 内存指针、公开 VM 结构或第二份 Runtime 全局状态。`attach` 返回前禁止调用 `raise_irq`。Runtime 在 VM 发布且内核注册 IRQ 地址后才接受通知，提前调用不得触发 `ops.notify`。只在首次实际使用时启动 I/O 线程。
- **业务。** 公共头定义 `uk_syscall_req_t` 及其分操作载荷，含大小、组、操作、token、请求 ID、参数、缓冲视图和结果字段。控制结构和输入元数据由 Runtime 在 host 内存中构造，请求结构只在本次调用内有效。业务函数可由不同 vCPU 并发进入，返回非负结果或负的 guest Linux errno。只消费已校验的参数，不按 guest 提供的编号二次分发。除已注册的共享完成环、已接受的文件读写和目录枚举缓冲区外，所有视图在回调返回时失效，跨线程使用的路径和元数据由 host 复制。缺少内存时在产生副作用前报错。
- **文件目标。** `uk_syscall_req_t` 的文件载荷用定宽 `target_kind` 区分 `UK_HOST_FILE_TARGET_EXPORT`（仅打开导出根）、`UK_HOST_FILE_TARGET_PATH`（目录 token 与相对路径）、`UK_HOST_FILE_TARGET_TOKEN`（已打开对象）和 `UK_HOST_FILE_TARGET_LINK_TEXT`（仅创建符号链接时的原始目标文本）。合法空路径按入口语义转换。双路径分别描述两端，互斥字段须清零。Runtime 校验标记与操作是否匹配，host 库复核完整 token、类型和权限。禁止按路径是否为空猜测目标类型。
- **生命周期。** `attach` 失败由实现回收部分资源。成功后 Runtime 对该上下文调用一次非阻塞的 `request_stop`，在业务和停止回调退出后调用一次 `detach`。创建中途失败、正常退出、强停和从未运行即销毁都遵守该顺序。预置实现在 `detach` 返回前切断所有对通知函数和 cookie 的使用，余下的文件读写可以继续持有独立的 Arena 引用并调用其释放函数。具体并发约束见第 6 节。

### C 实现与构建

[native/CMakeLists.txt](native/CMakeLists.txt) 通过 [hosts/syscall/CMakeLists.txt](hosts/syscall/CMakeLists.txt) 将对应平台的 C11 源文件编入同一个目标。桌面输出 `libunkernel.dll`、`libunkernel.so` 或 `libunkernel.dylib`。网络在 `hosts/syscall/socket/`，文件在 `hosts/syscall/file/`。公共上下文、动态索引和导出表由 `hosts/syscall/` 管理，Windows 共享端口在 `hosts/syscall/iocp.c`，沿用 `struct uk_iocp` 和 `uk_iocp_*`。下表列出网络目录。核心逻辑用标准 C11，系统调用和线程封装按平台使用 Win32/NT 或 POSIX 接口。无需 C++、Node、Go 或 Zig 运行时。

| host 网络源文件 | 职责 |
| --- | --- |
| `internal.h`、`socket.c`、`table.c` | 校验 host 参数、实现网络函数、管理每 VM 的句柄表和引用。 |
| `event.c` | 订阅、共享完成环、关闭完成和 IRQ 通知。首次 `ARM` 启动网络监视，Windows 复用每 VM 的 IOCP。 |
| `posix.c`、`epoll.c`、`kqueue.c` | POSIX 收发，按平台选择 Linux epoll 或 Apple kqueue。 |
| `win32.c`、`afd.c` | Winsock 收发、错误映射、AFD Poll 提交、取消与就绪解析。主库链接 `Ws2_32` 和 `Iphlpapi`，NT 结构与入口只在 Windows 源文件内使用。 |

预置实现只依赖公开表头和平台库，不引用 `native/internal.h`、`uk_vm` 私有布局或 Runtime 的未导出符号。嵌入方可直接链接主库，或从可信位置加载主库并解析符号。异步清理可能晚于 VM 销毁，Go SDK 保持主库在进程内常驻。

Native UP/SMP 在 `KW_NATIVE && INET` 下直接编入 `net/kwsock.c`，无需单独的 Kconfig 开关。用 [build_native](kernel/build.sh) 核对两种构建的 `.config` 和生成表。核对 `NET_NS` 和 `DUMMY`。缺少 INET 时文件挂载仍可用，显式请求 `--syscall-netns=NAME` 时启动失败。Wasm 保持原表。新增 socket 与文件实现使用 C，沿用原有切栈汇编和 Zig 版 kwemu，第 6 节的跨线程 IRQ 修正仍涉及 Zig 和构建参数。

### 系统调用注册与启动

- **注册入口。** [unkernel.h](include/unkernel.h) 提供 `uk_create_with_syscalls`，由调用方传入系统调用表。`uk_create` 不注册任何组。guest 内核、Runtime 和预置实现按同一套头文件构建。表和环境通过 `struct_size` 校验大小，请求通过 `size` 校验大小。
- **Node 无需注册。** [Node 插件](hosts/node/binding.c) 继续填充原 `uk_host_ops_t`、`uk_config_t` 并调用 `uk_create()`。空表路径不要求初始化表头或提供生命周期回调，不调用 `attach/request_stop/detach`。原有 `notify`、`device_call`、时钟和随机数等回调的默认行为保持不变。[JS 加载入口](js/node/native.ts) 与 [插件构建](hosts/node/CMakeLists.txt) 无需解析 `uk_create_with_syscalls`。
- **Runtime 能力位。** [uk_runtime_abi.h](include/uk_runtime_abi.h) 的镜像标志 `UK_IMG_FLAG_HOST_SOCKET` 和 `UK_IMG_FLAG_HOST_FILE` 分别占 bit 6、7。请求的组缺少对应镜像能力时创建失败。`UK_BOOT_FLAG_HOST_SOCKET` 和 `UK_BOOT_FLAG_HOST_FILE` 分别占 bit 1、2。网络组需提供 `create` 才会设置网络启动位。Windows 文件组另设 bit 3 的 `UK_BOOT_FLAG_WIDE_INO`，用于映射完整文件标识。note、boot 和 yield 分别为 24、80 和 96 字节。
- **启动顺序。** 两个创建入口共用 [vm.c](native/runtime/vm.c) 的加载路径。先校验并复制表，[uk_boot_layout](native/memory/elf_loader.c) 保持两个新位清零。桌面 ELF 和 iOS Mach-O 均在 `uk_load_image` 成功后核对请求的组与镜像声明是否一致。有有效组才调用一次 `attach`。成功后经 `loaded.boot_info_va` 写入相应 boot 位，保留页回收等原有位，再发布 VM。初始化失败回收部分资源并向 host 报错。
- **iOS 打包。** [kernel.py](hosts/ios/kernel.py) 的 `note[7]` 已知位掩码为 `0xff`，保留 [Mach-O 加载器](native/memory/macho.c) 对 `UK_IMAGE_FLAGS` 的精确校验。[build.sh](hosts/ios/build.sh) 将预置实现编译为静态中间产物。测试工程把它和 Runtime 链接进主程序，应用工程通过 [host.sh](hosts/ios/host.sh) 将二者链接进 `UKHost.framework`。后者仍只导出 `_uk_ios_api`。应用默认不注册直连，内核仍单独打包为 `Kernel.framework`。

**socket 接口。** `uk_host_socket_ops()` 返回只读网络子表。`GETOPT` 和 `SETOPT` 在当前 vCPU 线程同步读写字节缓冲区，详见[选项分流](#socket-选项分流)。

**文件接口。** `uk_host_file_ops()` 返回只读文件子表。guest 内核、Runtime 和 host 共用仓库内的结构定义。`uk_syscall_req_t` 为 224 字节，读写或枚举目录时使用其中的 `file_buffer` 字段传递[共享缓冲区的释放责任](#文件读写共享缓冲区)。

### socket 请求

在 `arch/wasm/kernel/native.c` 中由 `uk_host_socket()` 封装 `host3(UK_YIELD_HOST_SOCKET, req_gpa, req_size, 0)`。维持 `struct uk_yield_req` 的 96 字节布局。[vm.c](native/runtime/vm.c) 的 `uk_resume` 和 `secondary_cpu_run` 都经 `vm_handle_syscall()` 和 `dispatch_socket()` 选择本 VM 的网络函数，写回 `basic.ret` 和 `ctx.yield_ret`。只在当前 vCPU 的 Central Stack 执行一次有界的非阻塞操作，不等待网络，不重入 `uk_resume`。

请求的 `uint32_t op` 取值由 `enum uk_host_socket_op` 定义。下表和后文用后缀简写操作码，例如 `RECV` 表示 `UK_HOST_SOCKET_OP_RECV`。socket 环记录的 `kind` 区分初始化完成、就绪和关闭完成，分别对应 `UK_HOST_SOCKET_EVENT_INIT`、`UK_HOST_SOCKET_EVENT_READY` 和 `UK_HOST_SOCKET_EVENT_CLOSE_DONE`。

| 操作码后缀 | 输入与输出 |
| --- | --- |
| `CREATE / ACCEPT / CLOSE` | 族、类型、协议或监听 token。新 token 由输出字段返回，避免与有符号错误码混用。新对象在内核登记 token 后再启动事件监视。关闭返回已完成或待完成，后者向共享环发布带原 token 的关闭完成记录。 |
| `BIND / LISTEN / CONNECT / GETNAME / SHUTDOWN` | token、规范化地址、端口、backlog、查询方向或关闭方向。返回地址或连接状态。 |
| `SEND / RECV` | token、数据 GPA、容量、标志和可选对端。发送只传 UDP 的 `MSG_MORE`，接收只传 `MSG_PEEK`。host 返回实际复制长度、报文原长和源地址，guest 处理 `MSG_DONTWAIT`、`MSG_NOSIGNAL` 和 `MSG_TRUNC`。 |
| `READABLE_BYTES` | token，返回非负长度或负错误。UDP 查询不消费报文，不改变就绪状态。 |
| `GETOPT / SETOPT` | `protocol` 和 `option` 传 Linux 的 `level` 和 `optname`，`flags` 和 `value` 必须为 0。`data_gpa/len` 指定 SET 输入或 GET 输出容量，GET 通过 `result.copied` 返回实际字节数。 |
| `ARM` | 每 VM 首次有效的 `ARM` 启动网络监视。按 token 设置关注方向并返回即时就绪快照。错误位只表示有待取错误。 |
| `RING` | 绑定本组的共享完成环，或在环满后通知 host 继续发布。两种调用都不返回记录。 |

协议使用定宽字段、显式大小、保留位和布局断言。地址用族、网络字节序的地址字节与端口、IPv6 scope 表达。GPA 用定宽偏移，长度与边界运算用 64 位。host 转换 `AF_*`、`MSG_*`、`SO_*` 和事件位。操作返回非负结果或**负的 guest Linux errno**，禁止直接返回 Winsock 错误号、Darwin errno 或 host fd。未支持的操作返回 `-EOPNOTSUPP`，保留 `EBADF`、`EINVAL`、`EACCES`、`EAFNOSUPPORT`、`ENOPROTOOPT` 等更具体的 Linux 错误。

### 数据和句柄的边界

- **选项字节。** guest 在内核栈上为不超过 64 字节的选项预留缓冲区，更大时按 `optlen` 申请完整连续缓冲区，设置和查询都不分块。零长度仍发起调用，数据 GPA 为 0。设置时 guest 从调用方复制输入字节，查询时只提供输出容量。Runtime 校验 GPA 范围和重叠，将同一块内存作为 `input` 或 `output` 交给当前 vCPU 线程上的同步回调，零长度对应空指针。回调返回后不得保留指针。成功时返回 0，`result.socket.value` 必须为 0，SET 的 `copied` 必须为 0，GET 的 `copied` 不得超过容量。guest 只写回实际返回的字节和 `optlen`。无法分配完整缓冲区时返回 `ENOMEM`，非法用户地址返回 `EFAULT`，无效的成功结果返回 `EIO`。
- **host 资源。** 文件和网络句柄按需分配，库不设每 VM 或进程总数上限。实际容量受 guest fd 限制、host 的 OS 资源和可用内存约束。OS 拒绝时传播对应错误，包括 `EMFILE` 和 `ENFILE`。嵌入方可通过函数表包装器另设策略。dup、fork 共享同一打开对象。
- **预留和统计。** 文件对象自带最终关闭请求，socket 自带待发布事件节点。句柄数仅用于诊断，含 Windows 数据、同步追加、EA 和临时句柄及导出根目录。峰值计入瞬时预留，启用网络时另估计两个控制句柄，仅启用文件时 Windows 另计一个 IOCP。借用的基础 socket 不重复计数。
- **中转内存。** TCP 每次按剩余请求长度申请连续内存，首次最多申请 `KMALLOC_MAX_SIZE`。大于一页时使用 `GFP_NOWAIT`，分配失败后逐级降到更小的二次幂，至多一页时用 `GFP_KERNEL`。发送按实际写入量推进，普通接收允许短读，`MSG_WAITALL` 可继续读取，`MSG_PEEK` 避免重复读取同一前缀。每次回调结束后释放临时缓冲区，等待网络就绪时不持有它。UDP 保持报文边界，接收缓冲区最多申请 `UK_UDP_MAX_DATA` 字节。
- guest 通过 `copy_from_iter/copy_to_iter` 与 socket 层的地址复制辅助函数处理用户内存。收发数据使用有上限、非栈上的内核中转缓冲区，经 `uk_ptr_to_gpa` 传递。不得将 guest VA、iovec、`msghdr`、`struct sock *` 直接交给 host。TCP 短写只推进已发送的迭代器长度，可先用迭代器副本取数。
- **零长数据。** 仅对允许空载荷的操作约定 `(data_gpa, len) = (0, 0)`，省略数据指针转换和 `validate_rw_range`，仍校验请求头、地址和 token。UDP 仍须执行真实收发，必要时传 host 占位地址和零长度。零容量接收按 `MSG_PEEK/MSG_TRUNC` 决定是否消费和报告原长。保留 Linux `sock_read_iter` 对零长度 `read` 的提前返回。非零长度配空 GPA 一律拒绝。
- Runtime 先复制请求头再校验操作、大小、数量、所有嵌套范围和重叠。复用 `validate_rw_range` 的减法检查，排除保留区、只读区和溢出，覆盖恰好结束于 4 GiB 的请求。把校验后的请求转换为 host ABI 的 `uk_syscall_req_t`，仅传独立的定宽标量快照、受限的输入和输出缓冲视图及长度。预置实现不解析 GPA，不接收 Arena 基址或未校验的 guest 指针。输入路径和影响授权的字段先复制，避免另一 vCPU 在校验后改写。检查返回长度后才回写允许的输出。socket 组只长期保留已注册的环视图，单次调用的 guest 请求和收发缓冲区不能留到异步事件处理时使用。按 [NATIVE_PLAN 第 9.3 节](NATIVE_PLAN.md)，仅持有 Arena 引用无法阻止 Linux 重用页，异步文件读写还须由 guest 内核保留对应的分配。
- 各 VM 按文件、网络分别维护动态哈希表，另用链表串联存活对象。扩容只改索引，对象地址保持稳定。库内分配单调递增的 64 位 token，跳过 0，保留全 1，耗尽返回 `EOVERFLOW`。当前 VM 按类型查找完整 token 并检查关闭状态。已关闭和跨 VM 的 token 无效，输入整数不能直接当作 host fd。文件请求另按 ID 索引，排队、取消和取结果都无需移动其余请求。

用户复制可能因 9P、FUSE 或文件映射缺页而睡眠。不要让无关 socket 共同等待一个固定大小的中转池，也不要为内存不足制造网络边沿。分配失败时优先返回已完成字节数，无进展时返回实际内存错误（如 `ENOMEM`）。保留每次分配上限和 VM 内存压力测试，按测量结果决定是否优化分配。

## 6. 阻塞、就绪与销毁

**等待发生在 guest Linux 调度器里。** `yield_entry` 只切换栈，host 处理函数要迅速返回 guest 内核。等待 I/O 时，guest 把调用任务放入等待队列并调度其他可运行任务。只有该 vCPU 无事可做时才走正常 idle 路径。禁止在 vCPU 的 host 栈上阻塞读写、等工作线程、轮询完成标志，或等一把由慢 I/O 长期持有的 host 锁。

| guest 调用 | host 动作 | guest 任务如何继续 |
| --- | --- | --- |
| 阻塞式 `recv/send/accept/connect` | 在非阻塞 socket 上尝试一次。需要等待时登记就绪兴趣并立即返回内核。 | 等待就绪后重试收发或 accept。连接请求只发一次，唤醒后核实连接结果。 |
| 非阻塞 socket | 同样尝试一次，保留后续就绪通知。 | 立即向应用返回结果、`EAGAIN` 或 `EINPROGRESS` 等。 |
| 同步文件 fd | 提交一次有界请求，Windows 常规读写走共享 IOCP，需更新共享偏移的追加和元数据操作由 host 工作线程完成。 | 等待该请求的最终结果，直接消费完成记录，不重复执行原操作。 |

### H0 先打通 Native UP 的跨线程 IRQ

[irqPending](src/a64/tier.zig) 在 Native 上执行 acquire 原子读。[build.zig](build.zig) 为 Native 内核的 kwemu 模块设置 `single_threaded=false`。UP 仍关闭[guest SMP 模型](src/cpu/core.zig)。事件线程、文件工作线程与 vCPU 会并发访问同一个 IRQ 字，因此运行中和进入 idle 前都要检查。

- Native UP/SMP 都用 `@atomicLoad(..., .acquire)` 读取 IRQ 字，保留 Wasm 原路径。对 Native 内核用的 kwemu 模块取消单线程编译假设，独立保留 UP 的 `smp=false`。检查 [run.zig](src/a64/run.zig) 和解码执行路径共用的轮询点、内核取走位的 `xchg`、Runtime 原子置位及启动地址发布。不得用非原子的读改写覆盖同时到达的位。
- 2026-12-19 用 Zig 0.16.0 对 AArch64 freestanding 的最小 acquire 读函数做对照。两种构建均生成 `ldar`，但单线程 LLVM IR 带 `syncscope("singlethread")`。因此 H0 还需检查实际 kwemu 的 IR 作用域，并在持续执行用户态循环时从 host 线程注入 IRQ，验证无需等到 idle 即可响应。
### 共享完成环

guest 内核为每个 Native VM 静态预留[两个独立的环](include/uk_syscall_types.h)。每组有一个 16 字节控制头和 64 个槽，容量只限制一批能发布的记录数。socket 环占 2064 字节，每条 32 字节，携带种类、token、序号、就绪状态和边沿。文件环占 264720 字节，每条有 40 字节完成头和最多 4096 字节内联元数据。文件读写和目录枚举仍直接使用请求自己的共享缓冲区。

1. **注册。** 启用的组安装 IRQ 后，用 `RING` 一次传入环的 GPA 和精确大小。文件侧动作是 `UK_FILE_RING`。Runtime 检查 8 字节对齐、可读写范围、与请求、IRQ 字及另一环的重叠，拒绝重复绑定。初始 `head == tail`、`waiting = 0`、`armed = 1`。绑定成功后才允许业务调用。绑定本身不启动 I/O 线程。
2. **发布。** [socket](hosts/syscall/socket/event.c) 和 [文件](hosts/syscall/file/worker.c) 各用组内锁串行化生产者。host 以 acquire 读取 `head`，写完记录后以 release 发布 `tail`，原子交换 `armed` 为 0。原值为 1 时请求本组 IRQ，多条记录可以共用一次通知。文件请求槽在发布时回收，释放请求容量也可单独唤醒提交者。
3. **消费。** 每组只有一个可重复调度的内核工作项。它以 acquire 取得 `tail` 快照，直接处理到该位置，再以 release 更新 `head`。已发布的槽在此之前不得改写。计数器按 32 位无符号数回绕，差值表示占用量，槽位取计数器对 64 的余数。工作项原子交换 `armed` 为 1，再检查 `waiting` 并复查 `tail`。有新记录就再次调度，覆盖处理期间合并的通知。UP 和 SMP 都需要跨线程的原子操作。
4. **环满。** host 置 `waiting = 1` 后复查 `head`，已有空间就清标志继续发布。仍满时，socket 保留尚未发布的事件节点，文件保留已完成的请求并按完成顺序等待。内核释放槽位后若看到 `waiting`，才以 GPA 和长度均为零的 `RING` 通知 host 补写。双方先交换标志再复查，避免错过刚释放的空间。正常消费不切换到 host 栈。
5. **停机。** host 在各组锁内断开环指针。已提交的文件 I/O 可继续持有独立的 Arena 引用，结束后释放，停机清理无须等待 guest 消费。

### 首次 ARM 启动网络监视

[内核启动代码](kernel/patches/linux/wasm-add-native-x86-64-SMP-support.patch) 在 `uk_start` 中先发 `UK_YIELD_REGISTER`，再调 `start_kernel()`。注册时校验 IRQ 字的 4 字节对齐和 RW 范围，用 release 语义发布 `host_irqs_gpa`，并发读取方用 acquire 取一次局部快照。此时只登记地址，不启动线程。

1. 内核用 `device_initcall(kwsock_init)` 注册初始化函数。它用 `alloc_workqueue("kwsock", WQ_UNBOUND, 0)` 创建专用队列 `kwsock_wq`，调用 `request_irq(WASM_IRQ_SOCK, kwsock_irq, 0, "kwsock", ...)`。成功并绑定 socket 环后才允许 host 创建路径进入事件监视。若安装失败，显式请求 host 的创建操作报错，不回退。
2. 内核登记新 token 后、发布 fd 前发送首次 `ARM`。Runtime 校验协议和 IRQ 地址，host 库核对 token，串行化每 VM 的首次网络初始化。POSIX 此时启动事件线程，Windows 取得第 7 节的共享 IOCP，按需创建。没有 host socket 时不初始化网络监视。`ARM` 快速登记关注方向、返回当前快照，不等待网络。异步提交或修改订阅时必须复查已经就绪的条件，覆盖线程启动前已经到达的数据。
3. `CREATE` 的标志固定为零。首次 `CREATE`、`ARM` 所需的提供程序初始化、设备打开等可能阻塞的步骤交给独立的 host 网络初始化任务。vCPU 只尝试启动或登记等待，不能持初始化锁等待完成。初始化结果通过网络 IRQ 通知 guest 复查初始化状态并唤醒所有等待者，握手成功才发布 fd。失败清理部分资源并向创建者报错。停止优先于启动，不允许重新激活已停 VM。H1 的非阻塞原型只验证数据路径，从 H2 起验证完整的首次 `ARM` 流程。

### 一次阻塞接收

1. 创建或 accept 时完成上述登记和 `ARM`，获得初始就绪状态。应用直接调用 epoll 时，无需预先尝试 recv。监听、连接中、已连接及 UDP 使用不同的有效事件集合。
2. `kwsock_recvmsg()` 通过 `uk_host_socket()` 发出 `RECV`。Runtime 在 `vm_handle_syscall()` 和 `dispatch_socket()` 中经 `socket.recv` 进入已注册的 `uk_host_socket_recv()`，只做一次非阻塞接收。若无数据，非阻塞调用向 guest 返回 `EAGAIN`，同时保持后续就绪通知有效。阻塞调用进入 guest 内核的 `kwsock_wait_readable()`，把当前任务挂到 `sk_sleep(sk)`，按方向重新布防，再检查状态或重试一次，仍不可读才可中断地睡眠。以剩余超时重试，退出时移除等待项。禁止持自旋锁跨 yield 或睡眠。
3. host 事件线程先发布就绪记录，再调 `env.raise_irq(env.cookie, 1u << UK_IRQ_SOCK)`，Runtime 通知函数校验后调用 `uk_raise_irq_mask`。内部 ABI 用 `UK_IRQ_SOCK` 表示位号，内核侧用编译期断言核对 `WASM_IRQ_SOCK == UK_IRQ_SOCK`。使用第 15 位，避开 kwnet 的 2 和 SMP IPI 的 24–27。事件线程不执行 guest 代码。
4. [Runtime](native/runtime/vm.c) 已实现原子置位、futex 唤醒和 `ops.notify`。C host 用 `ops.notify` 唤醒驱动 `uk_resume()` 的线程，回调中不重入 VM。`UK_EXIT_IDLE` 时按 `timeout_ns` 等待通知或定时器，`UK_EXIT_YIELD` 时继续调度。不能依赖 [M1 冒烟测试](native/tests/uk_m1_test.c) 最多睡 10 ms 的轮询。
5. CPU 0 的 `kwsock_irq()` 用 `queue_work(kwsock_wq, ...)` 提交可复用工作项。`kwsock_process()` 直接消费共享环，工作项不绑定 CPU 0，与 `fs/file_table.c` 的 `delayed_fput` 分开排队。专用队列仍可能共享底层 worker，不得在其中等待自身投递的关闭完成事件。工作项批量取事件，普通就绪记录按 token 取得有效对象引用，更新状态后 `wake_up_interruptible_poll`。`CLOSE_DONE` 单独查关闭等待表。被唤醒者重新尝试接收。另一个线程可能已读走数据，就绪不保证本次一定成功。

### 从判空到休眠的竞态

`arch_cpu_idle` 判空后才进入 `UK_YIELD_IDLE`。UP 也有并发生产者，分两步覆盖这个窗口。

1. [vm.c](native/runtime/vm.c) 在 UP/SMP 返回 `UK_EXIT_IDLE` 前对已注册的 IRQ 字做 acquire 读取，非零则立即重新进入内核。
2. 复查后到真正睡眠之间仍可能收到事件。C host 用 Windows 自动重置事件，或用互斥锁保护的 `pending` 标志配合 POSIX 条件变量。通知先置位，等待方检查并消费后才恢复 VM。分别在复查前后注入 IRQ，用无限超时验证两条路径。

### 必须维持的事件语义

- **Linux 统一等待。** `kwsock_ops.poll` 指向 `kwsock_poll()`，先用 `sock_poll_wait` 注册，再读取缓存，返回 `IN/RDNORM`、`OUT/WRNORM`、`ERR/HUP/RDHUP` 等 Linux 位。这里只读状态，不做 host 阻塞等待。由 `fs/select.c` 和 `fs/eventpoll.c` 处理混合 fd、信号掩码、超时、LT、ET 和 ONESHOT。
- **host 订阅。** Linux 首版采用 [LT + EPOLLONESHOT](https://man7.org/linux/man-pages/man2/epoll_ctl.2.html)，一次投递会停用整个注册项。更新时合并仍要监视的读、写和关闭条件，再用 `EPOLL_CTL_MOD` 布防，避免只处理一个方向而丢掉另一个。Windows 按第 7 节提交一次性 AFD Poll 请求，通过 IOCP 取回完成记录。macOS 和 iOS 按过滤器使用 `EV_ONESHOT`。host 触发方式独立于 guest 的 epoll 标志。
- **监听队列。** 每次 `ACCEPT` 后刷新监听者快照。队列仍有连接时保持 IN，队列已空或返回 `EAGAIN` 时清位、重新布防并即时复查。不能因一次成功就无条件清位，也不能要求应用再 accept 一次才能清除陈旧的 LT 就绪位。
- **读就绪。** 初次和每次消费数据后更新快照，耗尽时清位、重新订阅并即时复查，覆盖刚好读空后新数据到达的情况。部分读取后仍有数据要保持 LT。`MSG_PEEK` 不消费数据，不得因成功窥读而清位。FIN、错误和新边沿不能因通知合并丢失。
- **写就绪。** `ARM` 按方向生效。监听 socket 不订阅 OUT。连接中清除本地可写位，单次监视完成或错误。已连接 TCP 和可发送 UDP 用初始快照确认可写，保持本地 OUT，取消持续写监听。发送遇到背压（`EAGAIN` 或短写后复查不可写）才清位并单次布防 OUT，布防后即时复查。恢复可写时更新缓存并唤醒，写端关闭及错误单独处理。
- **SMP 合并。** host 库对同一 token 的非阻塞操作和事件采样串行化，生成递增的 64 位 `seq`。同步返回与共享环中的就绪记录都携带完整快照。内核在同一对象锁内核对 token，只用更新的快照替换状态，解锁后唤醒。过期快照不影响本次 I/O 已完成的字节数。快照与唤醒分开处理。即使环中记录的快照已过期，仍须对有效 token 处理尚未投递的边沿，按当前状态复查。发布时只清除已移交的边沿，之后到达的事件继续排队。
- **引用保护。** 内核以带锁的 token 表持有 `sk` 引用。工作项在表锁内验证 token并 `sock_hold`，解锁后处理，结束时 `sock_put`。release 先摘表并标记关闭，延迟到达的工作项不得再使用已脱离的 `socket` 或等待队列。唤醒可通过 RCU 保护的 `sk_wq` 完成，先检查是否已解除关联。表锁、状态自旋锁均不跨 yield。
- **按需排队。** 同一 socket 可有多条已发布记录，只合并尚未发布的边沿。关闭时摘除未发布的就绪节点，已发布记录由内核按完整 token 过滤，关闭完成单独交付。按队头取事件，epoll 和 kqueue 的栈数组只容纳 `UK_SOCKET_MAX_EVENTS` 个事件。Windows AFD 只处理变更链表，故障或停机时才遍历存活对象。重新启用通知后复查环，有新记录就再次调度。IRQ 位只表示有工作，不能用来计数。

### 连接完成、错误与全双工

- **单一错误来源。** host 库在同一 token 的短临界区内处理连接完成、`CONNECT` 重试、`GETOPT(SO_ERROR)` 和收发。同步调用若早于内核消费事件，先非阻塞检查 host 完成状态。未完成时查询到 0 不证明连接成功。确认完成后只读取一次 host 结果，将失败锁存为正的 guest errno。
- **阻塞与重启。** 首次非阻塞连接尚未完成时返回 `EINPROGRESS`。再次进入 `CONNECTING` 先检查原连接结果，仍在进行且本次为非阻塞时才立即返回 `EALREADY`。阻塞调用（包括 `-ERESTARTSYS` 后自动重启）继续等待同一个 token，不再调 host connect。等待期间若已完成，返回成功或原错误。对已经处于 `SS_CONNECTED` 的 socket 新发起连接返回 `EISCONN`。有限等待耗尽时按 Linux 保留本次进入等待前的错误值。
- **错误只取一次。** 阻塞 connect、`SO_ERROR` 或失败连接上首次实际读写，谁先取走待处理的拒连错误就由谁报告。查询回调返回 0，将正的 errno 写入输出缓冲区。失败的收发或连接操作返回负的 errno。消费时更新快照，旧事件不能恢复已消费的错误。事件交付、poll 和内部探测不得消费应用错误。已建立连接仍要遵守先返回已读数据的规则。
- **信号和超时。** Linux 7.3.4 的 `net/ipv4/af_inet.c::__inet_stream_connect` 使用 `sock_intr_errno(timeo)`。参照 `include/net/sock.h`，无限等待可返回内核内部的 `-ERESTARTSYS`，有限等待被信号打断返回 `-EINTR`。收发先返回已完成字节数，未推进时再处理信号和剩余超时。
- **全双工。** guest 读写方向独立，状态锁仅保护短更新。等待前释放方向锁和 socket 锁，不跨用户缺页复制、yield 或网络等待持自旋锁。阻塞接收不得阻止另一线程发送或 shutdown。阻塞 TCP 的 `MSG_WAITALL` 在 guest 跨多次非阻塞接收累积，遇 EOF、信号、错误或超时可短读。`MSG_PEEK` 不得反复累加同一批数据。
- **半关闭。** 成功 shutdown 后记录 `sk_shutdown` 的 `RCV_SHUTDOWN/SEND_SHUTDOWN` 并唤醒。按 `net/ipv4/tcp.c::tcp_poll` 合成读端的 IN/RDHUP 和双向关闭或终止时的 HUP。接收端保留可交付的数据，读尽后才返回 EOF。写端已关闭按 `EPIPE/MSG_NOSIGNAL` 处理。不能仅凭一次 HUP 丢弃尾部数据。

2026-12-19 在 WSL2 Linux 6.6.114.1 上用三个独立的非阻塞 IPv4 TCP socket 连接本地未监听端口。就绪后分别先 recv、先 send、先查 `SO_ERROR`，三者均报告 `ECONNREFUSED`，随后查 `SO_ERROR` 均为 0。guest 对应的拒连检查见 H2.3。

### 最后引用与端口释放

1. 在 socket 创建或 accept 时从堆上预分配独立的关闭等待对象，包含完整 token、完成状态和引用计数。避免最后释放时因内存不足漏关句柄。最终 `release` 摘除活动映射，禁止新操作，在发 `CLOSE` 前将等待对象登记到关闭表。释放方和表各持一份引用，禁止发布释放方栈上的地址。
2. 无在途操作且可立即取消订阅时同步关闭并摘表。否则（例如 Windows 的 [closesocket 并发限制](https://learn.microsoft.com/en-us/windows/win32/api/winsock2/nf-winsock2-closesocket)），`CLOSE` 唤醒控制通道并返回待完成。事件线程移除监视，待在途调用退出后关闭一次。Windows 必须先取回该 token 在途 AFD 请求的完成包。取消请求返回成功不能代替完成。实际关闭后更新统计，异步对象保留至 `CLOSE_DONE` 成功移交。
3. 允许睡眠时只挂起当前 guest 任务。若可中断等待因信号或退出提前结束，释放方仅放弃自己的引用，不撤销关闭请求。即使此时 `sk` 已释放，表仍持有等待对象。工作项在表锁内按原 token 摘取对象并接管表引用，解锁后标记完成、唤醒、放掉引用。同步完成和重复事件不得二次摘表或释放。
4. guest 正常关机时先禁止新投递，同步 IRQ 并排空工作项，再取消遗留等待、释放表引用和销毁队列。VM 强停按下一节清理 host 资源，不等待 guest 继续执行。在没有其他引用和已接入连接的监听测试中验证正常 close 返回后可重绑。另测提前中断、延迟 `__fput`、TIME_WAIT 和端口占用。

### VM 停止

注册表的生命周期与 [vm.c](native/runtime/vm.c) 中的 VM 运行状态分开。仅成功 `attach` 的上下文进入 `ATTACHED → STOPPING → STOPPED → DETACHING → DETACHED`。用短锁保护状态、在途业务计数和通知引用，跨库调用与等待均在锁外执行。空表沿用原有 VM 路径。

- 只有 `ATTACHED` 可以在锁内取得业务引用。首次停止者先切到 `STOPPING`、禁止新分发并保留上下文，再调用 `request_stop(ctx)`。该回调可与已进入的业务并发，只置位和唤醒，不回调 Runtime。返回后发布 `STOPPED` 并唤醒收尾方。其他停止请求不重复调用，也不能把 `STOPPING` 当作已完成。
- Runtime 通过同一幂等函数 `vm_detach_syscalls()` 收尾。等停止回调返回、在途业务与通知退出，只有取得 `DETACHING` 的一方执行 `detach(ctx)`。返回后清空上下文并发布 `DETACHED`。并发收尾方须等到 `DETACHED` 才能释放资源。`uk_request_stop` 从进入到返回始终持有有效引用，最后释放 VM 前须等已进入的调用退出。host 负责在销毁前阻止新的外部调用使用失效指针。

| 时机 | 允许的动作 |
| --- | --- |
| `uk_request_stop` | 任意线程可发起停止，唤醒 vCPU 和 host，允许由业务或通知回调触发。已处于停止或分离阶段的重复请求直接返回，通知回调内发起停止也不得递归调用 `ops.notify`，不等待 `STOPPED` 或 `detach`，不 join。 |
| `uk_resume` 进入终止分支 | 在 `leave` 的 `if (halted)` 中发起停止，关闭后台通知入口，执行 `vm_stop_secondaries`、`vm_flush_sec_io`，在发布 `UK_STATE_HALTED` 前完成 `vm_detach_syscalls()`。覆盖正常 HALT 和致命 `UK_EXIT_ERROR`，iOS 的 `mapping_lost` 若导致终止须在此分支前判定。返回至 `uk_destroy` 之间无后台通知。普通 idle、yield、busy 不触发收尾。 |
| `uk_destroy` 与 `vm_finalize_free` | 保留 `UK_STATE_DESTROYING` 的所有权交接。运行中由 resume 所有者收尾，空闲或从未运行时由销毁方发起停止并关闭通知入口。`vm_finalize_free` 在放下 VM 持有的 Arena 引用和释放 VM 前复用 `vm_detach_syscalls()`，已分离则直接跳过。 |

Runtime 用独立于 Arena 的通知对象管理 cookie，关停时先禁止取得新的通知引用，再等待已进入者退出。`detach` 将仍有操作的文件线程和 Windows 共享 IOCP 移交独立清理上下文，不能为等待磁盘完成而阻塞 vCPU。业务调用、停止回调和通知回调都不得持有表锁调用外部函数。若回调内部触发销毁，标记待销毁并交给退出回调后的所有者收尾，不能等待自身，也不能在最后一次 `raise_irq` 返回前释放 cookie。停机路径不得依赖 guest 继续调度、消费完成队列或逐个关闭文件。`uk_request_stop()` 不等待 host 磁盘操作，也不承诺撤销其副作用。

## 7. Socket 首版范围与平台差异

| 能力 | 交付要求 |
| --- | --- |
| TCP | IPv4 客户端和服务端，`bind/listen/accept4/connect`、本地与对端地址、短读写、EOF、半关闭和 RST。按调用或 socket 抑制 host SIGPIPE，禁止在库内更改进程全局信号处理器。发送错误映射为 `EPIPE` 且未指定 `MSG_NOSIGNAL` 时，按 Linux 规则向 guest 发送 SIGPIPE。 |
| UDP | 有连接与无连接收发、`connect(AF_UNSPEC)` 解除关联、源地址、零长度报文、`MSG_PEEK`、`MSG_TRUNC`。带 `MSG_MORE` 的发送合并到下一次不带该标志的发送，形成一个数据报。超限返回 `EMSGSIZE`，不能按 TCP 分块。零长度报文与 TCP EOF 分开处理。 |
| 通用 I/O | `read/write/readv/writev`、`sendto/recvfrom/sendmsg/recvmsg`、`MSG_DONTWAIT`、超时和信号中断。检查 `sendmmsg/recvmmsg` 复用消息路径时的部分成功与错误。首版拒绝未支持的控制消息、带外数据和用户 `MSG_ZEROCOPY`，允许内核 `MSG_SPLICE_PAGES` 走复制路径。没有排队错误时，`MSG_ERRQUEUE` 返回 `EAGAIN`，不能消费普通数据。 |
| 等待与状态 | select、poll、epoll 及其带信号掩码的变体。覆盖 `fcntl`、`FIONBIO`、`FIONREAD`、第 4 节选项和 `SO_ERROR`。现有 [kw_defconfig](kernel/patches/linux/wasm-add-kw_defconfig.patch) 关闭 io_uring，暂不扩展。 |
| IPv6 | 支持 TCP 和 UDP，`IPV6_V6ONLY` 默认为 0。验证双栈绑定、映射地址、scope 与权限。同一 host 应用不会因地址族无声切到另一条网络路径。 |

每个阶段结束时，五个目标均运行截至该阶段的全部通用 guest 用例。下表列出各平台还需验证的实现细节。共享代码的目标分别运行、分别记录结果。

| host | 实现方向与专项验证 |
| --- | --- |
| Windows x64 | [WSAStartup](https://learn.microsoft.com/en-us/windows/win32/api/winsock2/nf-winsock2-wsastartup) 与 `WSACleanup` 在 `DllMain` 外配对，最后一个使用者退出后才释放。使用指针宽度的 `SOCKET`、`FIONBIO` 和 `closesocket`。事件后端统一采用 **AFD Poll + IOCP**。同一 IOCP 接收文件读写完成和控制唤醒，无需回环控制 socket。 |
| Linux x64 | 非阻塞、close-on-exec 的 socket 和 accept，发送用 `MSG_NOSIGNAL`，epoll 加可唤醒的控制通道。验证重新布防、描述符复用、host 子进程不继承 socket。 |
| Linux AArch64 | 使用 Linux epoll 后端和 AArch64 Native 内核。独立验证非阻塞、句柄继承、重新布防、IRQ 跨线程可见性与 SMP 事件顺序。 |
| macOS AArch64 | kqueue 读写过滤器和控制唤醒。对缺少原子创建标志的系统，创建和 accept 后立即用 `fcntl` 设置非阻塞和 close-on-exec，失败即关闭，检查并发 host exec 的继承窗口。按 [Apple 的建议](https://developer.apple.com/library/archive/documentation/NetworkingInternetWeb/Conceptual/NetworkingOverview/CommonPitfalls/CommonPitfalls.html) 给新建及接受的 socket 设置 `SO_NOSIGPIPE`。 |
| iOS ARM64 | 各阶段均使用同一应用 `io.vproxy.unkernel`。用签名的 `Kernel.framework` 和 C 测试 host 在真机验证 kqueue、非阻塞、`SO_NOSIGPIPE` 与控制唤醒。覆盖现有网络权限下的收发、后台恢复、页回收和同进程冷重启。 |

### Windows 共享事件循环（AFD Poll + 文件读写 + IOCP）

**每个 VM 最多一个 [IOCP](https://learn.microsoft.com/en-us/windows/win32/fileio/i-o-completion-ports) 和一条取包线程。** 首次有效的网络 `ARM` 或首次打开可读或可写的普通文件时，由相应的 host 初始化任务或文件工作线程创建，先到者创建，后到者复用。并发初始化只发布一次，vCPU 不等待初始化锁。仅查询路径元数据或枚举目录无需端口，仅使用文件无需 Winsock 和 AFD，仅使用网络无需文件工作线程。单个后端初始化失败只回收自身资源。

```text
IOCTL_AFD_POLL             ─┐
ReadFile / WriteFile       ─┼─ IOCP → GetQueuedCompletionStatusEx
PostQueuedCompletionStatus ─┘           ├─ UK_IOCP_AFD     → socket 共享环 → IRQ 15
                                        ├─ UK_IOCP_FILE    → 文件共享环    → IRQ 16
                                        └─ UK_IOCP_CONTROL → 复查变更和停止状态
```

用 [CreateIoCompletionPort](https://learn.microsoft.com/en-us/windows/win32/api/ioapiset/nf-ioapiset-createiocompletionport) 关联句柄时指定类型 key。每批先按 key 分流，再解释请求指针。`UK_IOCP_AFD` 包的 `lpOverlapped` 对应提交时传入的 AFD 查询上下文，`UK_IOCP_FILE` 包用独立的 `OVERLAPPED` 找回第 8 节的读写请求，`UK_IOCP_CONTROL` 包的指针为空。网络完成表示可以重试非阻塞 Winsock 调用，文件完成已经包含本次调用的结果。两类记录分别由各自的内核工作项直接从环中消费。

取包线程用 [GetQueuedCompletionStatusEx](https://learn.microsoft.com/en-us/windows/win32/api/ioapiset/nf-ioapiset-getqueuedcompletionstatusex) 取有界批次。每项独立检查状态，不能用整批返回值或线程的 `GetLastError()` 判断单项成败。先复查停止标志，正常运行时处理控制变更、分发完成、合并同一 socket 的状态，关闭优先于重新布防。先向各自的队列发布结果，再合并本批需要通知的 IRQ 位，经 `env.raise_irq` 通知 Runtime 一次。限制在途文件请求数，每批都处理控制和网络工作。取包线程不执行文件系统调用、不等待工作线程，也不向 guest 复制数据。

#### AFD 初始化和投递

1. **首次 ARM。** 首次 `CREATE` 在 `DllMain` 外按第 6 节初始化 Winsock。首次 `ARM` 解析所需 NT 入口，取得共享端口。参考 [wepoll 的 AFD 封装](https://github.com/piscisaureus/wepoll/blob/master/src/afd.c)，用 `NtCreateFile` 打开独立的 AFD 设备句柄，再用 `CreateIoCompletionPort` 以 `UK_IOCP_AFD` 关联设备句柄。监听目标是请求内的基础 `SOCKET`。可按负载分组使用多个 AFD 句柄，共享这个 VM 的 IOCP。常规 Winsock 调用无需绑定到该端口。
2. **每个 token 最多一个在途请求。** 在 host 分配持久请求对象，内含完整 token、订阅版本、提交掩码、`IO_STATUS_BLOCK` 和单目标 `AFD_POLL_INFO`。把基础 socket 和关注位填入 `AFD_POLL_INFO`，提交 `IOCTL_AFD_POLL`。调用 `NtDeviceIoControlFile` 时第 4 参 `ApcContext` 传 `req`，第 5 参传 `&req->iosb`。取包时 `lpOverlapped` 还原前者，[定向取消](https://ntdoc.m417z.com/ntcanceliofileex) 用 `NtCancelIoFileEx(afd, &req->iosb, &cancel_iosb)`，两处地址无需相同。禁止将栈地址、guest 指针或裸 fd 当作请求身份。首次 `ARM` 在发布 fd 前完成初次提交或报告失败，后续更新由事件线程合并处理。
3. **明确完成归属。** 提交前持有请求引用并登记在途状态，防止完成先于提交函数返回。保持同步成功也投递完成包的模式，不设置 `FILE_SKIP_COMPLETION_PORT_ON_SUCCESS`。用有符号 `NTSTATUS` 和 [NT_SUCCESS](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/using-ntstatus-values) 判断提交状态，涵盖 `STATUS_PENDING`、立即成功和信息态，统一由 IOCP 回收。单独核实异常状态的投包约定，只有确定不会产生完成包时才在提交处回滚。取消返回 `STATUS_NOT_FOUND` 时仍按原请求处理完成。
4. **控制唤醒。** vCPU 先在锁下更新目标掩码、订阅版本或关闭标记，再用 [PostQueuedCompletionStatus](https://learn.microsoft.com/en-us/windows/win32/api/ioapiset/nf-ioapiset-postqueuedcompletionstatus) 投递固定控制 key，包内不携带 guest 指针或需要释放的命令对象。将变更项加入待处理链表，允许重复唤醒。线程在锁下取得快照并清除已接收的变更标记，后续更新重新置位并唤醒。投递失败进入可唤醒的故障退出路径，不得遗留等待者。
5. **查询完成。** 对 AFD 包逐条核对请求状态、返回目标数、目标状态、完整 token和订阅版本。按第 6 节生成完整快照。控制包、取消完成和过期完成不直接产生 guest 网络事件。`ARM` 与同步收发通过同一 token 的状态锁取得当前快照，不等待 IOCP 出队。

**基础 socket。** 参照 [wepoll 的句柄解析](https://github.com/piscisaureus/wepoll/blob/master/src/ws.c) 先取 `SIO_BASE_HANDLE`。分层提供程序拦截时尝试 `SIO_BSP_HANDLE_POLL` 并对返回的下一层重试，限制层数并检测循环。不能确定兼容性就报错。[Winsock IOCTL 说明](https://learn.microsoft.com/en-us/windows/win32/winsock/winsock-ioctls) 中的 `SIO_BSP_HANDLE` 用于 `WSASendMsg`，不能据此推定可供 AFD 监听。基础句柄仅借用，保留原 socket 至查询回收，只对拥有的原 socket 调用一次 `closesocket`。

#### 就绪位与重新订阅

下表的事件名省略 `AFD_POLL_` 前缀，映射参考 [wepoll 的 socket 实现](https://github.com/piscisaureus/wepoll/blob/master/src/sock.c)。Linux 层按状态补齐普通读写位和关闭位。

| AFD 结果 | 处理与下一次订阅 |
| --- | --- |
| `RECEIVE / ACCEPT` | 缓存 IN，通知读者或监听者。部分读、窥读或只接受一个连接后仍可读时保留 IN。耗尽后重新监听并立即复查。 |
| `SEND` | 连接中先核实连接结果。正常写端恢复可写时置 OUT，停止持续订阅 SEND。写入遇到背压才重新关注。 |
| `CONNECT_FAIL` | 结合目标状态和 Winsock 错误完成连接状态转换，锁存一次 guest 错误，唤醒等待者。按第 6 节允许读、写或 `SO_ERROR` 先取错误。 |
| `DISCONNECT` | 确认 FIN 后锁存 IN、RDHUP，停止订阅已确认的断开条件，保留未读数据和反向发送能力。 |
| `ABORT / LOCAL_CLOSE` | 复位按连接状态合成 ERR/HUP。本地关闭只参与资源回收，不得把旧句柄的状态投给复用槽位的新连接。 |

每次完成只结束一次查询。按最新目标掩码扣除已锁存的就绪条件，仍有关注项才重新提交。FIN 后读尽时不再监听 RECEIVE 和 DISCONNECT，若反向写入受阻则只监听 SEND、ABORT 和 LOCAL_CLOSE。订阅版本独立于就绪快照的 `seq`。掩码发生变化时更新目标版本，若旧请求仍挂起则通过 `NtCancelIoFileEx` 定向取消，取回旧完成后再提交最新掩码。取消可能与正常完成竞争。丢弃过期结果时仍须回收原请求并复查当前状态，避免漏掉取消窗口内到达的数据。

#### 关闭与停机

- `CLOSE` 先禁止再次订阅。待该 token 的取消或正常完成被取走、同步 Winsock 调用全部退出后，才执行 `closesocket`，按第 6 节返回同步结果或投递 `CLOSE_DONE`。Windows 内部的 IOCP 完成包与 Linux 等待的 `CLOSE_DONE` 是两层独立通知。
- 关闭最后一个 socket 或普通文件都不关闭共享端口。`uk_request_stop` 设置停止标志并唤醒各线程。停止后禁止新业务提交和重新布防，撤销未提交的文件请求，分别用 `NtCancelIoFileEx` 和第 8 节的 `CancelIoEx` 取消在途操作。取消与提交并发时，提交者返回后复查停止标志并补发必要的取消。可能阻塞的取消由 host 清理线程执行。
- 按第 6 节断开通知后，由独立 host 上下文持有端口、线程、句柄、请求和已取得的 `WSAStartup` 引用，`WSACleanup` 由 host 库负责，Runtime 不直接管理 Winsock。取包线程继续回收两类完成，不再发 IRQ。确认不再有线程提交新操作或投递普通控制包后，由清理方发送最终唤醒。收到最终唤醒且 AFD 和文件的待收包计数都归零才退出。清理方 join 线程，关闭剩余关联句柄，最后关闭端口并配对释放 Winsock。未创建端口时跳过取包流程。
- AFD Poll 属于 Windows 内部接口。首次 `ARM` 检查入口、设备与提供程序。初始化、提交或重新订阅失败时保留原始 NTSTATUS 和 Winsock 错误。首次失败只回滚网络创建，运行中失败唤醒受影响的等待者并报告错误，不静默回退到其他事件后端。

### 绑定、端口复用与 FIN

- **未绑定状态。** [Winsock getsockname](https://learn.microsoft.com/en-us/windows/win32/api/winsock/nf-winsock-getsockname) 返回 `WSAEINVAL` 时，仅对确认尚未绑定的 INET socket 合成 `0.0.0.0:0` 或 `[::]:0`。跟踪 connect、listen 和首次发送触发的隐式绑定，不能掩盖其他查询错误。
- **Windows TCP 服务端。** 常见程序会在 bind 前开启 [SO_REUSEADDR](https://learn.microsoft.com/en-us/windows/win32/winsock/using-so-reuseaddr-and-so-exclusiveaddruse)。建议为此用例提供有限兼容，记录并回读 guest 请求，host 绑定前使用 `SO_EXCLUSIVEADDRUSE` 防止抢占。不能开启 Winsock 的同名选项来模拟 Linux，也不能承诺完全相同的 TIME_WAIT 重绑语义。独占保护设置失败须报错，UDP 和 `SO_REUSEPORT` 另行处理。重绑失败时记录原始错误。`WSAEADDRINUSE`（10048）映射 `EADDRINUSE`，`WSAEACCES`（10013）默认映射 `EACCES`，不能仅凭 10013 判定 TIME_WAIT 或掩盖权限错误。
- **Windows TCP 半关闭。** 分开记录对端停止发送与数据已读尽。对已建立连接，结合 AFD 的 `DISCONNECT`、`ABORT`、目标状态和非阻塞探测区分 FIN 与复位。确认 FIN 后可报告 RDHUP，仍有尾部数据时同时保留 IN。普通正容量接收返回 0 才确认读尽，不能因为 HUP 直接丢弃剩余数据或禁用反向发送。若平台只能在数据读尽后识别 FIN，需记录 RDHUP 时序限制。

### Windows host 对照实验

2026-12-19 在 Windows build 26200 上用 Python 直接调用 NT、IOCP 和 Winsock 接口，使用 IPv4 回环，未经过 Unkernel。AFD 测试使用独立设备句柄和一个 IOCP，每组运行 3 轮。下表记录 host 行为，VM 关闭和 SMP 竞态的验收见 H2、H4。

| 场景 | 实测结果 |
| --- | --- |
| 挂起、立即完成与取消 | 先监听后发送返回 `STATUS_PENDING`，已有数据时提交返回 `STATUS_SUCCESS`。两种情况各取到一个 RECEIVE 完成包，随后仍能读到完整的 5 字节。定向取消挂起请求后取到 `STATUS_CANCELLED`，未把取消当作就绪。 |
| 监听、UDP 和拒连 | 监听者收到 ACCEPT，零长度 UDP 报文触发 RECEIVE。连接未监听端口时，请求本身成功，事件为 CONNECT_FAIL，目标状态为 `0xC0000236`，Winsock `SO_ERROR` 为 10061。 |
| FIN 后反向写背压 | 对端发送 5 字节再半关闭，收到 DISCONNECT 后仍能读完尾部数据，再读返回 0。反向写入 131072 字节后遇到背压，只关注 SEND、ABORT 和 LOCAL_CLOSE。控制包能单独唤醒 IOCP，随后 50 ms 内没有多余完成。对端读走积压数据后收到 SEND，反向发送成功。 |
| 旧方案对照 | 相同半关闭写背压下，WSAPoll 仅请求可写仍连续 20 次返回 HUP，每轮共耗时 0.10–0.17 ms。该结果只说明旧方案的空转风险，未测量 CPU 占用。 |
| 地址与端口独占 | 未绑定 IPv4 TCP 和 UDP 的 `getsockname` 均返回 10022。3 轮独占绑定中，已有监听者时再次绑定均返回 10048。仅关闭监听者和服务端先发 FIN 后双方正常关闭两组均可立即重绑，未复现 10013。 |

**共享端口对照（2026-12-20）。** 在 Windows x64 build 26200 上用 Python 直接调用 NT 和 Win32 接口，未经过 Unkernel。将 AFD 设备和本地临时文件关联到同一个 IOCP，挂起 UDP 回环可读查询，在偏移 13 写入 5 字节，发送回环数据报并投递控制包。等待 50 ms 积累完成包后，3 轮均由一次 `GetQueuedCompletionStatusEx` 取回三种 key，核对了请求指针与状态。再从偏移 13 请求读取 16 字节，均返回原有 5 字节。从偏移 18 读取均先返回 `ERROR_IO_PENDING`，完成包为 `STATUS_END_OF_FILE`（`0xC0000011`）和 0 字节。未覆盖立即成功、取消或 VM 停机。

**定向取消对照（2026-12-20）。** 同一环境下对 UDP 回环挂起 AFD Poll，刻意给 `ApcContext` 和 `IO_STATUS_BLOCK` 分配不同地址。3 轮均先用前者取消，返回 `STATUS_NOT_FOUND`，再用后者取消成功。每轮只收到一个 `STATUS_CANCELLED` 包，指针等于 `ApcContext`，字节数字段为 16。先判完成状态，不能把非零字节数当作就绪。

### 跨平台 UDP 截断与错误

- **UDP 合包。** Linux 通过原生 `MSG_MORE` 合包。Windows、macOS 和 iOS 按 socket 保存首片的目的地址和已接收的前缀，缓冲区随数据增长，最后一片到达时一次发送。每次只返回当前片的字节数。合包超长时丢弃前缀，最后一片遇到 `EAGAIN` 时保留已接受的部分以便重试。关闭 socket 丢弃未完成的报文。
- **报文原长。** [UDP 接收](hosts/syscall/socket/udp.c) 将原长记入 `packet_len`，向 guest kernel 返回实际写入的 `copied = min(容量, 原长)`。guest kernel 比较这两个长度，在容量不足时设置输出 `MSG_TRUNC`。只有 guest 调用方传入 `MSG_TRUNC`，guest kernel 才向其返回原长。`MSG_PEEK` 保留首包，零容量接收和空报文分别处理。
- **Linux 接收。** 在当前 vCPU 线程上调用 `recvfrom`，直接写入 guest kernel 提供的共享缓冲区。host 始终附加 `MSG_TRUNC` 取得原长，省去 host 整包分配和二次复制。guest kernel 仍按第 5 节通过 `copy_to_iter` 将数据写入用户空间。
- **Windows、macOS 和 iOS 接收。** 容量为 64 KiB 时直接写入共享缓冲区。容量更小时，为避免[短缓冲截断](https://learn.microsoft.com/en-us/windows/win32/api/winsock2/nf-winsock2-recvfrom)丢失原长，先接收整包，再向共享缓冲区复制 `copied` 字节。每个 VM 首次需要时分配一块 64 KiB 的 host 临时区，所有 UDP socket 在 `socket_lock` 保护下复用，清理该 VM 的 socket 时释放。回调返回后不保留共享缓冲区指针。
- **指定其他目的地址。** 对已连接 UDP 传给 `sendto` 的显式目标重新校验地址族与长度。验证默认对端保持不变，若平台不支持则明确报错，不能临时断开共享 socket。单独验证各平台 UDP 解除关联后的本地地址和后续收发。
- **未连接 UDP。** Windows 在首次发送前通过 `WSAIoctl` 将 [SIO_UDP_CONNRESET](https://learn.microsoft.com/en-us/windows/win32/winsock/winsock-ioctls) 的输入设为 `BOOL FALSE`，关闭 ICMP 端口不可达报告，避免后续 `recvfrom` 或 `MSG_PEEK` 意外收到 `WSAECONNRESET`。
- **已连接 UDP。** 对照 Linux `net/ipv4/udp.c`，未开启 `IP_RECVERR` 时已连接 socket 仍可能收到硬错误。对同一 token 串行执行连接与选项切换，连接成功后开启报告，`connect(AF_UNSPEC)` 解除关联后再关闭。端口不可达映射为 `ECONNREFUSED`，按第 6 节处理待取错误。切换失败须回滚或明确报错，不能静默丢失错误。
- **首包长度。** `FIONREAD/SIOCINQ` 在未绑定时直接返回 0，避免探测触发自动绑定。Linux 用 `recvfrom(fd, NULL, 0, MSG_PEEK | MSG_TRUNC, NULL, NULL)` 取得首包原长，无需接收载荷。[Winsock 的 FIONREAD](https://learn.microsoft.com/en-us/windows/win32/winsock/winsock-ioctls#fionread) 会统计整个队列，Apple 平台的原生结果也不能直接用作首包长度。三者均用 `MSG_PEEK` 将首包读入上述临时区。探测与实际接收互斥。无数据和空报文都返回 0，空报文仍可读。探测遇到待取错误时不得把同一错误重复入队。

2026-12-19 在 Windows build 26200 上，已连接 IPv4 UDP socket 能用 `sendto` 将数据送往另一回环端点。随后普通 `send` 仍发往原对端，`getpeername` 未变。此结果仅覆盖该 host 的 IPv4 回环。

**host 对照实验（2026-12-19）。** 在 Windows build 26200 上用 Python 直接调用 Winsock，做 5 轮非阻塞 IPv4 UDP 回环测试，每轮新建一个 socket，依次测试未连接、已连接和解除连接，报告开关依次为关、开、关。向已关闭端口发送后，5 轮均在未连接和解除连接时探测到 `WSAEWOULDBLOCK`，已连接时窥读和随后一次普通接收都得到 10054，再次接收得到 `WSAEWOULDBLOCK`。解除连接后均可正常接收其他对端的数据。另测依次排队 0、4、3 字节报文，原生 `FIONREAD` 依次报告 7、7、3，窥读得到 0、4、3。该实验未经过 Unkernel。

## 8. host 文件与目录

### 通过 `--syscall-mount` 挂载 host 目录

`kwfilefs` 只向 Linux 提供一个可挂载的目录根。应用打开文件时，guest 内核在这个根上取得目录 token，把剩余相对路径交给已有的 `kwfile_open → kwfile_acquire`，成功后发布普通 Linux fd。后续调用按 fd 直达原有 file syscall 实现。对于没有 fd 的操作，例如 `stat("a")`、`mkdir("d")` 和 `rename("a", "b")`，同样在挂载根处分流，直接提交相应操作，无需先打开目标。

```text
unkernel --syscall-mount ./work:/work --syscall-mount ./refs:/refs:ro --mount ./shared:/shared
```

| guest 操作 | 解析与执行 |
| --- | --- |
| `open("/work/src/a", O_RDWR)` | guest 解析到 `/work` → `OPEN(dir_token=工作目录挂载根, path="src/a")` → 文件 token → Linux fd |
| `read(fd, ...)`、`fstat(fd, ...)`、`close(fd)` | 直接使用文件 token。最后引用释放才提交 `CLOSE`。 |
| `cp /refs/a /work/b` | 两次打开各用自己的挂载根，按已有读写路径复制。 |
| `rename("/work/a", "/refs/b")` | 两个挂载不同，返回 `EXDEV`，两端均不修改。 |
| `open("/shared/a", ...)`、`open("/work2/a", ...)` | 前者由 9P 处理，后者按 guest 自己的挂载关系查找。 |

#### CLI 与启动

1. 在 [Go CLI](hosts/go/cmd/unkernel/main.go) 用 `parseMountSpec` 解析 `--syscall-mount HOST_DIR:/guest/path[:MODE]`，省略 `MODE` 或指定 `rw` 表示读写，`ro`、`r` 表示只读。受信任的目录可通过 `rx`（只读）或 `x`、`rwx`（读写）启用 [Native 执行](NATIVE_SYSCALL.md#41-通过---syscall-mount-选择执行模式)，需要 Linux Host 及可用的代理会话。该选项支持重复指定和 Windows 盘符，错误提示带实际选项名。在 [Config](hosts/go/config.go) 增加 `SyscallMounts []MountConfig`。`Mounts`、`VM.Mount`、9P 的 `ExportRouter` 和端口 564 保持原义。两类挂载共用 `normalizeGuestMountPath` 和目标冲突检查，禁止同点覆盖。首版不在 `kwfilefs` 内嵌套挂载，遇到这种配置在启动前报错。仅用 9P 的行为不变。
2. [Start](hosts/go/unkernel.go) 在启动 vCPU 前为每项分配 VM 内唯一的非零导出 ID，记录 host 目录以及相互独立的 `ReadOnly` 和 `NativeExec` 属性。经 [runtime.Start](hosts/go/internal/runtime/vm.go) 传给 [Windows](hosts/go/internal/abi/lib_windows.go) 和 [Unix](hosts/go/internal/abi/lib_unix.go) 的创建入口，Unix 同步接入 [C 桥](hosts/go/internal/abi/bridge_unix.c)。有目录挂载或启用 `--syscall-netns=NAME` 时，从主库调用 `uk_host_syscalls_init_all`，清空未请求的组。有文件导出时复制文件子表并附上导出配置。最后调用一次 `uk_create_with_syscalls`。两项都没有配置时直接调用 `uk_create`。
3. guest 启动后、返回 VM 或执行用户命令前，用 `VM.Exec` 以 root 运行 `kwbox syscall-mount ID /guest/path [ro]`。在 [kwbox](guest/src/kwbox.c) 和 [base 构建](guest/base/build.sh) 注册工具，复用 [kw9p](guest/src/kw9p.c) 的建目录和已挂载检查，调用 `mount("kwfile:ID", target, "kwfilefs", flags, NULL)`。只把 ID 交给 guest，host 目录名不进入命令行或挂载表。此启动方式依赖 kwtty/vsock 执行一次命令，文件访问不经过 vsock。缺库、镜像不支持、工具缺失、禁用 vsock 或任一挂载失败均返回启动错误，关闭部分启动的 VM 并回收导出，禁止自动改走 9P。

#### 每 VM 的目录授权

注册文件组时必须提供非空导出表。未注册文件组的 VM 仍可使用 guest 文件系统和 9P。网络命名空间不改变文件的可见范围，跨 netns 使用已打开的文件 fd 也不会重新选路。

- 在 [文件子表和 attach 环境](include/uk_syscall.h) 增加导出数组及数量，每项含 ID、host 路径和权限位。`read_only` 低两位分别对应 `UK_FILE_EXPORT_READ_ONLY` 和 `UK_FILE_EXPORT_NATIVE_EXEC`，其余位必须为零。创建时校验并复制，拒绝空表、无效指针、重复 ID 和不合法的目录配置。预置实现在 `attach` 时打开并固定各导出根目录，失败逐项释放。授权跟随目录对象，路径被替换后不能换根。导出配置由 VM 持有，`attach` 环境在 64 位目标上为 48 字节。
- 继续用 `UK_BOOT_FLAG_HOST_FILE` 初始化文件环和 IRQ 16。Runtime 和预置实现拒绝来自 guest 的 host 绝对路径和无目录来源的相对路径请求。未授权的导出 ID 不能换取根目录。
- 在 [目标类型](include/uk_syscall_types.h) 增加 `UK_HOST_FILE_TARGET_EXPORT`，仅用于 `OPEN`，要求只读打开且带 `UK_FILE_DIRECTORY`，复用 `target.token` 传导出 ID，其余目标字段为零。经 `file.open` 返回新的根目录 token 和有效的只读、Native 执行权限位。普通文件的 `OPEN` 也返回所属导出的 `UK_FILE_NATIVE_EXEC` 位。ID 只用于选根，不能当作已打开文件的 token。之后全部复用 `PATH(dir_token, path)` 和 `TOKEN(token)`。同步修改 Runtime 的 `file_target/file_slot`、[host 参数校验](hosts/syscall/file/file.c) 和 [accept_job](hosts/syscall/file/worker.c)，保持第 5 节逐槽和组合操作检查。
- 每个 host 打开对象继承导出引用，改名时两个路径目标独立查表。只读由 host 导出和 guest 挂载共同收紧。host 拒绝对只读导出的可写打开、创建、截断、写入、改权限或属主、建目录、创建符号链接、删除及改名，返回 `EROFS`，包括 fd 变体和 `O_RDONLY | O_TRUNC`。guest 为修改操作取得实际挂载的写引用并配对释放，fd 存活期间保留可写打开所需的挂载引用。重新挂载或移交 fd 都不能放宽原授权。

#### Linux 路径查找与 fd 创建

在 `CONFIG_KW_NATIVE` 下注册无块设备的 `kwfilefs`。每次挂载建立独立 superblock 和根目录 inode/dentry，私有数据保存内部目录对象，其中包含根目录 token 和只读属性。根目录提供挂载和遍历所需的最小操作。挂载点下不维护 host 目录树的 dentry 或 inode 缓存。仅为打开的对象分配独立 inode，私有映射按需缓存文件页，不实现第二套 `.lookup/.create/.getattr/.setattr/.rename` 来执行 host 业务。

[kwfile_route](kernel/patches/linux/wasm-mount-native-file-exports-with-kwfilefs.patch) 固定显式 dirfd，标明哪些用户请求允许在路径查找时转交 host。普通路径由 guest VFS 确定经过哪个挂载。

1. **沿用一次 Linux 路径查找。** `struct filename` 保存本次查找的目录引用、挂载根和后缀。`fs/namei.c::kwfile_boundary` 按实际 `struct path` 识别挂载。未命中继续 guest 查找，命中后由对应操作消费结果，失败返回原错误。
2. **在边界取走剩余路径。** `link_path_walk` 开始处理下一个分量前检查当前目录。命中时固定挂载根、基准目录引用及剩余路径，保留尾部斜杠和未展开完的 guest 链接后缀。RCU 遍历先转为有引用的遍历，无法固定时按原流程重试。在 `terminate_walk` 前保全结果。解析父目录和链接时可以在退出 RCU 后提交目录或链接查询，最终操作在结束遍历后提交。把分流结果传回原调用，不用通用 errno 猜测是否命中。
3. **处理最后一个分量。** `path_openat` 在 `open_last_lookups` 进入挂载根后、`do_open` 前也检查一次。`path_lookupat` 在最终解析后同样检查，覆盖 `open("/work")`、`stat("/work/")`。打开根时相对根 token 打开 `.`，每次获得独立目录游标。保留 `do_sys_openat2` 的一次 `FD_ADD`，释放未用的临时 file，host 创建或截断只能执行一次。未支持的 `O_PATH` 组合、`O_TMPFILE` 和解析约束在副作用前拒绝，`RESOLVE_NO_XDEV` 禁止穿越挂载。
4. **按父目录分流名称修改。** 在 `path_parentat` 返回前覆盖父目录恰好是挂载根的情况。`mkdir("/work/new")` 可以直接提交尚不存在的名称。`unlink/rmdir/rename` 操作挂载点本身时保留 guest VFS 的挂载点保护，不能删除或改名导出根。重命名要等两端的父目录都解析并固定后再比较。例如 `renameat(work_fd, "a", AT_FDCWD, "/work/b")` 的两端能落到同一挂载。两个普通 guest 目标继续原流程，同一 `kwfilefs` 挂载提交一次 `RENAME`，跨挂载返回 `EXDEV`，即使两个挂载指向同一个 host 目录。
5. **复用现有打开对象。** `struct kwfile` 持有可选的挂载根 `struct path` 引用，保留独立的 `struct file`、`kwfile_ops` 和 `kwfile_dir_ops`。这些已有的 Linux 分发入口继续负责用户缓冲区、偏移、目录游标、等待与最后释放。文件内容和属性由 host 执行，读写、枚举、同步和关闭无需重新查路径或增加一次 yield。挂载根自身持有的内部 token 不反向引用挂载，避免循环引用。

#### 目录、路径边界和卸载

- **目录 fd 与 cwd。** 相对 `openat` 使用固定的目录 token，绝对路径仍从 guest 根查找。合法的 `AT_EMPTY_PATH` 按 fd 处理。`chdir/fchdir` 先通过 `file.chdir` 取得独立目录引用，再把 guest `fs_struct.pwd` 设为挂载根，配套保存实际子目录引用。两者在 `fs->seq` 保护下同时换入或取快照。`AT_FDCWD` 的相对路径从该快照的子目录 token 开始，不能误用挂载根。离开挂载时一起更新，锁外释放旧引用。覆盖 `CLONE_FS`、复制和退出。`getcwd` 用当前命名空间的挂载位置和 host 按句柄取得的导出内相对路径组成 guest 路径。目录被改名后按实际位置返回，无法还原时报告错误，禁止泄露 host 绝对路径。
- **父目录。** 常见的 `src/a` 一次提交整个后缀。遇到 `..` 时才分段，先用 `CHDIR` 解析前段并取得临时目录 token，回复标明是否到达导出根。内部的 `..` 由 host 在导出内解析，根上的 `..` 从固定的挂载根交还 guest 的父目录遍历，继续处理余下分量。例如 `/work/src/../../etc` 在确认 `src` 可搜索后到达 guest 的 `/etc`，`/work/missing/..` 应报 `ENOENT`。遵守 guest 的根限制和最终分量规则。禁止先折叠路径或让 host 查找导出根的父目录。目录被外部移走时，已有 fd 仍指向原对象。对 `..` 必须按目录身份验证父目录仍在导出内，无法确认时返回 `ESTALE`，不得用旧路径猜测。
- **导出内解析。** [POSIX](hosts/syscall/file/posix.c) 和 [Windows](hosts/syscall/file/win32.c) 工作线程都从已固定的目录句柄逐级解析，修改操作相对固定的父目录执行。host 独立检查越界和两个目标的归属，不能依赖 guest 已过滤路径。host 逐级禁止跟随符号链接和 Windows 重解析点，遇到需要展开的链接时报告 `ELOOP`。Windows 把链接文本中的反斜杠转为斜杠，仍拒绝盘符、设备名和备用数据流。带 host 盘符的绝对链接或联接点不能作为 guest 路径使用。
- **跟随已有符号链接。** 普通路径仍整段提交。仅在遇到 `ELOOP` 后，guest 从原始 dirfd 或路径起点重走一次，用 `READLINK` 分段查找链接。相对目标从链接所在目录解析，绝对目标从 guest 根解析。剩余路径继续遵循挂载和 `..` 规则，可以进入另一挂载。guest 与导出内的链接共用 Linux 的 40 次展开上限。保留 `lstat`、`readlink`、`O_NOFOLLOW`、删除和改名对末端链接本身的语义。最终操作仍禁止 host 跟随链接，被并发替换时可以返回 `ELOOP`。
- **未覆盖的操作。** xattr、`statfs` 和 `/proc/self/fd` 重开仍不支持。缺少对应 host 操作或真实子项 inode 的入口须明确失败，不能对占位根或被遮住的 guest 文件操作。内核自用路径、挂载和卸载保留 VFS 控制流程。
- **卸载与停机。** 打开的文件、目录、cwd 和在途路径操作固定挂载，正常卸载遇忙返回 `EBUSY`。延迟卸载后新路径按当前命名空间解析，旧 fd 仍指向原对象。最后引用消失后释放挂载根 token，禁止在 VFS 销毁锁内等待完成。VM 配置持有的导出目录在停机且最后一个相关任务退出后关闭。沿用现有取消、Arena 引用和停止流程。

#### 挂载功能验收

按第 9 节先完成 Windows x64 各子步骤，再用同一套代码在 Windows x64、Linux x64/AArch64、macOS AArch64 和 iOS ARM64 做 UP/SMP 验收。四个桌面目标跑 Go CLI 和 guest 命令，iOS 在测试应用内用相同 C 注册表导出 Documents 子目录，由 guest 探针挂载。以下项目单独记录，不沿用直连的通过结果。

| 步骤 | 通过条件 |
| --- | --- |
| 1. 注册与挂载 | 无配置时不注册回调。覆盖多个导出、只读和可写并存、挂载表可见、重复目标、无效 ID、启动中途失败清理、仅网络和仅挂载两种配置，以及与 9P 共存。 |
| 2. 未修改的程序 | 同时挂载 9P 和 `kwfilefs`，用 shell 跑 `ls`、`cat`、重定向、`cp`、`mkdir`、`mv`、`rm`，从 host 核对内容和错误。验证 guest 与 host 双向修改立即可见。统计普通深路径打开只提交一次 `OPEN`，后续读写按 token 提交，无 9P 请求。 |
| 3. 路径和权限 | 覆盖同名前缀、guest 链接进入挂载、根和子目录的 `..`、`cd/pwd`、显式 dirfd、目录改名后继续访问、跨挂载 `EXDEV`、只读 fd 和路径操作。直接构造越界请求、替换链接和 Windows 联接点，核对导出外及同名 guest 数据未改动。 |
| 4. 生命周期 | 验证独立打开与 dup 游标、fork 和 fd 传递、打开后删除重建、忙卸载与延迟卸载、重新挂载、多 VM 隔离、在途 I/O 强停和句柄回收。回归共享缓冲区、文件完成环及 socket 并发。 |

### 双向拷贝和 fd 继承

**fd 继承是接口约定。** `dup`、`fork`、通过 `SCM_RIGHTS` 传递以及 `execve` 后保留的非 CLOEXEC 描述符继续引用同一个打开对象，保留后端、共享偏移和目录游标。工具可一次打开两个目录，随后用显式 dirfd 操作各自的相对路径。

| 方向 | 源 fd | 目标 fd | 数据路径 |
| --- | --- | --- | --- |
| host → guest | 从 `kwfilefs` 打开源文件 | 在 guest 本地创建目标文件 | `read(host_fd)` → guest 缓冲 → `write(guest_fd)` |
| guest → host | 从 guest 本地打开源文件 | 在 `kwfilefs` 创建目标文件 | `read(guest_fd)` → guest 缓冲 → `write(host_fd)` |

拷贝工具用有界缓冲循环读写，写完当前块的全部字节再读下一块，检查短写、EOF、同步和关闭错误。跨后端拷贝显式使用两个 fd，无需新增复制系统调用。跨后端 `rename` 仍返回 `EXDEV`，不自动改成复制加删除。

拷贝内容与设置权限分开。仅在明确要求设置目标属性时执行。若同时设置 host 属主与权限，先完成写入，再 `fchown`，最后 `fchmod`，避免更改属主时清除刚设置的特殊权限位。用 `fstat` 核对结果。任一步失败报告对应错误和已完成进度，不能把部分拷贝或部分设置报告为成功。

**一次选定，不回退。** 复用入口已复制的 `struct filename`，一次校验并固定相关 fd、目录和参数。按对象身份处理显式 dirfd，避免查表判断后再按同一数字重新取 fd。host 操作一旦失败，按第 5 节映射成对应的 Linux errno 返回，保留已完成的短计数。禁止改查或改写 guest 同名路径，禁止切换后端重试。保留尾部斜杠、符号链接与 `..` 的解析顺序，不能先在 guest 做字符串折叠。遇到链接时按上述规则解析链接目标。host 始终逐级检查目录、重解析点和权限。

### Linux 7.3.4 的共用文件入口

沿用 `arch/wasm` 的 AArch64 系统调用表。`fs/kwfile.c` 和配套内核头集中实现路径选择、fd 识别、请求提交、guest 等待与结果转换。下表列出共用入口。在 guest 路径查找中取得挂载目标后复用已有处理函数，保留原入口的参数校验、审计及适用的安全检查。内核内部调用不启用分流。

| 功能 | 实际入口与改法 |
| --- | --- |
| 打开、创建、截断 | `fs/open.c::do_sys_openat2` 覆盖 `openat/openat2`。在 `build_open_flags` 和文件名复制之后，按 `do_file_open` 的查找结果选择后端。保留 `FD_ADD` 的 fd 预留与发布顺序。`creat` 由 `O_CREAT`、`O_WRONLY` 和 `O_TRUNC` 的组合表达。支持独占创建、目录打开、CLOEXEC、NOFOLLOW。追加写的能力和限制见下文。无法实现的 `RESOLVE_*`、`O_TMPFILE` 和 `O_PATH \| O_NOFOLLOW` 在 host 打开前返回 `EOPNOTSUPP`。仅启用 Native 挂载执行的 VM 支持普通 `O_PATH` 和按 FD 执行，Host 需要能够以只读方式打开该对象。另接路径 `truncate` 和 `do_ftruncate` 的 fd 分支。 |
| 列出目录 | `openat(O_DIRECTORY)` 得到目录 fd。`fs/readdir.c::getdents64 → iterate_dir → kwfile_dir_ops.iterate_shared`。host 分批传文件名、类型、文件标识和位置 cookie，guest 用 `dir_emit` 填充 Linux 记录。输出区放不下时保留未交付条目，支持后续读取、EOF 和回到起点。 |
| 读取元数据 | `fs/stat.c` 的 `newfstatat`、`newfstat`、`statx` 覆盖常见 libc 查询。`vfs_fstat`、`vfs_statx_fd` 都直接访问 `f_path`，要与 `vfs_statx` 的路径分支同时处理。包含 `AT_EMPTY_PATH` 和 `AT_SYMLINK_NOFOLLOW`。使用 host 路径或已开句柄填充清零的 `kstat`，复用 guest ABI 复制逻辑。只声明可提供的 `statx` 字段，核对 mode、UID、GID，检查时间、大小、inode 及设备号溢出。 |
| 读写和定位 | `fs/read_write.c` 复用 `read_iter/write_iter`、`llseek`，覆盖 `read/write`、向量和定位读写。实现 `fsync/fdatasync`。短读写只推进已交付字节，`pread/pwrite` 不改变共享偏移。 |
| 设置权限 | `fs/open.c::vfs_fchmod` 和 `do_fchmodat` 覆盖 `chmod` 对应的 `fchmod/fchmodat/fchmodat2`。fd 版按句柄设置，路径版检查链接跟随和空路径。只有创建时应用 umask，显式 chmod 不再套用。 |
| 设置属主与属组 | AArch64 的 `fchownat`（54）和 `fchown`（55）分别经 `fs/open.c::do_fchownat` 与 `ksys_fchown → vfs_fchown`。路径版按 `filename_lookup` 返回的目标分流，fd 版在 `mnt_want_write_file` 前识别 host 对象。覆盖 libc 的 `chown/lchown`、`AT_SYMLINK_NOFOLLOW` 和 `AT_EMPTY_PATH`。按 [chown(2)](https://man7.org/linux/man-pages/man2/chown.2.html) 分别处理 UID、GID，传 `-1` 的字段保留原值。 |
| 创建符号链接 | `fs/namei.c::filename_symlinkat` 按新链接的父目录分流。Windows 需要目标类型，其他平台允许悬空链接。见[创建符号链接](#创建符号链接)。 |
| 删除文件和目录 | `fs/namei.c::unlinkat` 按 `filename_unlinkat/filename_rmdir` 的父目录结果分流。`AT_REMOVEDIR` 只删除空目录，不做递归删除。配套接入 `mkdirat` 用于建立目录。 |
| 移动或改名 | `fs/namei.c::renameat/renameat2` 按两端的父目录结果统一分流。保留同文件、覆盖目标和跨卷错误。仅在平台能原子实现时支持 `RENAME_NOREPLACE`、`RENAME_EXCHANGE`。不做“先删除再改名”或自动复制后删除。 |
| 工作目录及辅助查询 | `fs/open.c` 的 `chdir/fchdir/faccessat/faccessat2`、`fs/d_path.c::getcwd` 和 `fs/stat.c::readlinkat` 同步处理，避免应用先查 guest 路径再操作 host 文件。 |
| 设置时间 | `fs/utimes.c::do_utimes_path/do_utimes_fd` 分别按路径查找结果和已打开对象拦截 `utimensat`（88），含 `futimens` 的 NULL 路径及合法空路径。首版 host 暂不保留时间戳，返回 `EOPNOTSUPP`。保留两个 `UTIME_OMIT` 直接成功的无操作分支。 |
| 内核拷贝 | `fs/read_write.c::vfs_copy_file_range` 在标志校验后、`generic_copy_file_checks` 前识别两端。对 `copy_file_range`（285）跨 guest/host 返回 `EXDEV`，两个 host 普通文件返回 `EOPNOTSUPP`。调用方可对原 fd 做 `read/write`，不重新解析路径。 |
| 其他路径和 fd 入口 | 在 `fs/namei.c`、`fs/statfs.c`、`fs/xattr.c` 拦截 `mknodat`、`linkat`、`statfs/fstatfs` 和全部 xattr 变体（含 fd、链接本身和 `*xattrat`）。首版命中 host 返回 `EOPNOTSUPP`。硬链接跨后端返回 `EXDEV`。WSL EA 仅供内部元数据操作。 |

### fd 对象和目录游标

- 用独立 `struct file` 和 `private_data` 持有 `struct kwfile`，包含普通文件或目录类型、由当前 VM 管理的 token、访问方式及游标。以 `kwfile_ops`、`kwfile_dir_ops` 识别对象。用 `new_inode_pseudo` 和 `alloc_file_pseudo` 在挂载上预分配独立的打开对象，host 打开成功后绑定 token。目录语义由专用操作和显式 dirfd 分流实现。内部根目录和临时目录引用仍使用匿名 file，避免挂载引用成环。
- 普通文件和支持定位的目录都要提供 `.llseek`，`fs/file_table.c::file_init_path` 据此自动置 `FMODE_LSEEK`。核对 `vfs_llseek` 不会提前返回 `ESPIPE`。发布前核对 `f_flags`、`f_mode`、`f_iocb_flags`，补齐 `FMODE_ATOMIC_POS` 和适用的 `FMODE_PREAD/PWRITE`。目录只允许目录操作，普通读取返回 `EISDIR`。检查 `fcntl(F_GETFL/F_SETFL)`、`dup`、fork、fd 传递和最后一次 `release`。先预留资源，再执行可能创建或截断文件的操作。失败回收未发布的句柄，不通过删除路径“回滚”。
- **文件身份。** guest 内核首次遇到一个 host 文件系统时用 `get_anon_bdev` 分配独立的 `dev_t`，填入 `kstat.dev`。卷映射保留至 VM 停机，清理时调用 `free_anon_bdev`。卷数受匿名设备号和内存约束，设备号不保证跨 VM 稳定。路径查询、fd 查询和目录枚举采用相同的 inode 规则。
  - Linux、macOS 和 iOS 直接使用 host 的 64 位 `st_ino`，保留最高位。
  - Windows 使用卷标识和 [FILE_ID_INFO](https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-file_id_info) 的 128 位文件 ID。高 64 位为零且低 64 位在 `1..2^63−1` 时，直接返回低 64 位。仍需查卷表，但不用查找或分配逐文件表项。只要文件 ID 不变，重启 VM 或改变访问顺序都不会改变该 inode。
  - 对零、最高位置位的 64 位 ID 和超出 64 位的 ID，以高 64 位为种子，对低 64 位计算 XXH64，将结果的第 63 位置 1。首次需要时才创建 `rhashtable`，以卷标识和候选 inode 为键，保存完整文件 ID。同卷候选值冲突时逐个尝试下一个编号，从 `2^64−1` 回绕到 `2^63`。表项保留至 VM 停机，保证同一 VM 内重复查询结果一致。若实际发生冲突，重启后分配的编号可能随访问顺序变化。分配失败返回相应错误，编号耗尽返回 `EOVERFLOW`。
- **共享偏移。** 普通文件以 Linux 共享的 `f_pos` 为准，host 按显式偏移处理，`SEEK_END` 查真实大小。一个目录打开对象只有一个枚举游标，dup 共享，重新打开有独立游标。区分读取到批次与成功交付到用户空间，测试极小缓冲、失败重试以及 `rewinddir/seekdir`。
- **追加和定位写。** 恢复 `f_flags` 后重新计算 `f_iocb_flags`。沿用 `fs/fcntl.c::setfl` 更新共享标志，每次写入从 `kiocb.ki_flags` 取得最终 `IOCB_APPEND`，包含 `F_SETFL`、`RWF_APPEND` 和 `RWF_NOAPPEND` 的影响。按 [Linux 的 pwrite 行为](https://man7.org/linux/man-pages/man2/pwrite.2.html)，启用追加时定位写也追加，但不改变共享偏移。在 `fs/read_write.c` 仍能区分普通写与定位写时保留是否更新共享位置的语义，覆盖 `pwritev2` 偏移为 `-1` 的情况。不能比较 `ki_pos` 和 `f_pos` 的数值来猜测调用类型。不能依赖匿名 inode 的大小或用查大小再写模拟追加。
- **POSIX host。** 在工作线程按打开对象串行设置所需的 host `O_APPEND` 状态。追加用一次 `write` 或 `writev`，需推进共享偏移时在同一临界区用 `lseek(SEEK_CUR)` 取该打开对象的写后位置。非追加先确保清除 host 追加标志再用 `pwrite`，避免不同平台自行解释。Windows 获取写后位置的方法见下文。
- 普通文件在同一挂载内按设备号和 inode 共享 Guest 文件锁，支持 `sendfile` 和双向 `splice`。设备和 `/proc/self/fd` 重开仍未接入。未支持的操作不能作用于 guest 同名文件。
- Linux 内置文件后端支持 FIFO 和路径型 UNIX 套接字。Guest 保留原文件和等待队列，成功绑定、连接或首次带地址发送时选定后端。抽象地址和套接字对在 Guest 内处理。导出套接字不传递描述符或对端凭证。

#### 创建符号链接

`symlinkat(target, dirfd, linkpath)` 根据 `linkpath` 选择挂载。新链接的位置放在 `target[0]`，目标文本放在 `target[1]`，后者不带 token，允许以 `/` 开头或包含 `..`。Runtime 分别校验两段内存并固定内容，host 在提交返回前复制到队列。工作线程只对新链接的位置执行目录遍历。创建使用独立的 `file.symlink` 回调。只读挂载返回 `EROFS`，已有名称返回 `EEXIST`，不会替换已有文件。

- **Linux、macOS 和 iOS。** 在固定的父目录句柄上调用 `symlinkat`，按原始字节保存目标。允许创建悬空链接。
- **Windows。** 打开导出根时用 `UK_FILE_TYPED_LINK` 通知 guest 需要区分文件和目录。guest 固定新链接的父目录，用它解析相对目标，绝对目标从 guest 根解析。目标可位于另一个挂载。查询成功后，guest 在请求中设置 `UK_FILE_TYPED_LINK`，目录另带 `UK_FILE_DIRECTORY`。目标不存在返回 `ENOENT`，循环返回 `ELOOP`，不会提交创建请求。检查和创建之间目标仍可能变化，之后删除目标也可能产生悬空链接。
- **Windows 与 WSL 互用。** [Windows 实现](hosts/syscall/file/win32.c)相对父目录独占创建文件或目录，用 `FSCTL_SET_REPARSE_POINT` 写入原生 NTFS 符号链接。失败时按句柄删除刚创建的对象。相对目标把 `/` 转为反斜杠，Windows、WSL 和 guest 能共享同一目录树中的相对链接。Linux 绝对目标保留正斜杠，WSL 和 guest 各从自己的根目录解析，路径对应的文件可能不同。Windows 原生程序无法据此定位 guest 内的文件。创建需要文件系统支持重解析点且当前进程有创建权限。

#### 启动动态链接程序

- **执行入口。** `do_open_execat` 与普通打开共用路径分流，覆盖按路径执行的 AArch64 Linux ELF 和解释器。检查挂载的 `noexec`、普通文件类型、执行位、host 句柄的执行访问权和 guest 权限。只导入普通权限位，忽略 host 的 setuid 和 setgid。只读挂载允许执行。ELF 头由 `kernel_read` 读取，guest Linux 负责加载与执行。
- **iOS 权限。** 真机对应用数据目录中的可读 `0755` 文件执行原生 `faccessat(X_OK)` 返回 `EPERM`。kwemu 只读取文件内容。对应用自有的普通文件，[iOS 实现](hosts/syscall/file/posix.c)要求所有者执行位和实际读取权限，同时保留请求中的写权限检查。目录搜索和其他所有者的文件仍使用系统检查。
- **库搜索。** 动态加载器可通过普通 `openat` 打开挂载中的库和版本链接。执行时按挂载位置、导出内目录和解析后的文件名生成 guest 路径，供 `/proc/self/exe` 和 `$ORIGIN` 使用。该路径记录打开时的位置，之后的 host 改名不会更新它。需要与程序 ABI 匹配的解释器和依赖库。
- **私有映射。** 普通文件支持加载器所需的 `MAP_PRIVATE`。按打开对象获取文件大小，使用 Linux 文件缺页处理，通过已有 `READ` 按偏移读取缺失页，文件末页补零。映射持有 file 引用，关闭 fd 后仍可缺页。重定位和数据段写入使用 guest 写时复制。EMU 在创建私有映射时刷新干净页，不提供共享脏页和写回，`MAP_SHARED` 返回 `ENODEV`。Native 进程可以通过具备相应权限的宿主文件句柄直接进行非执行共享映射。运行期间应保持程序和库文件内容稳定。

### 同步文件 fd 与 host 执行路径

**应用只看到一次普通系统调用。** `read()` 返回数据、EOF 或错误，`chmod()` 返回成功或错误。应用无需持有请求 ID、监听文件完成事件或再调用一次原操作。内部请求 ID 只用于 guest 内核、Runtime 和预置实现之间的请求关联。各平台共用同一套 guest 等待和交付机制。

```text
guest 任务 A 调用 read(host_fd)
  → kwfile_read_iter 分配内核缓冲区 → UK_YIELD_HOST_FILE(SUBMIT) → 入队，立即返回 guest 内核
  → 检查完成状态，未完成则 A 睡眠 → 同一个 vCPU 可以运行任务 B
host 工作线程 → Windows 提交 ReadFile，由共享 IOCP 取回结果 / POSIX 在线程内完成读取。两者直接写入同一块内核缓冲区
  → 释放本次读的 Arena 引用 → 发布完成记录 → CPU 0 文件 IRQ → kwfile_process → 唤醒 A
任务 A 恢复 → 复制有效数据到用户缓冲 → read() 返回
```

#### 一次文件请求的生命周期

1. **先登记再提交。** `fs/kwfile.c` 为本次操作分配带引用计数的等待对象、唯一请求 ID 和需要的内核缓冲区，持有文件和目录引用。在可睡眠上下文完成路径及写入数据的用户复制。先把对象登记到请求表，再调用 `uk_host_file()`，覆盖完成早于提交返回的竞态。
2. **只做短操作。** [vm.c](native/runtime/vm.c) 的 `uk_resume` 和 `secondary_cpu_run` 都分发给 `vm_handle_host_file()`。在 [内部 ABI](include/uk_runtime_abi.h) 中用 `struct uk_host_file_req` 区分传输动作和 `UK_HOST_FILE_OP_*` 文件操作。Runtime 校验 `SUBMIT` 的内部操作、所需槽和所有内存范围，调用对应的 `file.*` 函数。host 库复制控制参数和路径，读写和目录枚举直接使用共享视图，取得句柄引用，预留带结果存储区的请求槽后入队。返回值只说明请求是否被接受。未接受的请求无副作用，已接受的请求只执行一次。
3. **让 guest 调度。** 提交成功后立即从 host 栈返回。guest 用等待队列和完成谓词复查，已经完成就直接取结果，否则只挂起当前任务。禁止在等待期间持有自旋锁或关闭中断。完成工作项不能依赖睡眠任务持有的文件偏移锁、目录锁或其他业务锁。
4. **独立执行。** host 工作线程执行 `OPEN`、`READDIR`、`STAT`、`FSYNC`、`CHMOD`、`CHOWN`、`SYMLINK`、`UNLINK`、`RENAME` 和 `CLOSE` 等操作。Windows 的重叠读写由工作线程提交给系统，挂起后线程即可处理下一项。需要更新共享偏移的追加写由该线程同步执行。host 可保留自有的路径、元数据、对象引用和本次读写的共享视图。禁止保留 guest 请求结构、任务栈或用户指针。不得用 guest 内核工作队列执行阻塞 host 调用，那仍会占用 vCPU。
5. **通知和交付。** IOCP 取包线程或工作线程向文件共享环发布结果，按第 6 节的合并规则通过 `env.raise_irq` 通知 CPU 0。文件 IRQ 16 独立于网络 IRQ 15，安装和绑定不依赖网络 `ARM`。IRQ 只安排 `kwfile_process`。工作项按请求 ID 取出等待对象，校验长度并交付结果，唤醒原任务及等待请求槽的提交者。
6. **回到原系统调用。** 原任务将读出数据、目录项或元数据复制给用户，普通顺序读写按实际交付量推进偏移，普通追加写使用 host 返回的绝对结束位置，定位读写保持共享偏移不变，返回计数或负的 guest Linux errno。打开成功才发布新 fd。未发布的句柄由清理路径回收。已完成的写入、改名、删除、chmod 和 chown 不能再次提交。任何失败都不回退 guest。

#### 文件读写共享缓冲区

`READ` 和 `WRITE` 在 guest kernel 与 host 之间零拷贝，覆盖顺序读写、定位读写、向量读写和追加写。guest 用户态与内核之间仍由 `copy_from_iter` 和 `copy_to_iter` 复制。

**按需分配。** `kwfile_alloc_io` 从本次系统调用的剩余字节数开始申请一块连续内存，向量请求按总长度计算。零长度请求无需分配。单个 GPA 视图要求内存连续，普通读写的首次尝试最多为 `KMALLOC_MAX_SIZE`。本次验收的 x64 和 ARM64 内核均使用 4 KiB 页、最大页阶 10，单次最多可申请 4 MiB。实际可用大小受内存碎片影响。

- **普通读写。** 大于一页时用 `GFP_NOWAIT | __GFP_NOWARN` 尝试分配。失败后按页阶递减，每次取严格小于当前长度的最大二次幂。降到一页或请求本身不超过一页时用 `GFP_KERNEL`，仍失败返回 `ENOMEM`。成功后整次系统调用复用这一缓冲区，最后一块只提交剩余字节。遇到短读写、错误或信号时保留已完成的进度。
- **追加写。** 必须容纳整个请求。超过 `KMALLOC_MAX_SIZE` 或完整分配失败时，在向 host 提交前返回 `ENOMEM`，文件内容与偏移不变。已有的短写处理仍然适用。
- **目录枚举。** `kwfile_iterate` 在需要新批次时按 `dir_context.count` 的剩余字节数申请共享缓冲区，下限为 `UK_FILE_DIR_MIN`（4096 字节），上限为 `KMALLOC_MAX_SIZE`。大块申请失败时按普通读写的规则逐级缩小。host 只写入完整记录。guest 在 `dir_emit` 成功后才推进位置，未交付条目由目录打开对象保留，耗尽、重新定位或关闭时释放。应用照常循环调用 `readdir` 或 `getdents64` 到 EOF。直接调用 `getdents64` 的缓冲区至少要能容纳下一条 Linux 记录，否则可能返回 `EINVAL`。目录的条目总数不受单批容量限制。位置按条目计数，向前定位时扫描到目标或 EOF，向后定位时从头重放。扫描期间检查停止及取消请求。运行中收到取消时，已复制的完整记录仍然交付，没有完整记录则返回 `ECANCELED`，均经共享环通知完成。
- **协议边界。** Runtime 与 host 按 `UK_FILE_MAX_IO` 校验非零读写长度，保证字节数可用有符号 32 位工作线程返回值表示。Windows IOCP 也按此范围接收计数，发布前再核对本次请求的实际容量。`UK_FILE_MAX_INLINE` 等于 `UK_FILE_MAX_PATH + 1`，内联元数据最多占 4096 字节，每槽另有 40 字节完成头。

**缓冲区的生命周期**

1. **guest 保留分配。** 等待对象 `kwfile_wait` 持有 `io` 缓冲区，提交前先取得请求表引用。写入时先从用户态取数，host 只读 `input`。读取和枚举目录时 host 直接写 `output`，guest 收到完成记录后才访问有效字节。等待者和请求表的引用都释放后才能释放缓冲区。分块读写只在上一块完成后复用缓冲区。
2. **Runtime 保留映射。** [文件分发器](native/runtime/syscall.c) 校验长度、可写范围及与请求头和 yield 的重叠，再用 `uk_arena_retain_rw_slice` 取得视图和一个独立引用。`SUBMIT` 返回 0 时由 host 接管引用，完成可能早于提交返回。拒绝或返回 `EAGAIN` 时由 Runtime 释放。
3. **host 结束访问。** [工作队列](hosts/syscall/file/worker.c) 保存视图和 `file_buffer` 中的 `handle`、`release`。最后一次原生访问结束后，必须在发布完成记录或确认取消前调用一次 `release(handle)`。停止时即使无人消费共享环也要释放。释放函数不得重入文件提供方。Windows 需等提交、取包和可能的取消调用全部结束，确定不会投包的立即失败由提交方收尾。
4. **guest 取回结果。** `READ`、`WRITE` 和 `READDIR` 只填写槽内的 40 字节完成头，`data_len = 0`。`result` 为实际字节数或负错误码，成功计数不得超过提交长度。追加写按需返回 `end_offset` 和标志。工作项按请求 ID 唤醒原任务。

#### 缓冲区、等待与取消

- **路径与元数据。** `SUBMIT` 携带对象或目录 token、路径长度和 GPA、标志、mode、32 位 UID/GID 等控制字段。`CHOWN` 的 `UINT32_MAX` 保留原值，由 guest 内核校验用户命名空间映射。`GETCWD`、`READLINK` 和 `STAT` 的结果写入环内的元数据区。工作项只向预分配的等待对象复制内联数据。
- **文件线程池。** 同一进程的 VM 共用一个按需启动的线程池，最多 128 个 worker。一个 VM 可以使用全部线程。线程每次从一个 VM 领取一项工作，仍有任务的 VM 排到队尾。全部线程繁忙时，新请求仍可入队，等任一线程释放。首次创建线程失败时拒绝提交，后续扩容失败则继续由现有线程处理。最后一个 VM 清理完成后线程退出。
- **容量和锁。** 各 VM 有 136 个普通请求槽，允许 128 个 worker 同时工作时继续排队。路径缓冲区按需申请，最终关闭使用文件对象自带的请求。分配发生在提交前，等待队列容量的任务也会持有 guest 内核缓冲区。Windows 挂起的读写继续占用请求槽并保留共享视图。表锁内只做校验和取引用，文件与网络分别处理通知。容量不足时，只有尚未被接受的请求可以在 guest 等待容量后重试。登记等待后复查容量，资源释放时经文件 IRQ 通知，防止漏唤醒。给关闭和回收保留资源。工作线程不持全局表锁、队列锁或网络锁做 I/O。vCPU 不等待工作线程持有的文件操作锁。
- **信号和退出。** 排队中的请求可用内部 `CANCEL` 尝试撤销。只有确认未执行才可安全重启。已开始且结果未定时，保留原请求并让 guest 任务等待最终结果，不能向调用者承诺操作已撤销。部分成功返回实际计数。等待者退出后，独立引用负责丢弃迟到结果并回收句柄。最后一个引用释放时，阻塞式关闭也只能在文件工作线程执行。
- **普通文件语义。** 首版不提供 guest 异步文件请求接口或文件完成 fd。[普通文件的 O_NONBLOCK](https://man7.org/linux/man-pages/man2/open.2.html) 不保证立即返回。`poll/select` 保留普通文件就绪语义，普通文件加入 epoll 返回 `EPERM`。内部文件 IRQ 不产生 socket 就绪，也不暴露给应用。

#### 最后一次文件关闭

Linux 7.3.4 的普通 `close(2)` 在 `fs/open.c` 依次执行 `file_close_fd`、`filp_flush`、`fput_close_sync`。仅当它放掉最后一份文件引用时，`fs/file_table.c::__fput` 才在这条路径上调用 `kwfile_release`。[其他 fd 或在途操作](https://man7.org/linux/man-pages/man2/close.2.html) 仍持有对象时，本次 close 不等待它们。目录同样遵守该规则。

1. 打开对象时预留独立的关闭请求、结果存储区和带引用计数的等待对象。最后释放时禁止新操作，以原 token 和请求 ID 登记等待，向 `file.close` 提交一次 `CLOSE`。在途 I/O 结束后再把关闭交给工作线程，不让工作线程占着队列等待自身要处理的任务。
2. Windows 的在途计数必须覆盖同步追加从请求入队到 `WriteFile`、`SetFilePointerEx` 和结果处理结束的全过程。仅检查 IOCP 待收包数会漏掉这类请求。工作线程确认所有在途操作结束后，关闭该对象拥有的数据、同步追加、目录和 EA 句柄，更新统计后才发布关闭完成记录。普通用户任务在可睡眠的最终释放路径等待文件工作项交付结果，期间 vCPU 可调度其他任务。无其他引用时，返回用户态后即可按实际 host 权限重开或删除。关闭完成不代表数据已持久化。Linux 的 `__fput` 不传播 `release` 返回值，不能承诺把迟到的关闭错误返回给 `close(2)`，也不能重试已摘除的 fd。
3. 退出、致命信号、cwd 异步回收、停机或等待自身完成会死锁的路径只移交清理引用。等待者离开不撤销关闭，完成方负责最后回收。停机后不依赖 guest 继续消费共享环，禁止保存调用者栈地址。

#### host 实现和限制

在 `hosts/syscall/file/` 放置 `file.c`、`worker.c`、`posix.c` 和 `win32.c`，按第 5 节编入桌面主库和 iOS 对应的 Runtime 所在目标。POSIX 在文件工作线程上使用同步文件接口，定位读写优先用 `pread/pwrite`。Windows 与网络共用 `hosts/syscall/iocp.c`。

**Windows 读写默认走 OVERLAPPED + IOCP。** 以下流程适用于全部读取、非追加写和不改变共享偏移的定位追加。需要更新共享偏移的追加写单独走下文的同步路径。由于 [Windows 异步 I/O 在提交时仍可能阻塞](https://learn.microsoft.com/en-us/windows/win32/fileio/synchronous-and-asynchronous-i-o)，由有界的文件工作线程提交。挂起后不占用线程等待，也不在 vCPU 或共享取包线程上调用读写 API。

1. **打开。** 在发布可读或可写的普通文件 fd 前取得共享端口。用 [CreateFileW](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilew) 设置 `FILE_FLAG_OVERLAPPED`，用 [NtCreateFile](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntcreatefile) 相对打开数据句柄时不指定两种 `FILE_SYNCHRONOUS_IO_*` 选项。把数据句柄以 `UK_IOCP_FILE` 关联到该 VM 的端口，失败关闭句柄并报告错误，不改走同步读写。dup 和 fork 共享原打开对象，无需重复关联。
2. **提交。** 每个在途块独占清零的 `OVERLAPPED`，`hEvent = NULL`。请求持有文件对象、完整 token、请求 ID、偏移、长度、共享缓冲区及其引用。用 `Offset/OffsetHigh` 指定 64 位位置。共享偏移按 guest 打开对象串行推进，定位读写不修改 `f_pos`。非追加的向量读写按顺序分块，遇短读写或错误即停止。追加按下文单独处理。
3. **重叠请求的完成归属。** 调用 [ReadFile](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-readfile) 或 `WriteFile` 前登记在途计数，分别持有提交和完成引用。不启用 [FILE_SKIP_COMPLETION_PORT_ON_SUCCESS](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-setfilecompletionnotificationmodes)。返回 `TRUE` 或 `FALSE + ERROR_IO_PENDING` 都只由 IOCP 交付结果。确定不会投包的立即失败由提交者撤销待收包计数并完成请求。完成可能早于提交返回，两方均退出前不得复用请求、句柄和缓冲区。
4. **取包。** 核对请求身份，按该项的 NTSTATUS 和实际字节数处理结果。读到 `STATUS_END_OF_FILE` 或提交时直接收到 `ERROR_HANDLE_EOF` 均按 EOF 处理，保留此前已交付的字节数。错误映射成 guest errno。下一块由 guest 按实际进度另行提交。每个已接受的 `SUBMIT` 只产生一条最终记录，写入不得因唤醒而重放。
5. **取消和关闭。** 已提交的重叠读写按请求调用 [CancelIoEx(handle, &overlapped)](https://learn.microsoft.com/en-us/windows/win32/api/ioapiset/nf-ioapiset-cancelioex)。返回成功或 `ERROR_NOT_FOUND` 都不能释放待收包引用，最终可能正常完成、失败或被取消。提交期间收到取消先记标志，提交返回后复查。最后一次关闭先禁止新请求，保留已接受操作的引用，待提交和完成均结束后才关闭数据句柄。停机按第 7 节排空。

#### Windows 追加写

**只有追加且需要推进共享 `f_pos` 时使用同步句柄。** 仍经 `file.write` 授权、`SUBMIT` 入队和文件 IRQ 唤醒。guest 仅挂起发起调用的任务。同步句柄的获取、串行等待、写入和查询位置全部在 host 文件工作线程上执行。vCPU 和共享 IOCP 取包线程均不等待磁盘或追加锁。

| 本次写入的语义 | Windows 执行路径 | 共享偏移 |
| --- | --- | --- |
| 普通追加，含 `write/writev`、偏移为 `-1` 的 `pwritev2`，以及 shell `>>`、`fopen("a")` 的底层写入 | 工作线程用独立同步句柄写到 EOF，再读取该句柄的当前位置 | 设置为本次写入的实际结束位置 |
| 最终带 `IOCB_APPEND` 且使用独立偏移的 `pwrite/pwritev` 等 | 原数据句柄提交 EOF 写入，经 IOCP 完成 | 不变 |
| 不追加，包括合法 `RWF_NOAPPEND` 清除追加后 | 原数据句柄按指定位置提交，经 IOCP 完成 | 按普通顺序写或定位写规则处理 |

1. **独立句柄。** 每个可写打开对象按需持有一个专用于追加的同步句柄。dup 和 fork 共享同一对象，独立打开的文件互不共用该句柄。对符合条件的数据句柄使用 [ReOpenFile](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-reopenfile) 打开同一对象，保持共享删除及适用的写入标志，核对文件身份。不设置 `FILE_FLAG_OVERLAPPED`，不关联 IOCP，不按旧路径重开。打开时已选追加则取得追加句柄，运行中用 `F_SETFL` 或 `RWF_APPEND` 启用时在首次使用前补取。不得提升原授权，补取失败在写入前报错。
2. **写入与取位。** 对原本拥有 `GENERIC_WRITE` 的文件，同步句柄使用同等写权限。工作线程串行执行一次 [WriteFile](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-writefile) 和一次 [SetFilePointerEx](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-setfilepointerex)。写入时传入清零后将 `Offset` 和 `OffsetHigh` 均设为 `0xffffffff` 的 `OVERLAPPED`，用以指定 EOF，并传入实际写入字节数的输出指针。句柄本身保持同步。写入返回后，在释放该对象的追加锁前用零位移和 `FILE_CURRENT` 读取 64 位结束位置。禁止先查大小再写，或用写后的全局文件大小代替本次结束位置。
3. **完成与失败。** 只由工作线程向文件共享完成环发布一次结果，不登记 IOCP 待收包计数。短写返回实际字节数和写后位置。若数据已经写入而取位失败，保留已写字节数，标记共享位置未知，后续依赖该位置的操作返回 `EIO`，直到显式绝对定位或取得新的有效写后位置。禁止重放写入。已进入同步写入的请求不走重叠 I/O 的 `CancelIoEx` 路径。停止时保留引用，由独立上下文收尾，最后关闭同步句柄并更新统计。
4. **写入边界。** 两条追加路径都按一次 host 写入处理一个原子追加请求。向量先汇集至同一块 guest 内核缓冲区。整块分配失败返回 `ENOMEM`，避免拆分后其他写者在中间插入数据。零长度写沿用 Linux 入口语义。

仅申请 `FILE_APPEND_DATA` 的同步句柄在本机也能读回位置，但 `SetFilePointerEx` 的文档要求 `GENERIC_READ` 或 `GENERIC_WRITE`。首版采用上述显式 EOF 写法，不为只写文件额外索取读权限，也不依赖未文档化的取位行为。

**Windows 的其余文件操作。** 打开、目录枚举、元数据、改名、删除、刷新与最终关闭在文件工作线程执行，结果直接进入文件共享完成环。目录和同步元数据句柄不关联 IOCP。

- **EA 句柄。** [NtQueryEaFile](https://ntdoc.m417z.com/ntqueryeafile) 与 [NtSetEaFile](https://ntdoc.m417z.com/ntseteafile) 均无 `Event` 参数，不能用 `hEvent` 最低位抑制投包。对需保留的 EA 权限，在打开对象时尽早取得指向同一文件的独立同步句柄，随对象持有并计入统计。对符合条件的句柄可用 [ReOpenFile](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-reopenfile)，核对访问权、共享条件和文件身份。仅因缺少可选写 EA 权限不得拒绝普通读取。后续补取权限失败时按实际错误返回，不能依赖删除后重新打开一定成功，也不能按旧路径重开。
- **删除和同名重建。** 数据和元数据句柄均允许 `FILE_SHARE_DELETE`。用有 `DELETE` 权限的独立删除句柄提交 [FileDispositionInfoEx](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/ns-ntddk-_file_disposition_information_ex)，同时设置 `FILE_DISPOSITION_DELETE` 和 `FILE_DISPOSITION_POSIX_SEMANTICS`。关闭该删除句柄后才报告成功，原有 fd 继续指向旧文件。文件系统不支持所需语义时明确报错，保留共享冲突和权限错误，不以普通延迟删除代替。

**本机对照（2026-12-20）。** Windows x64 build 26200，本地临时文件，Python 直接调用 Windows API，未经过 Unkernel。每种删除方式各测 3 轮。用关联 IOCP 的句柄追加 5 字节后，`Offset/OffsetHigh` 均仍为 `0xffffffff`。保留原数据和同步 EA 句柄，关闭独立删除句柄后，普通删除同名创建均返回错误 5，POSIX 删除均可立即重建。两组原句柄都能读取原数据、读写测试 EA，按原句柄调用 `ReOpenFile` 也都成功。该结果只覆盖本机卷、测试权限和共享方式。

**追加与关闭对照（2026-12-20）。** 同一环境下另测 3 轮。两个关联同一 IOCP 的独立句柄先后向 3 字节文件追加 5、7 字节。第一笔完成时结束位置为 8，第二笔完成后用第一句柄查大小均为 15。另保留一个已打开的读句柄，禁止共享的重开均返回 `ERROR_SHARING_VIOLATION`（32），关闭读句柄后重开均成功。仅验证 host 行为，未经过 guest `close`。

**同步追加实测（2026-12-20）。** Windows x64 build 26200，D 盘本地 NTFS，Python 直接调用 Win32 API。以下各测 3 轮，均通过。只验证 host 操作与事件交付，guest 调度仍须在 F2.1、F2.4 验收。

| 场景 | 结果 |
| --- | --- |
| 独立写者与 IOCP 交错 | 将原文件改名并在旧路径新建文件。向 3 字节原文件同步追加 5 字节，在读回位置前暂停该工作线程。另一同步句柄追加 7 字节，重叠句柄再追加 4 字节。暂停期间 IOCP 正常返回重叠写完成和控制包，无同步追加包。文件大小为 19 时，两个同步句柄的位置依次为 8、15。第一句柄再追加 2 字节后位置为 21，旧路径的新文件未改变。 |
| 并发写入 | 用 `ReOpenFile` 从只写的重叠句柄取得 8 个独立同步写句柄，8 个线程各追加 500 条变长记录。每轮 4,000 条，按各自返回的结束位置排序，逐条校验原始内容和位置，未发现重叠、缺失或重复。 |
| 共享句柄及 64 位偏移 | 初始稀疏文件大小 4 GiB + 19 字节。8 个线程共享两个同步句柄，每个句柄分别串行写入和取位。每轮 400 条记录，所有内容与结束偏移一致。 |
| 仅保留同步追加句柄 | 追加并取位后关闭数据和 EA 句柄，保留同步追加句柄。3 轮独占重开均返回 `ERROR_SHARING_VIOLATION`（32）。关闭追加句柄后立即独占重开，核对内容并删除文件，均成功。 |

#### 并发和停机

- **并发边界。** 慢盘会延迟调用任务、共享同一偏移或目录游标的任务，线程池耗尽也会使后续文件任务等待。不能影响同一 vCPU 上无依赖任务、定时器和网络收发。首版面向本地普通文件和目录，避免文件服务依赖同一 VM 造成循环等待。
- **停止与销毁。** 停止时拒绝新提交，立即释放排队中读写请求的引用。在途操作由独立的 host 上下文收尾。销毁先禁止新通知，等已进入的通知退出后断开 VM 和 cookie。vCPU 无需等待磁盘，迟到的完成不再发送 IRQ。guest 正常关机时，`kwfile_reboot` 用 `-ESHUTDOWN` 唤醒等待者，保留仍在请求表中的读写对象引用，防止内核提前复用页面。它们随 Arena 回收。
- **延迟释放。** `uk_destroy` 放下 VM 自身的 Arena 引用。未完成的读写和目录枚举可继续访问各自的视图，最后一个引用释放时才回收整块 Arena。后台清理结束前须保持 `libunkernel` 及自定义回调所在模块处于加载状态。迟到请求继续持有相关资源。桌面平台可先创建另一个 VM。[iOS 单实例映射](native/memory/arena.c) 仍被占用时，创建返回 `kernel mapping busy`，释放后可在同一进程重试。若底层 I/O 一直无法结束，旧 Arena 的回收和 iOS 重建也会一直延后。

### 各平台的路径与权限

| 目标 | 路径、权限和操作限制 |
| --- | --- |
| Linux x64 / AArch64、macOS AArch64 | POSIX 路径按字节传递，优先用 `openat/fstatat/fchmodat/fchownat/unlinkat/renameat` 和目录句柄。目录枚举可用独立打开对象内的 `fdopendir/readdir`，处理好 fd 所有权。创建时传入 guest mode 经 guest umask 收窄的值，host umask、ACL 和实际身份仍可限制结果。已打开的文件使用 `fchmod/fchown`。禁止切换 host 进程的全局 umask 或凭据。跨文件系统移动遵循 [rename(2)](https://man7.org/linux/man-pages/man2/rename.2.html)。 |
| Windows x64 | 仅 host 配置导出根时允许盘符绝对路径。严格转换 UTF-8 与 UTF-16。打开配置根用 [CreateFileW](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilew)，显式 dirfd 以 [RootDirectory](https://learn.microsoft.com/en-us/windows/win32/api/ntdef/ns-ntdef-_object_attributes) 实现句柄相对访问。枚举、元数据、读写、重命名与删除尽量基于句柄，核对共享删除、重解析点、大小写、文件 ID 和占用错误。首版拒绝不支持的设备路径、命名管道和备用数据流。 |
| Windows 权限与属主 | 直接在 host 文件和目录上读写 WSL 兼容的 NT 扩展属性（EA），具体规则见下文。 |
| iOS ARM64 | 使用 POSIX 后端，只要求在 [应用沙箱](https://support.apple.com/guide/security/security-of-runtime-process-sec15bfe098e/web) 和已有授权允许的范围内操作。用 `io.vproxy.unkernel` 的可写容器目录实测双向拷贝。`chmod/chown` 仅执行系统允许的变更。对受保护文件或禁止更改属主的请求，核对真实失败结果，无需额外权限。 |

### Windows 与 WSL 权限元数据互通

Windows 后端按 [WSL 文件权限文档](https://learn.microsoft.com/en-us/windows/wsl/file-permissions) 读写 NTFS 扩展属性。运行时由 `libunkernel` 直接操作 Windows 句柄，不启动 WSL，不创建 guest 挂载点。仅交叉验收时用已开启 [DrvFS metadata](https://learn.microsoft.com/en-us/windows/wsl/wsl-config) 的 WSL 环境查看同一文件。

| EA 名称 | 含义 | 更新规则 |
| --- | --- | --- |
| `$LXMOD` | Linux 文件类型和 mode | 普通文件用 `S_IFREG`，目录用 `S_IFDIR`。chmod 保留实际类型，替换低 12 位，即 `type + (mode & 07777)`。不能用 Windows 只读属性代替。 |
| `$LXUID` | 数字 UID | chown 指定新 UID 时更新。仅设置组时保留原值。 |
| `$LXGID` | 数字 GID | chown 指定新 GID 时更新。仅设置属主时保留原值。 |

- **操作对象。** 由 `hosts/syscall/file/win32.c` 封装 `NtQueryEaFile` 和 `NtSetEaFile`。按需取得 `FILE_READ_EA`、`FILE_WRITE_EA`，fd 操作始终指向原对象，即使文件已改名。兼顾只读打开后设置属性的用例，不因普通读取缺少写 EA 权限而拒绝读取。不能通过旧路径重开替代已持有的句柄。禁止在要求不跟随链接时修改链接目标。
- **存储与读取。** 按本机互通实验，三项值均使用 4 字节小端无符号数。按 [查询](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwqueryeafile) 和 [设置](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwseteafile) 接口的 `FILE_FULL_EA_INFORMATION` 布局校验名称、长度、对齐、偏移及边界。三个字段可能独立存在。`stat/fstat/statx` 对存在的字段返回实值。无 EA 的普通 Windows 文件仍可读取。缺失的权限位按 Windows 有效访问权限和只读属性推导，缺失的属主或组建议用 guest overflow UID/GID 表示，不假定 WSL 发行版的默认用户是 1000。缺失与查询失败要区分，损坏的值不能当作有效元数据。
- **创建与更新。** 新建普通文件或目录时记录实际类型、经 guest umask 处理的 mode 和有效创建者的文件系统 UID/GID。打开已有文件时禁止用创建参数覆盖其 EA。按稳定文件标识串行化库内修改，只提交需更新的属性，保留 `$LXDEV` 及无关 EA。chown 处理普通文件应清除的 setuid/setgid 位，遵循 guest 权限规则。不得将 host 特殊文件伪装成普通文件。修改失败如实报告。
- **权限边界。** EA 表达 WSL 的 Linux 属性。Windows 文件访问仍受原有访问令牌、ACL 和文件系统限制。`chown` 不更换 Windows 所有者 SID，`chmod` 不修改 DACL。host 拒绝写 EA 时返回相应权限错误，文件系统不支持 EA 时设置操作返回 `EOPNOTSUPP`。不得改用只读位、旁路文件或 guest 文件模拟成功。

**本机对照（2026-12-20）。** 在 Windows D 盘临时文件和目录上用 Python 调用 NT 接口，Ubuntu-WSL2 的 `/mnt/d` 已启用 `metadata`。下列结果验证 host 格式，Unkernel 双向验收见 F2.2。

| 方向 | 观测 |
| --- | --- |
| Windows → WSL | 文件三项写入后，WSL `stat` 显示 `0640 1234:2345`，目录显示 `0751 2234:3345`。再只更新文件 mode 和 GID，得到 `0600 1234:9876`，无关 EA 保留。 |
| WSL → Windows | 对 Windows 创建的普通文件执行 `chmod 0751`，查询到 `$LXMOD` 字节为 `e9 81 00 00`。目录 `chmod 0701` 得到 `c1 41 00 00`。对普通文件执行 `chown 1000:1000`，两项 ID 均为 `e8 03 00 00`。另测普通文件先设 `4755` 再以当前用户执行该 chown，回读为 `0755`。 |

## 9. 实施顺序与验收

### 验收顺序

1. **子步骤验收。** 按编号依次执行。每一步在 Windows x64 上构建并运行当步用例、Windows 专项和相关回归。通过后可继续同阶段下一步。其他平台可以提前验证，结果不影响阶段内推进。
2. **阶段全量验收。** 在同一份源码和内核补丁上，五个平台分别构建并运行截至当前阶段的全部适用用例、平台专项和回归。Windows x64 也要参加全量验收。五列均为 `PASS` 后才可进入下一阶段，H5 通过后才可交付。
3. **失败处理。** 子步骤失败时修复并重跑 Windows 验收。阶段验收失败时留在当前阶段，修复后用更新后的同一版本重新完成五平台全量验收。跳过、缺设备、缺签名、仅交叉编译或缺少运行结果均不得计为通过。

桌面目标核对 Windows 的 AFD Poll + IOCP、两种 Linux 架构的 epoll 和 macOS 的 kqueue。iOS 使用 kqueue，在签名应用中直接注册网络组和文件导出，复用 guest 的标记网卡、挂载和系统调用探针。

### netns 和 kwfilefs 验收（2026-12-21）

[符号链接探针](guest/src/test/kwfile_move.h)覆盖显式 dirfd、相对目标、目录、链式解析、绝对目标、重复名称、缺失回调和悬空链接策略。Windows 可在下面的 CLI 命令末尾追加 WSL 发行版名称，例如 `Ubuntu Ubuntu-WSL2`。测试让 guest 执行 `ln -s`，随后从 Windows 及每个指定的 WSL 发行版读回并访问链接。Windows 上的测试目录需位于 WSL 可访问的 NTFS 卷。

2026-12-21 在 Windows x64、Linux x64、Linux ARM64、macOS ARM64 和 iOS 真机上，单核和双核均通过符号链接创建测试。Windows 上两种配置生成的 NTFS 链接均经 WSL1（Ubuntu）和 WSL2（Ubuntu-WSL2）读回并访问。Windows 拒绝缺失目标和断链，其他四个目标通过悬空链接创建及删除测试。

四个桌面目标均使用 [Go CLI 集成测试](native/tests/check-mounts.py)。在仓库根目录运行下列命令，准备好 Native UP、SMP、base、Alpine 和 Debian，传入同平台的 CLI 与主库路径。

```sh
python3 -B native/tests/check-mounts.py native/build/unkernel native/build/unix/Release/libunkernel.so
```

Windows 使用 `native/build/unkernel.exe` 和 `native/build/win64/Release/libunkernel.dll`，macOS 使用 `.dylib`。测试关闭虚拟网卡，用 host 回环 TCP 监听端和 UDP 应答端核对实际选路。Debian 的 UID 1000、`CapEff=0` 可以进入指定 netns，不能新增网卡、挂载或创建 netns。测试还覆盖目标 netns 创建、同名冲突、设备移动与改名、销毁后重建、无网络组时的权限、不同命名入口和四种启动组合。

| 目标 | Go CLI UP/SMP | 文件探针 | 网络、DNS 和故障注入 |
| --- | --- | --- | --- |
| Windows x64 | 通过 | 96 项 | socket、DNS、IRQ、AFD 和混合 IOCP 通过。UDP 不可达连续 3 轮成功 |
| Linux x64 | 通过 | 93 项 | 网络 50 项、DNS 4 项、IRQ 故障注入 2 项 |
| Linux ARM64 | 通过 | 93 项 | 网络 50 项、DNS 4 项、IRQ 故障注入 2 项 |
| macOS ARM64 | 通过 | 93 项 | 网络 50 项、DNS 4 项、IRQ 故障注入 2 项 |
| iOS ARM64 真机 | C 测试应用直接注册 | 93 项 | I2 套件 63 次、IRQ 故障注入 2 次、DNS 1 次 |

文件探针列统计常规套件。另在上述五个目标的 UP 和 SMP 上通过了 [loader 探针](guest/src/test/kwfile_read.h)。它从导出中的目录链接启动原版 Alpine BusyBox 和 Debian `getent`，在测试 VM 内移除 guest 的 `libc.so.6`，验证 `getent` 通过 `$ORIGIN` 从导出加载 libc。四个桌面目标还用 UID 1000 从只读挂载启动，检查加载器输出、版本链接、绝对链接、循环、悬空链接、无执行位和 `noexec` 拒绝。

桌面运行 `native/tests/build-dns.sh` 准备带发行版程序的测试镜像，给 `uk_file_test` 传入 `UP SMP native/build/dns.cpio IRQFAIL loader`。iOS 的 `device.sh dns` 包含单核 loader 探针。双核验收在 SMP 测试包中使用相同的 `dns.cpio` 并启动 `kwfile-loader`。

- [guest 网络探针](guest/src/test/kwsock_netns.h)在同一进程中用 nsfs fd 进入和返回，核对 pidfd、其他命名空间和错误类型仍受限制。检查跨 netns 的 accept、并发线程和 fd 传递。桌面 socket 套件核对 65 个 VM 上下文和 325 个 socket。
- [文件测试](native/tests/uk_file_test.c)通过导出 ID 在 guest 挂载。CLI 测试同时挂载 9P、只读和可写的 `kwfilefs`，用普通 shell 命令核对数据、链接、父目录、忙卸载、延迟卸载和重新挂载。[host 路径测试](hosts/syscall/tests/paths.py)直接提交未知 ID、只读写入、越界路径，并在导出根被改名替换和子目录被移出后验证目录身份。
- [路径探针](guest/src/test/kwfile_paths.h)在 `openat(dir, "sub/../same", ...)` 的父目录解析阶段注入一次 `ESTALE`。VFS 从原始 dirfd 重试，确认临时目录引用全部释放。另核对 `sub/./.` 整个后缀仅提交一次 `OPEN`，对挂载根执行 `utimensat` 返回 `EOPNOTSUPP`。
- 四个桌面目标均只使用一个 `libunkernel`，通过 C 注册表、FFI 与 host 接口测试。[FFI 测试](native/tests/syscall_ffi.py) 核对 `uk_host_syscalls_init_all` 填入的生命周期函数、15 个网络回调和 21 个文件回调，并确认初始化时无目录导出和存活上下文。iOS 真机测试包仅嵌入内核框架。应用版 `UKHost.framework` 已核对预置函数的链接和唯一公开符号 `_uk_ios_api`。
- Windows 和 Linux x64 通过 Go 测试与 `go vet`。Linux x64 在 WSL2 内使用 `GODEBUG=netdns=cgo` 和 `UK_TEST_ALPINE_HOST=mirrors.tuna.tsinghua.edu.cn` 验证外网访问。Windows 还通过完整的 [check-syscalls.mjs](native/tests/check-syscalls.mjs)，包括 WSL 双向 EA、AFD、6 项 IRQ、两组 Node 插件的 M2、M5 共 14 项及 M3 直连网络。
- 内核补丁序列经 `export-patches.sh --check` 校验。Wasm 和关闭 INET 的 Native 配置另对涉及的通用内核对象做了编译检查。

### Windows UDP 端口不可达测试

[完整回归](native/tests/check-syscalls.mjs)把依赖 IPv4 端口不可达通知的检查单独交给 [udp.py](hosts/syscall/tests/udp.py)。每轮并行运行 Python 接口、AFD 和 guest UP/SMP 检查，全部通过才计一次成功。首轮立即执行，此后每秒启动一轮，上一轮结束后再开始下一轮。连续三轮成功立即结束。仅缺少不可达通知时清零连续次数并重试，错误码、重复交付等其他断言失败直接报错。所有轮次共用 120 秒，超时未达标则失败。普通 UDP 收发和其他平台不重试。

### H0.1 基线记录（2026-12-20）

源码为本次 H0.1 测试入口及同版 Runtime。Linux 7.3.4 的 45 份补丁在两种架构上均通过 `kernel/tools/export-patches.sh --check`。分别运行 `kernel/build.sh native` 和 `kernel/build.sh native-smp`，两种架构的 UP、SMP 配置 SHA-256 前缀分别为 `5928a3442a2b`、`4cbc6ef52b8c`，均启用 KW_NATIVE、INET 和 PAGE_REPORTING。下表列出 UP、SMP 产物的 SHA-256 前缀。

| host | 产物 | H0.1 结果 |
| --- | --- | --- |
| Windows x64 10.0.26200、Linux x64 6.6.114.1 WSL2 | ELF `35707212da4c`、`7e2fbff8c81c` | 均通过 M0 和 M1。Windows 原插件 M2 通过 4 项。 |
| Linux AArch64 7.2.12 OrbStack、macOS AArch64 26.6.2 | ELF `39c5db70d482`、`9be3137c2ebb` | 均通过 M0 和 M1。 |
| iPhone SE 第三代，iOS 27.0.1 ARM64 | 签名 Kernel `f827901e7b85`、`7966fce3078b` | I1、I2 通过，含双核控制台和 4 次 SMP 测试。 |

桌面运行 `node native/build.mjs dll` 和 `node native/build.mjs test-c`，Linux AArch64 用 `native/linux-arm64.sh` 执行对应目标。M1 在单核和双核分别检查 abitest、控制台、栈保护和正常关机。真机用 `hosts/ios/build.sh up --reuse-elf` 和 `smp` 变体签名后运行 `hosts/ios/device.sh I1` 和 `I2`。两台构建机的日志在 `native/build/host-h0/`，含各桌面平台的 `test-c.log`、`original.sha256` 和原版插件。Mac 的真机日志在该目录的 `ios/` 下，ARM64 日志另存于本地 `arm-logs.tar.gz`。

### H0.3 IRQ 验证（2026-12-20）

用 Zig 0.16.0 对 x64 和 AArch64 的 UP、SMP 四组实际编译参数加 `-femit-llvm-ir`，均观察到 acquire 加载且无单线程作用域。UP 的 guest SMP 选项为 false。WSL2 运行 `zig build test` 通过，含 Native 和 Wasm 在内的 99 项输出与 QEMU 一致。Wasm 单元测试按原有条件跳过跨 CPU 的 IC IVAU 用例。见 `native/build/host-h0/ir/` 和 `zig-qemu.log`。

### 变长 socket 选项复验（2026-12-20）

Windows x64、WSL2 Linux x64、Linux ARM64 和 macOS ARM64 分别通过 53 次 socket 探针、`hosts/syscall/tests/options.py` 及 `syscall.elf` 注册和 GPA 测试。Linux 两端的 UP 和 SMP 均读回 `TCP_CONGESTION=cubic`（16 字节），验证 `TCP_INFO` 的完整、截短和零长度结果，覆盖 `TCP_KEEPIDLE`、`SO_REUSEPORT`、单字节 `IP_TTL`、8 字节 `SO_COOKIE` 及不存在的拥塞控制算法返回 `ENOENT`。Windows、macOS 和 iPhone 共用 guest 断言，核对提示选项、未知选项、拒绝路径和 UDP 报文边界。iPhone 真机通过 `irq-fail`、`I2` 和 `dns` 共 70 次启动检查。

Windows 首轮在 UDP 拒连时未等到 `POLLERR`，原生 Winsock 对照两次返回 10054，完整重跑通过。iPhone 首轮双核 `accept-denied` 退出码为 0 但未捕获应用输出，复用原签名包重跑通过。两次复验均保留原断言。日志在本机和 Mac 的 `native/build/host-opt/`，Windows 复验在 `repeat/`，iPhone 复验在 `retry2/`。

### Linux 选项分流边界复验（2026-12-20）

Windows x64、WSL2 Linux x64、Linux ARM64 和 macOS ARM64 各通过 50 项常规检查和 4 项 DNS 检查，以及 host 库的选项、IPv6、TCP、UDP、事件和句柄测试。Linux guest 在 UP 和 SMP 下均设置并读回 `SO_TIMESTAMP`、`SO_RXQ_OVFL`、`IP_PKTINFO`、`TCP_INQ`。host 接口测试对照原生 socket 检查扩展协议层、高编号、负缓冲区大小和协议不匹配时的结果，另测 fd、指针和输入选择器的拒绝路径。Windows 的 AFD 测试通过。日志在本机和 Mac 的 `native/build/host-sock-policy/flat/`。

iPhone 首次启动时设备连接中断。使用同一组签名包完整重跑 `I2`，67 次启动检查通过，包括 UP 和 SMP 下的 `kwsock-options`。

### 共享完成环验收（2026-12-21）

四个桌面目标均通过注册、FFI、host 接口和停机测试。[注册探针](native/tests/syscall_elf.c)覆盖非法 GPA、非空初始状态、重复绑定及 CPU 0/1 分发。[socket 并发测试](hosts/syscall/tests/concurrency.py)和[文件队列测试](hosts/syscall/tests/file.py)覆盖 32 位计数回绕、满环暂停和释放槽位后继续发布。[事件测试](hosts/syscall/tests/events.py)还验证同一 token 的下一次就绪不会改写已发布的记录。

- Windows x64 的 `check-syscalls.mjs` 覆盖 96 次文件探针及 AFD、IOCP 专项。已连接 UDP 的端口不可达通知曾超时，同期原生 Winsock 对照也超时。待对照恢复返回 `10054` 后按原断言重跑完整套件，全部通过。
- Linux x64、Linux ARM64 和 macOS ARM64 各通过 93 次文件、50 次网络、4 次 DNS 和 2 次 IRQ 故障注入。iPhone 真机通过 67 次 I2、93 次文件、2 次 IRQ 故障注入和 1 次 DNS。

[分发计数](native/tests/file_perf.h)包括读写、收发、重新订阅、重试和满环后的空间通知。按 H5.2 的方法，每格依次为 UP / SMP。读和写各执行 1024 次 64 KiB 定位 I/O，UDP 和 TCP 各收发 4096 对。文件每次只需提交一次，socket 的次数随就绪状态和非阻塞重试而变。

| 平台 | 读 | 写 | UDP | TCP |
| --- | ---: | ---: | ---: | ---: |
| Windows x64 | 1024 / 1024 | 1024 / 1024 | 8192 / 8192 | 8192 / 8192 |
| Linux x64 | 1024 / 1024 | 1024 / 1024 | 8192 / 8192 | 8193 / 8192 |
| Linux ARM64 | 1024 / 1024 | 1024 / 1024 | 8193 / 8192 | 8192 / 8193 |
| macOS ARM64 | 1024 / 1024 | 1024 / 1024 | 12024 / 10819 | 8192 / 8229 |
| iOS ARM64 | 1024 / 1024 | 1024 / 1024 | 11207 / 10668 | 8439 / 8415 |

### Windows 文件身份与 Git 索引验收（2026-12-21）

Windows x64 单核通过 `--syscall-mount` 挂载 `tools` 的两份独立临时副本，保留工作区、未跟踪文件和两级子模块。两版使用相同的 CLI、Runtime 和 initramfs，分别在顶层执行一次 `git status` 以刷新各自的索引。之后每版重启 VM 五次，交替改变两版测试顺序和运行 Git 前的文件访问顺序，每次连续执行两遍。用 `GIT_TRACE2_PERF` 统计顶层 Git 进程耗时和各仓库的 `refresh/sum_scan` 合计，排除 VM 启动时间。各次状态输出一致。

| 场景 | 顺序分配 inode | 最高位分区 | 重新扫描的文件数 |
| --- | ---: | ---: | ---: |
| 重启并改变访问顺序后首遍，中位数 | 7.281 s | 1.353 s | 1317 → 4 |
| 同一 VM 内第二遍，中位数 | 1.349 s | 1.346 s | 4 → 4 |

在原目录通过 `FILE_ID_INFO` 核对了主仓库和两个子模块的 1317 个受跟踪文件，全部落在直接映射区间，均无需逐文件表项。另用只读挂载及三份独立可写的临时索引复核。主仓库和两个子模块分别执行 `git status --porcelain --ignore-submodules=all`，相同重启条件下五轮合计耗时的中位数从 7.290 s 降到 1.278 s。原索引内容均未改变。首次使用旧索引或在其他环境刷新索引后，Git 仍可能需要重新扫描。

[CLI 回归](native/tests/check-mounts.py)在 Windows x64、Linux x64 / ARM64 和 macOS ARM64 上，分别用单核和双核 VM 正序、逆序查询同一对文件，核对跨 VM 的 inode 和 host 文件身份。iPhone 真机在单核、双核上通过目录探针。另在 Windows 单核测试内核中将同卷的两个不同宽 ID 的候选 inode 强制设为 `2^64−1`，验证回绕后仍通过分区与唯一性检查。

### 文件身份、目录定位和网络收发验收（2026-12-21）

Windows x64 的 `check-syscalls.mjs` 完整通过。Linux x64、Linux ARM64 和 macOS ARM64 分别通过注册、FFI、host 接口、停机、93 次文件探针、50 次网络探针、4 次 DNS 和 2 次 IRQ 故障注入。iPhone 真机通过 67 次 I2、93 次文件、2 次 IRQ 故障注入和 1 次 DNS 启动。

- [目录探针](guest/src/test/kwfile_dir.h)先跳过实际目录末尾检查 EOF，再读取[测试驱动合成的记录](native/tests/file_dir.h)。66,000 个文件身份分布在 257 个卷上，Windows 覆盖直接映射区间的两端、零、`2^63`、`2^64−1` 和低 64 位相同的不同 128 位 ID。POSIX 覆盖最高位为 1 的原生 inode。单核、双核均验证分区、唯一性和重新定位后的编号稳定性。[host 目录测试](hosts/syscall/tests/dirs.py)另用真实文件验证跨 4100 项跳转、取消和重放。
- [分配故障注入](native/tests/irq-fail.h)对 TCP 发送和接收依次拒绝 131109、131072、65536 字节的分配，核对到达回调的长度为 32768。UDP 单报文分配失败后仍能读到原包。[选项探针](guest/src/test/kwsock_options.h)用 65537 字节设置和查询选项，检查返回长度及缓冲区边界。
- [UDP 探针](guest/src/test/kwsock_udp.h)以 `MSG_MORE` 发出首片，验证最后一片发出前不可读，之后只收到一个完整数据报。[host 测试](hosts/syscall/tests/udp.py)另覆盖首片目的地址、空片、超长合包后的恢复和关闭丢弃。

### 目录枚举自适应缓冲区验收（2026-12-20）

Windows x64、Linux x64 / ARM64、macOS ARM64 和 iPhone 真机在 UP、SMP 上验证 16385 字节请求一次取得全部 106 个条目，host 实际交付超过 4096 字节。131109 字节请求在正常内核按原长度提交，在故障注入内核降到 32768 字节后仍读到条目并到达 EOF。另测极小缓冲区、跨页错误重试、目录改名、共享游标和回绕。四个桌面目标直接核对非整页容量、记录边界、取消、停机和完成记录不携带内联数据，并拒绝大小错误的文件子表和请求。

### 文件线程池验收（2026-12-20）

Windows x64、Linux x64 / ARM64 和 macOS ARM64 在一个 VM 内同时阻塞 128 个 worker，填满 136 个普通请求槽，验证取消、重试和另一个 VM 的首次提交。释放线程后两个 VM 均能取得结果。小规模取消与饱和测试显式注入 2 个可用线程和 8 个槽。Windows 另测 1024 个文件完成包与 768 个 UDP 报文交错、取消和两种关闭顺序。Windows 文件探针 96 项，Linux、macOS 和 iPhone 真机各 93 项。

### 动态句柄表验收（2026-12-20）

Windows x64、Linux x64 / ARM64 和 macOS ARM64 直接测试单 VM 的 320 个 socket、320 个文件同时等待关闭、8 个 VM 共持 320 个文件、重复请求和过期 token。双 VM 隔离测试由 A 的包装器在 96 个 socket 时返回 `EMFILE`。POSIX 另用 `RLIMIT_NOFILE` 制造真实失败，macOS 原生 `accept` 可能消耗一个待连接项，恢复后用后续连接验证。iPhone 真机通过文件 93 项、I2 67 项和 IRQ 故障注入 2 项。

### 文件读写共享缓冲区验收（2026-12-20）

按需分配验收覆盖 Windows x64 的 96 项文件检查，以及 Linux x64、Linux ARM64、macOS ARM64 和 iPhone 真机各 93 项文件检查。五个平台均检查以下行为。

| 用例 | 验收结果 |
| --- | --- |
| `large`，UP 和 SMP | 131109 字节的 `writev`、`pread` 和定位向量追加各提交一次。逐字节核对文件，定位追加不改变共享偏移。 |
| `append`，UP 和 SMP | 65537 字节的 `writev` 只提交一次追加，核对写后位置和并发追加内容。 |
| `fallback`，故障注入内核 | 依次拒绝 131109、131072、65536 字节的分配。普通读写各提交四个 32768 字节块和最后 37 字节。普通追加和定位向量追加均在提交前返回 `ENOMEM`，核对文件长度、内容和偏移均未变化。 |

四个桌面目标直接调用 host 接口，验证 1 MiB 加 3 字节的读写，并拒绝无法用有符号 32 位返回值表示的长度。另用临时 guest 测试程序在四个桌面目标的 UP 和 SMP 上各读写 5 MiB 加 37 字节，超过单块连续分配上限。普通定位读写逐字节比对通过，同长度追加返回 `ENOMEM`，文件长度和共享偏移保持不变。

**共享视图生命周期。** 四个桌面目标还验证了读数据在消费完成记录前可见、读写完成无内联数据、错误提交不转移引用、排队取消和混合队列停机时的释放次数。Windows 另验证 IOCP 已收包而提交仍未返回时保留引用。Linux ARM64 使用容器本地 `/tmp`，Mac 共享挂载上对已删除文件的旧 fd 调用 `fchmod` 会返回 `ENOENT`。

iPhone 在 UP、SMP 及 SMP 指定 CPU 0 三种强停场景中，vCPU 退出后各保留一个读写视图。此时同进程重建返回 `kernel mapping busy`。解除追加写屏障后，引用归零，没有迟到通知，同进程重建成功。仅阻塞 `GETCWD` 时可以在解除屏障前重建。

### UDP 接收与 FIONREAD 验收（2026-12-20）

Windows x64、WSL2 Linux x64、Linux ARM64 和 macOS ARM64 均通过 [UDP 接口测试](hosts/syscall/tests/udp.py)。未绑定时探测不分配端口。依次排队 0、4、3 字节报文时，探测和窥读都保留首包。对同一份 4096 字节报文先用 64 KiB 缓冲区窥读，再用 17 字节缓冲区接收，核对原长、截断标志、源地址和写入边界。读空后探测返回 0，接收返回 `EAGAIN`。

两个 Linux 架构的 Release 构建均用 `nm -u` 核对 `udp.c.o`，没有 `malloc`、`free` 或 `memcpy` 引用。Windows [AFD 双栈测试](hosts/syscall/tests/afd.c) 在 IPv6 和 IPv4 映射地址上核对探测与短缓冲接收复用同一块临时区。

四个桌面目标各通过 50 项常规检查、4 项 DNS 检查和 2 项故障注入检查。iPhone 真机通过 I2 的 67 次启动、故障注入的 2 次启动和 DNS 的 1 次启动。五个平台均在 UP 和 SMP 下通过 `kwsock-datagram`、`kwsock-udp` 和 `kwsock-udp-control`。日志在本机 `native/build/udp-rx/` 和 Mac 的 `native/build/opt-v2/udp-rx/`。

Windows 的 `check-syscalls.mjs` 完整回归通过。SDK 网络套件在 Linux x64 通过 60 项，在 Windows 通过 59 项。Windows 按已有规则跳过 JS 直连后端的关闭端口用例，因为 libuv 忽略 UDP 的 `WSAECONNRESET`。原生 host 的端口不可达和错误单次交付检查通过。

### socket 选项字节接口验收（2026-12-20）

Windows x64、WSL2 Linux x64、Linux ARM64 和 macOS ARM64 各通过 50 项常规检查、4 项 DNS 检查及 2 项故障注入检查。四端都通过了 socket 子表注册、socket 请求大小和 GPA 校验、文件组联合注册、通知和停止测试。guest 在 UP 和 SMP 下使用同一份 initramfs 验证整数选项、65 字节的 `SO_REUSEADDR`、短缓冲区、零长度查询、`SO_ERROR` 单次消费和 `SO_LINGER` 关闭行为。host 接口测试覆盖 0 至 64 KiB 的多种长度，验证结构大小不符或参数无效的请求会被拒绝。

iPhone 真机通过 `I2` 的 67 次启动、`irq-fail` 的 2 次启动和 `dns` 的 1 次启动。UP 和 SMP 均通过 `kwsock-options`，UDP 广播仍按 iOS 特例拒绝。

Windows 的 UDP 拒连探针两次未等到 `POLLERR`。独立 Winsock 回环对照连续 4 次超时，系统 UDP 无监听端口计数增加，ICMP 不可达计数保持不变。原生对照恢复返回 10054 后，按原断言重跑 50 项常规检查通过。Windows 的 `check-syscalls.mjs` 完整回归也通过，包含 AFD、93 次文件探针和 Node 插件兼容性检查。日志位于本机和 Mac 的 `native/build/opt-v2/`。

### UDP 广播选项验证（2026-12-20）

Windows x64、WSL2 Linux x64、Linux ARM64 和 macOS ARM64 各通过 50 项常规检查和 4 项 DNS 检查。guest 验证 UDP 的 `SO_BROADCAST` 默认关闭、短参数拒绝、非零开启和关闭回读。host 接口测试绑定 `127.0.0.1`，向 `127.255.255.255` 发送。Windows 和两端 Linux 的本机接收端均收到完整数据，Linux 关闭开关后发送返回 `EACCES`。macOS 原生对照和 host 路径的发送调用均成功，原生回环对照未收到数据，macOS 只断言发送成功。日志在本机和 Mac 的 `native/build/host-sock-policy/ios-no-broadcast/`。

iPhone 真机通过 `I2` 的 67 次启动检查。测试启动器通过 `KW_TEST_IOS_HOST=1` 指定预期结果。UP 和 SMP 上的 IPv4、IPv6 UDP socket 均验证查询、开启和关闭 `SO_BROADCAST` 返回 `ENOPROTOOPT`，随后继续验证普通 UDP 收发。真机和模拟器目标的编译检查均确认已排除广播选项，macOS 保留该选项。

### H4.1 并发与事件顺序（2026-12-20）

主机、配置、48 份补丁及 x64 常规内核同 H3。记录写入前源码树为 `8b777665cc05`，Windows 核心库、host 库、故障注入镜像和 initramfs 的 SHA-256 前缀分别为 `e9e85ee7de56`、`63e6bcd6fe9e`、`a66eb2c354b1`、`67935b33fb2c`。

Windows 运行 `check-syscalls.mjs` 及关闭 INET 检查，47 次 socket 探针通过。单核、双核、四核各进行 8 轮共享读写、dup、迁核和重建，创建和关闭各 16、16、32 次，每个 VM 的提供程序和监视器各启动一次。双核和四核先交付新的可读事件，再返回从核发送的 137 字节，仍可读出全部 17 字节。测试内核的工作项取到旧引用后，等同槽新代建好才更新旧对象，新对象保持不可读。

首次四核环形收发遇到超时。独立 Windows 回环对照中，发送后立即关闭的 300 包均未收到，留到接收后关闭则全部收到。测试保留别名到所有接收完成，原 fd 仍在迁核前关闭。四核并发和乱序测试各连续通过 40 轮。该轮使用 62 个 socket，22 批排空，完成 128 次并发回显。AFD 四线程竞争，32 代中数字句柄复用 20 次，64 个请求全部回收，专项总计 1029 个完成包，句柄数 73 → 73。日志在 `native/build/host-h4/windows-x64/h41/`，Linux ARM64、macOS 和 iOS 的预检在 Mac 的 `native/build/host-h4/pre41/`。

### H4.2 实例隔离（2026-12-20）

主机、配置、48 份补丁、内核和动态库同 H4.1。记录写入前源码树为 `8fd024c2a96d`，x64 initramfs 的 SHA-256 前缀为 `0071c5c613d5`。

Windows 运行 `check-syscalls.mjs` 及关闭 INET 检查，另用同一进程重复 40 轮双 VM 测试。两台 UP guest 并行启动，创建后清空原表和子表，A 仍拒绝 listen，B 允许。A 触发测试包装器的 EMFILE 时 B 能新建 UDP 并自发自收，跨实例 GETNAME 和 CLOSE 都返回 EBADF。保留 A 的 TCP 可读 IRQ 并强停，B 的 IRQ 字和通知计数未变，原 TCP 连接和第二轮 UDP 正常。两边各停止和分离一次，剩余上下文为零。

首轮 Windows UDP 不可达测试超时，独立原生 UDP 同期超时且系统 ICMP 不可达计数未增加。原生对照恢复 10054 后按原判据重跑。日志在 `native/build/host-h4/windows-x64/h42/` 和 `linux-x64/h42-final/`。ARM64 预检在 Mac 的 `native/build/host-h4/pre42/`。iPhone 在 A 连接期间和销毁后保留 Arena 时均拒绝新实例，首次拒绝后 A 的 TCP 仍能往返。释放后在同一进程重建 B，初始队列为空，拒绝 A 的旧 token。

### H4.3 IPv6 与双栈（2026-12-20）

主机和配置同 H4.1，更新 48 份补丁中的 socket 补丁，核对 UP 和 SMP 均启用 IPv6，另关闭 IPv6 编译 `net/socket.o` 和 `net/kwsock.o` 通过。记录写入前源码树为 `edf05c6a9110`。Windows host 库、UP、SMP、故障注入镜像和 initramfs 的 SHA-256 前缀分别为 `19687a9daef4`、`75ad24f648f6`、`da08f112be33`、`2b5705704897`、`5346b229a5ab`。

Windows 运行 `check-syscalls.mjs` 和关闭 INET 检查，49 次 socket 探针通过。UP 和 SMP 各创建 8 个 IPv6、2 个 IPv4 socket，接受 4 个连接，14 个句柄均完成关闭。覆盖 IPv6 本地回环、IPv4 映射和双栈 TCP 与 UDP、V6ONLY、短地址写回、非法 scope，另用 `hosts/syscall/tests/ipv6.py` 对照真实接口号的原生 bind。AFD 收回 1037 个包，进程句柄 76 → 76。日志在 `native/build/host-h4/windows-x64/h43/`、`linux-x64/h43-final/` 和 Mac 的 `native/build/host-h4/pre43b/`。

首轮 AFD 句柄差异经单独 Winsock 对照复现，首次查询 `SO_PROTOCOL_INFOW` 多出一个句柄，重复 512 次没有再增长，清理 Winsock 后释放。改在基线前预热该查询，仍检查协议和前后句柄数相等。Linux x64 实例隔离预检捕获到同一连接的可写边沿晚于同步成功。先排空该事件，再核对每次 IRQ 的来源和空闲实例计数，两个 x64 平台各连续通过 100 轮。macOS 解除映射 IPv4 对端时可能返回 `EADDRNOTAVAIL`，仅当随后查询确认已断联时接受。

### H4.4 DNS、应用与 guest 网络（2026-12-20）

主机、配置和 host 库同 H4.3，更新 48 份补丁中的 socket 补丁。记录写入前源码树为 `ea638afdc26b`。x64 UP、SMP、故障注入、base.cpio 和 dns.cpio 的 SHA-256 前缀为 `9720c67676df`、`62438b7d78be`、`b54348174161`、`a572552c55c8`、`0c9c5ed86ba4`。


两个 netns 中的 netlink、`getifaddrs` 和 ioctl 均看到各自 guest 接口的 `10.0.2.15/24`，host 绑定该地址返回 `EADDRNOTAVAIL`。同端口的 guest 和 host UDP 在切换 netns 后分别收回自己的报文。Windows、Linux ARM64 和 iPhone 的测试对端绑定回环 53 端口。非特权 WSL 和 macOS 用测试注册表把回环 53 端口映射到临时端口，生产库不改写 DNS 地址。日志在 `native/build/host-h4/windows-x64/h44/`、`linux-x64/h44/` 和 Mac 的 `native/build/host-h4/pre44/`。

扩展错误报告兼容性复验（2026-12-20）。使用相同的 x64 DNS 测试镜像（SHA-256 前缀 `9e1db6d516d7`），旧内核复现 Debian 默认解析失败，静默接受 `IP_RECVERR` 后解析成功。四个桌面目标的 UP 和 SMP 以及 iPhone 真机的 UP 均由 DNS 对端确认 Debian 默认走 UDP，显式配置 `options use-vc` 后走 TCP。Alpine 的 UDP 查询和 BusyBox 的截断重试均通过。日志在 `native/build/host-recverr/` 下的 `windows-x64/run/`、`linux-x64/run/` 和 Mac 的 `run/`。

### 文件和目录专项测量（2026-12-20）

Windows 的 `read_win.py` 在稀疏文件的 4 GiB + 13 处读回实际数据，核对 EA、早到完成和双向进展。测试版 `uk_afd_test` 同一批取回 6 个文件包、AFD 和控制包，合并 IRQ 15、16。使用真实端口并在测试封装内注入立即返回、取消结果及单项错误，核对两种取消竞争，AFD 1039 个包，句柄 76 → 76。另三桌面目标和 iOS 真机各通过 32 次文件探针。日志在 `native/build/host-f1/` 下的 `windows-x64/f13/`、`linux-x64/f13/` 及 Mac 的 `pre13c/`。

四桌面目标的 `dirs.py` 在 Windows、Linux x64、Linux ARM64、macOS 分别核对 216、218、218、217 项。Windows 另验证卷根点项、320 字节 UTF-8 名称、联接点及硬链接。目录位置按条目计数，回退时 host 从头重放。另三桌面目标和 iPhone 真机均通过 36 次文件探针。日志在 `native/build/host-f1/` 的 `windows-x64/f14/`、`linux-x64/f14/` 和 Mac 的 `pre14/`。

各桌面目标 `writes.py` 及 iPhone 真机文件探针通过。Linux 另用文件大小限制实测追加短写 3 字节，下一笔返回 EFBIG。单次 RWF_SYNC/RWF_DSYNC 在 Linux 使用 pwritev2，Windows 和 Apple 对未以同步方式打开的对象在写入前返回 EOPNOTSUPP。日志在 `native/build/host-f2/` 的 `windows-x64/f21/`、`linux-x64/f21/` 及 Mac 的 `pre21b/`。

四桌面目标 `attrs.py` 和 iPhone 真机 54 次文件探针均通过，iOS 核对改为 UID 0 的真实拒绝。macOS 对所有者的 000 文件可能拒绝 O_EVTONLY，复测改用 fstatat 检查类型、按相同链接策略用 fchmodat 或 fchownat 操作。该路径分支在两次调用间仍可能发生同名替换，fd 操作始终使用原对象。日志在 `native/build/host-f2/` 的 `windows-x64/f22/`、`linux-x64/f22/` 及 Mac 的 `pre22b/`。

四桌面目标 `moves.py` 覆盖双目录引用、取消与关闭。Windows 在 C、D 盘之间，两种 Linux 在临时目录与共享内存文件系统之间，macOS 在 APFS 与临时 HFS+ 卷之间验证 EXDEV，两端数据保留。Linux 和 Apple 支持原子交换，Windows 返回 EOPNOTSUPP。Windows `move_win.py` 验证共享冲突、硬链接、联接点、跨 VM 禁止覆盖竞争及句柄统计，句柄 132 → 132。Windows 能改名已打开的目录，独立打开的子项可能使父目录改名返回 EACCES。iPhone 真机 62 次文件探针通过。日志在 `native/build/host-f2/` 的 `windows-x64/f23/`、`linux-x64/f23/` 及 Mac 的 `pre23b/`。

四桌面目标的 `file_lifetime.py` 验证 8 个 VM 并发持有句柄、取消和关闭竞争、排空及槽位重用。Windows 共享端口压力每轮 1024 个读写包、768 个 UDP 报文。测试初版对同步关闭也等待完成事件，改按返回值等待后重测通过。AFD 1043 个完成包，句柄 76 → 76。两种排空顺序均无迟到中断。Windows 首轮双核 UDP 不可达超时，同期原生 Winsock 也超时，系统 UDP 无监听端口计数增加，ICMP 不可达计数不变。恢复返回 10054 后按原判据完整重跑。另三桌面目标与 iPhone 各通过 78 次文件探针。日志在 `native/build/host-f2/` 的 `windows-x64/f24/`、`windows-x64/f24b/`、`linux-x64/f24/` 和 Mac 的 `pre24/`。

### 文件与网络性能测试（2026-12-20）

H5.2 首轮 Windows 通过，iPhone 双核 `mix-close` 在第一道屏障发现提交计数少一。检查发现工作线程可以在提交函数返回前进入屏障。将探针计数移至提交前，仍逐次断言提交成功，结束时核对完成数。Linux x64 在 UP、双核 CPU 0 和 CPU 1 各重跑 24 次，全部通过。重跑 Windows 累计回归，三个 ARM64 目标分别通过 90 次文件探针，日志在 `native/build/host-h5/{windows-x64,linux-x64}/h52b/` 及 Mac 的 `pre52/`、`pre52b/`。

**测量方法。** 每项独立启动 VM，一个 guest 任务固定在 UP 的 CPU 0 或 SMP 的 CPU 1，预热 256 次。回环 UDP 1 KiB、TCP 4 KiB（TCP_NODELAY）各 4096 次，每个样本发一次并收齐，按单向有效字节算吞吐，按两个 I/O 计数。文件在独立临时目录内对 16 MiB 文件循环顺序 pread 或 pwrite 各 1024 次，每次 64 KiB，不做 fsync。缓冲区预触页。计时含 guest 时钟采样，建连、打开、收包与读数据的完整比对、写后回读和关闭均在区间外。初测发现 guest 逐字节比较占用大量时间，最终统一在结束后校验。

按 guest 单调时钟计算吞吐与单样本延迟。host 在起止屏障之间计进程 CPU 时间，除以 guest 计时长度，100% 为一核，含线程并行和屏障开销。Windows 的 `GetProcessTimes` 粒度较粗。表中 yield 统计测量当日收发、读写、订阅和完成处理的 host 分发次数，含重试，不含读时钟等其他切栈。唤醒数取 `ops.notify` 调用次数，含控制台和调度通知，实际从睡眠返回的次数可能更少。峰值为整个 VM 生命周期内的 host I/O 句柄估计峰值，含瞬时预留和控制句柄，进程内其他库和线程的句柄不计。每格依次为单核 / 双核。各负载只取一轮，反映回环与缓存 I/O，不能推断公网和持久化写入性能。

| 平台 | 负载 | MiB/s | P50 µs | P95 µs | CPU % | yield/I/O | 通知/I/O | 峰值 |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Windows x64 | UDP | 52.2 / 62.4 | 16.5 / 12.7 | 30.0 / 26.6 | 143 / 146 | 1.011 / 1.010 | 0.011 / 0.011 | 4 / 4 |
| Windows x64 | TCP | 180.6 / 170.9 | 19.2 / 18.3 | 31.8 / 42.2 | 141 / 100 | 1.009 / 1.013 | 0.009 / 0.014 | 5 / 5 |
| Windows x64 | 读 | 1063.9 / 1083.7 | 51.2 / 53.4 | 97.6 / 76.9 | 104 / 106 | 3.000 / 3.000 | 1.001 / 1.009 | 4 / 4 |
| Windows x64 | 写 | 1354.7 / 1201.3 | 38.7 / 46.6 | 79.5 / 80.8 | 99 / 147 | 3.000 / 3.000 | 1.001 / 1.009 | 4 / 4 |

**H5 性能记录（2026-12-20）。** [共享完成环的分发计数](#共享完成环验收2026-12-21)单独列出。此表使用 H5.2 的负载和计量方法。每格依次为单核 / 双核。峰值列为每个 VM 的句柄估计峰值。Linux x64 使用 WSL2，Linux ARM64 使用 OrbStack，iOS 使用签名测试应用。数值包含所在环境的调度开销。

| 平台 | 负载 | MiB/s | P50 µs | P95 µs | CPU % | yield/I/O | 通知/I/O | 峰值 |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Windows x64 | UDP | 46.7 / 55.7 | 17.2 / 13.2 | 35.5 / 37.6 | 91 / 152 | 1.016 / 1.013 | 0.016 / 0.015 | 4 / 4 |
| Windows x64 | TCP | 179.0 / 155.9 | 18.9 / 19.5 | 34.8 / 58.2 | 105 / 183 | 1.010 / 1.013 | 0.010 / 0.014 | 5 / 5 |
| Windows x64 | 读 | 1028.4 / 1103.5 | 54.8 / 52.8 | 95.5 / 83.1 | 126 / 108 | 3.000 / 3.000 | 1.001 / 1.009 | 4 / 4 |
| Windows x64 | 写 | 1314.8 / 1274.2 | 38.7 / 44.5 | 87.8 / 73.6 | 64 / 93 | 3.000 / 3.000 | 1.001 / 1.009 | 4 / 4 |
| Linux x64 | UDP | 234.2 / 235.6 | 3.1 / 3.1 | 5.4 / 6.7 | 105 / 107 | 1.005 / 1.002 | 0.005 / 0.003 | 4 / 4 |
| Linux x64 | TCP | 692.0 / 839.6 | 4.0 / 4.1 | 10.0 / 6.1 | 108 / 106 | 1.006 / 1.002 | 0.006 / 0.003 | 5 / 5 |
| Linux x64 | 读 | 1115.6 / 820.5 | 47.6 / 65.4 | 106.5 / 125.9 | 73 / 68 | 3.000 / 3.000 | 1.001 / 1.012 | 2 / 2 |
| Linux x64 | 写 | 1199.0 / 913.3 | 43.6 / 58.9 | 91.6 / 120.6 | 71 / 69 | 3.000 / 3.000 | 1.001 / 1.009 | 2 / 2 |
| Linux ARM64 | UDP | 210.6 / 243.9 | 3.6 / 3.6 | 14.3 / 6.2 | 104 / 105 | 1.020 / 1.004 | 0.020 / 0.005 | 4 / 4 |
| Linux ARM64 | TCP | 997.3 / 1014.8 | 3.5 / 3.7 | 3.9 / 4.1 | 102 / 104 | 1.006 / 1.002 | 0.006 / 0.003 | 5 / 5 |
| Linux ARM64 | 读 | 1331.5 / 946.8 | 45.2 / 63.7 | 61.4 / 83.7 | 98 / 89 | 3.000 / 3.000 | 1.001 / 1.011 | 2 / 2 |
| Linux ARM64 | 写 | 1842.3 / 1273.2 | 26.2 / 53.7 | 54.5 / 69.6 | 95 / 92 | 3.000 / 3.000 | 1.001 / 1.006 | 2 / 2 |
| macOS ARM64 | UDP | 27.4 / 23.3 | 41.0 / 48.0 | 59.0 / 61.0 | 102 / 105 | 1.704 / 1.740 | 0.354 / 0.372 | 4 / 4 |
| macOS ARM64 | TCP | 92.0 / 102.4 | 38.0 / 38.0 | 66.0 / 48.0 | 49 / 48 | 1.003 / 1.001 | 0.003 / 0.002 | 5 / 5 |
| macOS ARM64 | 读 | 1665.7 / 1357.2 | 38.0 / 46.0 | 44.0 / 53.0 | 108 / 107 | 3.000 / 3.000 | 1.001 / 1.009 | 2 / 2 |
| macOS ARM64 | 写 | 1789.3 / 1776.2 | 32.0 / 30.0 | 59.0 / 58.0 | 108 / 138 | 3.000 / 3.000 | 1.001 / 1.010 | 2 / 2 |
| iOS ARM64 | UDP | 27.5 / 25.1 | 34.0 / 39.0 | 61.0 / 75.0 | 116 / 121 | 1.764 / 1.633 | 0.371 / 0.321 | 4 / 4 |
| iOS ARM64 | TCP | 93.2 / 93.4 | 35.0 / 35.0 | 92.0 / 89.0 | 54 / 59 | 1.056 / 1.049 | 0.027 / 0.026 | 5 / 5 |
| iOS ARM64 | 读 | 1553.6 / 1351.4 | 40.0 / 46.0 | 47.0 / 50.0 | 115 / 112 | 3.000 / 3.000 | 1.001 / 1.008 | 2 / 2 |
| iOS ARM64 | 写 | 1482.9 / 1370.0 | 40.0 / 43.0 | 58.0 / 57.0 | 114 / 114 | 3.000 / 3.000 | 1.001 / 1.009 | 2 / 2 |

**iOS 全程复用应用身份。** [测试工程](hosts/ios/project.yml) 和 [应用工程](hosts/ios/app.yml) 的 `PRODUCT_BUNDLE_IDENTIFIER` 统一固定为 `io.vproxy.unkernel`。所有变体和新增测试都沿用同一签名团队，在已有授权的设备上覆盖安装，不加测试后缀、不卸载应用、不重置网络权限。安装前核对签名产物中主应用的 `CFBundleIdentifier`，由 [真机脚本](hosts/ios/device.sh) 和 [后台测试](hosts/ios/background.sh) 使用同一标识启动。若系统仍提示授权，记录设备、构建和触发步骤，排查后再验收。

**H4.2 实例隔离。** H4.2 先在 Windows x64 验证，H4 阶段全量验收时覆盖五个平台。四个桌面目标同进程并发运行两个 VM。一个 VM 触发测试包装器限制或销毁时，另一个仍能创建 socket 并收发。iOS 按**每进程一个 VM** 验收。[Arena 注册逻辑](native/memory/arena.c) 对第二个实例返回 `kernel mapping busy`。在真机上验证原 VM 的连接不受影响，销毁并释放所有 Arena 引用后可在同一进程重建 VM，旧句柄、积压事件和通知均不泄漏到新实例。

下列用例按功能归入对应子步骤，跨步骤的用例先验证已经实现的部分，在相关功能齐备时合测。H5.1 在 Windows x64 重跑整套适用用例，H5 结束时五个平台各自完成全量回归和性能记录。

### 必测用例

1. **证明 host 创建。** 测试 VM 显式注册网络组，不挂 kwnet，C host 提供回环对端。guest 先进入已置位的 netns，再创建 socket 并暂停，host 记录真实句柄增量。随后双方交换随机字节并校验地址。反向用 host 连接 guest `bind(127.0.0.1, 0)` 的端口，确认无端口转发。混合网络另跑一组，用两条路径的计数确认归属。
2. **证明对象归属。** 创建 guest、host、guest 三个 fd，切回原 netns 后 accept。覆盖另一线程操作、`dup2` 覆盖、`F_DUPFD_CLOEXEC`、fork 后父先关、exec 和异常退出。检查 host 只在最后引用消失后关闭一次。
3. **证明不会丢事件。** 同一个 epoll 监听 host TCP、host UDP、guest socket、管道和 timerfd。注入数据恰在注册前、清位后、idle 前和队列满时到达的情况。验证只读一半、刚好读空、再次写入、写满恢复、半关闭、ONESHOT 重置与超时。禁用周期性兜底唤醒。
4. **证明安全退出。** 并行创建和关闭，强制槽位复用并投递旧事件。注入句柄耗尽、接收缓冲越界、accept 地址写回失败、停机和回调内销毁。多轮后 host socket、事件线程、队列、在途请求均归零，终止返回至销毁之间和销毁后均无通知，按 H4.2 验证实例隔离。
   - 在停止回调内部设置屏障，并发触发 `uk_resume` 终止或空闲 VM 销毁。解除前断言尚未 `detach` 或释放上下文，解除后核对回调各一次。覆盖 `attach` 期间提前通知、HALT、致命错误、从未运行即销毁和延迟调用 `uk_destroy`。
5. **证明接口语义。** 排队两个不同长度的 UDP 包，验证 `FIONREAD` 只报告首包，`MSG_PEEK` 后仍可读。再测 `(0, 0)` 空载荷、非零长度搭配空 GPA、零长度首包、短缓冲与 `MSG_TRUNC`、UDP 解除连接和重连、TCP 发送背压后恢复、`sendfile` 短写、超时读回与实际阻塞时长。空闲可写连接不应持续增加 IRQ 计数。
6. **证明并发安全。** 人为延迟从核同步结果，使其晚于较新的共享环快照返回，验证就绪状态不回退、已发送字节数不丢失。让工作项取引用后再关闭并复用槽位，确认旧事件不会访问新对象。触发测试包装器限制后，host 仍可打开文件，按 H4.2 核对实例隔离。 分别统计 token 和 OS 句柄，覆盖同一文件的数据、追加和 EA 句柄、临时删除句柄、共享 IOCP、导出根目录及预留失败回滚。
7. **验证懒启动。** 未使用时事件线程数为 0，双核并发首次 `ARM` 后为 1。Windows 从 F1.2 起覆盖文件先开、网络先开和同时初始化，始终只有一个 IOCP 和一条取包线程。只用文件时不初始化 Winsock 和 AFD，只用网络时不启动文件工作线程。分别注入 IRQ 安装失败、线程创建失败和启动中停机，检查无 fd 泄漏、无迟到通知。
8. **验证内存与事件交接。** 注入分配失败、跨页复制和文件缺页，检查 guest 任务因缺页睡眠时其他 socket 仍能推进。慢 host 文件调用另按用例 18 验证。拒绝非法或重复的环注册。检查计数回绕、通知合并、环满后继续交付和停机断开，确保新事件不会覆盖未消费的槽。
9. **验证 Windows UDP。** 在 guest 重做第 7 节回环实验，覆盖关闭端口、正常对端、连接与解除关联。检查 `FIONREAD` 不消费数据，且同一次端口不可达不会因探测而向应用报告两次。
10. **验证连接与关闭。** 拒连后分别先读、先写、先取 `SO_ERROR`，覆盖早于内核消费就绪记录的同步操作。排队两个连接只接受一个，检查 LT 仍可读。并发阻塞读、发送与半关闭，确认尾部数据完整。反复关闭监听 fd 后立即重绑，另测占用中的端口无法被抢占。
11. **验证 netns 和继承。** 按第 3 节以普通用户运行切换探针。覆盖初始 netns、单线程切换、`CLONE_THREAD`、`fork`、exec、内核线程与 `SCM_RIGHTS`。检查 pidfd 和其他命名空间仍保持原权限。检查 DNS、接口枚举与不可绑定的 guest 地址。
12. **验证重启和关闭寿命。** 让连接持续处于 `CONNECTING`，分别用带和不带 `SA_RESTART` 的信号处理器中断阻塞调用。核对等待结果及 host connect 调用次数。将 `CLOSE_DONE` 延迟到释放方退出后，覆盖 `SIGKILL`、等待提前返回、完成先于等待、重复完成和强停，检查等待对象无悬挂引用或重复释放。
13. **验证半关闭后写背压。** 重做第 7 节 AFD 实验，暂停对端读取，确认 IOCP 无重复 DISCONNECT 或 SEND 完成，控制包可中断等待。恢复读取后收到可写通知，反向发送成功。区分端口占用和访问拒绝，未触发的错误码用故障注入验证映射。
14. **验证 AFD 请求寿命。** 验证同一批次混合 AFD 完成与控制唤醒、重复控制包、关闭与重新布防竞争。覆盖提交失败、立即成功、挂起完成、取消与正常完成竞争、连续修改掩码、同批控制包和错误包。分开分配 AFD 的 `ApcContext` 与 `IO_STATUS_BLOCK`，验证取包、定向取消和分层基础句柄的所有权。核对每个已提交请求恰好回收一次，取消窗口内到达的数据可读，迟到完成不会投递给新 token。
15. **验证 Windows 资源回收。** 用多个 VM 并发运行，保持 AFD 查询挂起时分别关闭 socket、停止和销毁 VM。检查没有回环控制连接，退出后 IOCP、AFD 句柄、在途请求与事件线程均归零。模拟 NT 入口缺失、设备打开失败和提供程序不支持，确认 VM 仍可启动，host socket 创建报错且无资源泄漏，已启用的文件读写仍能完成。
16. **验证路径归属。** 只在 host 和 guest 各自新建的临时测试目录内操作，放入同名但内容不同的文件。挂载后比较绝对路径、相对路径、两类 dirfd 和已打开 fd 的结果。验证 guest 保留的同名文件不会因 host 侧缺失、拒绝或移动失败而被改写或删除。
   - 测试挂载目录作为 cwd 时被改名、`CLONE_FS` 共享和独立复制。仅用网络时核对没有持有额外的 host 目录句柄。覆盖不支持的 `O_PATH` 组合、时间修改、链接、特殊文件、文件系统查询和扩展属性的拒绝路径。对比 guest 同名文件的内容、元数据和目录项。
   - 禁用 `open` 时无法取得挂载根。另用创建时已禁用 `chdir` 的表成功挂载并 `open(O_DIRECTORY)`，随后 `fchdir` 须返回 `EOPNOTSUPP`，原 cwd 不变。
17. **验证双向拷贝。** 用相同长度的读写分别验证整块提交和连续分配失败后的逐级降级。核对每一块的长度和偏移，并验证追加写分配失败时未提交任何写请求。 分别从 host 和 guest 准备空文件、二进制文件和跨多个缓冲区的文件，向另一侧拷贝。独立核对长度和每个字节，检查源数据不变。覆盖短写、空间不足、权限失败、共享删除、非 ASCII 名称及目录改名后原 fd 仍可查询。对已打开的两端尝试 `copy_file_range`，验证错误码和偏移不变，再用原 fd 读写完成拷贝。
18. **验证等待只挂起调用任务。** UP 下用 host 测试屏障分别拦住文件工作线程和延迟文件结果交付（Windows 不得暂停共享取包线程），只有观测到同一 vCPU 上任务 B 运行、guest 定时器触发且 socket 回环收发成功，才放行任务 A 的文件操作。另测任务 A 阻塞在 `recv`、`accept`、连接或发送背压期间，任务 B 仍能运行并完成文件拷贝。设置独立 host 看门狗，超时只解除屏障并判失败，不能把解除后才发生的进展计为通过。SMP 下分别在 CPU 0 和从核固定两个任务重测。
   - 覆盖文件请求立即完成、队列饱和、信号与取消竞争、同一 fd 并发关闭，检查不丢唤醒、无重复副作用。Windows 额外覆盖读写挂起数超过工作线程数，仍可提交新操作。
   - Windows 在同步追加的 `WriteFile` 与 `SetFilePointerEx` 之间设置屏障。放行前须看到同一 vCPU 上无关任务、定时器、socket 回环和独立的 IOCP 文件请求均有进展。交错另一个写者后核对原任务的 `f_pos`，检查同步追加无 IOCP 包且只唤醒一次。另测停机时追加仍在执行，vCPU 退出不等待该工作线程。
   - 暂停最终 `CLOSE`，核对正常关闭任务未返回且同一 vCPU 上另一任务仍推进。放行后立即独占重开文件或删除空目录。另测 dup 后关闭一个 fd 不等待另一个 fd，最后释放才关闭 host 对象。
   - Windows F2.4 在同步追加取位前暂停工作线程，确认即使 IOCP 待收包数为零也不会提前释放追加句柄。对无其他引用的普通最终关闭，另在关闭追加句柄前暂停，断言尚未发布关闭完成记录。放行后核对 `close()` 返回即可独占重开，内容正确，句柄计数恢复。
   - 工作线程仍被拦住或 IOCP 仍有未完成读写时请求停止或销毁，验证 vCPU 能退出且文件通知已断开。iOS 分别阻塞 `GETCWD` 和追加写。前者应能在解除屏障前同进程重建，后者持有读写视图时应返回 `kernel mapping busy`，解除屏障并释放最后一个 Arena 引用后应能重建。检查迟到结果不会访问已释放的 VM、Arena 或重建的同槽位对象，host 资源最终归零。
19. **验证权限与属主。** 对普通文件和目录分别验证路径、fd、空路径和不跟随链接的行为。先改属主再设权限，核对 `stat/fstat/statx`，覆盖 `-1` 保留项、权限不足和文件改名后按 fd 修改。Windows 双向核对 WSL 已有、部分和缺失的 EA，验证写 EA 被拒和不支持时不改 guest 同名文件。iOS 对系统允许的操作核对成功结果，受限操作核对相应错误。
20. **验证 Windows 混合取包与回收。** 从 F1.3 起用读取复测第 7 节的混合批次，F2.1 加入写入。核对同批 AFD、文件和控制包的 key、请求身份、单项错误与两个 IRQ 位。持续文件流量下验证网络就绪、关闭和控制唤醒，反向验证网络满载时文件仍能完成。
   - 覆盖立即失败、完成早于提交返回、取消与成功竞争、`ERROR_NOT_FOUND` 和迟到完成。核对请求只回收一次，写入无重放，文件完成不产生 socket 就绪。
   - 分别关闭最后一个 socket 和最后一个文件，另一类在途请求仍能完成。两类操作同时挂起时强停，在两种排空顺序下核对无迟到通知，最终端口、关联句柄、线程和请求计数均归零。

### 注册表专项验收

| 创建或注册方式 | 必须观察到的行为 |
| --- | --- |
| 直接调用 `uk_create` | 旧程序正常启动，guest 网络和文件仍可用。不自动创建网络命名空间或文件导出，无直连句柄和线程。 |
| 传 `NULL` 或只初始化生命周期回调 | 与 `uk_create` 一致，连 `attach` 都不调用。直接构造合法格式的内部请求也不能触发操作。 |
| 只注册网络或只注册文件 | 仅相应的网络或文件功能可用。另一组没有初始化、副作用或 IRQ。 |
| 注册两组，选定业务槽为 `NULL` | 已授权操作正常，禁用槽返回 `EOPNOTSUPP`。覆盖路径、fd、向量、组合打开、继承和跨 netns 使用，禁用槽的调用计数为零。拒绝操作后检查 host 和 guest 同名对象均未改变。 |
| 自定义操作函数 | 给主槽与前置槽分别计数。`O_CREAT`、`O_TRUNC` 和 `accept` 只调用主槽，任一必需槽为空时所有计数不变。路径与 token 版分别核对目标和策略结果。 |
| 创建后改写或释放原表 | 本 VM 授权不变。桌面两个 VM 使用不同表并发，iOS 同进程先后创建两次，检查状态和通知隔离。 |
| 表大小不符、缺少必要控制槽，或 `attach` 失败 | 向 host 报错，无半初始化 VM、悬挂引用或回调。对失败路径、强停和从未运行即销毁，核对每次成功的 `attach` 只对应一次 `detach`。 |

### Node 无注册兼容验收

从 H0.2 起纳入 Windows 当步验收和四个桌面目标的阶段回归。iOS 用原 C 创建入口验证空表，不引入 Node。

1. H0.1 保存各目标原版 `unkernel_node.node` 及哈希。在独立目录放入该插件和新版核心动态库。用 `UNKERNEL_NATIVE_ADDON` 指向该插件，从新进程确认实际加载路径和依赖，避免误用构建目录的旧核心库。另用未改动的绑定源码重新构建并复测。
2. 用原 JS 参数运行 [M2](test/native-m2.test.ts)、[M3 的 NetStack 与 9P 用例](test/native-m3.test.ts) 和 [M5](test/native-m5.test.ts)。覆盖 UP/SMP 启动、控制台、设备与网络、挂载、唤醒、停止及销毁。H5.1 按 [Native 测试入口](native/build.mjs) 运行 `node native/build.mjs test`。
3. 在同一个 Node VM 内运行 guest 探针。未注册时普通 guest 网络和文件仍可用，切换 netns 仍遵循原有权限。确认两个新 boot 位均为零，未触发 host 直连请求。

**现有版本基线（2026-12-20）。** Windows x64、Node 24.19.0，原插件与原核心 DLL 通过 M2 全部 4 项、M5 全部 9 项。仅放这两个二进制文件的临时目录也通过 M3 的 NetStack、vsock 和 9P 联合用例。

### 开发与验证入口

- **macOS 与 iOS 共用远程 Mac。** 每个阶段全量验收前，在本地基于 Mac 上的当前代码生成阶段增量补丁，包含新增文件和本阶段导出的内核补丁。用 `scp kwsock.patch mac:~/kwsock.patch` 上传，再用 `ssh mac` 登录并执行 `cd /Users/wkgcass/OpenSource/unkernel`。在该目录执行 `git apply --check ~/kwsock.patch && git apply ~/kwsock.patch`。同一份补丁只应用一次，检查或应用失败时先核对两端差异，保留远端已有改动。应用成功后，从该目录分别执行 macOS 构建与测试、iOS 签名构建与真机验证，分开记录结果。
- [kernel/build.sh](kernel/build.sh) 的 `build_native` 在 WSL 挂载盘下默认用 `~/.cache/unkernel/src/linux-wasm-kernel`，已有分支不会自动重放补丁。按 [内核工作流](.agents/kernel.md) 在 `kw-arm64-user` 上按组件提交，用同一 `KSRC` 执行 `kernel/build.sh patches` 导出。核对 UP/SMP 实际 `.config`，共享代码用配置隔离并回归 Wasm。
- H0.3 修改 kwemu 后按 [快速检查](.agents/testing.md) 运行 `zig build test`，另验 Native UP/SMP 的 IRQ 读取和 Wasm 回归。
- **四个桌面目标。** 用 `cmake -S native -B vendor/build/host-socket` 和 `cmake --build vendor/build/host-socket --config Release` 构建 [核心库与基线测试](native/CMakeLists.txt)。先运行 [M0](native/tests/uk_m0_test.c) 和 [M1](native/tests/uk_m1_test.c)。socket、文件和停止测试直接链接主库，通过 [FFI 测试](native/tests/syscall_ffi.py) 核对初始化函数及 36 个业务函数地址。完整回归使用 `node native/tests/check-syscalls.mjs ORIGINAL_ADDON_DIR BASELINE_IMAGE_DIR`，脚本从构建目录定位主库。
- **iOS 真机。** 在 macOS 用 [build.sh](hosts/ios/build.sh) 的 `up`、`smp` 变体构建签名测试包。检查应用签名和依赖清单，确认测试包只嵌入内核框架。真机检查内置函数地址、启动位与回调结果。扩展 [boot.c](hosts/ios/boot.c) 和 [device.sh](hosts/ios/device.sh) 按阶段运行累计用例并逐项断言结果。沿用 `TEAM` 签名、`UDID` 选机、设备日志和产物哈希。现有 I1/I2 可作启动基线，各阶段还须核对全部适用用例的通过标记。测试 host 默认按镜像选择 1 或 2 个 vCPU。SMP 包另用 `kwsock-smp4`、`kwsock-order4` 请求 4 个 vCPU，核对 guest 实际在线核数。
