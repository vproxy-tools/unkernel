<!-- SPDX-License-Identifier: GPL-2.0-or-later -->
<!-- Copyright (C) 2026 unkernel contributors -->

# Unkernel Native-Only 模式架构设计（纯原生执行、RootFS 挂载与内嵌 Native `kwbox`）

> 本文档设计 Unkernel 的 **Native-Only（全原生执行）模式**：可使用不含 `kwemu` 的 x86-64 内核，也可使用支持 Hybrid 的内核，启动时不需要 `base.cpio`，**确保没有任何用户态程序运行在 `kwemu` 中**；交付产物仅通过 **`--syscall-mount HOST_DIR:/[:rx|x]`** 引入宿主机 RootFS 目录并由启动参数指定 PID 1（Docker 仅在测试阶段用于释放测试 RootFS，不写入最终交付产物）。
>
> 原由 `kwemu` 执行的 `kwbox` 与 `/init`、`/usr/lib/kw/*` 职责，最终采用 **“内嵌极小同架构静态 Native `kwbox` + 运行时只读 `shmem` 零侵入释放 + 引导完成后原地 `execve()` 到目标 PID 1”** 作为终极方案：实测静态 musl 版 `kwbox` 完整 9 工具仅 **171 KiB**（裁剪后约 **100–130 KiB**、无 `PT_INTERP`），内嵌在 `libunkernel.so` 中按需释放执行，既避免向内核塞入 2000+ 行控制面代码，又对目标 RootFS **完全零侵入**（兼容 `:rx` 只读与 `scratch` 空镜像），且全程 100% 原生运行在 Host CPU 上。
>
> x86-64 宿主上的 Native 请求使用 Linux x86-64 原始系统调用号，Hybrid 中的模拟任务继续使用 AArch64 系统调用表。

> 本文基于仓库现有 Native Syscall 转发体系（[NATIVE_SYSCALL.md](NATIVE_SYSCALL.md)、[NATIVE_RECURSIVE_SYSCALL.md](NATIVE_RECURSIVE_SYSCALL.md) 及 ABI v13 扁平 Level-1 PIDNS 统一机制 [NATIVE_SYSCALL_PIDNS.md](NATIVE_SYSCALL_PIDNS.md)）演进设计。

---

## 1. 背景与设计目标

### 1.1 现有混合模式（Hybrid Mode）的局限

Hybrid 可以使用 AArch64 的 `base.cpio` 和可选的发行版镜像，也可以用 `--syscall-mount ./alpine-arm64:/:ro` 直接启动 AArch64 根目录。仅为工作目录指定 `--syscall-mount HOST_DIR:/work:x` 时，基础程序仍由 kwemu 执行，工作目录中的目标 ELF 原生执行。模拟程序与原生程序使用不同的用户 ABI，需要保持共享 VFS 标志和描述符的语义一致。

将可执行的同架构根目录挂载到 `/` 会选择 Native-Only，直接运行嵌入式 kwbox，动态加载器从隔离的根目录解析。两种模式共用启动配置。初始挂载、主机名和命名网络在 Guest 启动期间应用。运行时控制命令由 kwtty 提供。

### 1.2 Native-Only 模式的核心目标与设计边界

| # | 目标 / 边界 | 具体要求 |
| --- | --- | --- |
| 1 | **100% Native 执行，零 `kwemu`** | **没有任何用户态程序跑在 `kwemu` 里**——从内嵌引导 `kwbox init`、后台 `kwbox tty serve` 到最终 PID 1 及全部子进程，全部由 Host CPU 原生执行；运行期硬禁止进入 `kwemu` |
| 2 | **交付产物零 Docker 依赖** | **最终交付产物不包含任何 Docker / OCI 代码**；仅通过 **`--syscall-mount HOST_DIR:/[:rx|x]`** 引入宿主机 RootFS 目录，并由启动参数指定 PID 1。Docker 仅作为测试阶段准备目录的外部工具 |
| 3 | **内嵌静态 Native `kwbox` 作为终极引导与控制面方案** | 将同架构静态 musl `kwbox`（~100–130 KiB，无 `PT_INTERP`）直接内嵌进 `libunkernel.so`，启动时经只读 `shmem` 零落盘释放并作为初始 Native PID 1 执行，完成挂载/网络/后台 `kwtty serve` 初始化后**原地 `execve()` 到目标 PID 1**；对用户 RootFS **100% 零侵入**（兼容 `:rx` 只读与 `scratch` 空镜像） |
| 4 | **跨发行版动态链接器与共享库完全隔离** | `PT_INTERP` 与全部 `.so` 100% 从挂载在 `/` 的 RootFS 内加载，彻底摆脱宿主机 `/lib` 依赖，同时保持 Host Page Cache 零缺页共享映射性能 |
| 5 | **PID 1 容器语义与优雅退出** | 启动参数直接指定 PID 1 可执行文件、参数、环境变量、工作目录、用户身份与 stdio 模式；PID 1 退出时有序收尾并通过 `UK_YIELD_HALT` 透传真实退出码（不触发 Linux `Attempted to kill init!` panic） |
| 6 | **与 ABI v13 扁平 PIDNS 与嵌套正交** | 完全复用 ABI v13 扁平 Level-1 PIDNS（Guest/Native PID/TID 严格对齐）、Stage 2/3 Arena Ring 低延迟热路径，原生支持任意深度嵌套 Unkernel（`U0 -> U1 -> U2`） |
| 7 | **x86-64 原生系统调用表** | 按宿主 ABI 分派 Native 请求，支持 x86-64 传统调用、原生 stat 和 epoll_event 布局，Hybrid 构建另保留 AArch64 模拟调用表。 |

---

## 2. 总体架构与模式对比

### 2.1 架构总览

```text
Host Linux (x86-64 / AArch64)
┌──────────────────────────────────────────────────────────────────────────────┐
│  [仅测试脚本] docker pull + docker export | tar --exclude='dev/*' -C ./rootfs │
│                                                                              │
│  [交付产物] unkernel --native-only --syscall-mount ./rootfs:/:x -- /bin/sh   │
│     ├─ Go CLI / SDK (hosts/go/)                                              │
│     │    ├─ 识别目标路径为 "/" 的 --syscall-mount (要求带 x/rx)，分配 export #1│
│     │    ├─ 打包结构化启动配置 uk_boot_spec (mounts/net/pid1/stdio)           │
│     │    └─ 不加载 base.cpio，不附带 erofs distro 盘，无任何 Docker 代码      │
│     ├─ libunkernel.so (native/runtime/)                                      │
│     │    ├─ 注册 /proc/unkernel 会话                                          │
│     │    ├─ 上传内嵌 uk-pid1 (UKN_SET_PID1_IMAGE)                             │
│     │    ├─ 上传内嵌静态 Native kwbox (~120 KiB, UKN_SET_KWBOX_IMAGE)         │
│     │    ├─ 注册 RootFS 目录路径 (UKN_SET_ROOTFS)                             │
│     │    └─ 将 uk_boot_spec 写入 Guest Arena 并启动 vmlinux.elf        │
│     └─ unkernel.ko (native/module/)                                          │
│          ├─ 钉住 Host rootfs 目录 path，供 Native 进程受控 set_fs_root()       │
│          ├─ 持有只读 shmem 镜像：root->pid1_image & root->kwbox_image         │
│          ├─ 扁平 Level-1 PIDNS + U0 Spawner（PID 1 直占场景 B）               │
│          └─ 关闭 Host /lib 透传；支持 kwfilefs 只读 MAP_PRIVATE 零缺页直通     │
└───────────────────────────────────────┬──────────────────────────────────────┘
                                        │ Arena Ring + UK_YIELD_* + AF_VSOCK
                                        ▼
┌──────────────────────────────────────────────────────────────────────────────┐
│  Guest Linux 7.3 (arch/wasm, CONFIG_KW_NATIVE=y，内置 kwemu      )        │
│                                                                              │
│  kernel_init_freeable()                                                      │
│   ├─ do_basic_setup(): native_user_init / kwfile_init / kwvsock / kwnet      │
│   ├─ prepare_namespace(): mount_nodev_root("kwfile:1", "kwfilefs") -> /      │
│   ├─ devtmpfs_mount() -> /dev                                                │
│   └─ 暴露只读 /proc/kw-boot（或 O_CLOEXEC 启动配置 FD）给 PID 1                │
│                                                                              │
│  kernel_init() -> 直接拉起内嵌只读 shmem kwbox 为 Native PID 1 (场景 B)        │
│   ├─ Native kwbox init (100% 运行在 Host CPU，零 kwemu):                      │
│   │    ├─ 挂载 /proc, /sys, /sys/fs/cgroup, /dev/pts, /dev/shm, /run, /tmp   │
│   │    ├─ 创建 /dev/{fd,stdin,stdout,stderr}，设置 hostname / ping_group_range│
│   │    ├─ 挂载全部附加 --syscall-mount (kwfilefs:2..N)、--mount (9P)、--data  │
│   │    ├─ 配置网络：lo UP、eth0 (静态注入或内置极简 DHCP)、/etc/resolv.conf   │
│   │    ├─ 按需配置 --syscall-netns / --host-net                               │
│   │    ├─ 按需 fork 后台 Native kwbox tty serve (共享内存镜像，无需磁盘文件)  │
│   │    ├─ 切换 cwd / user / env，关闭配置 FD                                  │
│   │    └─ 最后原地 execve() 替换为启动参数指定的目标 PID 1 程序！              │
│   └─ 目标 PID 1 退出 -> 优雅收尾 -> UK_YIELD_HALT 回传真实退出码（零 panic）  │
└──────────────────────────────────────────────────────────────────────────────┘
```

### 2.2 Hybrid 模式与 Native-Only 模式对比

| 维度 | Hybrid 模式（现有） | Native-Only 模式（本设计） |
| --- | --- | --- |
| 用户态是否跑在 `kwemu` | 是（`kwbox`、默认 shell） | **否（零 `kwemu`）** |
| `base.cpio` / initramfs | 使用发行版镜像时需要，导出根目录时不需要 | **不需要**（`initrd_size == 0`） |
| RootFS 引入方式 | AArch64 盘 + overlay 或 `kwfilefs` 根目录 | **`--syscall-mount HOST_DIR:/[:rx\|x]`** |
| RootFS 侵入度 | 磁盘启动使用 overlay，导出根目录时内嵌 `kwbox` | **完全零侵入**（`kwbox` 内嵌于 `libunkernel.so` 只读 `shmem` 释放） |
| 早期初始化与挂载 | `/init` 选择磁盘根，导出根目录直接运行内嵌 AArch64 `kwbox init` | **内嵌静态 Native `kwbox init`**（毫秒级纯 C syscall，随后 `execve` 到 PID 1） |
| `Exec` / PTY / `CONNECT` | EMU 版 `kwbox tty serve` | **同镜像 `fork` 出的 Native `kwbox tty serve`**（零内核控制面代码膨胀） |
| `PT_INTERP` 与 `.so` | 模拟程序使用 Guest 根目录，原生程序使用 Host `/lib` | **100% 来自 `/` RootFS**（支持任意同架构发行版与 `scratch` 镜像） |
| PID 1 退出行为 | 仅 initramfs 的 `system` 默认 panic，其余默认关机 | 默认关机并透传退出码，可用 `--init-exit=panic` 覆盖 |

---

## 3. 通过 `--syscall-mount` 引入 RootFS 与挂载架构

### 3.1 交付入口：复用 `--syscall-mount HOST_DIR:/[:rx|x]`

**交付产物不引入任何 Docker 依赖或镜像拉取命令**，直接扩展现有 `--syscall-mount` 语义：

根导出固定分配 ID `1`。两种模式都会跳过 `base.cpio` 和默认发行版盘，直接从 `kwfilefs` 启动。根目录的权限决定执行模式。

- `--syscall-mount ./alpine-arm64:/:ro` 或 `:rw` 选择 Hybrid。运行库携带静态 AArch64 `kwbox`，内核通过内存文件启动它。根目录无需安装 `/init` 或 `kwbox`，额外的 `:x` 子挂载仍可运行原生程序。
- `--syscall-mount ./rootfs:/:rx` 或 `:x` 选择 Native-Only。运行库经 `UKN_SET_ROOTFS` 注册原生程序的解释器根目录。显式 `--native-only` 要求根目录带原生执行权限。

> **关于测试 RootFS 的准备（仅测试脚本使用，不写入交付产物）**：
> 在 WSL2 / OrbStack 的自动化测试脚本中，可通过外部 Docker 命令拉取与宿主机同架构的公开镜像并释放为普通目录，传给 `--syscall-mount <dir>:/:x`：
> ```sh
> ARCH=$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')
> docker pull --platform "linux/${ARCH}" alpine:3.21
> cid=$(docker create --platform "linux/${ARCH}" alpine:3.21)
> mkdir -p ./test-rootfs-alpine
> docker export "$cid" | tar --exclude='dev/*' -xf - -C ./test-rootfs-alpine
> docker rm "$cid"
> ```
> 交付产物只感知 `./test-rootfs-alpine` 是一个普通的 Host 目录。

#### 只读共享与可写隔离策略

| 挂载形式 | 适用场景 | 隔离机制 |
| --- | --- | --- |
| `--syscall-mount ./rootfs:/:rx` | 只读共享 RootFS、多实例并发、无状态服务 | 多实例共享同一只读 Host 目录；`/tmp`、`/run`、`/dev/shm` 默认使用每实例独立的 Host `tmpfs`；内嵌 `kwbox` 走内存 `shmem`，绝不写入 RootFS |
| `--syscall-mount ./rootfs:/:x` | 可写开发环境、`apk`/`apt` 安装验证 | 直接读写目标目录；测试中可用 `cp --reflink=auto -a` 或临时目录克隆副本保持原目录洁净 |
| Guest `overlayfs`（远期可选） | `lower=kwfilefs:rx, upper=tmpfs/ext4` | 依赖第 3.3 节阶段 2 的 dentry-backed `kwfilefs` 与第 3.4 节 `UKN_STAGE_MEMFD` 兜底 |

---

### 3.2 Rootless（非 root）宿主机解包与属主权限虚拟化

在非 root 宿主机（如 `uid=1000`）释放 RootFS 目录后，所有文件在 Host 上属主都是 `1000:1000` 而非 `0:0`，且无权调 Host `fchownat()` 改为 `0:0`，会导致容器内 `sshd`/`sudo`/`apk`/`dpkg` 报错。

#### 设计方案：`kwfilefs` Rootless Credential Virtualization（非 root 导出默认开启）

在 `uk_file_export_t` 中新增标志 `UK_FILE_EXPORT_ROOTLESS_MAP`（当 Host `geteuid() != 0` 且挂载 `/` 时默认开启，可由 `--rootfs-idmap=off` 关闭）：

1. **读取属性（`stat` / `readdir`）**：
   - 先查询 Host 文件的 `user.unkernel.cred` xattr（16 字节二进制：`{ u32 magic, u32 uid, u32 gid, u32 mode }`，含 `S_ISUID`/`S_ISGID`/`S_ISVTX`）；
   - 若存在有效 xattr，返回其中记录的虚拟属主与权限位；
   - 若不存在 xattr，将等于 Host Runtime 自身 `euid`/`egid` 的文件映射为 Guest `0:0`（root-squash），确保解包出的 RootFS 默认归 `root:root`。
2. **修改属主与特殊权限（`chown` / `chmod`）**：
   - `chown(guest_uid, guest_gid)`：若 Host 具备 `CAP_CHOWN` 直接透传；非 root 下写入 `user.unkernel.cred` 并返回 `0`。
   - `chmod(mode)`：Host 侧对普通文件保持属主可读以免后续操作卡死，虚拟完整权限写入 `user.unkernel.cred`，Guest VFS 按虚拟元数据执行权限检查。
3. **不支持 `user.*` xattr 的宿主机文件系统回退**（如 WSL2 `/mnt/c` drvfs）：
   - `hosts/syscall/file/posix.c` 首次收到 `-EOPNOTSUPP` / `-ENOTSUP` 时自动降级为每 Export 内存哈希表（以 `(dev, ino)` 为键），保障单次 VM 生命周期内 `chown`/`apk`/`apt` 正常运行。

---

### 3.3 `kwfilefs` 挂载为根文件系统（`/`）的内核升级

核查当前 Guest 内核 `fs/kwfile.c` 与 `fs/namei.c` 可知，现有 `kwfilefs` 采用**路径边界拦截架构**，直接挂载为 `/` 会遇到四项核心限制：

1. **无法承载子挂载点**：`kwfile_root_ops.lookup` 恒返回 `-EOPNOTSUPP`，`kwfilefs` 在 VFS 中只有一个根 dentry，无法在其下挂载 `/proc`、`/sys`、`/dev`、`/run`、`/tmp` 及附加 `--syscall-mount`/`--mount`。
2. **路径解析跳过子挂载点**：`kwfile_boundary()` 在步入 `kwfilefs` 根节点时即一次性截走剩余路径发往 Host，不会触发 VFS 子挂载穿越。
3. **部分根文件系统高频操作缺失**：缺少 `linkat`（硬链接，`apk`/`dpkg`/`git`/`pip` 强依赖）、`statfs`、`utimensat`、`O_TMPFILE`。
4. **映射与特殊文件**。两种模式中的 Native 任务均可在允许执行的挂载上直接对宿主支持的 `kwfilefs` 普通文件做非执行 `MAP_SHARED` 映射。共享写入要求原文件以 `O_RDWR` 打开且导出可写。Guest 自行处理的映射仍拒绝 `VM_MAYSHARE`。Linux 内置文件后端支持路径型 `AF_UNIX` 和 FIFO，可与宿主进程或挂载同一目录的其他实例通信。导出套接字只传数据，不传文件描述符、PID 或凭证。抽象地址和 `socketpair` 保留在 Guest 中。仍不支持在此文件系统上使用 `overlayfs`。

#### 核心设计：Mount-Aware `kwfilefs` + Stub Mountpoint Dentries

1. **无块设备根挂载（`root=kwfile:1 rootfstype=kwfilefs`）**：
   - 将 `kwfile_init()` 从 `late_initcall` 提前至 `fs_initcall`（早于 `prepare_namespace()` 注册文件系统与 `kwfile_ring`）。
   - 复用 Linux 7.3 `init/do_mounts.c` 的 `mount_nodev_root()`，直接将 `kwfile:1` 挂载为 `/`，无需 `base.cpio` 与 `pivot_root`。
2. **子挂载点目录骨架（Stub Mountpoint Dentries）与前缀路由表**：
   - 在 `kwfilefs` 的 `sb->s_fs_info` 维护受管子挂载表（如 `/dev`、`/proc`、`/sys`、`/run`、`/tmp`、`/work`、`/etc/resolv.conf` 等，RCU 保护读路径）。
   - 针对 `do_mount()`（包含用户态 Native `kwbox init` 调用的 `mount(2)`！）在 `kwfilefs` 上挂载目录或单文件 bind-mount 的路径：
     - 自动在 `sb->s_root` 下物化对应的中间 VFS 目录/文件 stub dentry 链并登记至子挂载前缀表（即使只读 RootFS 缺少目标目录，也在 Guest 内存树中物化虚拟只读 stub dentry，使 `mount()` 成功挂载！）。
   - **正向穿越拦截（`kwfile_boundary()` / `kwfile_resolve()`）**：
     - 规范化相对路径若命中子挂载前缀（如 `proc/...`、`dev/...`、`run/...`、`etc/resolv.conf`），停止转发 Host，将 `nd->path` 切换至该挂载点 stub dentry 并调用 `follow_managed()` 进入子 `vfsmount`，剩余路径交还标准 VFS `link_path_walk()`；
     - 遇到绝对符号链接（如 `/var/run -> /run`）通过 `nd_jump_root()` 回到根重新匹配子挂载表。
   - **反向穿越（`..`）与 `readdir`**：
     - 从子挂载点 `..` 返回时由 `follow_up()` 回到 `sb->s_root`；
     - `kwfile_iterate()` 在挂载点父目录列举时补充去重输出仅存于虚拟 stub 表的挂载点名称。
3. **补齐 RootFS 必需操作**：
   - 新增 `UK_HOST_FILE_OP_LINK`（同 export 内 `linkat`）、`UK_HOST_FILE_OP_STATFS`、`UK_HOST_FILE_OP_UTIMENS`；
   - 放开 `kwfile_open()` 中安全可控的 `O_NOATIME`、`O_TMPFILE` 及基础 `openat2` 标志。

> **远期可选演进**：若未来需要 Guest 侧 `overlayfs`（`lower=kwfilefs:rx, upper=tmpfs/ext4`）或 Guest 内部的 `MAP_SHARED`，可将 `kwfilefs` 进一步升级为完整 dentry-backed VFS 实现。

---

### 3.4 Host tmpfs 和非 kwfilefs 文件的 Native 执行

`go run`、`cc`、`pip` 等工具常在 `/tmp` 生成 ELF 并立即 `execve`，或通过 `memfd_create()` + `fexecve()` 执行。为确保**任何情况下绝不回退 `kwemu`**：

1. **`--tmpfs-backend=auto`** 在 Native-Only 下选择 Host，在 Hybrid 下选择 Guest。两种模式都可以显式选择 `host` 或 `guest`。选择 Host 时，Go Host 通过 `UKN_TMPFS` 获取每实例私有的 Host tmpfs 目录 FD。挂载设置 `nodev,nosuid`，容量上限与实例配置的 RAM 大小相同。默认的 `/tmp`、`/dev/shm`（1777）、`/run`（0755）和显式 tmpfs 各用独立子目录，共用这一配额。目录通过 kwfilefs 导出，使用 Guest UID、GID 与权限。Native-Only 直接执行 Host FD。用户显式挂载优先。宿主进程异常退出时，最后一个引用释放后挂载自动销毁。嵌套实例没有挂载接口时，在父实例可执行的 tmpfs 中建立私有目录，共用父实例配额。
2. 两个 CLI 都支持 `--mount type=tmpfs,target=/work,backend=host`。未指定 `backend` 时继承全局设置。SDK 使用 `Config.TmpfsBackend` 和 `MountConfig{Tmpfs: true, TmpfsBackend: "guest"}`。要使用已有目录，可指定 `--syscall-mount /path/to/dir:/tmp:x`。`unkernel` 的兼容参数 `--tmpfs-exec=host|shmem` 分别对应 `host` 和 `guest`。
3. `unkernel` 用 `--tmpfs-exec=auto|native|emu|noexec` 单独选择执行方式。两个 CLI 都支持按挂载设置，例如 `--mount type=tmpfs,target=/work,backend=guest,exec=native`，SDK 通过 `TmpfsExec` 设置。`undocker` 只支持逐挂载的 `exec=auto|native|noexec`。`noexec` 同时禁止直接执行脚本，Native-Only 拒绝 `emu`。Host tmpfs 使用已校验的文件描述符，Guest tmpfs 需要原生执行时使用暂存。自动策略在 x86-64 上按 ELF 架构选择加载器，在 ARM64 上保留调用进程的执行模式。显式选择的加载器失败后直接返回错误。Hybrid 的普通宿主目录仍由 `:x` 决定是否启用原生加载器。跨模式切换仍要求单线程组长独占文件描述符表。
4. **通用内核兜底（Native Shmem Staging，`UKN_STAGE_MEMFD`）**：当 Native-Only 模式下 `search_binary_handler()` 遇到非 `kwfilefs` 文件系统（Guest `tmpfs`、`memfd`、`ext4`、`9p`）上的合法本机架构 ELF64 时，Guest 内核将镜像字节（默认上限 64 MiB）经 `UKN_STAGE_MEMFD` 传给 `unkernel.ko`，由后者复用 `shmem_file_setup("uk-memexec", ...)` + `dentry_open(O_RDONLY)` + `ukn_check_image()` 构造只读匿名 Host 文件后原生执行。

---

## 4. 跨发行版动态链接器（`PT_INTERP`）与共享库隔离

### 4.1 现有机制的跨发行版瓶颈

1. Host `load_elf_binary()` 在 `execveat` 时，在 **Host 宿主机 `/`** 解析 `PT_INTERP`（Ubuntu 宿主机无 `/lib/ld-musl-*.so.1` 直接 `-ENOENT`；跨 glibc 版本加载错位直接崩溃）。
2. `arch/wasm/kernel/native_user.c` 中 `ukn_runtime_path()` 与 `native/module/runtime_files.h` 的 `open_library()` 强制把 `/lib/*`、`/usr/lib/*`、`/etc/ld.so.cache` 重定向到 **Host `/lib`**。
3. `include/uk_native_kernel.h` 中的 `ukn_interpreter()` 硬编码只允许 3 条写死路径。

### 4.2 解决 `PT_INTERP`：受控 Host `fs->root` + 无 `/proc` `replace_image()`

1. **会话级 RootFS 注册（`UKN_SET_ROOTFS`）**：
   - Runtime 打开 export #1（RootFS 目录）的 `O_PATH | O_DIRECTORY` FD，通过 `UKN_SET_ROOTFS` 提交给 `unkernel.ko`；模块复用 `resolve_exec_file()` 链条（自动兼容嵌套 Unkernel `U1 -> U0` 向上解析）校验目录并以 `path_get(&f->f_path)` 保存在 `session->rootfs_path`。
2. **Native 进程受控 `set_fs_root(&rootfs_path)`**：
   - `U0` Spawner 派生 Native 子进程（及场景 C `uk-pid1` 接管）在 `execveat(exe_fd, "", argv, envp, AT_EMPTY_PATH)` 前，确认该子进程拥有独立 `current->fs`（`unshare_fs_struct()`，不影响 `U0` Spawner），在内核态执行 `set_fs_root(current->fs, &session->rootfs_path)` 与 `set_fs_pwd(current->fs, &session->rootfs_path)`。
   - Host `load_elf_binary()` 解析 `PT_INTERP` 及 merged-usr 绝对符号链接（如 `/lib64 -> /usr/lib64`）时自动限定在 `session->rootfs_path` 内部，绝不逃逸至宿主机，且 `/proc/self/auxv`（`AT_PHDR`/`AT_ENTRY`/`AT_BASE`）100% 原生精准。
   - **安全红利**：进程及其全部 `fork`/`clone` 后代永久保持 `fs->root = session->rootfs_path`，叠加 ftrace 拦截、降权 `nobody` 与 `no_new_privs` 形成纵深防御。
3. **`replace_image()` 消除 Host `/proc/thread-self/fd/%d` 依赖**：
   - Hybrid 和 Native-Only 都先固定已校验的可执行文件，再调用 `execveat(fd, "", argv, envp, AT_EMPTY_PATH)`。Host 无需挂载 `/proc` 来重新打开该文件。
4. **根据隔离根目录校验 `PT_INTERP`**

   Host 成功注册会话根目录后才设置 `UK_BOOT_FLAG_NATIVE_ROOTFS`。Guest 和 Host 共用 `ukn_validate_elf_ex()`。有隔离根目录时，解释器路径必须是合法的绝对路径，Host 的 ELF 加载器在该根目录下解析它。没有隔离根目录时，只允许本机架构白名单中的解释器。

### 4.3 解决共享库（`.so`）：禁用宿主机 `/lib` 透传 + `kwfilefs` 只读 `mmap` 零缺页直通

1. **按根目录选择运行库**

   有隔离根目录时，Guest 从自己的 VFS 打开共享库和 `/etc/ld.so.cache`，Host 模块拒绝打开宿主运行库。没有隔离根目录时保留宿主运行库白名单。两种情况都允许读取本进程的 `/proc/self/smaps`。

2. **`kwfilefs` 只读 `MAP_PRIVATE` 零缺页直通（Direct Host Backing）**：
   - 当 `native_mmap()` 收到针对 `kwfilefs` 常规文件的 `MAP_PRIVATE` 请求（满足 `noexec` 策略）时，Guest 返回 `UKN_MMAP_HOST_BACKED` 与对应 `kwfile` token；
   - Host 通过与 `vm_native_exec_fd()` / `resolve_exec_file()` 同源的只读验证路径取得真实 Host 只读 `struct file *`，直接传入 Host `vm_mmap(..., MAP_PRIVATE)`：
     - 100% 来自 RootFS，零宿主机污染；
     - 宿主机 Page Cache 零拷贝共享代码页，零 4 KiB 缺页 RPC；
     - 非 `kwfilefs` 文件（`tmpfs`/`ext4`/`9p`）自动回退现有 `mapping_fault()`。

---

## 5. 内嵌静态 Native `kwbox` 终极方案（完整替代原 `kwbox` 与 `/init`）

### 5.1 为什么选择“内嵌静态 Native `kwbox`”作为终极方案

实测仓库中由 `guest/base/build.sh` 编译出的 `kwbox`（`zig cc -target <arch>-linux-musl -static -O2 -s`）：
- **完整 9 工具体积**：仅 **175,200 字节（171 KiB）**；
- **Native-Only 裁剪版**（剔除浏览器专用 `kwwasi` 1606 行与 `vtest-bridge`）：约 **100–130 KiB**（压缩后 ~50–60 KiB）；
- **零外部依赖**：纯静态 musl ELF64，无 `PT_INTERP`、无 `.so` 依赖，在任何发行版 RootFS（Alpine、Debian、Ubuntu、CentOS、甚至仅放了一个 Go 静态程序的 `FROM scratch` 空目录）上都能直接原生运行。

相比在 Guest Linux 内核中重写 2000+ 行 `kwctld`（PTY/帧协议/回放、`/etc/passwd` 解析、9P/ext4 挂载、DHCP、热插拔），内嵌静态 Native `kwbox` 具备决定性的架构优势：
1. **内核极简稳健**：Guest Linux 内核保持纯粹的 OS 职责，不引入复杂的用户态协议解析器与 `/etc/passwd` 文本解析；
2. **与现有代码高度复用**：直接复用现有经过大量双平台验收的 `guest/src/{kwtty,kw9p,kwnetns,kwhotplug,kwbox}.c` 与 Go/JS SDK `kwtty` v1 协议；
3. **对用户 RootFS 100% 零侵入**：复用与 ABI v13 `uk-pid1` 完全同构的“内嵌进 `libunkernel.so` + 内核只读 `shmem` 零落盘释放”机制，绝不往用户 RootFS 写入任何文件，天然支持 `:rx` 只读与多实例共享；
4. **全程零 `kwemu`**：`kwbox init` 与其 `fork` 出来的 `kwbox tty serve` 全部在 Host CPU 上原生执行，耗时毫秒级，并在 `execve` 后精准将 PID 1 移交给用户指定程序。

### 5.2 构建、内嵌与只读 `shmem` 释放机制

1. **构建与内嵌（`native/CMakeLists.txt`，仅 Linux 构建）**：
   - 使用 `zig cc -target <x86_64|aarch64>-linux-musl -static -O2 -s` 编译 Native-Only 版 `kwbox`（包含 `init`、`tty`、`9p`、`syscall-mount`、`syscall-netns`、`growfs`、`hotplug`、`shutdown`），通过现有 `native/tools/bin2header.cmake` 生成 `uk_kwbox_bin.h` 直接编入 `libunkernel.so`（与 `uk_pid1_bin.h` 并列，Windows/macOS/iOS 零影响，Go CLI / Go SDK / C 测试自动共用）。
2. **只读 `shmem` 零落盘释放（`UKN_SET_KWBOX_IMAGE`）**：
   - 根会话 `U0` 初始化时，紧随 `UKN_SET_PID1_IMAGE` 调用一次 `ioctl(s0, UKN_SET_KWBOX_IMAGE, { addr = uk_kwbox_elf, len })`；
   - `unkernel.ko` 复用 `shmem_file_setup("uk-kwbox", len, 0)` + `kernel_write()` + `dentry_open(O_RDONLY)` + `ukn_check_image(ro, false)`（强制校验为无 `PT_INTERP` 的静态 ELF64）保存至共享的 `root->kwbox_image`；
   - **零磁盘临时文件**（免疫 `/tmp` `noexec`、只读 RootFS 与崩溃残留），任意深度嵌套层 `S1..Sk` 自动复用同一只读内存镜像。
   - （可选备选：调试场景亦可通过 `--bootstrap /path/in/guest/kwbox` 覆盖为 RootFS 内指定路径。）
3. **Guest 启动配置传递（只读 `uk_boot_spec`）**：
   - `libunkernel.so` 将 `struct uk_boot_spec`（挂载列表、静态/DHCP 网络参数、hostname、hostnet、最终 PID 1 `argv`/`envp`/`cwd`/`user`/stdio 模式）写入 Guest Arena；
   - Guest 内核在 `kernel_init()` 拉起内嵌 `kwbox` 时，向 `exec` 传入 `UKN_EXEC_BUILTIN_KWBOX` 标志（指示 Host `U0` Spawner 使用 `root->kwbox_image` 作为 `exe_fd`），同时将一个只读 `O_CLOEXEC` 启动配置句柄（FD 3，或挂好 `/proc` 后可读的 `/proc/kw-boot`）提供给 `kwbox init`；
   - `kwbox init` 读取完毕即关闭该句柄（且因 `O_CLOEXEC`，在最终 `execve()` 到目标 PID 1 时自动消失，目标程序不可见）。

### 5.3 `kwbox init` 完整启动与原地 `execve()` 流程

```text
Guest kernel_init()
  ├─ prepare_namespace(): 挂载 kwfile:1 -> / ，挂载 devtmpfs -> /dev
  └─ 启动内嵌 kwbox (root->kwbox_image) 为 Native PID 1（ABI v13 场景 B，零 kwemu）
        │
        ▼
Native kwbox init (运行于 Host CPU，Host Level-1 PID 1 == Guest PID 1)
  ├─ 1. 读取 uk_boot_spec（经 O_CLOEXEC FD 3 或 /proc/kw-boot）
  ├─ 2. 基础伪文件系统挂载：
  │      /proc (proc), /sys (sysfs), /sys/fs/cgroup (cgroup2),
  │      /dev/pts (devpts), /dev/shm、/run、/tmp（默认 Host tmpfs）,
  │      建 /dev/{fd,stdin,stdout,stderr} 符号链接与 /run/lock
  ├─ 3. 主机名与 sysctl：
  │      sethostname() + 写 /proc/sys/net/ipv4/ping_group_range
  ├─ 4. 附加挂载（PID 1 启动前即就绪，取代 Go SDK 启动后 setupSyscalls()）：
  │      • 全部附加 --syscall-mount (kwfilefs:2..N)
  │      • 全部 --mount (AF_VSOCK:564 -> mount 9p)
  │      • 可选 --data ext4 挂载到 /data 并执行内建 growfs (EXT4_IOC_RESIZE_FS)
  ├─ 5. 网络初始化（替代 /usr/lib/kw/net + udhcpc）：
  │      • lo IFF_UP
  │      • 若有 eth0：Go NAT 模式按 uk_boot_spec 静态配置 IP/掩码/网关（0 ms，零 DHCP 往返）；
  │        WebTransport/L2 模式执行内建极简 C DHCPv4 客户端
  │      • DNS 写入 /run/kw-resolv.conf 并单文件 bind-mount 至 /etc/resolv.conf（保护只读 RootFS）
  │      • 主网络由内核按 host_net=init 显式启用，命名网络由 kwnetns 创建
  ├─ 6. 按需 fork() 后台 Native 守护进程（同镜像内存 fork，无需磁盘文件！）：
  │      • Native kwbox tty serve (AF_VSOCK:1022)：提供 vm.Exec / OpenPTY / ConnectGuest / DETACH，
  │        并内建处理动态 mount / umount2 / shutdown(SIGTERM PID 1 -> reboot)，
  │        使 Go SDK 不再依赖用户 RootFS 中存在 sh / umount / poweroff！
  │      • 若存在 USB 热插拔设备，按需 fork Native kwbox hotplug
  ├─ 7. 若为 Direct 模式：
  │      • 绑定 PID 1 的 stdio（console / PTY / pipes）
  │      • 按 uid:gid 或 /etc/passwd 切换 setgroups/setgid/setuid，再 chdir(workdir)
  │      • 按 PATH 解析目标可执行文件路径，清理临时 FD
  │      • execve(target_path, target_argv, target_envp) 原地替换为真正的 PID 1！
  └─ 8. 若为 Idle 模式（SDK 多会话托管，无前台命令）：
         • 留在 PID 1 循环 waitpid(-1) 收割孤儿，等待 SIGTERM / shutdown 优雅停机
```

### 5.4 原 `kwbox` 子命令处置总表

| # | 原 `kwbox` 功能 | Native-Only 处置方式 | 说明 |
| --- | --- | --- | --- |
| 1 | `kwbox init`（新增） | **内嵌静态 Native，核心入口** | 取代原 `/init`、`/usr/lib/kw/{rc,net,shutdown}` 与 Go SDK `setupSyscalls()`，完成后原地 `execve` 到目标 PID 1 |
| 2 | `kwbox tty` (`serve`) | **内嵌静态 Native，由 `kwbox init` 内存 `fork` 拉起** | 100% 兼容 Go/JS SDK `kwtty` v1 协议；新增内建控制动作处理运行期 `mount`/`umount2`/`shutdown`，不再依赖镜像内存在 `sh`/`umount`/`poweroff`；其派生的 `Exec`/PTY 进程自动进入同一 Level-1 PIDNS（`docker exec` 语义） |
| 3 | `kwbox syscall-mount` / `9p` / `syscall-netns` / `growfs` | **编译在同一个内嵌 Native `kwbox` 中** | 启动期通过共享的 `kw_configure()` 安装挂载和命名网络，运行期由 `kwbox tty serve` 直接函数调用 |
| 4 | `kwbox hotplug` | **编译在同一个内嵌 Native `kwbox` 中（按需拉起）** | 仅在附带热插拔设备时启用；常规容器不常驻 |
| 5 | `kwbox cmd` | **按需可选** | 常规容器默认不启用 |
| 6 | `kwbox vsock` / `shm` | **不内嵌（测试程序直调 syscall）** | 独立测试小工具，不占用常驻体积 |
| 7 | `kwbox wasi` / `vtest` | **Native-Only 裁剪** | 面向浏览器 Wasm/WebGL2，剔除后总体积降至 ~100–130 KiB |

### 5.5 Native `kwbox` 所需的系统调用转发清单核查

`kwbox` 此前在 `kwemu` 中运行，切换为 **Native 运行** 后，以下系统调用须确保通过 `native/module` + Guest `arch/wasm/kernel/native_user.c` 完整转发给 Guest 内核执行（Host 侧进程仍保持 `nobody` 无特权，所有特权操作均作用于 Guest 内核态）：

| 类别 | 关键系统调用 / ioctl | 用途 |
| --- | --- | --- |
| 文件系统挂载 | `mount`、`umount2` | 挂载 `/proc`、`/sys`、`/dev/pts`、`/dev/shm`、`/run`、`/tmp`、`kwfilefs`、`9p`、`ext4`、`/etc/resolv.conf` bind-mount |
| 主机与停机 | `sethostname`、`reboot` | 设置 Guest 主机名与优雅关机 |
| 凭证与工作目录 | `setuid`、`setgid`、`setgroups`、`chdir`、`setsid` | `--user` 降权切换与会话创建 |
| VSOCK 与网络配置 | `AF_VSOCK`（`socket`/`bind`/`listen`/`accept`/`connect`/`send`/`recv`/`shutdown`）、`unshare(CLONE_NEWNET)`、`NETLINK_ROUTE`、`SIOCSIFFLAGS`/`SIOCSIFADDR`/`SIOCSIFNETMASK`/`SIOCADDRT` | `kwtty serve`、`kw9p`、配置 `lo`/`eth0` 与 `kwnetns` |
| 终端与磁盘 | `TIOCSPTLCK`、`TIOCGPTN`、`TIOCSWINSZ`、`TIOCSCTTY`、`BLKGETSIZE64`、`EXT4_IOC_RESIZE_FS` | PTY 会话与 `/data` 在线扩容 |

> **关键不变量**：`mount`/`reboot`/`setuid`/`unshare(CLONE_NEWNET)` 仅修改 Guest 内核状态，**绝不在 Host 侧执行**，与 Host `nobody` + `no_new_privs` 安全边界完全一致。

---

## 6. PID 1 启动参数、零 `kwemu` 门禁与退出码语义

### 6.1 Go CLI 与 SDK 接口（基于 `--syscall-mount`）

```sh
# 1. 最简用法：通过 --syscall-mount 指定 /，并指定 PID 1
unkernel --native-only --syscall-mount ./rootfs:/:x -- /bin/sh

# 2. 非交互单命令（独立 stdout/stderr，返回精确退出码）
unkernel --native-only --syscall-mount ./rootfs:/:x --stdio pipes -- /bin/sh -c 'uname -a && ps'

# 3. 完整参数（只读 RootFS + 附加挂载 + 工作目录 + 环境 + 用户 + 端口转发）
unkernel --native-only \
  --syscall-mount ./rootfs:/:rx \
  --syscall-mount ./html:/usr/share/nginx/html:ro \
  --workdir /etc/nginx \
  --env NGINX_ENTRYPOINT_QUIET_LOGS=1 \
  --user 0:0 \
  --hostname web01 \
  --port 8080:80 \
  -- /usr/sbin/nginx -g 'daemon off;'

# 4. Idle PID 1 托管模式（用于 SDK 多次 vm.Exec / OpenPTY）
unkernel --native-only --syscall-mount ./rootfs:/:rx --pid1-mode idle --exec 'id && uname -a'
```

关键新增 / 扩展参数：

| 参数 | 类型 / 默认值 | 说明 |
| --- | --- | --- |
| `--native-only` | `bool`（检测到 `--syscall-mount ...:/...` 自动启用） | 启用纯 Native 模式，禁用 `base.cpio` 与 `kwemu` |
| `--syscall-mount HOST_DIR:/[:MODE]` | 默认 `rw` | `ro` 或 `rw` 选择 Hybrid，`rx` 或 `x` 选择 Native-Only |
| `--init` / 位置参数 `-- CMD [ARGS...]` | `string` + `[]string` | 指定最终 PID 1 程序及参数（支持按 `PATH` 解析） |
| `--pid1-mode` | `direct\|idle\|system` | `direct` 原地执行目标程序，`idle` 等待控制命令并收割孤儿，`system` 交给发行版 init 或基础系统 init |
| `--workdir` / `-w` | `string`（默认 `/`） | PID 1 工作目录 |
| `--env` / `-e` | 可重复 `KEY=VALUE` | 注入 PID 1 环境变量 |
| `--user` / `-u` | `NAME\|UID[:GID]`（默认 `0:0`） | PID 1 运行身份 |
| `--hostname` | `string`（默认读 `/etc/hostname`，否则 `unkernel`） | Guest 主机名 |
| `--stdio` | `pty\|pipes\|console` | PID 1 标准输入输出模式 |
| `--rootfs-idmap` | `auto\|on\|off`（默认 `auto`） | 非 root 宿主机 `kwfilefs` 属主虚拟化开关 |
| `--tmpfs-exec` | `auto\|native\|emu\|noexec` | 临时挂载的 ELF 执行策略，可通过 `--mount` 的 `exec=` 覆盖 |
| `--tmpfs-backend` | `auto\|host\|guest`（默认 `auto`） | Host 私有 tmpfs 或 Guest tmpfs，支持逐挂载覆盖 |
| `--host-net` | `init\|netns:NAME`（兼容 `--syscall-netns`） | `init` 直接标记 `init_net` 走宿主 socket；`netns:NAME` 发布至 `/run/netns/NAME` |
| `--no-tty-daemon` | `bool`（默认 `false`） | 纯单次批处理模式不后台 `fork` `kwbox tty serve`，极致精简进程数 |

启动方式和 PID 1 的职责可以分别选择。两种模式都可以用 `--init` 或 `-- CMD [ARGS...]` 启动直接作为 PID 1 运行的程序。使用 initramfs 时，普通位置参数启动单次 PTY 会话。未指定程序时，SDK 对 initramfs 默认选择 `system`，对导出根目录默认选择 `idle`。导出根目录交互启动时 CLI 默认直接运行 `/bin/sh`。显式选择 `system` 时，导出根目录需要提供可执行的 `/sbin/init`，网络和系统服务由它管理。

### 6.2 内核选择与运行期检查

`kernel/build.sh native` 和 `kernel/build.sh native-smp` 生成 `vmlinux.elf` 和 `vmlinux-smp.elf`。x86-64 默认不构建或链接 `libkwemu.a`，仅能启动 Native-Only。需要运行模拟程序或 Hybrid 测试时，两条构建命令都加 `KW_NATIVE_HYBRID=1`。生成的 `vmlinux-hybrid.elf` 和 `vmlinux-hybrid-smp.elf` 与专用内核并存。AArch64 默认包含模拟器，同一内核支持两种模式。SDK 按执行模式和 CPU 数量自动选核，也可用 `--kernel` 指定兼容的镜像。

- `UK_BOOT_FLAG_NATIVE_ONLY` 让内核直接启动内嵌的同架构 `kwbox`。SDK 跳过 initramfs。
- `fs/exec.c` 对具有 `kwfile` 令牌的 ELF 调用 `uk_native_exec()`，未授权 `:x` 的 `kwfilefs` 导出拒绝原生执行。Guest 文件系统上的 ELF 经 `uk_native_exec_memfd()` 暂存，仍检查执行权限和 `noexec`。异构 ELF 返回 `-ENOEXEC`，禁止回退到模拟器。
- `user_mode_loop()` 在此模式下拒绝未设置 `TIF_KW_NATIVE` 的用户任务。

### 6.3 PID 1 退出语义与 `UK_YIELD_HALT` 扩展

两种模式均支持 `--init-exit=panic|poweroff`。Hybrid 的 `system` 默认保留 Linux 的 panic 行为，其他组合默认关机，undocker 显式请求关机。内核从 Host 启动记录读取策略。关机时按以下步骤处理。

1. `kernel/exit.c` 在全局 PID 1 的最后一个线程退出时直接使用 `synchronize_group_exit()` 已确定的 `tsk->signal->group_exit_code`。成功状态 0 也必须保留，最后一个工作线程的退出码不能覆盖它。
2. `uk_native_init_exit()` 调用 `ksys_sync()`，SMP 下排空尚未发出的 vsock 数据，再通过 `wasm_halt_status(0, status)` 将等待状态传给 Runtime。
3. Host CLI 按 POSIX 约定以 `(status >> 8) & 0xff` 或 `128 + (status & 0x7f)` 退出，**零 kernel panic**。

### 6.4 PID 1 的三种 Stdio 模式

- `console` 默认使用 Guest 的控制台。
- `pty` 使用独立的伪终端，合并输出，支持交互和窗口尺寸变化。
- `pipes` 为 stdin、stdout、stderr 建立三条独立的管道，按字节传输。

后两种模式使用相同的 kwtty 帧和输出排空逻辑。初始进程主动连接 Host 的 vsock 1023 端口，不需要 Guest 的 tty 守护进程。后续 `exec` 由 Host 连接 Guest 的 1022 端口。初始进程退出时内核有界等待转发进程排空尾部输出，退出状态以 PID 1 为准。

---

## 7. 协议改动清单与嵌套兼容性

### 7.1 协议与 ABI 变更

| 头文件 | 变更摘要 |
| --- | --- |
| `include/unkernel.h` | 公共 ABI 4 的 `uk_config_t` 单独提供 `boot_spec` 和 `boot_spec_len`，可与 Hybrid initrd 共存 |
| `include/uk_runtime_abi.h` | 运行时 ABI 6 通过 `boot_spec_gpa` 和 `boot_spec_size` 传递以 NUL 分隔的启动记录。`UK_BOOT_FLAG_NATIVE_ONLY` 选择执行模式，`UK_BOOT_FLAG_NATIVE_ROOTFS` 表示会话根目录已注册 |
| `include/uk_native.h` | 升级至 `UKN_VERSION 17U`；新增 `UKN_SET_ROOTFS`（`0xa2`）、`UKN_STAGE_MMAP`（`0xa3`）、`UKN_SET_KWBOX_IMAGE`（`0xa4`）、`UKN_STAGE_MEMFD`（`0xa5`）；`UKN_TOKEN_KWBOX` / `UKN_LAUNCH_KWBOX`；`native_mmap` 支持 `UKN_MMAP_F_HOST_BACKED` 零缺页直通 |
| `include/uk_syscall.h` / `uk_syscall_types.h` | 新增 `UK_FILE_EXPORT_ROOTFS`、`UK_FILE_EXPORT_ROOTLESS_MAP` 及 `UK_HOST_FILE_OP_LINK` / `STATFS` / `UTIMENS` |

### 7.2 嵌套 Unkernel（`U0 -> U1 -> U2`）兼容性

- 外层与内层可自由组合为 Native-Only 或 Hybrid 模式；
- 内层 `U1` 通过 `--syscall-mount ./inner-rootfs:/:x` 注册 `UKN_SET_ROOTFS` 时，`unkernel.ko` 复用 `resolve_exec_file()` 沿会话链向上解析出宿主机真实 `struct path` 存入 `s1->rootfs_path`，使 `U0` 宿主、`U1` 容器、`U2` 嵌套容器三层动态链接器与 RootFS 完全隔离；
- 内层 `S1..Sk` 自动复用 `root->kwbox_image` 只读内存镜像，无需重复上传；
- 所有层级的 PID 1（及其后台 `kwbox tty serve` 和业务进程）仍严格运行在 `L_base + 1` 的平级 Level-1 Host PIDNS 中，保持 `O(1)` 嵌套开销与无 32 层深度限制。

---

## 8. x86-64 原生系统调用表直通

| 编译目标 | 内核系统调用表和用户结构 | kwemu | 运行模式 |
| --- | --- | --- | --- |
| x86-64 默认 | x86-64 | 无 | Native-Only |
| x86-64，`KW_NATIVE_HYBRID=1` | AArch64 | 有 | Hybrid，也能以 Native-Only 启动 |
| AArch64 | AArch64 | 有 | Hybrid 和 Native-Only |

- **分派**。专用版通过 `CONFIG_KW_X64_ABI` 从 Linux 的 `arch/x86/entry/syscalls/syscall_64.tbl` 生成 `common` 和 `64` 调用号。已校验的标量请求按原编号进入唯一的 `sys_call_table`，未开放的入口返回 `ENOSYS`。Hybrid 中 x86-64 Native 将允许的标量调用号映射到 AArch64，和 EMU 共用 AArch64 调用表。指针仍通过共享槽和专用函数处理。
- **数据布局**。专用版直接使用 x86-64 的文件标志、144 字节 `stat` 和 12 字节 `epoll_event`。Hybrid 的内核使用 AArch64 布局，分别为 128 和 16 字节。x86-64 Native 在边界适配这两种结构和 `O_DIRECTORY`、`O_NOFOLLOW`、`O_DIRECT`、`O_LARGEFILE`。两类任务共享底层文件、套接字和锁。
- **加载**。加载器校验 ELF 架构、`UK_IMG_FLAG_USER_ABI_X64` 和 `UK_IMG_FLAG_NO_EMU`。模块、Guest 与运行库按 `UKN_VERSION 17` 握手。
- **验收**。`bash native/tests/native-proxy/native-only-p3.sh` 在 UP 和双核 SMP 下使用静态程序直接发出系统调用，检查传统入口、结构布局、标志和事件缓冲区。再运行混合模式及嵌套套件。

### 8.1 用 `undocker` 启动 OCI 镜像

在 Linux 上安装匹配的 `unkernel.ko`，准备同架构的内核和 `libunkernel.so`。`pnpm build:native:go` 会同时构建 `undocker`，也可单独用 Go 构建。运行和拉取均不需要 Docker。以下示例在仓库根目录执行。

```sh
(cd hosts/go && go build -o ../../native/build/undocker ./cmd/undocker)
u=native/build/undocker
"$u" pull alpine:latest
"$u" run -it alpine sh
"$u" run -dit --name shell alpine sh
"$u" ps
"$u" stop -s SIGKILL shell
"$u" run --pull never --network none --read-only -u nobody:nobody alpine id
"$u" run -e MSG=hello -w /app alpine sh -c 'echo "$MSG in $PWD"'
mkdir -p ./data
pid=$("$u" run -d --name demo --network host --stdout ./out.log --stderr ./err.log \
      --mount "type=bind,source=$PWD/data,target=/data" --env MSG=hello \
      --entrypoint /bin/sh alpine -c 'echo ready; echo log >&2; exec sleep 60')
"$u" exec "$pid" sh -c 'echo "$MSG" >/data/message'
"$u" exec -it -u nobody:nobody -w /tmp demo sh
"$u" logs --tail 100 demo
"$u" stop -s TERM -t 10 demo
```

- **镜像和缓存**。短名称默认为 Docker Hub 的官方镜像，未指定标签时使用 `latest`。可指定注册表、标签或摘要。按 Linux 宿主 CPU 选择平台，校验清单、配置、压缩层摘要和解压后的 DiffID。支持 tar、gzip、zstd 及白化文件。默认按需拉取，`--pull always` 刷新，`--pull never` 仅使用本地缓存。仅在受信任的本地 HTTP 注册表使用 `--plain-http`。
- **文件系统**。`$XDG_CACHE_HOME/unkernel/oci` 默认为 `~/.cache/unkernel/oci`，目录权限为 0700。需使用支持 `user.*` 扩展属性的本地文件系统和 GNU `cp`。每次启动独立复制一份根目录，支持写时复制，退出后删除。普通文件和目录的 UID、GID 及权限保存在 `user.unkernel.cred`，宿主文件归运行者。设备由 Guest 的 devtmpfs 提供。默认 Host tmpfs 支持共享映射和直接执行。
- **挂载**。`--mount type=bind,src=HOST_DIR,dst=/path[,readonly]` 和 `-v HOST_DIR:/path[:ro]` 挂载已有目录。可使用 `source`、`target`、`destination` 和 `ro`。宿主权限限制实际访问，Guest 身份和权限变更通过扩展属性保存。`--mount type=volume,source=NAME,target=/path` 在 `oci/volumes/NAME` 保留数据，首次使用时从镜像目录复制初始内容。`--mount type=tmpfs,target=/path` 或 `--tmpfs /path` 挂载空的内存目录。可以多次指定，目标必须是互不嵌套的绝对路径，不能覆盖根目录。
- **命令和身份**。默认组合镜像的 Entrypoint 和 Cmd。镜像名后的参数替换 Cmd，`--entrypoint` 覆盖入口并清空默认 Cmd。`-e`、`-w`、`-u USER[:GROUP]` 分别覆盖环境、工作目录及身份。指定组时清空附加组。`--env KEY=VALUE` 显式设置变量，`--env KEY` 从宿主导入，宿主未设置时移除镜像中的同名变量。`--env-file FILE` 逐行读取相同格式，跳过空行和注释。后面的值覆盖前面的值。所有启动均使用 Native-Only，不加载发行版磁盘和 `base.cpio`。
- **网络**。`--net` 和 `--network` 只接受 `nat`、`none` 和 `host`。默认的 `nat` 使用 Go NAT，支持 `-p [HOST:]PORT:GUESTPORT` 转发 TCP。`none` 关闭外网。`host` 为初始网络命名空间启用宿主 TCP/UDP 直通，使用宿主 DNS。
- **终端和生命周期**。前台默认转发标准流。`-i` 保持标准输入打开，`-t` 分配伪终端并将标准错误合并到标准输出。`-it` 支持交互、调整窗口和 Ctrl-C。`-d` 在启动成功后返回宿主 PID，`-dit` 可以让交互式 shell 在后台保持运行。入口程序是 Guest PID 1。它退出时 VM 自动关机，所有子进程和会话一起结束，前台返回 PID 1 的退出码。此模式用于可信镜像，不提供独立容器运行时的安全隔离。
- **实例管理**。`undocker ps` 列出当前宿主用户在当前网络命名空间运行的实例，`-q` 只列出宿主 PID。`undocker stop [-s SIGNAL] [-t SECONDS] PID|NAME ...` 默认向 Guest PID 1 发送 SIGTERM，等待最多 10 秒，超时强制停止整个 VM。`undocker kill [-s SIGNAL] PID|NAME ...` 默认立即强制停止，指定其他信号时仅投递信号。两个命令都支持 `--signal`，接受 `TERM`、`SIGUSR1`、`9` 等名称或数字。指定 SIGKILL 或设置 `stop --timeout 0` 会直接强制停止。
- **后台日志**。默认在 `$XDG_CACHE_HOME/unkernel/undocker/logs/<名称或宿主 PID>/` 下保存 `stdout.log` 和 `stderr.log`，未设置缓存目录时使用 `~/.cache`。每次运行单独保存，名称指向最近一次后台运行，退出后仍可按 PID 查看。使用 `--stdout FILE` 和 `--stderr FILE` 可分别追加写入指定文件，指定 `/dev/null` 可丢弃对应输出。`undocker logs [-f] [--tail N] PID|NAME` 按接收顺序回放本次运行写入的内容，`--tail` 只取最后 N 行，`-f` 或 `--follow` 持续跟踪到实例退出。回放依赖原日志文件，请勿在运行中替换或截断文件。

同一宿主用户可用 `undocker exec [OPTIONS] PID|NAME COMMAND [ARG...]` 直接在运行中的 VM 内执行命令。用 `--name` 设置实例名。命令默认继承启动配置的用户、工作目录和环境，可用 `-u`、`-w`、`-e`、`--env-file` 覆盖。默认分别转发命令的标准输出和标准错误并返回退出码。`-i` 转发标准输入，`-it` 提供交互式伪终端。控制套接字随实例退出自动释放。

### 8.2 Redis 客户端与服务端

```sh
"$u" pull redis:7-alpine
"$u" run -d --network host --stdout redis.log --stderr redis.err redis:7-alpine redis-server --bind 127.0.0.1 --port 16379
"$u" run --network host redis:7-alpine redis-cli -p 16379 PING
"$u" run --network host redis:7-alpine redis-cli -p 16379 SHUTDOWN NOSAVE
```

镜像入口使用 `setpriv` 降权。用户、组和 capability 查询及变更由 Guest 内核处理。原生进程的匿名映射及 fork 写时复制由宿主维护。Hybrid 和 Native-Only 的原生任务对只读的 `/proc/self/smaps` 请求提供调用进程的真实映射统计，供 Redis 在 AArch64 上完成自检。这个描述符计入 `runtime_opens`，不授予对宿主库或其他进程的访问。

### 8.3 MySQL 客户端与服务端

下面的例子从空数据目录开始。预先设置并导出 `MYSQL_ROOT_PASSWORD`，等待服务端日志出现带端口 3306 的 `ready for connections` 后再连接。客户端与服务端运行在独立的 VM 中，TCP 只绑定宿主回环地址。

```sh
"$u" pull mysql:8.4
pid=$("$u" run -d --memory 1024 -p 127.0.0.1:13306:3306 \
  --stdout mysql.log --stderr mysql.err --env MYSQL_ROOT_PASSWORD mysql:8.4)
MYSQL_PWD="$MYSQL_ROOT_PASSWORD" "$u" run --network host -e MYSQL_PWD \
  mysql:8.4 mysql -h127.0.0.1 -P13306 -uroot -e 'SELECT VERSION()'
MYSQL_PWD="$MYSQL_ROOT_PASSWORD" "$u" run --network host -e MYSQL_PWD \
  mysql:8.4 mysqladmin -h127.0.0.1 -P13306 -uroot shutdown
```

也可以直接在实例内通过默认 Unix 套接字查询和关机。实例内的 `mysqladmin shutdown` 可能仍在等待 PID 文件消失时就随 VM 退出，导致 `exec` 收到 EOF。使用 SQL `SHUTDOWN` 可以先收到服务器的确认。

```sh
MYSQL_PWD="$MYSQL_ROOT_PASSWORD" "$u" exec -e MYSQL_PWD "$pid" mysql -uroot -e 'SELECT VERSION()'
MYSQL_PWD="$MYSQL_ROOT_PASSWORD" "$u" exec -e MYSQL_PWD "$pid" mysql -uroot -e 'SHUTDOWN'
```

官方入口以 root 初始化目录，随后通过多线程 `gosu` 切换为 `mysql` 用户并执行默认命令。Native-Only 和 Hybrid 都允许线程组中的任意线程执行 Native → Native 替换，宿主执行成功后 Guest 等待同组线程退出通知，再完成 PID 接管和 CLOEXEC 清理。跨模式切换仍要求调用者是独占 FD 表的单线程组长。此例不保留数据。需要保留时，在镜像名前加入 `--mount type=volume,source=mysql-data,target=/var/lib/mysql`。默认数据目录的 UID 和 GID 取自镜像。

`kwfilefs` 在同一挂载内按设备和 inode 识别同一普通文件，支持 POSIX 记录锁、`flock` 和 Linux 内置文件后端的预分配与打洞。超过 64 KiB 的标量读写沿用固定大小的传输槽，保持同一文件引用和文件位置，管道和套接字仍允许短读写。模块和统一内核的 `UKN_VERSION` 必须一致。

---

## 9. 分阶段实施路线与双平台验收标准

延续 [NATIVE_SYSCALL_PIDNS.md](NATIVE_SYSCALL_PIDNS.md) 的工程实践：**先在 WSL2（Linux 6.6 x86-64，IBT）与 Mac OrbStack（Linux 7.2 AArch64）双平台完成内核符号与最小原型验证，再按 P0–P6 逐阶段实施、验收并提交**。P0–P2 脚本接收预先解包的 musl 和 glibc 根目录。P4–P6 直接用 `undocker` 拉取并解包 OCI 镜像。

### 前置最小原型验证（实施前必做）

在 WSL2 Linux 6.6 x86-64 与 OrbStack Linux 7.2 AArch64 上验证：
1. `set_fs_root`（或内联 `fs->lock` + `write_seqcount`）与 `unshare_fs_struct()` 的模块可用性；
2. 无 `/proc` `replace_image()` 的按 FD 执行入口（如 `do_execveat_common`）符号定位与 IBT/CFI 安全性；
3. `fs_initcall` 阶段 `kwfilefs` 通过 `mount_nodev_root("kwfile:1", "kwfilefs")` 挂载为 `/` 的最小启动验证。

### 分阶段交付计划

| 阶段 | 范围 | 核心交付物 | 双平台验收标准（WSL2 x86-64 + OrbStack AArch64） |
| --- | --- | --- | --- |
| **P0** | `--syscall-mount` `/` 根挂载与跨发行版动态链接隔离 | 1. Go CLI/SDK 放开 `--syscall-mount HOST_DIR:/[:rx\|x]` 根挂载；<br>2. Mount-Aware `kwfilefs`（stub mountpoint dentries + 子挂载前缀路由 + `linkat`/`statfs`/`utimensat`）；<br>3. `UKN_SET_ROOTFS` + 受控 `set_fs_root` + 无 `/proc` `replace_image`；<br>4. Native-Only 关闭 Host `/lib` 透传 + `kwfilefs` 只读 `MAP_PRIVATE` 零缺页直通；<br>5. 放宽受控 `PT_INTERP` 校验 | 1. 准备 `alpine` (musl) 与 `debian` (glibc) 目录，经 `--syscall-mount <dir>:/:x` 挂载；<br>2. Ubuntu WSL2 (glibc) 宿主机直接 Native 运行 `alpine` 动态 musl `/bin/sh`、`apk --version`；OrbStack AArch64 同时跑通 `alpine` 与 `debian`；<br>3. 断言 `nr_runtime_opens == 0`（零宿主机 `/lib` 访问）；<br>4. 现有 Hybrid `verify.sh` 37 组回归 100% PASS |
| **P1** | 内嵌静态 Native `kwbox` 终极引导、零 `kwemu` 与 PID 1 退出码 | 1. 编译同架构静态 musl Native `kwbox`（~100–130 KiB，含 `kwbox init` + 完整 `tty`/`9p`/`mount`/`net`/`growfs`/`shutdown`）内嵌进 `libunkernel.so`，通过 `UKN_SET_KWBOX_IMAGE` 只读 `shmem` 零侵入释放；<br>2. 补齐第 5.5 节 Native `kwbox` 所需 Guest 系统调用转发（`mount`/`umount2`/`sethostname`/`reboot`/`AF_VSOCK`/PTY/网络配置/`setuid` 等）；<br>3. `uk_boot_spec` 传递、统一内核与运行期零 `kwemu` 门禁；<br>4. `kernel/exit.c` PID 1 优雅停机与 `UK_YIELD_HALT` 退出码透传；<br>5. Go CLI/SDK 接入 `--native-only`/`--init`/`--stdio`/`--workdir`/`--env`/`--user`，移除启动后 `setupSyscalls()` 依赖 | 1. 不带 `base.cpio`、使用统一内核对**完全未改动的只读/可写 `alpine` 与 `debian` 及 `scratch` 空目录**直接启动；<br>2. `-- /bin/sh -c 'exit 42'` 优雅退出且 CLI 返回精确退出码 `42`（零 panic）；<br>3. 容器内 `ps` 确认 PID 1 为目标程序本身，后台 Native `kwbox tty serve` 完整支撑 `vm.Exec`、`OpenPTY`（`vim`/`top` + `SIGWINCH`）、`ConnectGuest`、动态 `vm.Mount`/`Unmount`、`vm.Shutdown`；<br>4. 尝试执行异构架构 ELF 返回 `-ENOEXEC`，绝不进入 `kwemu` |
| **P2** | Rootless 虚拟属主、`UKN_STAGE_MEMFD` 兜底与嵌套容器验收 | 1. `UK_FILE_EXPORT_ROOTLESS_MAP`（`user.unkernel.cred` xattr + 内存回退）；<br>2. `/tmp` 私有 tmpfs 导出与 `UKN_STAGE_MEMFD` 非 `kwfilefs` ELF 执行兜底；<br>3. 嵌套 Native-Only（`U0 -> U1 -> U2`）与真实镜像负载压测 | 1. 普通用户 `uid=1000` 解包并运行 `alpine`（`apk update && apk add curl`）、`debian`（`dpkg`/Python）、`golang`（`go run` 在 `/tmp` 编译并执行）、`nginx`、`redis`；<br>2. 非 root 下 `U0(debian) -> U1(alpine) -> U2(alpine)` 三层 Native-Only 嵌套全部 PASS，`pidns_active == 0`、`bindings == 0`、dmesg 零告警 |
| **P3** | **x86-64 原生系统调用表直通** | 以 Linux x86-64 编号直接分派，使用同架构 stat 和 epoll 布局，检查模块与内核 ABI。 | 双平台运行原始调用号专项、P0–P2、Hybrid、嵌套及 I/O 基准。 |
| **P4** | 独立的 `undocker` CLI | 直接拉取 OCI 镜像，按架构解包、映射属主，配置原生 PID 1 与宿主网络，支持前后台和分离日志。 | `go test ./internal/oci ./cmd/undocker` 和 `native/tests/native-proxy/` 下的 `undocker.py`、`undocker-exec.py`、`undocker-control.py`，覆盖分层、用户组、网络、缓存隔离、终端、日志、信号与退出。 |
| **P5** | Redis 服务端和客户端 | 支持镜像默认入口的身份切换和 ARM64 写时复制检查。 | `undocker-redis.py` 通过两台 VM 验证 PING、SET、INCR、GET 和 SHUTDOWN。 |
| **P6** | MySQL 服务端和客户端 | 支持大文件读写、记录锁、预分配、信号等待和进程计时。 | `native-only-p6.sh` 与 `undocker-mysql.py` 验证锁冲突、跨传输槽读写、InnoDB 初始化、TCP 认证、SQL 读写和正常停机。 |

---

## 10. 风险分析与边界说明

1. **宿主机内核符号差异（Linux 6.6 vs 7.2+）**：
   - `set_fs_root`、`unshare_fs_struct` 与无 `/proc` `replace_image` 入口在不同版本及 IBT/CFI 环境下存在差异，必须在 P0 前完成双平台最小原型核验。
2. **宿主机文件系统对 `user.*` xattr 的支持差异**：
   - WSL2 原生 ext4（`/home/...`）完整支持 `user.*` xattr，而 `/mnt/c`（drvfs）不支持；第 3.2 节内存回退表保证功能可用，测试与使用建议优先将 RootFS 放在 Linux 原生文件系统上。
3. **只读 RootFS 与 `/etc/resolv.conf`**：
   - `kwbox init` 通过 `/run/kw-resolv.conf` 单文件 bind-mount 覆盖 `/etc/resolv.conf`，绝不污染只读源目录。
4. **`systemd` 非目标声明**：
   - Native-Only 模式面向标准进程、shell 与轻量 init，不以运行完整 `systemd` 作为 PID 1 为目标。
5. **系统调用覆盖度审查**：
   - 完整 Linux 发行版 RootFS 与 Native `kwbox` 会触发更多常规系统调用，实施过程中须继续遵守 [NATIVE_SYSCALL.md](NATIVE_SYSCALL.md) 第 8.3 节“逐项审查、不静默退化”原则。
