<!-- SPDX-License-Identifier: GPL-2.0-or-later -->
<!-- Copyright (C) 2026 unkernel contributors -->

# IPVS Full NAT 验收与复现

2026-12-30，unkernel-linux 7.3.4，WSL2 x86-64 Hybrid 和 OrbStack Linux AArch64，DPDK 26.11 软件 ring。范围为[方案 C](../../../IPVS_FULLNAT_PLAN.md) 的远端 IPv4 TCP/UDP。常规功能、故障回滚和两平台软件转发通过。**性能目标部分达成**。WSL2 本核新建未达到绝对目标，普通 TUN 双 VIP 空表性能仍有回归风险。本地验收使用 `KSRC`，默认远端内核版本未包含这些改动。

[逐轮 CSV](acceptance-2026-12-30.csv) 保存 323 轮 WSL2 和 53 轮 OrbStack 的样本，含对照、诊断和小规模功能测试。[分组 CSV](summary-2026-12-30.csv) 给出 130 组的最小值、中位数、最大值及同组基线倍数。两份 CSV 前两行为许可证注释。全量样本共 1,020,400,000 个转发帧，逐轮按日志重新核对。普通性能对比只取 `series=matrix`。其余批次单列。前期独立的窗口与拓扑测试见[基础验证记录](README.md)。

## P0～P6 功能判定

| 入口 | 实测与判定 |
| --- | --- |
| `original`、`off` | WSL2 未加入 FNAT 的开发内核，普通页单 VIP 本核 NAT、跟踪未命中、SNAT 各 100 万握手，分别 379,855、184,057、165,165 CPS。编译关闭时无池接口和能力属性，工具拒绝 FNAT，普通 MASQ 可用。开关两态 `ip_vs_conn` 对象 296 B，SLUB 槽 320 B。 |
| `modes` | 两平台实测 auto、pool-only、route-only 与无标记、单标记、两个别名、含主地址四类组合。最后一个标记去掉，排空前禁止自动回退，排空后后端看到路由源。仅一个 LIP、端口 16384 时 TCP 和 UDP 可各占一份。 |
| `routes`、`lifecycle` | 两平台验证首选源切换、mark 42 与策略表、删路由、设备迁出和迁回、重命名、down/up 和同名重建。预选出口与按 LIP 复查结果不符时 `route_failed` 和 `rollbacks` 各增 1，旧 TCP 保持原源地址。预绑定冲突、只改 proto 的后台收敛、去标记、删后重加、VIP 排除、共享池、跨出口及跨 netns 均有断言。 |
| `pressure`、`evict` | 两平台 2 × 8 端口连续 10 轮填满，第 17 条被拒，原有 16 个客户端仍能分别接收后端回包，清零后重新建满。另以 64 条半开连接填满 2 × 32，开启 Guest `drop_entry=3`，在正常超时前观察到摘链和 pending，关闭淘汰后等待 11 秒，再建 TCP 和 UDP。 |
| `timers`、基础 socket | 两平台 SACK 协商成功。netem 乱序后 WSL2 / OrbStack 的 `TCPOFOQueue` 分别为 21 / 31，应用字节顺序正确。阻断 SYN 后有重传，SYN_RECV 分别在第 63 / 62 秒检查时消失。另测真实三次握手、双向数据、双向 FIN、RST 和同一客户四元组快速复用后更换映射。 |
| `wire`、基础 socket | 两平台 TCP/UDP、两个方向和端点/中间路由器组合。逐一检查 ICMP 不可达、需分片、超时、8 字节引用及错误端口、4 字节截断、非首片负例，核对内外地址端口、TTL、MTU 和校验和。实际 MTU 1200 时 1350 字节 UDP 收到 EMSGSIZE，随后 1100 字节可达。UDP 双向分段各 8 × 1024 B、零校验和、8 KiB 分片、续期、过期重建和迟到回包隔离通过。WSL2 去掉 conntrack 也通过基础、wire 和 10 轮 pressure。 |
| `coexist` | 两平台同时运行 FNAT、MASQ、DR、IPIP TUN 各 120 次 UDP 往返。raw、LOCAL_IN、LOCAL_OUT 两方向分别检查 120 个未跟踪 FNAT 包。kwnet 并发完成 4 次本机 HTTP 请求，确认 SNAT 计数和跟踪记录，普通 MASQ 有跟踪记录，FNAT 无残留。 |
| `compat` | 两平台旧 sockopt 与 Generic Netlink 交叉增查删。拒绝非法转发值、混合方式、持久化、FTP、SIP 引擎、单包 UDP、无效参数和降权后的刷新。实际将 RS 权重设为 0，等 active、pending 清零，移除 FNAT，恢复 MASQ 和 POSTROUTING SNAT，验证后端源、跟踪和规则命中，再删服务重建。独立命名空间内执行，未对已有管理配置作修改。 |
| `diagnostic` | WSL2 临时镜像合成 TCP/UDP × 请求/回包 × NONE、UNNECESSARY、COMPLETE、PARTIAL 共 16 组克隆非线性 skb。补全校验和后验证内容及原 skb。拒绝同步 v0/v1 输入并跳过 FNAT 输出，`sync_skipped=3`，普通 MASQ 可导入。连接分配失败、预留后失败、池快照分配失败分别验证未交付、回滚、stale 和刷新后恢复。 |
| `topology`、`duplicate` | OrbStack 本核、跨核、队列不等部分重叠和完全分离各测单/双 VIP 百万握手。WSL2 本核与跨核见矩阵。双队列重复 SYN 在 WSL2 shared、OrbStack shared 和 split 各测单/双 VIP，每组 10 万条、40 万帧，重复首包使用同一映射。 |

`churn` 在两平台各 10 个独立 netns 内填满、拒绝、等待 active/pending 和连接清零、删服务、退出。每次收缩 Guest 的 `ip_vs_conn` slab 后对象数为 0。另用 `cleanup` 连续销毁 25 个有活跃 TCP 和 UDP 的 netns，每 5 轮等待两秒、清理 Guest 可回收缓存并收缩该 slab。每次对象数均为 0。WSL2 的总 Slab 依次为 9904、10340、10412、10576、10528 KiB，OrbStack 为 9912、10228、10408、10460、10380 KiB。后段未见持续线性增长。全局 Slab 还包含其他缓存，这些检查不能证明所有内存均已释放。

## P7 新建和转发

每个 Guest 1 GiB，CPU 0 运行管理任务，1 运行软件对端，2、3 运行两个轮询 worker。输入帧 64 B，每方向窗口 96，两个 RS 轮询，双 VIP 各 50 万连接。交错运行三轮，第二轮倒序。表中为后端校验最终 ACK 后的合计 CPS 中位数。每轮 100 万次握手、300 万个已校验帧。全部 204 轮主矩阵的桶数从 256 增至 524,288。前置跟踪列保留 FNAT，但让包经过 conntrack。精简列编译去掉跟踪与 NAT。普通 NAT 开关指是否编译 FNAT 能力。

| WSL2，VIP 和 TX | NAT 开 | NAT 关 | 规则未命中 | POSTROUTING SNAT | FNAT 前置跟踪 | FNAT 精简 | FNAT NOTRACK | 相对 NAT 开 | 相对 SNAT |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 普通页单本核 | 316996 | 345550 | 168847 | 160586 | 238839 | 285984 | 291137 | 91.8% | 1.81× |
| 普通页单跨核 | 323754 | 313844 | 158076 | 148649 | 219880 | 280711 | 251200 | 77.6% | 1.69× |
| 普通页双本核 | 513671 | 541642 | 276234 | 272876 | 346130 | 428633 | 394657 | 76.8% | 1.45× |
| 普通页双跨核 | 445470 | 410000 | 257047 | 238962 | 321569 | 386468 | 403403 | 90.6% | 1.69× |
| 2 MiB 单本核 | 387198 | 379944 | 196791 | 188078 | 265661 | 314805 | 304359 | 78.6% | 1.62× |
| 2 MiB 单跨核 | 377736 | 375866 | 194287 | 186730 | 242841 | 309521 | 286071 | 75.7% | 1.53× |
| 2 MiB 双本核 | 548502 | 495882 | 302720 | 288601 | 367272 | 456875 | 458724 | 83.6% | 1.59× |
| 2 MiB 双跨核 | 424924 | 492171 | 293815 | 277067 | 339988 | 413053 | 391921 | 92.2% | 1.41× |

| OrbStack 普通页 | NAT | POSTROUTING SNAT | FNAT NOTRACK | 相对 NAT | 相对 SNAT |
| --- | ---: | ---: | ---: | ---: | ---: |
| 单本核 | 425225 | 219397 | 339357 | 79.8% | 1.55× |
| 单跨核 | 458904 | 212034 | 342764 | 74.7% | 1.62× |
| 双本核 | 569182 | 355485 | 507158 | 89.1% | 1.43× |
| 双跨核 | 571706 | 338614 | 497692 | 87.1% | 1.47× |

WSL2 两个 2 MiB 本核场景均未达到 33 万和 47 万 CPS 下限，也未到同期 SNAT 的 1.7 倍。只有双 VIP 达到同期 NAT 的 80%。百万连接 FNAT NOTRACK 的 Slab 为 333.9～336.4 MiB，普通 NAT 331.6～331.9 MiB，SNAT 576.0～576.5 MiB，达到内存目标。单出口 128 个专用 LIP 的六个位图有效数据合计 1.5 MiB，双出口 3 MiB，另有接口其他地址、游标和分配器开销。位图来自内核分配，不能再次直接加到已测 Slab。524,288 个桶的 64 位指针数组约 4 MiB。`free_kib` 为采样时 MemFree，不能单独归因于 FNAT。

### 稳态和持续关闭

WSL2 2 MiB 本核，默认 FNAT，无额外规则。先为 100 万流建表，再对每条做两轮双向数据校验，稳态仅计 400 万个数据帧。每组 3 次中位数，单位 PPS。

| 类型 | 单 VIP 单热点 RS | 单 VIP 两 RS | 双 VIP 各两 RS |
| --- | ---: | ---: | ---: |
| TCP | 1372270 | 1337773 | 1519706 |
| UDP | 1358147 | 1392077 | 1599848 |

`close-main` 在单 VIP、本核、窗口 4 下，偶数流握手后客户端 RST，奇数流客户端 FIN 后 RS RST。每轮 100 万条、450 万帧，吞吐依次为 186445、195017、194171 CPS，中位数 194171 CPS。停止发包后另等 14～19 秒，连接、active、pending 均清零，表回到 256 桶。这里的 CPS 含关闭报文处理，末尾排空时间单列。双向正常 FIN 另由 socket 覆盖。

### 性能分解与普通服务回归

- **对端与队列**　2 MiB 本核 NOTRACK 单 VIP 对端 CPU 98.88%～99.10%，无重试。双 VIP 为 96.01%～99.08%，每轮 880544～1718743 次供包重试。两个 worker 在测量窗口接近 100%。`worker_cpu_pct` 采样 `/proc/PID/task/TID/schedstat`，起止文件轮询误差可使短测略高于 100%。每轮重试数均等于共享 RX 缓冲临时耗尽次数，重试成功后才算发出。窗口 48 的独立对照见 README。**这些数据是端到端吞吐下界**，无法由忙轮询 CPU 占用推出内核上限。
- **临时跟踪分配**　`cost` 仅用于归因。诊断镜像对 conntrack 的计数增加点插桩。单、双 VIP 的 tracked 每轮均进入 400 万次，notrack 均为 0，但四轮结束的 conntrack 存量均为 0。FNAT 对照的 POSTROUTING SNAT 零命中。`matrix` 的软件 ring 在独立地址段按接口、地址和协议隔离。当前脚本进一步限定 VIP 端口 9000、RS 源端口 9001、LIP 端口 16384～32767，`strict` 复测单/双各 100 万握手，未与原批次混算。生产还需按实际 RS、LIP 列表收窄地址，另行配置相关 ICMP 策略。
- **路由与校验和**　每百万握手 400 万次输出选路，累计 433～465 ms。首包预选和按源地址复查后沿用验证过的路由，后续包重新查路由，避免按 RS 缓存时忽略策略。300 万次改写含校验和累计 240～250 ms，100 万次端口预留 138～156 ms，100 万次首包二次查找 89～111 ms。单 VIP 首包锁首次尝试失败 0 次，双 VIP 1144 / 752 次，端口分配锁均 0 次。`release` 组 10 万条连接释放 10 万次，累计 8.30 ms。实际等待还受状态超时和端口隔离期影响。`close-cost` 仅采到排空前的值。计时包含插桩开销，各核并行和异步工作耗时不能相加当作墙钟时间。
- **哈希表**　`cost` 每轮两次调整，异步累计 359～460 ms。`fixed-tcp` 仅在临时镜像把初始表固定到 524,288 桶，双 VIP 普通页本核 NAT、NOTRACK、SNAT 中位数为 597009、491660、305112 CPS。该结果不能代替默认空表测试。
- **普通 NAT**　对最初下降超过 5% 的组加跑 5 次，按 8 次合并中位数比较，普通页本核单/双分别为 −2.25%、+1.78%，2 MiB 双跨核 −4.05%。2 MiB 双本核同批 +3.85%。
- **DR 与 TUN**　用单向 UDP 新流测 director 的入口至后端，核验 MAC、内层元组和校验和，IPIP 另验外层。回程由 `coexist` 验证。普通页本核各 5 轮，DR 单/双 +3.48% / −4.40%，TUN 单/双 +6.49% / −6.94%。双 TUN 反序追加 8 轮后合计 13 轮，开/关中位数 746742 / 862893 流每秒，**下降 13.46%，默认配置仍超出回归线**。部分样本 10～50 万区间仅约 45～60 万流每秒，后半程恢复至约 130～145 万。`fixed-tun` 同样开关各 7 轮，1515507 / 1580185，差距缩至 4.09%。扩容时机有显著影响，仍无法把默认配置差异全部归因于扩容。没有修改 Linux 通用哈希表或默认容量。

### 证据边界

`directory` 是各轮独立临时目录名。`p0_*`、`p1_*` 按端口合并所有队列，核对 RX、TX、direct、ring、full、wrong、short、drops 及回收。`cps_N` 和 `interval_N` 分别是累计与区间速率，UDP 新流单位为流每秒。`cpu_connections`、`worker_polls` 按 CPU 或 worker 顺序分隔。`ct` 是诊断分配路径次数，`ct_count` 是最终存量。诊断和对象大小等未采字段留空。`smoke` 为 ARM 小规模 DR、TUN、双向数据和关闭测试。汇总中倍数以相同系列、页大小、窗口、拓扑、连接数和协议下的基线中位数为分母。

正式采样没有失败轮，全部通过报文、IPVS 计数、端口冲突及 mbuf 回收检查。开发调试时，关闭隧道回退设备导致 BusyBox 不能配置 IPIP，管理测试缺少本机回环权限、复用旧端口文件也曾导致启动失败。`coexist` 单独保留 tunl0、仅访问宿主回环监听，并使用独立就绪文件。大页不足导致的启动失败见 README。未把这些启动尝试当作性能轮次。

WSL2 `arch/wasm` 在 `olddefconfig` 后保留 DEBUG_KERNEL，未保留 LOCKDEP、PROVE_LOCKING、KASAN、KCSAN 或 HOTPLUG_CPU。CPU 热插拔、上述检查器、物理网卡与硬件卸载均未验证。同步测试验证拒绝和普通记录导入，不提供 FNAT 主备复制。软件错误注入仅在测试镜像内执行。

## 复现

从仓库根目录按 [README](README.md) 准备 SMP 镜像、匹配 UAPI、宿主库、Go 宿主、initramfs 和 ring.sh 的输出目录。使用 Bash。常规项目在两平台运行，`coexist` 在新的 Guest 里安装规则，宿主测试端点只绑定 127.0.0.1。

```sh
t=native/tests/ipvs
for test in '' modes lifecycle routes pressure evict wire timers coexist compat churn cleanup; do
    UK_IPVS_OUT="$(mktemp -d)" bash "$t/run.sh" "$test" || break
done
```

WSL2 构建变体时，`K` 取本机 `kernel/build.sh native-smp` 产生的实际 native-smp 输出目录，含 `.config` 和 `lib/libkwemu.a`。以下每个变体使用独立的 Kbuild 输出目录。`art` 和 `UK_IPVS_OUT` 选择空间充足、路径不含空格的 Linux 文件系统。诊断覆盖只用于该版本源码，找不到目标语句时生成器会退出。

```sh
set -euo pipefail
art=$(mktemp -d)
variant() {
    local name=$1 out="$art/$1"
    mkdir -p "$out"
    cp "$K/.config" "$out/.config"
    local cfg=("$KSRC/scripts/config" --file "$out/.config")
    local makecmd=(make -C "$KSRC" O="$out" ARCH=wasm LLVM=1 HOSTCC=gcc
        KW_NATIVE=x86_64 KW_INCLUDE="$PWD/include" KWEMU="$K/lib/libkwemu.a" -j4)
    local opts=() flags=()
    case "$name" in
        off|fixedoff) "${cfg[@]}" -d IP_VS_FULLNAT ;;
        noct) "${cfg[@]}" -d NF_CONNTRACK -d NF_NAT -d IP_VS_NFCT -d IP_VS_FTP -d IP_VS_PE_SIP ;;
    esac
    "${makecmd[@]}" olddefconfig
    case "$name" in
        diag|fixed|fixedoff)
            if [[ $name != diag ]]; then opts+=(--fixed-table); fi
            python3 "$t/diagnostic.py" "$KSRC" "$out/test" "${opts[@]}" >"$out/flags"
            mapfile -t flags <"$out/flags" ;;
    esac
    "${makecmd[@]}" "${flags[@]}" vmlinux
    llvm-objcopy --strip-debug "$out/vmlinux" "$art/$name.elf"
}
for name in off noct diag fixed fixedoff; do variant "$name"; done
! grep -Eq '^CONFIG_(NF_CONNTRACK|NF_NAT|IP_VS_NFCT)=y' "$art/noct/.config" || exit 1
grep -qx CONFIG_IP_VS_FULLNAT=y "$art/noct/.config"
UK_IPVS_KERNEL="$art/off.elf" bash "$t/run.sh" off
UK_IPVS_KERNEL="$art/diag.elf" bash "$t/run.sh" diagnostic
for test in '' wire pressure; do
    UK_IPVS_OUT="$(mktemp -d)" UK_IPVS_KERNEL="$art/noct.elf" bash "$t/run.sh" "$test"
done
```

大页预留及权限按 [DPDK 计划](../../../DPDK_PLAN.md) 准备，结束恢复宿主原值。空表基线用同一对端和用户态，未加 FNAT 的内核只跑 `nat miss snat`。以下内核覆盖仅对相应命令生效。诊断镜像不用于正式性能比较。固定表镜像仅用于空表对照。

```sh
ring_test() { python3 "$t/ring.py" "$UK_IPVS_OUT" --count 1000000 "$@"; }
ring_test --paths nat miss snat notrack tracked noct off --pages off 2M --rounds 3 \
    --off-kernel "$art/off.elf" --noct-kernel "$art/noct.elf"
ring_test --paths nat off --off-kernel "$art/off.elf" --lanes 2 --pages 2M --rounds 5
ring_test --paths nat off dr dr-off tun tun-off --off-kernel "$art/off.elf" --layouts local --rounds 5
ring_test --paths tun-off tun --off-kernel "$art/off.elf" --layouts local --lanes 2 --rounds 8
for proto in tcp udp; do
    ring_test --workload "$proto" --passes 2 --pages 2M --layouts local --rounds 3
    ring_test --workload "$proto" --passes 2 --pages 2M --layouts local --rounds 3 --servers 1 --lanes 1
done
ring_test --workload close --pages 2M --layouts local --lanes 1 --window 4 --rounds 3
UK_IPVS_KERNEL="$art/diag.elf" ring_test --layouts local --pages 2M --paths notrack tracked
UK_IPVS_KERNEL="$art/diag.elf" ring_test --layouts local --lanes 1 --workload close --count 100000
UK_IPVS_KERNEL="$art/fixed.elf" ring_test --off-kernel "$art/fixedoff.elf" \
    --layouts local --lanes 2 --paths tun tun-off --rounds 7
UK_IPVS_KERNEL="$art/fixed.elf" ring_test --layouts local --lanes 2 --paths nat notrack snat --rounds 3
# OrbStack，使用本机编译的 AArch64 产物和独立输出目录
ring_test --paths nat snat notrack --rounds 3
ring_test --layouts local cross partial split
ring_test --layouts shared split --duplicate-syn --count 100000
```

排障时先查 Guest 日志的能力、路由、`generation`、`stale`、`draining` 和四元组，再比对 raw 规则命中、CTCOUNT、RS 活跃数与每端口统计。提前终止的脚本会输出日志位置。回退顺序见[计划第 10 节](../../../IPVS_FULLNAT_PLAN.md#10-上线与回退)。
