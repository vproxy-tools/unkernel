<!-- SPDX-License-Identifier: GPL-2.0-or-later -->
<!-- Copyright (C) 2026 unkernel contributors -->

# IPVS 连接对象预分配

## 配置和内存预算

在 Guest 内核命令行追加 `ip_vs.conn_pool_size=1250000`，IPVS 初始化时一次性预留 125 万个 `struct ip_vs_conn`。省略或传 `0` 沿用按需 SLUB 分配。该值为对象个数，启动后只读。它与[连接哈希表的桶数](tables.md)独立。实例内各网络命名空间共用一个对象池，分别受各自的 `net.ipv4.vs.conn_max` 限制。共享池没有按命名空间划分的保底容量。

- 初始化时分批向已有的 `ip_vs_conn` SLUB 缓存申请对象。一个批次最多 32 个，空闲期间借用其中一个对象存放同批对象指针。整个池无需物理连续。若不能全部预留，释放已申请的对象，IPVS 初始化返回 `-ENOMEM`。Guest 仍可能继续启动，此时不能使用 IPVS。
- 每个 CPU 最多缓存一批，用本地锁保护跨核访问。批次用完才从共享池补充。共享池空时检查其他 CPU 的缓存，包括已下线的 CPU。仍然取不到对象时按原有新建失败路径处理，不会向 SLUB 临时申请。已有连接的查找路径不需要取新对象。
- 常规连接移出表后等待 RCU 回调，再归还对象。FNAT 绑定失败时立即退回尚未发布的对象，单包连接沿用同步释放路径。FNAT 端口隔离独立计时。销毁 IPVS 时先等待 RCU 回调结束，再释放所有批次。
- 按峰值活跃连接、持久化模板、并发新建及等待 RCU 回收的对象数合计预留。`conn_max` 只限制当前计数，已减计数的连接仍可能在等待 RCU。该功能仅覆盖连接对象，报文、路由、可选连接跟踪与应用辅助数据仍可能动态分配。

2026-12-30 在 WSL2 x86-64 Hybrid SMP 实测，对象 296 B，对齐后 320 B，每个 8 KiB slab 放 25 个。按此布局 125 万对象约占 390.6 MiB。另需为每个使用 IPVS 的网络命名空间留出桶数组空间，21 位时每个数组 16 MiB，要求连续分配。预分配过大可能使后续建表或其他组件内存不足。

## 运行时核对

在初始网络命名空间中执行以下命令。仅启用对象池时显示 `Conn pool` 行。

```sh
cat /sys/module/ip_vs/parameters/conn_pool_size
grep -E '^Conn pool:|^Conns:|^Conn buckets:' /proc/net/ip_vs_status
```

`size` 是总容量，`free` 包括各 CPU 的空闲对象，`pending` 是等待 RCU 回收的对象。`gets` 和 `puts` 分别统计成功取用和归还，`refills` 是从共享池取批的次数，`steals` 是从 CPU 缓存借用的次数，`misses` 是池空导致的失败次数。`pending` 已计入未归还数量。各 CPU 分别采样，停流后检查 `free + gets - puts = size`。`Conns` 仅反映当前网络命名空间。

## WSL2 性能对照

2026-12-30，x86-64 Hybrid SMP，1 GiB 普通页，4 vCPU，CPU 0 管理，CPU 1 软件对端，CPU 2、3 各一个 DPDK 轮询 worker。两个 DPDK 26.11 软件 ring 端口，本核 TX。双 VIP，每个 VIP 50 万流、两个轮询后端，FNAT 每出口 128 个 LIP。普通 NAT 使用 IPVS MASQ，无额外 POSTROUTING 规则。每轮使用同一份内核重新启动，固定 21 位连接表，仅修改对象池容量。每个组合五轮，按正反顺序交错取样。

每轮从空表新建 100 万条流，随即测量这些流上的稳态转发。对端逐包校验，按实际收到的帧计数。每方向窗口 48，生成帧长 64 B。启动预分配及服务配置均在计时前完成。[逐轮 CSV](pool-2026-12-30.csv) 前两行为许可注释。

- TCP 新建以服务端收到最终 ACK 计数，单位 CPS。NAT 与 FNAT 三包握手及两轮双向数据经过 IPVS。DR 与 IPIP TUN 模拟后端直返，只有 SYN、最终 ACK 和两次请求数据经过 IPVS。
- UDP 各模式均为单向，每条流首包计一次新建，单位流/秒。每条流另发四个稳态包。
- 稳态单位为 PPS，仅统计经过 IPVS 的帧。表内为五轮中位数，百分比以相同模式的按需 SLUB 组为基准。


### TCP

| 模式 | SLUB 新建 | 预分配新建 | 变化 | SLUB 稳态 | 预分配稳态 | 变化 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| NAT | 662,586 | 723,951 | +9.3% | 2,104,989 | 1,956,689 | -7.0% |
| DR | 1,138,364 | 1,181,409 | +3.8% | 2,171,365 | 2,330,429 | +7.3% |
| TUN | 1,090,220 | 1,127,224 | +3.4% | 2,215,508 | 2,096,146 | -5.4% |
| FNAT | 608,735 | 640,481 | +5.2% | 1,994,410 | 1,958,637 | -1.8% |

### 单向 UDP

| 模式 | SLUB 新建 | 预分配新建 | 变化 | SLUB 稳态 | 预分配稳态 | 变化 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| NAT | 1,387,428 | 1,534,775 | +10.6% | 2,000,548 | 2,001,855 | +0.1% |
| DR | 1,839,061 | 1,870,977 | +1.7% | 2,326,134 | 2,172,960 | -6.6% |
| TUN | 1,784,949 | 1,845,288 | +3.4% | 2,268,421 | 2,307,199 | +1.7% |
| FNAT | 1,155,547 | 1,223,783 | +5.9% | 1,848,975 | 1,928,559 | +4.3% |

### 结果解读

- 80 轮合计通过 4.2 亿帧校验，其中稳态数据 2.8 亿帧。所有轮次实测 2,097,152 桶，两名 worker 各新建 50 万条连接，发送走本核队列，端口丢包、缓冲区重试、校验错误均为零。每个启用预分配的样本都取用 100 万个对象，批量补充 31,251 次，剩余 25 万个，跨核借用和池耗尽均为零。
- 八组新建中位数均有提高。UDP NAT 的五对结果中预分配组均更快，TCP TUN 则仅有两对更快。中位数差异较小时应结合逐轮数据判断。稳态没有新的连接分配，结果有升有降。TCP DR 连续五对更快，TCP TUN 连续五对更慢，后者按需组为 219.1～224.3 万 PPS，预分配组为 190.9～219.4 万 PPS。UDP TUN 没有复现相同趋势。对象布局与内存占用也会随预分配改变，本次未测缓存未命中，无法确定差异原因。
- 预留 125 万个对象时，Guest 从注册 IPVS 协议到打印连接表配置的日志间隔中位数为 77.0 ms，范围 72.0～143.8 ms。按需组中位数 4 µs。CSV 的 `ipvs_init_us` 记录该区间。百万流在表时两组的全局 `Slab` 中位数相差约 78.1 MiB，与额外保留 25 万个空闲对象的估算一致。对端 CPU 中位数约 99%，worker 接近 100%。软件对端也忙轮询，数据仅反映这套虚拟链路。
- 对于需要限制连接对象内存并避免运行时分配的实例，可显式设置容量。以稳态吞吐为主时建议保留默认按需配置，按部署负载复测。

## 耗尽、回收与复用验证

- `run.sh pool` 在一个 Guest 里使用 65 个对象和充足的 FNAT 端口。先让 FNAT 地址绑定失败一次，确认取出的对象立刻归还。随后做三轮 UDP 填充，每轮建立 65 个不同映射，第 66 个首包无法到达后端，原 65 条连接继续双向收发。每轮等待连接过期和 RCU 回调完成，检查 65 个对象全部可用。随后销毁含活跃 TCP 和 UDP 连接的网络命名空间，确认取用与归还各 198 次。再发送 120 个 DR 单包 UDP 数据报，最终 `gets=318 puts=318 free=65 pending=0 misses=3`，FNAT 端口耗尽为 0。
- 双 worker 的 TCP 对照另用恰好 10,000 个对象建立 10,000 条连接，NAT、DR、TUN 和 FNAT 全部填满并完成稳态转发。用 100,000 个对象建立并关闭 100,000 条 FNAT TCP 连接，记录到 16 次跨 CPU 借用。等待回收后 `gets=puts=free=100000`，`pending=misses=0`，FNAT 活跃端口及隔离端口均清零。
- 256 MiB Guest 分别请求 100 万和 64 万个对象，覆盖容量预检拒绝和分批预留失败。两次均有明确的 IPVS 初始化错误，Guest 可继续启动，`/proc/net/ip_vs` 不存在，未出现 OOM 或内核警告。失败后 Guest 可用的空闲内存均约 173 MiB。Wasm UP 在未预留和预留 10,000 个对象两种配置下的 `kwtest` 均通过。

## 复测

按 [README](README.md#运行) 设置本地内核、宿主与 `UK_IPVS_OUT`，在仓库根目录执行。`ring.sh` 构建测试专用库，后续命令复用该库。第一批三轮按正、反、正序执行，第二批两轮从反序开始。每次调用产生独立 CSV。

```sh
t=native/tests/ipvs
bash "$t/run.sh" pool
bash "$t/ring.sh" --layouts local --lanes 2 --workload tcp --count 10000 \
    --paths nat dr tun fnat --pool-size 10000 --window 48
run_ring() {
    python3 "$t/ring.py" "$UK_IPVS_OUT" --layouts local --lanes 2 \
        --table-mode fixed --table-bits 21 --window 48 "$@"
}
run_ring --workload close --count 100000 --pool-size 100000
for workload in tcp forward; do
    passes=2
    if [ "$workload" = forward ]; then passes=4; fi
    run_ring --workload "$workload" --passes "$passes" --count 1000000 \
        --paths nat dr tun fnat --pool-size 0 1250000 --rounds 3
    run_ring --workload "$workload" --passes "$passes" --count 1000000 \
        --paths fnat tun dr nat --pool-size 1250000 0 --rounds 2
done
```
