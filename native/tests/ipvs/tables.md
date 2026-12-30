<!-- SPDX-License-Identifier: GPL-2.0-or-later -->
<!-- Copyright (C) 2026 unkernel contributors -->

# IPVS 固定连接表

unkernel 的 `kw_defconfig` 选用 21 位固定连接表。其他 Linux 配置默认保留动态扩缩容。每个网络命名空间在添加第一个 IPVS 服务时分配自己的桶数组。分配失败时创建服务返回 ENOMEM。运行期间固定模式禁用连接表扩缩容任务，写入 `net.ipv4.vs.conn_lfactor` 也不会重建表。服务表与 RCU 回收沿用 Linux 原有逻辑。连接对象默认按需从 SLUB 分配，也可以启用[固定容量对象池](pool.md)。本页容量对照使用按需分配。

## 启动参数

将 IPVS 参数追加到 Guest 内核命令行，例如 `ip_vs.conn_tab_bits=19`。使用 native CLI 的 `--cmdline` 时保留原有的 `console`、`rdinit` 等启动选项。

| 模式 | Guest 内核参数 | 连接表行为 |
| --- | --- | --- |
| 19 位 | `ip_vs.conn_tab_bits=19` | 固定 524,288 桶，4 MiB |
| 20 位 | `ip_vs.conn_tab_bits=20` | 固定 1,048,576 桶，8 MiB |
| 21 位（默认） | 不传 IPVS 参数 | 固定 2,097,152 桶，16 MiB |
| 显式固定 | `ip_vs.conn_tab_fixed=1 ip_vs.conn_tab_bits=21` | 与 unkernel 默认值相同 |
| 动态 | `ip_vs.conn_tab_fixed=0 ip_vs.conn_tab_bits=19` | 初始 256 桶，最多 524,288 桶 |

`conn_tab_bits` 指桶数的以 2 为底的对数。百万条活跃连接可以放入 19 位表，哈希冲突通过链表处理。普通 NAT 和 FNAT 各使用两个哈希节点，DR 和 TUN 各用一个。连接上限另由 `net.ipv4.vs.conn_max` 控制，实际容量还取决于剩余内存、FNAT 端口等资源。

内核按内存和架构限制调整参数，启动后可在 Guest 内读取生效值。

```sh
cat /sys/module/ip_vs/parameters/conn_tab_fixed
cat /sys/module/ip_vs/parameters/conn_tab_bits
# 创建服务后读取当前实际桶数
head -n1 /proc/net/ip_vs
```

`arch/wasm` 的 `VMALLOC_FLAT` 会把桶数组分配转换成连续内存分配。IPVS 启用时，架构允许分配最高 order 12 的连续页，4 KiB 页下为 16 MiB。页块大小上限仍为 order 10，`/dev/kwumem` 的大于 4 MiB 请求仍需显式预留池。建议在 Guest 内存碎片化前配置服务。1 GiB 测试 Guest 的有效位数为 8～21。2026-12-30 在 WSL2 x86-64 Hybrid SMP 上无参数启动，256 MiB、512 MiB 和 1 GiB Guest 分别实际创建了 19、20 和 21 位的固定连接表。多命名空间部署需分别计算桶数组开销。

## WSL2 性能测试

2026-12-30，x86-64 Hybrid SMP，1 GiB 普通页，4 vCPU，CPU 0 管理，CPU 1 软件对端，CPU 2、3 各一个轮询线程。两个 DPDK 26.11 ring 端口本核 TX，双 VIP 各 50 万流，每个 VIP 轮询两个 RS，每方向窗口 96。所有服务使用同一份内核，FNAT 每出口 128 个 LIP。普通 NAT 只使用 IPVS MASQ，FNAT 使用原生地址和端口改写。测试不配置额外的跟踪或 POSTROUTING 规则。

每个组合独立启动三次，按正序、倒序、正序交错测量。每轮由空表建立 100 万条流，随后直接在这批流上计时测稳态，新建与稳态分别计时，首次配置服务时分配桶数组的时间不计入新建。对端按收到并校验成功的包计数，检查每条流的后端选择、元组、校验和、轮次及 TCP 序号。另核对两个端口的收发和回收、IPVS 分 CPU 统计、FNAT 活跃端口和实际桶数。

- UDP 使用统一的单向负载。每条流一个首包，稳态每条流再发四个包。所有模式各处理 100 万新建帧和 400 万稳态帧。
- TCP 以 RS 收到最终 ACK 计一次握手。普通 NAT 与 FNAT 双向经过 IPVS，每条流含三包握手和两轮双向数据。DR 和 IPIP TUN 模拟后端直返，SYN-ACK 和反向数据绕过 IPVS，负载均衡器只转发 SYN、最终 ACK 和两次请求数据。PPS 只计实际经过 IPVS 的帧。不同模式的新建工作量有差别。
- 对端生成的帧长为 64 字节，TUN 在出口另加 IPIP 头。软件对端与 worker 都使用忙轮询。以下数字反映整个虚拟链路的表现，不代表物理网卡上限。

### UDP 三轮中位数

| 转发 | 指标 | 19 位 | 20 位 | 21 位 | 21 位相对 19 位 |
| --- | --- | ---: | ---: | ---: | ---: |
| NAT | 新建流/秒 | 1,109,912 | 1,440,149 | 1,464,140 | +31.9% |
| NAT | 稳态 PPS | 1,364,835 | 1,655,310 | 2,048,548 | +50.1% |
| DR | 新建流/秒 | 1,606,598 | 1,809,296 | 1,877,317 | +16.9% |
| DR | 稳态 PPS | 1,773,348 | 2,157,461 | 2,336,641 | +31.8% |
| TUN | 新建流/秒 | 1,568,998 | 1,701,934 | 1,725,967 | +10.0% |
| TUN | 稳态 PPS | 1,798,651 | 2,082,186 | 2,277,870 | +26.6% |
| FNAT | 新建流/秒 | 911,496 | 1,114,279 | 1,258,928 | +38.1% |
| FNAT | 稳态 PPS | 1,280,138 | 1,703,354 | 1,999,922 | +56.2% |

### TCP 三轮中位数

| 转发 | 指标 | 19 位 | 20 位 | 21 位 | 21 位相对 19 位 |
| --- | --- | ---: | ---: | ---: | ---: |
| NAT | 新建 CPS | 659,225 | 715,218 | 734,232 | +11.4% |
| NAT | 稳态 PPS | 1,436,449 | 1,843,956 | 2,101,292 | +46.3% |
| DR | 新建 CPS | 1,061,755 | 1,174,661 | 1,229,906 | +15.8% |
| DR | 稳态 PPS | 1,799,324 | 2,113,921 | 2,247,537 | +24.9% |
| TUN | 新建 CPS | 1,025,041 | 1,109,159 | 1,159,328 | +13.1% |
| TUN | 稳态 PPS | 1,726,464 | 2,031,124 | 2,302,683 | +33.4% |
| FNAT | 新建 CPS | 529,874 | 612,268 | 636,915 | +20.2% |
| FNAT | 稳态 PPS | 1,454,948 | 1,828,834 | 2,081,189 | +43.0% |

### TCP 小窗口对照

每方向窗口缩至 48，独立运行一次。各格为新建 CPS / 稳态 PPS，单独列出以保留正式结果的相同测试条件。

| 转发 | 19 位 | 20 位 | 21 位 |
| --- | ---: | ---: | ---: |
| NAT | 608,255 / 1,517,516 | 697,892 / 1,880,782 | 739,843 / 2,107,390 |
| FNAT | 530,803 / 1,288,225 | 601,762 / 1,798,080 | 627,476 / 2,029,455 |

### 结果解读

- 默认 21 位适合这里的百万流负载。内存紧张时可指定 19 位。相比 19 位，每个网络命名空间多用 12 MiB 桶数组。NAT 和 FNAT 的百万流测试结束时，Guest 的 `Slab` 中位数分别上升约 11.9 和 12.0 MiB。
- 普通 NAT 与 FNAT 的平均每桶节点数从约 3.81 降至 0.95，DR 和 TUN 从约 1.91 降至 0.48。稳态阶段没有新建或扩容，21 位依然比 19 位快 24.9%～56.2%，与哈希链变短的预期一致。本组没有测量实际查找次数，也不能据此量化关闭动态扩缩容本身的收益。
- 72 轮主测试共校验 3.78 亿帧，其中 2.52 亿帧为稳态数据。对端 CPU 占用中位数 99.1%，worker 为 100.0%。窗口 96 下，对端申请 RX 缓冲区时发生重试，所有包最终成功收发，端口丢包和校验错误均为 0。补测的 6 轮共 4,200 万帧，窗口 48 下重试为 0，NAT 和 FNAT 仍随桶数增加而提速。忙轮询的 CPU 占用率无法排除对端限速。
- 三轮样本存在波动。例如 UDP DR 在 21 位的新建速度范围为 1,323,963～1,912,075 流/秒。比较较小的差距时请参考[逐轮 CSV](tables-2026-12-30.csv)。跳过开头两行注释后，`series` 区分 `table-udp`、`table-tcp` 和 `smallwin`，`cps` 为新建流/秒，`steady_pps` 为稳态帧/秒，`data_frames` 为稳态校验帧数。


## 功能检查

- `run.sh table` 无 IPVS 参数启动，检查 `Y`、21 位及 2,097,152 桶。在有连接时将 `conn_lfactor` 从 −4 改为 −8，等连接过期后核对实际表仍为原大小和原负载因子，再验证收发。
- `close` 排空实测中，固定 21 位始终为 2,097,152 桶，动态 19 位从 256 扩到 262,144，排空后恢复 256。两组均确认连接、在用端口和隔离端口清零。
- 开发时用原 order 10 上限试建 21 位表，创建服务返回 ENOMEM，并在页分配处触发警告。提高架构上限后，固定 20、21 位均能完成正式测试。单独传入 7、22 位分别回读为 8、21，建表成功。另核对 4 MiB 普通 UMEM 分配及 16 MiB 专用池的预留、独占行为。
- 常规 Guest TCP/UDP、kwnet 与 IPVS 共存测试和 Wasm UP `kwtest` 通过。未使用物理网卡。

## 复测

准备 [README 中的构建产物和环境变量](README.md#运行)，在 WSL2 仓库根目录运行。`ring.sh` 构建单独的测试库。各命令独立输出结果 CSV 和 Guest 日志路径。

```sh
t=native/tests/ipvs
bash "$t/run.sh" table
bash "$t/ring.sh" --layouts local --lanes 2 --paths nat dr tun fnat \
    --table-mode fixed --table-bits 19 20 21 --workload forward --passes 4 \
    --count 1000000 --rounds 3
python3 "$t/ring.py" "$UK_IPVS_OUT" --layouts local --lanes 2 --paths nat dr tun fnat \
    --table-mode fixed --table-bits 19 20 21 --workload tcp --passes 2 \
    --count 1000000 --rounds 3
python3 "$t/ring.py" "$UK_IPVS_OUT" --layouts local --lanes 2 --paths nat fnat \
    --table-mode fixed --table-bits 19 20 21 --workload tcp --passes 2 \
    --count 1000000 --window 48
python3 "$t/ring.py" "$UK_IPVS_OUT" --layouts local --lanes 2 --workload close \
    --table-mode fixed --table-bits 21 --count 10000
python3 "$t/ring.py" "$UK_IPVS_OUT" --layouts local --lanes 2 --workload close \
    --table-mode dynamic --table-bits 19 --count 10000
```
