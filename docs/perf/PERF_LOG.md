# WebRTC-Cloak 主力 3 节点拓扑性能优化台账（`Baseline = 100.0`）

本台账记录 `webrtc-cloak` 在**主力 3 节点单干线拓扑**上的受限基准跑分与每轮热路径优化演进，确保后续每一轮优化（`R2`、`R3`……）均可与 **`R0` 基准（`100.0` 分锚点）** 及 **上一轮 `R(n-1)`** 做一键横向量化对比。

---

## 1. 测试拓扑、环境与评分标准

- **基准拓扑（3 独立进程 + Unix `ctl.sock` `RUSAGE` 剖析）**：
  `client-ingress`（`LocalProxyFacade` + `TrunkIngress[101:A2Lite, 104:Noop]`）
  `-> relay-edge`（`SRTP -> PlainMPLS` 换标 + `104 LocalExit`）
  `-> relay-hub`（`PlainMPLS` + `101 A2Lite LocalExit`）
- **参考基准平台**：`aarch64` / `aes-128-gcm` / `--release --features perf-alloc` / `scale = 1.00`。
- **标准化 `100.0` 评分公式**（实现见 `webrtc-cloak-rs/src/perf/scoring.rs`）：
  - **吞吐指标（越高越好）**：$S_{\text{hi}} = \operatorname{clamp}(100 \times M / B,\; 1,\; 10000)$
  - **资源与尾延迟（越低越好）**：$S_{\text{lo}} = \operatorname{clamp}(100 \times B / \max(M, \epsilon),\; 1,\; 10000)$
    - `CPU-Eff`：3 节点 `cpu_ms_per_mib` 之和（$\epsilon = 0.05$）
    - `CSW-Eff`：3 节点 `csw_per_mib` 之和（$\epsilon = 1.0$）
    - `Mem/Alloc`：启用 `perf-alloc` 时为 3 节点 `allocs_per_mib` 之和（权重 `60%`）与 `peak_live_heap_kib` 之和（权重 `40%`）的加权几何平均；未启用时自动回退至 3 节点 `max_rss_kib` 之和
    - `Tail-P95`：交互式 UDP 探针 P95 RTT 分数 × $(\text{probes\_ok} / \text{probes\_total})^4$
  - **硬性门禁一票否决**：任一用例未通过完整度或 `WireB <= 1200` 伪装上限门禁时，该用例与总分均直接记 **`0.0`**。
  - **5 组标准跑分用例与权重**：

| 用例 ID | 受限条件与并发负载 | Tput | CPU-Eff | CSW-Eff | Mem/Alloc | Tail-P95 |
|---|---|---:|---:|---:|---:|---:|
| `B1_clean_tcp` | `0ms / 0%loss`，`32MiB` 双跳 A2-Lite `101` + `8MiB` 单跳 `104` TCP | 35% | 30% | 15% | 20% | — |
| `B2_clean_h3_udp` | `0ms / 0%loss`，`16MiB` 1350B BBR H3-UDP + `40` 交互探针 | 30% | 30% | 15% | 15% | 10% |
| `B3_wan_loss_fec` | `120ms RTT` + `~15%` 随机/4 连丢 + `8%` 乱序，混载 `12+4+8MiB` + `30` 探针 + `WireB <= 1200` | 30% | 25% | 10% | 20% | 15% |
| `B4_cfs_half_core` | `20ms RTT` + 中继 `20ms/40ms`（0.5 vCPU）`SIGSTOP/SIGCONT`，混载 `12+4+8MiB` + `30` 探针 | 30% | 25% | 10% | 20% | 15% |
| `B5_tight_sockbuf_256k` | `40ms RTT` + 全节点 `256 KiB` Socket 缓冲硬上限，混载 `12+4+8MiB` + `30` 探针 | 30% | 25% | 10% | 20% | 15% |

---

## 2. 后续每轮优化的标准录制与对比命令

在 `webrtc-cloak-rs/` 目录下执行：

```bash
# 1) 编译带锁无关堆分配剖析器的 release 二进制
cargo build --release --features perf-alloc

# 2) 单次全量跑分：同时输出终端评分表，并将 JSON 快照归档至 docs/perf/
./target/release/webrtc-cloak perf \
  --baseline-json ../docs/perf/v0.9.2-r0-baseline.json \
  --save-json ../docs/perf/<version-round-tag>.json

# 3) 毫秒级离线横向对比（无需重跑集群）：
#    a) 对比 R0 初始基准（100.0 锚点）
./target/release/webrtc-cloak perf \
  --compare ../docs/perf/<version-round-tag>.json \
  --baseline-json ../docs/perf/v0.9.2-r0-baseline.json

#    b) 对比上一轮优化（例如对比 R1，验证本轮净增益）
./target/release/webrtc-cloak perf \
  --compare ../docs/perf/<version-round-tag>.json \
  --baseline-json ../docs/perf/v0.9.2-r1-hotpath-simd-slab.json
```

---

## 3. 版本演进总览（均以 `R0 = 100.0` 计分）

| 轮次 / 标签 | 快照文件 | 综合总分 | Tput | CPU-Eff | CSW-Eff | Mem/Alloc | Tail-P95 | B1 | B2 | B3 | B4 | B5 | 备注 |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| **`R0`** (`v0.9.2` 基准) | [`v0.9.2-r0-baseline.json`](./v0.9.2-r0-baseline.json) | **100.0** | 100.0 | 100.0 | 100.0 | 100.0 | 100.0 | 100.0 | 100.0 | 100.0 | 100.0 | 100.0 | 初始受限性能基线（`WireB=1200`） |
| **`R1`** (`v0.9.3` 正式版) | [`v0.9.2-r1-hotpath-simd-slab.json`](./v0.9.2-r1-hotpath-simd-slab.json) | **154.3** | 145.1 | 155.0 | 144.3 | 215.1 | 110.8 | 116.3 | 283.7 | 121.9 | 159.8 | 136.0 | FEC SIMD/自适应 `(K,M)` + 零拷贝 Slab + 唤醒去重 + Facade 直通 |

---

## 4. `R1` 优化详细记录（`v0.9.2-r1-hotpath-simd-slab`）

### 4.1 代码改动清单（100% 线缆兼容 `v0.9.2` & 严守 `WireB <= 1200`）

1. **`src/proxy/udp_fec.rs` — SIMD $GF(2^8)$ + 零分配 Slab/环池 + `0.75ms` 尾块微聚合 + 丢包自适应 `(K, M)`**
   - 4-bit Split-Nibble 查表 SIMD：`aarch64` NEON (`vqtbl1q_u8`) 与 `x86_64` 运行时检测 SSSE3 (`_mm_shuffle_epi8`) 每指令并行计算 16B，32-bit `armv5te` 自动裁剪查表回退标量。
   - 修复 `WouldBlock` 立即封口 `k=1` 触发 `5+5=10` 校验包（`6.0x` 放大）的根因：交互/低速流（`<= 160 pps`）继续 `0.0ms` 立即刷出；高速流式大包（`> 160 pps`）数据分片 `0.0ms` 直出、校验尾块保持 `0.75ms` 微聚合；结合内层 QUIC `conn.stats().path` 丢包统计，冷启动（`<96` 包）与 `>= 3.5%` 丢包维持满档 `(K=5, M=8)`，零损稳态降档至 `(K=8, M=1)`，遇丢包瞬时升档。
   - 发送端改用 `64 KiB` `BytesMut` Slab 直出 `Bytes` 与条带预分配缓冲；接收端 `RxBlockSlot` 位图复池、`FragEntry` 对 `<=4` 分片内联、`DeliveredUdpPkt.payload` 归还复池。
2. **`src/proxy/mod.rs`, `src/proxy/client.rs`, `src/proxy/server.rs` — UDP 零中间 `Vec` + 入站消除二次拷贝**
   - `handle_local_udp_readable_fec` / `handle_outbound_udp_readable_fec` 直接将 `udp_buf` 切片推入 `fec_tx.push_udp_packet`，消除每包 `pkts` `Vec` 与 `to_vec()`。
   - 新增 `carve_bytes_mut`（`64 KiB` Slab），`rx_queue` 直接递交 `BytesMut` 给 `quinn_proto::Endpoint::handle`，消除 `Vec<u8> -> BytesMut::from` 二次分配与拷贝；复用 `drive` 循环各 scratch 容器。
3. **`src/trunk/ingress.rs`, `src/trunk/switch.rs`, `src/trunk/egress.rs` — `LocalExit` 池泄漏修复 + 回收池与唤醒合并**
   - 修复 `TrunkRelay` 的 `LocalExit` 路径将 `payload` 送走后未归还 `collector.free_bufs` 的池泄漏，改为从 `local_rx_slab` 切 `BytesMut` 并立刻归还 `payload`。
   - 为 `TrunkIngressHub` 补齐 `recycle_tx/rx` 上行缓冲池、`AtomicBool` 双向唤醒去重（`hub_wake_pending` / `in_wake_pending`）与惰性批量分配。
4. **`src/node/facade.rs` — 零队列直通写回与套接字缓冲调优**
   - `c2b`/`b2c` 队列为空时直接透写对端 socket（`WouldBlock` 才落盘余量，并严格读尽保 `EPOLLET`），`scratch` 提升为 `64 KiB` 堆缓冲（兼容 musl 小线程栈），复用 `dirty_pairs`，对本地连接调用受控 `set_sock_buffers_clamped(..., SOCK_BUF_4MIB)`。

### 4.2 `R0 -> R1` 核心指标明细（3 节点汇总）

| 用例 | 指标 | `R0` 基准 | `R1` 优化后 | 变化 | `R1` 单项分 |
|---|---|---:|---:|---:|---:|
| **`B1_clean_tcp`** | `TCP-101 / TCP-104` | `722.2 / 372.2 Mbps` | `744.7 / 392.0 Mbps` | `+3.1% / +5.3%` | `104.1` |
| | 3 节点 `CPU ms/MiB` | `20.33` | `19.26` | `-5.3%` | `105.6` |
| | 3 节点 `Allocs/MiB` | `5,940.7` | `1,877.6` | **`-68.4%`** | `316.4` *(PeakHeap `78.1`)* |
| **`B2_clean_h3_udp`** | `H3-UDP` 吞吐 | `133.82 Mbps` | `411.57 Mbps` *(复测 `511.6M`)* | **`+207.6%`** | `307.6` |
| | 3 节点 `CPU ms/MiB` | `139.87` | `43.04` | **`-69.2%`** | `325.0` |
| | 3 节点 `CSW/MiB` | `10,618.6` | `3,714.4` | **`-65.0%`** | `285.9` |
| | 3 节点 `Allocs/MiB` | `68,975.5` | `7,049.6` | **`-89.8%`** | `978.4` *(PeakHeap `75.1`)* |
| | `P95 RTT` | `1.06 ms` | `0.99 ms` | `-6.6%` | `106.7` |
| **`B3_wan_loss_fec`** | `101 / 104 / H3` | `52.6 / 45.8 / 50.5 Mbps` | `62.5 / 40.6 / 83.8 Mbps` | `H3 +66.1%` | `124.2` |
| | 3 节点 `CPU ms/MiB` | `99.02` | `86.81` | `-12.3%` | `114.1` |
| | 3 节点 `Allocs/MiB` | `45,331.6` | `20,910.7` | **`-53.9%`** | `216.8` *(PeakHeap `90.5`)* |
| | `P95 RTT` / `WireB` | `132.67 ms` / `1200B` | `124.84 ms` / `1200B` | `-5.9%` / 合规 | `106.3` |
| **`B4_cfs_half_core`** | `101 / 104 / H3` | `56.9 / 63.5 / 47.3 Mbps` | `77.9 / 63.3 / 91.7 Mbps` | `H3 +94.0%` | `142.9` |
| | 3 节点 `CPU ms/MiB` | `77.54` | `47.48` | **`-38.8%`** | `163.3` |
| | 3 节点 `CSW/MiB` | `5,070.6` | `3,117.7` | **`-38.5%`** | `162.6` |
| | 3 节点 `Allocs/MiB` | `38,294.9` | `8,686.2` | **`-77.3%`** | `440.9` *(PeakHeap `92.1`)* |
| | `P95 RTT` | `41.18 ms` | `36.21 ms` | `-12.1%` | `113.7` |
| **`B5_tight_sockbuf_256k`** | `101 / 104 / H3` | `54.8 / 80.9 / 38.3 Mbps` | `64.9 / 81.1 / 44.9 Mbps` | `+18.5% / +17.4%` | `113.3` |
| | 3 节点 `CPU ms/MiB` | `123.40` | `88.18` | **`-28.5%`** | `140.0` |
| | 3 节点 `Allocs/MiB` | `68,834.1` | `21,765.6` | **`-68.4%`** | `316.3` *(PeakHeap `102.6`)* |
| | `P95 RTT` | `51.44 ms` | `43.94 ms` | `-14.6%` | `117.1` |

### 4.3 `R1` 剖析暴露的下一阶段（`R2`）优化靶点

1. **压低 `PeakHeap` 峰值驻留（当前 `B1/B2/B3/B4` `peak_heap` 子分 `75.1–92.1`）**：
   - 根因：`FEC_TX_SLAB_BYTES` 与 `carve_bytes_mut` 采用 `64 KiB` 分块，在 `quinn-proto` 重传/发送队列驻留单个切片时会钉住整块 `64 KiB`；同时 128 槽 `RxBlockSlot` 预热 16 个分片缓冲约占 ~2 MiB。
   - 思路：收缩 Slab 分块至 `16 KiB`（在 `alloc_rate` 与 `peak_heap` 间取帕累托最优点），并在低损 `(8, 1)` 模式下按需分配/收缩空闲校验分片缓冲。
2. **削减内核 `sys%` 系统调用开销（当前 `B1_clean_tcp` 与 `B2_clean_h3_udp` `sys%` 占 `75%–90%`）**：
   - 根因：单包/小批 UDP 与 loopback TCP 读写在 `client-ingress` 和 `relay-edge` 上产生高频 `send`/`recv`/`epoll_ctl` 调用。
   - 思路：针对 `LocalProxyFacade` 减少无变化的 `reregister` 冗余检查、探索 `PlainMpls` 与内层 `ProxyClient/Server` 的批量收发与零额外回环直通。
