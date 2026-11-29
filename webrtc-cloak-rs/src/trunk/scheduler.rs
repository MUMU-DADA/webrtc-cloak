//! 共享跨境干线公平调度器（VIP 小包优先 + 非丢包 DRR）与上下行双向 Brutal 配额协同器。
//!
//! 设计原则（严格避免 Brutal 丢包正反馈死循环）：
//! 1. **永不以尾部丢包限速 Brutal**：Brutal 见到丢包会按 `1/(1-loss)` 反向加倍强发；因此由
//!    `TrunkBandwidthCoordinator` 统一按 `0.9 * B_trunk` 动态协同分配各活跃电路的 `(up_bps, down_bps)`
//!    配额，本地直写 `BrutalRateHandle` 并经内层 `CtrlRateUpdate` 帧同步至远端 `ProxyServer`；
//! 2. **两级优先级出队（VIP `< 300B` + DRR）**：同时挂载于入口上行干线与锚点中继下行干线，
//!    DNS / TCP SYN-ACK / TLS-REALITY 握手小包进入 VIP 队列（竞争态配 15% 带宽令牌上限防饿死大流，
//!    普通队列空时无限制直发），大包按 `label` 做赤字轮询（DRR），确保满载下载时交互流抖动 `< 2ms`。

use std::collections::{BTreeMap, VecDeque};
use std::time::{Duration, Instant};

/// 小包进入 VIP 队列的长度阈值（字节，覆盖 DNS、TCP SYN/ACK、QUIC ACK 与 TLS/REALITY 握手）。
pub const VIP_PACKET_MAX_LEN: usize = 300;
/// 存在大流竞争时，VIP 队列的带宽占比上限（15%，防恶意或异常小包风暴饿死普通大流）。
pub const VIP_SHARE_PCT: u64 = 15;
/// DRR 每轮基础赤字量子（字节，约 1 个满 MTU 帧）。
pub const DRR_BASE_QUANTUM_BYTES: u32 = 1500;
/// 共享干线默认聚合安全系数（90%，留 10% 吸收封装头与运营商抖动）。
pub const TRUNK_BUDGET_UTIL_PCT: u64 = 90;
/// 单电路最低保底带宽（1 Mbps），防止空闲待命流在突发首包时过度受限。
pub const CIRCUIT_MIN_FLOOR_BPS: u64 = 1_000_000;
/// 配额变更防抖最小比例阈值（15%）。
pub const QUOTA_HYSTERESIS_PCT: u64 = 15;
/// 配额变更最小下发冷却间隔（毫秒）。
pub const QUOTA_MIN_INTERVAL: Duration = Duration::from_millis(500);
/// 判定电路近期活跃的时间窗口（秒）。
pub const CIRCUIT_ACTIVE_WINDOW: Duration = Duration::from_secs(2);
/// 判定电路进入带宽竞争态的最小窗口流量阈值（64 KiB / 2s ≈ 256 kbps）：
/// 避免空闲电路的偶发 DNS / 心跳小包触发权重平分、无故砍掉主业务电路带宽。
pub const CIRCUIT_ACTIVE_BYTES_THRESHOLD: u64 = 64 * 1024;
/// 单标签普通队列安全内存上限（包数），仅作 OOM 熔断兜底而非限速手段。
/// 设为 8192（~10 MiB 熔断线）配合中继分片边收边发，彻底消除宿主机 CPU 抢占突发下的用户态头部丢包。
const MAX_QUEUED_PKTS_PER_LABEL: usize = 8192;
/// VIP 队列安全内存上限（包数）。
const MAX_VIP_QUEUED_PKTS: usize = 2048;

/// 两级优先级 + 赤字轮询（DRR）共享干线发包调度器。
///
/// 用于：
/// - `client-ingress` 跨境上行干线发送端（`router -> entry_relay`）；
/// - 锚点 `Relay`（如 `relay-edge`）跨境下行干线发送端（`entry_relay -> router`）。
pub struct TrunkFairScheduler {
    vip_queue: VecDeque<(u32, Vec<u8>)>,
    normal_queues: BTreeMap<u32, VecDeque<Vec<u8>>>,
    deficits: BTreeMap<u32, u32>,
    weights: BTreeMap<u32, u16>,
    rr_order: VecDeque<u32>,
    active_drr_label: Option<u32>,
    /// VIP 竞争态字节令牌余额（竞争态每发送 100B 普通流补充 ~17.6B 令牌，精确维持 15:85 比例）。
    vip_budget_bytes: i64,
    vip_max_burst_bytes: i64,
    pub vip_enqueued: u64,
    pub normal_enqueued: u64,
    pub vip_dequeued: u64,
    pub normal_dequeued: u64,
    pub oom_drops: u64,
}

impl Default for TrunkFairScheduler {
    fn default() -> Self {
        Self::new()
    }
}

impl TrunkFairScheduler {
    pub fn new() -> Self {
        Self {
            vip_queue: VecDeque::with_capacity(64),
            normal_queues: BTreeMap::new(),
            deficits: BTreeMap::new(),
            weights: BTreeMap::new(),
            rr_order: VecDeque::with_capacity(16),
            active_drr_label: None,
            vip_budget_bytes: 2400,
            vip_max_burst_bytes: 4800,
            vip_enqueued: 0,
            normal_enqueued: 0,
            vip_dequeued: 0,
            normal_dequeued: 0,
            oom_drops: 0,
        }
    }

    pub fn set_label_weight(&mut self, label: u32, weight: u16) {
        self.weights.insert(label, weight.max(1));
    }

    pub fn remove_label(&mut self, label: u32) {
        self.clear_label_queues(label);
        self.weights.remove(&label);
    }

    /// 清空指定 `label` 积压的待发报文但保留其配置权重（用于收到 `CIRCUIT_DOWN` 时丢弃死连接废包）。
    pub fn clear_label_queues(&mut self, label: u32) {
        self.normal_queues.remove(&label);
        self.deficits.remove(&label);
        if self.active_drr_label == Some(label) {
            self.active_drr_label = None;
        }
        self.rr_order.retain(|&l| l != label);
        self.vip_queue.retain(|(l, _)| *l != label);
    }

    /// 清空全部队列积压报文但保留已注册电路权重（用于外层干线断连期间防止囤积陈旧报文在重连瞬间抢发）。
    pub fn clear_all_queues(&mut self) {
        self.vip_queue.clear();
        self.normal_queues.clear();
        self.deficits.clear();
        self.rr_order.clear();
        self.active_drr_label = None;
        self.vip_budget_bytes = 2400;
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.vip_queue.is_empty() && self.active_drr_label.is_none() && self.rr_order.is_empty()
    }

    #[inline]
    #[allow(dead_code)]
    pub fn pending_len(&self) -> usize {
        self.vip_queue.len()
            + self
                .normal_queues
                .values()
                .map(VecDeque::len)
                .sum::<usize>()
    }

    /// 入队一个发往共享干线的内层封装报文（自动分流 `< 300B` 至 VIP 队列，其余进对应 `label` DRR 队列）。
    pub fn enqueue(&mut self, label: u32, pkt: Vec<u8>) {
        if pkt.is_empty() {
            return;
        }
        if pkt.len() < VIP_PACKET_MAX_LEN {
            if self.vip_queue.len() >= MAX_VIP_QUEUED_PKTS {
                self.vip_queue.pop_front();
                self.oom_drops += 1;
            }
            self.vip_queue.push_back((label, pkt));
            self.vip_enqueued += 1;
            return;
        }
        let was_empty = self
            .normal_queues
            .get(&label)
            .is_none_or(VecDeque::is_empty);
        let q = self
            .normal_queues
            .entry(label)
            .or_insert_with(|| VecDeque::with_capacity(32));
        if q.len() >= MAX_QUEUED_PKTS_PER_LABEL {
            q.pop_front();
            self.oom_drops += 1;
        }
        q.push_back(pkt);
        self.normal_enqueued += 1;
        if was_empty && self.active_drr_label != Some(label) {
            self.rr_order.push_back(label);
            self.deficits.entry(label).or_insert(0);
        }
    }

    /// 出队下一条待发报文：VIP 队列有余量（或无大流竞争时）优先出队，否则按标准 Shreedhar-Varghese DRR 公平轮询各 `label`。
    pub fn dequeue(&mut self) -> Option<(u32, Vec<u8>)> {
        let has_normal = self.active_drr_label.is_some() || !self.rr_order.is_empty();
        if !self.vip_queue.is_empty() && (!has_normal || self.vip_budget_bytes > 0) {
            if let Some((label, pkt)) = self.vip_queue.pop_front() {
                if has_normal {
                    self.vip_budget_bytes =
                        (self.vip_budget_bytes - pkt.len() as i64).max(-self.vip_max_burst_bytes);
                }
                self.vip_dequeued += 1;
                return Some((label, pkt));
            }
        }
        if let Some((label, pkt)) = self.dequeue_drr() {
            // 维持严格 15% : 85% 竞争比例：每发 normal_len 字节普通流量，给 VIP 补充 normal_len * 15 / 85 字节额度。
            let credit =
                ((pkt.len() as i64) * (VIP_SHARE_PCT as i64)) / (100 - VIP_SHARE_PCT as i64);
            self.vip_budget_bytes =
                (self.vip_budget_bytes + credit.max(1)).min(self.vip_max_burst_bytes);
            self.normal_dequeued += 1;
            return Some((label, pkt));
        }
        if let Some((label, pkt)) = self.vip_queue.pop_front() {
            self.vip_dequeued += 1;
            return Some((label, pkt));
        }
        None
    }

    fn dequeue_drr(&mut self) -> Option<(u32, Vec<u8>)> {
        // 1) 继续消费当前轮次内尚有剩余赤字额度的 active_drr_label（同轮次最多发 weight 倍量子）
        if let Some(label) = self.active_drr_label {
            if let Some(q) = self.normal_queues.get_mut(&label) {
                if let Some(front_len) = q.front().map(Vec::len) {
                    let deficit = self.deficits.entry(label).or_insert(0);
                    if *deficit as usize >= front_len {
                        let pkt = q.pop_front().unwrap();
                        *deficit -= pkt.len() as u32;
                        if q.is_empty() {
                            self.active_drr_label = None;
                            self.deficits.remove(&label);
                        }
                        return Some((label, pkt));
                    }
                    // 剩余赤字不足发下一个包：切至队尾等待下一轮补量子
                    self.active_drr_label = None;
                    self.rr_order.push_back(label);
                } else {
                    self.active_drr_label = None;
                    self.deficits.remove(&label);
                }
            } else {
                self.active_drr_label = None;
                self.deficits.remove(&label);
            }
        }

        // 2) 开启下一条队列的 DRR 轮次并授予 quantum = DRR_BASE_QUANTUM_BYTES * weight
        let max_spins = self.rr_order.len().saturating_mul(4).max(1);
        for _ in 0..max_spins {
            let label = self.rr_order.pop_front()?;
            let Some(q) = self.normal_queues.get_mut(&label) else {
                self.deficits.remove(&label);
                continue;
            };
            let Some(front_len) = q.front().map(Vec::len) else {
                self.deficits.remove(&label);
                continue;
            };
            let w = self.weights.get(&label).copied().unwrap_or(1) as u32;
            let quantum = DRR_BASE_QUANTUM_BYTES.saturating_mul(w);
            let deficit = self.deficits.entry(label).or_insert(0);
            *deficit = deficit.saturating_add(quantum);
            if *deficit as usize >= front_len {
                let pkt = q.pop_front().unwrap();
                *deficit -= pkt.len() as u32;
                if q.is_empty() {
                    self.deficits.remove(&label);
                } else {
                    self.active_drr_label = Some(label);
                }
                return Some((label, pkt));
            } else {
                self.rr_order.push_back(label);
            }
        }
        // 安全兜底：极端超长包直接出队首条防止死循环
        while let Some(label) = self.rr_order.pop_front() {
            if let Some(q) = self.normal_queues.get_mut(&label) {
                if let Some(pkt) = q.pop_front() {
                    self.deficits.insert(label, 0);
                    if !q.is_empty() {
                        self.rr_order.push_back(label);
                    } else {
                        self.deficits.remove(&label);
                    }
                    return Some((label, pkt));
                }
            }
        }
        None
    }
}

/// 单个电路在共享干线上的带宽需求与近期活跃态。
#[derive(Clone, Debug)]
struct CircuitQuotaEntry {
    weight: u16,
    min_up_bps: u64,
    min_down_bps: u64,
    max_up_bps: u64,
    max_down_bps: u64,
    last_active_at: Option<Instant>,
    window_started_at: Option<Instant>,
    window_bytes: u64,
    allocated_up_bps: u64,
    allocated_down_bps: u64,
}

/// 单电路最新协调配额（用于同步写本地 `BrutalRateHandle` 与远端 `CtrlRateUpdate`）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CircuitQuotaUpdate {
    pub label: u32,
    pub up_bps: u64,
    pub down_bps: u64,
}

/// 共享跨境干线上下行双向 Brutal 带宽协同分配器。
///
/// 保证同一时刻所有复用本干线的活跃电路总发包率满足：
/// `sum(up_bps) <= 0.9 * trunk_up_bps` 且 `sum(down_bps) <= 0.9 * trunk_down_bps`；
/// 空闲电路仅保留极小保底待命额度并自动把余量让渡给活跃电路，避免单干线内 Brutal 自相残杀。
pub struct TrunkBandwidthCoordinator {
    trunk_up_cap_bps: u64,
    trunk_down_cap_bps: u64,
    circuits: BTreeMap<u32, CircuitQuotaEntry>,
    last_rebalance_at: Option<Instant>,
}

impl TrunkBandwidthCoordinator {
    pub fn new(trunk_up_bps: u64, trunk_down_bps: u64) -> Self {
        let eff_up =
            (trunk_up_bps.saturating_mul(TRUNK_BUDGET_UTIL_PCT) / 100).max(CIRCUIT_MIN_FLOOR_BPS);
        let eff_down =
            (trunk_down_bps.saturating_mul(TRUNK_BUDGET_UTIL_PCT) / 100).max(CIRCUIT_MIN_FLOOR_BPS);
        Self {
            trunk_up_cap_bps: eff_up,
            trunk_down_cap_bps: eff_down,
            circuits: BTreeMap::new(),
            last_rebalance_at: None,
        }
    }

    pub fn effective_caps(&self) -> (u64, u64) {
        (self.trunk_up_cap_bps, self.trunk_down_cap_bps)
    }

    /// 当后续并发通道挂载了更高标称带宽时，单调上调共享干线总预算上限（消除 `[channels.*]` 字典序依赖）。
    pub fn raise_budget(&mut self, trunk_up_bps: u64, trunk_down_bps: u64) -> bool {
        let eff_up =
            (trunk_up_bps.saturating_mul(TRUNK_BUDGET_UTIL_PCT) / 100).max(CIRCUIT_MIN_FLOOR_BPS);
        let eff_down =
            (trunk_down_bps.saturating_mul(TRUNK_BUDGET_UTIL_PCT) / 100).max(CIRCUIT_MIN_FLOOR_BPS);
        let mut changed = false;
        if eff_up > self.trunk_up_cap_bps {
            self.trunk_up_cap_bps = eff_up;
            changed = true;
        }
        if eff_down > self.trunk_down_cap_bps {
            self.trunk_down_cap_bps = eff_down;
            changed = true;
        }
        changed
    }

    pub fn register_circuit(
        &mut self,
        label: u32,
        weight: u16,
        min_up_bps: u64,
        min_down_bps: u64,
        max_up_bps: u64,
        max_down_bps: u64,
    ) {
        self.circuits.insert(
            label,
            CircuitQuotaEntry {
                weight: weight.max(1),
                min_up_bps: min_up_bps.max(CIRCUIT_MIN_FLOOR_BPS),
                min_down_bps: min_down_bps.max(CIRCUIT_MIN_FLOOR_BPS),
                max_up_bps: max_up_bps.max(CIRCUIT_MIN_FLOOR_BPS),
                max_down_bps: max_down_bps.max(CIRCUIT_MIN_FLOOR_BPS),
                last_active_at: None,
                window_started_at: None,
                window_bytes: 0,
                allocated_up_bps: 0,
                allocated_down_bps: 0,
            },
        );
    }

    pub fn unregister_circuit(&mut self, label: u32) {
        self.circuits.remove(&label);
    }

    /// 显式标记指定电路为活跃（用于新挂载电路起步与单元测试）。
    #[inline]
    pub fn mark_active(&mut self, label: u32, now: Instant) {
        if let Some(c) = self.circuits.get_mut(&label) {
            c.last_active_at = Some(now);
            c.window_started_at = Some(now);
            c.window_bytes = CIRCUIT_ACTIVE_BYTES_THRESHOLD;
        }
    }

    /// 按真实字节量累计电路活跃度：仅当 2 秒窗口内流量达到 `CIRCUIT_ACTIVE_BYTES_THRESHOLD`（64 KiB）时
    /// 才计为带宽竞争活跃电路，避免后台 DNS / 心跳小包抢占主业务电路权重。
    #[inline]
    pub fn record_traffic(&mut self, label: u32, bytes: usize, now: Instant) {
        if let Some(c) = self.circuits.get_mut(&label) {
            let expired = c
                .window_started_at
                .is_none_or(|ws| now.saturating_duration_since(ws) > CIRCUIT_ACTIVE_WINDOW);
            if expired {
                c.window_started_at = Some(now);
                c.window_bytes = bytes as u64;
            } else {
                c.window_bytes = c.window_bytes.saturating_add(bytes as u64);
            }
            if c.window_bytes >= CIRCUIT_ACTIVE_BYTES_THRESHOLD {
                c.last_active_at = Some(now);
            }
        }
    }

    /// 计算各电路新配额；仅当变化超过 15% 迟滞（或首次初始化 / 强制刷新）且满足冷却时返回变更集。
    pub fn rebalance(&mut self, now: Instant, force: bool) -> Vec<CircuitQuotaUpdate> {
        if self.circuits.is_empty() {
            return Vec::new();
        }
        if !force {
            if let Some(last) = self.last_rebalance_at {
                if now.saturating_duration_since(last) < QUOTA_MIN_INTERVAL {
                    return Vec::new();
                }
            }
        }

        let active_flags: BTreeMap<u32, bool> = self
            .circuits
            .iter()
            .map(|(&l, c)| {
                let act = c
                    .last_active_at
                    .is_some_and(|ts| now.saturating_duration_since(ts) <= CIRCUIT_ACTIVE_WINDOW);
                (l, act)
            })
            .collect();
        let any_active = active_flags.values().any(|&a| a);

        let up_targets = Self::allocate_direction(
            self.trunk_up_cap_bps,
            &self.circuits,
            &active_flags,
            any_active,
            true,
        );
        let down_targets = Self::allocate_direction(
            self.trunk_down_cap_bps,
            &self.circuits,
            &active_flags,
            any_active,
            false,
        );

        // P1-6a: 只要任意一条电路跨越 15% 迟滞阈值（或首次分配 / 拓扑强制刷新），
        // 必须原子同步下发所有目标值发生变化的电路，确保全局总和严格维持 `sum <= 0.9 * B_trunk`！
        let any_exceeds = force
            || self.circuits.iter().any(|(&label, c)| {
                let new_up = up_targets[&label];
                let new_down = down_targets[&label];
                c.allocated_up_bps == 0
                    || c.allocated_down_bps == 0
                    || pct_diff_exceeds(c.allocated_up_bps, new_up, QUOTA_HYSTERESIS_PCT)
                    || pct_diff_exceeds(c.allocated_down_bps, new_down, QUOTA_HYSTERESIS_PCT)
            });
        if !any_exceeds {
            return Vec::new();
        }

        let mut updates = Vec::new();
        for (&label, c) in self.circuits.iter_mut() {
            let new_up = up_targets[&label];
            let new_down = down_targets[&label];
            if c.allocated_up_bps != new_up || c.allocated_down_bps != new_down {
                c.allocated_up_bps = new_up;
                c.allocated_down_bps = new_down;
                updates.push(CircuitQuotaUpdate {
                    label,
                    up_bps: new_up,
                    down_bps: new_down,
                });
            }
        }
        if !updates.is_empty() {
            self.last_rebalance_at = Some(now);
        }
        updates
    }

    fn allocate_direction(
        total_cap: u64,
        circuits: &BTreeMap<u32, CircuitQuotaEntry>,
        active_flags: &BTreeMap<u32, bool>,
        any_active: bool,
        is_up: bool,
    ) -> BTreeMap<u32, u64> {
        let mut out = BTreeMap::new();
        let mut reserved_idle = 0u64;
        let mut active_weight_sum = 0u64;

        // 空闲电路（当存在其他活跃流时）让渡大头带宽，仅保留 min_bps 与单干线 10% 的较小值作为待命起步额度
        let idle_cap = (total_cap / 10).max(CIRCUIT_MIN_FLOOR_BPS);
        for (&label, c) in circuits {
            let is_act = !any_active || active_flags[&label];
            if is_act {
                active_weight_sum += c.weight as u64;
            } else {
                let min_b = if is_up { c.min_up_bps } else { c.min_down_bps };
                let max_b = if is_up { c.max_up_bps } else { c.max_down_bps };
                let r = min_b.min(idle_cap).min(max_b).max(CIRCUIT_MIN_FLOOR_BPS);
                out.insert(label, r);
                reserved_idle = reserved_idle.saturating_add(r);
            }
        }

        let remaining = total_cap
            .saturating_sub(reserved_idle)
            .max(CIRCUIT_MIN_FLOOR_BPS);
        let _ = active_weight_sum;
        // 注水法（water-filling）按权重分配并回收被 `max_b` 截断的富余带宽，确保零预算浪费
        let mut uncapped: Vec<u32> = circuits
            .keys()
            .copied()
            .filter(|l| !any_active || active_flags[l])
            .collect();
        let mut rem = remaining;
        while !uncapped.is_empty() {
            let denom: u64 = uncapped
                .iter()
                .map(|l| circuits[l].weight as u64)
                .sum::<u64>()
                .max(1);
            let mut newly_capped = Vec::new();
            for &label in &uncapped {
                let c = &circuits[&label];
                let max_b = if is_up { c.max_up_bps } else { c.max_down_bps };
                let share = ((rem as u128 * c.weight as u128) / denom as u128) as u64;
                if share >= max_b {
                    let val = max_b.max(CIRCUIT_MIN_FLOOR_BPS);
                    out.insert(label, val);
                    rem = rem.saturating_sub(val);
                    newly_capped.push(label);
                }
            }
            if newly_capped.is_empty() {
                for &label in &uncapped {
                    let c = &circuits[&label];
                    let max_b = if is_up { c.max_up_bps } else { c.max_down_bps };
                    let share = ((rem as u128 * c.weight as u128) / denom as u128) as u64;
                    let clamped = share.min(max_b).max(CIRCUIT_MIN_FLOOR_BPS);
                    out.insert(label, clamped);
                }
                break;
            }
            uncapped.retain(|l| !newly_capped.contains(l));
        }
        out
    }
}

#[inline]
fn pct_diff_exceeds(old: u64, new: u64, pct: u64) -> bool {
    if old == 0 {
        return true;
    }
    let diff = old.abs_diff(new);
    diff.saturating_mul(100) >= old.saturating_mul(pct)
}
