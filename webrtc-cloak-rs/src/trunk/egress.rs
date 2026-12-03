//! 共享干线出口适配器（正向直连出口 + 反向动态重新并网 `ReverseRehomingSupervisor`）。
//!
//! 两种出口运行形态共用同一套 A2-Lite PFS `ProxyServerEngine` 业务栈：
//! 1. **正向干线出口（`run_trunk_exit_forward`）**：运行在具备公网入站口的 `Edge`（如 `exit-fwd-a` / `exit-fwd-b`），
//!    单 `:19643` 端口终结来自不同中继（`relay-a` / `relay-b`）的外层 SRTP 干线，按 `0xFFFB` `label` 分发至
//!    对应 A2-Lite `ProxyServerEngine` 并原路回送；
//! 2. **反向动态重新并网出口（`run_trunk_exit_reverse_rehoming`）**：运行在反向穿透 `Edge`（如 `exit-rev`），
//!    平时仅维持 **1 条**活跃反向干线至当前宿主公网 `Relay`；当感知到当前宿主：
//!    - **失联**（建链超时、外层 DPD 断线或心跳沉默超过 `anchor_loss_timeout`），或
//!    - **脱离节点网络**（宿主在 `TRUNK_OP_MESH_HEARTBEAT` 中回报 `reachable_relays == 0` 持续超过 `mesh_detach_timeout`）
//!
//!    满足任一条件即自动依据已知公网 `Relay` 名单切换下一个健康且在网的中继，重新建立反向隧道并网！

use super::plain::PlainMplsClient;
use super::{
    decode_mesh_heartbeat, decode_peer_hello_ack, encode_peer_hello_with_nonce, TrunkFrameSink,
};
use crate::client::{ClientConfig, ClientWorker};
use crate::constants::PortableAtomicU64 as AtomicU64;
#[cfg(unix)]
use crate::constants::SHUTDOWN_PIPE_TOKEN;
use crate::constants::{
    outer_udp_hdr_len, worker_udp_write_buf_len, SharedPoll, LISTEN_TOKEN, MIO_EVENTS_CAP,
    WAKE_TOKEN, WORKER_QUIET_STOP_POLL_MS,
};
use crate::protocol::{
    build_dimpl_config_pool_for, detect_cpu_accel, is_shutdown_requested, register_shutdown_poll,
};
use crate::proxy::{A2LiteConfig, AclConfig, FineTimer, ProxyServerEngine, PROXY_TIMER_TOKEN};
use crate::server::{SeenTxidCache, ServerConfig, ServerHook, ServerWorker, SharedV4Registry};
use crate::udp_batch::UdpSendBatch;
use bytes::BytesMut;
use mio::{Events, Poll, Token, Waker};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// 出口侧单条 `label` 对应的业务电路配置（支持 A2-Lite 真 PFS + 独立 CIDR ACL 与双向 Brutal 上限）。
#[derive(Clone)]
pub struct TrunkExitCircuitSpec {
    pub label: u32,
    pub max_up_bps: u64,
    pub max_down_bps: u64,
    pub acl: AclConfig,
    pub proxy_mtu: Option<u16>,
    pub high_bdp: bool,
    pub a2lite: Option<A2LiteConfig>,
}

/// 反向模式出口已知的候选公网 `Relay` 宿主配置。
#[derive(Clone)]
pub struct ReverseAnchorConfig {
    pub relay_id: String,
    pub client: ClientConfig,
    /// 为 `true` 时使用海外纯 MPLS 轻量化干线（零外层加解密；仅限 `OVERSEAS ↔ OVERSEAS`）。
    pub plain_mpls: bool,
}

/// 出口端按需动态增/改/删电路指令（收到合法双签 `CircuitSetupReq` 时零重启热挂新 label + A2-Lite 电路）。
pub enum TrunkExitOp {
    UpsertCircuit(Box<TrunkExitCircuitSpec>),
    RemoveCircuit(u32),
}

/// 跨线程出口电路热插拔控制句柄（供 `NodeDaemon` / `NodeController` 动态挂载业务电路）。
pub struct TrunkExitHandle {
    ops: Mutex<VecDeque<TrunkExitOp>>,
    waker: Mutex<Option<Arc<Waker>>>,
    active_labels: Mutex<BTreeSet<u32>>,
}

impl TrunkExitHandle {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            ops: Mutex::new(VecDeque::new()),
            waker: Mutex::new(None),
            active_labels: Mutex::new(BTreeSet::new()),
        })
    }

    pub fn upsert_circuit(&self, spec: TrunkExitCircuitSpec) {
        if let Ok(mut q) = self.ops.lock() {
            q.push_back(TrunkExitOp::UpsertCircuit(Box::new(spec)));
        }
        self.wake();
    }

    pub fn remove_circuit(&self, label: u32) {
        if let Ok(mut q) = self.ops.lock() {
            q.push_back(TrunkExitOp::RemoveCircuit(label));
        }
        self.wake();
    }

    pub fn has_label(&self, label: u32) -> bool {
        self.active_labels
            .lock()
            .map(|g| g.contains(&label))
            .unwrap_or(false)
    }

    pub(super) fn record_label(&self, label: u32) {
        if let Ok(mut g) = self.active_labels.lock() {
            g.insert(label);
        }
    }

    pub(super) fn forget_label(&self, label: u32) {
        if let Ok(mut g) = self.active_labels.lock() {
            g.remove(&label);
        }
    }

    pub(super) fn attach_waker(&self, w: Arc<Waker>) {
        if let Ok(mut g) = self.waker.lock() {
            *g = Some(w);
        }
    }

    fn wake(&self) {
        if let Ok(g) = self.waker.lock() {
            if let Some(ref w) = *g {
                let _ = w.wake();
            }
        }
    }

    pub(super) fn drain_ops(&self) -> Vec<TrunkExitOp> {
        if let Ok(mut q) = self.ops.lock() {
            q.drain(..).collect()
        } else {
            Vec::new()
        }
    }
}

/// 正向干线出口配置。
#[derive(Clone)]
pub struct TrunkExitForwardConfig {
    pub server: ServerConfig,
    pub circuits: Vec<TrunkExitCircuitSpec>,
    /// 为 `true` 时同端口同时接受海外 Plain MPLS 入站干线（仅限海外节点）。
    pub plain_mpls_ingress: bool,
    pub exit_handle: Option<Arc<TrunkExitHandle>>,
    pub stop: Option<Arc<AtomicBool>>,
    pub quiet: bool,
}

/// 反向动态重新并网出口配置（平时严格只连 1 个宿主 Relay，失联或脱网自动换中继并网）。
#[derive(Clone)]
pub struct TrunkExitReverseConfig {
    pub node_id: String,
    /// 已知公网中继候选列表（按优先级排列，至少 1 个；断链或脱网时按序轮换探测并网）。
    pub anchors: Vec<ReverseAnchorConfig>,
    pub circuits: Vec<TrunkExitCircuitSpec>,
    /// 宿主直连失联 / 心跳静默触发重选的超时时长（生产推荐 3s，测试可缩短至 400ms）。
    pub anchor_loss_timeout: Duration,
    /// 宿主回报脱离节点网络（`reachable_relays == 0`）持续该时长后触发换宿重并网。
    pub mesh_detach_timeout: Duration,
    /// 注册重试间隔（发送 `TRUNK_OP_PEER_HELLO` 直到收到 `PEER_HELLO_ACK`）。
    pub hello_retry_interval: Duration,
    pub exit_handle: Option<Arc<TrunkExitHandle>>,
    pub stop: Option<Arc<AtomicBool>>,
    pub quiet: bool,
}

/// 反向动态重新并网运行时可观测状态（供监控/诊断与集成测试断言）。
pub struct ReverseRehomingStatus {
    current_anchor: Mutex<String>,
    pub registered: Arc<AtomicBool>,
    pub rehome_count: Arc<AtomicU64>,
    pub last_reachable_relays: Arc<AtomicU8>,
}

impl ReverseRehomingStatus {
    pub fn new(initial_anchor: impl Into<String>) -> Arc<Self> {
        Arc::new(Self {
            current_anchor: Mutex::new(initial_anchor.into()),
            registered: Arc::new(AtomicBool::new(false)),
            rehome_count: Arc::new(AtomicU64::new(0)),
            last_reachable_relays: Arc::new(AtomicU8::new(0)),
        })
    }

    pub fn current_anchor_id(&self) -> String {
        self.current_anchor
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    fn set_current_anchor(&self, id: &str) {
        if let Ok(mut g) = self.current_anchor.lock() {
            *g = id.to_string();
        }
    }
}

/// 单条本地出口电路保留的回收报文缓冲池上限（~384 KiB 上界），消除稳态逐包堆分配/释放。
const MAX_EXIT_PKT_POOL: usize = 256;
const EXIT_PKT_BUF_CAP: usize = 1536;

pub(super) enum ExitCircuitInbound {
    PacketBatch(Vec<(SocketAddr, BytesMut)>),
    ResetConnections,
    Shutdown,
}

pub(super) struct ExitCircuitOutbound {
    pub(super) label: u32,
    pub(super) pkt: Vec<u8>,
}

pub(super) struct RunningExitCircuit {
    pub(super) tx: mpsc::Sender<ExitCircuitInbound>,
    pub(super) recycle_tx: mpsc::Sender<Vec<Vec<u8>>>,
    pub(super) waker: Arc<Waker>,
    in_wake_pending: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    #[cfg(test)]
    pub(super) last_down_rate_bps: Arc<AtomicU64>,
    handle: Option<JoinHandle<()>>,
}

impl RunningExitCircuit {
    #[inline]
    pub(super) fn wake_if_needed(&self) {
        if !self.in_wake_pending.swap(true, Ordering::AcqRel) {
            let _ = self.waker.wake();
        }
    }

    pub(super) fn shutdown(mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = self.tx.send(ExitCircuitInbound::Shutdown);
        let _ = self.waker.wake();
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }

    /// 异步非阻塞通知电路线程退出（绝不在单线程干线主事件循环中同步 `join` 等待 DNS 线程池）。
    pub(super) fn shutdown_background(mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = self.tx.send(ExitCircuitInbound::Shutdown);
        let _ = self.waker.wake();
        drop(self.handle.take());
    }
}

/// 测试辅助句柄：暴露出口端每条电路最新生效的下行 Brutal 速率（验证 `CtrlRateUpdate` 远端生效）与活跃 QUIC 连接数。
#[derive(Default)]
pub struct TrunkExitMetrics {
    pub down_rate_bps_by_label: Mutex<BTreeMap<u32, Arc<AtomicU64>>>,
    #[cfg(test)]
    pub active_conns_by_label: Mutex<BTreeMap<u32, Arc<std::sync::atomic::AtomicUsize>>>,
}

impl TrunkExitMetrics {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    #[cfg(test)]
    pub fn down_rate_bps(&self, label: u32) -> Option<u64> {
        self.down_rate_bps_by_label
            .lock()
            .ok()?
            .get(&label)
            .map(|v| v.load(Ordering::Acquire))
    }

    #[cfg(test)]
    pub fn active_conn_count(&self, label: u32) -> Option<usize> {
        self.active_conns_by_label
            .lock()
            .ok()?
            .get(&label)
            .map(|v| v.load(Ordering::Acquire))
    }
}

/// 为单条干线业务电路生成跨外层会话轮换（0ms MBB）稳定不变的合成虚拟对端地址：
/// 仅由 `label` 唯一确定，绝不绑定外层 `ServerWorker` 会话 `Token`，
/// 确保外层 DTLS/SRTP 0ms MBB 切换新 `Token` 时，内层 `quinn-proto`（`migration(false)`）
/// 看到的 `remote` 恒定不变、实现真正 0 丢包 0 断流无缝切换。
pub(super) fn flow_addr_for_label(label: u32) -> SocketAddr {
    let hi = ((label >> 16) & 0xffff) as u16;
    let lo = (label & 0xffff) as u16;
    let ip = Ipv6Addr::new(0xfd00, 0x7265, 0, 0, 1, hi, lo, 1);
    SocketAddr::new(IpAddr::V6(ip), 1)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn spawn_exit_circuit_thread(
    spec: TrunkExitCircuitSpec,
    outer_addr: SocketAddr,
    outer_psk: &[u8],
    wan_mtu: usize,
    out_tx: mpsc::Sender<Vec<ExitCircuitOutbound>>,
    parent_waker: Arc<Waker>,
    parent_wake_pending: Arc<AtomicBool>,
    metrics: Option<Arc<TrunkExitMetrics>>,
) -> std::io::Result<RunningExitCircuit> {
    let (in_tx, in_rx) = mpsc::channel::<ExitCircuitInbound>();
    let (recycle_tx, recycle_rx) = mpsc::channel::<Vec<Vec<u8>>>();
    let in_wake_pending = Arc::new(AtomicBool::new(false));
    let in_wake_pending_c = Arc::clone(&in_wake_pending);
    let stop = Arc::new(AtomicBool::new(false));
    let stop_c = Arc::clone(&stop);
    let label = spec.label;
    let mut seed_hasher = Sha256::new();
    seed_hasher.update(b"cloak-trunk-exit-seed-v1:");
    seed_hasher.update(outer_psk);
    seed_hasher.update(label.to_be_bytes());
    let server_seed: [u8; 32] = seed_hasher.finalize().into();
    let rate_obs = Arc::new(AtomicU64::new(spec.max_down_bps));
    #[cfg(test)]
    let conn_obs = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    if let Some(ref m) = metrics {
        if let Ok(mut g) = m.down_rate_bps_by_label.lock() {
            g.insert(label, Arc::clone(&rate_obs));
        }
        #[cfg(test)]
        if let Ok(mut g) = m.active_conns_by_label.lock() {
            g.insert(label, Arc::clone(&conn_obs));
        }
    }
    let rate_obs_c = Arc::clone(&rate_obs);
    #[cfg(test)]
    let conn_obs_c = Arc::clone(&conn_obs);

    let (waker_tx, waker_rx) = mpsc::channel::<std::io::Result<Arc<Waker>>>();

    let handle = thread::Builder::new()
        .name(format!("trunk-exit-{}", label))
        .spawn(move || {
            let poll_res = Poll::new();
            let Ok(mut poll) = poll_res else {
                let _ = waker_tx.send(Err(poll_res.unwrap_err()));
                return;
            };
            let waker = match Waker::new(poll.registry(), WAKE_TOKEN) {
                Ok(w) => Arc::new(w),
                Err(e) => {
                    let _ = waker_tx.send(Err(e));
                    return;
                }
            };
            let mut fine_timer = FineTimer::new(poll.registry());
            let shared_poll = match poll.registry().try_clone() {
                Ok(r) => SharedPoll::new(r),
                Err(e) => {
                    let _ = waker_tx.send(Err(e));
                    return;
                }
            };
            let mut engine = match ProxyServerEngine::new_for_trunk_with_seed(
                shared_poll,
                Arc::clone(&waker),
                outer_addr,
                wan_mtu,
                spec.proxy_mtu,
                spec.high_bdp,
                spec.max_up_bps,
                spec.max_down_bps,
                spec.acl.clone(),
                spec.a2lite.clone(),
                Some(&server_seed),
            ) {
                Ok(e) => e,
                Err(e) => {
                    let _ = waker_tx.send(Err(e));
                    return;
                }
            };
            let _ = waker_tx.send(Ok(Arc::clone(&waker)));

            let mut last_gc = Instant::now();
            let mut events = Events::with_capacity(MIO_EVENTS_CAP);
            let mut free_bufs: Vec<Vec<u8>> = Vec::with_capacity(MAX_EXIT_PKT_POOL);

            while !stop_c.load(Ordering::Acquire) {
                in_wake_pending_c.store(false, Ordering::Release);
                let mut should_exit = false;
                while let Ok(msg) = in_rx.try_recv() {
                    match msg {
                        ExitCircuitInbound::PacketBatch(pkts) => {
                            for (flow_addr, pkt) in pkts {
                                engine.feed_trunk_rx_bytes(flow_addr, pkt);
                            }
                        }
                        ExitCircuitInbound::ResetConnections => {
                            engine.on_outer_flow_closed(flow_addr_for_label(label));
                        }
                        ExitCircuitInbound::Shutdown => {
                            should_exit = true;
                            break;
                        }
                    }
                }
                if should_exit || stop_c.load(Ordering::Acquire) {
                    break;
                }

                // 无锁回收消费端归还的报文缓冲（不触发额外 eventfd 唤醒）
                while let Ok(mut returned) = recycle_rx.try_recv() {
                    for mut b in returned.drain(..) {
                        if free_bufs.len() < MAX_EXIT_PKT_POOL {
                            b.clear();
                            free_bufs.push(b);
                        }
                    }
                }

                let now = Instant::now();
                let mut out_batch: Vec<ExitCircuitOutbound> = Vec::new();
                let wait = engine.drive_trunk(now, &mut |_flow_addr, pkt, _t| {
                    if out_batch.is_empty() {
                        out_batch.reserve(32);
                    }
                    let mut buf = free_bufs
                        .pop()
                        .unwrap_or_else(|| Vec::with_capacity(EXIT_PKT_BUF_CAP.max(pkt.len())));
                    buf.clear();
                    buf.extend_from_slice(pkt);
                    out_batch.push(ExitCircuitOutbound { label, pkt: buf });
                });
                if !out_batch.is_empty()
                    && out_tx.send(out_batch).is_ok()
                    && !parent_wake_pending.swap(true, Ordering::AcqRel)
                {
                    let _ = parent_waker.wake();
                }

                #[cfg(test)]
                {
                    if let Some(&bps_bytes) = engine.active_down_rates_bytes_per_sec().first() {
                        rate_obs_c.store(bps_bytes.saturating_mul(8), Ordering::Release);
                    }
                    conn_obs_c.store(engine.active_conn_count(), Ordering::Release);
                }
                #[cfg(not(test))]
                let _ = &rate_obs_c;

                if now.duration_since(last_gc) >= Duration::from_secs(2) {
                    last_gc = now;
                    engine.gc_trunk_timers(now);
                }

                let wait = wait.min(Duration::from_millis(WORKER_QUIET_STOP_POLL_MS));
                if let Err(e) = fine_timer.arm_and_poll(&mut poll, &mut events, wait) {
                    if e.kind() == ErrorKind::Interrupted {
                        continue;
                    }
                    break;
                }
                if stop_c.load(Ordering::Acquire) {
                    break;
                }
                let now = Instant::now();
                for ev in events.iter() {
                    let tok = ev.token();
                    if tok == WAKE_TOKEN {
                        engine.handle_trunk_dns_wake(now);
                        continue;
                    }
                    if tok == PROXY_TIMER_TOKEN {
                        fine_timer.drain();
                        continue;
                    }
                    engine.handle_trunk_poll_event(ev, now);
                }
            }
            engine.shutdown_trunk();
        })?;

    let waker = waker_rx
        .recv()
        .map_err(|_| std::io::Error::other("trunk exit circuit thread aborted during init"))??;
    Ok(RunningExitCircuit {
        tx: in_tx,
        recycle_tx,
        waker,
        in_wake_pending,
        stop,
        #[cfg(test)]
        last_down_rate_bps: rate_obs,
        handle: Some(handle),
    })
}

struct ExitRxCollector {
    packets: Vec<(Token, u32, BytesMut)>,
    rx_slab: BytesMut,
    ctrl_frames: Vec<(Token, Vec<u8>)>,
    handovers: Vec<(Token, Token)>,
}

impl ExitRxCollector {
    fn new() -> Self {
        Self {
            packets: Vec::with_capacity(64),
            rx_slab: BytesMut::with_capacity(64 * 1024),
            ctrl_frames: Vec::with_capacity(8),
            handovers: Vec::with_capacity(4),
        }
    }
}

impl TrunkFrameSink for ExitRxCollector {
    fn on_trunk_data(&mut self, tok: Token, label: u32, payload: &[u8], _now: Instant) -> bool {
        let bm = crate::proxy::carve_bytes_mut(&mut self.rx_slab, payload);
        self.packets.push((tok, label, bm));
        true
    }

    fn on_trunk_ctrl(&mut self, tok: Token, payload: &[u8], _now: Instant) {
        self.ctrl_frames.push((tok, payload.to_vec()));
    }

    fn on_trunk_handover(&mut self, old_tok: Token, new_tok: Token) {
        self.handovers.push((old_tok, new_tok));
    }
}

/// 启动正向干线出口适配器（如 `exit-fwd-a` / `exit-fwd-b`，支持多路 A2-Lite `label` 共用单一 `:19643` 端口）。
pub fn run_trunk_exit_forward(
    mut cfg: TrunkExitForwardConfig,
    metrics: Option<Arc<TrunkExitMetrics>>,
) -> std::io::Result<()> {
    let quiet = cfg.quiet || cfg.server.quiet;
    let stop = cfg.stop.clone().or_else(|| cfg.server.stop.clone());
    cfg.server.workers = 1;

    let cpu = detect_cpu_accel();
    let dtls_pool = build_dimpl_config_pool_for(
        cfg.server.cipher_pref,
        &cpu,
        false,
        cfg.server.wan_mtu,
        outer_udp_hdr_len(cfg.server.listen_addr),
    );

    let mut poll = Poll::new()?;
    register_shutdown_poll(&poll, quiet, stop.is_some());
    let waker = Arc::new(Waker::new(poll.registry(), WAKE_TOKEN)?);
    let shared_poll = SharedPoll::new(poll.registry().try_clone()?);

    let seen_txids = Arc::new(Mutex::new(SeenTxidCache::new()));
    let registry = Arc::new(SharedV4Registry::new(1));
    let mut server = ServerWorker::new_for_relay(
        0,
        cfg.server.clone(),
        false,
        dtls_pool,
        seen_txids,
        registry,
        shared_poll,
        None,
    )?;
    server.set_persistent_tunnel(true);
    server.set_plain_mpls_enabled(cfg.plain_mpls_ingress);

    let (out_tx, out_rx) = mpsc::channel::<Vec<ExitCircuitOutbound>>();
    let out_wake_pending = Arc::new(AtomicBool::new(false));
    let exit_handle = cfg.exit_handle.clone();
    if let Some(ref eh) = exit_handle {
        eh.attach_waker(Arc::clone(&waker));
    }
    let mut circuits: BTreeMap<u32, RunningExitCircuit> = BTreeMap::new();
    for spec in cfg.circuits {
        let label = spec.label;
        let rc = spawn_exit_circuit_thread(
            spec,
            cfg.server.listen_addr,
            &cfg.server.psk,
            cfg.server.wan_mtu,
            out_tx.clone(),
            Arc::clone(&waker),
            Arc::clone(&out_wake_pending),
            metrics.clone(),
        )?;
        circuits.insert(label, rc);
        if let Some(ref eh) = exit_handle {
            eh.record_label(label);
        }
    }

    let mut tok_by_label: std::collections::HashMap<u32, Token> = std::collections::HashMap::new();
    let mut events = Events::with_capacity(MIO_EVENTS_CAP);
    let mut collector = ExitRxCollector::new();
    let mut tx_batch = UdpSendBatch::new(64, worker_udp_write_buf_len(cfg.server.wan_mtu));

    let drain_out_batched = |out_rx: &mpsc::Receiver<Vec<ExitCircuitOutbound>>,
                             out_wake_pending: &AtomicBool,
                             circuits: &BTreeMap<u32, RunningExitCircuit>,
                             tok_by_label: &std::collections::HashMap<u32, Token>,
                             server: &mut ServerWorker,
                             tx_batch: &mut UdpSendBatch,
                             now: Instant| {
        out_wake_pending.store(false, Ordering::Release);
        let mut active_tok: Option<Token> = None;
        let mut recycle_by_label: BTreeMap<u32, Vec<Vec<u8>>> = BTreeMap::new();
        while let Ok(out_batch) = out_rx.try_recv() {
            if out_batch.is_empty() {
                continue;
            }
            let batch_label = out_batch[0].label;
            if let Some(&tok) = tok_by_label.get(&batch_label) {
                if let Some(prev_tok) = active_tok {
                    if prev_tok != tok {
                        let _ = server.flush_reverse_data_batch(tx_batch, prev_tok, now);
                    }
                }
                let _ = server.enqueue_reverse_batch_for_tok(
                    tok,
                    out_batch.iter().map(|o| (o.label, o.pkt.as_slice())),
                    tx_batch,
                    now,
                );
                active_tok = Some(tok);
            }
            if circuits.contains_key(&batch_label) {
                let entry = recycle_by_label
                    .entry(batch_label)
                    .or_insert_with(|| Vec::with_capacity(out_batch.len()));
                entry.extend(out_batch.into_iter().map(|o| o.pkt));
            }
        }
        if let Some(tok) = active_tok {
            let _ = server.flush_reverse_data_batch(tx_batch, tok, now);
        }
        for (lbl, recycled) in recycle_by_label {
            if let Some(rc) = circuits.get(&lbl) {
                let _ = rc.recycle_tx.send(recycled);
            }
        }
    };

    loop {
        if is_shutdown_requested(stop.as_ref(), quiet) {
            break;
        }
        // 处理动态按需热插拔业务电路指令（由双签 CircuitSetupReq 驱动，零重启生效）
        if let Some(ref eh) = exit_handle {
            for op in eh.drain_ops() {
                match op {
                    TrunkExitOp::UpsertCircuit(spec) => {
                        let label = spec.label;
                        if let Some(old) = circuits.remove(&label) {
                            old.shutdown_background();
                        }
                        if let Ok(rc) = spawn_exit_circuit_thread(
                            *spec,
                            cfg.server.listen_addr,
                            &cfg.server.psk,
                            cfg.server.wan_mtu,
                            out_tx.clone(),
                            Arc::clone(&waker),
                            Arc::clone(&out_wake_pending),
                            metrics.clone(),
                        ) {
                            circuits.insert(label, rc);
                            eh.record_label(label);
                        }
                    }
                    TrunkExitOp::RemoveCircuit(label) => {
                        if let Some(old) = circuits.remove(&label) {
                            old.shutdown_background();
                        }
                        tok_by_label.remove(&label);
                        eh.forget_label(label);
                    }
                }
            }
        }
        let now = Instant::now();
        collector.packets.clear();
        collector.ctrl_frames.clear();
        collector.handovers.clear();
        let mut wait = server.process_timers_with(now, Some(ServerHook::Trunk(&mut collector)));
        for (old_tok, new_tok) in collector.handovers.drain(..) {
            for t in tok_by_label.values_mut() {
                if *t == old_tok {
                    *t = new_tok;
                }
            }
        }
        if !tok_by_label.is_empty() {
            let mut dead_labels = Vec::new();
            tok_by_label.retain(|&label, &mut tok| {
                if server.is_token_ready(tok) {
                    true
                } else {
                    dead_labels.push(label);
                    false
                }
            });
            for label in dead_labels {
                if let Some(rc) = circuits.get(&label) {
                    let _ = rc.tx.send(ExitCircuitInbound::ResetConnections);
                    rc.wake_if_needed();
                }
            }
        }

        drain_out_batched(
            &out_rx,
            &out_wake_pending,
            &circuits,
            &tok_by_label,
            &mut server,
            &mut tx_batch,
            now,
        );

        let quiet_cap = Duration::from_millis(WORKER_QUIET_STOP_POLL_MS);
        if stop.is_some() && quiet && wait > quiet_cap {
            wait = quiet_cap;
        }
        if wait > Duration::from_millis(50) {
            wait = Duration::from_millis(50);
        }

        if let Err(e) = poll.poll(&mut events, Some(wait)) {
            if e.kind() == ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        if is_shutdown_requested(stop.as_ref(), quiet) {
            break;
        }

        let now = Instant::now();
        collector.packets.clear();
        collector.ctrl_frames.clear();
        collector.handovers.clear();
        for ev in events.iter() {
            let tok = ev.token();
            #[cfg(unix)]
            if tok == SHUTDOWN_PIPE_TOKEN {
                continue;
            }
            if tok == WAKE_TOKEN {
                continue;
            }
            if tok == LISTEN_TOKEN {
                server.handle_listen_readable_with(now, Some(ServerHook::Trunk(&mut collector)));
            }
        }
        for (old_tok, new_tok) in collector.handovers.drain(..) {
            for t in tok_by_label.values_mut() {
                if *t == old_tok {
                    *t = new_tok;
                }
            }
        }

        if !collector.packets.is_empty() {
            let mut per_label: BTreeMap<u32, Vec<(SocketAddr, BytesMut)>> = BTreeMap::new();
            for (tok, label, pkt) in collector.packets.drain(..) {
                tok_by_label.insert(label, tok);
                let flow_addr = flow_addr_for_label(label);
                if circuits.contains_key(&label) {
                    per_label
                        .entry(label)
                        .or_insert_with(|| Vec::with_capacity(16))
                        .push((flow_addr, pkt));
                }
            }
            for (label, batch) in per_label {
                if let Some(rc) = circuits.get(&label) {
                    if rc.tx.send(ExitCircuitInbound::PacketBatch(batch)).is_ok() {
                        rc.wake_if_needed();
                    }
                }
            }
        }

        drain_out_batched(
            &out_rx,
            &out_wake_pending,
            &circuits,
            &tok_by_label,
            &mut server,
            &mut tx_batch,
            now,
        );
    }

    for (_, rc) in circuits {
        #[cfg(test)]
        let _ = &rc.last_down_rate_bps;
        rc.shutdown();
    }
    server.graceful_shutdown_all();
    Ok(())
}

enum ReverseAnchorTransport {
    Srtp(Box<ClientWorker>),
    Plain(Box<PlainMplsClient>),
}

impl ReverseAnchorTransport {
    fn process_timers(&mut self, tunnel_key: SocketAddr, now: Instant) -> Duration {
        match self {
            Self::Srtp(w) => {
                w.ensure_persistent_tunnel(tunnel_key, now);
                let mut sr = Vec::new();
                let mut sp = Vec::new();
                let mut gr = Vec::new();
                let wait = w.process_timers_for_trunk(now, &mut sr, &mut sp, &mut gr);
                w.process_post_events_pub(now, sr, sp, gr);
                wait
            }
            Self::Plain(p) => p.process_timers(now),
        }
    }

    fn is_ready(&self, tunnel_key: SocketAddr) -> bool {
        match self {
            Self::Srtp(w) => w.ready_upstream_tok(tunnel_key).is_some(),
            Self::Plain(p) => p.is_ready(),
        }
    }

    fn owns_token(&self, tok: Token) -> bool {
        match self {
            Self::Srtp(w) => w.owns_token(tok),
            Self::Plain(p) => p.owns_token(tok),
        }
    }

    fn handle_event(&mut self, tok: Token, collector: &mut ExitRxCollector, now: Instant) {
        match self {
            Self::Srtp(w) => {
                let mut sr = Vec::new();
                let mut sp = Vec::new();
                let mut gr = Vec::new();
                w.handle_event_trunk(tok, collector, now, &mut sr, &mut sp, &mut gr);
                w.process_post_events_pub(now, sr, sp, gr);
            }
            Self::Plain(p) => p.handle_readable(collector, now),
        }
    }

    fn send_ctrl(&mut self, tunnel_key: SocketAddr, payload: &[u8], now: Instant) -> bool {
        match self {
            Self::Srtp(w) => w.send_reverse_ctrl_single(tunnel_key, payload, now),
            Self::Plain(p) => p.send_ctrl(payload),
        }
    }

    fn send_data(
        &mut self,
        tunnel_key: SocketAddr,
        label: u32,
        payload: &[u8],
        now: Instant,
    ) -> bool {
        match self {
            Self::Srtp(w) => w.send_reverse_uplink_single(tunnel_key, label, payload, now),
            Self::Plain(p) => p.enqueue_data(label, payload),
        }
    }

    fn flush_data(&mut self) {
        if let Self::Plain(p) = self {
            let _ = p.flush_tx();
        }
    }

    fn shutdown(&mut self) {
        match self {
            Self::Srtp(w) => w.graceful_shutdown_all(),
            Self::Plain(p) => p.shutdown(),
        }
    }
}

/// 启动反向动态重新并网出口（`ReverseRehomingSupervisor`，如 `exit-rev`）。
///
/// 平时仅维持 **1 条**活跃反向干线（支持 SRTP 或海外 Plain MPLS）；一旦感知当前宿主 Relay 失联或脱离节点网络
/// （`reachable_relays == 0`），自动按已知公网 Relay 列表切换至下一个健康在网中继重新并网。
pub fn run_trunk_exit_reverse_rehoming(
    cfg: TrunkExitReverseConfig,
    status: Arc<ReverseRehomingStatus>,
    metrics: Option<Arc<TrunkExitMetrics>>,
) -> std::io::Result<()> {
    if cfg.anchors.is_empty() {
        return Err(std::io::Error::new(
            ErrorKind::InvalidInput,
            "reverse rehoming exit requires at least 1 anchor relay",
        ));
    }
    let quiet = cfg.quiet;
    let stop = cfg.stop.clone();
    let cpu = detect_cpu_accel();

    let mut poll = Poll::new()?;
    register_shutdown_poll(&poll, quiet, stop.is_some());
    let waker = Arc::new(Waker::new(poll.registry(), WAKE_TOKEN)?);
    let shared_poll = SharedPoll::new(poll.registry().try_clone()?);

    let first_addr = cfg.anchors[0].client.server_addr;
    let first_psk = &cfg.anchors[0].client.psk;
    let first_mtu = cfg.anchors[0].client.wan_mtu;

    let (out_tx, out_rx) = mpsc::channel::<Vec<ExitCircuitOutbound>>();
    let out_wake_pending = Arc::new(AtomicBool::new(false));
    let exit_handle = cfg.exit_handle.clone();
    if let Some(ref eh) = exit_handle {
        eh.attach_waker(Arc::clone(&waker));
    }
    let mut circuits: BTreeMap<u32, RunningExitCircuit> = BTreeMap::new();
    for spec in cfg.circuits {
        let label = spec.label;
        let rc = spawn_exit_circuit_thread(
            spec,
            first_addr,
            first_psk,
            first_mtu,
            out_tx.clone(),
            Arc::clone(&waker),
            Arc::clone(&out_wake_pending),
            metrics.clone(),
        )?;
        circuits.insert(label, rc);
        if let Some(ref eh) = exit_handle {
            eh.record_label(label);
        }
    }

    let tunnel_key = SocketAddr::new(
        IpAddr::V6(Ipv6Addr::new(0xfd00, 0x7265, 0, 0, 0, 0, 0, 1)),
        1,
    );
    let mut boot_nonce_bytes = [0u8; 8];
    let _ = getrandom::fill(&mut boot_nonce_bytes);
    let boot_nonce = u64::from_ne_bytes(boot_nonce_bytes).max(1);
    let hello_payload = encode_peer_hello_with_nonce(&cfg.node_id, boot_nonce);

    let loss_timeout = cfg.anchor_loss_timeout.max(Duration::from_millis(200));
    let detach_timeout = cfg.mesh_detach_timeout.max(Duration::from_millis(200));
    let hello_retry = cfg.hello_retry_interval.max(Duration::from_millis(80));

    let spawn_anchor_worker = |anchor: &ReverseAnchorConfig,
                               slot: usize,
                               shared_poll: SharedPoll|
     -> std::io::Result<ReverseAnchorTransport> {
        if anchor.plain_mpls {
            let p = PlainMplsClient::new(
                slot,
                anchor.client.server_addr,
                &anchor.client.psk,
                anchor.client.wan_mtu,
                loss_timeout,
                shared_poll,
            )?;
            return Ok(ReverseAnchorTransport::Plain(Box::new(p)));
        }
        let ccfg = anchor.client.clone();
        let dtls_pool = build_dimpl_config_pool_for(
            ccfg.cipher_pref,
            &cpu,
            true,
            ccfg.wan_mtu,
            outer_udp_hdr_len(ccfg.server_addr),
        );
        Ok(ReverseAnchorTransport::Srtp(Box::new(
            ClientWorker::new_for_trunk_slot(slot, ccfg, dtls_pool, shared_poll, tunnel_key, slot),
        )))
    };

    let mut anchor_idx: usize = 0;
    let mut slot_counter: usize = 1;
    let mut worker =
        spawn_anchor_worker(&cfg.anchors[anchor_idx], slot_counter, shared_poll.clone())?;
    status.set_current_anchor(&cfg.anchors[anchor_idx].relay_id);

    let mut anchor_started_at = Instant::now();
    let mut registered = false;
    let mut last_hello_at: Option<Instant> = None;
    let mut last_healthy_hb_at: Option<Instant> = None;
    let mut detached_since: Option<Instant> = None;

    let mut events = Events::with_capacity(MIO_EVENTS_CAP);
    let mut collector = ExitRxCollector::new();

    loop {
        if is_shutdown_requested(stop.as_ref(), quiet) {
            break;
        }
        if let Some(ref eh) = exit_handle {
            for op in eh.drain_ops() {
                match op {
                    TrunkExitOp::UpsertCircuit(spec) => {
                        let label = spec.label;
                        if let Some(old) = circuits.remove(&label) {
                            old.shutdown_background();
                        }
                        let cur_anchor = &cfg.anchors[anchor_idx];
                        if let Ok(rc) = spawn_exit_circuit_thread(
                            *spec,
                            cur_anchor.client.server_addr,
                            &cur_anchor.client.psk,
                            cur_anchor.client.wan_mtu,
                            out_tx.clone(),
                            Arc::clone(&waker),
                            Arc::clone(&out_wake_pending),
                            metrics.clone(),
                        ) {
                            circuits.insert(label, rc);
                            eh.record_label(label);
                        }
                    }
                    TrunkExitOp::RemoveCircuit(label) => {
                        if let Some(old) = circuits.remove(&label) {
                            old.shutdown_background();
                        }
                        eh.forget_label(label);
                    }
                }
            }
        }
        let now = Instant::now();

        // 1) 推进当前唯一反向干线状态机
        let mut wait = worker.process_timers(tunnel_key, now);
        let outer_ready = worker.is_ready(tunnel_key);
        // 单/多锚点统一自愈：外层失活或单锚点宿主重启丢失注册表（停止回推 MESH_HEARTBEAT 超过 loss_timeout）时，
        // 立刻复位 registered 并重发 PEER_HELLO，确保中继重启后反向出口自动重挂无需人工干预。
        if registered
            && (!outer_ready
                || (cfg.anchors.len() == 1
                    && last_healthy_hb_at
                        .is_some_and(|ts| now.saturating_duration_since(ts) >= loss_timeout)))
        {
            registered = false;
            last_hello_at = None;
            last_healthy_hb_at = None;
            status.registered.store(false, Ordering::Release);
        }

        // 2) 外层 Ready 后持续重试发送 PEER_HELLO(node_id) 直至宿主回执注册成功
        if outer_ready && !registered {
            let due = last_hello_at.is_none_or(|t| now.saturating_duration_since(t) >= hello_retry);
            if due {
                let _ = worker.send_ctrl(tunnel_key, &hello_payload, now);
                last_hello_at = Some(now);
            }
        }

        // 3) 判定是否触发动态重选新中继并网（支持多个候选 Relay 时）：
        //    条件 A（宿主失联）：超过 anchor_loss_timeout 仍未注册成功，或已注册后心跳/下行超时失联；
        //    条件 B（宿主脱网）：宿主虽存活但连续 mesh_detach_timeout 回报 reachable_relays == 0。
        let should_rehome = if cfg.anchors.len() > 1 {
            let lost_unregistered =
                !registered && now.saturating_duration_since(anchor_started_at) >= loss_timeout;
            let lost_registered = registered
                && last_healthy_hb_at
                    .is_some_and(|ts| now.saturating_duration_since(ts) >= loss_timeout);
            let detached_from_mesh = detached_since
                .is_some_and(|ts| now.saturating_duration_since(ts) >= detach_timeout);
            lost_unregistered || lost_registered || detached_from_mesh
        } else {
            false
        };

        if should_rehome {
            let next_idx = (anchor_idx + 1) % cfg.anchors.len();
            let next_slot = (slot_counter % 16) + 1;
            // P1-9c: 先成功创建新宿主传输句柄，再优雅关闭旧句柄，彻底杜绝临时建套失败把旧句柄一起打死！
            if let Ok(next_w) =
                spawn_anchor_worker(&cfg.anchors[next_idx], next_slot, shared_poll.clone())
            {
                worker.shutdown();
                worker = next_w;
                anchor_idx = next_idx;
                slot_counter = next_slot;
                status.set_current_anchor(&cfg.anchors[anchor_idx].relay_id);
                status.rehome_count.fetch_add(1, Ordering::Relaxed);
            }
            anchor_started_at = now;
            registered = false;
            last_hello_at = None;
            last_healthy_hb_at = None;
            detached_since = None;
            status.registered.store(false, Ordering::Release);
            continue;
        }

        // 4) 无条件排空业务电路下行回程通道并回收池化 Vec<u8> 缓冲（P0-3）：
        //    断连/重并网期间仅丢弃未就绪报文但立即归池，彻底杜绝 mpsc 无界堆积、内存暴涨、唤醒空转与恢复瞬间洪泛！
        let can_tx_downlink = outer_ready && registered;
        out_wake_pending.store(false, Ordering::Release);
        while let Ok(out_batch) = out_rx.try_recv() {
            if out_batch.is_empty() {
                continue;
            }
            let batch_label = out_batch[0].label;
            let mut recycled = Vec::with_capacity(out_batch.len());
            for out in out_batch {
                if can_tx_downlink {
                    let _ = worker.send_data(tunnel_key, out.label, &out.pkt, now);
                }
                recycled.push(out.pkt);
            }
            if let Some(rc) = circuits.get(&batch_label) {
                let _ = rc.recycle_tx.send(recycled);
            }
        }
        if can_tx_downlink {
            worker.flush_data();
        }

        let quiet_cap = Duration::from_millis(WORKER_QUIET_STOP_POLL_MS);
        if stop.is_some() && quiet && wait > quiet_cap {
            wait = quiet_cap;
        }
        if wait > Duration::from_millis(50) {
            wait = Duration::from_millis(50);
        }

        if let Err(e) = poll.poll(&mut events, Some(wait)) {
            if e.kind() == ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        if is_shutdown_requested(stop.as_ref(), quiet) {
            break;
        }

        let now = Instant::now();
        collector.packets.clear();
        collector.ctrl_frames.clear();
        for ev in events.iter() {
            let tok = ev.token();
            #[cfg(unix)]
            if tok == SHUTDOWN_PIPE_TOKEN {
                continue;
            }
            if tok == WAKE_TOKEN {
                continue;
            }
            if worker.owns_token(tok) {
                worker.handle_event(tok, &mut collector, now);
            }
        }

        // 5) 处理宿主回执与全网连通度心跳（实时感知宿主是否脱网）
        for (_tok, ctrl) in collector.ctrl_frames.drain(..) {
            if let Some((ok, reach)) = decode_peer_hello_ack(&ctrl) {
                if ok {
                    registered = true;
                    status.registered.store(true, Ordering::Release);
                    status.last_reachable_relays.store(reach, Ordering::Release);
                    last_healthy_hb_at = Some(now);
                    if reach == 0 {
                        detached_since.get_or_insert(now);
                    } else {
                        detached_since = None;
                    }
                }
            } else if let Some((reach, _flags)) = decode_mesh_heartbeat(&ctrl) {
                status.last_reachable_relays.store(reach, Ordering::Release);
                last_healthy_hb_at = Some(now);
                if reach == 0 {
                    detached_since.get_or_insert(now);
                } else {
                    detached_since = None;
                }
            }
        }

        // 6) 分发来自宿主的入站电路数据至对应 A2-Lite ProxyServerEngine（按 label 批量合并唤醒）
        if !collector.packets.is_empty() {
            let mut per_label: BTreeMap<u32, Vec<(SocketAddr, BytesMut)>> = BTreeMap::new();
            for (_tok, label, pkt) in collector.packets.drain(..) {
                if registered {
                    last_healthy_hb_at = Some(now);
                }
                let flow_addr = flow_addr_for_label(label);
                if circuits.contains_key(&label) {
                    per_label
                        .entry(label)
                        .or_insert_with(|| Vec::with_capacity(16))
                        .push((flow_addr, pkt));
                }
            }
            for (label, batch) in per_label {
                if let Some(rc) = circuits.get(&label) {
                    if rc.tx.send(ExitCircuitInbound::PacketBatch(batch)).is_ok() {
                        rc.wake_if_needed();
                    }
                }
            }
        }

        // 7) 立刻刷出本轮回程包（未就绪时同样无条件排空并归池）
        let can_tx_now = worker.is_ready(tunnel_key) && registered;
        out_wake_pending.store(false, Ordering::Release);
        while let Ok(out_batch) = out_rx.try_recv() {
            if out_batch.is_empty() {
                continue;
            }
            let batch_label = out_batch[0].label;
            let mut recycled = Vec::with_capacity(out_batch.len());
            for out in out_batch {
                if can_tx_now {
                    let _ = worker.send_data(tunnel_key, out.label, &out.pkt, now);
                }
                recycled.push(out.pkt);
            }
            if let Some(rc) = circuits.get(&batch_label) {
                let _ = rc.recycle_tx.send(recycled);
            }
        }
        if can_tx_now {
            worker.flush_data();
        }
    }

    status.registered.store(false, Ordering::Release);
    for (_, rc) in circuits {
        #[cfg(test)]
        let _ = &rc.last_down_rate_bps;
        rc.shutdown();
    }
    worker.shutdown();
    Ok(())
}
