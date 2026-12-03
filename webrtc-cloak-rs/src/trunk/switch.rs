//! 共享干线中继层：MPLS 式 `LabelSwitchTable` + 同端口正向/反向多跳汇聚与下行 VIP/DRR 调度。
//!
//! 关键特性：
//! - 单一 `:19643/udp` 端口同时终结家宽 `client-ingress` 的 **唯一跨境外层 SRTP 干线** 与
//!   反向模式出口（如 `exit-rev`）的 `TRUNK_OP_PEER_HELLO` 反向挂载会话；
//! - 对每个海外直连邻居（`exit-fwd-a` / `exit-fwd-b` / `relay-edge-b`）至多维护 **1 条**可复用外层 SRTP 干线；
//! - 快路径 O(1) 仅读取外层 `0xFFFB` 帧的 `4B label` 做标签交换，不解密内层 A2-Lite QUIC 密文；
//! - 下行回送至 `client-ingress` 前经过 `TrunkFairScheduler`（`<300B` VIP + DRR），防止远端大流挤爆交互小包；
//! - 下一跳正/反向断链时即时沿原跨境干线回推 `TRUNK_OP_CIRCUIT_DOWN(in_label)`，实现零空闲信标秒级反推；
//! - 支持运行时经 `TrunkSwitchBus` 动态热增/热改/热删单条 `label` 路由，其他并发电路 0 抖动。

#[cfg(feature = "embedded-proxy")]
use super::egress::{
    flow_addr_for_label, spawn_exit_circuit_thread, ExitCircuitInbound, ExitCircuitOutbound,
    RunningExitCircuit, TrunkExitCircuitSpec, TrunkExitHandle, TrunkExitOp,
};
use super::plain::PlainMplsClient;
use super::scheduler::TrunkFairScheduler;
use super::{
    decode_peer_hello_with_nonce, encode_circuit_down, encode_mesh_heartbeat,
    encode_peer_hello_ack, TrunkFrameSink,
};
use crate::client::{ClientConfig, ClientWorker};
#[cfg(unix)]
use crate::constants::SHUTDOWN_PIPE_TOKEN;
use crate::constants::{
    outer_udp_hdr_len, worker_udp_write_buf_len, PortableAtomicU64 as AtomicU64, SharedPoll,
    LISTEN_TOKEN, MIO_EVENTS_CAP, WAKE_TOKEN, WORKER_QUIET_STOP_POLL_MS,
};
use crate::protocol::{
    build_dimpl_config_pool_for, detect_cpu_accel, is_shutdown_requested, register_shutdown_poll,
};
use crate::server::{SeenTxidCache, ServerConfig, ServerHook, ServerWorker, SharedV4Registry};
use crate::udp_batch::UdpSendBatch;
use mio::{Events, Poll, Token, Waker};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
#[cfg(feature = "embedded-proxy")]
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// `TRUNK_OP_CIRCUIT_DOWN` 原因码：正向海外邻居干线未就绪或断开。
pub const CIRCUIT_DOWN_FORWARD_LOST: u8 = 0x01;
/// `TRUNK_OP_CIRCUIT_DOWN` 原因码：反向挂载出口（如 `exit-rev`）断开或未在线。
pub const CIRCUIT_DOWN_REVERSE_LOST: u8 = 0x02;
/// `TRUNK_OP_CIRCUIT_DOWN` 原因码：该 `label` 路由已被热摘除。
pub const CIRCUIT_DOWN_ROUTE_REMOVED: u8 = 0x03;

/// MPLS 式标签交换下一跳目标。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LabelNextHop {
    /// 转发至海外直连邻居（`Edge` 或二跳 `Relay`）的复用正向干线（SRTP 或海外 Plain MPLS）。
    ForwardTrunk { peer_id: String, out_label: u32 },
    /// 转发至主动反连注册到本中继的反向节点（如 `exit-rev`）。
    ReversePeer { peer_id: String, out_label: u32 },
    /// 在本中继本地直接终结电路并直连公网出口（如海外枢纽中继兼作本地直出出口）。
    LocalExit,
}

/// 单条静态/动态标签交换表项。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LabelRoute {
    pub in_label: u32,
    pub next_hop: LabelNextHop,
    pub weight: u16,
}

/// 纯数据面 MPLS 标签交换表（支持零分配 O(1) 正向换标与零分配 O(1) 下行回包反查）。
#[derive(Default)]
pub struct LabelSwitchTable {
    forward: BTreeMap<u32, LabelRoute>,
    /// `peer_id -> (out_label -> in_label)`（正向邻居回包反查表，支持 `&str` 零分配借用查表）。
    rev_from_forward: HashMap<String, HashMap<u32, u32>>,
    /// `peer_id -> (out_label -> in_label)`（反向节点回包反查表，支持 `&str` 零分配借用查表）。
    rev_from_reverse: HashMap<String, HashMap<u32, u32>>,
    /// 每个 `in_label` 最近一次收到入站上行包的入口会话令牌（用于下行精准回送与 `CIRCUIT_DOWN` 反推）。
    ingress_tok_by_label: HashMap<u32, Token>,
}

impl LabelSwitchTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn upsert(&mut self, route: LabelRoute) {
        self.remove(route.in_label);
        match &route.next_hop {
            LabelNextHop::ForwardTrunk { peer_id, out_label } => {
                self.rev_from_forward
                    .entry(peer_id.clone())
                    .or_default()
                    .insert(*out_label, route.in_label);
            }
            LabelNextHop::ReversePeer { peer_id, out_label } => {
                self.rev_from_reverse
                    .entry(peer_id.clone())
                    .or_default()
                    .insert(*out_label, route.in_label);
            }
            LabelNextHop::LocalExit => {}
        }
        self.forward.insert(route.in_label, route);
    }

    pub fn remove(&mut self, in_label: u32) -> Option<LabelRoute> {
        let old = self.forward.remove(&in_label)?;
        match &old.next_hop {
            LabelNextHop::ForwardTrunk { peer_id, out_label } => {
                let mut empty = false;
                if let Some(m) = self.rev_from_forward.get_mut(peer_id.as_str()) {
                    m.remove(out_label);
                    empty = m.is_empty();
                }
                if empty {
                    self.rev_from_forward.remove(peer_id.as_str());
                }
            }
            LabelNextHop::ReversePeer { peer_id, out_label } => {
                let mut empty = false;
                if let Some(m) = self.rev_from_reverse.get_mut(peer_id.as_str()) {
                    m.remove(out_label);
                    empty = m.is_empty();
                }
                if empty {
                    self.rev_from_reverse.remove(peer_id.as_str());
                }
            }
            LabelNextHop::LocalExit => {}
        }
        self.ingress_tok_by_label.remove(&in_label);
        Some(old)
    }

    #[allow(dead_code)]
    #[inline]
    pub fn lookup_forward(&self, in_label: u32) -> Option<&LabelRoute> {
        self.forward.get(&in_label)
    }

    /// 命中有效正向路由时原地更新 `ingress_tok` 并借用返回下一跳（消除上行逐包 `LabelRoute` / `String` 克隆）。
    #[inline]
    pub fn record_and_lookup_forward(
        &mut self,
        in_label: u32,
        tok: Token,
    ) -> Option<&LabelNextHop> {
        let route = self.forward.get(&in_label)?;
        if self.ingress_tok_by_label.get(&in_label) != Some(&tok) {
            self.ingress_tok_by_label.insert(in_label, tok);
        }
        Some(&route.next_hop)
    }

    #[inline]
    pub fn lookup_return_from_forward(&self, peer_id: &str, out_label: u32) -> Option<u32> {
        self.rev_from_forward
            .get(peer_id)
            .and_then(|m| m.get(&out_label).copied())
    }

    #[inline]
    pub fn lookup_return_from_reverse(&self, peer_id: &str, out_label: u32) -> Option<u32> {
        self.rev_from_reverse
            .get(peer_id)
            .and_then(|m| m.get(&out_label).copied())
    }

    #[inline]
    pub fn record_ingress_tok(&mut self, in_label: u32, tok: Token) {
        self.ingress_tok_by_label.insert(in_label, tok);
    }

    #[inline]
    pub fn ingress_tok(&self, in_label: u32) -> Option<Token> {
        self.ingress_tok_by_label.get(&in_label).copied()
    }

    pub fn labels_using_reverse_peer(&self, peer_id: &str) -> Vec<(u32, Option<Token>)> {
        self.forward
            .values()
            .filter_map(|r| match &r.next_hop {
                LabelNextHop::ReversePeer { peer_id: p, .. } if p == peer_id => Some((
                    r.in_label,
                    self.ingress_tok_by_label.get(&r.in_label).copied(),
                )),
                _ => None,
            })
            .collect()
    }

    pub fn labels_using_forward_peer(&self, peer_id: &str) -> Vec<(u32, Option<Token>)> {
        self.forward
            .values()
            .filter_map(|r| match &r.next_hop {
                LabelNextHop::ForwardTrunk { peer_id: p, .. } if p == peer_id => Some((
                    r.in_label,
                    self.ingress_tok_by_label.get(&r.in_label).copied(),
                )),
                _ => None,
            })
            .collect()
    }

    pub fn forget_ingress_tok(&mut self, tok: Token) {
        self.ingress_tok_by_label.retain(|_, v| *v != tok);
    }

    pub fn migrate_ingress_tok(&mut self, old_tok: Token, new_tok: Token) {
        for v in self.ingress_tok_by_label.values_mut() {
            if *v == old_tok {
                *v = new_tok;
            }
        }
    }

    /// 清理所有已失效的非活跃入口 `Token`，返回因入口彻底断连而失去绑定 `Token` 的 `in_label` 列表。
    pub fn prune_dead_ingress_tokens<F>(&mut self, mut is_live: F) -> Vec<u32>
    where
        F: FnMut(Token) -> bool,
    {
        let mut lost_labels = Vec::new();
        self.ingress_tok_by_label.retain(|&in_label, &mut tok| {
            if is_live(tok) {
                true
            } else {
                lost_labels.push(in_label);
                false
            }
        });
        lost_labels
    }
}

/// 中继热更新指令（通过 `TrunkSwitchBus` 跨线程无锁唤醒，不干扰存量其他电路）。
#[derive(Clone, Debug)]
pub enum TrunkSwitchOp {
    UpsertRoute(LabelRoute),
    RemoveRoute(u32),
}

/// 跨线程实时控制句柄（供 `NodeDaemon` / 测试驱动运行时热增改删路由与更新全网连通度心跳）。
pub struct TrunkSwitchHandle {
    ops: Mutex<VecDeque<TrunkSwitchOp>>,
    waker: Mutex<Option<Arc<Waker>>>,
    pub reachable_relays: Arc<AtomicU8>,
    pub active_ingress_sessions: Arc<AtomicUsize>,
    pub active_reverse_peers: Arc<AtomicUsize>,
    pub switched_uplink_pkts: Arc<AtomicU64>,
    pub switched_downlink_pkts: Arc<AtomicU64>,
}

impl TrunkSwitchHandle {
    pub fn new(initial_reachable_relays: u8) -> Arc<Self> {
        Arc::new(Self {
            ops: Mutex::new(VecDeque::new()),
            waker: Mutex::new(None),
            reachable_relays: Arc::new(AtomicU8::new(initial_reachable_relays)),
            active_ingress_sessions: Arc::new(AtomicUsize::new(0)),
            active_reverse_peers: Arc::new(AtomicUsize::new(0)),
            switched_uplink_pkts: Arc::new(AtomicU64::new(0)),
            switched_downlink_pkts: Arc::new(AtomicU64::new(0)),
        })
    }

    pub fn push_op(&self, op: TrunkSwitchOp) {
        if let Ok(mut q) = self.ops.lock() {
            q.push_back(op);
        }
        if let Ok(g) = self.waker.lock() {
            if let Some(ref w) = *g {
                let _ = w.wake();
            }
        }
    }

    pub fn set_reachable_relays(&self, count: u8) {
        self.reachable_relays.store(count, Ordering::Release);
        if let Ok(g) = self.waker.lock() {
            if let Some(ref w) = *g {
                let _ = w.wake();
            }
        }
    }

    fn attach_waker(&self, w: Arc<Waker>) {
        if let Ok(mut g) = self.waker.lock() {
            *g = Some(w);
        }
    }

    fn drain_ops(&self) -> Vec<TrunkSwitchOp> {
        if let Ok(mut q) = self.ops.lock() {
            q.drain(..).collect()
        } else {
            Vec::new()
        }
    }
}

/// 干线中继邻居正向外拨配置（对每个直连海外邻居至多维护 1 条外层干线：SRTP 或海外 Plain MPLS）。
#[derive(Clone)]
pub struct TrunkForwardPeerConfig {
    pub peer_id: String,
    pub client: ClientConfig,
    /// 为 `true` 时使用海外纯 MPLS 轻量化干线（零外层加解密；仅限 `OVERSEAS ↔ OVERSEAS`）。
    pub plain_mpls: bool,
}

/// 共享干线标签交换中继完整配置。
#[derive(Clone)]
pub struct TrunkRelayConfig {
    #[allow(dead_code)]
    pub node_id: String,
    pub ingress: ServerConfig,
    /// 为 `true` 时同端口同时接受海外 Plain MPLS 入站干线（与跨境 SRTP 零冲突共存；仅限海外节点）。
    pub plain_mpls_ingress: bool,
    pub forward_peers: Vec<TrunkForwardPeerConfig>,
    pub initial_routes: Vec<LabelRoute>,
    /// 本中继兼作本地直出出口（`LabelNextHop::LocalExit`）时的初始电路规格。
    #[cfg(feature = "embedded-proxy")]
    pub local_exit_circuits: Vec<TrunkExitCircuitSpec>,
    /// 本中继本地直出动态电路热插拔控制句柄（`can_direct_exit = true` 时启用）。
    #[cfg(feature = "embedded-proxy")]
    pub exit_handle: Option<Arc<TrunkExitHandle>>,
    /// 向反向挂载节点发送 `TRUNK_OP_MESH_HEARTBEAT` 的周期（默认 1500ms）。
    pub mesh_heartbeat_interval: Duration,
    pub stop: Option<Arc<AtomicBool>>,
    pub quiet: bool,
}

enum ForwardPeerTransport {
    Srtp {
        tunnel_key: SocketAddr,
        worker: Box<ClientWorker>,
    },
    Plain(Box<PlainMplsClient>),
}

struct ForwardPeerRuntime {
    peer_id: String,
    transport: ForwardPeerTransport,
    was_ready: bool,
}

/// 干线中继热路径共享报文池容量与单包预留字节（覆盖满 MTU 数据帧，稳态零 `malloc/free`）。
const TRUNK_PKT_POOL_CAP: usize = 512;
const TRUNK_PKT_BUF_CAP: usize = 1536;

#[inline]
fn pop_trunk_pkt_buf(pool: &mut Vec<Vec<u8>>, payload: &[u8]) -> Vec<u8> {
    let mut b = pool
        .pop()
        .unwrap_or_else(|| Vec::with_capacity(TRUNK_PKT_BUF_CAP.max(payload.len())));
    b.clear();
    b.extend_from_slice(payload);
    b
}

#[inline]
fn push_trunk_pkt_buf(pool: &mut Vec<Vec<u8>>, mut buf: Vec<u8>) {
    if pool.len() < TRUNK_PKT_POOL_CAP && buf.capacity() <= 4096 {
        buf.clear();
        pool.push(buf);
    }
}

/// 入站 `ServerWorker` 回调收集器（将单次读事件中的待转发报文暂存队列，避免同时可变借用多个 Worker）。
struct IngressEventCollector {
    inbound_data: Vec<(Token, u32, Vec<u8>)>,
    inbound_ctrl: Vec<(Token, Vec<u8>)>,
    handovers: Vec<(Token, Token)>,
    free_bufs: Vec<Vec<u8>>,
}

impl IngressEventCollector {
    fn new() -> Self {
        Self {
            inbound_data: Vec::with_capacity(64),
            inbound_ctrl: Vec::with_capacity(8),
            handovers: Vec::with_capacity(4),
            free_bufs: Vec::with_capacity(TRUNK_PKT_POOL_CAP),
        }
    }

    #[inline]
    fn reset_events(&mut self) {
        for (_, _, b) in self.inbound_data.drain(..) {
            push_trunk_pkt_buf(&mut self.free_bufs, b);
        }
        self.inbound_ctrl.clear();
        self.handovers.clear();
    }
}

impl TrunkFrameSink for IngressEventCollector {
    fn on_trunk_data(&mut self, tok: Token, label: u32, payload: &[u8], _now: Instant) -> bool {
        let buf = pop_trunk_pkt_buf(&mut self.free_bufs, payload);
        self.inbound_data.push((tok, label, buf));
        true
    }

    fn on_trunk_ctrl(&mut self, tok: Token, payload: &[u8], _now: Instant) {
        self.inbound_ctrl.push((tok, payload.to_vec()));
    }

    fn on_trunk_handover(&mut self, old_tok: Token, new_tok: Token) {
        self.handovers.push((old_tok, new_tok));
    }
}

/// 出站正向邻居 `ClientWorker` / `PlainMplsClient` 零分配回程收集器（复用预分配槽位与共享报文池）。
struct ForwardDownlinkCollector<'a> {
    packets: &'a mut Vec<(u32, Vec<u8>)>,
    free_bufs: &'a mut Vec<Vec<u8>>,
}

impl TrunkFrameSink for ForwardDownlinkCollector<'_> {
    fn on_trunk_data(&mut self, _tok: Token, label: u32, payload: &[u8], _now: Instant) -> bool {
        let buf = pop_trunk_pkt_buf(self.free_bufs, payload);
        self.packets.push((label, buf));
        true
    }

    fn on_trunk_ctrl(&mut self, _tok: Token, _payload: &[u8], _now: Instant) {}
}

fn synthetic_peer_tunnel_key(slot: usize) -> SocketAddr {
    let ip = Ipv6Addr::new(0xfd00, 0x726b, 0, 0, 0, 0, 0, (slot as u16).max(1));
    SocketAddr::new(IpAddr::V6(ip), 1)
}

/// 启动单线程零回环共享干线标签交换中继（支持同端口正向/反向混合标签交换与下行 VIP/DRR）。
pub fn run_trunk_relay(
    mut cfg: TrunkRelayConfig,
    handle: Arc<TrunkSwitchHandle>,
) -> std::io::Result<()> {
    let quiet = cfg.quiet || cfg.ingress.quiet;
    let stop = cfg.stop.clone().or_else(|| cfg.ingress.stop.clone());
    cfg.ingress.workers = 1;

    let cpu = detect_cpu_accel();
    let ingress_dtls_pool = build_dimpl_config_pool_for(
        cfg.ingress.cipher_pref,
        &cpu,
        false,
        cfg.ingress.wan_mtu,
        outer_udp_hdr_len(cfg.ingress.listen_addr),
    );

    let mut poll = Poll::new()?;
    register_shutdown_poll(&poll, quiet, stop.is_some());
    let waker = Arc::new(Waker::new(poll.registry(), WAKE_TOKEN)?);
    handle.attach_waker(Arc::clone(&waker));
    let shared_poll = SharedPoll::new(poll.registry().try_clone()?);

    let seen_txids = Arc::new(Mutex::new(SeenTxidCache::new()));
    let registry = Arc::new(SharedV4Registry::new(1));
    let mut ingress = ServerWorker::new_for_relay(
        0,
        cfg.ingress.clone(),
        false,
        ingress_dtls_pool,
        seen_txids,
        registry,
        shared_poll.clone(),
        None,
    )?;
    ingress.set_persistent_tunnel(true);
    ingress.set_plain_mpls_enabled(cfg.plain_mpls_ingress);

    let mut forward_peers: Vec<ForwardPeerRuntime> = Vec::with_capacity(cfg.forward_peers.len());
    let mut peer_idx_by_id: HashMap<String, usize> = HashMap::new();
    for (idx, fp) in cfg.forward_peers.iter().enumerate() {
        let slot = idx + 1;
        let transport = if fp.plain_mpls {
            let p = PlainMplsClient::new(
                slot,
                fp.client.server_addr,
                &fp.client.psk,
                fp.client.wan_mtu,
                Duration::from_secs(6),
                shared_poll.clone(),
            )?;
            ForwardPeerTransport::Plain(Box::new(p))
        } else {
            let ccfg = fp.client.clone();
            let dtls_pool = build_dimpl_config_pool_for(
                ccfg.cipher_pref,
                &cpu,
                true,
                ccfg.wan_mtu,
                outer_udp_hdr_len(ccfg.server_addr),
            );
            let tkey = synthetic_peer_tunnel_key(slot);
            let worker = ClientWorker::new_for_trunk_slot(
                slot,
                ccfg,
                dtls_pool,
                shared_poll.clone(),
                tkey,
                slot,
            );
            ForwardPeerTransport::Srtp {
                tunnel_key: tkey,
                worker: Box::new(worker),
            }
        };
        peer_idx_by_id.insert(fp.peer_id.clone(), idx);
        forward_peers.push(ForwardPeerRuntime {
            peer_id: fp.peer_id.clone(),
            transport,
            was_ready: false,
        });
    }

    #[cfg(feature = "embedded-proxy")]
    let (local_out_tx, local_out_rx) = mpsc::channel::<Vec<ExitCircuitOutbound>>();
    #[cfg(feature = "embedded-proxy")]
    let local_out_wake_pending = Arc::new(AtomicBool::new(false));
    #[cfg(feature = "embedded-proxy")]
    let exit_handle = cfg.exit_handle.clone();
    #[cfg(feature = "embedded-proxy")]
    if let Some(ref eh) = exit_handle {
        eh.attach_waker(Arc::clone(&waker));
    }
    #[cfg(feature = "embedded-proxy")]
    let mut local_circuits: BTreeMap<u32, RunningExitCircuit> = BTreeMap::new();
    #[cfg(feature = "embedded-proxy")]
    for spec in cfg.local_exit_circuits {
        let label = spec.label;
        let rc = spawn_exit_circuit_thread(
            spec,
            cfg.ingress.listen_addr,
            &cfg.ingress.psk,
            cfg.ingress.wan_mtu,
            local_out_tx.clone(),
            Arc::clone(&waker),
            Arc::clone(&local_out_wake_pending),
            None,
        )?;
        local_circuits.insert(label, rc);
        if let Some(ref eh) = exit_handle {
            eh.record_label(label);
        }
    }

    let mut table = LabelSwitchTable::new();
    let mut dl_sched = TrunkFairScheduler::new();
    for route in cfg.initial_routes {
        dl_sched.set_label_weight(route.in_label, route.weight);
        table.upsert(route);
    }

    // 反向注册节点映射：`peer_id -> ingress ServerWorker session token`、反向映射 `tok -> peer_id` 及进程启动随机数 `boot_nonce`
    let mut reverse_tok_by_peer: HashMap<String, Token> = HashMap::new();
    let mut reverse_peer_by_tok: HashMap<Token, String> = HashMap::new();
    let mut reverse_nonce_by_peer: HashMap<String, u64> = HashMap::new();

    let hb_base_ms = cfg
        .mesh_heartbeat_interval
        .max(Duration::from_millis(100))
        .as_millis() as u64;
    let mut next_hb_at = Instant::now() + crate::protocol::jitter_duration_ms(hb_base_ms);
    let mut events = Events::with_capacity(MIO_EVENTS_CAP);
    let mut collector = IngressEventCollector::new();
    let mut dl_col_pkts: Vec<(u32, Vec<u8>)> = Vec::with_capacity(128);
    let mut dl_run_pkts: Vec<(u32, Vec<u8>)> = Vec::with_capacity(64);
    let mut dl_batch = UdpSendBatch::new(64, worker_udp_write_buf_len(cfg.ingress.wan_mtu));

    #[cfg(feature = "embedded-proxy")]
    let drain_local_out = |local_out_rx: &mpsc::Receiver<Vec<ExitCircuitOutbound>>,
                           local_out_wake_pending: &AtomicBool,
                           local_circuits: &BTreeMap<u32, RunningExitCircuit>,
                           dl_sched: &mut TrunkFairScheduler,
                           table: &LabelSwitchTable,
                           ingress: &mut ServerWorker,
                           dl_batch: &mut UdpSendBatch,
                           handle: &TrunkSwitchHandle,
                           now: Instant| {
        local_out_wake_pending.store(false, Ordering::Release);
        let mut fast_tok_label: Option<(Token, u32)> = None;
        let mut fast_recycled: Vec<Vec<u8>> = Vec::new();
        while let Ok(out_batch) = local_out_rx.try_recv() {
            if out_batch.is_empty() {
                continue;
            }
            // 无跨电路竞争快路径：当下行公平调度队列为空且仅挂载单条本地直出电路时，
            // 跨多个就绪微批次连续填满 dl_batch(64)，排空通道后单次 sendmmsg 刷出并一次性归池。
            if dl_sched.is_empty() && local_circuits.len() <= 1 {
                let label = out_batch[0].label;
                if let Some(in_tok) = table.ingress_tok(label) {
                    if let Some((prev_tok, _)) = fast_tok_label {
                        if prev_tok != in_tok {
                            let sp = ingress.flush_reverse_data_batch(dl_batch, prev_tok, now);
                            if sp > 0 {
                                handle
                                    .switched_downlink_pkts
                                    .fetch_add(sp as u64, Ordering::Relaxed);
                            }
                        }
                    }
                    let sp = ingress.enqueue_reverse_batch_for_tok(
                        in_tok,
                        out_batch.iter().map(|o| (o.label, o.pkt.as_slice())),
                        dl_batch,
                        now,
                    );
                    if sp > 0 {
                        handle
                            .switched_downlink_pkts
                            .fetch_add(sp as u64, Ordering::Relaxed);
                    }
                    fast_tok_label = Some((in_tok, label));
                }
                if fast_recycled.is_empty() {
                    fast_recycled.reserve(out_batch.len());
                }
                fast_recycled.extend(out_batch.into_iter().map(|o| o.pkt));
            } else {
                if let Some((prev_tok, _)) = fast_tok_label.take() {
                    let sp = ingress.flush_reverse_data_batch(dl_batch, prev_tok, now);
                    if sp > 0 {
                        handle
                            .switched_downlink_pkts
                            .fetch_add(sp as u64, Ordering::Relaxed);
                    }
                }
                for out in out_batch {
                    dl_sched.enqueue(out.label, out.pkt);
                }
            }
        }
        if let Some((tok, label)) = fast_tok_label {
            let sp = ingress.flush_reverse_data_batch(dl_batch, tok, now);
            if sp > 0 {
                handle
                    .switched_downlink_pkts
                    .fetch_add(sp as u64, Ordering::Relaxed);
            }
            if !fast_recycled.is_empty() {
                if let Some(rc) = local_circuits.get(&label) {
                    let _ = rc.recycle_tx.send(fast_recycled);
                }
            }
        } else if !fast_recycled.is_empty() {
            if let Some((_, rc)) = local_circuits.iter().next() {
                let _ = rc.recycle_tx.send(fast_recycled);
            }
        }
    };

    let drain_dl_batched =
        |dl_sched: &mut TrunkFairScheduler,
         table: &LabelSwitchTable,
         #[cfg(feature = "embedded-proxy")] local_circuits: &BTreeMap<u32, RunningExitCircuit>,
         ingress: &mut ServerWorker,
         dl_batch: &mut UdpSendBatch,
         dl_run_pkts: &mut Vec<(u32, Vec<u8>)>,
         free_bufs: &mut Vec<Vec<u8>>,
         handle: &TrunkSwitchHandle,
         now: Instant| {
            let mut run_tok: Option<Token> = None;
            let mut cached_lbl_tok: Option<(u32, Option<Token>)> = None;
            #[cfg(feature = "embedded-proxy")]
            let mut recycle_by_label: BTreeMap<u32, Vec<Vec<u8>>> = BTreeMap::new();

            let flush_run = |tok: Token,
                             run: &mut Vec<(u32, Vec<u8>)>,
                             #[cfg(feature = "embedded-proxy")] local_circuits: &BTreeMap<
                u32,
                RunningExitCircuit,
            >,
                             #[cfg(feature = "embedded-proxy")] recycle_by_label: &mut BTreeMap<
                u32,
                Vec<Vec<u8>>,
            >,
                             free_bufs: &mut Vec<Vec<u8>>,
                             ingress: &mut ServerWorker,
                             dl_batch: &mut UdpSendBatch,
                             handle: &TrunkSwitchHandle,
                             now: Instant| {
                if run.is_empty() {
                    return;
                }
                let sp = ingress.enqueue_reverse_batch_for_tok(
                    tok,
                    run.iter().map(|(l, p)| (*l, p.as_slice())),
                    dl_batch,
                    now,
                );
                if sp > 0 {
                    handle
                        .switched_downlink_pkts
                        .fetch_add(sp as u64, Ordering::Relaxed);
                }
                for (lbl, pkt) in run.drain(..) {
                    #[cfg(feature = "embedded-proxy")]
                    if local_circuits.contains_key(&lbl) {
                        recycle_by_label
                            .entry(lbl)
                            .or_insert_with(|| Vec::with_capacity(16))
                            .push(pkt);
                        continue;
                    }
                    #[cfg(not(feature = "embedded-proxy"))]
                    let _ = lbl;
                    push_trunk_pkt_buf(free_bufs, pkt);
                }
            };

            while let Some((in_label, pkt)) = dl_sched.dequeue() {
                let in_tok_opt = match cached_lbl_tok {
                    Some((cl, ct)) if cl == in_label => ct,
                    _ => {
                        let ct = table.ingress_tok(in_label);
                        cached_lbl_tok = Some((in_label, ct));
                        ct
                    }
                };
                let Some(in_tok) = in_tok_opt else {
                    #[cfg(feature = "embedded-proxy")]
                    if local_circuits.contains_key(&in_label) {
                        recycle_by_label
                            .entry(in_label)
                            .or_insert_with(|| Vec::with_capacity(16))
                            .push(pkt);
                        continue;
                    }
                    push_trunk_pkt_buf(free_bufs, pkt);
                    continue;
                };
                if run_tok.is_some_and(|rt| rt != in_tok) || dl_run_pkts.len() >= 64 {
                    if let Some(prev_tok) = run_tok {
                        flush_run(
                            prev_tok,
                            dl_run_pkts,
                            #[cfg(feature = "embedded-proxy")]
                            local_circuits,
                            #[cfg(feature = "embedded-proxy")]
                            &mut recycle_by_label,
                            free_bufs,
                            ingress,
                            dl_batch,
                            handle,
                            now,
                        );
                        if prev_tok != in_tok {
                            let sp = ingress.flush_reverse_data_batch(dl_batch, prev_tok, now);
                            if sp > 0 {
                                handle
                                    .switched_downlink_pkts
                                    .fetch_add(sp as u64, Ordering::Relaxed);
                            }
                        }
                    }
                }
                run_tok = Some(in_tok);
                dl_run_pkts.push((in_label, pkt));
            }
            if let Some(tok) = run_tok {
                flush_run(
                    tok,
                    dl_run_pkts,
                    #[cfg(feature = "embedded-proxy")]
                    local_circuits,
                    #[cfg(feature = "embedded-proxy")]
                    &mut recycle_by_label,
                    free_bufs,
                    ingress,
                    dl_batch,
                    handle,
                    now,
                );
                let sp = ingress.flush_reverse_data_batch(dl_batch, tok, now);
                if sp > 0 {
                    handle
                        .switched_downlink_pkts
                        .fetch_add(sp as u64, Ordering::Relaxed);
                }
            }
            #[cfg(feature = "embedded-proxy")]
            for (lbl, pkts) in recycle_by_label {
                if let Some(rc) = local_circuits.get(&lbl) {
                    let _ = rc.recycle_tx.send(pkts);
                }
            }
        };

    let apply_handovers =
        |handovers: &mut Vec<(Token, Token)>,
         table: &mut LabelSwitchTable,
         reverse_tok_by_peer: &mut HashMap<String, Token>,
         reverse_peer_by_tok: &mut HashMap<Token, String>| {
            for (old_tok, new_tok) in handovers.drain(..) {
                if old_tok == new_tok {
                    continue;
                }
                table.migrate_ingress_tok(old_tok, new_tok);
                if let Some(pid) = reverse_peer_by_tok.remove(&old_tok) {
                    reverse_peer_by_tok.insert(new_tok, pid.clone());
                    if reverse_tok_by_peer.get(&pid) == Some(&old_tok) {
                        reverse_tok_by_peer.insert(pid, new_tok);
                    }
                }
            }
        };

    #[cfg(feature = "embedded-proxy")]
    let mut local_rx_slab = bytes::BytesMut::with_capacity(64 * 1024);

    loop {
        if is_shutdown_requested(stop.as_ref(), quiet) {
            break;
        }
        let now = Instant::now();

        // 1a) 处理本地直出动态电路热插拔指令（先于路由生效，确保 LocalExit 首包即达；非阻塞后台回收不卡主循环！）
        #[cfg(feature = "embedded-proxy")]
        if let Some(ref eh) = exit_handle {
            for op in eh.drain_ops() {
                match op {
                    TrunkExitOp::UpsertCircuit(spec) => {
                        let label = spec.label;
                        if let Some(old) = local_circuits.remove(&label) {
                            old.shutdown_background();
                        }
                        if let Ok(rc) = spawn_exit_circuit_thread(
                            *spec,
                            cfg.ingress.listen_addr,
                            &cfg.ingress.psk,
                            cfg.ingress.wan_mtu,
                            local_out_tx.clone(),
                            Arc::clone(&waker),
                            Arc::clone(&local_out_wake_pending),
                            None,
                        ) {
                            local_circuits.insert(label, rc);
                            eh.record_label(label);
                        }
                    }
                    TrunkExitOp::RemoveCircuit(label) => {
                        if let Some(in_tok) = table.ingress_tok(label) {
                            let down = encode_circuit_down(label, CIRCUIT_DOWN_ROUTE_REMOVED);
                            let _ = ingress.send_reverse_ctrl_single(in_tok, &down);
                        }
                        if let Some(old) = local_circuits.remove(&label) {
                            old.shutdown_background();
                        }
                        dl_sched.clear_label_queues(label);
                        eh.forget_label(label);
                    }
                }
            }
        }

        // 1b) 应用跨线程热更新路由指令与反向节点带内建路透传
        for op in handle.drain_ops() {
            match op {
                TrunkSwitchOp::UpsertRoute(r) => {
                    #[cfg(feature = "embedded-proxy")]
                    if !matches!(r.next_hop, LabelNextHop::LocalExit) {
                        if let Some(old) = local_circuits.remove(&r.in_label) {
                            old.shutdown_background();
                        }
                        if let Some(ref eh) = exit_handle {
                            eh.forget_label(r.in_label);
                        }
                    }
                    dl_sched.set_label_weight(r.in_label, r.weight);
                    table.upsert(r);
                }
                TrunkSwitchOp::RemoveRoute(in_label) => {
                    if let Some(in_tok) = table.ingress_tok(in_label) {
                        let down = encode_circuit_down(in_label, CIRCUIT_DOWN_ROUTE_REMOVED);
                        let _ = ingress.send_reverse_ctrl_single(in_tok, &down);
                    }
                    #[cfg(feature = "embedded-proxy")]
                    {
                        if let Some(old) = local_circuits.remove(&in_label) {
                            old.shutdown_background();
                        }
                        if let Some(ref eh) = exit_handle {
                            eh.forget_label(in_label);
                        }
                    }
                    table.remove(in_label);
                    dl_sched.remove_label(in_label);
                }
            }
        }

        // 2) 推进所有正向邻居干线建链与定时器，并检测断链以反推 CIRCUIT_DOWN
        let mut wait = next_hb_at
            .saturating_duration_since(now)
            .max(Duration::from_millis(10));
        for fp in &mut forward_peers {
            let (wf, is_ready) = match &mut fp.transport {
                ForwardPeerTransport::Srtp { tunnel_key, worker } => {
                    worker.ensure_persistent_tunnel(*tunnel_key, now);
                    let mut sr = Vec::new();
                    let mut sp = Vec::new();
                    let mut gr = Vec::new();
                    let wf = worker.process_timers_for_trunk(now, &mut sr, &mut sp, &mut gr);
                    worker.process_post_events_pub(now, sr, sp, gr);
                    let ready = worker.ready_upstream_tok(*tunnel_key).is_some();
                    (wf, ready)
                }
                ForwardPeerTransport::Plain(p) => {
                    let wf = p.process_timers(now);
                    (wf, p.is_ready())
                }
            };
            wait = wait.min(wf);

            if fp.was_ready && !is_ready {
                for (in_label, in_tok_opt) in table.labels_using_forward_peer(&fp.peer_id) {
                    if let Some(in_tok) = in_tok_opt {
                        let down = encode_circuit_down(in_label, CIRCUIT_DOWN_FORWARD_LOST);
                        let _ = ingress.send_reverse_ctrl_single(in_tok, &down);
                    }
                }
            }
            fp.was_ready = is_ready;
        }

        // 3) 推进主监听 ServerWorker 定时器与连接清理
        collector.reset_events();
        let wi = ingress.process_timers_with(now, Some(ServerHook::Trunk(&mut collector)));
        wait = wait.min(wi);
        apply_handovers(
            &mut collector.handovers,
            &mut table,
            &mut reverse_tok_by_peer,
            &mut reverse_peer_by_tok,
        );

        // 清理已断线的反向挂载会话与非 MBB 断连入口会话，并即时推送 CIRCUIT_DOWN / 重置本地直出连接（稳态零堆分配）
        if !reverse_peer_by_tok.is_empty()
            && reverse_peer_by_tok
                .keys()
                .any(|&tok| !ingress.is_token_ready(tok))
        {
            let dead_rev: Vec<(Token, String)> = reverse_peer_by_tok
                .iter()
                .filter(|(&tok, _)| !ingress.is_token_ready(tok))
                .map(|(&tok, pid)| (tok, pid.clone()))
                .collect();
            for (dead_tok, pid) in dead_rev {
                reverse_peer_by_tok.remove(&dead_tok);
                if reverse_tok_by_peer.get(&pid) == Some(&dead_tok) {
                    reverse_tok_by_peer.remove(&pid);
                    reverse_nonce_by_peer.remove(&pid);
                    for (in_label, in_tok_opt) in table.labels_using_reverse_peer(&pid) {
                        dl_sched.clear_label_queues(in_label);
                        if let Some(in_tok) = in_tok_opt {
                            let down = encode_circuit_down(in_label, CIRCUIT_DOWN_REVERSE_LOST);
                            let _ = ingress.send_reverse_ctrl_single(in_tok, &down);
                        }
                    }
                }
                table.forget_ingress_tok(dead_tok);
            }
        }
        for lost_label in table.prune_dead_ingress_tokens(|tok| ingress.is_token_ready(tok)) {
            dl_sched.clear_label_queues(lost_label);
            #[cfg(feature = "embedded-proxy")]
            if let Some(rc) = local_circuits.get(&lost_label) {
                let _ = rc.tx.send(ExitCircuitInbound::ResetConnections);
                rc.wake_if_needed();
            }
        }

        // 更新可观测指标（纯入站入口会话数 = 总活跃会话数 - 反向挂载出口会话数）
        let total_ready = ingress.active_session_count();
        let rev_count = reverse_tok_by_peer.len();
        handle
            .active_reverse_peers
            .store(rev_count, Ordering::Relaxed);
        handle
            .active_ingress_sessions
            .store(total_ready.saturating_sub(rev_count), Ordering::Relaxed);

        // 4) 对数正态抖动向反向挂载出口回报全网连通度（消除 1500.0ms 固定 0.667Hz 频谱信标）
        if now >= next_hb_at {
            let next_dur = crate::protocol::jitter_duration_ms(hb_base_ms);
            next_hb_at = now + next_dur;
            wait = wait.min(next_dur);
            let reach = handle.reachable_relays.load(Ordering::Acquire);
            let hb = encode_mesh_heartbeat(reach, 0);
            for &rev_tok in reverse_tok_by_peer.values() {
                let _ = ingress.send_reverse_ctrl_single(rev_tok, &hb);
            }
        } else {
            wait = wait.min(next_hb_at.saturating_duration_since(now));
        }

        // 5) 收集本地直出回程包并刷出下行 VIP/DRR 调度队列（无竞争单电路走零分配批量快路径）
        #[cfg(feature = "embedded-proxy")]
        drain_local_out(
            &local_out_rx,
            &local_out_wake_pending,
            &local_circuits,
            &mut dl_sched,
            &table,
            &mut ingress,
            &mut dl_batch,
            &handle,
            now,
        );
        drain_dl_batched(
            &mut dl_sched,
            &table,
            #[cfg(feature = "embedded-proxy")]
            &local_circuits,
            &mut ingress,
            &mut dl_batch,
            &mut dl_run_pkts,
            &mut collector.free_bufs,
            &handle,
            now,
        );

        let quiet_cap = Duration::from_millis(WORKER_QUIET_STOP_POLL_MS);
        if stop.is_some() && quiet && wait > quiet_cap {
            wait = quiet_cap;
        }
        if !dl_sched.is_empty() {
            wait = Duration::ZERO;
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
        collector.reset_events();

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
                ingress.handle_listen_readable_with(now, Some(ServerHook::Trunk(&mut collector)));
                apply_handovers(
                    &mut collector.handovers,
                    &mut table,
                    &mut reverse_tok_by_peer,
                    &mut reverse_peer_by_tok,
                );
                continue;
            }
            for fp in &mut forward_peers {
                let owns = match &fp.transport {
                    ForwardPeerTransport::Srtp { worker, .. } => worker.owns_token(tok),
                    ForwardPeerTransport::Plain(p) => p.owns_token(tok),
                };
                if owns {
                    dl_col_pkts.clear();
                    match &mut fp.transport {
                        ForwardPeerTransport::Srtp { worker, .. } => {
                            let mut sr = Vec::new();
                            let mut sp = Vec::new();
                            let mut gr = Vec::new();
                            {
                                let mut dl_col = ForwardDownlinkCollector {
                                    packets: &mut dl_col_pkts,
                                    free_bufs: &mut collector.free_bufs,
                                };
                                worker.handle_event_trunk(
                                    tok,
                                    &mut dl_col,
                                    now,
                                    &mut sr,
                                    &mut sp,
                                    &mut gr,
                                );
                            }
                            worker.process_post_events_pub(now, sr, sp, gr);
                            for (out_label, pkt) in dl_col_pkts.drain(..) {
                                if let Some(in_label) =
                                    table.lookup_return_from_forward(&fp.peer_id, out_label)
                                {
                                    dl_sched.enqueue(in_label, pkt);
                                } else {
                                    push_trunk_pkt_buf(&mut collector.free_bufs, pkt);
                                }
                            }
                            drain_dl_batched(
                                &mut dl_sched,
                                &table,
                                #[cfg(feature = "embedded-proxy")]
                                &local_circuits,
                                &mut ingress,
                                &mut dl_batch,
                                &mut dl_run_pkts,
                                &mut collector.free_bufs,
                                &handle,
                                now,
                            );
                        }
                        ForwardPeerTransport::Plain(p) => {
                            // 分片边收边发（每片至多 128 包，recvmmsg(32) + sendmmsg(64)）直至 WouldBlock：
                            // 严格维持 EPOLLET 排空语义，大幅削减虚拟化系统调用开销且稳态零堆分配。
                            const PLAIN_RX_SLICE_PKTS: usize = 128;
                            loop {
                                dl_col_pkts.clear();
                                let more = {
                                    let mut dl_col = ForwardDownlinkCollector {
                                        packets: &mut dl_col_pkts,
                                        free_bufs: &mut collector.free_bufs,
                                    };
                                    p.handle_readable_budget(PLAIN_RX_SLICE_PKTS, &mut dl_col, now)
                                };
                                for (out_label, pkt) in dl_col_pkts.drain(..) {
                                    if let Some(in_label) =
                                        table.lookup_return_from_forward(&fp.peer_id, out_label)
                                    {
                                        dl_sched.enqueue(in_label, pkt);
                                    } else {
                                        push_trunk_pkt_buf(&mut collector.free_bufs, pkt);
                                    }
                                }
                                drain_dl_batched(
                                    &mut dl_sched,
                                    &table,
                                    #[cfg(feature = "embedded-proxy")]
                                    &local_circuits,
                                    &mut ingress,
                                    &mut dl_batch,
                                    &mut dl_run_pkts,
                                    &mut collector.free_bufs,
                                    &handle,
                                    now,
                                );
                                if !more {
                                    break;
                                }
                            }
                        }
                    }
                    break;
                }
            }
        }

        // 6) 处理入站控制帧（反向节点 PEER_HELLO 注册回执 + 同端口 boot_nonce 快重启检测 + ingress_tok 防自污染）
        for (tok, ctrl) in collector.inbound_ctrl.drain(..) {
            if let Some((peer_id, boot_nonce_opt)) = decode_peer_hello_with_nonce(&ctrl) {
                table.forget_ingress_tok(tok);
                let prev_nonce = reverse_nonce_by_peer.get(&peer_id).copied();
                if let Some(bn) = boot_nonce_opt {
                    reverse_nonce_by_peer.insert(peer_id.clone(), bn);
                }
                let same_tok_restarted = boot_nonce_opt.is_some()
                    && prev_nonce.is_some()
                    && prev_nonce != boot_nonce_opt;
                let reconnected = match reverse_tok_by_peer.insert(peer_id.clone(), tok) {
                    Some(old_tok) if old_tok != tok => {
                        reverse_peer_by_tok.remove(&old_tok);
                        table.forget_ingress_tok(old_tok);
                        true
                    }
                    Some(old_tok) if old_tok == tok && same_tok_restarted => {
                        ingress.reset_plain_session_replay(tok);
                        true
                    }
                    _ => false,
                };
                reverse_peer_by_tok.insert(tok, peer_id.clone());
                let reach = handle.reachable_relays.load(Ordering::Acquire);
                let ack = encode_peer_hello_ack(true, reach);
                let _ = ingress.send_reverse_ctrl_single(tok, &ack);
                if reconnected {
                    // 反向出口快重启（无论换端口还是 12s 内复用同一源端口）：立即通知上游入口重置内层 QUIC，消除半开僵死！
                    for (in_label, in_tok_opt) in table.labels_using_reverse_peer(&peer_id) {
                        dl_sched.clear_label_queues(in_label);
                        if let Some(in_tok) = in_tok_opt {
                            let down = encode_circuit_down(in_label, CIRCUIT_DOWN_REVERSE_LOST);
                            let _ = ingress.send_reverse_ctrl_single(in_tok, &down);
                        }
                    }
                }
            }
        }

        // 7) 处理入站数据帧：区分来自反向出口的回程包 vs 来自入口干线的上行换标包（稳态零堆分配）
        #[cfg(feature = "embedded-proxy")]
        let mut local_ul_batches: BTreeMap<u32, Vec<(SocketAddr, bytes::BytesMut)>> =
            BTreeMap::new();
        let mut inbound_batch = std::mem::take(&mut collector.inbound_data);
        for (tok, label, payload) in inbound_batch.drain(..) {
            if let Some(rev_peer_id) = reverse_peer_by_tok.get(&tok) {
                // 来自反向挂载出口（如 exit-rev）的回程包 -> 反查 in_label 送入下行 VIP/DRR 队列
                if let Some(in_label) = table.lookup_return_from_reverse(rev_peer_id, label) {
                    dl_sched.enqueue(in_label, payload);
                } else {
                    push_trunk_pkt_buf(&mut collector.free_bufs, payload);
                }
            } else {
                // 来自入口干线（client-ingress 或上游中继）的上行包 -> 仅在命中有效正向路由时记录 ingress_tok，
                // 防止反向节点注册前抢跑到达的未知标签包自污染 ingress_tok 造成回环！
                if let Some(next_hop) = table.record_and_lookup_forward(label, tok) {
                    match next_hop {
                        LabelNextHop::ForwardTrunk { peer_id, out_label } => {
                            let out_lbl = *out_label;
                            if let Some(&idx) = peer_idx_by_id.get(peer_id.as_str()) {
                                let fp = &mut forward_peers[idx];
                                let ok = match &mut fp.transport {
                                    ForwardPeerTransport::Srtp { tunnel_key, worker } => worker
                                        .send_reverse_uplink_single(
                                            *tunnel_key,
                                            out_lbl,
                                            &payload,
                                            now,
                                        ),
                                    ForwardPeerTransport::Plain(p) => {
                                        p.enqueue_data(out_lbl, &payload)
                                    }
                                };
                                if ok {
                                    handle.switched_uplink_pkts.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                            push_trunk_pkt_buf(&mut collector.free_bufs, payload);
                        }
                        LabelNextHop::ReversePeer { peer_id, out_label } => {
                            let out_lbl = *out_label;
                            if let Some(&rev_tok) = reverse_tok_by_peer.get(peer_id.as_str()) {
                                if ingress.send_reverse_data_single(rev_tok, out_lbl, &payload, now)
                                {
                                    handle.switched_uplink_pkts.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                            push_trunk_pkt_buf(&mut collector.free_bufs, payload);
                        }
                        LabelNextHop::LocalExit => {
                            #[cfg(feature = "embedded-proxy")]
                            if local_circuits.contains_key(&label) {
                                let flow_addr = flow_addr_for_label(label);
                                let bm =
                                    crate::proxy::carve_bytes_mut(&mut local_rx_slab, &payload);
                                local_ul_batches
                                    .entry(label)
                                    .or_insert_with(|| Vec::with_capacity(16))
                                    .push((flow_addr, bm));
                            }
                            push_trunk_pkt_buf(&mut collector.free_bufs, payload);
                        }
                    }
                } else {
                    push_trunk_pkt_buf(&mut collector.free_bufs, payload);
                }
            }
        }
        collector.inbound_data = inbound_batch;
        for fp in &mut forward_peers {
            if let ForwardPeerTransport::Plain(p) = &mut fp.transport {
                let _ = p.flush_tx();
            }
        }
        #[cfg(feature = "embedded-proxy")]
        for (label, batch) in local_ul_batches {
            if let Some(rc) = local_circuits.get(&label) {
                let cnt = batch.len() as u64;
                if rc.tx.send(ExitCircuitInbound::PacketBatch(batch)).is_ok() {
                    rc.wake_if_needed();
                    handle
                        .switched_uplink_pkts
                        .fetch_add(cnt, Ordering::Relaxed);
                }
            }
        }

        // 8) 立即刷出本轮产生的下行 VIP/DRR 调度报文（降低 0-hop 延迟）
        #[cfg(feature = "embedded-proxy")]
        drain_local_out(
            &local_out_rx,
            &local_out_wake_pending,
            &local_circuits,
            &mut dl_sched,
            &table,
            &mut ingress,
            &mut dl_batch,
            &handle,
            now,
        );
        drain_dl_batched(
            &mut dl_sched,
            &table,
            #[cfg(feature = "embedded-proxy")]
            &local_circuits,
            &mut ingress,
            &mut dl_batch,
            &mut dl_run_pkts,
            &mut collector.free_bufs,
            &handle,
            now,
        );
    }

    #[cfg(feature = "embedded-proxy")]
    for (_, rc) in local_circuits {
        #[cfg(test)]
        let _ = &rc.last_down_rate_bps;
        rc.shutdown();
    }
    for fp in &mut forward_peers {
        match &mut fp.transport {
            ForwardPeerTransport::Srtp { worker, .. } => worker.graceful_shutdown_all(),
            ForwardPeerTransport::Plain(p) => p.shutdown(),
        }
    }
    ingress.graceful_shutdown_all();
    Ok(())
}
