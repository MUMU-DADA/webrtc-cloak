//! 共享跨境干线入口汇聚枢纽（`TrunkIngressHub`）。
//!
//! 运行在入口端点（`client-ingress` 主路由器）：
//! - 对同一跨境锚点 `Relay`（如 `relay-edge:19643`）严格仅维持 **1 条** 外层 WebRTC-Cloak
//!   （DTLS 1.3 PFS + Dual-SSRC SRTP + Lane-Hunt + 0ms MBB）物理隧道；
//! - 任意数量的并发代理意图（如 `main -> exit-fwd-a`、`ch2 -> exit-rev-b`、`branch -> exit-rev`）
//!   各自运行独立的 `ProxyClientEngine`（启用 A2-Lite 双端临时 ECDH 真 PFS 加密），通过
//!   `0xFFFB + 4B label` 复用同一跨境干线；
//! - 动态热增/热切/热删任意一条意图电路时，外层跨境干线与其他并发电路 **0 断连、0 抖动**；
//! - 集成 `TrunkBandwidthCoordinator`（双向 Brutal 协同配额同步，避免丢包正反馈死循环）与
//!   `TrunkFairScheduler`（`<300B` VIP 15% 保底 + DRR）。

use super::scheduler::{TrunkBandwidthCoordinator, TrunkFairScheduler};
use super::{decode_circuit_down, encode_peer_hello, TrunkFrameSink};
use crate::client::{ClientConfig, ClientWorker};
#[cfg(unix)]
use crate::constants::SHUTDOWN_PIPE_TOKEN;
use crate::constants::{
    outer_udp_hdr_len, worker_udp_write_buf_len, PortableAtomicU64 as AtomicU64, SharedPoll,
    MIO_EVENTS_CAP, WAKE_TOKEN, WORKER_QUIET_STOP_POLL_MS,
};
use crate::protocol::{
    build_dimpl_config_pool_for, detect_cpu_accel, is_shutdown_requested, register_shutdown_poll,
};
use crate::proxy::{A2LiteConfig, FineTimer, ProxyClientEngine, TcpForwardRule, PROXY_TIMER_TOKEN};
use crate::udp_batch::UdpSendBatch;
use bytes::BytesMut;
use mio::{Events, Poll, Token, Waker};
use std::collections::{BTreeMap, VecDeque};
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// 挂载到共享跨境干线上的单条代理意图电路规格。
#[derive(Clone)]
pub struct TrunkCircuitSpec {
    pub label: u32,
    pub intent_id: String,
    pub weight: u16,
    pub socks_listen: Option<SocketAddr>,
    pub tcp_forwards: Vec<TcpForwardRule>,
    pub min_up_bps: u64,
    pub min_down_bps: u64,
    pub max_up_bps: u64,
    pub max_down_bps: u64,
    pub proxy_mtu: Option<u16>,
    pub high_bdp: bool,
    pub a2lite: Option<A2LiteConfig>,
}

/// 单条入口电路保留的上行报文回收缓冲池上限（~384 KiB），消除稳态逐包堆分配/释放。
const MAX_INGRESS_PKT_POOL: usize = 256;
const INGRESS_PKT_BUF_CAP: usize = 1536;

/// 发往单条电路工作线程的下行/控制消息。
enum CircuitInboundMsg {
    OuterState { alive: bool, epoch: u64 },
    PacketBatch(Vec<BytesMut>),
    RateUpdate { up_bps: u64, down_bps: u64 },
    CircuitDown(u8),
    Shutdown,
}

/// 电路线程发往 `TrunkIngressHub` 的上行封装包。
struct CircuitUplinkMsg {
    label: u32,
    pkt: Vec<u8>,
}

/// `TrunkIngressHub` 运行时热操控指令（增/删电路不影响外层干线与其他并发电路）。
enum HubCtrlOp {
    Attach {
        spec: Box<TrunkCircuitSpec>,
        instance_id: u64,
        ready: Arc<AtomicBool>,
    },
    Detach {
        label: u32,
        /// 若为 `Some(id)`，精确摘除指定实例（若摘除的是预热失败的新实例，自动无损恢复排空待命中的旧活跃实例！）。
        expected_instance_id: Option<u64>,
    },
    RaiseBudget {
        up_bps: u64,
        down_bps: u64,
    },
}

struct RunningCircuit {
    instance_id: u64,
    ready_sig: Arc<AtomicBool>,
    tx: mpsc::Sender<CircuitInboundMsg>,
    recycle_tx: mpsc::Sender<Vec<Vec<u8>>>,
    waker: Arc<Waker>,
    in_wake_pending: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl RunningCircuit {
    #[inline]
    fn wake_if_needed(&self) {
        if !self.in_wake_pending.swap(true, Ordering::AcqRel) {
            let _ = self.waker.wake();
        }
    }

    fn shutdown(mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = self.tx.send(CircuitInboundMsg::Shutdown);
        let _ = self.waker.wake();
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }

    fn shutdown_background(mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = self.tx.send(CircuitInboundMsg::Shutdown);
        let _ = self.waker.wake();
        drop(self.handle.take());
    }
}

/// 共享跨境干线入口配置。
#[derive(Clone)]
pub struct TrunkIngressConfig {
    pub node_id: String,
    pub outer_client: ClientConfig,
    /// 共享干线物理上行/下行带宽预算（bit/s），由 `TrunkBandwidthCoordinator` 按 `0.9x` 统一协同分配。
    pub trunk_up_bps: u64,
    pub trunk_down_bps: u64,
    pub initial_circuits: Vec<TrunkCircuitSpec>,
    pub stop: Option<Arc<AtomicBool>>,
    pub quiet: bool,
}

/// 跨线程操控与观测句柄（供 `NodeDaemon` 或集成测试热增删电路、观测单干线不变量）。
pub struct TrunkIngressHandle {
    ops: Mutex<VecDeque<HubCtrlOp>>,
    waker: Mutex<Option<Arc<Waker>>>,
    next_instance_id: AtomicU64,
    circuit_ready: Mutex<BTreeMap<u32, (u64, Arc<AtomicBool>)>>,
    pub outer_ready: Arc<AtomicBool>,
    pub circuit_down_events: Arc<AtomicU64>,
    pub last_circuit_down_label: Arc<AtomicU64>,
    pub rate_updates_pushed: Arc<AtomicU64>,
}

impl TrunkIngressHandle {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            ops: Mutex::new(VecDeque::new()),
            waker: Mutex::new(None),
            next_instance_id: AtomicU64::new(1),
            circuit_ready: Mutex::new(BTreeMap::new()),
            outer_ready: Arc::new(AtomicBool::new(false)),
            circuit_down_events: Arc::new(AtomicU64::new(0)),
            last_circuit_down_label: Arc::new(AtomicU64::new(0)),
            rate_updates_pushed: Arc::new(AtomicU64::new(0)),
        })
    }

    /// 热挂载一条新意图电路到既有单一跨境干线上，返回 `(instance_id, E2E QUIC 就绪信号)`。
    pub fn attach_circuit_with_id(&self, spec: TrunkCircuitSpec) -> (u64, Arc<AtomicBool>) {
        let instance_id = self.next_instance_id.fetch_add(1, Ordering::Relaxed);
        let ready = Arc::new(AtomicBool::new(false));
        if let Ok(mut m) = self.circuit_ready.lock() {
            m.insert(spec.label, (instance_id, Arc::clone(&ready)));
        }
        if let Ok(mut q) = self.ops.lock() {
            q.push_back(HubCtrlOp::Attach {
                spec: Box::new(spec),
                instance_id,
                ready: Arc::clone(&ready),
            });
        }
        self.wake();
        (instance_id, ready)
    }

    /// 热挂载一条新意图电路到既有单一跨境干线上，返回该电路的 E2E QUIC 就绪信号。
    #[allow(dead_code)]
    pub fn attach_circuit(&self, spec: TrunkCircuitSpec) -> Arc<AtomicBool> {
        self.attach_circuit_with_id(spec).1
    }

    /// 按 `(label, expected_instance_id)` 条件热摘除电路：仅当该 `label` 当前实例匹配时生效，
    /// 彻底杜绝排空旧句柄到期时误卸载已切回的新同标签电路。
    pub fn detach_circuit_instance(&self, label: u32, expected_instance_id: Option<u64>) {
        if let Ok(mut m) = self.circuit_ready.lock() {
            let should_remove = m
                .get(&label)
                .is_some_and(|(cur_id, _)| expected_instance_id.is_none_or(|exp| *cur_id == exp));
            if should_remove {
                m.remove(&label);
            }
        }
        if let Ok(mut q) = self.ops.lock() {
            q.push_back(HubCtrlOp::Detach {
                label,
                expected_instance_id,
            });
        }
        self.wake();
    }

    /// 热摘除单条电路（外层跨境干线与其他并发电路 100% 零影响）。
    #[allow(dead_code)]
    pub fn detach_circuit(&self, label: u32) {
        self.detach_circuit_instance(label, None);
    }

    /// 单调上调共享干线上下行预算上限（用于多通道并发按任意顺序挂载时抬升干线配额）。
    pub fn raise_trunk_budget(&self, up_bps: u64, down_bps: u64) {
        if let Ok(mut q) = self.ops.lock() {
            q.push_back(HubCtrlOp::RaiseBudget { up_bps, down_bps });
        }
        self.wake();
    }

    pub fn is_circuit_ready(&self, label: u32) -> bool {
        self.circuit_ready
            .lock()
            .ok()
            .and_then(|m| m.get(&label).map(|(_, b)| b.load(Ordering::Acquire)))
            .unwrap_or(false)
    }

    pub fn attached_circuit_count(&self) -> usize {
        self.circuit_ready.lock().map(|g| g.len()).unwrap_or(0)
    }

    fn register_initial_ready(&self, label: u32, instance_id: u64, ready: Arc<AtomicBool>) {
        if let Ok(mut m) = self.circuit_ready.lock() {
            m.insert(label, (instance_id, ready));
        }
    }

    fn remove_ready_if_matches(&self, label: u32, instance_id: u64) {
        if let Ok(mut m) = self.circuit_ready.lock() {
            if m.get(&label)
                .is_some_and(|(cur_id, _)| *cur_id == instance_id)
            {
                m.remove(&label);
            }
        }
    }

    fn attach_waker(&self, w: Arc<Waker>) {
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

    fn drain_ops(&self) -> Vec<HubCtrlOp> {
        if let Ok(mut q) = self.ops.lock() {
            q.drain(..).collect()
        } else {
            Vec::new()
        }
    }
}

struct IngressSinkCollector {
    dl_packets: Vec<(u32, BytesMut)>,
    rx_slab: BytesMut,
    circuit_downs: Vec<(u32, u8)>,
}

impl IngressSinkCollector {
    fn new() -> Self {
        Self {
            dl_packets: Vec::with_capacity(64),
            rx_slab: BytesMut::with_capacity(64 * 1024),
            circuit_downs: Vec::with_capacity(4),
        }
    }
}

impl TrunkFrameSink for IngressSinkCollector {
    fn on_trunk_data(&mut self, _tok: Token, label: u32, payload: &[u8], _now: Instant) -> bool {
        let bm = crate::proxy::carve_bytes_mut(&mut self.rx_slab, payload);
        self.dl_packets.push((label, bm));
        true
    }

    fn on_trunk_ctrl(&mut self, _tok: Token, payload: &[u8], _now: Instant) {
        if let Some((label, reason)) = decode_circuit_down(payload) {
            self.circuit_downs.push((label, reason));
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_circuit_thread(
    spec: TrunkCircuitSpec,
    instance_id: u64,
    outer_addr: SocketAddr,
    wan_mtu: usize,
    uplink_tx: mpsc::Sender<Vec<CircuitUplinkMsg>>,
    hub_waker: Arc<Waker>,
    hub_wake_pending: Arc<AtomicBool>,
    ready_sig: Arc<AtomicBool>,
    initial_outer_alive: bool,
    initial_outer_epoch: u64,
) -> std::io::Result<RunningCircuit> {
    let (in_tx, in_rx) = mpsc::channel::<CircuitInboundMsg>();
    let (recycle_tx, recycle_rx) = mpsc::channel::<Vec<Vec<u8>>>();
    let in_wake_pending = Arc::new(AtomicBool::new(false));
    let in_wake_pending_c = Arc::clone(&in_wake_pending);
    let stop = Arc::new(AtomicBool::new(false));
    let stop_c = Arc::clone(&stop);
    let ready_c = Arc::clone(&ready_sig);

    let (waker_tx, waker_rx) = mpsc::channel::<std::io::Result<Arc<Waker>>>();
    let label = spec.label;

    let handle = thread::Builder::new()
        .name(format!("trunk-cir-{}", label))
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
            let mut engine = match ProxyClientEngine::new_for_trunk(
                shared_poll,
                outer_addr,
                wan_mtu,
                spec.proxy_mtu,
                spec.high_bdp,
                spec.socks_listen,
                &spec.tcp_forwards,
                spec.max_up_bps,
                spec.max_down_bps,
                spec.a2lite.clone(),
            ) {
                Ok(e) => e,
                Err(e) => {
                    let _ = waker_tx.send(Err(e));
                    return;
                }
            };
            let _ = waker_tx.send(Ok(Arc::clone(&waker)));

            let mut outer_alive = initial_outer_alive;
            let mut outer_epoch = initial_outer_epoch;
            let mut last_gc = Instant::now();
            let mut events = Events::with_capacity(MIO_EVENTS_CAP);
            let mut free_bufs: Vec<Vec<u8>> = Vec::with_capacity(MAX_INGRESS_PKT_POOL);

            while !stop_c.load(Ordering::Acquire) {
                in_wake_pending_c.store(false, Ordering::Release);
                let mut should_exit = false;
                while let Ok(msg) = in_rx.try_recv() {
                    match msg {
                        CircuitInboundMsg::OuterState { alive, epoch } => {
                            outer_alive = alive;
                            outer_epoch = epoch;
                        }
                        CircuitInboundMsg::PacketBatch(pkts) => {
                            for pkt in pkts {
                                engine.feed_trunk_rx_bytes(pkt);
                            }
                        }
                        CircuitInboundMsg::RateUpdate { up_bps, down_bps } => {
                            engine.push_dynamic_rate(up_bps, down_bps);
                        }
                        CircuitInboundMsg::CircuitDown(reason) => {
                            engine.on_trunk_circuit_down(&format!(
                                "relay pushed CIRCUIT_DOWN(reason={})",
                                reason
                            ));
                            ready_c.store(false, Ordering::Release);
                        }
                        CircuitInboundMsg::Shutdown => {
                            should_exit = true;
                            break;
                        }
                    }
                }
                if should_exit || stop_c.load(Ordering::Acquire) {
                    break;
                }

                // 无锁回收 Hub 消费端归还的上行缓冲（不触发额外 eventfd 唤醒）
                while let Ok(mut returned) = recycle_rx.try_recv() {
                    for mut b in returned.drain(..) {
                        if free_bufs.len() < MAX_INGRESS_PKT_POOL {
                            b.clear();
                            free_bufs.push(b);
                        }
                    }
                }

                let now = Instant::now();
                let mut ul_batch: Vec<CircuitUplinkMsg> = Vec::new();
                let wait =
                    engine.drive_trunk_with_epoch(outer_alive, outer_epoch, now, &mut |pkt, _t| {
                        if ul_batch.is_empty() {
                            ul_batch.reserve(32);
                        }
                        let mut buf = free_bufs.pop().unwrap_or_else(|| {
                            Vec::with_capacity(INGRESS_PKT_BUF_CAP.max(pkt.len()))
                        });
                        buf.clear();
                        buf.extend_from_slice(pkt);
                        ul_batch.push(CircuitUplinkMsg { label, pkt: buf });
                    });
                if !ul_batch.is_empty()
                    && uplink_tx.send(ul_batch).is_ok()
                    && !hub_wake_pending.swap(true, Ordering::AcqRel)
                {
                    let _ = hub_waker.wake();
                }

                let is_ready = engine.is_trunk_ready();
                ready_c.store(is_ready, Ordering::Release);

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
                        continue;
                    }
                    if tok == PROXY_TIMER_TOKEN {
                        fine_timer.drain();
                        continue;
                    }
                    engine.handle_trunk_poll_event(ev, now);
                }
            }
            ready_c.store(false, Ordering::Release);
            engine.shutdown_trunk();
        })?;

    let waker = waker_rx
        .recv()
        .map_err(|_| std::io::Error::other("trunk circuit thread aborted during init"))??;
    Ok(RunningCircuit {
        instance_id,
        ready_sig,
        tx: in_tx,
        recycle_tx,
        waker,
        in_wake_pending,
        stop,
        handle: Some(handle),
    })
}

/// 启动单一跨境外层干线汇聚枢纽（严格 1 条跨境 `ClientWorker` 承载 N 条并发 A2-Lite 意图电路）。
pub fn run_trunk_ingress(
    cfg: TrunkIngressConfig,
    handle: Arc<TrunkIngressHandle>,
) -> std::io::Result<()> {
    let quiet = cfg.quiet || cfg.outer_client.quiet;
    let stop = cfg.stop.clone().or_else(|| cfg.outer_client.stop.clone());

    let cpu = detect_cpu_accel();
    let dtls_pool = build_dimpl_config_pool_for(
        cfg.outer_client.cipher_pref,
        &cpu,
        true,
        cfg.outer_client.wan_mtu,
        outer_udp_hdr_len(cfg.outer_client.server_addr),
    );

    let mut poll = Poll::new()?;
    register_shutdown_poll(&poll, quiet, stop.is_some());
    let hub_waker = Arc::new(Waker::new(poll.registry(), WAKE_TOKEN)?);
    handle.attach_waker(Arc::clone(&hub_waker));
    let shared_poll = SharedPoll::new(poll.registry().try_clone()?);

    let tunnel_key = SocketAddr::new(
        IpAddr::V6(Ipv6Addr::new(0xfd00, 0x726b, 0, 0, 0, 0, 0, 1)),
        1,
    );
    let outer_addr = cfg.outer_client.server_addr;
    let wan_mtu = cfg.outer_client.wan_mtu;
    let mut outer = ClientWorker::new_for_trunk_slot(
        0,
        cfg.outer_client.clone(),
        dtls_pool,
        shared_poll,
        tunnel_key,
        0,
    );

    let (uplink_tx, uplink_rx) = mpsc::channel::<Vec<CircuitUplinkMsg>>();
    let hub_wake_pending = Arc::new(AtomicBool::new(false));
    let mut circuits_by_id: BTreeMap<u64, RunningCircuit> = BTreeMap::new();
    let mut active_by_label: BTreeMap<u32, (u64, TrunkCircuitSpec)> = BTreeMap::new();
    let mut standby_by_label: BTreeMap<u32, Vec<(u64, TrunkCircuitSpec)>> = BTreeMap::new();
    let mut ul_sched = TrunkFairScheduler::new();
    let mut bw_coord = TrunkBandwidthCoordinator::new(cfg.trunk_up_bps, cfg.trunk_down_bps);
    let mut ul_batch = UdpSendBatch::new(64, worker_udp_write_buf_len(wan_mtu));

    // 启动初始意图电路
    for spec in cfg.initial_circuits {
        let label = spec.label;
        let instance_id = handle.next_instance_id.fetch_add(1, Ordering::Relaxed);
        let ready = Arc::new(AtomicBool::new(false));
        handle.register_initial_ready(label, instance_id, Arc::clone(&ready));
        ul_sched.set_label_weight(label, spec.weight);
        bw_coord.register_circuit(
            label,
            spec.weight,
            spec.min_up_bps,
            spec.min_down_bps,
            spec.max_up_bps,
            spec.max_down_bps,
        );
        let spec_copy = spec.clone();
        let rc = spawn_circuit_thread(
            spec,
            instance_id,
            outer_addr,
            wan_mtu,
            uplink_tx.clone(),
            Arc::clone(&hub_waker),
            Arc::clone(&hub_wake_pending),
            ready,
            false,
            outer.non_mbb_epoch(),
        )?;
        let _ = rc.instance_id;
        circuits_by_id.insert(instance_id, rc);
        active_by_label.insert(label, (instance_id, spec_copy));
    }

    let mut last_outer_can_tx = false;
    let mut last_outer_alive = false;
    let mut last_outer_epoch = outer.non_mbb_epoch();
    let mut events = Events::with_capacity(MIO_EVENTS_CAP);
    let mut collector = IngressSinkCollector::new();
    let _ = encode_peer_hello(&cfg.node_id);

    loop {
        if is_shutdown_requested(stop.as_ref(), quiet) {
            break;
        }
        let now = Instant::now();

        // 1) 应用跨线程热增/热删意图电路指令（绝不触碰或重建唯一跨境外层干线！）
        let mut topology_changed = false;
        for op in handle.drain_ops() {
            match op {
                HubCtrlOp::Attach {
                    spec,
                    instance_id,
                    ready,
                } => {
                    let label = spec.label;
                    let spec_copy = (*spec).clone();
                    match spawn_circuit_thread(
                        *spec,
                        instance_id,
                        outer_addr,
                        wan_mtu,
                        uplink_tx.clone(),
                        Arc::clone(&hub_waker),
                        Arc::clone(&hub_wake_pending),
                        ready,
                        last_outer_alive,
                        last_outer_epoch,
                    ) {
                        Ok(rc) => {
                            // P0-6: PREPARE 阶段将同 label 的既有活跃实例移入 standby 保活排空（绝不提前强杀！）；
                            // 若新实例 6s 探活失败被 Detach，旧实例可 0-RST 无缝恢复为主用！
                            if let Some(prev) = active_by_label.remove(&label) {
                                standby_by_label.entry(label).or_default().push(prev);
                            }
                            ul_sched.set_label_weight(label, spec_copy.weight);
                            bw_coord.register_circuit(
                                label,
                                spec_copy.weight,
                                spec_copy.min_up_bps,
                                spec_copy.min_down_bps,
                                spec_copy.max_up_bps,
                                spec_copy.max_down_bps,
                            );
                            bw_coord.mark_active(label, now);
                            circuits_by_id.insert(instance_id, rc);
                            active_by_label.insert(label, (instance_id, spec_copy));
                            topology_changed = true;
                        }
                        Err(_) => {
                            handle.remove_ready_if_matches(label, instance_id);
                            if let Some((cur_id, _)) = active_by_label.get(&label) {
                                if let Some(cur_rc) = circuits_by_id.get(cur_id) {
                                    handle.register_initial_ready(
                                        label,
                                        *cur_id,
                                        Arc::clone(&cur_rc.ready_sig),
                                    );
                                }
                            }
                        }
                    }
                }
                HubCtrlOp::Detach {
                    label,
                    expected_instance_id,
                } => match expected_instance_id {
                    None => {
                        if let Some((act_id, _)) = active_by_label.remove(&label) {
                            if let Some(rc) = circuits_by_id.remove(&act_id) {
                                rc.shutdown_background();
                            }
                        }
                        if let Some(st_list) = standby_by_label.remove(&label) {
                            for (st_id, _) in st_list {
                                if let Some(rc) = circuits_by_id.remove(&st_id) {
                                    rc.shutdown_background();
                                }
                            }
                        }
                        ul_sched.remove_label(label);
                        bw_coord.unregister_circuit(label);
                        topology_changed = true;
                    }
                    Some(target_id) => {
                        // 情况 A：正常 COMMIT 后排空到期的旧实例从 standby 摘除 -> 当前新活跃电路零感知！
                        let mut removed_standby = false;
                        if let Some(st_list) = standby_by_label.get_mut(&label) {
                            if let Some(pos) = st_list.iter().position(|(id, _)| *id == target_id) {
                                st_list.remove(pos);
                                removed_standby = true;
                            }
                            if st_list.is_empty() {
                                standby_by_label.remove(&label);
                            }
                        }
                        if removed_standby {
                            if let Some(rc) = circuits_by_id.remove(&target_id) {
                                rc.shutdown_background();
                            }
                        } else if active_by_label
                            .get(&label)
                            .is_some_and(|(act_id, _)| *act_id == target_id)
                        {
                            // 情况 B：PREPARE 预热失败回滚（或当前活跃实例直接卸载）-> 若存在待命旧实例立即无损恢复！
                            active_by_label.remove(&label);
                            if let Some(rc) = circuits_by_id.remove(&target_id) {
                                rc.shutdown_background();
                            }
                            let mut should_remove_st = false;
                            let restored = standby_by_label.get_mut(&label).and_then(|st_list| {
                                let popped = st_list.pop();
                                should_remove_st = st_list.is_empty();
                                popped
                            });
                            if should_remove_st {
                                standby_by_label.remove(&label);
                            }
                            if let Some((prev_id, prev_spec)) = restored {
                                ul_sched.set_label_weight(label, prev_spec.weight);
                                bw_coord.register_circuit(
                                    label,
                                    prev_spec.weight,
                                    prev_spec.min_up_bps,
                                    prev_spec.min_down_bps,
                                    prev_spec.max_up_bps,
                                    prev_spec.max_down_bps,
                                );
                                bw_coord.mark_active(label, now);
                                if let Some(prev_rc) = circuits_by_id.get(&prev_id) {
                                    handle.register_initial_ready(
                                        label,
                                        prev_id,
                                        Arc::clone(&prev_rc.ready_sig),
                                    );
                                }
                                active_by_label.insert(label, (prev_id, prev_spec));
                            } else {
                                ul_sched.remove_label(label);
                                bw_coord.unregister_circuit(label);
                            }
                            topology_changed = true;
                        }
                    }
                },
                HubCtrlOp::RaiseBudget { up_bps, down_bps } => {
                    if bw_coord.raise_budget(up_bps, down_bps) {
                        topology_changed = true;
                    }
                }
            }
        }

        // 2) 推进唯一跨境外层干线状态机
        outer.ensure_persistent_tunnel(tunnel_key, now);
        let mut sr = Vec::new();
        let mut sp = Vec::new();
        let mut gr = Vec::new();
        let mut wait = outer.process_timers_for_trunk(now, &mut sr, &mut sp, &mut gr);
        outer.process_post_events_pub(now, sr, sp, gr);

        let cur_can_tx = outer.ready_upstream_tok(tunnel_key).is_some();
        let cur_alive = outer.has_live_or_migrating_tunnel(tunnel_key);
        let cur_epoch = outer.non_mbb_epoch();

        if cur_can_tx != last_outer_can_tx {
            last_outer_can_tx = cur_can_tx;
            handle.outer_ready.store(cur_can_tx, Ordering::Release);
            if cur_can_tx {
                topology_changed = true;
            }
        }
        if cur_alive != last_outer_alive || cur_epoch != last_outer_epoch {
            last_outer_alive = cur_alive;
            last_outer_epoch = cur_epoch;
            for rc in circuits_by_id.values() {
                let _ = rc.tx.send(CircuitInboundMsg::OuterState {
                    alive: cur_alive,
                    epoch: cur_epoch,
                });
                rc.wake_if_needed();
            }
            if cur_alive {
                topology_changed = true;
            }
        }

        // 3) 收集所有电路线程发来的内层 QUIC 上行包，按外层真实线包预算累计活跃度并送入 VIP/DRR 调度器
        hub_wake_pending.store(false, Ordering::Release);
        while let Ok(batch) = uplink_rx.try_recv() {
            if cur_alive {
                for msg in batch {
                    let wire_est = if msg.pkt.len() < 160 {
                        msg.pkt.len() + 190
                    } else {
                        msg.pkt.len() + 48
                    };
                    bw_coord.record_traffic(msg.label, wire_est, now);
                    ul_sched.enqueue(msg.label, msg.pkt);
                }
            } else if !batch.is_empty() {
                let batch_label = batch[0].label;
                let recycled: Vec<Vec<u8>> = batch.into_iter().map(|m| m.pkt).collect();
                if let Some((act_id, _)) = active_by_label.get(&batch_label) {
                    if let Some(rc) = circuits_by_id.get(act_id) {
                        let _ = rc.recycle_tx.send(recycled);
                    }
                }
            }
        }
        if !cur_alive && !ul_sched.is_empty() {
            // 外层已彻底断连时立即丢弃陈旧包，防止重连瞬间把数千过期包砸向新链路
            ul_sched.clear_all_queues();
        }

        // 4) 协同重新分配上下行 Brutal 带宽预算（双向防互搏，无丢包正反馈）
        if cur_can_tx {
            for upd in bw_coord.rebalance(now, topology_changed) {
                if let Some((act_id, _)) = active_by_label.get(&upd.label) {
                    if let Some(rc) = circuits_by_id.get(act_id) {
                        let _ = rc.tx.send(CircuitInboundMsg::RateUpdate {
                            up_bps: upd.up_bps,
                            down_bps: upd.down_bps,
                        });
                        rc.wake_if_needed();
                        handle.rate_updates_pushed.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }

        // 5) 经 VIP(<300B) + DRR 出队并沿唯一跨境 SRTP 干线批量发送 `0xFFFB + label` 帧（sendmmsg(64)）并归池上行缓冲
        if cur_can_tx && !ul_sched.is_empty() {
            let mut recycle_by_label: BTreeMap<u32, Vec<Vec<u8>>> = BTreeMap::new();
            while let Some((label, pkt)) = ul_sched.dequeue() {
                if ul_batch.is_full() {
                    let _ = outer.flush_reverse_uplink_batch(tunnel_key, &mut ul_batch, now);
                }
                if let Some(slot) = ul_batch.next_slot_mut() {
                    if let Some(wn) =
                        outer.encrypt_reverse_uplink_into_slot(tunnel_key, label, &pkt, slot, now)
                    {
                        ul_batch.commit_slot(wn, pkt.len() as u64, None);
                    }
                }
                recycle_by_label
                    .entry(label)
                    .or_insert_with(|| Vec::with_capacity(32))
                    .push(pkt);
            }
            if !ul_batch.is_empty() {
                let _ = outer.flush_reverse_uplink_batch(tunnel_key, &mut ul_batch, now);
            }
            for (lbl, pkts) in recycle_by_label {
                if let Some((act_id, _)) = active_by_label.get(&lbl) {
                    if let Some(rc) = circuits_by_id.get(act_id) {
                        let _ = rc.recycle_tx.send(pkts);
                    }
                }
            }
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
        collector.dl_packets.clear();
        collector.circuit_downs.clear();
        let mut sr = Vec::new();
        let mut sp = Vec::new();
        let mut gr = Vec::new();

        for ev in events.iter() {
            let tok = ev.token();
            #[cfg(unix)]
            if tok == SHUTDOWN_PIPE_TOKEN {
                continue;
            }
            if tok == WAKE_TOKEN {
                continue;
            }
            if outer.owns_token(tok) {
                outer.handle_event_trunk(tok, &mut collector, now, &mut sr, &mut sp, &mut gr);
            }
        }
        outer.process_post_events_pub(now, sr, sp, gr);

        // 6) 分发来自中继的下行 `0xFFFB + label` 包至对应意图电路（过渡期同步投递待命旧实例，0-RST 排空）
        if !collector.dl_packets.is_empty() {
            let mut per_label: BTreeMap<u32, Vec<BytesMut>> = BTreeMap::new();
            for (label, pkt) in collector.dl_packets.drain(..) {
                bw_coord.record_traffic(label, pkt.len(), now);
                if active_by_label.contains_key(&label) || standby_by_label.contains_key(&label) {
                    per_label
                        .entry(label)
                        .or_insert_with(|| Vec::with_capacity(32))
                        .push(pkt);
                }
            }
            for (label, batch) in per_label {
                if let Some(st_list) = standby_by_label.get(&label) {
                    for (st_id, _) in st_list {
                        if let Some(st_rc) = circuits_by_id.get(st_id) {
                            let st_batch: Vec<BytesMut> =
                                batch.iter().map(|b| BytesMut::from(&b[..])).collect();
                            let _ = st_rc.tx.send(CircuitInboundMsg::PacketBatch(st_batch));
                            st_rc.wake_if_needed();
                        }
                    }
                }
                if let Some((act_id, _)) = active_by_label.get(&label) {
                    if let Some(rc) = circuits_by_id.get(act_id) {
                        let _ = rc.tx.send(CircuitInboundMsg::PacketBatch(batch));
                        rc.wake_if_needed();
                    }
                }
            }
        }

        // 7) 响应中继带内反推的 `TRUNK_OP_CIRCUIT_DOWN(label, reason)`（零空闲信标秒级故障感知 + 清空死包）
        for (label, reason) in collector.circuit_downs.drain(..) {
            handle.circuit_down_events.fetch_add(1, Ordering::Relaxed);
            handle
                .last_circuit_down_label
                .store(label as u64, Ordering::Release);
            ul_sched.clear_label_queues(label);
            if let Some((act_id, _)) = active_by_label.get(&label) {
                if let Some(rc) = circuits_by_id.get(act_id) {
                    let _ = rc.tx.send(CircuitInboundMsg::CircuitDown(reason));
                    rc.wake_if_needed();
                }
            }
            if let Some(st_list) = standby_by_label.get(&label) {
                for (st_id, _) in st_list {
                    if let Some(st_rc) = circuits_by_id.get(st_id) {
                        let _ = st_rc.tx.send(CircuitInboundMsg::CircuitDown(reason));
                        st_rc.wake_if_needed();
                    }
                }
            }
        }
    }

    handle.outer_ready.store(false, Ordering::Release);
    for (_, rc) in circuits_by_id {
        rc.shutdown();
    }
    outer.graceful_shutdown_all();
    Ok(())
}
