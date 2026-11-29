//! 零解密 L4 UDP 透传中继表（`webrtc-cloak relay --upstream-mode passthrough`）。
//!
//! 特性：
//! - 零加解密、零 PSK 依赖：中继节点不做任何 DTLS/SRTP 加解密或包头改写，客户端与出口端到端直连；
//! - 原生双栈协议转换：支持入站 IPv6（例如家宽公网 IPv6）零开销透传至出站 IPv4 出口（及反向）；
//! - 每客户端源端口独立固定出站 UDP 套接字：完整保留客户端 `--lane-hunt` 多路探测与 0ms MBB 轮换语意；
//! - 支持 Linux `recvmmsg`/`sendmmsg` 批量收发与过渡期 `AB` 排空模式（热切换零丢包）。

use super::log;
use crate::constants::{
    is_transient_socket_err, unspecified_addr_for, worker_udp_recv_buf_len, SharedPoll,
    PASSTHROUGH_TOK_BASE, SOCK_BUF_16MIB,
};
use crate::protocol::{rewrite_stun_success_xor_mapped, stun_hmac_key, verify_stun_request_fast};
use crate::server::make_udp_socket;
use crate::telemetry::WorkerSnapshot;
use crate::udp_batch::{is_udp_batch_active, UdpRecvBatch, UdpSendBatch};
use mio::net::UdpSocket as MioUdpSocket;
use mio::{Interest, Token};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

pub const DEFAULT_PASSTHROUGH_SLOT_ID: &str = "default";
/// 双向包数 `<= 2` 的未建连探测会话（如 `LANE HUNT` STUN 候选）快速回收阈值（15 秒），
/// 防止每次抽卡在透传中继上残留多达 23 个 16MiB 缓冲套接字达 120s。
const PASSTHROUGH_EMBRYONIC_IDLE: Duration = Duration::from_secs(15);
/// 透传中继首包 STUN `txid` 防重放缓存上限（每 Worker 8192 条，完全覆盖 ±10s 新鲜度窗口）。
const PASSTHROUGH_SEEN_TXID_CAP: usize = 8192;
/// 透传中继首包 STUN `txid` 防重放存活时长（25s > 2 * STUN_MAX_SKEW_SECS = 20s）。
const PASSTHROUGH_SEEN_TXID_TTL: Duration = Duration::from_secs(25);

struct PassthroughTxidFilter {
    seen: HashMap<[u8; 12], Instant>,
    order: VecDeque<([u8; 12], Instant)>,
}

impl PassthroughTxidFilter {
    fn new() -> Self {
        Self {
            seen: HashMap::with_capacity(256),
            order: VecDeque::with_capacity(256),
        }
    }

    fn purge_expired(&mut self, now: Instant) {
        while let Some(&(txid, at)) = self.order.front() {
            if now.saturating_duration_since(at) > PASSTHROUGH_SEEN_TXID_TTL
                || self.order.len() > PASSTHROUGH_SEEN_TXID_CAP
            {
                self.order.pop_front();
                if self.seen.get(&txid) == Some(&at) {
                    self.seen.remove(&txid);
                }
            } else {
                break;
            }
        }
    }

    #[inline]
    fn check_and_insert(&mut self, txid: [u8; 12], now: Instant) -> bool {
        self.purge_expired(now);
        if let Some(&prev) = self.seen.get(&txid) {
            if now.saturating_duration_since(prev) <= PASSTHROUGH_SEEN_TXID_TTL {
                return false;
            }
        }
        self.seen.insert(txid, now);
        self.order.push_back((txid, now));
        true
    }
}

#[inline]
fn is_embryonic_session(s: &PassthroughSession) -> bool {
    s.rx_pkts <= 2 || s.tx_pkts <= 2
}

/// 单个透传路由槽位（支持基于 `profile_id` / `stun_scope` 派生 `stun_verify_key` 的首包无损着色）。
///
/// 当 `stun_scope_psk` 为 `Some` 时，中继仅凭该派生子键区分未知五元组首包 STUN 归属
/// （支持单端口同时常驻多条独立着色槽位 + 2PC `staging` 预热槽位），不持有端到端 `link_psk` 或 DTLS 私钥，
/// 100% 保持零解密透传端到端机密性，同时对全网垃圾 UDP 扫描 0 字节静默丢弃。
#[derive(Clone)]
pub struct PassthroughSlot {
    pub slot_id: String,
    pub profile_id: String,
    pub target_addr: SocketAddr,
    pub stun_scope_psk: Option<[u8; 32]>,
    pub stun_mi_key: Option<[u8; 32]>,
}

impl PassthroughSlot {
    pub fn uncolored(target_addr: SocketAddr) -> Self {
        Self {
            slot_id: DEFAULT_PASSTHROUGH_SLOT_ID.to_string(),
            profile_id: String::new(),
            target_addr,
            stun_scope_psk: None,
            stun_mi_key: None,
        }
    }

    pub fn colored(
        profile_id: impl Into<String>,
        target_addr: SocketAddr,
        stun_scope_psk: [u8; 32],
    ) -> Self {
        let mi = stun_hmac_key(&stun_scope_psk);
        Self {
            slot_id: DEFAULT_PASSTHROUGH_SLOT_ID.to_string(),
            profile_id: profile_id.into(),
            target_addr,
            stun_scope_psk: Some(stun_scope_psk),
            stun_mi_key: Some(mi),
        }
    }

    pub fn for_channel(mut self, slot_id: impl Into<String>) -> Self {
        let id = slot_id.into();
        if !id.is_empty() {
            self.slot_id = id;
        }
        self
    }

    #[inline]
    fn match_first_packet_txid(&self, pkt: &[u8]) -> Option<Option<[u8; 12]>> {
        match (self.stun_scope_psk.as_ref(), self.stun_mi_key.as_ref()) {
            (Some(scope_psk), Some(mi_key)) => {
                verify_stun_request_fast(pkt, scope_psk, mi_key).map(Some)
            }
            _ => Some(None),
        }
    }
}

struct MatchedSlotRoute {
    target_addr: SocketAddr,
    staging_slot_id: Option<String>,
    stun_mi_key: Option<[u8; 32]>,
    txid: Option<[u8; 12]>,
}

/// 零解密透传中继配置（`webrtc-cloak relay --upstream-mode passthrough`）。
#[derive(Clone)]
pub struct PassthroughConfig {
    pub target_addr: SocketAddr,
    pub max_sessions: usize,
    pub wan_mtu: usize,
    pub udp_batch: usize,
    pub idle_timeout_secs: u64,
}

struct PassthroughSession {
    peer_addr: SocketAddr,
    target_addr: SocketAddr,
    upstream: MioUdpSocket,
    up_lport: u16,
    last_active: Instant,
    staging_slot_id: Option<String>,
    stun_mi_key: Option<[u8; 32]>,
    tx_pkts: u64,
    tx_bytes: u64,
    rx_pkts: u64,
    rx_bytes: u64,
}

#[derive(Default)]
struct PassthroughSlotPair {
    active: Option<PassthroughSlot>,
    staging: Option<PassthroughSlot>,
}

/// 单线程零锁 L4 UDP 多通道透传表（可独立运行，也可在热切换过渡期与 `ServerWorker` 共存于同一 `mio::Poll`）。
///
/// 同一个 `:19643/udp` 监听端口可同时挂载任意多条命名着色槽位（如 `main` / `res` / `tw`），
/// 互不干扰地并行转发各自的目标出口，并支持按通道独立执行 2PC `PREPARE / COMMIT / ABORT / REMOVE`。
pub(crate) struct PassthroughTable {
    worker_id: usize,
    slots: BTreeMap<String, PassthroughSlotPair>,
    has_explicit_slot: bool,
    fallback_target_addr: SocketAddr,
    poll: SharedPoll,
    max_sessions: usize,
    idle_dur: Duration,
    /// `true` 表示当前处于切出排空态：已存在的客户端流继续双工转发直到自然空闲，新流不再进入本表。
    draining: bool,
    sessions_by_token: HashMap<Token, PassthroughSession>,
    token_by_peer: HashMap<SocketAddr, Token>,
    seen_txids: PassthroughTxidFilter,
    next_tok_off: usize,
    rbuf: Vec<u8>,
    rx_batch: Option<UdpRecvBatch>,
    tx_batch: Option<UdpSendBatch>,
    last_active_up_sport: u16,
    closed_tx_pkts: u64,
    closed_tx_bytes: u64,
    closed_rx_pkts: u64,
    closed_rx_bytes: u64,
    unauth_drops: u64,
}

impl PassthroughTable {
    pub(crate) fn new(worker_id: usize, cfg: PassthroughConfig, poll: SharedPoll) -> Self {
        let buf_len = worker_udp_recv_buf_len(cfg.wan_mtu);
        let batch_enabled = is_udp_batch_active(cfg.udp_batch);
        let rx_batch = batch_enabled.then(|| UdpRecvBatch::new(cfg.udp_batch, buf_len));
        let tx_batch = batch_enabled.then(|| UdpSendBatch::new(cfg.udp_batch, buf_len));
        let mut slots = BTreeMap::new();
        slots.insert(
            DEFAULT_PASSTHROUGH_SLOT_ID.to_string(),
            PassthroughSlotPair {
                active: Some(PassthroughSlot::uncolored(cfg.target_addr)),
                staging: None,
            },
        );
        Self {
            worker_id,
            slots,
            has_explicit_slot: false,
            fallback_target_addr: cfg.target_addr,
            poll,
            max_sessions: cfg.max_sessions.max(1),
            idle_dur: Duration::from_secs(cfg.idle_timeout_secs.max(15)),
            draining: false,
            sessions_by_token: HashMap::with_capacity(64),
            token_by_peer: HashMap::with_capacity(64),
            seen_txids: PassthroughTxidFilter::new(),
            next_tok_off: 0,
            rbuf: vec![0u8; buf_len],
            rx_batch,
            tx_batch,
            last_active_up_sport: 0,
            closed_tx_pkts: 0,
            closed_tx_bytes: 0,
            closed_rx_pkts: 0,
            closed_rx_bytes: 0,
            unauth_drops: 0,
        }
    }

    #[inline]
    pub(crate) fn target_addr(&self) -> SocketAddr {
        if let Some(def) = self
            .slots
            .get(DEFAULT_PASSTHROUGH_SLOT_ID)
            .and_then(|p| p.active.as_ref())
        {
            return def.target_addr;
        }
        for pair in self.slots.values() {
            if let Some(ref act) = pair.active {
                return act.target_addr;
            }
        }
        self.fallback_target_addr
    }

    fn clear_bootstrap_placeholder_if_needed(&mut self, incoming_slot_id: &str) {
        if !self.has_explicit_slot && incoming_slot_id != DEFAULT_PASSTHROUGH_SLOT_ID {
            let is_placeholder = self
                .slots
                .get(DEFAULT_PASSTHROUGH_SLOT_ID)
                .is_some_and(|p| {
                    p.staging.is_none()
                        && p.active
                            .as_ref()
                            .is_some_and(|s| s.profile_id.is_empty() && s.stun_scope_psk.is_none())
                });
            if is_placeholder {
                self.slots.remove(DEFAULT_PASSTHROUGH_SLOT_ID);
            }
        }
        self.has_explicit_slot = true;
    }

    pub(crate) fn set_active_slot(&mut self, slot: PassthroughSlot) {
        let sid = if slot.slot_id.is_empty() {
            DEFAULT_PASSTHROUGH_SLOT_ID.to_string()
        } else {
            slot.slot_id.clone()
        };
        self.clear_bootstrap_placeholder_if_needed(&sid);
        self.fallback_target_addr = slot.target_addr;
        self.slots.entry(sid).or_default().active = Some(slot);
        self.draining = false;
    }

    /// 挂载 2PC `PREPARED` 阶段的预热槽位（按 `slot.slot_id` 支持同端口多独立链路并发与零歧义预热）。
    pub(crate) fn set_staging_slot(&mut self, slot: PassthroughSlot) {
        let sid = if slot.slot_id.is_empty() {
            DEFAULT_PASSTHROUGH_SLOT_ID.to_string()
        } else {
            slot.slot_id.clone()
        };
        log(
            self.worker_id,
            &format!(
                "PASSTHROUGH STAGING slot='{}' profile='{}' -> {} (colored={})",
                sid,
                slot.profile_id,
                slot.target_addr,
                slot.stun_scope_psk.is_some()
            ),
        );
        self.slots.entry(sid).or_default().staging = Some(slot);
    }

    /// 2PC `COMMIT`（默认槽位）：原子将默认通道 `staging` 翻转为 `active`。
    pub(crate) fn commit_staging_slot(&mut self) -> bool {
        self.commit_named_staging_slot(DEFAULT_PASSTHROUGH_SLOT_ID)
    }

    /// 2PC `COMMIT`（指定通道）：原子将该通道的 `staging` 翻转为 `active`，其他通道与存量旧流 0 影响。
    pub(crate) fn commit_named_staging_slot(&mut self, slot_id: &str) -> bool {
        let staged = self.slots.get_mut(slot_id).and_then(|p| p.staging.take());
        let Some(staged) = staged else {
            return false;
        };
        self.clear_bootstrap_placeholder_if_needed(slot_id);
        for sess in self.sessions_by_token.values_mut() {
            if sess.staging_slot_id.as_deref() == Some(slot_id) {
                sess.staging_slot_id = None;
            }
        }
        log(
            self.worker_id,
            &format!(
                "PASSTHROUGH COMMIT slot='{}' profile='{}' -> {} (total_slots={}, total_flows={})",
                slot_id,
                staged.profile_id,
                staged.target_addr,
                self.slots.len(),
                self.sessions_by_token.len()
            ),
        );
        self.fallback_target_addr = staged.target_addr;
        self.slots.entry(slot_id.to_string()).or_default().active = Some(staged);
        self.draining = false;
        true
    }

    /// 2PC `ABORT`（默认槽位）：清除默认通道未提交的预热流。
    pub(crate) fn abort_staging_slot(&mut self) {
        self.abort_named_staging_slot(DEFAULT_PASSTHROUGH_SLOT_ID);
    }

    /// 2PC `ABORT`（指定通道）：仅回收该通道未提交的预热流，其余通道与旧 `active` 100% 零影响。
    pub(crate) fn abort_named_staging_slot(&mut self, slot_id: &str) {
        let staged = self.slots.get_mut(slot_id).and_then(|p| p.staging.take());
        if let Some(staged) = staged {
            let staging_toks: Vec<Token> = self
                .sessions_by_token
                .iter()
                .filter(|(_, s)| s.staging_slot_id.as_deref() == Some(slot_id))
                .map(|(&t, _)| t)
                .collect();
            for tok in staging_toks {
                self.remove_session(tok);
            }
            if self
                .slots
                .get(slot_id)
                .is_some_and(|p| p.active.is_none() && p.staging.is_none())
            {
                self.slots.remove(slot_id);
            }
            log(
                self.worker_id,
                &format!(
                    "PASSTHROUGH ABORT slot='{}' staging profile='{}' -> {} (retained flows={})",
                    slot_id,
                    staged.profile_id,
                    staged.target_addr,
                    self.sessions_by_token.len()
                ),
            );
        }
    }

    /// 停用并移除指定通道槽位（存量五元组继续在 `sessions_by_token` 中 0-RST 自然排空，新首包不再命中）。
    pub(crate) fn remove_named_slot(&mut self, slot_id: &str) {
        self.abort_named_staging_slot(slot_id);
        if self.slots.remove(slot_id).is_some() {
            log(
                self.worker_id,
                &format!(
                    "PASSTHROUGH REMOVE slot='{}' (remaining_slots={}, draining_flows={})",
                    slot_id,
                    self.slots.len(),
                    self.sessions_by_token.len()
                ),
            );
        }
    }

    /// 热更新默认通道后续新客户端流的目标出口地址；已有活跃流继续沿原出站五元组无感排空。
    pub(crate) fn set_target_addr(&mut self, new_target: SocketAddr) {
        self.fallback_target_addr = new_target;
        self.slots
            .entry(DEFAULT_PASSTHROUGH_SLOT_ID.to_string())
            .or_default()
            .active = Some(PassthroughSlot::uncolored(new_target));
        self.draining = false;
    }

    fn match_first_packet_slot(&self, pkt: &[u8]) -> Option<MatchedSlotRoute> {
        // 1) 优先匹配所有已着色 `staging` 预热槽位（2PC 金丝雀优先命中预热通道）
        for (sid, pair) in &self.slots {
            if let Some(ref st) = pair.staging {
                if st.stun_scope_psk.is_some() {
                    if let Some(txid) = st.match_first_packet_txid(pkt) {
                        return Some(MatchedSlotRoute {
                            target_addr: st.target_addr,
                            staging_slot_id: Some(sid.clone()),
                            stun_mi_key: st.stun_mi_key,
                            txid,
                        });
                    }
                }
            }
        }
        // 2) 匹配所有已着色 `active` 常驻槽位（单端口并行承载多条独立代理链路）
        for pair in self.slots.values() {
            if let Some(ref act) = pair.active {
                if act.stun_scope_psk.is_some() {
                    if let Some(txid) = act.match_first_packet_txid(pkt) {
                        return Some(MatchedSlotRoute {
                            target_addr: act.target_addr,
                            staging_slot_id: None,
                            stun_mi_key: act.stun_mi_key,
                            txid,
                        });
                    }
                }
            }
        }
        // 3) 兼容无着色模式：先 fallback 无着色 staging，再 fallback 无着色 active
        for (sid, pair) in &self.slots {
            if let Some(ref st) = pair.staging {
                if st.stun_scope_psk.is_none() {
                    return Some(MatchedSlotRoute {
                        target_addr: st.target_addr,
                        staging_slot_id: Some(sid.clone()),
                        stun_mi_key: None,
                        txid: None,
                    });
                }
            }
        }
        for pair in self.slots.values() {
            if let Some(ref act) = pair.active {
                if act.stun_scope_psk.is_none() {
                    return Some(MatchedSlotRoute {
                        target_addr: act.target_addr,
                        staging_slot_id: None,
                        stun_mi_key: None,
                        txid: None,
                    });
                }
            }
        }
        None
    }

    pub(crate) fn set_draining(&mut self, draining: bool) {
        self.draining = draining;
    }

    #[inline]
    pub(crate) fn active_sessions(&self) -> usize {
        self.sessions_by_token.len()
    }

    #[inline]
    pub(crate) fn has_peer(&self, peer_addr: SocketAddr) -> bool {
        self.token_by_peer.contains_key(&peer_addr)
    }

    #[inline]
    pub(crate) fn owns_token(&self, tok: Token) -> bool {
        tok.0 >= PASSTHROUGH_TOK_BASE && tok.0 < usize::MAX - 16
    }

    fn alloc_token(&mut self) -> Token {
        let span = (usize::MAX - 16)
            .saturating_sub(PASSTHROUGH_TOK_BASE)
            .max(1);
        loop {
            let off = self.next_tok_off;
            self.next_tok_off = (self.next_tok_off + 1) % span;
            let tok = Token(PASSTHROUGH_TOK_BASE + off);
            if !self.sessions_by_token.contains_key(&tok) {
                return tok;
            }
        }
    }

    fn session_idle_limit(&self, s: &PassthroughSession) -> Duration {
        if is_embryonic_session(s) {
            PASSTHROUGH_EMBRYONIC_IDLE.min(self.idle_dur)
        } else {
            self.idle_dur
        }
    }

    fn evict_if_full(&mut self, now: Instant) {
        if self.sessions_by_token.len() < self.max_sessions {
            return;
        }
        // 1) 先清理所有已超时的空闲/胚胎探测会话
        let expired: Vec<Token> = self
            .sessions_by_token
            .iter()
            .filter(|(_, s)| {
                now.saturating_duration_since(s.last_active) >= self.session_idle_limit(s)
            })
            .map(|(&t, _)| t)
            .collect();
        for tok in expired {
            self.remove_session(tok);
        }
        if self.sessions_by_token.len() < self.max_sessions {
            return;
        }
        // 2) 若仍满载，严格优先淘汰最旧的未建连胚胎探测会话，绝不让探测包挤占已建连主隧道！
        let victim = self
            .sessions_by_token
            .iter()
            .filter(|(_, s)| is_embryonic_session(s))
            .min_by_key(|(_, s)| s.last_active)
            .or_else(|| {
                self.sessions_by_token
                    .iter()
                    .min_by_key(|(_, s)| s.last_active)
            })
            .map(|(&t, _)| t);
        if let Some(oldest_tok) = victim {
            self.remove_session(oldest_tok);
        }
    }

    fn remove_session(&mut self, tok: Token) {
        if let Some(mut s) = self.sessions_by_token.remove(&tok) {
            self.token_by_peer.remove(&s.peer_addr);
            let _ = self.poll.registry().deregister(&mut s.upstream);
            self.closed_tx_pkts = self.closed_tx_pkts.saturating_add(s.tx_pkts);
            self.closed_tx_bytes = self.closed_tx_bytes.saturating_add(s.tx_bytes);
            self.closed_rx_pkts = self.closed_rx_pkts.saturating_add(s.rx_pkts);
            self.closed_rx_bytes = self.closed_rx_bytes.saturating_add(s.rx_bytes);
        }
    }

    fn get_or_create_session(
        &mut self,
        peer_addr: SocketAddr,
        pkt: &[u8],
        now: Instant,
    ) -> Option<Token> {
        if let Some(&tok) = self.token_by_peer.get(&peer_addr) {
            return Some(tok);
        }
        if self.draining {
            return None;
        }
        // 冷路径：跨全部命名通道按 `colored staging -> colored active -> uncolored` 顺序首包路由，
        // 单端口并行承载多条独立链路，着色模式下未命中探测包或跨端口重放 `txid` 100% 0 字节静默丢弃。
        let Some(MatchedSlotRoute {
            target_addr,
            staging_slot_id,
            stun_mi_key,
            txid: txid_opt,
        }) = self.match_first_packet_slot(pkt)
        else {
            self.unauth_drops = self.unauth_drops.saturating_add(1);
            return None;
        };
        if let Some(txid) = txid_opt {
            if !self.seen_txids.check_and_insert(txid, now) {
                self.unauth_drops = self.unauth_drops.saturating_add(1);
                return None;
            }
        }
        let is_staging = staging_slot_id.is_some();

        self.evict_if_full(now);
        let bind_addr = unspecified_addr_for(target_addr);
        let mut sock = match make_udp_socket(bind_addr, Some(target_addr), false, SOCK_BUF_16MIB) {
            Ok(s) => s,
            Err(e) => {
                log(
                    self.worker_id,
                    &format!(
                        "passthrough socket create failed peer={} -> {}: {}",
                        peer_addr, target_addr, e
                    ),
                );
                return None;
            }
        };
        let up_lport = sock.local_addr().map(|a| a.port()).unwrap_or(0);
        let tok = self.alloc_token();
        if let Err(e) = self
            .poll
            .registry()
            .register(&mut sock, tok, Interest::READABLE)
        {
            log(
                self.worker_id,
                &format!("passthrough poll register failed: {}", e),
            );
            return None;
        }
        self.sessions_by_token.insert(
            tok,
            PassthroughSession {
                peer_addr,
                target_addr,
                upstream: sock,
                up_lport,
                last_active: now,
                staging_slot_id,
                stun_mi_key,
                tx_pkts: 0,
                tx_bytes: 0,
                rx_pkts: 0,
                rx_bytes: 0,
            },
        );
        self.token_by_peer.insert(peer_addr, tok);
        self.last_active_up_sport = up_lport;
        log(
            self.worker_id,
            &format!(
                "PASSTHROUGH flow open peer={} -> up_sport={} -> {} (staging={}, active={})",
                peer_addr,
                up_lport,
                target_addr,
                is_staging,
                self.sessions_by_token.len()
            ),
        );
        Some(tok)
    }

    /// 零解密转发单个上行报文至该客户端绑定的专属出站 UDP 套接字。
    #[inline]
    pub(crate) fn forward_uplink(&mut self, peer_addr: SocketAddr, pkt: &[u8], now: Instant) {
        if pkt.is_empty() {
            return;
        }
        let Some(tok) = self.get_or_create_session(peer_addr, pkt, now) else {
            return;
        };
        if let Some(sess) = self.sessions_by_token.get_mut(&tok) {
            sess.last_active = now;
            if sess.upstream.send(pkt).is_ok() {
                sess.rx_pkts = sess.rx_pkts.saturating_add(1);
                sess.rx_bytes = sess.rx_bytes.saturating_add(pkt.len() as u64);
                self.last_active_up_sport = sess.up_lport;
            }
        }
    }

    /// 纯透传模式下直接从主监听套接字读取并批量转发至出站上游（支持 `recvmmsg` + `sendmmsg`）。
    pub(crate) fn handle_listen_readable(&mut self, listen_sock: &MioUdpSocket, now: Instant) {
        if self.rx_batch.is_some() && self.tx_batch.is_some() {
            self.handle_listen_readable_batched(listen_sock, now);
            return;
        }
        let mut rbuf = std::mem::take(&mut self.rbuf);
        let mut transient_errs = 0u8;
        loop {
            let (n, peer_addr) = match listen_sock.recv_from(&mut rbuf) {
                Ok(v) => {
                    transient_errs = 0;
                    v
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) if is_transient_socket_err(&e) && transient_errs < 64 => {
                    transient_errs += 1;
                    continue;
                }
                Err(_) => break,
            };
            if n == 0 {
                continue;
            }
            let Some(tok) = self.get_or_create_session(peer_addr, &rbuf[..n], now) else {
                continue;
            };
            if let Some(sess) = self.sessions_by_token.get_mut(&tok) {
                sess.last_active = now;
                if sess.upstream.send(&rbuf[..n]).is_ok() {
                    sess.rx_pkts = sess.rx_pkts.saturating_add(1);
                    sess.rx_bytes = sess.rx_bytes.saturating_add(n as u64);
                    self.last_active_up_sport = sess.up_lport;
                }
            }
        }
        self.rbuf = rbuf;
    }

    fn handle_listen_readable_batched(&mut self, listen_sock: &MioUdpSocket, now: Instant) {
        let Some(mut rx_batch) = self.rx_batch.take() else {
            return;
        };
        let Some(mut tx_batch) = self.tx_batch.take() else {
            self.rx_batch = Some(rx_batch);
            return;
        };

        let flush_pending = |pending_tok: &mut Option<Token>,
                             tx_batch: &mut UdpSendBatch,
                             sessions: &mut HashMap<Token, PassthroughSession>,
                             last_sport: &mut u16| {
            if let Some(tok) = pending_tok.take() {
                if tx_batch.is_empty() {
                    return;
                }
                if let Some(sess) = sessions.get_mut(&tok) {
                    let (sp, sb) = tx_batch.flush_connected(&sess.upstream);
                    if sp > 0 {
                        sess.rx_pkts = sess.rx_pkts.saturating_add(sp as u64);
                        sess.rx_bytes = sess.rx_bytes.saturating_add(sb);
                        *last_sport = sess.up_lport;
                    }
                } else {
                    tx_batch.clear();
                }
            }
        };

        loop {
            let count = match rx_batch.recv_from(listen_sock) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(_) => break,
            };
            let mut pending_tok: Option<Token> = None;
            for i in 0..count {
                let pkt = rx_batch.packet(i);
                let Some(peer_addr) = rx_batch.peer(i) else {
                    continue;
                };
                if pkt.is_empty() {
                    continue;
                }
                let Some(tok) = self.get_or_create_session(peer_addr, pkt, now) else {
                    continue;
                };
                if pending_tok != Some(tok) || tx_batch.is_full() {
                    flush_pending(
                        &mut pending_tok,
                        &mut tx_batch,
                        &mut self.sessions_by_token,
                        &mut self.last_active_up_sport,
                    );
                    pending_tok = Some(tok);
                }
                if let Some(sess) = self.sessions_by_token.get_mut(&tok) {
                    sess.last_active = now;
                }
                if let Some(slot) = tx_batch.next_slot_mut() {
                    if pkt.len() <= slot.len() {
                        slot[..pkt.len()].copy_from_slice(pkt);
                        tx_batch.commit_slot(pkt.len(), pkt.len() as u64, None);
                    }
                }
            }
            flush_pending(
                &mut pending_tok,
                &mut tx_batch,
                &mut self.sessions_by_token,
                &mut self.last_active_up_sport,
            );
        }

        self.rx_batch = Some(rx_batch);
        self.tx_batch = Some(tx_batch);
    }

    /// 零解密转发来自上游出口的下行回包至原客户端（支持 `recvmmsg` + `sendmmsg` 批量回发）。
    pub(crate) fn handle_upstream_readable(
        &mut self,
        tok: Token,
        listen_sock: &MioUdpSocket,
        now: Instant,
    ) {
        if self.rx_batch.is_some() && self.tx_batch.is_some() {
            self.handle_upstream_readable_batched(tok, listen_sock, now);
            return;
        }
        let Some(sess) = self.sessions_by_token.get_mut(&tok) else {
            return;
        };
        let peer_addr = sess.peer_addr;
        let mut transient_errs = 0u8;
        loop {
            let n = match sess.upstream.recv(&mut self.rbuf) {
                Ok(0) => continue,
                Ok(n) => {
                    transient_errs = 0;
                    n
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) if is_transient_socket_err(&e) && transient_errs < 64 => {
                    transient_errs += 1;
                    continue;
                }
                Err(_) => break,
            };
            sess.last_active = now;
            if n >= 20 && self.rbuf[0] == 0x01 && self.rbuf[1] == 0x01 {
                if let Some(ref mk) = sess.stun_mi_key {
                    if let Some(rewritten) =
                        rewrite_stun_success_xor_mapped(&self.rbuf[..n], peer_addr, mk)
                    {
                        if listen_sock.send_to(&rewritten, peer_addr).is_ok() {
                            sess.tx_pkts = sess.tx_pkts.saturating_add(1);
                            sess.tx_bytes = sess.tx_bytes.saturating_add(rewritten.len() as u64);
                        }
                        continue;
                    }
                }
            }
            if listen_sock.send_to(&self.rbuf[..n], peer_addr).is_ok() {
                sess.tx_pkts = sess.tx_pkts.saturating_add(1);
                sess.tx_bytes = sess.tx_bytes.saturating_add(n as u64);
            }
        }
    }

    fn handle_upstream_readable_batched(
        &mut self,
        tok: Token,
        listen_sock: &MioUdpSocket,
        now: Instant,
    ) {
        let Some(mut rx_batch) = self.rx_batch.take() else {
            return;
        };
        let Some(mut tx_batch) = self.tx_batch.take() else {
            self.rx_batch = Some(rx_batch);
            return;
        };

        if let Some(sess) = self.sessions_by_token.get_mut(&tok) {
            let peer_addr = sess.peer_addr;
            loop {
                let count = match rx_batch.recv_connected(&sess.upstream) {
                    Ok(0) => break,
                    Ok(n) => n,
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(_) => break,
                };
                sess.last_active = now;
                for i in 0..count {
                    let pkt = rx_batch.packet(i);
                    if pkt.is_empty() {
                        continue;
                    }
                    if tx_batch.is_full() {
                        let (sp, sb) = tx_batch.flush_to(listen_sock);
                        if sp > 0 {
                            sess.tx_pkts = sess.tx_pkts.saturating_add(sp as u64);
                            sess.tx_bytes = sess.tx_bytes.saturating_add(sb);
                        }
                    }
                    if pkt.len() >= 20 && pkt[0] == 0x01 && pkt[1] == 0x01 {
                        if let Some(ref mk) = sess.stun_mi_key {
                            if let Some(rewritten) =
                                rewrite_stun_success_xor_mapped(pkt, peer_addr, mk)
                            {
                                if let Some(slot) = tx_batch.next_slot_mut() {
                                    if rewritten.len() <= slot.len() {
                                        slot[..rewritten.len()].copy_from_slice(&rewritten);
                                        tx_batch.commit_slot(
                                            rewritten.len(),
                                            rewritten.len() as u64,
                                            Some(peer_addr),
                                        );
                                        continue;
                                    }
                                }
                            }
                        }
                    }
                    if let Some(slot) = tx_batch.next_slot_mut() {
                        if pkt.len() <= slot.len() {
                            slot[..pkt.len()].copy_from_slice(pkt);
                            tx_batch.commit_slot(pkt.len(), pkt.len() as u64, Some(peer_addr));
                        }
                    }
                }
                if !tx_batch.is_empty() {
                    let (sp, sb) = tx_batch.flush_to(listen_sock);
                    if sp > 0 {
                        sess.tx_pkts = sess.tx_pkts.saturating_add(sp as u64);
                        sess.tx_bytes = sess.tx_bytes.saturating_add(sb);
                    }
                }
            }
        }

        self.rx_batch = Some(rx_batch);
        self.tx_batch = Some(tx_batch);
    }

    /// 清理空闲超时的透传会话，返回建议的下一次事件循环定时等待时长。
    pub(crate) fn gc_idle(&mut self, now: Instant) -> Duration {
        self.seen_txids.purge_expired(now);
        let expired: Vec<Token> = self
            .sessions_by_token
            .iter()
            .filter(|(_, s)| {
                now.saturating_duration_since(s.last_active) >= self.session_idle_limit(s)
            })
            .map(|(&t, _)| t)
            .collect();
        for tok in expired {
            if let Some(s) = self.sessions_by_token.get(&tok) {
                log(
                    self.worker_id,
                    &format!(
                        "PASSTHROUGH flow idle timeout peer={} -> {} (rx={}pkts tx={}pkts)",
                        s.peer_addr, s.target_addr, s.rx_pkts, s.tx_pkts
                    ),
                );
            }
            self.remove_session(tok);
        }
        if self.sessions_by_token.is_empty() {
            Duration::from_secs(5)
        } else {
            Duration::from_secs(2)
        }
    }

    pub(crate) fn shutdown_all(&mut self) {
        let toks: Vec<Token> = self.sessions_by_token.keys().copied().collect();
        for tok in toks {
            self.remove_session(tok);
        }
    }

    pub(crate) fn build_worker_snapshot(&self) -> WorkerSnapshot {
        let mut tx_bytes = self.closed_tx_bytes;
        let mut rx_bytes = self.closed_rx_bytes;
        let mut tx_pkts = self.closed_tx_pkts;
        let mut rx_pkts = self.closed_rx_pkts;
        for s in self.sessions_by_token.values() {
            tx_bytes = tx_bytes.saturating_add(s.tx_bytes);
            rx_bytes = rx_bytes.saturating_add(s.rx_bytes);
            tx_pkts = tx_pkts.saturating_add(s.tx_pkts);
            rx_pkts = rx_pkts.saturating_add(s.rx_pkts);
        }
        WorkerSnapshot {
            active_sessions: self.sessions_by_token.len(),
            handshaking_sessions: 0,
            migrating_sessions: 0,
            tx_bytes_total: tx_bytes,
            rx_bytes_total: rx_bytes,
            tx_pkts_total: tx_pkts,
            rx_pkts_total: rx_pkts,
            auth_drops_total: 0,
            unauth_drops_total: self.unauth_drops,
            active_up_sport: self.last_active_up_sport,
            active_backend_sport: 0,
            data_loss_pct: 0.0,
            lane_score: None,
            lane_best_rtt_ms: None,
            lane_confirmed: false,
            dtls_version: "passthrough",
            cipher: "e2e",
            dual_ssrc: false,
        }
    }
}
