//! 海外纯 MPLS 轻量化干线传输（`OVERSEAS ↔ OVERSEAS` 专用零外层加密数据面）。
//!
//! 设计定位与安全边界：
//! - **严禁跨境使用**：仅允许配置在 `NodeZone::Overseas ↔ NodeZone::Overseas` 跳段（`CN` 区域硬拦截），
//!   跨境段（如 `client-ingress ↔ relay-edge-a`）强制保留完整 WebRTC（ICE STUN + DTLS 1.3 + Dual-SSRC SRTP）；
//! - **端到端零退让**：承载载荷为内层 A2-Lite PFS 密文或双签 ECDSA P-256 控制帧，中间中继不解密业务载荷；
//! - **同端口零冲突与静默抗扫描**：首字节固定 `0x57 0x4D`（`'W' 'M'`，首字节 `87` 严格落在 RFC 7983 `64..=127`
//!   空白区，与 STUN `0..=3` / DTLS `20..=63` / RTP `128..=191` 零冲突），紧跟基于 `trunk_psk` 派生的
//!   8 字节常量时间校验令牌；未授权 UDP 扫描 0 字节静默丢弃；
//! - **极低 CPU 与 0-RTT 开销**：固定 15 字节包头、零外层加解密、无 DTLS 握手，显著降低海外低配中继（如 `0.5 vCPU`）
//!   的转发开销。

use super::TrunkFrameSink;
use crate::constants::{
    unspecified_addr_for, worker_udp_recv_buf_len, worker_udp_write_buf_len, SharedPoll,
    MAX_INNER_UDP_LEN, SOCK_BUF_16MIB,
};
use crate::server::make_udp_socket;
use crate::udp_batch::{UdpRecvBatch, UdpSendBatch};
use hmac::{Hmac, KeyInit, Mac};
use mio::net::UdpSocket as MioUdpSocket;
use mio::{Interest, Token};
use sha2::{Digest, Sha256};
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

/// RFC 7983 空白区间（`64..=127`）两字节魔数：`'W' 'M'`（`0x57, 0x4D`）。
pub const PLAIN_MPLS_MAGIC: [u8; 2] = [0x57, 0x4D];
/// 基于 `trunk_psk` 派生的常量时间认证令牌长度（字节）。
pub const PLAIN_MPLS_TOKEN_LEN: usize = 8;
/// 固定包头长度：`magic(2B) + auth_token(8B) + kind(1B) + u32_be(4B) = 15B`。
pub const PLAIN_MPLS_HDR_LEN: usize = 15;

/// 帧类型：带 `4B label` 的 MPLS 业务数据帧。
pub const PLAIN_MPLS_KIND_DATA: u8 = 0x01;
/// 帧类型：干线控制帧（`PEER_HELLO` / `PEER_HELLO_ACK` / `MESH_HEARTBEAT` / `CIRCUIT_DOWN` / `CIRCUIT_SETUP`）。
pub const PLAIN_MPLS_KIND_CTRL: u8 = 0x02;
/// 帧类型：轻量级保活探测（`seq: u32`）。
pub const PLAIN_MPLS_KIND_PING: u8 = 0x03;
/// 帧类型：轻量级保活回执（回显 `seq: u32`）。
pub const PLAIN_MPLS_KIND_PONG: u8 = 0x04;
/// 帧类型：带 `trunk_psk` HMAC-SHA256-128 与时间窗/随机数防重放的认证干线控制帧。
pub const PLAIN_MPLS_KIND_CTRL_AUTH: u8 = 0x05;
/// 认证控制帧前缀长度：`ts_secs_be(8B) + nonce_be(8B) + hmac_tag16(16B) = 32B`。
pub const PLAIN_MPLS_CTRL_AUTH_PREFIX_LEN: usize = 32;
/// 认证控制帧允许的最大时钟偏差窗口（±120 秒）。
const PLAIN_MPLS_CTRL_MAX_SKEW_SECS: u64 = 120;

/// 服务端 `ServerWorker` 清理失活海外 Plain MPLS 对端的超时阈值。
pub const PLAIN_MPLS_PEER_TIMEOUT: Duration = Duration::from_secs(12);
/// `PlainMplsClient` 在 `mio::Poll` 中使用的独立令牌基址（与 `ClientWorker` / `PASSTHROUGH` / 保留令牌严格隔离）。
pub const PLAIN_MPLS_CLIENT_TOK_BASE: usize = (1usize << (usize::BITS - 2)) + 1_048_576;

/// 由 `trunk_psk` 派生 8 字节常量时间认证令牌（域分离前缀 `"wc-plain-mpls-v1:"`）。
pub fn derive_plain_mpls_token(psk: &[u8]) -> [u8; PLAIN_MPLS_TOKEN_LEN] {
    let mut h = Sha256::new();
    h.update(b"wc-plain-mpls-v1:");
    h.update(psk);
    let digest = h.finalize();
    let mut out = [0u8; PLAIN_MPLS_TOKEN_LEN];
    out.copy_from_slice(&digest[..PLAIN_MPLS_TOKEN_LEN]);
    out
}

/// 由 `trunk_psk` 派生 32 字节控制面 HMAC 独立子密钥（域分离前缀 `"wc-plain-mpls-ctrl-v1:"`）。
pub fn derive_plain_mpls_ctrl_key(psk: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"wc-plain-mpls-ctrl-v1:");
    h.update(psk);
    h.finalize().into()
}

/// 64 槽位控制帧随机数去重环（配合 ±120s 时间戳窗口阻断捕获重放）。
pub(crate) struct PlainMplsCtrlReplayWindow {
    seen: [u64; 64],
    valid: u64,
    pos: usize,
}

impl Default for PlainMplsCtrlReplayWindow {
    fn default() -> Self {
        Self::new()
    }
}

impl PlainMplsCtrlReplayWindow {
    pub(crate) const fn new() -> Self {
        Self {
            seen: [0u64; 64],
            valid: 0,
            pos: 0,
        }
    }

    #[inline]
    pub(crate) fn check_and_insert(&mut self, nonce: u64) -> bool {
        for i in 0..64 {
            if ((self.valid >> i) & 1) != 0 && self.seen[i] == nonce {
                return false;
            }
        }
        let idx = self.pos & 63;
        self.seen[idx] = nonce;
        self.valid |= 1u64 << idx;
        self.pos = self.pos.wrapping_add(1);
        true
    }
}

#[inline]
fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[inline]
fn next_ctrl_nonce() -> u64 {
    let mut b = [0u8; 8];
    let _ = getrandom::fill(&mut b);
    u64::from_ne_bytes(b)
}

/// 编码带 `HMAC-SHA256-128` 与防重放头的 `PLAIN_MPLS_KIND_CTRL_AUTH` 报文。
pub fn encode_plain_mpls_auth_ctrl_into(
    token: &[u8; PLAIN_MPLS_TOKEN_LEN],
    ctrl_key: &[u8; 32],
    payload: &[u8],
    out: &mut [u8],
) -> Option<usize> {
    if payload.is_empty() || payload.len() > 1200 {
        return None;
    }
    let body_len = PLAIN_MPLS_CTRL_AUTH_PREFIX_LEN.checked_add(payload.len())?;
    let total = PLAIN_MPLS_HDR_LEN.checked_add(body_len)?;
    if total > out.len() {
        return None;
    }
    let ts_bytes = unix_now_secs().to_be_bytes();
    let nonce_bytes = next_ctrl_nonce().to_be_bytes();
    let mut mac = HmacSha256::new_from_slice(ctrl_key).ok()?;
    mac.update(b"wc-plain-ctrl-v1");
    mac.update(token);
    mac.update(&ts_bytes);
    mac.update(&nonce_bytes);
    mac.update(payload);
    let full_tag = mac.finalize().into_bytes();

    out[0..2].copy_from_slice(&PLAIN_MPLS_MAGIC);
    out[2..10].copy_from_slice(token);
    out[10] = PLAIN_MPLS_KIND_CTRL_AUTH;
    out[11..15].copy_from_slice(&0u32.to_be_bytes());
    let body = &mut out[PLAIN_MPLS_HDR_LEN..total];
    body[0..8].copy_from_slice(&ts_bytes);
    body[8..16].copy_from_slice(&nonce_bytes);
    body[16..32].copy_from_slice(&full_tag[..16]);
    body[32..].copy_from_slice(payload);
    Some(total)
}

/// 校验并剥离 `PLAIN_MPLS_KIND_CTRL_AUTH` 的时间窗、防重放随机数与 16B HMAC 标签。
pub(crate) fn verify_plain_mpls_auth_ctrl<'a>(
    token: &[u8; PLAIN_MPLS_TOKEN_LEN],
    ctrl_key: &[u8; 32],
    auth_body: &'a [u8],
    replay_win: &mut PlainMplsCtrlReplayWindow,
) -> Option<&'a [u8]> {
    if auth_body.len() <= PLAIN_MPLS_CTRL_AUTH_PREFIX_LEN
        || auth_body.len() > PLAIN_MPLS_CTRL_AUTH_PREFIX_LEN + 1200
    {
        return None;
    }
    let ts = u64::from_be_bytes(auth_body[0..8].try_into().ok()?);
    let nonce = u64::from_be_bytes(auth_body[8..16].try_into().ok()?);
    let got_tag = &auth_body[16..32];
    let payload = &auth_body[32..];

    let now_s = unix_now_secs();
    if now_s > 0 && ts.abs_diff(now_s) > PLAIN_MPLS_CTRL_MAX_SKEW_SECS {
        return None;
    }
    let mut mac = HmacSha256::new_from_slice(ctrl_key).ok()?;
    mac.update(b"wc-plain-ctrl-v1");
    mac.update(token);
    mac.update(&auth_body[0..8]);
    mac.update(&auth_body[8..16]);
    mac.update(payload);
    let full_tag = mac.finalize().into_bytes();
    if !bool::from(got_tag.ct_eq(&full_tag[..16])) {
        return None;
    }
    if !replay_win.check_and_insert(nonce) {
        return None;
    }
    Some(payload)
}

/// 快速检查报文是否具备 Plain MPLS 两字节魔数与最小包头长度。
#[inline]
pub fn is_plain_mpls_magic(pkt: &[u8]) -> bool {
    pkt.len() >= PLAIN_MPLS_HDR_LEN
        && pkt[0] == PLAIN_MPLS_MAGIC[0]
        && pkt[1] == PLAIN_MPLS_MAGIC[1]
}

/// 解码后的海外 Plain MPLS 帧视图（零拷贝借用）。
#[derive(Debug, PartialEq, Eq)]
pub enum PlainMplsFrame<'a> {
    Data { label: u32, payload: &'a [u8] },
    Ctrl { payload: &'a [u8] },
    CtrlAuth { auth_body: &'a [u8] },
    Ping { seq: u32 },
    Pong { seq: u32 },
}

/// 常量时间校验令牌并解码 Plain MPLS 帧；任意魔数/令牌/长度异常返回 `None`（调用方静默丢弃）。
#[inline]
pub fn decode_plain_mpls_frame<'a>(
    pkt: &'a [u8],
    expected_token: &[u8; PLAIN_MPLS_TOKEN_LEN],
) -> Option<PlainMplsFrame<'a>> {
    if !is_plain_mpls_magic(pkt) {
        return None;
    }
    if !bool::from(pkt[2..10].ct_eq(expected_token)) {
        return None;
    }
    let val = u32::from_be_bytes([pkt[11], pkt[12], pkt[13], pkt[14]]);
    let body = &pkt[PLAIN_MPLS_HDR_LEN..];
    match pkt[10] {
        PLAIN_MPLS_KIND_DATA => {
            if body.is_empty() || body.len() > MAX_INNER_UDP_LEN {
                return None;
            }
            Some(PlainMplsFrame::Data {
                label: val,
                payload: body,
            })
        }
        PLAIN_MPLS_KIND_CTRL => {
            if body.is_empty() || body.len() > 1200 {
                return None;
            }
            Some(PlainMplsFrame::Ctrl { payload: body })
        }
        PLAIN_MPLS_KIND_CTRL_AUTH => {
            if body.len() <= PLAIN_MPLS_CTRL_AUTH_PREFIX_LEN
                || body.len() > PLAIN_MPLS_CTRL_AUTH_PREFIX_LEN + 1200
            {
                return None;
            }
            Some(PlainMplsFrame::CtrlAuth { auth_body: body })
        }
        PLAIN_MPLS_KIND_PING => Some(PlainMplsFrame::Ping { seq: val }),
        PLAIN_MPLS_KIND_PONG => Some(PlainMplsFrame::Pong { seq: val }),
        _ => None,
    }
}

/// 将 Plain MPLS 帧原地写入目标缓冲区并返回总字节数。
#[inline]
pub fn encode_plain_mpls_into(
    token: &[u8; PLAIN_MPLS_TOKEN_LEN],
    kind: u8,
    val: u32,
    payload: &[u8],
    out: &mut [u8],
) -> Option<usize> {
    let total = PLAIN_MPLS_HDR_LEN.checked_add(payload.len())?;
    if total > out.len() {
        return None;
    }
    out[0..2].copy_from_slice(&PLAIN_MPLS_MAGIC);
    out[2..10].copy_from_slice(token);
    out[10] = kind;
    out[11..15].copy_from_slice(&val.to_be_bytes());
    if !payload.is_empty() {
        out[PLAIN_MPLS_HDR_LEN..total].copy_from_slice(payload);
    }
    Some(total)
}

/// 海外 Plain MPLS 批量收发槽位数（Linux 走 `recvmmsg`/`sendmmsg`，削减 ~30× 虚拟化系统调用开销）。
const PLAIN_MPLS_BATCH_CAP: usize = 32;

/// 海外 Plain MPLS 主动拨号端（用于 `TrunkRelay` 正向海外邻居与 `TrunkExitReverse` 海外反向宿主）。
pub(crate) struct PlainMplsClient {
    sock: MioUdpSocket,
    poll: SharedPoll,
    token: Token,
    server_addr: SocketAddr,
    auth_token: [u8; PLAIN_MPLS_TOKEN_LEN],
    ctrl_key: [u8; 32],
    ctrl_replay: PlainMplsCtrlReplayWindow,
    connected_ready: bool,
    last_rx: Option<Instant>,
    last_ping_tx: Option<Instant>,
    ping_seq: u32,
    dead_timeout: Duration,
    ping_interval: Duration,
    rx_batch: UdpRecvBatch,
    tx_batch: UdpSendBatch,
    wbuf: Vec<u8>,
}

impl PlainMplsClient {
    pub(crate) fn new(
        slot: usize,
        server_addr: SocketAddr,
        psk: &[u8],
        wan_mtu: usize,
        dead_timeout: Duration,
        poll: SharedPoll,
    ) -> std::io::Result<Self> {
        let mut sock = make_udp_socket(
            unspecified_addr_for(server_addr),
            None,
            false,
            SOCK_BUF_16MIB,
        )?;
        let token = Token(PLAIN_MPLS_CLIENT_TOK_BASE.saturating_add(slot));
        poll.registry()
            .register(&mut sock, token, Interest::READABLE)?;
        let dead_timeout = dead_timeout.max(Duration::from_millis(300));
        let ping_interval =
            (dead_timeout / 3).clamp(Duration::from_millis(100), Duration::from_millis(1500));
        let rbuf_len = worker_udp_recv_buf_len(wan_mtu);
        let wbuf_len = worker_udp_write_buf_len(wan_mtu);
        let mut client = Self {
            sock,
            poll,
            token,
            server_addr,
            auth_token: derive_plain_mpls_token(psk),
            ctrl_key: derive_plain_mpls_ctrl_key(psk),
            ctrl_replay: PlainMplsCtrlReplayWindow::new(),
            connected_ready: false,
            last_rx: None,
            last_ping_tx: None,
            ping_seq: 1,
            dead_timeout,
            ping_interval,
            rx_batch: UdpRecvBatch::new(PLAIN_MPLS_BATCH_CAP, rbuf_len),
            tx_batch: UdpSendBatch::new(PLAIN_MPLS_BATCH_CAP, wbuf_len),
            wbuf: vec![0u8; wbuf_len],
        };
        client.send_ping(Instant::now());
        Ok(client)
    }

    #[inline]
    pub(crate) fn owns_token(&self, tok: Token) -> bool {
        tok == self.token
    }

    #[inline]
    pub(crate) fn is_ready(&self) -> bool {
        self.connected_ready
    }

    fn send_ping(&mut self, now: Instant) {
        let seq = self.ping_seq;
        self.ping_seq = self.ping_seq.wrapping_add(1).max(1);
        let mut hdr = [0u8; PLAIN_MPLS_HDR_LEN];
        if let Some(wn) =
            encode_plain_mpls_into(&self.auth_token, PLAIN_MPLS_KIND_PING, seq, &[], &mut hdr)
        {
            let _ = self.sock.send_to(&hdr[..wn], self.server_addr);
        }
        self.last_ping_tx = Some(now);
    }

    fn send_pong(&mut self, seq: u32) {
        let mut hdr = [0u8; PLAIN_MPLS_HDR_LEN];
        if let Some(wn) =
            encode_plain_mpls_into(&self.auth_token, PLAIN_MPLS_KIND_PONG, seq, &[], &mut hdr)
        {
            let _ = self.sock.send_to(&hdr[..wn], self.server_addr);
        }
    }

    pub(crate) fn process_timers(&mut self, now: Instant) -> Duration {
        if self.connected_ready
            && self
                .last_rx
                .is_some_and(|t| now.saturating_duration_since(t) >= self.dead_timeout)
        {
            self.connected_ready = false;
        }
        let interval = if self.connected_ready {
            self.ping_interval
        } else {
            Duration::from_millis(120).min(self.ping_interval)
        };
        let due = self
            .last_ping_tx
            .is_none_or(|t| now.saturating_duration_since(t) >= interval);
        let mut wait = if due {
            self.send_ping(now);
            interval
        } else {
            let elapsed = now.saturating_duration_since(self.last_ping_tx.unwrap());
            interval
                .saturating_sub(elapsed)
                .max(Duration::from_millis(10))
        };
        if self.connected_ready {
            if let Some(last_rx) = self.last_rx {
                let rem_dead = self
                    .dead_timeout
                    .saturating_sub(now.saturating_duration_since(last_rx))
                    .max(Duration::from_millis(10));
                wait = wait.min(rem_dead);
            }
        }
        wait
    }

    pub(crate) fn handle_readable(&mut self, sink: &mut dyn TrunkFrameSink, now: Instant) {
        while self.handle_readable_budget(usize::MAX, sink, now) {}
    }

    /// Reads up to `max_pkts` packets via `recvmmsg(32)` and returns `true` if the budget was
    /// reached before `WouldBlock` (callers on edge-triggered `mio::Poll` MUST loop until `false`).
    pub(crate) fn handle_readable_budget(
        &mut self,
        max_pkts: usize,
        sink: &mut dyn TrunkFrameSink,
        now: Instant,
    ) -> bool {
        let mut processed = 0usize;
        let mut pongs: Vec<u32> = Vec::new();
        while processed < max_pkts {
            let count = match self.rx_batch.recv_from(&self.sock) {
                Ok(0) => {
                    for seq in pongs {
                        self.send_pong(seq);
                    }
                    return false;
                }
                Ok(c) => c,
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    for seq in pongs {
                        self.send_pong(seq);
                    }
                    return false;
                }
                Err(_) => {
                    for seq in pongs {
                        self.send_pong(seq);
                    }
                    return false;
                }
            };
            processed += count;
            for i in 0..count {
                let pkt = self.rx_batch.packet(i);
                let Some(src) = self.rx_batch.peer(i) else {
                    continue;
                };
                if src != self.server_addr || pkt.len() < PLAIN_MPLS_HDR_LEN {
                    continue;
                }
                let Some(frame) = decode_plain_mpls_frame(pkt, &self.auth_token) else {
                    continue;
                };
                match frame {
                    PlainMplsFrame::Data { label, payload } => {
                        self.connected_ready = true;
                        self.last_rx = Some(now);
                        sink.on_trunk_data(self.token, label, payload, now);
                    }
                    PlainMplsFrame::CtrlAuth { auth_body } => {
                        if let Some(payload) = verify_plain_mpls_auth_ctrl(
                            &self.auth_token,
                            &self.ctrl_key,
                            auth_body,
                            &mut self.ctrl_replay,
                        ) {
                            self.connected_ready = true;
                            self.last_rx = Some(now);
                            sink.on_trunk_ctrl(self.token, payload, now);
                        }
                    }
                    PlainMplsFrame::Ctrl { .. } => {
                        // 拒绝未携带 HMAC 与时间窗防重放的裸控制帧
                    }
                    PlainMplsFrame::Ping { seq } => {
                        self.connected_ready = true;
                        self.last_rx = Some(now);
                        pongs.push(seq);
                    }
                    PlainMplsFrame::Pong { .. } => {
                        self.connected_ready = true;
                        self.last_rx = Some(now);
                    }
                }
            }
        }
        for seq in pongs {
            self.send_pong(seq);
        }
        true
    }

    #[allow(dead_code)]
    pub(crate) fn send_data(&mut self, label: u32, payload: &[u8]) -> bool {
        if payload.is_empty() || payload.len() > MAX_INNER_UDP_LEN {
            return false;
        }
        let Some(wn) = encode_plain_mpls_into(
            &self.auth_token,
            PLAIN_MPLS_KIND_DATA,
            label,
            payload,
            &mut self.wbuf,
        ) else {
            return false;
        };
        self.sock
            .send_to(&self.wbuf[..wn], self.server_addr)
            .is_ok()
    }

    /// 原地编码写入批量发送缓冲槽位，满 32 包自动触发 `sendmmsg` 刷新；批次结束后须调用 `flush_tx()`。
    pub(crate) fn enqueue_data(&mut self, label: u32, payload: &[u8]) -> bool {
        if payload.is_empty() || payload.len() > MAX_INNER_UDP_LEN {
            return false;
        }
        if self.tx_batch.is_full() {
            let _ = self.tx_batch.flush_to(&self.sock);
        }
        let Some(slot) = self.tx_batch.next_slot_mut() else {
            return false;
        };
        let Some(wn) =
            encode_plain_mpls_into(&self.auth_token, PLAIN_MPLS_KIND_DATA, label, payload, slot)
        else {
            return false;
        };
        self.tx_batch
            .commit_slot(wn, payload.len() as u64, Some(self.server_addr));
        true
    }

    #[inline]
    pub(crate) fn flush_tx(&mut self) -> usize {
        if self.tx_batch.is_empty() {
            return 0;
        }
        let (sp, _) = self.tx_batch.flush_to(&self.sock);
        sp
    }

    pub(crate) fn send_ctrl(&mut self, payload: &[u8]) -> bool {
        if payload.is_empty() || payload.len() > 1200 {
            return false;
        }
        let Some(wn) = encode_plain_mpls_auth_ctrl_into(
            &self.auth_token,
            &self.ctrl_key,
            payload,
            &mut self.wbuf,
        ) else {
            return false;
        };
        self.sock
            .send_to(&self.wbuf[..wn], self.server_addr)
            .is_ok()
    }

    pub(crate) fn shutdown(&mut self) {
        let _ = self.poll.registry().deregister(&mut self.sock);
    }
}
