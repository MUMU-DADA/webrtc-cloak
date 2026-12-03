//! 零加密开销 `quinn-proto` 自定义加密层（No-op Crypto Backend）。
//!
//! 安全性前提：内层 `quinn-proto` 状态机产生的全部 QUIC 报文始终封装在外层 WebRTC-Cloak 的
//! DTLS 1.3 PFS + Dual-SSRC AEAD SRTP 加密隧道内部，绝不直接暴露于公网。
//! 因此内层 QUIC 无需再次执行 TLS 1.3 握手与二次 AEAD 加密：
//! - 彻底消除 `rustls` / `ring` 依赖（保持全 16 架构纯 Rust 零 C/ASM 交叉编译）；
//! - `PacketKey::tag_len() == 8`（零加密开销的 64-bit SplitMix64 密钥代际+包号+包头绑定校验码）且 `HeaderKey::sample_size() == 0`：
//!   不触碰载荷字节、仅需数条 CPU 指令即可严格拒绝跨洋乱序导致的截断包号回绕误扩（防 `unsent packet acked`）
//!   以及旧 Key Phase 迟到包被误判为新 Key Update（防 `KEY_UPDATE_ERROR`）；
//! - 仍通过 1-RTT 极简 `CRYPTO` 帧完整交换双方真实 `TransportParameters` 与会话随机数。

use aes::cipher::{Array, BlockCipherEncrypt, KeyInit as BlockKeyInit};
use aes::Aes128;
use aes_gcm::aead::AeadInOut;
use aes_gcm::{Aes128Gcm, Nonce as GcmNonce, Tag as GcmTag};
use bytes::BytesMut;
use chacha20poly1305::{ChaCha20Poly1305, Nonce as ChaNonce, Tag as ChaTag};
use hmac::{Hmac, KeyInit, Mac};
use p256::ecdh::diffie_hellman;
use p256::{NonZeroScalar, PublicKey as P256PublicKey};
use quinn_proto::crypto::{
    AeadKey, ClientConfig as CryptoClientConfig, CryptoError, ExportKeyingMaterialError,
    HandshakeTokenKey, HeaderKey, HmacKey, KeyPair, Keys, PacketKey,
    ServerConfig as CryptoServerConfig, Session, UnsupportedVersion,
};
use quinn_proto::transport_parameters::TransportParameters;
use quinn_proto::{
    AckFrequencyConfig, ClientConfig, ConnectError, ConnectionId, EndpointConfig,
    HashedConnectionIdGenerator, IdleTimeout, ServerConfig, Side, TransportConfig, TransportError,
    TransportErrorCode, VarInt, DEFAULT_SUPPORTED_VERSIONS,
};
use sha2::{Digest, Sha256};
use std::any::Any;
use std::sync::Arc;
use std::time::Duration;
use subtle::ConstantTimeEq;

const MSG_CLIENT_HELLO: u8 = 0x01;
const MSG_SERVER_HELLO: u8 = 0x02;
const MSG_SERVER_PARAMS: u8 = 0x03;
const MSG_CLIENT_FINISHED: u8 = 0x04;

// A2-Lite PFS inner QUIC handshake message tags (disjoint from Noop tags).
const A2_MSG_CLIENT_HELLO: u8 = 0x11;
const A2_MSG_SERVER_HELLO: u8 = 0x12;
const A2_MSG_SERVER_PARAMS: u8 = 0x13;
const A2_MSG_CLIENT_FINISHED: u8 = 0x14;
const A2_TAG_LEN: usize = 16;
const A2_HP_SAMPLE_LEN: usize = 16;
const A2_EPH_PK_LEN: usize = 65;
const A2_MAC_LEN: usize = 32;
const A2_SIG_LEN: usize = 64;
const A2_DOMAIN_CH_SIG: &[u8] = b"webrtc-cloak-a2lite-v1:ch:";
const A2_DOMAIN_SH_SIG: &[u8] = b"webrtc-cloak-a2lite-v1:sh:";

/// 默认单流接收窗口（3 MiB：兼顾低内存路由器）。
pub const DEFAULT_STREAM_RECV_WINDOW: u32 = 3 * 1024 * 1024;
/// 高 BDP 模式单流接收窗口上限（24 MiB ≈ 22,000 个 1128B 报文）：
/// 配合 `patches/quinn-proto` `Assembler::MAX_CHUNKS = 32_768`，在 170ms 跨洋 RTT + 25% 重度丢包（连续 2~3 次重传空洞）下
/// 既彻底根绝 `"too many gaps in stream buffer"` 断链，又允许单条流无停顿吃满 400+ Mbps 高带宽。
pub const MAX_SAFE_STREAM_RECV_WINDOW: u32 = 24 * 1024 * 1024;
/// 默认连接级接收窗口（20 MiB）。
pub const DEFAULT_CONN_RECV_WINDOW: u32 = 20 * 1024 * 1024;
/// 默认连接级发送窗口（16 MiB）。
pub const DEFAULT_CONN_SEND_WINDOW: u64 = 16 * 1024 * 1024;
/// 默认 QUIC Datagram 收发缓冲上限（4 MiB）。
pub const DEFAULT_DGRAM_BUF_SIZE: usize = 4 * 1024 * 1024;
/// 高 BDP 模式 QUIC Datagram 收发缓冲上限（16 MiB，吸收千兆口 HTTP/3 QUIC 视频突发洪峰零丢包）。
pub const HIGH_BDP_DGRAM_BUF_SIZE: usize = 16 * 1024 * 1024;

/// 内层 QUIC 流控窗口配置（默认低内存档 vs `--proxy-high-bdp` 按带宽动态缩放档）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProxyQuicWindows {
    pub stream_recv_window: u32,
    pub conn_recv_window: u32,
    pub conn_send_window: u64,
    pub dgram_buf_size: usize,
}

impl Default for ProxyQuicWindows {
    fn default() -> Self {
        Self {
            stream_recv_window: DEFAULT_STREAM_RECV_WINDOW,
            conn_recv_window: DEFAULT_CONN_RECV_WINDOW,
            conn_send_window: DEFAULT_CONN_SEND_WINDOW,
            dgram_buf_size: DEFAULT_DGRAM_BUF_SIZE,
        }
    }
}

/// 根据是否启用 `--proxy-high-bdp` 与最大配置带宽计算内层 QUIC 流控窗口。
///
/// - `high_bdp = false`（默认）：维持 3 / 16 / 20 MiB 轻量默认窗口，适配 128MB/256MB 低内存路由器。
/// - `high_bdp = true`：连接级发送/接收窗口按 200ms 跨洋 BDP 放宽至 48–64 / 64–96 MiB（吃满多流聚合带宽），
///   单流接收窗口封顶在 `MAX_SAFE_STREAM_RECV_WINDOW`（6 MiB），兼顾单流 ~200 Mbps 吞吐与 25% 丢包下不触发
///   `quinn-proto` `Assembler::MAX_CHUNKS (1024)` `"too many gaps in stream buffer"` 断链。
pub fn compute_proxy_quic_windows(high_bdp: bool, max_bps: u64) -> ProxyQuicWindows {
    if !high_bdp {
        return ProxyQuicWindows::default();
    }
    const MIB: u64 = 1024 * 1024;
    let bdp_200ms = (max_bps / 8) / 5;
    let align_mib = |bytes: u64| bytes.div_ceil(MIB).saturating_mul(MIB);

    let stream_recv = align_mib(bdp_200ms.saturating_mul(2)).clamp(
        u64::from(DEFAULT_STREAM_RECV_WINDOW),
        u64::from(MAX_SAFE_STREAM_RECV_WINDOW),
    ) as u32;
    let conn_send = align_mib(bdp_200ms.saturating_mul(5)).clamp(64 * MIB, 96 * MIB);
    let conn_recv = align_mib(bdp_200ms.saturating_mul(6))
        .max(u64::from(stream_recv).saturating_mul(2))
        .clamp(64 * MIB, 128 * MIB) as u32;

    ProxyQuicWindows {
        stream_recv_window: stream_recv,
        conn_recv_window: conn_recv,
        conn_send_window: conn_send,
        dgram_buf_size: HIGH_BDP_DGRAM_BUF_SIZE,
    }
}
/// 默认单连接最大并发双向流数。
pub const DEFAULT_MAX_BIDI_STREAMS: u32 = 1024;
/// 默认 QUIC 空闲超时（秒）：设为 0（禁用内层机械空闲超时）。
///
/// 活体检测由外层 WebRTC-Cloak 的 RFC 7675 45s 同意超时与 `on_outer_flow_closed` 级联回收承担，
/// 彻底消除内层每 10s 固定无抖动 QUIC PING/ACK 周期信标指纹。
pub const DEFAULT_QUIC_IDLE_TIMEOUT_SECS: u64 = 0;
/// 内嵌代理默认内层 QUIC MTU（1128B）：叠加 `Trunk (8B 0xFFFB)` + `RTP+0xBEDE (24..28B)` +
/// `AEAD Tag (16B)` + `0..=24B` 动态抖动填充后，外层 SRTP UDP 载荷严格收敛于 `1170..=1200B`，
/// 100% 落在真实 Chromium `libwebrtc` `kVideoMtu = 1200B` 外层硬上限之内，彻底消除 `>1200B` 悬崖指纹。
pub const DEFAULT_PROXY_INNER_MTU: u16 = 1128;
/// 内层 QUIC ACK 聚合阈值（每收到 17 个含数据报文回 1 个 ACK，大幅收敛高速下载时上行小 ACK 速率且零吞吐退化）。
const PROXY_ACK_ELICITING_THRESHOLD: u32 = 16;
/// 内层 QUIC 最大 ACK 延迟（毫秒），低流量交互场景保持低延迟响应。
const PROXY_MAX_ACK_DELAY_MS: u64 = 12;
/// 内层 QUIC 乱序容忍阈值，减少跨洋 ECMP 轻微乱序触发的多余即时 ACK。
const PROXY_ACK_REORDERING_THRESHOLD: u32 = 4;

// ============================================================================
// No-op PacketKey & HeaderKey（零加密开销 + 8B 包号/代际/包头绑定防误扩与防 Key Update 误判）
// ============================================================================

/// No-op 模式尾部 8B 非加密完整性绑定码长度：
/// 仅绑定 `(key_gen, full_packet_number, header[0], header_len, body_len)`，绝不扫描/加密载荷字节，
/// 彻底消除 `quinn-proto` 在公网乱序下因 `decrypt()` 恒返 `Ok(())` 引发的：
/// 1. 截断 U8/U16 包号回绕误扩 -> 回复未发送包 ACK -> `PROTOCOL_VIOLATION("unsent packet acked")`；
/// 2. 旧 Key Phase 迟到包在 `prev_crypto` 回收后误落入 `next_crypto` -> `KEY_UPDATE_ERROR`。
const NOOP_TAG_LEN: usize = 8;
const NOOP_INIT_C_DOMAIN: u64 = 0x1001_0000_0000_0000;
const NOOP_INIT_S_DOMAIN: u64 = 0x1002_0000_0000_0000;
const NOOP_HS_C_DOMAIN: u64 = 0x2001_0000_0000_0000;
const NOOP_HS_S_DOMAIN: u64 = 0x2002_0000_0000_0000;
const NOOP_APP_C_DOMAIN: u64 = 0x3001_0000_0000_0000;
const NOOP_APP_S_DOMAIN: u64 = 0x3002_0000_0000_0000;

#[inline]
fn splitmix64(mut x: u64) -> u64 {
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

#[inline]
fn derive_noop_session_salt(client_nonce: u64, server_nonce: u64) -> u64 {
    splitmix64(client_nonce ^ server_nonce.rotate_left(17) ^ 0x517c_c1b7_2722_0a95)
}

#[inline]
fn hash_cid_u64(cid: &ConnectionId) -> u64 {
    let mut acc: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in cid.as_ref() {
        acc ^= u64::from(b);
        acc = acc.wrapping_mul(0x0100_0000_01b3);
    }
    splitmix64(acc)
}

#[inline]
fn noop_packet_tag(key_gen: u64, packet: u64, header: &[u8], body_len: usize) -> u64 {
    let h0 = u64::from(header.first().copied().unwrap_or(0));
    let hlen = header.len() as u64;
    let mixed = key_gen
        ^ packet.wrapping_mul(0x9e37_79b9_7f4a_7c15)
        ^ (h0 << 56)
        ^ (hlen << 32)
        ^ (body_len as u64);
    splitmix64(mixed)
}

struct NoopPacketKey {
    key_gen: u64,
}

impl PacketKey for NoopPacketKey {
    #[inline]
    fn encrypt(&self, packet: u64, buf: &mut [u8], header_len: usize) {
        debug_assert!(buf.len() >= header_len + NOOP_TAG_LEN);
        let tag_start = buf.len() - NOOP_TAG_LEN;
        let body_len = tag_start - header_len;
        let tag = noop_packet_tag(self.key_gen, packet, &buf[..header_len], body_len);
        buf[tag_start..].copy_from_slice(&tag.to_le_bytes());
    }

    #[inline]
    fn decrypt(
        &self,
        packet: u64,
        header: &[u8],
        payload: &mut BytesMut,
    ) -> Result<(), CryptoError> {
        if payload.len() < NOOP_TAG_LEN {
            return Err(CryptoError);
        }
        let body_len = payload.len() - NOOP_TAG_LEN;
        let expected = noop_packet_tag(self.key_gen, packet, header, body_len).to_le_bytes();
        if payload[body_len..] != expected {
            return Err(CryptoError);
        }
        payload.truncate(body_len);
        Ok(())
    }

    #[inline]
    fn tag_len(&self) -> usize {
        NOOP_TAG_LEN
    }

    #[inline]
    fn confidentiality_limit(&self) -> u64 {
        u64::MAX
    }

    #[inline]
    fn integrity_limit(&self) -> u64 {
        u64::MAX
    }
}

struct NoopHeaderKey;

impl HeaderKey for NoopHeaderKey {
    #[inline]
    fn decrypt(&self, _pn_offset: usize, _packet: &mut [u8]) {}

    #[inline]
    fn encrypt(&self, _pn_offset: usize, _packet: &mut [u8]) {}

    #[inline]
    fn sample_size(&self) -> usize {
        0
    }
}

#[inline]
fn noop_keys_with_gen(local_gen: u64, remote_gen: u64) -> Keys {
    Keys {
        header: KeyPair {
            local: Box::new(NoopHeaderKey),
            remote: Box::new(NoopHeaderKey),
        },
        packet: KeyPair {
            local: Box::new(NoopPacketKey { key_gen: local_gen }),
            remote: Box::new(NoopPacketKey {
                key_gen: remote_gen,
            }),
        },
    }
}

#[inline]
fn noop_packet_key_pair_with_gen(local_gen: u64, remote_gen: u64) -> KeyPair<Box<dyn PacketKey>> {
    KeyPair {
        local: Box::new(NoopPacketKey { key_gen: local_gen }),
        remote: Box::new(NoopPacketKey {
            key_gen: remote_gen,
        }),
    }
}

#[inline]
fn noop_initial_keys(dst_cid: &ConnectionId, side: Side) -> Keys {
    let cid_h = hash_cid_u64(dst_cid);
    let c_gen = splitmix64(NOOP_INIT_C_DOMAIN ^ cid_h);
    let s_gen = splitmix64(NOOP_INIT_S_DOMAIN ^ cid_h);
    let (local_gen, remote_gen) = match side {
        Side::Client => (c_gen, s_gen),
        Side::Server => (s_gen, c_gen),
    };
    noop_keys_with_gen(local_gen, remote_gen)
}

// ============================================================================
// 纯 Rust HmacKey & HandshakeTokenKey（供 EndpointConfig / ServerConfig 使用）
// ============================================================================

type HmacSha256 = Hmac<Sha256>;

pub struct Sha256HmacKey {
    key: [u8; 32],
}

impl Sha256HmacKey {
    pub fn random() -> Self {
        let mut key = [0u8; 32];
        crate::protocol::fill_random(&mut key);
        Self { key }
    }

    /// 派生确定性 RFC 9000 Stateless Reset 密钥（基于 A2-Lite PSK + 不含易变 epoch 的上下文）：
    /// 出口端经由无状态 Plain MPLS 重启后，首包即可向客户端回发合法 Stateless Reset，
    /// 客户端 1-RTT 自动重建内层 A2-Lite QUIC，彻底消除无空闲超时模式下的半开僵死。
    pub fn from_a2lite(a2: &A2LiteConfig) -> Self {
        let ctx = a2.context.canonical_bytes_for_reset();
        let key = hmac_sha256_parts(&a2.psk, &[b"webrtc-cloak-a2lite-v1:reset-key:", &ctx]);
        Self { key }
    }

    /// 派生确定性 RFC 9000 Stateless Reset 密钥（供 `Noop` 服务端跨重启保持一致 ResetToken）。
    pub fn from_server_seed(seed: &[u8]) -> Self {
        let key = hmac_sha256_parts(seed, &[b"webrtc-cloak-noop-v1:reset-key"]);
        Self { key }
    }
}

impl HmacKey for Sha256HmacKey {
    fn sign(&self, data: &[u8], signature_out: &mut [u8]) {
        let mut mac =
            <HmacSha256 as KeyInit>::new_from_slice(&self.key).expect("32B HMAC key valid");
        mac.update(data);
        let tag = mac.finalize().into_bytes();
        let n = signature_out.len().min(tag.len());
        signature_out[..n].copy_from_slice(&tag[..n]);
    }

    fn signature_len(&self) -> usize {
        32
    }

    fn verify(&self, data: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
        let mut expected = [0u8; 32];
        self.sign(data, &mut expected);
        if signature.len() == 32 && bool::from(expected.ct_eq(signature)) {
            Ok(())
        } else {
            Err(CryptoError)
        }
    }
}

struct MacTokenAead {
    key: [u8; 32],
}

impl AeadKey for MacTokenAead {
    fn seal(&self, data: &mut Vec<u8>, additional_data: &[u8]) -> Result<(), CryptoError> {
        let mut mac =
            <HmacSha256 as KeyInit>::new_from_slice(&self.key).map_err(|_| CryptoError)?;
        mac.update(additional_data);
        mac.update(data);
        let tag = mac.finalize().into_bytes();
        data.extend_from_slice(&tag[..16]);
        Ok(())
    }

    fn open<'a>(
        &self,
        data: &'a mut [u8],
        additional_data: &[u8],
    ) -> Result<&'a mut [u8], CryptoError> {
        if data.len() < 16 {
            return Err(CryptoError);
        }
        let split = data.len() - 16;
        let (msg, tag) = data.split_at_mut(split);
        let mut mac =
            <HmacSha256 as KeyInit>::new_from_slice(&self.key).map_err(|_| CryptoError)?;
        mac.update(additional_data);
        mac.update(msg);
        let expected = mac.finalize().into_bytes();
        if bool::from(expected[..16].ct_eq(tag)) {
            Ok(msg)
        } else {
            Err(CryptoError)
        }
    }
}

pub struct Sha256TokenKey {
    secret: [u8; 32],
}

impl Sha256TokenKey {
    pub fn random() -> Self {
        let mut secret = [0u8; 32];
        crate::protocol::fill_random(&mut secret);
        Self { secret }
    }
}

impl HandshakeTokenKey for Sha256TokenKey {
    fn aead_from_hkdf(&self, random_bytes: &[u8]) -> Box<dyn AeadKey> {
        let mut h = Sha256::new();
        h.update(self.secret);
        h.update(random_bytes);
        let derived: [u8; 32] = h.finalize().into();
        Box::new(MacTokenAead { key: derived })
    }
}

// ============================================================================
// 1-RTT 无 TLS 握手状态机（仅交换 TransportParameters）
// ============================================================================

#[derive(Clone, Copy, PartialEq, Eq)]
enum HandshakeStage {
    // Client stages
    ClientSendHello,
    ClientWaitServerHello,
    ClientUpgradeToHandshake,
    ClientWaitServerParams,
    ClientSendFinished,
    // Server stages
    ServerWaitClientHello,
    ServerSendHello,
    ServerSendParams,
    ServerWaitClientFinished,
    // Shared terminal stage
    Done,
}

struct NoopSession {
    side: Side,
    stage: HandshakeStage,
    local_params: TransportParameters,
    peer_params: Option<TransportParameters>,
    local_nonce: u64,
    session_salt: u64,
    app_key_gen: u64,
    rx_buf: Vec<u8>,
    handshaking: bool,
}

impl NoopSession {
    fn new(side: Side, local_params: TransportParameters) -> Self {
        let stage = match side {
            Side::Client => HandshakeStage::ClientSendHello,
            Side::Server => HandshakeStage::ServerWaitClientHello,
        };
        let mut nb = [0u8; 8];
        crate::protocol::fill_random(&mut nb);
        Self {
            side,
            stage,
            local_params,
            peer_params: None,
            local_nonce: u64::from_be_bytes(nb),
            session_salt: 0,
            app_key_gen: 0,
            rx_buf: Vec::with_capacity(256),
            handshaking: true,
        }
    }

    fn handshake_keys(&self) -> Keys {
        let c_gen = splitmix64(self.session_salt ^ NOOP_HS_C_DOMAIN);
        let s_gen = splitmix64(self.session_salt ^ NOOP_HS_S_DOMAIN);
        let (local_gen, remote_gen) = match self.side {
            Side::Client => (c_gen, s_gen),
            Side::Server => (s_gen, c_gen),
        };
        noop_keys_with_gen(local_gen, remote_gen)
    }

    fn app_key_gens(&self, gen: u64) -> (u64, u64) {
        let gmix = gen.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let c_gen = splitmix64(self.session_salt ^ NOOP_APP_C_DOMAIN ^ gmix);
        let s_gen = splitmix64(self.session_salt ^ NOOP_APP_S_DOMAIN ^ gmix);
        match self.side {
            Side::Client => (c_gen, s_gen),
            Side::Server => (s_gen, c_gen),
        }
    }

    fn app_keys(&self) -> Keys {
        let (local_gen, remote_gen) = self.app_key_gens(self.app_key_gen);
        noop_keys_with_gen(local_gen, remote_gen)
    }

    fn encode_params_msg(tag: u8, params: &TransportParameters, out: &mut Vec<u8>) {
        let mut encoded = Vec::with_capacity(128);
        params.write(&mut encoded);
        let len = encoded.len().min(u16::MAX as usize) as u16;
        out.push(tag);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&encoded[..len as usize]);
    }

    fn crypto_err(msg: &'static str) -> TransportError {
        TransportError {
            code: TransportErrorCode::crypto(0x50),
            frame: None,
            reason: msg.into(),
        }
    }
}

impl Session for NoopSession {
    fn initial_keys(&self, dst_cid: &ConnectionId, side: Side) -> Keys {
        noop_initial_keys(dst_cid, side)
    }

    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        self.peer_params.map(|_| Box::new(()) as Box<dyn Any>)
    }

    fn peer_identity(&self) -> Option<Box<dyn Any>> {
        None
    }

    fn early_crypto(&self) -> Option<(Box<dyn HeaderKey>, Box<dyn PacketKey>)> {
        None
    }

    fn early_data_accepted(&self) -> Option<bool> {
        None
    }

    fn is_handshaking(&self) -> bool {
        self.handshaking
    }

    fn read_handshake(&mut self, buf: &[u8]) -> Result<bool, TransportError> {
        if buf.is_empty() {
            return Ok(false);
        }
        self.rx_buf.extend_from_slice(buf);
        let mut handshake_data_ready = false;

        loop {
            if self.rx_buf.is_empty() {
                break;
            }
            match self.stage {
                HandshakeStage::ServerWaitClientHello => {
                    if self.rx_buf[0] != MSG_CLIENT_HELLO {
                        return Err(Self::crypto_err("expected client hello"));
                    }
                    if self.rx_buf.len() < 3 {
                        break;
                    }
                    let plen = u16::from_be_bytes([self.rx_buf[1], self.rx_buf[2]]) as usize;
                    let total = 3 + plen + 8;
                    if self.rx_buf.len() < total {
                        break;
                    }
                    let mut slice = &self.rx_buf[3..3 + plen];
                    let tp = TransportParameters::read(self.side, &mut slice)
                        .map_err(|_| Self::crypto_err("invalid client transport parameters"))?;
                    let client_nonce = u64::from_be_bytes(
                        self.rx_buf[3 + plen..total]
                            .try_into()
                            .expect("8B client nonce"),
                    );
                    self.rx_buf.drain(..total);
                    self.peer_params = Some(tp);
                    self.session_salt = derive_noop_session_salt(client_nonce, self.local_nonce);
                    self.stage = HandshakeStage::ServerSendHello;
                    handshake_data_ready = true;
                }
                HandshakeStage::ClientWaitServerHello => {
                    if self.rx_buf[0] != MSG_SERVER_HELLO {
                        return Err(Self::crypto_err("expected server hello"));
                    }
                    if self.rx_buf.len() < 9 {
                        break;
                    }
                    let server_nonce =
                        u64::from_be_bytes(self.rx_buf[1..9].try_into().expect("8B server nonce"));
                    self.rx_buf.drain(..9);
                    self.session_salt = derive_noop_session_salt(self.local_nonce, server_nonce);
                    self.stage = HandshakeStage::ClientUpgradeToHandshake;
                }
                HandshakeStage::ClientWaitServerParams => {
                    if self.rx_buf[0] != MSG_SERVER_PARAMS {
                        return Err(Self::crypto_err("expected server params"));
                    }
                    if self.rx_buf.len() < 3 {
                        break;
                    }
                    let plen = u16::from_be_bytes([self.rx_buf[1], self.rx_buf[2]]) as usize;
                    if self.rx_buf.len() < 3 + plen {
                        break;
                    }
                    let mut slice = &self.rx_buf[3..3 + plen];
                    let tp = TransportParameters::read(self.side, &mut slice)
                        .map_err(|_| Self::crypto_err("invalid server transport parameters"))?;
                    self.rx_buf.drain(..3 + plen);
                    self.peer_params = Some(tp);
                    self.stage = HandshakeStage::ClientSendFinished;
                    handshake_data_ready = true;
                }
                HandshakeStage::ServerWaitClientFinished => {
                    if self.rx_buf[0] != MSG_CLIENT_FINISHED {
                        return Err(Self::crypto_err("expected client finished"));
                    }
                    self.rx_buf.drain(..1);
                    self.stage = HandshakeStage::Done;
                    self.handshaking = false;
                }
                HandshakeStage::Done => {
                    self.rx_buf.clear();
                    break;
                }
                _ => break,
            }
        }
        let _ = self.side;
        Ok(handshake_data_ready)
    }

    fn transport_parameters(&self) -> Result<Option<TransportParameters>, TransportError> {
        Ok(self.peer_params)
    }

    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<Keys> {
        match self.stage {
            HandshakeStage::ClientSendHello => {
                Self::encode_params_msg(MSG_CLIENT_HELLO, &self.local_params, buf);
                buf.extend_from_slice(&self.local_nonce.to_be_bytes());
                self.stage = HandshakeStage::ClientWaitServerHello;
                None
            }
            HandshakeStage::ClientUpgradeToHandshake => {
                self.stage = HandshakeStage::ClientWaitServerParams;
                Some(self.handshake_keys())
            }
            HandshakeStage::ClientSendFinished => {
                buf.push(MSG_CLIENT_FINISHED);
                self.stage = HandshakeStage::Done;
                self.handshaking = false;
                Some(self.app_keys())
            }
            HandshakeStage::ServerSendHello => {
                buf.push(MSG_SERVER_HELLO);
                buf.extend_from_slice(&self.local_nonce.to_be_bytes());
                self.stage = HandshakeStage::ServerSendParams;
                Some(self.handshake_keys())
            }
            HandshakeStage::ServerSendParams => {
                Self::encode_params_msg(MSG_SERVER_PARAMS, &self.local_params, buf);
                self.stage = HandshakeStage::ServerWaitClientFinished;
                Some(self.app_keys())
            }
            _ => None,
        }
    }

    fn next_1rtt_keys(&mut self) -> Option<KeyPair<Box<dyn PacketKey>>> {
        self.app_key_gen = self.app_key_gen.wrapping_add(1);
        let (local_gen, remote_gen) = self.app_key_gens(self.app_key_gen);
        Some(noop_packet_key_pair_with_gen(local_gen, remote_gen))
    }

    fn is_valid_retry(
        &self,
        _orig_dst_cid: &ConnectionId,
        _header: &[u8],
        _payload: &[u8],
    ) -> bool {
        true
    }

    fn export_keying_material(
        &self,
        output: &mut [u8],
        _label: &[u8],
        _context: &[u8],
    ) -> Result<(), ExportKeyingMaterialError> {
        output.fill(0);
        Ok(())
    }
}

pub struct NoopClientCrypto;

impl CryptoClientConfig for NoopClientCrypto {
    fn start_session(
        self: Arc<Self>,
        version: u32,
        _server_name: &str,
        params: &TransportParameters,
    ) -> Result<Box<dyn Session>, ConnectError> {
        if !DEFAULT_SUPPORTED_VERSIONS.contains(&version) {
            return Err(ConnectError::UnsupportedVersion);
        }
        Ok(Box::new(NoopSession::new(Side::Client, *params)))
    }
}

pub struct NoopServerCrypto;

impl CryptoServerConfig for NoopServerCrypto {
    fn initial_keys(
        &self,
        version: u32,
        dst_cid: &ConnectionId,
    ) -> Result<Keys, UnsupportedVersion> {
        if !DEFAULT_SUPPORTED_VERSIONS.contains(&version) {
            return Err(UnsupportedVersion);
        }
        Ok(noop_initial_keys(dst_cid, Side::Server))
    }

    fn retry_tag(&self, _version: u32, _orig_dst_cid: &ConnectionId, _packet: &[u8]) -> [u8; 16] {
        [0u8; 16]
    }

    fn start_session(
        self: Arc<Self>,
        _version: u32,
        params: &TransportParameters,
    ) -> Box<dyn Session> {
        Box::new(NoopSession::new(Side::Server, *params))
    }
}

// ============================================================================
// Quinn Endpoint / Client / Server / Transport 构建辅助
// ============================================================================

/// 按外层 WAN MTU、外层 IP+UDP 包头及可选 `--proxy-mtu` 覆盖推导安全的内层 QUIC MTU（防外层分片）。
///
/// 默认收敛至 `DEFAULT_PROXY_INNER_MTU (1200B)`，保证外层 SRTP 线包自然落在 ~1238..1269B 且保留完整
/// `0..=31B` 随机填充；用户显式指定 `--proxy-mtu` 时放宽至物理安全上限（防分片）。
pub fn compute_inner_quic_mtu(
    wan_mtu: usize,
    outer_hdr_len: usize,
    override_mtu: Option<u16>,
) -> u16 {
    let max_safe = if wan_mtu == 0 {
        1420usize
    } else {
        let srtp_overhead = crate::constants::SRTP_DATA_MIN_WIRE_LEN + 8;
        wan_mtu
            .saturating_sub(outer_hdr_len + srtp_overhead)
            .clamp(1080, 1420)
    } as u16;
    match override_mtu {
        Some(m) if m > 0 => m.clamp(1080, max_safe),
        _ => DEFAULT_PROXY_INNER_MTU.min(max_safe),
    }
}

#[cfg(test)]
pub fn build_endpoint_config(inner_mtu: u16) -> EndpointConfig {
    build_endpoint_config_for_a2lite(inner_mtu, None)
}

pub fn build_endpoint_config_for_a2lite(
    inner_mtu: u16,
    a2lite: Option<&A2LiteConfig>,
) -> EndpointConfig {
    build_endpoint_config_with_seed(inner_mtu, a2lite, None)
}

pub fn build_endpoint_config_with_seed(
    inner_mtu: u16,
    a2lite: Option<&A2LiteConfig>,
    server_seed: Option<&[u8]>,
) -> EndpointConfig {
    let reset_key = match (a2lite, server_seed) {
        (Some(a2), _) => Sha256HmacKey::from_a2lite(a2),
        (None, Some(seed)) => Sha256HmacKey::from_server_seed(seed),
        (None, None) => Sha256HmacKey::random(),
    };
    let mut cfg = EndpointConfig::new(Arc::new(reset_key));
    if let Some(a2) = a2lite {
        // 派生跨进程重启一致的 CID 校验密钥（不含易变 epoch）：确保出口端重启后仍能识别旧 1-RTT CID 并回发 RFC 9000 Stateless Reset
        let ctx = a2.context.canonical_bytes_for_reset();
        let mat = hmac_sha256_parts(&a2.psk, &[b"webrtc-cloak-a2lite-v1:cid-key:", &ctx]);
        let cid_key = u64::from_le_bytes(mat[..8].try_into().expect("8B cid key"));
        cfg.cid_generator(move || Box::new(HashedConnectionIdGenerator::from_key(cid_key)));
    } else if let Some(seed) = server_seed {
        // Noop 服务端确定性 CID 校验密钥：确保出口/服务端跨重启可对旧连接立即回发 Stateless Reset，避免 idle_timeout=0 永久半开
        let mat = hmac_sha256_parts(seed, &[b"webrtc-cloak-noop-v1:cid-key"]);
        let cid_key = u64::from_le_bytes(mat[..8].try_into().expect("8B cid key"));
        cfg.cid_generator(move || Box::new(HashedConnectionIdGenerator::from_key(cid_key)));
    }
    let _ = cfg.max_udp_payload_size(inner_mtu.max(1200));
    cfg.grease_quic_bit(false);
    cfg
}

#[cfg(test)]
pub fn build_transport_config(
    inner_mtu: u16,
    brutal_factory: Arc<super::brutal::BrutalConfig>,
    idle_timeout_secs: u64,
    keepalive_secs: Option<u64>,
) -> Arc<TransportConfig> {
    build_transport_config_with_windows(
        inner_mtu,
        brutal_factory,
        idle_timeout_secs,
        keepalive_secs,
        ProxyQuicWindows::default(),
    )
}

pub fn build_transport_config_with_windows(
    inner_mtu: u16,
    brutal_factory: Arc<super::brutal::BrutalConfig>,
    idle_timeout_secs: u64,
    keepalive_secs: Option<u64>,
    windows: ProxyQuicWindows,
) -> Arc<TransportConfig> {
    let mut tc = TransportConfig::default();
    let mtu = inner_mtu.max(1080);
    tc.initial_mtu(mtu);
    tc.min_mtu(mtu.min(1200));
    tc.mtu_discovery_config(None);
    tc.enable_segmentation_offload(false);
    tc.max_concurrent_bidi_streams(VarInt::from_u32(DEFAULT_MAX_BIDI_STREAMS));
    tc.max_concurrent_uni_streams(VarInt::from_u32(16));
    tc.stream_receive_window(VarInt::from_u32(windows.stream_recv_window));
    tc.receive_window(VarInt::from_u32(windows.conn_recv_window));
    tc.send_window(windows.conn_send_window);
    tc.datagram_receive_buffer_size(Some(windows.dgram_buf_size));
    tc.datagram_send_buffer_size(windows.dgram_buf_size);
    tc.congestion_controller_factory(brutal_factory);
    tc.initial_rtt(Duration::from_millis(80));
    let mut ack_cfg = AckFrequencyConfig::default();
    ack_cfg
        .ack_eliciting_threshold(VarInt::from_u32(PROXY_ACK_ELICITING_THRESHOLD))
        .max_ack_delay(Some(Duration::from_millis(PROXY_MAX_ACK_DELAY_MS)))
        .reordering_threshold(VarInt::from_u32(PROXY_ACK_REORDERING_THRESHOLD));
    tc.ack_frequency_config(Some(ack_cfg));
    if idle_timeout_secs > 0 {
        if let Ok(t) = IdleTimeout::try_from(Duration::from_secs(idle_timeout_secs)) {
            tc.max_idle_timeout(Some(t));
        }
    } else {
        tc.max_idle_timeout(None);
    }
    if let Some(ka) = keepalive_secs.filter(|&s| s > 0) {
        tc.keep_alive_interval(Some(Duration::from_secs(ka)));
    }
    Arc::new(tc)
}

pub fn build_quic_client_config(transport: Arc<TransportConfig>) -> ClientConfig {
    let mut cfg = ClientConfig::new(Arc::new(NoopClientCrypto));
    cfg.transport_config(transport);
    cfg
}

pub fn build_quic_server_config(transport: Arc<TransportConfig>) -> Arc<ServerConfig> {
    let mut cfg = ServerConfig::new(
        Arc::new(NoopServerCrypto),
        Arc::new(Sha256TokenKey::random()),
    );
    cfg.transport_config(transport);
    cfg.migration(false);
    Arc::new(cfg)
}

pub fn build_a2lite_quic_client_config(
    transport: Arc<TransportConfig>,
    a2: A2LiteConfig,
) -> ClientConfig {
    let mut cfg = ClientConfig::new(Arc::new(A2LiteClientCrypto { cfg: a2 }));
    cfg.transport_config(transport);
    cfg
}

pub fn build_a2lite_quic_server_config(
    transport: Arc<TransportConfig>,
    a2: A2LiteConfig,
) -> Arc<ServerConfig> {
    let mut cfg = ServerConfig::new(
        Arc::new(A2LiteServerCrypto { cfg: a2 }),
        Arc::new(Sha256TokenKey::random()),
    );
    cfg.transport_config(transport);
    cfg.migration(false);
    Arc::new(cfg)
}

// ============================================================================
// A2-Lite 内层 QUIC 真 PFS 加密后端（零 rustls / 双端临时 P-256 ECDH + AEAD + Key Update）
// ============================================================================

/// A2-Lite 抗跨电路嫁接（UKS）完整上下文绑定参数。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct A2LiteContext {
    pub intent_id: String,
    pub circuit_id: u32,
    pub ingress_id: String,
    pub exit_id: String,
    pub epoch: u64,
}

impl A2LiteContext {
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            32 + self.intent_id.len() + self.ingress_id.len() + self.exit_id.len(),
        );
        put_len_str(&mut out, &self.intent_id);
        out.extend_from_slice(&self.circuit_id.to_be_bytes());
        put_len_str(&mut out, &self.ingress_id);
        put_len_str(&mut out, &self.exit_id);
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out
    }

    /// 用于派生跨重启一致的 Stateless Reset 密钥与 CID 校验密钥（排除可能递增的 `epoch`）。
    pub fn canonical_bytes_for_reset(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            24 + self.intent_id.len() + self.ingress_id.len() + self.exit_id.len(),
        );
        put_len_str(&mut out, &self.intent_id);
        out.extend_from_slice(&self.circuit_id.to_be_bytes());
        put_len_str(&mut out, &self.ingress_id);
        put_len_str(&mut out, &self.exit_id);
        out
    }
}

fn put_len_str(out: &mut Vec<u8>, s: &str) {
    let b = s.as_bytes();
    let n = b.len().min(u16::MAX as usize) as u16;
    out.extend_from_slice(&n.to_be_bytes());
    out.extend_from_slice(&b[..n as usize]);
}

/// A2-Lite 端到端对称+非对称混合配置（零 `rustls`，支持静态 PSK 与可选 `node_sk/peer_pk` 双签）。
#[derive(Clone)]
pub struct A2LiteConfig {
    pub psk: Vec<u8>,
    pub local_node_sk: Option<[u8; 32]>,
    pub peer_node_pk: Option<[u8; 65]>,
    pub context: A2LiteContext,
    pub use_chacha: bool,
}

impl A2LiteConfig {
    #[allow(dead_code)]
    pub fn with_auto_cipher(
        psk: Vec<u8>,
        context: A2LiteContext,
        local_node_sk: Option<[u8; 32]>,
        peer_node_pk: Option<[u8; 65]>,
    ) -> Self {
        let cpu = crate::protocol::detect_cpu_accel();
        Self {
            psk,
            local_node_sk,
            peer_node_pk,
            context,
            use_chacha: !cpu.has_hw_aes_gcm,
        }
    }
}

/// 生成一对临时 P-256 ECDH 密钥（`NonZeroScalar` + 65B 未压缩 SEC1 公钥）。
fn generate_ephemeral_p256() -> (NonZeroScalar, [u8; A2_EPH_PK_LEN]) {
    loop {
        let mut raw = [0u8; 32];
        crate::protocol::fill_random(&mut raw);
        let opt: Option<NonZeroScalar> = NonZeroScalar::from_repr(raw.into()).into();
        if let Some(sk) = opt {
            let pk = P256PublicKey::from_secret_scalar(&sk);
            let pt = p256::Sec1Point::from(pk);
            let bytes = pt.as_bytes();
            if bytes.len() == A2_EPH_PK_LEN {
                let mut out = [0u8; A2_EPH_PK_LEN];
                out.copy_from_slice(bytes);
                return (sk, out);
            }
        }
    }
}

fn ecdh_p256_raw(sk: &NonZeroScalar, peer_sec1: &[u8; A2_EPH_PK_LEN]) -> Option<[u8; 32]> {
    let peer_pk = P256PublicKey::from_sec1_bytes(peer_sec1).ok()?;
    let shared = diffie_hellman(sk, peer_pk.as_affine());
    let mut out = [0u8; 32];
    out.copy_from_slice(shared.raw_secret_bytes());
    Some(out)
}

fn hkdf_extract_sha256(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    let mut mac = <HmacSha256 as KeyInit>::new_from_slice(salt).expect("HMAC accepts any key len");
    mac.update(ikm);
    mac.finalize().into_bytes().into()
}

fn hkdf_expand_32(prk: &[u8; 32], info: &[u8]) -> [u8; 32] {
    let mut mac = <HmacSha256 as KeyInit>::new_from_slice(prk).expect("32B PRK valid");
    mac.update(info);
    mac.update(&[0x01]);
    mac.finalize().into_bytes().into()
}

fn hmac_sha256_parts(key: &[u8], parts: &[&[u8]]) -> [u8; A2_MAC_LEN] {
    let mut mac = <HmacSha256 as KeyInit>::new_from_slice(key).expect("HMAC accepts any key len");
    for p in parts {
        mac.update(p);
    }
    mac.finalize().into_bytes().into()
}

#[inline]
fn build_quic_nonce(iv: &[u8; 12], packet: u64) -> [u8; 12] {
    let mut nonce = *iv;
    let pn = packet.to_be_bytes();
    for i in 0..8 {
        nonce[4 + i] ^= pn[i];
    }
    nonce
}

enum A2PacketCipher {
    Aes128Gcm(Box<Aes128Gcm>),
    ChaCha20Poly1305(ChaCha20Poly1305),
}

struct A2LitePacketKey {
    cipher: A2PacketCipher,
    iv: [u8; 12],
}

impl A2LitePacketKey {
    fn from_secret(secret: &[u8; 32], use_chacha: bool) -> Self {
        let key_mat = hkdf_expand_32(secret, b"a2lite-v1-pkt-key");
        let iv_mat = hkdf_expand_32(secret, b"a2lite-v1-pkt-iv");
        let mut iv = [0u8; 12];
        iv.copy_from_slice(&iv_mat[..12]);
        let cipher = if use_chacha {
            let c = <ChaCha20Poly1305 as chacha20poly1305::KeyInit>::new_from_slice(&key_mat)
                .expect("32B ChaCha20 key");
            A2PacketCipher::ChaCha20Poly1305(c)
        } else {
            let c = <Aes128Gcm as aes_gcm::KeyInit>::new_from_slice(&key_mat[..16])
                .expect("16B AES-128 key");
            A2PacketCipher::Aes128Gcm(Box::new(c))
        };
        Self { cipher, iv }
    }
}

impl PacketKey for A2LitePacketKey {
    fn encrypt(&self, packet: u64, buf: &mut [u8], header_len: usize) {
        let (header, payload_tag) = buf.split_at_mut(header_len);
        let (payload, tag_storage) = payload_tag.split_at_mut(payload_tag.len() - A2_TAG_LEN);
        let nonce_bytes = build_quic_nonce(&self.iv, packet);
        match &self.cipher {
            A2PacketCipher::Aes128Gcm(c) => {
                let nonce = GcmNonce::from(nonce_bytes);
                let tag = c
                    .encrypt_inout_detached(&nonce, header, payload.into())
                    .expect("AES-128-GCM encrypt");
                tag_storage.copy_from_slice(tag.as_ref());
            }
            A2PacketCipher::ChaCha20Poly1305(c) => {
                let nonce = ChaNonce::from(nonce_bytes);
                let tag = c
                    .encrypt_inout_detached(&nonce, header, payload.into())
                    .expect("ChaCha20-Poly1305 encrypt");
                tag_storage.copy_from_slice(tag.as_ref());
            }
        }
    }

    fn decrypt(
        &self,
        packet: u64,
        header: &[u8],
        payload: &mut BytesMut,
    ) -> Result<(), CryptoError> {
        if payload.len() < A2_TAG_LEN {
            return Err(CryptoError);
        }
        let ct_len = payload.len() - A2_TAG_LEN;
        let nonce_bytes = build_quic_nonce(&self.iv, packet);
        let mut tag_bytes = [0u8; A2_TAG_LEN];
        tag_bytes.copy_from_slice(&payload[ct_len..]);
        let ct = &mut payload[..ct_len];
        match &self.cipher {
            A2PacketCipher::Aes128Gcm(c) => {
                let nonce = GcmNonce::from(nonce_bytes);
                let tag = GcmTag::from(tag_bytes);
                c.decrypt_inout_detached(&nonce, header, ct.into(), &tag)
                    .map_err(|_| CryptoError)?;
            }
            A2PacketCipher::ChaCha20Poly1305(c) => {
                let nonce = ChaNonce::from(nonce_bytes);
                let tag = ChaTag::from(tag_bytes);
                c.decrypt_inout_detached(&nonce, header, ct.into(), &tag)
                    .map_err(|_| CryptoError)?;
            }
        }
        payload.truncate(ct_len);
        Ok(())
    }

    #[inline]
    fn tag_len(&self) -> usize {
        A2_TAG_LEN
    }

    #[inline]
    fn confidentiality_limit(&self) -> u64 {
        match &self.cipher {
            // RFC 9001 §6.6: trigger QUIC Key Update cleanly before 2^23 AES-GCM packets.
            A2PacketCipher::Aes128Gcm(_) => 1 << 23,
            A2PacketCipher::ChaCha20Poly1305(_) => u64::MAX,
        }
    }

    #[inline]
    fn integrity_limit(&self) -> u64 {
        match &self.cipher {
            A2PacketCipher::Aes128Gcm(_) => 1 << 52,
            A2PacketCipher::ChaCha20Poly1305(_) => 1 << 36,
        }
    }
}

/// RFC 9001 §5.4.3 AES-128-ECB QUIC 包头保护（隐藏 Short/Long Header 标志位与 Packet Number）。
struct A2LiteHeaderKey {
    cipher: Aes128,
}

impl A2LiteHeaderKey {
    fn from_secret(secret: &[u8; 32]) -> Self {
        let hp_mat = hkdf_expand_32(secret, b"a2lite-v1-hp-key");
        let cipher =
            <Aes128 as BlockKeyInit>::new_from_slice(&hp_mat[..16]).expect("16B AES-128 HP key");
        Self { cipher }
    }

    #[inline]
    fn mask_for_sample(&self, sample: &[u8]) -> [u8; 5] {
        let mut block = Array::from([0u8; 16]);
        block.copy_from_slice(&sample[..16]);
        self.cipher.encrypt_block(&mut block);
        [block[0], block[1], block[2], block[3], block[4]]
    }
}

impl HeaderKey for A2LiteHeaderKey {
    fn decrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        if packet.len() < pn_offset + 4 + A2_HP_SAMPLE_LEN {
            return;
        }
        let mask = self.mask_for_sample(&packet[pn_offset + 4..pn_offset + 4 + A2_HP_SAMPLE_LEN]);
        if (packet[0] & 0x80) != 0 {
            packet[0] ^= mask[0] & 0x0f;
        } else {
            packet[0] ^= mask[0] & 0x1f;
        }
        let pn_len = ((packet[0] & 0x03) as usize) + 1;
        for i in 0..pn_len {
            if pn_offset + i < packet.len() {
                packet[pn_offset + i] ^= mask[1 + i];
            }
        }
    }

    fn encrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        if packet.len() < pn_offset + 4 + A2_HP_SAMPLE_LEN {
            return;
        }
        let mask = self.mask_for_sample(&packet[pn_offset + 4..pn_offset + 4 + A2_HP_SAMPLE_LEN]);
        let pn_len = ((packet[0] & 0x03) as usize) + 1;
        if (packet[0] & 0x80) != 0 {
            packet[0] ^= mask[0] & 0x0f;
        } else {
            packet[0] ^= mask[0] & 0x1f;
        }
        for i in 0..pn_len {
            if pn_offset + i < packet.len() {
                packet[pn_offset + i] ^= mask[1 + i];
            }
        }
    }

    #[inline]
    fn sample_size(&self) -> usize {
        A2_HP_SAMPLE_LEN
    }
}

fn make_a2_keys(local_secret: &[u8; 32], remote_secret: &[u8; 32], use_chacha: bool) -> Keys {
    Keys {
        header: KeyPair {
            local: Box::new(A2LiteHeaderKey::from_secret(local_secret)),
            remote: Box::new(A2LiteHeaderKey::from_secret(remote_secret)),
        },
        packet: KeyPair {
            local: Box::new(A2LitePacketKey::from_secret(local_secret, use_chacha)),
            remote: Box::new(A2LitePacketKey::from_secret(remote_secret, use_chacha)),
        },
    }
}

fn derive_a2_initial_keys(cfg: &A2LiteConfig, dst_cid: &ConnectionId, side: Side) -> Keys {
    let ctx = cfg.context.canonical_bytes();
    let mut ikm = Vec::with_capacity(cfg.psk.len() + ctx.len() + dst_cid.len());
    ikm.extend_from_slice(&cfg.psk);
    ikm.extend_from_slice(&ctx);
    ikm.extend_from_slice(dst_cid);
    let prk = hkdf_extract_sha256(b"webrtc-cloak-a2lite-v1:init", &ikm);
    let c_in = hkdf_expand_32(&prk, b"client in");
    let s_in = hkdf_expand_32(&prk, b"server in");
    match side {
        Side::Client => make_a2_keys(&c_in, &s_in, cfg.use_chacha),
        Side::Server => make_a2_keys(&s_in, &c_in, cfg.use_chacha),
    }
}

struct A2LiteSession {
    cfg: A2LiteConfig,
    ctx_bytes: Vec<u8>,
    side: Side,
    stage: HandshakeStage,
    local_params: TransportParameters,
    peer_params: Option<TransportParameters>,
    local_eph_sk: Option<NonZeroScalar>,
    local_eph_pk: [u8; A2_EPH_PK_LEN],
    peer_eph_pk: Option<[u8; A2_EPH_PK_LEN]>,
    transcript_hash: Option<[u8; 32]>,
    master_secret: Option<[u8; 32]>,
    hs_c: Option<[u8; 32]>,
    hs_s: Option<[u8; 32]>,
    app_c: Option<[u8; 32]>,
    app_s: Option<[u8; 32]>,
    rx_buf: Vec<u8>,
    handshaking: bool,
}

impl A2LiteSession {
    fn new(side: Side, local_params: TransportParameters, cfg: A2LiteConfig) -> Self {
        let stage = match side {
            Side::Client => HandshakeStage::ClientSendHello,
            Side::Server => HandshakeStage::ServerWaitClientHello,
        };
        let (eph_sk, eph_pk) = generate_ephemeral_p256();
        let ctx_bytes = cfg.context.canonical_bytes();
        Self {
            cfg,
            ctx_bytes,
            side,
            stage,
            local_params,
            peer_params: None,
            local_eph_sk: Some(eph_sk),
            local_eph_pk: eph_pk,
            peer_eph_pk: None,
            transcript_hash: None,
            master_secret: None,
            hs_c: None,
            hs_s: None,
            app_c: None,
            app_s: None,
            rx_buf: Vec::with_capacity(512),
            handshaking: true,
        }
    }

    fn crypto_err(msg: &'static str) -> TransportError {
        TransportError {
            code: TransportErrorCode::crypto(0x51),
            frame: None,
            reason: msg.into(),
        }
    }

    fn derive_pfs_secrets(
        &mut self,
        client_pk: &[u8; 65],
        server_pk: &[u8; 65],
    ) -> Result<(), TransportError> {
        let peer_pk = match self.side {
            Side::Client => server_pk,
            Side::Server => client_pk,
        };
        let sk = self
            .local_eph_sk
            .take()
            .ok_or_else(|| Self::crypto_err("ephemeral key already consumed"))?;
        let shared = ecdh_p256_raw(&sk, peer_pk)
            .ok_or_else(|| Self::crypto_err("invalid peer P-256 eph_pk"))?;
        let mut th = Sha256::new();
        th.update(b"webrtc-cloak-a2lite-v1:transcript:");
        th.update(&self.ctx_bytes);
        th.update(client_pk);
        th.update(server_pk);
        let transcript: [u8; 32] = th.finalize().into();

        let mut ikm = Vec::with_capacity(64 + self.ctx_bytes.len());
        ikm.extend_from_slice(&shared);
        ikm.extend_from_slice(&transcript);
        ikm.extend_from_slice(&self.ctx_bytes);
        let master = hkdf_extract_sha256(&self.cfg.psk, &ikm);

        self.transcript_hash = Some(transcript);
        self.master_secret = Some(master);
        self.hs_c = Some(hkdf_expand_32(&master, b"a2lite-v1-hs-c"));
        self.hs_s = Some(hkdf_expand_32(&master, b"a2lite-v1-hs-s"));
        self.app_c = Some(hkdf_expand_32(&master, b"a2lite-v1-app-c"));
        self.app_s = Some(hkdf_expand_32(&master, b"a2lite-v1-app-s"));
        Ok(())
    }

    fn handshake_keys(&self) -> Option<Keys> {
        let (c, s) = (self.hs_c.as_ref()?, self.hs_s.as_ref()?);
        Some(match self.side {
            Side::Client => make_a2_keys(c, s, self.cfg.use_chacha),
            Side::Server => make_a2_keys(s, c, self.cfg.use_chacha),
        })
    }

    fn app_keys(&self) -> Option<Keys> {
        let (c, s) = (self.app_c.as_ref()?, self.app_s.as_ref()?);
        Some(match self.side {
            Side::Client => make_a2_keys(c, s, self.cfg.use_chacha),
            Side::Server => make_a2_keys(s, c, self.cfg.use_chacha),
        })
    }

    fn finished_mac(&self) -> Option<[u8; A2_MAC_LEN]> {
        let m = self.master_secret.as_ref()?;
        let t = self.transcript_hash.as_ref()?;
        Some(hmac_sha256_parts(
            m,
            &[b"a2lite-v1-finished:", &self.ctx_bytes, t],
        ))
    }
}

impl Session for A2LiteSession {
    fn initial_keys(&self, dst_cid: &ConnectionId, side: Side) -> Keys {
        derive_a2_initial_keys(&self.cfg, dst_cid, side)
    }

    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        self.peer_params.map(|_| Box::new(()) as Box<dyn Any>)
    }

    fn peer_identity(&self) -> Option<Box<dyn Any>> {
        None
    }

    fn early_crypto(&self) -> Option<(Box<dyn HeaderKey>, Box<dyn PacketKey>)> {
        None
    }

    fn early_data_accepted(&self) -> Option<bool> {
        None
    }

    fn is_handshaking(&self) -> bool {
        self.handshaking
    }

    fn read_handshake(&mut self, buf: &[u8]) -> Result<bool, TransportError> {
        if buf.is_empty() {
            return Ok(false);
        }
        self.rx_buf.extend_from_slice(buf);
        let mut handshake_data_ready = false;

        loop {
            if self.rx_buf.is_empty() {
                break;
            }
            match self.stage {
                HandshakeStage::ServerWaitClientHello => {
                    if self.rx_buf[0] != A2_MSG_CLIENT_HELLO {
                        return Err(Self::crypto_err("expected a2lite client hello"));
                    }
                    if self.rx_buf.len() < 3 {
                        break;
                    }
                    let plen = u16::from_be_bytes([self.rx_buf[1], self.rx_buf[2]]) as usize;
                    let fixed_after = A2_EPH_PK_LEN + A2_MAC_LEN + 1;
                    if self.rx_buf.len() < 3 + plen + fixed_after {
                        break;
                    }
                    let sig_flag = self.rx_buf[3 + plen + A2_EPH_PK_LEN + A2_MAC_LEN];
                    let sig_len = if sig_flag != 0 { A2_SIG_LEN } else { 0 };
                    let total = 3 + plen + fixed_after + sig_len;
                    if self.rx_buf.len() < total {
                        break;
                    }
                    let tp_bytes = &self.rx_buf[3..3 + plen];
                    let mut c_eph = [0u8; A2_EPH_PK_LEN];
                    c_eph.copy_from_slice(&self.rx_buf[3 + plen..3 + plen + A2_EPH_PK_LEN]);
                    let recv_mac = &self.rx_buf
                        [3 + plen + A2_EPH_PK_LEN..3 + plen + A2_EPH_PK_LEN + A2_MAC_LEN];
                    let exp_mac = hmac_sha256_parts(
                        &self.cfg.psk,
                        &[b"a2lite-v1-ch:", &self.ctx_bytes, &c_eph, tp_bytes],
                    );
                    if !bool::from(exp_mac.ct_eq(recv_mac)) {
                        return Err(Self::crypto_err(
                            "a2lite client hello auth/context mismatch",
                        ));
                    }
                    if let Some(peer_pk) = self.cfg.peer_node_pk.as_ref() {
                        if sig_flag == 0 {
                            return Err(Self::crypto_err(
                                "missing required client P-256 signature",
                            ));
                        }
                        let mut sig = [0u8; A2_SIG_LEN];
                        sig.copy_from_slice(&self.rx_buf[total - A2_SIG_LEN..total]);
                        let mut body =
                            Vec::with_capacity(self.ctx_bytes.len() + A2_EPH_PK_LEN + plen);
                        body.extend_from_slice(&self.ctx_bytes);
                        body.extend_from_slice(&c_eph);
                        body.extend_from_slice(tp_bytes);
                        if !crate::control::crypto::verify_p256(
                            peer_pk,
                            A2_DOMAIN_CH_SIG,
                            &body,
                            &sig,
                        ) {
                            return Err(Self::crypto_err("invalid client P-256 signature"));
                        }
                    }
                    let mut slice = tp_bytes;
                    let tp = TransportParameters::read(self.side, &mut slice)
                        .map_err(|_| Self::crypto_err("invalid a2lite client transport params"))?;
                    self.rx_buf.drain(..total);
                    self.peer_params = Some(tp);
                    self.peer_eph_pk = Some(c_eph);
                    let s_eph = self.local_eph_pk;
                    self.derive_pfs_secrets(&c_eph, &s_eph)?;
                    self.stage = HandshakeStage::ServerSendHello;
                    handshake_data_ready = true;
                }
                HandshakeStage::ClientWaitServerHello => {
                    if self.rx_buf[0] != A2_MSG_SERVER_HELLO {
                        return Err(Self::crypto_err("expected a2lite server hello"));
                    }
                    let min_len = 1 + A2_EPH_PK_LEN + A2_MAC_LEN + 1;
                    if self.rx_buf.len() < min_len {
                        break;
                    }
                    let sig_flag = self.rx_buf[1 + A2_EPH_PK_LEN + A2_MAC_LEN];
                    let sig_len = if sig_flag != 0 { A2_SIG_LEN } else { 0 };
                    let total = min_len + sig_len;
                    if self.rx_buf.len() < total {
                        break;
                    }
                    let mut s_eph = [0u8; A2_EPH_PK_LEN];
                    s_eph.copy_from_slice(&self.rx_buf[1..1 + A2_EPH_PK_LEN]);
                    let recv_mac = &self.rx_buf[1 + A2_EPH_PK_LEN..1 + A2_EPH_PK_LEN + A2_MAC_LEN];
                    let exp_mac = hmac_sha256_parts(
                        &self.cfg.psk,
                        &[
                            b"a2lite-v1-sh:",
                            &self.ctx_bytes,
                            &self.local_eph_pk,
                            &s_eph,
                        ],
                    );
                    if !bool::from(exp_mac.ct_eq(recv_mac)) {
                        return Err(Self::crypto_err(
                            "a2lite server hello auth/context mismatch",
                        ));
                    }
                    if let Some(peer_pk) = self.cfg.peer_node_pk.as_ref() {
                        if sig_flag == 0 {
                            return Err(Self::crypto_err(
                                "missing required server P-256 signature",
                            ));
                        }
                        let mut sig = [0u8; A2_SIG_LEN];
                        sig.copy_from_slice(&self.rx_buf[total - A2_SIG_LEN..total]);
                        let mut body = Vec::with_capacity(self.ctx_bytes.len() + 2 * A2_EPH_PK_LEN);
                        body.extend_from_slice(&self.ctx_bytes);
                        body.extend_from_slice(&self.local_eph_pk);
                        body.extend_from_slice(&s_eph);
                        if !crate::control::crypto::verify_p256(
                            peer_pk,
                            A2_DOMAIN_SH_SIG,
                            &body,
                            &sig,
                        ) {
                            return Err(Self::crypto_err("invalid server P-256 signature"));
                        }
                    }
                    self.rx_buf.drain(..total);
                    self.peer_eph_pk = Some(s_eph);
                    let c_eph = self.local_eph_pk;
                    self.derive_pfs_secrets(&c_eph, &s_eph)?;
                    self.stage = HandshakeStage::ClientUpgradeToHandshake;
                }
                HandshakeStage::ClientWaitServerParams => {
                    if self.rx_buf[0] != A2_MSG_SERVER_PARAMS {
                        return Err(Self::crypto_err("expected a2lite server params"));
                    }
                    if self.rx_buf.len() < 3 {
                        break;
                    }
                    let plen = u16::from_be_bytes([self.rx_buf[1], self.rx_buf[2]]) as usize;
                    if self.rx_buf.len() < 3 + plen {
                        break;
                    }
                    let mut slice = &self.rx_buf[3..3 + plen];
                    let tp = TransportParameters::read(self.side, &mut slice)
                        .map_err(|_| Self::crypto_err("invalid a2lite server transport params"))?;
                    self.rx_buf.drain(..3 + plen);
                    self.peer_params = Some(tp);
                    self.stage = HandshakeStage::ClientSendFinished;
                    handshake_data_ready = true;
                }
                HandshakeStage::ServerWaitClientFinished => {
                    if self.rx_buf[0] != A2_MSG_CLIENT_FINISHED {
                        return Err(Self::crypto_err("expected a2lite client finished"));
                    }
                    if self.rx_buf.len() < 1 + A2_MAC_LEN {
                        break;
                    }
                    let recv_fin = &self.rx_buf[1..1 + A2_MAC_LEN];
                    let exp_fin = self
                        .finished_mac()
                        .ok_or_else(|| Self::crypto_err("missing master secret for finished"))?;
                    if !bool::from(exp_fin.ct_eq(recv_fin)) {
                        return Err(Self::crypto_err("a2lite client finished MAC mismatch"));
                    }
                    self.rx_buf.drain(..1 + A2_MAC_LEN);
                    self.stage = HandshakeStage::Done;
                    self.handshaking = false;
                }
                HandshakeStage::Done => {
                    self.rx_buf.clear();
                    break;
                }
                _ => break,
            }
        }
        Ok(handshake_data_ready)
    }

    fn transport_parameters(&self) -> Result<Option<TransportParameters>, TransportError> {
        Ok(self.peer_params)
    }

    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<Keys> {
        match self.stage {
            HandshakeStage::ClientSendHello => {
                let mut tp_bytes = Vec::with_capacity(128);
                self.local_params.write(&mut tp_bytes);
                let len = tp_bytes.len().min(u16::MAX as usize) as u16;
                let tp_slice = &tp_bytes[..len as usize];
                let mac = hmac_sha256_parts(
                    &self.cfg.psk,
                    &[
                        b"a2lite-v1-ch:",
                        &self.ctx_bytes,
                        &self.local_eph_pk,
                        tp_slice,
                    ],
                );
                buf.push(A2_MSG_CLIENT_HELLO);
                buf.extend_from_slice(&len.to_be_bytes());
                buf.extend_from_slice(tp_slice);
                buf.extend_from_slice(&self.local_eph_pk);
                buf.extend_from_slice(&mac);
                if let Some(sk) = self.cfg.local_node_sk.as_ref() {
                    let mut body =
                        Vec::with_capacity(self.ctx_bytes.len() + A2_EPH_PK_LEN + tp_slice.len());
                    body.extend_from_slice(&self.ctx_bytes);
                    body.extend_from_slice(&self.local_eph_pk);
                    body.extend_from_slice(tp_slice);
                    if let Ok(sig) = crate::control::crypto::sign_p256(sk, A2_DOMAIN_CH_SIG, &body)
                    {
                        buf.push(1);
                        buf.extend_from_slice(&sig);
                    } else {
                        buf.push(0);
                    }
                } else {
                    buf.push(0);
                }
                self.stage = HandshakeStage::ClientWaitServerHello;
                None
            }
            HandshakeStage::ClientUpgradeToHandshake => {
                self.stage = HandshakeStage::ClientWaitServerParams;
                self.handshake_keys()
            }
            HandshakeStage::ClientSendFinished => {
                if let Some(fin) = self.finished_mac() {
                    buf.push(A2_MSG_CLIENT_FINISHED);
                    buf.extend_from_slice(&fin);
                }
                self.stage = HandshakeStage::Done;
                self.handshaking = false;
                self.app_keys()
            }
            HandshakeStage::ServerSendHello => {
                let c_eph = self.peer_eph_pk?;
                let mac = hmac_sha256_parts(
                    &self.cfg.psk,
                    &[
                        b"a2lite-v1-sh:",
                        &self.ctx_bytes,
                        &c_eph,
                        &self.local_eph_pk,
                    ],
                );
                buf.push(A2_MSG_SERVER_HELLO);
                buf.extend_from_slice(&self.local_eph_pk);
                buf.extend_from_slice(&mac);
                if let Some(sk) = self.cfg.local_node_sk.as_ref() {
                    let mut body = Vec::with_capacity(self.ctx_bytes.len() + 2 * A2_EPH_PK_LEN);
                    body.extend_from_slice(&self.ctx_bytes);
                    body.extend_from_slice(&c_eph);
                    body.extend_from_slice(&self.local_eph_pk);
                    if let Ok(sig) = crate::control::crypto::sign_p256(sk, A2_DOMAIN_SH_SIG, &body)
                    {
                        buf.push(1);
                        buf.extend_from_slice(&sig);
                    } else {
                        buf.push(0);
                    }
                } else {
                    buf.push(0);
                }
                self.stage = HandshakeStage::ServerSendParams;
                self.handshake_keys()
            }
            HandshakeStage::ServerSendParams => {
                NoopSession::encode_params_msg(A2_MSG_SERVER_PARAMS, &self.local_params, buf);
                self.stage = HandshakeStage::ServerWaitClientFinished;
                self.app_keys()
            }
            _ => None,
        }
    }

    fn next_1rtt_keys(&mut self) -> Option<KeyPair<Box<dyn PacketKey>>> {
        let next_c = hkdf_expand_32(self.app_c.as_ref()?, b"a2lite-v1-ku");
        let next_s = hkdf_expand_32(self.app_s.as_ref()?, b"a2lite-v1-ku");
        self.app_c = Some(next_c);
        self.app_s = Some(next_s);
        let (local, remote) = match self.side {
            Side::Client => (
                A2LitePacketKey::from_secret(&next_c, self.cfg.use_chacha),
                A2LitePacketKey::from_secret(&next_s, self.cfg.use_chacha),
            ),
            Side::Server => (
                A2LitePacketKey::from_secret(&next_s, self.cfg.use_chacha),
                A2LitePacketKey::from_secret(&next_c, self.cfg.use_chacha),
            ),
        };
        Some(KeyPair {
            local: Box::new(local),
            remote: Box::new(remote),
        })
    }

    fn is_valid_retry(
        &self,
        _orig_dst_cid: &ConnectionId,
        _header: &[u8],
        _payload: &[u8],
    ) -> bool {
        false
    }

    fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> Result<(), ExportKeyingMaterialError> {
        let Some(master) = self.master_secret.as_ref() else {
            return Err(ExportKeyingMaterialError);
        };
        let mut info = Vec::with_capacity(label.len() + context.len() + 16);
        info.extend_from_slice(b"a2lite-export:");
        info.extend_from_slice(label);
        info.extend_from_slice(context);
        let mut counter = 1u8;
        let mut pos = 0usize;
        while pos < output.len() {
            let mut mac = <HmacSha256 as KeyInit>::new_from_slice(master).expect("32B PRK");
            mac.update(&info);
            mac.update(&[counter]);
            let block = mac.finalize().into_bytes();
            let take = (output.len() - pos).min(block.len());
            output[pos..pos + take].copy_from_slice(&block[..take]);
            pos += take;
            counter = counter.wrapping_add(1);
            if counter == 0 {
                return Err(ExportKeyingMaterialError);
            }
        }
        Ok(())
    }
}

pub struct A2LiteClientCrypto {
    cfg: A2LiteConfig,
}

impl CryptoClientConfig for A2LiteClientCrypto {
    fn start_session(
        self: Arc<Self>,
        version: u32,
        _server_name: &str,
        params: &TransportParameters,
    ) -> Result<Box<dyn Session>, ConnectError> {
        if !DEFAULT_SUPPORTED_VERSIONS.contains(&version) {
            return Err(ConnectError::UnsupportedVersion);
        }
        Ok(Box::new(A2LiteSession::new(
            Side::Client,
            *params,
            self.cfg.clone(),
        )))
    }
}

pub struct A2LiteServerCrypto {
    cfg: A2LiteConfig,
}

impl CryptoServerConfig for A2LiteServerCrypto {
    fn initial_keys(
        &self,
        version: u32,
        dst_cid: &ConnectionId,
    ) -> Result<Keys, UnsupportedVersion> {
        if !DEFAULT_SUPPORTED_VERSIONS.contains(&version) {
            return Err(UnsupportedVersion);
        }
        Ok(derive_a2_initial_keys(&self.cfg, dst_cid, Side::Server))
    }

    fn retry_tag(&self, _version: u32, _orig_dst_cid: &ConnectionId, _packet: &[u8]) -> [u8; 16] {
        [0u8; 16]
    }

    fn start_session(
        self: Arc<Self>,
        _version: u32,
        params: &TransportParameters,
    ) -> Box<dyn Session> {
        Box::new(A2LiteSession::new(Side::Server, *params, self.cfg.clone()))
    }
}
