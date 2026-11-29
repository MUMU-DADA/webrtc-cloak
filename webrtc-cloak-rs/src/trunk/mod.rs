//! Phase 1：跨境单干线聚合复用、MPLS 式标签交换（`LabelSwitchTable`）与反向动态重并网引擎。
//!
//! 核心架构（严格对齐 Neon × Carbon v1.1 共识）：
//! - **外层单干线（Single Outer Trunk）**：同一入口至同一跨境锚点 Relay 仅维护 **1 条**
//!   WebRTC-Cloak（DTLS 1.3 PFS + Dual-SSRC SRTP + Lane-Hunt + 0ms MBB），所有并发代理意图
//!   通过既有 `0xFFFB` 魔数 + `4B label` 在外层不可靠 UDP 干线上无熔断复用；
//! - **内层真 PFS（A2-Lite）**：每条电路端到端直连目标 `Edge`，在 QUIC 1-RTT 握手中完成双端临时
//!   P-256 ECDH + AEAD（AES-128-GCM / ChaCha20-Poly1305）+ RFC 9001 Header Protection 与 Key Update，
//!   任何途经 `Relay` 仅见 4B `label` 与密文；
//! - **双向 Brutal 公平调度**：`TrunkBandwidthCoordinator` 协同分配上下行配额（经 `CtrlRateUpdate` 实时
//!   同步远端 `ProxyServer`），叠加干线双端 VIP（`<300B` 小包 15% 保底）+ 非丢包 DRR；
//! - **反向动态重新并网（Auto Re-Homing）**：反向模式 `Edge`（如 `exit-rev`）平时仅维持 1 条活跃反向
//!   干线，感知当前宿主 Relay 失联或脱离节点网络（`reachable_relays == 0`）时，自动按公网 Relay 名单
//!   探测并切换健康中继重新并网。

#[cfg(feature = "embedded-proxy")]
#[allow(dead_code)]
pub mod egress;
#[cfg(feature = "embedded-proxy")]
#[allow(dead_code)]
pub mod ingress;
#[allow(dead_code)]
pub mod plain;
#[allow(dead_code)]
pub mod scheduler;
#[allow(dead_code)]
pub mod switch;
#[cfg(test)]
mod tests;

use crate::constants::{
    TRUNK_OP_CIRCUIT_DOWN, TRUNK_OP_MESH_HEARTBEAT, TRUNK_OP_PEER_HELLO, TRUNK_OP_PEER_HELLO_ACK,
};
use mio::Token;
use std::time::Instant;

/// 外层 `ClientWorker` / `ServerWorker` 接收到 `0xFFFB` 标签数据帧、`0xFFFA` 干线控制帧或 `0xFFFC` 0ms MBB 交接时的统一回调接口。
pub(crate) trait TrunkFrameSink {
    fn on_trunk_data(&mut self, tok: Token, label: u32, payload: &[u8], now: Instant) -> bool;
    fn on_trunk_ctrl(&mut self, tok: Token, payload: &[u8], now: Instant);
    fn on_trunk_handover(&mut self, _old_tok: Token, _new_tok: Token) {}
}

/// 编码 `TRUNK_OP_CIRCUIT_DOWN` 控制帧：`[0x10, label_be(4B), reason(1B)]`。
pub fn encode_circuit_down(label: u32, reason: u8) -> [u8; 6] {
    let mut out = [0u8; 6];
    out[0] = TRUNK_OP_CIRCUIT_DOWN;
    out[1..5].copy_from_slice(&label.to_be_bytes());
    out[5] = reason;
    out
}

#[cfg_attr(not(feature = "embedded-proxy"), allow(dead_code))]
pub fn decode_circuit_down(buf: &[u8]) -> Option<(u32, u8)> {
    if buf.len() < 6 || buf[0] != TRUNK_OP_CIRCUIT_DOWN {
        return None;
    }
    let label = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]);
    Some((label, buf[5]))
}

/// 编码 `TRUNK_OP_MESH_HEARTBEAT` 控制帧：`[0x11, reachable_relays(1B), flags(1B)]`。
pub fn encode_mesh_heartbeat(reachable_relays: u8, flags: u8) -> [u8; 3] {
    [TRUNK_OP_MESH_HEARTBEAT, reachable_relays, flags]
}

#[cfg_attr(not(feature = "embedded-proxy"), allow(dead_code))]
pub fn decode_mesh_heartbeat(buf: &[u8]) -> Option<(u8, u8)> {
    if buf.len() < 3 || buf[0] != TRUNK_OP_MESH_HEARTBEAT {
        return None;
    }
    Some((buf[1], buf[2]))
}

/// 编码 `TRUNK_OP_PEER_HELLO` 控制帧：`[0x12, version=1, id_len(1B), node_id_utf8..., boot_nonce_be(可选8B)]`。
#[cfg_attr(not(feature = "embedded-proxy"), allow(dead_code))]
pub fn encode_peer_hello(node_id: &str) -> Vec<u8> {
    let b = node_id.as_bytes();
    let n = b.len().min(64);
    let mut out = Vec::with_capacity(3 + n);
    out.push(TRUNK_OP_PEER_HELLO);
    out.push(1);
    out.push(n as u8);
    out.extend_from_slice(&b[..n]);
    out
}

/// 编码附带 8B 进程启动随机 `boot_nonce` 的 `TRUNK_OP_PEER_HELLO`（向后兼容旧解码器，用于检测 12s 内同源端口快重启）。
#[cfg_attr(not(feature = "embedded-proxy"), allow(dead_code))]
pub fn encode_peer_hello_with_nonce(node_id: &str, boot_nonce: u64) -> Vec<u8> {
    let b = node_id.as_bytes();
    let n = b.len().min(64);
    let mut out = Vec::with_capacity(3 + n + 8);
    out.push(TRUNK_OP_PEER_HELLO);
    out.push(1);
    out.push(n as u8);
    out.extend_from_slice(&b[..n]);
    out.extend_from_slice(&boot_nonce.to_be_bytes());
    out
}

#[allow(dead_code)]
pub fn decode_peer_hello(buf: &[u8]) -> Option<String> {
    decode_peer_hello_with_nonce(buf).map(|(id, _)| id)
}

pub fn decode_peer_hello_with_nonce(buf: &[u8]) -> Option<(String, Option<u64>)> {
    if buf.len() < 3 || buf[0] != TRUNK_OP_PEER_HELLO || buf[1] != 1 {
        return None;
    }
    let n = buf[2] as usize;
    if n == 0 || buf.len() < 3 + n {
        return None;
    }
    let id = std::str::from_utf8(&buf[3..3 + n]).ok().map(String::from)?;
    let nonce = if buf.len() >= 3 + n + 8 {
        let mut nb = [0u8; 8];
        nb.copy_from_slice(&buf[3 + n..3 + n + 8]);
        Some(u64::from_be_bytes(nb))
    } else {
        None
    };
    Some((id, nonce))
}

/// 编码 `TRUNK_OP_PEER_HELLO_ACK` 控制帧：`[0x13, status(1B), reachable_relays(1B)]`。
pub fn encode_peer_hello_ack(ok: bool, reachable_relays: u8) -> [u8; 3] {
    [TRUNK_OP_PEER_HELLO_ACK, u8::from(ok), reachable_relays]
}

#[cfg_attr(not(feature = "embedded-proxy"), allow(dead_code))]
pub fn decode_peer_hello_ack(buf: &[u8]) -> Option<(bool, u8)> {
    if buf.len() < 3 || buf[0] != TRUNK_OP_PEER_HELLO_ACK {
        return None;
    }
    Some((buf[1] != 0, buf[2]))
}
