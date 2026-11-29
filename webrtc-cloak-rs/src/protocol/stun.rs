//! RFC 5389/8445 ICE STUN 报文编解码、新鲜度校验与 HKDF 密钥派生。

use super::{fill_random, rand_ufrag_chrome, unix_secs};
use crate::constants::{
    STUN_BINDING_REQUEST, STUN_BINDING_SUCCESS, STUN_HDR_LEN, STUN_MAX_USERNAME_LEN,
};
use hmac::{Hmac, KeyInit, Mac as _};
use sha1::Sha1;
use sha2::{Digest as _, Sha256};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::OnceLock;
use subtle::ConstantTimeEq;

static GLOBAL_STUN_SCOPE: OnceLock<String> = OnceLock::new();

/// Set an optional process-wide explicit `--stun-scope <TAG>` override for NAT port-forwarded
/// deployments where client destination port differs from server listen port.
pub fn set_global_stun_scope(tag: String) {
    let _ = GLOBAL_STUN_SCOPE.set(tag);
}

/// Derive a v0.7 endpoint-scoped STUN secret bound to `(role, scope_tag_or_port)`.
/// - `is_bypass`: isolates Cloak vs Bypass STUN domains so captures from one mode never replay into the other.
/// - `explicit_scope`: optional per-endpoint override (`--stun-scope <TAG>`); falls back to
///   `GLOBAL_STUN_SCOPE`, otherwise defaults to `port.to_string()`. Because `--stun-scope 443`
///   matches a client connecting to port `443`, DNAT / Docker / `nftables` redirect deployments
///   only need `--stun-scope <PUBLIC_PORT>` on the server/responder side.
pub fn derive_stun_scope_key_for(
    psk: &[u8],
    port: u16,
    explicit_scope: Option<&str>,
    is_bypass: bool,
) -> [u8; 32] {
    let mut info = Vec::with_capacity(64);
    info.extend_from_slice(b"webrtc-cloak-v7:stun-scope:");
    info.extend_from_slice(if is_bypass { b"bypass:" } else { b"cloak:" });
    if let Some(tag) = explicit_scope.or_else(|| GLOBAL_STUN_SCOPE.get().map(String::as_str)) {
        info.extend_from_slice(tag.as_bytes());
    } else {
        info.extend_from_slice(port.to_string().as_bytes());
    }
    hkdf_sha256_32(b"webrtc-cloak-v7-stun-salt", psk, &info)
}

/// Convenience wrapper for Cloak endpoints without an explicit per-config scope override.
pub fn derive_stun_scope_key(psk: &[u8], port: u16) -> [u8; 32] {
    derive_stun_scope_key_for(psk, port, None, false)
}

/// Derive a per-profile STUN first-packet routing key for zero-decrypt `passthrough` relays
/// (`stun-scope:<profile_id>`). Holding this derived key lets a relay disambiguate `staging_slot`
/// vs `active_slot` STUN handshakes without ever holding `link_psk` or decrypting E2E DTLS/SRTP.
pub fn derive_profile_stun_verify_key(link_psk: &[u8], profile_id: &str) -> [u8; 32] {
    derive_stun_scope_key_for(link_psk, 0, Some(profile_id), false)
}

/// Zero-allocation fast-path verification of a 64–92B Chrome ICE STUN Binding Request against a
/// derived scope key (`scope_psk` -> `mi_key = stun_hmac_key(scope_psk)`).
/// Used on unknown 5-tuple cold-path packets in `PassthroughTable` (~150ns constant-time HMAC).
#[inline]
pub fn verify_stun_request_fast(
    pkt: &[u8],
    scope_psk: &[u8],
    mi_key: &[u8; 32],
) -> Option<[u8; 12]> {
    if pkt.len() < 64 || pkt.len() > 128 || pkt[0] > 3 {
        return None;
    }
    let parsed = parse_stun_with_key(pkt, scope_psk, mi_key)?;
    if parsed.authenticated && parsed.msg_type == STUN_BINDING_REQUEST {
        Some(parsed.txid)
    } else {
        None
    }
}

type HmacSha1 = Hmac<Sha1>;

/// Build a compact 16-entry half-byte IEEE 802.3 CRC32 lookup table (64 B vs 16 KiB in `crc32fast`).
const fn make_crc32_nibble_lut() -> [u32; 16] {
    let mut lut = [0u32; 16];
    let mut i = 0usize;
    while i < 16 {
        let mut c = i as u32;
        let mut bit = 0;
        while bit < 4 {
            c = if (c & 1) != 0 {
                (c >> 1) ^ 0xEDB8_8320
            } else {
                c >> 1
            };
            bit += 1;
        }
        lut[i] = c;
        i += 1;
    }
    lut
}

/// Pure-Rust IEEE 802.3 CRC32 used for low-frequency 64–92 B STUN FINGERPRINT frames.
pub(super) fn stun_crc32(data: &[u8]) -> u32 {
    const LUT: [u32; 16] = make_crc32_nibble_lut();
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= b as u32;
        crc = (crc >> 4) ^ LUT[(crc & 0x0F) as usize];
        crc = (crc >> 4) ^ LUT[(crc & 0x0F) as usize];
    }
    !crc
}

/// RFC 5389 STUN Magic Cookie 固定值。
const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;
/// STUN 请求事务 ID 嵌入时间戳允许的最大时钟偏差（±10 秒），收紧在途截获重放窗口。
const STUN_MAX_SKEW_SECS: i64 = 10;
/// STUN 属性类型：`USERNAME` (0x0006)。
pub(super) const STUN_ATTR_USERNAME: u16 = 0x0006;
/// STUN 属性类型：`MESSAGE-INTEGRITY` (0x0008)。
const STUN_ATTR_MESSAGE_INTEGRITY: u16 = 0x0008;
/// STUN 属性类型：`XOR-MAPPED-ADDRESS` (0x0020)。
const STUN_ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;
/// STUN 属性类型：`PRIORITY` (0x0024)。
const STUN_ATTR_PRIORITY: u16 = 0x0024;
/// STUN 属性类型：`USE-CANDIDATE` (0x0025)。
const STUN_ATTR_USE_CANDIDATE: u16 = 0x0025;
/// STUN 属性类型：`FINGERPRINT` (0x8028)。
pub(super) const STUN_ATTR_FINGERPRINT: u16 = 0x8028;
/// STUN 属性类型：`ICE-CONTROLLING` (0x802A)。
const STUN_ATTR_ICE_CONTROLLING: u16 = 0x802A;
/// RFC 5389 `FINGERPRINT` CRC32 异或掩码（ASCII `"STUN"`）。
pub(super) const STUN_FINGERPRINT_XOR: u32 = 0x5354_554E;
/// STUN `MESSAGE-INTEGRITY` HMAC-SHA1 值长度（字节）。
const STUN_MI_ATTR_LEN: usize = 20;
/// STUN `MESSAGE-INTEGRITY` 完整 TLV 长度（4B 头 + 20B 摘要）。
const STUN_MI_TLV_LEN: usize = 24;
/// STUN `FINGERPRINT` 完整 TLV 长度（4B 头 + 4B CRC32）。
const STUN_FP_TLV_LEN: usize = 8;
/// RFC 8445 ICE host 候选地址类型优先级常量。
const ICE_HOST_TYPE_PREF: u32 = 126;
/// RFC 8445 RTP 组件（component_id=1）对应的优先级低位值（256 - 1）。
const ICE_COMPONENT_RTP_REV: u32 = 255;

/// Session-constant ICE attributes per RFC 8445 §5.1.2.1 & §5.2.
#[derive(Debug, Clone)]
pub struct SessionIceParams {
    pub ufrag_local: String,
    pub ufrag_remote: String,
    pub tie_breaker: [u8; 8],
    pub priority: u32,
}

impl SessionIceParams {
    pub fn generate() -> Self {
        let mut tie_breaker = [0u8; 8];
        fill_random(&mut tie_breaker);
        // Realistic Chromium BasicPortAllocator host candidate local_pref values
        // (avoids 100% constant 0x7effffff across all single-socket sessions).
        const HOST_LOCAL_PREFS: [u32; 5] = [0xFFFF, 0xFFFE, 0xFFFD, 0xFEFF, 0xFEFE];
        let pref_idx = (tie_breaker[0] as usize) % HOST_LOCAL_PREFS.len();
        let local_pref = HOST_LOCAL_PREFS[pref_idx];
        let priority = (ICE_HOST_TYPE_PREF << 24) | (local_pref << 8) | ICE_COMPONENT_RTP_REV;
        // Strictly match our Chrome/BoringSSL GREASE DTLS 1.3 ClientHello persona:
        // always emit exact 4-char Base64 ufrags (eliminates Firefox ufrag + Chrome GREASE chimera).
        let ufrag_local = rand_ufrag_chrome();
        let ufrag_remote = rand_ufrag_chrome();
        Self {
            ufrag_local,
            ufrag_remote,
            tie_breaker,
            priority,
        }
    }

    /// Derive a sibling ICE candidate sharing the exact same session `ufrag` and `tie_breaker`
    /// with RFC 8445 monotonically decremented host `local_pref`.
    pub fn with_candidate_index(&self, idx: u16) -> Self {
        let base_pref = (self.priority >> 8) & 0xFFFF;
        let local_pref = base_pref.saturating_sub(idx as u32);
        let priority = (ICE_HOST_TYPE_PREF << 24) | (local_pref << 8) | ICE_COMPONENT_RTP_REV;
        Self {
            ufrag_local: self.ufrag_local.clone(),
            ufrag_remote: self.ufrag_remote.clone(),
            tie_breaker: self.tie_breaker,
            priority,
        }
    }

    pub fn username(&self) -> String {
        format!("{}:{}", self.ufrag_remote, self.ufrag_local)
    }
}

fn txid_ts_mask(psk: &[u8], r8: &[u8]) -> [u8; 4] {
    let mut h = Sha256::new();
    h.update(b"webrtc-cloak:txid-ts:");
    h.update(psk);
    h.update(r8);
    let d = h.finalize();
    [d[0], d[1], d[2], d[3]]
}

pub fn make_fresh_stun_txid(psk: &[u8]) -> [u8; 12] {
    let mut txid = [0u8; 12];
    fill_random(&mut txid[..8]);
    let ts_b = unix_secs().to_be_bytes();
    let mask = txid_ts_mask(psk, &txid[..8]);
    for i in 0..4 {
        txid[8 + i] = ts_b[i] ^ mask[i];
    }
    txid
}

pub fn verify_stun_txid_fresh(psk: &[u8], txid: &[u8; 12]) -> bool {
    let mask = txid_ts_mask(psk, &txid[..8]);
    let ts_b = [
        txid[8] ^ mask[0],
        txid[9] ^ mask[1],
        txid[10] ^ mask[2],
        txid[11] ^ mask[3],
    ];
    let ts = u32::from_be_bytes(ts_b) as i64;
    let now = unix_secs() as i64;
    (now - ts).abs() <= STUN_MAX_SKEW_SECS
}

pub(super) fn push_stun_attr(buf: &mut Vec<u8>, attr_type: u16, val: &[u8]) {
    buf.extend_from_slice(&attr_type.to_be_bytes());
    buf.extend_from_slice(&(val.len() as u16).to_be_bytes());
    buf.extend_from_slice(val);
    let pad = (4 - (val.len() % 4)) % 4;
    for _ in 0..pad {
        buf.push(0);
    }
}

pub fn stun_hmac_key(psk: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"webrtc-cloak:stun-mi:");
    h.update(psk);
    h.finalize().into()
}

type HmacSha256 = Hmac<Sha256>;

/// RFC 5869 HKDF-SHA256 (Extract + single-block 32-byte Expand, pure Rust zero new deps).
pub fn hkdf_sha256_32(salt: &[u8], ikm: &[u8], info: &[u8]) -> [u8; 32] {
    let mut ext = HmacSha256::new_from_slice(salt).expect("HKDF salt");
    ext.update(ikm);
    let prk = ext.finalize().into_bytes();
    let mut exp = HmacSha256::new_from_slice(&prk).expect("HKDF prk");
    exp.update(info);
    exp.update(&[1u8]);
    exp.finalize().into_bytes().into()
}

/// V4: Derive per-session RFC 8445 `ice-pwd` STUN migration key strictly from `session_key`.
/// When DTLS Hybrid PFS is enabled (default), even a peer holding the global PSK cannot forge a
/// 1-RTT path migration for another session (with `--no-dtls-decoy`, relies on PSK + txid entropy).
pub fn derive_ice_migration_key(session_key: &[u8; 32]) -> [u8; 32] {
    hkdf_sha256_32(b"webrtc-cloak-v4-salt", session_key, b"ice-pwd-v4")
}

/// V4: Compute cryptographic handover proof binding BOTH `old_session_key` and `new_session_key`
/// so a scheduled DTLS 1.3 MBB session can atomically inherit `old_sess`'s `backend_sock` with
/// zero source-port change and zero hijack/replay surface.
pub fn compute_handover_proof(old_session_key: &[u8; 32], new_session_key: &[u8; 32]) -> [u8; 32] {
    hkdf_sha256_32(old_session_key, new_session_key, b"handover-v4")
}

fn finalize_stun_with_key(
    msg_type: u16,
    txid: &[u8; 12],
    body_in: &[u8],
    mi_key: &[u8; 32],
) -> Vec<u8> {
    let mut body = body_in.to_vec();
    let len_for_mi = (body.len() + STUN_MI_TLV_LEN) as u16;
    let mut mac = HmacSha1::new_from_slice(mi_key).expect("HMAC key");
    mac.update(&msg_type.to_be_bytes());
    mac.update(&len_for_mi.to_be_bytes());
    mac.update(&STUN_MAGIC_COOKIE.to_be_bytes());
    mac.update(txid);
    mac.update(&body);
    let digest = mac.finalize().into_bytes();
    push_stun_attr(&mut body, STUN_ATTR_MESSAGE_INTEGRITY, &digest);

    let len_final = (body.len() + STUN_FP_TLV_LEN) as u16;
    let mut out = Vec::with_capacity(STUN_HDR_LEN + body.len() + STUN_FP_TLV_LEN);
    out.extend_from_slice(&msg_type.to_be_bytes());
    out.extend_from_slice(&len_final.to_be_bytes());
    out.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    out.extend_from_slice(txid);
    out.extend_from_slice(&body);

    let crc = stun_crc32(&out) ^ STUN_FINGERPRINT_XOR;
    push_stun_attr(&mut out, STUN_ATTR_FINGERPRINT, &crc.to_be_bytes());
    out
}

#[cfg(test)]
fn finalize_stun(msg_type: u16, txid: &[u8; 12], body_in: &[u8], psk: &[u8]) -> Vec<u8> {
    let mi_key = stun_hmac_key(psk);
    finalize_stun_with_key(msg_type, txid, body_in, &mi_key)
}

/// Encode RFC 5389 §15.2 `XOR-MAPPED-ADDRESS` for both IPv4 (8B, family 0x01) and IPv6 (20B, family 0x02).
pub fn encode_xor_mapped(addr: SocketAddr, txid: &[u8; 12]) -> ([u8; 20], usize) {
    let x_port = addr.port() ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
    let mut out = [0u8; 20];
    out[0] = 0x00;
    out[2..4].copy_from_slice(&x_port.to_be_bytes());
    match addr {
        SocketAddr::V4(v4) => {
            out[1] = 0x01;
            let x_ip = u32::from(*v4.ip()) ^ STUN_MAGIC_COOKIE;
            out[4..8].copy_from_slice(&x_ip.to_be_bytes());
            (out, 8)
        }
        SocketAddr::V6(v6) => {
            out[1] = 0x02;
            let octets = v6.ip().octets();
            let cookie = STUN_MAGIC_COOKIE.to_be_bytes();
            for i in 0..4 {
                out[4 + i] = octets[i] ^ cookie[i];
            }
            for i in 0..12 {
                out[8 + i] = octets[4 + i] ^ txid[i];
            }
            (out, 20)
        }
    }
}

/// Decode RFC 5389 §15.2 `XOR-MAPPED-ADDRESS` supporting both IPv4 and IPv6.
pub fn decode_xor_mapped(val: &[u8], txid: &[u8; 12]) -> Option<SocketAddr> {
    if val.len() < 8 {
        return None;
    }
    let x_port = u16::from_be_bytes([val[2], val[3]]);
    let port = x_port ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
    match val[1] {
        0x01 => {
            let x_ip = u32::from_be_bytes([val[4], val[5], val[6], val[7]]);
            let ip = Ipv4Addr::from(x_ip ^ STUN_MAGIC_COOKIE);
            Some(SocketAddr::new(IpAddr::V4(ip), port))
        }
        0x02 if val.len() >= 20 => {
            let cookie = STUN_MAGIC_COOKIE.to_be_bytes();
            let mut octets = [0u8; 16];
            for i in 0..4 {
                octets[i] = val[4 + i] ^ cookie[i];
            }
            for i in 0..12 {
                octets[4 + i] = val[8 + i] ^ txid[i];
            }
            Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port))
        }
        _ => None,
    }
}

/// Build an RFC 8445 ICE STUN Binding Request matching libwebrtc attribute ordering:
///   USERNAME -> ICE-CONTROLLING -> [USE-CANDIDATE] -> PRIORITY -> MESSAGE-INTEGRITY -> FINGERPRINT
pub fn build_ice_stun_request(
    psk: &[u8],
    ice: &SessionIceParams,
    txid_opt: Option<[u8; 12]>,
    include_use_candidate: bool,
) -> (Vec<u8>, [u8; 12]) {
    let mi_key = stun_hmac_key(psk);
    build_ice_stun_request_with_key(psk, &mi_key, ice, txid_opt, include_use_candidate)
}

/// Build an RFC 8445 ICE STUN Binding Request signed with an explicit 32B `mi_key`
/// (e.g., V4 per-session DTLS-PFS `mi_key_mig` for 1-RTT path migration, 100% standard wire format).
pub fn build_ice_stun_request_with_key(
    psk: &[u8],
    mi_key: &[u8; 32],
    ice: &SessionIceParams,
    txid_opt: Option<[u8; 12]>,
    include_use_candidate: bool,
) -> (Vec<u8>, [u8; 12]) {
    let txid = txid_opt.unwrap_or_else(|| make_fresh_stun_txid(psk));
    let uname = ice.username();
    let mut body = Vec::with_capacity(64);
    push_stun_attr(&mut body, STUN_ATTR_USERNAME, uname.as_bytes());
    push_stun_attr(&mut body, STUN_ATTR_ICE_CONTROLLING, &ice.tie_breaker);
    if include_use_candidate {
        push_stun_attr(&mut body, STUN_ATTR_USE_CANDIDATE, &[]);
    }
    push_stun_attr(&mut body, STUN_ATTR_PRIORITY, &ice.priority.to_be_bytes());

    let pkt = finalize_stun_with_key(STUN_BINDING_REQUEST, &txid, &body, mi_key);
    (pkt, txid)
}

/// Build a minimal RFC 5389 authenticated STUN Binding Request for `bypass` ECMP lane probing:
///   USERNAME -> MESSAGE-INTEGRITY -> FINGERPRINT
/// Deliberately omits WebRTC-exclusive ICE attributes (`ICE-CONTROLLING`, `USE-CANDIDATE`, `PRIORITY`)
/// so bypass mode does not masquerade as a half-broken WebRTC session on a raw QUIC 5-tuple, while
/// staying 100% compatible with both new and `v0.6.0` `bypass --responder` instances.
pub fn build_bypass_stun_request(
    psk: &[u8],
    ice: &SessionIceParams,
    txid_opt: Option<[u8; 12]>,
) -> (Vec<u8>, [u8; 12]) {
    let mi_key = stun_hmac_key(psk);
    let txid = txid_opt.unwrap_or_else(|| make_fresh_stun_txid(psk));
    let uname = ice.username();
    let mut body = Vec::with_capacity(48);
    push_stun_attr(&mut body, STUN_ATTR_USERNAME, uname.as_bytes());
    let pkt = finalize_stun_with_key(STUN_BINDING_REQUEST, &txid, &body, &mi_key);
    (pkt, txid)
}

/// Build an authenticated RFC 8445 ICE STUN Binding Success Response (64B IPv4 / 76B IPv6).
#[cfg(test)]
pub fn build_stun_success_response(txid: &[u8; 12], peer: SocketAddr, psk: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(56);
    let (xma, xlen) = encode_xor_mapped(peer, txid);
    push_stun_attr(&mut body, STUN_ATTR_XOR_MAPPED_ADDRESS, &xma[..xlen]);
    finalize_stun(STUN_BINDING_SUCCESS, txid, &body, psk)
}

/// Build an authenticated RFC 8445 ICE STUN Binding Success Response (64B IPv4 / 76B IPv6) with explicit `mi_key`.
pub fn build_stun_success_response_with_key(
    txid: &[u8; 12],
    peer: SocketAddr,
    mi_key: &[u8; 32],
) -> Vec<u8> {
    let mut body = Vec::with_capacity(56);
    let (xma, xlen) = encode_xor_mapped(peer, txid);
    push_stun_attr(&mut body, STUN_ATTR_XOR_MAPPED_ADDRESS, &xma[..xlen]);
    finalize_stun_with_key(STUN_BINDING_SUCCESS, txid, &body, mi_key)
}

/// Rewrite `XOR-MAPPED-ADDRESS` on an outbound `STUN_BINDING_SUCCESS` (`0x0101`) transiting a
/// colored `RelayPassthrough` node so the wire reflects the client's true outer `SocketAddr`
/// (converting 64B IPv4 <-> 76B IPv6 when needed and scrubbing the relay's hidden upstream IP)
/// without exposing `link_psk` or DTLS/SRTP keys to the relay.
pub fn rewrite_stun_success_xor_mapped(
    pkt: &[u8],
    new_peer: SocketAddr,
    relay_mi_key: &[u8; 32],
) -> Option<Vec<u8>> {
    if pkt.len() < STUN_HDR_LEN + STUN_MI_TLV_LEN + STUN_FP_TLV_LEN {
        return None;
    }
    let msg_type = u16::from_be_bytes([pkt[0], pkt[1]]);
    let msg_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
    let magic = u32::from_be_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]);
    if msg_type != STUN_BINDING_SUCCESS
        || magic != STUN_MAGIC_COOKIE
        || !msg_len.is_multiple_of(4)
        || STUN_HDR_LEN + msg_len != pkt.len()
    {
        return None;
    }
    // Verify trailing RFC 5389 FINGERPRINT before rewriting
    let fp_pos = pkt.len() - STUN_FP_TLV_LEN;
    let fp_type = u16::from_be_bytes([pkt[fp_pos], pkt[fp_pos + 1]]);
    let fp_len = u16::from_be_bytes([pkt[fp_pos + 2], pkt[fp_pos + 3]]) as usize;
    if fp_type != STUN_ATTR_FINGERPRINT || fp_len != 4 {
        return None;
    }
    let expected_crc = stun_crc32(&pkt[..fp_pos]) ^ STUN_FINGERPRINT_XOR;
    let got_crc = u32::from_be_bytes([
        pkt[fp_pos + 4],
        pkt[fp_pos + 5],
        pkt[fp_pos + 6],
        pkt[fp_pos + 7],
    ]);
    if got_crc != expected_crc {
        return None;
    }
    let mut txid = [0u8; 12];
    txid.copy_from_slice(&pkt[8..STUN_HDR_LEN]);
    Some(build_stun_success_response_with_key(
        &txid,
        new_peer,
        relay_mi_key,
    ))
}

/// Verify an inbound `STUN_BINDING_SUCCESS` (`0x0101`) against either the session's ephemeral
/// DTLS-PFS `primary_mi_key` (direct exit) or `relay_mi_key` (`stun_mi_key` when a colored
/// `RelayPassthrough` node scrubbed its upstream IP from `XOR-MAPPED-ADDRESS`).
/// Server-side request verification STILL strictly requires `mi_key_mig`.
pub fn parse_stun_success_dual_key(
    data: &[u8],
    psk: &[u8],
    primary_mi_key: &[u8; 32],
    relay_mi_key: Option<&[u8; 32]>,
) -> Option<ParsedStun> {
    if let Some(p) = parse_stun_with_key(data, psk, primary_mi_key) {
        if p.authenticated && p.msg_type == STUN_BINDING_SUCCESS {
            return Some(p);
        }
    }
    if let Some(rk) = relay_mi_key {
        if !bool::from(primary_mi_key.ct_eq(rk)) {
            if let Some(p) = parse_stun_with_key(data, psk, rk) {
                if p.authenticated && p.msg_type == STUN_BINDING_SUCCESS {
                    return Some(p);
                }
            }
        }
    }
    None
}

/// Zero-allocation pre-auth peek of `USERNAME` on a framed `STUN_BINDING_REQUEST` so the server
/// can select a session's V4 per-session `mi_key_mig` before running constant-time HMAC verification.
pub fn peek_stun_request_username(data: &[u8]) -> Option<&str> {
    if data.len() < STUN_HDR_LEN {
        return None;
    }
    let msg_type = u16::from_be_bytes([data[0], data[1]]);
    let msg_len = u16::from_be_bytes([data[2], data[3]]) as usize;
    let magic = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
    if msg_type != STUN_BINDING_REQUEST
        || magic != STUN_MAGIC_COOKIE
        || !msg_len.is_multiple_of(4)
        || STUN_HDR_LEN + msg_len != data.len()
    {
        return None;
    }
    let mut pos = STUN_HDR_LEN;
    let end = STUN_HDR_LEN + msg_len;
    while pos + 4 <= end {
        let attr_type = u16::from_be_bytes([data[pos], data[pos + 1]]);
        let attr_len = u16::from_be_bytes([data[pos + 2], data[pos + 3]]) as usize;
        let val_start = pos + 4;
        let val_end = val_start + attr_len;
        if val_end > end {
            return None;
        }
        if attr_type == STUN_ATTR_USERNAME {
            if attr_len == 0 || attr_len > STUN_MAX_USERNAME_LEN {
                return None;
            }
            let s = std::str::from_utf8(&data[val_start..val_end]).ok()?;
            return if s.contains(':') { Some(s) } else { None };
        }
        if attr_type == STUN_ATTR_MESSAGE_INTEGRITY {
            return None;
        }
        let pad = (4 - (attr_len % 4)) % 4;
        pos = val_end + pad;
    }
    None
}

#[derive(Debug)]
#[allow(dead_code)]
pub struct ParsedStun {
    pub msg_type: u16,
    pub txid: [u8; 12],
    pub username: Option<String>,
    pub tie_breaker: Option<[u8; 8]>,
    pub use_candidate: bool,
    pub xor_mapped: Option<SocketAddr>,
    pub fingerprint_ok: bool,
    pub authenticated: bool,
}

/// Strict RFC 5389 §15.4 + RFC 8445 STUN parser (zero heap allocation before HMAC passes!):
///   - Rejects any attribute appearing AFTER MESSAGE-INTEGRITY except a single trailing FINGERPRINT.
///   - Mandates valid FINGERPRINT at the exact end of packet (`val_end == end`).
///   - Enforces valid `ufrag_r:ufrag_l` username format and ±30s timestamp freshness on requests.
pub fn parse_stun(data: &[u8], psk: &[u8]) -> Option<ParsedStun> {
    let mi_key = stun_hmac_key(psk);
    parse_stun_with_key(data, psk, &mi_key)
}

pub fn parse_stun_with_key(data: &[u8], psk: &[u8], mi_key: &[u8; 32]) -> Option<ParsedStun> {
    if data.len() < STUN_HDR_LEN {
        return None;
    }
    let msg_type = u16::from_be_bytes([data[0], data[1]]);
    let msg_len = u16::from_be_bytes([data[2], data[3]]) as usize;
    let magic = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
    if magic != STUN_MAGIC_COOKIE
        || !msg_len.is_multiple_of(4)
        || STUN_HDR_LEN + msg_len != data.len()
    {
        return None;
    }
    let mut txid = [0u8; 12];
    txid.copy_from_slice(&data[8..STUN_HDR_LEN]);

    let mut pos = STUN_HDR_LEN;
    let end = STUN_HDR_LEN + msg_len;
    let mut username_range: Option<(usize, usize)> = None;
    let mut tie_breaker: Option<[u8; 8]> = None;
    let mut use_candidate = false;
    let mut xor_mapped = None;
    let mut seen_mi = false;
    let mut mi_ok = false;
    let mut fp_ok = false;

    while pos + 4 <= end {
        let attr_type = u16::from_be_bytes([data[pos], data[pos + 1]]);
        let attr_len = u16::from_be_bytes([data[pos + 2], data[pos + 3]]) as usize;
        let val_start = pos + 4;
        let val_end = val_start + attr_len;
        if val_end > end {
            return None;
        }
        let val = &data[val_start..val_end];
        let pad = (4 - (attr_len % 4)) % 4;
        let next_pos = val_end + pad;

        if seen_mi {
            // RFC 5389 §15.4: ONLY a single trailing 8-byte FINGERPRINT may follow MESSAGE-INTEGRITY!
            if attr_type == STUN_ATTR_FINGERPRINT && attr_len == 4 && next_pos == end {
                let expected_crc = stun_crc32(&data[..pos]) ^ STUN_FINGERPRINT_XOR;
                let got_crc = u32::from_be_bytes([val[0], val[1], val[2], val[3]]);
                fp_ok = got_crc == expected_crc;
                pos = next_pos;
                break;
            } else {
                // Any trailing attribute injected after MESSAGE-INTEGRITY -> immediate rejection!
                return None;
            }
        }

        match attr_type {
            STUN_ATTR_USERNAME => {
                username_range = Some((val_start, val_end));
            }
            STUN_ATTR_ICE_CONTROLLING if attr_len == 8 => {
                let mut tb = [0u8; 8];
                tb.copy_from_slice(val);
                tie_breaker = Some(tb);
            }
            STUN_ATTR_XOR_MAPPED_ADDRESS => {
                xor_mapped = decode_xor_mapped(val, &txid);
            }
            STUN_ATTR_USE_CANDIDATE if attr_len == 0 => {
                use_candidate = true;
            }
            STUN_ATTR_MESSAGE_INTEGRITY if attr_len == STUN_MI_ATTR_LEN => {
                seen_mi = true;
                // Must be followed by exact 8-byte FINGERPRINT (next_pos + 8 == end)
                if next_pos + STUN_FP_TLV_LEN != end {
                    return None;
                }
                let mi_hdr_len = ((pos - STUN_HDR_LEN) + STUN_MI_TLV_LEN) as u16;
                let mut mac = HmacSha1::new_from_slice(mi_key).expect("HMAC key");
                mac.update(&msg_type.to_be_bytes());
                mac.update(&mi_hdr_len.to_be_bytes());
                mac.update(&STUN_MAGIC_COOKIE.to_be_bytes());
                mac.update(&txid);
                mac.update(&data[STUN_HDR_LEN..pos]);
                let expected = mac.finalize().into_bytes();
                mi_ok = bool::from(val.ct_eq(&expected[..]));
            }
            STUN_ATTR_FINGERPRINT => {
                // FINGERPRINT without preceding MESSAGE-INTEGRITY -> unauthenticated
                return None;
            }
            _ => {}
        }
        pos = next_pos;
    }

    let mut auth_ok = seen_mi && mi_ok && fp_ok && pos == end;
    let username = if auth_ok {
        if let Some((s, e)) = username_range {
            let raw = &data[s..e];
            if msg_type == STUN_BINDING_REQUEST {
                let valid_uname =
                    !raw.is_empty() && raw.len() <= STUN_MAX_USERNAME_LEN && raw.contains(&b':');
                if !valid_uname || !verify_stun_txid_fresh(psk, &txid) {
                    auth_ok = false;
                    None
                } else {
                    Some(String::from_utf8_lossy(raw).into_owned())
                }
            } else {
                Some(String::from_utf8_lossy(raw).into_owned())
            }
        } else {
            if msg_type == STUN_BINDING_REQUEST {
                auth_ok = false;
            }
            None
        }
    } else {
        None
    };

    Some(ParsedStun {
        msg_type,
        txid,
        username,
        tie_breaker: if auth_ok { tie_breaker } else { None },
        use_candidate,
        xor_mapped,
        fingerprint_ok: fp_ok,
        authenticated: auth_ok,
    })
}
