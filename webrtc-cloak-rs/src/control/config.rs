//! 零依赖统一节点配置解析器（`node.toml` / `node.conf`）与硬编码反 SSRF 安全护栏。
//!
//! 支持标准 `[section]`、`[peers.<id>]`、`[profiles.<id>]`、`[companions.<name>]` 分段格式
//! （兼容 TOML 风格引号、字符串数组 `["a", "b"]`、`#` 注释），零外部 `serde`/`toml` 依赖。

use crate::hot_reload::read_psk_file;
use crate::node::companion::CompanionSpec;
use crate::protocol::derive_profile_stun_verify_key;
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::path::Path;

/// 默认通道名称（未在配置或令状中显式声明 `channel/profile` 时使用，100% 兼容既有单链路配置）。
pub const DEFAULT_CHANNEL_ID: &str = "default";

/// 解析令状/指令中的 `profile_id` 规格：
/// - `"via_edge_exit_a_pass"` -> `("default", "via_edge_exit_a_pass")`
/// - `"res/via_alt_exit_b_pass"` -> `("res", "via_alt_exit_b_pass")`
/// - `"tw/off"` -> `("tw", "off")`（停用/排空该通道）
pub fn parse_channel_profile_spec(spec: &str) -> (&str, &str) {
    let trimmed = spec.trim();
    if let Some((ch, prof)) = trimmed.split_once('/') {
        let ch = ch.trim();
        let prof = prof.trim();
        let ch = if ch.is_empty() {
            DEFAULT_CHANNEL_ID
        } else {
            ch
        };
        (ch, prof)
    } else {
        (DEFAULT_CHANNEL_ID, trimmed)
    }
}

/// 判断目标 Profile 名是否为通道停用/排空指令（`off` / `park` / `none` / `-`）。
pub fn is_channel_off_profile(profile_id: &str) -> bool {
    matches!(
        profile_id.trim().to_ascii_lowercase().as_str(),
        "off" | "park" | "none" | "-"
    )
}

/// 格式化 `(channel_id, profile_id)` 为规范字符串（默认通道省略前缀以保持向后兼容）。
pub fn format_channel_profile_spec(channel_id: &str, profile_id: &str) -> String {
    if channel_id.is_empty() || channel_id == DEFAULT_CHANNEL_ID {
        profile_id.to_string()
    } else {
        format!("{}/{}", channel_id, profile_id)
    }
}

/// 节点控制面信任身份（全网精简为 3 类身份：离线 Admin + 在线 Relay 协调层 + 在线 Edge 边缘端点）。
///
/// 数据面形态（本地代理门面 `client_facade`、中继转发、本地出口落地）完全由配置与 `profiles` 自由决定；
/// 历史配置中的 `client` 自动映射至 `Relay`（可信协调层），`exit` 映射至 `Edge`（受硬编码单向栅栏约束）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NodeRole {
    /// 可信中继协调层（允许发起/级联 2PC 编排；数据面可自由跑本地门面、中继转发或本机出口）。
    Relay = 2,
    /// 最小权限边缘端点（硬编码角色单向栅栏禁止充当 2PC Coordinator，仅被动执行与回签回执）。
    Edge = 3,
}

impl NodeRole {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "relay" | "coordinator" | "client" => Ok(Self::Relay),
            "edge" | "endpoint" | "exit" => Ok(Self::Edge),
            other => Err(format!("invalid node role '{}'", other)),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Relay => "relay",
            Self::Edge => "edge",
        }
    }
}

/// 节点物理网络区域（用于硬编码禁止 `OVERSEAS -> CN` 跨墙折返环，无需手工维护路由白名单）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NodeZone {
    Cn = 1,
    Overseas = 2,
}

impl NodeZone {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "cn" | "china" | "domestic" => Ok(Self::Cn),
            "overseas" | "global" | "intl" => Ok(Self::Overseas),
            other => Err(format!("invalid node zone '{}'", other)),
        }
    }

    #[allow(dead_code)]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cn => "cn",
            Self::Overseas => "overseas",
        }
    }
}

/// 节点固有物理属性（部署时即知，替代手工 $O(N^2)$ 路由白名单）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NodePhysicalCaps {
    pub zone: NodeZone,
    /// 是否具备公网可主动拨入的监听端口（家宽主路由 `client-ingress` 与反向穿透 `exit-rev` 为 `false`）。
    pub can_accept_inbound: bool,
    /// 是否允许作为公网直连出口落地（OS 防火墙禁出公网的纯入口中继 `relay-ingress-only` 为 `false`）。
    pub can_direct_exit: bool,
    /// 部署期静态标称带宽（Mbps，`0` 表示未标定/默认不限制）。
    pub static_bw_mbps: u32,
}

impl NodePhysicalCaps {
    pub fn default_for_role(role: NodeRole) -> Self {
        match role {
            NodeRole::Relay | NodeRole::Edge => Self {
                zone: NodeZone::Overseas,
                can_accept_inbound: true,
                can_direct_exit: true,
                static_bw_mbps: 0,
            },
        }
    }

    /// 校验 `(from -> to)` 是否为合法的算路有向边（硬规则）：
    /// 1. 端点（`Edge`）永不充当中继转发节点（`is_transit_hop` 为 `true` 时源必须是 `Relay`）；
    /// 2. 严禁 `OVERSEAS -> CN` 跨墙折返边；
    /// 3. 正向主动建链边要求目标 `to.can_accept_inbound == true`（反向挂载边除外）。
    #[allow(dead_code)]
    pub fn is_valid_directed_edge(
        from_role: NodeRole,
        from_caps: &Self,
        to_caps: &Self,
        is_transit_hop: bool,
        is_reverse_attached: bool,
    ) -> bool {
        if is_transit_hop && from_role != NodeRole::Relay {
            return false;
        }
        if from_caps.zone == NodeZone::Overseas && to_caps.zone == NodeZone::Cn {
            return false;
        }
        if !is_reverse_attached && !to_caps.can_accept_inbound {
            return false;
        }
        true
    }
}

/// 节点可热插拔的数据面流水线形态（涵盖全部 15 项自动化切换场景）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProfileMode {
    ProxyClient,
    ProxyClientReverse,
    CloakClientRaw,
    BypassClient,
    RelayPassthrough,
    RelayCloak,
    RelayBypass,
    RelayReverse,
    ProxyServer,
    ProxyServerReverse,
    CloakServer,
    BypassResponder,
    ReverseAgent,
    TrunkIngress,
    TrunkRelay,
    TrunkExitForward,
    TrunkExitReverse,
}

impl ProfileMode {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().replace('-', "_").as_str() {
            "proxy_client" => Ok(Self::ProxyClient),
            "proxy_client_reverse" => Ok(Self::ProxyClientReverse),
            "cloak_client_raw" | "client" => Ok(Self::CloakClientRaw),
            "bypass_client" | "bypass" => Ok(Self::BypassClient),
            "relay_passthrough" | "passthrough" => Ok(Self::RelayPassthrough),
            "relay_cloak" | "cloak" => Ok(Self::RelayCloak),
            "relay_bypass" => Ok(Self::RelayBypass),
            "relay_reverse" | "reverse" => Ok(Self::RelayReverse),
            "proxy_server" => Ok(Self::ProxyServer),
            "proxy_server_reverse" => Ok(Self::ProxyServerReverse),
            "cloak_server" | "server" => Ok(Self::CloakServer),
            "bypass_responder" => Ok(Self::BypassResponder),
            "reverse_agent" => Ok(Self::ReverseAgent),
            "trunk_ingress" => Ok(Self::TrunkIngress),
            "trunk_relay" => Ok(Self::TrunkRelay),
            "trunk_exit_forward" | "trunk_exit" => Ok(Self::TrunkExitForward),
            "trunk_exit_reverse" => Ok(Self::TrunkExitReverse),
            other => Err(format!("unsupported profile mode '{}'", other)),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::ProxyClient => "proxy_client",
            Self::ProxyClientReverse => "proxy_client_reverse",
            Self::CloakClientRaw => "cloak_client_raw",
            Self::BypassClient => "bypass_client",
            Self::RelayPassthrough => "relay_passthrough",
            Self::RelayCloak => "relay_cloak",
            Self::RelayBypass => "relay_bypass",
            Self::RelayReverse => "relay_reverse",
            Self::ProxyServer => "proxy_server",
            Self::ProxyServerReverse => "proxy_server_reverse",
            Self::CloakServer => "cloak_server",
            Self::BypassResponder => "bypass_responder",
            Self::ReverseAgent => "reverse_agent",
            Self::TrunkIngress => "trunk_ingress",
            Self::TrunkRelay => "trunk_relay",
            Self::TrunkExitForward => "trunk_exit_forward",
            Self::TrunkExitReverse => "trunk_exit_reverse",
        }
    }
}

/// 轻量 CIDR 规则（用于只读白名单 `allow_private_cidrs`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpCidr {
    pub net: IpAddr,
    pub prefix: u8,
}

impl IpCidr {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let s = raw.trim();
        let (ip_s, pfx_s) = s
            .split_once('/')
            .ok_or_else(|| format!("invalid CIDR '{}' (missing '/')", s))?;
        let ip: IpAddr = ip_s
            .trim()
            .parse()
            .map_err(|_| format!("invalid IP in CIDR '{}'", s))?;
        let prefix: u8 = pfx_s
            .trim()
            .parse()
            .map_err(|_| format!("invalid prefix in CIDR '{}'", s))?;
        let max_p = match ip {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if prefix > max_p {
            return Err(format!("CIDR prefix {} exceeds max {}", prefix, max_p));
        }
        Ok(Self { net: ip, prefix })
    }

    #[allow(dead_code)]
    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = match ip {
            IpAddr::V6(v6) => v6
                .to_ipv4_mapped()
                .map(IpAddr::V4)
                .unwrap_or(IpAddr::V6(v6)),
            other => other,
        };
        let net = match self.net {
            IpAddr::V6(v6) if self.prefix >= 96 => v6
                .to_ipv4_mapped()
                .map(|v4| (IpAddr::V4(v4), self.prefix - 96))
                .unwrap_or((IpAddr::V6(v6), self.prefix)),
            other => (other, self.prefix),
        };
        match (net, ip) {
            ((IpAddr::V4(n), pfx), IpAddr::V4(t)) => {
                if pfx == 0 {
                    return true;
                }
                let mask = u32::MAX.checked_shl(32 - pfx as u32).unwrap_or(0);
                (u32::from(n) & mask) == (u32::from(t) & mask)
            }
            ((IpAddr::V6(n), pfx), IpAddr::V6(t)) => {
                if pfx == 0 {
                    return true;
                }
                let mask = u128::MAX.checked_shl(128 - pfx as u32).unwrap_or(0);
                (u128::from(n) & mask) == (u128::from(t) & mask)
            }
            _ => false,
        }
    }
}

/// 判断 IP 是否属于私网 / 回环 / 链路本地 / 云 Metadata / 多播等 SSRF 高危地址段。
#[allow(dead_code)]
pub fn is_restricted_ssrf_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_restricted_ssrf_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_restricted_ssrf_v4(mapped);
            }
            let seg0 = v6.segments()[0];
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (seg0 & 0xfe00) == 0xfc00 // fc00::/7 ULA
                || (seg0 & 0xffc0) == 0xfe80 // fe80::/10 Link-Local
                || (seg0 & 0xffc0) == 0xfec0 // fec0::/10 deprecated site-local
        }
    }
}

#[allow(dead_code)]
fn is_restricted_ssrf_v4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local() // includes 169.254.169.254 cloud metadata!
        || v4.is_multicast()
        || v4.is_broadcast()
        || v4.is_unspecified()
        || o[0] == 0 // 0.0.0.0/8
        || (o[0] == 100 && (o[1] & 0xC0) == 64) // 100.64.0.0/10 CGNAT
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24 IETF protocol
        || (o[0] >= 240) // 240.0.0.0/4 reserved
}

/// 硬编码反 SSRF 护栏：即便是持有 `admin_sk` 签发的 `L2 SignedCatalogPatch`，
/// 也严禁注入私网、回环、云 Metadata（`169.254.169.254`）等地址（除非命中本地只读白名单）。
#[allow(dead_code)]
pub fn validate_endpoint_anti_ssrf(
    addr: SocketAddr,
    allow_private_cidrs: &[IpCidr],
) -> Result<(), String> {
    if addr.port() == 0 {
        return Err("SSRF guard: endpoint port 0 rejected".to_string());
    }
    let ip = addr.ip();
    if is_restricted_ssrf_ip(ip) && !allow_private_cidrs.iter().any(|c| c.contains(ip)) {
        return Err(format!(
            "SSRF guard: restricted/private endpoint {} rejected (not in static allow_private_cidrs)",
            addr
        ));
    }
    Ok(())
}

/// L1.5 有界隧道运行能力动态覆写（由管理员令状携带，并受节点本地上限硬钳制）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RuntimeOverrides {
    pub high_bdp: Option<bool>,
    pub up_bps: Option<u64>,
    pub down_bps: Option<u64>,
    pub lane_hunt: Option<bool>,
    pub lane_probes: Option<u8>,
    pub lane_rounds: Option<u8>,
    pub rotate_interval_secs: Option<u64>,
    pub force_rotate: bool,
}

impl RuntimeOverrides {
    #[allow(dead_code)]
    pub fn is_empty(&self) -> bool {
        self.high_bdp.is_none()
            && self.up_bps.is_none()
            && self.down_bps.is_none()
            && self.lane_hunt.is_none()
            && self.lane_probes.is_none()
            && self.lane_rounds.is_none()
            && self.rotate_interval_secs.is_none()
            && !self.force_rotate
    }
}

#[derive(Debug, Clone, Default)]
pub struct SecurityConfig {
    /// 本节点 P-256 身份私钥文件路径（32B hex/raw）或内联 32B 私钥（供 A2-Lite PFS 双向身份绑定）。
    pub node_privkey_file: Option<String>,
    pub node_privkey_inline: Option<[u8; 32]>,
    /// 允许监听的本地/公网端口白名单（为空则不额外限制，非空时硬拦截越权监听）。
    pub allowed_listen_ports: Vec<u16>,
    /// 默认空（全禁私网/回环/云 Metadata）；仅测试或私有内网场景显式放行指定 CIDR。
    pub allow_private_cidrs: Vec<IpCidr>,
}

#[derive(Debug, Clone)]
pub struct ClientFacadeConfig {
    pub listen_mixed: Option<SocketAddr>,
    pub drain_timeout_secs: u64,
}

impl Default for ClientFacadeConfig {
    fn default() -> Self {
        Self {
            listen_mixed: None,
            drain_timeout_secs: 60,
        }
    }
}

/// 单个独立命名代理链路通道配置（`[channels.<id>]`）。
///
/// - 在路由器端：每个通道可绑定各自独立的永久本地门面端口（如 `127.0.0.1:19548`、`127.0.0.1:19549`、
///   `127.0.0.1:19550`），或留空以直绑原始 UDP / 伴生 `hy2` 端口，实现同进程并行多条独立代理链路；
/// - 在中继端：所有通道自动共享同一 `:19643/udp` 端口并通过首包 STUN 着色零冲突复用；
/// - 省略 `[channels.*]` 时，自动退化为单一 `"default"` 通道（100% 兼容既有单链路配置）。
#[derive(Debug, Clone)]
pub struct ChannelConfig {
    #[allow(dead_code)]
    pub channel_id: String,
    pub listen_mixed: Option<SocketAddr>,
    pub initial_profile: Option<String>,
    pub drain_timeout_secs: u64,
}

#[derive(Debug, Clone)]
pub struct PeerConfig {
    #[allow(dead_code)]
    pub node_id: String,
    pub role: NodeRole,
    pub caps: NodePhysicalCaps,
    #[allow(dead_code)]
    pub pubkey: Option<[u8; 65]>,
    pub endpoint: Option<SocketAddr>,
    /// 可选用于 `TrunkRelay` / `TrunkExitReverse` 指向该对端的外层干线密钥（为空时回落至 Profile 密钥）。
    pub trunk_psk: Vec<u8>,
    /// 为 `true` 时，对端拨号使用海外纯 MPLS 轻量化干线（零外层加解密；严格限于 `OVERSEAS ↔ OVERSEAS`）。
    pub plain_mpls: bool,
}

#[derive(Debug, Clone)]
pub struct ProfileConfig {
    pub profile_id: String,
    pub mode: ProfileMode,
    pub listen_addr: Option<SocketAddr>,
    pub remote_peer: Option<String>,
    pub target_addr: Option<SocketAddr>,
    pub backend_addr: Option<SocketAddr>,
    pub psk: Vec<u8>,
    pub upstream_psk: Vec<u8>,
    /// 可选仅首包路由校验子键（用于零解密 `passthrough` 中继：只持有 `HKDF(link_psk, profile_id)`）。
    pub stun_verify_key: Option<[u8; 32]>,
    pub stun_scope: Option<String>,
    pub companion: Option<String>,
    pub up_bps: u64,
    pub down_bps: u64,
    pub max_up_bps: u64,
    pub max_down_bps: u64,
    pub has_explicit_max_up_bps: bool,
    pub has_explicit_max_down_bps: bool,
    pub high_bdp: bool,
    pub lane_hunt: bool,
    pub lane_probes: usize,
    pub lane_rounds: usize,
    pub rotate_interval_secs: u64,
    pub rotate_max_bytes: u64,
    pub workers: usize,
    pub wan_mtu: usize,
    pub udp_batch: usize,
    pub cipher: crate::protocol::CipherPref,
    pub dtls_min_version: crate::protocol::DtlsMinVersion,
    pub proxy_mtu: Option<u16>,
    pub acl_allow: Vec<String>,
    pub acl_deny: Vec<String>,
    pub allow_private: bool,
    pub outbound_ipv4_only: bool,
    pub uncolored_passthrough: bool,
    /// Phase 1/4 共享干线扩展参数（零破坏默认关闭）。
    #[cfg_attr(not(feature = "embedded-proxy"), allow(dead_code))]
    pub a2lite: bool,
    #[cfg_attr(not(feature = "embedded-proxy"), allow(dead_code))]
    pub a2lite_psk: Vec<u8>,
    #[cfg_attr(not(feature = "embedded-proxy"), allow(dead_code))]
    pub a2lite_chacha: bool,
    #[cfg_attr(not(feature = "embedded-proxy"), allow(dead_code))]
    pub circuit_label: u32,
    #[cfg_attr(not(feature = "embedded-proxy"), allow(dead_code))]
    pub intent_id: Option<String>,
    #[cfg_attr(not(feature = "embedded-proxy"), allow(dead_code))]
    pub exit_peer: Option<String>,
    #[cfg_attr(not(feature = "embedded-proxy"), allow(dead_code))]
    pub ingress_peer: Option<String>,
    #[cfg_attr(not(feature = "embedded-proxy"), allow(dead_code))]
    pub intent_weight: u16,
    #[cfg_attr(not(feature = "embedded-proxy"), allow(dead_code))]
    pub reverse_anchors: Vec<String>,
    pub trunk_forward_peers: Vec<String>,
    pub trunk_routes: Vec<String>,
    #[cfg_attr(not(feature = "embedded-proxy"), allow(dead_code))]
    pub trunk_circuits: Vec<String>,
    #[cfg_attr(not(feature = "embedded-proxy"), allow(dead_code))]
    pub anchor_loss_ms: u64,
    #[cfg_attr(not(feature = "embedded-proxy"), allow(dead_code))]
    pub mesh_detach_ms: u64,
    /// 可选本地 TCP 端口转发规则列表（格式 `listen_ip:port=target_host:port`，供 `proxy_client` / `trunk_ingress` 静态转发）。
    #[cfg_attr(not(feature = "embedded-proxy"), allow(dead_code))]
    pub tcp_forwards: Vec<String>,
    /// 为 `true` 时，`TrunkRelay` / `TrunkExitForward` 同端口同时接受海外 Plain MPLS 入站干线（仅限海外节点）。
    pub plain_mpls: bool,
}

impl ProfileConfig {
    /// 获取供 `passthrough` 中继首包着色使用的 `stun_verify_key`（若未显式提供且本地持有 `psk` 则自动派生）。
    pub fn effective_stun_verify_key(&self) -> Option<[u8; 32]> {
        if self.uncolored_passthrough {
            return None;
        }
        if let Some(k) = self.stun_verify_key {
            return Some(k);
        }
        if !self.psk.is_empty() {
            let scope = self.stun_scope.as_deref().unwrap_or(&self.profile_id);
            return Some(derive_profile_stun_verify_key(&self.psk, scope));
        }
        None
    }
}

/// 统一节点守护进程只读配置（`webrtc-cloak node -c node.conf`）。
#[derive(Debug, Clone)]
pub struct NodeConfig {
    pub node_id: String,
    pub role: NodeRole,
    #[allow(dead_code)]
    pub caps: NodePhysicalCaps,
    pub ctl_sock: Option<String>,
    pub initial_profile: Option<String>,
    pub security: SecurityConfig,
    pub client_facade: ClientFacadeConfig,
    /// 可选多通道独立链路表（`[channels.<id>]`）；为空时自动使用 `"default"` 单通道模式。
    pub channels: BTreeMap<String, ChannelConfig>,
    pub companions: HashMap<String, CompanionSpec>,
    pub peers: HashMap<String, PeerConfig>,
    pub profiles: HashMap<String, ProfileConfig>,
    pub quiet: bool,
}

impl NodeConfig {
    pub fn from_file(path: &Path) -> Result<Self, String> {
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("read node config '{}': {}", path.display(), e))?;
        Self::parse(&raw)
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        let mut root: HashMap<String, String> = HashMap::new();
        let mut security_map: HashMap<String, String> = HashMap::new();
        let mut facade_map: HashMap<String, String> = HashMap::new();
        let mut chan_maps: BTreeMap<String, HashMap<String, String>> = BTreeMap::new();
        let mut comp_maps: HashMap<String, HashMap<String, String>> = HashMap::new();
        let mut peer_maps: HashMap<String, HashMap<String, String>> = HashMap::new();
        let mut prof_maps: HashMap<String, HashMap<String, String>> = HashMap::new();

        enum Sec {
            Root,
            Security,
            Facade,
            Channel(String),
            Companion(String),
            Peer(String),
            Profile(String),
        }
        let mut cur = Sec::Root;

        for (line_no, raw_line) in raw.lines().enumerate() {
            let line = strip_inline_comment(raw_line).trim();
            if line.is_empty() {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                let header = line[1..line.len() - 1].trim();
                cur = if header.eq_ignore_ascii_case("security") {
                    Sec::Security
                } else if header.eq_ignore_ascii_case("client_facade") {
                    Sec::Facade
                } else if let Some(name) = header.strip_prefix("channels.") {
                    let cid = unquote(name.trim());
                    if cid.is_empty() || cid.contains('/') {
                        return Err(format!(
                            "line {}: invalid channel id '{}'",
                            line_no + 1,
                            cid
                        ));
                    }
                    chan_maps.entry(cid.clone()).or_default();
                    Sec::Channel(cid)
                } else if let Some(name) = header.strip_prefix("companions.") {
                    Sec::Companion(unquote(name.trim()))
                } else if let Some(name) = header.strip_prefix("peers.") {
                    Sec::Peer(unquote(name.trim()))
                } else if let Some(name) = header.strip_prefix("profiles.") {
                    Sec::Profile(unquote(name.trim()))
                } else {
                    return Err(format!(
                        "line {}: unknown section [{}]",
                        line_no + 1,
                        header
                    ));
                };
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                return Err(format!("line {}: expected key = value", line_no + 1));
            };
            let key = k.trim().to_ascii_lowercase().replace('-', "_");
            let val = v.trim().to_string();
            match &cur {
                Sec::Root => {
                    root.insert(key, val);
                }
                Sec::Security => {
                    security_map.insert(key, val);
                }
                Sec::Facade => {
                    facade_map.insert(key, val);
                }
                Sec::Channel(n) => {
                    chan_maps.entry(n.clone()).or_default().insert(key, val);
                }
                Sec::Companion(n) => {
                    comp_maps.entry(n.clone()).or_default().insert(key, val);
                }
                Sec::Peer(n) => {
                    peer_maps.entry(n.clone()).or_default().insert(key, val);
                }
                Sec::Profile(n) => {
                    prof_maps.entry(n.clone()).or_default().insert(key, val);
                }
            }
        }

        let node_id = root
            .get("node_id")
            .map(|s| unquote(s))
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "missing required 'node_id'".to_string())?;
        let role = NodeRole::parse(
            &root
                .get("role")
                .map(|s| unquote(s))
                .ok_or_else(|| "missing required 'role'".to_string())?,
        )?;
        let caps = parse_node_caps(&root, role)?;
        let ctl_sock = root.get("ctl_sock").map(|s| unquote(s));
        let initial_profile = root.get("initial_profile").map(|s| unquote(s));
        let quiet = root
            .get("quiet")
            .map(|s| parse_bool_val(s))
            .transpose()?
            .unwrap_or(false);

        let mut security = SecurityConfig::default();
        if let Some(f) = security_map.get("node_privkey_file") {
            security.node_privkey_file = Some(unquote(f));
        }
        if let Some(h) = security_map.get("node_privkey_hex") {
            security.node_privkey_inline = Some(decode_hex_32(&unquote(h))?);
        }
        if let Some(arr) = security_map.get("allowed_listen_ports") {
            for item in parse_str_array(arr)? {
                security.allowed_listen_ports.push(
                    item.parse::<u16>()
                        .map_err(|_| format!("invalid allowed_listen_port '{}'", item))?,
                );
            }
        }
        if let Some(arr) = security_map.get("allow_private_cidrs") {
            for item in parse_str_array(arr)? {
                security.allow_private_cidrs.push(IpCidr::parse(&item)?);
            }
        }

        let mut client_facade = ClientFacadeConfig::default();
        if let Some(s) = facade_map.get("listen_mixed") {
            client_facade.listen_mixed = Some(parse_sock_addr(&unquote(s))?);
        }
        if let Some(s) = facade_map
            .get("drain_timeout_sec")
            .or_else(|| facade_map.get("drain_timeout_secs"))
        {
            client_facade.drain_timeout_secs = unquote(s)
                .parse::<u64>()
                .map_err(|_| format!("invalid drain_timeout_sec '{}'", s))?;
        }

        let mut companions = HashMap::new();
        for (name, m) in comp_maps {
            let bin = m
                .get("bin")
                .map(|s| unquote(s))
                .ok_or_else(|| format!("companion '{}' missing 'bin'", name))?;
            let args = match m.get("args") {
                Some(a) => parse_str_array(a)?,
                None => Vec::new(),
            };
            let probe_addr = m
                .get("local_socks5_probe")
                .or_else(|| m.get("probe_addr"))
                .map(|s| parse_sock_addr(&unquote(s)))
                .transpose()?;
            let probe_socks5 = m.contains_key("local_socks5_probe")
                || m.get("probe_socks5")
                    .map(|s| parse_bool_val(s))
                    .transpose()?
                    .unwrap_or(false);
            let startup_timeout_ms = m
                .get("startup_timeout_ms")
                .map(|s| unquote(s).parse::<u64>())
                .transpose()
                .map_err(|_| format!("companion '{}' invalid startup_timeout_ms", name))?
                .unwrap_or(5_000);
            let grace_secs = m
                .get("grace_secs")
                .map(|s| unquote(s).parse::<u64>())
                .transpose()
                .map_err(|_| format!("companion '{}' invalid grace_secs", name))?
                .unwrap_or(60);
            companions.insert(
                name.clone(),
                CompanionSpec {
                    name,
                    bin,
                    args,
                    probe_addr,
                    probe_socks5,
                    startup_timeout_ms,
                    grace_secs,
                },
            );
        }

        let mut peers = HashMap::new();
        for (pid, m) in peer_maps {
            let p_role = NodeRole::parse(
                &m.get("role")
                    .map(|s| unquote(s))
                    .ok_or_else(|| format!("peer '{}' missing 'role'", pid))?,
            )?;
            let p_caps = parse_node_caps(&m, p_role)?;
            let pubkey = m
                .get("pubkey")
                .map(|s| decode_hex_65(&unquote(s)))
                .transpose()?;
            let endpoint = m
                .get("endpoint")
                .map(|s| parse_sock_addr(&unquote(s)))
                .transpose()?;
            let trunk_psk = if let Some(f) = m.get("trunk_psk_file") {
                read_psk_file(&unquote(f))?
            } else if let Some(s) = m.get("trunk_psk") {
                unquote(s).into_bytes()
            } else {
                Vec::new()
            };
            let plain_mpls = m
                .get("plain_mpls")
                .map(|s| parse_bool_val(s))
                .transpose()?
                .unwrap_or(false);
            if plain_mpls && (caps.zone == NodeZone::Cn || p_caps.zone == NodeZone::Cn) {
                return Err(format!(
                    "peer '{}' cannot enable plain_mpls across CN zone (cross-border legs require full WebRTC DTLS+SRTP)",
                    pid
                ));
            }
            peers.insert(
                pid.clone(),
                PeerConfig {
                    node_id: pid,
                    role: p_role,
                    caps: p_caps,
                    pubkey,
                    endpoint,
                    trunk_psk,
                    plain_mpls,
                },
            );
        }

        let mut profiles = HashMap::new();
        for (prof_id, m) in prof_maps {
            let mode = ProfileMode::parse(
                &m.get("mode")
                    .map(|s| unquote(s))
                    .ok_or_else(|| format!("profile '{}' missing 'mode'", prof_id))?,
            )?;
            let listen_addr = m
                .get("listen_addr")
                .map(|s| parse_sock_addr(&unquote(s)))
                .transpose()?;
            let remote_peer = m.get("remote_peer").map(|s| unquote(s));
            let target_addr = m
                .get("target_addr")
                .map(|s| parse_sock_addr(&unquote(s)))
                .transpose()?;
            let backend_addr = m
                .get("backend_addr")
                .map(|s| parse_sock_addr(&unquote(s)))
                .transpose()?;
            let psk = if let Some(f) = m.get("psk_file") {
                read_psk_file(&unquote(f))?
            } else if let Some(s) = m.get("psk") {
                unquote(s).into_bytes()
            } else {
                Vec::new()
            };
            let upstream_psk = if let Some(f) = m.get("upstream_psk_file") {
                read_psk_file(&unquote(f))?
            } else if let Some(s) = m.get("upstream_psk") {
                unquote(s).into_bytes()
            } else {
                psk.clone()
            };
            let stun_verify_key = m
                .get("stun_verify_key_hex")
                .map(|s| decode_hex_32(&unquote(s)))
                .transpose()?;
            let stun_scope = m.get("stun_scope").map(|s| unquote(s));
            let companion = m
                .get("companion")
                .map(|s| unquote(s))
                .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("none"));
            let up_bps = if let Some(s) = m.get("up_bps") {
                unquote(s)
                    .parse::<u64>()
                    .map_err(|_| format!("profile '{}' invalid up_bps", prof_id))?
            } else if let Some(s) = m.get("up_mbps") {
                unquote(s)
                    .parse::<u64>()
                    .map_err(|_| format!("profile '{}' invalid up_mbps", prof_id))?
                    .saturating_mul(1_000_000)
            } else {
                100_000_000
            };
            let down_bps = if let Some(s) = m.get("down_bps") {
                unquote(s)
                    .parse::<u64>()
                    .map_err(|_| format!("profile '{}' invalid down_bps", prof_id))?
            } else if let Some(s) = m.get("down_mbps") {
                unquote(s)
                    .parse::<u64>()
                    .map_err(|_| format!("profile '{}' invalid down_mbps", prof_id))?
                    .saturating_mul(1_000_000)
            } else {
                300_000_000
            };
            let (max_up_bps, has_explicit_max_up_bps) = if let Some(s) = m.get("max_up_bps") {
                (
                    unquote(s)
                        .parse::<u64>()
                        .map_err(|_| format!("profile '{}' invalid max_up_bps", prof_id))?,
                    true,
                )
            } else if let Some(s) = m.get("max_up_mbps") {
                (
                    unquote(s)
                        .parse::<u64>()
                        .map_err(|_| format!("profile '{}' invalid max_up_mbps", prof_id))?
                        .saturating_mul(1_000_000),
                    true,
                )
            } else {
                (500_000_000, false)
            };
            let (max_down_bps, has_explicit_max_down_bps) = if let Some(s) = m.get("max_down_bps") {
                (
                    unquote(s)
                        .parse::<u64>()
                        .map_err(|_| format!("profile '{}' invalid max_down_bps", prof_id))?,
                    true,
                )
            } else if let Some(s) = m.get("max_down_mbps") {
                (
                    unquote(s)
                        .parse::<u64>()
                        .map_err(|_| format!("profile '{}' invalid max_down_mbps", prof_id))?
                        .saturating_mul(1_000_000),
                    true,
                )
            } else {
                (500_000_000, false)
            };
            let high_bdp = m
                .get("high_bdp")
                .map(|s| parse_bool_val(s))
                .transpose()?
                .unwrap_or(false);
            let lane_hunt = m
                .get("lane_hunt")
                .map(|s| parse_bool_val(s))
                .transpose()?
                .unwrap_or(false);
            let lane_probes = m
                .get("lane_probes")
                .map(|s| unquote(s).parse::<usize>())
                .transpose()
                .map_err(|_| format!("profile '{}' invalid lane_probes", prof_id))?
                .unwrap_or(3);
            let lane_rounds = m
                .get("lane_rounds")
                .map(|s| unquote(s).parse::<usize>())
                .transpose()
                .map_err(|_| format!("profile '{}' invalid lane_rounds", prof_id))?
                .unwrap_or(2);
            let rotate_interval_secs = m
                .get("rotate_interval_secs")
                .map(|s| unquote(s).parse::<u64>())
                .transpose()
                .map_err(|_| format!("profile '{}' invalid rotate_interval_secs", prof_id))?
                .unwrap_or(0);
            let rotate_max_bytes = if let Some(s) = m.get("rotate_max_bytes") {
                unquote(s)
                    .parse::<u64>()
                    .map_err(|_| format!("profile '{}' invalid rotate_max_bytes", prof_id))?
            } else if let Some(s) = m.get("rotate_bytes_mib") {
                unquote(s)
                    .parse::<u64>()
                    .map_err(|_| format!("profile '{}' invalid rotate_bytes_mib", prof_id))?
                    .saturating_mul(1024 * 1024)
            } else {
                0
            };
            let workers = m
                .get("workers")
                .map(|s| unquote(s).parse::<usize>())
                .transpose()
                .map_err(|_| format!("profile '{}' invalid workers", prof_id))?
                .unwrap_or(1)
                .max(1);
            let wan_mtu = m
                .get("wan_mtu")
                .map(|s| unquote(s).parse::<usize>())
                .transpose()
                .map_err(|_| format!("profile '{}' invalid wan_mtu", prof_id))?
                .unwrap_or(crate::constants::DEFAULT_WAN_MTU);
            let udp_batch = crate::constants::normalize_udp_batch(
                m.get("udp_batch")
                    .map(|s| unquote(s).parse::<usize>())
                    .transpose()
                    .map_err(|_| format!("profile '{}' invalid udp_batch", prof_id))?
                    .unwrap_or(0),
            );
            let cipher = match m
                .get("cipher")
                .map(|s| unquote(s).to_ascii_lowercase())
                .as_deref()
            {
                None | Some("") | Some("auto") => crate::protocol::CipherPref::Auto,
                Some("aes-gcm") | Some("aes128-gcm") | Some("aes-128-gcm") | Some("gcm") => {
                    crate::protocol::CipherPref::Fixed(crate::protocol::CipherSuite::Aes128Gcm)
                }
                Some("chacha20") | Some("chacha20-poly1305") | Some("chacha") => {
                    crate::protocol::CipherPref::Fixed(
                        crate::protocol::CipherSuite::ChaCha20Poly1305,
                    )
                }
                Some("blake2b") => {
                    crate::protocol::CipherPref::Fixed(crate::protocol::CipherSuite::Blake2b)
                }
                Some(other) => {
                    return Err(format!("profile '{}' invalid cipher '{}'", prof_id, other));
                }
            };
            let dtls_min_version = match m
                .get("dtls_min_version")
                .map(|s| unquote(s).to_ascii_lowercase())
                .as_deref()
            {
                None | Some("") | Some("1.3") | Some("v13") | Some("1.3-only") => {
                    crate::protocol::DtlsMinVersion::V13Only
                }
                Some("auto") | Some("1.2") | Some("v12") => crate::protocol::DtlsMinVersion::Auto,
                Some(other) => {
                    return Err(format!(
                        "profile '{}' invalid dtls_min_version '{}'",
                        prof_id, other
                    ));
                }
            };
            let proxy_mtu = m
                .get("proxy_mtu")
                .map(|s| unquote(s).parse::<u16>())
                .transpose()
                .map_err(|_| format!("profile '{}' invalid proxy_mtu", prof_id))?
                .filter(|&v| v > 0);
            let acl_allow = match m.get("acl_allow") {
                Some(a) => parse_str_array(a)?,
                None => Vec::new(),
            };
            let acl_deny = match m.get("acl_deny") {
                Some(a) => parse_str_array(a)?,
                None => Vec::new(),
            };
            let allow_private = m
                .get("allow_private")
                .map(|s| parse_bool_val(s))
                .transpose()?
                .unwrap_or(false);
            let outbound_ipv4_only = m
                .get("outbound_ipv4_only")
                .map(|s| parse_bool_val(s))
                .transpose()?
                .unwrap_or(false);
            let uncolored_passthrough = m
                .get("uncolored_passthrough")
                .map(|s| parse_bool_val(s))
                .transpose()?
                .unwrap_or(false);
            let a2lite = m
                .get("a2lite")
                .map(|s| parse_bool_val(s))
                .transpose()?
                .unwrap_or(false);
            let a2lite_psk = if let Some(f) = m.get("a2lite_psk_file") {
                read_psk_file(&unquote(f))?
            } else if let Some(s) = m.get("a2lite_psk") {
                unquote(s).into_bytes()
            } else {
                Vec::new()
            };
            let a2lite_chacha = match m
                .get("a2lite_cipher")
                .map(|s| unquote(s).to_ascii_lowercase())
                .as_deref()
            {
                Some("chacha20") | Some("chacha20-poly1305") | Some("chacha") => true,
                Some("aes-gcm") | Some("aes128-gcm") | Some("gcm") | None => false,
                Some(other) => {
                    return Err(format!(
                        "profile '{}' invalid a2lite_cipher '{}'",
                        prof_id, other
                    ));
                }
            };
            let circuit_label = m
                .get("circuit_label")
                .map(|s| unquote(s).parse::<u32>())
                .transpose()
                .map_err(|_| format!("profile '{}' invalid circuit_label", prof_id))?
                .unwrap_or(0);
            let intent_id = m
                .get("intent_id")
                .map(|s| unquote(s))
                .filter(|s| !s.is_empty());
            let exit_peer = m
                .get("exit_peer")
                .map(|s| unquote(s))
                .filter(|s| !s.is_empty());
            let ingress_peer = m
                .get("ingress_peer")
                .map(|s| unquote(s))
                .filter(|s| !s.is_empty());
            let intent_weight = m
                .get("intent_weight")
                .or_else(|| m.get("weight"))
                .map(|s| unquote(s).parse::<u16>())
                .transpose()
                .map_err(|_| format!("profile '{}' invalid intent_weight", prof_id))?
                .unwrap_or(1)
                .max(1);
            let reverse_anchors = match m.get("reverse_anchors") {
                Some(a) => parse_str_array(a)?,
                None => Vec::new(),
            };
            let trunk_forward_peers = match m.get("trunk_forward_peers") {
                Some(a) => parse_str_array(a)?,
                None => Vec::new(),
            };
            let trunk_routes = match m.get("trunk_routes") {
                Some(a) => parse_str_array(a)?,
                None => Vec::new(),
            };
            let trunk_circuits = match m.get("trunk_circuits") {
                Some(a) => parse_str_array(a)?,
                None => Vec::new(),
            };
            let anchor_loss_ms = m
                .get("anchor_loss_ms")
                .map(|s| unquote(s).parse::<u64>())
                .transpose()
                .map_err(|_| format!("profile '{}' invalid anchor_loss_ms", prof_id))?
                .unwrap_or(3_000)
                .max(100);
            let mesh_detach_ms = m
                .get("mesh_detach_ms")
                .map(|s| unquote(s).parse::<u64>())
                .transpose()
                .map_err(|_| format!("profile '{}' invalid mesh_detach_ms", prof_id))?
                .unwrap_or(3_000)
                .max(100);
            let tcp_forwards = match m.get("tcp_forwards") {
                Some(a) => parse_str_array(a)?,
                None => Vec::new(),
            };
            let plain_mpls = m
                .get("plain_mpls")
                .map(|s| parse_bool_val(s))
                .transpose()?
                .unwrap_or(false);
            if plain_mpls {
                if caps.zone == NodeZone::Cn {
                    return Err(format!(
                        "profile '{}' cannot enable plain_mpls on CN zone node (cross-border legs require full WebRTC DTLS+SRTP)",
                        prof_id
                    ));
                }
                if mode == ProfileMode::TrunkIngress {
                    return Err(format!(
                        "profile '{}' cannot enable plain_mpls on trunk_ingress mode",
                        prof_id
                    ));
                }
            }

            if let Some(la) = listen_addr {
                if !security.allowed_listen_ports.is_empty()
                    && !security.allowed_listen_ports.contains(&la.port())
                {
                    return Err(format!(
                        "profile '{}' listen port {} not in security.allowed_listen_ports",
                        prof_id,
                        la.port()
                    ));
                }
            }

            profiles.insert(
                prof_id.clone(),
                ProfileConfig {
                    profile_id: prof_id,
                    mode,
                    listen_addr,
                    remote_peer,
                    target_addr,
                    backend_addr,
                    psk,
                    upstream_psk,
                    stun_verify_key,
                    stun_scope,
                    companion,
                    up_bps,
                    down_bps,
                    max_up_bps,
                    max_down_bps,
                    has_explicit_max_up_bps,
                    has_explicit_max_down_bps,
                    high_bdp,
                    lane_hunt,
                    lane_probes,
                    lane_rounds,
                    rotate_interval_secs,
                    rotate_max_bytes,
                    workers,
                    wan_mtu,
                    udp_batch,
                    cipher,
                    dtls_min_version,
                    proxy_mtu,
                    acl_allow,
                    acl_deny,
                    allow_private,
                    outbound_ipv4_only,
                    uncolored_passthrough,
                    a2lite,
                    a2lite_psk,
                    a2lite_chacha,
                    circuit_label,
                    intent_id,
                    exit_peer,
                    ingress_peer,
                    intent_weight,
                    reverse_anchors,
                    trunk_forward_peers,
                    trunk_routes,
                    trunk_circuits,
                    anchor_loss_ms,
                    mesh_detach_ms,
                    tcp_forwards,
                    plain_mpls,
                },
            );
        }

        let mut channels = BTreeMap::new();
        let mut used_facades: Vec<SocketAddr> = Vec::new();
        let mut used_trunk_labels: HashMap<(String, String, u32), String> = HashMap::new();
        for (cid, m) in chan_maps {
            let listen_mixed = m
                .get("listen_mixed")
                .map(|s| parse_sock_addr(&unquote(s)))
                .transpose()?;
            if let Some(la) = listen_mixed {
                if used_facades.contains(&la) {
                    return Err(format!(
                        "channel '{}' duplicate listen_mixed address {}",
                        cid, la
                    ));
                }
                used_facades.push(la);
            }
            let ch_initial = m
                .get("initial_profile")
                .map(|s| unquote(s))
                .filter(|s| !s.is_empty());
            if let Some(ref p) = ch_initial {
                let Some(prof) = profiles.get(p) else {
                    return Err(format!(
                        "channel '{}' initial_profile '{}' not found in [profiles.*]",
                        cid, p
                    ));
                };
                if prof.mode == ProfileMode::TrunkIngress {
                    let target_key = if let Some(ta) = prof.target_addr {
                        ta.to_string()
                    } else if let Some(ref rp) = prof.remote_peer {
                        peers
                            .get(rp)
                            .and_then(|peer| peer.endpoint)
                            .map(|ep| ep.to_string())
                            .unwrap_or_else(|| rp.clone())
                    } else {
                        String::new()
                    };
                    let scope_key = prof
                        .stun_scope
                        .clone()
                        .unwrap_or_else(|| prof.profile_id.clone());
                    let label = prof.circuit_label.max(1);
                    if let Some(prev_cid) =
                        used_trunk_labels.insert((target_key, scope_key, label), cid.clone())
                    {
                        return Err(format!(
                            "channel '{}' initial_profile '{}' shares duplicate trunk circuit_label {} with channel '{}'",
                            cid, p, label, prev_cid
                        ));
                    }
                }
            }
            let drain_timeout_secs = m
                .get("drain_timeout_sec")
                .or_else(|| m.get("drain_timeout_secs"))
                .map(|s| unquote(s).parse::<u64>())
                .transpose()
                .map_err(|_| format!("channel '{}' invalid drain_timeout_secs", cid))?
                .unwrap_or(client_facade.drain_timeout_secs);
            channels.insert(
                cid.clone(),
                ChannelConfig {
                    channel_id: cid,
                    listen_mixed,
                    initial_profile: ch_initial,
                    drain_timeout_secs,
                },
            );
        }

        Ok(Self {
            node_id,
            role,
            caps,
            ctl_sock,
            initial_profile,
            security,
            client_facade,
            channels,
            companions,
            peers,
            profiles,
            quiet,
        })
    }
}

fn strip_inline_comment(line: &str) -> &str {
    let mut in_str = false;
    let mut esc = false;
    for (i, ch) in line.char_indices() {
        if in_str {
            if esc {
                esc = false;
            } else if ch == '\\' {
                esc = true;
            } else if ch == '"' {
                in_str = false;
            }
        } else if ch == '"' {
            in_str = true;
        } else if ch == '#' {
            return &line[..i];
        }
    }
    line
}

fn unquote(s: &str) -> String {
    let t = s.trim();
    if t.len() >= 2
        && ((t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\'')))
    {
        t[1..t.len() - 1].to_string()
    } else {
        t.to_string()
    }
}

fn parse_bool_val(s: &str) -> Result<bool, String> {
    match unquote(s).to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Ok(true),
        "false" | "0" | "no" | "off" => Ok(false),
        other => Err(format!("invalid boolean '{}'", other)),
    }
}

fn parse_str_array(raw: &str) -> Result<Vec<String>, String> {
    let t = raw.trim();
    let inner = t
        .strip_prefix('[')
        .and_then(|x| x.strip_suffix(']'))
        .ok_or_else(|| format!("expected [...] array, got '{}'", t))?
        .trim();
    if inner.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_str = false;
    let mut esc = false;
    for ch in inner.chars() {
        if in_str {
            if esc {
                cur.push(ch);
                esc = false;
            } else if ch == '\\' {
                esc = true;
            } else if ch == '"' {
                in_str = false;
                cur.push(ch);
            } else {
                cur.push(ch);
            }
        } else if ch == '"' {
            in_str = true;
            cur.push(ch);
        } else if ch == ',' {
            let item = unquote(&cur);
            if !item.is_empty() {
                out.push(item);
            }
            cur.clear();
        } else {
            cur.push(ch);
        }
    }
    let tail = unquote(&cur);
    if !tail.is_empty() {
        out.push(tail);
    }
    Ok(out)
}

fn parse_sock_addr(s: &str) -> Result<SocketAddr, String> {
    if let Ok(a) = s.parse::<SocketAddr>() {
        return Ok(a);
    }
    s.to_socket_addrs()
        .map_err(|e| format!("resolve '{}': {}", s, e))?
        .next()
        .ok_or_else(|| format!("no socket address resolved for '{}'", s))
}

pub fn decode_hex(s: &str) -> Result<Vec<u8>, String> {
    let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    if !clean.len().is_multiple_of(2) {
        return Err("hex string has odd length".to_string());
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    let bytes = clean.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let hi = hex_nibble(bytes[i])?;
        let lo = hex_nibble(bytes[i + 1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(format!("invalid hex char '{}'", b as char)),
    }
}

pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn decode_hex_32(s: &str) -> Result<[u8; 32], String> {
    let v = decode_hex(s)?;
    v.try_into()
        .map_err(|_| "expected 32-byte (64-hex-char) key".to_string())
}

pub fn decode_hex_65(s: &str) -> Result<[u8; 65], String> {
    let v = decode_hex(s)?;
    if v.len() != 65 || v[0] != 0x04 {
        return Err("expected 65-byte uncompressed P-256 SEC1 public key (0x04...)".to_string());
    }
    v.try_into().map_err(|_| "invalid 65-byte key".to_string())
}

fn parse_node_caps(
    m: &HashMap<String, String>,
    role: NodeRole,
) -> Result<NodePhysicalCaps, String> {
    let mut caps = NodePhysicalCaps::default_for_role(role);
    if let Some(z) = m.get("zone") {
        caps.zone = NodeZone::parse(&unquote(z))?;
    }
    if let Some(v) = m.get("can_accept_inbound") {
        caps.can_accept_inbound = parse_bool_val(v)?;
    }
    if let Some(v) = m.get("can_direct_exit") {
        caps.can_direct_exit = parse_bool_val(v)?;
    }
    if let Some(v) = m.get("static_bw_mbps") {
        caps.static_bw_mbps = unquote(v)
            .parse::<u32>()
            .map_err(|_| format!("invalid static_bw_mbps '{}'", v))?;
    }
    Ok(caps)
}
