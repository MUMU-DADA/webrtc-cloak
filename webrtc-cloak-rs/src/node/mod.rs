//! 统一节点守护进程（`webrtc-cloak node -c <node.conf>`）。
//!
//! 将分散的 `client`/`server`/`relay`/`bypass`/`reverse`/`proxy` 收敛为同一常驻进程内的
//! 可热插拔 `PipelineInstance`：
//! - **Client 角色**：终身持有 `LocalProxyFacade`（默认 `127.0.0.1:19548`，上层代理 0 重载），
//!   在后台并行拉起内置 `proxy --client`、`proxy --client --reverse` 或 `client + 受管伴生 hy2_client`
//!   回环桥接，端到端探活通过后原子翻指针，旧流平滑排空 60s（0 RST）；
//! - **Relay 角色**：由 `RelayBarrierBus` 驱动多 Worker（`SO_REUSEPORT`）`mio::Waker` 纪元屏障、
//!   `staging_slot` 首包着色与 `passthrough <-> cloak <-> bypass <-> reverse` 热切；
//! - **Exit 角色**：支持在 `proxy --server`、`proxy --server --reverse`、`server + hy2_server`、
//!   `bypass --responder + hy2_server`、`reverse --agent` 间预热探活切换与旧流排空。

pub mod companion;
pub mod facade;
#[cfg(test)]
mod tests;

use self::companion::{probe_local_socks5, probe_local_tcp, CompanionSupervisor};
use self::facade::LocalProxyFacade;
use crate::bypass::{run_bypass, run_bypass_responder, BypassConfig, BypassResponderConfig};
use crate::client::{
    run_client, ClientConfig, LaneHuntConfig, DEFAULT_LANE_DEGRADE_COOLDOWN_SECS,
    DEFAULT_LANE_PROBES, DEFAULT_LANE_ROUNDS,
};
use crate::constants::{DEFAULT_IDLE_TIMEOUT_SECS, DEFAULT_ROTATE_COOLDOWN_SECS};
use crate::control::config::{
    format_channel_profile_spec, is_channel_off_profile, parse_channel_profile_spec, NodeConfig,
    NodeRole, ProfileConfig, ProfileMode, RuntimeOverrides, DEFAULT_CHANNEL_ID,
};
use crate::hot_reload::RelayHotConfig;
#[cfg(feature = "embedded-proxy")]
use crate::proxy::{
    parse_tcp_forward_rule, run_proxy_client_reverse, run_proxy_client_with_ready,
    run_proxy_server, run_proxy_server_reverse, A2LiteConfig, A2LiteContext, AclConfig, AclRule,
    ProxyClientConfig, ProxyServerConfig, ReverseProxyClientConfig, ReverseProxyServerConfig,
    TcpForwardRule,
};
use crate::relay::{
    run_relay_with_bus, PassthroughConfig, PassthroughSlot, RelayBarrierBus, RelayBarrierOp,
    RelayConfig, RelayUpstreamConfig,
};
use crate::reverse::{
    run_reverse_agent, run_reverse_entry, ReverseAgentConfig, ReverseEntryConfig,
};
use crate::server::{run_server, ServerConfig};
use crate::telemetry::TelemetryConfig;
#[cfg(feature = "embedded-proxy")]
use crate::trunk::egress::{
    run_trunk_exit_forward, run_trunk_exit_reverse_rehoming, ReverseAnchorConfig,
    ReverseRehomingStatus, TrunkExitCircuitSpec, TrunkExitForwardConfig, TrunkExitHandle,
    TrunkExitReverseConfig,
};
#[cfg(feature = "embedded-proxy")]
use crate::trunk::ingress::{
    run_trunk_ingress, TrunkCircuitSpec, TrunkIngressConfig, TrunkIngressHandle,
};
use crate::trunk::switch::{
    run_trunk_relay, LabelNextHop, LabelRoute, TrunkForwardPeerConfig, TrunkRelayConfig,
    TrunkSwitchHandle,
};
#[cfg(feature = "embedded-proxy")]
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
#[cfg(feature = "embedded-proxy")]
use std::net::TcpListener as StdTcpListener;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// 唯一标识一条共享跨境外层 `TrunkIngressHub` 的复合键（锚点地址 + STUN 作用域 + 外层 PSK 摘要），
/// 防止指向同一中继端口但使用不同 `stun_scope` 或 `psk` 的备用 Profile 误串入错误干线。
#[cfg(feature = "embedded-proxy")]
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct TrunkHubKey {
    pub anchor_addr: SocketAddr,
    pub stun_scope: Option<String>,
    pub psk_hash: [u8; 32],
}

#[cfg(feature = "embedded-proxy")]
impl TrunkHubKey {
    fn new(anchor_addr: SocketAddr, stun_scope: Option<String>, outer_psk: &[u8]) -> Self {
        let mut h = Sha256::new();
        h.update(b"cloak-trunk-hub-key-v1:");
        h.update(outer_psk);
        let psk_hash: [u8; 32] = h.finalize().into();
        Self {
            anchor_addr,
            stun_scope,
            psk_hash,
        }
    }
}

/// 单个运行中或排空中的业务流水线句柄。
pub struct PipelineHandle {
    pub gen_id: u64,
    pub profile_id: String,
    pub mode: ProfileMode,
    /// Client 角色下的内部本地 SOCKS5 后端地址（供 `LocalProxyFacade` 原子指向）。
    pub local_backend: Option<SocketAddr>,
    /// 若挂载了 L3 受管伴生槽位，记录槽位句柄 ID。
    pub companion_slot_id: Option<u64>,
    /// 供 `Relay` 角色使用的跨 Worker 纪元屏障总线。
    pub relay_bus: Option<Arc<RelayBarrierBus>>,
    /// 供 `ProxyClient` 端到端 STUN+DTLS1.3+QUIC+CtrlHello 就绪探针使用。
    pub ready_signal: Option<Arc<AtomicBool>>,
    /// 若本通道复用共享 `TrunkIngressHub` 跨境外层干线，记录 `(hub_key, hub_handle, circuit_label, instance_id)`。
    #[cfg(feature = "embedded-proxy")]
    pub trunk_hub_handle: Option<(TrunkHubKey, Arc<TrunkIngressHandle>, u32, u64)>,
    /// 该流水线实际生效的 Profile 快照（用于 Exit 同端口幂等免重绑判定）。
    pub effective_profile: Option<ProfileConfig>,
    pub stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl PipelineHandle {
    #[cfg(feature = "embedded-proxy")]
    fn has_trunk_circuit(&self) -> bool {
        self.trunk_hub_handle.is_some()
    }

    #[cfg(not(feature = "embedded-proxy"))]
    fn has_trunk_circuit(&self) -> bool {
        false
    }

    pub fn stop_and_join(&mut self) {
        #[cfg(feature = "embedded-proxy")]
        if let Some((_, hub, label, instance_id)) = self.trunk_hub_handle.take() {
            hub.detach_circuit_instance(label, Some(instance_id));
        }
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for PipelineHandle {
    fn drop(&mut self) {
        self.stop_and_join();
    }
}

struct DrainingPipeline {
    pipeline: PipelineHandle,
    deadline: Instant,
}

/// 节点当前运行时状态摘要（供本地 Unix Socket 与集群 `CLUSTER_STATUS` 聚合查询）。
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct NodeStatusSnapshot {
    pub node_id: String,
    pub role: NodeRole,
    pub active_profile: Option<String>,
    pub active_mode: Option<ProfileMode>,
    pub active_gen: u64,
    pub staged_profile: Option<String>,
    pub draining_pipelines: usize,
    pub facade_listen: Option<SocketAddr>,
    pub facade_active_conns: usize,
    pub active_companion: Option<(String, bool)>,
}

/// 单个命名代理通道的独立运行时状态（可绑定独立永久门面端口、独立伴生进程与独立 60s 排空队列）。
struct ChannelRuntime {
    channel_id: String,
    facade: Option<LocalProxyFacade>,
    drain_timeout_secs: u64,
    companions: CompanionSupervisor,
    active: Option<PipelineHandle>,
    staged: Option<PipelineHandle>,
    /// Relay 通道无缝切成本机出口/回环中继时，挂载在 `127.0.0.1` 回环口的活跃流水线。
    active_local_exit: Option<PipelineHandle>,
    /// Relay 通道预热本机出口/回环中继时，挂载在 `127.0.0.1` 回环口的待提交流水线。
    staged_local_exit: Option<PipelineHandle>,
    /// `channel/off` 停用指令预热标记（COMMIT 时移除该通道槽位并 0-RST 排空存量流）。
    staged_remove: bool,
    /// 同配置幂等预热标记（无需重绑业务端口）。
    staged_noop_profile: Option<String>,
    /// 同端口异配置延迟切换槽位（PREPARE 仅校验并预热伴生，COMMIT 时停旧启新避免 EADDRINUSE）。
    staged_deferred_exit: Option<(ProfileConfig, Option<u64>, Option<SocketAddr>)>,
    draining: Vec<DrainingPipeline>,
    last_known_good_profile: Option<String>,
}

impl ChannelRuntime {
    fn new(channel_id: String, facade: Option<LocalProxyFacade>, drain_timeout_secs: u64) -> Self {
        Self {
            channel_id,
            facade,
            drain_timeout_secs: drain_timeout_secs.max(1),
            companions: CompanionSupervisor::new(),
            active: None,
            staged: None,
            active_local_exit: None,
            staged_local_exit: None,
            staged_remove: false,
            staged_noop_profile: None,
            staged_deferred_exit: None,
            draining: Vec::new(),
            last_known_good_profile: None,
        }
    }

    fn has_staged(&self) -> bool {
        self.staged.is_some()
            || self.staged_noop_profile.is_some()
            || self.staged_deferred_exit.is_some()
            || self.staged_remove
    }

    fn abort_staged(&mut self) {
        self.staged_noop_profile = None;
        self.staged_remove = false;
        if let Some((_, Some(sid), _)) = self.staged_deferred_exit.take() {
            self.companions.abort_slot(sid);
        }
        if let Some(mut local) = self.staged_local_exit.take() {
            local.stop_and_join();
        }
        if let Some(mut st) = self.staged.take() {
            if st.handle.is_none() {
                if let Some(ref bus) = st.relay_bus {
                    let _ = bus.apply_and_wait(
                        RelayBarrierOp::AbortSlot(self.channel_id.clone()),
                        Duration::from_secs(2),
                    );
                }
                if let Some(sid) = st.companion_slot_id {
                    self.companions.abort_slot(sid);
                }
                st.stop_and_join();
                return;
            }
            if let Some(sid) = st.companion_slot_id {
                self.companions.abort_slot(sid);
            }
            st.stop_and_join();
        }
    }

    fn gc_draining(&mut self) {
        let now = Instant::now();
        let mut keep = Vec::with_capacity(self.draining.len());
        for mut d in self.draining.drain(..) {
            let (ready_to_reap, conns) = match self.facade.as_ref() {
                Some(f) => {
                    let c = f.active_conns_for_gen(d.pipeline.gen_id);
                    (c == 0 || now >= d.deadline, c)
                }
                None => (now >= d.deadline, 0),
            };
            if ready_to_reap {
                if conns > 0 {
                    if let Some(ref f) = self.facade {
                        f.force_drop_gen(d.pipeline.gen_id);
                    }
                }
                d.pipeline.stop_and_join();
            } else {
                keep.push(d);
            }
        }
        self.draining = keep;
        self.companions.gc_draining(self.draining.is_empty());
    }

    fn shutdown_all(&mut self) {
        self.abort_staged();
        if let Some(mut local) = self.active_local_exit.take() {
            local.stop_and_join();
        }
        if let Some(mut a) = self.active.take() {
            a.stop_and_join();
        }
        for mut d in self.draining.drain(..) {
            d.pipeline.stop_and_join();
        }
        self.companions.shutdown_all();
        if let Some(ref mut f) = self.facade {
            f.shutdown();
        }
    }
}

/// 共享跨境外层干线汇聚枢纽运行实例（同一锚点 Relay 严格仅建 1 条外层 SRTP 干线）。
#[cfg(feature = "embedded-proxy")]
struct TrunkIngressRuntime {
    handle: Arc<TrunkIngressHandle>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

#[cfg(feature = "embedded-proxy")]
impl TrunkIngressRuntime {
    fn shutdown(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.thread.take() {
            let _ = h.join();
        }
    }
}

/// 统一节点守护核心（支持单通道向后兼容及多通道并发独立代理链路复用）。
pub struct NodeDaemon {
    cfg: NodeConfig,
    next_gen: u64,
    channels: BTreeMap<String, ChannelRuntime>,
    /// 本节点静态 P-256 设备私钥（供 A2-Lite PFS 双向身份绑定）。
    node_privkey: Option<[u8; 32]>,
    /// Relay 多通道共享主监听复用器（单端口 `:19643/udp` + `RelayBarrierBus`）。
    relay_root: Option<PipelineHandle>,
    /// 按 `(锚点地址, stun_scope, outer_psk)` 复用的共享跨境外层干线枢纽（严格 1 条物理跨境隧道承载 N 条通道意图）。
    #[cfg(feature = "embedded-proxy")]
    trunk_ingress_hubs: BTreeMap<TrunkHubKey, TrunkIngressRuntime>,
    /// `TrunkRelay` 运行时的 MPLS 标签交换实时操控句柄。
    trunk_switch_handle: Option<Arc<TrunkSwitchHandle>>,
    /// `TrunkExitForward`/`TrunkExitReverse`/`TrunkRelay(LocalExit)` 出口电路控制句柄。
    #[cfg(feature = "embedded-proxy")]
    trunk_exit_handle: Option<Arc<TrunkExitHandle>>,
    /// `TrunkExitReverse` 反向重并网状态句柄（供观测当前宿主 Relay 与切宿次数）。
    #[cfg(feature = "embedded-proxy")]
    reverse_rehoming_status: Option<Arc<ReverseRehomingStatus>>,
}

impl NodeDaemon {
    pub fn new(cfg: NodeConfig) -> Result<Self, String> {
        let mut channels = BTreeMap::new();
        if !cfg.channels.is_empty() {
            for (cid, ccfg) in &cfg.channels {
                let facade = if let Some(listen) = ccfg.listen_mixed {
                    let f = LocalProxyFacade::start(listen, 0, None)
                        .map_err(|e| format!("start channel '{}' facade {}: {}", cid, listen, e))?;
                    Some(f)
                } else {
                    None
                };
                channels.insert(
                    cid.clone(),
                    ChannelRuntime::new(cid.clone(), facade, ccfg.drain_timeout_secs),
                );
            }
        } else {
            // 省略 `[channels.*]` 时自动建立单一 `"default"` 通道（100% 兼容既有单链路配置）
            let facade = if let Some(listen) = cfg.client_facade.listen_mixed {
                let f = LocalProxyFacade::start(listen, 0, None)
                    .map_err(|e| format!("start client facade {}: {}", listen, e))?;
                Some(f)
            } else {
                None
            };
            channels.insert(
                DEFAULT_CHANNEL_ID.to_string(),
                ChannelRuntime::new(
                    DEFAULT_CHANNEL_ID.to_string(),
                    facade,
                    cfg.client_facade.drain_timeout_secs,
                ),
            );
        }
        let node_privkey = cfg.security.node_privkey_inline;
        Ok(Self {
            cfg,
            next_gen: 1,
            channels,
            node_privkey,
            relay_root: None,
            #[cfg(feature = "embedded-proxy")]
            trunk_ingress_hubs: BTreeMap::new(),
            trunk_switch_handle: None,
            #[cfg(feature = "embedded-proxy")]
            trunk_exit_handle: None,
            #[cfg(feature = "embedded-proxy")]
            reverse_rehoming_status: None,
        })
    }

    pub fn set_node_privkey(&mut self, sk: [u8; 32]) {
        self.node_privkey = Some(sk);
    }

    #[allow(dead_code)]
    pub fn trunk_switch_handle(&self) -> Option<Arc<TrunkSwitchHandle>> {
        self.trunk_switch_handle.clone()
    }

    #[cfg(feature = "embedded-proxy")]
    #[allow(dead_code)]
    pub fn trunk_exit_handle(&self) -> Option<Arc<TrunkExitHandle>> {
        self.trunk_exit_handle.clone()
    }

    #[cfg(feature = "embedded-proxy")]
    #[allow(dead_code)]
    pub fn reverse_rehoming_status(&self) -> Option<Arc<ReverseRehomingStatus>> {
        self.reverse_rehoming_status.clone()
    }

    #[cfg(feature = "embedded-proxy")]
    #[allow(dead_code)]
    pub fn trunk_ingress_hub_count(&self) -> usize {
        self.trunk_ingress_hubs.len()
    }

    fn resolve_channel_id(&self, raw: &str) -> String {
        let ch = if raw.is_empty() {
            DEFAULT_CHANNEL_ID
        } else {
            raw
        };
        if self.channels.contains_key(ch) {
            return ch.to_string();
        }
        if ch == DEFAULT_CHANNEL_ID && self.channels.contains_key("main") {
            return "main".to_string();
        }
        ch.to_string()
    }

    fn ensure_channel_exists(&mut self, channel_id: &str) -> &mut ChannelRuntime {
        let drain = self.cfg.client_facade.drain_timeout_secs;
        self.channels
            .entry(channel_id.to_string())
            .or_insert_with(|| ChannelRuntime::new(channel_id.to_string(), None, drain))
    }

    pub fn facade_addrs(&self) -> Vec<(String, SocketAddr)> {
        self.channels
            .iter()
            .filter_map(|(cid, ch)| ch.facade.as_ref().map(|f| (cid.clone(), f.listen_addr())))
            .collect()
    }

    pub fn facade_addr(&self) -> Option<SocketAddr> {
        if let Some(a) = self
            .channels
            .get(DEFAULT_CHANNEL_ID)
            .or_else(|| self.channels.get("main"))
            .and_then(|c| c.facade.as_ref())
            .map(|f| f.listen_addr())
        {
            return Some(a);
        }
        self.channels
            .values()
            .find_map(|c| c.facade.as_ref().map(|f| f.listen_addr()))
    }

    #[allow(dead_code)]
    pub fn channel_facade_addr(&self, channel_id: &str) -> Option<SocketAddr> {
        let cid = self.resolve_channel_id(channel_id);
        self.channels
            .get(&cid)
            .and_then(|c| c.facade.as_ref())
            .map(|f| f.listen_addr())
    }

    #[allow(dead_code)]
    pub fn facade(&self) -> Option<&LocalProxyFacade> {
        self.channels
            .get(DEFAULT_CHANNEL_ID)
            .or_else(|| self.channels.get("main"))
            .and_then(|c| c.facade.as_ref())
            .or_else(|| self.channels.values().find_map(|c| c.facade.as_ref()))
    }

    /// 启动全部配置好的初始 Profile（支持多通道 `[channels.*]` 并发拉起与单通道 `initial_profile`）。
    pub fn start_initial(&mut self) -> Result<(), String> {
        if !self.cfg.channels.is_empty() {
            let init_list: Vec<(String, String)> = self
                .cfg
                .channels
                .iter()
                .filter_map(|(cid, ccfg)| {
                    ccfg.initial_profile
                        .as_ref()
                        .map(|p| (cid.clone(), p.clone()))
                })
                .collect();
            for (cid, prof_id) in init_list {
                self.prepare_channel_profile_inner(&cid, &prof_id, None, false)?;
                self.commit_staged()?;
            }
            return Ok(());
        }
        let Some(prof_id) = self.cfg.initial_profile.clone() else {
            return Ok(());
        };
        self.prepare_channel_profile_inner(DEFAULT_CHANNEL_ID, &prof_id, None, false)?;
        self.commit_staged()?;
        Ok(())
    }

    /// 阶段 1（`PREPARE`）：支持 `"profile"`（默认通道）或 `"channel/profile"`（指定通道）及 `"channel/off"`（停用排空）。
    pub fn prepare_profile(
        &mut self,
        profile_spec: &str,
        overrides: Option<&RuntimeOverrides>,
    ) -> Result<(), String> {
        let (raw_ch, prof_id) = parse_channel_profile_spec(profile_spec);
        let cid = self.resolve_channel_id(raw_ch);
        self.prepare_channel_profile_inner(&cid, prof_id, overrides, true)
    }

    /// 针对单个命名通道执行阶段 1（`PREPARE`），绝不干扰同节点上的其他独立通道。
    #[allow(dead_code)]
    pub fn prepare_channel_profile(
        &mut self,
        channel_id: &str,
        profile_id: &str,
        overrides: Option<&RuntimeOverrides>,
    ) -> Result<(), String> {
        let cid = self.resolve_channel_id(channel_id);
        self.prepare_channel_profile_inner(&cid, profile_id, overrides, true)
    }

    fn prepare_channel_profile_inner(
        &mut self,
        channel_id: &str,
        profile_id: &str,
        overrides: Option<&RuntimeOverrides>,
        wait_e2e_ready: bool,
    ) -> Result<(), String> {
        // 先清理该通道自身残留的未提交预热（不触碰其他通道！）
        if let Some(ch) = self.channels.get_mut(channel_id) {
            ch.abort_staged();
        }

        // 通道停用/排空指令：`channel/off` | `channel/park` | `channel/-`
        if is_channel_off_profile(profile_id) {
            let ch = self.ensure_channel_exists(channel_id);
            ch.staged_remove = true;
            return Ok(());
        }

        let base_prof = self
            .cfg
            .profiles
            .get(profile_id)
            .cloned()
            .ok_or_else(|| format!("unknown local whitelisted profile '{}'", profile_id))?;
        let prof = apply_runtime_overrides(&base_prof, overrides);

        // 1) Relay 多通道复用热切路径：若 `:19643` 共享中继根已常驻，所有通道一律挂载至同一 `RelayBarrierBus`，
        //    实现单端口并行承载多条独立链路（passthrough + 本机出口 + 回环 cloak 均可并存），0 端口重绑、0-RST！
        if let Some(bus) = self.relay_root.as_ref().and_then(|r| r.relay_bus.clone()) {
            if matches!(
                prof.mode,
                ProfileMode::RelayPassthrough
                    | ProfileMode::RelayCloak
                    | ProfileMode::RelayBypass
                    | ProfileMode::ProxyServer
                    | ProfileMode::CloakServer
            ) {
                return self.prepare_relay_in_place(channel_id, bus, &prof);
            }
        }

        // 2) 多通道 Relay 首次拉起本机出口（ProxyServer/CloakServer）时，先以 `RelayPassthrough` 复用器绑定主端口
        //    并将本机出口挂于 `127.0.0.1` 回环着色槽位，确保后续新增其他通道也能 0 端口重绑共享 `:19643`！
        let is_multi_slot_relay_boot = self.relay_root.is_none()
            && self.cfg.role == NodeRole::Relay
            && (self.cfg.channels.len() > 1 || channel_id != DEFAULT_CHANNEL_ID)
            && matches!(
                prof.mode,
                ProfileMode::ProxyServer | ProfileMode::CloakServer
            );
        if is_multi_slot_relay_boot {
            return self.prepare_relay_root_with_local_exit(channel_id, &prof);
        }

        let has_facade = self
            .channels
            .get(channel_id)
            .is_some_and(|c| c.facade.is_some());

        // 3) 非中继复用态（如单通道 Edge 端点）的同配置幂等快速通道 & 同端口异配置延迟切换通道
        let force_rotate = overrides.is_some_and(|o| o.force_rotate);
        if self.relay_root.is_none() && !force_rotate {
            if let Some(ch) = self.channels.get_mut(channel_id) {
                if let Some(ref active) = ch.active {
                    if let Some(ref act_prof) = active.effective_profile {
                        if is_same_exit_effective_profile(act_prof, &prof) {
                            ch.staged_noop_profile = Some(prof.profile_id.clone());
                            return Ok(());
                        }
                        if !has_facade
                            && prof.listen_addr.is_some()
                            && act_prof.listen_addr == prof.listen_addr
                        {
                            #[cfg(feature = "embedded-proxy")]
                            if matches!(
                                prof.mode,
                                ProfileMode::ProxyServer | ProfileMode::ProxyServerReverse
                            ) {
                                let _ = build_acl_cfg(&prof)?;
                            }
                            let mut companion_slot_id = None;
                            let mut companion_probe_addr = None;
                            if let Some(ref comp_name) = prof.companion {
                                let spec = self.cfg.companions.get(comp_name).ok_or_else(|| {
                                    format!(
                                        "profile '{}' references undeclared companion '{}'",
                                        profile_id, comp_name
                                    )
                                })?;
                                let sid = ch.companions.prepare_slot(spec)?;
                                companion_slot_id = Some(sid);
                                companion_probe_addr = spec.probe_addr;
                            }
                            ch.staged_deferred_exit =
                                Some((prof, companion_slot_id, companion_probe_addr));
                            return Ok(());
                        }
                    }
                }
            }
        }

        // 4) 拉起伴生槽位（每通道独立 CompanionSupervisor，支持同机多套外挂 hy2 并行！）
        let mut companion_slot_id = None;
        let mut companion_probe_addr = None;
        if let Some(ref comp_name) = prof.companion {
            let spec = self.cfg.companions.get(comp_name).cloned().ok_or_else(|| {
                format!(
                    "profile '{}' references undeclared companion '{}'",
                    profile_id, comp_name
                )
            })?;
            let ch = self.ensure_channel_exists(channel_id);
            let sid = ch.companions.prepare_slot(&spec)?;
            companion_slot_id = Some(sid);
            companion_probe_addr = spec.probe_addr;
        }

        let gen_id = self.next_gen;
        self.next_gen = self.next_gen.wrapping_add(1).max(1);

        match self.spawn_pipeline_inner(
            channel_id,
            gen_id,
            &prof,
            companion_slot_id,
            companion_probe_addr,
            has_facade,
            true,
        ) {
            Ok(mut handle) => {
                // 凡带有本地回环代理后端（`ProxyClient` / `CloakClientRaw+伴生`）均做就绪探活与真实 E2E 握手校验
                if let Some(be) = handle.local_backend {
                    let probe_res = wait_local_backend_ready(be, Duration::from_secs(3));
                    if let Err(e) = probe_res {
                        handle.stop_and_join();
                        if let Some(sid) = companion_slot_id {
                            if let Some(ch) = self.channels.get_mut(channel_id) {
                                ch.companions.abort_slot(sid);
                            }
                        }
                        return Err(format!(
                            "staged channel '{}' profile '{}' local backend {} probe failed: {}",
                            channel_id, profile_id, be, e
                        ));
                    }
                }
                if wait_e2e_ready {
                    if let Some(ref sig) = handle.ready_signal {
                        let deadline = Instant::now() + Duration::from_secs(6);
                        while !sig.load(Ordering::Acquire) {
                            if Instant::now() >= deadline {
                                handle.stop_and_join();
                                if let Some(sid) = companion_slot_id {
                                    if let Some(ch) = self.channels.get_mut(channel_id) {
                                        ch.companions.abort_slot(sid);
                                    }
                                }
                                return Err(format!(
                                    "staged channel '{}' profile '{}' E2E tunnel handshake/CtrlHello timed out after 6s",
                                    channel_id, profile_id
                                ));
                            }
                            thread::sleep(Duration::from_millis(20));
                        }
                    }
                }
                let ch = self.ensure_channel_exists(channel_id);
                ch.staged = Some(handle);
                Ok(())
            }
            Err(e) => {
                if let Some(sid) = companion_slot_id {
                    if let Some(ch) = self.channels.get_mut(channel_id) {
                        ch.companions.abort_slot(sid);
                    }
                }
                Err(e)
            }
        }
    }

    fn prepare_relay_root_with_local_exit(
        &mut self,
        channel_id: &str,
        prof: &ProfileConfig,
    ) -> Result<(), String> {
        let listen_addr = prof.listen_addr.ok_or_else(|| {
            format!(
                "relay local-exit profile '{}' requires listen_addr",
                prof.profile_id
            )
        })?;
        let mut companion_slot_id = None;
        let mut companion_probe_addr = None;
        if let Some(ref comp_name) = prof.companion {
            let spec = self.cfg.companions.get(comp_name).cloned().ok_or_else(|| {
                format!(
                    "profile '{}' references undeclared companion '{}'",
                    prof.profile_id, comp_name
                )
            })?;
            let ch = self.ensure_channel_exists(channel_id);
            let sid = ch.companions.prepare_slot(&spec)?;
            companion_slot_id = Some(sid);
            companion_probe_addr = spec.probe_addr;
        }
        let loopback_addr = pick_ephemeral_udp_loopback()?;
        let mut local_prof = prof.clone();
        local_prof.listen_addr = Some(loopback_addr);
        let local_gen = self.next_gen;
        self.next_gen = self.next_gen.wrapping_add(1).max(1);
        let mut local_handle = match self.spawn_pipeline_inner(
            channel_id,
            local_gen,
            &local_prof,
            companion_slot_id,
            companion_probe_addr,
            false,
            false,
        ) {
            Ok(h) => h,
            Err(e) => {
                if let Some(sid) = companion_slot_id {
                    if let Some(ch) = self.channels.get_mut(channel_id) {
                        ch.companions.abort_slot(sid);
                    }
                }
                return Err(e);
            }
        };
        thread::sleep(Duration::from_millis(30));

        // 构造共享多槽位 `RelayPassthrough` 根监听（绑定公网 `:19643` + 挂同端口控制面）
        let mut root_prof = prof.clone();
        root_prof.mode = ProfileMode::RelayPassthrough;
        root_prof.listen_addr = Some(listen_addr);
        root_prof.target_addr = Some(loopback_addr);
        root_prof.remote_peer = None;
        let root_gen = self.next_gen;
        self.next_gen = self.next_gen.wrapping_add(1).max(1);
        let mut root_handle = match self.spawn_pipeline_inner(
            channel_id,
            root_gen,
            &root_prof,
            companion_slot_id,
            companion_probe_addr,
            false,
            true,
        ) {
            Ok(h) => h,
            Err(e) => {
                local_handle.stop_and_join();
                if let Some(sid) = companion_slot_id {
                    if let Some(ch) = self.channels.get_mut(channel_id) {
                        ch.companions.abort_slot(sid);
                    }
                }
                return Err(e);
            }
        };
        root_handle.mode = prof.mode;
        root_handle.effective_profile = Some(prof.clone());
        let ch = self.ensure_channel_exists(channel_id);
        ch.staged_local_exit = Some(local_handle);
        ch.staged = Some(root_handle);
        Ok(())
    }

    fn prepare_relay_in_place(
        &mut self,
        channel_id: &str,
        bus: Arc<RelayBarrierBus>,
        prof: &ProfileConfig,
    ) -> Result<(), String> {
        let multi_channel_active = self
            .channels
            .values()
            .filter(|c| c.active.is_some())
            .count()
            > 1
            || self
                .channels
                .iter()
                .any(|(cid, c)| cid != channel_id && c.active.is_some());

        match prof.mode {
            ProfileMode::RelayPassthrough => {
                let target_addr = self.resolve_profile_target(prof)?;
                let slot = if let Some(vk) = prof.effective_stun_verify_key() {
                    PassthroughSlot::colored(&prof.profile_id, target_addr, vk)
                        .for_channel(channel_id)
                } else {
                    PassthroughSlot::uncolored(target_addr).for_channel(channel_id)
                };
                bus.apply_and_wait(
                    RelayBarrierOp::StagePassthrough(slot),
                    Duration::from_secs(3),
                )?;
                let gen_id = self.next_gen;
                self.next_gen = self.next_gen.wrapping_add(1).max(1);
                let ch = self.ensure_channel_exists(channel_id);
                ch.staged = Some(PipelineHandle {
                    gen_id,
                    profile_id: prof.profile_id.clone(),
                    mode: prof.mode,
                    local_backend: None,
                    companion_slot_id: None,
                    relay_bus: Some(bus),
                    ready_signal: None,
                    #[cfg(feature = "embedded-proxy")]
                    trunk_hub_handle: None,
                    effective_profile: Some(prof.clone()),
                    stop: Arc::new(AtomicBool::new(false)),
                    handle: None,
                });
                Ok(())
            }
            ProfileMode::ProxyServer | ProfileMode::CloakServer => {
                // 中继无缝热切本机出口：在 127.0.0.1 临时口拉起本机 ProxyServer/CloakServer，
                // 并以通道专属首包着色槽位挂载至共享 :19643 PassthroughTable，0 端口重绑、互不干扰其余通道！
                let mut companion_slot_id = None;
                let mut companion_probe_addr = None;
                if let Some(ref comp_name) = prof.companion {
                    let spec = self.cfg.companions.get(comp_name).cloned().ok_or_else(|| {
                        format!(
                            "profile '{}' references undeclared companion '{}'",
                            prof.profile_id, comp_name
                        )
                    })?;
                    let ch = self.ensure_channel_exists(channel_id);
                    let sid = ch.companions.prepare_slot(&spec)?;
                    companion_slot_id = Some(sid);
                    companion_probe_addr = spec.probe_addr;
                }
                let loopback_addr = pick_ephemeral_udp_loopback()?;
                let mut local_prof = prof.clone();
                local_prof.listen_addr = Some(loopback_addr);
                let gen_id = self.next_gen;
                self.next_gen = self.next_gen.wrapping_add(1).max(1);
                let mut local_handle = match self.spawn_pipeline_inner(
                    channel_id,
                    gen_id,
                    &local_prof,
                    companion_slot_id,
                    companion_probe_addr,
                    false,
                    false,
                ) {
                    Ok(h) => h,
                    Err(e) => {
                        if let Some(sid) = companion_slot_id {
                            if let Some(ch) = self.channels.get_mut(channel_id) {
                                ch.companions.abort_slot(sid);
                            }
                        }
                        return Err(e);
                    }
                };
                thread::sleep(Duration::from_millis(30));
                let slot = if let Some(vk) = prof.effective_stun_verify_key() {
                    PassthroughSlot::colored(&prof.profile_id, loopback_addr, vk)
                        .for_channel(channel_id)
                } else {
                    PassthroughSlot::uncolored(loopback_addr).for_channel(channel_id)
                };
                if let Err(e) = bus.apply_and_wait(
                    RelayBarrierOp::StagePassthrough(slot),
                    Duration::from_secs(3),
                ) {
                    local_handle.stop_and_join();
                    if let Some(sid) = companion_slot_id {
                        if let Some(ch) = self.channels.get_mut(channel_id) {
                            ch.companions.abort_slot(sid);
                        }
                    }
                    return Err(e);
                }
                let ch = self.ensure_channel_exists(channel_id);
                ch.staged_local_exit = Some(local_handle);
                ch.staged = Some(PipelineHandle {
                    gen_id,
                    profile_id: prof.profile_id.clone(),
                    mode: prof.mode,
                    local_backend: None,
                    companion_slot_id,
                    relay_bus: Some(bus),
                    ready_signal: None,
                    #[cfg(feature = "embedded-proxy")]
                    trunk_hub_handle: None,
                    effective_profile: Some(prof.clone()),
                    stop: Arc::new(AtomicBool::new(false)),
                    handle: None,
                });
                Ok(())
            }
            ProfileMode::RelayCloak | ProfileMode::RelayBypass if multi_channel_active => {
                // 多通道并发模式下的 RelayCloak/RelayBypass：同样挂载在 127.0.0.1 临时口并通过着色槽位接入，
                // 绝不覆盖同一 `:19643` 端口上的其他并发 passthrough / 本机出口通道！
                let loopback_addr = pick_ephemeral_udp_loopback()?;
                let mut local_prof = prof.clone();
                local_prof.listen_addr = Some(loopback_addr);
                let gen_id = self.next_gen;
                self.next_gen = self.next_gen.wrapping_add(1).max(1);
                let mut local_handle = self.spawn_pipeline_inner(
                    channel_id,
                    gen_id,
                    &local_prof,
                    None,
                    None,
                    false,
                    false,
                )?;
                thread::sleep(Duration::from_millis(30));
                let slot = if let Some(vk) = prof.effective_stun_verify_key() {
                    PassthroughSlot::colored(&prof.profile_id, loopback_addr, vk)
                        .for_channel(channel_id)
                } else {
                    PassthroughSlot::uncolored(loopback_addr).for_channel(channel_id)
                };
                if let Err(e) = bus.apply_and_wait(
                    RelayBarrierOp::StagePassthrough(slot),
                    Duration::from_secs(3),
                ) {
                    local_handle.stop_and_join();
                    return Err(e);
                }
                let ch = self.ensure_channel_exists(channel_id);
                ch.staged_local_exit = Some(local_handle);
                ch.staged = Some(PipelineHandle {
                    gen_id,
                    profile_id: prof.profile_id.clone(),
                    mode: prof.mode,
                    local_backend: None,
                    companion_slot_id: None,
                    relay_bus: Some(bus),
                    ready_signal: None,
                    #[cfg(feature = "embedded-proxy")]
                    trunk_hub_handle: None,
                    effective_profile: Some(prof.clone()),
                    stop: Arc::new(AtomicBool::new(false)),
                    handle: None,
                });
                Ok(())
            }
            ProfileMode::RelayCloak | ProfileMode::RelayBypass => {
                let target_addr = self.resolve_profile_target(prof)?;
                let mode_str = if prof.mode == ProfileMode::RelayCloak {
                    "cloak"
                } else {
                    "bypass"
                };
                let hot = RelayHotConfig {
                    upstream_mode: Some(mode_str.to_string()),
                    upstream_host: Some(target_addr.ip().to_string()),
                    upstream_port: Some(target_addr.port()),
                    upstream_psk_file: None,
                    upstream_psk: (!prof.upstream_psk.is_empty())
                        .then(|| String::from_utf8_lossy(&prof.upstream_psk).into_owned()),
                    upstream_stun_scope: prof.stun_scope.clone(),
                    psk_file: None,
                    psk: (!prof.psk.is_empty())
                        .then(|| String::from_utf8_lossy(&prof.psk).into_owned()),
                    stun_scope: prof.stun_scope.clone(),
                    passthrough_fallback: Some(true),
                    lane_hunt: Some(prof.lane_hunt),
                    lane_probes: Some(prof.lane_probes),
                    lane_rounds: Some(prof.lane_rounds),
                    rotate_interval_secs: Some(prof.rotate_interval_secs),
                };
                bus.apply_and_wait(RelayBarrierOp::HotSwitch(hot), Duration::from_secs(3))?;
                let gen_id = self.next_gen;
                self.next_gen = self.next_gen.wrapping_add(1).max(1);
                let ch = self.ensure_channel_exists(channel_id);
                ch.staged = Some(PipelineHandle {
                    gen_id,
                    profile_id: prof.profile_id.clone(),
                    mode: prof.mode,
                    local_backend: None,
                    companion_slot_id: None,
                    relay_bus: Some(bus),
                    ready_signal: None,
                    #[cfg(feature = "embedded-proxy")]
                    trunk_hub_handle: None,
                    effective_profile: Some(prof.clone()),
                    stop: Arc::new(AtomicBool::new(false)),
                    handle: None,
                });
                Ok(())
            }
            _ => Err(format!(
                "relay in-place switch does not support mode '{}'",
                prof.mode.as_str()
            )),
        }
    }

    /// 阶段 2（`COMMIT`）：原子提交本节点上所有已预热的通道变更，旧流水线进入各自通道的 60s 0-RST 排空队列。
    pub fn commit_staged(&mut self) -> Result<u64, String> {
        let staged_cids: Vec<String> = self
            .channels
            .iter()
            .filter(|(_, ch)| ch.has_staged())
            .map(|(cid, _)| cid.clone())
            .collect();
        if staged_cids.is_empty() {
            return Err("no staged profile to commit".to_string());
        }
        let mut last_gen = 0u64;
        for cid in staged_cids {
            last_gen = self.commit_channel_staged(&cid)?;
        }
        Ok(last_gen)
    }

    fn commit_channel_staged(&mut self, channel_id: &str) -> Result<u64, String> {
        // 0) 停用/排空通道（`channel/off`）
        let is_remove = self
            .channels
            .get(channel_id)
            .is_some_and(|c| c.staged_remove);
        if is_remove {
            if let Some(bus) = self.relay_root.as_ref().and_then(|r| r.relay_bus.clone()) {
                bus.apply_and_wait(
                    RelayBarrierOp::RemoveSlot(channel_id.to_string()),
                    Duration::from_secs(3),
                )?;
            }
            if let Some(ch) = self.channels.get_mut(channel_id) {
                ch.staged_remove = false;
                let drain_dur = Duration::from_secs(ch.drain_timeout_secs.max(1));
                ch.companions.park_active(Some(drain_dur));
                if let Some(old_local) = ch.active_local_exit.take() {
                    ch.draining.push(DrainingPipeline {
                        pipeline: old_local,
                        deadline: Instant::now() + drain_dur,
                    });
                }
                if let Some(old) = ch.active.take() {
                    ch.last_known_good_profile = Some(old.profile_id.clone());
                    if old.handle.is_some() || old.has_trunk_circuit() {
                        ch.draining.push(DrainingPipeline {
                            pipeline: old,
                            deadline: Instant::now() + drain_dur,
                        });
                    }
                }
            }
            return Ok(0);
        }

        // 1) 幂等无操作快速提交
        if let Some(ch) = self.channels.get_mut(channel_id) {
            if ch.staged_noop_profile.take().is_some() {
                return Ok(ch.active.as_ref().map(|a| a.gen_id).unwrap_or(0));
            }
        }

        // 2) 同端口异配置延迟切换（单通道 Edge 等场景）
        let deferred = self
            .channels
            .get_mut(channel_id)
            .and_then(|c| c.staged_deferred_exit.take());
        if let Some((prof, comp_sid, comp_probe)) = deferred {
            let has_facade = self
                .channels
                .get(channel_id)
                .is_some_and(|c| c.facade.is_some());
            if let Some(ch) = self.channels.get_mut(channel_id) {
                let drain_dur = Duration::from_secs(ch.drain_timeout_secs.max(1));
                if let Some(mut old) = ch.active.take() {
                    ch.last_known_good_profile = Some(old.profile_id.clone());
                    old.stop_and_join();
                }
                if let Some(sid) = comp_sid {
                    ch.companions.commit_slot(sid, Some(drain_dur))?;
                } else {
                    ch.companions.park_active(Some(drain_dur));
                }
            }
            let gen_id = self.next_gen;
            self.next_gen = self.next_gen.wrapping_add(1).max(1);
            let handle = self.spawn_pipeline_inner(
                channel_id, gen_id, &prof, comp_sid, comp_probe, has_facade, true,
            )?;
            let ch = self.ensure_channel_exists(channel_id);
            ch.active = Some(handle);
            return Ok(gen_id);
        }

        let Some(staged) = self
            .channels
            .get_mut(channel_id)
            .and_then(|c| c.staged.take())
        else {
            return Err(format!(
                "no staged profile to commit on channel '{}'",
                channel_id
            ));
        };

        // 3) Relay 通道原位提交：仅原子翻转本通道槽位（其他并发通道 100% 零影响！）
        if staged.handle.is_none() {
            if let Some(ref bus) = staged.relay_bus {
                let commit_slot = matches!(
                    staged.mode,
                    ProfileMode::RelayPassthrough
                        | ProfileMode::ProxyServer
                        | ProfileMode::CloakServer
                ) || self
                    .channels
                    .get(channel_id)
                    .is_some_and(|c| c.staged_local_exit.is_some());
                if commit_slot {
                    bus.apply_and_wait(
                        RelayBarrierOp::CommitSlot(channel_id.to_string()),
                        Duration::from_secs(3),
                    )?;
                }
                let ch = self.ensure_channel_exists(channel_id);
                let drain_dur = Duration::from_secs(ch.drain_timeout_secs.max(1));
                if let Some(sid) = staged.companion_slot_id {
                    ch.companions.commit_slot(sid, Some(drain_dur))?;
                } else {
                    ch.companions.park_active(Some(drain_dur));
                }
                let new_local = ch.staged_local_exit.take();
                if let Some(old_local) = ch.active_local_exit.take() {
                    ch.draining.push(DrainingPipeline {
                        pipeline: old_local,
                        deadline: Instant::now() + drain_dur,
                    });
                }
                ch.active_local_exit = new_local;
                if let Some(old) = ch.active.replace(staged) {
                    ch.last_known_good_profile = Some(old.profile_id.clone());
                }
                return Ok(ch.active.as_ref().map(|a| a.gen_id).unwrap_or(0));
            }
        }

        // 4) Relay 首个通道启动：提升为共享 `relay_root` 复用器，本通道登记轻量元数据与可选本机出口
        if staged.relay_bus.is_some() && staged.handle.is_some() && self.relay_root.is_none() {
            let new_gen = staged.gen_id;
            let meta = PipelineHandle {
                gen_id: staged.gen_id,
                profile_id: staged.profile_id.clone(),
                mode: staged.mode,
                local_backend: None,
                companion_slot_id: staged.companion_slot_id,
                relay_bus: staged.relay_bus.clone(),
                ready_signal: None,
                #[cfg(feature = "embedded-proxy")]
                trunk_hub_handle: None,
                effective_profile: staged.effective_profile.clone(),
                stop: Arc::new(AtomicBool::new(false)),
                handle: None,
            };
            self.relay_root = Some(staged);
            let ch = self.ensure_channel_exists(channel_id);
            let drain_dur = Duration::from_secs(ch.drain_timeout_secs.max(1));
            if let Some(sid) = meta.companion_slot_id {
                ch.companions.commit_slot(sid, Some(drain_dur))?;
            } else {
                ch.companions.park_active(Some(drain_dur));
            }
            if let Some(new_local) = ch.staged_local_exit.take() {
                if let Some(old_local) = ch.active_local_exit.replace(new_local) {
                    ch.draining.push(DrainingPipeline {
                        pipeline: old_local,
                        deadline: Instant::now() + drain_dur,
                    });
                }
            }
            if let Some(old) = ch.active.replace(meta) {
                ch.last_known_good_profile = Some(old.profile_id.clone());
            }
            return Ok(new_gen);
        }

        // 5) 独立流水线（路由器各通道门面 `127.0.0.1:19548/19549/...`、外挂 hy2 通道或单通道 Edge）
        let ch = self.ensure_channel_exists(channel_id);
        let drain_dur = Duration::from_secs(ch.drain_timeout_secs.max(1));
        if let Some(sid) = staged.companion_slot_id {
            ch.companions.commit_slot(sid, Some(drain_dur))?;
        } else {
            ch.companions.park_active(Some(drain_dur));
        }

        // 原子翻转本通道的永久门面指针，旧连接继续 0 RST 平滑排空，其余通道 100% 零影响！
        if let (Some(ref facade), Some(be)) = (&ch.facade, staged.local_backend) {
            facade.switch_backend(staged.gen_id, be)?;
        }

        let new_gen = staged.gen_id;
        if let Some(old) = ch.active.replace(staged) {
            ch.last_known_good_profile = Some(old.profile_id.clone());
            ch.draining.push(DrainingPipeline {
                pipeline: old,
                deadline: Instant::now() + drain_dur,
            });
        }
        Ok(new_gen)
    }

    /// 2PC `ABORT`：立即清理所有通道未提交的预热流水线与伴生槽位，当前活跃流水线 100% 零感知。
    pub fn abort_staged(&mut self) {
        for ch in self.channels.values_mut() {
            ch.abort_staged();
        }
    }

    /// 回收全部通道中已完成排空（活跃连接归零或超过宽限时长）的旧流水线与旧伴生进程，
    /// 并自动回收不再承载任何电路的旧锚点 `TrunkIngressHub`（确保切换后仍严格只维持 1 条跨境外层干线）。
    pub fn gc_draining(&mut self) {
        for ch in self.channels.values_mut() {
            ch.gc_draining();
        }
        #[cfg(feature = "embedded-proxy")]
        {
            let mut referenced_hubs: std::collections::BTreeSet<TrunkHubKey> =
                std::collections::BTreeSet::new();
            for ch in self.channels.values() {
                if let Some((k, _, _, _)) =
                    ch.active.as_ref().and_then(|p| p.trunk_hub_handle.as_ref())
                {
                    referenced_hubs.insert(k.clone());
                }
                if let Some((k, _, _, _)) =
                    ch.staged.as_ref().and_then(|p| p.trunk_hub_handle.as_ref())
                {
                    referenced_hubs.insert(k.clone());
                }
                for d in &ch.draining {
                    if let Some((k, _, _, _)) = d.pipeline.trunk_hub_handle.as_ref() {
                        referenced_hubs.insert(k.clone());
                    }
                }
            }
            let idle_hubs: Vec<TrunkHubKey> = self
                .trunk_ingress_hubs
                .iter()
                .filter(|(k, hub)| {
                    !referenced_hubs.contains(*k) && hub.handle.attached_circuit_count() == 0
                })
                .map(|(k, _)| k.clone())
                .collect();
            for k in idle_hubs {
                if let Some(mut hub) = self.trunk_ingress_hubs.remove(&k) {
                    hub.shutdown();
                }
            }
        }
    }

    /// 紧急自动回滚指定通道至其 `last_known_good_profile`（供单通道 20s 死人开关调用）。
    pub fn rollback_channel_last_known_good(&mut self, channel_id: &str) -> Result<u64, String> {
        let cid = self.resolve_channel_id(channel_id);
        let Some(lkg) = self
            .channels
            .get(&cid)
            .and_then(|c| c.last_known_good_profile.clone())
        else {
            return Err(format!(
                "no last_known_good profile recorded for channel '{}'",
                cid
            ));
        };
        self.prepare_channel_profile_inner(&cid, &lkg, None, false)?;
        self.commit_staged()
    }

    /// 紧急自动回滚默认/主通道至 `last_known_good_profile`。
    #[allow(dead_code)]
    pub fn rollback_last_known_good(&mut self) -> Result<u64, String> {
        let cid = self
            .channels
            .iter()
            .find(|(_, c)| c.last_known_good_profile.is_some())
            .map(|(k, _)| k.clone())
            .ok_or_else(|| "no last_known_good profile recorded".to_string())?;
        self.rollback_channel_last_known_good(&cid)
    }

    #[allow(dead_code)]
    pub fn last_known_good_profile(&self) -> Option<&str> {
        self.channels
            .get(DEFAULT_CHANNEL_ID)
            .or_else(|| self.channels.get("main"))
            .and_then(|c| c.last_known_good_profile.as_deref())
            .or_else(|| {
                self.channels
                    .values()
                    .find_map(|c| c.last_known_good_profile.as_deref())
            })
    }

    /// 返回指定通道当前活跃 Profile 名称（用于多通道测试与诊断）。
    #[allow(dead_code)]
    pub fn channel_active_profile(&self, channel_id: &str) -> Option<&str> {
        let cid = self.resolve_channel_id(channel_id);
        self.channels
            .get(&cid)
            .and_then(|c| c.active.as_ref())
            .map(|a| a.profile_id.as_str())
    }

    /// 格式化活跃通道摘要：
    /// - 仅单个 `"default"` 通道时返回 `"via_edge_exit_a_pass"`（100% 兼容既有单通道格式）；
    /// - 多通道或命名通道时返回 `"main=via_edge_exit_a_pass,res=via_alt_exit_b_pass,tw=via_edge_direct"`。
    pub fn active_channels_summary(&self) -> Option<String> {
        let active_pairs: Vec<(&str, &str)> = self
            .channels
            .iter()
            .filter_map(|(cid, ch)| {
                ch.active
                    .as_ref()
                    .map(|a| (cid.as_str(), a.profile_id.as_str()))
            })
            .collect();
        if active_pairs.is_empty() {
            return None;
        }
        if active_pairs.len() == 1 && active_pairs[0].0 == DEFAULT_CHANNEL_ID {
            return Some(active_pairs[0].1.to_string());
        }
        Some(
            active_pairs
                .into_iter()
                .map(|(cid, pid)| format!("{}={}", cid, pid))
                .collect::<Vec<_>>()
                .join(","),
        )
    }

    pub fn status(&mut self) -> NodeStatusSnapshot {
        self.gc_draining();
        let primary = self
            .channels
            .get(DEFAULT_CHANNEL_ID)
            .or_else(|| self.channels.get("main"))
            .or_else(|| self.channels.values().find(|c| c.active.is_some()));
        let active_profile = self.active_channels_summary();
        let active_mode = primary.and_then(|c| c.active.as_ref()).map(|a| a.mode);
        let active_gen = self
            .channels
            .values()
            .filter_map(|c| c.active.as_ref().map(|a| a.gen_id))
            .max()
            .unwrap_or(0);
        let staged_parts: Vec<String> = self
            .channels
            .iter()
            .filter_map(|(cid, ch)| {
                if ch.staged_remove {
                    return Some(format_channel_profile_spec(cid, "off"));
                }
                let p = ch
                    .staged
                    .as_ref()
                    .map(|s| s.profile_id.as_str())
                    .or(ch.staged_noop_profile.as_deref())
                    .or_else(|| {
                        ch.staged_deferred_exit
                            .as_ref()
                            .map(|(p, _, _)| p.profile_id.as_str())
                    })?;
                Some(format_channel_profile_spec(cid, p))
            })
            .collect();
        let staged_profile = (!staged_parts.is_empty()).then(|| staged_parts.join(","));
        let draining_pipelines: usize = self.channels.values().map(|c| c.draining.len()).sum();
        let facade_listen = self.facade_addr();
        let facade_active_conns: usize = self
            .channels
            .values()
            .filter_map(|c| c.facade.as_ref().map(|f| f.total_active_conns()))
            .sum();
        let active_companion = self.channels.values_mut().find_map(|c| {
            c.companions
                .active_status()
                .map(|(_, name, alive)| (name, alive))
        });
        NodeStatusSnapshot {
            node_id: self.cfg.node_id.clone(),
            role: self.cfg.role,
            active_profile,
            active_mode,
            active_gen,
            staged_profile,
            draining_pipelines,
            facade_listen,
            facade_active_conns,
            active_companion,
        }
    }

    pub fn shutdown_all(&mut self) {
        for ch in self.channels.values_mut() {
            ch.shutdown_all();
        }
        #[cfg(feature = "embedded-proxy")]
        {
            for (_, mut hub) in std::mem::take(&mut self.trunk_ingress_hubs) {
                hub.shutdown();
            }
        }
        if let Some(mut root) = self.relay_root.take() {
            root.stop_and_join();
        }
    }

    fn resolve_profile_target(&self, prof: &ProfileConfig) -> Result<SocketAddr, String> {
        if let Some(t) = prof.target_addr {
            return Ok(t);
        }
        if let Some(ref peer_id) = prof.remote_peer {
            if let Some(peer) = self.cfg.peers.get(peer_id) {
                if let Some(ep) = peer.endpoint {
                    return Ok(ep);
                }
            }
            return Err(format!(
                "profile '{}' references peer '{}' without endpoint",
                prof.profile_id, peer_id
            ));
        }
        Err(format!(
            "profile '{}' missing both target_addr and remote_peer",
            prof.profile_id
        ))
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_pipeline_inner(
        &mut self,
        channel_id: &str,
        gen_id: u64,
        prof: &ProfileConfig,
        companion_slot_id: Option<u64>,
        companion_probe_addr: Option<SocketAddr>,
        #[cfg_attr(not(feature = "embedded-proxy"), allow(unused_variables))] has_facade: bool,
        attach_ctrl: bool,
    ) -> Result<PipelineHandle, String> {
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let quiet = self.cfg.quiet;

        match prof.mode {
            #[cfg(feature = "embedded-proxy")]
            ProfileMode::ProxyClient => {
                let server_addr = self.resolve_profile_target(prof)?;
                let socks_addr = if has_facade {
                    pick_ephemeral_loopback_port()?
                } else {
                    prof.listen_addr
                        .unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 19548))
                };
                let ccfg = build_client_cfg(
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                    server_addr,
                    prof,
                    quiet,
                    stop_bg,
                );
                let mut tcp_forwards = Vec::with_capacity(prof.tcp_forwards.len());
                for raw_rule in &prof.tcp_forwards {
                    tcp_forwards.push(parse_tcp_forward_rule(raw_rule)?);
                }
                let pcfg = ProxyClientConfig {
                    client: ccfg,
                    socks_listen: Some(socks_addr),
                    tcp_forwards,
                    up_bps: prof.up_bps,
                    down_bps: prof.down_bps,
                    proxy_mtu: prof.proxy_mtu,
                    high_bdp: prof.high_bdp,
                    hot_config_path: None,
                    reload_trigger: None,
                    hot_switch_timeout_secs: 12,
                };
                let ready_sig = Arc::new(AtomicBool::new(false));
                let ready_bg = Arc::clone(&ready_sig);
                let h = thread::Builder::new()
                    .name(format!("node-pxc-{}", gen_id))
                    .spawn(move || {
                        let _ = run_proxy_client_with_ready(pcfg, Some(ready_bg));
                    })
                    .map_err(|e| format!("spawn proxy_client: {}", e))?;
                Ok(PipelineHandle {
                    gen_id,
                    profile_id: prof.profile_id.clone(),
                    mode: prof.mode,
                    local_backend: Some(socks_addr),
                    companion_slot_id,
                    relay_bus: None,
                    ready_signal: Some(ready_sig),
                    #[cfg(feature = "embedded-proxy")]
                    trunk_hub_handle: None,
                    effective_profile: Some(prof.clone()),
                    stop,
                    handle: Some(h),
                })
            }
            #[cfg(feature = "embedded-proxy")]
            ProfileMode::ProxyClientReverse => {
                let listen_addr = prof.listen_addr.ok_or_else(|| {
                    format!(
                        "profile '{}' proxy_client_reverse requires listen_addr",
                        prof.profile_id
                    )
                })?;
                let socks_addr = if has_facade {
                    pick_ephemeral_loopback_port()?
                } else {
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 19548)
                };
                let scfg = build_server_cfg(
                    listen_addr,
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                    prof,
                    quiet,
                    stop_bg,
                );
                let mut tcp_forwards = Vec::with_capacity(prof.tcp_forwards.len());
                for raw_rule in &prof.tcp_forwards {
                    tcp_forwards.push(parse_tcp_forward_rule(raw_rule)?);
                }
                let rcfg = ReverseProxyClientConfig {
                    server: scfg,
                    socks_listen: Some(socks_addr),
                    tcp_forwards,
                    up_bps: prof.up_bps,
                    down_bps: prof.down_bps,
                    proxy_mtu: prof.proxy_mtu,
                    high_bdp: prof.high_bdp,
                };
                let h = thread::Builder::new()
                    .name(format!("node-pxcr-{}", gen_id))
                    .spawn(move || {
                        let _ = run_proxy_client_reverse(rcfg);
                    })
                    .map_err(|e| format!("spawn proxy_client_reverse: {}", e))?;
                Ok(PipelineHandle {
                    gen_id,
                    profile_id: prof.profile_id.clone(),
                    mode: prof.mode,
                    local_backend: Some(socks_addr),
                    companion_slot_id,
                    relay_bus: None,
                    ready_signal: None,
                    #[cfg(feature = "embedded-proxy")]
                    trunk_hub_handle: None,
                    effective_profile: Some(prof.clone()),
                    stop,
                    handle: Some(h),
                })
            }
            ProfileMode::CloakClientRaw => {
                let server_addr = self.resolve_profile_target(prof)?;
                let listen_addr = prof
                    .listen_addr
                    .unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 19543));
                let ccfg = build_client_cfg(listen_addr, server_addr, prof, quiet, stop_bg);
                let h = thread::Builder::new()
                    .name(format!("node-cli-{}", gen_id))
                    .spawn(move || {
                        let _ = run_client(ccfg);
                    })
                    .map_err(|e| format!("spawn cloak_client_raw: {}", e))?;
                Ok(PipelineHandle {
                    gen_id,
                    profile_id: prof.profile_id.clone(),
                    mode: prof.mode,
                    // 若带受管伴生 `hy2_client`，将永久门面指向伴生本地 SOCKS5 端口实现零断流桥接！
                    local_backend: companion_probe_addr,
                    companion_slot_id,
                    relay_bus: None,
                    ready_signal: None,
                    #[cfg(feature = "embedded-proxy")]
                    trunk_hub_handle: None,
                    effective_profile: Some(prof.clone()),
                    stop,
                    handle: Some(h),
                })
            }
            ProfileMode::BypassClient => {
                let server_addr = self.resolve_profile_target(prof)?;
                let listen_addr = prof
                    .listen_addr
                    .unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 19543));
                let bcfg = BypassConfig {
                    listen_addr,
                    server_addr,
                    psk: prof.psk.clone(),
                    stun_scope: prof.stun_scope.clone(),
                    rotate_interval_secs: prof.rotate_interval_secs,
                    workers: 1,
                    max_sessions: 4096,
                    wan_mtu: prof.wan_mtu,
                    udp_batch: prof.udp_batch,
                    retry_ms: 300,
                    max_retries: 4,
                    keepalive_secs: 5,
                    idle_timeout_secs: DEFAULT_IDLE_TIMEOUT_SECS,
                    stats_interval_secs: 0,
                    lane_hunt: build_lane_hunt(prof),
                    telemetry: TelemetryConfig::default(),
                    quiet,
                    stop: Some(stop_bg),
                };
                let h = thread::Builder::new()
                    .name(format!("node-byp-{}", gen_id))
                    .spawn(move || {
                        let _ = run_bypass(bcfg);
                    })
                    .map_err(|e| format!("spawn bypass_client: {}", e))?;
                Ok(PipelineHandle {
                    gen_id,
                    profile_id: prof.profile_id.clone(),
                    mode: prof.mode,
                    local_backend: companion_probe_addr,
                    companion_slot_id,
                    relay_bus: None,
                    ready_signal: None,
                    #[cfg(feature = "embedded-proxy")]
                    trunk_hub_handle: None,
                    effective_profile: Some(prof.clone()),
                    stop,
                    handle: Some(h),
                })
            }
            ProfileMode::RelayPassthrough
            | ProfileMode::RelayCloak
            | ProfileMode::RelayBypass
            | ProfileMode::RelayReverse => {
                let listen_addr = prof.listen_addr.ok_or_else(|| {
                    format!("relay profile '{}' requires listen_addr", prof.profile_id)
                })?;
                let workers = if prof.mode == ProfileMode::RelayReverse {
                    1
                } else {
                    prof.workers.max(1)
                };
                let bus = RelayBarrierBus::new(workers);
                let target_addr = if prof.mode == ProfileMode::RelayReverse {
                    prof.backend_addr.unwrap_or(listen_addr)
                } else {
                    self.resolve_profile_target(prof)?
                };
                let ingress =
                    build_server_cfg(listen_addr, target_addr, prof, quiet, stop_bg.clone());
                let (upstream, initial_slot) = match prof.mode {
                    ProfileMode::RelayPassthrough => {
                        let slot = if let Some(vk) = prof.effective_stun_verify_key() {
                            PassthroughSlot::colored(&prof.profile_id, target_addr, vk)
                                .for_channel(channel_id)
                        } else {
                            PassthroughSlot::uncolored(target_addr).for_channel(channel_id)
                        };
                        (
                            RelayUpstreamConfig::Passthrough(PassthroughConfig {
                                target_addr,
                                max_sessions: 4096,
                                wan_mtu: prof.wan_mtu,
                                udp_batch: prof.udp_batch,
                                idle_timeout_secs: DEFAULT_IDLE_TIMEOUT_SECS,
                            }),
                            Some(slot),
                        )
                    }
                    ProfileMode::RelayCloak => {
                        let mut ccfg =
                            build_client_cfg(listen_addr, target_addr, prof, quiet, stop_bg);
                        ccfg.psk = prof.upstream_psk.clone();
                        (RelayUpstreamConfig::Cloak(ccfg), None)
                    }
                    ProfileMode::RelayBypass => (
                        RelayUpstreamConfig::Bypass(BypassConfig {
                            listen_addr,
                            server_addr: target_addr,
                            psk: prof.upstream_psk.clone(),
                            stun_scope: prof.stun_scope.clone(),
                            rotate_interval_secs: prof.rotate_interval_secs,
                            workers,
                            max_sessions: 4096,
                            wan_mtu: prof.wan_mtu,
                            udp_batch: prof.udp_batch,
                            retry_ms: 300,
                            max_retries: 4,
                            keepalive_secs: 5,
                            idle_timeout_secs: DEFAULT_IDLE_TIMEOUT_SECS,
                            stats_interval_secs: 0,
                            lane_hunt: build_lane_hunt(prof),
                            telemetry: TelemetryConfig::default(),
                            quiet,
                            stop: Some(stop_bg),
                        }),
                        None,
                    ),
                    ProfileMode::RelayReverse => {
                        let mut rev_cfg =
                            build_server_cfg(target_addr, listen_addr, prof, quiet, stop_bg);
                        rev_cfg.psk = prof.upstream_psk.clone();
                        (RelayUpstreamConfig::Reverse(rev_cfg), None)
                    }
                    _ => unreachable!(),
                };
                let rcfg = RelayConfig {
                    ingress,
                    upstream,
                    hot_config_path: None,
                    reload_trigger: None,
                    passthrough_fallback: false,
                };
                let bus_bg = Arc::clone(&bus);
                let _ = attach_ctrl;
                let h = thread::Builder::new()
                    .name(format!("node-rel-{}", gen_id))
                    .spawn(move || {
                        let _ = run_relay_with_bus(rcfg, Some(bus_bg), initial_slot);
                    })
                    .map_err(|e| format!("spawn relay: {}", e))?;
                if !bus.wait_all_registered(Duration::from_secs(3)) {
                    stop.store(true, Ordering::Release);
                    let _ = h.join();
                    return Err("relay workers timed out registering barrier wakers".to_string());
                }
                Ok(PipelineHandle {
                    gen_id,
                    profile_id: prof.profile_id.clone(),
                    mode: prof.mode,
                    local_backend: None,
                    companion_slot_id,
                    relay_bus: Some(bus),
                    ready_signal: None,
                    #[cfg(feature = "embedded-proxy")]
                    trunk_hub_handle: None,
                    effective_profile: Some(prof.clone()),
                    stop,
                    handle: Some(h),
                })
            }
            #[cfg(feature = "embedded-proxy")]
            ProfileMode::ProxyServer => {
                let listen_addr = prof.listen_addr.ok_or_else(|| {
                    format!(
                        "proxy_server profile '{}' requires listen_addr",
                        prof.profile_id
                    )
                })?;
                let acl = build_acl_cfg(prof)?;
                let scfg = build_server_cfg(
                    listen_addr,
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                    prof,
                    quiet,
                    stop_bg,
                );
                let pcfg = ProxyServerConfig {
                    server: scfg,
                    max_up_bps: prof.max_up_bps,
                    max_down_bps: prof.max_down_bps,
                    acl,
                    proxy_mtu: prof.proxy_mtu,
                    high_bdp: prof.high_bdp,
                };
                let h = thread::Builder::new()
                    .name(format!("node-pxs-{}", gen_id))
                    .spawn(move || {
                        let _ = run_proxy_server(pcfg);
                    })
                    .map_err(|e| format!("spawn proxy_server: {}", e))?;
                Ok(PipelineHandle {
                    gen_id,
                    profile_id: prof.profile_id.clone(),
                    mode: prof.mode,
                    local_backend: None,
                    companion_slot_id,
                    relay_bus: None,
                    ready_signal: None,
                    #[cfg(feature = "embedded-proxy")]
                    trunk_hub_handle: None,
                    effective_profile: Some(prof.clone()),
                    stop,
                    handle: Some(h),
                })
            }
            #[cfg(feature = "embedded-proxy")]
            ProfileMode::ProxyServerReverse => {
                let server_addr = self.resolve_profile_target(prof)?;
                let acl = build_acl_cfg(prof)?;
                let ccfg = build_client_cfg(
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                    server_addr,
                    prof,
                    quiet,
                    stop_bg,
                );
                let rcfg = ReverseProxyServerConfig {
                    client: ccfg,
                    max_up_bps: prof.max_up_bps,
                    max_down_bps: prof.max_down_bps,
                    acl,
                    proxy_mtu: prof.proxy_mtu,
                    high_bdp: prof.high_bdp,
                };
                let h = thread::Builder::new()
                    .name(format!("node-pxsr-{}", gen_id))
                    .spawn(move || {
                        let _ = run_proxy_server_reverse(rcfg);
                    })
                    .map_err(|e| format!("spawn proxy_server_reverse: {}", e))?;
                Ok(PipelineHandle {
                    gen_id,
                    profile_id: prof.profile_id.clone(),
                    mode: prof.mode,
                    local_backend: None,
                    companion_slot_id,
                    relay_bus: None,
                    ready_signal: None,
                    #[cfg(feature = "embedded-proxy")]
                    trunk_hub_handle: None,
                    effective_profile: Some(prof.clone()),
                    stop,
                    handle: Some(h),
                })
            }
            ProfileMode::CloakServer => {
                let listen_addr = prof.listen_addr.ok_or_else(|| {
                    format!(
                        "cloak_server profile '{}' requires listen_addr",
                        prof.profile_id
                    )
                })?;
                let backend_addr = prof.backend_addr.ok_or_else(|| {
                    format!(
                        "cloak_server profile '{}' requires backend_addr",
                        prof.profile_id
                    )
                })?;
                let scfg = build_server_cfg(listen_addr, backend_addr, prof, quiet, stop_bg);
                let h = thread::Builder::new()
                    .name(format!("node-srv-{}", gen_id))
                    .spawn(move || {
                        let _ = run_server(scfg);
                    })
                    .map_err(|e| format!("spawn cloak_server: {}", e))?;
                Ok(PipelineHandle {
                    gen_id,
                    profile_id: prof.profile_id.clone(),
                    mode: prof.mode,
                    local_backend: None,
                    companion_slot_id,
                    relay_bus: None,
                    ready_signal: None,
                    #[cfg(feature = "embedded-proxy")]
                    trunk_hub_handle: None,
                    effective_profile: Some(prof.clone()),
                    stop,
                    handle: Some(h),
                })
            }
            ProfileMode::BypassResponder => {
                let listen_addr = prof.listen_addr.ok_or_else(|| {
                    format!(
                        "bypass_responder profile '{}' requires listen_addr",
                        prof.profile_id
                    )
                })?;
                let rcfg = BypassResponderConfig {
                    listen_addr,
                    psk: prof.psk.clone(),
                    stun_scope: prof.stun_scope.clone(),
                    workers: prof.workers.max(1),
                    wan_mtu: prof.wan_mtu,
                    udp_batch: prof.udp_batch,
                    stats_interval_secs: 0,
                    telemetry: TelemetryConfig::default(),
                    quiet,
                    stop: Some(stop_bg),
                };
                let h = thread::Builder::new()
                    .name(format!("node-bypr-{}", gen_id))
                    .spawn(move || {
                        let _ = run_bypass_responder(rcfg);
                    })
                    .map_err(|e| format!("spawn bypass_responder: {}", e))?;
                Ok(PipelineHandle {
                    gen_id,
                    profile_id: prof.profile_id.clone(),
                    mode: prof.mode,
                    local_backend: None,
                    companion_slot_id,
                    relay_bus: None,
                    ready_signal: None,
                    #[cfg(feature = "embedded-proxy")]
                    trunk_hub_handle: None,
                    effective_profile: Some(prof.clone()),
                    stop,
                    handle: Some(h),
                })
            }
            ProfileMode::ReverseAgent => {
                let entry_addr = self.resolve_profile_target(prof)?;
                let backend_addr = prof.backend_addr.ok_or_else(|| {
                    format!(
                        "reverse_agent profile '{}' requires backend_addr",
                        prof.profile_id
                    )
                })?;
                let ccfg = build_client_cfg(
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                    entry_addr,
                    prof,
                    quiet,
                    stop_bg,
                );
                let acfg = ReverseAgentConfig {
                    client: ccfg,
                    backend_addr,
                };
                let h = thread::Builder::new()
                    .name(format!("node-reva-{}", gen_id))
                    .spawn(move || {
                        let _ = run_reverse_agent(acfg);
                    })
                    .map_err(|e| format!("spawn reverse_agent: {}", e))?;
                Ok(PipelineHandle {
                    gen_id,
                    profile_id: prof.profile_id.clone(),
                    mode: prof.mode,
                    local_backend: None,
                    companion_slot_id,
                    relay_bus: None,
                    ready_signal: None,
                    #[cfg(feature = "embedded-proxy")]
                    trunk_hub_handle: None,
                    effective_profile: Some(prof.clone()),
                    stop,
                    handle: Some(h),
                })
            }
            #[cfg(feature = "embedded-proxy")]
            ProfileMode::TrunkIngress => {
                let mut h = self.spawn_trunk_ingress(channel_id, gen_id, prof, has_facade)?;
                h.companion_slot_id = companion_slot_id;
                Ok(h)
            }
            ProfileMode::TrunkRelay => {
                if prof.plain_mpls && self.cfg.caps.zone == crate::control::config::NodeZone::Cn {
                    return Err(format!(
                        "trunk_relay profile '{}' forbids plain_mpls on CN zone node",
                        prof.profile_id
                    ));
                }
                let listen_addr = prof.listen_addr.ok_or_else(|| {
                    format!(
                        "trunk_relay profile '{}' requires listen_addr",
                        prof.profile_id
                    )
                })?;
                let ingress = build_server_cfg(
                    listen_addr,
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                    prof,
                    quiet,
                    stop_bg.clone(),
                );
                let mut forward_peers = Vec::with_capacity(prof.trunk_forward_peers.len());
                for pid in &prof.trunk_forward_peers {
                    let peer = self.cfg.peers.get(pid).ok_or_else(|| {
                        format!(
                            "trunk_relay profile '{}' references unknown forward peer '{}'",
                            prof.profile_id, pid
                        )
                    })?;
                    if peer.plain_mpls
                        && (self.cfg.caps.zone == crate::control::config::NodeZone::Cn
                            || peer.caps.zone == crate::control::config::NodeZone::Cn)
                    {
                        return Err(format!(
                            "trunk_relay forward peer '{}' forbids plain_mpls across CN zone",
                            pid
                        ));
                    }
                    let ep = peer.endpoint.ok_or_else(|| {
                        format!("trunk_relay forward peer '{}' missing endpoint", pid)
                    })?;
                    let mut ccfg = build_client_cfg(
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                        ep,
                        prof,
                        quiet,
                        stop_bg.clone(),
                    );
                    if !peer.trunk_psk.is_empty() {
                        ccfg.psk = peer.trunk_psk.clone();
                    } else if !prof.upstream_psk.is_empty() {
                        ccfg.psk = prof.upstream_psk.clone();
                    }
                    forward_peers.push(TrunkForwardPeerConfig {
                        peer_id: pid.clone(),
                        client: ccfg,
                        plain_mpls: peer.plain_mpls,
                    });
                }
                let mut initial_routes = Vec::with_capacity(prof.trunk_routes.len());
                for rspec in &prof.trunk_routes {
                    initial_routes.push(parse_label_route_spec(rspec)?);
                }
                let other_relays = self
                    .cfg
                    .peers
                    .values()
                    .filter(|p| p.role == NodeRole::Relay && p.node_id != self.cfg.node_id)
                    .count()
                    .min(255) as u8;
                let switch_handle = TrunkSwitchHandle::new(other_relays.max(1));
                self.trunk_switch_handle = Some(Arc::clone(&switch_handle));
                #[cfg(feature = "embedded-proxy")]
                let (local_exit_circuits, exit_handle) = if self.cfg.caps.can_direct_exit {
                    let acl = build_acl_cfg(prof)?;
                    let specs = build_exit_circuit_specs(
                        &self.cfg,
                        self.node_privkey,
                        prof,
                        channel_id,
                        &acl,
                    )?;
                    let eh = TrunkExitHandle::new();
                    self.trunk_exit_handle = Some(Arc::clone(&eh));
                    (specs, Some(eh))
                } else {
                    (Vec::new(), None)
                };
                let tcfg = TrunkRelayConfig {
                    node_id: self.cfg.node_id.clone(),
                    ingress,
                    plain_mpls_ingress: prof.plain_mpls,
                    forward_peers,
                    initial_routes,
                    #[cfg(feature = "embedded-proxy")]
                    local_exit_circuits,
                    #[cfg(feature = "embedded-proxy")]
                    exit_handle,
                    mesh_heartbeat_interval: Duration::from_millis(500),
                    stop: Some(stop_bg),
                    quiet,
                };
                let h = thread::Builder::new()
                    .name(format!("node-trkr-{}", gen_id))
                    .spawn(move || {
                        let _ = run_trunk_relay(tcfg, switch_handle);
                    })
                    .map_err(|e| format!("spawn trunk_relay: {}", e))?;
                Ok(PipelineHandle {
                    gen_id,
                    profile_id: prof.profile_id.clone(),
                    mode: prof.mode,
                    local_backend: None,
                    companion_slot_id,
                    relay_bus: None,
                    ready_signal: None,
                    #[cfg(feature = "embedded-proxy")]
                    trunk_hub_handle: None,
                    effective_profile: Some(prof.clone()),
                    stop,
                    handle: Some(h),
                })
            }
            #[cfg(feature = "embedded-proxy")]
            ProfileMode::TrunkExitForward => {
                if prof.plain_mpls && self.cfg.caps.zone == crate::control::config::NodeZone::Cn {
                    return Err(format!(
                        "trunk_exit_forward profile '{}' forbids plain_mpls on CN zone node",
                        prof.profile_id
                    ));
                }
                let listen_addr = prof.listen_addr.ok_or_else(|| {
                    format!(
                        "trunk_exit_forward profile '{}' requires listen_addr",
                        prof.profile_id
                    )
                })?;
                let acl = build_acl_cfg(prof)?;
                let circuits =
                    build_exit_circuit_specs(&self.cfg, self.node_privkey, prof, channel_id, &acl)?;
                let server = build_server_cfg(
                    listen_addr,
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                    prof,
                    quiet,
                    stop_bg.clone(),
                );
                let exit_handle = TrunkExitHandle::new();
                self.trunk_exit_handle = Some(Arc::clone(&exit_handle));
                let tcfg = TrunkExitForwardConfig {
                    server,
                    circuits,
                    plain_mpls_ingress: prof.plain_mpls,
                    exit_handle: Some(exit_handle),
                    stop: Some(stop_bg),
                    quiet,
                };
                let h = thread::Builder::new()
                    .name(format!("node-trkf-{}", gen_id))
                    .spawn(move || {
                        let _ = run_trunk_exit_forward(tcfg, None);
                    })
                    .map_err(|e| format!("spawn trunk_exit_forward: {}", e))?;
                Ok(PipelineHandle {
                    gen_id,
                    profile_id: prof.profile_id.clone(),
                    mode: prof.mode,
                    local_backend: None,
                    companion_slot_id,
                    relay_bus: None,
                    ready_signal: None,
                    trunk_hub_handle: None,
                    effective_profile: Some(prof.clone()),
                    stop,
                    handle: Some(h),
                })
            }
            #[cfg(feature = "embedded-proxy")]
            ProfileMode::TrunkExitReverse => {
                let acl = build_acl_cfg(prof)?;
                let circuits =
                    build_exit_circuit_specs(&self.cfg, self.node_privkey, prof, channel_id, &acl)?;
                let mut anchors = Vec::new();
                if !prof.reverse_anchors.is_empty() {
                    for rid in &prof.reverse_anchors {
                        let peer = self.cfg.peers.get(rid).ok_or_else(|| {
                            format!(
                                "trunk_exit_reverse profile '{}' unknown anchor relay '{}'",
                                prof.profile_id, rid
                            )
                        })?;
                        if peer.plain_mpls
                            && (self.cfg.caps.zone == crate::control::config::NodeZone::Cn
                                || peer.caps.zone == crate::control::config::NodeZone::Cn)
                        {
                            return Err(format!(
                                "trunk_exit_reverse anchor '{}' forbids plain_mpls across CN zone",
                                rid
                            ));
                        }
                        let ep = peer.endpoint.ok_or_else(|| {
                            format!("trunk_exit_reverse anchor '{}' missing endpoint", rid)
                        })?;
                        let mut ccfg = build_client_cfg(
                            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                            ep,
                            prof,
                            quiet,
                            stop_bg.clone(),
                        );
                        if !peer.trunk_psk.is_empty() {
                            ccfg.psk = peer.trunk_psk.clone();
                        }
                        anchors.push(ReverseAnchorConfig {
                            relay_id: rid.clone(),
                            client: ccfg,
                            plain_mpls: peer.plain_mpls,
                        });
                    }
                } else {
                    let ep = self.resolve_profile_target(prof)?;
                    let rid = prof
                        .remote_peer
                        .clone()
                        .unwrap_or_else(|| "anchor".to_string());
                    let peer_plain = prof
                        .remote_peer
                        .as_ref()
                        .and_then(|pid| self.cfg.peers.get(pid))
                        .is_some_and(|p| p.plain_mpls);
                    let ccfg = build_client_cfg(
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                        ep,
                        prof,
                        quiet,
                        stop_bg.clone(),
                    );
                    anchors.push(ReverseAnchorConfig {
                        relay_id: rid,
                        client: ccfg,
                        plain_mpls: peer_plain,
                    });
                }
                let status = ReverseRehomingStatus::new(anchors[0].relay_id.clone());
                self.reverse_rehoming_status = Some(Arc::clone(&status));
                let exit_handle = TrunkExitHandle::new();
                self.trunk_exit_handle = Some(Arc::clone(&exit_handle));
                let hello_ms = (prof.anchor_loss_ms / 4).clamp(100, 500);
                let tcfg = TrunkExitReverseConfig {
                    node_id: self.cfg.node_id.clone(),
                    anchors,
                    circuits,
                    anchor_loss_timeout: Duration::from_millis(prof.anchor_loss_ms),
                    mesh_detach_timeout: Duration::from_millis(prof.mesh_detach_ms),
                    hello_retry_interval: Duration::from_millis(hello_ms),
                    exit_handle: Some(exit_handle),
                    stop: Some(stop_bg),
                    quiet,
                };
                let h = thread::Builder::new()
                    .name(format!("node-trkrv-{}", gen_id))
                    .spawn(move || {
                        let _ = run_trunk_exit_reverse_rehoming(tcfg, status, None);
                    })
                    .map_err(|e| format!("spawn trunk_exit_reverse: {}", e))?;
                Ok(PipelineHandle {
                    gen_id,
                    profile_id: prof.profile_id.clone(),
                    mode: prof.mode,
                    local_backend: None,
                    companion_slot_id,
                    relay_bus: None,
                    ready_signal: None,
                    trunk_hub_handle: None,
                    effective_profile: Some(prof.clone()),
                    stop,
                    handle: Some(h),
                })
            }
            #[cfg(not(feature = "embedded-proxy"))]
            ProfileMode::ProxyClient
            | ProfileMode::ProxyClientReverse
            | ProfileMode::ProxyServer
            | ProfileMode::ProxyServerReverse
            | ProfileMode::TrunkIngress
            | ProfileMode::TrunkExitForward
            | ProfileMode::TrunkExitReverse => {
                Err("embedded-proxy feature disabled in this build".to_string())
            }
        }
    }

    #[cfg(feature = "embedded-proxy")]
    fn spawn_trunk_ingress(
        &mut self,
        channel_id: &str,
        gen_id: u64,
        prof: &ProfileConfig,
        has_facade: bool,
    ) -> Result<PipelineHandle, String> {
        let anchor_addr = self.resolve_profile_target(prof)?;
        let quiet = self.cfg.quiet;
        let stop = Arc::new(AtomicBool::new(false));
        let mut tcp_forwards: Vec<TcpForwardRule> = Vec::with_capacity(prof.tcp_forwards.len());
        for raw_rule in &prof.tcp_forwards {
            tcp_forwards.push(parse_tcp_forward_rule(raw_rule)?);
        }
        let socks_listen = if has_facade {
            Some(pick_ephemeral_loopback_port()?)
        } else if let Some(addr) = prof.listen_addr {
            Some(addr)
        } else if tcp_forwards.is_empty() {
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 19548))
        } else {
            None
        };
        let label = prof.circuit_label.max(1);
        let intent_id = prof
            .intent_id
            .clone()
            .unwrap_or_else(|| channel_id.to_string());
        let a2lite = if prof.a2lite {
            let a2_psk = if !prof.a2lite_psk.is_empty() {
                prof.a2lite_psk.clone()
            } else if !prof.upstream_psk.is_empty() {
                prof.upstream_psk.clone()
            } else {
                prof.psk.clone()
            };
            let exit_id = prof
                .exit_peer
                .clone()
                .or_else(|| prof.remote_peer.clone())
                .unwrap_or_else(|| "exit".to_string());
            let peer_pk = self.cfg.peers.get(&exit_id).and_then(|p| p.pubkey);
            Some(A2LiteConfig {
                psk: a2_psk,
                local_node_sk: self.node_privkey,
                peer_node_pk: peer_pk,
                context: A2LiteContext {
                    intent_id: intent_id.clone(),
                    circuit_id: label,
                    ingress_id: self.cfg.node_id.clone(),
                    exit_id,
                    epoch: 0,
                },
                use_chacha: prof.a2lite_chacha,
            })
        } else {
            None
        };
        let max_up_bps = if prof.has_explicit_max_up_bps {
            prof.max_up_bps.max(prof.up_bps)
        } else {
            prof.up_bps
        }
        .max(1_000_000);
        let max_down_bps = if prof.has_explicit_max_down_bps {
            prof.max_down_bps.max(prof.down_bps)
        } else {
            prof.down_bps
        }
        .max(1_000_000);
        let spec = TrunkCircuitSpec {
            label,
            intent_id,
            weight: prof.intent_weight.max(1),
            socks_listen,
            tcp_forwards,
            min_up_bps: 5_000_000u64.min(max_up_bps).max(1_000_000),
            min_down_bps: 10_000_000u64.min(max_down_bps).max(1_000_000),
            max_up_bps,
            max_down_bps,
            proxy_mtu: prof.proxy_mtu,
            high_bdp: prof.high_bdp,
            a2lite,
        };

        let outer_psk = prof
            .remote_peer
            .as_ref()
            .and_then(|pid| self.cfg.peers.get(pid))
            .filter(|p| !p.trunk_psk.is_empty())
            .map(|p| p.trunk_psk.clone())
            .unwrap_or_else(|| prof.psk.clone());
        let resolved_scope = resolve_stun_scope(prof);
        let hub_key = TrunkHubKey::new(anchor_addr, resolved_scope, &outer_psk);
        let static_down_bps = u64::from(self.cfg.caps.static_bw_mbps).saturating_mul(1_000_000);
        let desired_trunk_up = max_up_bps;
        let desired_trunk_down = static_down_bps.max(max_down_bps).max(1_000_000);

        // 严格按 (锚点 Relay, stun_scope, outer_psk) 复用唯一跨境外层 SRTP 干线（多意图零重连热挂载！）
        let hub_handle = if let Some(existing) = self.trunk_ingress_hubs.get(&hub_key) {
            existing
                .handle
                .raise_trunk_budget(desired_trunk_up, desired_trunk_down);
            Arc::clone(&existing.handle)
        } else {
            let hub_stop = Arc::new(AtomicBool::new(false));
            let mut outer_client = build_client_cfg(
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                anchor_addr,
                prof,
                quiet,
                Arc::clone(&hub_stop),
            );
            outer_client.psk = outer_psk;
            let hub_handle = TrunkIngressHandle::new();
            let tcfg = TrunkIngressConfig {
                node_id: self.cfg.node_id.clone(),
                outer_client,
                trunk_up_bps: desired_trunk_up,
                trunk_down_bps: desired_trunk_down,
                initial_circuits: Vec::new(),
                stop: Some(Arc::clone(&hub_stop)),
                quiet,
            };
            let handle_bg = Arc::clone(&hub_handle);
            let thread = thread::Builder::new()
                .name(format!("node-trki-{}", gen_id))
                .spawn(move || {
                    let _ = run_trunk_ingress(tcfg, handle_bg);
                })
                .map_err(|e| format!("spawn trunk_ingress hub: {}", e))?;
            self.trunk_ingress_hubs.insert(
                hub_key.clone(),
                TrunkIngressRuntime {
                    handle: Arc::clone(&hub_handle),
                    stop: hub_stop,
                    thread: Some(thread),
                },
            );
            hub_handle
        };

        let (instance_id, ready_sig) = hub_handle.attach_circuit_with_id(spec);
        Ok(PipelineHandle {
            gen_id,
            profile_id: prof.profile_id.clone(),
            mode: prof.mode,
            local_backend: socks_listen,
            companion_slot_id: None,
            relay_bus: None,
            ready_signal: Some(ready_sig),
            trunk_hub_handle: Some((hub_key, hub_handle, label, instance_id)),
            effective_profile: Some(prof.clone()),
            stop,
            handle: None,
        })
    }
}

impl Drop for NodeDaemon {
    fn drop(&mut self) {
        self.shutdown_all();
    }
}

/// 将 L1.5 有界动态运行覆写安全应用至静态白名单 Profile（带宽受本地上限钳制）。
pub fn apply_runtime_overrides(
    base: &ProfileConfig,
    ov: Option<&RuntimeOverrides>,
) -> ProfileConfig {
    let mut out = base.clone();
    let Some(ov) = ov else {
        return out;
    };
    if let Some(h) = ov.high_bdp {
        out.high_bdp = h;
    }
    if let Some(up) = ov.up_bps {
        let cap = if base.has_explicit_max_up_bps {
            out.max_up_bps.max(base.up_bps)
        } else {
            base.up_bps.max(out.max_up_bps)
        }
        .max(1_000_000);
        let clamped = up.clamp(1_000_000, cap);
        out.up_bps = clamped;
        out.max_up_bps = clamped;
        out.has_explicit_max_up_bps = true;
    }
    if let Some(down) = ov.down_bps {
        let cap = if base.has_explicit_max_down_bps {
            out.max_down_bps.max(base.down_bps)
        } else {
            base.down_bps.max(out.max_down_bps)
        }
        .max(1_000_000);
        let clamped = down.clamp(1_000_000, cap);
        out.down_bps = clamped;
        out.max_down_bps = clamped;
        out.has_explicit_max_down_bps = true;
    }
    if let Some(lh) = ov.lane_hunt {
        out.lane_hunt = lh;
    }
    if let Some(p) = ov.lane_probes {
        out.lane_probes = (p as usize).clamp(2, 32);
    }
    if let Some(r) = ov.lane_rounds {
        out.lane_rounds = (r as usize).clamp(1, 8);
    }
    if let Some(rot) = ov.rotate_interval_secs {
        out.rotate_interval_secs = rot;
    }
    out
}

fn build_lane_hunt(prof: &ProfileConfig) -> LaneHuntConfig {
    LaneHuntConfig {
        enabled: prof.lane_hunt,
        probes: if prof.lane_probes == 0 {
            DEFAULT_LANE_PROBES
        } else {
            prof.lane_probes
        },
        max_rounds: if prof.lane_rounds == 0 {
            DEFAULT_LANE_ROUNDS
        } else {
            prof.lane_rounds
        },
        target_rtt_ms: 0,
        degrade_cooldown_secs: DEFAULT_LANE_DEGRADE_COOLDOWN_SECS,
    }
    .normalized()
}

fn resolve_stun_scope(prof: &ProfileConfig) -> Option<String> {
    match prof.stun_scope.as_deref() {
        Some("") => None,
        Some(s) => Some(s.to_string()),
        None => Some(prof.profile_id.clone()),
    }
}

fn is_same_exit_effective_profile(a: &ProfileConfig, b: &ProfileConfig) -> bool {
    a.profile_id == b.profile_id
        && a.mode == b.mode
        && a.listen_addr == b.listen_addr
        && a.remote_peer == b.remote_peer
        && a.backend_addr == b.backend_addr
        && a.target_addr == b.target_addr
        && a.stun_scope == b.stun_scope
        && a.high_bdp == b.high_bdp
        && a.up_bps == b.up_bps
        && a.down_bps == b.down_bps
        && a.max_up_bps == b.max_up_bps
        && a.max_down_bps == b.max_down_bps
        && a.has_explicit_max_up_bps == b.has_explicit_max_up_bps
        && a.has_explicit_max_down_bps == b.has_explicit_max_down_bps
        && a.lane_hunt == b.lane_hunt
        && a.lane_probes == b.lane_probes
        && a.lane_rounds == b.lane_rounds
        && a.rotate_interval_secs == b.rotate_interval_secs
        && a.rotate_max_bytes == b.rotate_max_bytes
        && a.workers == b.workers
        && a.wan_mtu == b.wan_mtu
        && a.udp_batch == b.udp_batch
        && a.cipher == b.cipher
        && a.dtls_min_version == b.dtls_min_version
        && a.proxy_mtu == b.proxy_mtu
        && a.acl_allow == b.acl_allow
        && a.acl_deny == b.acl_deny
        && a.allow_private == b.allow_private
        && a.outbound_ipv4_only == b.outbound_ipv4_only
        && a.companion == b.companion
        && a.psk == b.psk
        && a.upstream_psk == b.upstream_psk
        && a.a2lite == b.a2lite
        && a.a2lite_psk == b.a2lite_psk
        && a.a2lite_chacha == b.a2lite_chacha
        && a.circuit_label == b.circuit_label
        && a.trunk_routes == b.trunk_routes
        && a.trunk_circuits == b.trunk_circuits
        && a.trunk_forward_peers == b.trunk_forward_peers
        && a.reverse_anchors == b.reverse_anchors
        && a.tcp_forwards == b.tcp_forwards
        && a.plain_mpls == b.plain_mpls
}

#[cfg(feature = "embedded-proxy")]
fn build_acl_cfg(prof: &ProfileConfig) -> Result<AclConfig, String> {
    let mut allow = Vec::with_capacity(prof.acl_allow.len());
    for raw in &prof.acl_allow {
        allow.push(AclRule::parse(raw)?);
    }
    let mut deny = Vec::with_capacity(prof.acl_deny.len());
    for raw in &prof.acl_deny {
        deny.push(AclRule::parse(raw)?);
    }
    Ok(AclConfig {
        allow,
        deny,
        reject_private: !prof.allow_private,
        outbound_ipv4_only: prof.outbound_ipv4_only,
    })
}

fn build_client_cfg(
    listen_addr: SocketAddr,
    server_addr: SocketAddr,
    prof: &ProfileConfig,
    quiet: bool,
    stop: Arc<AtomicBool>,
) -> ClientConfig {
    ClientConfig {
        listen_addr,
        server_addr,
        psk: prof.psk.clone(),
        stun_scope: resolve_stun_scope(prof),
        cipher_pref: prof.cipher,
        dtls_decoy: true,
        dtls_min_version: prof.dtls_min_version,
        rotate_interval_secs: prof.rotate_interval_secs,
        rotate_max_bytes: prof.rotate_max_bytes,
        rotate_cooldown_secs: DEFAULT_ROTATE_COOLDOWN_SECS,
        workers: 1,
        max_sessions: 4096,
        wan_mtu: prof.wan_mtu,
        udp_batch: prof.udp_batch,
        retry_ms: 300,
        max_retries: 8,
        keepalive_secs: 5,
        idle_timeout_secs: DEFAULT_IDLE_TIMEOUT_SECS,
        stats_interval_secs: 0,
        lane_hunt: build_lane_hunt(prof),
        telemetry: TelemetryConfig::default(),
        quiet,
        stop: Some(stop),
    }
}

fn build_server_cfg(
    listen_addr: SocketAddr,
    backend_addr: SocketAddr,
    prof: &ProfileConfig,
    quiet: bool,
    stop: Arc<AtomicBool>,
) -> ServerConfig {
    ServerConfig {
        listen_addr,
        backend_addr,
        psk: prof.psk.clone(),
        stun_scope: resolve_stun_scope(prof),
        cipher_pref: prof.cipher,
        dtls_required: true,
        dtls_min_version: prof.dtls_min_version,
        workers: prof.workers.max(1),
        max_sessions: 4096,
        wan_mtu: prof.wan_mtu,
        udp_batch: prof.udp_batch,
        idle_timeout_secs: DEFAULT_IDLE_TIMEOUT_SECS,
        stats_interval_secs: 0,
        wire_audit_file: None,
        telemetry: TelemetryConfig::default(),
        quiet,
        stop: Some(stop),
    }
}

#[cfg(feature = "embedded-proxy")]
fn pick_ephemeral_loopback_port() -> Result<SocketAddr, String> {
    let l = StdTcpListener::bind("127.0.0.1:0")
        .map_err(|e| format!("allocate ephemeral loopback port: {}", e))?;
    l.local_addr()
        .map_err(|e| format!("read ephemeral loopback port: {}", e))
}

fn pick_ephemeral_udp_loopback() -> Result<SocketAddr, String> {
    let u = std::net::UdpSocket::bind("127.0.0.1:0")
        .map_err(|e| format!("allocate ephemeral loopback udp port: {}", e))?;
    u.local_addr()
        .map_err(|e| format!("read ephemeral loopback udp port: {}", e))
}

fn wait_local_backend_ready(addr: SocketAddr, timeout: Duration) -> Result<Duration, String> {
    let deadline = Instant::now() + timeout;
    loop {
        match probe_local_socks5(addr, Duration::from_millis(250)) {
            Ok(d) => return Ok(d),
            Err(e) => {
                if Instant::now() >= deadline {
                    // 回退检查普通 TCP 端口可达（兼容非 SOCKS5 伴生探活场景）
                    return probe_local_tcp(addr, Duration::from_millis(200)).map_err(|_| e);
                }
                thread::sleep(Duration::from_millis(25));
            }
        }
    }
}

#[allow(dead_code)]
pub fn run_reverse_entry_helper(cfg: ReverseEntryConfig) -> std::io::Result<()> {
    run_reverse_entry(cfg)
}

/// 解析 `TrunkRelay` 静态标签路由配置：
/// - `<in_label>=<fwd|rev>:<peer_id>:<out_label>[:<weight>]`
/// - `<in_label>=local[:<weight>]`
fn parse_label_route_spec(raw: &str) -> Result<LabelRoute, String> {
    let (lhs, rhs) = raw
        .trim()
        .split_once('=')
        .ok_or_else(|| {
            format!(
                "invalid trunk_route '{}' (expected in_label=fwd|rev:peer:out_label[:weight] or in_label=local[:weight])",
                raw
            )
        })?;
    let in_label: u32 = lhs
        .trim()
        .parse()
        .map_err(|_| format!("invalid in_label in trunk_route '{}'", raw))?;
    let parts: Vec<&str> = rhs.split(':').map(str::trim).collect();
    if matches!(
        parts.first().map(|s| s.to_ascii_lowercase()).as_deref(),
        Some("local") | Some("local_exit")
    ) {
        if parts.len() > 2 {
            return Err(format!(
                "invalid local trunk_route '{}' (expected local[:weight])",
                raw
            ));
        }
        let weight: u16 = if parts.len() == 2 {
            parts[1]
                .parse::<u16>()
                .map_err(|_| format!("invalid weight in trunk_route '{}'", raw))?
                .max(1)
        } else {
            1
        };
        return Ok(LabelRoute {
            in_label,
            next_hop: LabelNextHop::LocalExit,
            weight,
        });
    }
    if parts.len() < 3 || parts.len() > 4 {
        return Err(format!(
            "invalid trunk_route '{}' (expected fwd|rev:peer_id:out_label[:weight])",
            raw
        ));
    }
    let peer_id = parts[1].to_string();
    if peer_id.is_empty() {
        return Err(format!("empty peer_id in trunk_route '{}'", raw));
    }
    let out_label: u32 = parts[2]
        .parse()
        .map_err(|_| format!("invalid out_label in trunk_route '{}'", raw))?;
    let weight: u16 = if parts.len() == 4 {
        parts[3]
            .parse::<u16>()
            .map_err(|_| format!("invalid weight in trunk_route '{}'", raw))?
            .max(1)
    } else {
        1
    };
    let next_hop = match parts[0].to_ascii_lowercase().as_str() {
        "fwd" | "forward" => LabelNextHop::ForwardTrunk { peer_id, out_label },
        "rev" | "reverse" => LabelNextHop::ReversePeer { peer_id, out_label },
        other => {
            return Err(format!(
                "unknown trunk_route direction '{}' in '{}' (expected fwd or rev)",
                other, raw
            ));
        }
    };
    Ok(LabelRoute {
        in_label,
        next_hop,
        weight,
    })
}

/// 构造 `TrunkExitForward` / `TrunkExitReverse` 的每 label A2-Lite 电路规格列表。
///
/// 配置格式：`trunk_circuits = ["<label>[:<intent_id>[:<ingress_id>]]", ...]`；
/// 若 `trunk_circuits` 与 `circuit_label` 均未显式配置（均为 0/空），则进入纯按需动态建路模式
/// （收到合法双签 `CircuitSetupReq` 时零重启自动热挂载，无需预写任何意图列表！）。
#[cfg(feature = "embedded-proxy")]
fn build_exit_circuit_specs(
    cfg: &NodeConfig,
    node_privkey: Option<[u8; 32]>,
    prof: &ProfileConfig,
    channel_id: &str,
    acl: &AclConfig,
) -> Result<Vec<TrunkExitCircuitSpec>, String> {
    let raw_entries: Vec<(u32, String, String)> = if !prof.trunk_circuits.is_empty() {
        let mut out = Vec::with_capacity(prof.trunk_circuits.len());
        for spec in &prof.trunk_circuits {
            let parts: Vec<&str> = spec.split(':').map(str::trim).collect();
            let label: u32 = parts[0]
                .parse()
                .map_err(|_| format!("invalid label in trunk_circuits '{}'", spec))?;
            let intent_id = parts
                .get(1)
                .filter(|s| !s.is_empty())
                .map(|s| (*s).to_string())
                .unwrap_or_else(|| format!("label-{}", label));
            let ingress_id = parts
                .get(2)
                .filter(|s| !s.is_empty())
                .map(|s| (*s).to_string())
                .or_else(|| prof.ingress_peer.clone())
                .unwrap_or_default();
            out.push((label, intent_id, ingress_id));
        }
        out
    } else if prof.circuit_label > 0 {
        let label = prof.circuit_label;
        let intent_id = prof
            .intent_id
            .clone()
            .unwrap_or_else(|| channel_id.to_string());
        let ingress_id = prof.ingress_peer.clone().unwrap_or_default();
        vec![(label, intent_id, ingress_id)]
    } else {
        Vec::new()
    };

    let mut specs = Vec::with_capacity(raw_entries.len());
    for (label, intent_id, ingress_id) in raw_entries {
        specs.push(build_single_exit_circuit_spec(
            cfg,
            node_privkey,
            prof,
            label,
            &intent_id,
            &ingress_id,
            0,
            acl,
        ));
    }
    Ok(specs)
}

#[cfg(feature = "embedded-proxy")]
#[allow(clippy::too_many_arguments)]
fn build_single_exit_circuit_spec(
    cfg: &NodeConfig,
    node_privkey: Option<[u8; 32]>,
    prof: &ProfileConfig,
    label: u32,
    intent_id: &str,
    ingress_id: &str,
    epoch: u64,
    acl: &AclConfig,
) -> TrunkExitCircuitSpec {
    let a2_psk = if !prof.a2lite_psk.is_empty() {
        prof.a2lite_psk.clone()
    } else if !prof.upstream_psk.is_empty() {
        prof.upstream_psk.clone()
    } else {
        prof.psk.clone()
    };
    let a2lite = if prof.a2lite {
        let peer_pk = if ingress_id.is_empty() {
            None
        } else {
            cfg.peers.get(ingress_id).and_then(|p| p.pubkey)
        };
        Some(A2LiteConfig {
            psk: a2_psk,
            local_node_sk: node_privkey,
            peer_node_pk: peer_pk,
            context: A2LiteContext {
                intent_id: intent_id.to_string(),
                circuit_id: label,
                ingress_id: ingress_id.to_string(),
                exit_id: cfg.node_id.clone(),
                epoch,
            },
            use_chacha: prof.a2lite_chacha,
        })
    } else {
        None
    };
    TrunkExitCircuitSpec {
        label,
        max_up_bps: prof.max_up_bps,
        max_down_bps: prof.max_down_bps,
        acl: acl.clone(),
        proxy_mtu: prof.proxy_mtu,
        high_bdp: prof.high_bdp,
        a2lite,
    }
}
