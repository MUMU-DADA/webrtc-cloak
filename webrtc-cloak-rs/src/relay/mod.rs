//! 原生单进程零回环中继模式（`webrtc-cloak relay`）。
//!
//! 支持四种出站中继形态及不断网 `SIGHUP` 热切换（`--hot-config`）：
//! - `passthrough`：零解密 L4 UDP 透传中继（零加解密、零 PSK 依赖，支持 IPv6↔IPv4 双栈直通与 `recvmmsg`/`sendmmsg` 批量转发）；
//! - `bypass`：入站终止 DTLS 1.3 + SRTP，出站零封装 UDP + 带外认证 ICE STUN ECMP 抽卡；
//! - `cloak`：入站终止 Leg 1 并同进程 L1 缓存直连二跳 DTLS 1.3 + SRTP 隧道；
//! - `reverse`：公网被动会合 NAT 后反向出口的零回环中继；
//! - 热切换（`--hot-config` + `SIGHUP`）：支持不关闭主监听套接字、过渡期 `AB` 双模引流排空，实现 `cloak ↔ passthrough ↔ bypass` 与上游目标零丢包切换。

mod passthrough;
#[cfg(test)]
mod tests;
mod worker;

pub(crate) use self::passthrough::PassthroughTable;
pub use self::passthrough::{PassthroughConfig, PassthroughSlot};
use self::worker::run_relay_worker;
pub(crate) use self::worker::RelayEgress;
use crate::bypass::BypassConfig;
use crate::client::ClientConfig;
use crate::constants::outer_udp_hdr_len;
use crate::constants::PortableAtomicU64 as AtomicU64;
use crate::hot_reload::RelayHotConfig;
use crate::protocol::{build_dimpl_config_pool_for, detect_cpu_accel};
use crate::server::{SeenTxidCache, ServerConfig, SharedV4Registry};
use crate::telemetry::TelemetryHub;
use crate::udp_batch::format_udp_batch_mode;
use mio::Waker;
use std::cell::Cell;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

/// 多 Worker（`SO_REUSEPORT`）零锁纪元屏障指令集合。
///
/// `CtrlCoordinator` 通过 `RelayBarrierBus::apply_and_wait` 广播指令并唤醒全部 `N` 个 Worker，
/// 必须等齐全部 `N` 个 Worker 应用完毕并回报 `epoch` 后才允许对外签发 `PREPARE_ACK` / `COMMIT_ACK`，
/// 彻底消除多核窗口期撕裂，同时数据面快路径 0 锁、0 原子争用。
#[derive(Clone)]
#[allow(dead_code)]
pub enum RelayBarrierOp {
    /// 挂载 2PC `PREPARED` 预热槽位（按 `slot.slot_id` 支持同端口多独立链路并发与零歧义预热）。
    StagePassthrough(PassthroughSlot),
    /// 原子将默认槽位的 `staging` 翻转为 `active`，存量旧流继续排空。
    CommitStaging,
    /// 原子将指定通道槽位的 `staging` 翻转为 `active`，其他通道零影响。
    CommitSlot(String),
    /// 2PC `ABORT` 回滚并释放默认槽位未提交的 `staging`。
    AbortStaging,
    /// 2PC `ABORT` 回滚并释放指定通道槽位未提交的 `staging`，其他通道零影响。
    AbortSlot(String),
    /// 移除/停用指定通道槽位（存量五元组继续自然排空，新首包不再匹配）。
    RemoveSlot(String),
    /// 直接更新指定通道的 `active` 槽位（支持着色首包校验与反探测静默丢弃）。
    SetActiveSlot(PassthroughSlot),
    /// 应用完整中继模式/目标热切（`passthrough <-> cloak <-> bypass`）。
    HotSwitch(RelayHotConfig),
}

struct RelayBarrierInner {
    wakers: Vec<Option<Arc<Waker>>>,
    registered: usize,
    current_op: Option<(u64, RelayBarrierOp)>,
    acked_epoch: u64,
    acked_count: usize,
}

/// 跨 Worker `mio::Waker` 强一致纪元屏障总线。
pub struct RelayBarrierBus {
    epoch: AtomicU64,
    worker_count: usize,
    inner: Mutex<RelayBarrierInner>,
    ack_cv: Condvar,
}

impl RelayBarrierBus {
    pub fn new(worker_count: usize) -> Arc<Self> {
        let n = worker_count.max(1);
        Arc::new(Self {
            epoch: AtomicU64::new(0),
            worker_count: n,
            inner: Mutex::new(RelayBarrierInner {
                wakers: vec![None; n],
                registered: 0,
                current_op: None,
                acked_epoch: 0,
                acked_count: 0,
            }),
            ack_cv: Condvar::new(),
        })
    }

    #[inline]
    #[allow(dead_code)]
    pub fn worker_count(&self) -> usize {
        self.worker_count
    }

    #[inline]
    #[allow(dead_code)]
    pub fn current_epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }

    pub fn register_worker(&self, worker_id: usize, waker: Arc<Waker>) {
        if let Ok(mut guard) = self.inner.lock() {
            if worker_id < guard.wakers.len() {
                if guard.wakers[worker_id].is_none() {
                    guard.registered += 1;
                }
                guard.wakers[worker_id] = Some(waker);
                self.ack_cv.notify_all();
            }
        }
    }

    /// 等待所有 `N` 个 Worker 均注册好 `mio::Waker`（用于启动或测试同步）。
    pub fn wait_all_registered(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let Ok(mut guard) = self.inner.lock() else {
            return false;
        };
        while guard.registered < self.worker_count {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return false;
            }
            let Ok((g, _)) = self.ack_cv.wait_timeout(guard, rem) else {
                return false;
            };
            guard = g;
        }
        true
    }

    /// 推送新纪元指令、唤醒全部 `N` 个 Worker，并阻塞等待全部 `N` 个 Worker 确认完成。
    pub fn apply_and_wait(&self, op: RelayBarrierOp, timeout: Duration) -> Result<u64, String> {
        let deadline = Instant::now() + timeout;
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| "relay barrier mutex poisoned".to_string())?;
        // 确保全员已上线注册 Waker
        while guard.registered < self.worker_count {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err(format!(
                    "relay barrier timed out waiting for workers ({}/{})",
                    guard.registered, self.worker_count
                ));
            }
            let (g, _) = self
                .ack_cv
                .wait_timeout(guard, rem)
                .map_err(|_| "relay barrier wait error".to_string())?;
            guard = g;
        }
        let next_epoch = self.epoch.load(Ordering::Relaxed) + 1;
        guard.current_op = Some((next_epoch, op));
        guard.acked_epoch = next_epoch;
        guard.acked_count = 0;
        self.epoch.store(next_epoch, Ordering::Release);
        let wakers: Vec<Arc<Waker>> = guard.wakers.iter().filter_map(|w| w.clone()).collect();
        drop(guard);

        for w in wakers {
            let _ = w.wake();
        }

        let mut guard = self
            .inner
            .lock()
            .map_err(|_| "relay barrier mutex poisoned".to_string())?;
        while guard.acked_epoch == next_epoch && guard.acked_count < self.worker_count {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err(format!(
                    "relay barrier epoch={} timed out ({}/{} workers acked)",
                    next_epoch, guard.acked_count, self.worker_count
                ));
            }
            let (g, _) = self
                .ack_cv
                .wait_timeout(guard, rem)
                .map_err(|_| "relay barrier wait error".to_string())?;
            guard = g;
        }
        Ok(next_epoch)
    }

    pub(crate) fn fetch_op(&self, after_epoch: u64) -> Option<(u64, RelayBarrierOp)> {
        if self.epoch.load(Ordering::Acquire) <= after_epoch {
            return None;
        }
        let guard = self.inner.lock().ok()?;
        let (ep, op) = guard.current_op.as_ref()?;
        if *ep > after_epoch {
            Some((*ep, op.clone()))
        } else {
            None
        }
    }

    pub(crate) fn ack_worker(&self, epoch: u64) {
        if let Ok(mut guard) = self.inner.lock() {
            if guard.acked_epoch == epoch {
                guard.acked_count += 1;
                if guard.acked_count >= self.worker_count {
                    self.ack_cv.notify_all();
                }
            }
        }
    }
}

thread_local! {
    pub(super) static RELAY_QUIET: Cell<bool> = const { Cell::new(false) };
}

/// 中继节点出站侧（Leg 2）传输模式配置。
#[derive(Clone)]
pub enum RelayUpstreamConfig {
    /// 零解密 L4 UDP 透传中继（零加解密、零 PSK，客户端与出口端到端直连 DTLS 1.3 + SRTP）。
    Passthrough(PassthroughConfig),
    /// 零封装原始 UDP 直通 + 带外认证 ICE STUN 多候选 ECMP 选路与黑洞自愈。
    Bypass(BypassConfig),
    /// 完整二跳 DTLS 1.3 + SRTP 伪装隧道（同进程 L1 缓存直连解密→再加密，零回环）。
    Cloak(ClientConfig),
    /// 反向会合二跳 DTLS 1.3 + SRTP 隧道（公网监听等待 NAT 后反向出口主动连入，零回环内存直连）。
    Reverse(ServerConfig),
}

/// 原生单进程零回环中继节点配置（`webrtc-cloak relay`）。
#[derive(Clone)]
pub struct RelayConfig {
    pub ingress: ServerConfig,
    pub upstream: RelayUpstreamConfig,
    /// 可选热切换配置文件路径（收到 `SIGHUP` 或 `reload_trigger` 时原子读取并无感热切模式/目标）。
    pub hot_config_path: Option<String>,
    /// 可选测试/嵌入式代码触发热重载信号（生产 CLI 通过 Unix `SIGHUP` 自动触发）。
    pub reload_trigger: Option<Arc<AtomicBool>>,
    /// 是否在 `cloak`/`bypass` 模式下默认允许未通过入站 PSK 的 STUN 报文自动落入透传表（用于双模共存）。
    pub passthrough_fallback: bool,
}

pub(super) fn log(worker_id: usize, msg: &str) {
    if !RELAY_QUIET.with(|q| q.get()) {
        println!("[relay-rs#{}] {}", worker_id, msg);
    }
}

/// 启动原生单进程零回环中继（支持单线程或 `SO_REUSEPORT` 多工作线程）。
pub fn run_relay(cfg: RelayConfig) -> std::io::Result<()> {
    let initial_slot = match &cfg.upstream {
        RelayUpstreamConfig::Passthrough(p) if !cfg.ingress.psk.is_empty() => {
            let vk = crate::protocol::derive_stun_scope_key_for(
                &cfg.ingress.psk,
                cfg.ingress.listen_addr.port(),
                cfg.ingress.stun_scope.as_deref(),
                false,
            );
            Some(PassthroughSlot::colored("cli-default", p.target_addr, vk))
        }
        _ => None,
    };
    run_relay_with_bus(cfg, None, initial_slot)
}

/// 启动带 `RelayBarrierBus` 跨 Worker 纪元屏障与 `PassthroughSlot` 首包着色的中继。
pub fn run_relay_with_bus(
    mut cfg: RelayConfig,
    barrier_bus: Option<Arc<RelayBarrierBus>>,
    initial_slot: Option<PassthroughSlot>,
) -> std::io::Result<()> {
    if matches!(cfg.upstream, RelayUpstreamConfig::Reverse(_)) && cfg.ingress.workers > 1 {
        if !cfg.ingress.quiet {
            eprintln!("[relay-rs] WARN: --upstream-mode reverse runs in single-thread rendezvous mode; clamping --workers to 1.");
        }
        cfg.ingress.workers = 1;
    }
    let workers = cfg.ingress.workers.max(1);
    let cpu = detect_cpu_accel();
    let ingress_dtls_pool = if matches!(cfg.upstream, RelayUpstreamConfig::Passthrough(_)) {
        None
    } else {
        Some(build_dimpl_config_pool_for(
            cfg.ingress.cipher_pref,
            &cpu,
            false,
            cfg.ingress.wan_mtu,
            outer_udp_hdr_len(cfg.ingress.listen_addr),
        ))
    };
    let (role, egress_dtls_pool, upstream_summary) = match &cfg.upstream {
        RelayUpstreamConfig::Passthrough(p) => (
            "relay-passthrough",
            None,
            format!(
                "passthrough(zero-crypto L4 UDP -> {}, max_sessions={})",
                p.target_addr, p.max_sessions
            ),
        ),
        RelayUpstreamConfig::Bypass(b) => {
            let lh_desc = if b.lane_hunt.enabled {
                let tgt = if b.lane_hunt.target_rtt_ms == 0 {
                    "auto".to_string()
                } else {
                    format!("{}ms", b.lane_hunt.target_rtt_ms)
                };
                format!(
                    "on(probes={},rounds={},target={},cooldown={}s)",
                    b.lane_hunt.probes,
                    b.lane_hunt.max_rounds,
                    tgt,
                    b.lane_hunt.degrade_cooldown_secs
                )
            } else {
                "off".to_string()
            };
            (
                "relay-bypass",
                None,
                format!(
                    "bypass(raw-udp+stun-ecmp -> {}, lane_hunt={})",
                    b.server_addr, lh_desc
                ),
            )
        }
        RelayUpstreamConfig::Cloak(c) => {
            let pool = build_dimpl_config_pool_for(
                c.cipher_pref,
                &cpu,
                true,
                c.wan_mtu,
                outer_udp_hdr_len(c.server_addr),
            );
            let lh_desc = if c.lane_hunt.enabled {
                format!(
                    "on(probes={},rounds={})",
                    c.lane_hunt.probes, c.lane_hunt.max_rounds
                )
            } else {
                "off".to_string()
            };
            (
                "relay-cloak",
                Some(pool),
                format!(
                    "cloak(dtls-{}, cipher={:?} -> {}, lane_hunt={})",
                    c.dtls_min_version.as_str(),
                    c.cipher_pref,
                    c.server_addr,
                    lh_desc
                ),
            )
        }
        RelayUpstreamConfig::Reverse(r) => {
            let pool = build_dimpl_config_pool_for(
                r.cipher_pref,
                &cpu,
                false,
                r.wan_mtu,
                outer_udp_hdr_len(r.listen_addr),
            );
            (
                "relay-reverse",
                Some(pool),
                format!(
                    "reverse(dtls-{}, cipher={:?} <- listen {})",
                    r.dtls_min_version.as_str(),
                    r.cipher_pref,
                    r.listen_addr
                ),
            )
        }
    };

    let seen_txids = Arc::new(Mutex::new(SeenTxidCache::new()));
    let registry = Arc::new(SharedV4Registry::new(workers));
    let telemetry = TelemetryHub::start(
        role,
        &cfg.ingress.telemetry,
        workers,
        cfg.ingress.wan_mtu,
        cfg.ingress.quiet,
        cfg.ingress.stop.clone(),
    );

    if !cfg.ingress.quiet {
        let hot_desc = cfg.hot_config_path.as_deref().unwrap_or("off");
        println!(
            "[relay-rs] zero-loopback CPU arch={} hw_accel=[{}] recommended={} workers={} ingress={} upstream={} udp_batch={} hot_config={}",
            cpu.arch,
            cpu.features.join(", "),
            cpu.recommended.name(),
            workers,
            cfg.ingress.listen_addr,
            upstream_summary,
            format_udp_batch_mode(cfg.ingress.udp_batch),
            hot_desc,
        );
    }
    #[cfg(not(target_os = "linux"))]
    if workers > 1 {
        eprintln!("[relay-rs] WARN: SO_REUSEPORT UDP hash load-balancing is Linux-specific.");
    }

    if workers == 1 {
        let res = run_relay_worker(
            0,
            cfg,
            false,
            ingress_dtls_pool,
            egress_dtls_pool,
            seen_txids,
            registry,
            telemetry.clone(),
            barrier_bus,
            initial_slot,
        );
        if let Some(ref th) = telemetry {
            th.shutdown();
        }
        return res;
    }

    let mut handles = Vec::with_capacity(workers - 1);
    for wid in 1..workers {
        let mut c = cfg.clone();
        c.ingress.wire_audit_file = None;
        let in_dp = ingress_dtls_pool.clone();
        let out_dp = egress_dtls_pool.clone();
        let cache = Arc::clone(&seen_txids);
        let reg = Arc::clone(&registry);
        let tel = telemetry.clone();
        let bus = barrier_bus.clone();
        let slot = initial_slot.clone();
        handles.push(thread::spawn(move || {
            if let Err(e) =
                run_relay_worker(wid, c, true, in_dp, out_dp, cache, reg, tel, bus, slot)
            {
                eprintln!("[relay-rs#{}] error: {}", wid, e);
            }
        }));
    }
    let res = run_relay_worker(
        0,
        cfg,
        true,
        ingress_dtls_pool,
        egress_dtls_pool,
        seen_txids,
        registry,
        telemetry.clone(),
        barrier_bus,
        initial_slot,
    );
    for h in handles {
        let _ = h.join();
    }
    if let Some(ref th) = telemetry {
        th.shutdown();
    }
    res
}
