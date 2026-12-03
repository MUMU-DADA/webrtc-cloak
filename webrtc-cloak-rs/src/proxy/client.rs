//! 内嵌类 Hy2 代理客户端（`webrtc-cloak proxy --client`）。
//!
//! 在单一 `mio::Poll` 事件循环中融合：
//! - 外层 `ClientWorker`（DTLS 1.3 + Dual-SSRC SRTP + Lane Hunt + 0ms MBB + 1-RTT 迁移）；
//! - 内层 `quinn-proto` Sans-IO 状态机（No-op 加密 + Brutal 拥塞控制 + RFC 9221 Datagram）；
//! - 本地 SOCKS5 代理（TCP CONNECT + UDP ASSOCIATE，零侵入对接 本地透明代理客户端）；
//! - 可重复的本地 L4 TCP 端口转发（`--tcp-forward 127.0.0.1:19443=198.51.100.10:443`）；
//! - 原生 Make-Before-Break 不断网热切换（`--hot-config <PATH>` + `SIGHUP`）：
//!   不关闭本地监听端口，并行预热新外层+内层 QUIC 隧道，就绪后原子切流，旧隧道活跃 TCP 流继续无感排空至自然结束，预热失败自动回滚零影响。

use super::brutal::{BrutalConfig, BrutalRateHandle};
use super::proto::{
    canonicalize_ip, decode_udp_datagram, encode_udp_datagrams, encode_udp_stream_frame,
    try_decode_udp_stream_frame, CtrlHello, TargetAddr, TcpForwardRule, UdpFragReassembler,
    CTRL_CAP_UDP_STREAM, CTRL_HELLO_LEN, STREAM_CMD_TCP, STREAM_CMD_UDP, STREAM_STATUS_ACL_DENIED,
    STREAM_STATUS_OK,
};
use super::quic_crypto::{
    build_a2lite_quic_client_config, build_endpoint_config_for_a2lite, build_quic_client_config,
    build_transport_config_with_windows, compute_inner_quic_mtu, compute_proxy_quic_windows,
    A2LiteConfig, ProxyQuicWindows, DEFAULT_QUIC_IDLE_TIMEOUT_SECS,
};
use super::udp_fec::{
    DeliveredUdpPkt, UdpFecReceiver, UdpFecSender, CTRL_CAP_UDP_FEC, FEC_DGRAM_MAGIC,
};
use super::{
    log, make_udp_socket, proxy_quic_peer_addr, proxy_tunnel_key, FineTimer, PROXY_QUIET,
    PROXY_TIMER_TOKEN,
};
use crate::client::{ClientConfig, ClientWorker, REV_BACKEND_TOK_BASE};
use crate::constants::{
    enable_tcp_keepalive, is_transient_socket_err, outer_udp_hdr_len, tune_high_bdp_tcp_stream,
    worker_udp_write_buf_len, SharedPoll, LISTEN_TOKEN, MIO_EVENTS_CAP, SOCK_BUF_4MIB,
    TELEMETRY_DEFAULT_INTERVAL_SECS, WAKE_TOKEN, WORKER_QUIET_STOP_POLL_MS,
};
#[cfg(unix)]
use crate::constants::{RELOAD_PIPE_TOKEN, SHUTDOWN_PIPE_TOKEN};
use crate::hot_reload::{load_proxy_client_hot_config, read_psk_file, resolve_host_port};
#[cfg(unix)]
use crate::protocol::drain_reload_pipe;
use crate::protocol::{
    build_dimpl_config_pool_for, detect_cpu_accel, is_shutdown_requested, rand_u32,
    register_reload_poll, register_shutdown_poll, take_reload_requested, CpuAccelInfo,
};
use crate::server::{SeenTxidCache, ServerConfig, ServerHook, ServerWorker, SharedV4Registry};
use crate::telemetry::TelemetryHub;
use crate::udp_batch::{format_udp_batch_mode, is_udp_batch_active, UdpSendBatch};
use bytes::{Bytes, BytesMut};
use mio::event::Event as MioEvent;
use mio::net::{TcpListener, TcpStream, UdpSocket as MioUdpSocket};
use mio::{Events, Interest, Poll, Token};
use quinn_proto::{
    Connection, ConnectionHandle, DatagramEvent, Dir, Endpoint, EndpointEvent, Event as QuicEvent,
    FinishError, ReadError, StreamEvent, StreamId, VarInt, WriteError,
};
use std::collections::{HashMap, VecDeque};
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// 客户端本地 SOCKS5 / L4 转发 / 套接字在 `mio::Poll` 中的令牌基址（与 `ClientWorker` 严格隔离）。
const PROXY_CLIENT_TOK_BASE: usize = REV_BACKEND_TOK_BASE;
const SOCKS_ACCEPT_TOK: Token = Token(PROXY_CLIENT_TOK_BASE);
const FWD_ACCEPT_BASE: usize = PROXY_CLIENT_TOK_BASE + 1;
const DYN_TOK_BASE: usize = PROXY_CLIENT_TOK_BASE + 256;

/// 单次事件循环每条流最多搬运字节数（RX QUIC->TCP 读预算；TX TCP->QUIC 仍按单视频帧整形边界分批喂入）。
const STREAM_IO_BUDGET: usize = 256 * 1024;
/// 单次 `drive()` 刷包最大报文数上限（对齐 quinn-proto 2ms Pacer 突发容量与 32 包 sendmmsg 批处理）。
const MAX_QUIC_TRANSMITS_PER_PASS: usize = 128;
/// `--proxy-high-bdp` 高 BDP 模式下的单次 `drive()` 刷包上限（对齐 quinn-proto MAX_BURST_SIZE=256）。
const HIGH_BDP_MAX_QUIC_TRANSMITS_PER_PASS: usize = 256;
/// 单次 `drive()` 内最多连续流水线化的整形视频帧轮次（严格逐帧排空短尾包后再喂下一帧，零帧间黏连）。
const MAX_VIDEO_FRAME_ROUNDS_PER_PASS: usize = 16;
/// `--proxy-high-bdp` 高 BDP 模式下的单次 `drive()` 最大视频帧轮次。
const HIGH_BDP_MAX_VIDEO_FRAME_ROUNDS_PER_PASS: usize = 32;
/// 建连等待队列最长容忍时长（秒）。
const PENDING_OPEN_TIMEOUT: Duration = Duration::from_secs(5);
/// 内层 QUIC 握手 + `CtrlHello` 协商超时（秒，防止 `idle_timeout = 0` 下 Initial 退避长达 32 分钟）。
const QUIC_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// 内层 QUIC 断线后重拨退避（毫秒）。
const QUIC_RECONNECT_BACKOFF: Duration = Duration::from_millis(300);
/// 热切换预热备用隧道默认超时时间（秒），超时未完成则自动回滚、不影响现网主隧道。
const DEFAULT_HOT_SWITCH_TIMEOUT_SECS: u64 = 12;
/// 热切换切流后旧隧道活跃 TCP 流最长排空宽限时间（秒）。
const HOT_SWITCH_DRAIN_CAP_SECS: u64 = 60;
/// 最多允许并发存在的热切换令牌槽数量（含主槽、备槽与排空旧槽）。
const MAX_HOT_SWITCH_CLIENT_SLOTS: usize = 8;

/// 内嵌类 Hy2 代理客户端配置（`webrtc-cloak proxy --client`）。
#[derive(Clone)]
pub struct ProxyClientConfig {
    pub client: ClientConfig,
    /// 可选本地 SOCKS5 监听地址（TCP + UDP Associate），`None` 表示关闭 SOCKS5。
    pub socks_listen: Option<SocketAddr>,
    /// 可选固定 L4 TCP 端口转发列表（例如 `127.0.0.1:19443=198.51.100.10:443`）。
    pub tcp_forwards: Vec<TcpForwardRule>,
    /// 期望上行带宽（bit/s），协商后写入客户端 Brutal 控制器。
    pub up_bps: u64,
    /// 期望下行带宽（bit/s），通过 Control Stream 通知服务端 Brutal 控制器。
    pub down_bps: u64,
    /// 可选内层 QUIC MTU 覆盖（字节，`None` 默认收敛至 1200B 对齐 WebRTC/Hy2 伪装包长）。
    pub proxy_mtu: Option<u16>,
    /// 启用高 BDP / 大内存吞吐优化（按带宽动态放大内层 QUIC 窗口 + 每流 64KiB 用户态预读缓冲；默认关闭以兼顾低内存路由器）。
    pub high_bdp: bool,
    /// 可选热切换配置文件路径（收到 `SIGHUP` 或 `reload_trigger` 时原子读取并执行 Make-Before-Break 热切换）。
    pub hot_config_path: Option<String>,
    /// 可选测试/嵌入式代码触发热重载信号（生产 CLI 通过 Unix `SIGHUP` 自动触发）。
    pub reload_trigger: Option<Arc<AtomicBool>>,
    /// Make-Before-Break 热切换预热握手超时（秒，`0` 默认 12 秒）。
    pub hot_switch_timeout_secs: u64,
}

/// 反向内嵌类 Hy2 代理入口客户端配置（`webrtc-cloak proxy --client --reverse`）。
///
/// 被动监听公网 UDP 端口等待 NAT 后方的 `proxy --server --reverse` 主动反连，
/// 在本机提供 SOCKS5 与 `--tcp-forward` 入口，零回环直驱内层 No-op QUIC + Brutal。
#[derive(Clone)]
pub struct ReverseProxyClientConfig {
    pub server: ServerConfig,
    pub socks_listen: Option<SocketAddr>,
    pub tcp_forwards: Vec<TcpForwardRule>,
    pub up_bps: u64,
    pub down_bps: u64,
    /// 可选内层 QUIC MTU 覆盖（字节，`None` 默认收敛至 1200B 对齐 WebRTC/Hy2 伪装包长）。
    pub proxy_mtu: Option<u16>,
    /// 启用高 BDP / 大内存吞吐优化（默认关闭）。
    pub high_bdp: bool,
}

enum ClientOuter<'a> {
    Forward {
        worker: &'a mut ClientWorker,
        tunnel_key: SocketAddr,
    },
    Reverse {
        worker: &'a mut ServerWorker,
        flow_addr: Option<SocketAddr>,
    },
    Trunk {
        tx: &'a mut dyn FnMut(&[u8], Instant),
        ready: bool,
    },
}

impl ClientOuter<'_> {
    #[inline]
    fn is_ready(&self) -> bool {
        match self {
            ClientOuter::Forward { worker, tunnel_key } => {
                worker.ready_upstream_tok(*tunnel_key).is_some()
            }
            ClientOuter::Reverse { flow_addr, .. } => flow_addr.is_some(),
            ClientOuter::Trunk { ready, .. } => *ready,
        }
    }

    #[inline]
    fn send_single(&mut self, pkt: &[u8], now: Instant) {
        match self {
            ClientOuter::Forward { worker, tunnel_key } => {
                worker.send_uplink_single(*tunnel_key, pkt, now);
            }
            ClientOuter::Reverse { worker, flow_addr } => {
                if let Some(fa) = *flow_addr {
                    worker.deliver_downlink_single(fa, pkt, now);
                }
            }
            ClientOuter::Trunk { tx, .. } => {
                tx(pkt, now);
            }
        }
    }
}

enum ClientTcpState {
    SocksGreeting {
        rx: Vec<u8>,
        tx: Vec<u8>,
        tx_pos: usize,
    },
    SocksRequest {
        rx: Vec<u8>,
    },
    /// 等待内层 QUIC 连接就绪后再打开对应 Stream。
    WaitQuicReady {
        target: TargetAddr,
        is_socks5: bool,
        early_data: Vec<u8>,
        created_at: Instant,
    },
    /// 已发送 `[STREAM_CMD_TCP, target]`，等待服务端返回 1 字节状态码。
    WaitServerReply {
        tunnel_id: u64,
        stream_id: StreamId,
        is_socks5: bool,
        pending_to_quic: Vec<u8>,
        q_pos: usize,
        tcp_eof: bool,
    },
    /// 全双工字节透传中。
    Relaying {
        tunnel_id: u64,
        stream_id: StreamId,
        pending_to_quic: Vec<u8>,
        q_pos: usize,
        /// 仅在 `--proxy-high-bdp` 下启用：64KiB 用户态读缓冲，按原视频帧边界切分减少 TCP read() 系统调用。
        tcp_rx_cache: Vec<u8>,
        tcp_rx_pos: usize,
        pending_to_tcp: Vec<u8>,
        t_pos: usize,
        tcp_eof: bool,
        quic_eof: bool,
    },
    /// SOCKS5 错误应答刷完即关。
    FlushAndClose {
        tx: Vec<u8>,
        tx_pos: usize,
    },
    /// SOCKS5 UDP ASSOCIATE 控制连接（按 RFC 1928 §7 保活，TCP 断开即销毁对应 UDP 套接字）。
    SocksUdpCtrl {
        session_id: u32,
        tx: Vec<u8>,
        tx_pos: usize,
    },
}

struct ClientTcpConn {
    stream: TcpStream,
    interest: Interest,
    state: ClientTcpState,
}

struct ClientUdpSession {
    udp_tok: Token,
    sock: MioUdpSocket,
    expected_ip: Option<IpAddr>,
    client_peer: Option<SocketAddr>,
    quic_stream: Option<(u64, StreamId)>,
    rx_buf: Vec<u8>,
    pending_to_quic: Vec<u8>,
    q_pos: usize,
}

struct InnerQuicConn {
    handle: ConnectionHandle,
    conn: Connection,
    rate_handle: Arc<BrutalRateHandle>,
    created_at: Instant,
    established: bool,
    ctrl_stream: Option<StreamId>,
    ctrl_rx: Vec<u8>,
    ctrl_negotiated: bool,
    udp_stream_cap: bool,
    udp_fec_cap: bool,
    fec_tx: UdpFecSender,
    fec_rx: UdpFecReceiver,
    ctrl_sent_rates: (u64, u64),
    server_max_up_bps: Option<u64>,
    pending_rate_sync: Option<(u64, u64)>,
    /// True once the previous video-frame-shaped TCP->QUIC uplink burst has drained its tail packet.
    burst_drained: bool,
    burst_bytes_rem: usize,
    burst_started_at: Instant,
}

/// 单个逻辑隧道（对应一对独立的 `ClientWorker` + `quinn_proto::Endpoint/Connection`）。
struct QuicTunnel {
    id: u64,
    endpoint: Endpoint,
    brutal_cfg: Arc<BrutalConfig>,
    quic_client_cfg: quinn_proto::ClientConfig,
    up_bps: u64,
    down_bps: u64,
    inner_mtu: u16,
    high_bdp: bool,
    is_a2lite: bool,
    quic_windows: ProxyQuicWindows,
    quic: Option<InnerQuicConn>,
    last_quic_attempt: Option<Instant>,
    rx_queue: VecDeque<BytesMut>,
    rx_slab: BytesMut,
    pending_close_tx: VecDeque<Vec<u8>>,
    tx_batch: Option<UdpSendBatch>,
    more_tx_pending: bool,
    had_ready_outer: bool,
    last_outer_epoch: u64,
}

impl QuicTunnel {
    #[allow(clippy::too_many_arguments)]
    fn new(
        id: u64,
        outer_addr: SocketAddr,
        wan_mtu: usize,
        proxy_mtu: Option<u16>,
        high_bdp: bool,
        udp_batch: usize,
        up_bps: u64,
        down_bps: u64,
        a2lite: Option<A2LiteConfig>,
    ) -> Self {
        let outer_hdr = outer_udp_hdr_len(outer_addr);
        let inner_mtu = compute_inner_quic_mtu(wan_mtu, outer_hdr, proxy_mtu);
        let ep_cfg = build_endpoint_config_for_a2lite(inner_mtu, a2lite.as_ref());
        let endpoint = Endpoint::new(Arc::new(ep_cfg), None, true, None);
        let brutal_cfg = Arc::new(BrutalConfig::new(up_bps / 8).with_high_bdp(high_bdp));
        let quic_windows = compute_proxy_quic_windows(high_bdp, up_bps.max(down_bps));
        let transport = build_transport_config_with_windows(
            inner_mtu,
            Arc::clone(&brutal_cfg),
            DEFAULT_QUIC_IDLE_TIMEOUT_SECS,
            None,
            quic_windows,
        );
        let is_a2lite = a2lite.is_some();
        let quic_client_cfg = match a2lite {
            Some(a2) => build_a2lite_quic_client_config(transport, a2),
            None => build_quic_client_config(transport),
        };
        let wbuf_len = worker_udp_write_buf_len(wan_mtu);
        let tx_batch =
            is_udp_batch_active(udp_batch).then(|| UdpSendBatch::new(udp_batch, wbuf_len));
        Self {
            id,
            endpoint,
            brutal_cfg,
            quic_client_cfg,
            up_bps,
            down_bps,
            inner_mtu,
            high_bdp,
            is_a2lite,
            quic_windows,
            quic: None,
            last_quic_attempt: None,
            rx_queue: VecDeque::with_capacity(64),
            rx_slab: BytesMut::with_capacity(64 * 1024),
            pending_close_tx: VecDeque::with_capacity(8),
            tx_batch,
            more_tx_pending: false,
            had_ready_outer: false,
            last_outer_epoch: 0,
        }
    }

    fn ensure_quic_conn(&mut self, outer_ready: bool, now: Instant) {
        if self.quic.is_some() || !outer_ready {
            return;
        }
        if let Some(last) = self.last_quic_attempt {
            if now.saturating_duration_since(last) < QUIC_RECONNECT_BACKOFF {
                return;
            }
        }
        self.last_quic_attempt = Some(now);
        match self.endpoint.connect(
            now,
            self.quic_client_cfg.clone(),
            proxy_quic_peer_addr(),
            "cloak-proxy.internal",
        ) {
            Ok((handle, conn)) => {
                let rate_handle = self.brutal_cfg.take_last_rate_handle();
                self.quic = Some(InnerQuicConn {
                    handle,
                    conn,
                    rate_handle,
                    created_at: now,
                    established: false,
                    ctrl_stream: None,
                    ctrl_rx: Vec::with_capacity(CTRL_HELLO_LEN + 4),
                    ctrl_negotiated: false,
                    udp_stream_cap: false,
                    udp_fec_cap: false,
                    fec_tx: UdpFecSender::new(),
                    fec_rx: UdpFecReceiver::new(),
                    ctrl_sent_rates: (0, 0),
                    server_max_up_bps: None,
                    pending_rate_sync: None,
                    burst_drained: true,
                    burst_bytes_rem: 0,
                    burst_started_at: now,
                });
            }
            Err(e) => {
                log(
                    "proxy-client",
                    &format!("inner QUIC connect error: {:?}", e),
                );
            }
        }
    }
}

/// 持有主隧道、预热备隧道与旧流排空隧道集合，确保与 `tcp_conns` 等字段在 Rust 借用检查中完全正交。
struct TunnelPool {
    primary: QuicTunnel,
    standby: Option<QuicTunnel>,
    draining: Vec<QuicTunnel>,
}

impl TunnelPool {
    #[inline]
    fn get(&self, tid: u64) -> Option<&QuicTunnel> {
        if self.primary.id == tid {
            return Some(&self.primary);
        }
        if let Some(ref s) = self.standby {
            if s.id == tid {
                return Some(s);
            }
        }
        self.draining.iter().find(|d| d.id == tid)
    }

    #[inline]
    fn get_mut(&mut self, tid: u64) -> Option<&mut QuicTunnel> {
        if self.primary.id == tid {
            return Some(&mut self.primary);
        }
        if let Some(ref mut s) = self.standby {
            if s.id == tid {
                return Some(s);
            }
        }
        self.draining.iter_mut().find(|d| d.id == tid)
    }
}

pub(crate) struct ProxyClientEngine {
    poll: SharedPoll,
    tunnels: TunnelPool,
    next_tunnel_id: u64,
    rx_dispatch_tunnel_id: u64,
    proxy_mtu: Option<u16>,
    socks_listener: Option<TcpListener>,
    fwd_listeners: Vec<(Token, TcpListener, TargetAddr)>,
    next_dyn_tok: usize,
    tcp_conns: HashMap<Token, ClientTcpConn>,
    tok_by_stream: HashMap<(u64, StreamId), Token>,
    pending_open_toks: VecDeque<Token>,
    next_udp_session_id: u32,
    udp_sessions: HashMap<u32, ClientUdpSession>,
    udp_sess_by_tok: HashMap<Token, u32>,
    udp_sess_by_stream: HashMap<(u64, StreamId), u32>,
    udp_reassembler: UdpFragReassembler,
    next_frag_id: u16,
    deferred_tcp_reads: VecDeque<Token>,
    deferred_udp_reads: VecDeque<u32>,
    deferred_quic_reads: VecDeque<(u64, StreamId)>,
    fair_udp_first: bool,
    tx_scratch: Vec<u8>,
    io_buf: Vec<u8>,
    udp_buf: Vec<u8>,
    scratch_fec_dgrams: Vec<Bytes>,
    scratch_mirror_buf: Vec<u8>,
    scratch_fec_delivered: Vec<DeliveredUdpPkt>,
    scratch_udp_tx_pkt: Vec<u8>,
    scratch_resp_buf: Vec<u8>,
    scratch_quic_events: Vec<QuicEvent>,
    total_streams_opened: u64,
    total_udp_tx: u64,
    total_udp_rx: u64,
}

impl ProxyClientEngine {
    fn new(poll: SharedPoll, cfg: &ProxyClientConfig) -> std::io::Result<Self> {
        Self::new_common(
            poll,
            cfg.client.server_addr,
            cfg.client.wan_mtu,
            cfg.proxy_mtu,
            cfg.high_bdp,
            cfg.client.udp_batch,
            cfg.socks_listen,
            &cfg.tcp_forwards,
            cfg.up_bps,
            cfg.down_bps,
            None,
        )
    }

    fn new_reverse(poll: SharedPoll, cfg: &ReverseProxyClientConfig) -> std::io::Result<Self> {
        Self::new_common(
            poll,
            cfg.server.listen_addr,
            cfg.server.wan_mtu,
            cfg.proxy_mtu,
            cfg.high_bdp,
            cfg.server.udp_batch,
            cfg.socks_listen,
            &cfg.tcp_forwards,
            cfg.up_bps,
            cfg.down_bps,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new_for_trunk(
        poll: SharedPoll,
        outer_addr: SocketAddr,
        wan_mtu: usize,
        proxy_mtu: Option<u16>,
        high_bdp: bool,
        socks_listen: Option<SocketAddr>,
        tcp_forwards: &[TcpForwardRule],
        up_bps: u64,
        down_bps: u64,
        a2lite: Option<A2LiteConfig>,
    ) -> std::io::Result<Self> {
        Self::new_common(
            poll,
            outer_addr,
            wan_mtu,
            proxy_mtu,
            high_bdp,
            0,
            socks_listen,
            tcp_forwards,
            up_bps,
            down_bps,
            a2lite,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn new_common(
        poll: SharedPoll,
        outer_addr: SocketAddr,
        wan_mtu: usize,
        proxy_mtu: Option<u16>,
        high_bdp: bool,
        udp_batch: usize,
        socks_listen: Option<SocketAddr>,
        tcp_forwards: &[TcpForwardRule],
        up_bps: u64,
        down_bps: u64,
        a2lite: Option<A2LiteConfig>,
    ) -> std::io::Result<Self> {
        let primary = QuicTunnel::new(
            1, outer_addr, wan_mtu, proxy_mtu, high_bdp, udp_batch, up_bps, down_bps, a2lite,
        );

        let socks_listener = if let Some(addr) = socks_listen {
            let mut l = TcpListener::bind(addr)?;
            poll.registry()
                .register(&mut l, SOCKS_ACCEPT_TOK, Interest::READABLE)?;
            Some(l)
        } else {
            None
        };

        let mut fwd_listeners = Vec::with_capacity(tcp_forwards.len());
        for (idx, rule) in tcp_forwards.iter().enumerate() {
            if idx >= 250 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "too many --tcp-forward rules (max 250)",
                ));
            }
            let tok = Token(FWD_ACCEPT_BASE + idx);
            let mut l = TcpListener::bind(rule.listen)?;
            poll.registry().register(&mut l, tok, Interest::READABLE)?;
            fwd_listeners.push((tok, l, rule.target.clone()));
        }

        Ok(Self {
            poll,
            tunnels: TunnelPool {
                primary,
                standby: None,
                draining: Vec::new(),
            },
            next_tunnel_id: 2,
            rx_dispatch_tunnel_id: 1,
            proxy_mtu,
            socks_listener,
            fwd_listeners,
            next_dyn_tok: 0,
            tcp_conns: HashMap::with_capacity(64),
            tok_by_stream: HashMap::with_capacity(64),
            pending_open_toks: VecDeque::with_capacity(16),
            next_udp_session_id: 1,
            udp_sessions: HashMap::with_capacity(16),
            udp_sess_by_tok: HashMap::with_capacity(16),
            udp_sess_by_stream: HashMap::with_capacity(16),
            udp_reassembler: UdpFragReassembler::default(),
            next_frag_id: 1,
            deferred_tcp_reads: VecDeque::with_capacity(32),
            deferred_udp_reads: VecDeque::with_capacity(32),
            deferred_quic_reads: VecDeque::with_capacity(32),
            fair_udp_first: false,
            tx_scratch: Vec::with_capacity(2048),
            io_buf: vec![0u8; 64 * 1024],
            udp_buf: vec![0u8; 65_536],
            scratch_fec_dgrams: Vec::with_capacity(64),
            scratch_mirror_buf: Vec::with_capacity(2048),
            scratch_fec_delivered: Vec::with_capacity(32),
            scratch_udp_tx_pkt: Vec::with_capacity(2048),
            scratch_resp_buf: Vec::with_capacity(256),
            scratch_quic_events: Vec::with_capacity(32),
            total_streams_opened: 0,
            total_udp_tx: 0,
            total_udp_rx: 0,
        })
    }

    #[inline]
    fn primary_id(&self) -> u64 {
        self.tunnels.primary.id
    }

    #[inline]
    fn primary_inner_mtu(&self) -> u16 {
        self.tunnels.primary.inner_mtu
    }

    #[inline]
    fn primary_up_bps(&self) -> u64 {
        self.tunnels.primary.up_bps
    }

    #[inline]
    fn primary_down_bps(&self) -> u64 {
        self.tunnels.primary.down_bps
    }

    #[inline]
    fn primary_high_bdp(&self) -> bool {
        self.tunnels.primary.high_bdp
    }

    #[inline]
    fn primary_quic_windows(&self) -> ProxyQuicWindows {
        self.tunnels.primary.quic_windows
    }

    #[inline]
    fn is_primary_ready(&self) -> bool {
        self.tunnels
            .primary
            .quic
            .as_ref()
            .is_some_and(|q| q.established && q.ctrl_negotiated)
    }

    #[inline]
    fn set_rx_dispatch_tunnel(&mut self, tid: u64) {
        self.rx_dispatch_tunnel_id = tid;
    }

    #[allow(clippy::too_many_arguments)]
    fn start_standby(
        &mut self,
        outer_addr: SocketAddr,
        wan_mtu: usize,
        high_bdp: bool,
        udp_batch: usize,
        up_bps: u64,
        down_bps: u64,
    ) -> u64 {
        let tid = self.next_tunnel_id;
        self.next_tunnel_id = self.next_tunnel_id.wrapping_add(1).max(1);
        self.tunnels.standby = Some(QuicTunnel::new(
            tid,
            outer_addr,
            wan_mtu,
            self.proxy_mtu,
            high_bdp,
            udp_batch,
            up_bps,
            down_bps,
            None,
        ));
        tid
    }

    #[inline]
    fn is_standby_ready(&self) -> bool {
        self.tunnels
            .standby
            .as_ref()
            .and_then(|s| s.quic.as_ref())
            .is_some_and(|q| q.established && q.ctrl_negotiated)
    }

    fn abort_standby(&mut self) {
        self.tunnels.standby = None;
    }

    #[inline]
    fn active_stream_count_for(&self, tid: u64) -> usize {
        self.tok_by_stream.keys().filter(|(t, _)| *t == tid).count()
    }

    #[inline]
    fn has_draining_quic(&self, tid: u64) -> bool {
        self.tunnels
            .draining
            .iter()
            .find(|d| d.id == tid)
            .is_some_and(|d| d.quic.is_some())
    }

    /// 原子提升预热就绪的备隧道为主隧道；返回 `(old_primary_id, old_active_stream_count)`。
    fn promote_standby(&mut self) -> Option<(u64, usize)> {
        let new_primary = self.tunnels.standby.take()?;
        let old_primary = std::mem::replace(&mut self.tunnels.primary, new_primary);
        let old_id = old_primary.id;
        self.rx_dispatch_tunnel_id = self.tunnels.primary.id;
        let remaining = self.active_stream_count_for(old_id);
        if remaining > 0 {
            self.tunnels.draining.push(old_primary);
        }
        // 立即将排队等待建流的连接切换到新主隧道
        let pending: Vec<Token> = self.pending_open_toks.drain(..).collect();
        for tok in pending {
            if !self.try_open_stream_for_tok(tok) && self.tcp_conns.contains_key(&tok) {
                self.pending_open_toks.push_back(tok);
            }
        }
        Some((old_id, remaining))
    }

    fn drop_draining_tunnel(&mut self, tid: u64) {
        self.reset_quic_conn(tid, "draining tunnel retired");
        self.tunnels.draining.retain(|d| d.id != tid);
    }

    fn alloc_dyn_token(&mut self) -> Token {
        let span = (usize::MAX - 8).saturating_sub(DYN_TOK_BASE).max(1);
        loop {
            let off = self.next_dyn_tok;
            self.next_dyn_tok = (self.next_dyn_tok + 1) % span;
            let tok = Token(DYN_TOK_BASE + off);
            if !self.tcp_conns.contains_key(&tok) && !self.udp_sess_by_tok.contains_key(&tok) {
                return tok;
            }
        }
    }

    /// 外层 `ClientWorker` 解密下行的 SRTP 数据包后零回环直递本方法（从 64KiB Slab 切分，消除二次拷贝）。
    #[inline]
    pub(crate) fn on_tunnel_datagram(&mut self, payload: &[u8]) {
        if !payload.is_empty() {
            if let Some(t) = self.tunnels.get_mut(self.rx_dispatch_tunnel_id) {
                let bm = super::carve_bytes_mut(&mut t.rx_slab, payload);
                t.rx_queue.push_back(bm);
            }
        }
    }

    fn reset_quic_conn(&mut self, tid: u64, reason: &str) {
        if let Some(t) = self.tunnels.get_mut(tid) {
            if let Some(mut old) = t.quic.take() {
                let now = Instant::now();
                if !old.conn.is_closed() {
                    old.conn
                        .close(now, VarInt::from_u32(0), Bytes::from_static(b"reset"));
                }
                if !reason.starts_with("outer tunnel") && reason != "shutdown" {
                    self.tx_scratch.clear();
                    if let Some(tr) = old.conn.poll_transmit(now, 1, &mut self.tx_scratch) {
                        if tr.size > 0 && t.pending_close_tx.len() < 16 {
                            t.pending_close_tx
                                .push_back(self.tx_scratch[..tr.size].to_vec());
                        }
                    }
                }
                while let Some(ep_ev) = old.conn.poll_endpoint_events() {
                    let _ = t.endpoint.handle_event(old.handle, ep_ev);
                }
                if !old.conn.is_drained() {
                    let _ = t
                        .endpoint
                        .handle_event(old.handle, EndpointEvent::drained());
                }
                log(
                    "proxy-client",
                    &format!("inner QUIC#{} closed ({})", tid, reason),
                );
            }
        }
        // 仅关闭绑定在指定 QUIC 隧道上的 TCP 流（绝不影响热切换后新主隧道或其他排空隧道！）
        let dead_keys: Vec<(u64, StreamId)> = self
            .tok_by_stream
            .keys()
            .copied()
            .filter(|(t, _)| *t == tid)
            .collect();
        for key in dead_keys {
            if let Some(tok) = self.tok_by_stream.remove(&key) {
                self.close_tcp_conn(tok);
            }
        }
        // 解绑挂在该隧道上的 UDP 双向流，允许本地存活 UDP 会话在重连/切流后自动重建新流
        self.udp_sess_by_stream.retain(|(t, _), _| *t != tid);
        for sess in self.udp_sessions.values_mut() {
            if sess.quic_stream.is_some_and(|(t, _)| t == tid) {
                sess.quic_stream = None;
                sess.rx_buf.clear();
                sess.pending_to_quic.clear();
                sess.q_pos = 0;
            }
        }
    }

    fn update_tcp_interest(&mut self, tok: Token, want: Interest) {
        if let Some(c) = self.tcp_conns.get_mut(&tok) {
            if c.interest != want {
                c.interest = want;
                let _ = self.poll.registry().reregister(&mut c.stream, tok, want);
            }
        }
    }

    #[inline]
    fn finish_or_reset_send(conn: &mut Connection, stream_id: StreamId) {
        if let Err(FinishError::Stopped(code)) = conn.send_stream(stream_id).finish() {
            let _ = conn.send_stream(stream_id).reset(code);
        }
    }

    fn close_tcp_conn(&mut self, tok: Token) {
        self.close_tcp_conn_inner(tok, true);
    }

    fn close_tcp_conn_clean(&mut self, tok: Token) {
        self.close_tcp_conn_inner(tok, false);
    }

    fn close_tcp_conn_inner(&mut self, tok: Token, reset_quic: bool) {
        let Some(mut c) = self.tcp_conns.remove(&tok) else {
            return;
        };
        let _ = self.poll.registry().deregister(&mut c.stream);
        match c.state {
            ClientTcpState::WaitQuicReady { .. } => {
                self.pending_open_toks.retain(|&t| t != tok);
            }
            ClientTcpState::WaitServerReply {
                tunnel_id,
                stream_id,
                ..
            }
            | ClientTcpState::Relaying {
                tunnel_id,
                stream_id,
                ..
            } => {
                self.tok_by_stream.remove(&(tunnel_id, stream_id));
                if reset_quic {
                    if let Some(t) = self.tunnels.get_mut(tunnel_id) {
                        if let Some(ref mut q) = t.quic {
                            let _ = q.conn.send_stream(stream_id).reset(VarInt::from_u32(0));
                            let _ = q.conn.recv_stream(stream_id).stop(VarInt::from_u32(0));
                        }
                    }
                }
            }
            ClientTcpState::SocksUdpCtrl { session_id, .. } => {
                self.deferred_udp_reads.retain(|&id| id != session_id);
                if let Some(ref mut q) = self.tunnels.primary.quic {
                    q.fec_tx.remove_session(session_id);
                    q.fec_rx.remove_session(session_id);
                }
                if let Some(mut sess) = self.udp_sessions.remove(&session_id) {
                    self.udp_sess_by_tok.remove(&sess.udp_tok);
                    let _ = self.poll.registry().deregister(&mut sess.sock);
                    if let Some((u_tid, u_sid)) = sess.quic_stream.take() {
                        self.udp_sess_by_stream.remove(&(u_tid, u_sid));
                        if reset_quic {
                            if let Some(ref mut q) =
                                self.tunnels.get_mut(u_tid).and_then(|t| t.quic.as_mut())
                            {
                                let _ = q.conn.send_stream(u_sid).reset(VarInt::from_u32(0));
                                let _ = q.conn.recv_stream(u_sid).stop(VarInt::from_u32(0));
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    fn handle_local_event(&mut self, ev: &MioEvent, now: Instant) {
        let tok = ev.token();
        if tok == SOCKS_ACCEPT_TOK {
            self.accept_socks();
            return;
        }
        if tok.0 >= FWD_ACCEPT_BASE && tok.0 < DYN_TOK_BASE {
            let idx = tok.0 - FWD_ACCEPT_BASE;
            self.accept_forward(idx, now);
            return;
        }
        if let Some(&sess_id) = self.udp_sess_by_tok.get(&tok) {
            self.handle_local_udp_readable(sess_id);
            return;
        }
        if self.tcp_conns.contains_key(&tok) {
            if ev.is_error() {
                self.close_tcp_conn(tok);
                return;
            }
            if ev.is_writable() {
                self.handle_tcp_writable(tok);
            }
            if ev.is_readable() && self.tcp_conns.contains_key(&tok) {
                self.handle_tcp_readable(tok, now);
            }
        }
    }

    fn accept_socks(&mut self) {
        let mut accepted = Vec::new();
        if let Some(ref listener) = self.socks_listener {
            let mut transient_errs = 0usize;
            while accepted.len() < 256 {
                match listener.accept() {
                    Ok((stream, _)) => accepted.push(stream),
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(e) if is_transient_socket_err(&e) && transient_errs < 64 => {
                        transient_errs += 1;
                        continue;
                    }
                    Err(_) => break,
                }
            }
        }
        for mut stream in accepted {
            let _ = stream.set_nodelay(true);
            enable_tcp_keepalive(&stream);
            tune_high_bdp_tcp_stream(&stream, self.tunnels.primary.high_bdp);
            let tok = self.alloc_dyn_token();
            if self
                .poll
                .registry()
                .register(&mut stream, tok, Interest::READABLE)
                .is_err()
            {
                continue;
            }
            self.tcp_conns.insert(
                tok,
                ClientTcpConn {
                    stream,
                    interest: Interest::READABLE,
                    state: ClientTcpState::SocksGreeting {
                        rx: Vec::with_capacity(32),
                        tx: Vec::new(),
                        tx_pos: 0,
                    },
                },
            );
        }
    }

    fn accept_forward(&mut self, idx: usize, now: Instant) {
        let mut accepted = Vec::new();
        let target = if let Some((_, ref listener, ref tgt)) = self.fwd_listeners.get(idx) {
            let mut transient_errs = 0usize;
            while accepted.len() < 256 {
                match listener.accept() {
                    Ok((stream, _)) => accepted.push(stream),
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(e) if is_transient_socket_err(&e) && transient_errs < 64 => {
                        transient_errs += 1;
                        continue;
                    }
                    Err(_) => break,
                }
            }
            tgt.clone()
        } else {
            return;
        };
        for mut stream in accepted {
            let _ = stream.set_nodelay(true);
            enable_tcp_keepalive(&stream);
            tune_high_bdp_tcp_stream(&stream, self.tunnels.primary.high_bdp);
            let tok = self.alloc_dyn_token();
            if self
                .poll
                .registry()
                .register(&mut stream, tok, Interest::READABLE)
                .is_err()
            {
                continue;
            }
            self.tcp_conns.insert(
                tok,
                ClientTcpConn {
                    stream,
                    interest: Interest::READABLE,
                    state: ClientTcpState::WaitQuicReady {
                        target: target.clone(),
                        is_socks5: false,
                        early_data: Vec::new(),
                        created_at: now,
                    },
                },
            );
            if !self.try_open_stream_for_tok(tok) && !self.pending_open_toks.contains(&tok) {
                self.pending_open_toks.push_back(tok);
            }
        }
    }

    fn try_open_stream_for_tok(&mut self, tok: Token) -> bool {
        let ready = self
            .tunnels
            .primary
            .quic
            .as_ref()
            .is_some_and(|q| q.established);
        if !ready {
            return false;
        }
        let Some(conn_entry) = self.tcp_conns.get_mut(&tok) else {
            return true;
        };
        let (target, is_socks5, early_data) = match &mut conn_entry.state {
            ClientTcpState::WaitQuicReady {
                target,
                is_socks5,
                early_data,
                ..
            } => (target.clone(), *is_socks5, std::mem::take(early_data)),
            _ => return true,
        };
        let primary_id = self.tunnels.primary.id;
        let Some(ref mut q) = self.tunnels.primary.quic else {
            if let Some(c) = self.tcp_conns.get_mut(&tok) {
                if let ClientTcpState::WaitQuicReady {
                    early_data: ref mut ed,
                    ..
                } = c.state
                {
                    *ed = early_data;
                }
            }
            return false;
        };
        let Some(stream_id) = q.conn.streams().open(Dir::Bi) else {
            if let Some(c) = self.tcp_conns.get_mut(&tok) {
                if let ClientTcpState::WaitQuicReady {
                    early_data: ref mut ed,
                    ..
                } = c.state
                {
                    *ed = early_data;
                }
            }
            return false;
        };
        let mut hdr = Vec::with_capacity(32 + early_data.len());
        hdr.push(STREAM_CMD_TCP);
        target.encode(&mut hdr);
        if !early_data.is_empty() {
            hdr.extend_from_slice(&early_data);
        }
        let mut q_pos = 0usize;
        while q_pos < hdr.len() {
            match q.conn.send_stream(stream_id).write(&hdr[q_pos..]) {
                Ok(0) | Err(WriteError::Blocked) => break,
                Ok(n) => q_pos += n,
                Err(_) => {
                    let _ = q.conn.send_stream(stream_id).reset(VarInt::from_u32(0));
                    let _ = q.conn.recv_stream(stream_id).stop(VarInt::from_u32(0));
                    self.close_tcp_conn(tok);
                    return true;
                }
            }
        }
        let pending_to_quic = if q_pos < hdr.len() {
            hdr[q_pos..].to_vec()
        } else {
            Vec::new()
        };
        self.total_streams_opened += 1;
        self.tok_by_stream.insert((primary_id, stream_id), tok);
        if let Some(c) = self.tcp_conns.get_mut(&tok) {
            c.state = ClientTcpState::WaitServerReply {
                tunnel_id: primary_id,
                stream_id,
                is_socks5,
                pending_to_quic,
                q_pos: 0,
                tcp_eof: false,
            };
        }
        true
    }

    fn handle_tcp_writable(&mut self, tok: Token) {
        let mut close_now = false;
        let mut clean_close = false;
        let mut next_interest: Option<Interest> = None;
        let mut drain_quic_stream: Option<(u64, StreamId)> = None;
        let mut advance_pipelined_socks = false;

        if let Some(c) = self.tcp_conns.get_mut(&tok) {
            match &mut c.state {
                ClientTcpState::SocksGreeting { rx, tx, tx_pos } => {
                    while *tx_pos < tx.len() {
                        match c.stream.write(&tx[*tx_pos..]) {
                            Ok(0) => {
                                close_now = true;
                                break;
                            }
                            Ok(n) => *tx_pos += n,
                            Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                            Err(_) => {
                                close_now = true;
                                break;
                            }
                        }
                    }
                    if !close_now && *tx_pos >= tx.len() {
                        let leftover = std::mem::take(rx);
                        advance_pipelined_socks = !leftover.is_empty();
                        c.state = ClientTcpState::SocksRequest { rx: leftover };
                        next_interest = Some(Interest::READABLE);
                    }
                }
                ClientTcpState::FlushAndClose { tx, tx_pos } => {
                    while *tx_pos < tx.len() {
                        match c.stream.write(&tx[*tx_pos..]) {
                            Ok(0) => {
                                close_now = true;
                                break;
                            }
                            Ok(n) => *tx_pos += n,
                            Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                            Err(_) => {
                                close_now = true;
                                break;
                            }
                        }
                    }
                    if *tx_pos >= tx.len() {
                        close_now = true;
                    }
                }
                ClientTcpState::SocksUdpCtrl { tx, tx_pos, .. } => {
                    while *tx_pos < tx.len() {
                        match c.stream.write(&tx[*tx_pos..]) {
                            Ok(0) => {
                                close_now = true;
                                break;
                            }
                            Ok(n) => *tx_pos += n,
                            Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                            Err(_) => {
                                close_now = true;
                                break;
                            }
                        }
                    }
                    if !close_now && *tx_pos >= tx.len() {
                        tx.clear();
                        *tx_pos = 0;
                        next_interest = Some(Interest::READABLE);
                    }
                }
                ClientTcpState::Relaying {
                    tunnel_id,
                    stream_id,
                    pending_to_quic,
                    pending_to_tcp,
                    t_pos,
                    tcp_eof,
                    quic_eof,
                    ..
                } => {
                    while *t_pos < pending_to_tcp.len() {
                        match c.stream.write(&pending_to_tcp[*t_pos..]) {
                            Ok(0) => {
                                close_now = true;
                                break;
                            }
                            Ok(n) => *t_pos += n,
                            Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                            Err(_) => {
                                close_now = true;
                                break;
                            }
                        }
                    }
                    if !close_now && *t_pos >= pending_to_tcp.len() {
                        pending_to_tcp.clear();
                        *t_pos = 0;
                        if *quic_eof {
                            let _ = c.stream.shutdown(Shutdown::Write);
                            if *tcp_eof && pending_to_quic.is_empty() {
                                close_now = true;
                                clean_close = true;
                            }
                        } else {
                            drain_quic_stream = Some((*tunnel_id, *stream_id));
                        }
                        if !close_now {
                            next_interest = Some(Interest::READABLE);
                        }
                    }
                }
                _ => {
                    next_interest = Some(Interest::READABLE);
                }
            }
        }

        if close_now {
            if clean_close {
                self.close_tcp_conn_clean(tok);
            } else {
                self.close_tcp_conn(tok);
            }
            return;
        }
        if let Some(want) = next_interest {
            self.update_tcp_interest(tok, want);
        }
        if advance_pipelined_socks {
            self.handle_tcp_readable(tok, Instant::now());
        }
        if let Some((tid, sid)) = drain_quic_stream {
            self.pump_quic_to_tcp(tid, sid);
        }
    }

    fn handle_tcp_readable(&mut self, tok: Token, now: Instant) {
        enum Action {
            None,
            Close,
            CloseClean,
            UpdateInterest(Interest),
            TryOpenStream,
            SetupUdpAssociate(TargetAddr),
        }
        let mut action = Action::None;

        if let Some(c) = self.tcp_conns.get_mut(&tok) {
            match &mut c.state {
                ClientTcpState::SocksGreeting { rx, tx, tx_pos } => {
                    if !tx.is_empty() {
                        return;
                    }
                    loop {
                        match c.stream.read(&mut self.io_buf[..256]) {
                            Ok(0) => {
                                action = Action::Close;
                                break;
                            }
                            Ok(n) => {
                                rx.extend_from_slice(&self.io_buf[..n]);
                                if rx.len() > 512 {
                                    action = Action::Close;
                                    break;
                                }
                            }
                            Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                            Err(_) => {
                                action = Action::Close;
                                break;
                            }
                        }
                    }
                    if !matches!(action, Action::Close) && rx.len() >= 2 {
                        if rx[0] != 0x05 {
                            action = Action::Close;
                        } else {
                            let nm = rx[1] as usize;
                            if rx.len() >= 2 + nm {
                                let reply = [0x05u8, 0x00u8];
                                match c.stream.write(&reply) {
                                    Ok(2) => {
                                        let leftover = rx[2 + nm..].to_vec();
                                        c.state = ClientTcpState::SocksRequest { rx: leftover };
                                    }
                                    Ok(n) => {
                                        rx.drain(..2 + nm);
                                        *tx = reply[n..].to_vec();
                                        *tx_pos = 0;
                                        action = Action::UpdateInterest(
                                            Interest::READABLE | Interest::WRITABLE,
                                        );
                                    }
                                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                                        rx.drain(..2 + nm);
                                        *tx = reply.to_vec();
                                        *tx_pos = 0;
                                        action = Action::UpdateInterest(
                                            Interest::READABLE | Interest::WRITABLE,
                                        );
                                    }
                                    Err(_) => action = Action::Close,
                                }
                            }
                        }
                    }
                }
                ClientTcpState::SocksUdpCtrl { .. } => loop {
                    match c.stream.read(&mut self.io_buf[..256]) {
                        Ok(0) => {
                            action = Action::Close;
                            break;
                        }
                        Ok(_) => {}
                        Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                        Err(_) => {
                            action = Action::Close;
                            break;
                        }
                    }
                },
                ClientTcpState::WaitQuicReady { .. } | ClientTcpState::FlushAndClose { .. } => {}
                ClientTcpState::WaitServerReply { .. } => {}
                ClientTcpState::Relaying {
                    tunnel_id,
                    stream_id,
                    pending_to_quic,
                    q_pos,
                    tcp_rx_cache,
                    tcp_rx_pos,
                    pending_to_tcp,
                    tcp_eof,
                    quic_eof,
                    ..
                } => {
                    let tid = *tunnel_id;
                    let sid = *stream_id;
                    if !pending_to_quic.is_empty() || *tcp_eof {
                        return;
                    }
                    let Some(tunnel) = self.tunnels.get_mut(tid) else {
                        self.close_tcp_conn(tok);
                        return;
                    };
                    let inner_mtu = tunnel.inner_mtu;
                    let high_bdp = tunnel.high_bdp;
                    let Some(ref mut q) = tunnel.quic else {
                        self.close_tcp_conn(tok);
                        return;
                    };
                    if !q.burst_drained {
                        if !self.deferred_tcp_reads.contains(&tok) {
                            self.deferred_tcp_reads.push_back(tok);
                        }
                        return;
                    }
                    // v0.7.1: Shape bulk uplink TCP->QUIC bursts identically to downlink video frames:
                    // 5..=10 full-MTU packets + 1 genuine 500..=979B frame-tail packet per burst.
                    let mss = (inner_mtu as usize).saturating_sub(42).max(512);
                    let full_pkts = 5 + ((rand_u32() as usize) % 6);
                    let tail_bytes = 500 + ((rand_u32() as usize) % 480);
                    let mut budget = (full_pkts * mss + tail_bytes).min(STREAM_IO_BUDGET);
                    let mut total_written = 0usize;
                    let mut hit_would_block = false;
                    while budget > 0 {
                        if high_bdp && *tcp_rx_pos < tcp_rx_cache.len() {
                            let avail = tcp_rx_cache.len() - *tcp_rx_pos;
                            let take = avail.min(budget);
                            let end = *tcp_rx_pos + take;
                            budget = budget.saturating_sub(take);
                            let mut written = 0usize;
                            let mut write_blocked = false;
                            while written < take {
                                match q
                                    .conn
                                    .send_stream(sid)
                                    .write(&tcp_rx_cache[*tcp_rx_pos + written..end])
                                {
                                    Ok(0) | Err(WriteError::Blocked) => {
                                        write_blocked = true;
                                        break;
                                    }
                                    Ok(w) => {
                                        written += w;
                                        total_written = total_written.saturating_add(w);
                                    }
                                    Err(_) => {
                                        action = Action::Close;
                                        write_blocked = true;
                                        break;
                                    }
                                }
                            }
                            if matches!(action, Action::Close) {
                                hit_would_block = true;
                                break;
                            }
                            if write_blocked {
                                pending_to_quic
                                    .extend_from_slice(&tcp_rx_cache[*tcp_rx_pos + written..end]);
                                *q_pos = 0;
                                *tcp_rx_pos = end;
                                if *tcp_rx_pos >= tcp_rx_cache.len() {
                                    tcp_rx_cache.clear();
                                    *tcp_rx_pos = 0;
                                }
                                hit_would_block = true;
                                break;
                            }
                            *tcp_rx_pos = end;
                            if *tcp_rx_pos >= tcp_rx_cache.len() {
                                tcp_rx_cache.clear();
                                *tcp_rx_pos = 0;
                            }
                            continue;
                        }
                        let cap = if high_bdp {
                            self.io_buf.len()
                        } else {
                            self.io_buf.len().min(budget)
                        };
                        match c.stream.read(&mut self.io_buf[..cap]) {
                            Ok(0) => {
                                *tcp_eof = true;
                                hit_would_block = true;
                                Self::finish_or_reset_send(&mut q.conn, sid);
                                if *quic_eof && pending_to_tcp.is_empty() {
                                    action = Action::CloseClean;
                                }
                                break;
                            }
                            Ok(n) => {
                                let take = n.min(budget);
                                budget = budget.saturating_sub(take);
                                let mut written = 0usize;
                                let mut write_blocked = false;
                                while written < take {
                                    match q.conn.send_stream(sid).write(&self.io_buf[written..take])
                                    {
                                        Ok(0) | Err(WriteError::Blocked) => {
                                            write_blocked = true;
                                            break;
                                        }
                                        Ok(w) => {
                                            written += w;
                                            total_written = total_written.saturating_add(w);
                                        }
                                        Err(_) => {
                                            action = Action::Close;
                                            write_blocked = true;
                                            break;
                                        }
                                    }
                                }
                                if n > take {
                                    tcp_rx_cache.clear();
                                    tcp_rx_cache.extend_from_slice(&self.io_buf[take..n]);
                                    *tcp_rx_pos = 0;
                                }
                                if matches!(action, Action::Close) {
                                    hit_would_block = true;
                                    break;
                                }
                                if write_blocked {
                                    pending_to_quic.extend_from_slice(&self.io_buf[written..take]);
                                    *q_pos = 0;
                                    hit_would_block = true;
                                    break;
                                }
                            }
                            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                                hit_would_block = true;
                                break;
                            }
                            Err(_) => {
                                action = Action::Close;
                                hit_would_block = true;
                                break;
                            }
                        }
                    }
                    if !hit_would_block && total_written >= mss {
                        q.burst_drained = false;
                        q.burst_bytes_rem = q.burst_bytes_rem.saturating_add(total_written);
                        q.burst_started_at = now;
                    }
                    if !hit_would_block && !self.deferred_tcp_reads.contains(&tok) {
                        self.deferred_tcp_reads.push_back(tok);
                    }
                }
                ClientTcpState::SocksRequest { .. } => {}
            }
        }

        // 单独处理 SocksRequest（兼容 Greeting 同包黏连场景）
        if matches!(action, Action::None)
            && matches!(
                self.tcp_conns.get(&tok).map(|c| &c.state),
                Some(ClientTcpState::SocksRequest { .. })
            )
        {
            if let Some(c) = self.tcp_conns.get_mut(&tok) {
                if let ClientTcpState::SocksRequest { rx } = &mut c.state {
                    loop {
                        match c.stream.read(&mut self.io_buf[..512]) {
                            Ok(0) => {
                                if rx.is_empty() {
                                    action = Action::Close;
                                }
                                break;
                            }
                            Ok(n) => {
                                rx.extend_from_slice(&self.io_buf[..n]);
                                if rx.len() > 4096 {
                                    action = Action::Close;
                                    break;
                                }
                            }
                            Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                            Err(_) => {
                                action = Action::Close;
                                break;
                            }
                        }
                    }
                    if !matches!(action, Action::Close) && rx.len() >= 4 {
                        if rx[0] != 0x05 {
                            action = Action::Close;
                        } else {
                            let cmd = rx[1];
                            match TargetAddr::decode(&rx[3..]) {
                                Ok(Some((target, consumed))) => match cmd {
                                    0x01 => {
                                        let early_data = rx[3 + consumed..].to_vec();
                                        c.state = ClientTcpState::WaitQuicReady {
                                            target,
                                            is_socks5: true,
                                            early_data,
                                            created_at: now,
                                        };
                                        action = Action::TryOpenStream;
                                    }
                                    0x03 => {
                                        action = Action::SetupUdpAssociate(target);
                                    }
                                    _ => {
                                        let rep = socks5_reply(0x07, None);
                                        c.state =
                                            ClientTcpState::FlushAndClose { tx: rep, tx_pos: 0 };
                                        action = Action::UpdateInterest(
                                            Interest::READABLE | Interest::WRITABLE,
                                        );
                                    }
                                },
                                Ok(None) => {}
                                Err(()) => action = Action::Close,
                            }
                        }
                    }
                }
            }
        }

        match action {
            Action::None => {}
            Action::Close => self.close_tcp_conn(tok),
            Action::CloseClean => self.close_tcp_conn_clean(tok),
            Action::UpdateInterest(want) => {
                self.update_tcp_interest(tok, want);
                if want.is_writable() {
                    self.handle_tcp_writable(tok);
                }
            }
            Action::TryOpenStream => {
                if !self.try_open_stream_for_tok(tok) && !self.pending_open_toks.contains(&tok) {
                    self.pending_open_toks.push_back(tok);
                }
            }
            Action::SetupUdpAssociate(target) => {
                self.setup_socks_udp_associate(tok, target);
            }
        }
    }

    fn setup_socks_udp_associate(&mut self, ctrl_tok: Token, req_target: TargetAddr) {
        let (bind_ip, ctrl_peer_ip) = self
            .tcp_conns
            .get(&ctrl_tok)
            .map(|c| {
                let loc = c
                    .stream
                    .local_addr()
                    .ok()
                    .map(|a| a.ip())
                    .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
                let peer = c.stream.peer_addr().ok().map(|a| canonicalize_ip(a.ip()));
                (loc, peer)
            })
            .unwrap_or((IpAddr::V4(Ipv4Addr::LOCALHOST), None));
        let expected_ip = match req_target {
            TargetAddr::V4(v4, _) if !v4.is_unspecified() => Some(IpAddr::V4(v4)),
            TargetAddr::V6(v6, _) if !v6.is_unspecified() => Some(canonicalize_ip(IpAddr::V6(v6))),
            _ => ctrl_peer_ip,
        };
        let udp_sock_buf = if self.tunnels.primary.high_bdp {
            8 * 1024 * 1024
        } else {
            SOCK_BUF_4MIB
        };
        let mut udp_sock = match make_udp_socket(SocketAddr::new(bind_ip, 0), udp_sock_buf) {
            Ok(s) => s,
            Err(_) => {
                self.close_tcp_conn(ctrl_tok);
                return;
            }
        };
        let local_udp_addr = match udp_sock.local_addr() {
            Ok(a) => a,
            Err(_) => {
                self.close_tcp_conn(ctrl_tok);
                return;
            }
        };
        let udp_tok = self.alloc_dyn_token();
        if self
            .poll
            .registry()
            .register(&mut udp_sock, udp_tok, Interest::READABLE)
            .is_err()
        {
            self.close_tcp_conn(ctrl_tok);
            return;
        }
        let sid = self.next_udp_session_id;
        self.next_udp_session_id = self.next_udp_session_id.wrapping_add(1).max(1);
        self.udp_sessions.insert(
            sid,
            ClientUdpSession {
                udp_tok,
                sock: udp_sock,
                expected_ip,
                client_peer: None,
                quic_stream: None,
                rx_buf: Vec::new(),
                pending_to_quic: Vec::new(),
                q_pos: 0,
            },
        );
        self.udp_sess_by_tok.insert(udp_tok, sid);

        let reply = socks5_reply(0x00, Some(local_udp_addr));
        if let Some(c) = self.tcp_conns.get_mut(&ctrl_tok) {
            c.state = ClientTcpState::SocksUdpCtrl {
                session_id: sid,
                tx: reply,
                tx_pos: 0,
            };
        }
        self.update_tcp_interest(ctrl_tok, Interest::READABLE | Interest::WRITABLE);
        self.handle_tcp_writable(ctrl_tok);
    }

    fn handle_local_udp_readable(&mut self, session_id: u32) {
        let (use_fec, use_stream) =
            self.tunnels
                .primary
                .quic
                .as_ref()
                .map_or((false, false), |q| {
                    if q.established && q.ctrl_negotiated {
                        (q.udp_fec_cap, q.udp_stream_cap)
                    } else {
                        (false, false)
                    }
                });
        if use_fec {
            self.handle_local_udp_readable_fec(session_id, Instant::now());
            return;
        }
        if use_stream {
            self.handle_local_udp_readable_stream(session_id, Instant::now());
            return;
        }
        let dgram_cap = self.tunnels.primary.quic_windows.dgram_buf_size;
        let backpressured = self.tunnels.primary.quic.as_mut().is_some_and(|q| {
            q.established && q.conn.datagrams().send_buffer_space() < dgram_cap / 4
        });
        if backpressured {
            if self.udp_sessions.contains_key(&session_id)
                && !self.deferred_udp_reads.contains(&session_id)
            {
                self.deferred_udp_reads.push_back(session_id);
            }
            return;
        }
        let mut pkts: Vec<(SocketAddr, TargetAddr, Vec<u8>)> = Vec::new();
        let mut hit_would_block = true;
        if let Some(sess) = self.udp_sessions.get_mut(&session_id) {
            hit_would_block = false;
            let mut transient_errs = 0usize;
            while pkts.len() < 256 {
                let (n, src) = match sess.sock.recv_from(&mut self.udp_buf) {
                    Ok(v) => v,
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        hit_would_block = true;
                        break;
                    }
                    Err(e) if is_transient_socket_err(&e) && transient_errs < 64 => {
                        transient_errs += 1;
                        continue;
                    }
                    Err(_) => {
                        hit_would_block = true;
                        break;
                    }
                };
                if sess
                    .expected_ip
                    .is_some_and(|eip| canonicalize_ip(src.ip()) != eip)
                {
                    continue;
                }
                if n < 7 || self.udp_buf[0] != 0 || self.udp_buf[1] != 0 || self.udp_buf[2] != 0 {
                    continue;
                }
                sess.client_peer = Some(src);
                if let Ok(Some((dst, alen))) = TargetAddr::decode(&self.udp_buf[3..n]) {
                    pkts.push((src, dst, self.udp_buf[3 + alen..n].to_vec()));
                }
            }
        }
        if !hit_would_block
            && self.udp_sessions.contains_key(&session_id)
            && !self.deferred_udp_reads.contains(&session_id)
        {
            self.deferred_udp_reads.push_back(session_id);
        }
        let inner_mtu = self.tunnels.primary.inner_mtu;
        let Some(ref mut q) = self.tunnels.primary.quic else {
            return;
        };
        if !q.established {
            return;
        }
        let max_dgram = q
            .conn
            .datagrams()
            .max_size()
            .unwrap_or(inner_mtu.saturating_sub(48) as usize);
        for (_src, dst, payload) in pkts {
            let fid = self.next_frag_id;
            self.next_frag_id = self.next_frag_id.wrapping_add(1);
            let encoded = encode_udp_datagrams(session_id, fid, &dst, &payload, max_dgram);
            let needed: usize = encoded.iter().map(|f| f.len() + 64).sum();
            if q.conn.datagrams().send_buffer_space() >= needed {
                for frame in encoded {
                    if q.conn.datagrams().send(Bytes::from(frame), false).is_ok() {
                        self.total_udp_tx += 1;
                    }
                }
            }
        }
    }

    fn deliver_scratch_udp_to_local_client(&mut self, tid: u64) {
        if self.scratch_fec_delivered.is_empty() {
            return;
        }
        let mut delivered = std::mem::take(&mut self.scratch_fec_delivered);
        for d in &delivered {
            if let Some(sess) = self.udp_sessions.get(&d.session_id) {
                if let Some(peer) = sess.client_peer {
                    self.scratch_udp_tx_pkt.clear();
                    self.scratch_udp_tx_pkt
                        .extend_from_slice(&[0x00, 0x00, 0x00]);
                    d.addr.encode(&mut self.scratch_udp_tx_pkt);
                    self.scratch_udp_tx_pkt.extend_from_slice(&d.payload);
                    if sess.sock.send_to(&self.scratch_udp_tx_pkt, peer).is_ok() {
                        self.total_udp_rx += 1;
                    }
                }
            }
        }
        if let Some(ref mut q) = self.tunnels.get_mut(tid).and_then(|t| t.quic.as_mut()) {
            q.fec_rx.recycle_delivered(&mut delivered);
        } else {
            delivered.clear();
        }
        self.scratch_fec_delivered = delivered;
    }

    fn handle_local_udp_readable_fec(&mut self, session_id: u32, now: Instant) {
        let dgram_cap = self.tunnels.primary.quic_windows.dgram_buf_size;
        let backpressured = self
            .tunnels
            .primary
            .quic
            .as_mut()
            .is_some_and(|q| q.conn.datagrams().send_buffer_space() < dgram_cap / 4);
        if backpressured {
            if self.udp_sessions.contains_key(&session_id)
                && !self.deferred_udp_reads.contains(&session_id)
            {
                self.deferred_udp_reads.push_back(session_id);
            }
            return;
        }

        let primary_tid = self.tunnels.primary.id;
        let inner_mtu = self.tunnels.primary.inner_mtu;
        self.scratch_fec_dgrams.clear();
        self.scratch_mirror_buf.clear();
        let mut can_mirror_stream = false;
        let mut hit_would_block = true;
        let mut read_cnt = 0usize;

        if let (Some(sess), Some(ref mut q)) = (
            self.udp_sessions.get_mut(&session_id),
            self.tunnels.primary.quic.as_mut(),
        ) {
            let max_dgram = q
                .conn
                .datagrams()
                .max_size()
                .unwrap_or(inner_mtu.saturating_sub(48) as usize);
            can_mirror_stream = q.udp_stream_cap;
            hit_would_block = false;
            let mut transient_errs = 0usize;
            while read_cnt < 128 {
                let (n, src) = match sess.sock.recv_from(&mut self.udp_buf) {
                    Ok(v) => v,
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        hit_would_block = true;
                        break;
                    }
                    Err(e) if is_transient_socket_err(&e) && transient_errs < 64 => {
                        transient_errs += 1;
                        continue;
                    }
                    Err(_) => {
                        hit_would_block = true;
                        break;
                    }
                };
                if sess
                    .expected_ip
                    .is_some_and(|eip| canonicalize_ip(src.ip()) != eip)
                {
                    continue;
                }
                if n < 7 || self.udp_buf[0] != 0 || self.udp_buf[1] != 0 || self.udp_buf[2] != 0 {
                    continue;
                }
                sess.client_peer = Some(src);
                if let Ok(Some((dst, alen))) = TargetAddr::decode(&self.udp_buf[3..n]) {
                    read_cnt += 1;
                    let payload = &self.udp_buf[3 + alen..n];
                    if let Some((pkt_seq, mirror)) = q.fec_tx.push_udp_packet(
                        session_id,
                        &dst,
                        payload,
                        max_dgram,
                        now,
                        &mut self.scratch_fec_dgrams,
                    ) {
                        self.total_udp_tx += 1;
                        if mirror && can_mirror_stream {
                            encode_udp_stream_frame(
                                pkt_seq,
                                &dst,
                                payload,
                                &mut self.scratch_mirror_buf,
                            );
                        }
                    }
                }
            }
            if read_cnt > 0 {
                q.fec_tx
                    .finish_batch_on_would_block(now, &mut self.scratch_fec_dgrams);
                for dg in self.scratch_fec_dgrams.drain(..) {
                    let _ = q.conn.datagrams().send(dg, false);
                }
            }
        }
        if !hit_would_block
            && self.udp_sessions.contains_key(&session_id)
            && !self.deferred_udp_reads.contains(&session_id)
        {
            self.deferred_udp_reads.push_back(session_id);
        }
        if read_cnt == 0 {
            return;
        }

        // 低速/交互式流量（<= 320 pps）额外非阻塞镜像写入 STREAM_CMD_UDP，保障 800ms 全黑洞 100% 恢复
        if !self.scratch_mirror_buf.is_empty() && can_mirror_stream {
            let need_open = self
                .udp_sessions
                .get(&session_id)
                .is_some_and(|s| s.quic_stream.map(|(t, _)| t) != Some(primary_tid));
            if need_open {
                self.detach_udp_session_stream(session_id, true);
                if let Some(new_sid) = self
                    .tunnels
                    .primary
                    .quic
                    .as_mut()
                    .and_then(|q| q.conn.streams().open(Dir::Bi))
                {
                    if let Some(sess) = self.udp_sessions.get_mut(&session_id) {
                        sess.quic_stream = Some((primary_tid, new_sid));
                        sess.rx_buf.clear();
                        sess.pending_to_quic.clear();
                        sess.pending_to_quic.push(STREAM_CMD_UDP);
                        sess.pending_to_quic
                            .extend_from_slice(&session_id.to_be_bytes());
                        sess.q_pos = 0;
                        self.udp_sess_by_stream
                            .insert((primary_tid, new_sid), session_id);
                    }
                }
            }
            let mut detach_mirror = false;
            if let (Some(sess), Some(ref mut q)) = (
                self.udp_sessions.get_mut(&session_id),
                self.tunnels.primary.quic.as_mut(),
            ) {
                if let Some((t_id, s_id)) = sess.quic_stream {
                    if t_id == primary_tid && sess.pending_to_quic.len() < 64 * 1024 {
                        sess.pending_to_quic
                            .extend_from_slice(&self.scratch_mirror_buf);
                        while sess.q_pos < sess.pending_to_quic.len() {
                            match q
                                .conn
                                .send_stream(s_id)
                                .write(&sess.pending_to_quic[sess.q_pos..])
                            {
                                Ok(0) | Err(WriteError::Blocked) => break,
                                Ok(n) => sess.q_pos += n,
                                Err(_) => {
                                    detach_mirror = true;
                                    break;
                                }
                            }
                        }
                        if !detach_mirror && sess.q_pos >= sess.pending_to_quic.len() {
                            sess.pending_to_quic.clear();
                            sess.q_pos = 0;
                        }
                    }
                }
            }
            if detach_mirror {
                self.detach_udp_session_stream(session_id, true);
            }
        }
    }

    fn detach_udp_session_stream(&mut self, session_id: u32, notify_quic: bool) {
        if let Some(sess) = self.udp_sessions.get_mut(&session_id) {
            if let Some((u_tid, u_sid)) = sess.quic_stream.take() {
                self.udp_sess_by_stream.remove(&(u_tid, u_sid));
                sess.rx_buf.clear();
                sess.pending_to_quic.clear();
                sess.q_pos = 0;
                if notify_quic {
                    if let Some(ref mut q) =
                        self.tunnels.get_mut(u_tid).and_then(|t| t.quic.as_mut())
                    {
                        let _ = q.conn.send_stream(u_sid).reset(VarInt::from_u32(0));
                        let _ = q.conn.recv_stream(u_sid).stop(VarInt::from_u32(0));
                    }
                }
            }
        }
    }

    fn handle_local_udp_readable_stream(&mut self, session_id: u32, now: Instant) {
        let primary_tid = self.tunnels.primary.id;
        let inner_mtu = self.tunnels.primary.inner_mtu;

        // 1) 若尚未在当前主隧道打开 UDP 双向流（或主隧道已热切换），懒加载创建新流并写入 5B 首部
        let need_new_stream = self
            .udp_sessions
            .get(&session_id)
            .is_some_and(|s| s.quic_stream.is_none_or(|(t, _)| t != primary_tid));
        if need_new_stream {
            self.detach_udp_session_stream(session_id, true);
            let opened = self
                .tunnels
                .primary
                .quic
                .as_mut()
                .and_then(|q| q.conn.streams().open(Dir::Bi));
            let Some(new_sid) = opened else {
                if self.udp_sessions.contains_key(&session_id)
                    && !self.deferred_udp_reads.contains(&session_id)
                {
                    self.deferred_udp_reads.push_back(session_id);
                }
                return;
            };
            if let Some(sess) = self.udp_sessions.get_mut(&session_id) {
                sess.quic_stream = Some((primary_tid, new_sid));
                sess.rx_buf.clear();
                sess.pending_to_quic.clear();
                sess.pending_to_quic.push(STREAM_CMD_UDP);
                sess.pending_to_quic
                    .extend_from_slice(&session_id.to_be_bytes());
                sess.q_pos = 0;
                self.udp_sess_by_stream
                    .insert((primary_tid, new_sid), session_id);
            }
        }

        let Some((_, stream_id)) = self
            .udp_sessions
            .get(&session_id)
            .and_then(|s| s.quic_stream)
        else {
            return;
        };

        // 2) 先排空上次未刷完的帧尾，并遵循外层视频帧边界（burst_drained）
        let mut detach_now = false;
        let mut must_defer = false;
        if let (Some(sess), Some(ref mut q)) = (
            self.udp_sessions.get_mut(&session_id),
            self.tunnels.primary.quic.as_mut(),
        ) {
            while sess.q_pos < sess.pending_to_quic.len() {
                match q
                    .conn
                    .send_stream(stream_id)
                    .write(&sess.pending_to_quic[sess.q_pos..])
                {
                    Ok(0) | Err(WriteError::Blocked) => {
                        must_defer = true;
                        break;
                    }
                    Ok(n) => sess.q_pos += n,
                    Err(_) => {
                        detach_now = true;
                        break;
                    }
                }
            }
            if !detach_now && sess.q_pos >= sess.pending_to_quic.len() {
                sess.pending_to_quic.clear();
                sess.q_pos = 0;
            }
            if !detach_now && !must_defer && !q.burst_drained {
                must_defer = true;
            }
        }
        if detach_now {
            self.detach_udp_session_stream(session_id, true);
            return;
        }
        if must_defer {
            if self.udp_sessions.contains_key(&session_id)
                && !self.deferred_udp_reads.contains(&session_id)
            {
                self.deferred_udp_reads.push_back(session_id);
            }
            return;
        }

        let mss = (inner_mtu as usize).saturating_sub(36).max(900);
        let full_pkts = 5 + ((crate::protocol::rand_u32() as usize) % 6);
        let tail_bytes = 500 + ((crate::protocol::rand_u32() as usize) % 480);
        let frame_budget = (full_pkts * mss + tail_bytes).min(STREAM_IO_BUDGET);

        let mut framed_buf = Vec::with_capacity(frame_budget + 2048);
        let mut pkts_read = 0usize;
        let mut hit_would_block = true;
        if let Some(sess) = self.udp_sessions.get_mut(&session_id) {
            hit_would_block = false;
            let mut transient_errs = 0usize;
            while framed_buf.len() < frame_budget && pkts_read < 256 {
                let (n, src) = match sess.sock.recv_from(&mut self.udp_buf) {
                    Ok(v) => v,
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        hit_would_block = true;
                        break;
                    }
                    Err(e) if is_transient_socket_err(&e) && transient_errs < 64 => {
                        transient_errs += 1;
                        continue;
                    }
                    Err(_) => {
                        hit_would_block = true;
                        break;
                    }
                };
                if sess
                    .expected_ip
                    .is_some_and(|eip| canonicalize_ip(src.ip()) != eip)
                {
                    continue;
                }
                if n < 7 || self.udp_buf[0] != 0 || self.udp_buf[1] != 0 || self.udp_buf[2] != 0 {
                    continue;
                }
                sess.client_peer = Some(src);
                if let Ok(Some((dst, alen))) = TargetAddr::decode(&self.udp_buf[3..n]) {
                    encode_udp_stream_frame(0, &dst, &self.udp_buf[3 + alen..n], &mut framed_buf);
                    pkts_read += 1;
                }
            }
        }
        if pkts_read > 0 {
            self.total_udp_tx += pkts_read as u64;
        }
        let mut total_written = 0usize;
        let mut write_blocked = false;
        if !framed_buf.is_empty() {
            if let (Some(sess), Some(ref mut q)) = (
                self.udp_sessions.get_mut(&session_id),
                self.tunnels.primary.quic.as_mut(),
            ) {
                let mut written = 0usize;
                while written < framed_buf.len() {
                    match q.conn.send_stream(stream_id).write(&framed_buf[written..]) {
                        Ok(0) | Err(WriteError::Blocked) => {
                            write_blocked = true;
                            break;
                        }
                        Ok(w) => {
                            written += w;
                            total_written += w;
                        }
                        Err(_) => {
                            detach_now = true;
                            break;
                        }
                    }
                }
                if !detach_now && write_blocked {
                    sess.pending_to_quic
                        .extend_from_slice(&framed_buf[written..]);
                    sess.q_pos = 0;
                }
                if !detach_now && !hit_would_block && total_written >= mss {
                    q.burst_drained = false;
                    q.burst_bytes_rem = q.burst_bytes_rem.saturating_add(total_written);
                    q.burst_started_at = now;
                }
            }
        }
        if detach_now {
            self.detach_udp_session_stream(session_id, true);
            return;
        }
        if !hit_would_block
            && !write_blocked
            && self.udp_sessions.contains_key(&session_id)
            && !self.deferred_udp_reads.contains(&session_id)
        {
            self.deferred_udp_reads.push_back(session_id);
        }
    }

    fn flush_quic_write_for_stream(&mut self, tid: u64, stream_id: StreamId) {
        if let Some(&session_id) = self.udp_sess_by_stream.get(&(tid, stream_id)) {
            let mut detach_now = false;
            let mut drained = false;
            if let (Some(sess), Some(ref mut q)) = (
                self.udp_sessions.get_mut(&session_id),
                self.tunnels.get_mut(tid).and_then(|t| t.quic.as_mut()),
            ) {
                while sess.q_pos < sess.pending_to_quic.len() {
                    match q
                        .conn
                        .send_stream(stream_id)
                        .write(&sess.pending_to_quic[sess.q_pos..])
                    {
                        Ok(0) | Err(WriteError::Blocked) => break,
                        Ok(n) => sess.q_pos += n,
                        Err(_) => {
                            detach_now = true;
                            break;
                        }
                    }
                }
                if !detach_now && sess.q_pos >= sess.pending_to_quic.len() {
                    sess.pending_to_quic.clear();
                    sess.q_pos = 0;
                    drained = true;
                }
            }
            if detach_now {
                self.detach_udp_session_stream(session_id, true);
            } else if drained
                && tid == self.tunnels.primary.id
                && self.udp_sessions.contains_key(&session_id)
                && !self.deferred_udp_reads.contains(&session_id)
            {
                self.deferred_udp_reads.push_back(session_id);
            }
            return;
        }
        let Some(&tok) = self.tok_by_stream.get(&(tid, stream_id)) else {
            return;
        };
        let mut close_now = false;
        let mut clean_close = false;
        let mut finish_now = false;
        let mut resume_tcp_read = false;
        if let (Some(c), Some(ref mut q)) = (
            self.tcp_conns.get_mut(&tok),
            self.tunnels.get_mut(tid).and_then(|t| t.quic.as_mut()),
        ) {
            match &mut c.state {
                ClientTcpState::WaitServerReply {
                    pending_to_quic,
                    q_pos,
                    ..
                } => {
                    while *q_pos < pending_to_quic.len() {
                        match q
                            .conn
                            .send_stream(stream_id)
                            .write(&pending_to_quic[*q_pos..])
                        {
                            Ok(n) => *q_pos += n,
                            Err(WriteError::Blocked) => break,
                            Err(_) => {
                                close_now = true;
                                break;
                            }
                        }
                    }
                    if *q_pos >= pending_to_quic.len() {
                        pending_to_quic.clear();
                        *q_pos = 0;
                    }
                }
                ClientTcpState::Relaying {
                    pending_to_quic,
                    q_pos,
                    pending_to_tcp,
                    tcp_eof,
                    quic_eof,
                    ..
                } => {
                    while *q_pos < pending_to_quic.len() {
                        match q
                            .conn
                            .send_stream(stream_id)
                            .write(&pending_to_quic[*q_pos..])
                        {
                            Ok(n) => *q_pos += n,
                            Err(WriteError::Blocked) => break,
                            Err(_) => {
                                close_now = true;
                                break;
                            }
                        }
                    }
                    if !close_now && *q_pos >= pending_to_quic.len() {
                        pending_to_quic.clear();
                        *q_pos = 0;
                        if *tcp_eof {
                            finish_now = true;
                            if *quic_eof && pending_to_tcp.is_empty() {
                                close_now = true;
                                clean_close = true;
                            }
                        } else {
                            resume_tcp_read = true;
                        }
                    }
                }
                _ => {}
            }
            if finish_now {
                Self::finish_or_reset_send(&mut q.conn, stream_id);
            }
        }
        if close_now {
            if clean_close {
                self.close_tcp_conn_clean(tok);
            } else {
                self.close_tcp_conn(tok);
            }
        } else if resume_tcp_read && !self.deferred_tcp_reads.contains(&tok) {
            self.deferred_tcp_reads.push_back(tok);
        }
    }

    fn pump_quic_to_udp(&mut self, tid: u64, stream_id: StreamId, session_id: u32) {
        let mut detach_now = false;
        let mut hit_quic_blocked = true;
        if let (Some(sess), Some(ref mut q)) = (
            self.udp_sessions.get_mut(&session_id),
            self.tunnels.get_mut(tid).and_then(|t| t.quic.as_mut()),
        ) {
            let mut budget = STREAM_IO_BUDGET;
            hit_quic_blocked = false;
            if let Ok(mut chunks) = q.conn.recv_stream(stream_id).read(true) {
                while budget > 0 {
                    match chunks.next(budget.min(32 * 1024)) {
                        Ok(Some(chunk)) => {
                            budget = budget.saturating_sub(chunk.bytes.len());
                            sess.rx_buf.extend_from_slice(&chunk.bytes);
                        }
                        Ok(None) | Err(ReadError::Reset(_)) => {
                            detach_now = true;
                            hit_quic_blocked = true;
                            break;
                        }
                        Err(ReadError::Blocked) => {
                            hit_quic_blocked = true;
                            break;
                        }
                    }
                }
                let _ = chunks.finalize();
            } else {
                detach_now = true;
                hit_quic_blocked = true;
            }

            let now_rx = Instant::now();
            let mut pos = 0usize;
            let mut fec_out = Vec::new();
            let mut pkt = Vec::with_capacity(2048);
            while pos < sess.rx_buf.len() {
                match try_decode_udp_stream_frame(&sess.rx_buf[pos..]) {
                    Ok(Some((pkt_seq, src_addr, p_off, f_end))) => {
                        let pay_slice = &sess.rx_buf[pos + p_off..pos + f_end];
                        if q.udp_fec_cap {
                            q.fec_rx.accept_logical_pkt(
                                session_id,
                                pkt_seq,
                                src_addr,
                                pay_slice.to_vec(),
                                now_rx,
                                &mut fec_out,
                            );
                        } else if let Some(peer) = sess.client_peer {
                            pkt.clear();
                            pkt.extend_from_slice(&[0x00, 0x00, 0x00]);
                            src_addr.encode(&mut pkt);
                            pkt.extend_from_slice(pay_slice);
                            if sess.sock.send_to(&pkt, peer).is_ok() {
                                self.total_udp_rx += 1;
                            }
                        }
                        pos += f_end;
                    }
                    Ok(None) => break,
                    Err(()) => {
                        detach_now = true;
                        break;
                    }
                }
            }
            if pos > 0 {
                sess.rx_buf.drain(..pos);
            }
            if !fec_out.is_empty() {
                // Deliver outside borrow of self.udp_sessions / self.tunnels
                for d in fec_out {
                    if d.session_id == session_id {
                        if let Some(peer) = sess.client_peer {
                            pkt.clear();
                            pkt.extend_from_slice(&[0x00, 0x00, 0x00]);
                            d.addr.encode(&mut pkt);
                            pkt.extend_from_slice(&d.payload);
                            if sess.sock.send_to(&pkt, peer).is_ok() {
                                self.total_udp_rx += 1;
                            }
                        }
                    }
                }
            }
        }
        if detach_now {
            self.detach_udp_session_stream(session_id, true);
        } else if !hit_quic_blocked && !self.deferred_quic_reads.contains(&(tid, stream_id)) {
            self.deferred_quic_reads.push_back((tid, stream_id));
        }
    }

    fn pump_quic_to_tcp(&mut self, tid: u64, stream_id: StreamId) {
        if self
            .tunnels
            .get(tid)
            .and_then(|t| t.quic.as_ref())
            .is_some_and(|q| q.ctrl_stream == Some(stream_id))
        {
            self.pump_ctrl_stream(tid, stream_id);
            return;
        }
        if let Some(&session_id) = self.udp_sess_by_stream.get(&(tid, stream_id)) {
            self.pump_quic_to_udp(tid, stream_id, session_id);
            return;
        }
        let Some(&tok) = self.tok_by_stream.get(&(tid, stream_id)) else {
            return;
        };
        let mut close_now = false;
        let mut need_writable = false;

        // 1) 若在 WaitServerReply，先读出 1B 状态码及任何紧随的业务数据
        if matches!(
            self.tcp_conns.get(&tok).map(|c| &c.state),
            Some(ClientTcpState::WaitServerReply { .. })
        ) {
            let mut got_status: Option<u8> = None;
            let mut extra_data = Vec::new();
            let mut hit_eof = false;
            let mut hit_reset = false;
            if let Some(ref mut q) = self.tunnels.get_mut(tid).and_then(|t| t.quic.as_mut()) {
                if let Ok(mut chunks) = q.conn.recv_stream(stream_id).read(true) {
                    loop {
                        match chunks.next(32 * 1024) {
                            Ok(Some(chunk)) => {
                                if got_status.is_none() && !chunk.bytes.is_empty() {
                                    got_status = Some(chunk.bytes[0]);
                                    if chunk.bytes.len() > 1 {
                                        extra_data.extend_from_slice(&chunk.bytes[1..]);
                                    }
                                    break;
                                }
                            }
                            Ok(None) => {
                                hit_eof = true;
                                break;
                            }
                            Err(ReadError::Blocked) => break,
                            Err(ReadError::Reset(_)) => {
                                hit_reset = true;
                                break;
                            }
                        }
                    }
                    let _ = chunks.finalize();
                }
            }
            if hit_reset || (got_status.is_none() && hit_eof) {
                self.close_tcp_conn(tok);
                return;
            }
            let mut rejected_stream: Option<(u64, StreamId)> = None;
            if let Some(status) = got_status {
                if let Some(c) = self.tcp_conns.get_mut(&tok) {
                    if let ClientTcpState::WaitServerReply {
                        tunnel_id,
                        is_socks5,
                        pending_to_quic,
                        q_pos,
                        tcp_eof,
                        ..
                    } = &mut c.state
                    {
                        if status == STREAM_STATUS_OK {
                            let mut out = Vec::new();
                            if *is_socks5 {
                                out.extend_from_slice(&socks5_reply(0x00, None));
                            }
                            out.extend_from_slice(&extra_data);
                            let t_id = *tunnel_id;
                            let p_q = std::mem::take(pending_to_quic);
                            let qp = *q_pos;
                            let teof = *tcp_eof;
                            c.state = ClientTcpState::Relaying {
                                tunnel_id: t_id,
                                stream_id,
                                pending_to_quic: p_q,
                                q_pos: qp,
                                tcp_rx_cache: Vec::new(),
                                tcp_rx_pos: 0,
                                pending_to_tcp: out,
                                t_pos: 0,
                                tcp_eof: teof,
                                quic_eof: hit_eof,
                            };
                            need_writable = true;
                        } else {
                            let rep = if status == STREAM_STATUS_ACL_DENIED {
                                0x02
                            } else {
                                0x05
                            };
                            rejected_stream = Some((*tunnel_id, stream_id));
                            if *is_socks5 {
                                c.state = ClientTcpState::FlushAndClose {
                                    tx: socks5_reply(rep, None),
                                    tx_pos: 0,
                                };
                                need_writable = true;
                            } else {
                                close_now = true;
                            }
                        }
                    }
                }
            }
            if let Some((r_tid, r_sid)) = rejected_stream {
                // 服务端拒连（如 ACL 拒绝）时立刻清理 tok_by_stream 并双侧关闭 QUIC 流，
                // 防止转入 FlushAndClose 后丢失流引用而导致服务端 recv 槽位永久泄漏！
                self.tok_by_stream.remove(&(r_tid, r_sid));
                if let Some(ref mut q) = self.tunnels.get_mut(r_tid).and_then(|t| t.quic.as_mut()) {
                    let _ = q.conn.send_stream(r_sid).reset(VarInt::from_u32(0));
                    let _ = q.conn.recv_stream(r_sid).stop(VarInt::from_u32(0));
                }
            }
            if close_now {
                self.close_tcp_conn(tok);
                return;
            }
            if need_writable {
                if matches!(
                    self.tcp_conns.get(&tok).map(|c| &c.state),
                    Some(ClientTcpState::Relaying { .. })
                ) && !self.deferred_tcp_reads.contains(&tok)
                {
                    self.deferred_tcp_reads.push_back(tok);
                }
                self.update_tcp_interest(tok, Interest::READABLE | Interest::WRITABLE);
                self.handle_tcp_writable(tok);
                if !self.tcp_conns.contains_key(&tok) {
                    return;
                }
            }
            need_writable = false;
        }

        // 2) 处于 Relaying 状态且 pending_to_tcp 为空时直接从 QUIC 搬运到 TCP
        let mut hit_quic_blocked = true;
        let mut clean_close = false;
        if let (Some(c), Some(ref mut q)) = (
            self.tcp_conns.get_mut(&tok),
            self.tunnels.get_mut(tid).and_then(|t| t.quic.as_mut()),
        ) {
            if let ClientTcpState::Relaying {
                pending_to_quic,
                pending_to_tcp,
                t_pos,
                tcp_eof,
                quic_eof,
                ..
            } = &mut c.state
            {
                if !pending_to_tcp.is_empty() || *quic_eof {
                    return;
                }
                let mut budget = STREAM_IO_BUDGET;
                hit_quic_blocked = false;
                if let Ok(mut chunks) = q.conn.recv_stream(stream_id).read(true) {
                    while budget > 0 {
                        match chunks.next(budget.min(32 * 1024)) {
                            Ok(Some(chunk)) => {
                                let data = &chunk.bytes;
                                budget = budget.saturating_sub(data.len());
                                let mut written = 0usize;
                                while written < data.len() {
                                    match c.stream.write(&data[written..]) {
                                        Ok(0) => {
                                            close_now = true;
                                            hit_quic_blocked = true;
                                            break;
                                        }
                                        Ok(n) => written += n,
                                        Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                                        Err(_) => {
                                            close_now = true;
                                            hit_quic_blocked = true;
                                            break;
                                        }
                                    }
                                }
                                if close_now {
                                    break;
                                }
                                if written < data.len() {
                                    pending_to_tcp.extend_from_slice(&data[written..]);
                                    *t_pos = 0;
                                    need_writable = true;
                                    hit_quic_blocked = true;
                                    break;
                                }
                            }
                            Ok(None) => {
                                *quic_eof = true;
                                hit_quic_blocked = true;
                                if pending_to_tcp.is_empty() {
                                    let _ = c.stream.shutdown(Shutdown::Write);
                                    if *tcp_eof && pending_to_quic.is_empty() {
                                        close_now = true;
                                        clean_close = true;
                                    }
                                }
                                break;
                            }
                            Err(ReadError::Blocked) => {
                                hit_quic_blocked = true;
                                break;
                            }
                            Err(ReadError::Reset(_)) => {
                                close_now = true;
                                hit_quic_blocked = true;
                                break;
                            }
                        }
                    }
                    let _ = chunks.finalize();
                } else {
                    *quic_eof = true;
                    hit_quic_blocked = true;
                    if pending_to_tcp.is_empty() {
                        let _ = c.stream.shutdown(Shutdown::Write);
                        if *tcp_eof && pending_to_quic.is_empty() {
                            close_now = true;
                            clean_close = true;
                        }
                    }
                }
            }
        }

        if close_now {
            if clean_close {
                self.close_tcp_conn_clean(tok);
            } else {
                self.close_tcp_conn(tok);
            }
        } else {
            if need_writable {
                self.update_tcp_interest(tok, Interest::READABLE | Interest::WRITABLE);
            }
            if !hit_quic_blocked && !self.deferred_quic_reads.contains(&(tid, stream_id)) {
                self.deferred_quic_reads.push_back((tid, stream_id));
            }
        }
    }

    fn pump_ctrl_stream(&mut self, tid: u64, stream_id: StreamId) {
        let mut ctrl_failed = false;
        let mut post_hello_sync: Option<(u64, u64)> = None;
        if let Some(tunnel) = self.tunnels.get_mut(tid) {
            let inner_mtu = tunnel.inner_mtu;
            let crypto_tag = if tunnel.is_a2lite {
                "A2-Lite PFS"
            } else {
                "No-op crypto"
            };
            if let Some(ref mut q) = tunnel.quic {
                if q.ctrl_negotiated {
                    return;
                }
                let mut hit_eof = false;
                let mut hit_reset = false;
                if let Ok(mut chunks) = q.conn.recv_stream(stream_id).read(true) {
                    loop {
                        match chunks.next(64) {
                            Ok(Some(chunk)) => {
                                q.ctrl_rx.extend_from_slice(&chunk.bytes);
                                if q.ctrl_rx.len() > 64 {
                                    break;
                                }
                            }
                            Ok(None) => {
                                hit_eof = true;
                                break;
                            }
                            Err(ReadError::Blocked) => break,
                            Err(ReadError::Reset(_)) => {
                                hit_reset = true;
                                break;
                            }
                        }
                    }
                    let _ = chunks.finalize();
                } else {
                    hit_eof = true;
                }
                if q.ctrl_rx.len() > CTRL_HELLO_LEN
                    || (q.ctrl_rx.len() >= CTRL_HELLO_LEN && hit_eof)
                {
                    if let Some(hello) = CtrlHello::decode(&q.ctrl_rx) {
                        q.ctrl_negotiated = true;
                        let peer_caps = q.ctrl_rx.get(CTRL_HELLO_LEN).copied().unwrap_or(0);
                        q.udp_stream_cap = (peer_caps & CTRL_CAP_UDP_STREAM) != 0;
                        q.udp_fec_cap = (peer_caps & CTRL_CAP_UDP_FEC) != 0;
                        let _ = q.conn.recv_stream(stream_id).stop(VarInt::from_u32(0));
                        q.ctrl_stream = None;
                        q.server_max_up_bps = Some(hello.up_bps);
                        let eff_up = tunnel.up_bps.min(hello.up_bps).max(512_000);
                        let granted_up_bytes =
                            (eff_up / 8).max(super::brutal::MIN_BRUTAL_BYTES_PER_SEC);
                        q.rate_handle.store(granted_up_bytes);
                        if let Some(rates) = q.pending_rate_sync.take() {
                            post_hello_sync = Some(rates);
                        } else if q.ctrl_sent_rates != (0, 0)
                            && (tunnel.up_bps, tunnel.down_bps) != q.ctrl_sent_rates
                        {
                            post_hello_sync = Some((tunnel.up_bps, tunnel.down_bps));
                        }
                        log(
                            "proxy-client",
                            &format!(
                                "QUIC+Brutal#{} READY ({}, mtu={}) negotiated up={:.1}Mbps down={:.1}Mbps",
                                tid,
                                crypto_tag,
                                inner_mtu,
                                hello.up_bps as f64 / 1e6,
                                hello.down_bps as f64 / 1e6
                            ),
                        );
                    } else {
                        ctrl_failed = true;
                    }
                } else if hit_eof || hit_reset {
                    ctrl_failed = true;
                }
            }
        }
        if ctrl_failed {
            self.reset_quic_conn(tid, "ctrl stream closed/invalid before CtrlHello");
            return;
        }
        if let Some((up_bps, down_bps)) = post_hello_sync {
            if tid == self.tunnels.primary.id {
                let _ = self.push_dynamic_rate(up_bps, down_bps);
            }
        }
    }

    fn drain_incoming_datagrams(&mut self, tid: u64, now: Instant) {
        let mut received = Vec::new();
        self.scratch_fec_delivered.clear();
        if let Some(ref mut q) = self.tunnels.get_mut(tid).and_then(|t| t.quic.as_mut()) {
            while let Some(d) = q.conn.datagrams().recv() {
                if d.first() == Some(&FEC_DGRAM_MAGIC) {
                    q.fec_rx
                        .on_fec_datagram(&d, now, &mut self.scratch_fec_delivered);
                } else {
                    received.push(d);
                }
            }
        }
        if !self.scratch_fec_delivered.is_empty() {
            self.deliver_scratch_udp_to_local_client(tid);
        }
        for raw in received {
            if let Some(frame) = decode_udp_datagram(&raw) {
                if let Some((sid, src_addr, payload)) = self.udp_reassembler.push(frame, now) {
                    if let Some(sess) = self.udp_sessions.get(&sid) {
                        if let Some(peer) = sess.client_peer {
                            self.scratch_udp_tx_pkt.clear();
                            self.scratch_udp_tx_pkt
                                .extend_from_slice(&[0x00, 0x00, 0x00]);
                            src_addr.encode(&mut self.scratch_udp_tx_pkt);
                            self.scratch_udp_tx_pkt.extend_from_slice(&payload);
                            if sess.sock.send_to(&self.scratch_udp_tx_pkt, peer).is_ok() {
                                self.total_udp_rx += 1;
                            }
                        }
                    }
                }
            }
        }
    }

    fn sync_outer_for_tunnel(
        &mut self,
        tid: u64,
        outer_alive: bool,
        outer_epoch: u64,
        allow_reset_reconnect: bool,
    ) {
        let mut trigger_reset = false;
        if let Some(t) = self.tunnels.get_mut(tid) {
            if outer_alive {
                if t.had_ready_outer
                    && t.last_outer_epoch != 0
                    && outer_epoch != 0
                    && t.last_outer_epoch != outer_epoch
                {
                    trigger_reset = true;
                    if allow_reset_reconnect {
                        t.last_quic_attempt = None;
                    }
                }
                t.had_ready_outer = true;
                if outer_epoch != 0 {
                    t.last_outer_epoch = outer_epoch;
                }
            } else if t.had_ready_outer {
                t.had_ready_outer = false;
                trigger_reset = true;
                if allow_reset_reconnect {
                    t.last_quic_attempt = None;
                }
            }
        }
        if trigger_reset {
            self.reset_quic_conn(tid, "outer tunnel disconnected (non-MBB)");
        }
    }

    fn flush_pending_rate_sync(&mut self, tid: u64) {
        let Some(t) = self.tunnels.get_mut(tid) else {
            return;
        };
        let Some(ref mut q) = t.quic else {
            return;
        };
        if !q.established || !q.ctrl_negotiated {
            return;
        }
        let Some((eff_up, eff_down)) = q.pending_rate_sync else {
            return;
        };
        if let Some(sid) = q.conn.streams().open(Dir::Uni) {
            let frame = CtrlHello {
                up_bps: eff_up,
                down_bps: eff_down,
            }
            .encode_rate_update();
            let wrote = matches!(
                q.conn.send_stream(sid).write(&frame),
                Ok(n) if n == frame.len()
            );
            if wrote && q.conn.send_stream(sid).finish().is_ok() {
                q.pending_rate_sync = None;
            } else {
                let _ = q.conn.send_stream(sid).reset(VarInt::from_u32(0));
            }
        }
    }

    fn drive_tunnel(
        &mut self,
        tid: u64,
        outer: &mut ClientOuter<'_>,
        now: Instant,
        allow_connect: bool,
    ) -> Duration {
        let is_primary = self.tunnels.primary.id == tid;
        let outer_ready = outer.is_ready();
        if outer_ready {
            if let Some(t) = self.tunnels.get_mut(tid) {
                while let Some(pkt) = t.pending_close_tx.pop_front() {
                    outer.send_single(&pkt, now);
                }
            }
        }
        if allow_connect {
            if let Some(t) = self.tunnels.get_mut(tid) {
                t.ensure_quic_conn(outer_ready, now);
            }
        }

        // 1) 喂入来自外层 WebRTC-Cloak 的下行 QUIC 报文（零二次拷贝直递 BytesMut）
        let peer_addr = proxy_quic_peer_addr();
        let mut handshake_timed_out = false;
        if let Some(t) = self.tunnels.get_mut(tid) {
            while let Some(raw) = t.rx_queue.pop_front() {
                self.scratch_resp_buf.clear();
                let ev =
                    t.endpoint
                        .handle(now, peer_addr, None, None, raw, &mut self.scratch_resp_buf);
                match ev {
                    Some(DatagramEvent::ConnectionEvent(ch, cev)) => {
                        if let Some(ref mut q) = t.quic {
                            if q.handle == ch {
                                q.conn.handle_event(cev);
                            }
                        } else {
                            let _ = t.endpoint.handle_event(ch, EndpointEvent::drained());
                        }
                    }
                    // 客户端 Endpoint 不应向外回发 Stateless Reset（防 PREPARE 双电路同 label 互踢）
                    Some(DatagramEvent::Response(_)) => {}
                    _ => {}
                }
            }

            // 2) 推进 QUIC 定时器与 Endpoint 事件
            if let Some(ref mut q) = t.quic {
                if !(q.established && q.ctrl_negotiated)
                    && now.saturating_duration_since(q.created_at) >= QUIC_HANDSHAKE_TIMEOUT
                {
                    handshake_timed_out = true;
                } else {
                    if let Some(tm) = q.conn.poll_timeout() {
                        if now >= tm {
                            q.conn.handle_timeout(now);
                        }
                    }
                    while let Some(ev) = q.conn.poll_endpoint_events() {
                        if let Some(cev) = t.endpoint.handle_event(q.handle, ev) {
                            q.conn.handle_event(cev);
                        }
                    }
                }
            }
        }
        if handshake_timed_out {
            self.reset_quic_conn(tid, "handshake/ctrl_hello timeout");
        }

        // 3) 消费 QUIC 应用事件（复用 scratch_quic_events 零堆分配）
        let mut quic_events = std::mem::take(&mut self.scratch_quic_events);
        quic_events.clear();
        if let Some(ref mut q) = self.tunnels.get_mut(tid).and_then(|t| t.quic.as_mut()) {
            while let Some(ev) = q.conn.poll() {
                quic_events.push(ev);
            }
        }
        let mut lost_reason: Option<String> = None;
        for ev in quic_events.drain(..) {
            match ev {
                QuicEvent::Connected => {
                    if let Some(t) = self.tunnels.get_mut(tid) {
                        let up_bps = t.up_bps;
                        let down_bps = t.down_bps;
                        if let Some(ref mut q) = t.quic {
                            q.established = true;
                            if let Some(sid) = q.conn.streams().open(Dir::Bi) {
                                let hello = CtrlHello { up_bps, down_bps }.encode();
                                let mut hello_ext = [0u8; CTRL_HELLO_LEN + 1];
                                hello_ext[..CTRL_HELLO_LEN].copy_from_slice(&hello);
                                hello_ext[CTRL_HELLO_LEN] = CTRL_CAP_UDP_STREAM | CTRL_CAP_UDP_FEC;
                                let _ = q.conn.send_stream(sid).write(&hello_ext);
                                let _ = q.conn.send_stream(sid).finish();
                                q.ctrl_stream = Some(sid);
                                q.ctrl_sent_rates = (up_bps, down_bps);
                            }
                        }
                    }
                    if is_primary {
                        let pending: Vec<Token> = self.pending_open_toks.drain(..).collect();
                        for tok in pending {
                            if !self.try_open_stream_for_tok(tok)
                                && self.tcp_conns.contains_key(&tok)
                            {
                                self.pending_open_toks.push_back(tok);
                            }
                        }
                    }
                }
                QuicEvent::ConnectionLost { reason } => {
                    lost_reason = Some(format!("{:?}", reason));
                }
                QuicEvent::Stream(StreamEvent::Available { dir: Dir::Bi }) => {
                    if is_primary && !self.pending_open_toks.is_empty() {
                        let pending: Vec<Token> = self.pending_open_toks.drain(..).collect();
                        for tok in pending {
                            if !self.try_open_stream_for_tok(tok)
                                && self.tcp_conns.contains_key(&tok)
                            {
                                self.pending_open_toks.push_back(tok);
                            }
                        }
                    }
                }
                QuicEvent::Stream(StreamEvent::Available { dir: Dir::Uni }) => {
                    self.flush_pending_rate_sync(tid);
                }
                QuicEvent::Stream(StreamEvent::Readable { id }) => {
                    self.pump_quic_to_tcp(tid, id);
                }
                QuicEvent::Stream(StreamEvent::Writable { id }) => {
                    self.flush_quic_write_for_stream(tid, id);
                }
                QuicEvent::Stream(StreamEvent::Stopped { id, error_code }) => {
                    if let Some(&session_id) = self.udp_sess_by_stream.get(&(tid, id)) {
                        self.detach_udp_session_stream(session_id, true);
                        continue;
                    }
                    // RFC 9000 §3.5 / quinn-proto: 收到服务端 STOP_SENDING 必须立刻回发 RESET_STREAM，
                    // 否则服务端 recv 槽位永远停留在 final_offset_unknown 状态而无法补充 MAX_STREAMS！
                    if let Some(ref mut q) = self.tunnels.get_mut(tid).and_then(|t| t.quic.as_mut())
                    {
                        let _ = q.conn.send_stream(id).reset(error_code);
                    }
                    if let Some(&tok) = self.tok_by_stream.get(&(tid, id)) {
                        let mut close_now = false;
                        if let Some(c) = self.tcp_conns.get_mut(&tok) {
                            match &mut c.state {
                                ClientTcpState::WaitServerReply {
                                    pending_to_quic,
                                    q_pos,
                                    tcp_eof,
                                    ..
                                } => {
                                    pending_to_quic.clear();
                                    *q_pos = 0;
                                    *tcp_eof = true;
                                }
                                ClientTcpState::Relaying {
                                    pending_to_quic,
                                    q_pos,
                                    tcp_rx_cache,
                                    tcp_rx_pos,
                                    pending_to_tcp,
                                    tcp_eof,
                                    quic_eof,
                                    ..
                                } => {
                                    pending_to_quic.clear();
                                    *q_pos = 0;
                                    tcp_rx_cache.clear();
                                    *tcp_rx_pos = 0;
                                    *tcp_eof = true;
                                    if *quic_eof && pending_to_tcp.is_empty() {
                                        close_now = true;
                                    }
                                }
                                _ => {}
                            }
                        }
                        if close_now {
                            self.close_tcp_conn_clean(tok);
                        }
                    }
                }
                QuicEvent::DatagramReceived => {
                    self.drain_incoming_datagrams(tid, now);
                }
                _ => {}
            }
        }
        self.scratch_quic_events = quic_events;
        if let Some(reason) = lost_reason {
            self.reset_quic_conn(tid, &reason);
        }
        self.flush_pending_rate_sync(tid);

        // 清理超时的 WaitQuicReady 连接（仅在主隧道驱动时执行一次）
        if is_primary {
            let mut timed_out = Vec::new();
            for (&tok, c) in &self.tcp_conns {
                if let ClientTcpState::WaitQuicReady { created_at, .. } = c.state {
                    if now.saturating_duration_since(created_at) > PENDING_OPEN_TIMEOUT {
                        timed_out.push(tok);
                    }
                }
            }
            for tok in timed_out {
                self.close_tcp_conn(tok);
            }
        }

        // 3.5) 执行一轮属于本隧道的延迟 QUIC->TCP/UDP 与 UDP 边缘触发（EPOLLET）续传
        let n_quic = self.deferred_quic_reads.len();
        for _ in 0..n_quic {
            if let Some((q_tid, sid)) = self.deferred_quic_reads.pop_front() {
                let active = self.tok_by_stream.contains_key(&(q_tid, sid))
                    || self.udp_sess_by_stream.contains_key(&(q_tid, sid));
                if q_tid == tid {
                    if active {
                        self.pump_quic_to_tcp(q_tid, sid);
                    }
                } else if active {
                    self.deferred_quic_reads.push_back((q_tid, sid));
                }
            }
        }
        if is_primary {
            let _ = self.pump_ready_deferred_udp_reads();
        }

        // 3.8) 根据真实 QUIC 路径丢包统计更新自适应 FEC (K, M)，并刷出已到期微聚合尾校验包
        if let Some(ref mut q) = self.tunnels.get_mut(tid).and_then(|t| t.quic.as_mut()) {
            if q.udp_fec_cap {
                let ps = q.conn.stats().path;
                q.fec_tx
                    .observe_path_stats(ps.sent_packets, ps.lost_packets, ps.rtt, now);
                self.scratch_fec_dgrams.clear();
                q.fec_tx
                    .flush_expired_tails(now, &mut self.scratch_fec_dgrams);
                for dg in self.scratch_fec_dgrams.drain(..) {
                    let _ = q.conn.datagrams().send(dg, false);
                }
            }
        }

        // 4) 帧级流水线：严格逐帧排空短尾包后再喂下一帧，共享 sendmmsg tx_batch 填充 Pacer 令牌桶
        let (mut tx_batch, high_bdp) = if let Some(t) = self.tunnels.get_mut(tid) {
            t.more_tx_pending = false;
            (t.tx_batch.take(), t.high_bdp)
        } else {
            return Duration::from_secs(1);
        };
        let max_rounds = if high_bdp {
            HIGH_BDP_MAX_VIDEO_FRAME_ROUNDS_PER_PASS
        } else {
            MAX_VIDEO_FRAME_ROUNDS_PER_PASS
        };
        let max_tx = if high_bdp {
            HIGH_BDP_MAX_QUIC_TRANSMITS_PER_PASS
        } else {
            MAX_QUIC_TRANSMITS_PER_PASS
        };
        let mut total_emitted = 0usize;
        for round in 0..max_rounds {
            self.fair_udp_first = !self.fair_udp_first;
            let pumped = if is_primary && self.fair_udp_first {
                let u = self.pump_ready_deferred_udp_reads();
                let t = self.pump_ready_deferred_tcp_reads(tid, now);
                u || t
            } else {
                let t = self.pump_ready_deferred_tcp_reads(tid, now);
                let u = if is_primary {
                    self.pump_ready_deferred_udp_reads()
                } else {
                    false
                };
                t || u
            };
            if round > 0 && !pumped {
                break;
            }
            let budget = max_tx.saturating_sub(total_emitted);
            if budget == 0 {
                if let Some(t) = self.tunnels.get_mut(tid) {
                    t.more_tx_pending = true;
                }
                break;
            }
            let emitted = self.flush_quic_transmits_into(tid, outer, now, &mut tx_batch, budget);
            total_emitted += emitted;
            let more_pending = self.tunnels.get(tid).is_some_and(|t| t.more_tx_pending);
            if more_pending || (round > 0 && emitted == 0) {
                break;
            }
            let has_more_ready = (self.has_deferred_tcp_read_for(tid)
                && self
                    .tunnels
                    .get(tid)
                    .and_then(|t| t.quic.as_ref())
                    .is_none_or(|q| q.burst_drained))
                || (is_primary && self.has_ready_deferred_udp_read());
            if !has_more_ready {
                break;
            }
        }
        Self::finish_tx_batch(outer, now, &mut tx_batch);
        if let Some(t) = self.tunnels.get_mut(tid) {
            t.tx_batch = tx_batch;
        }

        // 5) 计算精确的下一次唤醒时间（配合 Linux timerfd 实现 1.6ms Brutal Pacer 精准唤醒）
        let has_ready_tcp_read = self.has_deferred_tcp_read_for(tid)
            && self
                .tunnels
                .get(tid)
                .and_then(|t| t.quic.as_ref())
                .is_none_or(|q| q.burst_drained);
        let has_ready_udp_read = is_primary && self.has_ready_deferred_udp_read();
        let has_deferred_quic = self.deferred_quic_reads.iter().any(|(t, _)| *t == tid);
        let more_tx_pending = self.tunnels.get(tid).is_some_and(|t| t.more_tx_pending);
        if more_tx_pending || has_ready_tcp_read || has_ready_udp_read || has_deferred_quic {
            return Duration::ZERO;
        }
        let mut wait = Duration::from_secs(1);
        self.scratch_fec_delivered.clear();
        if let Some(t) = self.tunnels.get_mut(tid) {
            if let Some(ref mut q) = t.quic {
                if let Some(tm) = q.conn.poll_timeout() {
                    wait = wait.min(tm.saturating_duration_since(now));
                }
                if !(q.established && q.ctrl_negotiated) {
                    let hs_dl = q.created_at + QUIC_HANDSHAKE_TIMEOUT;
                    wait = wait.min(hs_dl.saturating_duration_since(now));
                }
                q.fec_rx
                    .drain_expired_reorders(now, &mut self.scratch_fec_delivered);
                if let Some(dl) = q.fec_rx.next_reorder_deadline() {
                    wait = wait.min(dl.saturating_duration_since(now));
                }
                if let Some(dl) = q.fec_tx.next_flush_deadline() {
                    wait = wait.min(dl.saturating_duration_since(now));
                }
                if !q.burst_drained {
                    let fuse = q.burst_started_at + Duration::from_millis(120);
                    wait = wait.min(fuse.saturating_duration_since(now));
                }
            } else if allow_connect && outer_ready {
                wait = wait.min(QUIC_RECONNECT_BACKOFF);
            }
        }
        if !self.scratch_fec_delivered.is_empty() {
            self.deliver_scratch_udp_to_local_client(tid);
        }
        wait
    }

    #[inline]
    fn has_deferred_tcp_read_for(&self, tid: u64) -> bool {
        self.deferred_tcp_reads.iter().any(|tok| {
            matches!(
                self.tcp_conns.get(tok).map(|c| &c.state),
                Some(ClientTcpState::Relaying { tunnel_id, .. }) if *tunnel_id == tid
            )
        })
    }

    fn pump_ready_deferred_tcp_reads(&mut self, tid: u64, now: Instant) -> bool {
        let n_tcp = self.deferred_tcp_reads.len();
        if n_tcp == 0 {
            return false;
        }
        let mut pumped = false;
        for _ in 0..n_tcp {
            if self
                .tunnels
                .get(tid)
                .and_then(|t| t.quic.as_ref())
                .is_some_and(|q| !q.burst_drained)
            {
                break;
            }
            if let Some(tok) = self.deferred_tcp_reads.pop_front() {
                let belongs = matches!(
                    self.tcp_conns.get(&tok).map(|c| &c.state),
                    Some(ClientTcpState::Relaying { tunnel_id, .. }) if *tunnel_id == tid
                );
                if belongs {
                    self.handle_tcp_readable(tok, now);
                    pumped = true;
                } else if self.tcp_conns.contains_key(&tok) {
                    self.deferred_tcp_reads.push_back(tok);
                }
            }
        }
        pumped
    }

    fn is_udp_session_ready_for_read(&mut self, session_id: u32) -> bool {
        let Some(sess) = self.udp_sessions.get(&session_id) else {
            return false;
        };
        let dgram_low_water = self.tunnels.primary.quic_windows.dgram_buf_size / 4;
        let primary_tid = self.tunnels.primary.id;
        let pending_empty = sess.q_pos >= sess.pending_to_quic.len();
        let bound_to_primary = sess.quic_stream.is_some_and(|(t, _)| t == primary_tid);
        self.tunnels.primary.quic.as_mut().is_none_or(|q| {
            if !(q.established && q.ctrl_negotiated) {
                true
            } else if q.udp_fec_cap {
                q.conn.datagrams().send_buffer_space() >= dgram_low_water
            } else if q.udp_stream_cap {
                q.burst_drained && (!bound_to_primary || pending_empty)
            } else {
                q.conn.datagrams().send_buffer_space() >= dgram_low_water
            }
        })
    }

    fn has_ready_deferred_udp_read(&mut self) -> bool {
        let sids: Vec<u32> = self.deferred_udp_reads.iter().copied().collect();
        sids.into_iter()
            .any(|sid| self.is_udp_session_ready_for_read(sid))
    }

    fn pump_ready_deferred_udp_reads(&mut self) -> bool {
        let n_udp = self.deferred_udp_reads.len();
        if n_udp == 0 {
            return false;
        }
        let mut skipped = VecDeque::new();
        let mut pumped = false;
        for _ in 0..n_udp {
            if let Some(sid) = self.deferred_udp_reads.pop_front() {
                if !self.udp_sessions.contains_key(&sid) {
                    continue;
                }
                if self.is_udp_session_ready_for_read(sid) {
                    self.handle_local_udp_readable(sid);
                    pumped = true;
                } else {
                    skipped.push_back(sid);
                }
            }
        }
        while let Some(sid) = skipped.pop_back() {
            self.deferred_udp_reads.push_front(sid);
        }
        pumped
    }

    fn finish_tx_batch(
        outer: &mut ClientOuter<'_>,
        now: Instant,
        tx_batch: &mut Option<UdpSendBatch>,
    ) {
        let Some(ref mut batch) = tx_batch else {
            return;
        };
        if batch.is_empty() {
            return;
        }
        match outer {
            ClientOuter::Forward { worker, tunnel_key } => {
                if let Some(up_tok) = worker.ready_upstream_tok(*tunnel_key) {
                    let _ = worker.flush_batched_uplink(up_tok, batch, now);
                } else {
                    batch.clear();
                }
            }
            ClientOuter::Reverse { worker, flow_addr } => {
                if let Some(fa) = *flow_addr {
                    let (sp, sb) = batch.flush_to(&worker.listen_sock);
                    if sp > 0 {
                        worker.record_downlink_sent(fa, sp, sb, now);
                    }
                } else {
                    batch.clear();
                }
            }
            ClientOuter::Trunk { .. } => {
                batch.clear();
            }
        }
    }

    fn flush_quic_transmits_into(
        &mut self,
        tid: u64,
        outer: &mut ClientOuter<'_>,
        now: Instant,
        tx_batch: &mut Option<UdpSendBatch>,
        max_pkts: usize,
    ) -> usize {
        let Some(tunnel) = self.tunnels.get_mut(tid) else {
            return 0;
        };
        let full_pkt_thresh = (tunnel.inner_mtu as usize).saturating_sub(64);
        let Some(ref mut q) = tunnel.quic else {
            return 0;
        };
        let mut count = 0usize;
        let mut saw_tail = false;

        match outer {
            ClientOuter::Forward { worker, tunnel_key } => {
                let ready_tok = worker.ready_upstream_tok(*tunnel_key);
                if let (Some(up_tok), Some(ref mut batch)) = (ready_tok, tx_batch) {
                    while count < max_pkts {
                        self.tx_scratch.clear();
                        let Some(t) = q.conn.poll_transmit(now, 1, &mut self.tx_scratch) else {
                            break;
                        };
                        if t.size == 0 {
                            break;
                        }
                        if t.size > 20 {
                            q.burst_bytes_rem =
                                q.burst_bytes_rem.saturating_sub(t.size.saturating_sub(12));
                        }
                        if t.size > 20 && t.size < full_pkt_thresh {
                            saw_tail = true;
                        }
                        let pkt = &self.tx_scratch[..t.size];
                        if batch.is_full() {
                            let _ = worker.flush_batched_uplink(up_tok, batch, now);
                        }
                        if let Some(slot) = batch.next_slot_mut() {
                            if let Some(wn) = worker.wrap_uplink_into_slot(up_tok, pkt, slot, now) {
                                batch.commit_slot(wn, pkt.len() as u64, None);
                            }
                        }
                        count += 1;
                    }
                } else {
                    while count < max_pkts {
                        self.tx_scratch.clear();
                        let Some(t) = q.conn.poll_transmit(now, 1, &mut self.tx_scratch) else {
                            break;
                        };
                        if t.size == 0 {
                            break;
                        }
                        if t.size > 20 {
                            q.burst_bytes_rem =
                                q.burst_bytes_rem.saturating_sub(t.size.saturating_sub(12));
                        }
                        if t.size > 20 && t.size < full_pkt_thresh {
                            saw_tail = true;
                        }
                        worker.send_uplink_single(*tunnel_key, &self.tx_scratch[..t.size], now);
                        count += 1;
                    }
                }
            }
            ClientOuter::Reverse { worker, flow_addr } => {
                let Some(fa) = *flow_addr else {
                    return 0;
                };
                if let Some(ref mut batch) = tx_batch {
                    while count < max_pkts {
                        self.tx_scratch.clear();
                        let Some(t) = q.conn.poll_transmit(now, 1, &mut self.tx_scratch) else {
                            break;
                        };
                        if t.size == 0 {
                            break;
                        }
                        if t.size > 20 {
                            q.burst_bytes_rem =
                                q.burst_bytes_rem.saturating_sub(t.size.saturating_sub(12));
                        }
                        if t.size > 20 && t.size < full_pkt_thresh {
                            saw_tail = true;
                        }
                        let pkt = &self.tx_scratch[..t.size];
                        if batch.is_full() {
                            let (sp, sb) = batch.flush_to(&worker.listen_sock);
                            if sp > 0 {
                                worker.record_downlink_sent(fa, sp, sb, now);
                            }
                        }
                        if let Some(slot) = batch.next_slot_mut() {
                            if let Some((wn, peer_addr)) =
                                worker.encrypt_downlink_into_slot(fa, pkt, slot, now)
                            {
                                batch.commit_slot(wn, pkt.len() as u64, Some(peer_addr));
                            }
                        }
                        count += 1;
                    }
                } else {
                    while count < max_pkts {
                        self.tx_scratch.clear();
                        let Some(t) = q.conn.poll_transmit(now, 1, &mut self.tx_scratch) else {
                            break;
                        };
                        if t.size == 0 {
                            break;
                        }
                        if t.size > 20 {
                            q.burst_bytes_rem =
                                q.burst_bytes_rem.saturating_sub(t.size.saturating_sub(12));
                        }
                        if t.size > 20 && t.size < full_pkt_thresh {
                            saw_tail = true;
                        }
                        worker.deliver_downlink_single(fa, &self.tx_scratch[..t.size], now);
                        count += 1;
                    }
                }
            }
            ClientOuter::Trunk { tx, ready } => {
                if !*ready {
                    return 0;
                }
                while count < max_pkts {
                    self.tx_scratch.clear();
                    let Some(t) = q.conn.poll_transmit(now, 1, &mut self.tx_scratch) else {
                        break;
                    };
                    if t.size == 0 {
                        break;
                    }
                    if t.size > 20 {
                        q.burst_bytes_rem =
                            q.burst_bytes_rem.saturating_sub(t.size.saturating_sub(12));
                    }
                    if t.size > 20 && t.size < full_pkt_thresh {
                        saw_tail = true;
                    }
                    tx(&self.tx_scratch[..t.size], now);
                    count += 1;
                }
            }
        }
        if count >= max_pkts {
            tunnel.more_tx_pending = true;
        } else if !q.burst_drained
            && (saw_tail
                || q.burst_bytes_rem == 0
                || now.saturating_duration_since(q.burst_started_at) >= Duration::from_millis(120))
        {
            q.burst_drained = true;
            q.burst_bytes_rem = 0;
        }
        count
    }

    /// 动态双向 Brutal 配额同步：本地立即按服务端上限钳制更新上行 `BrutalRateHandle`，
    /// 并优先经独立 `Dir::Uni` 单向流（不受 1024 条双向 TCP 流满载影响）向远端 `ProxyServer` 发送 `CtrlRateUpdate`。
    pub(crate) fn push_dynamic_rate(&mut self, up_bps: u64, down_bps: u64) -> bool {
        let eff_up = up_bps.max(512_000);
        let eff_down = down_bps.max(512_000);
        self.tunnels.primary.up_bps = eff_up;
        self.tunnels.primary.down_bps = eff_down;
        let Some(ref mut q) = self.tunnels.primary.quic else {
            return false;
        };
        let clamped_up = q
            .server_max_up_bps
            .map_or(eff_up, |cap| eff_up.min(cap))
            .max(512_000);
        let up_bytes = (clamped_up / 8).max(super::brutal::MIN_BRUTAL_BYTES_PER_SEC);
        q.rate_handle.store(up_bytes);
        if !q.established || !q.ctrl_negotiated {
            q.pending_rate_sync = Some((eff_up, eff_down));
            return false;
        }
        if let Some(sid) = q.conn.streams().open(Dir::Uni) {
            let frame = CtrlHello {
                up_bps: eff_up,
                down_bps: eff_down,
            }
            .encode_rate_update();
            let wrote = matches!(
                q.conn.send_stream(sid).write(&frame),
                Ok(n) if n == frame.len()
            );
            if wrote && q.conn.send_stream(sid).finish().is_ok() {
                q.pending_rate_sync = None;
                return true;
            }
            let _ = q.conn.send_stream(sid).reset(VarInt::from_u32(0));
        }
        q.pending_rate_sync = Some((eff_up, eff_down));
        false
    }

    pub(crate) fn feed_trunk_rx_bytes(&mut self, pkt: BytesMut) {
        if !pkt.is_empty() {
            self.tunnels.primary.rx_queue.push_back(pkt);
        }
    }

    #[allow(dead_code)]
    pub(crate) fn drive_trunk(
        &mut self,
        ready: bool,
        now: Instant,
        tx: &mut dyn FnMut(&[u8], Instant),
    ) -> Duration {
        self.drive_trunk_with_epoch(ready, 0, now, tx)
    }

    pub(crate) fn drive_trunk_with_epoch(
        &mut self,
        outer_alive: bool,
        outer_epoch: u64,
        now: Instant,
        tx: &mut dyn FnMut(&[u8], Instant),
    ) -> Duration {
        let tid = self.tunnels.primary.id;
        self.sync_outer_for_tunnel(tid, outer_alive, outer_epoch, true);
        self.drive_tunnel(
            tid,
            &mut ClientOuter::Trunk {
                tx,
                ready: outer_alive,
            },
            now,
            true,
        )
    }

    pub(crate) fn handle_trunk_poll_event(&mut self, ev: &MioEvent, now: Instant) {
        let tok = ev.token();
        if tok.0 >= PROXY_CLIENT_TOK_BASE && tok.0 < usize::MAX - 5 {
            self.handle_local_event(ev, now);
        }
    }

    pub(crate) fn is_trunk_ready(&self) -> bool {
        self.is_primary_ready()
    }

    pub(crate) fn on_trunk_circuit_down(&mut self, reason: &str) {
        let tid = self.tunnels.primary.id;
        self.reset_quic_conn(tid, reason);
    }

    pub(crate) fn gc_trunk_timers(&mut self, now: Instant) {
        self.udp_reassembler.gc(now);
    }

    pub(crate) fn shutdown_trunk(&mut self) {
        self.shutdown_all();
    }

    #[cfg(test)]
    #[allow(dead_code)]
    pub(crate) fn primary_up_rate_bytes_per_sec(&self) -> Option<u64> {
        self.tunnels
            .primary
            .quic
            .as_ref()
            .map(|q| q.rate_handle.load())
    }

    fn shutdown_all(&mut self) {
        if let Some(mut l) = self.socks_listener.take() {
            let _ = self.poll.registry().deregister(&mut l);
        }
        for (_, mut l, _) in self.fwd_listeners.drain(..) {
            let _ = self.poll.registry().deregister(&mut l);
        }
        let all_toks: Vec<Token> = self.tcp_conns.keys().copied().collect();
        for tok in all_toks {
            self.close_tcp_conn(tok);
        }
        let primary_tid = self.tunnels.primary.id;
        self.reset_quic_conn(primary_tid, "shutdown");
        if let Some(sb_tid) = self.tunnels.standby.as_ref().map(|s| s.id) {
            self.reset_quic_conn(sb_tid, "shutdown");
        }
        let drain_tids: Vec<u64> = self.tunnels.draining.iter().map(|d| d.id).collect();
        for d_tid in drain_tids {
            self.reset_quic_conn(d_tid, "shutdown");
        }
        for (_, mut sess) in self.udp_sessions.drain() {
            let _ = self.poll.registry().deregister(&mut sess.sock);
        }
        self.udp_sess_by_tok.clear();
        self.udp_sess_by_stream.clear();
        self.deferred_udp_reads.clear();
    }
}

struct StandbyOuter {
    client: ClientWorker,
    tid: u64,
    deadline: Instant,
    target_addr: SocketAddr,
    up_bps: u64,
    down_bps: u64,
    high_bdp: bool,
}

struct DrainingOuter {
    client: ClientWorker,
    tid: u64,
    deadline: Instant,
}

fn pick_free_token_slot(
    primary: &ClientWorker,
    standby: Option<&StandbyOuter>,
    draining: &[DrainingOuter],
) -> Option<usize> {
    (0..MAX_HOT_SWITCH_CLIENT_SLOTS).find(|&slot| {
        primary.token_slot() != slot
            && standby.is_none_or(|s| s.client.token_slot() != slot)
            && draining.iter().all(|d| d.client.token_slot() != slot)
    })
}

#[allow(clippy::too_many_arguments)]
fn trigger_proxy_client_hot_switch(
    path: &str,
    cpu: &CpuAccelInfo,
    shared_poll: &SharedPoll,
    telemetry: &Option<Arc<TelemetryHub>>,
    tunnel_key: SocketAddr,
    timeout_secs: u64,
    primary_client: &ClientWorker,
    standby_slot: &mut Option<StandbyOuter>,
    draining_slots: &mut Vec<DrainingOuter>,
    engine: &mut ProxyClientEngine,
    now: Instant,
) {
    let hot = match load_proxy_client_hot_config(path) {
        Ok(c) => c,
        Err(e) => {
            log(
                "proxy-client",
                &format!("HOT-SWITCH ignored (invalid config): {}", e),
            );
            return;
        }
    };

    let base = primary_client.config();
    let mut new_cfg = base.clone();

    new_cfg.server_addr = match (&hot.server_host, hot.server_port) {
        (Some(h), Some(p)) => match resolve_host_port(h, p) {
            Ok(a) => a,
            Err(e) => {
                log("proxy-client", &format!("HOT-SWITCH ignored: {}", e));
                return;
            }
        },
        (Some(h), None) => match resolve_host_port(h, base.server_addr.port()) {
            Ok(a) => a,
            Err(e) => {
                log("proxy-client", &format!("HOT-SWITCH ignored: {}", e));
                return;
            }
        },
        (None, Some(p)) => SocketAddr::new(base.server_addr.ip(), p),
        (None, None) => base.server_addr,
    };

    if let Some(ref psk_path) = hot.psk_file {
        match read_psk_file(psk_path) {
            Ok(k) => new_cfg.psk = k,
            Err(e) => {
                log("proxy-client", &format!("HOT-SWITCH ignored: {}", e));
                return;
            }
        }
    } else if let Some(ref psk_str) = hot.psk {
        new_cfg.psk = psk_str.as_bytes().to_vec();
    }

    if let Some(scope) = hot.stun_scope {
        new_cfg.stun_scope = if scope.is_empty() { None } else { Some(scope) };
    }
    if let Some(cipher) = hot.cipher_pref {
        new_cfg.cipher_pref = cipher;
    }
    if let Some(ver) = hot.dtls_min_version {
        new_cfg.dtls_min_version = ver;
    }
    if let Some(lh) = hot.lane_hunt {
        new_cfg.lane_hunt.enabled = lh;
    }
    if let Some(p) = hot.lane_probes {
        new_cfg.lane_hunt.probes = p;
    }
    if let Some(r) = hot.lane_rounds {
        new_cfg.lane_hunt.max_rounds = r;
    }
    new_cfg.lane_hunt = new_cfg.lane_hunt.normalized();
    if let Some(rot) = hot.rotate_interval_secs {
        new_cfg.rotate_interval_secs = rot;
    }

    let new_up = hot.up_bps.unwrap_or_else(|| engine.primary_up_bps());
    let new_down = hot.down_bps.unwrap_or_else(|| engine.primary_down_bps());
    let new_high_bdp = hot.high_bdp.unwrap_or_else(|| engine.primary_high_bdp());

    let unchanged = new_cfg.server_addr == base.server_addr
        && new_cfg.psk == base.psk
        && new_cfg.stun_scope == base.stun_scope
        && new_cfg.cipher_pref == base.cipher_pref
        && new_cfg.dtls_min_version == base.dtls_min_version
        && new_cfg.lane_hunt.enabled == base.lane_hunt.enabled
        && new_cfg.lane_hunt.probes == base.lane_hunt.probes
        && new_cfg.lane_hunt.max_rounds == base.lane_hunt.max_rounds
        && new_cfg.rotate_interval_secs == base.rotate_interval_secs
        && new_up == engine.primary_up_bps()
        && new_down == engine.primary_down_bps()
        && new_high_bdp == engine.primary_high_bdp();
    if unchanged {
        log("proxy-client", "HOT-SWITCH config unchanged (no-op)");
        return;
    }

    // 若上一次预热尚未完成，先取消旧预热槽
    if let Some(mut old_sb) = standby_slot.take() {
        old_sb.client.graceful_shutdown_all();
        engine.abort_standby();
    }

    // 若排空队列已满，提前淘汰最老的一条排空隧道腾出令牌槽
    if pick_free_token_slot(primary_client, None, draining_slots).is_none()
        && !draining_slots.is_empty()
    {
        let mut oldest = draining_slots.remove(0);
        oldest.client.graceful_shutdown_all();
        engine.drop_draining_tunnel(oldest.tid);
    }
    let Some(token_slot) = pick_free_token_slot(primary_client, None, draining_slots) else {
        log(
            "proxy-client",
            "HOT-SWITCH skipped: no free client token slot available",
        );
        return;
    };

    let target_addr = new_cfg.server_addr;
    let wan_mtu = new_cfg.wan_mtu;
    let udp_batch = new_cfg.udp_batch;
    let dtls_pool = build_dimpl_config_pool_for(
        new_cfg.cipher_pref,
        cpu,
        true,
        wan_mtu,
        outer_udp_hdr_len(target_addr),
    );
    let sb_client = ClientWorker::new_for_proxy_client_slot(
        0,
        new_cfg,
        dtls_pool,
        shared_poll.clone(),
        telemetry.clone(),
        tunnel_key,
        token_slot,
    );
    let sb_tid = engine.start_standby(
        target_addr,
        wan_mtu,
        new_high_bdp,
        udp_batch,
        new_up,
        new_down,
    );
    let dur = Duration::from_secs(if timeout_secs == 0 {
        DEFAULT_HOT_SWITCH_TIMEOUT_SECS
    } else {
        timeout_secs
    });
    *standby_slot = Some(StandbyOuter {
        client: sb_client,
        tid: sb_tid,
        deadline: now + dur,
        target_addr,
        up_bps: new_up,
        down_bps: new_down,
        high_bdp: new_high_bdp,
    });
    log(
        "proxy-client",
        &format!(
            "HOT-SWITCH pre-warming standby#{} -> {} (up={:.0}Mbps down={:.0}Mbps high_bdp={} timeout={}s)",
            sb_tid,
            target_addr,
            new_up as f64 / 1e6,
            new_down as f64 / 1e6,
            if new_high_bdp { "on" } else { "off" },
            dur.as_secs()
        ),
    );
}

fn socks5_reply(rep: u8, bind: Option<SocketAddr>) -> Vec<u8> {
    let mut out = Vec::with_capacity(22);
    out.extend_from_slice(&[0x05, rep, 0x00]);
    match bind {
        Some(SocketAddr::V4(v4)) => {
            out.push(0x01);
            out.extend_from_slice(&v4.ip().octets());
            out.extend_from_slice(&v4.port().to_be_bytes());
        }
        Some(SocketAddr::V6(v6)) => {
            out.push(0x04);
            out.extend_from_slice(&v6.ip().octets());
            out.extend_from_slice(&v6.port().to_be_bytes());
        }
        None => {
            out.extend_from_slice(&[0x01, 0, 0, 0, 0, 0, 0]);
        }
    }
    out
}

/// 启动内嵌类 Hy2 代理客户端（`webrtc-cloak proxy --client`）。
pub fn run_proxy_client(cfg: ProxyClientConfig) -> std::io::Result<()> {
    run_proxy_client_with_ready(cfg, None)
}

/// 启动内嵌代理客户端，并在端到端 STUN + DTLS 1.3 + QUIC + CtrlHello 真正协商就绪时置位 `ready_signal`。
pub fn run_proxy_client_with_ready(
    mut cfg: ProxyClientConfig,
    ready_signal: Option<Arc<AtomicBool>>,
) -> std::io::Result<()> {
    let quiet = cfg.client.quiet;
    let stop = cfg.client.stop.clone();
    let hot_config_path = cfg.hot_config_path.clone();
    let reload_trigger = cfg.reload_trigger.clone();
    let hot_switch_timeout_secs = cfg.hot_switch_timeout_secs;
    PROXY_QUIET.with(|q| q.set(quiet));
    if cfg.client.workers > 1 && !quiet {
        eprintln!("[proxy-client] WARN: embedded proxy client uses a single persistent tunnel; clamping --workers to 1.");
    }
    cfg.client.workers = 1;

    let cpu = detect_cpu_accel();
    let dtls_pool = build_dimpl_config_pool_for(
        cfg.client.cipher_pref,
        &cpu,
        true,
        cfg.client.wan_mtu,
        outer_udp_hdr_len(cfg.client.server_addr),
    );
    let telemetry = TelemetryHub::start(
        "proxy-client",
        &cfg.client.telemetry,
        1,
        cfg.client.wan_mtu,
        quiet,
        stop.clone(),
    );

    let mut poll = Poll::new()?;
    register_shutdown_poll(&poll, quiet, stop.is_some());
    register_reload_poll(&poll, quiet, hot_config_path.is_some());
    let mut fine_timer = FineTimer::new(poll.registry());
    let shared_poll = SharedPoll::new(poll.registry().try_clone()?);

    let mut engine = ProxyClientEngine::new(shared_poll.clone(), &cfg)?;
    let tunnel_key = proxy_tunnel_key();

    if !quiet {
        let socks_desc = cfg
            .socks_listen
            .map(|a| a.to_string())
            .unwrap_or_else(|| "off".to_string());
        let fwds_desc: Vec<String> = cfg
            .tcp_forwards
            .iter()
            .map(|f| format!("{}->{}", f.listen, f.target))
            .collect();
        let hot_desc = hot_config_path.as_deref().unwrap_or("off");
        let w = engine.primary_quic_windows();
        let hbdp_desc = if engine.primary_high_bdp() {
            format!(
                "on(win={}/{}/{}MiB)",
                w.stream_recv_window / (1024 * 1024),
                w.conn_send_window / (1024 * 1024),
                w.conn_recv_window / (1024 * 1024)
            )
        } else {
            "off".to_string()
        };
        println!(
            "[proxy-client] CPU arch={} hw_accel=[{}] recommended={} server={} socks5={} tcp_fwds=[{}] brutal={:.0}/{:.0}Mbps inner_mtu={} high_bdp={} dtls=dimpl-{} udp_batch={} hot_config={}",
            cpu.arch,
            cpu.features.join(", "),
            cpu.recommended.name(),
            cfg.client.server_addr,
            socks_desc,
            fwds_desc.join(","),
            cfg.up_bps as f64 / 1e6,
            cfg.down_bps as f64 / 1e6,
            engine.primary_inner_mtu(),
            hbdp_desc,
            cfg.client.dtls_min_version.as_str(),
            format_udp_batch_mode(cfg.client.udp_batch),
            hot_desc,
        );
    }

    let stats_dur = Duration::from_secs(cfg.client.stats_interval_secs);
    let stats_enabled = cfg.client.stats_interval_secs > 0;
    let mut primary_client = ClientWorker::new_for_proxy_client(
        0,
        cfg.client,
        dtls_pool,
        shared_poll.clone(),
        telemetry.clone(),
        tunnel_key,
    );
    let mut standby_slot: Option<StandbyOuter> = None;
    let mut draining_slots: Vec<DrainingOuter> = Vec::new();

    let telemetry_dur = telemetry
        .as_ref()
        .map(|th| th.interval())
        .unwrap_or(Duration::from_secs(TELEMETRY_DEFAULT_INTERVAL_SECS));
    let mut last_telemetry = Instant::now();
    let mut last_stats = last_telemetry;
    let mut last_gc = last_telemetry;
    let mut events = Events::with_capacity(MIO_EVENTS_CAP);

    loop {
        if is_shutdown_requested(stop.as_ref(), quiet) {
            break;
        }

        let now = Instant::now();
        if let Some(ref hot_path) = hot_config_path {
            if take_reload_requested(reload_trigger.as_ref(), quiet) {
                trigger_proxy_client_hot_switch(
                    hot_path,
                    &cpu,
                    &shared_poll,
                    &telemetry,
                    tunnel_key,
                    hot_switch_timeout_secs,
                    &primary_client,
                    &mut standby_slot,
                    &mut draining_slots,
                    &mut engine,
                    now,
                );
            }
        }

        // 1) 驱动主隧道
        let primary_tid = engine.primary_id();
        primary_client.ensure_persistent_tunnel(tunnel_key, now);
        let (w_outer, mut p_promoted, mut p_ready) = primary_client.process_timers_relay(now);
        engine.sync_outer_for_tunnel(
            primary_tid,
            primary_client.has_live_or_migrating_tunnel(tunnel_key),
            primary_client.non_mbb_epoch(),
            true,
        );
        let w_inner = engine.drive_tunnel(
            primary_tid,
            &mut ClientOuter::Forward {
                worker: &mut primary_client,
                tunnel_key,
            },
            now,
            true,
        );
        if let Some(ref sig) = ready_signal {
            let ready = engine.is_primary_ready();
            if sig.load(std::sync::atomic::Ordering::Relaxed) != ready {
                sig.store(ready, std::sync::atomic::Ordering::Release);
            }
        }
        let mut wait = w_outer.min(w_inner);

        // 2) 驱动 Make-Before-Break 预热备隧道，并判定就绪原子切流或超时自动回滚
        let mut sb_promoted = Vec::new();
        let mut sb_ready = Vec::new();
        let mut promote_standby_now = false;
        let mut abort_standby_now = false;
        if let Some(ref mut sb) = standby_slot {
            sb.client.ensure_persistent_tunnel(tunnel_key, now);
            let (ws_out, sp, sr) = sb.client.process_timers_relay(now);
            sb_promoted = sp;
            sb_ready = sr;
            let ws_in = engine.drive_tunnel(
                sb.tid,
                &mut ClientOuter::Forward {
                    worker: &mut sb.client,
                    tunnel_key,
                },
                now,
                true,
            );
            wait = wait
                .min(ws_out)
                .min(ws_in)
                .min(sb.deadline.saturating_duration_since(now));
            if engine.is_standby_ready() {
                promote_standby_now = true;
            } else if now >= sb.deadline {
                abort_standby_now = true;
            }
        }
        if promote_standby_now {
            if let Some(sb) = standby_slot.take() {
                let old_client = std::mem::replace(&mut primary_client, sb.client);
                if let Some((old_tid, remaining)) = engine.promote_standby() {
                    if remaining > 0 {
                        draining_slots.push(DrainingOuter {
                            client: old_client,
                            tid: old_tid,
                            deadline: now + Duration::from_secs(HOT_SWITCH_DRAIN_CAP_SECS),
                        });
                    } else {
                        let mut oc = old_client;
                        oc.graceful_shutdown_all();
                    }
                    log(
                        "proxy-client",
                        &format!(
                            "HOT-SWITCH PROMOTED tunnel#{} -> {} (up={:.0}Mbps down={:.0}Mbps high_bdp={}, draining_old_streams={})",
                            sb.tid,
                            sb.target_addr,
                            sb.up_bps as f64 / 1e6,
                            sb.down_bps as f64 / 1e6,
                            if sb.high_bdp { "on" } else { "off" },
                            remaining
                        ),
                    );
                }
                wait = Duration::ZERO;
            }
        } else if abort_standby_now {
            if let Some(mut sb) = standby_slot.take() {
                sb.client.graceful_shutdown_all();
                engine.abort_standby();
                log(
                    "proxy-client",
                    &format!(
                        "HOT-SWITCH ABORTED (standby#{} -> {} handshake timeout); keeping active tunnel {}",
                        sb.tid,
                        sb.target_addr,
                        primary_client.config().server_addr
                    ),
                );
            }
        }

        // 3) 驱动排空中的旧隧道（已有 TCP 流继续满速完成，归零或到宽限期后优雅关闭）
        type DrainPendingEvents = (Vec<(Token, SocketAddr)>, Vec<(Token, SocketAddr)>);
        let mut drain_states: Vec<DrainPendingEvents> = Vec::with_capacity(draining_slots.len());
        let mut finished_drains = Vec::new();
        for (idx, d) in draining_slots.iter_mut().enumerate() {
            let (wd_out, dp, dr) = d.client.process_timers_relay(now);
            engine.sync_outer_for_tunnel(
                d.tid,
                d.client.has_live_or_migrating_tunnel(tunnel_key),
                d.client.non_mbb_epoch(),
                false,
            );
            let wd_in = engine.drive_tunnel(
                d.tid,
                &mut ClientOuter::Forward {
                    worker: &mut d.client,
                    tunnel_key,
                },
                now,
                false,
            );
            wait = wait
                .min(wd_out)
                .min(wd_in)
                .min(d.deadline.saturating_duration_since(now));
            drain_states.push((dp, dr));
            if engine.active_stream_count_for(d.tid) == 0
                || !engine.has_draining_quic(d.tid)
                || now >= d.deadline
            {
                finished_drains.push(idx);
            }
        }
        for idx in finished_drains.into_iter().rev() {
            let mut d = draining_slots.remove(idx);
            drain_states.remove(idx);
            let leftover = engine.active_stream_count_for(d.tid);
            d.client.graceful_shutdown_all();
            engine.drop_draining_tunnel(d.tid);
            log(
                "proxy-client",
                &format!(
                    "HOT-SWITCH old tunnel#{} drained cleanly (forced_closed={})",
                    d.tid, leftover
                ),
            );
        }

        if now.duration_since(last_gc) >= Duration::from_secs(2) {
            last_gc = now;
            engine.udp_reassembler.gc(now);
        }

        if telemetry.is_some() && wait > telemetry_dur {
            wait = telemetry_dur;
        }
        let quiet_cap = Duration::from_millis(WORKER_QUIET_STOP_POLL_MS);
        if (stop.is_some() || reload_trigger.is_some()) && quiet && wait > quiet_cap {
            wait = quiet_cap;
        }

        if let Err(e) = fine_timer.arm_and_poll(&mut poll, &mut events, wait) {
            if e.kind() == ErrorKind::Interrupted {
                continue;
            }
            engine.shutdown_all();
            primary_client.graceful_shutdown_all();
            if let Some(mut sb) = standby_slot.take() {
                sb.client.graceful_shutdown_all();
            }
            for mut d in draining_slots.drain(..) {
                d.client.graceful_shutdown_all();
            }
            if let Some(ref th) = telemetry {
                th.shutdown();
            }
            return Err(e);
        }
        if is_shutdown_requested(stop.as_ref(), quiet) {
            break;
        }

        let now = Instant::now();
        let primary_tid = engine.primary_id();
        let mut p_reconnects: Vec<(Token, SocketAddr)> = Vec::new();
        let mut sb_reconnects: Vec<(Token, SocketAddr)> = Vec::new();
        let mut drain_reconnects: Vec<Vec<(Token, SocketAddr)>> =
            vec![Vec::new(); draining_slots.len()];
        #[cfg(unix)]
        let mut saw_reload_pipe = false;

        for ev in events.iter() {
            let tok = ev.token();
            #[cfg(unix)]
            if tok == SHUTDOWN_PIPE_TOKEN {
                continue;
            }
            #[cfg(unix)]
            if tok == RELOAD_PIPE_TOKEN {
                drain_reload_pipe();
                saw_reload_pipe = true;
                continue;
            }
            if tok == WAKE_TOKEN {
                continue;
            }
            if tok == PROXY_TIMER_TOKEN {
                fine_timer.drain();
                continue;
            }
            if tok.0 >= PROXY_CLIENT_TOK_BASE && tok.0 < usize::MAX - 5 {
                engine.handle_local_event(ev, now);
            } else if primary_client.owns_token(tok) {
                engine.set_rx_dispatch_tunnel(primary_tid);
                primary_client.handle_event_proxy(
                    tok,
                    &mut engine,
                    now,
                    &mut p_ready,
                    &mut p_promoted,
                    &mut p_reconnects,
                );
            } else if standby_slot
                .as_ref()
                .is_some_and(|sb| sb.client.owns_token(tok))
            {
                if let Some(ref mut sb) = standby_slot {
                    engine.set_rx_dispatch_tunnel(sb.tid);
                    sb.client.handle_event_proxy(
                        tok,
                        &mut engine,
                        now,
                        &mut sb_ready,
                        &mut sb_promoted,
                        &mut sb_reconnects,
                    );
                }
            } else {
                for (idx, d) in draining_slots.iter_mut().enumerate() {
                    if d.client.owns_token(tok) {
                        engine.set_rx_dispatch_tunnel(d.tid);
                        if let Some((ref mut dp, ref mut dr)) = drain_states.get_mut(idx) {
                            d.client.handle_event_proxy(
                                tok,
                                &mut engine,
                                now,
                                dr,
                                dp,
                                &mut drain_reconnects[idx],
                            );
                        }
                        break;
                    }
                }
            }
        }
        engine.set_rx_dispatch_tunnel(primary_tid);

        primary_client.process_post_events_relay(now, p_ready, p_promoted, p_reconnects);
        engine.sync_outer_for_tunnel(
            primary_tid,
            primary_client.has_live_or_migrating_tunnel(tunnel_key),
            primary_client.non_mbb_epoch(),
            true,
        );
        primary_client.ensure_persistent_tunnel(tunnel_key, Instant::now());

        if let Some(ref mut sb) = standby_slot {
            sb.client
                .process_post_events_relay(now, sb_ready, sb_promoted, sb_reconnects);
            sb.client
                .ensure_persistent_tunnel(tunnel_key, Instant::now());
        }
        for (idx, d) in draining_slots.iter_mut().enumerate() {
            if let Some((dp, dr)) = drain_states.get_mut(idx) {
                let dp = std::mem::take(dp);
                let dr = std::mem::take(dr);
                let rec = std::mem::take(&mut drain_reconnects[idx]);
                d.client.process_post_events_relay(now, dr, dp, rec);
            }
        }

        #[cfg(unix)]
        if saw_reload_pipe {
            if let Some(ref hot_path) = hot_config_path {
                let _ = take_reload_requested(reload_trigger.as_ref(), quiet);
                trigger_proxy_client_hot_switch(
                    hot_path,
                    &cpu,
                    &shared_poll,
                    &telemetry,
                    tunnel_key,
                    hot_switch_timeout_secs,
                    &primary_client,
                    &mut standby_slot,
                    &mut draining_slots,
                    &mut engine,
                    Instant::now(),
                );
            }
        }

        let post_now = Instant::now();
        if let Some(ref th) = telemetry {
            if post_now.duration_since(last_telemetry) >= telemetry_dur {
                last_telemetry = post_now;
                th.update_worker(0, primary_client.build_worker_snapshot());
            }
        }
        if stats_enabled && post_now.duration_since(last_stats) >= stats_dur {
            last_stats = post_now;
            let snap = primary_client.build_worker_snapshot();
            let q_rtt = engine
                .tunnels
                .primary
                .quic
                .as_ref()
                .map(|q| q.conn.rtt().as_secs_f64() * 1000.0)
                .unwrap_or(0.0);
            log(
                "proxy-client",
                &format!(
                    "stats outer_sport={} quic_rtt={:.1}ms tcp_active={} streams_total={} draining_tunnels={} udp_tx={} udp_rx={} tx={:.1}KB rx={:.1}KB loss={:.1}%",
                    snap.active_up_sport,
                    q_rtt,
                    engine.tcp_conns.len(),
                    engine.total_streams_opened,
                    draining_slots.len(),
                    engine.total_udp_tx,
                    engine.total_udp_rx,
                    snap.tx_bytes_total as f64 / 1024.0,
                    snap.rx_bytes_total as f64 / 1024.0,
                    snap.data_loss_pct,
                ),
            );
        }
    }

    engine.shutdown_all();
    primary_client.graceful_shutdown_all();
    if let Some(mut sb) = standby_slot.take() {
        sb.client.graceful_shutdown_all();
    }
    for mut d in draining_slots.drain(..) {
        d.client.graceful_shutdown_all();
    }
    if let Some(ref th) = telemetry {
        th.shutdown();
    }
    Ok(())
}

/// 启动反向内嵌类 Hy2 代理入口客户端（`webrtc-cloak proxy --client --reverse`）。
///
/// 被动监听公网 UDP 端口等待 NAT 后方的 `proxy --server --reverse` 主动反连，
/// 收到 DTLS Ready 会话后自动建立内层 No-op QUIC + Brutal 隧道并对外提供 SOCKS5 / `--tcp-forward`。
pub fn run_proxy_client_reverse(mut cfg: ReverseProxyClientConfig) -> std::io::Result<()> {
    let quiet = cfg.server.quiet;
    let stop = cfg.server.stop.clone();
    PROXY_QUIET.with(|q| q.set(quiet));
    if cfg.server.workers > 1 && !quiet {
        eprintln!("[proxy-rev-client] WARN: reverse proxy client runs in single-thread mode; clamping --workers to 1.");
    }
    cfg.server.workers = 1;

    let cpu = detect_cpu_accel();
    let dtls_pool = build_dimpl_config_pool_for(
        cfg.server.cipher_pref,
        &cpu,
        false,
        cfg.server.wan_mtu,
        outer_udp_hdr_len(cfg.server.listen_addr),
    );
    let telemetry = TelemetryHub::start(
        "proxy-rev-client",
        &cfg.server.telemetry,
        1,
        cfg.server.wan_mtu,
        quiet,
        stop.clone(),
    );

    let mut poll = Poll::new()?;
    register_shutdown_poll(&poll, quiet, stop.is_some());
    let mut fine_timer = FineTimer::new(poll.registry());
    let shared_poll = SharedPoll::new(poll.registry().try_clone()?);

    let mut engine = ProxyClientEngine::new_reverse(shared_poll.clone(), &cfg)?;

    if !quiet {
        let socks_desc = cfg
            .socks_listen
            .map(|a| a.to_string())
            .unwrap_or_else(|| "off".to_string());
        let fwds_desc: Vec<String> = cfg
            .tcp_forwards
            .iter()
            .map(|f| format!("{}->{}", f.listen, f.target))
            .collect();
        let w = engine.primary_quic_windows();
        let hbdp_desc = if engine.primary_high_bdp() {
            format!(
                "on(win={}/{}/{}MiB)",
                w.stream_recv_window / (1024 * 1024),
                w.conn_send_window / (1024 * 1024),
                w.conn_recv_window / (1024 * 1024)
            )
        } else {
            "off".to_string()
        };
        println!(
            "[proxy-rev-client] CPU arch={} hw_accel=[{}] recommended={} listen={} socks5={} tcp_fwds=[{}] brutal={:.0}/{:.0}Mbps inner_mtu={} high_bdp={} dtls=dimpl-{} udp_batch={}",
            cpu.arch,
            cpu.features.join(", "),
            cpu.recommended.name(),
            cfg.server.listen_addr,
            socks_desc,
            fwds_desc.join(","),
            cfg.up_bps as f64 / 1e6,
            cfg.down_bps as f64 / 1e6,
            engine.primary_inner_mtu(),
            hbdp_desc,
            cfg.server.dtls_min_version.as_str(),
            format_udp_batch_mode(cfg.server.udp_batch),
        );
    }

    let stats_dur = Duration::from_secs(cfg.server.stats_interval_secs);
    let stats_enabled = cfg.server.stats_interval_secs > 0;
    let seen_txids = Arc::new(Mutex::new(SeenTxidCache::new()));
    let registry = Arc::new(SharedV4Registry::new(1));

    let mut ingress = ServerWorker::new_for_relay(
        0,
        cfg.server,
        false,
        dtls_pool,
        seen_txids,
        registry,
        shared_poll,
        telemetry.clone(),
    )?;
    ingress.set_persistent_tunnel(true);

    let telemetry_dur = telemetry
        .as_ref()
        .map(|th| th.interval())
        .unwrap_or(Duration::from_secs(TELEMETRY_DEFAULT_INTERVAL_SECS));
    let mut last_telemetry = Instant::now();
    let mut last_stats = last_telemetry;
    let mut last_gc = last_telemetry;
    let mut events = Events::with_capacity(MIO_EVENTS_CAP);
    let mut active_flow: Option<SocketAddr> = None;

    let sync_active_flow = |ingress: &mut ServerWorker,
                            engine: &mut ProxyClientEngine,
                            active_flow: &mut Option<SocketAddr>| {
        let primary_tid = engine.primary_id();
        for closed in ingress.drain_closed_relay_flows() {
            if *active_flow == Some(closed) {
                *active_flow = None;
                engine.reset_quic_conn(primary_tid, "reverse exit tunnel closed");
            }
        }
        let cur = ingress.active_ready_relay_flow();
        match cur {
            Some(new_fa) => {
                if *active_flow != Some(new_fa) {
                    if active_flow.is_some() {
                        engine.reset_quic_conn(
                            primary_tid,
                            "reverse exit reconnected on new session",
                        );
                    }
                    *active_flow = Some(new_fa);
                    engine.tunnels.primary.last_quic_attempt = None;
                    log(
                        "proxy-rev-client",
                        &format!("reverse exit agent attached flow={}", new_fa),
                    );
                }
            }
            None => {
                if active_flow.is_some() {
                    *active_flow = None;
                    engine.reset_quic_conn(primary_tid, "reverse exit tunnel closing");
                }
            }
        }
    };

    loop {
        if is_shutdown_requested(stop.as_ref(), quiet) {
            break;
        }

        let now = Instant::now();
        let primary_tid = engine.primary_id();
        engine.set_rx_dispatch_tunnel(primary_tid);
        ingress.drain_worker_cmds_with(now, Some(ServerHook::ProxyClient(&mut engine)));
        let w_outer = ingress.process_timers_with(now, Some(ServerHook::ProxyClient(&mut engine)));
        sync_active_flow(&mut ingress, &mut engine, &mut active_flow);

        let w_inner = engine.drive_tunnel(
            primary_tid,
            &mut ClientOuter::Reverse {
                worker: &mut ingress,
                flow_addr: active_flow,
            },
            now,
            true,
        );

        if now.duration_since(last_gc) >= Duration::from_secs(2) {
            last_gc = now;
            engine.udp_reassembler.gc(now);
        }

        let mut wait = w_outer.min(w_inner);
        if telemetry.is_some() && wait > telemetry_dur {
            wait = telemetry_dur;
        }
        let quiet_cap = Duration::from_millis(WORKER_QUIET_STOP_POLL_MS);
        if stop.is_some() && quiet && wait > quiet_cap {
            wait = quiet_cap;
        }

        if let Err(e) = fine_timer.arm_and_poll(&mut poll, &mut events, wait) {
            if e.kind() == ErrorKind::Interrupted {
                continue;
            }
            engine.shutdown_all();
            if let Some(ref th) = telemetry {
                th.shutdown();
            }
            return Err(e);
        }
        if is_shutdown_requested(stop.as_ref(), quiet) {
            break;
        }

        let now = Instant::now();
        for ev in events.iter() {
            let tok = ev.token();
            #[cfg(unix)]
            if tok == SHUTDOWN_PIPE_TOKEN {
                continue;
            }
            if tok == WAKE_TOKEN {
                continue;
            }
            if tok == PROXY_TIMER_TOKEN {
                fine_timer.drain();
                continue;
            }
            if tok == LISTEN_TOKEN {
                engine.set_rx_dispatch_tunnel(primary_tid);
                ingress
                    .handle_listen_readable_with(now, Some(ServerHook::ProxyClient(&mut engine)));
            } else if tok.0 >= PROXY_CLIENT_TOK_BASE && tok.0 < usize::MAX - 5 {
                engine.handle_local_event(ev, now);
            }
        }

        sync_active_flow(&mut ingress, &mut engine, &mut active_flow);

        let post_now = Instant::now();
        if let Some(ref th) = telemetry {
            if post_now.duration_since(last_telemetry) >= telemetry_dur {
                last_telemetry = post_now;
                th.update_worker(0, ingress.build_worker_snapshot());
            }
        }
        if stats_enabled && post_now.duration_since(last_stats) >= stats_dur {
            last_stats = post_now;
            let snap = ingress.build_worker_snapshot();
            let q_rtt = engine
                .tunnels
                .primary
                .quic
                .as_ref()
                .map(|q| q.conn.rtt().as_secs_f64() * 1000.0)
                .unwrap_or(0.0);
            log(
                "proxy-rev-client",
                &format!(
                    "stats outer_sessions={} quic_rtt={:.1}ms tcp_active={} streams_total={} udp_tx={} udp_rx={} tx={:.1}KB rx={:.1}KB unauth={}",
                    snap.active_sessions,
                    q_rtt,
                    engine.tcp_conns.len(),
                    engine.total_streams_opened,
                    engine.total_udp_tx,
                    engine.total_udp_rx,
                    snap.tx_bytes_total as f64 / 1024.0,
                    snap.rx_bytes_total as f64 / 1024.0,
                    snap.unauth_drops_total,
                ),
            );
        }
    }

    engine.shutdown_all();
    ingress.graceful_shutdown_all();
    if let Some(ref th) = telemetry {
        th.shutdown();
    }
    Ok(())
}
