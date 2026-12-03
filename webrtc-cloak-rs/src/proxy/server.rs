//! 内嵌类 Hy2 代理服务端（`webrtc-cloak proxy --server`）。
//!
//! 在单一 `mio::Poll` 事件循环中融合：
//! - 外层 `ServerWorker`（公网 DTLS 1.3 + Dual-SSRC SRTP 终止 + `0xFFFC` MBB 零感知接管 + `0xFFFD` 1-RTT 迁移）；
//! - 内层多客户端 `quinn-proto::Endpoint`（No-op 零加密 + 动态协商 Brutal 恒速拥塞控制 + RFC 9221 Datagram）；
//! - 独立 2 线程异步 DNS 解析池（`mio::Waker` 毫秒级唤醒，解析后强制复检 CIDR ACL 防 DNS Rebinding）；
//! - 非阻塞 `mio::net::TcpStream` / `UdpSocket` 直接出站（彻底消除 `hysteria-server` 与 `lo` 回环内核开销）。

use super::brutal::{BrutalConfig, BrutalRateHandle, MIN_BRUTAL_BYTES_PER_SEC};
use super::proto::{
    canonicalize_ip, canonicalize_socket_addr, decode_udp_datagram, encode_udp_datagrams,
    encode_udp_stream_frame, try_decode_udp_stream_frame, AclConfig, CtrlHello, TargetAddr,
    UdpFragReassembler, CTRL_CAP_UDP_STREAM, CTRL_HELLO_LEN, CTRL_HELLO_MAGIC,
    CTRL_RATE_UPDATE_MAGIC, STREAM_CMD_TCP, STREAM_CMD_UDP, STREAM_STATUS_ACL_DENIED,
    STREAM_STATUS_CONNECT_FAILED, STREAM_STATUS_OK,
};
use super::quic_crypto::{
    build_a2lite_quic_server_config, build_endpoint_config_with_seed, build_quic_server_config,
    build_transport_config_with_windows, compute_inner_quic_mtu, compute_proxy_quic_windows,
    A2LiteConfig, ProxyQuicWindows, DEFAULT_QUIC_IDLE_TIMEOUT_SECS,
};
use super::udp_fec::{
    DeliveredUdpPkt, UdpFecReceiver, UdpFecSender, CTRL_CAP_UDP_FEC, FEC_DGRAM_MAGIC,
};
use super::{log, make_udp_socket, proxy_tunnel_key, FineTimer, PROXY_QUIET, PROXY_TIMER_TOKEN};
use crate::client::{ClientConfig, ClientWorker};
#[cfg(unix)]
use crate::constants::SHUTDOWN_PIPE_TOKEN;
use crate::constants::{
    enable_tcp_keepalive, is_transient_socket_err, outer_udp_hdr_len, tune_high_bdp_tcp_stream,
    worker_udp_write_buf_len, SharedPoll, LISTEN_TOKEN, MIO_EVENTS_CAP, SOCK_BUF_4MIB,
    TELEMETRY_DEFAULT_INTERVAL_SECS, WAKE_TOKEN, WORKER_QUIET_STOP_POLL_MS,
};
use crate::protocol::{
    build_dimpl_config_pool_for, detect_cpu_accel, is_shutdown_requested, rand_u32,
    register_shutdown_poll,
};
use crate::server::{SeenTxidCache, ServerConfig, ServerHook, ServerWorker, SharedV4Registry};
use crate::telemetry::TelemetryHub;
use crate::udp_batch::{format_udp_batch_mode, is_udp_batch_active, UdpSendBatch};
use bytes::{Bytes, BytesMut};
use mio::event::Event as MioEvent;
use mio::net::{TcpStream, UdpSocket as MioUdpSocket};
use mio::{Events, Interest, Poll, Token, Waker};
use quinn_proto::{
    Connection, ConnectionHandle, DatagramEvent, Dir, Endpoint, EndpointEvent, Event as QuicEvent,
    FinishError, ReadError, StreamEvent, StreamId, VarInt, WriteError,
};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

/// 服务端代理出站套接字在 `mio::Poll` 中的保留令牌基址（与 `LISTEN_TOKEN` / `WAKE_TOKEN` 严格隔离）。
const PROXY_SERVER_TOK_BASE: usize = 1usize << (usize::BITS - 2);
/// 异步 DNS 线程池唤醒主循环的保留令牌。
const PROXY_DNS_WAKE_TOKEN: Token = Token(usize::MAX - 3);
/// 单次事件循环每条流最多搬运字节数（RX QUIC->TCP 读预算；TX TCP->QUIC 仍按单视频帧整形边界分批喂入）。
const STREAM_IO_BUDGET: usize = 256 * 1024;
/// 单次 `drive()` 刷包总上限（对齐 quinn-proto 2ms Pacer 突发容量与 32 包 sendmmsg 批处理）。
const MAX_QUIC_TRANSMITS_PER_CONN: usize = 128;
/// `--proxy-high-bdp` 高 BDP 模式下的单次 `drive()` 刷包上限（对齐 quinn-proto MAX_BURST_SIZE=256）。
const HIGH_BDP_MAX_QUIC_TRANSMITS_PER_CONN: usize = 256;
/// 单次 `drive()` 内最多连续流水线化的整形视频帧轮次（严格逐帧排空短尾包后再喂下一帧，零帧间黏连）。
const MAX_VIDEO_FRAME_ROUNDS_PER_PASS: usize = 16;
/// `--proxy-high-bdp` 高 BDP 模式下的单次 `drive()` 最大视频帧轮次。
const HIGH_BDP_MAX_VIDEO_FRAME_ROUNDS_PER_PASS: usize = 32;
/// 远端 TCP 出站连接建立超时（秒）。
const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// 内层 QUIC 半开握手最大容忍时长（秒，弥补 `idle_timeout = 0` 下无握手超时的问题）。
const QUIC_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
/// 未完成握手的半开内层 QUIC 连接上限（防 Initial 泛洪堆积）。
const MAX_HALF_OPEN_QUIC_CONNS: usize = 32;
/// 出站 UDP 会话空闲回收时间（秒）。
const UDP_SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// 异步 DNS 正向结果内存缓存时长（秒）。
const DNS_CACHE_TTL: Duration = Duration::from_secs(60);
/// 异步 DNS 失败负缓存时长（秒，防止死域名打穿解析线程）。
const DNS_NEG_CACHE_TTL: Duration = Duration::from_secs(5);
/// DNS 缓存容量上限。
const DNS_CACHE_CAP: usize = 512;
/// 异步 DNS 飞行等待者上限。
const MAX_DNS_WAITERS: usize = 2048;
/// 异步 DNS 解析工作线程数。
const DNS_WORKERS: usize = 4;
/// 单服务端允许的最大并发出站 TCP/UDP 套接字总数上限。
const MAX_OUTBOUND_SOCKS: usize = 4096;
/// 出站 UDP 会话独立容量上限（满载时按 LRU 淘汰，确保绝不挤占 TCP 配额）。
const MAX_UDP_OUTBOUNDS: usize = 1024;

/// 内嵌类 Hy2 代理服务端配置（`webrtc-cloak proxy --server`）。
#[derive(Clone)]
pub struct ProxyServerConfig {
    pub server: ServerConfig,
    /// 允许客户端协商的最大上行带宽上限（bit/s）。
    pub max_up_bps: u64,
    /// 服务端发往客户端的最大下行 Brutal 带宽上限（bit/s）。
    pub max_down_bps: u64,
    /// 出站 CIDR ACL 与仅 IPv4 限制。
    pub acl: AclConfig,
    /// 可选内层 QUIC MTU 覆盖（字节，`None` 默认收敛至 1200B 对齐 WebRTC/Hy2 伪装包长）。
    pub proxy_mtu: Option<u16>,
    /// 启用高 BDP / 大内存吞吐优化（按带宽动态放大内层 QUIC 窗口 + 每流 64KiB 用户态预读缓冲；默认关闭以兼顾低内存路由器）。
    pub high_bdp: bool,
}

/// 反向内嵌类 Hy2 代理出口端配置（`webrtc-cloak proxy --server --reverse`）。
///
/// 零公网入站端口：由位于 NAT / CGNAT 后的出口机主动外拨 `proxy --client --reverse` 或
/// `relay --upstream-mode reverse`，原生享有 `--lane-hunt`、0ms MBB、1-RTT 迁移与断线重连。
#[derive(Clone)]
pub struct ReverseProxyServerConfig {
    pub client: ClientConfig,
    pub max_up_bps: u64,
    pub max_down_bps: u64,
    pub acl: AclConfig,
    /// 可选内层 QUIC MTU 覆盖（字节，`None` 默认收敛至 1200B 对齐 WebRTC/Hy2 伪装包长）。
    pub proxy_mtu: Option<u16>,
    /// 启用高 BDP / 大内存吞吐优化（默认关闭）。
    pub high_bdp: bool,
}

enum ServerOuter<'a> {
    Forward(&'a mut ServerWorker),
    Reverse {
        worker: &'a mut ClientWorker,
        tunnel_key: SocketAddr,
    },
    Trunk {
        tx: &'a mut dyn FnMut(SocketAddr, &[u8], Instant),
    },
}

impl ServerOuter<'_> {
    #[inline]
    fn deliver_single(&mut self, flow_addr: SocketAddr, pkt: &[u8], now: Instant) {
        match self {
            ServerOuter::Forward(ingress) => {
                ingress.deliver_downlink_single(flow_addr, pkt, now);
            }
            ServerOuter::Reverse { worker, tunnel_key } => {
                worker.send_uplink_single(*tunnel_key, pkt, now);
            }
            ServerOuter::Trunk { tx } => {
                tx(flow_addr, pkt, now);
            }
        }
    }
}

struct DnsJob {
    host: String,
    port: u16,
    ipv4_only: bool,
}

struct DnsResult {
    host: String,
    port: u16,
    ipv4_only: bool,
    addr: Option<SocketAddr>,
}

enum DnsCacheLookup {
    Miss,
    Positive(SocketAddr),
    Negative,
}

enum DnsWaiter {
    Tcp {
        conn_handle: ConnectionHandle,
        stream_id: StreamId,
        early_data: Vec<u8>,
        quic_eof: bool,
    },
    Udp {
        conn_handle: ConnectionHandle,
        session_id: u32,
        payload: Vec<u8>,
    },
}

impl DnsWaiter {
    #[inline]
    fn conn_handle(&self) -> ConnectionHandle {
        match self {
            Self::Tcp { conn_handle, .. } | Self::Udp { conn_handle, .. } => *conn_handle,
        }
    }
}

struct DnsResolverPool {
    job_tx: Option<mpsc::Sender<DnsJob>>,
    res_rx: mpsc::Receiver<DnsResult>,
    stopped: Arc<AtomicBool>,
    handles: Vec<thread::JoinHandle<()>>,
}

impl DnsResolverPool {
    fn start(waker: Arc<Waker>) -> Self {
        let (job_tx, job_rx) = mpsc::channel::<DnsJob>();
        let (res_tx, res_rx) = mpsc::channel::<DnsResult>();
        let shared_rx = Arc::new(Mutex::new(job_rx));
        let stopped = Arc::new(AtomicBool::new(false));
        let mut handles = Vec::with_capacity(DNS_WORKERS);

        for _ in 0..DNS_WORKERS {
            let rx = Arc::clone(&shared_rx);
            let tx = res_tx.clone();
            let wk = Arc::clone(&waker);
            let stop_flag = Arc::clone(&stopped);
            handles.push(thread::spawn(move || loop {
                if stop_flag.load(Ordering::Acquire) {
                    break;
                }
                let job = {
                    let Ok(guard) = rx.lock() else { break };
                    match guard.recv() {
                        Ok(j) => j,
                        Err(_) => break,
                    }
                };
                if stop_flag.load(Ordering::Acquire) {
                    break;
                }
                let resolved = resolve_host_sync(&job.host, job.port, job.ipv4_only);
                if stop_flag.load(Ordering::Acquire) {
                    break;
                }
                if tx
                    .send(DnsResult {
                        host: job.host,
                        port: job.port,
                        ipv4_only: job.ipv4_only,
                        addr: resolved,
                    })
                    .is_err()
                {
                    break;
                }
                let _ = wk.wake();
            }));
        }

        Self {
            job_tx: Some(job_tx),
            res_rx,
            stopped,
            handles,
        }
    }

    fn submit(&self, job: DnsJob) -> bool {
        self.job_tx.as_ref().is_some_and(|tx| tx.send(job).is_ok())
    }

    /// 非阻塞通知工作线程退出并后台分离（防止阻塞在慢 `getaddrinfo` 上的线程卡死热重载/关停主循环）。
    fn shutdown(&mut self) {
        self.stopped.store(true, Ordering::Release);
        self.job_tx.take();
        self.handles.clear();
    }
}

impl Drop for DnsResolverPool {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn resolve_host_sync(host: &str, port: u16, ipv4_only: bool) -> Option<SocketAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        let ip = canonicalize_ip(ip);
        if ipv4_only && !ip.is_ipv4() {
            return None;
        }
        return Some(SocketAddr::new(ip, port));
    }
    let addrs = (host, port).to_socket_addrs().ok()?;
    let mut fallback_v6: Option<SocketAddr> = None;
    for a in addrs {
        let a = canonicalize_socket_addr(a);
        if a.is_ipv4() {
            return Some(a);
        }
        if !ipv4_only && fallback_v6.is_none() {
            fallback_v6 = Some(a);
        }
    }
    fallback_v6
}

fn derive_standalone_server_seed(role: &[u8], psk: &[u8], addr: SocketAddr) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"cloak-standalone-proxy-seed-v1:");
    h.update(role);
    h.update(b":");
    h.update(psk);
    h.update(b":");
    h.update(addr.to_string().as_bytes());
    h.finalize().into()
}

struct ServerQuicConn {
    handle: ConnectionHandle,
    flow_addr: SocketAddr,
    conn: Connection,
    rate_handle: Arc<BrutalRateHandle>,
    established: bool,
    created_at: Instant,
    /// True once the previous video-frame-shaped TCP->QUIC write burst has drained its tail packet.
    burst_drained: bool,
    /// Estimated stream payload bytes still pending transmission in the current shaped burst.
    burst_bytes_rem: usize,
    /// Safety deadline base so a CWND-stalled burst never blocks TCP reads past 120ms.
    burst_started_at: Instant,
    /// 正在解析首部（尚未区分 Control 还是 TCP/UDP 流、或正等待异步 DNS）的流缓冲。
    header_streams: HashMap<StreamId, HeaderStreamBuf>,
    udp_streams: HashMap<u32, ServerUdpStream>,
    udp_sess_by_stream: HashMap<StreamId, u32>,
    udp_fec_cap: bool,
    fec_tx: UdpFecSender,
    fec_rx: UdpFecReceiver,
    udp_reassembler: UdpFragReassembler,
    next_frag_id: u16,
}

struct ServerUdpStream {
    stream_id: StreamId,
    rx_buf: Vec<u8>,
    pending_to_quic: Vec<u8>,
    q_pos: usize,
}

struct HeaderStreamBuf {
    rx: Vec<u8>,
    quic_eof: bool,
    is_ctrl: Option<bool>,
    created_at: Instant,
}

enum OutboundTcpState {
    Connecting {
        created_at: Instant,
        pending_to_tcp: Vec<u8>,
        quic_eof: bool,
    },
    Relaying {
        pending_to_quic: Vec<u8>,
        q_pos: usize,
        /// 仅在 `--proxy-high-bdp` 下启用：一次 64KiB `read()` 后留存未消费字节，用户态按原视频帧边界切分，减少 ~85% TCP read() 系统调用。
        tcp_rx_cache: Vec<u8>,
        tcp_rx_pos: usize,
        pending_to_tcp: Vec<u8>,
        t_pos: usize,
        tcp_eof: bool,
        quic_eof: bool,
    },
}

struct ServerTcpOutbound {
    conn_handle: ConnectionHandle,
    stream_id: StreamId,
    stream: TcpStream,
    interest: Interest,
    state: OutboundTcpState,
}

struct ServerUdpOutbound {
    conn_handle: ConnectionHandle,
    session_id: u32,
    is_ipv6: bool,
    sock: MioUdpSocket,
    last_active: Instant,
}

pub(crate) struct ProxyServerEngine {
    poll: SharedPoll,
    endpoint: Endpoint,
    brutal_cfg: Arc<BrutalConfig>,
    acl: AclConfig,
    max_up_bps: u64,
    max_down_bps: u64,
    inner_mtu: u16,
    high_bdp: bool,
    quic_windows: ProxyQuicWindows,
    conns: HashMap<ConnectionHandle, ServerQuicConn>,
    next_dyn_tok: usize,
    tcp_outbounds: HashMap<Token, ServerTcpOutbound>,
    tok_by_stream: HashMap<(ConnectionHandle, StreamId), Token>,
    udp_outbounds: HashMap<Token, ServerUdpOutbound>,
    tok_by_udp_sess: HashMap<(ConnectionHandle, u32, bool), Token>,
    dns_pool: DnsResolverPool,
    dns_inflight: HashMap<(String, u16, bool), Vec<DnsWaiter>>,
    dns_waiter_count: usize,
    dns_cache: HashMap<(String, u16, bool), (Option<SocketAddr>, Instant)>,
    rx_queue: VecDeque<(SocketAddr, BytesMut)>,
    rx_slab: BytesMut,
    pending_close_tx: VecDeque<(SocketAddr, Vec<u8>)>,
    deferred_tcp_reads: VecDeque<Token>,
    deferred_quic_reads: VecDeque<(ConnectionHandle, StreamId)>,
    deferred_udp_reads: VecDeque<Token>,
    fair_udp_first: bool,
    more_tx_pending: bool,
    tx_scratch: Vec<u8>,
    tx_batch: Option<UdpSendBatch>,
    io_buf: Vec<u8>,
    udp_buf: Vec<u8>,
    scratch_fec_dgrams: Vec<Bytes>,
    scratch_mirror_buf: Vec<u8>,
    scratch_fec_delivered: Vec<DeliveredUdpPkt>,
    scratch_resp_buf: Vec<u8>,
    scratch_quic_events: Vec<QuicEvent>,
    scratch_handles: Vec<ConnectionHandle>,
    total_streams_accepted: u64,
    total_acl_denied: u64,
    total_udp_tx: u64,
    total_udp_rx: u64,
}

impl ProxyServerEngine {
    fn new(
        poll: SharedPoll,
        dns_waker: Arc<Waker>,
        cfg: &ProxyServerConfig,
    ) -> std::io::Result<Self> {
        let seed =
            derive_standalone_server_seed(b"proxy-server", &cfg.server.psk, cfg.server.listen_addr);
        Self::new_common(
            poll,
            dns_waker,
            cfg.server.listen_addr,
            cfg.server.wan_mtu,
            cfg.proxy_mtu,
            cfg.high_bdp,
            cfg.server.udp_batch,
            cfg.max_up_bps,
            cfg.max_down_bps,
            cfg.acl.clone(),
            None,
            Some(&seed),
        )
    }

    fn new_reverse(
        poll: SharedPoll,
        dns_waker: Arc<Waker>,
        cfg: &ReverseProxyServerConfig,
    ) -> std::io::Result<Self> {
        let seed = derive_standalone_server_seed(
            b"proxy-rev-server",
            &cfg.client.psk,
            cfg.client.server_addr,
        );
        Self::new_common(
            poll,
            dns_waker,
            cfg.client.server_addr,
            cfg.client.wan_mtu,
            cfg.proxy_mtu,
            cfg.high_bdp,
            cfg.client.udp_batch,
            cfg.max_up_bps,
            cfg.max_down_bps,
            cfg.acl.clone(),
            None,
            Some(&seed),
        )
    }

    #[allow(dead_code, clippy::too_many_arguments)]
    pub(crate) fn new_for_trunk(
        poll: SharedPoll,
        dns_waker: Arc<Waker>,
        outer_addr: SocketAddr,
        wan_mtu: usize,
        proxy_mtu: Option<u16>,
        high_bdp: bool,
        max_up_bps: u64,
        max_down_bps: u64,
        acl: AclConfig,
        a2lite: Option<A2LiteConfig>,
    ) -> std::io::Result<Self> {
        Self::new_for_trunk_with_seed(
            poll,
            dns_waker,
            outer_addr,
            wan_mtu,
            proxy_mtu,
            high_bdp,
            max_up_bps,
            max_down_bps,
            acl,
            a2lite,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new_for_trunk_with_seed(
        poll: SharedPoll,
        dns_waker: Arc<Waker>,
        outer_addr: SocketAddr,
        wan_mtu: usize,
        proxy_mtu: Option<u16>,
        high_bdp: bool,
        max_up_bps: u64,
        max_down_bps: u64,
        acl: AclConfig,
        a2lite: Option<A2LiteConfig>,
        server_seed: Option<&[u8]>,
    ) -> std::io::Result<Self> {
        Self::new_common(
            poll,
            dns_waker,
            outer_addr,
            wan_mtu,
            proxy_mtu,
            high_bdp,
            0,
            max_up_bps,
            max_down_bps,
            acl,
            a2lite,
            server_seed,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn new_common(
        poll: SharedPoll,
        dns_waker: Arc<Waker>,
        outer_addr: SocketAddr,
        wan_mtu: usize,
        proxy_mtu: Option<u16>,
        high_bdp: bool,
        udp_batch: usize,
        max_up_bps: u64,
        max_down_bps: u64,
        acl: AclConfig,
        a2lite: Option<A2LiteConfig>,
        server_seed: Option<&[u8]>,
    ) -> std::io::Result<Self> {
        let outer_hdr = outer_udp_hdr_len(outer_addr);
        let inner_mtu = compute_inner_quic_mtu(wan_mtu, outer_hdr, proxy_mtu);
        let ep_cfg = build_endpoint_config_with_seed(inner_mtu, a2lite.as_ref(), server_seed);
        let brutal_cfg = Arc::new(BrutalConfig::new(max_down_bps / 8).with_high_bdp(high_bdp));
        let quic_windows = compute_proxy_quic_windows(high_bdp, max_up_bps.max(max_down_bps));
        let transport = build_transport_config_with_windows(
            inner_mtu,
            Arc::clone(&brutal_cfg),
            DEFAULT_QUIC_IDLE_TIMEOUT_SECS,
            None,
            quic_windows,
        );
        let server_cfg = match a2lite {
            Some(a2) => build_a2lite_quic_server_config(transport, a2),
            None => build_quic_server_config(transport),
        };
        let endpoint = Endpoint::new(Arc::new(ep_cfg), Some(server_cfg), true, None);

        let wbuf_len = worker_udp_write_buf_len(wan_mtu);
        let tx_batch =
            is_udp_batch_active(udp_batch).then(|| UdpSendBatch::new(udp_batch, wbuf_len));

        Ok(Self {
            poll,
            endpoint,
            brutal_cfg,
            acl,
            max_up_bps,
            max_down_bps,
            inner_mtu,
            high_bdp,
            quic_windows,
            conns: HashMap::with_capacity(8),
            next_dyn_tok: 0,
            tcp_outbounds: HashMap::with_capacity(64),
            tok_by_stream: HashMap::with_capacity(64),
            udp_outbounds: HashMap::with_capacity(32),
            tok_by_udp_sess: HashMap::with_capacity(32),
            dns_pool: DnsResolverPool::start(dns_waker),
            dns_inflight: HashMap::with_capacity(32),
            dns_waiter_count: 0,
            dns_cache: HashMap::with_capacity(64),
            rx_queue: VecDeque::with_capacity(64),
            rx_slab: BytesMut::with_capacity(64 * 1024),
            pending_close_tx: VecDeque::with_capacity(8),
            deferred_tcp_reads: VecDeque::with_capacity(32),
            deferred_quic_reads: VecDeque::with_capacity(32),
            deferred_udp_reads: VecDeque::with_capacity(32),
            fair_udp_first: false,
            more_tx_pending: false,
            tx_scratch: Vec::with_capacity(2048),
            tx_batch,
            io_buf: vec![0u8; 64 * 1024],
            udp_buf: vec![0u8; 65_536],
            scratch_fec_dgrams: Vec::with_capacity(64),
            scratch_mirror_buf: Vec::with_capacity(2048),
            scratch_fec_delivered: Vec::with_capacity(32),
            scratch_resp_buf: Vec::with_capacity(256),
            scratch_quic_events: Vec::with_capacity(32),
            scratch_handles: Vec::with_capacity(8),
            total_streams_accepted: 0,
            total_acl_denied: 0,
            total_udp_tx: 0,
            total_udp_rx: 0,
        })
    }

    fn alloc_dyn_token(&mut self) -> Token {
        let span = (usize::MAX - 8)
            .saturating_sub(PROXY_SERVER_TOK_BASE)
            .max(1);
        loop {
            let off = self.next_dyn_tok;
            self.next_dyn_tok = (self.next_dyn_tok + 1) % span;
            let tok = Token(PROXY_SERVER_TOK_BASE + off);
            if !self.tcp_outbounds.contains_key(&tok) && !self.udp_outbounds.contains_key(&tok) {
                return tok;
            }
        }
    }

    /// 外层 `ServerWorker` 解密上行 SRTP 数据包后零回环直递本方法（从 64KiB Slab 切分，消除二次拷贝）。
    #[inline]
    pub(crate) fn on_tunnel_datagram(&mut self, flow_addr: SocketAddr, payload: &[u8]) {
        if !payload.is_empty() {
            let bm = super::carve_bytes_mut(&mut self.rx_slab, payload);
            self.rx_queue.push_back((flow_addr, bm));
        }
    }

    pub(crate) fn on_outer_flow_closed(&mut self, flow_addr: SocketAddr) {
        let dead_handles: Vec<ConnectionHandle> = self
            .conns
            .iter()
            .filter(|(_, c)| c.flow_addr == flow_addr)
            .map(|(&h, _)| h)
            .collect();
        for ch in dead_handles {
            self.remove_quic_conn(ch, "outer_flow_closed");
        }
    }

    fn remove_all_quic_conns(&mut self, reason: &str) {
        let dead_handles: Vec<ConnectionHandle> = self.conns.keys().copied().collect();
        for ch in dead_handles {
            self.remove_quic_conn(ch, reason);
        }
    }

    fn remove_quic_conn(&mut self, ch: ConnectionHandle, reason: &str) {
        if let Some(mut q) = self.conns.remove(&ch) {
            let now = Instant::now();
            if !q.conn.is_closed() {
                q.conn
                    .close(now, VarInt::from_u32(0), Bytes::from_static(b"closed"));
            }
            if reason != "outer_flow_closed" && reason != "shutdown" {
                self.tx_scratch.clear();
                if let Some(t) = q.conn.poll_transmit(now, 1, &mut self.tx_scratch) {
                    if t.size > 0 && self.pending_close_tx.len() < 64 {
                        self.pending_close_tx
                            .push_back((q.flow_addr, self.tx_scratch[..t.size].to_vec()));
                    }
                }
            }
            while let Some(ep_ev) = q.conn.poll_endpoint_events() {
                let _ = self.endpoint.handle_event(ch, ep_ev);
            }
            if !q.conn.is_drained() {
                let _ = self.endpoint.handle_event(ch, EndpointEvent::drained());
            }
            log(
                "proxy-server",
                &format!("inner QUIC conn closed ({})", reason),
            );
        }
        // 清理该连接名下的所有飞行 DNS 等待者（避免孤儿等待占用内存或拖慢回调）
        for waiters in self.dns_inflight.values_mut() {
            let before = waiters.len();
            waiters.retain(|w| w.conn_handle() != ch);
            self.dns_waiter_count = self
                .dns_waiter_count
                .saturating_sub(before.saturating_sub(waiters.len()));
        }
        let dead_tcp: Vec<Token> = self
            .tcp_outbounds
            .iter()
            .filter(|(_, t)| t.conn_handle == ch)
            .map(|(&tok, _)| tok)
            .collect();
        for tok in dead_tcp {
            self.close_tcp_outbound(tok, false);
        }
        let dead_udp: Vec<Token> = self
            .udp_outbounds
            .iter()
            .filter(|(_, u)| u.conn_handle == ch)
            .map(|(&tok, _)| tok)
            .collect();
        for tok in dead_udp {
            self.close_udp_outbound(tok);
        }
    }

    fn update_tcp_interest(&mut self, tok: Token, want: Interest) {
        if let Some(t) = self.tcp_outbounds.get_mut(&tok) {
            if t.interest != want {
                t.interest = want;
                let _ = self.poll.registry().reregister(&mut t.stream, tok, want);
            }
        }
    }

    fn close_tcp_outbound(&mut self, tok: Token, notify_quic: bool) {
        let Some(mut out) = self.tcp_outbounds.remove(&tok) else {
            return;
        };
        let _ = self.poll.registry().deregister(&mut out.stream);
        self.tok_by_stream.remove(&(out.conn_handle, out.stream_id));
        if notify_quic {
            if let Some(q) = self.conns.get_mut(&out.conn_handle) {
                let _ = q.conn.send_stream(out.stream_id).reset(VarInt::from_u32(0));
                let _ = q.conn.recv_stream(out.stream_id).stop(VarInt::from_u32(0));
            }
        }
    }

    fn close_udp_outbound(&mut self, tok: Token) {
        self.deferred_udp_reads.retain(|t| *t != tok);
        if let Some(mut u) = self.udp_outbounds.remove(&tok) {
            let _ = self.poll.registry().deregister(&mut u.sock);
            self.tok_by_udp_sess
                .remove(&(u.conn_handle, u.session_id, u.is_ipv6));
            let other_alive =
                self.tok_by_udp_sess
                    .contains_key(&(u.conn_handle, u.session_id, !u.is_ipv6));
            if !other_alive {
                if let Some(q) = self.conns.get_mut(&u.conn_handle) {
                    q.fec_tx.remove_session(u.session_id);
                    q.fec_rx.remove_session(u.session_id);
                }
            }
        }
    }

    #[inline]
    fn finish_or_reset_send(conn: &mut Connection, stream_id: StreamId) {
        if let Err(FinishError::Stopped(code)) = conn.send_stream(stream_id).finish() {
            let _ = conn.send_stream(stream_id).reset(code);
        }
    }

    fn send_stream_status_and_close(
        &mut self,
        ch: ConnectionHandle,
        stream_id: StreamId,
        status: u8,
    ) {
        if let Some(q) = self.conns.get_mut(&ch) {
            let wrote = matches!(q.conn.send_stream(stream_id).write(&[status]), Ok(1));
            let finished = wrote && q.conn.send_stream(stream_id).finish().is_ok();
            if !finished {
                let _ = q.conn.send_stream(stream_id).reset(VarInt::from_u32(0));
            }
            let _ = q.conn.recv_stream(stream_id).stop(VarInt::from_u32(0));
        }
    }

    fn initiate_tcp_connect(
        &mut self,
        ch: ConnectionHandle,
        stream_id: StreamId,
        addr: SocketAddr,
        early_data: Vec<u8>,
        quic_eof: bool,
        now: Instant,
    ) {
        let addr = canonicalize_socket_addr(addr);
        if self.acl.outbound_ipv4_only && !addr.is_ipv4() {
            self.total_acl_denied += 1;
            self.send_stream_status_and_close(ch, stream_id, STREAM_STATUS_ACL_DENIED);
            return;
        }
        if !self.acl.is_allowed(addr) {
            self.total_acl_denied += 1;
            self.send_stream_status_and_close(ch, stream_id, STREAM_STATUS_ACL_DENIED);
            return;
        }
        if self.tcp_outbounds.len() + self.udp_outbounds.len() >= MAX_OUTBOUND_SOCKS {
            self.send_stream_status_and_close(ch, stream_id, STREAM_STATUS_CONNECT_FAILED);
            return;
        }
        let mut stream = match TcpStream::connect(addr) {
            Ok(s) => s,
            Err(_) => {
                self.send_stream_status_and_close(ch, stream_id, STREAM_STATUS_CONNECT_FAILED);
                return;
            }
        };
        enable_tcp_keepalive(&stream);
        tune_high_bdp_tcp_stream(&stream, self.high_bdp);
        let tok = self.alloc_dyn_token();
        let interest = Interest::READABLE | Interest::WRITABLE;
        if self
            .poll
            .registry()
            .register(&mut stream, tok, interest)
            .is_err()
        {
            self.send_stream_status_and_close(ch, stream_id, STREAM_STATUS_CONNECT_FAILED);
            return;
        }
        self.total_streams_accepted += 1;
        self.tok_by_stream.insert((ch, stream_id), tok);
        self.tcp_outbounds.insert(
            tok,
            ServerTcpOutbound {
                conn_handle: ch,
                stream_id,
                stream,
                interest,
                state: OutboundTcpState::Connecting {
                    created_at: now,
                    pending_to_tcp: early_data,
                    quic_eof,
                },
            },
        );
    }

    fn handle_stream_header_readable(&mut self, ch: ConnectionHandle, sid: StreamId, now: Instant) {
        enum Parsed {
            WaitMore,
            Drop,
            CtrlHello(CtrlHello, u8),
            CtrlRateUpdate(CtrlHello),
            TcpTarget {
                target: TargetAddr,
                early_data: Vec<u8>,
                quic_eof: bool,
            },
            UdpSession {
                session_id: u32,
                early_data: Vec<u8>,
                quic_eof: bool,
            },
        }
        let mut parsed = Parsed::WaitMore;
        let is_uni = sid.dir() == Dir::Uni;

        if let Some(q) = self.conns.get_mut(&ch) {
            let entry = q
                .header_streams
                .entry(sid)
                .or_insert_with(|| HeaderStreamBuf {
                    rx: Vec::with_capacity(64),
                    quic_eof: false,
                    is_ctrl: None,
                    created_at: now,
                });
            if let Ok(mut chunks) = q.conn.recv_stream(sid).read(true) {
                loop {
                    match chunks.next(1024) {
                        Ok(Some(chunk)) => {
                            entry.rx.extend_from_slice(&chunk.bytes);
                            if entry.rx.len() > 4096 {
                                break;
                            }
                        }
                        Ok(None) => {
                            entry.quic_eof = true;
                            break;
                        }
                        Err(ReadError::Blocked) => break,
                        Err(ReadError::Reset(_)) => {
                            parsed = Parsed::Drop;
                            break;
                        }
                    }
                }
                let _ = chunks.finalize();
            } else {
                entry.quic_eof = true;
            }

            if !matches!(parsed, Parsed::Drop) && !entry.rx.is_empty() {
                let first = entry.rx[0];
                if first == CTRL_HELLO_MAGIC[0] {
                    entry.is_ctrl = Some(true);
                    if entry.rx.len() >= CTRL_HELLO_LEN {
                        if entry.rx[0..3] == CTRL_HELLO_MAGIC && !is_uni {
                            if entry.rx.len() > CTRL_HELLO_LEN || entry.quic_eof {
                                if let Some(h) = CtrlHello::decode(&entry.rx) {
                                    let caps = entry.rx.get(CTRL_HELLO_LEN).copied().unwrap_or(0);
                                    parsed = Parsed::CtrlHello(h, caps);
                                } else {
                                    parsed = Parsed::Drop;
                                }
                            }
                        } else if entry.rx[0..3] == CTRL_RATE_UPDATE_MAGIC {
                            if let Some(h) = CtrlHello::decode_rate_update(&entry.rx) {
                                parsed = Parsed::CtrlRateUpdate(h);
                            } else {
                                parsed = Parsed::Drop;
                            }
                        } else {
                            parsed = Parsed::Drop;
                        }
                    } else if entry.quic_eof {
                        parsed = Parsed::Drop;
                    }
                } else if first == STREAM_CMD_TCP && !is_uni {
                    entry.is_ctrl = Some(false);
                    match TargetAddr::decode(&entry.rx[1..]) {
                        Ok(Some((target, alen))) => {
                            let early_data = entry.rx[1 + alen..].to_vec();
                            let quic_eof = entry.quic_eof;
                            parsed = Parsed::TcpTarget {
                                target,
                                early_data,
                                quic_eof,
                            };
                        }
                        Ok(None) => {
                            if entry.quic_eof || entry.rx.len() > 512 {
                                parsed = Parsed::Drop;
                            }
                        }
                        Err(()) => parsed = Parsed::Drop,
                    }
                } else if first == STREAM_CMD_UDP && !is_uni {
                    entry.is_ctrl = Some(false);
                    if entry.rx.len() >= 5 {
                        let session_id = u32::from_be_bytes([
                            entry.rx[1],
                            entry.rx[2],
                            entry.rx[3],
                            entry.rx[4],
                        ]);
                        let early_data = entry.rx[5..].to_vec();
                        let quic_eof = entry.quic_eof;
                        parsed = Parsed::UdpSession {
                            session_id,
                            early_data,
                            quic_eof,
                        };
                    } else if entry.quic_eof {
                        parsed = Parsed::Drop;
                    }
                } else {
                    parsed = Parsed::Drop;
                }
            } else if entry.quic_eof {
                parsed = Parsed::Drop;
            }
        }

        match parsed {
            Parsed::WaitMore => {}
            Parsed::Drop => {
                if let Some(q) = self.conns.get_mut(&ch) {
                    q.header_streams.remove(&sid);
                    if !is_uni {
                        let _ = q.conn.send_stream(sid).reset(VarInt::from_u32(1));
                    }
                    let _ = q.conn.recv_stream(sid).stop(VarInt::from_u32(1));
                }
            }
            Parsed::CtrlHello(req, caps) => {
                if let Some(q) = self.conns.get_mut(&ch) {
                    q.header_streams.remove(&sid);
                    let granted_up = req.up_bps.min(self.max_up_bps).max(512_000);
                    let granted_down = req.down_bps.min(self.max_down_bps).max(512_000);
                    let down_bytes = (granted_down / 8).max(MIN_BRUTAL_BYTES_PER_SEC);
                    q.rate_handle.store(down_bytes);
                    let reply = CtrlHello {
                        up_bps: granted_up,
                        down_bps: granted_down,
                    }
                    .encode();
                    let granted_caps = caps & (CTRL_CAP_UDP_STREAM | CTRL_CAP_UDP_FEC);
                    q.udp_fec_cap = (granted_caps & CTRL_CAP_UDP_FEC) != 0;
                    let wrote = if granted_caps != 0 {
                        let mut ext = [0u8; CTRL_HELLO_LEN + 1];
                        ext[..CTRL_HELLO_LEN].copy_from_slice(&reply);
                        ext[CTRL_HELLO_LEN] = granted_caps;
                        matches!(q.conn.send_stream(sid).write(&ext), Ok(n) if n == ext.len())
                    } else {
                        matches!(q.conn.send_stream(sid).write(&reply), Ok(n) if n == reply.len())
                    };
                    if !wrote || q.conn.send_stream(sid).finish().is_err() {
                        let _ = q.conn.send_stream(sid).reset(VarInt::from_u32(0));
                    }
                    let _ = q.conn.recv_stream(sid).stop(VarInt::from_u32(0));
                    log(
                        "proxy-server",
                        &format!(
                            "QUIC+Brutal negotiated flow={} up={:.1}Mbps down={:.1}Mbps inner_mtu={}",
                            q.flow_addr,
                            granted_up as f64 / 1e6,
                            granted_down as f64 / 1e6,
                            self.inner_mtu
                        ),
                    );
                }
            }
            Parsed::CtrlRateUpdate(req) => {
                if let Some(q) = self.conns.get_mut(&ch) {
                    q.header_streams.remove(&sid);
                    let granted_up = req.up_bps.min(self.max_up_bps).max(512_000);
                    let granted_down = req.down_bps.min(self.max_down_bps).max(512_000);
                    let down_bytes = (granted_down / 8).max(MIN_BRUTAL_BYTES_PER_SEC);
                    q.rate_handle.store(down_bytes);
                    if !is_uni {
                        let reply = CtrlHello {
                            up_bps: granted_up,
                            down_bps: granted_down,
                        }
                        .encode_rate_update();
                        let wrote = matches!(
                            q.conn.send_stream(sid).write(&reply),
                            Ok(n) if n == reply.len()
                        );
                        if !wrote || q.conn.send_stream(sid).finish().is_err() {
                            let _ = q.conn.send_stream(sid).reset(VarInt::from_u32(0));
                        }
                    }
                    let _ = q.conn.recv_stream(sid).stop(VarInt::from_u32(0));
                }
            }
            Parsed::TcpTarget {
                target,
                early_data,
                quic_eof,
            } => {
                if let Some(q) = self.conns.get_mut(&ch) {
                    q.header_streams.remove(&sid);
                }
                match target {
                    TargetAddr::V4(ip, port) => {
                        self.initiate_tcp_connect(
                            ch,
                            sid,
                            SocketAddr::new(IpAddr::V4(ip), port),
                            early_data,
                            quic_eof,
                            now,
                        );
                    }
                    TargetAddr::V6(ip, port) => {
                        self.initiate_tcp_connect(
                            ch,
                            sid,
                            SocketAddr::new(IpAddr::V6(ip), port),
                            early_data,
                            quic_eof,
                            now,
                        );
                    }
                    TargetAddr::Domain(host, port) => {
                        match self.lookup_dns_cache(&host, port, now) {
                            DnsCacheLookup::Positive(cached) => {
                                self.initiate_tcp_connect(
                                    ch, sid, cached, early_data, quic_eof, now,
                                );
                            }
                            DnsCacheLookup::Negative => {
                                self.send_stream_status_and_close(
                                    ch,
                                    sid,
                                    STREAM_STATUS_CONNECT_FAILED,
                                );
                            }
                            DnsCacheLookup::Miss => {
                                let waiter = DnsWaiter::Tcp {
                                    conn_handle: ch,
                                    stream_id: sid,
                                    early_data,
                                    quic_eof,
                                };
                                if !self.enqueue_dns_waiter(host, port, waiter) {
                                    self.send_stream_status_and_close(
                                        ch,
                                        sid,
                                        STREAM_STATUS_CONNECT_FAILED,
                                    );
                                }
                            }
                        }
                    }
                }
            }
            Parsed::UdpSession {
                session_id,
                early_data,
                quic_eof,
            } => {
                if let Some(q) = self.conns.get_mut(&ch) {
                    q.header_streams.remove(&sid);
                    if let Some(old) = q.udp_streams.remove(&session_id) {
                        q.udp_sess_by_stream.remove(&old.stream_id);
                        let _ = q.conn.send_stream(old.stream_id).reset(VarInt::from_u32(0));
                        let _ = q.conn.recv_stream(old.stream_id).stop(VarInt::from_u32(0));
                    }
                    q.udp_sess_by_stream.insert(sid, session_id);
                    q.udp_streams.insert(
                        session_id,
                        ServerUdpStream {
                            stream_id: sid,
                            rx_buf: early_data,
                            pending_to_quic: Vec::new(),
                            q_pos: 0,
                        },
                    );
                }
                self.total_streams_accepted += 1;
                if !self.process_udp_stream_rx_buf(ch, session_id, now) || quic_eof {
                    self.close_server_udp_stream(ch, sid, true);
                }
            }
        }
    }

    fn enqueue_dns_waiter(&mut self, host: String, port: u16, waiter: DnsWaiter) -> bool {
        if self.dns_waiter_count >= MAX_DNS_WAITERS {
            return false;
        }
        let ipv4_only = self.acl.outbound_ipv4_only;
        let key = (host.clone(), port, ipv4_only);
        if let Some(existing) = self.dns_inflight.get_mut(&key) {
            existing.push(waiter);
            self.dns_waiter_count += 1;
            return true;
        }
        let job = DnsJob {
            host,
            port,
            ipv4_only,
        };
        if self.dns_pool.submit(job) {
            self.dns_inflight.insert(key, vec![waiter]);
            self.dns_waiter_count += 1;
            true
        } else {
            false
        }
    }

    fn remove_tcp_dns_waiter(&mut self, ch: ConnectionHandle, sid: StreamId) -> bool {
        let mut removed = false;
        for waiters in self.dns_inflight.values_mut() {
            let before = waiters.len();
            waiters.retain(|w| {
                !matches!(
                    w,
                    DnsWaiter::Tcp {
                        conn_handle,
                        stream_id,
                        ..
                    } if *conn_handle == ch && *stream_id == sid
                )
            });
            let diff = before.saturating_sub(waiters.len());
            if diff > 0 {
                self.dns_waiter_count = self.dns_waiter_count.saturating_sub(diff);
                removed = true;
            }
        }
        removed
    }

    fn has_tcp_dns_waiter(&self, ch: ConnectionHandle, sid: StreamId) -> bool {
        self.dns_inflight.values().any(|waiters| {
            waiters.iter().any(|w| {
                matches!(
                    w,
                    DnsWaiter::Tcp {
                        conn_handle,
                        stream_id,
                        ..
                    } if *conn_handle == ch && *stream_id == sid
                )
            })
        })
    }

    fn lookup_dns_cache(&mut self, host: &str, port: u16, now: Instant) -> DnsCacheLookup {
        let key = (host.to_string(), port, self.acl.outbound_ipv4_only);
        if let Some(&(addr_opt, ts)) = self.dns_cache.get(&key) {
            let ttl = if addr_opt.is_some() {
                DNS_CACHE_TTL
            } else {
                DNS_NEG_CACHE_TTL
            };
            if now.saturating_duration_since(ts) <= ttl {
                return match addr_opt {
                    Some(addr) => DnsCacheLookup::Positive(addr),
                    None => DnsCacheLookup::Negative,
                };
            }
            self.dns_cache.remove(&key);
        }
        DnsCacheLookup::Miss
    }

    fn store_dns_cache(
        &mut self,
        host: String,
        port: u16,
        ipv4_only: bool,
        addr: Option<SocketAddr>,
        now: Instant,
    ) {
        if self.dns_cache.len() >= DNS_CACHE_CAP {
            self.dns_cache.retain(|_, (a, ts)| {
                let ttl = if a.is_some() {
                    DNS_CACHE_TTL
                } else {
                    DNS_NEG_CACHE_TTL
                };
                now.saturating_duration_since(*ts) <= ttl
            });
            if self.dns_cache.len() >= DNS_CACHE_CAP {
                self.dns_cache.clear();
            }
        }
        self.dns_cache.insert((host, port, ipv4_only), (addr, now));
    }

    fn drain_dns_results(&mut self, now: Instant) {
        let mut results = Vec::new();
        while let Ok(res) = self.dns_pool.res_rx.try_recv() {
            results.push(res);
        }
        for res in results {
            let key = (res.host.clone(), res.port, res.ipv4_only);
            self.store_dns_cache(res.host, res.port, res.ipv4_only, res.addr, now);
            let Some(waiters) = self.dns_inflight.remove(&key) else {
                continue;
            };
            self.dns_waiter_count = self.dns_waiter_count.saturating_sub(waiters.len());
            for waiter in waiters {
                match waiter {
                    DnsWaiter::Tcp {
                        conn_handle,
                        stream_id,
                        early_data,
                        quic_eof,
                    } => {
                        if !self.conns.contains_key(&conn_handle) {
                            continue;
                        }
                        if let Some(addr) = res.addr {
                            self.initiate_tcp_connect(
                                conn_handle,
                                stream_id,
                                addr,
                                early_data,
                                quic_eof,
                                now,
                            );
                        } else {
                            self.send_stream_status_and_close(
                                conn_handle,
                                stream_id,
                                STREAM_STATUS_CONNECT_FAILED,
                            );
                        }
                    }
                    DnsWaiter::Udp {
                        conn_handle,
                        session_id,
                        payload,
                    } => {
                        if let Some(addr) = res.addr {
                            if self.conns.contains_key(&conn_handle) {
                                self.send_outbound_udp(
                                    conn_handle,
                                    session_id,
                                    addr,
                                    &payload,
                                    now,
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    fn handle_outbound_event(&mut self, ev: &MioEvent, now: Instant) {
        let tok = ev.token();
        if self.udp_outbounds.contains_key(&tok) {
            self.handle_outbound_udp_readable(tok, now);
            return;
        }
        if !self.tcp_outbounds.contains_key(&tok) {
            return;
        }

        // 若正处于 Connecting 状态，先完成异步 connect 检查
        if matches!(
            self.tcp_outbounds.get(&tok).map(|t| &t.state),
            Some(OutboundTcpState::Connecting { .. })
        ) {
            let (ch, sid, connected_ok) = {
                let out = self.tcp_outbounds.get(&tok).unwrap();
                let ok = !ev.is_error()
                    && out.stream.take_error().ok().flatten().is_none()
                    && out.stream.peer_addr().is_ok();
                (out.conn_handle, out.stream_id, ok)
            };
            if !connected_ok {
                self.close_tcp_outbound(tok, false);
                self.send_stream_status_and_close(ch, sid, STREAM_STATUS_CONNECT_FAILED);
                return;
            }
            let mut need_writable = false;
            if let Some(out) = self.tcp_outbounds.get_mut(&tok) {
                let _ = out.stream.set_nodelay(true);
                if let OutboundTcpState::Connecting {
                    pending_to_tcp,
                    quic_eof,
                    ..
                } = &mut out.state
                {
                    let p_tcp = std::mem::take(pending_to_tcp);
                    let qeof = *quic_eof;
                    need_writable = !p_tcp.is_empty();
                    let mut status_pending = Vec::new();
                    if let Some(q) = self.conns.get_mut(&ch) {
                        match q.conn.send_stream(sid).write(&[STREAM_STATUS_OK]) {
                            Ok(1) => {}
                            Ok(_) | Err(WriteError::Blocked) => {
                                status_pending.push(STREAM_STATUS_OK);
                            }
                            Err(_) => {
                                self.close_tcp_outbound(tok, true);
                                return;
                            }
                        }
                    }
                    out.state = OutboundTcpState::Relaying {
                        pending_to_quic: status_pending,
                        q_pos: 0,
                        tcp_rx_cache: Vec::new(),
                        tcp_rx_pos: 0,
                        pending_to_tcp: p_tcp,
                        t_pos: 0,
                        tcp_eof: false,
                        quic_eof: qeof,
                    };
                }
            }
            let want = if need_writable {
                Interest::READABLE | Interest::WRITABLE
            } else {
                Interest::READABLE
            };
            self.update_tcp_interest(tok, want);
            if need_writable {
                self.handle_outbound_tcp_writable(tok);
            } else {
                // 可能对端发了 early EOF 或有更多 QUIC 数据待读
                self.pump_quic_to_outbound_tcp(ch, sid);
            }
            if ev.is_readable() && self.tcp_outbounds.contains_key(&tok) {
                self.handle_outbound_tcp_readable(tok);
            }
            return;
        }

        if ev.is_error() {
            self.close_tcp_outbound(tok, true);
            return;
        }
        if ev.is_writable() {
            self.handle_outbound_tcp_writable(tok);
        }
        if ev.is_readable() && self.tcp_outbounds.contains_key(&tok) {
            self.handle_outbound_tcp_readable(tok);
        }
    }

    fn handle_outbound_tcp_writable(&mut self, tok: Token) {
        let mut close_now = false;
        let mut reset_quic = false;
        let mut drop_writable = false;
        let mut pump_next: Option<(ConnectionHandle, StreamId)> = None;

        if let Some(out) = self.tcp_outbounds.get_mut(&tok) {
            if let OutboundTcpState::Relaying {
                pending_to_quic,
                pending_to_tcp,
                t_pos,
                tcp_eof,
                quic_eof,
                ..
            } = &mut out.state
            {
                while *t_pos < pending_to_tcp.len() {
                    match out.stream.write(&pending_to_tcp[*t_pos..]) {
                        Ok(0) => {
                            close_now = true;
                            reset_quic = true;
                            break;
                        }
                        Ok(n) => *t_pos += n,
                        Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                        Err(_) => {
                            close_now = true;
                            reset_quic = true;
                            break;
                        }
                    }
                }
                if !close_now && *t_pos >= pending_to_tcp.len() {
                    pending_to_tcp.clear();
                    *t_pos = 0;
                    drop_writable = true;
                    if *quic_eof {
                        let _ = out.stream.shutdown(Shutdown::Write);
                        if *tcp_eof && pending_to_quic.is_empty() {
                            close_now = true;
                        }
                    } else {
                        pump_next = Some((out.conn_handle, out.stream_id));
                    }
                }
            }
        }

        if close_now {
            self.close_tcp_outbound(tok, reset_quic);
            return;
        }
        if drop_writable {
            self.update_tcp_interest(tok, Interest::READABLE);
        }
        if let Some((ch, sid)) = pump_next {
            self.pump_quic_to_outbound_tcp(ch, sid);
        }
    }

    fn handle_outbound_tcp_readable(&mut self, tok: Token) {
        let mut close_now = false;
        let mut reset_quic = false;

        if let Some(out) = self.tcp_outbounds.get_mut(&tok) {
            let ch = out.conn_handle;
            let sid = out.stream_id;
            if let OutboundTcpState::Relaying {
                pending_to_quic,
                q_pos,
                tcp_rx_cache,
                tcp_rx_pos,
                pending_to_tcp,
                tcp_eof,
                quic_eof,
                ..
            } = &mut out.state
            {
                if !pending_to_quic.is_empty() || *tcp_eof {
                    return;
                }
                let Some(q) = self.conns.get_mut(&ch) else {
                    self.close_tcp_outbound(tok, false);
                    return;
                };
                if !q.burst_drained {
                    if !self.deferred_tcp_reads.contains(&tok) {
                        self.deferred_tcp_reads.push_back(tok);
                    }
                    return;
                }
                // v0.7.1: Shape bulk TCP->QUIC bursts into WebRTC video-frame boundaries:
                // 5..=10 full-MTU packets + 1 genuine 500..=979B frame-tail packet (~9..17% tails).
                // `burst_drained` + `burst_bytes_rem` defers refilling until the tail packet
                // actually leaves `poll_transmit`, eliminating 99% full-MTU rectangular boxes.
                let mss = (self.inner_mtu as usize).saturating_sub(42).max(512);
                let full_pkts = 5 + ((rand_u32() as usize) % 6);
                let tail_bytes = 500 + ((rand_u32() as usize) % 480);
                let mut budget = (full_pkts * mss + tail_bytes).min(STREAM_IO_BUDGET);
                let mut total_written = 0usize;
                let mut hit_would_block = false;
                while budget > 0 {
                    if self.high_bdp && *tcp_rx_pos < tcp_rx_cache.len() {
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
                                    close_now = true;
                                    reset_quic = true;
                                    write_blocked = true;
                                    break;
                                }
                            }
                        }
                        if close_now {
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
                    let cap = if self.high_bdp {
                        self.io_buf.len()
                    } else {
                        self.io_buf.len().min(budget)
                    };
                    match out.stream.read(&mut self.io_buf[..cap]) {
                        Ok(0) => {
                            *tcp_eof = true;
                            hit_would_block = true;
                            Self::finish_or_reset_send(&mut q.conn, sid);
                            if *quic_eof && pending_to_tcp.is_empty() {
                                close_now = true;
                            }
                            break;
                        }
                        Ok(n) => {
                            let take = n.min(budget);
                            budget = budget.saturating_sub(take);
                            let mut written = 0usize;
                            let mut write_blocked = false;
                            while written < take {
                                match q.conn.send_stream(sid).write(&self.io_buf[written..take]) {
                                    Ok(0) | Err(WriteError::Blocked) => {
                                        write_blocked = true;
                                        break;
                                    }
                                    Ok(w) => {
                                        written += w;
                                        total_written = total_written.saturating_add(w);
                                    }
                                    Err(_) => {
                                        close_now = true;
                                        reset_quic = true;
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
                            if close_now {
                                hit_would_block = true;
                                break;
                            }
                            if write_blocked {
                                // 注意：必须一直循环 write 直到 quinn-proto 返回 Err(WriteError::Blocked)，
                                // 否则流不会被加入 connection_blocked，后续不会再收到 StreamEvent::Writable。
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
                            close_now = true;
                            reset_quic = true;
                            hit_would_block = true;
                            break;
                        }
                    }
                }
                if !hit_would_block && total_written >= mss {
                    q.burst_drained = false;
                    q.burst_bytes_rem = q.burst_bytes_rem.saturating_add(total_written);
                    q.burst_started_at = Instant::now();
                }
                if !hit_would_block && !self.deferred_tcp_reads.contains(&tok) {
                    self.deferred_tcp_reads.push_back(tok);
                }
            }
        }

        if close_now {
            self.close_tcp_outbound(tok, reset_quic);
        }
    }

    fn flush_quic_write_for_stream(&mut self, ch: ConnectionHandle, sid: StreamId) {
        if let Some(&session_id) = self
            .conns
            .get(&ch)
            .and_then(|q| q.udp_sess_by_stream.get(&sid))
        {
            let mut close_udp_st = false;
            let mut drained = false;
            if let Some(q) = self.conns.get_mut(&ch) {
                if let Some(st) = q.udp_streams.get_mut(&session_id) {
                    while st.q_pos < st.pending_to_quic.len() {
                        match q
                            .conn
                            .send_stream(sid)
                            .write(&st.pending_to_quic[st.q_pos..])
                        {
                            Ok(0) | Err(WriteError::Blocked) => break,
                            Ok(n) => st.q_pos += n,
                            Err(_) => {
                                close_udp_st = true;
                                break;
                            }
                        }
                    }
                    if !close_udp_st && st.q_pos >= st.pending_to_quic.len() {
                        st.pending_to_quic.clear();
                        st.q_pos = 0;
                        drained = true;
                    }
                }
            }
            if close_udp_st {
                self.close_server_udp_stream(ch, sid, true);
            } else if drained {
                for is_v6 in [false, true] {
                    if let Some(&utok) = self.tok_by_udp_sess.get(&(ch, session_id, is_v6)) {
                        if !self.deferred_udp_reads.contains(&utok) {
                            self.deferred_udp_reads.push_back(utok);
                        }
                    }
                }
            }
            return;
        }
        let Some(&tok) = self.tok_by_stream.get(&(ch, sid)) else {
            return;
        };
        let mut close_now = false;
        let mut reset_quic = false;
        let mut pump_read = false;
        if let (Some(out), Some(q)) = (self.tcp_outbounds.get_mut(&tok), self.conns.get_mut(&ch)) {
            if let OutboundTcpState::Relaying {
                pending_to_quic,
                q_pos,
                pending_to_tcp,
                tcp_eof,
                quic_eof,
                ..
            } = &mut out.state
            {
                while *q_pos < pending_to_quic.len() {
                    match q.conn.send_stream(sid).write(&pending_to_quic[*q_pos..]) {
                        Ok(n) => *q_pos += n,
                        Err(WriteError::Blocked) => break,
                        Err(_) => {
                            close_now = true;
                            reset_quic = true;
                            break;
                        }
                    }
                }
                if !close_now && *q_pos >= pending_to_quic.len() {
                    pending_to_quic.clear();
                    *q_pos = 0;
                    if *tcp_eof {
                        Self::finish_or_reset_send(&mut q.conn, sid);
                        if *quic_eof && pending_to_tcp.is_empty() {
                            close_now = true;
                        }
                    } else {
                        pump_read = true;
                    }
                }
            }
        }
        if close_now {
            self.close_tcp_outbound(tok, reset_quic);
        } else if pump_read && !self.deferred_tcp_reads.contains(&tok) {
            // 排入延迟读队列，让同批次其他流先公平刷出 pending_to_quic 后再轮询续读
            self.deferred_tcp_reads.push_back(tok);
        }
    }

    fn pump_quic_to_outbound_tcp(&mut self, ch: ConnectionHandle, sid: StreamId) {
        let Some(&tok) = self.tok_by_stream.get(&(ch, sid)) else {
            return;
        };
        let mut close_now = false;
        let mut reset_quic = false;
        let mut need_writable = false;
        let mut hit_quic_blocked = true;

        if let (Some(out), Some(q)) = (self.tcp_outbounds.get_mut(&tok), self.conns.get_mut(&ch)) {
            match &mut out.state {
                OutboundTcpState::Connecting {
                    pending_to_tcp,
                    quic_eof,
                    ..
                } => {
                    // 连接建立期间最多预缓存 64 KiB 首包数据
                    if pending_to_tcp.len() < 64 * 1024 && !*quic_eof {
                        if let Ok(mut chunks) = q.conn.recv_stream(sid).read(true) {
                            while pending_to_tcp.len() < 64 * 1024 {
                                match chunks.next(16 * 1024) {
                                    Ok(Some(chunk)) => {
                                        pending_to_tcp.extend_from_slice(&chunk.bytes)
                                    }
                                    Ok(None) => {
                                        *quic_eof = true;
                                        break;
                                    }
                                    Err(ReadError::Blocked) => break,
                                    Err(ReadError::Reset(_)) => {
                                        close_now = true;
                                        reset_quic = true;
                                        break;
                                    }
                                }
                            }
                            let _ = chunks.finalize();
                        } else {
                            *quic_eof = true;
                        }
                    }
                }
                OutboundTcpState::Relaying {
                    pending_to_quic,
                    pending_to_tcp,
                    t_pos,
                    tcp_eof,
                    quic_eof,
                    ..
                } => {
                    if !pending_to_tcp.is_empty() || *quic_eof {
                        return;
                    }
                    let mut budget = STREAM_IO_BUDGET;
                    hit_quic_blocked = false;
                    if let Ok(mut chunks) = q.conn.recv_stream(sid).read(true) {
                        while budget > 0 {
                            match chunks.next(budget.min(32 * 1024)) {
                                Ok(Some(chunk)) => {
                                    let data = &chunk.bytes;
                                    budget = budget.saturating_sub(data.len());
                                    let mut written = 0usize;
                                    while written < data.len() {
                                        match out.stream.write(&data[written..]) {
                                            Ok(0) => {
                                                close_now = true;
                                                reset_quic = true;
                                                hit_quic_blocked = true;
                                                break;
                                            }
                                            Ok(n) => written += n,
                                            Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                                            Err(_) => {
                                                close_now = true;
                                                reset_quic = true;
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
                                        let _ = out.stream.shutdown(Shutdown::Write);
                                        if *tcp_eof && pending_to_quic.is_empty() {
                                            close_now = true;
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
                                    reset_quic = true;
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
                            let _ = out.stream.shutdown(Shutdown::Write);
                            if *tcp_eof && pending_to_quic.is_empty() {
                                close_now = true;
                            }
                        }
                    }
                }
            }
        }

        if close_now {
            self.close_tcp_outbound(tok, reset_quic);
        } else {
            if need_writable {
                self.update_tcp_interest(tok, Interest::READABLE | Interest::WRITABLE);
            }
            if !hit_quic_blocked && !self.deferred_quic_reads.contains(&(ch, sid)) {
                self.deferred_quic_reads.push_back((ch, sid));
            }
        }
    }

    fn send_outbound_udp(
        &mut self,
        ch: ConnectionHandle,
        session_id: u32,
        dst: SocketAddr,
        payload: &[u8],
        now: Instant,
    ) {
        let dst = canonicalize_socket_addr(dst);
        if self.acl.outbound_ipv4_only && !dst.is_ipv4() {
            self.total_acl_denied += 1;
            return;
        }
        if !self.acl.is_allowed(dst) {
            self.total_acl_denied += 1;
            return;
        }
        let is_ipv6 = dst.is_ipv6();
        let key = (ch, session_id, is_ipv6);
        if let Some(&tok) = self.tok_by_udp_sess.get(&key) {
            if let Some(u) = self.udp_outbounds.get_mut(&tok) {
                u.last_active = now;
                if u.sock.send_to(payload, dst).is_ok() {
                    self.total_udp_tx += 1;
                }
            }
            return;
        }
        if self.udp_outbounds.len() >= MAX_UDP_OUTBOUNDS {
            if let Some(oldest_tok) = self
                .udp_outbounds
                .iter()
                .min_by_key(|(_, u)| u.last_active)
                .map(|(&t, _)| t)
            {
                self.close_udp_outbound(oldest_tok);
            }
        }
        if self.tcp_outbounds.len() + self.udp_outbounds.len() >= MAX_OUTBOUND_SOCKS {
            return;
        }
        let bind_addr = if is_ipv6 {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        };
        let udp_sock_buf = if self.high_bdp {
            8 * 1024 * 1024
        } else {
            SOCK_BUF_4MIB
        };
        let mut sock = match make_udp_socket(bind_addr, udp_sock_buf) {
            Ok(s) => s,
            Err(_) => return,
        };
        let tok = self.alloc_dyn_token();
        if self
            .poll
            .registry()
            .register(&mut sock, tok, Interest::READABLE)
            .is_err()
        {
            return;
        }
        if sock.send_to(payload, dst).is_ok() {
            self.total_udp_tx += 1;
        }
        self.tok_by_udp_sess.insert(key, tok);
        self.udp_outbounds.insert(
            tok,
            ServerUdpOutbound {
                conn_handle: ch,
                session_id,
                is_ipv6,
                sock,
                last_active: now,
            },
        );
    }

    fn deliver_scratch_udp_to_outbound(&mut self, ch: ConnectionHandle, now: Instant) {
        if self.scratch_fec_delivered.is_empty() {
            return;
        }
        let mut delivered = std::mem::take(&mut self.scratch_fec_delivered);
        for d in &mut delivered {
            match &d.addr {
                TargetAddr::V4(ip, port) => {
                    self.send_outbound_udp(
                        ch,
                        d.session_id,
                        SocketAddr::new(IpAddr::V4(*ip), *port),
                        &d.payload,
                        now,
                    );
                }
                TargetAddr::V6(ip, port) => {
                    self.send_outbound_udp(
                        ch,
                        d.session_id,
                        SocketAddr::new(IpAddr::V6(*ip), *port),
                        &d.payload,
                        now,
                    );
                }
                TargetAddr::Domain(host, port) => match self.lookup_dns_cache(host, *port, now) {
                    DnsCacheLookup::Positive(cached) => {
                        self.send_outbound_udp(ch, d.session_id, cached, &d.payload, now);
                    }
                    DnsCacheLookup::Negative => {}
                    DnsCacheLookup::Miss => {
                        let host_owned = host.clone();
                        let port_val = *port;
                        let payload_owned = std::mem::take(&mut d.payload);
                        let _ = self.enqueue_dns_waiter(
                            host_owned,
                            port_val,
                            DnsWaiter::Udp {
                                conn_handle: ch,
                                session_id: d.session_id,
                                payload: payload_owned,
                            },
                        );
                    }
                },
            }
        }
        if let Some(q) = self.conns.get_mut(&ch) {
            q.fec_rx.recycle_delivered(&mut delivered);
        } else {
            delivered.clear();
        }
        self.scratch_fec_delivered = delivered;
    }

    fn drain_incoming_datagrams(&mut self, ch: ConnectionHandle, now: Instant) {
        let mut items: Vec<(u32, TargetAddr, Vec<u8>)> = Vec::new();
        self.scratch_fec_delivered.clear();
        if let Some(q) = self.conns.get_mut(&ch) {
            while let Some(raw) = q.conn.datagrams().recv() {
                if raw.first() == Some(&FEC_DGRAM_MAGIC) {
                    q.fec_rx
                        .on_fec_datagram(&raw, now, &mut self.scratch_fec_delivered);
                } else if let Some(frame) = decode_udp_datagram(&raw) {
                    if let Some(complete) = q.udp_reassembler.push(frame, now) {
                        items.push(complete);
                    }
                }
            }
        }
        if !self.scratch_fec_delivered.is_empty() {
            self.deliver_scratch_udp_to_outbound(ch, now);
        }
        for (sid, dst, payload) in items {
            match dst {
                TargetAddr::V4(ip, port) => {
                    self.send_outbound_udp(
                        ch,
                        sid,
                        SocketAddr::new(IpAddr::V4(ip), port),
                        &payload,
                        now,
                    );
                }
                TargetAddr::V6(ip, port) => {
                    self.send_outbound_udp(
                        ch,
                        sid,
                        SocketAddr::new(IpAddr::V6(ip), port),
                        &payload,
                        now,
                    );
                }
                TargetAddr::Domain(host, port) => match self.lookup_dns_cache(&host, port, now) {
                    DnsCacheLookup::Positive(cached) => {
                        self.send_outbound_udp(ch, sid, cached, &payload, now);
                    }
                    DnsCacheLookup::Negative => {}
                    DnsCacheLookup::Miss => {
                        let _ = self.enqueue_dns_waiter(
                            host,
                            port,
                            DnsWaiter::Udp {
                                conn_handle: ch,
                                session_id: sid,
                                payload,
                            },
                        );
                    }
                },
            }
        }
    }

    fn close_server_udp_stream(&mut self, ch: ConnectionHandle, sid: StreamId, notify_quic: bool) {
        let mut closed_session = None;
        if let Some(q) = self.conns.get_mut(&ch) {
            if let Some(session_id) = q.udp_sess_by_stream.remove(&sid) {
                q.udp_streams.remove(&session_id);
                closed_session = Some(session_id);
            }
            if notify_quic {
                let _ = q.conn.send_stream(sid).reset(VarInt::from_u32(0));
                let _ = q.conn.recv_stream(sid).stop(VarInt::from_u32(0));
            }
        }
        if let Some(session_id) = closed_session {
            for is_v6 in [false, true] {
                if let Some(&utok) = self.tok_by_udp_sess.get(&(ch, session_id, is_v6)) {
                    self.close_udp_outbound(utok);
                }
            }
        }
    }

    fn process_udp_stream_rx_buf(
        &mut self,
        ch: ConnectionHandle,
        session_id: u32,
        now: Instant,
    ) -> bool {
        let mut frames: Vec<(TargetAddr, Vec<u8>)> = Vec::new();
        self.scratch_fec_delivered.clear();
        let mut malformed = false;
        if let Some(q) = self.conns.get_mut(&ch) {
            let use_fec = q.udp_fec_cap;
            if let Some(st) = q.udp_streams.get_mut(&session_id) {
                let mut pos = 0usize;
                while pos < st.rx_buf.len() {
                    match try_decode_udp_stream_frame(&st.rx_buf[pos..]) {
                        Ok(Some((pkt_seq, addr, p_off, f_end))) => {
                            let payload = st.rx_buf[pos + p_off..pos + f_end].to_vec();
                            if use_fec {
                                q.fec_rx.accept_logical_pkt(
                                    session_id,
                                    pkt_seq,
                                    addr,
                                    payload,
                                    now,
                                    &mut self.scratch_fec_delivered,
                                );
                            } else {
                                frames.push((addr, payload));
                            }
                            pos += f_end;
                        }
                        Ok(None) => break,
                        Err(()) => {
                            malformed = true;
                            break;
                        }
                    }
                }
                if pos > 0 {
                    st.rx_buf.drain(..pos);
                }
            }
        }
        if malformed {
            self.scratch_fec_delivered.clear();
            return false;
        }
        if !self.scratch_fec_delivered.is_empty() {
            self.deliver_scratch_udp_to_outbound(ch, now);
        }
        for (addr, payload) in frames {
            match addr {
                TargetAddr::V4(ip, port) => {
                    self.send_outbound_udp(
                        ch,
                        session_id,
                        SocketAddr::new(IpAddr::V4(ip), port),
                        &payload,
                        now,
                    );
                }
                TargetAddr::V6(ip, port) => {
                    self.send_outbound_udp(
                        ch,
                        session_id,
                        SocketAddr::new(IpAddr::V6(ip), port),
                        &payload,
                        now,
                    );
                }
                TargetAddr::Domain(host, port) => match self.lookup_dns_cache(&host, port, now) {
                    DnsCacheLookup::Positive(cached) => {
                        self.send_outbound_udp(ch, session_id, cached, &payload, now);
                    }
                    DnsCacheLookup::Negative => {}
                    DnsCacheLookup::Miss => {
                        let _ = self.enqueue_dns_waiter(
                            host,
                            port,
                            DnsWaiter::Udp {
                                conn_handle: ch,
                                session_id,
                                payload,
                            },
                        );
                    }
                },
            }
        }
        true
    }

    fn pump_quic_to_outbound_udp(&mut self, ch: ConnectionHandle, sid: StreamId, now: Instant) {
        let Some(&session_id) = self
            .conns
            .get(&ch)
            .and_then(|q| q.udp_sess_by_stream.get(&sid))
        else {
            return;
        };
        let mut close_now = false;
        let mut hit_quic_blocked = true;
        if let Some(q) = self.conns.get_mut(&ch) {
            if let Some(st) = q.udp_streams.get_mut(&session_id) {
                let mut budget = STREAM_IO_BUDGET;
                hit_quic_blocked = false;
                if let Ok(mut chunks) = q.conn.recv_stream(sid).read(true) {
                    while budget > 0 {
                        match chunks.next(budget.min(32 * 1024)) {
                            Ok(Some(chunk)) => {
                                budget = budget.saturating_sub(chunk.bytes.len());
                                st.rx_buf.extend_from_slice(&chunk.bytes);
                            }
                            Ok(None) | Err(ReadError::Reset(_)) => {
                                close_now = true;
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
                    close_now = true;
                    hit_quic_blocked = true;
                }
            }
        }
        if !self.process_udp_stream_rx_buf(ch, session_id, now) {
            close_now = true;
        }
        if close_now {
            self.close_server_udp_stream(ch, sid, true);
        } else if !hit_quic_blocked && !self.deferred_quic_reads.contains(&(ch, sid)) {
            self.deferred_quic_reads.push_back((ch, sid));
        }
    }

    fn handle_outbound_udp_readable(&mut self, tok: Token, now: Instant) {
        let Some((ch, session_id)) = self
            .udp_outbounds
            .get(&tok)
            .map(|u| (u.conn_handle, u.session_id))
        else {
            return;
        };
        if self.conns.get(&ch).is_some_and(|q| q.udp_fec_cap) {
            self.handle_outbound_udp_readable_fec(tok, ch, session_id, now);
            return;
        }
        if let Some(stream_id) = self
            .conns
            .get(&ch)
            .and_then(|q| q.udp_streams.get(&session_id))
            .map(|st| st.stream_id)
        {
            self.handle_outbound_udp_readable_stream(tok, ch, session_id, stream_id, now);
            return;
        }
        let backpressured = self.conns.get_mut(&ch).is_some_and(|q| {
            q.conn.datagrams().send_buffer_space() < self.quic_windows.dgram_buf_size / 4
        });
        if backpressured {
            if !self.deferred_udp_reads.contains(&tok) {
                self.deferred_udp_reads.push_back(tok);
            }
            return;
        }
        let mut pkts: Vec<(ConnectionHandle, u32, SocketAddr, Vec<u8>)> = Vec::new();
        let mut hit_would_block = true;
        if let Some(u) = self.udp_outbounds.get_mut(&tok) {
            u.last_active = now;
            hit_would_block = false;
            let mut transient_errs = 0usize;
            while pkts.len() < 256 {
                let (n, src) = match u.sock.recv_from(&mut self.udp_buf) {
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
                pkts.push((u.conn_handle, u.session_id, src, self.udp_buf[..n].to_vec()));
            }
        }
        if !hit_would_block
            && self.udp_outbounds.contains_key(&tok)
            && !self.deferred_udp_reads.contains(&tok)
        {
            self.deferred_udp_reads.push_back(tok);
        }
        for (ch, sid, src, payload) in pkts {
            if let Some(q) = self.conns.get_mut(&ch) {
                let max_dgram = q
                    .conn
                    .datagrams()
                    .max_size()
                    .unwrap_or(self.inner_mtu.saturating_sub(48) as usize);
                let fid = q.next_frag_id;
                q.next_frag_id = q.next_frag_id.wrapping_add(1);
                let encoded = encode_udp_datagrams(
                    sid,
                    fid,
                    &TargetAddr::from_socket_addr(src),
                    &payload,
                    max_dgram,
                );
                let needed: usize = encoded.iter().map(|f| f.len() + 64).sum();
                if q.conn.datagrams().send_buffer_space() >= needed {
                    for frame in encoded {
                        if q.conn.datagrams().send(Bytes::from(frame), false).is_ok() {
                            self.total_udp_rx += 1;
                        }
                    }
                }
            }
        }
    }

    fn handle_outbound_udp_readable_fec(
        &mut self,
        tok: Token,
        ch: ConnectionHandle,
        session_id: u32,
        now: Instant,
    ) {
        let backpressured = self.conns.get_mut(&ch).is_some_and(|q| {
            q.conn.datagrams().send_buffer_space() < self.quic_windows.dgram_buf_size / 4
        });
        if backpressured {
            if self.udp_outbounds.contains_key(&tok) && !self.deferred_udp_reads.contains(&tok) {
                self.deferred_udp_reads.push_back(tok);
            }
            return;
        }
        self.scratch_fec_dgrams.clear();
        self.scratch_mirror_buf.clear();
        let mut hit_would_block = true;
        let mut read_cnt = 0usize;
        if let (Some(u), Some(q)) = (self.udp_outbounds.get_mut(&tok), self.conns.get_mut(&ch)) {
            u.last_active = now;
            let max_dgram = q
                .conn
                .datagrams()
                .max_size()
                .unwrap_or(self.inner_mtu.saturating_sub(48) as usize);
            let has_mirror_stream = q.udp_streams.contains_key(&session_id);
            hit_would_block = false;
            let mut transient_errs = 0usize;
            while read_cnt < 128 {
                match u.sock.recv_from(&mut self.udp_buf) {
                    Ok((n, src)) => {
                        read_cnt += 1;
                        let src_target = TargetAddr::from_socket_addr(src);
                        let payload = &self.udp_buf[..n];
                        if let Some((pkt_seq, mirror)) = q.fec_tx.push_udp_packet(
                            session_id,
                            &src_target,
                            payload,
                            max_dgram,
                            now,
                            &mut self.scratch_fec_dgrams,
                        ) {
                            self.total_udp_rx += 1;
                            if mirror && has_mirror_stream {
                                encode_udp_stream_frame(
                                    pkt_seq,
                                    &src_target,
                                    payload,
                                    &mut self.scratch_mirror_buf,
                                );
                            }
                        }
                    }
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
                }
            }
            if read_cnt > 0 {
                q.fec_tx
                    .finish_batch_on_would_block(now, &mut self.scratch_fec_dgrams);
                for dg in self.scratch_fec_dgrams.drain(..) {
                    let _ = q.conn.datagrams().send(dg, false);
                }
                if !self.scratch_mirror_buf.is_empty() {
                    if let Some(st) = q.udp_streams.get_mut(&session_id) {
                        if st.pending_to_quic.len() < 64 * 1024 {
                            let s_id = st.stream_id;
                            st.pending_to_quic
                                .extend_from_slice(&self.scratch_mirror_buf);
                            while st.q_pos < st.pending_to_quic.len() {
                                match q
                                    .conn
                                    .send_stream(s_id)
                                    .write(&st.pending_to_quic[st.q_pos..])
                                {
                                    Ok(0) | Err(WriteError::Blocked) => break,
                                    Ok(n) => st.q_pos += n,
                                    Err(_) => break,
                                }
                            }
                            if st.q_pos >= st.pending_to_quic.len() {
                                st.pending_to_quic.clear();
                                st.q_pos = 0;
                            }
                        }
                    }
                }
            }
        }
        if !hit_would_block
            && self.udp_outbounds.contains_key(&tok)
            && !self.deferred_udp_reads.contains(&tok)
        {
            self.deferred_udp_reads.push_back(tok);
        }
    }

    fn handle_outbound_udp_readable_stream(
        &mut self,
        tok: Token,
        ch: ConnectionHandle,
        session_id: u32,
        sid: StreamId,
        now: Instant,
    ) {
        // 先尝试排空上次未刷完的帧尾，且严守外层 WebRTC 视频帧边界（burst_drained）
        let mut close_st = false;
        let mut must_defer = false;
        if let Some(q) = self.conns.get_mut(&ch) {
            if let Some(st) = q.udp_streams.get_mut(&session_id) {
                while st.q_pos < st.pending_to_quic.len() {
                    match q
                        .conn
                        .send_stream(sid)
                        .write(&st.pending_to_quic[st.q_pos..])
                    {
                        Ok(0) | Err(WriteError::Blocked) => {
                            must_defer = true;
                            break;
                        }
                        Ok(n) => st.q_pos += n,
                        Err(_) => {
                            close_st = true;
                            break;
                        }
                    }
                }
                if !close_st && st.q_pos >= st.pending_to_quic.len() {
                    st.pending_to_quic.clear();
                    st.q_pos = 0;
                }
            }
            if !close_st && !must_defer && !q.burst_drained {
                must_defer = true;
            }
        }
        if close_st {
            self.close_server_udp_stream(ch, sid, true);
            return;
        }
        if must_defer {
            if self.udp_outbounds.contains_key(&tok) && !self.deferred_udp_reads.contains(&tok) {
                self.deferred_udp_reads.push_back(tok);
            }
            return;
        }

        // 与 TCP 流完全一致的 Chromium WebRTC 视频帧塑形预算（5..=10 满包 + 500..=979B 短尾包）
        let mss = (self.inner_mtu as usize).saturating_sub(36).max(900);
        let full_pkts = 5 + ((rand_u32() as usize) % 6);
        let tail_bytes = 500 + ((rand_u32() as usize) % 480);
        let frame_budget = (full_pkts * mss + tail_bytes).min(STREAM_IO_BUDGET);

        let mut framed_buf = Vec::with_capacity(frame_budget + 2048);
        let mut pkts_read = 0usize;
        let mut hit_would_block = true;
        if let Some(u) = self.udp_outbounds.get_mut(&tok) {
            u.last_active = now;
            hit_would_block = false;
            let mut transient_errs = 0usize;
            while framed_buf.len() < frame_budget && pkts_read < 256 {
                match u.sock.recv_from(&mut self.udp_buf) {
                    Ok((n, src)) => {
                        encode_udp_stream_frame(
                            0,
                            &TargetAddr::from_socket_addr(src),
                            &self.udp_buf[..n],
                            &mut framed_buf,
                        );
                        pkts_read += 1;
                    }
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
                }
            }
        }
        if pkts_read > 0 {
            self.total_udp_rx += pkts_read as u64;
        }
        let mut total_written = 0usize;
        let mut write_blocked = false;
        if !framed_buf.is_empty() {
            if let Some(q) = self.conns.get_mut(&ch) {
                let mut written = 0usize;
                while written < framed_buf.len() {
                    match q.conn.send_stream(sid).write(&framed_buf[written..]) {
                        Ok(0) | Err(WriteError::Blocked) => {
                            write_blocked = true;
                            break;
                        }
                        Ok(w) => {
                            written += w;
                            total_written += w;
                        }
                        Err(_) => {
                            close_st = true;
                            break;
                        }
                    }
                }
                if !close_st && write_blocked {
                    if let Some(st) = q.udp_streams.get_mut(&session_id) {
                        st.pending_to_quic.extend_from_slice(&framed_buf[written..]);
                        st.q_pos = 0;
                    }
                }
                if !close_st && !hit_would_block && total_written >= mss {
                    q.burst_drained = false;
                    q.burst_bytes_rem = q.burst_bytes_rem.saturating_add(total_written);
                    q.burst_started_at = now;
                }
            }
        }
        if close_st {
            self.close_server_udp_stream(ch, sid, true);
            return;
        }
        if !hit_would_block
            && !write_blocked
            && self.udp_outbounds.contains_key(&tok)
            && !self.deferred_udp_reads.contains(&tok)
        {
            self.deferred_udp_reads.push_back(tok);
        }
    }

    fn drive(&mut self, outer: &mut ServerOuter<'_>, now: Instant) -> Duration {
        while let Some((fa, pkt)) = self.pending_close_tx.pop_front() {
            outer.deliver_single(fa, &pkt, now);
        }

        // 1) 处理已完成的异步 DNS 解析
        self.drain_dns_results(now);

        // 2) 喂入来自外层 WebRTC-Cloak 的上行 QUIC 报文（零二次拷贝直递 BytesMut）
        while let Some((flow_addr, raw)) = self.rx_queue.pop_front() {
            self.scratch_resp_buf.clear();
            let ev =
                self.endpoint
                    .handle(now, flow_addr, None, None, raw, &mut self.scratch_resp_buf);
            match ev {
                Some(DatagramEvent::NewConnection(incoming)) => {
                    self.scratch_resp_buf.clear();
                    match self
                        .endpoint
                        .accept(incoming, now, &mut self.scratch_resp_buf, None)
                    {
                        Ok((handle, conn)) => {
                            // 仅限制未完成握手的半开连接数量：旧的活跃连接必须等新连接完成 1-RTT 认证
                            // （`QuicEvent::Connected`）后才允许顶替，严禁被未认证/迟到 Initial 重传包误杀！
                            let half_open_count =
                                self.conns.values().filter(|q| !q.established).count();
                            if half_open_count >= MAX_HALF_OPEN_QUIC_CONNS {
                                if let Some(oldest_half) = self
                                    .conns
                                    .iter()
                                    .filter(|(_, q)| !q.established)
                                    .min_by_key(|(_, q)| q.created_at)
                                    .map(|(&h, _)| h)
                                {
                                    self.remove_quic_conn(oldest_half, "half_open_evicted");
                                }
                            }
                            let rate_handle = self.brutal_cfg.take_last_rate_handle();
                            self.conns.insert(
                                handle,
                                ServerQuicConn {
                                    handle,
                                    flow_addr,
                                    conn,
                                    rate_handle,
                                    established: false,
                                    created_at: now,
                                    burst_drained: true,
                                    burst_bytes_rem: 0,
                                    burst_started_at: now,
                                    header_streams: HashMap::with_capacity(16),
                                    udp_streams: HashMap::new(),
                                    udp_sess_by_stream: HashMap::new(),
                                    udp_fec_cap: false,
                                    fec_tx: UdpFecSender::new(),
                                    fec_rx: UdpFecReceiver::new(),
                                    udp_reassembler: UdpFragReassembler::default(),
                                    next_frag_id: 1,
                                },
                            );
                        }
                        Err(e) => {
                            if !self.scratch_resp_buf.is_empty() {
                                outer.deliver_single(flow_addr, &self.scratch_resp_buf, now);
                            }
                            log(
                                "proxy-server",
                                &format!("QUIC accept rejected flow={}: {:?}", flow_addr, e.cause),
                            );
                        }
                    }
                }
                Some(DatagramEvent::ConnectionEvent(ch, cev)) => {
                    if let Some(q) = self.conns.get_mut(&ch) {
                        if q.flow_addr == flow_addr {
                            q.conn.handle_event(cev);
                        }
                    } else {
                        let _ = self.endpoint.handle_event(ch, EndpointEvent::drained());
                    }
                }
                Some(DatagramEvent::Response(_)) if !self.scratch_resp_buf.is_empty() => {
                    outer.deliver_single(flow_addr, &self.scratch_resp_buf, now);
                }
                _ => {}
            }
        }

        // 3) 推进所有 QUIC 连接的定时器、Endpoint 事件与应用事件（复用 scratch 容器零堆分配）
        let mut handles = std::mem::take(&mut self.scratch_handles);
        handles.clear();
        handles.extend(self.conns.keys().copied());
        let mut quic_events = std::mem::take(&mut self.scratch_quic_events);
        let mut dead_conns: Vec<(ConnectionHandle, String)> = Vec::new();

        for &ch in &handles {
            quic_events.clear();
            if let Some(q) = self.conns.get_mut(&ch) {
                if let Some(t) = q.conn.poll_timeout() {
                    if now >= t {
                        q.conn.handle_timeout(now);
                    }
                }
                while let Some(ev) = q.conn.poll_endpoint_events() {
                    if let Some(cev) = self.endpoint.handle_event(q.handle, ev) {
                        q.conn.handle_event(cev);
                    }
                }
                while let Some(ev) = q.conn.poll() {
                    quic_events.push(ev);
                }
            }

            for ev in quic_events.drain(..) {
                match ev {
                    QuicEvent::Connected => {
                        let mut conn_flow = None;
                        if let Some(q) = self.conns.get_mut(&ch) {
                            q.established = true;
                            conn_flow = Some(q.flow_addr);
                        }
                        if let Some(q_flow) = conn_flow {
                            if matches!(
                                outer,
                                ServerOuter::Reverse { .. } | ServerOuter::Trunk { .. }
                            ) {
                                let is_trunk = matches!(outer, ServerOuter::Trunk { .. });
                                let stale: Vec<ConnectionHandle> = self
                                    .conns
                                    .iter()
                                    .filter(|(&other_ch, other_q)| {
                                        other_ch != ch && (is_trunk || other_q.flow_addr == q_flow)
                                    })
                                    .map(|(&other_ch, _)| other_ch)
                                    .collect();
                                for old_ch in stale {
                                    self.remove_quic_conn(
                                        old_ch,
                                        if is_trunk {
                                            "replaced by new trunk connection"
                                        } else {
                                            "replaced by new reverse connection"
                                        },
                                    );
                                }
                            }
                        }
                    }
                    QuicEvent::ConnectionLost { reason } => {
                        dead_conns.push((ch, format!("{:?}", reason)));
                    }
                    QuicEvent::Stream(StreamEvent::Opened { dir }) => {
                        let mut opened = Vec::new();
                        if let Some(q) = self.conns.get_mut(&ch) {
                            while let Some(sid) = q.conn.streams().accept(dir) {
                                opened.push(sid);
                            }
                        }
                        for sid in opened {
                            self.handle_stream_header_readable(ch, sid, now);
                        }
                    }
                    QuicEvent::Stream(StreamEvent::Readable { id }) => {
                        if self.tok_by_stream.contains_key(&(ch, id)) {
                            self.pump_quic_to_outbound_tcp(ch, id);
                        } else if self
                            .conns
                            .get(&ch)
                            .is_some_and(|q| q.udp_sess_by_stream.contains_key(&id))
                        {
                            self.pump_quic_to_outbound_udp(ch, id, now);
                        } else if self.has_tcp_dns_waiter(ch, id) {
                            let peer_reset = self
                                .conns
                                .get_mut(&ch)
                                .and_then(|q| {
                                    q.conn.recv_stream(id).received_reset().ok().flatten()
                                })
                                .is_some();
                            if peer_reset {
                                self.remove_tcp_dns_waiter(ch, id);
                                if let Some(q) = self.conns.get_mut(&ch) {
                                    if id.dir() == Dir::Bi {
                                        let _ = q.conn.send_stream(id).reset(VarInt::from_u32(0));
                                    }
                                }
                            }
                        } else {
                            self.handle_stream_header_readable(ch, id, now);
                        }
                    }
                    QuicEvent::Stream(StreamEvent::Writable { id }) => {
                        self.flush_quic_write_for_stream(ch, id);
                    }
                    QuicEvent::Stream(StreamEvent::Stopped { id, error_code }) => {
                        if self
                            .conns
                            .get(&ch)
                            .is_some_and(|q| q.udp_sess_by_stream.contains_key(&id))
                        {
                            self.close_server_udp_stream(ch, id, true);
                            continue;
                        }
                        // RFC 9000 §3.5 / quinn-proto: STOP_SENDING 必须立刻回发 RESET_STREAM，
                        // 否则本端 send 与对端 recv 槽位都将永久驻留并耗尽 1024 双向流配额！
                        if let Some(q) = self.conns.get_mut(&ch) {
                            if id.dir() == Dir::Bi {
                                let _ = q.conn.send_stream(id).reset(error_code);
                            }
                            if q.header_streams.remove(&id).is_some() {
                                let _ = q.conn.recv_stream(id).stop(VarInt::from_u32(0));
                            }
                        }
                        if self.remove_tcp_dns_waiter(ch, id) {
                            if let Some(q) = self.conns.get_mut(&ch) {
                                let _ = q.conn.recv_stream(id).stop(VarInt::from_u32(0));
                            }
                        }
                        if let Some(&tok) = self.tok_by_stream.get(&(ch, id)) {
                            let mut close_now = false;
                            let mut abort_connecting = false;
                            if let Some(out) = self.tcp_outbounds.get_mut(&tok) {
                                match &mut out.state {
                                    OutboundTcpState::Connecting { .. } => {
                                        abort_connecting = true;
                                    }
                                    OutboundTcpState::Relaying {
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
                                }
                            }
                            if abort_connecting {
                                self.close_tcp_outbound(tok, true);
                            } else if close_now {
                                self.close_tcp_outbound(tok, false);
                            }
                        }
                    }
                    QuicEvent::DatagramReceived => {
                        self.drain_incoming_datagrams(ch, now);
                    }
                    _ => {}
                }
            }
        }
        self.scratch_handles = handles;
        self.scratch_quic_events = quic_events;

        for (ch, reason) in dead_conns {
            self.remove_quic_conn(ch, &reason);
        }
        while let Some((fa, pkt)) = self.pending_close_tx.pop_front() {
            outer.deliver_single(fa, &pkt, now);
        }

        // 3.5) 执行一轮延迟的 QUIC->TCP/UDP 与 UDP 边缘触发（EPOLLET）续传
        let n_quic = self.deferred_quic_reads.len();
        for _ in 0..n_quic {
            if let Some((ch, sid)) = self.deferred_quic_reads.pop_front() {
                if self.tok_by_stream.contains_key(&(ch, sid)) {
                    self.pump_quic_to_outbound_tcp(ch, sid);
                } else if self
                    .conns
                    .get(&ch)
                    .is_some_and(|q| q.udp_sess_by_stream.contains_key(&sid))
                {
                    self.pump_quic_to_outbound_udp(ch, sid, now);
                }
            }
        }
        let _ = self.pump_ready_deferred_udp_reads(now);

        // 3.8) 根据真实 QUIC 路径丢包统计更新自适应 FEC (K, M)，并刷出已到期微聚合尾校验包
        for q in self.conns.values_mut() {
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

        // 4) 帧级流水线：保持每帧（5..=10 满包 + 500..=979B 真实短尾包）严格独立排空、零帧间黏连，
        // 同时在单次 drive() 与共享 sendmmsg tx_batch 内连续填充完当前 2ms Pacer 令牌桶，消除每 ~8 包折返 epoll 的瓶颈。
        self.more_tx_pending = false;
        let mut tx_batch = self.tx_batch.take();
        let mut batch_flow: Option<SocketAddr> = None;
        let mut total_emitted = 0usize;
        let max_rounds = if self.high_bdp {
            HIGH_BDP_MAX_VIDEO_FRAME_ROUNDS_PER_PASS
        } else {
            MAX_VIDEO_FRAME_ROUNDS_PER_PASS
        };
        let max_tx = if self.high_bdp {
            HIGH_BDP_MAX_QUIC_TRANSMITS_PER_CONN
        } else {
            MAX_QUIC_TRANSMITS_PER_CONN
        };
        for round in 0..max_rounds {
            self.fair_udp_first = !self.fair_udp_first;
            let pumped = if self.fair_udp_first {
                let u = self.pump_ready_deferred_udp_reads(now);
                let t = self.pump_ready_deferred_tcp_reads();
                u || t
            } else {
                let t = self.pump_ready_deferred_tcp_reads();
                let u = self.pump_ready_deferred_udp_reads(now);
                t || u
            };
            if round > 0 && !pumped {
                break;
            }
            let budget = max_tx.saturating_sub(total_emitted);
            if budget == 0 {
                self.more_tx_pending = true;
                break;
            }
            let emitted =
                self.flush_all_transmits_into(outer, now, &mut tx_batch, &mut batch_flow, budget);
            total_emitted += emitted;
            if self.more_tx_pending || (round > 0 && emitted == 0) {
                break;
            }
            let has_more_ready = self.deferred_tcp_reads.iter().any(|tok| {
                self.tcp_outbounds
                    .get(tok)
                    .and_then(|o| self.conns.get(&o.conn_handle))
                    .is_none_or(|q| q.burst_drained)
            }) || self.has_ready_deferred_udp_read();
            if !has_more_ready {
                break;
            }
        }
        Self::finish_tx_batch(outer, now, &mut tx_batch, &mut batch_flow);
        self.tx_batch = tx_batch;

        // 5) 计算精确的下一次唤醒时间（配合 Linux timerfd 实现 1.6ms Brutal Pacer 精准唤醒）
        let has_ready_tcp_read = self.deferred_tcp_reads.iter().any(|tok| {
            self.tcp_outbounds
                .get(tok)
                .and_then(|o| self.conns.get(&o.conn_handle))
                .is_none_or(|q| q.burst_drained)
        });
        let has_ready_udp_read = self.has_ready_deferred_udp_read();
        if self.more_tx_pending
            || has_ready_tcp_read
            || has_ready_udp_read
            || !self.deferred_quic_reads.is_empty()
        {
            return Duration::ZERO;
        }
        let mut fec_chs = std::mem::take(&mut self.scratch_handles);
        fec_chs.clear();
        fec_chs.extend(self.conns.keys().copied());
        for &ch in &fec_chs {
            self.scratch_fec_delivered.clear();
            if let Some(q) = self.conns.get_mut(&ch) {
                q.fec_rx
                    .drain_expired_reorders(now, &mut self.scratch_fec_delivered);
            }
            if !self.scratch_fec_delivered.is_empty() {
                self.deliver_scratch_udp_to_outbound(ch, now);
            }
        }
        self.scratch_handles = fec_chs;
        let mut wait = Duration::from_secs(1);
        for q in self.conns.values_mut() {
            if let Some(dl) = q.fec_rx.next_reorder_deadline() {
                wait = wait.min(dl.saturating_duration_since(now));
            }
            if let Some(dl) = q.fec_tx.next_flush_deadline() {
                wait = wait.min(dl.saturating_duration_since(now));
            }
            if let Some(t) = q.conn.poll_timeout() {
                wait = wait.min(t.saturating_duration_since(now));
            }
            if !q.burst_drained
                && (!self.deferred_tcp_reads.is_empty() || !self.deferred_udp_reads.is_empty())
            {
                let fuse = q.burst_started_at + Duration::from_millis(120);
                wait = wait.min(fuse.saturating_duration_since(now));
            }
        }
        wait
    }

    /// 轮询 deferred_tcp_reads：为每条 `burst_drained == true` 的连接喂入恰好 1 个整形视频帧，
    /// 未排空连接的流原序保前防饥饿。返回本轮是否至少喂入了 1 条流。
    fn pump_ready_deferred_tcp_reads(&mut self) -> bool {
        let n_tcp = self.deferred_tcp_reads.len();
        if n_tcp == 0 {
            return false;
        }
        let mut pumped = false;
        let mut skipped_tcp = VecDeque::new();
        for _ in 0..n_tcp {
            if let Some(tok) = self.deferred_tcp_reads.pop_front() {
                if let Some(ch) = self.tcp_outbounds.get(&tok).map(|o| o.conn_handle) {
                    let ready = self.conns.get(&ch).is_none_or(|q| q.burst_drained);
                    if ready {
                        self.handle_outbound_tcp_readable(tok);
                        pumped = true;
                    } else {
                        skipped_tcp.push_back(tok);
                    }
                }
            }
        }
        while let Some(tok) = skipped_tcp.pop_back() {
            self.deferred_tcp_reads.push_front(tok);
        }
        pumped
    }

    fn is_udp_outbound_ready_for_read(&mut self, tok: Token) -> bool {
        let Some((ch, session_id)) = self
            .udp_outbounds
            .get(&tok)
            .map(|u| (u.conn_handle, u.session_id))
        else {
            return false;
        };
        let dgram_low_water = self.quic_windows.dgram_buf_size / 4;
        self.conns.get_mut(&ch).is_some_and(|q| {
            if q.udp_fec_cap {
                q.conn.datagrams().send_buffer_space() >= dgram_low_water
            } else if let Some(st) = q.udp_streams.get(&session_id) {
                q.burst_drained && st.q_pos >= st.pending_to_quic.len()
            } else {
                q.conn.datagrams().send_buffer_space() >= dgram_low_water
            }
        })
    }

    fn has_ready_deferred_udp_read(&mut self) -> bool {
        let toks: Vec<Token> = self.deferred_udp_reads.iter().copied().collect();
        toks.into_iter()
            .any(|t| self.is_udp_outbound_ready_for_read(t))
    }

    fn pump_ready_deferred_udp_reads(&mut self, now: Instant) -> bool {
        let n_udp = self.deferred_udp_reads.len();
        if n_udp == 0 {
            return false;
        }
        let mut skipped = VecDeque::new();
        let mut pumped = false;
        for _ in 0..n_udp {
            if let Some(tok) = self.deferred_udp_reads.pop_front() {
                if !self.udp_outbounds.contains_key(&tok) {
                    continue;
                }
                if self.is_udp_outbound_ready_for_read(tok) {
                    self.handle_outbound_udp_readable(tok, now);
                    pumped = true;
                } else {
                    skipped.push_back(tok);
                }
            }
        }
        while let Some(tok) = skipped.pop_back() {
            self.deferred_udp_reads.push_front(tok);
        }
        pumped
    }

    fn finish_tx_batch(
        outer: &mut ServerOuter<'_>,
        now: Instant,
        tx_batch: &mut Option<UdpSendBatch>,
        batch_flow: &mut Option<SocketAddr>,
    ) {
        let Some(ref mut batch) = tx_batch else {
            return;
        };
        if batch.is_empty() {
            return;
        }
        match outer {
            ServerOuter::Forward(ingress) => {
                let (sp, sb) = batch.flush_to(&ingress.listen_sock);
                if sp > 0 {
                    if let Some(fa) = *batch_flow {
                        ingress.record_downlink_sent(fa, sp, sb, now);
                    }
                }
                *batch_flow = None;
            }
            ServerOuter::Reverse { worker, tunnel_key } => {
                if let Some(up_tok) = worker.ready_upstream_tok(*tunnel_key) {
                    let _ = worker.flush_batched_uplink(up_tok, batch, now);
                } else {
                    batch.clear();
                }
            }
            ServerOuter::Trunk { .. } => {
                batch.clear();
            }
        }
    }

    fn flush_all_transmits_into(
        &mut self,
        outer: &mut ServerOuter<'_>,
        now: Instant,
        tx_batch: &mut Option<UdpSendBatch>,
        batch_flow: &mut Option<SocketAddr>,
        max_pkts: usize,
    ) -> usize {
        let full_pkt_thresh = (self.inner_mtu as usize).saturating_sub(64);
        let mut handles = std::mem::take(&mut self.scratch_handles);
        handles.clear();
        handles.extend(self.conns.keys().copied());
        let mut total_emitted = 0usize;
        match outer {
            ServerOuter::Forward(ingress) => {
                if let Some(ref mut batch) = tx_batch {
                    for &ch in &handles {
                        let Some(q) = self.conns.get_mut(&ch) else {
                            continue;
                        };
                        let flow_addr = q.flow_addr;
                        if *batch_flow != Some(flow_addr) && !batch.is_empty() {
                            let (sp, sb) = batch.flush_to(&ingress.listen_sock);
                            if sp > 0 {
                                if let Some(prev_fa) = *batch_flow {
                                    ingress.record_downlink_sent(prev_fa, sp, sb, now);
                                }
                            }
                        }
                        *batch_flow = Some(flow_addr);
                        let mut count = 0usize;
                        let mut saw_tail = false;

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
                                let (sp, sb) = batch.flush_to(&ingress.listen_sock);
                                if sp > 0 {
                                    ingress.record_downlink_sent(flow_addr, sp, sb, now);
                                }
                            }
                            if let Some(slot) = batch.next_slot_mut() {
                                if let Some((wn, peer_addr)) =
                                    ingress.encrypt_downlink_into_slot(flow_addr, pkt, slot, now)
                                {
                                    batch.commit_slot(wn, pkt.len() as u64, Some(peer_addr));
                                }
                            }
                            count += 1;
                        }
                        total_emitted += count;
                        if count >= max_pkts {
                            self.more_tx_pending = true;
                        } else if !q.burst_drained
                            && (saw_tail
                                || q.burst_bytes_rem == 0
                                || now.saturating_duration_since(q.burst_started_at)
                                    >= Duration::from_millis(120))
                        {
                            q.burst_drained = true;
                            q.burst_bytes_rem = 0;
                        }
                    }
                } else {
                    for &ch in &handles {
                        let Some(q) = self.conns.get_mut(&ch) else {
                            continue;
                        };
                        let flow_addr = q.flow_addr;
                        let mut count = 0usize;
                        let mut saw_tail = false;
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
                            ingress.deliver_downlink_single(
                                flow_addr,
                                &self.tx_scratch[..t.size],
                                now,
                            );
                            count += 1;
                        }
                        total_emitted += count;
                        if count >= max_pkts {
                            self.more_tx_pending = true;
                        } else if !q.burst_drained
                            && (saw_tail
                                || q.burst_bytes_rem == 0
                                || now.saturating_duration_since(q.burst_started_at)
                                    >= Duration::from_millis(120))
                        {
                            q.burst_drained = true;
                            q.burst_bytes_rem = 0;
                        }
                    }
                }
            }
            ServerOuter::Reverse { worker, tunnel_key } => {
                let ready_tok = worker.ready_upstream_tok(*tunnel_key);
                if let (Some(up_tok), Some(ref mut batch)) = (ready_tok, tx_batch) {
                    for &ch in &handles {
                        let Some(q) = self.conns.get_mut(&ch) else {
                            continue;
                        };
                        let mut count = 0usize;
                        let mut saw_tail = false;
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
                                if let Some(wn) =
                                    worker.wrap_uplink_into_slot(up_tok, pkt, slot, now)
                                {
                                    batch.commit_slot(wn, pkt.len() as u64, None);
                                }
                            }
                            count += 1;
                        }
                        total_emitted += count;
                        if count >= max_pkts {
                            self.more_tx_pending = true;
                        } else if !q.burst_drained
                            && (saw_tail
                                || q.burst_bytes_rem == 0
                                || now.saturating_duration_since(q.burst_started_at)
                                    >= Duration::from_millis(120))
                        {
                            q.burst_drained = true;
                            q.burst_bytes_rem = 0;
                        }
                    }
                } else {
                    for &ch in &handles {
                        let Some(q) = self.conns.get_mut(&ch) else {
                            continue;
                        };
                        let mut count = 0usize;
                        let mut saw_tail = false;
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
                        total_emitted += count;
                        if count >= max_pkts {
                            self.more_tx_pending = true;
                        } else if !q.burst_drained
                            && (saw_tail
                                || q.burst_bytes_rem == 0
                                || now.saturating_duration_since(q.burst_started_at)
                                    >= Duration::from_millis(120))
                        {
                            q.burst_drained = true;
                            q.burst_bytes_rem = 0;
                        }
                    }
                }
            }
            ServerOuter::Trunk { tx } => {
                for &ch in &handles {
                    let Some(q) = self.conns.get_mut(&ch) else {
                        continue;
                    };
                    let flow_addr = q.flow_addr;
                    let mut count = 0usize;
                    let mut saw_tail = false;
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
                        tx(flow_addr, &self.tx_scratch[..t.size], now);
                        count += 1;
                    }
                    total_emitted += count;
                    if count >= max_pkts {
                        self.more_tx_pending = true;
                    } else if !q.burst_drained
                        && (saw_tail
                            || q.burst_bytes_rem == 0
                            || now.saturating_duration_since(q.burst_started_at)
                                >= Duration::from_millis(120))
                    {
                        q.burst_drained = true;
                        q.burst_bytes_rem = 0;
                    }
                }
            }
        }
        self.scratch_handles = handles;
        total_emitted
    }

    pub(crate) fn feed_trunk_rx_bytes(&mut self, flow_addr: SocketAddr, pkt: BytesMut) {
        if !pkt.is_empty() {
            self.rx_queue.push_back((flow_addr, pkt));
        }
    }

    #[cfg(test)]
    pub(crate) fn feed_trunk_rx_owned(&mut self, flow_addr: SocketAddr, pkt: Vec<u8>) {
        if !pkt.is_empty() {
            let bm = super::carve_bytes_mut(&mut self.rx_slab, &pkt);
            self.rx_queue.push_back((flow_addr, bm));
        }
    }

    pub(crate) fn drive_trunk(
        &mut self,
        now: Instant,
        tx: &mut dyn FnMut(SocketAddr, &[u8], Instant),
    ) -> Duration {
        self.drive(&mut ServerOuter::Trunk { tx }, now)
    }

    pub(crate) fn handle_trunk_poll_event(&mut self, ev: &MioEvent, now: Instant) {
        if ev.token().0 >= PROXY_SERVER_TOK_BASE {
            self.handle_outbound_event(ev, now);
        }
    }

    pub(crate) fn handle_trunk_dns_wake(&mut self, now: Instant) {
        self.drain_dns_results(now);
    }

    pub(crate) fn gc_trunk_timers(&mut self, now: Instant) {
        self.gc_timers(now);
    }

    pub(crate) fn shutdown_trunk(&mut self) {
        self.shutdown_all();
    }

    #[cfg(test)]
    pub(crate) fn active_down_rates_bytes_per_sec(&self) -> Vec<u64> {
        self.conns.values().map(|q| q.rate_handle.load()).collect()
    }

    #[cfg(test)]
    pub(crate) fn active_conn_count(&self) -> usize {
        self.conns.len()
    }

    fn gc_timers(&mut self, now: Instant) {
        // 清理超时未完成握手的半开内层 QUIC 连接（弥补 idle_timeout=0 下无握手超时）
        let stale_half_open: Vec<ConnectionHandle> = self
            .conns
            .iter()
            .filter(|(_, q)| {
                !q.established
                    && now.saturating_duration_since(q.created_at) >= QUIC_HANDSHAKE_TIMEOUT
            })
            .map(|(&ch, _)| ch)
            .collect();
        for ch in stale_half_open {
            self.remove_quic_conn(ch, "handshake_timeout");
        }

        // 清理建连超时的出站 TCP
        let mut timed_out_tcp = Vec::new();
        for (&tok, out) in &self.tcp_outbounds {
            if let OutboundTcpState::Connecting { created_at, .. } = out.state {
                if now.saturating_duration_since(created_at) > TCP_CONNECT_TIMEOUT {
                    timed_out_tcp.push((tok, out.conn_handle, out.stream_id));
                }
            }
        }
        for (tok, ch, sid) in timed_out_tcp {
            self.close_tcp_outbound(tok, false);
            self.send_stream_status_and_close(ch, sid, STREAM_STATUS_CONNECT_FAILED);
        }

        // 清理空闲出站 UDP
        let expired_udp: Vec<Token> = self
            .udp_outbounds
            .iter()
            .filter(|(_, u)| {
                now.saturating_duration_since(u.last_active) > UDP_SESSION_IDLE_TIMEOUT
            })
            .map(|(&tok, _)| tok)
            .collect();
        for tok in expired_udp {
            self.close_udp_outbound(tok);
        }

        for q in self.conns.values_mut() {
            let stale_headers: Vec<StreamId> = q
                .header_streams
                .iter()
                .filter(|(_, h)| now.saturating_duration_since(h.created_at) > TCP_CONNECT_TIMEOUT)
                .map(|(&sid, _)| sid)
                .collect();
            for sid in stale_headers {
                q.header_streams.remove(&sid);
                if sid.dir() == Dir::Bi {
                    let _ = q.conn.send_stream(sid).reset(VarInt::from_u32(1));
                }
                let _ = q.conn.recv_stream(sid).stop(VarInt::from_u32(1));
            }
            q.udp_reassembler.gc(now);
        }
        self.dns_inflight.retain(|_, v| !v.is_empty());
    }

    fn shutdown_all(&mut self) {
        self.remove_all_quic_conns("shutdown");
        let tcp_toks: Vec<Token> = self.tcp_outbounds.keys().copied().collect();
        for tok in tcp_toks {
            self.close_tcp_outbound(tok, false);
        }
        let udp_toks: Vec<Token> = self.udp_outbounds.keys().copied().collect();
        for tok in udp_toks {
            self.close_udp_outbound(tok);
        }
        self.dns_pool.shutdown();
    }
}

/// 启动内嵌类 Hy2 代理服务端（`webrtc-cloak proxy --server`）。
pub fn run_proxy_server(mut cfg: ProxyServerConfig) -> std::io::Result<()> {
    let quiet = cfg.server.quiet;
    let stop = cfg.server.stop.clone();
    PROXY_QUIET.with(|q| q.set(quiet));
    if cfg.server.workers > 1 && !quiet {
        eprintln!("[proxy-server] WARN: embedded proxy server runs in single-thread zero-loopback mode; clamping --workers to 1.");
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
        "proxy-server",
        &cfg.server.telemetry,
        1,
        cfg.server.wan_mtu,
        quiet,
        stop.clone(),
    );

    let mut poll = Poll::new()?;
    register_shutdown_poll(&poll, quiet, stop.is_some());
    let mut fine_timer = FineTimer::new(poll.registry());
    let dns_waker = Arc::new(Waker::new(poll.registry(), PROXY_DNS_WAKE_TOKEN)?);
    let shared_poll = SharedPoll::new(poll.registry().try_clone()?);

    let mut engine = ProxyServerEngine::new(shared_poll.clone(), dns_waker, &cfg)?;

    if !quiet {
        let hbdp_desc = if engine.high_bdp {
            format!(
                "on(win={}/{}/{}MiB)",
                engine.quic_windows.stream_recv_window / (1024 * 1024),
                engine.quic_windows.conn_send_window / (1024 * 1024),
                engine.quic_windows.conn_recv_window / (1024 * 1024)
            )
        } else {
            "off".to_string()
        };
        println!(
            "[proxy-server] CPU arch={} hw_accel=[{}] recommended={} listen={} max_brutal={:.0}/{:.0}Mbps inner_mtu={} high_bdp={} acl_allow={} acl_deny={} reject_private={} ipv4_only={} dtls=dimpl-{} udp_batch={}",
            cpu.arch,
            cpu.features.join(", "),
            cpu.recommended.name(),
            cfg.server.listen_addr,
            cfg.max_up_bps as f64 / 1e6,
            cfg.max_down_bps as f64 / 1e6,
            engine.inner_mtu,
            hbdp_desc,
            cfg.acl.allow.len(),
            cfg.acl.deny.len(),
            cfg.acl.reject_private,
            cfg.acl.outbound_ipv4_only,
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

    loop {
        if is_shutdown_requested(stop.as_ref(), quiet) {
            break;
        }

        let now = Instant::now();
        ingress.drain_worker_cmds_with(now, Some(ServerHook::Proxy(&mut engine)));
        let w_in = ingress.process_timers_with(now, Some(ServerHook::Proxy(&mut engine)));
        for flow_addr in ingress.drain_closed_relay_flows() {
            engine.on_outer_flow_closed(flow_addr);
        }

        if now.duration_since(last_gc) >= Duration::from_secs(2) {
            last_gc = now;
            engine.gc_timers(now);
        }

        let w_proxy = engine.drive(&mut ServerOuter::Forward(&mut ingress), now);

        let mut wait = w_in.min(w_proxy);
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
            if tok == PROXY_DNS_WAKE_TOKEN {
                engine.drain_dns_results(now);
                continue;
            }
            if tok == LISTEN_TOKEN {
                ingress.handle_listen_readable_with(now, Some(ServerHook::Proxy(&mut engine)));
            } else if tok.0 >= PROXY_SERVER_TOK_BASE {
                engine.handle_outbound_event(ev, now);
            }
        }

        for flow_addr in ingress.drain_closed_relay_flows() {
            engine.on_outer_flow_closed(flow_addr);
        }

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
            log(
                "proxy-server",
                &format!(
                    "stats outer_sessions={} quic_conns={} tcp_active={} udp_active={} streams_total={} acl_denied={} udp_tx={} udp_rx={} tx={:.1}KB rx={:.1}KB unauth={}",
                    snap.active_sessions,
                    engine.conns.len(),
                    engine.tcp_outbounds.len(),
                    engine.udp_outbounds.len(),
                    engine.total_streams_accepted,
                    engine.total_acl_denied,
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

/// 启动反向内嵌类 Hy2 代理出口端（`webrtc-cloak proxy --server --reverse`）。
///
/// 零公网入站端口：适用于位于 NAT / CGNAT 后的家宽或内网出口机，主动外拨 `proxy --client --reverse`
/// 或 `relay --upstream-mode reverse`，支持 `--lane-hunt`、0ms MBB、1-RTT 迁移与断线自动重连。
pub fn run_proxy_server_reverse(mut cfg: ReverseProxyServerConfig) -> std::io::Result<()> {
    let quiet = cfg.client.quiet;
    let stop = cfg.client.stop.clone();
    PROXY_QUIET.with(|q| q.set(quiet));
    if cfg.client.workers > 1 && !quiet {
        eprintln!("[proxy-rev-server] WARN: reverse proxy server runs in single-thread zero-loopback mode; clamping --workers to 1.");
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
        "proxy-rev-server",
        &cfg.client.telemetry,
        1,
        cfg.client.wan_mtu,
        quiet,
        stop.clone(),
    );

    let mut poll = Poll::new()?;
    register_shutdown_poll(&poll, quiet, stop.is_some());
    let mut fine_timer = FineTimer::new(poll.registry());
    let dns_waker = Arc::new(Waker::new(poll.registry(), PROXY_DNS_WAKE_TOKEN)?);
    let shared_poll = SharedPoll::new(poll.registry().try_clone()?);

    let mut engine = ProxyServerEngine::new_reverse(shared_poll.clone(), dns_waker, &cfg)?;
    let tunnel_key = proxy_tunnel_key();

    if !quiet {
        let hbdp_desc = if engine.high_bdp {
            format!(
                "on(win={}/{}/{}MiB)",
                engine.quic_windows.stream_recv_window / (1024 * 1024),
                engine.quic_windows.conn_send_window / (1024 * 1024),
                engine.quic_windows.conn_recv_window / (1024 * 1024)
            )
        } else {
            "off".to_string()
        };
        println!(
            "[proxy-rev-server] CPU arch={} hw_accel=[{}] recommended={} target={} max_brutal={:.0}/{:.0}Mbps inner_mtu={} high_bdp={} acl_allow={} acl_deny={} reject_private={} ipv4_only={} dtls=dimpl-{} udp_batch={}",
            cpu.arch,
            cpu.features.join(", "),
            cpu.recommended.name(),
            cfg.client.server_addr,
            cfg.max_up_bps as f64 / 1e6,
            cfg.max_down_bps as f64 / 1e6,
            engine.inner_mtu,
            hbdp_desc,
            cfg.acl.allow.len(),
            cfg.acl.deny.len(),
            cfg.acl.reject_private,
            cfg.acl.outbound_ipv4_only,
            cfg.client.dtls_min_version.as_str(),
            format_udp_batch_mode(cfg.client.udp_batch),
        );
    }

    let stats_dur = Duration::from_secs(cfg.client.stats_interval_secs);
    let stats_enabled = cfg.client.stats_interval_secs > 0;
    let mut client = ClientWorker::new_for_proxy_client(
        0,
        cfg.client,
        dtls_pool,
        shared_poll,
        telemetry.clone(),
        tunnel_key,
    );

    let telemetry_dur = telemetry
        .as_ref()
        .map(|th| th.interval())
        .unwrap_or(Duration::from_secs(TELEMETRY_DEFAULT_INTERVAL_SECS));
    let mut last_telemetry = Instant::now();
    let mut last_stats = last_telemetry;
    let mut last_gc = last_telemetry;
    let mut had_ready_outer = false;
    let mut last_outer_epoch: u64 = 0;
    let mut events = Events::with_capacity(MIO_EVENTS_CAP);

    let sync_reverse_outer = |client: &ClientWorker,
                              engine: &mut ProxyServerEngine,
                              had_ready_outer: &mut bool,
                              last_outer_epoch: &mut u64| {
        let alive = client.has_live_or_migrating_tunnel(tunnel_key);
        let epoch = client.non_mbb_epoch();
        if alive {
            if *had_ready_outer && *last_outer_epoch != 0 && *last_outer_epoch != epoch {
                engine.remove_all_quic_conns("reverse outer tunnel reconnected (non-MBB)");
            }
            *had_ready_outer = true;
            *last_outer_epoch = epoch;
        } else if *had_ready_outer {
            *had_ready_outer = false;
            engine.remove_all_quic_conns("reverse outer tunnel disconnected");
        }
    };

    loop {
        if is_shutdown_requested(stop.as_ref(), quiet) {
            break;
        }

        let now = Instant::now();
        client.ensure_persistent_tunnel(tunnel_key, now);
        let (w_outer, mut standby_promoted, mut standby_ready) = client.process_timers_relay(now);
        sync_reverse_outer(
            &client,
            &mut engine,
            &mut had_ready_outer,
            &mut last_outer_epoch,
        );

        if now.duration_since(last_gc) >= Duration::from_secs(2) {
            last_gc = now;
            engine.gc_timers(now);
        }

        let w_proxy = engine.drive(
            &mut ServerOuter::Reverse {
                worker: &mut client,
                tunnel_key,
            },
            now,
        );

        let mut wait = w_outer.min(w_proxy);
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
        let mut graceful_reconnects: Vec<(Token, SocketAddr)> = Vec::new();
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
            if tok == PROXY_DNS_WAKE_TOKEN {
                engine.drain_dns_results(now);
                continue;
            }
            if tok.0 >= PROXY_SERVER_TOK_BASE && tok.0 < usize::MAX - 5 {
                engine.handle_outbound_event(ev, now);
            } else {
                client.handle_event_proxy_server(
                    tok,
                    &mut engine,
                    now,
                    &mut standby_ready,
                    &mut standby_promoted,
                    &mut graceful_reconnects,
                );
            }
        }

        client.process_post_events_relay(now, standby_ready, standby_promoted, graceful_reconnects);
        sync_reverse_outer(
            &client,
            &mut engine,
            &mut had_ready_outer,
            &mut last_outer_epoch,
        );
        client.ensure_persistent_tunnel(tunnel_key, Instant::now());

        let post_now = Instant::now();
        if let Some(ref th) = telemetry {
            if post_now.duration_since(last_telemetry) >= telemetry_dur {
                last_telemetry = post_now;
                th.update_worker(0, client.build_worker_snapshot());
            }
        }
        if stats_enabled && post_now.duration_since(last_stats) >= stats_dur {
            last_stats = post_now;
            let snap = client.build_worker_snapshot();
            log(
                "proxy-rev-server",
                &format!(
                    "stats outer_sport={} quic_conns={} tcp_active={} udp_active={} streams_total={} acl_denied={} udp_tx={} udp_rx={} tx={:.1}KB rx={:.1}KB loss={:.1}%",
                    snap.active_up_sport,
                    engine.conns.len(),
                    engine.tcp_outbounds.len(),
                    engine.udp_outbounds.len(),
                    engine.total_streams_accepted,
                    engine.total_acl_denied,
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
    client.graceful_shutdown_all();
    if let Some(ref th) = telemetry {
        th.shutdown();
    }
    Ok(())
}
