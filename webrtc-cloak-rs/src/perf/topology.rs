//! 主力 3 节点单干线拓扑（`client-ingress` -> `relay-edge` -> `relay-hub`）子进程编排、
//! `mio::Poll` 链路损伤桥与 KVM CFS 调度切片限流器。

#![cfg(unix)]

use crate::alloc_prof::ProcessPerfSnapshot;
use crate::constants::set_sock_buffers_clamped;
use crate::control::config::encode_hex;
use crate::control::crypto::generate_p256_keypair;
use mio::net::UdpSocket as MioUdp;
use mio::{Events, Interest, Poll, Token};
use socket2::{Domain, Protocol, Socket, Type};
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

static TMP_DIR_SEQ: AtomicUsize = AtomicUsize::new(1);

pub const NODE_NAMES: [&str; 3] = ["client-ingress", "relay-edge", "relay-hub"];

fn reserve_free_udp_port() -> Result<u16, String> {
    let s = UdpSocket::bind("127.0.0.1:0").map_err(|e| format!("bind ephemeral udp: {}", e))?;
    Ok(s.local_addr()
        .map_err(|e| format!("udp local_addr: {}", e))?
        .port())
}

fn reserve_free_tcp_port() -> Result<u16, String> {
    let l = TcpListener::bind("127.0.0.1:0").map_err(|e| format!("bind ephemeral tcp: {}", e))?;
    Ok(l.local_addr()
        .map_err(|e| format!("tcp local_addr: {}", e))?
        .port())
}

fn make_mio_udp(bind: SocketAddr, buf_bytes: usize) -> Result<MioUdp, String> {
    let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))
        .map_err(|e| format!("create udp socket: {}", e))?;
    set_sock_buffers_clamped(&socket2::SockRef::from(&s), buf_bytes);
    s.set_nonblocking(true)
        .map_err(|e| format!("set_nonblocking: {}", e))?;
    s.bind(&bind.into())
        .map_err(|e| format!("bind {}: {}", bind, e))?;
    let std_u: UdpSocket = s.into();
    Ok(MioUdp::from_std(std_u))
}

/// 跨边界链路损伤参数（由 `mio::Poll` 事件驱动，无 1ms 睡眠限速瓶颈）。
#[derive(Debug, Clone, Copy)]
pub struct LinkImpairmentConfig {
    pub one_way_delay_ms: u64,
    pub jitter_ms: u64,
    /// 下行（server -> client）随机丢包百分比（0..=100）。
    pub down_random_loss_pct: u32,
    /// 每 N 个下行 SRTP 包触发一次连续尾丢突发（0 表示关闭）。
    pub down_burst_every: u64,
    /// 每次连续尾丢突发的包数。
    pub down_burst_len: u64,
    /// 上行（client -> server）随机丢包百分比（0..=100）。
    pub up_random_loss_pct: u32,
    /// 乱序概率百分比（0..=100）及附加乱序延迟（ms）。
    pub reorder_pct: u32,
    pub reorder_extra_ms: u64,
    pub seed: u64,
}

pub struct LinkImpairmentBridge {
    pub listen_addr: SocketAddr,
    loss_active: Arc<AtomicBool>,
    max_wire_udp: Arc<AtomicUsize>,
    dropped_pkts: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl LinkImpairmentBridge {
    pub fn start(target_addr: SocketAddr, cfg: LinkImpairmentConfig) -> Result<Self, String> {
        let mut ingress = make_mio_udp(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            8 * 1024 * 1024,
        )?;
        let listen_addr = ingress
            .local_addr()
            .map_err(|e| format!("bridge local_addr: {}", e))?;
        let loss_active = Arc::new(AtomicBool::new(false));
        let max_wire_udp = Arc::new(AtomicUsize::new(0));
        let dropped_pkts = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));

        let loss_c = Arc::clone(&loss_active);
        let max_wire_c = Arc::clone(&max_wire_udp);
        let drop_c = Arc::clone(&dropped_pkts);
        let stop_c = Arc::clone(&stop);

        let handle = thread::Builder::new()
            .name("perf-impair".to_string())
            .spawn(move || {
                let Ok(mut poll) = Poll::new() else {
                    return;
                };
                if poll
                    .registry()
                    .register(&mut ingress, Token(1), Interest::READABLE)
                    .is_err()
                {
                    return;
                }
                let mut events = Events::with_capacity(128);
                let mut nat_map: HashMap<u16, (MioUdp, SocketAddr)> = HashMap::new();
                let mut next_tok = 10usize;
                type ScheduledPkt = (Instant, u64, bool, u16, Vec<u8>);
                let mut heap: BinaryHeap<Reverse<ScheduledPkt>> = BinaryHeap::new();
                let mut rbuf = [0u8; 4096];
                let mut seq = 0u64;
                let mut down_srtp_seq = 0u64;
                let mut rng = cfg.seed.max(1);

                let next_rng = |state: &mut u64| -> u64 {
                    *state ^= *state << 13;
                    *state ^= *state >> 7;
                    *state ^= *state << 17;
                    *state
                };

                while !stop_c.load(Ordering::Relaxed) {
                    let next_due = heap
                        .peek()
                        .map(|Reverse((at, _, _, _, _))| {
                            at.saturating_duration_since(Instant::now())
                        })
                        .unwrap_or(Duration::from_millis(1));
                    let _ = poll.poll(&mut events, Some(next_due.min(Duration::from_millis(1))));
                    let now = Instant::now();
                    let loss_on = loss_c.load(Ordering::Relaxed);

                    // 1) Client -> Relay-Edge
                    loop {
                        match ingress.recv_from(&mut rbuf) {
                            Ok((n, cli_addr)) => {
                                let cport = cli_addr.port();
                                if let std::collections::hash_map::Entry::Vacant(e) =
                                    nat_map.entry(cport)
                                {
                                    if let Ok(mut usock) = make_mio_udp(
                                        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                                        8 * 1024 * 1024,
                                    ) {
                                        if usock.connect(target_addr).is_ok() {
                                            let tok = Token(next_tok);
                                            next_tok += 1;
                                            let _ = poll.registry().register(
                                                &mut usock,
                                                tok,
                                                Interest::READABLE,
                                            );
                                            e.insert((usock, cli_addr));
                                        }
                                    }
                                }
                                seq += 1;
                                let r = next_rng(&mut rng);
                                let is_srtp = n >= 12 && (128..=191).contains(&rbuf[0]);
                                if is_srtp {
                                    max_wire_c.fetch_max(n, Ordering::Relaxed);
                                    if loss_on
                                        && cfg.up_random_loss_pct > 0
                                        && (r % 100) < u64::from(cfg.up_random_loss_pct)
                                    {
                                        drop_c.fetch_add(1, Ordering::Relaxed);
                                        continue;
                                    }
                                }
                                let jitter = if cfg.jitter_ms > 0 {
                                    next_rng(&mut rng) % (cfg.jitter_ms + 1)
                                } else {
                                    0
                                };
                                let reorder = if loss_on
                                    && is_srtp
                                    && cfg.reorder_pct > 0
                                    && (next_rng(&mut rng) % 100) < u64::from(cfg.reorder_pct)
                                {
                                    cfg.reorder_extra_ms
                                } else {
                                    0
                                };
                                let delay_ms = cfg.one_way_delay_ms + jitter + reorder;
                                if delay_ms == 0 {
                                    if let Some((usock, _)) = nat_map.get(&cport) {
                                        let _ = usock.send(&rbuf[..n]);
                                    }
                                } else {
                                    heap.push(Reverse((
                                        now + Duration::from_millis(delay_ms),
                                        seq,
                                        true,
                                        cport,
                                        rbuf[..n].to_vec(),
                                    )));
                                }
                            }
                            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                            Err(_) => break,
                        }
                    }

                    // 2) Relay-Edge -> Client
                    for (&cport, (usock, cli_addr)) in &nat_map {
                        loop {
                            match usock.recv(&mut rbuf) {
                                Ok(n) => {
                                    seq += 1;
                                    let r = next_rng(&mut rng);
                                    let is_srtp = n >= 12 && (128..=191).contains(&rbuf[0]);
                                    if is_srtp {
                                        down_srtp_seq += 1;
                                        max_wire_c.fetch_max(n, Ordering::Relaxed);
                                        if loss_on {
                                            let in_burst = cfg.down_burst_every > 0
                                                && cfg.down_burst_len > 0
                                                && (down_srtp_seq % cfg.down_burst_every)
                                                    < cfg.down_burst_len;
                                            let rand_drop = cfg.down_random_loss_pct > 0
                                                && (r % 100) < u64::from(cfg.down_random_loss_pct);
                                            if in_burst || rand_drop {
                                                drop_c.fetch_add(1, Ordering::Relaxed);
                                                continue;
                                            }
                                        }
                                    }
                                    let jitter = if cfg.jitter_ms > 0 {
                                        next_rng(&mut rng) % (cfg.jitter_ms + 1)
                                    } else {
                                        0
                                    };
                                    let reorder = if loss_on
                                        && is_srtp
                                        && cfg.reorder_pct > 0
                                        && (next_rng(&mut rng) % 100) < u64::from(cfg.reorder_pct)
                                    {
                                        cfg.reorder_extra_ms
                                    } else {
                                        0
                                    };
                                    let delay_ms = cfg.one_way_delay_ms + jitter + reorder;
                                    if delay_ms == 0 {
                                        let _ = ingress.send_to(&rbuf[..n], *cli_addr);
                                    } else {
                                        heap.push(Reverse((
                                            now + Duration::from_millis(delay_ms),
                                            seq,
                                            false,
                                            cport,
                                            rbuf[..n].to_vec(),
                                        )));
                                    }
                                }
                                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                                Err(_) => break,
                            }
                        }
                    }

                    // 3) Drain scheduled packets
                    let now2 = Instant::now();
                    while let Some(Reverse((at, _, _, _, _))) = heap.peek() {
                        if *at > now2 {
                            break;
                        }
                        let Reverse((_, _, to_server, cport, pkt)) = heap.pop().unwrap();
                        if let Some((usock, cli_addr)) = nat_map.get(&cport) {
                            if to_server {
                                let _ = usock.send(&pkt);
                            } else {
                                let _ = ingress.send_to(&pkt, *cli_addr);
                            }
                        }
                    }
                }
            })
            .map_err(|e| format!("spawn impairment bridge: {}", e))?;

        Ok(Self {
            listen_addr,
            loss_active,
            max_wire_udp,
            dropped_pkts,
            stop,
            handle: Some(handle),
        })
    }

    pub fn set_loss_active(&self, active: bool) {
        self.loss_active.store(active, Ordering::Release);
    }

    pub fn max_wire_udp(&self) -> usize {
        self.max_wire_udp.load(Ordering::Relaxed)
    }

    pub fn dropped_pkts(&self) -> usize {
        self.dropped_pkts.load(Ordering::Relaxed)
    }
}

impl Drop for LinkImpairmentBridge {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

/// 外部 KVM CFS CPU 配额切片模拟限流器（`SIGSTOP` / `SIGCONT` 周期占空比抢占）。
pub struct CfsSliceThrottler {
    pids: Vec<i32>,
    stop: Arc<AtomicBool>,
    stalls_injected: Arc<AtomicUsize>,
    handle: Option<JoinHandle<()>>,
}

impl CfsSliceThrottler {
    pub fn start(pids: Vec<i32>, period_ms: u64, quota_ms: u64) -> Result<Self, String> {
        let period_ms = period_ms.max(10);
        let quota_ms = quota_ms.clamp(2, period_ms.saturating_sub(2).max(2));
        let stall_ms = period_ms.saturating_sub(quota_ms).max(2);
        let stop = Arc::new(AtomicBool::new(false));
        let stalls_injected = Arc::new(AtomicUsize::new(0));
        let stop_c = Arc::clone(&stop);
        let stalls_c = Arc::clone(&stalls_injected);
        let pids_bg = pids.clone();

        let sleep_interruptible = |total_ms: u64, stop_flag: &AtomicBool| {
            let deadline = Instant::now() + Duration::from_millis(total_ms);
            while !stop_flag.load(Ordering::Acquire) {
                let rem = deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    break;
                }
                thread::sleep(rem.min(Duration::from_millis(2)));
            }
        };

        let handle = thread::Builder::new()
            .name("perf-cfs-throttle".to_string())
            .spawn(move || {
                while !stop_c.load(Ordering::Acquire) {
                    sleep_interruptible(quota_ms, &stop_c);
                    if stop_c.load(Ordering::Acquire) {
                        break;
                    }
                    for &pid in &pids_bg {
                        unsafe {
                            libc::kill(pid, libc::SIGSTOP);
                        }
                    }
                    stalls_c.fetch_add(1, Ordering::Relaxed);
                    sleep_interruptible(stall_ms, &stop_c);
                    for &pid in &pids_bg {
                        unsafe {
                            libc::kill(pid, libc::SIGCONT);
                        }
                    }
                }
                for &pid in &pids_bg {
                    unsafe {
                        libc::kill(pid, libc::SIGCONT);
                    }
                }
            })
            .map_err(|e| format!("spawn cfs throttler: {}", e))?;

        Ok(Self {
            pids,
            stop,
            stalls_injected,
            handle: Some(handle),
        })
    }

    pub fn stop(mut self) -> usize {
        self.stop_inner();
        self.stalls_injected.load(Ordering::Relaxed)
    }

    fn stop_inner(&mut self) {
        self.stop.store(true, Ordering::Release);
        for &pid in &self.pids {
            unsafe {
                libc::kill(pid, libc::SIGCONT);
            }
        }
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        for &pid in &self.pids {
            unsafe {
                libc::kill(pid, libc::SIGCONT);
            }
        }
    }
}

impl Drop for CfsSliceThrottler {
    fn drop(&mut self) {
        self.stop_inner();
    }
}

struct ManagedNodeProc {
    name: &'static str,
    child: Child,
    ctl_sock: PathBuf,
    log_path: PathBuf,
}

impl ManagedNodeProc {
    fn pid_i32(&self) -> i32 {
        self.child.id() as i32
    }

    fn ctl_rpc(&self, cmd: &str) -> Result<String, String> {
        let mut stream = UnixStream::connect(&self.ctl_sock).map_err(|e| {
            format!(
                "connect ctl '{}' ({}): {}",
                self.name,
                self.ctl_sock.display(),
                e
            )
        })?;
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .map_err(|e| format!("set_read_timeout: {}", e))?;
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .map_err(|e| format!("set_write_timeout: {}", e))?;
        stream
            .write_all(format!("{}\n", cmd).as_bytes())
            .map_err(|e| format!("write ctl '{}': {}", self.name, e))?;
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        reader
            .read_line(&mut line)
            .map_err(|e| format!("read ctl '{}': {}", self.name, e))?;
        Ok(line)
    }

    fn wait_ready(&mut self, timeout: Duration) -> Result<(), String> {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if let Ok(Some(status)) = self.child.try_wait() {
                let logs = fs::read_to_string(&self.log_path).unwrap_or_default();
                return Err(format!(
                    "node '{}' exited early with {}: {}",
                    self.name,
                    status,
                    logs.trim()
                ));
            }
            if let Ok(reply) = self.ctl_rpc("STATUS") {
                if reply.starts_with("OK ") {
                    return Ok(());
                }
            }
            thread::sleep(Duration::from_millis(20));
        }
        let logs = fs::read_to_string(&self.log_path).unwrap_or_default();
        Err(format!(
            "timed out waiting for node '{}' ctl.sock ready: {}",
            self.name,
            logs.trim()
        ))
    }

    fn shutdown(&mut self) {
        let pid = self.pid_i32();
        unsafe {
            libc::kill(pid, libc::SIGCONT);
            libc::kill(pid, libc::SIGTERM);
        }
        let deadline = Instant::now() + Duration::from_millis(800);
        while Instant::now() < deadline {
            if let Ok(Some(_)) = self.child.try_wait() {
                return;
            }
            thread::sleep(Duration::from_millis(15));
        }
        unsafe {
            libc::kill(pid, libc::SIGCONT);
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// 3 节点隔离进程主力拓扑集群（`client-ingress` -> `relay-edge` -> `relay-hub`）。
pub struct MainTopologyCluster {
    tmp_dir: PathBuf,
    /// `[client-ingress, relay-edge, relay-hub]`
    nodes: Vec<ManagedNodeProc>,
    pub bridge: Option<LinkImpairmentBridge>,
    pub facade_main: SocketAddr,
    pub facade_edge: SocketAddr,
}

impl MainTopologyCluster {
    pub fn start(
        impairment: Option<LinkImpairmentConfig>,
        sock_buf_cap_bytes: Option<usize>,
    ) -> Result<Self, String> {
        let exe = std::env::current_exe()
            .map_err(|e| format!("locate current_exe for perf cluster: {}", e))?;
        let seq = TMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_dir =
            std::env::temp_dir().join(format!("webrtc-cloak-perf-{}-{}", std::process::id(), seq));
        fs::create_dir_all(&tmp_dir)
            .map_err(|e| format!("create temp dir '{}': {}", tmp_dir.display(), e))?;

        let edge_udp_port = reserve_free_udp_port()?;
        let hub_udp_port = reserve_free_udp_port()?;
        let facade_main_port = reserve_free_tcp_port()?;
        let facade_edge_port = reserve_free_tcp_port()?;

        let (home_sk, home_pk) = generate_p256_keypair();
        let (edge_sk, edge_pk) = generate_p256_keypair();
        let (hub_sk, hub_pk) = generate_p256_keypair();

        let home_sk_hex = encode_hex(&home_sk);
        let home_pk_hex = encode_hex(&home_pk);
        let edge_sk_hex = encode_hex(&edge_sk);
        let edge_pk_hex = encode_hex(&edge_pk);
        let hub_sk_hex = encode_hex(&hub_sk);
        let hub_pk_hex = encode_hex(&hub_pk);

        let hub_conf_path = tmp_dir.join("relay-hub.conf");
        let edge_conf_path = tmp_dir.join("relay-edge.conf");
        let client_conf_path = tmp_dir.join("client-ingress.conf");

        let hub_sock = tmp_dir.join("relay-hub.sock");
        let edge_sock = tmp_dir.join("relay-edge.sock");
        let client_sock = tmp_dir.join("client-ingress.sock");

        let hub_conf = format!(
            r#"
node_id = "relay-hub"
role = "relay"
zone = "overseas"
can_accept_inbound = true
can_direct_exit = true
initial_profile = "hub"
quiet = true

[security]
node_privkey_hex = "{hub_sk_hex}"

[peers.client-ingress]
role = "edge"
zone = "cn"
can_accept_inbound = false
can_direct_exit = false
pubkey = "{home_pk_hex}"

[profiles.hub]
mode = "trunk_relay"
listen_addr = "127.0.0.1:{hub_udp_port}"
plain_mpls = true
psk = "perf-edge-hub"
a2lite = true
a2lite_psk = "perf-e2e-main"
allow_private = true
high_bdp = true
udp_batch = 32
wan_mtu = 1488
max_up_mbps = 800
max_down_mbps = 800
trunk_routes = ["101=local:2"]
trunk_circuits = ["101:main:client-ingress"]
"#
        );

        let edge_conf = format!(
            r#"
node_id = "relay-edge"
role = "relay"
zone = "overseas"
can_accept_inbound = true
can_direct_exit = true
initial_profile = "edge"
quiet = true

[security]
node_privkey_hex = "{edge_sk_hex}"

[peers.client-ingress]
role = "edge"
zone = "cn"
can_accept_inbound = false
can_direct_exit = false
pubkey = "{home_pk_hex}"

[peers.relay-hub]
role = "relay"
zone = "overseas"
can_accept_inbound = true
can_direct_exit = true
endpoint = "127.0.0.1:{hub_udp_port}"
trunk_psk = "perf-edge-hub"
plain_mpls = true

[profiles.edge]
mode = "trunk_relay"
listen_addr = "127.0.0.1:{edge_udp_port}"
plain_mpls = false
psk = "perf-home-edge"
stun_scope = "edge-trunk"
dtls_min_version = "1.3"
a2lite = false
allow_private = true
high_bdp = true
udp_batch = 32
wan_mtu = 1488
max_up_mbps = 800
max_down_mbps = 800
trunk_forward_peers = ["relay-hub"]
trunk_routes = ["101=fwd:relay-hub:101:2", "104=local:1"]
trunk_circuits = ["104:edge_local:client-ingress"]
"#
        );

        let edge_direct_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), edge_udp_port);
        let bridge = match impairment {
            Some(cfg) => Some(LinkImpairmentBridge::start(edge_direct_addr, cfg)?),
            None => None,
        };
        let client_target_port = bridge
            .as_ref()
            .map(|b| b.listen_addr.port())
            .unwrap_or(edge_udp_port);

        let client_conf = format!(
            r#"
node_id = "client-ingress"
role = "edge"
zone = "cn"
can_accept_inbound = false
can_direct_exit = false
quiet = true

[security]
node_privkey_hex = "{home_sk_hex}"

[peers.relay-edge]
role = "relay"
zone = "overseas"
can_accept_inbound = true
can_direct_exit = true
endpoint = "127.0.0.1:{client_target_port}"
trunk_psk = "perf-home-edge"
pubkey = "{edge_pk_hex}"

[peers.relay-hub]
role = "relay"
zone = "overseas"
can_accept_inbound = true
can_direct_exit = true
pubkey = "{hub_pk_hex}"

[channels.main]
listen_mixed = "127.0.0.1:{facade_main_port}"
initial_profile = "prof_main"
drain_timeout_sec = 5

[channels.edge_local]
listen_mixed = "127.0.0.1:{facade_edge_port}"
initial_profile = "prof_edge_local"
drain_timeout_sec = 5

[profiles.prof_main]
mode = "trunk_ingress"
remote_peer = "relay-edge"
exit_peer = "relay-hub"
psk = "perf-home-edge"
stun_scope = "edge-trunk"
dtls_min_version = "1.3"
circuit_label = 101
intent_id = "main"
intent_weight = 2
a2lite = true
a2lite_psk = "perf-e2e-main"
high_bdp = true
udp_batch = 32
wan_mtu = 1488
up_mbps = 150
down_mbps = 450

[profiles.prof_edge_local]
mode = "trunk_ingress"
remote_peer = "relay-edge"
exit_peer = "relay-edge"
psk = "perf-home-edge"
stun_scope = "edge-trunk"
dtls_min_version = "1.3"
circuit_label = 104
intent_id = "edge_local"
intent_weight = 1
a2lite = false
high_bdp = true
udp_batch = 32
wan_mtu = 1488
up_mbps = 80
down_mbps = 250
"#
        );

        fs::write(&hub_conf_path, hub_conf).map_err(|e| format!("write hub conf: {}", e))?;
        fs::write(&edge_conf_path, edge_conf).map_err(|e| format!("write edge conf: {}", e))?;
        fs::write(&client_conf_path, client_conf)
            .map_err(|e| format!("write client conf: {}", e))?;

        let spawn_node = |name: &'static str,
                          conf: &PathBuf,
                          ctl_sock: &PathBuf|
         -> Result<ManagedNodeProc, String> {
            let log_path = tmp_dir.join(format!("{}.log", name));
            let log_file =
                fs::File::create(&log_path).map_err(|e| format!("create log {}: {}", name, e))?;
            let log_err = log_file
                .try_clone()
                .map_err(|e| format!("clone log {}: {}", name, e))?;
            let mut cmd = Command::new(&exe);
            cmd.arg("node")
                .arg("-c")
                .arg(conf)
                .arg("--ctl-sock")
                .arg(ctl_sock)
                .stdin(Stdio::null())
                .stdout(Stdio::from(log_file))
                .stderr(Stdio::from(log_err));
            if let Some(cap) = sock_buf_cap_bytes {
                cmd.env("WEBRTC_CLOAK_SOCK_BUF_CAP", cap.to_string());
            } else {
                cmd.env_remove("WEBRTC_CLOAK_SOCK_BUF_CAP");
            }
            let child = cmd
                .spawn()
                .map_err(|e| format!("spawn node '{}': {}", name, e))?;
            Ok(ManagedNodeProc {
                name,
                child,
                ctl_sock: ctl_sock.clone(),
                log_path,
            })
        };

        let mut hub_proc = spawn_node("relay-hub", &hub_conf_path, &hub_sock)?;
        hub_proc.wait_ready(Duration::from_secs(6))?;

        let mut edge_proc = spawn_node("relay-edge", &edge_conf_path, &edge_sock)?;
        edge_proc.wait_ready(Duration::from_secs(6))?;

        let mut client_proc = spawn_node("client-ingress", &client_conf_path, &client_sock)?;
        client_proc.wait_ready(Duration::from_secs(6))?;

        let facade_main = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), facade_main_port);
        let facade_edge = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), facade_edge_port);

        // 等待两条本地门面 TCP 端口均可连
        for &addr in &[facade_main, facade_edge] {
            let dl = Instant::now() + Duration::from_secs(5);
            let mut ok = false;
            while Instant::now() < dl {
                if TcpStream::connect_timeout(&addr, Duration::from_millis(100)).is_ok() {
                    ok = true;
                    break;
                }
                thread::sleep(Duration::from_millis(15));
            }
            if !ok {
                client_proc.shutdown();
                edge_proc.shutdown();
                hub_proc.shutdown();
                let _ = fs::remove_dir_all(&tmp_dir);
                return Err(format!("facade {} did not become reachable", addr));
            }
        }

        Ok(Self {
            tmp_dir,
            nodes: vec![client_proc, edge_proc, hub_proc],
            bridge,
            facade_main,
            facade_edge,
        })
    }

    pub fn relay_pids(&self) -> Vec<i32> {
        vec![self.nodes[1].pid_i32(), self.nodes[2].pid_i32()]
    }

    pub fn snapshot_nodes(&self, reset_peak: bool) -> Result<[ProcessPerfSnapshot; 3], String> {
        let cmd = if reset_peak {
            "RUSAGE RESET_PEAK"
        } else {
            "RUSAGE"
        };
        let mut out = [ProcessPerfSnapshot::default(); 3];
        for (i, node) in self.nodes.iter().enumerate() {
            let line = node.ctl_rpc(cmd)?;
            out[i] = ProcessPerfSnapshot::parse_kv_line(&line)?;
        }
        Ok(out)
    }
}

impl Drop for MainTopologyCluster {
    fn drop(&mut self) {
        for node in &mut self.nodes {
            node.shutdown();
        }
        self.bridge = None;
        let _ = fs::remove_dir_all(&self.tmp_dir);
    }
}
