//! 基准测试源站（TCP 批量源站 / 1350B BBR QUIC H3 源站 / UDP 交互回显）与并发负载驱动器。

#![cfg(unix)]

use crate::constants::set_sock_buffers_clamped;
use crate::proxy::proto::TargetAddr;
use crate::proxy::quic_crypto::{
    build_endpoint_config_for_a2lite, build_quic_client_config, build_quic_server_config,
};
use bytes::BytesMut;
use mio::net::UdpSocket as MioUdp;
use mio::{Events, Interest, Poll, Token};
use quinn_proto::congestion::BbrConfig;
use quinn_proto::{
    Connection, ConnectionHandle, DatagramEvent, Dir, Endpoint, Event, StreamId, TransportConfig,
};
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

fn make_mio_udp(bind: SocketAddr) -> Result<MioUdp, String> {
    let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))
        .map_err(|e| format!("create udp socket: {}", e))?;
    set_sock_buffers_clamped(&socket2::SockRef::from(&s), 8 * 1024 * 1024);
    s.set_nonblocking(true)
        .map_err(|e| format!("set_nonblocking: {}", e))?;
    s.bind(&bind.into())
        .map_err(|e| format!("bind {}: {}", bind, e))?;
    let std_u: UdpSocket = s.into();
    Ok(MioUdp::from_std(std_u))
}

/// 高速多连接 TCP 下行源站：接收 8B 大端目标字节数后流式输出 64KiB 块直至 EOF。
pub struct BulkTcpOrigin {
    pub addr: SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl BulkTcpOrigin {
    pub fn start() -> Result<Self, String> {
        let listener =
            TcpListener::bind("127.0.0.1:0").map_err(|e| format!("bind tcp origin: {}", e))?;
        let addr = listener
            .local_addr()
            .map_err(|e| format!("tcp origin local_addr: {}", e))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("tcp origin nonblocking: {}", e))?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_c = Arc::clone(&stop);

        let handle = thread::Builder::new()
            .name("perf-tcp-origin".to_string())
            .spawn(move || {
                let mut workers: Vec<JoinHandle<()>> = Vec::new();
                while !stop_c.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            let stop_w = Arc::clone(&stop_c);
                            workers.push(thread::spawn(move || {
                                let _ = stream.set_nonblocking(false);
                                let _ = stream.set_nodelay(true);
                                let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
                                let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));
                                set_sock_buffers_clamped(
                                    &socket2::SockRef::from(&stream),
                                    4 * 1024 * 1024,
                                );
                                let mut hdr = [0u8; 8];
                                if stream.read_exact(&mut hdr).is_err() {
                                    return;
                                }
                                let mut remaining = u64::from_be_bytes(hdr) as usize;
                                let chunk = [0x5Au8; 64 * 1024];
                                while remaining > 0 && !stop_w.load(Ordering::Relaxed) {
                                    let n = remaining.min(chunk.len());
                                    if stream.write_all(&chunk[..n]).is_err() {
                                        break;
                                    }
                                    remaining -= n;
                                }
                                let _ = stream.shutdown(Shutdown::Write);
                            }));
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(2));
                        }
                        Err(_) => break,
                    }
                }
                for w in workers {
                    let _ = w.join();
                }
            })
            .map_err(|e| format!("spawn tcp origin: {}", e))?;

        Ok(Self {
            addr,
            stop,
            handle: Some(handle),
        })
    }
}

impl Drop for BulkTcpOrigin {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

/// 快速 UDP 交互回显源站（用于小包 RTT 探测与热身）。
pub struct UdpEchoOrigin {
    pub addr: SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl UdpEchoOrigin {
    pub fn start() -> Result<Self, String> {
        let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))
            .map_err(|e| format!("udp echo socket: {}", e))?;
        set_sock_buffers_clamped(&socket2::SockRef::from(&s), 4 * 1024 * 1024);
        let bind_addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        s.bind(&bind_addr.into())
            .map_err(|e| format!("bind udp echo: {}", e))?;
        let sock: UdpSocket = s.into();
        let addr = sock
            .local_addr()
            .map_err(|e| format!("udp echo local_addr: {}", e))?;
        sock.set_read_timeout(Some(Duration::from_millis(20)))
            .map_err(|e| format!("udp echo timeout: {}", e))?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_c = Arc::clone(&stop);

        let handle = thread::Builder::new()
            .name("perf-udp-echo".to_string())
            .spawn(move || {
                let mut buf = [0u8; 4096];
                while !stop_c.load(Ordering::Relaxed) {
                    if let Ok((n, peer)) = sock.recv_from(&mut buf) {
                        let _ = sock.send_to(&buf[..n], peer);
                    }
                }
            })
            .map_err(|e| format!("spawn udp echo: {}", e))?;

        Ok(Self {
            addr,
            stop,
            handle: Some(handle),
        })
    }
}

impl Drop for UdpEchoOrigin {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

struct QuicOriginConn {
    conn: Connection,
    peer: SocketAddr,
    sid: Option<StreamId>,
    req_buf: Vec<u8>,
    target_bytes: usize,
    sent_bytes: usize,
    finished: bool,
}

/// `mio::Poll` 事件驱动 1350B BBR QUIC-over-UDP 源站（模拟真实 HTTP/3 视频大流）。
pub struct H3QuicOrigin {
    pub addr: SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl H3QuicOrigin {
    pub fn start() -> Result<Self, String> {
        let mut sock = make_mio_udp("127.0.0.1:0".parse().unwrap())?;
        let addr = sock
            .local_addr()
            .map_err(|e| format!("h3 origin local_addr: {}", e))?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_c = Arc::clone(&stop);

        let handle = thread::Builder::new()
            .name("perf-h3-origin".to_string())
            .spawn(move || {
                let Ok(mut poll) = Poll::new() else {
                    return;
                };
                if poll
                    .registry()
                    .register(&mut sock, Token(1), Interest::READABLE)
                    .is_err()
                {
                    return;
                }
                let mut events = Events::with_capacity(64);
                let mut tc = TransportConfig::default();
                tc.initial_mtu(1350);
                tc.min_mtu(1200);
                tc.mtu_discovery_config(None);
                tc.send_window(64 * 1024 * 1024);
                tc.receive_window(quinn_proto::VarInt::from_u32(64 * 1024 * 1024));
                tc.stream_receive_window(quinn_proto::VarInt::from_u32(32 * 1024 * 1024));
                tc.congestion_controller_factory(Arc::new(BbrConfig::default()));

                let mut ep = Endpoint::new(
                    Arc::new(build_endpoint_config_for_a2lite(1350, None)),
                    Some(build_quic_server_config(Arc::new(tc))),
                    true,
                    None,
                );
                let chunk_data = vec![0xA5u8; 64 * 1024];
                let mut conns: HashMap<ConnectionHandle, QuicOriginConn> = HashMap::new();
                let mut rbuf = [0u8; 4096];
                let mut resp_buf = Vec::new();
                let mut tx_buf = Vec::new();

                while !stop_c.load(Ordering::Relaxed) {
                    let mut wait = Duration::from_millis(3);
                    let now_pre = Instant::now();
                    for st in conns.values_mut() {
                        if let Some(tm) = st.conn.poll_timeout() {
                            wait = wait.min(tm.saturating_duration_since(now_pre));
                        }
                    }
                    let _ = poll.poll(&mut events, Some(wait));
                    let now = Instant::now();
                    loop {
                        match sock.recv_from(&mut rbuf) {
                            Ok((n, peer)) => {
                                resp_buf.clear();
                                match ep.handle(
                                    now,
                                    peer,
                                    None,
                                    None,
                                    BytesMut::from(&rbuf[..n]),
                                    &mut resp_buf,
                                ) {
                                    Some(DatagramEvent::NewConnection(inc)) => {
                                        resp_buf.clear();
                                        if let Ok((ch, c)) =
                                            ep.accept(inc, now, &mut resp_buf, None)
                                        {
                                            conns.insert(
                                                ch,
                                                QuicOriginConn {
                                                    conn: c,
                                                    peer,
                                                    sid: None,
                                                    req_buf: Vec::with_capacity(8),
                                                    target_bytes: 0,
                                                    sent_bytes: 0,
                                                    finished: false,
                                                },
                                            );
                                        }
                                    }
                                    Some(DatagramEvent::ConnectionEvent(ch, cev)) => {
                                        if let Some(st) = conns.get_mut(&ch) {
                                            st.peer = peer;
                                            st.conn.handle_event(cev);
                                        }
                                    }
                                    Some(DatagramEvent::Response(_)) if !resp_buf.is_empty() => {
                                        let _ = sock.send_to(&resp_buf, peer);
                                    }
                                    _ => {}
                                }
                            }
                            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                            Err(_) => break,
                        }
                    }

                    let mut closed: Vec<ConnectionHandle> = Vec::new();
                    let chs: Vec<ConnectionHandle> = conns.keys().copied().collect();
                    for ch in chs {
                        let Some(st) = conns.get_mut(&ch) else {
                            continue;
                        };
                        if let Some(tm) = st.conn.poll_timeout() {
                            if now >= tm {
                                st.conn.handle_timeout(now);
                            }
                        }
                        while let Some(ev) = st.conn.poll_endpoint_events() {
                            if ev.is_drained() {
                                closed.push(ch);
                            }
                            if let Some(cev) = ep.handle_event(ch, ev) {
                                st.conn.handle_event(cev);
                            }
                        }
                        while let Some(ev) = st.conn.poll() {
                            if matches!(ev, Event::ConnectionLost { .. }) {
                                closed.push(ch);
                            }
                        }
                        while let Some(sid) = st.conn.streams().accept(Dir::Bi) {
                            st.sid = Some(sid);
                        }
                        if let Some(sid) = st.sid {
                            if st.target_bytes == 0 {
                                if let Ok(mut chunks) = st.conn.recv_stream(sid).read(true) {
                                    while let Ok(Some(c)) = chunks.next(64) {
                                        st.req_buf.extend_from_slice(&c.bytes);
                                    }
                                    let _ = chunks.finalize();
                                }
                                if st.req_buf.len() >= 8 {
                                    st.target_bytes =
                                        u64::from_be_bytes(st.req_buf[..8].try_into().unwrap())
                                            as usize;
                                }
                            }
                            if st.target_bytes > 0 && !st.finished {
                                while st.sent_bytes < st.target_bytes {
                                    let rem =
                                        (st.target_bytes - st.sent_bytes).min(chunk_data.len());
                                    match st.conn.send_stream(sid).write(&chunk_data[..rem]) {
                                        Ok(w) if w > 0 => {
                                            st.sent_bytes += w;
                                            if st.sent_bytes == st.target_bytes {
                                                let _ = st.conn.send_stream(sid).finish();
                                                st.finished = true;
                                            }
                                        }
                                        _ => break,
                                    }
                                }
                            }
                        }
                        loop {
                            tx_buf.clear();
                            let Some(tr) = st.conn.poll_transmit(now, 1, &mut tx_buf) else {
                                break;
                            };
                            let _ = sock.send_to(&tx_buf[..tr.size], st.peer);
                        }
                    }
                    for ch in closed {
                        conns.remove(&ch);
                    }
                }
            })
            .map_err(|e| format!("spawn h3 origin: {}", e))?;

        Ok(Self {
            addr,
            stop,
            handle: Some(handle),
        })
    }
}

impl Drop for H3QuicOrigin {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn socks5_connect(socks_addr: SocketAddr, target: SocketAddr) -> Result<TcpStream, String> {
    let mut s = TcpStream::connect_timeout(&socks_addr, Duration::from_secs(5))
        .map_err(|e| format!("connect socks5 {}: {}", socks_addr, e))?;
    let _ = s.set_nodelay(true);
    let _ = s.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = s.set_write_timeout(Some(Duration::from_secs(15)));
    set_sock_buffers_clamped(&socket2::SockRef::from(&s), 4 * 1024 * 1024);

    s.write_all(&[0x05, 0x01, 0x00])
        .map_err(|e| format!("socks5 greeting write: {}", e))?;
    let mut greet = [0u8; 2];
    s.read_exact(&mut greet)
        .map_err(|e| format!("socks5 greeting read: {}", e))?;
    if greet != [0x05, 0x00] {
        return Err(format!("socks5 bad greeting reply: {:?}", greet));
    }

    let mut req = vec![0x05, 0x01, 0x00];
    TargetAddr::from_socket_addr(target).encode(&mut req);
    s.write_all(&req)
        .map_err(|e| format!("socks5 connect write: {}", e))?;

    let mut head = [0u8; 4];
    s.read_exact(&mut head)
        .map_err(|e| format!("socks5 connect reply head: {}", e))?;
    if head[0] != 0x05 || head[1] != 0x00 {
        return Err(format!("socks5 connect rejected: rep=0x{:02x}", head[1]));
    }
    let tail_len = match head[3] {
        0x01 => 6,
        0x04 => 18,
        0x03 => {
            let mut l = [0u8; 1];
            s.read_exact(&mut l)
                .map_err(|e| format!("socks5 domain len: {}", e))?;
            l[0] as usize + 2
        }
        other => return Err(format!("socks5 unknown atyp 0x{:02x}", other)),
    };
    let mut tail = vec![0u8; tail_len];
    s.read_exact(&mut tail)
        .map_err(|e| format!("socks5 connect reply tail: {}", e))?;
    Ok(s)
}

fn socks5_udp_associate(socks_addr: SocketAddr) -> Result<(TcpStream, SocketAddr), String> {
    let mut ctrl = TcpStream::connect_timeout(&socks_addr, Duration::from_secs(5))
        .map_err(|e| format!("connect socks5 udp ctrl {}: {}", socks_addr, e))?;
    let _ = ctrl.set_nodelay(true);
    let _ = ctrl.set_read_timeout(Some(Duration::from_secs(8)));
    let _ = ctrl.set_write_timeout(Some(Duration::from_secs(8)));
    ctrl.write_all(&[0x05, 0x01, 0x00])
        .map_err(|e| format!("socks5 udp greeting write: {}", e))?;
    let mut g = [0u8; 2];
    ctrl.read_exact(&mut g)
        .map_err(|e| format!("socks5 udp greeting read: {}", e))?;
    if g != [0x05, 0x00] {
        return Err(format!("socks5 udp bad greeting: {:?}", g));
    }
    ctrl.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .map_err(|e| format!("socks5 udp assoc write: {}", e))?;
    let mut rep = [0u8; 10];
    ctrl.read_exact(&mut rep)
        .map_err(|e| format!("socks5 udp assoc read: {}", e))?;
    if rep[0] != 0x05 || rep[1] != 0x00 {
        return Err(format!("socks5 udp assoc rejected: rep=0x{:02x}", rep[1]));
    }
    let ip = Ipv4Addr::new(rep[4], rep[5], rep[6], rep[7]);
    let port = u16::from_be_bytes([rep[8], rep[9]]);
    Ok((ctrl, SocketAddr::new(IpAddr::V4(ip), port)))
}

/// 端到端热身：确认 `main`（TCP + UDP）与 `edge_local`（TCP）全路径握手与 `CtrlHello` 均就绪。
pub fn warmup_cluster(
    facade_main: SocketAddr,
    facade_edge: SocketAddr,
    tcp_origin: SocketAddr,
    udp_echo: SocketAddr,
) -> Result<(), String> {
    let deadline = Instant::now() + Duration::from_secs(10);

    // 1) main TCP (label 101 -> relay-edge -> Plain MPLS -> relay-hub A2-Lite LocalExit)
    let mut last_err = String::new();
    let mut ok = false;
    while Instant::now() < deadline {
        match run_single_tcp_pull(facade_main, tcp_origin, 64 * 1024) {
            Ok(_) => {
                ok = true;
                break;
            }
            Err(e) => {
                last_err = e;
                thread::sleep(Duration::from_millis(60));
            }
        }
    }
    if !ok {
        return Err(format!("warmup main TCP (label 101) failed: {}", last_err));
    }

    // 2) edge_local TCP (label 104 -> relay-edge LocalExit)
    ok = false;
    while Instant::now() < deadline {
        match run_single_tcp_pull(facade_edge, tcp_origin, 16 * 1024) {
            Ok(_) => {
                ok = true;
                break;
            }
            Err(e) => {
                last_err = e;
                thread::sleep(Duration::from_millis(60));
            }
        }
    }
    if !ok {
        return Err(format!(
            "warmup edge_local TCP (label 104) failed: {}",
            last_err
        ));
    }

    // 3) main SOCKS5 UDP echo (label 101 UDP/FEC path)
    let (u_ctrl, u_relay) = socks5_udp_associate(facade_main)?;
    let usock = UdpSocket::bind("127.0.0.1:0").map_err(|e| format!("bind warmup udp: {}", e))?;
    usock
        .set_read_timeout(Some(Duration::from_millis(250)))
        .map_err(|e| format!("warmup udp timeout: {}", e))?;
    let mut pkt = vec![0x00, 0x00, 0x00];
    TargetAddr::from_socket_addr(udp_echo).encode(&mut pkt);
    pkt.extend_from_slice(b"PERF_WARMUP_UDP");
    let mut rbuf = [0u8; 512];
    let mut udp_ok = 0usize;
    while udp_ok < 3 && Instant::now() < deadline {
        let _ = usock.send_to(&pkt, u_relay);
        if let Ok((rn, _)) = usock.recv_from(&mut rbuf) {
            if let Ok(Some((_, alen))) = TargetAddr::decode(&rbuf[3..rn]) {
                if &rbuf[3 + alen..rn] == b"PERF_WARMUP_UDP" {
                    udp_ok += 1;
                }
            }
        }
    }
    drop(u_ctrl);
    if udp_ok < 3 {
        return Err(format!("warmup main UDP failed (got {}/3)", udp_ok));
    }

    // 等待握手尾包与 ACK 落定
    thread::sleep(Duration::from_millis(50));
    Ok(())
}

pub fn run_single_tcp_pull(
    socks_addr: SocketAddr,
    tcp_origin: SocketAddr,
    bytes_to_pull: usize,
) -> Result<(usize, f64), String> {
    let mut s = socks5_connect(socks_addr, tcp_origin)?;
    let t0 = Instant::now();
    s.write_all(&(bytes_to_pull as u64).to_be_bytes())
        .map_err(|e| format!("tcp pull write len: {}", e))?;
    let mut got = 0usize;
    let mut buf = [0u8; 64 * 1024];
    while got < bytes_to_pull {
        let n = s
            .read(&mut buf)
            .map_err(|e| format!("tcp pull read ({}/{}): {}", got, bytes_to_pull, e))?;
        if n == 0 {
            return Err(format!(
                "tcp pull unexpected EOF ({}/{})",
                got, bytes_to_pull
            ));
        }
        got += n;
    }
    let dt = t0.elapsed().as_secs_f64().max(0.000_001);
    Ok((got, dt))
}

#[derive(Debug, Clone, Copy, Default)]
pub struct TcpBulkResult {
    pub main_bytes: usize,
    pub edge_bytes: usize,
    pub main_mbps: f64,
    pub edge_mbps: f64,
    pub wall_secs: f64,
}

/// 并发在 `main`（label 101）与 `edge_local`（label 104）双通道上执行 TCP 下行压测。
pub fn run_tcp_bulk_pair(
    facade_main: SocketAddr,
    facade_edge: SocketAddr,
    tcp_origin: SocketAddr,
    main_bytes: usize,
    edge_bytes: usize,
) -> Result<TcpBulkResult, String> {
    let t_wall = Instant::now();
    let (res_main, res_edge) = thread::scope(|s| {
        let hm = s.spawn(|| run_single_tcp_pull(facade_main, tcp_origin, main_bytes));
        let he = s.spawn(|| run_single_tcp_pull(facade_edge, tcp_origin, edge_bytes));
        (
            hm.join()
                .map_err(|_| "tcp main thread panicked".to_string()),
            he.join()
                .map_err(|_| "tcp edge thread panicked".to_string()),
        )
    });
    let (m_got, m_dt) = res_main??;
    let (e_got, e_dt) = res_edge??;
    let wall_secs = t_wall.elapsed().as_secs_f64().max(0.000_001);
    Ok(TcpBulkResult {
        main_bytes: m_got,
        edge_bytes: e_got,
        main_mbps: (m_got as f64 * 8.0) / (m_dt * 1e6),
        edge_mbps: (e_got as f64 * 8.0) / (e_dt * 1e6),
        wall_secs,
    })
}

#[derive(Debug, Clone, Copy, Default)]
pub struct UdpProbeResult {
    pub delivered: usize,
    pub total: usize,
    pub p50_ms: f64,
    pub p95_ms: f64,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct H3AndProbeResult {
    pub h3_bytes: usize,
    pub h3_mbps: f64,
    pub wall_secs: f64,
    pub probes: UdpProbeResult,
}

pub fn run_h3_quic_download(
    facade_main: SocketAddr,
    h3_origin: SocketAddr,
    bytes_to_pull: usize,
    timeout: Duration,
) -> Result<(usize, f64, f64), String> {
    let t_wall = Instant::now();
    let (ctrl, relay_addr) = socks5_udp_associate(facade_main)?;
    let mut sock = make_mio_udp("127.0.0.1:0".parse().unwrap())?;
    let mut poll = Poll::new().map_err(|e| format!("h3 client poll: {}", e))?;
    poll.registry()
        .register(&mut sock, Token(1), Interest::READABLE)
        .map_err(|e| format!("h3 client register: {}", e))?;
    let mut events = Events::with_capacity(64);

    let mut tc = TransportConfig::default();
    tc.initial_mtu(1350);
    tc.min_mtu(1200);
    tc.mtu_discovery_config(None);
    tc.send_window(64 * 1024 * 1024);
    tc.receive_window(quinn_proto::VarInt::from_u32(64 * 1024 * 1024));
    tc.stream_receive_window(quinn_proto::VarInt::from_u32(32 * 1024 * 1024));
    tc.congestion_controller_factory(Arc::new(BbrConfig::default()));

    let mut ep = Endpoint::new(
        Arc::new(build_endpoint_config_for_a2lite(1350, None)),
        None,
        true,
        None,
    );
    let (ch, mut conn) = ep
        .connect(
            Instant::now(),
            build_quic_client_config(Arc::new(tc)),
            h3_origin,
            "perf-h3.internal",
        )
        .map_err(|e| format!("h3 client connect: {:?}", e))?;

    let mut connected_at: Option<Instant> = None;
    let mut req_sid: Option<StreamId> = None;
    let mut rx_bytes = 0usize;
    let mut finished = false;
    let mut tx_buf = Vec::new();
    let mut resp_buf = Vec::new();
    let mut socks_pkt = Vec::with_capacity(2048);
    let mut u_rbuf = [0u8; 4096];
    let deadline = Instant::now() + timeout;

    while !finished && Instant::now() < deadline {
        let now = Instant::now();
        if let Some(tm) = conn.poll_timeout() {
            if now >= tm {
                conn.handle_timeout(now);
            }
        }
        while let Some(ev) = conn.poll_endpoint_events() {
            if let Some(cev) = ep.handle_event(ch, ev) {
                conn.handle_event(cev);
            }
        }
        while let Some(ev) = conn.poll() {
            match ev {
                Event::Connected if connected_at.is_none() => {
                    connected_at = Some(Instant::now());
                    let sid = conn
                        .streams()
                        .open(Dir::Bi)
                        .ok_or_else(|| "h3 open bidi stream failed".to_string())?;
                    conn.send_stream(sid)
                        .write(&(bytes_to_pull as u64).to_be_bytes())
                        .map_err(|e| format!("h3 write req: {:?}", e))?;
                    let _ = conn.send_stream(sid).finish();
                    req_sid = Some(sid);
                }
                Event::ConnectionLost { reason } => {
                    drop(ctrl);
                    return Err(format!(
                        "h3 connection lost ({}/{}): {:?}",
                        rx_bytes, bytes_to_pull, reason
                    ));
                }
                _ => {}
            }
        }
        if let Some(sid) = req_sid {
            if let Ok(mut chunks) = conn.recv_stream(sid).read(true) {
                loop {
                    match chunks.next(64 * 1024) {
                        Ok(Some(c)) => rx_bytes += c.bytes.len(),
                        Ok(None) => {
                            finished = true;
                            break;
                        }
                        Err(_) => break,
                    }
                }
                let _ = chunks.finalize();
            }
        }
        loop {
            tx_buf.clear();
            let Some(tr) = conn.poll_transmit(Instant::now(), 1, &mut tx_buf) else {
                break;
            };
            socks_pkt.clear();
            socks_pkt.extend_from_slice(&[0x00, 0x00, 0x00]);
            TargetAddr::from_socket_addr(h3_origin).encode(&mut socks_pkt);
            socks_pkt.extend_from_slice(&tx_buf[..tr.size]);
            let _ = sock.send_to(&socks_pkt, relay_addr);
        }
        if finished {
            break;
        }
        let wait = conn
            .poll_timeout()
            .map(|t| t.saturating_duration_since(Instant::now()))
            .unwrap_or(Duration::from_millis(2))
            .min(Duration::from_millis(2));
        let _ = poll.poll(&mut events, Some(wait));
        let now = Instant::now();
        loop {
            match sock.recv_from(&mut u_rbuf) {
                Ok((rn, _)) => {
                    if rn > 3 {
                        if let Ok(Some((_, alen))) = TargetAddr::decode(&u_rbuf[3..rn]) {
                            resp_buf.clear();
                            if let Some(DatagramEvent::ConnectionEvent(_, cev)) = ep.handle(
                                now,
                                h3_origin,
                                None,
                                None,
                                BytesMut::from(&u_rbuf[3 + alen..rn]),
                                &mut resp_buf,
                            ) {
                                conn.handle_event(cev);
                            }
                        }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(_) => break,
            }
        }
    }

    drop(ctrl);
    if !finished || rx_bytes != bytes_to_pull {
        return Err(format!(
            "h3 download incomplete: got {}/{} bytes in {:.2}s",
            rx_bytes,
            bytes_to_pull,
            t_wall.elapsed().as_secs_f64()
        ));
    }
    let steady_dt = connected_at
        .map(|t| t.elapsed().as_secs_f64())
        .unwrap_or_else(|| t_wall.elapsed().as_secs_f64())
        .max(0.000_001);
    let mbps = (rx_bytes as f64 * 8.0) / (steady_dt * 1e6);
    Ok((rx_bytes, mbps, t_wall.elapsed().as_secs_f64()))
}

pub fn run_interactive_udp_probes(
    facade_main: SocketAddr,
    udp_echo: SocketAddr,
    count: usize,
    interval_ms: u64,
    read_timeout_ms: u64,
) -> Result<UdpProbeResult, String> {
    let (ctrl, relay_addr) = socks5_udp_associate(facade_main)?;
    let sock = UdpSocket::bind("127.0.0.1:0").map_err(|e| format!("bind probe udp: {}", e))?;
    sock.set_read_timeout(Some(Duration::from_millis(read_timeout_ms)))
        .map_err(|e| format!("probe read timeout: {}", e))?;

    let mut rtts_ms = Vec::with_capacity(count);
    let mut rbuf = [0u8; 512];

    for seq in 0..(count as u32) {
        let mut pkt = vec![0x00, 0x00, 0x00];
        TargetAddr::from_socket_addr(udp_echo).encode(&mut pkt);
        pkt.extend_from_slice(&seq.to_be_bytes());
        pkt.extend_from_slice(&[0x33u8; 60]);
        let t0 = Instant::now();
        let _ = sock.send_to(&pkt, relay_addr);
        // 排空可能的迟到旧序号回复，直至命中当前序号或超时
        let probe_dl = Instant::now() + Duration::from_millis(read_timeout_ms);
        while Instant::now() < probe_dl {
            match sock.recv_from(&mut rbuf) {
                Ok((rn, _)) if rn > 3 => {
                    if let Ok(Some((_, alen))) = TargetAddr::decode(&rbuf[3..rn]) {
                        let body = &rbuf[3 + alen..rn];
                        if body.len() >= 4 && body[..4] == seq.to_be_bytes() {
                            rtts_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
                            break;
                        }
                    }
                }
                _ => break,
            }
        }
        if interval_ms > 0 {
            thread::sleep(Duration::from_millis(interval_ms));
        }
    }
    drop(ctrl);

    rtts_ms.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let n = rtts_ms.len();
    let p50 = if n > 0 { rtts_ms[n / 2] } else { 0.0 };
    let p95 = if n > 0 {
        rtts_ms[(n * 95 / 100).min(n - 1)]
    } else {
        0.0
    };
    Ok(UdpProbeResult {
        delivered: n,
        total: count,
        p50_ms: p50,
        p95_ms: p95,
    })
}

/// 并发运行 1350B BBR H3 QUIC-over-UDP 大流 + 独立交互小包探测会话。
pub fn run_h3_and_interactive_udp(
    facade_main: SocketAddr,
    h3_origin: SocketAddr,
    udp_echo: SocketAddr,
    h3_bytes: usize,
    probe_count: usize,
    probe_interval_ms: u64,
    h3_timeout: Duration,
) -> Result<H3AndProbeResult, String> {
    let t_wall = Instant::now();
    let (h3_res, probe_res) = thread::scope(|s| {
        let hh = s.spawn(|| run_h3_quic_download(facade_main, h3_origin, h3_bytes, h3_timeout));
        let hp = s.spawn(|| {
            run_interactive_udp_probes(facade_main, udp_echo, probe_count, probe_interval_ms, 1500)
        });
        (
            hh.join().map_err(|_| "h3 thread panicked".to_string()),
            hp.join().map_err(|_| "probe thread panicked".to_string()),
        )
    });
    let (rx_bytes, h3_mbps, _) = h3_res??;
    let probes = probe_res??;
    Ok(H3AndProbeResult {
        h3_bytes: rx_bytes,
        h3_mbps,
        wall_secs: t_wall.elapsed().as_secs_f64().max(0.000_001),
        probes,
    })
}

#[derive(Debug, Clone, Copy, Default)]
pub struct MixedLoadResult {
    pub tcp: TcpBulkResult,
    pub h3: H3AndProbeResult,
    pub wall_secs: f64,
}

/// 并发运行 TCP 双通道大流（`main` + `edge_local`）+ `1350B BBR H3 UDP` 大流 + 交互小包探测。
#[allow(clippy::too_many_arguments)]
pub fn run_mixed_load(
    facade_main: SocketAddr,
    facade_edge: SocketAddr,
    tcp_origin: SocketAddr,
    h3_origin: SocketAddr,
    udp_echo: SocketAddr,
    main_tcp_bytes: usize,
    edge_tcp_bytes: usize,
    h3_bytes: usize,
    probe_count: usize,
    probe_interval_ms: u64,
    h3_timeout: Duration,
) -> Result<MixedLoadResult, String> {
    let t_wall = Instant::now();
    let (tcp_res, h3_res) = thread::scope(|s| {
        let ht = s.spawn(|| {
            run_tcp_bulk_pair(
                facade_main,
                facade_edge,
                tcp_origin,
                main_tcp_bytes,
                edge_tcp_bytes,
            )
        });
        let hu = s.spawn(|| {
            run_h3_and_interactive_udp(
                facade_main,
                h3_origin,
                udp_echo,
                h3_bytes,
                probe_count,
                probe_interval_ms,
                h3_timeout,
            )
        });
        (
            ht.join().map_err(|_| "mixed tcp panicked".to_string()),
            hu.join().map_err(|_| "mixed h3 panicked".to_string()),
        )
    });
    let tcp = tcp_res??;
    let h3 = h3_res??;
    Ok(MixedLoadResult {
        tcp,
        h3,
        wall_secs: t_wall.elapsed().as_secs_f64().max(0.000_001),
    })
}
