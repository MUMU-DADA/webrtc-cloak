#![allow(
    clippy::type_complexity,
    clippy::manual_is_multiple_of,
    clippy::map_entry,
    clippy::unnecessary_cast,
    clippy::needless_borrow,
    clippy::doc_lazy_continuation
)]
//! 内嵌类 Hy2 代理模式全链路单元测试与弱网/中继集成测试。

use super::brutal::{BrutalConfig, BrutalController, BrutalRateHandle};
use super::proto::{
    decode_udp_datagram, encode_udp_datagrams, parse_bandwidth_bps, parse_tcp_forward_rule,
    AclConfig, AclRule, TargetAddr, UdpFragReassembler,
};
use super::quic_crypto::{
    build_a2lite_quic_client_config, build_a2lite_quic_server_config, build_endpoint_config,
    build_endpoint_config_for_a2lite, build_quic_client_config, build_quic_server_config,
    build_transport_config, build_transport_config_with_windows, compute_inner_quic_mtu,
    compute_proxy_quic_windows, A2LiteConfig, A2LiteContext, DEFAULT_CONN_RECV_WINDOW,
    DEFAULT_CONN_SEND_WINDOW, DEFAULT_PROXY_INNER_MTU, DEFAULT_STREAM_RECV_WINDOW,
    MAX_SAFE_STREAM_RECV_WINDOW,
};
use super::{
    run_proxy_client, run_proxy_client_reverse, run_proxy_server, run_proxy_server_reverse,
    ProxyClientConfig, ProxyServerConfig, ReverseProxyClientConfig, ReverseProxyServerConfig,
};
use crate::client::{ClientConfig, LaneHuntConfig};
use crate::protocol::{CipherPref, DtlsMinVersion};
use crate::relay::{run_relay, RelayConfig, RelayUpstreamConfig};
use crate::server::ServerConfig;
use crate::telemetry::TelemetryConfig;
use bytes::{Bytes, BytesMut};
use quinn_proto::congestion::{Controller, ControllerFactory};
use quinn_proto::{DatagramEvent, Dir, Endpoint, Event};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

fn free_udp_port() -> u16 {
    UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn free_tcp_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn wait_tcp_ready(addr: SocketAddr) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if TcpStream::connect_timeout(&addr, Duration::from_millis(50)).is_ok() {
            return;
        }
        thread::sleep(Duration::from_millis(20));
    }
    panic!("TCP listener {} never became ready", addr);
}

#[test]
fn test_noop_quic_handshake_stream_and_datagram() {
    let now = Instant::now();
    let mtu = 1380u16;

    let c_brutal = Arc::new(BrutalConfig::new(50_000_000));
    let s_brutal = Arc::new(BrutalConfig::new(50_000_000));
    let c_transport = build_transport_config(mtu, c_brutal, 30, Some(10));
    let s_transport = build_transport_config(mtu, s_brutal, 30, None);

    let mut c_ep = Endpoint::new(Arc::new(build_endpoint_config(mtu)), None, true, None);
    let mut s_ep = Endpoint::new(
        Arc::new(build_endpoint_config(mtu)),
        Some(build_quic_server_config(s_transport)),
        true,
        None,
    );

    let c_addr: SocketAddr = "127.0.0.1:40001".parse().unwrap();
    let s_addr: SocketAddr = "127.0.0.1:40002".parse().unwrap();

    let (c_handle, mut c_conn) = c_ep
        .connect(now, build_quic_client_config(c_transport), s_addr, "test")
        .unwrap();
    let mut s_conn_opt = None;
    let mut s_handle_opt = None;

    let mut c_connected = false;
    let mut s_connected = false;
    let mut tx_buf = Vec::new();
    let mut resp_buf = Vec::new();

    for step in 0..40 {
        let t = now + Duration::from_millis(step * 5);

        // Client -> Server
        loop {
            tx_buf.clear();
            let Some(tr) = c_conn.poll_transmit(t, 1, &mut tx_buf) else {
                break;
            };
            resp_buf.clear();
            match s_ep.handle(
                t,
                c_addr,
                None,
                None,
                BytesMut::from(&tx_buf[..tr.size]),
                &mut resp_buf,
            ) {
                Some(DatagramEvent::NewConnection(inc)) => {
                    resp_buf.clear();
                    let (sh, sc) = s_ep.accept(inc, t, &mut resp_buf, None).unwrap();
                    s_handle_opt = Some(sh);
                    s_conn_opt = Some(sc);
                }
                Some(DatagramEvent::ConnectionEvent(_, cev)) => {
                    if let Some(ref mut sc) = s_conn_opt {
                        sc.handle_event(cev);
                    }
                }
                _ => {}
            }
        }
        while let Some(ev) = c_conn.poll_endpoint_events() {
            if let Some(cev) = c_ep.handle_event(c_handle, ev) {
                c_conn.handle_event(cev);
            }
        }
        while let Some(ev) = c_conn.poll() {
            match ev {
                Event::Connected => c_connected = true,
                Event::ConnectionLost { reason } => panic!("client lost: {:?}", reason),
                _ => {}
            }
        }

        // Server -> Client
        if let (Some(sh), Some(ref mut sc)) = (s_handle_opt, s_conn_opt.as_mut()) {
            loop {
                tx_buf.clear();
                let Some(tr) = sc.poll_transmit(t, 1, &mut tx_buf) else {
                    break;
                };
                resp_buf.clear();
                if let Some(DatagramEvent::ConnectionEvent(_, cev)) = c_ep.handle(
                    t,
                    s_addr,
                    None,
                    None,
                    BytesMut::from(&tx_buf[..tr.size]),
                    &mut resp_buf,
                ) {
                    c_conn.handle_event(cev);
                }
            }
            while let Some(ev) = sc.poll_endpoint_events() {
                if let Some(cev) = s_ep.handle_event(sh, ev) {
                    sc.handle_event(cev);
                }
            }
            while let Some(ev) = sc.poll() {
                match ev {
                    Event::Connected => s_connected = true,
                    Event::ConnectionLost { reason } => panic!("server lost: {:?}", reason),
                    _ => {}
                }
            }
        }

        if c_connected && s_connected {
            break;
        }
    }

    assert!(c_connected, "No-op QUIC client did not connect");
    assert!(s_connected, "No-op QUIC server did not connect");

    // Verify zero-tag 1-RTT bidirectional stream + RFC 9221 Datagram delivery
    let mut s_conn = s_conn_opt.unwrap();
    let payload: Vec<u8> = (0..128 * 1024).map(|i| (i % 251) as u8).collect();
    let sid = c_conn.streams().open(Dir::Bi).unwrap();
    let mut sent = 0usize;
    let mut received = Vec::new();
    c_conn
        .datagrams()
        .send(Bytes::from_static(b"hello-dgram-9221"), false)
        .unwrap();
    let mut got_dgram: Option<Bytes> = None;

    for step in 40..400 {
        let t = now + Duration::from_millis(step * 2);
        if sent < payload.len() {
            if let Ok(n) = c_conn.send_stream(sid).write(&payload[sent..]) {
                sent += n;
                if sent == payload.len() {
                    let _ = c_conn.send_stream(sid).finish();
                }
            }
        }
        loop {
            tx_buf.clear();
            let Some(tr) = c_conn.poll_transmit(t, 1, &mut tx_buf) else {
                break;
            };
            resp_buf.clear();
            if let Some(DatagramEvent::ConnectionEvent(_, cev)) = s_ep.handle(
                t,
                c_addr,
                None,
                None,
                BytesMut::from(&tx_buf[..tr.size]),
                &mut resp_buf,
            ) {
                s_conn.handle_event(cev);
            }
        }
        while let Some(d) = s_conn.datagrams().recv() {
            got_dgram = Some(d);
        }
        while s_conn.streams().accept(Dir::Bi).is_some() {}
        if let Ok(mut chunks) = s_conn.recv_stream(sid).read(true) {
            while let Ok(Some(ch)) = chunks.next(32 * 1024) {
                received.extend_from_slice(&ch.bytes);
            }
            let _ = chunks.finalize();
        }
        loop {
            tx_buf.clear();
            let Some(tr) = s_conn.poll_transmit(t, 1, &mut tx_buf) else {
                break;
            };
            resp_buf.clear();
            if let Some(DatagramEvent::ConnectionEvent(_, cev)) = c_ep.handle(
                t,
                s_addr,
                None,
                None,
                BytesMut::from(&tx_buf[..tr.size]),
                &mut resp_buf,
            ) {
                c_conn.handle_event(cev);
            }
        }
        if received.len() == payload.len() && got_dgram.is_some() {
            break;
        }
    }

    assert_eq!(received, payload);
    assert_eq!(got_dgram.as_deref(), Some(b"hello-dgram-9221".as_slice()));
}

#[test]
fn test_proxy_inner_mtu_camouflage_default_and_override_clamping() {
    // Default converges to 1200B (outer ~1238..1269B, aligned with Hy2/WebRTC + full 0..31B SRTP pad)
    assert_eq!(
        compute_inner_quic_mtu(1488, 28, None),
        DEFAULT_PROXY_INNER_MTU
    );
    assert_eq!(
        compute_inner_quic_mtu(1488, 48, None),
        DEFAULT_PROXY_INNER_MTU
    );
    assert_eq!(compute_inner_quic_mtu(0, 28, None), DEFAULT_PROXY_INNER_MTU);
    // Explicit --proxy-mtu override works up to safe anti-fragmentation ceiling
    assert_eq!(compute_inner_quic_mtu(1488, 28, Some(1380)), 1380);
    assert_eq!(compute_inner_quic_mtu(1488, 28, Some(1500)), 1414);
    assert_eq!(compute_inner_quic_mtu(1488, 48, Some(1500)), 1394);
    assert_eq!(compute_inner_quic_mtu(1488, 28, Some(900)), 1080);
}

#[test]
fn test_brutal_loss_compensation_and_dynamic_rate() {
    let start = Instant::now();
    let rate = Arc::new(BrutalRateHandle::new(50_000_000)); // 400 Mbps = 50 MB/s
    let mut ctrl = BrutalController::new(Arc::clone(&rate), 0.70, start, 1380);
    let rtt = Duration::from_millis(100);

    // 0% loss baseline (100 acked pkts)
    for _ in 0..100 {
        ctrl.record_test_ack(start + Duration::from_millis(500), 1380, rtt);
    }
    let cwnd_clean = ctrl.window();

    // 10% loss (11 lost pkts out of ~111 total) -> cwnd MUST INCREASE (never collapse!)
    for _ in 0..11 {
        ctrl.on_congestion_event(start + Duration::from_millis(600), start, false, 1380);
    }
    let cwnd_loss10 = ctrl.window();
    assert!(
        cwnd_loss10 > cwnd_clean,
        "Brutal must compensate loss, not collapse: clean={} loss10={}",
        cwnd_clean,
        cwnd_loss10
    );

    // Extreme 60% loss -> clamped cleanly at 1 / 0.70 ≈ 1.43x
    for _ in 0..200 {
        ctrl.on_congestion_event(start + Duration::from_millis(700), start, true, 1380);
    }
    let cwnd_clamped = ctrl.window();
    let ratio = cwnd_clamped as f64 / cwnd_clean as f64;
    assert!(
        (1.38..=1.48).contains(&ratio),
        "Brutal clamp ratio out of expected 1/0.70 range: {:.3}",
        ratio
    );

    // Dynamic rate update via shared handle takes effect immediately
    rate.store(12_500_000); // 100 Mbps
    let cwnd_quarter = ctrl.window();
    assert!(
        cwnd_quarter < cwnd_clamped / 3,
        "Dynamic rate decrease did not immediately reduce cwnd"
    );
}

#[test]
fn test_proto_bandwidth_acl_and_udp_frag() {
    assert_eq!(parse_bandwidth_bps("420 Mbps").unwrap(), 420_000_000);
    assert_eq!(parse_bandwidth_bps("100m").unwrap(), 100_000_000);
    assert_eq!(parse_bandwidth_bps("1g").unwrap(), 1_000_000_000);
    assert_eq!(parse_bandwidth_bps("500kbps").unwrap(), 512_000); // min clamp

    let fwd = parse_tcp_forward_rule("127.0.0.1:19443=10.0.0.10:8443").unwrap();
    assert_eq!(fwd.listen, "127.0.0.1:19443".parse::<SocketAddr>().unwrap());
    assert_eq!(
        fwd.target,
        TargetAddr::V4(Ipv4Addr::new(10, 0, 0, 10), 8443)
    );

    let acl = AclConfig {
        allow: vec![
            AclRule::parse("10.0.0.10/32:8443").unwrap(),
            AclRule::parse("198.51.100.10:2222").unwrap(),
        ],
        deny: vec![AclRule::parse("198.51.100.0/24").unwrap()],
        reject_private: true,
        outbound_ipv4_only: true,
    };
    assert!(acl.is_allowed("10.0.0.10:8443".parse().unwrap()));
    assert!(!acl.is_allowed("10.0.0.10:8444".parse().unwrap()));
    assert!(acl.is_allowed("198.51.100.10:2222".parse().unwrap()));
    assert!(!acl.is_allowed("198.51.100.10:443".parse().unwrap()));
    assert!(!acl.is_allowed("127.0.0.1:80".parse().unwrap()));
    assert!(!acl.is_allowed("172.16.0.1:80".parse().unwrap()));
    assert!(!acl.is_allowed("10.0.0.20:80".parse().unwrap()));
    assert!(acl.is_allowed("1.1.1.1:443".parse().unwrap()));

    // Out-of-order 2-fragment UDP reassembly
    let big: Vec<u8> = (0..1800).map(|i| (i % 251) as u8).collect();
    let dst = TargetAddr::V4(Ipv4Addr::new(8, 8, 8, 8), 53);
    let frags = encode_udp_datagrams(7, 42, &dst, &big, 1200);
    assert_eq!(frags.len(), 2);
    let mut reasm = UdpFragReassembler::default();
    let now = Instant::now();
    assert!(reasm
        .push(decode_udp_datagram(&frags[1]).unwrap(), now)
        .is_none());
    let (sid, addr, got) = reasm
        .push(decode_udp_datagram(&frags[0]).unwrap(), now)
        .unwrap();
    assert_eq!(sid, 7);
    assert_eq!(addr, dst);
    assert_eq!(got, big);
}

fn spawn_tcp_echo_server() -> (SocketAddr, Arc<AtomicBool>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_c = Arc::clone(&stop);
    thread::spawn(move || {
        while !stop_c.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut s, _)) => {
                    let _ = s.set_nonblocking(false);
                    let _ = s.set_nodelay(true);
                    thread::spawn(move || {
                        let mut buf = [0u8; 32 * 1024];
                        loop {
                            match s.read(&mut buf) {
                                Ok(0) | Err(_) => break,
                                Ok(n) => {
                                    if s.write_all(&buf[..n]).is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });
    (addr, stop)
}

fn spawn_udp_echo_server() -> (SocketAddr, Arc<AtomicBool>) {
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = sock.local_addr().unwrap();
    sock.set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_c = Arc::clone(&stop);
    thread::spawn(move || {
        let mut buf = [0u8; 65_536];
        while !stop_c.load(Ordering::Relaxed) {
            if let Ok((n, peer)) = sock.recv_from(&mut buf) {
                let _ = sock.send_to(&buf[..n], peer);
            }
        }
    });
    (addr, stop)
}

fn socks5_connect(socks_addr: SocketAddr, target: &TargetAddr) -> (TcpStream, u8) {
    let mut s = TcpStream::connect(socks_addr).unwrap();
    s.set_nodelay(true).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.write_all(&[0x05, 0x01, 0x00]).unwrap();
    let mut g = [0u8; 2];
    s.read_exact(&mut g).unwrap();
    assert_eq!(g, [0x05, 0x00]);

    let mut req = vec![0x05, 0x01, 0x00];
    target.encode(&mut req);
    s.write_all(&req).unwrap();
    let mut rep = [0u8; 10];
    s.read_exact(&mut rep).unwrap();
    assert_eq!(rep[0], 0x05);
    (s, rep[1])
}

fn assert_tcp_echo_payload(mut s: TcpStream, payload: &[u8]) {
    let expected_hash = Sha256::digest(payload);
    let mut s_read = s.try_clone().unwrap();
    let total = payload.len();
    let reader = thread::spawn(move || {
        let mut h = Sha256::new();
        let mut buf = [0u8; 32 * 1024];
        let mut got = 0usize;
        while got < total {
            let n = s_read.read(&mut buf).unwrap();
            assert!(n > 0, "unexpected EOF at {}/{}", got, total);
            h.update(&buf[..n]);
            got += n;
        }
        h.finalize()
    });
    s.write_all(payload).unwrap();
    let got_hash = reader.join().unwrap();
    assert_eq!(got_hash, expected_hash);
}

#[test]
fn test_proxy_e2e_socks5_tcp_udp_forward_and_acl() {
    let (tcp_echo_addr, stop_tcp_echo) = spawn_tcp_echo_server();
    let (blocked_tcp_addr, stop_blocked) = spawn_tcp_echo_server();
    let (udp_echo_addr, stop_udp_echo) = spawn_udp_echo_server();

    let server_port = free_udp_port();
    let socks_port = free_tcp_port();
    let fwd_port = free_tcp_port();
    let server_addr: SocketAddr = format!("127.0.0.1:{}", server_port).parse().unwrap();
    let socks_addr: SocketAddr = format!("127.0.0.1:{}", socks_port).parse().unwrap();
    let fwd_addr: SocketAddr = format!("127.0.0.1:{}", fwd_port).parse().unwrap();
    let psk = b"proxy-e2e-test-psk-001".to_vec();

    let stop = Arc::new(AtomicBool::new(false));
    let s_stop = Arc::clone(&stop);
    let s_psk = psk.clone();
    let srv_h = thread::spawn(move || {
        run_proxy_server(ProxyServerConfig {
            server: ServerConfig {
                listen_addr: server_addr,
                backend_addr: server_addr,
                psk: s_psk,
                stun_scope: None,
                cipher_pref: CipherPref::Auto,
                dtls_required: true,
                dtls_min_version: DtlsMinVersion::V13Only,
                workers: 1,
                max_sessions: 64,
                wan_mtu: 1488,
                udp_batch: 16,
                idle_timeout_secs: 60,
                stats_interval_secs: 0,
                wire_audit_file: None,
                telemetry: TelemetryConfig::default(),
                quiet: true,
                stop: Some(s_stop),
            },
            max_up_bps: 500_000_000,
            max_down_bps: 500_000_000,
            acl: AclConfig {
                allow: vec![
                    AclRule::parse(&format!("127.0.0.1/32:{}", tcp_echo_addr.port())).unwrap(),
                    AclRule::parse(&format!("127.0.0.1/32:{}", udp_echo_addr.port())).unwrap(),
                ],
                deny: Vec::new(),
                reject_private: true,
                outbound_ipv4_only: true,
            },
            proxy_mtu: None,
            high_bdp: false,
        })
        .unwrap();
    });

    thread::sleep(Duration::from_millis(80));

    let c_stop = Arc::clone(&stop);
    let cli_h = thread::spawn(move || {
        run_proxy_client(ProxyClientConfig {
            client: ClientConfig {
                listen_addr: socks_addr,
                server_addr,
                psk,
                stun_scope: None,
                cipher_pref: CipherPref::Auto,
                dtls_decoy: true,
                dtls_min_version: DtlsMinVersion::V13Only,
                rotate_interval_secs: 0,
                rotate_max_bytes: 0,
                rotate_cooldown_secs: 60,
                workers: 1,
                max_sessions: 64,
                wan_mtu: 1488,
                udp_batch: 16,
                retry_ms: 150,
                max_retries: 8,
                keepalive_secs: 5,
                idle_timeout_secs: 60,
                stats_interval_secs: 0,
                lane_hunt: LaneHuntConfig::default(),
                telemetry: TelemetryConfig::default(),
                quiet: true,
                stop: Some(c_stop),
            },
            socks_listen: Some(socks_addr),
            tcp_forwards: vec![super::TcpForwardRule {
                listen: fwd_addr,
                target: TargetAddr::from_socket_addr(tcp_echo_addr),
            }],
            up_bps: 200_000_000,
            down_bps: 420_000_000,
            proxy_mtu: None,
            high_bdp: false,
            hot_config_path: None,
            reload_trigger: None,
            hot_switch_timeout_secs: 0,
        })
        .unwrap();
    });

    wait_tcp_ready(socks_addr);
    wait_tcp_ready(fwd_addr);

    // 1) SOCKS5 IPv4 TCP CONNECT — 1 MiB bidirectional echo
    let big_payload: Vec<u8> = (0..1024 * 1024).map(|i| ((i * 31) % 251) as u8).collect();
    let (s1, rep1) = socks5_connect(socks_addr, &TargetAddr::from_socket_addr(tcp_echo_addr));
    assert_eq!(rep1, 0x00, "allowed SOCKS5 IPv4 target should succeed");
    assert_tcp_echo_payload(s1, &big_payload);

    // 2) SOCKS5 Domain ("localhost") TCP CONNECT — tests async DNS pool + post-DNS ACL
    let (s2, rep2) = socks5_connect(
        socks_addr,
        &TargetAddr::Domain("localhost".to_string(), tcp_echo_addr.port()),
    );
    assert_eq!(rep2, 0x00, "allowed SOCKS5 domain target should succeed");
    assert_tcp_echo_payload(s2, &big_payload[..256 * 1024]);

    // 3) ACL rejection on unlisted loopback port -> SOCKS5 REP 0x02
    let (_s3, rep3) = socks5_connect(socks_addr, &TargetAddr::from_socket_addr(blocked_tcp_addr));
    assert_eq!(rep3, 0x02, "unlisted private port must be rejected by ACL");

    // 4) L4 --tcp-forward — 512 KiB transparent echo (zero SOCKS5)
    let f_stream = TcpStream::connect(fwd_addr).unwrap();
    f_stream.set_nodelay(true).unwrap();
    f_stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    assert_tcp_echo_payload(f_stream, &big_payload[..512 * 1024]);

    // 5) SOCKS5 UDP ASSOCIATE — normal + oversized 2-fragment datagram
    let mut u_ctrl = TcpStream::connect(socks_addr).unwrap();
    u_ctrl
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    u_ctrl.write_all(&[0x05, 0x01, 0x00]).unwrap();
    let mut g = [0u8; 2];
    u_ctrl.read_exact(&mut g).unwrap();
    assert_eq!(g, [0x05, 0x00]);
    u_ctrl
        .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .unwrap();
    let mut urep = [0u8; 10];
    u_ctrl.read_exact(&mut urep).unwrap();
    assert_eq!(urep[1], 0x00);
    let relay_ip = Ipv4Addr::new(urep[4], urep[5], urep[6], urep[7]);
    let relay_port = u16::from_be_bytes([urep[8], urep[9]]);
    let udp_relay_addr = SocketAddr::new(IpAddr::V4(relay_ip), relay_port);

    let local_udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    local_udp
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    for msg in [
        b"small-udp-echo-payload".to_vec(),
        (0..1700).map(|i| (i % 239) as u8).collect::<Vec<u8>>(),
    ] {
        let mut pkt = vec![0x00, 0x00, 0x00];
        TargetAddr::from_socket_addr(udp_echo_addr).encode(&mut pkt);
        pkt.extend_from_slice(&msg);
        local_udp.send_to(&pkt, udp_relay_addr).unwrap();
        let mut rbuf = [0u8; 4096];
        let (rn, _) = local_udp.recv_from(&mut rbuf).unwrap();
        assert_eq!(&rbuf[..3], &[0, 0, 0]);
        let (src, alen) = TargetAddr::decode(&rbuf[3..rn]).unwrap().unwrap();
        assert_eq!(src, TargetAddr::from_socket_addr(udp_echo_addr));
        assert_eq!(&rbuf[3 + alen..rn], &msg[..]);
    }
    drop(u_ctrl);

    stop.store(true, Ordering::Relaxed);
    stop_tcp_echo.store(true, Ordering::Relaxed);
    stop_blocked.store(true, Ordering::Relaxed);
    stop_udp_echo.store(true, Ordering::Relaxed);
    cli_h.join().unwrap();
    srv_h.join().unwrap();
}

#[test]
fn test_proxy_e2e_over_relay_cloak_with_8pct_loss() {
    let (tcp_echo_addr, stop_tcp_echo) = spawn_tcp_echo_server();

    let server_port = free_udp_port();
    let relay_port = free_udp_port();
    let lossy_port = free_udp_port();
    let socks_port = free_tcp_port();

    let server_addr: SocketAddr = format!("127.0.0.1:{}", server_port).parse().unwrap();
    let relay_addr: SocketAddr = format!("127.0.0.1:{}", relay_port).parse().unwrap();
    let lossy_addr: SocketAddr = format!("127.0.0.1:{}", lossy_port).parse().unwrap();
    let socks_addr: SocketAddr = format!("127.0.0.1:{}", socks_port).parse().unwrap();

    let psk_leg1 = b"proxy-relay-leg1-psk".to_vec();
    let psk_leg2 = b"proxy-relay-leg2-psk".to_vec();
    let stop = Arc::new(AtomicBool::new(false));

    // Deterministic 8% packet loss shim (drops 1 of every 12 data packets after initial handshake)
    let loss_stop = Arc::clone(&stop);
    let loss_h = thread::spawn(move || {
        let sock = UdpSocket::bind(lossy_addr).unwrap();
        sock.set_read_timeout(Some(Duration::from_millis(20)))
            .unwrap();
        let mut client_peer: Option<SocketAddr> = None;
        let mut buf = [0u8; 4096];
        let mut seq = 0u64;
        while !loss_stop.load(Ordering::Relaxed) {
            if let Ok((n, src)) = sock.recv_from(&mut buf) {
                if src == relay_addr {
                    if let Some(cp) = client_peer {
                        seq += 1;
                        // Keep initial STUN/DTLS handshake packets intact, drop ~8% of SRTP traffic
                        let is_srtp = buf[0] >= 128 && buf[0] <= 191;
                        if is_srtp && seq > 20 && seq.is_multiple_of(12) {
                            continue;
                        }
                        let _ = sock.send_to(&buf[..n], cp);
                    }
                } else {
                    client_peer = Some(src);
                    seq += 1;
                    let is_srtp = buf[0] >= 128 && buf[0] <= 191;
                    if is_srtp && seq > 20 && seq.is_multiple_of(13) {
                        continue;
                    }
                    let _ = sock.send_to(&buf[..n], relay_addr);
                }
            }
        }
    });

    // Hop 3: proxy --server (exit node)
    let s_stop = Arc::clone(&stop);
    let s_psk = psk_leg2.clone();
    let srv_h = thread::spawn(move || {
        run_proxy_server(ProxyServerConfig {
            server: ServerConfig {
                listen_addr: server_addr,
                backend_addr: server_addr,
                psk: s_psk,
                stun_scope: None,
                cipher_pref: CipherPref::Auto,
                dtls_required: true,
                dtls_min_version: DtlsMinVersion::V13Only,
                workers: 1,
                max_sessions: 32,
                wan_mtu: 1488,
                udp_batch: 16,
                idle_timeout_secs: 60,
                stats_interval_secs: 0,
                wire_audit_file: None,
                telemetry: TelemetryConfig::default(),
                quiet: true,
                stop: Some(s_stop),
            },
            max_up_bps: 300_000_000,
            max_down_bps: 300_000_000,
            acl: AclConfig {
                allow: vec![
                    AclRule::parse(&format!("127.0.0.1/32:{}", tcp_echo_addr.port())).unwrap(),
                ],
                deny: Vec::new(),
                reject_private: true,
                outbound_ipv4_only: true,
            },
            proxy_mtu: None,
            high_bdp: false,
        })
        .unwrap();
    });

    // Hop 2: untouched relay --upstream-mode cloak (middle hop)
    let r_stop = Arc::clone(&stop);
    let r_psk1 = psk_leg1.clone();
    let r_psk2 = psk_leg2.clone();
    let rel_h = thread::spawn(move || {
        run_relay(RelayConfig {
            ingress: ServerConfig {
                listen_addr: relay_addr,
                backend_addr: server_addr,
                psk: r_psk1,
                stun_scope: None,
                cipher_pref: CipherPref::Auto,
                dtls_required: true,
                dtls_min_version: DtlsMinVersion::V13Only,
                workers: 1,
                max_sessions: 32,
                wan_mtu: 1488,
                udp_batch: 16,
                idle_timeout_secs: 60,
                stats_interval_secs: 0,
                wire_audit_file: None,
                telemetry: TelemetryConfig::default(),
                quiet: true,
                stop: Some(r_stop.clone()),
            },
            upstream: RelayUpstreamConfig::Cloak(ClientConfig {
                listen_addr: relay_addr,
                server_addr,
                psk: r_psk2,
                stun_scope: None,
                cipher_pref: CipherPref::Auto,
                dtls_decoy: true,
                dtls_min_version: DtlsMinVersion::V13Only,
                rotate_interval_secs: 0,
                rotate_max_bytes: 0,
                rotate_cooldown_secs: 60,
                workers: 1,
                max_sessions: 32,
                wan_mtu: 1488,
                udp_batch: 16,
                retry_ms: 150,
                max_retries: 8,
                keepalive_secs: 5,
                idle_timeout_secs: 60,
                stats_interval_secs: 0,
                lane_hunt: LaneHuntConfig::default(),
                telemetry: TelemetryConfig::default(),
                quiet: true,
                stop: Some(r_stop),
            }),
            hot_config_path: None,
            reload_trigger: None,
            passthrough_fallback: false,
        })
        .unwrap();
    });

    thread::sleep(Duration::from_millis(120));

    // Hop 1: proxy --client traversing lossy link -> relay -> exit
    let c_stop = Arc::clone(&stop);
    let cli_h = thread::spawn(move || {
        run_proxy_client(ProxyClientConfig {
            client: ClientConfig {
                listen_addr: socks_addr,
                server_addr: lossy_addr,
                psk: psk_leg1,
                stun_scope: Some(relay_addr.port().to_string()),
                cipher_pref: CipherPref::Auto,
                dtls_decoy: true,
                dtls_min_version: DtlsMinVersion::V13Only,
                rotate_interval_secs: 0,
                rotate_max_bytes: 0,
                rotate_cooldown_secs: 60,
                workers: 1,
                max_sessions: 32,
                wan_mtu: 1488,
                udp_batch: 16,
                retry_ms: 150,
                max_retries: 8,
                keepalive_secs: 5,
                idle_timeout_secs: 60,
                stats_interval_secs: 0,
                lane_hunt: LaneHuntConfig::default(),
                telemetry: TelemetryConfig::default(),
                quiet: true,
                stop: Some(c_stop),
            },
            socks_listen: Some(socks_addr),
            tcp_forwards: Vec::new(),
            up_bps: 100_000_000,
            down_bps: 300_000_000,
            proxy_mtu: None,
            high_bdp: false,
            hot_config_path: None,
            reload_trigger: None,
            hot_switch_timeout_secs: 0,
        })
        .unwrap();
    });

    wait_tcp_ready(socks_addr);

    let payload: Vec<u8> = (0..512 * 1024)
        .map(|i| ((i * 17 + 3) % 251) as u8)
        .collect();
    let (s, rep) = socks5_connect(socks_addr, &TargetAddr::from_socket_addr(tcp_echo_addr));
    assert_eq!(rep, 0x00);
    assert_tcp_echo_payload(s, &payload);

    stop.store(true, Ordering::Relaxed);
    stop_tcp_echo.store(true, Ordering::Relaxed);
    cli_h.join().unwrap();
    rel_h.join().unwrap();
    srv_h.join().unwrap();
    loss_h.join().unwrap();
}

#[test]
fn test_proxy_e2e_concurrent_4_streams_and_outer_mbb() {
    let (tcp_echo_addr, stop_tcp_echo) = spawn_tcp_echo_server();
    let server_port = free_udp_port();
    let socks_port = free_tcp_port();
    let server_addr: SocketAddr = format!("127.0.0.1:{}", server_port).parse().unwrap();
    let socks_addr: SocketAddr = format!("127.0.0.1:{}", socks_port).parse().unwrap();
    let psk = b"proxy-concurrent-mbb-psk".to_vec();
    let stop = Arc::new(AtomicBool::new(false));

    let s_stop = Arc::clone(&stop);
    let s_psk = psk.clone();
    let srv_h = thread::spawn(move || {
        run_proxy_server(ProxyServerConfig {
            server: ServerConfig {
                listen_addr: server_addr,
                backend_addr: server_addr,
                psk: s_psk,
                stun_scope: None,
                cipher_pref: CipherPref::Auto,
                dtls_required: true,
                dtls_min_version: DtlsMinVersion::V13Only,
                workers: 1,
                max_sessions: 32,
                wan_mtu: 1488,
                udp_batch: 32,
                idle_timeout_secs: 60,
                stats_interval_secs: 0,
                wire_audit_file: None,
                telemetry: TelemetryConfig::default(),
                quiet: true,
                stop: Some(s_stop),
            },
            max_up_bps: 1_000_000_000,
            max_down_bps: 1_000_000_000,
            acl: AclConfig {
                allow: vec![
                    AclRule::parse(&format!("127.0.0.1/32:{}", tcp_echo_addr.port())).unwrap(),
                ],
                deny: Vec::new(),
                reject_private: true,
                outbound_ipv4_only: true,
            },
            proxy_mtu: None,
            high_bdp: false,
        })
        .unwrap();
    });

    thread::sleep(Duration::from_millis(80));

    let c_stop = Arc::clone(&stop);
    let cli_h = thread::spawn(move || {
        run_proxy_client(ProxyClientConfig {
            client: ClientConfig {
                listen_addr: socks_addr,
                server_addr,
                psk,
                stun_scope: None,
                cipher_pref: CipherPref::Auto,
                dtls_decoy: true,
                dtls_min_version: DtlsMinVersion::V13Only,
                // Enable aggressive byte-budget MBB rotation (2 MiB, 0s cooldown) to verify
                // live 0ms outer 5-tuple handover while 4 inner QUIC streams transfer 8 MiB!
                rotate_interval_secs: 0,
                rotate_max_bytes: 2 * 1024 * 1024,
                rotate_cooldown_secs: 0,
                workers: 1,
                max_sessions: 32,
                wan_mtu: 1488,
                udp_batch: 32,
                retry_ms: 150,
                max_retries: 8,
                keepalive_secs: 5,
                idle_timeout_secs: 60,
                stats_interval_secs: 0,
                lane_hunt: LaneHuntConfig::default(),
                telemetry: TelemetryConfig::default(),
                quiet: true,
                stop: Some(c_stop),
            },
            socks_listen: Some(socks_addr),
            tcp_forwards: Vec::new(),
            up_bps: 1_000_000_000,
            down_bps: 1_000_000_000,
            proxy_mtu: None,
            high_bdp: false,
            hot_config_path: None,
            reload_trigger: None,
            hot_switch_timeout_secs: 0,
        })
        .unwrap();
    });

    wait_tcp_ready(socks_addr);

    let t0 = Instant::now();
    let per_stream_bytes = 2 * 1024 * 1024usize;
    let mut workers = Vec::new();
    for idx in 0..4u8 {
        workers.push(thread::spawn(move || {
            let data: Vec<u8> = (0..per_stream_bytes)
                .map(|i| ((i.wrapping_mul(29) + idx as usize * 7) % 251) as u8)
                .collect();
            let (s, rep) = socks5_connect(socks_addr, &TargetAddr::from_socket_addr(tcp_echo_addr));
            assert_eq!(rep, 0x00);
            assert_tcp_echo_payload(s, &data);
        }));
    }
    for w in workers {
        w.join().unwrap();
    }
    let dt = t0.elapsed().as_secs_f64();
    let total_bidir_mb = (per_stream_bytes * 4 * 2) as f64 / 1e6;
    eprintln!(
        "[proxy-test] 4 concurrent streams + live MBB handover: {:.1} MB bidir in {:.2}s ({:.1} Mbps)",
        total_bidir_mb,
        dt,
        total_bidir_mb * 8.0 / dt.max(0.001)
    );

    stop.store(true, Ordering::Relaxed);
    stop_tcp_echo.store(true, Ordering::Relaxed);
    cli_h.join().unwrap();
    srv_h.join().unwrap();
}

#[test]
fn test_proxy_reverse_direct_e2e_socks5_udp_forward_mbb_and_reconnect() {
    let (tcp_echo_addr, stop_tcp_echo) = spawn_tcp_echo_server();
    let (blocked_tcp_addr, stop_blocked) = spawn_tcp_echo_server();
    let (udp_echo_addr, stop_udp_echo) = spawn_udp_echo_server();

    let entry_udp_port = free_udp_port();
    let socks_port = free_tcp_port();
    let fwd_port = free_tcp_port();
    let entry_addr: SocketAddr = format!("127.0.0.1:{}", entry_udp_port).parse().unwrap();
    let socks_addr: SocketAddr = format!("127.0.0.1:{}", socks_port).parse().unwrap();
    let fwd_addr: SocketAddr = format!("127.0.0.1:{}", fwd_port).parse().unwrap();
    let psk = b"proxy-rev-direct-psk-001".to_vec();

    let entry_stop = Arc::new(AtomicBool::new(false));
    let e_stop = Arc::clone(&entry_stop);
    let e_psk = psk.clone();
    let entry_h = thread::spawn(move || {
        run_proxy_client_reverse(ReverseProxyClientConfig {
            server: ServerConfig {
                listen_addr: entry_addr,
                backend_addr: entry_addr,
                psk: e_psk,
                stun_scope: None,
                cipher_pref: CipherPref::Auto,
                dtls_required: true,
                dtls_min_version: DtlsMinVersion::V13Only,
                workers: 1,
                max_sessions: 32,
                wan_mtu: 1488,
                udp_batch: 16,
                idle_timeout_secs: 60,
                stats_interval_secs: 0,
                wire_audit_file: None,
                telemetry: TelemetryConfig::default(),
                quiet: true,
                stop: Some(e_stop),
            },
            socks_listen: Some(socks_addr),
            tcp_forwards: vec![
                parse_tcp_forward_rule(&format!("{}={}", fwd_addr, tcp_echo_addr)).unwrap(),
            ],
            up_bps: 500_000_000,
            down_bps: 500_000_000,
            proxy_mtu: None,
            high_bdp: false,
        })
        .unwrap();
    });

    wait_tcp_ready(socks_addr);

    let spawn_exit = |agent_stop: Arc<AtomicBool>, rotate_bytes: u64| {
        let a_psk = psk.clone();
        thread::spawn(move || {
            run_proxy_server_reverse(ReverseProxyServerConfig {
                client: ClientConfig {
                    listen_addr: entry_addr,
                    server_addr: entry_addr,
                    psk: a_psk,
                    stun_scope: None,
                    cipher_pref: CipherPref::Auto,
                    dtls_decoy: true,
                    dtls_min_version: DtlsMinVersion::V13Only,
                    rotate_interval_secs: 0,
                    rotate_max_bytes: rotate_bytes,
                    rotate_cooldown_secs: 0,
                    workers: 1,
                    max_sessions: 32,
                    wan_mtu: 1488,
                    udp_batch: 16,
                    retry_ms: 100,
                    max_retries: 8,
                    keepalive_secs: 5,
                    idle_timeout_secs: 60,
                    stats_interval_secs: 0,
                    lane_hunt: LaneHuntConfig::default(),
                    telemetry: TelemetryConfig::default(),
                    quiet: true,
                    stop: Some(agent_stop),
                },
                max_up_bps: 500_000_000,
                max_down_bps: 500_000_000,
                acl: AclConfig {
                    allow: vec![
                        AclRule::parse(&format!("127.0.0.1/32:{}", tcp_echo_addr.port())).unwrap(),
                        AclRule::parse(&format!("127.0.0.1/32:{}", udp_echo_addr.port())).unwrap(),
                    ],
                    deny: Vec::new(),
                    reject_private: true,
                    outbound_ipv4_only: true,
                },
                proxy_mtu: None,
                high_bdp: false,
            })
            .unwrap();
        })
    };

    // Exit Agent #1 with aggressive 1 MiB MBB byte-budget rotation
    let agent1_stop = Arc::new(AtomicBool::new(false));
    let agent1_h = spawn_exit(Arc::clone(&agent1_stop), 1024 * 1024);

    // 1) SOCKS5 TCP echo + ACL check
    let (s_ok, rep_ok) = socks5_connect(socks_addr, &TargetAddr::from_socket_addr(tcp_echo_addr));
    assert_eq!(rep_ok, 0x00);
    assert_tcp_echo_payload(s_ok, &vec![0x5Au8; 256 * 1024]);

    let (_s_deny, rep_deny) =
        socks5_connect(socks_addr, &TargetAddr::from_socket_addr(blocked_tcp_addr));
    assert_eq!(
        rep_deny, 0x02,
        "reverse exit ACL must reject disallowed private target"
    );

    // 2) --tcp-forward L4 echo
    let fwd_s = TcpStream::connect(fwd_addr).unwrap();
    fwd_s.set_nodelay(true).unwrap();
    fwd_s
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    assert_tcp_echo_payload(fwd_s, &vec![0xA5u8; 256 * 1024]);

    // 3) SOCKS5 UDP ASSOCIATE (small + 2000B fragmented datagram)
    {
        let mut ctrl = TcpStream::connect(socks_addr).unwrap();
        ctrl.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        ctrl.write_all(&[0x05, 0x01, 0x00]).unwrap();
        let mut g = [0u8; 2];
        ctrl.read_exact(&mut g).unwrap();
        assert_eq!(g, [0x05, 0x00]);
        ctrl.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .unwrap();
        let mut rep = [0u8; 10];
        ctrl.read_exact(&mut rep).unwrap();
        assert_eq!(&rep[..4], &[0x05, 0x00, 0x00, 0x01]);
        let relay_udp = SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(rep[4], rep[5], rep[6], rep[7])),
            u16::from_be_bytes([rep[8], rep[9]]),
        );
        let cli_udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        cli_udp
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        for payload in [b"rev-udp-hello".to_vec(), vec![0x3Cu8; 2000]] {
            let mut pkt = vec![0u8, 0, 0];
            TargetAddr::from_socket_addr(udp_echo_addr).encode(&mut pkt);
            pkt.extend_from_slice(&payload);
            cli_udp.send_to(&pkt, relay_udp).unwrap();
            let mut rbuf = [0u8; 4096];
            let (rn, _) = cli_udp.recv_from(&mut rbuf).unwrap();
            assert_eq!(&rbuf[10..rn], &payload[..]);
        }
    }

    // 4) 4 concurrent streams x 1 MiB to trigger live 0ms outer MBB from NAT exit side!
    let mut workers = Vec::new();
    for idx in 0..4u8 {
        workers.push(thread::spawn(move || {
            let data: Vec<u8> = (0usize..1024 * 1024)
                .map(|i| ((i.wrapping_mul(17) + idx as usize * 13) % 251) as u8)
                .collect();
            let (s, rep) = socks5_connect(socks_addr, &TargetAddr::from_socket_addr(tcp_echo_addr));
            assert_eq!(rep, 0x00);
            assert_tcp_echo_payload(s, &data);
        }));
    }
    for w in workers {
        w.join().unwrap();
    }

    // 5) Kill Exit Agent #1 and start fresh Exit Agent #2 -> verify seamless auto-reattach!
    agent1_stop.store(true, Ordering::Relaxed);
    agent1_h.join().unwrap();

    let agent2_stop = Arc::new(AtomicBool::new(false));
    let agent2_h = spawn_exit(Arc::clone(&agent2_stop), 0);
    thread::sleep(Duration::from_millis(200));

    let (s_after, rep_after) =
        socks5_connect(socks_addr, &TargetAddr::from_socket_addr(tcp_echo_addr));
    assert_eq!(rep_after, 0x00);
    assert_tcp_echo_payload(s_after, &vec![0x77u8; 128 * 1024]);

    agent2_stop.store(true, Ordering::Relaxed);
    entry_stop.store(true, Ordering::Relaxed);
    stop_tcp_echo.store(true, Ordering::Relaxed);
    stop_blocked.store(true, Ordering::Relaxed);
    stop_udp_echo.store(true, Ordering::Relaxed);
    agent2_h.join().unwrap();
    entry_h.join().unwrap();
}

#[test]
fn test_proxy_reverse_3hop_nat_to_nat_via_relay_reverse() {
    let (tcp_echo_addr, stop_tcp_echo) = spawn_tcp_echo_server();
    let (blocked_tcp_addr, stop_blocked) = spawn_tcp_echo_server();
    let (udp_echo_addr, stop_udp_echo) = spawn_udp_echo_server();

    let relay_in_addr: SocketAddr = format!("127.0.0.1:{}", free_udp_port()).parse().unwrap();
    let relay_rev_addr: SocketAddr = format!("127.0.0.1:{}", free_udp_port()).parse().unwrap();
    let socks_addr: SocketAddr = format!("127.0.0.1:{}", free_tcp_port()).parse().unwrap();
    let fwd_addr: SocketAddr = format!("127.0.0.1:{}", free_tcp_port()).parse().unwrap();

    let psk_leg1 = b"nat-client-to-relay-psk-001".to_vec();
    let psk_leg2 = b"nat-exit-to-relay-psk-002".to_vec();
    let stop = Arc::new(AtomicBool::new(false));

    // Hop 2 (center): Public VPS running `relay --upstream-mode reverse`
    let r_stop = Arc::clone(&stop);
    let r_psk1 = psk_leg1.clone();
    let r_psk2 = psk_leg2.clone();
    let relay_h = thread::spawn(move || {
        run_relay(RelayConfig {
            ingress: ServerConfig {
                listen_addr: relay_in_addr,
                backend_addr: relay_rev_addr,
                psk: r_psk1,
                stun_scope: None,
                cipher_pref: CipherPref::Auto,
                dtls_required: true,
                dtls_min_version: DtlsMinVersion::V13Only,
                workers: 1,
                max_sessions: 32,
                wan_mtu: 1488,
                udp_batch: 16,
                idle_timeout_secs: 60,
                stats_interval_secs: 0,
                wire_audit_file: None,
                telemetry: TelemetryConfig::default(),
                quiet: true,
                stop: Some(Arc::clone(&r_stop)),
            },
            upstream: RelayUpstreamConfig::Reverse(ServerConfig {
                listen_addr: relay_rev_addr,
                backend_addr: relay_in_addr,
                psk: r_psk2,
                stun_scope: None,
                cipher_pref: CipherPref::Auto,
                dtls_required: true,
                dtls_min_version: DtlsMinVersion::V13Only,
                workers: 1,
                max_sessions: 32,
                wan_mtu: 1488,
                udp_batch: 16,
                idle_timeout_secs: 60,
                stats_interval_secs: 0,
                wire_audit_file: None,
                telemetry: TelemetryConfig::default(),
                quiet: true,
                stop: Some(r_stop),
            }),
            hot_config_path: None,
            reload_trigger: None,
            passthrough_fallback: false,
        })
        .unwrap();
    });

    thread::sleep(Duration::from_millis(80));

    // Hop 3 (NAT B exit): `proxy --server --reverse` dialing relay's reverse listener
    let s_stop = Arc::clone(&stop);
    let s_psk = psk_leg2;
    let exit_h = thread::spawn(move || {
        run_proxy_server_reverse(ReverseProxyServerConfig {
            client: ClientConfig {
                listen_addr: relay_rev_addr,
                server_addr: relay_rev_addr,
                psk: s_psk,
                stun_scope: None,
                cipher_pref: CipherPref::Auto,
                dtls_decoy: true,
                dtls_min_version: DtlsMinVersion::V13Only,
                rotate_interval_secs: 0,
                rotate_max_bytes: 0,
                rotate_cooldown_secs: 60,
                workers: 1,
                max_sessions: 32,
                wan_mtu: 1488,
                udp_batch: 16,
                retry_ms: 100,
                max_retries: 8,
                keepalive_secs: 5,
                idle_timeout_secs: 60,
                stats_interval_secs: 0,
                lane_hunt: LaneHuntConfig::default(),
                telemetry: TelemetryConfig::default(),
                quiet: true,
                stop: Some(s_stop),
            },
            max_up_bps: 500_000_000,
            max_down_bps: 500_000_000,
            acl: AclConfig {
                allow: vec![
                    AclRule::parse(&format!("127.0.0.1/32:{}", tcp_echo_addr.port())).unwrap(),
                    AclRule::parse(&format!("127.0.0.1/32:{}", udp_echo_addr.port())).unwrap(),
                ],
                deny: Vec::new(),
                reject_private: true,
                outbound_ipv4_only: true,
            },
            proxy_mtu: None,
            high_bdp: false,
        })
        .unwrap();
    });

    thread::sleep(Duration::from_millis(120));

    // Hop 1 (NAT A client): `proxy --client` dialing relay's ingress listener
    let c_stop = Arc::clone(&stop);
    let c_psk = psk_leg1;
    let cli_h = thread::spawn(move || {
        run_proxy_client(ProxyClientConfig {
            client: ClientConfig {
                listen_addr: socks_addr,
                server_addr: relay_in_addr,
                psk: c_psk,
                stun_scope: None,
                cipher_pref: CipherPref::Auto,
                dtls_decoy: true,
                dtls_min_version: DtlsMinVersion::V13Only,
                rotate_interval_secs: 0,
                rotate_max_bytes: 0,
                rotate_cooldown_secs: 60,
                workers: 1,
                max_sessions: 32,
                wan_mtu: 1488,
                udp_batch: 16,
                retry_ms: 100,
                max_retries: 8,
                keepalive_secs: 5,
                idle_timeout_secs: 60,
                stats_interval_secs: 0,
                lane_hunt: LaneHuntConfig::default(),
                telemetry: TelemetryConfig::default(),
                quiet: true,
                stop: Some(c_stop),
            },
            socks_listen: Some(socks_addr),
            tcp_forwards: vec![
                parse_tcp_forward_rule(&format!("{}={}", fwd_addr, tcp_echo_addr)).unwrap(),
            ],
            up_bps: 500_000_000,
            down_bps: 500_000_000,
            proxy_mtu: None,
            high_bdp: false,
            hot_config_path: None,
            reload_trigger: None,
            hot_switch_timeout_secs: 0,
        })
        .unwrap();
    });

    wait_tcp_ready(socks_addr);

    // 1) SOCKS5 TCP 1 MiB echo through NAT A -> VPS relay-reverse <- NAT B
    let payload: Vec<u8> = (0..1024 * 1024)
        .map(|i| ((i * 19 + 3) % 251) as u8)
        .collect();
    let (s_ok, rep_ok) = socks5_connect(socks_addr, &TargetAddr::from_socket_addr(tcp_echo_addr));
    assert_eq!(rep_ok, 0x00);
    assert_tcp_echo_payload(s_ok, &payload);

    // 2) ACL denial on NAT B exit
    let (_s_deny, rep_deny) =
        socks5_connect(socks_addr, &TargetAddr::from_socket_addr(blocked_tcp_addr));
    assert_eq!(rep_deny, 0x02);

    // 3) --tcp-forward L4 TCP through 3-hop reverse relay
    let fwd_s = TcpStream::connect(fwd_addr).unwrap();
    fwd_s.set_nodelay(true).unwrap();
    fwd_s
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    assert_tcp_echo_payload(fwd_s, &vec![0x42u8; 256 * 1024]);

    // 4) SOCKS5 UDP ASSOCIATE through 3-hop reverse relay
    {
        let mut ctrl = TcpStream::connect(socks_addr).unwrap();
        ctrl.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        ctrl.write_all(&[0x05, 0x01, 0x00]).unwrap();
        let mut g = [0u8; 2];
        ctrl.read_exact(&mut g).unwrap();
        assert_eq!(g, [0x05, 0x00]);
        ctrl.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .unwrap();
        let mut rep = [0u8; 10];
        ctrl.read_exact(&mut rep).unwrap();
        assert_eq!(&rep[..4], &[0x05, 0x00, 0x00, 0x01]);
        let relay_udp = SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(rep[4], rep[5], rep[6], rep[7])),
            u16::from_be_bytes([rep[8], rep[9]]),
        );
        let cli_udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        cli_udp
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut pkt = vec![0u8, 0, 0];
        TargetAddr::from_socket_addr(udp_echo_addr).encode(&mut pkt);
        pkt.extend_from_slice(b"nat-to-nat-3hop-udp-ok");
        cli_udp.send_to(&pkt, relay_udp).unwrap();
        let mut rbuf = [0u8; 2048];
        let (rn, _) = cli_udp.recv_from(&mut rbuf).unwrap();
        assert_eq!(&rbuf[10..rn], b"nat-to-nat-3hop-udp-ok");
    }

    stop.store(true, Ordering::Relaxed);
    stop_tcp_echo.store(true, Ordering::Relaxed);
    stop_blocked.store(true, Ordering::Relaxed);
    stop_udp_echo.store(true, Ordering::Relaxed);
    cli_h.join().unwrap();
    exit_h.join().unwrap();
    relay_h.join().unwrap();
}

/// v0.7 P0-2 regression test:
/// 1) With short `idle_timeout_secs = 2`, an idle SOCKS5 TCP connection held silent for 3.2s MUST
///    stay alive (both existing TCP stream AND new SOCKS5 connections succeed without QUIC keepalive beacons!).
/// 2) When `proxy --server` restarts on the same port (tearing down the outer Cloak tunnel),
///    forward `proxy --client` MUST immediately reset its inner QUIC connection instead of
///    permanently deadlocking new SOCKS5 dials!
#[test]
fn test_proxy_v70_idle_timeout_survival_and_server_restart_quic_reset() {
    let psk = b"proxy-v70-p0-2-idle-and-restart-psk".to_vec();
    let (tcp_echo_addr, stop_tcp_echo) = spawn_tcp_echo_server();
    let server_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), free_udp_port());
    let socks_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), free_tcp_port());

    let stop_cli = Arc::new(AtomicBool::new(false));
    let stop_srv1 = Arc::new(AtomicBool::new(false));

    let spawn_srv = |stop_flag: Arc<AtomicBool>| {
        let s_psk = psk.clone();
        thread::spawn(move || {
            run_proxy_server(ProxyServerConfig {
                server: ServerConfig {
                    listen_addr: server_addr,
                    backend_addr: server_addr,
                    psk: s_psk,
                    stun_scope: None,
                    cipher_pref: CipherPref::Auto,
                    dtls_required: true,
                    dtls_min_version: DtlsMinVersion::V13Only,
                    workers: 1,
                    max_sessions: 32,
                    wan_mtu: 1488,
                    udp_batch: 0,
                    idle_timeout_secs: 2,
                    stats_interval_secs: 0,
                    wire_audit_file: None,
                    telemetry: TelemetryConfig::default(),
                    quiet: true,
                    stop: Some(stop_flag),
                },
                max_up_bps: 300_000_000,
                max_down_bps: 300_000_000,
                acl: AclConfig {
                    allow: vec![
                        AclRule::parse(&format!("127.0.0.1/32:{}", tcp_echo_addr.port())).unwrap(),
                    ],
                    deny: Vec::new(),
                    reject_private: true,
                    outbound_ipv4_only: true,
                },
                proxy_mtu: None,
                high_bdp: false,
            })
            .unwrap();
        })
    };

    let srv1_h = spawn_srv(Arc::clone(&stop_srv1));
    let cli_stop = Arc::clone(&stop_cli);
    let c_psk = psk.clone();
    let cli_h = thread::spawn(move || {
        run_proxy_client(ProxyClientConfig {
            client: ClientConfig {
                listen_addr: socks_addr,
                server_addr,
                psk: c_psk,
                stun_scope: None,
                cipher_pref: CipherPref::Auto,
                dtls_decoy: true,
                dtls_min_version: DtlsMinVersion::V13Only,
                rotate_interval_secs: 0,
                rotate_max_bytes: 0,
                rotate_cooldown_secs: 60,
                workers: 1,
                max_sessions: 32,
                wan_mtu: 1488,
                udp_batch: 0,
                retry_ms: 150,
                max_retries: 8,
                keepalive_secs: 1,
                idle_timeout_secs: 2,
                stats_interval_secs: 0,
                lane_hunt: LaneHuntConfig::default(),
                telemetry: TelemetryConfig::default(),
                quiet: true,
                stop: Some(cli_stop),
            },
            socks_listen: Some(socks_addr),
            tcp_forwards: Vec::new(),
            up_bps: 100_000_000,
            down_bps: 300_000_000,
            proxy_mtu: None,
            high_bdp: false,
            hot_config_path: None,
            reload_trigger: None,
            hot_switch_timeout_secs: 0,
        })
        .unwrap();
    });

    wait_tcp_ready(socks_addr);

    // 1. Open SOCKS5 TCP stream #1, exchange data, then stay 100% silent for 3.2s (> idle_timeout=2s!)
    let (mut s1, rep1) = socks5_connect(socks_addr, &TargetAddr::from_socket_addr(tcp_echo_addr));
    assert_eq!(rep1, 0x00);
    s1.write_all(b"BEFORE_IDLE_OK").unwrap();
    let mut rb = [0u8; 64];
    s1.read_exact(&mut rb[..14]).unwrap();
    assert_eq!(&rb[..14], b"BEFORE_IDLE_OK");

    thread::sleep(Duration::from_millis(3200));

    // Existing idle TCP flow MUST survive untouched!
    s1.write_all(b"AFTER_IDLE_ALIVE").unwrap();
    s1.read_exact(&mut rb[..16]).unwrap();
    assert_eq!(
        &rb[..16],
        b"AFTER_IDLE_ALIVE",
        "Idle embedded proxy TCP flow MUST survive past idle_timeout_secs!"
    );
    drop(s1);

    // Brand-new SOCKS5 connection after idle MUST also succeed!
    let (s2, rep2) = socks5_connect(socks_addr, &TargetAddr::from_socket_addr(tcp_echo_addr));
    assert_eq!(rep2, 0x00);
    assert_tcp_echo_payload(s2, &vec![0x5Au8; 64 * 1024]);

    // 2. Restart proxy --server (graceful BYE + close_notify -> outer tunnel disconnect)
    stop_srv1.store(true, Ordering::SeqCst);
    srv1_h.join().unwrap();
    let stop_srv2 = Arc::new(AtomicBool::new(false));
    let srv2_h = spawn_srv(Arc::clone(&stop_srv2));

    // Forward proxy --client MUST reset inner QUIC and serve new SOCKS5 dials cleanly!
    let deadline = Instant::now() + Duration::from_secs(6);
    let mut recovered = false;
    while Instant::now() < deadline {
        if let Ok(mut s3) = TcpStream::connect_timeout(&socks_addr, Duration::from_secs(1)) {
            let _ = s3.set_read_timeout(Some(Duration::from_secs(2)));
            let _ = s3.set_write_timeout(Some(Duration::from_secs(2)));
            if s3.write_all(&[0x05, 0x01, 0x00]).is_ok() {
                let mut g = [0u8; 2];
                if s3.read_exact(&mut g).is_ok() && g == [0x05, 0x00] {
                    let mut req = vec![0x05, 0x01, 0x00];
                    TargetAddr::from_socket_addr(tcp_echo_addr).encode(&mut req);
                    if s3.write_all(&req).is_ok() {
                        let mut rep = [0u8; 10];
                        if s3.read_exact(&mut rep).is_ok()
                            && rep[1] == 0x00
                            && s3.write_all(b"POST_RESTART_OK").is_ok()
                            && s3.read_exact(&mut rb[..15]).is_ok()
                            && &rb[..15] == b"POST_RESTART_OK"
                        {
                            recovered = true;
                            break;
                        }
                    }
                }
            }
        }
        thread::sleep(Duration::from_millis(150));
    }
    assert!(
        recovered,
        "Forward proxy client MUST reset inner QUIC and recover SOCKS5 after server restart!"
    );

    stop_cli.store(true, Ordering::SeqCst);
    stop_srv2.store(true, Ordering::SeqCst);
    stop_tcp_echo.store(true, Ordering::SeqCst);
    cli_h.join().unwrap();
    srv2_h.join().unwrap();
}

#[test]
fn test_proxy_client_hot_switch_mbb_zero_drop_and_rollback() {
    let (echo1_addr, stop_e1) = spawn_tcp_echo_server();
    let (echo2_addr, stop_e2) = spawn_tcp_echo_server();

    let srv1_addr: SocketAddr = format!("127.0.0.1:{}", free_udp_port()).parse().unwrap();
    let srv2_addr: SocketAddr = format!("127.0.0.1:{}", free_udp_port()).parse().unwrap();
    let dead_port = free_udp_port();
    let socks_addr: SocketAddr = format!("127.0.0.1:{}", free_tcp_port()).parse().unwrap();

    let psk1 = b"hot-mbb-exit-1-psk".to_vec();
    let psk2 = b"hot-mbb-exit-2-psk".to_vec();
    let stop = Arc::new(AtomicBool::new(false));
    let reload_trigger = Arc::new(AtomicBool::new(false));

    let hot_file = std::env::temp_dir().join(format!(
        "webrtc-cloak-proxy-hot-{}-{}.conf",
        std::process::id(),
        free_udp_port()
    ));

    // Exit 1 ONLY allows echo1_addr; Exit 2 ONLY allows echo2_addr (proves which exit each stream used!)
    let spawn_exit =
        |listen: SocketAddr, psk: Vec<u8>, allowed: SocketAddr, st: Arc<AtomicBool>| {
            thread::spawn(move || {
                run_proxy_server(ProxyServerConfig {
                    server: ServerConfig {
                        listen_addr: listen,
                        backend_addr: listen,
                        psk,
                        stun_scope: None,
                        cipher_pref: CipherPref::Auto,
                        dtls_required: true,
                        dtls_min_version: DtlsMinVersion::V13Only,
                        workers: 1,
                        max_sessions: 32,
                        wan_mtu: 1488,
                        udp_batch: 16,
                        idle_timeout_secs: 60,
                        stats_interval_secs: 0,
                        wire_audit_file: None,
                        telemetry: TelemetryConfig::default(),
                        quiet: true,
                        stop: Some(st),
                    },
                    max_up_bps: 500_000_000,
                    max_down_bps: 500_000_000,
                    acl: AclConfig {
                        allow: vec![
                            AclRule::parse(&format!("127.0.0.1/32:{}", allowed.port())).unwrap()
                        ],
                        deny: Vec::new(),
                        reject_private: true,
                        outbound_ipv4_only: true,
                    },
                    proxy_mtu: None,
                    high_bdp: false,
                })
                .unwrap();
            })
        };

    let srv1_h = spawn_exit(srv1_addr, psk1.clone(), echo1_addr, Arc::clone(&stop));
    let srv2_h = spawn_exit(srv2_addr, psk2.clone(), echo2_addr, Arc::clone(&stop));
    thread::sleep(Duration::from_millis(80));

    let cli_h = {
        let st = Arc::clone(&stop);
        let trig = Arc::clone(&reload_trigger);
        let hf = hot_file.to_string_lossy().to_string();
        thread::spawn(move || {
            run_proxy_client(ProxyClientConfig {
                client: ClientConfig {
                    listen_addr: socks_addr,
                    server_addr: srv1_addr,
                    psk: psk1,
                    stun_scope: None,
                    cipher_pref: CipherPref::Auto,
                    dtls_decoy: true,
                    dtls_min_version: DtlsMinVersion::V13Only,
                    rotate_interval_secs: 0,
                    rotate_max_bytes: 0,
                    rotate_cooldown_secs: 60,
                    workers: 1,
                    max_sessions: 32,
                    wan_mtu: 1488,
                    udp_batch: 16,
                    retry_ms: 100,
                    max_retries: 6,
                    keepalive_secs: 5,
                    idle_timeout_secs: 60,
                    stats_interval_secs: 0,
                    lane_hunt: LaneHuntConfig::default(),
                    telemetry: TelemetryConfig::default(),
                    quiet: true,
                    stop: Some(st),
                },
                socks_listen: Some(socks_addr),
                tcp_forwards: Vec::new(),
                up_bps: 100_000_000,
                down_bps: 300_000_000,
                proxy_mtu: None,
                high_bdp: false,
                hot_config_path: Some(hf),
                reload_trigger: Some(trig),
                hot_switch_timeout_secs: 2,
            })
            .unwrap();
        })
    };

    wait_tcp_ready(socks_addr);

    // 1) Open an active TCP stream on Exit 1 BEFORE hot-switch
    let (mut s_old, rep_old) =
        socks5_connect(socks_addr, &TargetAddr::from_socket_addr(echo1_addr));
    assert_eq!(rep_old, 0x00, "initial Exit 1 dial must succeed");
    s_old.write_all(b"PRE_SWITCH_OK").unwrap();
    let mut rb = [0u8; 32];
    s_old.read_exact(&mut rb[..13]).unwrap();
    assert_eq!(&rb[..13], b"PRE_SWITCH_OK");

    // Verify Exit 1 rejects echo2 before switch
    let (_s_deny, rep_deny) = socks5_connect(socks_addr, &TargetAddr::from_socket_addr(echo2_addr));
    assert_eq!(rep_deny, 0x02, "Exit 1 must deny echo2 before hot-switch");

    // 2) Trigger Make-Before-Break hot-switch from Exit 1 -> Exit 2 (different port + different PSK + new bandwidth + high_bdp=true)
    std::fs::write(
        &hot_file,
        format!(
            "server_host=127.0.0.1\nserver_port={}\npsk={}\nup=150Mbps\ndown=450Mbps\nproxy_high_bdp=true\n",
            srv2_addr.port(),
            String::from_utf8_lossy(&psk2)
        ),
    )
    .unwrap();
    reload_trigger.store(true, Ordering::SeqCst);

    // Wait for standby promotion: new SOCKS5 dial to echo2 MUST succeed (proving Exit 2 is now primary!)
    let dl = Instant::now() + Duration::from_secs(5);
    let mut switched = false;
    while Instant::now() < dl {
        let (s_new, rep_new) =
            socks5_connect(socks_addr, &TargetAddr::from_socket_addr(echo2_addr));
        if rep_new == 0x00 {
            assert_tcp_echo_payload(s_new, &vec![0x66u8; 256 * 1024]);
            switched = true;
            break;
        }
        thread::sleep(Duration::from_millis(80));
    }
    assert!(switched, "proxy --client failed to hot-switch to Exit 2!");

    // 3) CRITICAL ZERO-DROP PROOF: The in-flight stream `s_old` opened BEFORE hot-switch MUST still
    // finish transferring 512 KiB cleanly on the draining Exit 1 tunnel with 0 errors!
    let drain_payload: Vec<u8> = (0..512 * 1024)
        .map(|i| ((i * 23 + 5) % 251) as u8)
        .collect();
    assert_tcp_echo_payload(s_old, &drain_payload);

    // 4) ROLLBACK PROOF: Hot-switch to an unreachable server port -> standby MUST time out (2s)
    // and auto-rollback cleanly while Exit 2 keeps serving live traffic without interruption!
    std::fs::write(
        &hot_file,
        format!(
            "server_host=127.0.0.1\nserver_port={}\npsk=wrong-unreachable-psk\n",
            dead_port
        ),
    )
    .unwrap();
    reload_trigger.store(true, Ordering::SeqCst);

    // Even DURING the failed standby attempt and AFTER its 2s rollback timeout, Exit 2 stays 100% healthy!
    for round in 0..3 {
        let (s_alive, rep_alive) =
            socks5_connect(socks_addr, &TargetAddr::from_socket_addr(echo2_addr));
        assert_eq!(
            rep_alive, 0x00,
            "Active Exit 2 tunnel must stay alive during/after failed hot-switch rollback (round {})",
            round
        );
        assert_tcp_echo_payload(s_alive, &vec![0x33u8; 64 * 1024]);
        thread::sleep(Duration::from_millis(900));
    }

    stop.store(true, Ordering::SeqCst);
    stop_e1.store(true, Ordering::SeqCst);
    stop_e2.store(true, Ordering::SeqCst);
    cli_h.join().unwrap();
    srv1_h.join().unwrap();
    srv2_h.join().unwrap();
    let _ = std::fs::remove_file(&hot_file);
}

#[test]
fn test_proxy_high_bdp_windows_brutal_and_e2e_readahead() {
    // 1) Default mode keeps lightweight router-friendly windows
    let w_def = compute_proxy_quic_windows(false, 500_000_000);
    assert_eq!(w_def.stream_recv_window, DEFAULT_STREAM_RECV_WINDOW);
    assert_eq!(w_def.conn_send_window, DEFAULT_CONN_SEND_WINDOW);
    assert_eq!(w_def.conn_recv_window, DEFAULT_CONN_RECV_WINDOW);

    // 2) High-BDP opt-in scales connection windows for multi-stream BDP while capping per-stream
    //    window to MAX_SAFE_STREAM_RECV_WINDOW (6 MiB) to keep high single-stream throughput & safety.
    let mib = 1024 * 1024;
    let w_100 = compute_proxy_quic_windows(true, 100_000_000);
    assert_eq!(w_100.stream_recv_window, 5 * mib as u32);
    assert_eq!(w_100.conn_send_window, 64 * mib);
    assert_eq!(w_100.conn_recv_window, 64 * mib as u32);

    let w_500 = compute_proxy_quic_windows(true, 500_000_000);
    assert_eq!(w_500.stream_recv_window, MAX_SAFE_STREAM_RECV_WINDOW);
    assert_eq!(w_500.conn_send_window, 64 * mib);
    assert_eq!(w_500.conn_recv_window, 72 * mib as u32);

    // 3) High-BDP Brutal gives 1.12x CWND headroom over default 1.00x
    let now = Instant::now();
    let c_def = Arc::new(BrutalConfig::new(50_000_000)).build(now, 1200);
    let c_hi = Arc::new(BrutalConfig::new(50_000_000).with_high_bdp(true)).build(now, 1200);
    let ratio = c_hi.window() as f64 / c_def.window() as f64;
    assert!(
        (1.10..=1.14).contains(&ratio),
        "expected ~1.12x high-BDP CWND gain, got {:.3}",
        ratio
    );

    // 4) Full E2E with high_bdp=true on both client & server (exercises 64KiB userspace read-ahead
    //    sliced on video-frame boundaries across 4 concurrent multi-MiB streams)
    let (tcp_echo_addr, stop_tcp_echo) = spawn_tcp_echo_server();
    let server_addr: SocketAddr = format!("127.0.0.1:{}", free_udp_port()).parse().unwrap();
    let socks_addr: SocketAddr = format!("127.0.0.1:{}", free_tcp_port()).parse().unwrap();
    let psk = b"proxy-high-bdp-e2e-psk".to_vec();
    let stop = Arc::new(AtomicBool::new(false));

    let s_stop = Arc::clone(&stop);
    let s_psk = psk.clone();
    let srv_h = thread::spawn(move || {
        run_proxy_server(ProxyServerConfig {
            server: ServerConfig {
                listen_addr: server_addr,
                backend_addr: server_addr,
                psk: s_psk,
                stun_scope: None,
                cipher_pref: CipherPref::Auto,
                dtls_required: true,
                dtls_min_version: DtlsMinVersion::V13Only,
                workers: 1,
                max_sessions: 32,
                wan_mtu: 1488,
                udp_batch: 32,
                idle_timeout_secs: 60,
                stats_interval_secs: 0,
                wire_audit_file: None,
                telemetry: TelemetryConfig::default(),
                quiet: true,
                stop: Some(s_stop),
            },
            max_up_bps: 500_000_000,
            max_down_bps: 500_000_000,
            acl: AclConfig {
                allow: vec![
                    AclRule::parse(&format!("127.0.0.1/32:{}", tcp_echo_addr.port())).unwrap(),
                ],
                deny: Vec::new(),
                reject_private: true,
                outbound_ipv4_only: true,
            },
            proxy_mtu: None,
            high_bdp: true,
        })
        .unwrap();
    });

    thread::sleep(Duration::from_millis(80));

    let c_stop = Arc::clone(&stop);
    let cli_h = thread::spawn(move || {
        run_proxy_client(ProxyClientConfig {
            client: ClientConfig {
                listen_addr: socks_addr,
                server_addr,
                psk,
                stun_scope: None,
                cipher_pref: CipherPref::Auto,
                dtls_decoy: true,
                dtls_min_version: DtlsMinVersion::V13Only,
                rotate_interval_secs: 0,
                rotate_max_bytes: 0,
                rotate_cooldown_secs: 60,
                workers: 1,
                max_sessions: 32,
                wan_mtu: 1488,
                udp_batch: 32,
                retry_ms: 150,
                max_retries: 8,
                keepalive_secs: 5,
                idle_timeout_secs: 60,
                stats_interval_secs: 0,
                lane_hunt: LaneHuntConfig::default(),
                telemetry: TelemetryConfig::default(),
                quiet: true,
                stop: Some(c_stop),
            },
            socks_listen: Some(socks_addr),
            tcp_forwards: Vec::new(),
            up_bps: 200_000_000,
            down_bps: 500_000_000,
            proxy_mtu: None,
            high_bdp: true,
            hot_config_path: None,
            reload_trigger: None,
            hot_switch_timeout_secs: 0,
        })
        .unwrap();
    });

    wait_tcp_ready(socks_addr);

    let mut workers = Vec::new();
    for idx in 0..4u8 {
        workers.push(thread::spawn(move || {
            // Non-64KiB-multiple payload (1.5 MiB + 137 bytes) exercises tail & cache boundary handling
            let data: Vec<u8> = (0usize..(1536 * 1024 + 137))
                .map(|i| ((i.wrapping_mul(37) + idx as usize * 11) % 251) as u8)
                .collect();
            let (s, rep) = socks5_connect(socks_addr, &TargetAddr::from_socket_addr(tcp_echo_addr));
            assert_eq!(rep, 0x00);
            assert_tcp_echo_payload(s, &data);
        }));
    }
    for w in workers {
        w.join().unwrap();
    }

    stop.store(true, Ordering::Relaxed);
    stop_tcp_echo.store(true, Ordering::Relaxed);
    cli_h.join().unwrap();
    srv_h.join().unwrap();
}

/// 回归压测：验证单条内层 QUIC 连接在经历 >1200 次异常断流/ACL 拒连/提前 RESET/对端秒断后，
/// 服务端与客户端双向流 `1024` 并发配额（`MAX_STREAMS`）零泄漏，后续新建 TCP 仍秒通！
#[test]
fn test_proxy_quic_bidi_stream_quota_no_leak_over_1200_aborts_and_acl_denials() {
    let psk = b"proxy-quic-stream-quota-no-leak-psk".to_vec();
    let (tcp_echo_addr, stop_tcp_echo) = spawn_tcp_echo_server();
    let (blocked_addr, stop_blocked) = spawn_tcp_echo_server();

    // 额外起一个接受后立刻硬关闭（模拟远端秒断/写入异常）的 TCP 目标
    let rst_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let rst_addr = rst_listener.local_addr().unwrap();
    rst_listener.set_nonblocking(true).unwrap();
    let stop_rst = Arc::new(AtomicBool::new(false));
    let stop_rst_bg = Arc::clone(&stop_rst);
    let rst_h = thread::spawn(move || {
        while !stop_rst_bg.load(Ordering::Relaxed) {
            match rst_listener.accept() {
                Ok((mut s, _)) => {
                    let _ = s.set_read_timeout(Some(Duration::from_millis(50)));
                    let mut b = [0u8; 16];
                    let _ = s.read(&mut b);
                    drop(s);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(2));
                }
                Err(_) => break,
            }
        }
    });

    let server_addr: SocketAddr = format!("127.0.0.1:{}", free_udp_port()).parse().unwrap();
    let socks_addr: SocketAddr = format!("127.0.0.1:{}", free_tcp_port()).parse().unwrap();
    let fwd_addr: SocketAddr = format!("127.0.0.1:{}", free_tcp_port()).parse().unwrap();
    let stop = Arc::new(AtomicBool::new(false));

    let s_stop = Arc::clone(&stop);
    let s_psk = psk.clone();
    let srv_h = thread::spawn(move || {
        run_proxy_server(ProxyServerConfig {
            server: ServerConfig {
                listen_addr: server_addr,
                backend_addr: server_addr,
                psk: s_psk,
                stun_scope: None,
                cipher_pref: CipherPref::Auto,
                dtls_required: true,
                dtls_min_version: DtlsMinVersion::V13Only,
                workers: 1,
                max_sessions: 32,
                wan_mtu: 1488,
                udp_batch: 0,
                idle_timeout_secs: 60,
                stats_interval_secs: 0,
                wire_audit_file: None,
                telemetry: TelemetryConfig::default(),
                quiet: true,
                stop: Some(s_stop),
            },
            max_up_bps: 300_000_000,
            max_down_bps: 300_000_000,
            acl: AclConfig {
                allow: vec![
                    AclRule::parse(&format!("127.0.0.1/32:{}", tcp_echo_addr.port())).unwrap(),
                    AclRule::parse(&format!("127.0.0.1/32:{}", rst_addr.port())).unwrap(),
                ],
                deny: vec![
                    AclRule::parse(&format!("127.0.0.1/32:{}", blocked_addr.port())).unwrap(),
                ],
                reject_private: true,
                outbound_ipv4_only: true,
            },
            proxy_mtu: None,
            high_bdp: false,
        })
        .unwrap();
    });

    let c_stop = Arc::clone(&stop);
    let c_psk = psk.clone();
    let cli_h = thread::spawn(move || {
        run_proxy_client(ProxyClientConfig {
            client: ClientConfig {
                listen_addr: socks_addr,
                server_addr,
                psk: c_psk,
                stun_scope: None,
                cipher_pref: CipherPref::Auto,
                dtls_decoy: true,
                dtls_min_version: DtlsMinVersion::V13Only,
                rotate_interval_secs: 0,
                rotate_max_bytes: 0,
                rotate_cooldown_secs: 60,
                workers: 1,
                max_sessions: 32,
                wan_mtu: 1488,
                udp_batch: 0,
                retry_ms: 100,
                max_retries: 8,
                keepalive_secs: 5,
                idle_timeout_secs: 60,
                stats_interval_secs: 0,
                lane_hunt: LaneHuntConfig::default(),
                telemetry: TelemetryConfig::default(),
                quiet: true,
                stop: Some(c_stop),
            },
            socks_listen: Some(socks_addr),
            tcp_forwards: vec![
                parse_tcp_forward_rule(&format!("{}={}", fwd_addr, tcp_echo_addr)).unwrap(),
            ],
            up_bps: 300_000_000,
            down_bps: 300_000_000,
            proxy_mtu: None,
            high_bdp: false,
            hot_config_path: None,
            reload_trigger: None,
            hot_switch_timeout_secs: 0,
        })
        .unwrap();
    });

    wait_tcp_ready(socks_addr);

    // 1) 520 次 ACL 秒拒（复现客户端高频撞拒触发 STOP_SENDING + FlushAndClose 流配额泄漏）
    let mut workers = Vec::new();
    for _ in 0..4 {
        workers.push(thread::spawn(move || {
            for _ in 0..130 {
                let (_s, rep) =
                    socks5_connect(socks_addr, &TargetAddr::from_socket_addr(blocked_addr));
                assert_eq!(
                    rep, 0x02,
                    "blocked target must return SOCKS5 ACL denied (0x02)"
                );
            }
        }));
    }
    for w in workers.drain(..) {
        w.join().unwrap();
    }

    // 2) 440 次客户端发数据后不等回包立刻硬断（触发服务端 ReadError::Reset / StreamEvent::Stopped）
    for _ in 0..4 {
        workers.push(thread::spawn(move || {
            for _ in 0..110 {
                let (mut s, rep) =
                    socks5_connect(socks_addr, &TargetAddr::from_socket_addr(tcp_echo_addr));
                assert_eq!(
                    rep, 0x00,
                    "allowed echo connect must succeed before abrupt abort"
                );
                let _ = s.write_all(&[0xABu8; 4096]);
                drop(s);
            }
        }));
    }
    for w in workers.drain(..) {
        w.join().unwrap();
    }

    // 3) 260 次远端出站 TCP 接受后立刻断开（触发服务端出站读写错误/早 EOF）
    for _ in 0..4 {
        workers.push(thread::spawn(move || {
            for _ in 0..65 {
                let (mut s, rep) =
                    socks5_connect(socks_addr, &TargetAddr::from_socket_addr(rst_addr));
                if rep == 0x00 {
                    let _ = s.write_all(b"boom-disconnect");
                    let mut tmp = [0u8; 16];
                    let _ = s.read(&mut tmp);
                }
            }
        }));
    }
    for w in workers.drain(..) {
        w.join().unwrap();
    }

    // 4) 140 次正常双向干净 EOF 收发（累计 1,360 条双向流 >> 1024 上限）
    for _ in 0..4 {
        workers.push(thread::spawn(move || {
            for _ in 0..35 {
                let (s, rep) =
                    socks5_connect(socks_addr, &TargetAddr::from_socket_addr(tcp_echo_addr));
                assert_eq!(rep, 0x00);
                assert_tcp_echo_payload(s, b"clean-bidi-eof-ok-1234567890");
            }
        }));
    }
    for w in workers.drain(..) {
        w.join().unwrap();
    }

    // 5) 最终验收：单连接累计 >1360 条异常/正常流后，新 SOCKS5 与 --tcp-forward 均须立刻畅通
    let (s_final, rep_final) =
        socks5_connect(socks_addr, &TargetAddr::from_socket_addr(tcp_echo_addr));
    assert_eq!(
        rep_final, 0x00,
        "new SOCKS5 TCP dial MUST succeed after >1200 aborted/ACL-denied streams!"
    );
    assert_tcp_echo_payload(s_final, &vec![0x7Eu8; 128 * 1024]);

    let fwd_s = TcpStream::connect(fwd_addr).unwrap();
    fwd_s
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    assert_tcp_echo_payload(fwd_s, b"tcp-forward-alive-after-1360-streams");

    stop.store(true, Ordering::Relaxed);
    stop_tcp_echo.store(true, Ordering::Relaxed);
    stop_blocked.store(true, Ordering::Relaxed);
    stop_rst.store(true, Ordering::Relaxed);
    cli_h.join().unwrap();
    srv_h.join().unwrap();
    rst_h.join().unwrap();
}

/// 回归压测：模拟 170ms RTT + 25% 跨境高随机丢包下的 400 Mbps Brutal 高 BDP 单流下载（12 MiB），
/// 验证受 `MAX_SAFE_STREAM_RECV_WINDOW` 约束后，绝不触发 `quinn-proto` `"too many gaps in stream buffer"`！
#[test]
fn test_high_bdp_single_stream_survives_25pct_loss_without_too_many_gaps() {
    use std::collections::VecDeque;

    let start = Instant::now();
    let mtu = DEFAULT_PROXY_INNER_MTU;
    let windows = compute_proxy_quic_windows(true, 400_000_000);
    assert_eq!(windows.stream_recv_window, 20 * 1024 * 1024);

    let c_brutal = Arc::new(BrutalConfig::new(50_000_000).with_high_bdp(true));
    let s_brutal = Arc::new(BrutalConfig::new(50_000_000).with_high_bdp(true));
    let c_transport = build_transport_config_with_windows(mtu, c_brutal, 0, None, windows);
    let s_transport = build_transport_config_with_windows(mtu, s_brutal, 0, None, windows);

    let mut c_ep = Endpoint::new(Arc::new(build_endpoint_config(mtu)), None, true, None);
    let mut s_ep = Endpoint::new(
        Arc::new(build_endpoint_config(mtu)),
        Some(build_quic_server_config(s_transport)),
        true,
        None,
    );
    let c_addr: SocketAddr = "127.0.0.1:41001".parse().unwrap();
    let s_addr: SocketAddr = "127.0.0.1:41002".parse().unwrap();

    let (c_handle, mut c_conn) = c_ep
        .connect(
            start,
            build_quic_client_config(c_transport),
            s_addr,
            "loss-test",
        )
        .unwrap();
    let mut s_handle_opt = None;
    let mut s_conn_opt = None;

    // 模拟 85ms 单程（170ms RTT）FIFO 队列 + 下行 25% 随机丢包（xorshift64 确定性种子）
    let one_way = Duration::from_millis(85);
    let mut c2s: VecDeque<(Instant, Vec<u8>)> = VecDeque::new();
    let mut s2c: VecDeque<(Instant, Vec<u8>)> = VecDeque::new();
    let mut rng: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next_rand = || {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng
    };

    let mut tx_buf = Vec::new();
    let mut resp_buf = Vec::new();
    let mut c_connected = false;
    let mut s_connected = false;
    let mut stream_id = None;
    let payload: Vec<u8> = (0usize..(12 * 1024 * 1024))
        .map(|i| ((i.wrapping_mul(131) ^ (i >> 7)) & 0xFF) as u8)
        .collect();
    let expected_hash = Sha256::digest(&payload);
    let mut sent = 0usize;
    let mut rx_hash = Sha256::new();
    let mut recvd = 0usize;
    let mut dropped_dl = 0u64;
    let mut total_dl = 0u64;

    for step in 0..8000u64 {
        let now = start + Duration::from_millis(step * 2);

        // Client timers & transmits
        if let Some(tm) = c_conn.poll_timeout() {
            if now >= tm {
                c_conn.handle_timeout(now);
            }
        }
        while let Some(ev) = c_conn.poll_endpoint_events() {
            if let Some(cev) = c_ep.handle_event(c_handle, ev) {
                c_conn.handle_event(cev);
            }
        }
        loop {
            tx_buf.clear();
            let Some(tr) = c_conn.poll_transmit(now, 1, &mut tx_buf) else {
                break;
            };
            c2s.push_back((now + one_way, tx_buf[..tr.size].to_vec()));
        }

        // Deliver c2s packets to server
        while c2s.front().is_some_and(|(at, _)| *at <= now) {
            let (_, pkt) = c2s.pop_front().unwrap();
            resp_buf.clear();
            match s_ep.handle(
                now,
                c_addr,
                None,
                None,
                BytesMut::from(&pkt[..]),
                &mut resp_buf,
            ) {
                Some(DatagramEvent::NewConnection(inc)) => {
                    resp_buf.clear();
                    let (sh, sc) = s_ep.accept(inc, now, &mut resp_buf, None).unwrap();
                    s_handle_opt = Some(sh);
                    s_conn_opt = Some(sc);
                }
                Some(DatagramEvent::ConnectionEvent(_, cev)) => {
                    if let Some(ref mut sc) = s_conn_opt {
                        sc.handle_event(cev);
                    }
                }
                _ => {}
            }
        }

        // Server writes 12 MiB downlink on the accepted bidi stream
        if let (Some(sh), Some(ref mut sc)) = (s_handle_opt, s_conn_opt.as_mut()) {
            if let Some(tm) = sc.poll_timeout() {
                if now >= tm {
                    sc.handle_timeout(now);
                }
            }
            while let Some(ev) = sc.poll_endpoint_events() {
                if let Some(cev) = s_ep.handle_event(sh, ev) {
                    sc.handle_event(cev);
                }
            }
            while let Some(ev) = sc.poll() {
                match ev {
                    Event::Connected => s_connected = true,
                    Event::ConnectionLost { reason } => {
                        panic!("server lost under 25% loss: {:?}", reason)
                    }
                    _ => {}
                }
            }
            while let Some(sid) = sc.streams().accept(Dir::Bi) {
                stream_id = Some(sid);
            }
            if let Some(sid) = stream_id {
                while sent < payload.len() {
                    let end = (sent + 64 * 1024).min(payload.len());
                    match sc.send_stream(sid).write(&payload[sent..end]) {
                        Ok(n) if n > 0 => {
                            sent += n;
                            if sent == payload.len() {
                                let _ = sc.send_stream(sid).finish();
                            }
                        }
                        _ => break,
                    }
                }
            }
            loop {
                tx_buf.clear();
                let Some(tr) = sc.poll_transmit(now, 1, &mut tx_buf) else {
                    break;
                };
                // 握手完成后，下行随机丢弃 25% 报文（模拟跨境晚高峰重度丢包）
                if c_connected && s_connected {
                    total_dl += 1;
                    if next_rand() % 4 == 0 {
                        dropped_dl += 1;
                        continue;
                    }
                }
                s2c.push_back((now + one_way, tx_buf[..tr.size].to_vec()));
            }
        }

        // Deliver s2c packets to client
        while s2c.front().is_some_and(|(at, _)| *at <= now) {
            let (_, pkt) = s2c.pop_front().unwrap();
            resp_buf.clear();
            if let Some(DatagramEvent::ConnectionEvent(_, cev)) = c_ep.handle(
                now,
                s_addr,
                None,
                None,
                BytesMut::from(&pkt[..]),
                &mut resp_buf,
            ) {
                c_conn.handle_event(cev);
            }
        }

        while let Some(ev) = c_conn.poll() {
            match ev {
                Event::Connected => {
                    c_connected = true;
                    let sid = c_conn.streams().open(Dir::Bi).unwrap();
                    let _ = c_conn.send_stream(sid).write(b"GET");
                    stream_id = Some(sid);
                }
                Event::ConnectionLost { reason } => {
                    panic!(
                        "client MUST NOT hit too-many-gaps or disconnect under 25% loss (recvd={}/{}): {:?}",
                        recvd,
                        payload.len(),
                        reason
                    );
                }
                _ => {}
            }
        }

        if let Some(sid) = stream_id {
            if let Ok(mut chunks) = c_conn.recv_stream(sid).read(true) {
                while let Ok(Some(ch)) = chunks.next(64 * 1024) {
                    rx_hash.update(&ch.bytes);
                    recvd += ch.bytes.len();
                }
                let _ = chunks.finalize();
            }
        }

        if recvd == payload.len() {
            break;
        }
    }

    assert_eq!(
        recvd,
        payload.len(),
        "12 MiB transfer must finish under 25% loss"
    );
    assert_eq!(
        rx_hash.finalize(),
        expected_hash,
        "payload SHA-256 mismatch"
    );
    assert!(
        dropped_dl > 2000 && total_dl > 8000,
        "loss injector must actually drop >2000 packets (dropped={}, total={})",
        dropped_dl,
        total_dl
    );
}

/// 回归验证：A2-Lite 确定性 Stateless Reset 密钥在出口端重启后，客户端首包即可触发合法 RFC 9000 Reset，
/// 1-RTT 摆脱半开僵死（即便 `idle_timeout = 0` 且中间经由无状态 Plain MPLS）。
#[test]
fn test_a2lite_deterministic_stateless_reset_recovers_after_server_restart() {
    let start = Instant::now();
    let mtu = DEFAULT_PROXY_INNER_MTU;
    let (cli_sk, cli_pk) = crate::control::crypto::generate_p256_keypair();
    let (srv_sk, srv_pk) = crate::control::crypto::generate_p256_keypair();
    let ctx = A2LiteContext {
        intent_id: "main".to_string(),
        circuit_id: 101,
        ingress_id: "ingress-a".to_string(),
        exit_id: "exit-b".to_string(),
        epoch: 1,
    };
    let c_a2 = A2LiteConfig::with_auto_cipher(
        b"stateless-reset-test-psk".to_vec(),
        ctx.clone(),
        Some(cli_sk),
        Some(srv_pk),
    );
    let s_a2 = A2LiteConfig::with_auto_cipher(
        b"stateless-reset-test-psk".to_vec(),
        ctx,
        Some(srv_sk),
        Some(cli_pk),
    );

    let c_transport = build_transport_config(mtu, Arc::new(BrutalConfig::new(50_000_000)), 0, None);
    let s_transport = build_transport_config(mtu, Arc::new(BrutalConfig::new(50_000_000)), 0, None);

    let mut c_ep = Endpoint::new(
        Arc::new(build_endpoint_config_for_a2lite(mtu, Some(&c_a2))),
        None,
        true,
        None,
    );
    let mut s_ep = Endpoint::new(
        Arc::new(build_endpoint_config_for_a2lite(mtu, Some(&s_a2))),
        Some(build_a2lite_quic_server_config(
            s_transport.clone(),
            s_a2.clone(),
        )),
        true,
        None,
    );

    let c_addr: SocketAddr = "127.0.0.1:42001".parse().unwrap();
    let s_addr: SocketAddr = "127.0.0.1:42002".parse().unwrap();
    let (c_handle, mut c_conn) = c_ep
        .connect(
            start,
            build_a2lite_quic_client_config(c_transport, c_a2),
            s_addr,
            "a2-reset",
        )
        .unwrap();
    let mut s_conn_opt = None;
    let mut s_handle_opt = None;
    let mut c_connected = false;
    let mut s_connected = false;
    let mut tx_buf = Vec::new();
    let mut resp_buf = Vec::new();

    for step in 0..40 {
        let t = start + Duration::from_millis(step * 5);
        loop {
            tx_buf.clear();
            let Some(tr) = c_conn.poll_transmit(t, 1, &mut tx_buf) else {
                break;
            };
            resp_buf.clear();
            match s_ep.handle(
                t,
                c_addr,
                None,
                None,
                BytesMut::from(&tx_buf[..tr.size]),
                &mut resp_buf,
            ) {
                Some(DatagramEvent::NewConnection(inc)) => {
                    resp_buf.clear();
                    let (sh, sc) = s_ep.accept(inc, t, &mut resp_buf, None).unwrap();
                    s_handle_opt = Some(sh);
                    s_conn_opt = Some(sc);
                }
                Some(DatagramEvent::ConnectionEvent(_, cev)) => {
                    if let Some(ref mut sc) = s_conn_opt {
                        sc.handle_event(cev);
                    }
                }
                _ => {}
            }
        }
        while let Some(ev) = c_conn.poll_endpoint_events() {
            if let Some(cev) = c_ep.handle_event(c_handle, ev) {
                c_conn.handle_event(cev);
            }
        }
        while let Some(ev) = c_conn.poll() {
            if matches!(ev, Event::Connected) {
                c_connected = true;
            }
        }
        if let (Some(sh), Some(ref mut sc)) = (s_handle_opt, s_conn_opt.as_mut()) {
            loop {
                tx_buf.clear();
                let Some(tr) = sc.poll_transmit(t, 1, &mut tx_buf) else {
                    break;
                };
                resp_buf.clear();
                if let Some(DatagramEvent::ConnectionEvent(_, cev)) = c_ep.handle(
                    t,
                    s_addr,
                    None,
                    None,
                    BytesMut::from(&tx_buf[..tr.size]),
                    &mut resp_buf,
                ) {
                    c_conn.handle_event(cev);
                }
            }
            while let Some(ev) = sc.poll_endpoint_events() {
                if let Some(cev) = s_ep.handle_event(sh, ev) {
                    sc.handle_event(cev);
                }
            }
            while let Some(ev) = sc.poll() {
                if matches!(ev, Event::Connected) {
                    s_connected = true;
                }
            }
        }
        if c_connected && s_connected {
            break;
        }
    }
    assert!(
        c_connected && s_connected,
        "initial A2-Lite handshake failed"
    );

    // 模拟出口进程重启：彻底丢弃旧 Server Endpoint，用相同 A2LiteConfig 新建无状态 Server Endpoint
    drop(s_conn_opt);
    drop(s_ep);
    let mut s_ep_restarted = Endpoint::new(
        Arc::new(build_endpoint_config_for_a2lite(mtu, Some(&s_a2))),
        Some(build_a2lite_quic_server_config(s_transport, s_a2)),
        true,
        None,
    );

    // 客户端在旧连接上开新流发数据 -> 重启后的服务端首包回发合法 RFC 9000 Stateless Reset
    let sid = c_conn.streams().open(Dir::Bi).unwrap();
    c_conn
        .send_stream(sid)
        .write(b"stale-after-restart")
        .unwrap();
    let t_after = start + Duration::from_secs(1);
    let mut got_reset = false;
    loop {
        tx_buf.clear();
        let Some(tr) = c_conn.poll_transmit(t_after, 1, &mut tx_buf) else {
            break;
        };
        resp_buf.clear();
        if let Some(DatagramEvent::Response(_)) = s_ep_restarted.handle(
            t_after,
            c_addr,
            None,
            None,
            BytesMut::from(&tx_buf[..tr.size]),
            &mut resp_buf,
        ) {
            assert!(
                !resp_buf.is_empty(),
                "Stateless Reset response must be non-empty"
            );
            let mut c_resp = Vec::new();
            if let Some(DatagramEvent::ConnectionEvent(_, cev)) = c_ep.handle(
                t_after,
                s_addr,
                None,
                None,
                BytesMut::from(&resp_buf[..]),
                &mut c_resp,
            ) {
                c_conn.handle_event(cev);
            }
        }
        while let Some(ev) = c_conn.poll() {
            if matches!(
                ev,
                Event::ConnectionLost {
                    reason: quinn_proto::ConnectionError::Reset
                }
            ) {
                got_reset = true;
            }
        }
    }
    assert!(
        got_reset,
        "Client MUST receive ConnectionError::Reset on first packet after A2-Lite exit restart!"
    );
}

#[test]
fn test_noop_quic_survives_delayed_pn_wrap_without_unsent_packet_acked() {
    use bytes::BytesMut;
    use quinn_proto::{DatagramEvent, Dir, Endpoint, Event};

    let mtu = 1200u16;
    let start = Instant::now();
    let c_transport = build_transport_config(mtu, Arc::new(BrutalConfig::new(50_000_000)), 0, None);
    let s_transport = build_transport_config(mtu, Arc::new(BrutalConfig::new(50_000_000)), 0, None);

    let mut c_ep = Endpoint::new(Arc::new(build_endpoint_config(mtu)), None, true, None);
    let mut s_ep = Endpoint::new(
        Arc::new(build_endpoint_config(mtu)),
        Some(build_quic_server_config(s_transport)),
        true,
        None,
    );

    let c_addr: SocketAddr = "127.0.0.1:42101".parse().unwrap();
    let s_addr: SocketAddr = "127.0.0.1:42102".parse().unwrap();
    let (c_handle, mut c_conn) = c_ep
        .connect(
            start,
            build_quic_client_config(c_transport),
            s_addr,
            "noop-pn-wrap",
        )
        .unwrap();
    let mut s_conn_opt = None;
    let mut s_handle_opt = None;
    let mut c_connected = false;
    let mut s_connected = false;
    let mut tx_buf = Vec::new();
    let mut resp_buf = Vec::new();
    let mut now = start;

    let pump = |now: Instant,
                c_ep: &mut Endpoint,
                c_handle: quinn_proto::ConnectionHandle,
                c_conn: &mut quinn_proto::Connection,
                s_ep: &mut Endpoint,
                s_handle_opt: &mut Option<quinn_proto::ConnectionHandle>,
                s_conn_opt: &mut Option<quinn_proto::Connection>,
                c_connected: &mut bool,
                s_connected: &mut bool,
                held_u8_short: &mut Option<Vec<u8>>,
                s_short_sent: &mut usize,
                tx_buf: &mut Vec<u8>,
                resp_buf: &mut Vec<u8>| {
        c_conn.handle_timeout(now);
        loop {
            tx_buf.clear();
            let Some(tr) = c_conn.poll_transmit(now, 1, tx_buf) else {
                break;
            };
            resp_buf.clear();
            match s_ep.handle(
                now,
                c_addr,
                None,
                None,
                BytesMut::from(&tx_buf[..tr.size]),
                resp_buf,
            ) {
                Some(DatagramEvent::NewConnection(inc)) => {
                    resp_buf.clear();
                    let (sh, sc) = s_ep.accept(inc, now, resp_buf, None).unwrap();
                    *s_handle_opt = Some(sh);
                    *s_conn_opt = Some(sc);
                }
                Some(DatagramEvent::ConnectionEvent(_, cev)) => {
                    if let Some(ref mut sc) = s_conn_opt {
                        sc.handle_event(cev);
                    }
                }
                _ => {}
            }
        }
        while let Some(ev) = c_conn.poll_endpoint_events() {
            if let Some(cev) = c_ep.handle_event(c_handle, ev) {
                c_conn.handle_event(cev);
            }
        }
        while let Some(ev) = c_conn.poll() {
            match ev {
                Event::Connected => *c_connected = true,
                Event::ConnectionLost { reason } => {
                    panic!(
                        "client unexpectedly closed during PN wrap test: {:?}",
                        reason
                    );
                }
                _ => {}
            }
        }
        if let (Some(sh), Some(ref mut sc)) = (*s_handle_opt, s_conn_opt.as_mut()) {
            sc.handle_timeout(now);
            loop {
                tx_buf.clear();
                let Some(tr) = sc.poll_transmit(now, 1, tx_buf) else {
                    break;
                };
                let pkt = &tx_buf[..tr.size];
                if (pkt[0] & 0x80) == 0 {
                    *s_short_sent += 1;
                    // 截留 1 个早期 U8 短包（pn_len == 1，first_byte & 0x03 == 0）
                    if held_u8_short.is_none() && *s_short_sent >= 5 && (pkt[0] & 0x03) == 0 {
                        *held_u8_short = Some(pkt.to_vec());
                        continue;
                    }
                }
                resp_buf.clear();
                if let Some(DatagramEvent::ConnectionEvent(_, cev)) =
                    c_ep.handle(now, s_addr, None, None, BytesMut::from(pkt), resp_buf)
                {
                    c_conn.handle_event(cev);
                }
            }
            while let Some(ev) = sc.poll_endpoint_events() {
                if let Some(cev) = s_ep.handle_event(sh, ev) {
                    sc.handle_event(cev);
                }
            }
            while let Some(ev) = sc.poll() {
                match ev {
                    Event::Connected => *s_connected = true,
                    Event::ConnectionLost { reason } => {
                        panic!(
                            "server unexpectedly closed during PN wrap test: {:?}",
                            reason
                        );
                    }
                    _ => {}
                }
            }
        }
    };

    let mut held_u8_short = None;
    let mut s_short_sent = 0usize;
    for _ in 0..40 {
        now += Duration::from_millis(5);
        pump(
            now,
            &mut c_ep,
            c_handle,
            &mut c_conn,
            &mut s_ep,
            &mut s_handle_opt,
            &mut s_conn_opt,
            &mut c_connected,
            &mut s_connected,
            &mut held_u8_short,
            &mut s_short_sent,
            &mut tx_buf,
            &mut resp_buf,
        );
        if c_connected && s_connected {
            break;
        }
    }
    assert!(c_connected && s_connected, "Noop handshake failed");

    // 服务端连续发送 200+ 个短包，确保捕获早期 U8 短包并令 rx_packet 推进超过半窗（>140）但 < 256
    let sid = c_conn.streams().open(Dir::Bi).unwrap();
    c_conn.send_stream(sid).write(b"trigger").unwrap();
    for _ in 0..20 {
        now += Duration::from_millis(5);
        pump(
            now,
            &mut c_ep,
            c_handle,
            &mut c_conn,
            &mut s_ep,
            &mut s_handle_opt,
            &mut s_conn_opt,
            &mut c_connected,
            &mut s_connected,
            &mut held_u8_short,
            &mut s_short_sent,
            &mut tx_buf,
            &mut resp_buf,
        );
    }
    let s_sid = s_conn_opt
        .as_mut()
        .unwrap()
        .streams()
        .accept(Dir::Bi)
        .expect("server must accept bidi stream");
    assert_eq!(s_sid, sid);
    let chunk = vec![0x5Au8; 1000];
    let mut target_sent = 0usize;
    while s_short_sent < 170 {
        if let Some(ref mut sc) = s_conn_opt {
            if let Ok(n) = sc.send_stream(sid).write(&chunk) {
                target_sent += n;
            }
        }
        now += Duration::from_millis(5);
        pump(
            now,
            &mut c_ep,
            c_handle,
            &mut c_conn,
            &mut s_ep,
            &mut s_handle_opt,
            &mut s_conn_opt,
            &mut c_connected,
            &mut s_connected,
            &mut held_u8_short,
            &mut s_short_sent,
            &mut tx_buf,
            &mut resp_buf,
        );
    }
    let delayed_pkt = held_u8_short
        .clone()
        .expect("expected to capture at least one U8 short-header packet");

    // 将早期 U8 短包延迟注入客户端：PacketNumber::expand 会将其回绕至 pn + 256 > server.next_packet_number，
    // 修复后的 8B NoopPacketKey 必须静默拒绝该包，绝不能让客户端 ACK 未发送包导致服务端 PROTOCOL_VIOLATION！
    resp_buf.clear();
    if let Some(DatagramEvent::ConnectionEvent(_, cev)) = c_ep.handle(
        now,
        s_addr,
        None,
        None,
        BytesMut::from(&delayed_pkt[..]),
        &mut resp_buf,
    ) {
        c_conn.handle_event(cev);
    }

    // 再继续收发若干轮并确认连接完好、流数据完整到达
    let tail = b"after-wrap-ok";
    s_conn_opt
        .as_mut()
        .unwrap()
        .send_stream(sid)
        .write(tail)
        .unwrap();
    s_conn_opt
        .as_mut()
        .unwrap()
        .send_stream(sid)
        .finish()
        .unwrap();
    target_sent += tail.len();
    let mut total_read = 0usize;
    for _ in 0..80 {
        now += Duration::from_millis(10);
        pump(
            now,
            &mut c_ep,
            c_handle,
            &mut c_conn,
            &mut s_ep,
            &mut s_handle_opt,
            &mut s_conn_opt,
            &mut c_connected,
            &mut s_connected,
            &mut held_u8_short,
            &mut s_short_sent,
            &mut tx_buf,
            &mut resp_buf,
        );
        while let Ok(mut chunks) = c_conn.recv_stream(sid).read(true) {
            let mut got = false;
            while let Ok(Some(c)) = chunks.next(4096) {
                total_read += c.bytes.len();
                got = true;
            }
            let _ = chunks.finalize();
            if !got {
                break;
            }
        }
        if total_read >= target_sent {
            break;
        }
    }
    assert_eq!(
        total_read, target_sent,
        "all stream bytes must arrive intact after PN wrap drop"
    );
}

#[test]
fn test_noop_quic_survives_key_update_and_stale_phase_replay_without_key_update_error() {
    use bytes::BytesMut;
    use quinn_proto::{DatagramEvent, Dir, Endpoint, Event};

    let mtu = 1200u16;
    let start = Instant::now();
    let c_transport = build_transport_config(mtu, Arc::new(BrutalConfig::new(50_000_000)), 0, None);
    let s_transport = build_transport_config(mtu, Arc::new(BrutalConfig::new(50_000_000)), 0, None);

    let mut c_ep = Endpoint::new(Arc::new(build_endpoint_config(mtu)), None, true, None);
    let mut s_ep = Endpoint::new(
        Arc::new(build_endpoint_config(mtu)),
        Some(build_quic_server_config(s_transport)),
        true,
        None,
    );

    let c_addr: SocketAddr = "127.0.0.1:42103".parse().unwrap();
    let s_addr: SocketAddr = "127.0.0.1:42104".parse().unwrap();
    let (c_handle, mut c_conn) = c_ep
        .connect(
            start,
            build_quic_client_config(c_transport),
            s_addr,
            "noop-ku",
        )
        .unwrap();
    let mut s_conn_opt = None;
    let mut s_handle_opt = None;
    let mut c_connected = false;
    let mut s_connected = false;
    let mut tx_buf = Vec::new();
    let mut resp_buf = Vec::new();
    let mut now = start;
    let mut phase0_pkt: Option<Vec<u8>> = None;
    let mut phase1_pkt: Option<Vec<u8>> = None;

    let pump = |now: Instant,
                c_ep: &mut Endpoint,
                c_handle: quinn_proto::ConnectionHandle,
                c_conn: &mut quinn_proto::Connection,
                s_ep: &mut Endpoint,
                s_handle_opt: &mut Option<quinn_proto::ConnectionHandle>,
                s_conn_opt: &mut Option<quinn_proto::Connection>,
                c_connected: &mut bool,
                s_connected: &mut bool,
                phase0_pkt: &mut Option<Vec<u8>>,
                phase1_pkt: &mut Option<Vec<u8>>,
                tx_buf: &mut Vec<u8>,
                resp_buf: &mut Vec<u8>| {
        c_conn.handle_timeout(now);
        loop {
            tx_buf.clear();
            let Some(tr) = c_conn.poll_transmit(now, 1, tx_buf) else {
                break;
            };
            resp_buf.clear();
            match s_ep.handle(
                now,
                c_addr,
                None,
                None,
                BytesMut::from(&tx_buf[..tr.size]),
                resp_buf,
            ) {
                Some(DatagramEvent::NewConnection(inc)) => {
                    resp_buf.clear();
                    let (sh, sc) = s_ep.accept(inc, now, resp_buf, None).unwrap();
                    *s_handle_opt = Some(sh);
                    *s_conn_opt = Some(sc);
                }
                Some(DatagramEvent::ConnectionEvent(_, cev)) => {
                    if let Some(ref mut sc) = s_conn_opt {
                        sc.handle_event(cev);
                    }
                }
                _ => {}
            }
        }
        while let Some(ev) = c_conn.poll_endpoint_events() {
            if let Some(cev) = c_ep.handle_event(c_handle, ev) {
                c_conn.handle_event(cev);
            }
        }
        while let Some(ev) = c_conn.poll() {
            match ev {
                Event::Connected => *c_connected = true,
                Event::ConnectionLost { reason } => {
                    panic!("client closed during key-update replay test: {:?}", reason);
                }
                _ => {}
            }
        }
        if let (Some(sh), Some(ref mut sc)) = (*s_handle_opt, s_conn_opt.as_mut()) {
            sc.handle_timeout(now);
            loop {
                tx_buf.clear();
                let Some(tr) = sc.poll_transmit(now, 1, tx_buf) else {
                    break;
                };
                let pkt = &tx_buf[..tr.size];
                if (pkt[0] & 0x80) == 0 {
                    let kp = (pkt[0] & 0x04) != 0;
                    if !kp && phase0_pkt.is_none() {
                        *phase0_pkt = Some(pkt.to_vec());
                    } else if kp && phase1_pkt.is_none() {
                        *phase1_pkt = Some(pkt.to_vec());
                    }
                }
                resp_buf.clear();
                if let Some(DatagramEvent::ConnectionEvent(_, cev)) =
                    c_ep.handle(now, s_addr, None, None, BytesMut::from(pkt), resp_buf)
                {
                    c_conn.handle_event(cev);
                }
            }
            while let Some(ev) = sc.poll_endpoint_events() {
                if let Some(cev) = s_ep.handle_event(sh, ev) {
                    sc.handle_event(cev);
                }
            }
            while let Some(ev) = sc.poll() {
                match ev {
                    Event::Connected => *s_connected = true,
                    Event::ConnectionLost { reason } => {
                        panic!("server closed during key-update replay test: {:?}", reason);
                    }
                    _ => {}
                }
            }
        }
    };

    for _ in 0..40 {
        now += Duration::from_millis(5);
        pump(
            now,
            &mut c_ep,
            c_handle,
            &mut c_conn,
            &mut s_ep,
            &mut s_handle_opt,
            &mut s_conn_opt,
            &mut c_connected,
            &mut s_connected,
            &mut phase0_pkt,
            &mut phase1_pkt,
            &mut tx_buf,
            &mut resp_buf,
        );
        if c_connected && s_connected {
            break;
        }
    }
    assert!(c_connected && s_connected);

    let sid = c_conn.streams().open(Dir::Bi).unwrap();
    c_conn.send_stream(sid).write(b"hi").unwrap();
    for _ in 0..10 {
        now += Duration::from_millis(5);
        pump(
            now,
            &mut c_ep,
            c_handle,
            &mut c_conn,
            &mut s_ep,
            &mut s_handle_opt,
            &mut s_conn_opt,
            &mut c_connected,
            &mut s_connected,
            &mut phase0_pkt,
            &mut phase1_pkt,
            &mut tx_buf,
            &mut resp_buf,
        );
    }
    let s_sid = s_conn_opt
        .as_mut()
        .unwrap()
        .streams()
        .accept(Dir::Bi)
        .expect("server must accept bidi stream");
    assert_eq!(s_sid, sid);
    s_conn_opt
        .as_mut()
        .unwrap()
        .send_stream(s_sid)
        .write(b"phase0-data")
        .unwrap();
    for _ in 0..10 {
        now += Duration::from_millis(5);
        pump(
            now,
            &mut c_ep,
            c_handle,
            &mut c_conn,
            &mut s_ep,
            &mut s_handle_opt,
            &mut s_conn_opt,
            &mut c_connected,
            &mut s_connected,
            &mut phase0_pkt,
            &mut phase1_pkt,
            &mut tx_buf,
            &mut resp_buf,
        );
    }
    let stale_p0 = phase0_pkt
        .clone()
        .expect("must capture phase-0 short packet");

    // 触发第 1 次 Key Update（phase 0 -> phase 1）
    s_conn_opt.as_mut().unwrap().force_key_update();
    s_conn_opt
        .as_mut()
        .unwrap()
        .send_stream(sid)
        .write(b"phase1-data")
        .unwrap();
    for _ in 0..15 {
        now += Duration::from_millis(10);
        pump(
            now,
            &mut c_ep,
            c_handle,
            &mut c_conn,
            &mut s_ep,
            &mut s_handle_opt,
            &mut s_conn_opt,
            &mut c_connected,
            &mut s_connected,
            &mut phase0_pkt,
            &mut phase1_pkt,
            &mut tx_buf,
            &mut resp_buf,
        );
    }
    let stale_p1 = phase1_pkt
        .clone()
        .expect("must capture phase-1 short packet");

    // 推进时间超过 3*PTO 使客户端回收 prev_crypto，然后重放旧 phase-0 短包 ->
    // quinn 会用 next_crypto (gen=2) 解密该包，8B NoopPacketKey 必须拒绝（绝不触发 KEY_UPDATE_ERROR！）
    now += Duration::from_secs(5);
    pump(
        now,
        &mut c_ep,
        c_handle,
        &mut c_conn,
        &mut s_ep,
        &mut s_handle_opt,
        &mut s_conn_opt,
        &mut c_connected,
        &mut s_connected,
        &mut phase0_pkt,
        &mut phase1_pkt,
        &mut tx_buf,
        &mut resp_buf,
    );
    resp_buf.clear();
    if let Some(DatagramEvent::ConnectionEvent(_, cev)) = c_ep.handle(
        now,
        s_addr,
        None,
        None,
        BytesMut::from(&stale_p0[..]),
        &mut resp_buf,
    ) {
        c_conn.handle_event(cev);
    }

    // 触发第 2 次 Key Update（phase 1 -> phase 2），推进超过 3*PTO 并同时重放 phase-0 与 phase-1 旧包
    s_conn_opt.as_mut().unwrap().force_key_update();
    s_conn_opt
        .as_mut()
        .unwrap()
        .send_stream(sid)
        .write(b"phase2-data")
        .unwrap();
    for _ in 0..15 {
        now += Duration::from_millis(10);
        pump(
            now,
            &mut c_ep,
            c_handle,
            &mut c_conn,
            &mut s_ep,
            &mut s_handle_opt,
            &mut s_conn_opt,
            &mut c_connected,
            &mut s_connected,
            &mut phase0_pkt,
            &mut phase1_pkt,
            &mut tx_buf,
            &mut resp_buf,
        );
    }
    now += Duration::from_secs(5);
    pump(
        now,
        &mut c_ep,
        c_handle,
        &mut c_conn,
        &mut s_ep,
        &mut s_handle_opt,
        &mut s_conn_opt,
        &mut c_connected,
        &mut s_connected,
        &mut phase0_pkt,
        &mut phase1_pkt,
        &mut tx_buf,
        &mut resp_buf,
    );
    for stale in [&stale_p0, &stale_p1] {
        resp_buf.clear();
        if let Some(DatagramEvent::ConnectionEvent(_, cev)) = c_ep.handle(
            now,
            s_addr,
            None,
            None,
            BytesMut::from(&stale[..]),
            &mut resp_buf,
        ) {
            c_conn.handle_event(cev);
        }
    }

    // 最终验证新数据依然正常收发且连接零错误
    s_conn_opt
        .as_mut()
        .unwrap()
        .send_stream(sid)
        .write(b"-final")
        .unwrap();
    s_conn_opt
        .as_mut()
        .unwrap()
        .send_stream(sid)
        .finish()
        .unwrap();
    let mut got = Vec::new();
    for _ in 0..30 {
        now += Duration::from_millis(10);
        pump(
            now,
            &mut c_ep,
            c_handle,
            &mut c_conn,
            &mut s_ep,
            &mut s_handle_opt,
            &mut s_conn_opt,
            &mut c_connected,
            &mut s_connected,
            &mut phase0_pkt,
            &mut phase1_pkt,
            &mut tx_buf,
            &mut resp_buf,
        );
        if let Ok(mut chunks) = c_conn.recv_stream(sid).read(true) {
            while let Ok(Some(c)) = chunks.next(1024) {
                got.extend_from_slice(&c.bytes);
            }
            let _ = chunks.finalize();
        }
    }
    assert_eq!(got, b"phase0-dataphase1-dataphase2-data-final");
}

#[test]
fn test_noop_deterministic_stateless_reset_and_acl_ipv4_mapped() {
    use super::quic_crypto::build_endpoint_config_with_seed;

    // 1) IPv4-mapped IPv6 `[::ffff:198.51.100.9]:443` 必须被 IPv4 ACL deny 规则命中拦截（P1-11）
    let acl = AclConfig {
        allow: vec![AclRule::parse("10.0.0.10/32:8443").unwrap()],
        deny: vec![AclRule::parse("198.51.100.0/24").unwrap()],
        reject_private: true,
        outbound_ipv4_only: false,
    };
    assert!(!acl.is_allowed("[::ffff:198.51.100.9]:443".parse().unwrap()));
    assert!(acl.is_allowed("[::ffff:10.0.0.10]:8443".parse().unwrap()));
    assert!(!acl.is_allowed("[::ffff:10.0.0.99]:8443".parse().unwrap()));

    // 2) Noop 服务端跨重启保持相同 server_seed 时，对旧 1-RTT 报文立即回发 Stateless Reset（P0-4）
    let mut now = Instant::now();
    let mtu = 1200u16;
    let seed = b"deterministic-noop-server-seed-v1";
    let c_addr: SocketAddr = "127.0.0.1:41001".parse().unwrap();
    let s_addr: SocketAddr = "127.0.0.1:41002".parse().unwrap();

    let c_transport = build_transport_config(mtu, Arc::new(BrutalConfig::new(10_000_000)), 0, None);
    let s_transport = build_transport_config(mtu, Arc::new(BrutalConfig::new(10_000_000)), 0, None);

    let mut c_ep = Endpoint::new(Arc::new(build_endpoint_config(mtu)), None, true, None);
    let mut s_ep1 = Endpoint::new(
        Arc::new(build_endpoint_config_with_seed(mtu, None, Some(seed))),
        Some(build_quic_server_config(s_transport.clone())),
        true,
        None,
    );

    let (c_h, mut c_conn) = c_ep
        .connect(now, build_quic_client_config(c_transport), s_addr, "test")
        .unwrap();
    let mut s_conn = None;
    let mut s_h = None;
    let mut tx_buf = Vec::new();
    let mut resp_buf = Vec::new();

    for _ in 0..20 {
        now += Duration::from_millis(5);
        while let Some(tr) = {
            tx_buf.clear();
            c_conn.poll_transmit(now, 1, &mut tx_buf)
        } {
            resp_buf.clear();
            match s_ep1.handle(
                now,
                c_addr,
                None,
                None,
                BytesMut::from(&tx_buf[..tr.size]),
                &mut resp_buf,
            ) {
                Some(DatagramEvent::NewConnection(inc)) => {
                    let (sh, sc) = s_ep1.accept(inc, now, &mut resp_buf, None).unwrap();
                    s_h = Some(sh);
                    s_conn = Some(sc);
                }
                Some(DatagramEvent::ConnectionEvent(_, cev)) => {
                    if let Some(ref mut sc) = s_conn {
                        sc.handle_event(cev);
                    }
                }
                _ => {}
            }
        }
        if let (Some(sh), Some(ref mut sc)) = (s_h, s_conn.as_mut()) {
            while let Some(tr) = {
                tx_buf.clear();
                sc.poll_transmit(now, 1, &mut tx_buf)
            } {
                resp_buf.clear();
                if let Some(DatagramEvent::ConnectionEvent(_, cev)) = c_ep.handle(
                    now,
                    s_addr,
                    None,
                    None,
                    BytesMut::from(&tx_buf[..tr.size]),
                    &mut resp_buf,
                ) {
                    c_conn.handle_event(cev);
                }
            }
            while let Some(ev) = sc.poll_endpoint_events() {
                if let Some(cev) = s_ep1.handle_event(sh, ev) {
                    sc.handle_event(cev);
                }
            }
            while sc.poll().is_some() {}
        }
        while let Some(ev) = c_conn.poll_endpoint_events() {
            if let Some(cev) = c_ep.handle_event(c_h, ev) {
                c_conn.handle_event(cev);
            }
        }
        while c_conn.poll().is_some() {}
    }

    // 模拟服务端进程重启（丢弃旧 Endpoint + Connection，用同一 seed 新建 Endpoint）
    drop(s_conn);
    drop(s_ep1);
    let mut s_ep2 = Endpoint::new(
        Arc::new(build_endpoint_config_with_seed(mtu, None, Some(seed))),
        Some(build_quic_server_config(s_transport)),
        true,
        None,
    );

    let sid = c_conn.streams().open(Dir::Bi).unwrap();
    c_conn.send_stream(sid).write(&[0u8; 64]).unwrap();
    tx_buf.clear();
    let tr = c_conn.poll_transmit(now, 1, &mut tx_buf).unwrap();
    resp_buf.clear();
    let ev = s_ep2.handle(
        now,
        c_addr,
        None,
        None,
        BytesMut::from(&tx_buf[..tr.size]),
        &mut resp_buf,
    );
    assert!(
        matches!(ev, Some(DatagramEvent::Response(_))) && !resp_buf.is_empty(),
        "restarted Noop server must emit RFC 9000 Stateless Reset"
    );

    // 将 Stateless Reset 回包喂给客户端，客户端必须在 0-RTT 内立即识别断连（绝不永久半开！）
    let mut dummy = Vec::new();
    if let Some(DatagramEvent::ConnectionEvent(_, cev)) = c_ep.handle(
        now,
        s_addr,
        None,
        None,
        BytesMut::from(&resp_buf[..]),
        &mut dummy,
    ) {
        c_conn.handle_event(cev);
    }
    let mut saw_reset = false;
    while let Some(ev) = c_conn.poll() {
        if matches!(ev, Event::ConnectionLost { .. }) {
            saw_reset = true;
        }
    }
    assert!(saw_reset, "client must immediately detect Stateless Reset");
}

#[test]
fn test_proxy_server_engine_drained_and_no_unauth_initial_eviction() {
    use super::quic_crypto::build_endpoint_config;
    use super::ProxyServerEngine;
    use crate::constants::{SharedPoll, WAKE_TOKEN};
    use mio::{Poll, Waker};

    let poll = Poll::new().unwrap();
    let waker = Arc::new(Waker::new(poll.registry(), WAKE_TOKEN).unwrap());
    let shared_poll = SharedPoll::new(poll.registry().try_clone().unwrap());
    let listen_addr: SocketAddr = "127.0.0.1:42000".parse().unwrap();
    let flow_addr: SocketAddr = "[fd00:7265::1:0:65:1]:1".parse().unwrap();
    let seed = b"unit-test-trunk-seed-101";

    let mut srv = ProxyServerEngine::new_for_trunk_with_seed(
        shared_poll,
        waker,
        listen_addr,
        1488,
        None,
        false,
        100_000_000,
        100_000_000,
        AclConfig::default(),
        None,
        Some(seed),
    )
    .unwrap();

    let mut now = Instant::now();
    let mtu = 1200u16;
    let c_transport = build_transport_config(mtu, Arc::new(BrutalConfig::new(10_000_000)), 0, None);
    let mut c_ep = Endpoint::new(Arc::new(build_endpoint_config(mtu)), None, true, None);
    let (c_h, mut c_conn) = c_ep
        .connect(
            now,
            build_quic_client_config(c_transport.clone()),
            listen_addr,
            "cloak-proxy.internal",
        )
        .unwrap();

    let mut tx_buf = Vec::new();
    let mut resp_buf = Vec::new();
    for _ in 0..20 {
        now += Duration::from_millis(5);
        while let Some(tr) = {
            tx_buf.clear();
            c_conn.poll_transmit(now, 1, &mut tx_buf)
        } {
            srv.feed_trunk_rx_owned(flow_addr, tx_buf[..tr.size].to_vec());
        }
        let mut s_out = Vec::new();
        let _ = srv.drive_trunk(now, &mut |_fa, pkt, _t| s_out.push(pkt.to_vec()));
        for pkt in s_out {
            resp_buf.clear();
            if let Some(DatagramEvent::ConnectionEvent(_, cev)) = c_ep.handle(
                now,
                listen_addr,
                None,
                None,
                BytesMut::from(&pkt[..]),
                &mut resp_buf,
            ) {
                c_conn.handle_event(cev);
            }
        }
        while let Some(ev) = c_conn.poll_endpoint_events() {
            if let Some(cev) = c_ep.handle_event(c_h, ev) {
                c_conn.handle_event(cev);
            }
        }
        while c_conn.poll().is_some() {}
    }
    assert_eq!(srv.active_conn_count(), 1);

    // 1) 未完成 1-RTT ClientFinished 的伪造/迟到 Initial 首包绝不能把已建连主连接踢掉（P0-7）
    let mut rogue_ep = Endpoint::new(Arc::new(build_endpoint_config(mtu)), None, true, None);
    let (_r_h, mut rogue_conn) = rogue_ep
        .connect(
            now,
            build_quic_client_config(c_transport),
            listen_addr,
            "cloak-proxy.internal",
        )
        .unwrap();
    tx_buf.clear();
    let r_init = rogue_conn.poll_transmit(now, 1, &mut tx_buf).unwrap();
    srv.feed_trunk_rx_owned(flow_addr, tx_buf[..r_init.size].to_vec());
    let _ = srv.drive_trunk(now, &mut |_, _, _| {});
    // 此时主连接仍在，半开连接共存（共 2 条）；超过 15s 后半开连接被 gc_trunk_timers 回收而主连接完好！
    assert_eq!(srv.active_conn_count(), 2);
    srv.gc_trunk_timers(now + Duration::from_secs(16));
    assert_eq!(srv.active_conn_count(), 1);

    // 2) on_outer_flow_closed 调用 EndpointEvent::drained() 后，旧 CID 发来的短包必须立即触发 Stateless Reset（P0-5）
    srv.on_outer_flow_closed(flow_addr);
    assert_eq!(srv.active_conn_count(), 0);
    let sid = c_conn.streams().open(Dir::Bi).unwrap();
    c_conn.send_stream(sid).write(&[0xABu8; 64]).unwrap();
    tx_buf.clear();
    let tr = c_conn.poll_transmit(now, 1, &mut tx_buf).unwrap();
    srv.feed_trunk_rx_owned(flow_addr, tx_buf[..tr.size].to_vec());
    let mut resets = Vec::new();
    let _ = srv.drive_trunk(now, &mut |_fa, pkt, _t| resets.push(pkt.to_vec()));
    assert!(
        !resets.is_empty(),
        "EndpointEvent::drained() must clear old CID so server emits Stateless Reset"
    );
    srv.shutdown_trunk();
}

#[test]
fn test_udp_greedy_frag_and_high_capacity_reassembler_under_orphan_storm() {
    let dst = TargetAddr::V4(Ipv4Addr::new(173, 194, 167, 232), 443);
    let max_dgram = 1081usize; // DEFAULT_PROXY_INNER_MTU (1128) - QUIC 1-RTT overhead
    let quic_pkt: Vec<u8> = (0..1350).map(|i| ((i * 73 + 19) & 0xFF) as u8).collect();

    let frags = encode_udp_datagrams(1, 100, &dst, &quic_pkt, max_dgram);
    assert_eq!(frags.len(), 2);
    // 贪心首片必须吃满 max_dgram (1081B)，尾片紧凑（<320B）便于 quinn-proto 合包且外层严守 <=1200B kVideoMtu
    assert_eq!(frags[0].len(), max_dgram);
    assert!(frags[1].len() < 320);

    let mut reasm = UdpFragReassembler::default();
    let t0 = Instant::now();

    // 先注入 1000 个永不配对的孤儿半包（旧版 MAX_FRAG_ENTRIES=64 会彻底抖动雪崩）
    for orphan_id in 0..1000u16 {
        let f = encode_udp_datagrams(99, orphan_id, &dst, &quic_pkt, max_dgram);
        assert!(reasm
            .push(decode_udp_datagram(&f[0]).unwrap(), t0)
            .is_none());
    }

    // 再并发乱序注入 2000 个在途 1350B 双分片包（先到尾片 f[1]，隔 2000 包后再到首片 f[0]）
    let mut first_halves = Vec::with_capacity(2000);
    for idx in 0..2000u16 {
        let fid = 2000 + idx;
        let mut p = quic_pkt.clone();
        p[0] = (idx >> 8) as u8;
        p[1] = (idx & 0xFF) as u8;
        let f = encode_udp_datagrams(1, fid, &dst, &p, max_dgram);
        assert!(reasm
            .push(
                decode_udp_datagram(&f[1]).unwrap(),
                t0 + Duration::from_millis(5)
            )
            .is_none());
        first_halves.push((idx, p, f.into_iter().next().unwrap()));
    }

    let mut reassembled = 0usize;
    for (_idx, expected_p, f0) in first_halves {
        let (sid, got_dst, got_payload) = reasm
            .push(
                decode_udp_datagram(&f0).unwrap(),
                t0 + Duration::from_millis(25),
            )
            .expect("all 2000 in-flight out-of-order 1350B UDP packets must reassemble with 0% eviction");
        assert_eq!(sid, 1);
        assert_eq!(got_dst, dst);
        assert_eq!(got_payload, expected_p);
        reassembled += 1;
    }
    assert_eq!(reassembled, 2000);

    // 推进超过 800ms FRAG_TTL 后，旧孤儿半包被 O(1) 队列自动过期清理
    let f_after = encode_udp_datagrams(1, 9999, &dst, &quic_pkt, max_dgram);
    assert!(reasm
        .push(
            decode_udp_datagram(&f_after[0]).unwrap(),
            t0 + Duration::from_millis(950)
        )
        .is_none());
    assert!(reasm
        .push(
            decode_udp_datagram(&f_after[1]).unwrap(),
            t0 + Duration::from_millis(955)
        )
        .is_some());
}

#[test]
fn test_proxy_high_bdp_udp_burst_exceeding_256_batch_with_cloak_ceiling() {
    use socket2::{Domain, Protocol, Socket, Type};

    // 构造 4MiB 缓冲区的本地 UDP 突发服务器（单次收到触发信号后一口气连发 640 个 1350B 包，远超 256 批上限）
    let burst_sock = {
        let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).unwrap();
        let _ = s.set_recv_buffer_size(4 * 1024 * 1024);
        let _ = s.set_send_buffer_size(4 * 1024 * 1024);
        let bind_addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        s.bind(&bind_addr.into()).unwrap();
        let u: UdpSocket = s.into();
        u.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
        u
    };
    let burst_srv_addr = burst_sock.local_addr().unwrap();
    let burst_count: usize = 640;
    let stop_burst = Arc::new(AtomicBool::new(false));
    let stop_burst_c = Arc::clone(&stop_burst);
    let burst_h = thread::spawn(move || {
        let mut rbuf = [0u8; 2048];
        while !stop_burst_c.load(Ordering::Relaxed) {
            if let Ok((n, peer)) = burst_sock.recv_from(&mut rbuf) {
                if n == 4 && &rbuf[..4] == b"PING" {
                    let _ = burst_sock.send_to(b"PONG", peer);
                } else if n == 4 && &rbuf[..4] == b"FIRE" {
                    let mut pkt = vec![0u8; 1350];
                    for seq in 0..burst_count {
                        pkt[0..4].copy_from_slice(&(seq as u32).to_be_bytes());
                        for (i, b) in pkt[4..].iter_mut().enumerate() {
                            *b = ((seq.wrapping_mul(37) + i) & 0xFF) as u8;
                        }
                        let _ = burst_sock.send_to(&pkt, peer);
                    }
                }
            }
        }
    });

    let server_port = free_udp_port();
    let socks_port = free_tcp_port();
    let server_addr: SocketAddr = format!("127.0.0.1:{}", server_port).parse().unwrap();
    let socks_addr: SocketAddr = format!("127.0.0.1:{}", socks_port).parse().unwrap();
    let psk = b"proxy-udp-burst-640-psk".to_vec();
    let stop = Arc::new(AtomicBool::new(false));

    // 确保外层内嵌 MTU 严守 1128（外层 kVideoMtu <= 1200B 零改动）且 high_bdp 赋予 16MiB 数据报缓冲
    assert_eq!(DEFAULT_PROXY_INNER_MTU, 1128);
    let w_hbdp = compute_proxy_quic_windows(true, 400_000_000);
    assert_eq!(w_hbdp.dgram_buf_size, 16 * 1024 * 1024);

    let s_stop = Arc::clone(&stop);
    let s_psk = psk.clone();
    let srv_h = thread::spawn(move || {
        run_proxy_server(ProxyServerConfig {
            server: ServerConfig {
                listen_addr: server_addr,
                backend_addr: server_addr,
                psk: s_psk,
                stun_scope: None,
                cipher_pref: CipherPref::Auto,
                dtls_required: true,
                dtls_min_version: DtlsMinVersion::V13Only,
                workers: 1,
                max_sessions: 64,
                wan_mtu: 1488,
                udp_batch: 32,
                idle_timeout_secs: 60,
                stats_interval_secs: 0,
                wire_audit_file: None,
                telemetry: TelemetryConfig::default(),
                quiet: true,
                stop: Some(s_stop),
            },
            max_up_bps: 800_000_000,
            max_down_bps: 800_000_000,
            acl: AclConfig {
                allow: vec![
                    AclRule::parse(&format!("127.0.0.1/32:{}", burst_srv_addr.port())).unwrap(),
                ],
                deny: Vec::new(),
                reject_private: true,
                outbound_ipv4_only: true,
            },
            proxy_mtu: None,
            high_bdp: true,
        })
        .unwrap();
    });

    thread::sleep(Duration::from_millis(80));

    let c_stop = Arc::clone(&stop);
    let cli_h = thread::spawn(move || {
        run_proxy_client(ProxyClientConfig {
            client: ClientConfig {
                listen_addr: socks_addr,
                server_addr,
                psk,
                stun_scope: None,
                cipher_pref: CipherPref::Auto,
                dtls_decoy: true,
                dtls_min_version: DtlsMinVersion::V13Only,
                rotate_interval_secs: 0,
                rotate_max_bytes: 0,
                rotate_cooldown_secs: 60,
                workers: 1,
                max_sessions: 64,
                wan_mtu: 1488,
                udp_batch: 32,
                retry_ms: 150,
                max_retries: 8,
                keepalive_secs: 5,
                idle_timeout_secs: 60,
                stats_interval_secs: 0,
                lane_hunt: LaneHuntConfig::default(),
                telemetry: TelemetryConfig::default(),
                quiet: true,
                stop: Some(c_stop),
            },
            socks_listen: Some(socks_addr),
            tcp_forwards: Vec::new(),
            up_bps: 800_000_000,
            down_bps: 800_000_000,
            proxy_mtu: None,
            high_bdp: true,
            hot_config_path: None,
            reload_trigger: None,
            hot_switch_timeout_secs: 0,
        })
        .unwrap();
    });

    wait_tcp_ready(socks_addr);

    let mut u_ctrl = TcpStream::connect(socks_addr).unwrap();
    u_ctrl
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    u_ctrl.write_all(&[0x05, 0x01, 0x00]).unwrap();
    let mut g = [0u8; 2];
    u_ctrl.read_exact(&mut g).unwrap();
    assert_eq!(g, [0x05, 0x00]);
    u_ctrl
        .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .unwrap();
    let mut urep = [0u8; 10];
    u_ctrl.read_exact(&mut urep).unwrap();
    assert_eq!(urep[1], 0x00);
    let relay_ip = Ipv4Addr::new(urep[4], urep[5], urep[6], urep[7]);
    let relay_port = u16::from_be_bytes([urep[8], urep[9]]);
    let udp_relay_addr = SocketAddr::new(IpAddr::V4(relay_ip), relay_port);

    let local_udp = {
        let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).unwrap();
        let _ = s.set_recv_buffer_size(4 * 1024 * 1024);
        let _ = s.set_send_buffer_size(4 * 1024 * 1024);
        let bind_addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        s.bind(&bind_addr.into()).unwrap();
        let u: UdpSocket = s.into();
        u.set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        u
    };

    // 先等待外层 DTLS 1.3 + 内层 QUIC 握手就绪（PING -> PONG）
    local_udp
        .set_read_timeout(Some(Duration::from_millis(80)))
        .unwrap();
    let mut ping = vec![0x00, 0x00, 0x00];
    TargetAddr::from_socket_addr(burst_srv_addr).encode(&mut ping);
    ping.extend_from_slice(b"PING");
    let mut rbuf = [0u8; 4096];
    let ready_deadline = Instant::now() + Duration::from_secs(5);
    let mut tunnel_ready = false;
    while Instant::now() < ready_deadline {
        local_udp.send_to(&ping, udp_relay_addr).unwrap();
        if let Ok((rn, _)) = local_udp.recv_from(&mut rbuf) {
            let (_, alen) = TargetAddr::decode(&rbuf[3..rn]).unwrap().unwrap();
            if &rbuf[3 + alen..rn] == b"PONG" {
                tunnel_ready = true;
                break;
            }
        }
    }
    assert!(tunnel_ready, "UDP tunnel handshake must complete within 5s");
    // 排空任何重复 PONG
    while let Ok((rn, _)) = local_udp.recv_from(&mut rbuf) {
        let (_, alen) = TargetAddr::decode(&rbuf[3..rn]).unwrap().unwrap();
        assert_eq!(&rbuf[3 + alen..rn], b"PONG");
    }
    local_udp
        .set_read_timeout(Some(Duration::from_millis(600)))
        .unwrap();

    // 发送单个 "FIRE" 触发包，此后远端零后续包到达（若无 deferred_udp_reads，EPOLLET 将永久卡在 256 包！）
    let mut trigger = vec![0x00, 0x00, 0x00];
    TargetAddr::from_socket_addr(burst_srv_addr).encode(&mut trigger);
    trigger.extend_from_slice(b"FIRE");
    local_udp.send_to(&trigger, udp_relay_addr).unwrap();

    let mut received = 0usize;
    let deadline = Instant::now() + Duration::from_secs(5);
    while received < burst_count && Instant::now() < deadline {
        match local_udp.recv_from(&mut rbuf) {
            Ok((rn, _)) => {
                let (src, alen) = TargetAddr::decode(&rbuf[3..rn]).unwrap().unwrap();
                assert_eq!(src, TargetAddr::from_socket_addr(burst_srv_addr));
                let body = &rbuf[3 + alen..rn];
                assert_eq!(body.len(), 1350);
                received += 1;
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                break;
            }
            Err(e) => panic!("unexpected recv error: {}", e),
        }
    }

    assert!(
        received > 600,
        "single-trigger 640x1350B UDP burst must drain well past the 256-packet batch cap without PTO wakeup, got {}",
        received
    );

    drop(u_ctrl);
    stop.store(true, Ordering::Relaxed);
    stop_burst.store(true, Ordering::Relaxed);
    cli_h.join().unwrap();
    srv_h.join().unwrap();
    burst_h.join().unwrap();
}

/// 全场景弱网 UDP / HTTP3-QUIC 端到端压测矩阵：
/// 在外层同时注入：
///   1) ~70ms 往返基础延迟 + 0..10ms 抖动；
///   2) 20% 随机丢包 + 每 70 包连续丢弃 6 包的路由器尾丢突发（Gilbert-Elliott 突发丢包）；
///   3) 12% 跨路径乱序（额外延迟 +18ms）；
/// 并在 SOCKS5 UDP ASSOCIATE 之上同时运行：
///   A) 真实标准 `Cubic` 拥塞控制（非 Brutal！）的 `1350B` MTU 端到端 QUIC 2 MiB 下载（精确复刻 YouTube HTTP/3）；
///   B) 第二条独立 `UDP ASSOCIATE` 会话的 40 次并发小包（模拟 DNS / 游戏会话隔离，验证零跨会话阻塞）；
///   C) 线缆级 DPI 审计：断言弱网风暴下外层 SRTP 包 100% `<= 1200B`（`kVideoMtu`）且 `PT=111 <= 55 pps`。
#[test]
fn test_proxy_udp_weak_network_matrix_loss_burst_reorder_and_h3_quic() {
    let _sla_guard = SLA_BENCH_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    use quinn_proto::congestion::CubicConfig;
    use quinn_proto::TransportConfig;
    use socket2::{Domain, Protocol, Socket, Type};
    use std::cmp::Reverse;
    use std::collections::BinaryHeap;

    let make_big_udp = |bind: &str| -> UdpSocket {
        let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).unwrap();
        let _ = s.set_recv_buffer_size(4 * 1024 * 1024);
        let _ = s.set_send_buffer_size(4 * 1024 * 1024);
        let addr: SocketAddr = bind.parse().unwrap();
        s.bind(&addr.into()).unwrap();
        s.into()
    };

    // 远端 1: 真实标准 Cubic 拥塞控制的 HTTP/3 等效 QUIC 服务端（1350B UDP 包，2 MiB 负载）
    let h3_payload: Vec<u8> = (0usize..(2 * 1024 * 1024))
        .map(|i| ((i.wrapping_mul(197) ^ (i >> 5)) & 0xFF) as u8)
        .collect();
    let expected_h3_hash = Sha256::digest(&h3_payload);
    let stop = Arc::new(AtomicBool::new(false));

    let h3_srv_sock = make_big_udp("127.0.0.1:0");
    let h3_srv_addr = h3_srv_sock.local_addr().unwrap();
    h3_srv_sock.set_nonblocking(true).unwrap();
    let h3_stop = Arc::clone(&stop);
    let h3_payload_srv = h3_payload.clone();
    let h3_srv_h = thread::spawn(move || {
        let mut tc = TransportConfig::default();
        tc.initial_mtu(1350);
        tc.min_mtu(1200);
        tc.mtu_discovery_config(None);
        tc.congestion_controller_factory(Arc::new(CubicConfig::default()));
        let mut ep = Endpoint::new(
            Arc::new(build_endpoint_config(1350)),
            Some(build_quic_server_config(Arc::new(tc))),
            true,
            None,
        );
        let mut conn_opt: Option<(
            quinn_proto::ConnectionHandle,
            quinn_proto::Connection,
            SocketAddr,
        )> = None;
        let mut sent_offset = 0usize;
        let mut active_sid: Option<quinn_proto::StreamId> = None;
        let mut rbuf = [0u8; 4096];
        let mut resp_buf = Vec::new();
        let mut tx_buf = Vec::new();

        while !h3_stop.load(Ordering::Relaxed) {
            let now = Instant::now();
            while let Ok((n, peer)) = h3_srv_sock.recv_from(&mut rbuf) {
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
                        if let Ok((ch, c)) = ep.accept(inc, now, &mut resp_buf, None) {
                            conn_opt = Some((ch, c, peer));
                            sent_offset = 0;
                            active_sid = None;
                        }
                    }
                    Some(DatagramEvent::ConnectionEvent(_, cev)) => {
                        if let Some((_, ref mut c, ref mut p)) = conn_opt {
                            *p = peer;
                            c.handle_event(cev);
                        }
                    }
                    Some(DatagramEvent::Response(_)) if !resp_buf.is_empty() => {
                        let _ = h3_srv_sock.send_to(&resp_buf, peer);
                    }
                    _ => {}
                }
            }
            if let Some((ch, ref mut c, peer)) = conn_opt {
                if let Some(tm) = c.poll_timeout() {
                    if now >= tm {
                        c.handle_timeout(now);
                    }
                }
                while let Some(ev) = c.poll_endpoint_events() {
                    if let Some(cev) = ep.handle_event(ch, ev) {
                        c.handle_event(cev);
                    }
                }
                while c.poll().is_some() {}
                while let Some(sid) = c.streams().accept(Dir::Bi) {
                    // 读取客户端请求头触发下行 2 MiB 响应
                    if let Ok(mut chunks) = c.recv_stream(sid).read(true) {
                        while let Ok(Some(_)) = chunks.next(1024) {}
                        let _ = chunks.finalize();
                    }
                    active_sid = Some(sid);
                }
                if let Some(sid) = active_sid {
                    while sent_offset < h3_payload_srv.len() {
                        let end = (sent_offset + 32 * 1024).min(h3_payload_srv.len());
                        match c.send_stream(sid).write(&h3_payload_srv[sent_offset..end]) {
                            Ok(w) if w > 0 => {
                                sent_offset += w;
                                if sent_offset == h3_payload_srv.len() {
                                    let _ = c.send_stream(sid).finish();
                                }
                            }
                            _ => break,
                        }
                    }
                }
                loop {
                    tx_buf.clear();
                    let Some(tr) = c.poll_transmit(now, 1, &mut tx_buf) else {
                        break;
                    };
                    let _ = h3_srv_sock.send_to(&tx_buf[..tr.size], peer);
                }
            }
            thread::sleep(Duration::from_millis(1));
        }
    });

    // 远端 2: 独立 UDP 小包回显服务 + 远端 3: 并发 TCP 大流回显服务（验证 TCP + Cubic QUIC UDP + 小包 UDP 三流并发）
    let (dns_echo_addr, stop_dns_echo) = spawn_udp_echo_server();
    let (tcp_echo_addr, stop_tcp_echo) = spawn_tcp_echo_server();

    // 外层弱网损伤器（位于 ProxyClient 与 ProxyServer 之间）+ 实时外层线缆伪装审计
    let server_port = free_udp_port();
    let impair_port = free_udp_port();
    let socks_port = free_tcp_port();
    let server_addr: SocketAddr = format!("127.0.0.1:{}", server_port).parse().unwrap();
    let impair_addr: SocketAddr = format!("127.0.0.1:{}", impair_port).parse().unwrap();
    let socks_addr: SocketAddr = format!("127.0.0.1:{}", socks_port).parse().unwrap();

    let max_outer_pkt = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let audio_pt111_cnt = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let video_pt96_cnt = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let max_outer_c = Arc::clone(&max_outer_pkt);
    let audio_cnt_c = Arc::clone(&audio_pt111_cnt);
    let video_cnt_c = Arc::clone(&video_pt96_cnt);
    let impair_stop = Arc::clone(&stop);

    let impair_h = thread::spawn(move || {
        let sock = make_big_udp(&impair_addr.to_string());
        sock.set_nonblocking(true).unwrap();
        let mut client_peer: Option<SocketAddr> = None;
        let mut heap: BinaryHeap<Reverse<(Instant, u64, SocketAddr, Vec<u8>)>> = BinaryHeap::new();
        let mut rbuf = [0u8; 4096];
        let mut seq = 0u64;
        let mut rng = 0xD1B5_4A32_D192_ED03u64;

        while !impair_stop.load(Ordering::Relaxed) {
            let now = Instant::now();
            while let Ok((n, src)) = sock.recv_from(&mut rbuf) {
                seq += 1;
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;

                let is_srtp = n >= 12 && (128..=191).contains(&rbuf[0]);
                if is_srtp {
                    max_outer_c.fetch_max(n, Ordering::Relaxed);
                    let pt = rbuf[1] & 0x7F;
                    if pt == 111 {
                        audio_cnt_c.fetch_add(1, Ordering::Relaxed);
                    } else if pt == 96 {
                        video_cnt_c.fetch_add(1, Ordering::Relaxed);
                    }
                }

                let dst = if src == server_addr {
                    let Some(cp) = client_peer else { continue };
                    cp
                } else {
                    client_peer = Some(src);
                    server_addr
                };

                // 从第 1 个包起就注入真实恶劣网络（绝不豁免 STUN / DTLS 1.3 / CtrlHello 握手包！）：
                // 1) 握手阶段每 5 包丢 1 包（20% 握手丢包）+ 8% 重复包 + 乱序；
                // 2) 数据阶段每 70 包连续尾丢 6 包 + 额外 ~14% 随机丢包（~22% 综合丢包）+ 12% 乱序 + 5% 重复包
                if !is_srtp {
                    if seq.is_multiple_of(5) {
                        continue;
                    }
                } else {
                    let burst_phase = seq % 70;
                    if (10..16).contains(&burst_phase) || (rng % 7 == 0) {
                        continue;
                    }
                }
                let jitter_ms = (rng % 9) as u64;
                let reorder_ms = if rng % 8 == 0 { 18 } else { 0 };
                let deliver_at = now + Duration::from_millis(32 + jitter_ms + reorder_ms);
                let pkt_vec = rbuf[..n].to_vec();
                if rng % 20 == 0 {
                    heap.push(Reverse((
                        deliver_at + Duration::from_millis(6),
                        seq.wrapping_add(1_000_000),
                        dst,
                        pkt_vec.clone(),
                    )));
                }
                heap.push(Reverse((deliver_at, seq, dst, pkt_vec)));
            }

            let now = Instant::now();
            while let Some(Reverse((at, _, _, _))) = heap.peek() {
                if *at > now {
                    break;
                }
                let Reverse((_, _, dst, pkt)) = heap.pop().unwrap();
                let _ = sock.send_to(&pkt, dst);
            }
            thread::sleep(Duration::from_millis(1));
        }
    });

    let psk = b"weak-net-matrix-h3-psk-2026".to_vec();
    let s_stop = Arc::clone(&stop);
    let s_psk = psk.clone();
    let srv_h = thread::spawn(move || {
        run_proxy_server(ProxyServerConfig {
            server: ServerConfig {
                listen_addr: server_addr,
                backend_addr: server_addr,
                psk: s_psk,
                stun_scope: None,
                cipher_pref: CipherPref::Auto,
                dtls_required: true,
                dtls_min_version: DtlsMinVersion::V13Only,
                workers: 1,
                max_sessions: 64,
                wan_mtu: 1488,
                udp_batch: 32,
                idle_timeout_secs: 60,
                stats_interval_secs: 0,
                wire_audit_file: None,
                telemetry: TelemetryConfig::default(),
                quiet: true,
                stop: Some(s_stop),
            },
            max_up_bps: 400_000_000,
            max_down_bps: 400_000_000,
            acl: AclConfig {
                allow: vec![
                    AclRule::parse(&format!("127.0.0.1/32:{}", h3_srv_addr.port())).unwrap(),
                    AclRule::parse(&format!("127.0.0.1/32:{}", dns_echo_addr.port())).unwrap(),
                    AclRule::parse(&format!("127.0.0.1/32:{}", tcp_echo_addr.port())).unwrap(),
                ],
                deny: Vec::new(),
                reject_private: true,
                outbound_ipv4_only: true,
            },
            proxy_mtu: None,
            high_bdp: true,
        })
        .unwrap();
    });

    thread::sleep(Duration::from_millis(60));

    let tunnel_t0 = Instant::now();
    let c_stop = Arc::clone(&stop);
    let cli_h = thread::spawn(move || {
        run_proxy_client(ProxyClientConfig {
            client: ClientConfig {
                listen_addr: socks_addr,
                server_addr: impair_addr,
                psk,
                stun_scope: Some(server_addr.port().to_string()),
                cipher_pref: CipherPref::Auto,
                dtls_decoy: true,
                dtls_min_version: DtlsMinVersion::V13Only,
                rotate_interval_secs: 0,
                rotate_max_bytes: 0,
                rotate_cooldown_secs: 60,
                workers: 1,
                max_sessions: 64,
                wan_mtu: 1488,
                udp_batch: 32,
                retry_ms: 150,
                max_retries: 8,
                keepalive_secs: 5,
                idle_timeout_secs: 60,
                stats_interval_secs: 0,
                lane_hunt: LaneHuntConfig::default(),
                telemetry: TelemetryConfig::default(),
                quiet: true,
                stop: Some(c_stop),
            },
            socks_listen: Some(socks_addr),
            tcp_forwards: Vec::new(),
            up_bps: 150_000_000,
            down_bps: 240_000_000,
            proxy_mtu: None,
            high_bdp: true,
            hot_config_path: None,
            reload_trigger: None,
            hot_switch_timeout_secs: 0,
        })
        .unwrap();
    });

    wait_tcp_ready(socks_addr);

    let open_udp_assoc = || -> (TcpStream, SocketAddr) {
        let mut ctrl = TcpStream::connect(socks_addr).unwrap();
        ctrl.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        ctrl.write_all(&[0x05, 0x01, 0x00]).unwrap();
        let mut g = [0u8; 2];
        ctrl.read_exact(&mut g).unwrap();
        assert_eq!(g, [0x05, 0x00]);
        ctrl.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .unwrap();
        let mut urep = [0u8; 10];
        ctrl.read_exact(&mut urep).unwrap();
        assert_eq!(urep[1], 0x00);
        let ip = Ipv4Addr::new(urep[4], urep[5], urep[6], urep[7]);
        let port = u16::from_be_bytes([urep[8], urep[9]]);
        (ctrl, SocketAddr::new(IpAddr::V4(ip), port))
    };

    // 会话 B（先用 1 次小包握手确认隧道就绪，随后与 2 MiB Cubic QUIC 流并发执行 40 次独立小包探测）
    let (dns_ctrl, dns_relay_addr) = open_udp_assoc();
    let dns_sock = make_big_udp("127.0.0.1:0");
    dns_sock
        .set_read_timeout(Some(Duration::from_millis(250)))
        .unwrap();
    let mut warm_pkt = vec![0x00, 0x00, 0x00];
    TargetAddr::from_socket_addr(dns_echo_addr).encode(&mut warm_pkt);
    warm_pkt.extend_from_slice(b"READY?");
    let mut rbuf = [0u8; 2048];
    let warm_dl = Instant::now() + Duration::from_secs(12);
    let mut ready = false;
    while Instant::now() < warm_dl {
        dns_sock.send_to(&warm_pkt, dns_relay_addr).unwrap();
        if let Ok((rn, _)) = dns_sock.recv_from(&mut rbuf) {
            let (_, alen) = TargetAddr::decode(&rbuf[3..rn]).unwrap().unwrap();
            if &rbuf[3 + alen..rn] == b"READY?" {
                ready = true;
                break;
            }
        }
    }
    assert!(ready, "tunnel over 70ms weak-network link must come ready");
    while dns_sock.recv_from(&mut rbuf).is_ok() {}

    // 会话 C：并发 TCP 1 MiB 双向回显流（与 H3 QUIC 及高频 UDP 小包同场竞争重度丢包隧道）
    let tcp_worker = thread::spawn(move || {
        let tcp_payload: Vec<u8> = (0..(1024 * 1024))
            .map(|i| ((i * 53 + 7) % 251) as u8)
            .collect();
        let (ts, rep) = socks5_connect(socks_addr, &TargetAddr::from_socket_addr(tcp_echo_addr));
        assert_eq!(
            rep, 0x00,
            "concurrent TCP stream over 22% lossy link must connect"
        );
        assert_tcp_echo_payload(ts, &tcp_payload);
    });

    let dns_worker = thread::spawn(move || -> usize {
        dns_sock
            .set_read_timeout(Some(Duration::from_secs(4)))
            .unwrap();
        let mut ok_cnt = 0usize;
        let mut buf = [0u8; 512];
        for i in 0..40u32 {
            let mut q = vec![0x00, 0x00, 0x00];
            TargetAddr::from_socket_addr(dns_echo_addr).encode(&mut q);
            q.extend_from_slice(&i.to_be_bytes());
            q.extend_from_slice(&[0x5Au8; 48]);
            dns_sock.send_to(&q, dns_relay_addr).unwrap();
            let (rn, _) = dns_sock
                .recv_from(&mut buf)
                .expect("concurrent DNS UDP session must not drop or starve under 22% outer loss");
            let (_, alen) = TargetAddr::decode(&buf[3..rn]).unwrap().unwrap();
            assert_eq!(&buf[3 + alen..3 + alen + 4], &i.to_be_bytes());
            ok_cnt += 1;
        }
        drop(dns_ctrl);
        ok_cnt
    });

    // 会话 A：通过 SOCKS5 UDP ASSOCIATE 驱动真实标准 Cubic 1350B QUIC 客户端完整拉取 2 MiB
    let (h3_ctrl, h3_relay_addr) = open_udp_assoc();
    let h3_cli_sock = make_big_udp("127.0.0.1:0");
    h3_cli_sock.set_nonblocking(true).unwrap();

    let mut c_tc = TransportConfig::default();
    c_tc.initial_mtu(1350);
    c_tc.min_mtu(1200);
    c_tc.mtu_discovery_config(None);
    c_tc.stream_receive_window(quinn_proto::VarInt::from_u32(16 * 1024 * 1024));
    c_tc.receive_window(quinn_proto::VarInt::from_u32(32 * 1024 * 1024));
    c_tc.congestion_controller_factory(Arc::new(CubicConfig::default()));

    let test_t0 = Instant::now();
    let mut c_ep = Endpoint::new(Arc::new(build_endpoint_config(1350)), None, true, None);
    let (c_ch, mut c_conn) = c_ep
        .connect(
            test_t0,
            build_quic_client_config(Arc::new(c_tc)),
            h3_srv_addr,
            "youtube-h3.internal",
        )
        .unwrap();

    let mut req_sent = false;
    let mut req_sid = None;
    let mut rx_bytes = 0usize;
    let mut rx_hasher = Sha256::new();
    let mut finished = false;
    let mut tx_buf = Vec::new();
    let mut resp_buf = Vec::new();
    let mut socks_pkt = Vec::with_capacity(2048);
    let mut u_rbuf = [0u8; 4096];
    let dl_deadline = Instant::now() + Duration::from_secs(8);

    while !finished && Instant::now() < dl_deadline {
        let now = Instant::now();
        while let Ok((rn, _)) = h3_cli_sock.recv_from(&mut u_rbuf) {
            let (_, alen) = TargetAddr::decode(&u_rbuf[3..rn]).unwrap().unwrap();
            let quic_dgram = &u_rbuf[3 + alen..rn];
            resp_buf.clear();
            if let Some(DatagramEvent::ConnectionEvent(_, cev)) = c_ep.handle(
                now,
                h3_srv_addr,
                None,
                None,
                BytesMut::from(quic_dgram),
                &mut resp_buf,
            ) {
                c_conn.handle_event(cev);
            }
        }
        if let Some(tm) = c_conn.poll_timeout() {
            if now >= tm {
                c_conn.handle_timeout(now);
            }
        }
        while let Some(ev) = c_conn.poll_endpoint_events() {
            if let Some(cev) = c_ep.handle_event(c_ch, ev) {
                c_conn.handle_event(cev);
            }
        }
        while let Some(ev) = c_conn.poll() {
            if matches!(ev, Event::Connected) && !req_sent {
                let sid = c_conn.streams().open(Dir::Bi).unwrap();
                c_conn
                    .send_stream(sid)
                    .write(b"GET /video.mp4\r\n")
                    .unwrap();
                let _ = c_conn.send_stream(sid).finish();
                req_sid = Some(sid);
                req_sent = true;
            }
        }
        if let Some(sid) = req_sid {
            if let Ok(mut chunks) = c_conn.recv_stream(sid).read(true) {
                loop {
                    match chunks.next(64 * 1024) {
                        Ok(Some(ch)) => {
                            rx_bytes += ch.bytes.len();
                            rx_hasher.update(&ch.bytes);
                        }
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
            let Some(tr) = c_conn.poll_transmit(now, 1, &mut tx_buf) else {
                break;
            };
            socks_pkt.clear();
            socks_pkt.extend_from_slice(&[0x00, 0x00, 0x00]);
            TargetAddr::from_socket_addr(h3_srv_addr).encode(&mut socks_pkt);
            socks_pkt.extend_from_slice(&tx_buf[..tr.size]);
            let _ = h3_cli_sock.send_to(&socks_pkt, h3_relay_addr);
        }
        if !finished {
            thread::sleep(Duration::from_millis(1));
        }
    }

    let elapsed = test_t0.elapsed();
    let dns_ok = dns_worker.join().unwrap();
    tcp_worker.join().unwrap();
    drop(h3_ctrl);

    assert!(
        finished && rx_bytes == h3_payload.len(),
        "Cubic 1350B QUIC over SOCKS5 UDP must complete full 2 MiB under 22% random+burst loss + reorder (got {} bytes in {:?})",
        rx_bytes,
        elapsed
    );
    assert_eq!(rx_hasher.finalize(), expected_h3_hash);
    assert_eq!(
        dns_ok, 40,
        "all 40 concurrent DNS probes must succeed without cross-session HoL stall"
    );

    // 线缆级伪装不变量硬断言
    let observed_max = max_outer_pkt.load(Ordering::Relaxed);
    let audio_pkts = audio_pt111_cnt.load(Ordering::Relaxed);
    let video_pkts = video_pt96_cnt.load(Ordering::Relaxed);
    assert!(
        observed_max <= 1200,
        "outer SRTP payload must strictly obey Chromium kVideoMtu <= 1200B, got {}",
        observed_max
    );
    assert!(
        video_pkts > 500,
        "high-rate UDP stream must map onto PT=96 video packets"
    );
    let total_tunnel_elapsed = tunnel_t0.elapsed();
    let max_allowed_audio = ((total_tunnel_elapsed.as_secs_f64() + 0.5) * 105.0) as usize; // 双方向合计 <= ~100 pps (每方向 <= 50 pps)
    assert!(
        audio_pkts <= max_allowed_audio,
        "PT=111 Opus audio rate must stay strictly capped (got {} pkts in {:?})",
        audio_pkts,
        total_tunnel_elapsed
    );

    stop.store(true, Ordering::Relaxed);
    stop_dns_echo.store(true, Ordering::Relaxed);
    stop_tcp_echo.store(true, Ordering::Relaxed);
    cli_h.join().unwrap();
    srv_h.join().unwrap();
    impair_h.join().unwrap();
    h3_srv_h.join().unwrap();
}

/// 恶劣网络场景 2：传输中途遭遇「运营商 CGNAT 源端口强制重绑（1-RTT 迁移）」+「800ms 双向完全断网黑洞（电梯/切网闪断）」，
/// 验证活跃 TCP 流与存量 `SOCKS5 UDP ASSOCIATE` 会话零死锁、不断流自动恢复完成，且外层 SRTP 严守 `<= 1200B`。
#[test]
fn test_proxy_harsh_midstream_cgnat_rebind_and_800ms_blackout_tcp_udp_survival() {
    use socket2::{Domain, Protocol, Socket, Type};

    let (tcp_echo_addr, stop_tcp_echo) = spawn_tcp_echo_server();
    let (udp_echo_addr, stop_udp_echo) = spawn_udp_echo_server();

    let server_port = free_udp_port();
    let nat_port_a = free_udp_port();
    let socks_port = free_tcp_port();

    let server_addr: SocketAddr = format!("127.0.0.1:{}", server_port).parse().unwrap();
    let nat_addr_a: SocketAddr = format!("127.0.0.1:{}", nat_port_a).parse().unwrap();
    let socks_addr: SocketAddr = format!("127.0.0.1:{}", socks_port).parse().unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let latest_cport = Arc::new(std::sync::atomic::AtomicU16::new(0));
    let blackhole_cport = Arc::new(std::sync::atomic::AtomicU16::new(0));
    let blackout_active = Arc::new(AtomicBool::new(false));
    let max_outer_len = Arc::new(std::sync::atomic::AtomicUsize::new(0));

    // 真实每端口 NAT 表 + 单路径黑洞（触发 0xFFFD 1-RTT 迁移）+ 800ms 双向全断流模拟器
    let nat_stop = Arc::clone(&stop);
    let nat_latest = Arc::clone(&latest_cport);
    let nat_bh_port = Arc::clone(&blackhole_cport);
    let nat_blackout = Arc::clone(&blackout_active);
    let nat_max_len = Arc::clone(&max_outer_len);
    let nat_h = thread::spawn(move || {
        use std::collections::HashMap;
        let make_sock = |addr: SocketAddr| -> UdpSocket {
            let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).unwrap();
            let _ = s.set_recv_buffer_size(4 * 1024 * 1024);
            let _ = s.set_send_buffer_size(4 * 1024 * 1024);
            s.bind(&addr.into()).unwrap();
            let u: UdpSocket = s.into();
            u.set_nonblocking(true).unwrap();
            u
        };
        let ingress = make_sock(nat_addr_a);
        let mut nat_table: HashMap<u16, (UdpSocket, SocketAddr)> = HashMap::new();
        let mut buf = [0u8; 4096];

        while !nat_stop.load(Ordering::Relaxed) {
            let mut progressed = false;
            let bh_port = nat_bh_port.load(Ordering::Acquire);
            let blackout = nat_blackout.load(Ordering::Acquire);

            while let Ok((n, cli_addr)) = ingress.recv_from(&mut buf) {
                progressed = true;
                let cport = cli_addr.port();
                nat_latest.store(cport, Ordering::Release);
                if n >= 12 && (128..=191).contains(&buf[0]) {
                    nat_max_len.fetch_max(n, Ordering::Relaxed);
                }
                if blackout || (bh_port != 0 && cport == bh_port) {
                    continue;
                }
                let entry = nat_table.entry(cport).or_insert_with(|| {
                    let u = make_sock("127.0.0.1:0".parse().unwrap());
                    u.connect(server_addr).unwrap();
                    (u, cli_addr)
                });
                let _ = entry.0.send(&buf[..n]);
            }
            for (&cport, (usock, cli_addr)) in &nat_table {
                while let Ok(n) = usock.recv(&mut buf) {
                    progressed = true;
                    if n >= 12 && (128..=191).contains(&buf[0]) {
                        nat_max_len.fetch_max(n, Ordering::Relaxed);
                    }
                    if blackout || (bh_port != 0 && cport == bh_port) {
                        continue;
                    }
                    let _ = ingress.send_to(&buf[..n], *cli_addr);
                }
            }
            if !progressed {
                thread::sleep(Duration::from_millis(1));
            }
        }
    });

    let psk = b"harsh-cgnat-blackout-psk-02".to_vec();
    let s_stop = Arc::clone(&stop);
    let s_psk = psk.clone();
    let srv_h = thread::spawn(move || {
        run_proxy_server(ProxyServerConfig {
            server: ServerConfig {
                listen_addr: server_addr,
                backend_addr: server_addr,
                psk: s_psk,
                stun_scope: None,
                cipher_pref: CipherPref::Auto,
                dtls_required: true,
                dtls_min_version: DtlsMinVersion::V13Only,
                workers: 1,
                max_sessions: 64,
                wan_mtu: 1488,
                udp_batch: 32,
                idle_timeout_secs: 60,
                stats_interval_secs: 0,
                wire_audit_file: None,
                telemetry: TelemetryConfig::default(),
                quiet: true,
                stop: Some(s_stop),
            },
            max_up_bps: 300_000_000,
            max_down_bps: 300_000_000,
            acl: AclConfig {
                allow: vec![
                    AclRule::parse(&format!("127.0.0.1/32:{}", tcp_echo_addr.port())).unwrap(),
                    AclRule::parse(&format!("127.0.0.1/32:{}", udp_echo_addr.port())).unwrap(),
                ],
                deny: Vec::new(),
                reject_private: true,
                outbound_ipv4_only: true,
            },
            proxy_mtu: None,
            high_bdp: true,
        })
        .unwrap();
    });

    thread::sleep(Duration::from_millis(60));

    let c_stop = Arc::clone(&stop);
    let cli_h = thread::spawn(move || {
        run_proxy_client(ProxyClientConfig {
            client: ClientConfig {
                listen_addr: socks_addr,
                server_addr: nat_addr_a,
                psk,
                stun_scope: Some(server_addr.port().to_string()),
                cipher_pref: CipherPref::Auto,
                dtls_decoy: true,
                dtls_min_version: DtlsMinVersion::V13Only,
                rotate_interval_secs: 0,
                rotate_max_bytes: 0,
                rotate_cooldown_secs: 60,
                workers: 1,
                max_sessions: 64,
                wan_mtu: 1488,
                udp_batch: 32,
                retry_ms: 120,
                max_retries: 8,
                keepalive_secs: 1,
                idle_timeout_secs: 60,
                stats_interval_secs: 0,
                lane_hunt: LaneHuntConfig::default(),
                telemetry: TelemetryConfig::default(),
                quiet: true,
                stop: Some(c_stop),
            },
            socks_listen: Some(socks_addr),
            tcp_forwards: Vec::new(),
            up_bps: 200_000_000,
            down_bps: 300_000_000,
            proxy_mtu: None,
            high_bdp: true,
            hot_config_path: None,
            reload_trigger: None,
            hot_switch_timeout_secs: 0,
        })
        .unwrap();
    });

    wait_tcp_ready(socks_addr);

    // 1) 建立一条贯穿全程的 TCP 连接和一条存量 SOCKS5 UDP ASSOCIATE 会话
    let (mut tcp_s, rep) = socks5_connect(socks_addr, &TargetAddr::from_socket_addr(tcp_echo_addr));
    assert_eq!(rep, 0x00);
    tcp_s
        .set_read_timeout(Some(Duration::from_secs(16)))
        .unwrap();

    let mut u_ctrl = TcpStream::connect(socks_addr).unwrap();
    u_ctrl
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    u_ctrl.write_all(&[0x05, 0x01, 0x00]).unwrap();
    let mut g = [0u8; 2];
    u_ctrl.read_exact(&mut g).unwrap();
    u_ctrl
        .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .unwrap();
    let mut urep = [0u8; 10];
    u_ctrl.read_exact(&mut urep).unwrap();
    let udp_relay = SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(urep[4], urep[5], urep[6], urep[7])),
        u16::from_be_bytes([urep[8], urep[9]]),
    );
    let local_udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    local_udp
        .set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();

    let send_udp_check = |tag: u32| {
        let mut msg = vec![0u8; 1350];
        msg[0..4].copy_from_slice(&tag.to_be_bytes());
        for (i, b) in msg[4..].iter_mut().enumerate() {
            *b = ((tag as usize + i * 29) & 0xFF) as u8;
        }
        let mut pkt = vec![0x00, 0x00, 0x00];
        TargetAddr::from_socket_addr(udp_echo_addr).encode(&mut pkt);
        pkt.extend_from_slice(&msg);
        local_udp.send_to(&pkt, udp_relay).unwrap();
        let mut rbuf = [0u8; 4096];
        let (rn, _) = local_udp
            .recv_from(&mut rbuf)
            .expect("existing UDP session must survive CGNAT rebind and 800ms blackout");
        let (_, alen) = TargetAddr::decode(&rbuf[3..rn]).unwrap().unwrap();
        assert_eq!(&rbuf[3 + alen..rn], &msg[..]);
    };

    // 阶段 A：正常收发首批 TCP (128 KiB) + 1350B UDP
    let chunk_a: Vec<u8> = (0..(128 * 1024)).map(|i| (i % 241) as u8).collect();
    tcp_s.write_all(&chunk_a).unwrap();
    let mut got_a = vec![0u8; chunk_a.len()];
    tcp_s.read_exact(&mut got_a).unwrap();
    assert_eq!(got_a, chunk_a);
    send_udp_check(1);

    // 阶段 B：强制黑洞当前活跃 NAT 端口，逼迫隧道触发 0xFFFD 1-RTT 迁移至新 NAT 映射，同条 TCP 与 UDP 会话必须零感知续传！
    let initial_cport = latest_cport.load(Ordering::Acquire);
    assert_ne!(initial_cport, 0);
    blackhole_cport.store(initial_cport, Ordering::Release);
    let chunk_b: Vec<u8> = (0..(256 * 1024)).map(|i| ((i + 17) % 239) as u8).collect();
    tcp_s.write_all(&chunk_b).unwrap();
    send_udp_check(2);
    let mut got_b = vec![0u8; chunk_b.len()];
    tcp_s.read_exact(&mut got_b).unwrap();
    assert_eq!(got_b, chunk_b);
    assert_ne!(
        latest_cport.load(Ordering::Acquire),
        initial_cport,
        "1-RTT migration must switch tunnel onto a fresh NAT port"
    );

    // 阶段 C：注入 800ms 100% 双向断流黑洞（期间发出的 TCP + 1350B UDP 数据必须在恢复后自动重传送达！）
    blackout_active.store(true, Ordering::Release);
    let chunk_c: Vec<u8> = (0..(256 * 1024))
        .map(|i| ((i * 7 + 3) % 251) as u8)
        .collect();
    tcp_s.write_all(&chunk_c).unwrap();
    let mut blackout_udp = vec![0x00, 0x00, 0x00];
    TargetAddr::from_socket_addr(udp_echo_addr).encode(&mut blackout_udp);
    let expected_c_udp: Vec<u8> = (0..1350).map(|i| ((i * 41 + 9) & 0xFF) as u8).collect();
    blackout_udp.extend_from_slice(&expected_c_udp);
    local_udp.send_to(&blackout_udp, udp_relay).unwrap();

    thread::sleep(Duration::from_millis(800));
    blackout_active.store(false, Ordering::Release);

    let mut got_c = vec![0u8; chunk_c.len()];
    tcp_s.read_exact(&mut got_c).unwrap();
    assert_eq!(got_c, chunk_c);
    let mut rbuf = [0u8; 4096];
    let (rn, _) = local_udp
        .recv_from(&mut rbuf)
        .expect("1350B UDP sent during 800ms blackout must be delivered automatically on recovery");
    let (_, alen) = TargetAddr::decode(&rbuf[3..rn]).unwrap().unwrap();
    assert_eq!(&rbuf[3 + alen..rn], &expected_c_udp[..]);

    assert!(
        max_outer_len.load(Ordering::Relaxed) <= 1200,
        "outer SRTP ceiling <= 1200B must hold across CGNAT rebind + blackout recovery"
    );

    drop(u_ctrl);
    drop(tcp_s);
    stop.store(true, Ordering::Relaxed);
    stop_tcp_echo.store(true, Ordering::Relaxed);
    stop_udp_echo.store(true, Ordering::Relaxed);
    cli_h.join().unwrap();
    srv_h.join().unwrap();
    nat_h.join().unwrap();
}

/// 跨洋晚高峰硬指标（SLA）门禁压测：
/// 模拟真实中美晚高峰（160ms RTT + 抖动 + ~20% 随机与连续尾丢突发 + 乱序），使用 `mio::Poll` 零睡眠瓶颈驱动：
/// 1) 端到端 `BBR`（与 Google YouTube 一致）1350B QUIC-over-SOCKS5-UDP 持续吞吐（Mbps）；
/// 2) 端到端 `Cubic` 1350B QUIC-over-SOCKS5-UDP 持续吞吐（Mbps）；
/// 3) 同链路并发 `SOCKS5 TCP` 吞吐（Mbps）；
/// 4) 满载期间独立 UDP 小包会话的丢包率与 P50/P95 RTT（ms）；
/// 5) 全程外层 SRTP 100% `<= 1200B` 伪装上限。
static SLA_BENCH_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[test]
fn test_sla_transpacific_160ms_20pct_loss_bbr_cubic_tcp_and_interactive_udp() {
    let _sla_guard = SLA_BENCH_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    use mio::net::UdpSocket as MioUdp;
    use mio::{Events, Interest, Poll, Token};
    use quinn_proto::congestion::{BbrConfig, CubicConfig};
    use quinn_proto::TransportConfig;
    use socket2::{Domain, Protocol, Socket, Type};
    use std::cmp::Reverse;
    use std::collections::BinaryHeap;

    let make_mio_udp = |bind: SocketAddr| -> MioUdp {
        let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).unwrap();
        crate::constants::set_sock_buffers_clamped(&socket2::SockRef::from(&s), 8 * 1024 * 1024);
        let _ = s.set_nonblocking(true);
        s.bind(&bind.into()).unwrap();
        let std_u: UdpSocket = s.into();
        MioUdp::from_std(std_u)
    };

    let stop = Arc::new(AtomicBool::new(false));
    let (tcp_echo_addr, stop_tcp_echo) = spawn_tcp_echo_server();
    let (dns_echo_addr, stop_dns_echo) = spawn_udp_echo_server();
    let dl_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let tcp_dl_addr = dl_listener.local_addr().unwrap();
    let dl_h = thread::spawn(move || {
        let (mut s, _) = dl_listener.accept().unwrap();
        let _ = s.set_nodelay(true);
        crate::constants::set_sock_buffers_clamped(&socket2::SockRef::from(&s), 4 * 1024 * 1024);
        let mut req = [0u8; 4];
        s.read_exact(&mut req).unwrap();
        let chunk = [0x5Au8; 64 * 1024];
        for _ in 0..256 {
            s.write_all(&chunk).unwrap();
        }
    });

    // 启动事件驱动的高速 QUIC 源站（支持 BBR 或 Cubic）
    let spawn_h3_origin = |use_bbr: bool,
                           stop_flag: Arc<AtomicBool>|
     -> (SocketAddr, thread::JoinHandle<()>) {
        let mut sock = make_mio_udp("127.0.0.1:0".parse().unwrap());
        let addr = sock.local_addr().unwrap();
        let h = thread::spawn(move || {
            let mut poll = Poll::new().unwrap();
            poll.registry()
                .register(&mut sock, Token(1), Interest::READABLE)
                .unwrap();
            let mut events = Events::with_capacity(64);
            let mut tc = TransportConfig::default();
            tc.initial_mtu(1350);
            tc.min_mtu(1200);
            tc.mtu_discovery_config(None);
            tc.send_window(64 * 1024 * 1024);
            tc.receive_window(quinn_proto::VarInt::from_u32(64 * 1024 * 1024));
            tc.stream_receive_window(quinn_proto::VarInt::from_u32(32 * 1024 * 1024));
            if use_bbr {
                tc.congestion_controller_factory(Arc::new(BbrConfig::default()));
            } else {
                tc.congestion_controller_factory(Arc::new(CubicConfig::default()));
            }
            let mut ep = Endpoint::new(
                Arc::new(build_endpoint_config(1350)),
                Some(build_quic_server_config(Arc::new(tc))),
                true,
                None,
            );
            let chunk_data = vec![0xA5u8; 64 * 1024];
            let total_target = 32 * 1024 * 1024usize;
            let mut conn_opt: Option<(
                quinn_proto::ConnectionHandle,
                quinn_proto::Connection,
                SocketAddr,
                Option<quinn_proto::StreamId>,
                usize,
            )> = None;
            let mut rbuf = [0u8; 4096];
            let mut resp_buf = Vec::new();
            let mut tx_buf = Vec::new();

            while !stop_flag.load(Ordering::Relaxed) {
                let mut wait = Duration::from_millis(5);
                if let Some((_, ref mut c, _, _, _)) = conn_opt {
                    if let Some(tm) = c.poll_timeout() {
                        wait = wait.min(tm.saturating_duration_since(Instant::now()));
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
                                    if let Ok((ch, c)) = ep.accept(inc, now, &mut resp_buf, None) {
                                        conn_opt = Some((ch, c, peer, None, 0));
                                    }
                                }
                                Some(DatagramEvent::ConnectionEvent(_, cev)) => {
                                    if let Some((_, ref mut c, ref mut p, _, _)) = conn_opt {
                                        *p = peer;
                                        c.handle_event(cev);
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
                if let Some((ch, ref mut c, peer, ref mut sid_opt, ref mut sent)) = conn_opt {
                    if let Some(tm) = c.poll_timeout() {
                        if now >= tm {
                            c.handle_timeout(now);
                        }
                    }
                    while let Some(ev) = c.poll_endpoint_events() {
                        if let Some(cev) = ep.handle_event(ch, ev) {
                            c.handle_event(cev);
                        }
                    }
                    while c.poll().is_some() {}
                    while let Some(sid) = c.streams().accept(Dir::Bi) {
                        if let Ok(mut chunks) = c.recv_stream(sid).read(true) {
                            while let Ok(Some(_)) = chunks.next(1024) {}
                            let _ = chunks.finalize();
                        }
                        *sid_opt = Some(sid);
                    }
                    if let Some(sid) = *sid_opt {
                        while *sent < total_target {
                            let rem = (total_target - *sent).min(chunk_data.len());
                            match c.send_stream(sid).write(&chunk_data[..rem]) {
                                Ok(w) if w > 0 => {
                                    *sent += w;
                                    if *sent == total_target {
                                        let _ = c.send_stream(sid).finish();
                                    }
                                }
                                _ => break,
                            }
                        }
                    }
                    loop {
                        tx_buf.clear();
                        let Some(tr) = c.poll_transmit(now, 1, &mut tx_buf) else {
                            break;
                        };
                        let _ = sock.send_to(&tx_buf[..tr.size], peer);
                    }
                }
            }
        });
        (addr, h)
    };

    let (bbr_srv_addr, bbr_srv_h) = spawn_h3_origin(true, Arc::clone(&stop));
    let (cubic_srv_addr, cubic_srv_h) = spawn_h3_origin(false, Arc::clone(&stop));

    let server_port = free_udp_port();
    let impair_port = free_udp_port();
    let socks_port = free_tcp_port();
    let server_addr: SocketAddr = format!("127.0.0.1:{}", server_port).parse().unwrap();
    let impair_addr: SocketAddr = format!("127.0.0.1:{}", impair_port).parse().unwrap();
    let socks_addr: SocketAddr = format!("127.0.0.1:{}", socks_port).parse().unwrap();

    // 160ms RTT (80ms 单向) + ~18% 丢包（随机 + 连续尾丢）+ 乱序，事件驱动 mio::Poll 零 1ms 睡眠限速
    let max_outer_pkt = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let max_outer_c = Arc::clone(&max_outer_pkt);
    let impair_stop = Arc::clone(&stop);
    let impair_h = thread::spawn(move || {
        use std::collections::HashMap;
        let mut ingress = make_mio_udp(impair_addr);
        let mut poll = Poll::new().unwrap();
        poll.registry()
            .register(&mut ingress, Token(1), Interest::READABLE)
            .unwrap();
        let mut events = Events::with_capacity(128);
        let mut nat_map: HashMap<u16, (MioUdp, SocketAddr)> = HashMap::new();
        let mut tok_to_cport: HashMap<Token, u16> = HashMap::new();
        let mut next_tok = 10usize;
        let mut heap: BinaryHeap<Reverse<(Instant, u64, bool, u16, Vec<u8>)>> = BinaryHeap::new();
        let mut rbuf = [0u8; 4096];
        let mut seq = 0u64;
        let mut rng = 0x9E37_79B9_7F4A_7C15u64;

        while !impair_stop.load(Ordering::Relaxed) {
            let next_due = heap
                .peek()
                .map(|Reverse((at, _, _, _, _))| at.saturating_duration_since(Instant::now()))
                .unwrap_or(Duration::from_millis(1));
            let _ = poll.poll(&mut events, Some(next_due.min(Duration::from_millis(1))));
            let now = Instant::now();
            loop {
                match ingress.recv_from(&mut rbuf) {
                    Ok((n, cli_addr)) => {
                        let cport = cli_addr.port();
                        if !nat_map.contains_key(&cport) {
                            let mut usock = make_mio_udp("127.0.0.1:0".parse().unwrap());
                            usock.connect(server_addr).unwrap();
                            let t = Token(next_tok);
                            next_tok += 1;
                            poll.registry()
                                .register(&mut usock, t, Interest::READABLE)
                                .unwrap();
                            tok_to_cport.insert(t, cport);
                            nat_map.insert(cport, (usock, cli_addr));
                        }
                        seq += 1;
                        rng ^= rng << 13;
                        rng ^= rng >> 7;
                        rng ^= rng << 17;
                        let is_srtp = n >= 12 && (128..=191).contains(&rbuf[0]);
                        if is_srtp {
                            max_outer_c.fetch_max(n, Ordering::Relaxed);
                        }
                        let jitter = (rng % 5) as u64;
                        let deliver_at = now + Duration::from_millis(78 + jitter);
                        heap.push(Reverse((deliver_at, seq, true, cport, rbuf[..n].to_vec())));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(_) => break,
                }
            }
            for (&cport, (usock, _)) in &nat_map {
                loop {
                    match usock.recv(&mut rbuf) {
                        Ok(n) => {
                            seq += 1;
                            rng ^= rng << 13;
                            rng ^= rng >> 7;
                            rng ^= rng << 17;
                            let is_srtp = n >= 12 && (128..=191).contains(&rbuf[0]);
                            if is_srtp {
                                max_outer_c.fetch_max(n, Ordering::Relaxed);
                            }
                            // 下行（server -> client）模拟跨境晚高峰 ~18% 物理丢包（连续 4 包尾丢 + 随机丢包）+ 乱序
                            if is_srtp && seq > 40 {
                                let b = seq % 80;
                                if (10..14).contains(&b) || (rng % 8 == 0) {
                                    continue;
                                }
                            }
                            let jitter = (rng % 5) as u64;
                            let reorder = if is_srtp && (rng % 16 == 0) { 10 } else { 0 };
                            let deliver_at = now + Duration::from_millis(78 + jitter + reorder);
                            heap.push(Reverse((deliver_at, seq, false, cport, rbuf[..n].to_vec())));
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                        Err(_) => break,
                    }
                }
            }
            let now = Instant::now();
            while let Some(Reverse((at, _, _, _, _))) = heap.peek() {
                if *at > now {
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
    });

    let psk = b"sla-transpacific-160ms-psk-01".to_vec();
    let s_stop = Arc::clone(&stop);
    let s_psk = psk.clone();
    let srv_h = thread::spawn(move || {
        run_proxy_server(ProxyServerConfig {
            server: ServerConfig {
                listen_addr: server_addr,
                backend_addr: server_addr,
                psk: s_psk,
                stun_scope: None,
                cipher_pref: CipherPref::Auto,
                dtls_required: true,
                dtls_min_version: DtlsMinVersion::V13Only,
                workers: 1,
                max_sessions: 64,
                wan_mtu: 1488,
                udp_batch: 32,
                idle_timeout_secs: 60,
                stats_interval_secs: 0,
                wire_audit_file: None,
                telemetry: TelemetryConfig::default(),
                quiet: true,
                stop: Some(s_stop),
            },
            max_up_bps: 450_000_000,
            max_down_bps: 450_000_000,
            acl: AclConfig {
                allow: vec![
                    AclRule::parse(&format!("127.0.0.1/32:{}", bbr_srv_addr.port())).unwrap(),
                    AclRule::parse(&format!("127.0.0.1/32:{}", cubic_srv_addr.port())).unwrap(),
                    AclRule::parse(&format!("127.0.0.1/32:{}", tcp_echo_addr.port())).unwrap(),
                    AclRule::parse(&format!("127.0.0.1/32:{}", tcp_dl_addr.port())).unwrap(),
                    AclRule::parse(&format!("127.0.0.1/32:{}", dns_echo_addr.port())).unwrap(),
                ],
                deny: Vec::new(),
                reject_private: true,
                outbound_ipv4_only: true,
            },
            proxy_mtu: None,
            high_bdp: true,
        })
        .unwrap();
    });

    thread::sleep(Duration::from_millis(50));

    let c_stop = Arc::clone(&stop);
    let cli_h = thread::spawn(move || {
        run_proxy_client(ProxyClientConfig {
            client: ClientConfig {
                listen_addr: socks_addr,
                server_addr: impair_addr,
                psk,
                stun_scope: Some(server_addr.port().to_string()),
                cipher_pref: CipherPref::Auto,
                dtls_decoy: true,
                dtls_min_version: DtlsMinVersion::V13Only,
                rotate_interval_secs: 0,
                rotate_max_bytes: 0,
                rotate_cooldown_secs: 60,
                workers: 1,
                max_sessions: 64,
                wan_mtu: 1488,
                udp_batch: 32,
                retry_ms: 220,
                max_retries: 8,
                keepalive_secs: 5,
                idle_timeout_secs: 60,
                stats_interval_secs: 0,
                lane_hunt: LaneHuntConfig::default(),
                telemetry: TelemetryConfig::default(),
                quiet: true,
                stop: Some(c_stop),
            },
            socks_listen: Some(socks_addr),
            tcp_forwards: Vec::new(),
            up_bps: 150_000_000,
            down_bps: 380_000_000,
            proxy_mtu: None,
            high_bdp: true,
            hot_config_path: None,
            reload_trigger: None,
            hot_switch_timeout_secs: 0,
        })
        .unwrap();
    });

    wait_tcp_ready(socks_addr);

    // 1) 先校验双向回显完整性，再测量 16 MiB 单向下行 TCP 吞吐（160ms+18% 下行丢包）
    {
        let (tcp_s, rep) = socks5_connect(socks_addr, &TargetAddr::from_socket_addr(tcp_echo_addr));
        assert_eq!(rep, 0x00);
        assert_tcp_echo_payload(tcp_s, &vec![0x3Cu8; 1024 * 1024]);
    }
    let (mut dl_s, rep) = socks5_connect(socks_addr, &TargetAddr::from_socket_addr(tcp_dl_addr));
    assert_eq!(rep, 0x00);
    crate::constants::set_sock_buffers_clamped(&socket2::SockRef::from(&dl_s), 4 * 1024 * 1024);
    let t_tcp = Instant::now();
    dl_s.write_all(b"GET!").unwrap();
    let mut dl_got = 0usize;
    let mut dl_rbuf = [0u8; 64 * 1024];
    while dl_got < 16 * 1024 * 1024 {
        let n = dl_s.read(&mut dl_rbuf).unwrap();
        assert!(n > 0);
        dl_got += n;
    }
    let tcp_secs = t_tcp.elapsed().as_secs_f64();
    let tcp_mbps = (dl_got as f64 * 8.0) / (tcp_secs * 1e6);
    dl_h.join().unwrap();

    // 通用事件驱动 QUIC-over-SOCKS5-UDP 2.5s 吞吐测量器
    let bench_h3_mbps = |origin_addr: SocketAddr, use_bbr: bool, dur: Duration| -> f64 {
        let mut ctrl = TcpStream::connect(socks_addr).unwrap();
        ctrl.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        ctrl.write_all(&[0x05, 0x01, 0x00]).unwrap();
        let mut g = [0u8; 2];
        ctrl.read_exact(&mut g).unwrap();
        ctrl.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .unwrap();
        let mut urep = [0u8; 10];
        ctrl.read_exact(&mut urep).unwrap();
        let relay = SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(urep[4], urep[5], urep[6], urep[7])),
            u16::from_be_bytes([urep[8], urep[9]]),
        );

        let mut sock = make_mio_udp("127.0.0.1:0".parse().unwrap());
        let mut poll = Poll::new().unwrap();
        poll.registry()
            .register(&mut sock, Token(1), Interest::READABLE)
            .unwrap();
        let mut events = Events::with_capacity(64);

        let mut tc = TransportConfig::default();
        tc.initial_mtu(1350);
        tc.min_mtu(1200);
        tc.mtu_discovery_config(None);
        tc.stream_receive_window(quinn_proto::VarInt::from_u32(32 * 1024 * 1024));
        tc.receive_window(quinn_proto::VarInt::from_u32(64 * 1024 * 1024));
        if use_bbr {
            tc.congestion_controller_factory(Arc::new(BbrConfig::default()));
        } else {
            tc.congestion_controller_factory(Arc::new(CubicConfig::default()));
        }

        let mut ep = Endpoint::new(Arc::new(build_endpoint_config(1350)), None, true, None);
        let (ch, mut conn) = ep
            .connect(
                Instant::now(),
                build_quic_client_config(Arc::new(tc)),
                origin_addr,
                "h3-bench.internal",
            )
            .unwrap();

        let mut connected_at: Option<Instant> = None;
        let mut req_sid = None;
        let mut rx_bytes = 0usize;
        let mut tx_buf = Vec::new();
        let mut resp_buf = Vec::new();
        let mut socks_pkt = Vec::with_capacity(2048);
        let mut u_rbuf = [0u8; 4096];
        let hard_dl = Instant::now() + dur + Duration::from_secs(3);

        while Instant::now() < hard_dl {
            if let Some(t0) = connected_at {
                if t0.elapsed() >= dur {
                    break;
                }
            }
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
                if matches!(ev, Event::Connected) && connected_at.is_none() {
                    connected_at = Some(Instant::now());
                    let sid = conn.streams().open(Dir::Bi).unwrap();
                    conn.send_stream(sid).write(b"GET /stream\r\n").unwrap();
                    let _ = conn.send_stream(sid).finish();
                    req_sid = Some(sid);
                }
            }
            if let Some(sid) = req_sid {
                if let Ok(mut chunks) = conn.recv_stream(sid).read(true) {
                    while let Ok(Some(c)) = chunks.next(64 * 1024) {
                        rx_bytes += c.bytes.len();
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
                TargetAddr::from_socket_addr(origin_addr).encode(&mut socks_pkt);
                socks_pkt.extend_from_slice(&tx_buf[..tr.size]);
                let _ = sock.send_to(&socks_pkt, relay);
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
                        let (_, alen) = TargetAddr::decode(&u_rbuf[3..rn]).unwrap().unwrap();
                        resp_buf.clear();
                        if let Some(DatagramEvent::ConnectionEvent(_, cev)) = ep.handle(
                            now,
                            origin_addr,
                            None,
                            None,
                            BytesMut::from(&u_rbuf[3 + alen..rn]),
                            &mut resp_buf,
                        ) {
                            conn.handle_event(cev);
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(_) => break,
                }
            }
        }
        let dt = connected_at
            .map(|t| t.elapsed().as_secs_f64())
            .unwrap_or(dur.as_secs_f64());
        drop(ctrl);
        (rx_bytes as f64 * 8.0) / (dt * 1e6)
    };

    // 并发交互式小包 RTT 采样线程（在 BBR 大流压测期间每 60ms 采样一次 RTT）
    let (dns_ctrl, dns_relay) = {
        let mut ctrl = TcpStream::connect(socks_addr).unwrap();
        ctrl.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        ctrl.write_all(&[0x05, 0x01, 0x00]).unwrap();
        let mut g = [0u8; 2];
        ctrl.read_exact(&mut g).unwrap();
        ctrl.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .unwrap();
        let mut urep = [0u8; 10];
        ctrl.read_exact(&mut urep).unwrap();
        (
            ctrl,
            SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(urep[4], urep[5], urep[6], urep[7])),
                u16::from_be_bytes([urep[8], urep[9]]),
            ),
        )
    };
    let rtt_worker = thread::spawn(move || -> (usize, f64, f64) {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut rtts_ms = Vec::with_capacity(30);
        let mut rbuf = [0u8; 512];
        for seq in 0..30u32 {
            let mut pkt = vec![0x00, 0x00, 0x00];
            TargetAddr::from_socket_addr(dns_echo_addr).encode(&mut pkt);
            pkt.extend_from_slice(&seq.to_be_bytes());
            pkt.extend_from_slice(&[0x11u8; 32]);
            let t0 = Instant::now();
            sock.send_to(&pkt, dns_relay).unwrap();
            if let Ok((rn, _)) = sock.recv_from(&mut rbuf) {
                let (_, alen) = TargetAddr::decode(&rbuf[3..rn]).unwrap().unwrap();
                if rbuf[3 + alen..3 + alen + 4] == seq.to_be_bytes() {
                    rtts_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
                }
            }
            thread::sleep(Duration::from_millis(40));
        }
        drop(dns_ctrl);
        rtts_ms.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let n = rtts_ms.len();
        let p50 = if n > 0 { rtts_ms[n / 2] } else { 9999.0 };
        let p95 = if n > 0 {
            rtts_ms[(n * 95 / 100).min(n - 1)]
        } else {
            9999.0
        };
        (n, p50, p95)
    });

    let bbr_mbps = bench_h3_mbps(bbr_srv_addr, true, Duration::from_millis(2500));
    let (rtt_ok, p50_ms, p95_ms) = rtt_worker.join().unwrap();
    // Wait >1 RTT (250ms) so BBR's SOCKS5 teardown and 160ms in-flight pipe fully drain before Cubic HyStart++.
    thread::sleep(Duration::from_millis(250));
    let cubic_mbps = bench_h3_mbps(cubic_srv_addr, false, Duration::from_millis(3800));
    let max_wire = max_outer_pkt.load(Ordering::Relaxed);

    eprintln!(
        "[SLA-160ms-18%loss] TCP={:.2}Mbps | BBR-H3={:.2}Mbps | Cubic-H3={:.2}Mbps | SmallUDP={}/30 P50={:.1}ms P95={:.1}ms | MaxWire={}B",
        tcp_mbps, bbr_mbps, cubic_mbps, rtt_ok, p50_ms, p95_ms, max_wire
    );

    stop.store(true, Ordering::Relaxed);
    stop_tcp_echo.store(true, Ordering::Relaxed);
    stop_dns_echo.store(true, Ordering::Relaxed);
    cli_h.join().unwrap();
    srv_h.join().unwrap();
    impair_h.join().unwrap();
    bbr_srv_h.join().unwrap();
    cubic_srv_h.join().unwrap();

    // 硬性 SLA 门禁断言
    assert!(
        max_wire <= 1200,
        "SLA FAIL: outer wire packet {}B > 1200B kVideoMtu",
        max_wire
    );
    assert_eq!(
        rtt_ok, 30,
        "SLA FAIL: interactive UDP dropped packets under heavy load"
    );
    assert!(
        tcp_mbps >= 70.0,
        "SLA FAIL: TCP throughput {:.2} Mbps < 70 Mbps over 160ms+18% loss",
        tcp_mbps
    );
    assert!(
        bbr_mbps >= 60.0,
        "SLA FAIL: BBR H3 UDP throughput {:.2} Mbps < 60 Mbps over 160ms+18% loss",
        bbr_mbps
    );
    assert!(
        cubic_mbps >= 24.0,
        "SLA FAIL: Cubic H3 UDP throughput {:.2} Mbps < 24 Mbps over 160ms+18% loss",
        cubic_mbps
    );
    assert!(
        p50_ms <= 195.0,
        "SLA FAIL: interactive UDP P50 RTT {:.1}ms > 195ms (0-RTT FEC fast-path broken)",
        p50_ms
    );
    assert!(
        p95_ms <= 360.0,
        "SLA FAIL: interactive UDP P95 RTT {:.1}ms > 360ms",
        p95_ms
    );
}

/// 全维度恶劣网络 + 受限 `wan_mtu = 1280`（IPv6 最小 MTU）+ 红队线缆 DPI 伪装不变量硬门禁压测：
/// 同时注入：
/// - 双向非对称丢包（上行 10% 丢包 + 下行 16% 随机与突发丢包，同时杀伤握手包、ACK 与数据流）；
/// - 双向 8% 报文重复（Duplication）+ 12ms ECMP 乱序（Reordering）+ 100ms RTT；
/// - 外层受限 `wan_mtu = 1280`，内层强跑 `1350B` `BBR` HTTP/3 QUIC + 并发 `TCP` + 域名（`localhost`）UDP 解析；
/// 硬门禁校验：
/// 1) 恶劣握手机制下首包建连耗时 `<= 2.5s`；
/// 2) `1350B` H3 QUIC 在 `1280B` WAN MTU 下零分片且 `>= 40 Mbps`，并发 `TCP >= 50 Mbps`；
/// 3) 线缆级 DPI 审计：`MaxWire <= 1200B`、`PT=111 <= 52 pps/dir`、`PT=96` 包长标准差 `>= 100B`（拒绝矩形固定包长指纹）、
///    `M=1` 帧尾关帧率落在真实视频范围（`1%..=65%`）、Dual-SSRC 四流分离（`>= 4` 个独立 SSRC）。
#[test]
fn test_sla_bidirectional_loss_dup_reorder_ipv6_min_mtu_1280_and_wire_dpi_audit() {
    let _sla_guard = SLA_BENCH_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    use mio::net::UdpSocket as MioUdp;
    use mio::{Events, Interest, Poll, Token};
    use quinn_proto::congestion::BbrConfig;
    use quinn_proto::TransportConfig;
    use socket2::{Domain, Protocol, Socket, Type};
    use std::cmp::Reverse;
    use std::collections::{BinaryHeap, HashMap, HashSet};
    use std::sync::Mutex;

    let make_mio_udp = |bind: SocketAddr| -> MioUdp {
        let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).unwrap();
        crate::constants::set_sock_buffers_clamped(&socket2::SockRef::from(&s), 8 * 1024 * 1024);
        let _ = s.set_nonblocking(true);
        s.bind(&bind.into()).unwrap();
        let std_u: UdpSocket = s.into();
        MioUdp::from_std(std_u)
    };

    let stop = Arc::new(AtomicBool::new(false));
    let (udp_echo_addr, stop_udp_echo) = spawn_udp_echo_server();

    let dl_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let tcp_dl_addr = dl_listener.local_addr().unwrap();
    let dl_h = thread::spawn(move || {
        let (mut s, _) = dl_listener.accept().unwrap();
        let _ = s.set_nodelay(true);
        crate::constants::set_sock_buffers_clamped(&socket2::SockRef::from(&s), 4 * 1024 * 1024);
        let mut req = [0u8; 4];
        s.read_exact(&mut req).unwrap();
        let chunk = [0x6Bu8; 64 * 1024];
        for _ in 0..192 {
            s.write_all(&chunk).unwrap(); // 12 MiB
        }
    });

    // 1350B BBR H3 源站
    let mut h3_sock = make_mio_udp("127.0.0.1:0".parse().unwrap());
    let h3_srv_addr = h3_sock.local_addr().unwrap();
    let h3_stop = Arc::clone(&stop);
    let h3_srv_h = thread::spawn(move || {
        let mut poll = Poll::new().unwrap();
        poll.registry()
            .register(&mut h3_sock, Token(1), Interest::READABLE)
            .unwrap();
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
            Arc::new(build_endpoint_config(1350)),
            Some(build_quic_server_config(Arc::new(tc))),
            true,
            None,
        );
        let chunk_data = vec![0x9Cu8; 64 * 1024];
        let total_target = 32 * 1024 * 1024usize;
        let mut conn_opt: Option<(
            quinn_proto::ConnectionHandle,
            quinn_proto::Connection,
            SocketAddr,
            Option<quinn_proto::StreamId>,
            usize,
        )> = None;
        let mut rbuf = [0u8; 4096];
        let mut resp_buf = Vec::new();
        let mut tx_buf = Vec::new();

        while !h3_stop.load(Ordering::Relaxed) {
            let mut wait = Duration::from_millis(5);
            if let Some((_, ref mut c, _, _, _)) = conn_opt {
                if let Some(tm) = c.poll_timeout() {
                    wait = wait.min(tm.saturating_duration_since(Instant::now()));
                }
            }
            let _ = poll.poll(&mut events, Some(wait));
            let now = Instant::now();
            loop {
                match h3_sock.recv_from(&mut rbuf) {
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
                                if let Ok((ch, c)) = ep.accept(inc, now, &mut resp_buf, None) {
                                    conn_opt = Some((ch, c, peer, None, 0));
                                }
                            }
                            Some(DatagramEvent::ConnectionEvent(_, cev)) => {
                                if let Some((_, ref mut c, ref mut p, _, _)) = conn_opt {
                                    *p = peer;
                                    c.handle_event(cev);
                                }
                            }
                            Some(DatagramEvent::Response(_)) if !resp_buf.is_empty() => {
                                let _ = h3_sock.send_to(&resp_buf, peer);
                            }
                            _ => {}
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(_) => break,
                }
            }
            if let Some((ch, ref mut c, peer, ref mut sid_opt, ref mut sent)) = conn_opt {
                if let Some(tm) = c.poll_timeout() {
                    if now >= tm {
                        c.handle_timeout(now);
                    }
                }
                while let Some(ev) = c.poll_endpoint_events() {
                    if let Some(cev) = ep.handle_event(ch, ev) {
                        c.handle_event(cev);
                    }
                }
                while c.poll().is_some() {}
                while let Some(sid) = c.streams().accept(Dir::Bi) {
                    if let Ok(mut chunks) = c.recv_stream(sid).read(true) {
                        while let Ok(Some(_)) = chunks.next(1024) {}
                        let _ = chunks.finalize();
                    }
                    *sid_opt = Some(sid);
                }
                if let Some(sid) = *sid_opt {
                    while *sent < total_target {
                        let rem = (total_target - *sent).min(chunk_data.len());
                        match c.send_stream(sid).write(&chunk_data[..rem]) {
                            Ok(w) if w > 0 => {
                                *sent += w;
                                if *sent == total_target {
                                    let _ = c.send_stream(sid).finish();
                                }
                            }
                            _ => break,
                        }
                    }
                }
                loop {
                    tx_buf.clear();
                    let Some(tr) = c.poll_transmit(now, 1, &mut tx_buf) else {
                        break;
                    };
                    let _ = h3_sock.send_to(&tx_buf[..tr.size], peer);
                }
            }
        }
    });

    let server_port = free_udp_port();
    let impair_port = free_udp_port();
    let socks_port = free_tcp_port();
    let server_addr: SocketAddr = format!("127.0.0.1:{}", server_port).parse().unwrap();
    let impair_addr: SocketAddr = format!("127.0.0.1:{}", impair_port).parse().unwrap();
    let socks_addr: SocketAddr = format!("127.0.0.1:{}", socks_port).parse().unwrap();

    #[derive(Default)]
    struct WireStats {
        max_len: usize,
        pt111_cnt: usize,
        pt96_cnt: usize,
        pt96_marker_cnt: usize,
        pt96_tail_marker_cnt: usize,
        pt96_sum: f64,
        pt96_sq_sum: f64,
        ssrcs: HashSet<u32>,
    }
    let wire_stats = Arc::new(Mutex::new(WireStats::default()));
    let ws_c = Arc::clone(&wire_stats);
    let impair_stop = Arc::clone(&stop);

    let impair_h = thread::spawn(move || {
        let mut ingress = make_mio_udp(impair_addr);
        let mut poll = Poll::new().unwrap();
        poll.registry()
            .register(&mut ingress, Token(1), Interest::READABLE)
            .unwrap();
        let mut events = Events::with_capacity(128);
        let mut nat_map: HashMap<u16, (MioUdp, SocketAddr)> = HashMap::new();
        let mut next_tok = 10usize;
        let mut heap: BinaryHeap<Reverse<(Instant, u64, bool, u16, Vec<u8>)>> = BinaryHeap::new();
        let mut rbuf = [0u8; 4096];
        let mut seq = 0u64;
        let mut rng = 0xD1B5_4A32_D192_ED03u64;

        let inspect_wire = |pkt: &[u8], ws: &Mutex<WireStats>| {
            let n = pkt.len();
            if n >= 12 && (128..=191).contains(&pkt[0]) {
                let mut g = ws.lock().unwrap();
                if n > g.max_len {
                    g.max_len = n;
                }
                let pt_raw = pkt[1];
                // SRTCP compound reports use PT 200..=204 (byte 1 = 200..=204)
                if !(200..=210).contains(&pt_raw) {
                    let pt = pt_raw & 0x7F;
                    let marker = (pt_raw & 0x80) != 0;
                    let ssrc = u32::from_be_bytes([pkt[8], pkt[9], pkt[10], pkt[11]]);
                    g.ssrcs.insert(ssrc);
                    if pt == 111 {
                        g.pt111_cnt += 1;
                    } else if pt == 96 {
                        g.pt96_cnt += 1;
                        if marker {
                            g.pt96_marker_cnt += 1;
                            if n < 1120 {
                                g.pt96_tail_marker_cnt += 1;
                            }
                        }
                        let nf = n as f64;
                        g.pt96_sum += nf;
                        g.pt96_sq_sum += nf * nf;
                    }
                }
            }
        };

        while !impair_stop.load(Ordering::Relaxed) {
            let next_due = heap
                .peek()
                .map(|Reverse((at, _, _, _, _))| at.saturating_duration_since(Instant::now()))
                .unwrap_or(Duration::from_millis(1));
            let _ = poll.poll(&mut events, Some(next_due.min(Duration::from_millis(1))));
            let now = Instant::now();
            loop {
                match ingress.recv_from(&mut rbuf) {
                    Ok((n, cli_addr)) => {
                        let cport = cli_addr.port();
                        if !nat_map.contains_key(&cport) {
                            let mut usock = make_mio_udp("127.0.0.1:0".parse().unwrap());
                            usock.connect(server_addr).unwrap();
                            let t = Token(next_tok);
                            next_tok += 1;
                            poll.registry()
                                .register(&mut usock, t, Interest::READABLE)
                                .unwrap();
                            nat_map.insert(cport, (usock, cli_addr));
                        }
                        seq += 1;
                        rng ^= rng << 13;
                        rng ^= rng >> 7;
                        rng ^= rng << 17;
                        inspect_wire(&rbuf[..n], &ws_c);
                        // 上行：10% 丢包（含首轮握手期第 2 包故意丢弃验证抗丢包握手！）+ 8% 重复包 + 12ms 乱序
                        if seq == 2 || (seq > 12 && (rng % 10 == 0)) {
                            continue;
                        }
                        let reorder = if rng % 14 == 0 { 12 } else { 0 };
                        let at = now + Duration::from_millis(48 + (rng % 4) + reorder);
                        heap.push(Reverse((at, seq, true, cport, rbuf[..n].to_vec())));
                        if rng % 12 == 0 {
                            seq += 1;
                            heap.push(Reverse((
                                at + Duration::from_millis(3),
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
            for (&cport, (usock, _)) in &nat_map {
                loop {
                    match usock.recv(&mut rbuf) {
                        Ok(n) => {
                            seq += 1;
                            rng ^= rng << 13;
                            rng ^= rng >> 7;
                            rng ^= rng << 17;
                            inspect_wire(&rbuf[..n], &ws_c);
                            // 下行：~16% 丢包（连续 3 包尾丢 + 12.5% 随机丢包）+ 8% 重复包 + 12ms 乱序
                            if seq > 20 && ((seq % 90 < 3) || (rng % 8 == 0)) {
                                continue;
                            }
                            let reorder = if rng % 14 == 0 { 12 } else { 0 };
                            let at = now + Duration::from_millis(48 + (rng % 4) + reorder);
                            heap.push(Reverse((at, seq, false, cport, rbuf[..n].to_vec())));
                            if rng % 12 == 0 {
                                seq += 1;
                                heap.push(Reverse((
                                    at + Duration::from_millis(4),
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
            let now = Instant::now();
            while let Some(Reverse((at, _, _, _, _))) = heap.peek() {
                if *at > now {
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
    });

    let psk = b"sla-bidi-1280mtu-dpi-psk-009".to_vec();
    let s_stop = Arc::clone(&stop);
    let s_psk = psk.clone();
    let tunnel_t0 = Instant::now();

    let srv_h = thread::spawn(move || {
        run_proxy_server(ProxyServerConfig {
            server: ServerConfig {
                listen_addr: server_addr,
                backend_addr: server_addr,
                psk: s_psk,
                stun_scope: None,
                cipher_pref: CipherPref::Auto,
                dtls_required: true,
                dtls_min_version: DtlsMinVersion::V13Only,
                workers: 1,
                max_sessions: 64,
                wan_mtu: 1280, // IPv6 最小 MTU 硬约束！
                udp_batch: 32,
                idle_timeout_secs: 60,
                stats_interval_secs: 0,
                wire_audit_file: None,
                telemetry: TelemetryConfig::default(),
                quiet: true,
                stop: Some(s_stop),
            },
            max_up_bps: 400_000_000,
            max_down_bps: 400_000_000,
            acl: AclConfig {
                allow: vec![
                    AclRule::parse(&format!("127.0.0.1/32:{}", h3_srv_addr.port())).unwrap(),
                    AclRule::parse(&format!("127.0.0.1/32:{}", tcp_dl_addr.port())).unwrap(),
                    AclRule::parse(&format!("127.0.0.1/32:{}", udp_echo_addr.port())).unwrap(),
                ],
                deny: Vec::new(),
                reject_private: true,
                outbound_ipv4_only: true,
            },
            proxy_mtu: None,
            high_bdp: true,
        })
        .unwrap();
    });

    thread::sleep(Duration::from_millis(40));

    let c_stop = Arc::clone(&stop);
    let cli_h = thread::spawn(move || {
        run_proxy_client(ProxyClientConfig {
            client: ClientConfig {
                listen_addr: socks_addr,
                server_addr: impair_addr,
                psk,
                stun_scope: Some(server_addr.port().to_string()),
                cipher_pref: CipherPref::Auto,
                dtls_decoy: true,
                dtls_min_version: DtlsMinVersion::V13Only,
                rotate_interval_secs: 0,
                rotate_max_bytes: 0,
                rotate_cooldown_secs: 60,
                workers: 1,
                max_sessions: 64,
                wan_mtu: 1280, // IPv6 最小 MTU 硬约束！
                udp_batch: 32,
                retry_ms: 180,
                max_retries: 8,
                keepalive_secs: 5,
                idle_timeout_secs: 60,
                stats_interval_secs: 0,
                lane_hunt: LaneHuntConfig::default(),
                telemetry: TelemetryConfig::default(),
                quiet: true,
                stop: Some(c_stop),
            },
            socks_listen: Some(socks_addr),
            tcp_forwards: Vec::new(),
            up_bps: 200_000_000,
            down_bps: 350_000_000,
            proxy_mtu: None,
            high_bdp: true,
            hot_config_path: None,
            reload_trigger: None,
            hot_switch_timeout_secs: 0,
        })
        .unwrap();
    });

    wait_tcp_ready(socks_addr);

    // 1) 冷启动抗握手丢包时延门禁 + TCP 12 MiB 吞吐门禁
    let hs_t0 = Instant::now();
    let (mut dl_s, rep) = socks5_connect(socks_addr, &TargetAddr::from_socket_addr(tcp_dl_addr));
    let hs_secs = hs_t0.elapsed().as_secs_f64();
    assert_eq!(rep, 0x00);
    assert!(
        hs_secs <= 2.5,
        "SLA FAIL: cold-start handshake under bidi loss took {:.2}s > 2.5s",
        hs_secs
    );
    crate::constants::set_sock_buffers_clamped(&socket2::SockRef::from(&dl_s), 4 * 1024 * 1024);
    let t_tcp = Instant::now();
    dl_s.write_all(b"GET!").unwrap();
    let mut dl_got = 0usize;
    let mut dl_rbuf = [0u8; 64 * 1024];
    while dl_got < 12 * 1024 * 1024 {
        let n = dl_s.read(&mut dl_rbuf).unwrap();
        assert!(n > 0);
        dl_got += n;
    }
    let tcp_mbps = (dl_got as f64 * 8.0) / (t_tcp.elapsed().as_secs_f64() * 1e6);
    dl_h.join().unwrap();

    // 2) Domain 域名（`localhost`）异步解析 + 0-RTT FEC 双向收发校验
    {
        let mut u_ctrl = TcpStream::connect(socks_addr).unwrap();
        u_ctrl
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        u_ctrl.write_all(&[0x05, 0x01, 0x00]).unwrap();
        let mut g = [0u8; 2];
        u_ctrl.read_exact(&mut g).unwrap();
        u_ctrl
            .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .unwrap();
        let mut urep = [0u8; 10];
        u_ctrl.read_exact(&mut urep).unwrap();
        let relay_u = SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(urep[4], urep[5], urep[6], urep[7])),
            u16::from_be_bytes([urep[8], urep[9]]),
        );
        let us = UdpSocket::bind("127.0.0.1:0").unwrap();
        us.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let mut d_pkt = vec![0x00, 0x00, 0x00];
        TargetAddr::Domain("localhost".to_string(), udp_echo_addr.port()).encode(&mut d_pkt);
        d_pkt.extend_from_slice(b"DOMAIN-FEC-OK");
        us.send_to(&d_pkt, relay_u).unwrap();
        let mut rbuf = [0u8; 256];
        let (rn, _) = us
            .recv_from(&mut rbuf)
            .expect("Domain UDP over FEC must succeed");
        let (_, alen) = TargetAddr::decode(&rbuf[3..rn]).unwrap().unwrap();
        assert_eq!(&rbuf[3 + alen..rn], b"DOMAIN-FEC-OK");
    }

    // 3) 1350B BBR H3 穿透 `wan_mtu = 1280` 双向丢包/重复/乱序吞吐门禁
    let mut ctrl = TcpStream::connect(socks_addr).unwrap();
    ctrl.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    ctrl.write_all(&[0x05, 0x01, 0x00]).unwrap();
    let mut g = [0u8; 2];
    ctrl.read_exact(&mut g).unwrap();
    ctrl.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .unwrap();
    let mut urep = [0u8; 10];
    ctrl.read_exact(&mut urep).unwrap();
    let relay_addr = SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(urep[4], urep[5], urep[6], urep[7])),
        u16::from_be_bytes([urep[8], urep[9]]),
    );

    let mut c_sock = make_mio_udp("127.0.0.1:0".parse().unwrap());
    let mut poll = Poll::new().unwrap();
    poll.registry()
        .register(&mut c_sock, Token(1), Interest::READABLE)
        .unwrap();
    let mut events = Events::with_capacity(64);

    let mut c_tc = TransportConfig::default();
    c_tc.initial_mtu(1350);
    c_tc.min_mtu(1200);
    c_tc.mtu_discovery_config(None);
    c_tc.send_window(64 * 1024 * 1024);
    c_tc.receive_window(quinn_proto::VarInt::from_u32(64 * 1024 * 1024));
    c_tc.stream_receive_window(quinn_proto::VarInt::from_u32(32 * 1024 * 1024));
    c_tc.congestion_controller_factory(Arc::new(BbrConfig::default()));

    let mut c_ep = Endpoint::new(Arc::new(build_endpoint_config(1350)), None, true, None);
    let (c_ch, mut c_conn) = c_ep
        .connect(
            Instant::now(),
            build_quic_client_config(Arc::new(c_tc)),
            h3_srv_addr,
            "h3-1280mtu.internal",
        )
        .unwrap();
    let mut req_sid = None;
    let mut rx_bytes = 0usize;
    let mut connected_at: Option<Instant> = None;
    let mut tx_buf = Vec::new();
    let mut resp_buf = Vec::new();
    let mut socks_pkt = Vec::with_capacity(2048);
    let mut u_rbuf = [0u8; 4096];
    let hard_dl = Instant::now() + Duration::from_secs(6);

    while Instant::now() < hard_dl {
        if connected_at.is_some_and(|t| t.elapsed() >= Duration::from_millis(2200)) {
            break;
        }
        let now = Instant::now();
        if let Some(tm) = c_conn.poll_timeout() {
            if now >= tm {
                c_conn.handle_timeout(now);
            }
        }
        while let Some(ev) = c_conn.poll_endpoint_events() {
            if let Some(cev) = c_ep.handle_event(c_ch, ev) {
                c_conn.handle_event(cev);
            }
        }
        while let Some(ev) = c_conn.poll() {
            if matches!(ev, Event::Connected) && req_sid.is_none() {
                connected_at = Some(Instant::now());
                let sid = c_conn.streams().open(Dir::Bi).unwrap();
                c_conn.send_stream(sid).write(b"GET /4k\r\n").unwrap();
                let _ = c_conn.send_stream(sid).finish();
                req_sid = Some(sid);
            }
        }
        if let Some(sid) = req_sid {
            if let Ok(mut chunks) = c_conn.recv_stream(sid).read(true) {
                while let Ok(Some(ch)) = chunks.next(64 * 1024) {
                    rx_bytes += ch.bytes.len();
                }
                let _ = chunks.finalize();
            }
        }
        loop {
            tx_buf.clear();
            let Some(tr) = c_conn.poll_transmit(now, 1, &mut tx_buf) else {
                break;
            };
            socks_pkt.clear();
            socks_pkt.extend_from_slice(&[0x00, 0x00, 0x00]);
            TargetAddr::from_socket_addr(h3_srv_addr).encode(&mut socks_pkt);
            socks_pkt.extend_from_slice(&tx_buf[..tr.size]);
            let _ = c_sock.send_to(&socks_pkt, relay_addr);
        }
        let wait = c_conn
            .poll_timeout()
            .map(|tm| tm.saturating_duration_since(Instant::now()))
            .unwrap_or(Duration::from_millis(5))
            .min(Duration::from_millis(5));
        let _ = poll.poll(&mut events, Some(wait));
        let now = Instant::now();
        loop {
            match c_sock.recv_from(&mut u_rbuf) {
                Ok((rn, _)) => {
                    let (_, alen) = TargetAddr::decode(&u_rbuf[3..rn]).unwrap().unwrap();
                    resp_buf.clear();
                    if let Some(DatagramEvent::ConnectionEvent(_, cev)) = c_ep.handle(
                        now,
                        h3_srv_addr,
                        None,
                        None,
                        BytesMut::from(&u_rbuf[3 + alen..rn]),
                        &mut resp_buf,
                    ) {
                        c_conn.handle_event(cev);
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(_) => break,
            }
        }
    }
    let h3_dt = connected_at.unwrap().elapsed().as_secs_f64();
    let bbr_mbps = (rx_bytes as f64 * 8.0) / (h3_dt * 1e6);
    drop(ctrl);

    let total_secs = tunnel_t0.elapsed().as_secs_f64();
    let (max_len, pt111_cnt, _pt96_cnt, marker_cnt, tail_marker_cnt, stddev, n_ssrcs) = {
        let g = wire_stats.lock().unwrap();
        let mean = g.pt96_sum / (g.pt96_cnt.max(1) as f64);
        let var = (g.pt96_sq_sum / (g.pt96_cnt.max(1) as f64) - mean * mean).max(0.0);
        (
            g.max_len,
            g.pt111_cnt,
            g.pt96_cnt,
            g.pt96_marker_cnt,
            g.pt96_tail_marker_cnt,
            var.sqrt(),
            g.ssrcs.len(),
        )
    };
    let marker_fps = marker_cnt as f64 / total_secs.max(0.1);
    let tail_marker_ratio = tail_marker_cnt as f64 / (marker_cnt.max(1) as f64);

    eprintln!(
        "[SLA-1280MTU-BidiLoss-DPI] HS={:.2}s | TCP={:.2}Mbps | BBR-H3={:.2}Mbps | MaxWire={}B | PT96_StdDev={:.1}B | M1={:.1}fps (tail={:.0}%) | PT111={} ({:.1}pps) | SSRCs={}",
        hs_secs,
        tcp_mbps,
        bbr_mbps,
        max_len,
        stddev,
        marker_fps,
        tail_marker_ratio * 100.0,
        pt111_cnt,
        pt111_cnt as f64 / total_secs,
        n_ssrcs
    );

    stop.store(true, Ordering::Relaxed);
    stop_udp_echo.store(true, Ordering::Relaxed);
    cli_h.join().unwrap();
    srv_h.join().unwrap();
    impair_h.join().unwrap();
    h3_srv_h.join().unwrap();

    assert!(
        max_len <= 1200,
        "DPI FAIL: outer packet {}B > 1200B kVideoMtu",
        max_len
    );
    assert!(
        (pt111_cnt as f64) <= (total_secs + 0.5) * 105.0,
        "DPI FAIL: PT=111 Opus exceeded <=50pps/dir cap ({} in {:.2}s)",
        pt111_cnt,
        total_secs
    );
    assert!(
        stddev >= 100.0,
        "DPI FAIL: PT=96 video length stddev {:.1}B < 100B (rectangular box risk)",
        stddev
    );
    assert!(
        (12.0..=145.0).contains(&marker_fps),
        "DPI FAIL: PT=96 M=1 wall-clock frame rate {:.1} fps outside realistic 24-60fps/dir WebRTC camera range",
        marker_fps
    );
    assert!(
        tail_marker_ratio >= 0.50,
        "DPI FAIL: PT=96 M=1 tail-packet alignment {:.1}% < 50%",
        tail_marker_ratio * 100.0
    );
    assert!(
        n_ssrcs >= 4,
        "DPI FAIL: Dual-SSRC bidirectional separation expected >=4 SSRCs, got {}",
        n_ssrcs
    );
    assert!(
        tcp_mbps >= 50.0,
        "SLA FAIL: TCP over 1280 MTU + bidi loss {:.2} Mbps < 50 Mbps",
        tcp_mbps
    );
    assert!(
        bbr_mbps >= 40.0,
        "SLA FAIL: 1350B BBR H3 over 1280 MTU + bidi loss {:.2} Mbps < 40 Mbps",
        bbr_mbps
    );
}

/// 多跳 Cloak 中继（`Client -> 22%重度丢包+6包连丢突发 -> Cloak Relay (0xFFFB Trunk) -> Exit Server`）
/// 叠加 48 轮高频 TCP/UDP 会话与拒连风暴（验证 `MAX_STREAMS` 零配额泄漏 + 多跳 0-RTT FEC 高吞吐）。
#[test]
fn test_sla_multihop_relay_cloak_and_22pct_loss_session_churn_no_leak() {
    let _sla_guard = SLA_BENCH_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    use mio::net::UdpSocket as MioUdp;
    use mio::{Events, Interest, Poll, Token};
    use quinn_proto::congestion::BbrConfig;
    use quinn_proto::TransportConfig;
    use socket2::{Domain, Protocol, Socket, Type};
    use std::cmp::Reverse;
    use std::collections::{BinaryHeap, HashMap};

    let make_mio_udp = |bind: SocketAddr| -> MioUdp {
        let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).unwrap();
        crate::constants::set_sock_buffers_clamped(&socket2::SockRef::from(&s), 8 * 1024 * 1024);
        let _ = s.set_nonblocking(true);
        s.bind(&bind.into()).unwrap();
        let std_u: UdpSocket = s.into();
        MioUdp::from_std(std_u)
    };

    let stop = Arc::new(AtomicBool::new(false));
    let (tcp_echo_addr, stop_tcp_echo) = spawn_tcp_echo_server();
    let (blocked_tcp_addr, stop_blocked) = spawn_tcp_echo_server();
    let (udp_echo_addr, stop_udp_echo) = spawn_udp_echo_server();

    // H3 BBR 源站
    let mut h3_sock = make_mio_udp("127.0.0.1:0".parse().unwrap());
    let h3_srv_addr = h3_sock.local_addr().unwrap();
    let h3_stop = Arc::clone(&stop);
    let h3_srv_h = thread::spawn(move || {
        let mut poll = Poll::new().unwrap();
        poll.registry()
            .register(&mut h3_sock, Token(1), Interest::READABLE)
            .unwrap();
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
            Arc::new(build_endpoint_config(1350)),
            Some(build_quic_server_config(Arc::new(tc))),
            true,
            None,
        );
        let chunk_data = vec![0x7Eu8; 64 * 1024];
        let total_target = 32 * 1024 * 1024usize;
        let mut conn_opt: Option<(
            quinn_proto::ConnectionHandle,
            quinn_proto::Connection,
            SocketAddr,
            Option<quinn_proto::StreamId>,
            usize,
        )> = None;
        let mut rbuf = [0u8; 4096];
        let mut resp_buf = Vec::new();
        let mut tx_buf = Vec::new();
        while !h3_stop.load(Ordering::Relaxed) {
            let mut wait = Duration::from_millis(5);
            if let Some((_, ref mut c, _, _, _)) = conn_opt {
                if let Some(tm) = c.poll_timeout() {
                    wait = wait.min(tm.saturating_duration_since(Instant::now()));
                }
            }
            let _ = poll.poll(&mut events, Some(wait));
            let now = Instant::now();
            loop {
                match h3_sock.recv_from(&mut rbuf) {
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
                                if let Ok((ch, c)) = ep.accept(inc, now, &mut resp_buf, None) {
                                    conn_opt = Some((ch, c, peer, None, 0));
                                }
                            }
                            Some(DatagramEvent::ConnectionEvent(_, cev)) => {
                                if let Some((_, ref mut c, ref mut p, _, _)) = conn_opt {
                                    *p = peer;
                                    c.handle_event(cev);
                                }
                            }
                            Some(DatagramEvent::Response(_)) if !resp_buf.is_empty() => {
                                let _ = h3_sock.send_to(&resp_buf, peer);
                            }
                            _ => {}
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(_) => break,
                }
            }
            if let Some((ch, ref mut c, peer, ref mut sid_opt, ref mut sent)) = conn_opt {
                if let Some(tm) = c.poll_timeout() {
                    if now >= tm {
                        c.handle_timeout(now);
                    }
                }
                while let Some(ev) = c.poll_endpoint_events() {
                    if let Some(cev) = ep.handle_event(ch, ev) {
                        c.handle_event(cev);
                    }
                }
                while c.poll().is_some() {}
                while let Some(sid) = c.streams().accept(Dir::Bi) {
                    if let Ok(mut chunks) = c.recv_stream(sid).read(true) {
                        while let Ok(Some(_)) = chunks.next(1024) {}
                        let _ = chunks.finalize();
                    }
                    *sid_opt = Some(sid);
                }
                if let Some(sid) = *sid_opt {
                    while *sent < total_target {
                        let rem = (total_target - *sent).min(chunk_data.len());
                        match c.send_stream(sid).write(&chunk_data[..rem]) {
                            Ok(w) if w > 0 => {
                                *sent += w;
                                if *sent == total_target {
                                    let _ = c.send_stream(sid).finish();
                                }
                            }
                            _ => break,
                        }
                    }
                }
                loop {
                    tx_buf.clear();
                    let Some(tr) = c.poll_transmit(now, 1, &mut tx_buf) else {
                        break;
                    };
                    let _ = h3_sock.send_to(&tx_buf[..tr.size], peer);
                }
            }
        }
    });

    let exit_port = free_udp_port();
    let relay_port = free_udp_port();
    let impair_port = free_udp_port();
    let socks_port = free_tcp_port();
    let exit_addr: SocketAddr = format!("127.0.0.1:{}", exit_port).parse().unwrap();
    let relay_addr: SocketAddr = format!("127.0.0.1:{}", relay_port).parse().unwrap();
    let impair_addr: SocketAddr = format!("127.0.0.1:{}", impair_port).parse().unwrap();
    let socks_addr: SocketAddr = format!("127.0.0.1:{}", socks_port).parse().unwrap();

    let psk_hop1 = b"sla-relay-hop1-psk-22loss".to_vec();
    let psk_hop2 = b"sla-relay-hop2-psk-22loss".to_vec();

    // 80ms RTT + ~22% 重度丢包（含连续 6 包尾丢突发，检验 14 连丢容忍度！）
    let max_wire = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mw_c = Arc::clone(&max_wire);
    let imp_stop = Arc::clone(&stop);
    let imp_h = thread::spawn(move || {
        let mut ingress = make_mio_udp(impair_addr);
        let mut poll = Poll::new().unwrap();
        poll.registry()
            .register(&mut ingress, Token(1), Interest::READABLE)
            .unwrap();
        let mut events = Events::with_capacity(128);
        let mut nat_map: HashMap<u16, (MioUdp, SocketAddr)> = HashMap::new();
        let mut next_tok = 10usize;
        let mut heap: BinaryHeap<Reverse<(Instant, u64, bool, u16, Vec<u8>)>> = BinaryHeap::new();
        let mut rbuf = [0u8; 4096];
        let mut seq = 0u64;
        let mut rng = 0x517C_C1B7_2722_0A95u64;

        while !imp_stop.load(Ordering::Relaxed) {
            let next_due = heap
                .peek()
                .map(|Reverse((at, _, _, _, _))| at.saturating_duration_since(Instant::now()))
                .unwrap_or(Duration::from_millis(1));
            let _ = poll.poll(&mut events, Some(next_due.min(Duration::from_millis(1))));
            let now = Instant::now();
            loop {
                match ingress.recv_from(&mut rbuf) {
                    Ok((n, cli_addr)) => {
                        let cport = cli_addr.port();
                        if !nat_map.contains_key(&cport) {
                            let mut usock = make_mio_udp("127.0.0.1:0".parse().unwrap());
                            usock.connect(relay_addr).unwrap();
                            let t = Token(next_tok);
                            next_tok += 1;
                            poll.registry()
                                .register(&mut usock, t, Interest::READABLE)
                                .unwrap();
                            nat_map.insert(cport, (usock, cli_addr));
                        }
                        seq += 1;
                        if n >= 12 && (128..=191).contains(&rbuf[0]) {
                            mw_c.fetch_max(n, Ordering::Relaxed);
                        }
                        heap.push(Reverse((
                            now + Duration::from_millis(40),
                            seq,
                            true,
                            cport,
                            rbuf[..n].to_vec(),
                        )));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(_) => break,
                }
            }
            for (&cport, (usock, _)) in &nat_map {
                loop {
                    match usock.recv(&mut rbuf) {
                        Ok(n) => {
                            seq += 1;
                            rng ^= rng << 13;
                            rng ^= rng >> 7;
                            rng ^= rng << 17;
                            let is_srtp = n >= 12 && (128..=191).contains(&rbuf[0]);
                            if is_srtp {
                                mw_c.fetch_max(n, Ordering::Relaxed);
                                // 连续 6 包突发丢包 + 14% 随机丢包 ≈ 22% 重度复合丢包
                                let b = seq % 70;
                                if (15..21).contains(&b) || (rng % 7 == 0) {
                                    continue;
                                }
                            }
                            let reorder = if is_srtp && (rng % 15 == 0) { 8 } else { 0 };
                            heap.push(Reverse((
                                now + Duration::from_millis(40 + reorder),
                                seq,
                                false,
                                cport,
                                rbuf[..n].to_vec(),
                            )));
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                        Err(_) => break,
                    }
                }
            }
            let now = Instant::now();
            while let Some(Reverse((at, _, _, _, _))) = heap.peek() {
                if *at > now {
                    break;
                }
                let Reverse((_, _, to_relay, cport, pkt)) = heap.pop().unwrap();
                if let Some((usock, cli_addr)) = nat_map.get(&cport) {
                    if to_relay {
                        let _ = usock.send(&pkt);
                    } else {
                        let _ = ingress.send_to(&pkt, *cli_addr);
                    }
                }
            }
        }
    });

    let e_stop = Arc::clone(&stop);
    let e_psk = psk_hop2.clone();
    let exit_h = thread::spawn(move || {
        run_proxy_server(ProxyServerConfig {
            server: ServerConfig {
                listen_addr: exit_addr,
                backend_addr: exit_addr,
                psk: e_psk,
                stun_scope: None,
                cipher_pref: CipherPref::Auto,
                dtls_required: true,
                dtls_min_version: DtlsMinVersion::V13Only,
                workers: 1,
                max_sessions: 64,
                wan_mtu: 1488,
                udp_batch: 32,
                idle_timeout_secs: 60,
                stats_interval_secs: 0,
                wire_audit_file: None,
                telemetry: TelemetryConfig::default(),
                quiet: true,
                stop: Some(e_stop),
            },
            max_up_bps: 450_000_000,
            max_down_bps: 450_000_000,
            acl: AclConfig {
                allow: vec![
                    AclRule::parse(&format!("127.0.0.1/32:{}", tcp_echo_addr.port())).unwrap(),
                    AclRule::parse(&format!("127.0.0.1/32:{}", udp_echo_addr.port())).unwrap(),
                    AclRule::parse(&format!("127.0.0.1/32:{}", h3_srv_addr.port())).unwrap(),
                ],
                deny: Vec::new(),
                reject_private: true,
                outbound_ipv4_only: true,
            },
            proxy_mtu: None,
            high_bdp: true,
        })
        .unwrap();
    });

    thread::sleep(Duration::from_millis(40));

    let r_stop = Arc::clone(&stop);
    let r_psk1 = psk_hop1.clone();
    let relay_h = thread::spawn(move || {
        run_relay(RelayConfig {
            ingress: ServerConfig {
                listen_addr: relay_addr,
                backend_addr: exit_addr,
                psk: r_psk1,
                stun_scope: None,
                cipher_pref: CipherPref::Auto,
                dtls_required: true,
                dtls_min_version: DtlsMinVersion::V13Only,
                workers: 1,
                max_sessions: 64,
                wan_mtu: 1488,
                udp_batch: 32,
                idle_timeout_secs: 60,
                stats_interval_secs: 0,
                wire_audit_file: None,
                telemetry: TelemetryConfig::default(),
                quiet: true,
                stop: Some(r_stop.clone()),
            },
            upstream: RelayUpstreamConfig::Cloak(ClientConfig {
                listen_addr: relay_addr,
                server_addr: exit_addr,
                psk: psk_hop2,
                stun_scope: None,
                cipher_pref: CipherPref::Auto,
                dtls_decoy: true,
                dtls_min_version: DtlsMinVersion::V13Only,
                rotate_interval_secs: 0,
                rotate_max_bytes: 0,
                rotate_cooldown_secs: 60,
                workers: 1,
                max_sessions: 64,
                wan_mtu: 1488,
                udp_batch: 32,
                retry_ms: 150,
                max_retries: 8,
                keepalive_secs: 5,
                idle_timeout_secs: 60,
                stats_interval_secs: 0,
                lane_hunt: LaneHuntConfig::default(),
                telemetry: TelemetryConfig::default(),
                quiet: true,
                stop: Some(r_stop),
            }),
            hot_config_path: None,
            reload_trigger: None,
            passthrough_fallback: false,
        })
        .unwrap();
    });

    thread::sleep(Duration::from_millis(80));

    let c_stop = Arc::clone(&stop);
    let cli_h = thread::spawn(move || {
        run_proxy_client(ProxyClientConfig {
            client: ClientConfig {
                listen_addr: socks_addr,
                server_addr: impair_addr,
                psk: psk_hop1,
                stun_scope: Some(relay_addr.port().to_string()),
                cipher_pref: CipherPref::Auto,
                dtls_decoy: true,
                dtls_min_version: DtlsMinVersion::V13Only,
                rotate_interval_secs: 0,
                rotate_max_bytes: 0,
                rotate_cooldown_secs: 60,
                workers: 1,
                max_sessions: 64,
                wan_mtu: 1488,
                udp_batch: 32,
                retry_ms: 180,
                max_retries: 8,
                keepalive_secs: 5,
                idle_timeout_secs: 60,
                stats_interval_secs: 0,
                lane_hunt: LaneHuntConfig::default(),
                telemetry: TelemetryConfig::default(),
                quiet: true,
                stop: Some(c_stop),
            },
            socks_listen: Some(socks_addr),
            tcp_forwards: Vec::new(),
            up_bps: 150_000_000,
            down_bps: 240_000_000,
            proxy_mtu: None,
            high_bdp: true,
            hot_config_path: None,
            reload_trigger: None,
            hot_switch_timeout_secs: 0,
        })
        .unwrap();
    });

    wait_tcp_ready(socks_addr);

    // 1) 48 轮混合会话与拒连风暴（ACL 拒绝 + UDP ASSOCIATE 瞬开瞬关 + TCP 短流）
    for i in 0..48u32 {
        let (_, rep_deny) =
            socks5_connect(socks_addr, &TargetAddr::from_socket_addr(blocked_tcp_addr));
        assert_eq!(rep_deny, 0x02);

        let mut u_ctrl = TcpStream::connect(socks_addr).unwrap();
        u_ctrl
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        u_ctrl.write_all(&[0x05, 0x01, 0x00]).unwrap();
        let mut g = [0u8; 2];
        u_ctrl.read_exact(&mut g).unwrap();
        u_ctrl
            .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .unwrap();
        let mut urep = [0u8; 10];
        u_ctrl.read_exact(&mut urep).unwrap();
        let u_relay = SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(urep[4], urep[5], urep[6], urep[7])),
            u16::from_be_bytes([urep[8], urep[9]]),
        );
        if i % 8 == 0 {
            let us = UdpSocket::bind("127.0.0.1:0").unwrap();
            us.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let mut pkt = vec![0x00, 0x00, 0x00];
            TargetAddr::from_socket_addr(udp_echo_addr).encode(&mut pkt);
            pkt.extend_from_slice(&i.to_be_bytes());
            us.send_to(&pkt, u_relay).unwrap();
            let mut rbuf = [0u8; 128];
            let (rn, _) = us.recv_from(&mut rbuf).unwrap();
            let (_, alen) = TargetAddr::decode(&rbuf[3..rn]).unwrap().unwrap();
            assert_eq!(&rbuf[3 + alen..rn], &i.to_be_bytes());
        }
        drop(u_ctrl);
    }

    // 2) 风暴后校验 2 MiB TCP 完整性 + 多跳 22% 重度丢包下 1350B BBR H3 吞吐门禁
    let (tcp_s, rep) = socks5_connect(socks_addr, &TargetAddr::from_socket_addr(tcp_echo_addr));
    assert_eq!(rep, 0x00);
    assert_tcp_echo_payload(tcp_s, &vec![0x4Du8; 2 * 1024 * 1024]);

    let mut ctrl = TcpStream::connect(socks_addr).unwrap();
    ctrl.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    ctrl.write_all(&[0x05, 0x01, 0x00]).unwrap();
    let mut g = [0u8; 2];
    ctrl.read_exact(&mut g).unwrap();
    ctrl.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .unwrap();
    let mut urep = [0u8; 10];
    ctrl.read_exact(&mut urep).unwrap();
    let relay_u = SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(urep[4], urep[5], urep[6], urep[7])),
        u16::from_be_bytes([urep[8], urep[9]]),
    );

    let mut c_sock = make_mio_udp("127.0.0.1:0".parse().unwrap());
    let mut poll = Poll::new().unwrap();
    poll.registry()
        .register(&mut c_sock, Token(1), Interest::READABLE)
        .unwrap();
    let mut events = Events::with_capacity(64);
    let mut c_tc = TransportConfig::default();
    c_tc.initial_mtu(1350);
    c_tc.min_mtu(1200);
    c_tc.mtu_discovery_config(None);
    c_tc.send_window(64 * 1024 * 1024);
    c_tc.receive_window(quinn_proto::VarInt::from_u32(64 * 1024 * 1024));
    c_tc.stream_receive_window(quinn_proto::VarInt::from_u32(32 * 1024 * 1024));
    c_tc.congestion_controller_factory(Arc::new(BbrConfig::default()));

    let mut c_ep = Endpoint::new(Arc::new(build_endpoint_config(1350)), None, true, None);
    let (c_ch, mut c_conn) = c_ep
        .connect(
            Instant::now(),
            build_quic_client_config(Arc::new(c_tc)),
            h3_srv_addr,
            "h3-relay.internal",
        )
        .unwrap();
    let mut req_sid = None;
    let mut rx_bytes = 0usize;
    let mut connected_at: Option<Instant> = None;
    let mut tx_buf = Vec::new();
    let mut resp_buf = Vec::new();
    let mut socks_pkt = Vec::with_capacity(2048);
    let mut u_rbuf = [0u8; 4096];
    let hard_dl = Instant::now() + Duration::from_secs(6);

    while Instant::now() < hard_dl {
        if connected_at.is_some_and(|t| t.elapsed() >= Duration::from_millis(2000)) {
            break;
        }
        let now = Instant::now();
        if let Some(tm) = c_conn.poll_timeout() {
            if now >= tm {
                c_conn.handle_timeout(now);
            }
        }
        while let Some(ev) = c_conn.poll_endpoint_events() {
            if let Some(cev) = c_ep.handle_event(c_ch, ev) {
                c_conn.handle_event(cev);
            }
        }
        while let Some(ev) = c_conn.poll() {
            if matches!(ev, Event::Connected) && req_sid.is_none() {
                connected_at = Some(Instant::now());
                let sid = c_conn.streams().open(Dir::Bi).unwrap();
                c_conn.send_stream(sid).write(b"GET /relay\r\n").unwrap();
                let _ = c_conn.send_stream(sid).finish();
                req_sid = Some(sid);
            }
        }
        if let Some(sid) = req_sid {
            if let Ok(mut chunks) = c_conn.recv_stream(sid).read(true) {
                while let Ok(Some(ch)) = chunks.next(64 * 1024) {
                    rx_bytes += ch.bytes.len();
                }
                let _ = chunks.finalize();
            }
        }
        loop {
            tx_buf.clear();
            let Some(tr) = c_conn.poll_transmit(now, 1, &mut tx_buf) else {
                break;
            };
            socks_pkt.clear();
            socks_pkt.extend_from_slice(&[0x00, 0x00, 0x00]);
            TargetAddr::from_socket_addr(h3_srv_addr).encode(&mut socks_pkt);
            socks_pkt.extend_from_slice(&tx_buf[..tr.size]);
            let _ = c_sock.send_to(&socks_pkt, relay_u);
        }
        let wait = c_conn
            .poll_timeout()
            .map(|tm| tm.saturating_duration_since(Instant::now()))
            .unwrap_or(Duration::from_millis(5))
            .min(Duration::from_millis(5));
        let _ = poll.poll(&mut events, Some(wait));
        let now = Instant::now();
        loop {
            match c_sock.recv_from(&mut u_rbuf) {
                Ok((rn, _)) => {
                    let (_, alen) = TargetAddr::decode(&u_rbuf[3..rn]).unwrap().unwrap();
                    resp_buf.clear();
                    if let Some(DatagramEvent::ConnectionEvent(_, cev)) = c_ep.handle(
                        now,
                        h3_srv_addr,
                        None,
                        None,
                        BytesMut::from(&u_rbuf[3 + alen..rn]),
                        &mut resp_buf,
                    ) {
                        c_conn.handle_event(cev);
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(_) => break,
            }
        }
    }
    let bbr_mbps = (rx_bytes as f64 * 8.0) / (connected_at.unwrap().elapsed().as_secs_f64() * 1e6);
    let mw = max_wire.load(Ordering::Relaxed);
    drop(ctrl);

    eprintln!(
        "[SLA-2Hop-Relay-22%Loss-6Burst] BBR-H3={:.2}Mbps | MaxWire={}B | Churn=48/48 OK",
        bbr_mbps, mw
    );

    stop.store(true, Ordering::Relaxed);
    stop_tcp_echo.store(true, Ordering::Relaxed);
    stop_blocked.store(true, Ordering::Relaxed);
    stop_udp_echo.store(true, Ordering::Relaxed);
    cli_h.join().unwrap();
    relay_h.join().unwrap();
    exit_h.join().unwrap();
    imp_h.join().unwrap();
    h3_srv_h.join().unwrap();

    assert!(
        mw <= 1200,
        "SLA FAIL: 2-hop relay outer packet {}B > 1200B",
        mw
    );
    assert!(
        bbr_mbps >= 35.0,
        "SLA FAIL: 2-hop relay BBR H3 over 22% loss + 6-pkt burst {:.2} Mbps < 35 Mbps",
        bbr_mbps
    );
}
