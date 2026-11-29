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
    assert_eq!(w_100.stream_recv_window, 3 * mib as u32);
    assert_eq!(w_100.conn_send_window, 48 * mib);
    assert_eq!(w_100.conn_recv_window, 64 * mib as u32);

    let w_500 = compute_proxy_quic_windows(true, 500_000_000);
    assert_eq!(w_500.stream_recv_window, MAX_SAFE_STREAM_RECV_WINDOW);
    assert_eq!(w_500.conn_send_window, 48 * mib);
    assert_eq!(w_500.conn_recv_window, 64 * mib as u32);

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
    assert_eq!(windows.stream_recv_window, MAX_SAFE_STREAM_RECV_WINDOW);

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
