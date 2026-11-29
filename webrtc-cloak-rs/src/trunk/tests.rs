//! Phase 1 全链路单元与集成测试：
//! 1. A2-Lite 真 PFS（双端临时 P-256 ECDH + AEAD + Header Protection + Key Update + 抗 UKS 篡改）；
//! 2. 共享干线 VIP(<300B 15% 保底) + DRR 调度与双向 Brutal 配额协同；
//! 3. 四节点完整端到端单跨境干线多意图并发（正向 `exit-fwd-a` + 反向 `exit-rev` 复用 STRICTLY 1 条跨境隧道 +
//!    单电路热摘除另一电路 0-RST + 远端 `CtrlRateUpdate` 下行生效）；
//! 4. 反向节点自动重新并网（宿主脱网 `reachable_relays==0` 与宿主宕机失联双场景秒级换宿重连）。

#[cfg(feature = "embedded-proxy")]
use super::egress::{
    run_trunk_exit_forward, run_trunk_exit_reverse_rehoming, ReverseAnchorConfig,
    ReverseRehomingStatus, TrunkExitCircuitSpec, TrunkExitForwardConfig, TrunkExitMetrics,
    TrunkExitReverseConfig,
};
#[cfg(feature = "embedded-proxy")]
use super::ingress::{run_trunk_ingress, TrunkCircuitSpec, TrunkIngressConfig, TrunkIngressHandle};
use super::scheduler::{TrunkBandwidthCoordinator, TrunkFairScheduler};
#[cfg(feature = "embedded-proxy")]
use super::switch::{
    run_trunk_relay, LabelNextHop, LabelRoute, TrunkForwardPeerConfig, TrunkRelayConfig,
    TrunkSwitchHandle, TrunkSwitchOp,
};
#[cfg(feature = "embedded-proxy")]
use crate::client::{ClientConfig, LaneHuntConfig};
use crate::control::config::{NodeConfig, NodePhysicalCaps, NodeRole, NodeZone};
#[cfg(feature = "embedded-proxy")]
use crate::control::crypto::generate_p256_keypair;
#[cfg(feature = "embedded-proxy")]
use crate::protocol::{CipherPref, DtlsMinVersion};
#[cfg(feature = "embedded-proxy")]
use crate::proxy::brutal::BrutalConfig;
#[cfg(feature = "embedded-proxy")]
use crate::proxy::quic_crypto::{
    build_a2lite_quic_client_config, build_a2lite_quic_server_config, build_endpoint_config,
    build_transport_config, A2LiteConfig, A2LiteContext,
};
#[cfg(feature = "embedded-proxy")]
use crate::proxy::AclConfig;
#[cfg(feature = "embedded-proxy")]
use crate::server::ServerConfig;
#[cfg(feature = "embedded-proxy")]
use crate::telemetry::TelemetryConfig;
#[cfg(feature = "embedded-proxy")]
use bytes::BytesMut;
#[cfg(feature = "embedded-proxy")]
use quinn_proto::{DatagramEvent, Dir, Endpoint, Event};
#[cfg(feature = "embedded-proxy")]
use std::io::{Read, Write};
#[cfg(feature = "embedded-proxy")]
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
#[cfg(feature = "embedded-proxy")]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(feature = "embedded-proxy")]
use std::sync::Arc;
#[cfg(feature = "embedded-proxy")]
use std::thread;
use std::time::{Duration, Instant};

#[test]
fn test_trunk_fair_scheduler_vip_cap_and_drr_weights() {
    let mut sched = TrunkFairScheduler::new();
    sched.set_label_weight(1, 2);
    sched.set_label_weight(2, 1);

    // 1) 注入大量 1200B 大包（label 1 与 label 2）以及少量 120B VIP 小包（label 99）
    for _ in 0..30 {
        sched.enqueue(1, vec![0x11; 1200]);
        sched.enqueue(2, vec![0x22; 1200]);
    }
    for _ in 0..4 {
        sched.enqueue(99, vec![0x99; 120]);
    }

    // 最初几个出队包必须优先送出 VIP 小包（交互低抖动）
    let mut first_four_vip = 0usize;
    let mut bytes_l1 = 0usize;
    let mut bytes_l2 = 0usize;
    let mut idx = 0usize;
    while let Some((label, pkt)) = sched.dequeue() {
        if idx < 4 && label == 99 {
            first_four_vip += 1;
        }
        if label == 1 {
            bytes_l1 += pkt.len();
        } else if label == 2 {
            bytes_l2 += pkt.len();
        }
        idx += 1;
    }
    assert_eq!(
        first_four_vip, 4,
        "all 4 VIP small packets should cut ahead"
    );
    assert_eq!(bytes_l1, 30 * 1200);
    assert_eq!(bytes_l2, 30 * 1200);

    // 2) VIP 洪泛防饿死测试：200 个 200B VIP 小包与 20 个 1200B 普通大包竞争
    let mut flood = TrunkFairScheduler::new();
    for _ in 0..200 {
        flood.enqueue(99, vec![0xaa; 200]);
    }
    for _ in 0..20 {
        flood.enqueue(1, vec![0xbb; 1200]);
    }
    let mut vip_bytes_in_first_30 = 0usize;
    let mut normal_bytes_in_first_30 = 0usize;
    for _ in 0..30 {
        let (lbl, pkt) = flood.dequeue().unwrap();
        if lbl == 99 {
            vip_bytes_in_first_30 += pkt.len();
        } else {
            normal_bytes_in_first_30 += pkt.len();
        }
    }
    assert!(
        normal_bytes_in_first_30 > vip_bytes_in_first_30,
        "VIP flood must NOT starve bulk traffic: vip={} normal={}",
        vip_bytes_in_first_30,
        normal_bytes_in_first_30
    );

    // 3) DRR 权重公平性：label 1 (weight=2) 在前 15 个大包窗口内应获得约 2x 流量
    let mut weighted = TrunkFairScheduler::new();
    weighted.set_label_weight(1, 2);
    weighted.set_label_weight(2, 1);
    for _ in 0..30 {
        weighted.enqueue(1, vec![0x11; 1200]);
        weighted.enqueue(2, vec![0x22; 1200]);
    }
    let mut w1 = 0usize;
    let mut w2 = 0usize;
    for _ in 0..15 {
        let (lbl, pkt) = weighted.dequeue().unwrap();
        if lbl == 1 {
            w1 += pkt.len();
        } else {
            w2 += pkt.len();
        }
    }
    assert!(
        w1 >= w2 * 3 / 2,
        "DRR weight=2 should clearly outweigh weight=1 in partial window: w1={} w2={}",
        w1,
        w2
    );
}

#[test]
fn test_trunk_bandwidth_coordinator_cooperative_budget_and_hysteresis() {
    let t0 = Instant::now();
    // 100 Mbps 上行 / 300 Mbps 下行共享干线 -> 0.9x 有效上限 90M / 270M
    let mut coord = TrunkBandwidthCoordinator::new(100_000_000, 300_000_000);
    assert_eq!(coord.effective_caps(), (90_000_000, 270_000_000));

    coord.register_circuit(101, 2, 5_000_000, 10_000_000, 100_000_000, 300_000_000);
    coord.register_circuit(102, 1, 5_000_000, 10_000_000, 100_000_000, 300_000_000);

    // 初始均空闲 -> 按权重 2:1 分配，总和严格 <= 0.9x
    let init = coord.rebalance(t0, true);
    assert_eq!(init.len(), 2);
    let sum_up: u64 = init.iter().map(|u| u.up_bps).sum();
    let sum_down: u64 = init.iter().map(|u| u.down_bps).sum();
    assert!(sum_up <= 90_000_000 && sum_down <= 270_000_000);

    // 仅电路 101 活跃 -> 空闲电路 102 让渡余量，101 获得绝大部分带宽
    let t1 = t0 + Duration::from_secs(1);
    coord.mark_active(101, t1);
    let u1 = coord.rebalance(t1, false);
    assert_eq!(u1.len(), 2);
    let c101 = u1.iter().find(|u| u.label == 101).unwrap();
    let c102 = u1.iter().find(|u| u.label == 102).unwrap();
    assert!(
        c101.down_bps >= 240_000_000,
        "active circuit gets idle surplus: {:?}",
        c101
    );
    assert!(
        c102.down_bps <= 15_000_000,
        "idle circuit shrinks to floor: {:?}",
        c102
    );
    assert!(c101.down_bps + c102.down_bps <= 270_000_000);

    // 冷却期内重复 rebalance 必须静默（防抖）
    assert!(coord
        .rebalance(t1 + Duration::from_millis(100), false)
        .is_empty());

    // 102 也活跃 -> 双方按 2:1 公平共享且总和永不突破 0.9x
    let t2 = t1 + Duration::from_secs(1);
    coord.mark_active(101, t2);
    coord.mark_active(102, t2);
    let u2 = coord.rebalance(t2, false);
    assert_eq!(u2.len(), 2);
    let b101 = u2.iter().find(|u| u.label == 101).unwrap();
    let b102 = u2.iter().find(|u| u.label == 102).unwrap();
    assert!(b101.down_bps + b102.down_bps <= 270_000_000);
    assert!(b101.down_bps > b102.down_bps);

    // 验证：1) 注水法余量回收（低上限电路被 max_down_bps 截断后，富余带宽自动归还高权重电路）；
    //      2) 后台小包（< 64 KiB）不触发带宽争抢，主电路独享全部余量。
    let mut wf = TrunkBandwidthCoordinator::new(150_000_000, 500_000_000); // 0.9x = 450M
    wf.register_circuit(101, 2, 10_000_000, 10_000_000, 150_000_000, 450_000_000);
    wf.register_circuit(102, 1, 5_000_000, 10_000_000, 50_000_000, 80_000_000);
    wf.record_traffic(101, 128 * 1024, t0);
    // 102 仅收发少量后台 DNS/保活小包（远低于 64 KiB 阈值）-> 不得抢占 101 带宽！
    for _ in 0..10 {
        wf.record_traffic(102, 96, t0);
    }
    let w1 = wf.rebalance(t0, true);
    let w1_101 = w1.iter().find(|u| u.label == 101).unwrap();
    let w1_102 = w1.iter().find(|u| u.label == 102).unwrap();
    assert_eq!(
        w1_102.down_bps, 10_000_000,
        "idle chatter circuit must stay at standby floor"
    );
    assert_eq!(
        w1_101.down_bps, 440_000_000,
        "main circuit must claim full remaining trunk budget"
    );

    // 102 开始真实下载（>= 64 KiB）-> 102 封顶 80M，注水回收 150M-80M=70M 给 101，101 获得 370M！
    let t3 = t0 + Duration::from_secs(1);
    wf.record_traffic(101, 128 * 1024, t3);
    wf.record_traffic(102, 128 * 1024, t3);
    let w2 = wf.rebalance(t3, false);
    let w2_101 = w2.iter().find(|u| u.label == 101).unwrap();
    let w2_102 = w2.iter().find(|u| u.label == 102).unwrap();
    assert_eq!(
        w2_102.down_bps, 80_000_000,
        "capped circuit hits its max_down_bps"
    );
    assert_eq!(
        w2_101.down_bps, 370_000_000,
        "water-filling must return capped circuit surplus to main circuit"
    );
}

#[cfg(feature = "embedded-proxy")]
fn run_a2lite_pair(c_cfg: A2LiteConfig, s_cfg: A2LiteConfig, expect_ok: bool) {
    let now = Instant::now();
    let mtu = 1200u16;
    let c_brutal = Arc::new(BrutalConfig::new(20_000_000));
    let s_brutal = Arc::new(BrutalConfig::new(20_000_000));
    let c_tr = build_transport_config(mtu, c_brutal, 30, None);
    let s_tr = build_transport_config(mtu, s_brutal, 30, None);

    let mut c_ep = Endpoint::new(Arc::new(build_endpoint_config(mtu)), None, true, None);
    let mut s_ep = Endpoint::new(
        Arc::new(build_endpoint_config(mtu)),
        Some(build_a2lite_quic_server_config(s_tr, s_cfg)),
        true,
        None,
    );
    let c_addr: SocketAddr = "127.0.0.1:41001".parse().unwrap();
    let s_addr: SocketAddr = "127.0.0.1:41002".parse().unwrap();

    let (c_h, mut c_conn) = c_ep
        .connect(
            now,
            build_a2lite_quic_client_config(c_tr, c_cfg),
            s_addr,
            "a2",
        )
        .unwrap();
    let mut s_conn_opt = None;
    let mut s_h_opt = None;
    let mut c_ok = false;
    let mut s_ok = false;
    let mut saw_error = false;
    let mut tx_buf = Vec::new();
    let mut resp_buf = Vec::new();

    for step in 0..50 {
        let t = now + Duration::from_millis(step * 5);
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
                    if let Ok((sh, sc)) = s_ep.accept(inc, t, &mut resp_buf, None) {
                        s_h_opt = Some(sh);
                        s_conn_opt = Some(sc);
                    }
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
            if let Some(cev) = c_ep.handle_event(c_h, ev) {
                c_conn.handle_event(cev);
            }
        }
        while let Some(ev) = c_conn.poll() {
            match ev {
                Event::Connected => c_ok = true,
                Event::ConnectionLost { .. } => saw_error = true,
                _ => {}
            }
        }
        if let (Some(sh), Some(ref mut sc)) = (s_h_opt, s_conn_opt.as_mut()) {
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
                    Event::Connected => s_ok = true,
                    Event::ConnectionLost { .. } => saw_error = true,
                    _ => {}
                }
            }
        }
        if (c_ok && s_ok) || (!expect_ok && saw_error) {
            break;
        }
    }

    if !expect_ok {
        assert!(
            !(c_ok && s_ok),
            "tampered/UKS-mismatched A2-Lite handshake MUST fail"
        );
        return;
    }
    assert!(c_ok && s_ok, "A2-Lite PFS handshake failed");

    // 发送带明文特征标记的载荷 + 触发 QUIC Key Update 密钥轮换，校验中继视角 0 明文泄露
    let mut s_conn = s_conn_opt.unwrap();
    let secret_marker = b"SECRET-SOCKS5-DOMAIN.private.example.com";
    let mut payload = Vec::new();
    for _ in 0..400 {
        payload.extend_from_slice(secret_marker);
    }
    let sid = c_conn.streams().open(Dir::Bi).unwrap();
    let mut sent = 0usize;
    let mut recv = Vec::new();
    let mut key_updated = false;

    for step in 50..500 {
        let t = now + Duration::from_millis(step * 2);
        if sent < payload.len() {
            if let Ok(n) = c_conn.send_stream(sid).write(&payload[sent..]) {
                sent += n;
                if sent >= payload.len() / 2 && !key_updated {
                    // 触发 QUIC 1-RTT 对称 Key Update，验证 A2LiteSession::next_1rtt_keys 无断流轮换
                    c_conn.force_key_update();
                    key_updated = true;
                }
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
            let wire = &tx_buf[..tr.size];
            assert!(
                !wire
                    .windows(secret_marker.len())
                    .any(|w| w == secret_marker),
                "A2-Lite wire packet leaked plaintext marker to intermediate relay!"
            );
            resp_buf.clear();
            if let Some(DatagramEvent::ConnectionEvent(_, cev)) =
                s_ep.handle(t, c_addr, None, None, BytesMut::from(wire), &mut resp_buf)
            {
                s_conn.handle_event(cev);
            }
        }
        while s_conn.streams().accept(Dir::Bi).is_some() {}
        if let Ok(mut chunks) = s_conn.recv_stream(sid).read(true) {
            while let Ok(Some(ch)) = chunks.next(16 * 1024) {
                recv.extend_from_slice(&ch.bytes);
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
        if recv.len() == payload.len() {
            break;
        }
    }
    assert!(key_updated, "key update should have been exercised");
    assert_eq!(recv, payload, "A2-Lite payload mismatch after Key Update");
}

#[cfg(feature = "embedded-proxy")]
#[test]
fn test_a2lite_pfs_aes_chacha_key_update_and_uks_rejection() {
    let (c_sk, c_pk) = generate_p256_keypair();
    let (s_sk, s_pk) = generate_p256_keypair();
    let ctx = A2LiteContext {
        intent_id: "main".to_string(),
        circuit_id: 101,
        ingress_id: "client-ingress".to_string(),
        exit_id: "exit-fwd-a".to_string(),
        epoch: 7,
    };

    // 1) AES-128-GCM + 双向 P-256 节点签名 + Key Update + 零明文泄露
    let c_aes = A2LiteConfig {
        psk: b"a2lite-circuit-secret-101".to_vec(),
        local_node_sk: Some(c_sk),
        peer_node_pk: Some(s_pk),
        context: ctx.clone(),
        use_chacha: false,
    };
    let s_aes = A2LiteConfig {
        psk: b"a2lite-circuit-secret-101".to_vec(),
        local_node_sk: Some(s_sk),
        peer_node_pk: Some(c_pk),
        context: ctx.clone(),
        use_chacha: false,
    };
    run_a2lite_pair(c_aes.clone(), s_aes.clone(), true);

    // 2) ChaCha20-Poly1305 模式同样通过完整握手与 Key Update
    let mut c_cha = c_aes.clone();
    let mut s_cha = s_aes.clone();
    c_cha.use_chacha = true;
    s_cha.use_chacha = true;
    run_a2lite_pair(c_cha, s_cha, true);

    // 3) UKS 跨电路嫁接拦截：仅改 exit_id -> 必须握手失败
    let mut bad_ctx = ctx.clone();
    bad_ctx.exit_id = "exit-fwd-b".to_string();
    let mut s_uks = s_aes.clone();
    s_uks.context = bad_ctx;
    run_a2lite_pair(c_aes.clone(), s_uks, false);

    // 4) 冒充节点静态公钥签名校验拦截
    let (_evil_sk, evil_pk) = generate_p256_keypair();
    let mut s_bad_pk = s_aes;
    s_bad_pk.peer_node_pk = Some(evil_pk);
    run_a2lite_pair(c_aes, s_bad_pk, false);
}

#[cfg(feature = "embedded-proxy")]
fn free_udp_port() -> u16 {
    UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

#[cfg(feature = "embedded-proxy")]
fn free_tcp_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

#[cfg(feature = "embedded-proxy")]
fn make_test_server_cfg(port: u16, psk: &[u8], scope: &str, stop: Arc<AtomicBool>) -> ServerConfig {
    ServerConfig {
        listen_addr: format!("127.0.0.1:{}", port).parse().unwrap(),
        backend_addr: "127.0.0.1:9".parse().unwrap(),
        psk: psk.to_vec(),
        stun_scope: Some(scope.to_string()),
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
        stop: Some(stop),
    }
}

#[cfg(feature = "embedded-proxy")]
fn make_test_client_cfg(port: u16, psk: &[u8], scope: &str, stop: Arc<AtomicBool>) -> ClientConfig {
    ClientConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        server_addr: format!("127.0.0.1:{}", port).parse().unwrap(),
        psk: psk.to_vec(),
        stun_scope: Some(scope.to_string()),
        cipher_pref: CipherPref::Auto,
        dtls_decoy: true,
        dtls_min_version: DtlsMinVersion::V13Only,
        rotate_interval_secs: 0,
        rotate_max_bytes: 0,
        rotate_cooldown_secs: 60,
        workers: 1,
        max_sessions: 8,
        wan_mtu: 1488,
        udp_batch: 0,
        retry_ms: 100,
        max_retries: 20,
        keepalive_secs: 5,
        idle_timeout_secs: 60,
        stats_interval_secs: 0,
        lane_hunt: LaneHuntConfig::default(),
        telemetry: TelemetryConfig::default(),
        quiet: true,
        stop: Some(stop),
    }
}

#[cfg(feature = "embedded-proxy")]
fn spawn_tcp_echo_server(tag: u8, stop: Arc<AtomicBool>) -> (SocketAddr, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let h = thread::spawn(move || {
        while !stop.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut s, _)) => {
                    let _ = s.set_nonblocking(false);
                    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                    thread::spawn(move || {
                        let mut buf = [0u8; 4096];
                        while let Ok(n) = s.read(&mut buf) {
                            if n == 0 {
                                break;
                            }
                            for b in &mut buf[..n] {
                                *b ^= tag;
                            }
                            if s.write_all(&buf[..n]).is_err() {
                                break;
                            }
                        }
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });
    (addr, h)
}

#[cfg(feature = "embedded-proxy")]
fn socks5_roundtrip(socks_addr: SocketAddr, target: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut s = TcpStream::connect_timeout(&socks_addr, Duration::from_secs(3)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(6))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(6))).unwrap();
    // Greeting: NO AUTH
    s.write_all(&[0x05, 0x01, 0x00]).unwrap();
    let mut resp = [0u8; 2];
    s.read_exact(&mut resp).unwrap();
    assert_eq!(resp, [0x05, 0x00]);
    // CONNECT IPv4
    let SocketAddr::V4(v4) = target else {
        panic!("expected ipv4 target");
    };
    let mut req = vec![0x05, 0x01, 0x00, 0x01];
    req.extend_from_slice(&v4.ip().octets());
    req.extend_from_slice(&v4.port().to_be_bytes());
    s.write_all(&req).unwrap();
    let mut rep = [0u8; 10];
    s.read_exact(&mut rep).unwrap();
    assert_eq!(rep[1], 0x00, "SOCKS5 CONNECT failed: {:?}", rep);

    s.write_all(payload).unwrap();
    let mut out = vec![0u8; payload.len()];
    s.read_exact(&mut out).unwrap();
    out
}

#[cfg(feature = "embedded-proxy")]
#[test]
fn test_single_cross_border_trunk_multi_intent_forward_and_reverse_e2e() {
    let stop = Arc::new(AtomicBool::new(false));
    let (echo1_addr, echo1_h) = spawn_tcp_echo_server(0x5A, Arc::clone(&stop));
    let (echo2_addr, echo2_h) = spawn_tcp_echo_server(0xA5, Arc::clone(&stop));

    let edge_a_port = free_udp_port();
    let fwd_a_port = free_udp_port();
    let socks_main: SocketAddr = format!("127.0.0.1:{}", free_tcp_port()).parse().unwrap();
    let socks_rev: SocketAddr = format!("127.0.0.1:{}", free_tcp_port()).parse().unwrap();

    let (home_sk, home_pk) = generate_p256_keypair();
    let (fwd_a_sk, fwd_a_pk) = generate_p256_keypair();
    let (rev_sk, rev_pk) = generate_p256_keypair();

    let ctx_101 = A2LiteContext {
        intent_id: "ch_main".to_string(),
        circuit_id: 101,
        ingress_id: "client-ingress".to_string(),
        exit_id: "exit-fwd-a".to_string(),
        epoch: 1,
    };
    let ctx_102 = A2LiteContext {
        intent_id: "ch_rev".to_string(),
        circuit_id: 102,
        ingress_id: "client-ingress".to_string(),
        exit_id: "exit-rev-test".to_string(),
        epoch: 1,
    };

    // 1) 正向出口 exit-fwd-a（接受来自 relay-edge-a 的复用干线，label=201，启用 A2-Lite PFS）
    let fwd_a_metrics = TrunkExitMetrics::new();
    let fwd_a_cfg = TrunkExitForwardConfig {
        server: make_test_server_cfg(
            fwd_a_port,
            b"psk-edge-exit-a",
            "edge-exit-a",
            Arc::clone(&stop),
        ),
        circuits: vec![TrunkExitCircuitSpec {
            label: 201,
            max_up_bps: 100_000_000,
            max_down_bps: 300_000_000,
            acl: AclConfig {
                reject_private: false,
                ..AclConfig::default()
            },
            proxy_mtu: None,
            high_bdp: false,
            a2lite: Some(A2LiteConfig::with_auto_cipher(
                b"e2e-psk-101".to_vec(),
                ctx_101.clone(),
                Some(fwd_a_sk),
                Some(home_pk),
            )),
        }],
        plain_mpls_ingress: false,
        exit_handle: None,
        stop: Some(Arc::clone(&stop)),
        quiet: true,
    };
    let fwd_a_m_c = Arc::clone(&fwd_a_metrics);
    let fwd_a_h = thread::spawn(move || {
        let _ = run_trunk_exit_forward(fwd_a_cfg, Some(fwd_a_m_c));
    });

    // 2) 中继 relay-edge-a（单端口同时承载 client-ingress 唯一跨境干线 + exit-rev 反向干线）
    let edge_a_handle = TrunkSwitchHandle::new(3);
    let edge_a_cfg = TrunkRelayConfig {
        node_id: "relay-edge-a".to_string(),
        ingress: make_test_server_cfg(
            edge_a_port,
            b"psk-ingress-edge",
            "ingress-edge",
            Arc::clone(&stop),
        ),
        plain_mpls_ingress: false,
        forward_peers: vec![TrunkForwardPeerConfig {
            peer_id: "exit-fwd-a".to_string(),
            client: make_test_client_cfg(
                fwd_a_port,
                b"psk-edge-exit-a",
                "edge-exit-a",
                Arc::clone(&stop),
            ),
            plain_mpls: false,
        }],
        initial_routes: vec![
            LabelRoute {
                in_label: 101,
                next_hop: LabelNextHop::ForwardTrunk {
                    peer_id: "exit-fwd-a".to_string(),
                    out_label: 201,
                },
                weight: 2,
            },
            LabelRoute {
                in_label: 102,
                next_hop: LabelNextHop::ReversePeer {
                    peer_id: "exit-rev-test".to_string(),
                    out_label: 302,
                },
                weight: 1,
            },
        ],
        local_exit_circuits: Vec::new(),
        exit_handle: None,
        mesh_heartbeat_interval: Duration::from_millis(150),
        stop: Some(Arc::clone(&stop)),
        quiet: true,
    };
    let edge_a_hc = Arc::clone(&edge_a_handle);
    let edge_a_h = thread::spawn(move || {
        let _ = run_trunk_relay(edge_a_cfg, edge_a_hc);
    });

    // 3) 反向出口 exit-rev-test（主动向 relay-edge-a 单端口建立 1 条反向干线，label=302，启用 A2-Lite PFS）
    let rev_status = ReverseRehomingStatus::new("relay-edge-a");
    let rev_cfg = TrunkExitReverseConfig {
        node_id: "exit-rev-test".to_string(),
        anchors: vec![ReverseAnchorConfig {
            relay_id: "relay-edge-a".to_string(),
            client: make_test_client_cfg(
                edge_a_port,
                b"psk-ingress-edge",
                "ingress-edge",
                Arc::clone(&stop),
            ),
            plain_mpls: false,
        }],
        circuits: vec![TrunkExitCircuitSpec {
            label: 302,
            max_up_bps: 100_000_000,
            max_down_bps: 300_000_000,
            acl: AclConfig {
                reject_private: false,
                ..AclConfig::default()
            },
            proxy_mtu: None,
            high_bdp: false,
            a2lite: Some(A2LiteConfig::with_auto_cipher(
                b"e2e-psk-102".to_vec(),
                ctx_102.clone(),
                Some(rev_sk),
                Some(home_pk),
            )),
        }],
        anchor_loss_timeout: Duration::from_secs(3),
        mesh_detach_timeout: Duration::from_secs(3),
        hello_retry_interval: Duration::from_millis(100),
        exit_handle: None,
        stop: Some(Arc::clone(&stop)),
        quiet: true,
    };
    let rev_sc = Arc::clone(&rev_status);
    let rev_h = thread::spawn(move || {
        let _ = run_trunk_exit_reverse_rehoming(rev_cfg, rev_sc, None);
    });

    // 4) 入口端点 client-ingress（STRICTLY 1 条跨境外层干线复用 2 条 A2-Lite PFS 电路）
    let ingress_handle = TrunkIngressHandle::new();
    let ingress_cfg = TrunkIngressConfig {
        node_id: "client-ingress".to_string(),
        outer_client: make_test_client_cfg(
            edge_a_port,
            b"psk-ingress-edge",
            "ingress-edge",
            Arc::clone(&stop),
        ),
        trunk_up_bps: 80_000_000,
        trunk_down_bps: 120_000_000, // 0.9x = 108 Mbps 总下行上限（远低于出口 300 Mbps）
        initial_circuits: vec![
            TrunkCircuitSpec {
                label: 101,
                intent_id: "ch_main".to_string(),
                weight: 2,
                socks_listen: Some(socks_main),
                tcp_forwards: Vec::new(),
                min_up_bps: 5_000_000,
                min_down_bps: 10_000_000,
                max_up_bps: 80_000_000,
                max_down_bps: 120_000_000,
                proxy_mtu: None,
                high_bdp: false,
                a2lite: Some(A2LiteConfig::with_auto_cipher(
                    b"e2e-psk-101".to_vec(),
                    ctx_101,
                    Some(home_sk),
                    Some(fwd_a_pk),
                )),
            },
            TrunkCircuitSpec {
                label: 102,
                intent_id: "ch_rev".to_string(),
                weight: 1,
                socks_listen: Some(socks_rev),
                tcp_forwards: Vec::new(),
                min_up_bps: 5_000_000,
                min_down_bps: 10_000_000,
                max_up_bps: 80_000_000,
                max_down_bps: 120_000_000,
                proxy_mtu: None,
                high_bdp: false,
                a2lite: Some(A2LiteConfig::with_auto_cipher(
                    b"e2e-psk-102".to_vec(),
                    ctx_102,
                    Some(home_sk),
                    Some(rev_pk),
                )),
            },
        ],
        stop: Some(Arc::clone(&stop)),
        quiet: true,
    };
    let ing_hc = Arc::clone(&ingress_handle);
    let ing_h = thread::spawn(move || {
        let _ = run_trunk_ingress(ingress_cfg, ing_hc);
    });

    // 等待双电路全部端到端 A2-Lite PFS 就绪
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if ingress_handle.is_circuit_ready(101)
            && ingress_handle.is_circuit_ready(102)
            && rev_status.registered.load(Ordering::Acquire)
        {
            break;
        }
        thread::sleep(Duration::from_millis(30));
    }
    assert!(
        ingress_handle.is_circuit_ready(101),
        "circuit 101 (forward) not ready"
    );
    assert!(
        ingress_handle.is_circuit_ready(102),
        "circuit 102 (reverse) not ready"
    );

    // 关键不变量断言 1：relay-edge-a 仅观测到 1 条来自 client-ingress 的跨境外层隧道！
    assert_eq!(
        edge_a_handle
            .active_ingress_sessions
            .load(Ordering::Relaxed),
        1,
        "client-ingress MUST consolidate both intents over STRICTLY ONE outer cross-border trunk"
    );
    assert_eq!(
        edge_a_handle.active_reverse_peers.load(Ordering::Relaxed),
        1
    );

    // 关键不变量断言 2：双门面同时并发传输 32 KiB 业务数据均正确通过各自 A2-Lite 出口
    let data1: Vec<u8> = (0..32 * 1024).map(|i| (i % 251) as u8).collect();
    let data2: Vec<u8> = (0..32 * 1024).map(|i| ((i * 7) % 251) as u8).collect();
    let d1 = data1.clone();
    let d2 = data2.clone();
    let t1 = thread::spawn(move || socks5_roundtrip(socks_main, echo1_addr, &d1));
    let t2 = thread::spawn(move || socks5_roundtrip(socks_rev, echo2_addr, &d2));
    let r1 = t1.join().unwrap();
    let r2 = t2.join().unwrap();
    assert_eq!(r1, data1.iter().map(|b| b ^ 0x5A).collect::<Vec<_>>());
    assert_eq!(r2, data2.iter().map(|b| b ^ 0xA5).collect::<Vec<_>>());

    // 关键不变量断言 3：远端 exit-fwd-a 通过 CtrlRateUpdate 已收紧下行 Brutal 速率（<= 108 Mbps）
    thread::sleep(Duration::from_millis(150));
    if let Some(down_bps) = fwd_a_metrics.down_rate_bps(201) {
        assert!(
            down_bps <= 120_000_000,
            "remote ProxyServer down_bps should be cooperatively throttled: {}",
            down_bps
        );
    }

    // 关键不变量断言 4：在 relay-edge-a 侧热摘除 label=101 路由 -> 入口立刻收到 CIRCUIT_DOWN 带内反推，
    // 且独立摘除 circuit 101 后，外层干线与 circuit 102 (反向 exit-rev) 保持 0 断连继续传输！
    edge_a_handle.push_op(TrunkSwitchOp::RemoveRoute(101));
    let down_deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < down_deadline {
        if ingress_handle.circuit_down_events.load(Ordering::Relaxed) >= 1 {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert!(
        ingress_handle.circuit_down_events.load(Ordering::Relaxed) >= 1,
        "relay removing route 101 MUST push in-band TRUNK_OP_CIRCUIT_DOWN to ingress"
    );
    assert_eq!(
        ingress_handle
            .last_circuit_down_label
            .load(Ordering::Acquire),
        101
    );

    ingress_handle.detach_circuit(101);
    thread::sleep(Duration::from_millis(80));
    assert!(ingress_handle.outer_ready.load(Ordering::Acquire));
    assert!(ingress_handle.is_circuit_ready(102));
    let r2_after = socks5_roundtrip(socks_rev, echo2_addr, &data2[..8192]);
    assert_eq!(
        r2_after,
        data2[..8192].iter().map(|b| b ^ 0xA5).collect::<Vec<_>>()
    );
    assert_eq!(
        edge_a_handle
            .active_ingress_sessions
            .load(Ordering::Relaxed),
        1
    );

    // 关键不变量断言 5：在不断外层干线、不干扰 circuit 102 的前提下，动态热恢复 route 101 并热挂载新电路 101！
    edge_a_handle.push_op(TrunkSwitchOp::UpsertRoute(LabelRoute {
        in_label: 101,
        next_hop: LabelNextHop::ForwardTrunk {
            peer_id: "exit-fwd-a".to_string(),
            out_label: 201,
        },
        weight: 2,
    }));
    let socks_reattach: SocketAddr = format!("127.0.0.1:{}", free_tcp_port()).parse().unwrap();
    let reattach_ready = ingress_handle.attach_circuit(TrunkCircuitSpec {
        label: 101,
        intent_id: "ch_main_reattached".to_string(),
        weight: 2,
        socks_listen: Some(socks_reattach),
        tcp_forwards: Vec::new(),
        min_up_bps: 5_000_000,
        min_down_bps: 10_000_000,
        max_up_bps: 80_000_000,
        max_down_bps: 120_000_000,
        proxy_mtu: None,
        high_bdp: false,
        a2lite: Some(A2LiteConfig::with_auto_cipher(
            b"e2e-psk-101".to_vec(),
            A2LiteContext {
                intent_id: "ch_main".to_string(),
                circuit_id: 101,
                ingress_id: "client-ingress".to_string(),
                exit_id: "exit-fwd-a".to_string(),
                epoch: 1,
            },
            Some(home_sk),
            Some(fwd_a_pk),
        )),
    });
    let re_deadline = Instant::now() + Duration::from_secs(6);
    while Instant::now() < re_deadline {
        if reattach_ready.load(Ordering::Acquire) {
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    assert!(
        reattach_ready.load(Ordering::Acquire),
        "hot-attached circuit 101 should become ready"
    );
    let r1_re = socks5_roundtrip(socks_reattach, echo1_addr, &data1[..4096]);
    assert_eq!(
        r1_re,
        data1[..4096].iter().map(|b| b ^ 0x5A).collect::<Vec<_>>()
    );
    assert_eq!(
        edge_a_handle
            .active_ingress_sessions
            .load(Ordering::Relaxed),
        1,
        "hot-attach MUST still reuse the exact single outer cross-border trunk!"
    );

    stop.store(true, Ordering::Release);
    let _ = ing_h.join();
    let _ = rev_h.join();
    let _ = edge_a_h.join();
    let _ = fwd_a_h.join();
    let _ = echo1_h.join();
    let _ = echo2_h.join();
}

#[cfg(feature = "embedded-proxy")]
#[test]
fn test_reverse_rehoming_on_anchor_mesh_detachment_and_crash() {
    let stop_all = Arc::new(AtomicBool::new(false));
    let stop_r1 = Arc::new(AtomicBool::new(false));
    let stop_r2 = Arc::new(AtomicBool::new(false));

    let r1_port = free_udp_port();
    let r2_port = free_udp_port();

    let h_r1 = TrunkSwitchHandle::new(3);
    let r1_cfg = TrunkRelayConfig {
        node_id: "relay-edge-a".to_string(),
        ingress: make_test_server_cfg(r1_port, b"psk-rev-mesh", "rev-mesh", Arc::clone(&stop_r1)),
        plain_mpls_ingress: false,
        forward_peers: Vec::new(),
        initial_routes: Vec::new(),
        local_exit_circuits: Vec::new(),
        exit_handle: None,
        mesh_heartbeat_interval: Duration::from_millis(100),
        stop: Some(Arc::clone(&stop_r1)),
        quiet: true,
    };
    let h_r1c = Arc::clone(&h_r1);
    let r1_th = thread::spawn(move || {
        let _ = run_trunk_relay(r1_cfg, h_r1c);
    });

    let h_r2 = TrunkSwitchHandle::new(3);
    let r2_cfg = TrunkRelayConfig {
        node_id: "relay-edge-b".to_string(),
        ingress: make_test_server_cfg(r2_port, b"psk-rev-mesh", "rev-mesh", Arc::clone(&stop_r2)),
        plain_mpls_ingress: false,
        forward_peers: Vec::new(),
        initial_routes: Vec::new(),
        local_exit_circuits: Vec::new(),
        exit_handle: None,
        mesh_heartbeat_interval: Duration::from_millis(100),
        stop: Some(Arc::clone(&stop_r2)),
        quiet: true,
    };
    let h_r2c = Arc::clone(&h_r2);
    let r2_th = thread::spawn(move || {
        let _ = run_trunk_relay(r2_cfg, h_r2c);
    });

    let status = ReverseRehomingStatus::new("relay-edge-a");
    let rev_cfg = TrunkExitReverseConfig {
        node_id: "exit-rev-rehome".to_string(),
        anchors: vec![
            ReverseAnchorConfig {
                relay_id: "relay-edge-a".to_string(),
                client: make_test_client_cfg(
                    r1_port,
                    b"psk-rev-mesh",
                    "rev-mesh",
                    Arc::clone(&stop_all),
                ),
                plain_mpls: false,
            },
            ReverseAnchorConfig {
                relay_id: "relay-edge-b".to_string(),
                client: make_test_client_cfg(
                    r2_port,
                    b"psk-rev-mesh",
                    "rev-mesh",
                    Arc::clone(&stop_all),
                ),
                plain_mpls: false,
            },
        ],
        circuits: Vec::new(),
        anchor_loss_timeout: Duration::from_millis(600),
        mesh_detach_timeout: Duration::from_millis(450),
        hello_retry_interval: Duration::from_millis(80),
        exit_handle: None,
        stop: Some(Arc::clone(&stop_all)),
        quiet: true,
    };
    let status_c = Arc::clone(&status);
    let rev_th = thread::spawn(move || {
        let _ = run_trunk_exit_reverse_rehoming(rev_cfg, status_c, None);
    });

    // 初始注册在主宿主 relay-edge-a（仅维持 1 条反向连接）
    let d0 = Instant::now() + Duration::from_secs(5);
    while Instant::now() < d0 {
        if status.registered.load(Ordering::Acquire) && status.current_anchor_id() == "relay-edge-a"
        {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert!(status.registered.load(Ordering::Acquire));
    assert_eq!(status.current_anchor_id(), "relay-edge-a");
    assert_eq!(
        h_r2.active_reverse_peers.load(Ordering::Relaxed),
        0,
        "must keep only 1 active reverse tunnel"
    );

    // 场景 A：relay-edge-a 进程仍在线但脱离节点网络（reachable_relays = 0）-> exit 自动重选 relay-edge-b 并网！
    h_r1.set_reachable_relays(0);
    let d1 = Instant::now() + Duration::from_secs(5);
    while Instant::now() < d1 {
        if status.current_anchor_id() == "relay-edge-b"
            && status.registered.load(Ordering::Acquire)
            && status.last_reachable_relays.load(Ordering::Acquire) > 0
        {
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    assert_eq!(status.current_anchor_id(), "relay-edge-b");
    assert!(status.registered.load(Ordering::Acquire));
    assert!(status.rehome_count.load(Ordering::Relaxed) >= 1);

    // 场景 B：relay-edge-a 恢复在网，随后 relay-edge-b 硬崩溃失联 -> exit 自动重选回 relay-edge-a 并网！
    h_r1.set_reachable_relays(3);
    stop_r2.store(true, Ordering::Release);
    let _ = r2_th.join();

    let d2 = Instant::now() + Duration::from_secs(6);
    while Instant::now() < d2 {
        if status.current_anchor_id() == "relay-edge-a"
            && status.registered.load(Ordering::Acquire)
            && status.last_reachable_relays.load(Ordering::Acquire) == 3
        {
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    assert_eq!(status.current_anchor_id(), "relay-edge-a");
    assert!(status.registered.load(Ordering::Acquire));
    assert!(status.rehome_count.load(Ordering::Relaxed) >= 2);

    stop_all.store(true, Ordering::Release);
    stop_r1.store(true, Ordering::Release);
    let _ = rev_th.join();
    let _ = r1_th.join();
}

#[test]
fn test_node_physical_caps_pure_edge_home_and_no_overseas_to_cn_boomerang() {
    let raw = r#"
node_id = "client-ingress"
role = "edge"
zone = "cn"
can_accept_inbound = false
can_direct_exit = false
static_bw_mbps = 300

[peers.relay-edge-a]
role = "relay"
zone = "overseas"
can_accept_inbound = true
can_direct_exit = true
static_bw_mbps = 500

[peers.relay-ingress-only]
role = "relay"
zone = "overseas"
can_accept_inbound = true
can_direct_exit = false
static_bw_mbps = 500

[peers.exit-rev]
role = "edge"
zone = "overseas"
can_accept_inbound = false
can_direct_exit = true
static_bw_mbps = 200
"#;
    let cfg = NodeConfig::parse(raw).expect("valid pure-edge node config");
    assert_eq!(cfg.role, NodeRole::Edge);
    assert_eq!(cfg.caps.zone, NodeZone::Cn);
    assert!(!cfg.caps.can_accept_inbound);
    assert_eq!(cfg.caps.static_bw_mbps, 300);

    let edge_a = &cfg.peers["relay-edge-a"];
    let ingress_only = &cfg.peers["relay-ingress-only"];
    let rev_exit = &cfg.peers["exit-rev"];
    assert!(!ingress_only.caps.can_direct_exit);

    // 1) CN 入口端点 -> OVERSEAS 公网 Relay（非中继首跳）：合法！
    assert!(NodePhysicalCaps::is_valid_directed_edge(
        cfg.role,
        &cfg.caps,
        &edge_a.caps,
        false,
        false
    ));
    // 2) 任何节点企图把主路由器（Edge）当成中继转发跳：严格禁止！
    assert!(!NodePhysicalCaps::is_valid_directed_edge(
        cfg.role,
        &cfg.caps,
        &edge_a.caps,
        true,
        false
    ));
    // 3) OVERSEAS 中继 -> CN 回国跨墙折返边：严格禁止！
    let cn_relay = NodePhysicalCaps {
        zone: NodeZone::Cn,
        can_accept_inbound: true,
        can_direct_exit: false,
        static_bw_mbps: 500,
    };
    assert!(!NodePhysicalCaps::is_valid_directed_edge(
        edge_a.role,
        &edge_a.caps,
        &cn_relay,
        true,
        false
    ));
    // 4) 反向出口 exit-rev（can_accept_inbound = false）：禁止正向主动拨号，仅允许反向已挂载边！
    assert!(!NodePhysicalCaps::is_valid_directed_edge(
        edge_a.role,
        &edge_a.caps,
        &rev_exit.caps,
        true,
        false
    ));
    assert!(NodePhysicalCaps::is_valid_directed_edge(
        edge_a.role,
        &edge_a.caps,
        &rev_exit.caps,
        true,
        true
    ));
}

#[test]
fn test_plain_mpls_framing_auth_and_cn_zone_guard() {
    use super::plain::{
        decode_plain_mpls_frame, derive_plain_mpls_token, encode_plain_mpls_into,
        is_plain_mpls_magic, PlainMplsFrame, PLAIN_MPLS_HDR_LEN, PLAIN_MPLS_KIND_CTRL,
        PLAIN_MPLS_KIND_DATA, PLAIN_MPLS_KIND_PING, PLAIN_MPLS_KIND_PONG, PLAIN_MPLS_MAGIC,
    };
    use crate::protocol::{demux_rfc7983, PacketKind};

    // 1) 魔数首字节必须落在 RFC 7983 64..=127 空白区（与 STUN/DTLS/RTP 零冲突）
    assert!((64..=127).contains(&PLAIN_MPLS_MAGIC[0]));
    let tok = derive_plain_mpls_token(b"overseas-shared-trunk-psk");
    let bad_tok = derive_plain_mpls_token(b"wrong-trunk-psk");

    let mut buf = [0u8; 256];
    let n_data =
        encode_plain_mpls_into(&tok, PLAIN_MPLS_KIND_DATA, 101, b"a2lite-cipher", &mut buf)
            .unwrap();
    assert_eq!(n_data, PLAIN_MPLS_HDR_LEN + 13);
    assert!(is_plain_mpls_magic(&buf[..n_data]));
    assert_eq!(demux_rfc7983(&buf[..n_data]), PacketKind::Unknown);
    assert_eq!(
        decode_plain_mpls_frame(&buf[..n_data], &tok),
        Some(PlainMplsFrame::Data {
            label: 101,
            payload: b"a2lite-cipher",
        })
    );
    // 令牌不匹配、篡改字节、截断或空数据均必须返回 None（静默丢弃）
    assert_eq!(decode_plain_mpls_frame(&buf[..n_data], &bad_tok), None);
    let mut tampered = buf[..n_data].to_vec();
    tampered[5] ^= 0x01;
    assert_eq!(decode_plain_mpls_frame(&tampered, &tok), None);
    assert_eq!(
        decode_plain_mpls_frame(&buf[..PLAIN_MPLS_HDR_LEN - 1], &tok),
        None
    );
    let n_empty_data =
        encode_plain_mpls_into(&tok, PLAIN_MPLS_KIND_DATA, 101, &[], &mut buf).unwrap();
    assert_eq!(decode_plain_mpls_frame(&buf[..n_empty_data], &tok), None);

    let n_ctrl =
        encode_plain_mpls_into(&tok, PLAIN_MPLS_KIND_CTRL, 0, b"ctrl-msg", &mut buf).unwrap();
    assert_eq!(
        decode_plain_mpls_frame(&buf[..n_ctrl], &tok),
        Some(PlainMplsFrame::Ctrl {
            payload: b"ctrl-msg"
        })
    );
    let n_ping = encode_plain_mpls_into(&tok, PLAIN_MPLS_KIND_PING, 42, &[], &mut buf).unwrap();
    assert_eq!(
        decode_plain_mpls_frame(&buf[..n_ping], &tok),
        Some(PlainMplsFrame::Ping { seq: 42 })
    );
    let n_pong = encode_plain_mpls_into(&tok, PLAIN_MPLS_KIND_PONG, 42, &[], &mut buf).unwrap();
    assert_eq!(
        decode_plain_mpls_frame(&buf[..n_pong], &tok),
        Some(PlainMplsFrame::Pong { seq: 42 })
    );

    // 2) CN 区域硬拦截：任何涉及 CN 节点的 plain_mpls 配置或 trunk_ingress 均必须被解析阶段拒绝
    let cn_peer_bad = r#"
node_id = "client-ingress"
role = "edge"
zone = "cn"
[peers.relay-edge-a]
role = "relay"
zone = "overseas"
plain_mpls = true
"#;
    assert!(NodeConfig::parse(cn_peer_bad).is_err());

    let overseas_to_cn_bad = r#"
node_id = "relay-edge-a"
role = "relay"
zone = "overseas"
[peers.client-ingress]
role = "edge"
zone = "cn"
plain_mpls = true
"#;
    assert!(NodeConfig::parse(overseas_to_cn_bad).is_err());

    let cn_prof_bad = r#"
node_id = "edge-cn"
role = "edge"
zone = "cn"
[profiles.p1]
mode = "trunk_exit_forward"
listen_addr = "127.0.0.1:19643"
plain_mpls = true
"#;
    assert!(NodeConfig::parse(cn_prof_bad).is_err());

    let ingress_prof_bad = r#"
node_id = "edge-overseas"
role = "edge"
zone = "overseas"
[profiles.p1]
mode = "trunk_ingress"
plain_mpls = true
"#;
    assert!(NodeConfig::parse(ingress_prof_bad).is_err());

    // 3) 合法 OVERSEAS <-> OVERSEAS plain_mpls 与 local 静态路由配置正常通过
    let overseas_ok = r#"
node_id = "relay-hub"
role = "relay"
zone = "overseas"
can_accept_inbound = true
can_direct_exit = true

[peers.exit-us4]
role = "edge"
zone = "overseas"
can_accept_inbound = true
can_direct_exit = true
plain_mpls = true

[profiles.hub]
mode = "trunk_relay"
listen_addr = "127.0.0.1:19643"
plain_mpls = true
trunk_routes = ["101=local:2", "102=fwd:exit-us4:102:1"]
"#;
    let cfg = NodeConfig::parse(overseas_ok).expect("valid overseas plain_mpls config");
    assert!(cfg.peers["exit-us4"].plain_mpls);
    assert!(cfg.profiles["hub"].plain_mpls);
}

#[cfg(feature = "embedded-proxy")]
fn to_hex_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{:02x}", b);
    }
    s
}

#[cfg(feature = "embedded-proxy")]
fn tcp_forward_roundtrip(fwd_addr: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut s = TcpStream::connect_timeout(&fwd_addr, Duration::from_secs(3)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(6))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(6))).unwrap();
    s.write_all(payload).unwrap();
    let mut out = vec![0u8; payload.len()];
    s.read_exact(&mut out).unwrap();
    out
}

#[cfg(feature = "embedded-proxy")]
#[test]
fn test_static_two_tier_plain_mpls_hub_local_exit_and_tcp_forward_e2e() {
    use crate::node::NodeDaemon;

    let stop = Arc::new(AtomicBool::new(false));
    let (echo_fwd_addr, echo_fwd_h) = spawn_tcp_echo_server(0x11, Arc::clone(&stop));
    let (echo_edge_addr, echo_edge_h) = spawn_tcp_echo_server(0x22, Arc::clone(&stop));
    let (echo_rev_addr, echo_rev_h) = spawn_tcp_echo_server(0x33, Arc::clone(&stop));
    let (echo_hub_addr, echo_hub_h) = spawn_tcp_echo_server(0x44, Arc::clone(&stop));

    let edge_port = free_udp_port();
    let hub_port = free_udp_port();
    let fwd_port = free_udp_port();
    let facade_main_port = free_tcp_port();
    let facade_edge_port = free_tcp_port();
    let tcp_fwd_local_port = free_tcp_port();

    let (home_sk, home_pk) = generate_p256_keypair();
    let (edge_sk, edge_pk) = generate_p256_keypair();
    let (hub_sk, hub_pk) = generate_p256_keypair();
    let (fwd_sk, fwd_pk) = generate_p256_keypair();
    let (rev_sk, rev_pk) = generate_p256_keypair();

    let home_sk_hex = to_hex_lower(&home_sk);
    let home_pk_hex = to_hex_lower(&home_pk);
    let edge_sk_hex = to_hex_lower(&edge_sk);
    let edge_pk_hex = to_hex_lower(&edge_pk);
    let hub_sk_hex = to_hex_lower(&hub_sk);
    let hub_pk_hex = to_hex_lower(&hub_pk);
    let fwd_sk_hex = to_hex_lower(&fwd_sk);
    let fwd_pk_hex = to_hex_lower(&fwd_pk);
    let rev_sk_hex = to_hex_lower(&rev_sk);
    let rev_pk_hex = to_hex_lower(&rev_pk);

    // 1) exit-fwd: OVERSEAS Plain MPLS 正向出口（label 101）
    let exit_fwd_conf = format!(
        r#"
node_id = "exit-fwd"
role = "edge"
zone = "overseas"
can_accept_inbound = true
can_direct_exit = true
initial_profile = "exit"
quiet = true

[security]
node_privkey_hex = "{fwd_sk_hex}"

[peers.client-ingress]
role = "edge"
zone = "cn"
can_accept_inbound = false
can_direct_exit = false
pubkey = "{home_pk_hex}"

[profiles.exit]
mode = "trunk_exit_forward"
listen_addr = "127.0.0.1:{fwd_port}"
plain_mpls = true
psk = "psk-hub-fwd"
a2lite = true
a2lite_psk = "e2e-fwd"
allow_private = true
trunk_circuits = ["101:main:client-ingress"]
"#
    );
    let mut exit_fwd_daemon = NodeDaemon::new(NodeConfig::parse(&exit_fwd_conf).unwrap()).unwrap();
    exit_fwd_daemon.start_initial().unwrap();

    // 2) relay-hub: OVERSEAS Plain MPLS 枢纽中继（承载 label 101->exit-fwd、102->exit-rev 反向、105->本机 LocalExit）
    let relay_hub_conf = format!(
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

[peers.exit-fwd]
role = "edge"
zone = "overseas"
can_accept_inbound = true
can_direct_exit = true
endpoint = "127.0.0.1:{fwd_port}"
trunk_psk = "psk-hub-fwd"
plain_mpls = true

[peers.exit-rev]
role = "edge"
zone = "overseas"
can_accept_inbound = false
can_direct_exit = true

[profiles.hub]
mode = "trunk_relay"
listen_addr = "127.0.0.1:{hub_port}"
plain_mpls = true
psk = "psk-edge-hub"
a2lite = true
a2lite_psk = "e2e-hub"
allow_private = true
trunk_forward_peers = ["exit-fwd"]
trunk_routes = ["101=fwd:exit-fwd:101:2", "102=rev:exit-rev:102:1", "105=local:2"]
trunk_circuits = ["105:main:client-ingress"]
"#
    );
    let mut relay_hub_daemon =
        NodeDaemon::new(NodeConfig::parse(&relay_hub_conf).unwrap()).unwrap();
    relay_hub_daemon.start_initial().unwrap();
    let hub_handle = relay_hub_daemon.trunk_switch_handle().unwrap();

    // 3) exit-rev: OVERSEAS NAT 后反向出口，通过 Plain MPLS 反向挂载至 relay-hub（label 102）
    let exit_rev_conf = format!(
        r#"
node_id = "exit-rev"
role = "edge"
zone = "overseas"
can_accept_inbound = false
can_direct_exit = true
initial_profile = "rev"
quiet = true

[security]
node_privkey_hex = "{rev_sk_hex}"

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
endpoint = "127.0.0.1:{hub_port}"
trunk_psk = "psk-edge-hub"
plain_mpls = true

[profiles.rev]
mode = "trunk_exit_reverse"
psk = "psk-edge-hub"
reverse_anchors = ["relay-hub"]
anchor_loss_ms = 2000
mesh_detach_ms = 2000
a2lite = true
a2lite_psk = "e2e-rev"
allow_private = true
trunk_circuits = ["102:branch:client-ingress"]
"#
    );
    let mut exit_rev_daemon = NodeDaemon::new(NodeConfig::parse(&exit_rev_conf).unwrap()).unwrap();
    exit_rev_daemon.start_initial().unwrap();
    let rev_status = exit_rev_daemon.reverse_rehoming_status().unwrap();

    // 4) relay-edge: OVERSEAS 跨境入口中继（入站全伪装 SRTP，出站 Plain MPLS 至 relay-hub，加本机 LocalExit label 104）
    let relay_edge_conf = format!(
        r#"
node_id = "relay-edge"
role = "relay"
zone = "overseas"
can_accept_inbound = true
can_direct_exit = true
initial_profile = "edge_relay"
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
endpoint = "127.0.0.1:{hub_port}"
trunk_psk = "psk-edge-hub"
plain_mpls = true

[profiles.edge_relay]
mode = "trunk_relay"
listen_addr = "127.0.0.1:{edge_port}"
plain_mpls = false
psk = "psk-home-edge"
stun_scope = "home-edge"
dtls_min_version = "1.3"
a2lite = true
a2lite_psk = "e2e-edge"
allow_private = true
trunk_forward_peers = ["relay-hub"]
trunk_routes = ["101=fwd:relay-hub:101:2", "102=fwd:relay-hub:102:1", "104=local:1", "105=fwd:relay-hub:105:2"]
trunk_circuits = ["104:edge_local:client-ingress"]
"#
    );
    let mut relay_edge_daemon =
        NodeDaemon::new(NodeConfig::parse(&relay_edge_conf).unwrap()).unwrap();
    relay_edge_daemon.start_initial().unwrap();
    let edge_handle = relay_edge_daemon.trunk_switch_handle().unwrap();

    // 等待 exit-rev 在 relay-hub 注册完成
    let rev_deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < rev_deadline {
        if rev_status.registered.load(Ordering::Acquire)
            && hub_handle.active_reverse_peers.load(Ordering::Relaxed) == 1
        {
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    assert!(rev_status.registered.load(Ordering::Acquire));
    assert_eq!(hub_handle.active_reverse_peers.load(Ordering::Relaxed), 1);

    // 5) client-ingress: CN 纯边缘静态规划节点（STRICTLY 1 条跨境 SRTP 干线复用 3 条独立通道 + tcp_forwards + 0-RST 本地热切）
    let client_ingress_conf = format!(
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
endpoint = "127.0.0.1:{edge_port}"
trunk_psk = "psk-home-edge"
pubkey = "{edge_pk_hex}"

[peers.relay-hub]
role = "relay"
zone = "overseas"
can_accept_inbound = true
can_direct_exit = true
pubkey = "{hub_pk_hex}"

[peers.exit-fwd]
role = "edge"
zone = "overseas"
can_accept_inbound = true
can_direct_exit = true
pubkey = "{fwd_pk_hex}"

[peers.exit-rev]
role = "edge"
zone = "overseas"
can_accept_inbound = false
can_direct_exit = true
pubkey = "{rev_pk_hex}"

[channels.main]
listen_mixed = "127.0.0.1:{facade_main_port}"
initial_profile = "prof_fwd"
drain_timeout_sec = 5

[channels.edge_local]
listen_mixed = "127.0.0.1:{facade_edge_port}"
initial_profile = "prof_edge_local"
drain_timeout_sec = 5

[channels.branch]
initial_profile = "prof_rev_tcp"
drain_timeout_sec = 5

[profiles.prof_fwd]
mode = "trunk_ingress"
remote_peer = "relay-edge"
exit_peer = "exit-fwd"
psk = "psk-home-edge"
stun_scope = "home-edge"
dtls_min_version = "1.3"
circuit_label = 101
intent_id = "main"
intent_weight = 2
a2lite = true
a2lite_psk = "e2e-fwd"
up_mbps = 80
down_mbps = 150

[profiles.prof_hub_local]
mode = "trunk_ingress"
remote_peer = "relay-edge"
exit_peer = "relay-hub"
psk = "psk-home-edge"
stun_scope = "home-edge"
dtls_min_version = "1.3"
circuit_label = 105
intent_id = "main"
intent_weight = 2
a2lite = true
a2lite_psk = "e2e-hub"
up_mbps = 80
down_mbps = 150

[profiles.prof_edge_local]
mode = "trunk_ingress"
remote_peer = "relay-edge"
exit_peer = "relay-edge"
psk = "psk-home-edge"
stun_scope = "home-edge"
dtls_min_version = "1.3"
circuit_label = 104
intent_id = "edge_local"
intent_weight = 1
a2lite = true
a2lite_psk = "e2e-edge"
up_mbps = 50
down_mbps = 100

[profiles.prof_rev_tcp]
mode = "trunk_ingress"
remote_peer = "relay-edge"
exit_peer = "exit-rev"
psk = "psk-home-edge"
stun_scope = "home-edge"
dtls_min_version = "1.3"
circuit_label = 102
intent_id = "branch"
intent_weight = 1
a2lite = true
a2lite_psk = "e2e-rev"
tcp_forwards = ["127.0.0.1:{tcp_fwd_local_port}={echo_rev_addr}"]
up_mbps = 50
down_mbps = 100
"#
    );
    let mut client_daemon =
        NodeDaemon::new(NodeConfig::parse(&client_ingress_conf).unwrap()).unwrap();
    client_daemon.start_initial().unwrap();

    // 等待 3 条初始静态电路端到端 A2-Lite PFS 就绪
    let facade_main: SocketAddr = format!("127.0.0.1:{}", facade_main_port).parse().unwrap();
    let facade_edge: SocketAddr = format!("127.0.0.1:{}", facade_edge_port).parse().unwrap();
    let tcp_fwd_local: SocketAddr = format!("127.0.0.1:{}", tcp_fwd_local_port).parse().unwrap();

    let payload_a: Vec<u8> = (0..16 * 1024).map(|i| (i % 251) as u8).collect();
    let payload_b: Vec<u8> = (0..8 * 1024).map(|i| ((i * 5) % 251) as u8).collect();
    let payload_c: Vec<u8> = (0..8 * 1024).map(|i| ((i * 11) % 251) as u8).collect();

    // 轮询等待外层干线与反向 Plain MPLS 建连收敛
    let ready_deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < ready_deadline {
        if edge_handle.active_ingress_sessions.load(Ordering::Relaxed) == 1
            && hub_handle.active_ingress_sessions.load(Ordering::Relaxed) == 1
        {
            break;
        }
        thread::sleep(Duration::from_millis(30));
    }
    // 留出内层 A2-Lite PFS 握手时间（首条 SOCKS5/TCP 请求前）
    thread::sleep(Duration::from_millis(600));

    // 并发验证 3 条路径：
    // (1) main -> relay-edge(SRTP) -> relay-hub(Plain MPLS) -> exit-fwd(Plain MPLS)
    // (2) edge_local -> relay-edge(SRTP) -> relay-edge LocalExit
    // (3) branch (L4 tcp_forwards) -> relay-edge(SRTP) -> relay-hub(Plain MPLS) -> exit-rev(Plain MPLS reverse)
    let pa = payload_a.clone();
    let pb = payload_b.clone();
    let pc = payload_c.clone();
    let t_fwd = thread::spawn(move || socks5_roundtrip(facade_main, echo_fwd_addr, &pa));
    let t_edge = thread::spawn(move || socks5_roundtrip(facade_edge, echo_edge_addr, &pb));
    let t_rev = thread::spawn(move || tcp_forward_roundtrip(tcp_fwd_local, &pc));

    assert_eq!(
        t_fwd.join().unwrap(),
        payload_a.iter().map(|b| b ^ 0x11).collect::<Vec<_>>()
    );
    assert_eq!(
        t_edge.join().unwrap(),
        payload_b.iter().map(|b| b ^ 0x22).collect::<Vec<_>>()
    );
    assert_eq!(
        t_rev.join().unwrap(),
        payload_c.iter().map(|b| b ^ 0x33).collect::<Vec<_>>()
    );

    // 核心收敛不变量：
    // - client-ingress 仅维护 1 条跨境外层 SRTP 干线
    // - relay-edge 仅观测 1 条跨境入站 SRTP 会话
    // - relay-hub 仅观测 1 条跨洋入站 Plain MPLS 会话（零外层加解密）
    assert_eq!(client_daemon.trunk_ingress_hub_count(), 1);
    assert_eq!(
        edge_handle.active_ingress_sessions.load(Ordering::Relaxed),
        1
    );
    assert_eq!(
        hub_handle.active_ingress_sessions.load(Ordering::Relaxed),
        1
    );

    // 6) 纯本地静态热切（无需远端控制面/求解器）：将 main 通道从 exit-fwd (label 101)
    //    0-RST 热切至 relay-hub LocalExit (label 105)，同时 edge_local 与 branch 零抖动继续可用！
    client_daemon
        .prepare_profile("main/prof_hub_local", None)
        .unwrap();
    client_daemon.commit_staged().unwrap();
    assert_eq!(
        client_daemon.channel_active_profile("main"),
        Some("prof_hub_local")
    );

    let r_hub_local = socks5_roundtrip(facade_main, echo_hub_addr, &payload_a[..8192]);
    assert_eq!(
        r_hub_local,
        payload_a[..8192]
            .iter()
            .map(|b| b ^ 0x44)
            .collect::<Vec<_>>()
    );
    // 其余通道零影响 + 两层汇聚干线仍严格保持为 1
    let r_edge_after = socks5_roundtrip(facade_edge, echo_edge_addr, &payload_b[..4096]);
    assert_eq!(
        r_edge_after,
        payload_b[..4096]
            .iter()
            .map(|b| b ^ 0x22)
            .collect::<Vec<_>>()
    );
    let r_rev_after = tcp_forward_roundtrip(tcp_fwd_local, &payload_c[..4096]);
    assert_eq!(
        r_rev_after,
        payload_c[..4096]
            .iter()
            .map(|b| b ^ 0x33)
            .collect::<Vec<_>>()
    );
    assert_eq!(client_daemon.trunk_ingress_hub_count(), 1);
    assert_eq!(
        edge_handle.active_ingress_sessions.load(Ordering::Relaxed),
        1
    );
    assert_eq!(
        hub_handle.active_ingress_sessions.load(Ordering::Relaxed),
        1
    );

    client_daemon.shutdown_all();
    relay_edge_daemon.shutdown_all();
    exit_rev_daemon.shutdown_all();
    relay_hub_daemon.shutdown_all();
    exit_fwd_daemon.shutdown_all();
    stop.store(true, Ordering::Release);
    let _ = echo_fwd_h.join();
    let _ = echo_edge_h.join();
    let _ = echo_rev_h.join();
    let _ = echo_hub_h.join();
}

#[cfg(feature = "embedded-proxy")]
#[test]
fn test_trunk_exit_reaps_stale_quic_conn_on_client_reconnect_and_burst_zero_drop() {
    // 1) 验证 TrunkFairScheduler 在 2048+ 包突发入队时零用户态头部丢包（oom_drops == 0）
    let mut sched = TrunkFairScheduler::new();
    sched.set_label_weight(101, 2);
    for i in 0..2500u32 {
        let mut p = vec![0xABu8; 1100];
        p[0..4].copy_from_slice(&i.to_be_bytes());
        sched.enqueue(101, p);
    }
    assert_eq!(sched.oom_drops, 0);
    let mut drained = 0u32;
    while let Some((lbl, pkt)) = sched.dequeue() {
        assert_eq!(lbl, 101);
        assert_eq!(
            u32::from_be_bytes([pkt[0], pkt[1], pkt[2], pkt[3]]),
            drained
        );
        drained += 1;
    }
    assert_eq!(drained, 2500);

    // 2) 验证 ServerOuter::Trunk 在客户端多次重连后立刻回收旧 ServerQuicConn（活跃连接恒为 1，零泄漏）
    let stop = Arc::new(AtomicBool::new(false));
    let (echo_addr, echo_h) = spawn_tcp_echo_server(0x5A, Arc::clone(&stop));
    let exit_port = free_udp_port();
    let relay_port = free_udp_port();

    let (home_sk, home_pk) = crate::control::crypto::generate_p256_keypair();
    let (exit_sk, exit_pk) = crate::control::crypto::generate_p256_keypair();
    let ctx = A2LiteContext {
        intent_id: "main".to_string(),
        circuit_id: 101,
        ingress_id: "client-ingress".to_string(),
        exit_id: "exit-reap-test".to_string(),
        epoch: 1,
    };

    let exit_metrics = TrunkExitMetrics::new();
    let mut exit_srv = make_test_server_cfg(
        exit_port,
        b"psk-relay-exit",
        "relay-exit",
        Arc::clone(&stop),
    );
    exit_srv.udp_batch = 32;
    let exit_cfg = TrunkExitForwardConfig {
        server: exit_srv,
        circuits: vec![TrunkExitCircuitSpec {
            label: 101,
            max_up_bps: 100_000_000,
            max_down_bps: 300_000_000,
            acl: AclConfig {
                reject_private: false,
                ..AclConfig::default()
            },
            proxy_mtu: None,
            high_bdp: false,
            a2lite: Some(A2LiteConfig::with_auto_cipher(
                b"e2e-psk-reap".to_vec(),
                ctx.clone(),
                Some(exit_sk),
                Some(home_pk),
            )),
        }],
        plain_mpls_ingress: true,
        exit_handle: None,
        stop: Some(Arc::clone(&stop)),
        quiet: true,
    };
    let exit_mc = Arc::clone(&exit_metrics);
    let exit_h = thread::spawn(move || {
        let _ = run_trunk_exit_forward(exit_cfg, Some(exit_mc));
    });

    let relay_handle = TrunkSwitchHandle::new(1);
    let mut relay_srv = make_test_server_cfg(
        relay_port,
        b"psk-home-relay",
        "home-relay",
        Arc::clone(&stop),
    );
    relay_srv.udp_batch = 32;
    let relay_cfg = TrunkRelayConfig {
        node_id: "relay-reap".to_string(),
        ingress: relay_srv,
        plain_mpls_ingress: false,
        forward_peers: vec![TrunkForwardPeerConfig {
            peer_id: "exit-reap".to_string(),
            client: make_test_client_cfg(
                exit_port,
                b"psk-relay-exit",
                "relay-exit",
                Arc::clone(&stop),
            ),
            plain_mpls: true,
        }],
        initial_routes: vec![LabelRoute {
            in_label: 101,
            next_hop: LabelNextHop::ForwardTrunk {
                peer_id: "exit-reap".to_string(),
                out_label: 101,
            },
            weight: 2,
        }],
        local_exit_circuits: Vec::new(),
        exit_handle: None,
        mesh_heartbeat_interval: Duration::from_millis(200),
        stop: Some(Arc::clone(&stop)),
        quiet: true,
    };
    let relay_hc = Arc::clone(&relay_handle);
    let relay_h = thread::spawn(move || {
        let _ = run_trunk_relay(relay_cfg, relay_hc);
    });

    // 连续创建并销毁 3 次独立 TrunkIngress 客户端，模拟异常断链重连；
    // 每次建连成功并完成 SOCKS5 往返后，出口端活跃 ServerQuicConn 必须严格为 1！
    let payload: Vec<u8> = (0..16 * 1024).map(|i| (i % 251) as u8).collect();
    for round in 0..3 {
        let c_stop = Arc::new(AtomicBool::new(false));
        let socks_addr: SocketAddr = format!("127.0.0.1:{}", free_tcp_port()).parse().unwrap();
        let mut outer = make_test_client_cfg(
            relay_port,
            b"psk-home-relay",
            "home-relay",
            Arc::clone(&c_stop),
        );
        outer.udp_batch = 32;
        let ing_handle = TrunkIngressHandle::new();
        let ing_cfg = TrunkIngressConfig {
            node_id: "client-ingress".to_string(),
            outer_client: outer,
            trunk_up_bps: 100_000_000,
            trunk_down_bps: 200_000_000,
            initial_circuits: vec![TrunkCircuitSpec {
                label: 101,
                intent_id: "main".to_string(),
                weight: 2,
                socks_listen: Some(socks_addr),
                tcp_forwards: Vec::new(),
                min_up_bps: 5_000_000,
                min_down_bps: 10_000_000,
                max_up_bps: 100_000_000,
                max_down_bps: 200_000_000,
                proxy_mtu: None,
                high_bdp: false,
                a2lite: Some(A2LiteConfig::with_auto_cipher(
                    b"e2e-psk-reap".to_vec(),
                    ctx.clone(),
                    Some(home_sk),
                    Some(exit_pk),
                )),
            }],
            stop: Some(Arc::clone(&c_stop)),
            quiet: true,
        };
        let ing_hc = Arc::clone(&ing_handle);
        let ing_h = thread::spawn(move || {
            let _ = run_trunk_ingress(ing_cfg, ing_hc);
        });

        let deadline = Instant::now() + Duration::from_secs(8);
        while Instant::now() < deadline {
            if ing_handle.is_circuit_ready(101) {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        assert!(
            ing_handle.is_circuit_ready(101),
            "round {} circuit not ready",
            round
        );

        let reply = socks5_roundtrip(socks_addr, echo_addr, &payload);
        assert_eq!(reply, payload.iter().map(|b| b ^ 0x5A).collect::<Vec<_>>());
        assert_eq!(
            exit_metrics.active_conn_count(101),
            Some(1),
            "round {}: stale ServerQuicConn leaked on TrunkExitForward",
            round
        );

        c_stop.store(true, Ordering::Release);
        let _ = ing_h.join();
    }

    stop.store(true, Ordering::Release);
    let _ = relay_h.join();
    let _ = exit_h.join();
    let _ = echo_h.join();
}

#[cfg(feature = "embedded-proxy")]
#[test]
fn test_trunk_ingress_rapid_label_reuse_during_drain_window_never_evicts_active_circuit() {
    use crate::control::config::encode_hex;
    use crate::node::NodeDaemon;

    let stop = Arc::new(AtomicBool::new(false));
    let (echo_a_addr, echo_a_h) = spawn_tcp_echo_server(0x11, Arc::clone(&stop));
    let (echo_b_addr, echo_b_h) = spawn_tcp_echo_server(0x22, Arc::clone(&stop));

    let relay_port = free_udp_port();
    let facade_main_port = free_tcp_port();

    let (home_sk, home_pk) = generate_p256_keypair();
    let (relay_sk, relay_pk) = generate_p256_keypair();
    let home_sk_hex = encode_hex(&home_sk);
    let home_pk_hex = encode_hex(&home_pk);
    let relay_sk_hex = encode_hex(&relay_sk);
    let relay_pk_hex = encode_hex(&relay_pk);

    // 1) 单台中继提供两条本地出口电路（label 101 与 label 105）
    let relay_conf = format!(
        r#"
node_id = "relay-edge"
role = "relay"
zone = "overseas"
can_accept_inbound = true
can_direct_exit = true
initial_profile = "relay_main"
quiet = true

[security]
node_privkey_hex = "{relay_sk_hex}"

[peers.client-ingress]
role = "edge"
zone = "cn"
can_accept_inbound = false
can_direct_exit = false
pubkey = "{home_pk_hex}"

[profiles.relay_main]
mode = "trunk_relay"
listen_addr = "127.0.0.1:{relay_port}"
plain_mpls = false
psk = "psk-home-edge"
stun_scope = "home-edge"
dtls_min_version = "1.3"
a2lite = true
a2lite_psk = "e2e-reuse-test"
allow_private = true
trunk_routes = ["101=local:2", "105=local:2"]
trunk_circuits = ["101:main:client-ingress", "105:main:client-ingress"]
"#
    );
    let mut relay_daemon = NodeDaemon::new(NodeConfig::parse(&relay_conf).unwrap()).unwrap();
    relay_daemon.start_initial().unwrap();
    let relay_handle = relay_daemon.trunk_switch_handle().unwrap();

    // 2) Part A：直接验证 TrunkIngressHandle 的 instance_id 代次守卫
    {
        let hub_stop = Arc::new(AtomicBool::new(false));
        let ing_handle = TrunkIngressHandle::new();
        let outer = make_test_client_cfg(
            relay_port,
            b"psk-home-edge",
            "home-edge",
            Arc::clone(&hub_stop),
        );
        let ing_cfg = TrunkIngressConfig {
            node_id: "client-ingress".to_string(),
            outer_client: outer,
            trunk_up_bps: 100_000_000,
            trunk_down_bps: 200_000_000,
            initial_circuits: Vec::new(),
            stop: Some(Arc::clone(&hub_stop)),
            quiet: true,
        };
        let ing_hc = Arc::clone(&ing_handle);
        let ing_h = thread::spawn(move || {
            let _ = run_trunk_ingress(ing_cfg, ing_hc);
        });

        let make_spec = |label: u32, socks_addr: SocketAddr| TrunkCircuitSpec {
            label,
            intent_id: "main".to_string(),
            weight: 2,
            socks_listen: Some(socks_addr),
            tcp_forwards: Vec::new(),
            min_up_bps: 5_000_000,
            min_down_bps: 10_000_000,
            max_up_bps: 100_000_000,
            max_down_bps: 200_000_000,
            proxy_mtu: None,
            high_bdp: false,
            a2lite: Some(A2LiteConfig::with_auto_cipher(
                b"e2e-reuse-test".to_vec(),
                A2LiteContext {
                    intent_id: "main".to_string(),
                    circuit_id: label,
                    ingress_id: "client-ingress".to_string(),
                    exit_id: "relay-edge".to_string(),
                    epoch: 0,
                },
                Some(home_sk),
                Some(relay_pk),
            )),
        };

        let socks_101_old: SocketAddr = format!("127.0.0.1:{}", free_tcp_port()).parse().unwrap();
        let socks_105: SocketAddr = format!("127.0.0.1:{}", free_tcp_port()).parse().unwrap();
        let socks_101_new: SocketAddr = format!("127.0.0.1:{}", free_tcp_port()).parse().unwrap();

        let (id1, ready1) = ing_handle.attach_circuit_with_id(make_spec(101, socks_101_old));
        let deadline = Instant::now() + Duration::from_secs(8);
        while !ready1.load(Ordering::Acquire) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(20));
        }
        assert!(ready1.load(Ordering::Acquire), "initial 101 not ready");

        let (id2, ready2) = ing_handle.attach_circuit_with_id(make_spec(105, socks_105));
        let deadline = Instant::now() + Duration::from_secs(8);
        while !ready2.load(Ordering::Acquire) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(20));
        }
        assert!(ready2.load(Ordering::Acquire), "105 not ready");
        assert_eq!(ing_handle.attached_circuit_count(), 2);

        // 重挂同标签 101（模拟排空期内切回 101）
        let (id3, ready3) = ing_handle.attach_circuit_with_id(make_spec(101, socks_101_new));
        assert!(id3 > id1);
        let deadline = Instant::now() + Duration::from_secs(8);
        while !ready3.load(Ordering::Acquire) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(20));
        }
        assert!(ready3.load(Ordering::Acquire), "reattached 101 not ready");

        // 过期旧实例 id1 尝试摘除 101：必须安全忽略，严禁误拆活跃的 id3！
        ing_handle.detach_circuit_instance(101, Some(id1));
        thread::sleep(Duration::from_millis(120));
        assert!(ing_handle.is_circuit_ready(101));
        assert_eq!(ing_handle.attached_circuit_count(), 2);
        let probe = b"stale-detach-must-not-kill-new-101";
        let rep = socks5_roundtrip(socks_101_new, echo_a_addr, probe);
        assert_eq!(rep, probe.iter().map(|b| b ^ 0x11).collect::<Vec<_>>());

        // 匹配的 id2 摘除 105 生效，且 101 依然健康
        ing_handle.detach_circuit_instance(105, Some(id2));
        thread::sleep(Duration::from_millis(80));
        assert!(!ing_handle.is_circuit_ready(105));
        assert!(ing_handle.is_circuit_ready(101));
        assert_eq!(ing_handle.attached_circuit_count(), 1);
        let rep2 = socks5_roundtrip(socks_101_new, echo_a_addr, probe);
        assert_eq!(rep2, probe.iter().map(|b| b ^ 0x11).collect::<Vec<_>>());

        // 匹配的 id3 摘除 101 生效
        ing_handle.detach_circuit_instance(101, Some(id3));
        assert_eq!(ing_handle.attached_circuit_count(), 0);

        hub_stop.store(true, Ordering::Release);
        let _ = ing_h.join();
    }

    // 3) Part B：NodeDaemon + LocalProxyFacade 全链路回归测试
    //    模拟真实生产故障：main 通道存在长连接时 101 -> 105 -> 101 排空期内切回，随后 gc_draining 回收旧代次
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
endpoint = "127.0.0.1:{relay_port}"
trunk_psk = "psk-home-edge"
pubkey = "{relay_pk_hex}"

[channels.main]
listen_mixed = "127.0.0.1:{facade_main_port}"
initial_profile = "prof_a"
drain_timeout_sec = 1

[profiles.prof_a]
mode = "trunk_ingress"
remote_peer = "relay-edge"
exit_peer = "relay-edge"
psk = "psk-home-edge"
stun_scope = "home-edge"
dtls_min_version = "1.3"
circuit_label = 101
intent_id = "main"
intent_weight = 2
a2lite = true
a2lite_psk = "e2e-reuse-test"
up_mbps = 80
down_mbps = 150

[profiles.prof_b]
mode = "trunk_ingress"
remote_peer = "relay-edge"
exit_peer = "relay-edge"
psk = "psk-home-edge"
stun_scope = "home-edge"
dtls_min_version = "1.3"
circuit_label = 105
intent_id = "main"
intent_weight = 2
a2lite = true
a2lite_psk = "e2e-reuse-test"
up_mbps = 80
down_mbps = 150
"#
    );
    let mut client_daemon = NodeDaemon::new(NodeConfig::parse(&client_conf).unwrap()).unwrap();
    client_daemon.start_initial().unwrap();

    let facade_main: SocketAddr = format!("127.0.0.1:{}", facade_main_port).parse().unwrap();
    let ready_deadline = Instant::now() + Duration::from_secs(8);
    while Instant::now() < ready_deadline {
        if relay_handle.active_ingress_sessions.load(Ordering::Relaxed) >= 1 {
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    thread::sleep(Duration::from_millis(500));

    let payload = b"rapid-switch-a-b-a-drain-regression";
    assert_eq!(
        socks5_roundtrip(facade_main, echo_a_addr, payload),
        payload.iter().map(|b| b ^ 0x11).collect::<Vec<_>>()
    );

    // 在 gen1 (label 101) 上保持一条活跃长连接，确保切换至 prof_b (label 105) 后 gen1 留在 draining 队列中
    let mut held_stream = TcpStream::connect_timeout(&facade_main, Duration::from_secs(3)).unwrap();
    held_stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    held_stream.write_all(&[0x05, 0x01, 0x00]).unwrap();
    let mut g_resp = [0u8; 2];
    held_stream.read_exact(&mut g_resp).unwrap();
    assert_eq!(g_resp, [0x05, 0x00]);
    let SocketAddr::V4(v4_a) = echo_a_addr else {
        panic!("expected ipv4 echo_a");
    };
    let mut creq = vec![0x05, 0x01, 0x00, 0x01];
    creq.extend_from_slice(&v4_a.ip().octets());
    creq.extend_from_slice(&v4_a.port().to_be_bytes());
    held_stream.write_all(&creq).unwrap();
    let mut crep = [0u8; 10];
    held_stream.read_exact(&mut crep).unwrap();
    assert_eq!(crep[1], 0x00);
    held_stream.write_all(b"keep").unwrap();
    let mut kbuf = [0u8; 4];
    held_stream.read_exact(&mut kbuf).unwrap();
    assert_eq!(kbuf, [b'k' ^ 0x11, b'e' ^ 0x11, b'e' ^ 0x11, b'p' ^ 0x11]);

    // 第一次热切：prof_a (101) -> prof_b (105)，gen1 必须仍留在 draining 中（活跃长连接 0-RST）
    client_daemon.prepare_profile("main/prof_b", None).unwrap();
    client_daemon.commit_staged().unwrap();
    assert_eq!(client_daemon.channel_active_profile("main"), Some("prof_b"));
    assert_eq!(client_daemon.status().draining_pipelines, 1);
    assert_eq!(
        socks5_roundtrip(facade_main, echo_b_addr, payload),
        payload.iter().map(|b| b ^ 0x22).collect::<Vec<_>>()
    );

    // 排空窗口内切回：prof_b (105) -> prof_a (101)
    client_daemon.prepare_profile("main/prof_a", None).unwrap();
    client_daemon.commit_staged().unwrap();
    assert_eq!(client_daemon.channel_active_profile("main"), Some("prof_a"));

    // 释放旧长连接并越过 drain_timeout_sec=1，触发多次 gc_draining 完整回收旧 101 与旧 105
    drop(held_stream);
    client_daemon.gc_draining();
    thread::sleep(Duration::from_millis(1200));
    client_daemon.gc_draining();
    let st = client_daemon.status();
    assert_eq!(st.draining_pipelines, 0);
    assert_eq!(client_daemon.trunk_ingress_hub_count(), 1);

    // 关键回归断言：排空回收完毕后，新活跃的 prof_a (101) 电路必须 100% 存活并正常转发流量！
    let after = socks5_roundtrip(facade_main, echo_a_addr, payload);
    assert_eq!(after, payload.iter().map(|b| b ^ 0x11).collect::<Vec<_>>());

    client_daemon.shutdown_all();
    relay_daemon.shutdown_all();
    stop.store(true, Ordering::Release);
    let _ = echo_a_h.join();
    let _ = echo_b_h.join();
}

#[cfg(feature = "embedded-proxy")]
#[test]
fn test_trunk_local_exit_survives_outer_mbb_rotation_zero_drop() {
    use std::io::{Read, Write};
    use std::net::TcpStream;

    let stop = Arc::new(AtomicBool::new(false));
    let (echo_addr, echo_h) = spawn_tcp_echo_server(0x3C, Arc::clone(&stop));
    let relay_port = free_udp_port();
    let socks_port = free_tcp_port();
    let socks_addr: SocketAddr = format!("127.0.0.1:{}", socks_port).parse().unwrap();

    let relay_handle = TrunkSwitchHandle::new(1);
    let mut relay_srv = make_test_server_cfg(
        relay_port,
        b"psk-mbb-local-exit",
        "mbb-local",
        Arc::clone(&stop),
    );
    relay_srv.udp_batch = 32;
    let relay_cfg = TrunkRelayConfig {
        node_id: "relay-mbb-local".to_string(),
        ingress: relay_srv,
        plain_mpls_ingress: false,
        forward_peers: Vec::new(),
        initial_routes: vec![LabelRoute {
            in_label: 101,
            next_hop: LabelNextHop::LocalExit,
            weight: 2,
        }],
        local_exit_circuits: vec![TrunkExitCircuitSpec {
            label: 101,
            max_up_bps: 100_000_000,
            max_down_bps: 200_000_000,
            acl: AclConfig {
                reject_private: false,
                ..AclConfig::default()
            },
            proxy_mtu: None,
            high_bdp: false,
            a2lite: None,
        }],
        exit_handle: None,
        mesh_heartbeat_interval: Duration::from_millis(200),
        stop: Some(Arc::clone(&stop)),
        quiet: true,
    };
    let relay_hc = Arc::clone(&relay_handle);
    let relay_h = thread::spawn(move || {
        let _ = run_trunk_relay(relay_cfg, relay_hc);
    });

    let mut outer_client = make_test_client_cfg(
        relay_port,
        b"psk-mbb-local-exit",
        "mbb-local",
        Arc::clone(&stop),
    );
    // 强制在 ~20–37 KiB 数据后触发真实外层 0ms MBB 会话轮换（旧 Token -> 新 Token）
    outer_client.rotate_interval_secs = 0;
    outer_client.rotate_max_bytes = 20 * 1024;
    outer_client.rotate_cooldown_secs = 1;

    let ingress_handle = TrunkIngressHandle::new();
    let ingress_cfg = TrunkIngressConfig {
        node_id: "client-mbb-test".to_string(),
        outer_client,
        trunk_up_bps: 100_000_000,
        trunk_down_bps: 200_000_000,
        initial_circuits: vec![TrunkCircuitSpec {
            label: 101,
            intent_id: "main".to_string(),
            weight: 2,
            socks_listen: Some(socks_addr),
            tcp_forwards: Vec::new(),
            min_up_bps: 1_000_000,
            min_down_bps: 1_000_000,
            max_up_bps: 100_000_000,
            max_down_bps: 200_000_000,
            proxy_mtu: None,
            high_bdp: false,
            a2lite: None,
        }],
        stop: Some(Arc::clone(&stop)),
        quiet: true,
    };
    let ingress_hc = Arc::clone(&ingress_handle);
    let ingress_h = thread::spawn(move || {
        let _ = run_trunk_ingress(ingress_cfg, ingress_hc);
    });

    let ready_deadline = Instant::now() + Duration::from_secs(6);
    while Instant::now() < ready_deadline {
        if ingress_handle.outer_ready.load(Ordering::Acquire)
            && ingress_handle.is_circuit_ready(101)
        {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert!(
        ingress_handle.outer_ready.load(Ordering::Acquire) && ingress_handle.is_circuit_ready(101),
        "TrunkIngress + LocalExit did not become ready"
    );

    // 1) 建立一条持久 SOCKS5 TCP 流，跨越多轮外层 MBB 会话切换持续收发数据（验证 0-RST 无缝切换！）
    let mut held = TcpStream::connect_timeout(&socks_addr, Duration::from_secs(2)).unwrap();
    held.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
    held.set_write_timeout(Some(Duration::from_secs(4)))
        .unwrap();
    held.write_all(&[0x05, 0x01, 0x00]).unwrap();
    let mut g = [0u8; 2];
    held.read_exact(&mut g).unwrap();
    assert_eq!(g, [0x05, 0x00]);
    let mut req = vec![0x05, 0x01, 0x00, 0x01];
    match echo_addr.ip() {
        std::net::IpAddr::V4(v4) => req.extend_from_slice(&v4.octets()),
        _ => unreachable!(),
    }
    req.extend_from_slice(&echo_addr.port().to_be_bytes());
    held.write_all(&req).unwrap();
    let mut rep = [0u8; 10];
    held.read_exact(&mut rep).unwrap();
    assert_eq!(rep[1], 0x00);

    let chunk: Vec<u8> = (0..16 * 1024).map(|i| (i % 251) as u8).collect();
    let expected: Vec<u8> = chunk.iter().map(|b| b ^ 0x3C).collect();
    let mut saw_mbb_overlap = false;

    for round in 0..8 {
        held.write_all(&chunk).unwrap();
        let mut rbuf = vec![0u8; chunk.len()];
        held.read_exact(&mut rbuf)
            .unwrap_or_else(|e| panic!("held stream broke at round {}: {}", round, e));
        assert_eq!(rbuf, expected);
        if relay_handle.active_ingress_sessions.load(Ordering::Relaxed) >= 2 {
            saw_mbb_overlap = true;
        }
        thread::sleep(Duration::from_millis(250));
    }
    assert!(
        saw_mbb_overlap,
        "expected outer MBB overlap (active_ingress_sessions >= 2) to actually happen during test"
    );

    // 2) 再等旧外层会话的延迟 BYE 彻底关闭（active_ingress_sessions 回到 1），
    //    确认持久流与全新 SOCKS5 流在新 Token 上依然 100% 畅通！
    let bye_deadline = Instant::now() + Duration::from_secs(12);
    let mut old_closed = false;
    while Instant::now() < bye_deadline {
        held.write_all(b"ping").unwrap();
        let mut pb = [0u8; 4];
        held.read_exact(&mut pb)
            .expect("held stream must stay alive after MBB rotation");
        if relay_handle.active_ingress_sessions.load(Ordering::Relaxed) == 1 {
            old_closed = true;
            break;
        }
        thread::sleep(Duration::from_millis(200));
    }
    assert!(
        old_closed,
        "old outer MBB session never finished delayed BYE"
    );
    let fresh = socks5_roundtrip(socks_addr, echo_addr, &chunk[..4096]);
    assert_eq!(fresh, expected[..4096]);

    drop(held);
    stop.store(true, Ordering::Release);
    let _ = ingress_h.join();
    let _ = relay_h.join();
    let _ = echo_h.join();
}

#[test]
fn test_trunk_handover_migrates_idle_label_auth_ctrl_and_global_bw_hysteresis() {
    use super::plain::{
        decode_plain_mpls_frame, derive_plain_mpls_ctrl_key, derive_plain_mpls_token,
        encode_plain_mpls_auth_ctrl_into, verify_plain_mpls_auth_ctrl, PlainMplsCtrlReplayWindow,
        PlainMplsFrame,
    };
    use super::scheduler::TrunkBandwidthCoordinator;
    use super::switch::{LabelNextHop, LabelRoute, LabelSwitchTable};
    use super::{decode_peer_hello_with_nonce, encode_peer_hello_with_nonce};
    use mio::Token;

    // 1) 0xFFFC MBB Handover 必须迁移空闲电路的 ingress_tok（P0-2）
    let mut table = LabelSwitchTable::new();
    table.upsert(LabelRoute {
        in_label: 102,
        next_hop: LabelNextHop::ReversePeer {
            peer_id: "exit-rev".to_string(),
            out_label: 102,
        },
        weight: 1,
    });
    table.record_ingress_tok(102, Token(7));
    assert_eq!(table.ingress_tok(102), Some(Token(7)));
    table.migrate_ingress_tok(Token(7), Token(19));
    assert_eq!(table.ingress_tok(102), Some(Token(19)));

    // 2) PEER_HELLO boot_nonce 编解码与 PlainMpls HMAC 控制帧防重放（P1-4）
    let ph = encode_peer_hello_with_nonce("exit-rev", 0xdead_beef_cafe_1234);
    assert_eq!(
        decode_peer_hello_with_nonce(&ph),
        Some(("exit-rev".to_string(), Some(0xdead_beef_cafe_1234)))
    );
    let tok = derive_plain_mpls_token(b"trunk-secret-psk");
    let ctrl_key = derive_plain_mpls_ctrl_key(b"trunk-secret-psk");
    let mut wire = [0u8; 256];
    let wn = encode_plain_mpls_auth_ctrl_into(&tok, &ctrl_key, &ph, &mut wire).unwrap();
    let Some(PlainMplsFrame::CtrlAuth { auth_body }) = decode_plain_mpls_frame(&wire[..wn], &tok)
    else {
        panic!("expected CtrlAuth frame");
    };
    let mut replay = PlainMplsCtrlReplayWindow::new();
    assert_eq!(
        verify_plain_mpls_auth_ctrl(&tok, &ctrl_key, auth_body, &mut replay),
        Some(&ph[..])
    );
    // 重放完全相同的控制帧必须被滑窗拒绝
    assert_eq!(
        verify_plain_mpls_auth_ctrl(&tok, &ctrl_key, auth_body, &mut replay),
        None
    );

    // 3) TrunkBandwidthCoordinator 全局迟滞不变量：总分配带宽绝不突破 0.9 * B_trunk（P1-6a）
    let now = Instant::now();
    let trunk_bps = 100_000_000u64; // 0.9 * 100M = 90M
    let mut coord = TrunkBandwidthCoordinator::new(trunk_bps, trunk_bps);
    coord.register_circuit(101, 10, 1_000_000, 1_000_000, 100_000_000, 100_000_000);
    coord.register_circuit(102, 1, 1_000_000, 1_000_000, 100_000_000, 100_000_000);
    coord.mark_active(101, now);
    let u1 = coord.rebalance(now, true);
    assert_eq!(u1.len(), 2);
    assert_eq!(u1.iter().map(|u| u.up_bps).sum::<u64>(), 90_000_000);

    // 激活小权重电路 102（101 仅从 89M 缩减至 ~81.8M，单路变化 8.1% < 15% 迟滞阈值），
    // 由于 102 越过 15% 阈值，101 必须同步收到缩减通知，保证两路已下发配额之和 <= 90M！
    let t2 = now + Duration::from_secs(2);
    coord.mark_active(101, t2);
    coord.mark_active(102, t2);
    let u2 = coord.rebalance(t2, false);
    assert_eq!(u2.len(), 2, "both circuits must be updated atomically");
    let sum_up: u64 = u2.iter().map(|u| u.up_bps).sum();
    assert!(
        sum_up <= 90_000_000,
        "sum of circuit allocations ({}) must never exceed 90% trunk budget",
        sum_up
    );
}
