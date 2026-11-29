//! Phase 1 单机统一守护底座集成测试：
//! - 永久本地代理门面（127.0.0.1:19548）跨栈热切 0 RST 连接级排空；
//! - 多 Worker `RelayBarrierBus` + `staging_slot` 首包着色消除 `passthrough(A)->passthrough(B)` 歧义 + 0B 静默丢弃；
//! - L3 受管伴生进程崩溃/假死故障注入自动回滚；
//! - 统一 `NodeConfig` 解析、L1.5 带宽上限钳制与硬编码反 SSRF 护栏。

use super::apply_runtime_overrides;
use super::companion::{CompanionSpec, CompanionSupervisor};
use super::facade::LocalProxyFacade;
use crate::control::config::{
    validate_endpoint_anti_ssrf, IpCidr, NodeConfig, NodeRole, ProfileMode, RuntimeOverrides,
};
use crate::protocol::{build_ice_stun_request, derive_profile_stun_verify_key, SessionIceParams};
use crate::relay::{
    run_relay_with_bus, PassthroughConfig, PassthroughSlot, RelayBarrierBus, RelayBarrierOp,
    RelayConfig, RelayUpstreamConfig,
};
use crate::server::ServerConfig;
use crate::telemetry::TelemetryConfig;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

fn spawn_tagged_tcp_echo(
    tag: &'static [u8],
) -> (SocketAddr, Arc<AtomicBool>, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind tagged echo");
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let handle = thread::spawn(move || {
        let mut children = Vec::new();
        while !stop_bg.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut s, _)) => {
                    let _ = s.set_nonblocking(false);
                    let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
                    let _ = s.set_nodelay(true);
                    children.push(thread::spawn(move || {
                        let mut buf = [0u8; 2048];
                        loop {
                            match s.read(&mut buf) {
                                Ok(0) => break,
                                Ok(n) => {
                                    let mut resp = Vec::with_capacity(tag.len() + n);
                                    resp.extend_from_slice(tag);
                                    resp.extend_from_slice(&buf[..n]);
                                    if s.write_all(&resp).is_err() {
                                        break;
                                    }
                                }
                                Err(_) => break,
                            }
                        }
                    }));
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
        for c in children {
            let _ = c.join();
        }
    });
    (addr, stop, handle)
}

#[test]
fn test_phase1_immutable_facade_zero_rst_switch() {
    let (be_a, stop_a, h_a) = spawn_tagged_tcp_echo(b"A:");
    let (be_b, stop_b, h_b) = spawn_tagged_tcp_echo(b"B:");

    let mut facade =
        LocalProxyFacade::start("127.0.0.1:0".parse().unwrap(), 1, Some(be_a)).expect("facade");
    let faddr = facade.listen_addr();

    // 1) 在旧代际 gen=1 上建立 10 条并发长连接
    let mut old_conns = Vec::new();
    for i in 0..10 {
        let mut s = TcpStream::connect(faddr).expect("connect old");
        s.set_nodelay(true).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let msg = format!("hello-old-{}", i);
        s.write_all(msg.as_bytes()).unwrap();
        let mut resp = vec![0u8; 2 + msg.len()];
        s.read_exact(&mut resp).unwrap();
        assert_eq!(resp, format!("A:{}", msg).as_bytes());
        old_conns.push(s);
    }
    assert_eq!(facade.active_conns_for_gen(1), 10);

    // 2) 原子翻转门面至 gen=2 (Backend B)，门面端口永不关闭重绑
    facade.switch_backend(2, be_b).expect("switch backend");
    thread::sleep(Duration::from_millis(30));
    assert_eq!(facade.active_gen(), 2);

    // 3) 新建 10 条连接立即命中 Backend B
    let mut new_conns = Vec::new();
    for i in 0..10 {
        let mut s = TcpStream::connect(faddr).expect("connect new");
        s.set_nodelay(true).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let msg = format!("hello-new-{}", i);
        s.write_all(msg.as_bytes()).unwrap();
        let mut resp = vec![0u8; 2 + msg.len()];
        s.read_exact(&mut resp).unwrap();
        assert_eq!(resp, format!("B:{}", msg).as_bytes());
        new_conns.push(s);
    }
    assert_eq!(facade.active_conns_for_gen(2), 10);

    // 4) 存量 10 条旧连接在切换后继续双向收发多轮，0 RST！
    for round in 0..5 {
        for (i, s) in old_conns.iter_mut().enumerate() {
            let msg = format!("still-alive-{}-{}", i, round);
            s.write_all(msg.as_bytes())
                .expect("old conn write must not RST");
            let mut resp = vec![0u8; 2 + msg.len()];
            s.read_exact(&mut resp).expect("old conn read must not RST");
            assert_eq!(resp, format!("A:{}", msg).as_bytes());
        }
    }

    // 5) 关闭所有旧连接后，gen=1 计数精确归零，同时 gen=2 仍保持 10 条活跃
    drop(old_conns);
    assert_eq!(facade.wait_gen_drained(1, Duration::from_secs(2)), 0);
    assert_eq!(facade.active_conns_for_gen(2), 10);

    drop(new_conns);
    assert_eq!(facade.wait_gen_drained(2, Duration::from_secs(2)), 0);

    facade.shutdown();
    stop_a.store(true, Ordering::Release);
    stop_b.store(true, Ordering::Release);
    let _ = h_a.join();
    let _ = h_b.join();
}

#[test]
fn test_phase1_multi_worker_relay_staging_slot_coloring_and_silent_drop() {
    let exit_a = UdpSocket::bind("127.0.0.1:0").unwrap();
    let exit_b = UdpSocket::bind("127.0.0.1:0").unwrap();
    exit_a
        .set_read_timeout(Some(Duration::from_millis(600)))
        .unwrap();
    exit_b
        .set_read_timeout(Some(Duration::from_millis(600)))
        .unwrap();
    let exit_a_addr = exit_a.local_addr().unwrap();
    let exit_b_addr = exit_b.local_addr().unwrap();

    // 分配中继测试端口（macOS 下 SO_REUSEPORT 同样允许绑定同一回环端口）
    let probe_bind = UdpSocket::bind("127.0.0.1:0").unwrap();
    let relay_addr = probe_bind.local_addr().unwrap();
    drop(probe_bind);

    let psk_a = b"link-psk-alpha-0123456789abcdef";
    let psk_b = b"link-psk-bravo-fedcba9876543210";
    let vk_a = derive_profile_stun_verify_key(psk_a, "prof-a");
    let vk_b = derive_profile_stun_verify_key(psk_b, "prof-b");

    let workers = if cfg!(target_os = "linux") { 4 } else { 2 };
    let bus = RelayBarrierBus::new(workers);
    let stop = Arc::new(AtomicBool::new(false));

    let relay_cfg = RelayConfig {
        ingress: ServerConfig {
            listen_addr: relay_addr,
            backend_addr: exit_a_addr,
            psk: Vec::new(),
            stun_scope: None,
            cipher_pref: crate::protocol::CipherPref::Auto,
            dtls_required: true,
            dtls_min_version: crate::protocol::DtlsMinVersion::Auto,
            workers,
            max_sessions: 128,
            wan_mtu: 1488,
            udp_batch: 0,
            idle_timeout_secs: 60,
            stats_interval_secs: 0,
            wire_audit_file: None,
            telemetry: TelemetryConfig::default(),
            quiet: true,
            stop: Some(Arc::clone(&stop)),
        },
        upstream: RelayUpstreamConfig::Passthrough(PassthroughConfig {
            target_addr: exit_a_addr,
            max_sessions: 128,
            wan_mtu: 1488,
            udp_batch: 0,
            idle_timeout_secs: 60,
        }),
        hot_config_path: None,
        reload_trigger: None,
        passthrough_fallback: false,
    };

    let bus_bg = Arc::clone(&bus);
    let initial_slot = PassthroughSlot::colored("prof-a", exit_a_addr, vk_a);
    let relay_h = thread::spawn(move || {
        let _ = run_relay_with_bus(relay_cfg, Some(bus_bg), Some(initial_slot));
    });
    assert!(
        bus.wait_all_registered(Duration::from_secs(3)),
        "all relay workers must register barrier wakers"
    );

    // 1) 未认证垃圾探测包 -> 0 字节静默丢弃（既不到 exit_a 也不回包）
    let attacker = UdpSocket::bind("127.0.0.1:0").unwrap();
    attacker
        .set_read_timeout(Some(Duration::from_millis(120)))
        .unwrap();
    attacker.send_to(&[0x00; 72], relay_addr).unwrap();
    let mut tmp = [0u8; 256];
    assert!(
        attacker.recv(&mut tmp).is_err(),
        "unauth probe must get 0B silent drop"
    );
    exit_a
        .set_read_timeout(Some(Duration::from_millis(120)))
        .unwrap();
    assert!(
        exit_a.recv_from(&mut tmp).is_err(),
        "unauth probe must not leak to exit_a"
    );
    exit_a
        .set_read_timeout(Some(Duration::from_millis(600)))
        .unwrap();

    // 2) 合法 Profile A 首包 STUN -> 精准路由到 exit_a，且可双向回包
    let cli_a = UdpSocket::bind("127.0.0.1:0").unwrap();
    cli_a
        .set_read_timeout(Some(Duration::from_millis(600)))
        .unwrap();
    let ice_a = SessionIceParams::generate();
    let (stun_a, _) = build_ice_stun_request(&vk_a, &ice_a, None, true);
    cli_a.send_to(&stun_a, relay_addr).unwrap();
    let (n, relay_up_a) = exit_a
        .recv_from(&mut tmp)
        .expect("exit_a must receive prof-a STUN");
    assert_eq!(&tmp[..n], &stun_a[..]);
    exit_a.send_to(b"reply-from-exit-a", relay_up_a).unwrap();
    let (rn, _) = cli_a
        .recv_from(&mut tmp)
        .expect("cli_a receives downlink from exit_a");
    assert_eq!(&tmp[..rn], b"reply-from-exit-a");

    // 3) 多 Worker 屏障挂载 staging_slot(prof-b -> exit_b)，全员同步确认 < 1s
    let ep1 = bus
        .apply_and_wait(
            RelayBarrierOp::StagePassthrough(PassthroughSlot::colored("prof-b", exit_b_addr, vk_b)),
            Duration::from_secs(2),
        )
        .expect("stage prof-b barrier");
    assert_eq!(ep1, 1);

    // 4) 同一端口并发发 Profile B 预热包 与 Profile A 新流首包 -> 100% 零歧义分流！
    let cli_b = UdpSocket::bind("127.0.0.1:0").unwrap();
    cli_b
        .set_read_timeout(Some(Duration::from_millis(600)))
        .unwrap();
    let ice_b = SessionIceParams::generate();
    let (stun_b, _) = build_ice_stun_request(&vk_b, &ice_b, None, true);
    cli_b.send_to(&stun_b, relay_addr).unwrap();
    let (nb, relay_up_b) = exit_b
        .recv_from(&mut tmp)
        .expect("exit_b must receive staged prof-b STUN");
    assert_eq!(&tmp[..nb], &stun_b[..]);
    exit_b.send_to(b"reply-from-exit-b", relay_up_b).unwrap();
    let (rnb, _) = cli_b
        .recv_from(&mut tmp)
        .expect("cli_b receives downlink from exit_b");
    assert_eq!(&tmp[..rnb], b"reply-from-exit-b");

    // Profile A 新五元组仍精确落入 exit_a
    let cli_a2 = UdpSocket::bind("127.0.0.1:0").unwrap();
    let (stun_a2, _) = build_ice_stun_request(&vk_a, &SessionIceParams::generate(), None, true);
    cli_a2.send_to(&stun_a2, relay_addr).unwrap();
    let (na2, _) = exit_a
        .recv_from(&mut tmp)
        .expect("new prof-a flow still routes to exit_a during staging");
    assert_eq!(&tmp[..na2], &stun_a2[..]);

    // 5) 原子 CommitStaging：cli_a 旧五元组继续 0 丢包转发，同时 prof-b 成为 active_slot
    let ep2 = bus
        .apply_and_wait(RelayBarrierOp::CommitStaging, Duration::from_secs(2))
        .expect("commit staging barrier");
    assert_eq!(ep2, 2);

    // 已存在的 cli_a 五元组依然继续透传 SRTP 数据至 exit_a（平滑排空不中断！）
    cli_a
        .send_to(b"\x90\x60old-srtp-payload-still-draining", relay_addr)
        .unwrap();
    let (nd, _) = exit_a
        .recv_from(&mut tmp)
        .expect("draining cli_a must keep reaching exit_a");
    assert_eq!(&tmp[..nd], b"\x90\x60old-srtp-payload-still-draining");

    stop.store(true, Ordering::Release);
    let _ = relay_h.join();
}

#[test]
fn test_phase1_companion_supervisor_crash_and_timeout_abort() {
    let mut sup = CompanionSupervisor::new();

    // 1) 故障注入 A：启动即崩溃进程（/usr/bin/false）-> prepare 立刻报错且无僵尸残留
    let crash_bin = if std::path::Path::new("/usr/bin/false").exists() {
        "/usr/bin/false"
    } else {
        "/bin/false"
    };
    let crash_spec = CompanionSpec {
        name: "bad-hy2".to_string(),
        bin: crash_bin.to_string(),
        args: Vec::new(),
        probe_addr: None,
        probe_socks5: false,
        startup_timeout_ms: 1000,
        grace_secs: 5,
    };
    assert!(
        sup.prepare_slot(&crash_spec).is_err(),
        "crashing companion must fail prepare"
    );

    // 2) 故障注入 B：假死不监听探测端口（/bin/sleep 10）-> 探测超时后自动击杀并报错
    let dead_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let unused_port = dead_listener.local_addr().unwrap();
    drop(dead_listener);
    let hang_spec = CompanionSpec {
        name: "hang-hy2".to_string(),
        bin: "/bin/sleep".to_string(),
        args: vec!["10".to_string()],
        probe_addr: Some(unused_port),
        probe_socks5: true,
        startup_timeout_ms: 350,
        grace_secs: 5,
    };
    assert!(
        sup.prepare_slot(&hang_spec).is_err(),
        "hanging companion must fail probe and abort"
    );

    // 3) 健康槽位：正常存活进程 + 可达探测口 -> prepare/commit/park 全部成功
    let live_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let live_addr = live_listener.local_addr().unwrap();
    let ok_spec = CompanionSpec {
        name: "ok-hy2".to_string(),
        bin: "/bin/sleep".to_string(),
        args: vec!["10".to_string()],
        probe_addr: Some(live_addr),
        probe_socks5: false,
        startup_timeout_ms: 1500,
        grace_secs: 2,
    };
    let sid = sup
        .prepare_slot(&ok_spec)
        .expect("healthy companion prepare");
    sup.commit_slot(sid, Some(Duration::from_secs(1)))
        .expect("commit");
    assert_eq!(
        sup.active_status().map(|(_, n, alive)| (n, alive)),
        Some(("ok-hy2".to_string(), true))
    );
    sup.park_active(Some(Duration::from_secs(1)));
    assert_eq!(sup.draining_count(), 1);
    sup.gc_draining(true);
    assert_eq!(sup.draining_count(), 0);
}

#[test]
fn test_phase1_node_config_parse_ssrf_guard_and_overrides() {
    let raw = r#"
node_id = "client-ingress"
role = "client"
initial_profile = "edge_pass_exit_a"

[security]
allowed_listen_ports = ["19548", "19543"]
allow_private_cidrs = []

[client_facade]
listen_mixed = "127.0.0.1:19548"
drain_timeout_sec = 60
deadman_rollback_sec = 20

[companions.hy2_client]
bin = "/usr/bin/hysteria"
args = ["client", "-c", "/etc/webrtc-cloak/hy2.yaml"]
local_socks5_probe = "127.0.0.1:29541"

[peers.relay-edge-a]
role = "relay"
endpoint = "198.51.100.10:19643"

[profiles.edge_pass_exit_a]
mode = "proxy_client"
remote_peer = "relay-edge-a"
psk = "exit-a-data-psk"
up_bps = 100000000
down_bps = 450000000
max_up_bps = 200000000
max_down_bps = 500000000
high_bdp = true

[profiles.edge_cloak_exit_b]
mode = "cloak_client_raw"
remote_peer = "relay-edge-a"
psk = "edge-data-psk"
companion = "hy2_client"
"#;
    let cfg = NodeConfig::parse(raw).expect("parse valid node.conf");
    assert_eq!(cfg.node_id, "client-ingress");
    assert_eq!(cfg.role, NodeRole::Relay);
    assert_eq!(
        cfg.profiles["edge_pass_exit_a"].mode,
        ProfileMode::ProxyClient
    );
    assert_eq!(
        cfg.profiles["edge_cloak_exit_b"].companion.as_deref(),
        Some("hy2_client")
    );
    assert_eq!(cfg.companions["hy2_client"].args.len(), 3);

    // L1.5 运行参数动态覆写必须被本地 max 上限钳制
    let base = &cfg.profiles["edge_pass_exit_a"];
    let clamped = apply_runtime_overrides(
        base,
        Some(&RuntimeOverrides {
            high_bdp: Some(false),
            up_bps: Some(9_999_000_000),
            down_bps: Some(9_999_000_000),
            lane_hunt: Some(true),
            lane_probes: Some(99),
            lane_rounds: Some(99),
            rotate_interval_secs: Some(600),
            force_rotate: true,
        }),
    );
    assert!(!clamped.high_bdp);
    assert_eq!(clamped.up_bps, 200_000_000);
    assert_eq!(clamped.down_bps, 500_000_000);
    assert_eq!(clamped.lane_probes, 32);
    assert_eq!(clamped.lane_rounds, 8);

    // 硬编码反 SSRF 校验：私网/回环/云 Metadata 一律拦截，公网放行，白名单可显式放行
    for bad in [
        "127.0.0.1:22",
        "[::1]:443",
        "10.0.0.1:443",
        "172.16.0.5:443",
        "192.168.1.1:443",
        "169.254.169.254:80",
        "100.64.0.1:443",
        "[fe80::1]:443",
        "[fc00::1]:443",
        "0.0.0.0:443",
    ] {
        let addr: SocketAddr = bad.parse().unwrap();
        assert!(
            validate_endpoint_anti_ssrf(addr, &[]).is_err(),
            "SSRF endpoint {} must be rejected",
            bad
        );
    }
    assert!(validate_endpoint_anti_ssrf("198.51.100.10:19643".parse().unwrap(), &[]).is_ok());
    let allow = vec![IpCidr::parse("127.0.0.0/8").unwrap()];
    assert!(validate_endpoint_anti_ssrf("127.0.0.1:19643".parse().unwrap(), &allow).is_ok());
    assert!(
        validate_endpoint_anti_ssrf("[::ffff:127.0.0.1]:19643".parse().unwrap(), &allow).is_ok()
    );
    assert!(validate_endpoint_anti_ssrf("169.254.169.254:80".parse().unwrap(), &allow).is_err());
    assert!(
        validate_endpoint_anti_ssrf("[::ffff:169.254.169.254]:80".parse().unwrap(), &allow)
            .is_err()
    );
}

#[test]
fn test_local_proxy_facade_backpressure_pause_and_full_1mib_recovery() {
    use super::facade::LocalProxyFacade;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::thread;
    use std::time::Duration;

    let stop = Arc::new(AtomicBool::new(false));
    let backend_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let backend_addr = backend_listener.local_addr().unwrap();
    let stop_b = Arc::clone(&stop);

    // 后端一次性推送 1 MiB（远超 MAX_PENDING_BUF = 256 KiB），迫使 facade 触发 b2c 满载暂停读取
    let payload: Vec<u8> = (0..(1024 * 1024))
        .map(|i| ((i * 7 + 3) % 251) as u8)
        .collect();
    let expected = payload.clone();
    let backend_h = thread::spawn(move || {
        if let Ok((mut s, _)) = backend_listener.accept() {
            let _ = s.set_nodelay(true);
            let mut req = [0u8; 4];
            let _ = s.read_exact(&mut req);
            let _ = s.write_all(&payload);
            let _ = s.shutdown(std::net::Shutdown::Write);
            let mut sink = [0u8; 64];
            while !stop_b.load(Ordering::Relaxed) {
                match s.read(&mut sink) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
        }
    });

    let facade_addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let mut facade = LocalProxyFacade::start(facade_addr, 1, Some(backend_addr)).unwrap();
    let actual_facade_addr = facade.listen_addr();

    let mut cli = TcpStream::connect_timeout(&actual_facade_addr, Duration::from_secs(3)).unwrap();
    cli.set_nodelay(true).unwrap();
    cli.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    // 缩小客户端接收缓冲，确保 b2c 必定填满 256 KiB 触发 read_paused 边沿暂停
    cli.write_all(b"GO!\n").unwrap();
    // 故意暂不读取 120ms，让 facade 把 b2c 塞满并进入 paused 态且后端进入 TCP 背压
    thread::sleep(Duration::from_millis(120));

    let mut received = Vec::with_capacity(expected.len());
    cli.read_to_end(&mut received)
        .expect("facade must re-arm readable interest after 256KiB backpressure drains");
    assert_eq!(received.len(), expected.len());
    assert_eq!(received, expected);

    drop(cli);
    stop.store(true, Ordering::Release);
    facade.shutdown();
    let _ = backend_h.join();
}
