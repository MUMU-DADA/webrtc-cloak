//! 协议层编解码、DTLS 互操作与密码学不变量单元测试。

use super::dtls::build_dimpl_config;
use super::srtp::derive_audio_ssrc;
use super::stun::{
    push_stun_attr, stun_crc32, STUN_ATTR_FINGERPRINT as ATTR_FINGERPRINT,
    STUN_ATTR_USERNAME as ATTR_USERNAME, STUN_FINGERPRINT_XOR,
};
use super::*;
use crate::constants::*;
use dimpl::{Dtls, Output};

#[test]
fn v31_full_security_and_protocol_invariants() {
    let psk = b"v31-unit-test-shared-secret-2026";
    let ice = SessionIceParams::generate();
    let (req, txid) = build_ice_stun_request(psk, &ice, None, true);
    let parsed = parse_stun(&req, psk).unwrap();
    assert!(parsed.authenticated);

    // IEEE 802.3 CRC32 standard check vector ("123456789" -> 0xCBF43926)
    assert_eq!(stun_crc32(b"123456789"), 0xCBF4_3926);

    // V3-H-02 regression test: trailing ATTR_USERNAME injected AFTER MESSAGE-INTEGRITY MUST be rejected!
    let mut injected = req[..req.len() - 8].to_vec(); // strip old FINGERPRINT
    push_stun_attr(&mut injected, ATTR_USERNAME, b"evil:user");
    let new_len = (injected.len() - 20 + 8) as u16;
    injected[2..4].copy_from_slice(&new_len.to_be_bytes());
    let crc = stun_crc32(&injected) ^ STUN_FINGERPRINT_XOR;
    push_stun_attr(&mut injected, ATTR_FINGERPRINT, &crc.to_be_bytes());
    assert!(
        parse_stun(&injected, psk).is_none(),
        "Trailing attribute injection MUST fail!"
    );

    // V3-H-01 regression test: malformed DTLS datagrams & Epoch=0 Alerts MUST fail pre-validation!
    assert!(!validate_dtls_datagram(b"\x16\x00\x00", false));
    assert!(!validate_dtls_datagram(
        b"\x20\xfe\xfd\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x01\x00",
        false
    ));
    assert!(!validate_dtls_datagram(
        b"\x15\xfe\xfd\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x02\x28",
        false
    )); // Epoch=0 Alert
    assert!(!validate_dtls_datagram(
        b"\x15\xfe\xfd\x00\x01\x00\x00\x00\x00\x00\x00\x00\x02\x01\x00",
        true
    )); // NEW-L-01: <18B Epoch=1 Alert rejected
    assert!(validate_dtls_datagram(
        &[
            0x15, 0xfe, 0xfd, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0x00, 0x12, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0
        ],
        true
    )); // >=18B Epoch=1 Alert allowed
    assert!(!validate_dtls_datagram(
        b"\x16\xfe\xfd\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x01\x00",
        true
    )); // Epoch=0 blocked in Ready

    // V3-H-05: Even ChaCha20-preferred ClientHello advertises all 3 suites!
    let fake_no_aes = CpuAccelInfo {
        arch: "mips",
        features: vec![],
        has_hw_aes_gcm: false,
        aes_backend: "soft",
        gcm_polyval_backend: "soft",
        chacha20_backend: "soft",
        poly1305_backend: "radix26-u32",
        recommended: CipherSuite::ChaCha20Poly1305,
    };
    let cli_cfg = build_dimpl_config(CipherPref::Auto, &fake_no_aes, true);
    let srv_cfg = build_dimpl_config(CipherPref::Auto, &detect_cpu_accel(), false);
    assert_eq!(cli_cfg.dtls12_cipher_suites().count(), 3);
    let now = Instant::now();
    let mut cli_dtls = Dtls::new_12(cli_cfg, generate_ephemeral_webrtc_cert(), now);
    cli_dtls.set_active(true);
    cli_dtls.handle_timeout(now).unwrap();
    let mut srv_dtls = Dtls::new_12(srv_cfg, generate_ephemeral_webrtc_cert(), now);
    srv_dtls.handle_timeout(now).unwrap();

    let mut buf = vec![0u8; 4096];
    let mut sh_cs = None;
    let mut cli_km = None;
    let mut srv_km = None;
    for _ in 0..20 {
        let mut c2s = Vec::new();
        loop {
            match cli_dtls.poll_output(&mut buf) {
                Output::Packet(p) => c2s.push(p.to_vec()),
                Output::BufferTooSmall { needed } => buf.resize(needed, 0),
                Output::KeyingMaterial(km, _) => cli_km = Some(km.to_vec()),
                Output::Timeout(_) => break,
                _ => {}
            }
        }
        for p in c2s {
            srv_dtls.handle_packet(&p).unwrap();
        }
        let mut s2c = Vec::new();
        loop {
            match srv_dtls.poll_output(&mut buf) {
                Output::Packet(p) => {
                    if let Some(cs) = extract_dtls_server_hello_suite(p) {
                        sh_cs = Some(cs);
                    }
                    s2c.push(p.to_vec());
                }
                Output::BufferTooSmall { needed } => buf.resize(needed, 0),
                Output::KeyingMaterial(km, _) => srv_km = Some(km.to_vec()),
                Output::Timeout(_) => break,
                _ => {}
            }
        }
        for p in s2c {
            cli_dtls.handle_packet(&p).unwrap();
        }
        if cli_km.is_some() && srv_km.is_some() {
            break;
        }
    }
    assert_eq!(
        sh_cs,
        Some(0xCCA9),
        "3-suite ChaCha20-first ClientHello should negotiate 0xCCA9!"
    );
    assert_eq!(cli_km, srv_km);

    // V3-H-03, V3-H-04, V3-M-02, V3-L-03 checks across all 3 suites
    let (stun_key, s_c2s, s_s2c) = derive_stun_material(psk, &txid, &ice.username());
    let skey = combine_session_key(&stun_key, cli_km.as_deref());
    for suite in [
        CipherSuite::Aes128Gcm,
        CipherSuite::ChaCha20Poly1305,
        CipherSuite::Blake2b,
    ] {
        let mut cli = SrtpCloakCipher::new(&skey, s_c2s, s_s2c, true, suite);
        let mut srv = SrtpCloakCipher::new(&skey, s_s2c, s_c2s, false, suite);

        // V3-H-04: Plaintext SRTCP primary is ALWAYS 200/201, RC=0 on zero rx media, BYE is encrypted!
        let rtcp_zero = cli.build_srtcp(false, false, false);
        assert_eq!(rtcp_zero[0], 0x80); // RC=0!
        assert_eq!(rtcp_zero[1], 201);
        assert_eq!(srv.verify_srtcp(&rtcp_zero), Some(false));
        assert_eq!(srv.verify_srtcp(&rtcp_zero), None); // replay blocked!

        // Out-of-order SRTCP works via 64-bit sliding window (V3-L-03)
        let rtcp_a = cli.build_srtcp(true, true, false);
        let rtcp_bye = cli.build_srtcp(true, true, true);
        assert_eq!(rtcp_bye[0], 0x81);
        assert_eq!(rtcp_bye[1], 200); // Plaintext is STILL SR(200), NEVER 203!
        assert_eq!(srv.verify_srtcp(&rtcp_bye), Some(true)); // Encrypted BYE detected!
        assert_eq!(srv.verify_srtcp(&rtcp_a), Some(false)); // Earlier out-of-order SRTCP still accepted!
        assert_eq!(srv.verify_srtcp(&rtcp_a), None); // Duplicate still blocked!

        // V3-H-03: Standard 0x90 header, oversized UDP (>MAX_INNER_UDP_LEN) returns None cleanly (no panic!)
        let mut wbuf = vec![0u8; 65536 + 128];
        let mut rbuf = vec![0u8; 65536 + 128];
        let huge = vec![0x42u8; 65_500];
        assert!(cli.wrap_into(&huge, &mut wbuf).is_none());

        // v0.3.3: Default 1488B WAN MTU caps wire UDP <= 1460B (1422B plain fits; 1452B QUIC probe dropped)
        let wg_1420 = vec![0x55u8; 1420];
        let wn_wg = cli.wrap_into(&wg_1420, &mut wbuf).unwrap();
        assert!(
            wn_wg <= DEFAULT_WAN_MTU - 28,
            "wire UDP {} exceeded PPPoE-safe ceiling!",
            wn_wg
        );
        let rn_wg = srv.unwrap_into(&wbuf[..wn_wg], &mut rbuf).unwrap();
        assert_eq!(rn_wg, 1420);
        let quic_probe_1452 = vec![0x66u8; 1452];
        assert!(
            cli.wrap_into(&quic_probe_1452, &mut wbuf).is_none(),
            "1452B probe MUST be dropped before IPv4 frag!"
        );

        // V3-M-02: Burst of 20 small packets in <1ms -> same wall-clock TS, ONLY 1 packet has M=1!
        let mut marked_cnt = 0;
        let mut ts_set = std::collections::HashSet::new();
        for _ in 0..20 {
            let p = vec![0xABu8; 148];
            let wn = cli.wrap_into(&p, &mut wbuf).unwrap();
            assert!(
                wbuf[0] == 0x90 || wbuf[0] == 0xB0,
                "RTP first byte must be 0x90 (V=2,X=1) or 0xB0 (V=2,P=1,X=1), got 0x{:02x}",
                wbuf[0]
            );
            if (wbuf[1] & 0x80) != 0 {
                marked_cnt += 1;
            }
            ts_set.insert(u32::from_be_bytes([wbuf[4], wbuf[5], wbuf[6], wbuf[7]]));
            let rn = srv.unwrap_into(&wbuf[..wn], &mut rbuf).unwrap();
            assert_eq!(&rbuf[..rn], &p[..]);
        }
        assert!(
            marked_cnt <= ts_set.len(),
            "At most 1 M=1 per wall-clock frame!"
        );

        // v0.3.2: RFC 6479 2048-packet anti-replay window handles deep trans-Pacific ECMP reordering
        if suite == CipherSuite::Aes128Gcm {
            let mut pkts: Vec<Vec<u8>> = Vec::with_capacity(2060);
            for idx in 0..2060u32 {
                let payload = idx.to_be_bytes();
                let wn = cli.wrap_into(&payload, &mut wbuf).unwrap();
                pkts.push(wbuf[..wn].to_vec());
            }
            // Receive the newest packet first (index 2059)
            let rn = srv.unwrap_into(&pkts[2059], &mut rbuf).unwrap();
            assert_eq!(&rbuf[..rn], &2059u32.to_be_bytes());
            // Duplicate of newest MUST fail
            assert!(srv.unwrap_into(&pkts[2059], &mut rbuf).is_none());
            // 500 packets behind (previously dropped by 64-bit window!) MUST succeed
            let rn500 = srv.unwrap_into(&pkts[1559], &mut rbuf).unwrap();
            assert_eq!(&rbuf[..rn500], &1559u32.to_be_bytes());
            assert!(srv.unwrap_into(&pkts[1559], &mut rbuf).is_none()); // duplicate blocked
                                                                        // Exact window edge (2047 behind -> idx 12) MUST succeed
            let rn_edge = srv.unwrap_into(&pkts[12], &mut rbuf).unwrap();
            assert_eq!(&rbuf[..rn_edge], &12u32.to_be_bytes());
            assert!(srv.unwrap_into(&pkts[12], &mut rbuf).is_none());
            // Just outside window (2048 behind -> idx 11) MUST be rejected!
            assert!(srv.unwrap_into(&pkts[11], &mut rbuf).is_none());
        }
    }
}

#[test]
fn srtp_inband_probe_roundtrip_and_zero_collision() {
    let psk = b"probe-echo-unit-test-psk";
    let txid = make_fresh_stun_txid(psk);
    let (stun_key, s_c2s, s_s2c) = derive_stun_material(psk, &txid, "prb1:prb2");
    let skey = combine_session_key(&stun_key, None);
    for suite in [
        CipherSuite::Aes128Gcm,
        CipherSuite::ChaCha20Poly1305,
        CipherSuite::Blake2b,
    ] {
        let mut cli = SrtpCloakCipher::new(&skey, s_c2s, s_s2c, true, suite);
        let mut srv = SrtpCloakCipher::new(&skey, s_s2c, s_c2s, false, suite);
        cli.set_wan_mtu(DEFAULT_WAN_MTU);
        srv.set_wan_mtu(DEFAULT_WAN_MTU);

        let mut wbuf = [0u8; 2048];
        let mut rbuf = [0u8; 2048];

        // Probe packet round-trip must be recognized as Probe, NOT Data
        let probe = b"PING_INBAND_PROBE_123456";
        let wn = cli.wrap_probe_into(probe, &mut wbuf).unwrap();
        assert!(wbuf[0] == 0x90 || wbuf[0] == 0xB0);
        assert!(wn <= DEFAULT_WAN_MTU - 28);
        assert_eq!(
            srv.unwrap_into_ex(&wbuf[..wn], &mut rbuf),
            Some(SrtpFrame::Probe(probe.len()))
        );
        assert_eq!(&rbuf[..probe.len()], probe);

        // Normal data packet must NEVER be mistaken for Probe, even if payload starts with 0xFF 0xFE
        let tricky_data = [0xFFu8, 0xFE, 0x00, 0x04, 0xDE, 0xAD, 0xBE, 0xEF];
        let wn2 = cli.wrap_into(&tricky_data, &mut wbuf).unwrap();
        assert_eq!(
            srv.unwrap_into_ex(&wbuf[..wn2], &mut rbuf),
            Some(SrtpFrame::Data(tricky_data.len()))
        );
        assert_eq!(&rbuf[..tricky_data.len()], &tricky_data);

        // Exact MTU edge: 1420B probe payload + 40B fixed = 1460B UDP (= 1488B IPv4) passes; 1421B drops
        let max_probe = vec![0x5Au8; 1420];
        assert!(cli.wrap_probe_into(&max_probe, &mut wbuf).is_some());
        let over_probe = vec![0x5Au8; 1421];
        assert!(cli.wrap_probe_into(&over_probe, &mut wbuf).is_none());
    }
}

#[test]
fn dtls13_auto_and_dtls12_fallback_interop() {
    use dimpl::ProtocolVersion;
    let cpu = detect_cpu_accel();
    let cli_cfg = build_dimpl_config(CipherPref::Auto, &cpu, true);
    let srv_cfg = build_dimpl_config(CipherPref::Auto, &cpu, false);
    let now = Instant::now();

    let drive = |mut cli: Dtls,
                 mut srv: Dtls|
     -> (
        Option<ProtocolVersion>,
        Option<ProtocolVersion>,
        Vec<u8>,
        Vec<u8>,
    ) {
        cli.set_active(true);
        let _ = cli.handle_timeout(now);
        let _ = srv.handle_timeout(now);
        let mut cbuf = vec![0u8; 4096];
        let mut sbuf = vec![0u8; 4096];
        let mut c_km = Vec::new();
        let mut s_km = Vec::new();
        let mut c_ok = false;
        let mut s_ok = false;
        for _ in 0..16 {
            let mut c_pkts = Vec::new();
            loop {
                match cli.poll_output(&mut cbuf) {
                    Output::Packet(p) => {
                        assert!(
                            validate_dtls_datagram(p, false),
                            "client DTLS datagram must pass validator"
                        );
                        c_pkts.push(p.to_vec());
                    }
                    Output::KeyingMaterial(km, _) => c_km = km.to_vec(),
                    Output::Connected => c_ok = true,
                    Output::Timeout(_) => break,
                    _ => {}
                }
            }
            for p in c_pkts {
                srv.handle_packet(&p).unwrap();
            }
            let mut s_pkts = Vec::new();
            loop {
                match srv.poll_output(&mut sbuf) {
                    Output::Packet(p) => {
                        assert!(
                            validate_dtls_datagram(p, false),
                            "server DTLS datagram must pass validator"
                        );
                        s_pkts.push(p.to_vec());
                    }
                    Output::KeyingMaterial(km, _) => s_km = km.to_vec(),
                    Output::Connected => s_ok = true,
                    Output::Timeout(_) => break,
                    _ => {}
                }
            }
            for p in s_pkts {
                cli.handle_packet(&p).unwrap();
            }
            if c_ok && s_ok {
                break;
            }
        }
        assert!(c_ok && s_ok, "DTLS handshake should complete");
        assert_eq!(c_km, s_km, "Exported SRTP KeyingMaterial must match");
        assert!(!c_km.is_empty());
        (cli.protocol_version(), srv.protocol_version(), c_km, s_km)
    };

    // 1. Auto <-> Auto MUST negotiate DTLS 1.3
    let (cv1, sv1, _, _) = drive(
        Dtls::new_auto(Arc::clone(&cli_cfg), generate_ephemeral_webrtc_cert(), now),
        Dtls::new_auto(Arc::clone(&srv_cfg), generate_ephemeral_webrtc_cert(), now),
    );
    assert_eq!(cv1, Some(ProtocolVersion::DTLS1_3));
    assert_eq!(sv1, Some(ProtocolVersion::DTLS1_3));

    // 2. Auto client <-> legacy DTLS 1.2 server MUST seamlessly fall back to DTLS 1.2
    let (cv2, sv2, _, _) = drive(
        Dtls::new_auto(Arc::clone(&cli_cfg), generate_ephemeral_webrtc_cert(), now),
        Dtls::new_12(Arc::clone(&srv_cfg), generate_ephemeral_webrtc_cert(), now),
    );
    assert_eq!(cv2, Some(ProtocolVersion::DTLS1_2));
    assert_eq!(sv2, Some(ProtocolVersion::DTLS1_2));

    // 3. Legacy DTLS 1.2 client <-> Auto server MUST seamlessly fall back to DTLS 1.2
    let (cv3, sv3, _, _) = drive(
        Dtls::new_12(Arc::clone(&cli_cfg), generate_ephemeral_webrtc_cert(), now),
        Dtls::new_auto(Arc::clone(&srv_cfg), generate_ephemeral_webrtc_cert(), now),
    );
    assert_eq!(cv3, Some(ProtocolVersion::DTLS1_2));
    assert_eq!(sv3, Some(ProtocolVersion::DTLS1_2));
}

#[test]
fn dual_ssrc_audio_video_split_and_replay_isolation() {
    let psk = b"dual-ssrc-test-psk-2026";
    let txid = make_fresh_stun_txid(psk);
    let (stun_key, s_c2s, s_s2c) = derive_stun_material(psk, &txid, "av01:av02");
    let skey = combine_session_key(&stun_key, None);
    for suite in [
        CipherSuite::Aes128Gcm,
        CipherSuite::ChaCha20Poly1305,
        CipherSuite::Blake2b,
    ] {
        let mut cli = SrtpCloakCipher::new(&skey, s_c2s, s_s2c, true, suite);
        let mut srv = SrtpCloakCipher::new(&skey, s_s2c, s_c2s, false, suite);
        cli.set_dual_ssrc(true);
        srv.set_dual_ssrc(true);
        assert_ne!(cli.ssrc_tx, cli.audio_ssrc_tx);
        assert_eq!(cli.audio_ssrc_tx, srv.audio_ssrc_rx);

        let mut wbuf = [0u8; 2048];
        let mut rbuf = [0u8; 2048];

        let extract_twcc = |pkt: &[u8]| -> u16 {
            assert_eq!(&pkt[12..14], &[0xBE, 0xDE], "RFC 8285 One-Byte profile");
            let ext_words = u16::from_be_bytes([pkt[14], pkt[15]]) as usize;
            let end = 16 + ext_words * 4;
            let mut pos = 16usize;
            while pos < end {
                let b = pkt[pos];
                if b == 0 {
                    pos += 1;
                    continue;
                }
                let id = b >> 4;
                let len = ((b & 0x0F) as usize) + 1;
                pos += 1;
                if id == 3 && len == 2 && pos + 2 <= end {
                    return u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
                }
                pos += len;
            }
            panic!("RFC 8285 TWCC (ID=3) extension not found");
        };

        // Small ACK packet (< 256B) -> Audio SSRC + PT=111 (Opus)
        let small = vec![0x11u8; 64];
        let wn_a = cli.wrap_into(&small, &mut wbuf).unwrap();
        assert_eq!(wbuf[1] & 0x7F, RTP_AUDIO_PT);
        assert_eq!(
            u32::from_be_bytes([wbuf[8], wbuf[9], wbuf[10], wbuf[11]]),
            cli.audio_ssrc_tx
        );
        let twcc1 = extract_twcc(&wbuf[..wn_a]);
        let rn_a = srv.unwrap_into(&wbuf[..wn_a], &mut rbuf).unwrap();
        assert_eq!(&rbuf[..rn_a], &small[..]);
        // Replay of Audio packet MUST be blocked independently
        assert!(srv.unwrap_into(&wbuf[..wn_a], &mut rbuf).is_none());

        // Large data packet (>= 256B) -> Video SSRC + PT=96, global TWCC increments by +1
        let large = vec![0x22u8; 1200];
        let wn_v = cli.wrap_into(&large, &mut wbuf).unwrap();
        assert_eq!(wbuf[1] & 0x7F, RTP_VIDEO_PT);
        assert_eq!(
            u32::from_be_bytes([wbuf[8], wbuf[9], wbuf[10], wbuf[11]]),
            cli.ssrc_tx
        );
        let twcc2 = extract_twcc(&wbuf[..wn_v]);
        assert_eq!(twcc2, twcc1.wrapping_add(1));
        let rn_v = srv.unwrap_into(&wbuf[..wn_v], &mut rbuf).unwrap();
        assert_eq!(&rbuf[..rn_v], &large[..]);
        // Replay of Video packet MUST be blocked independently
        assert!(srv.unwrap_into(&wbuf[..wn_v], &mut rbuf).is_none());

        // High-16-bit SSRC disjointness across full 2^48 Nonce space (P0-5 / M-02)
        assert_ne!(cli.ssrc_tx >> 16, cli.audio_ssrc_tx >> 16);
        assert_ne!(cli.ssrc_rx >> 16, cli.audio_ssrc_rx >> 16);
    }
}

#[test]
fn v32_hardening_invariants_crypto_dpi_and_anti_downgrade() {
    // 1. derive_audio_ssrc high-16-bit disjointness even for adversarial edge SSRCs
    let key = [0x42u8; 32];
    for v_ssrc in [0u32, 1, 0x5A3C_A5C3, 0xFFFF_FFFF, 0x1357_9BDF, 0x1234_5678] {
        let a_ssrc = derive_audio_ssrc(&key, v_ssrc);
        assert_ne!(a_ssrc, 0);
        assert_ne!(
            a_ssrc >> 16,
            v_ssrc >> 16,
            "high 16 bits MUST be disjoint for Nonce orthogonality"
        );
    }

    // 2. validate_dtls_datagram rejects plaintext ct=26 in Ready and epoch>=1 (P0-4 / M-01)
    let mut fake_ack = [0u8; 32];
    fake_ack[0] = 26; // plaintext ACK
    fake_ack[1] = 0xFE;
    fake_ack[2] = 0xFD;
    fake_ack[12] = 19; // rec_len = 19
    assert!(validate_dtls_datagram(&fake_ack, false)); // epoch=0 allowed during handshake
    assert!(!validate_dtls_datagram(&fake_ack, true)); // MUST be rejected in Ready!
    fake_ack[4] = 1; // epoch=1 plaintext ct=26 -> rejected always!
    assert!(!validate_dtls_datagram(&fake_ack, false));

    // 3. extract_dtls_server_hello_suite rejects malformed extensions_len (P0-2 / M-03)
    let mut bad_sh = vec![0u8; 13 + 54];
    bad_sh[0] = 0x16;
    bad_sh[1] = 0xFE;
    bad_sh[2] = 0xFD;
    bad_sh[11..13].copy_from_slice(&54u16.to_be_bytes());
    let hs = &mut bad_sh[13..];
    hs[0] = 0x02; // ServerHello
    hs[1..4].copy_from_slice(&[0, 0, 42]); // msg_len = 42
    hs[9..12].copy_from_slice(&[0, 0, 42]); // frag_len = 42
    hs[12] = 0xFE;
    hs[13] = 0xFD;
    hs[46] = 0; // sid_len = 0
    hs[47..49].copy_from_slice(&0x1303u16.to_be_bytes());
    hs[49] = 0; // compression = 0
    hs[50..52].copy_from_slice(&0xFFFFu16.to_be_bytes()); // MALFORMED extensions_len!
    assert_eq!(extract_dtls_server_hello_suite(&bad_sh), None);
    // Valid 2-byte extensions (len=2) succeeds:
    bad_sh[13 + 50..13 + 52].copy_from_slice(&2u16.to_be_bytes());
    assert_eq!(extract_dtls_server_hello_suite(&bad_sh), Some(0x1303));

    // 4. DtlsConfigPool respects --mtu clamping cleanly (v0.7 removes 10-slot fake padding pool)
    let cpu = detect_cpu_accel();
    let pool_default = build_dimpl_config_pool(CipherPref::Auto, &cpu, true, DEFAULT_WAN_MTU);
    assert_eq!(pool_default.mtus().len(), 1);
    let pool_small = build_dimpl_config_pool(CipherPref::Auto, &cpu, true, 1000);
    assert!(pool_small.mtus().iter().all(|&m| m <= 972));

    // 5. Strict DTLS 1.3 mode (DtlsMinVersion::V13Only) negotiates DTLS 1.3 cleanly
    let now = Instant::now();
    let cli_cfg = pool_default.pick();
    let srv_cfg = build_dimpl_config_pool(CipherPref::Auto, &cpu, false, DEFAULT_WAN_MTU).pick();
    let mut c13 = new_dtls_instance(
        DtlsMinVersion::V13Only,
        cli_cfg,
        generate_ephemeral_webrtc_cert(),
        now,
    );
    let mut s13 = new_dtls_instance(
        DtlsMinVersion::V13Only,
        srv_cfg,
        generate_ephemeral_webrtc_cert(),
        now,
    );
    c13.set_active(true);
    let _ = c13.handle_timeout(now);
    let _ = s13.handle_timeout(now);
    let mut buf = vec![0u8; 4096];
    let (mut c_ok, mut s_ok) = (false, false);
    for _ in 0..12 {
        let mut cp = Vec::new();
        loop {
            match c13.poll_output(&mut buf) {
                Output::Packet(p) => cp.push(p.to_vec()),
                Output::Connected => c_ok = true,
                Output::Timeout(_) => break,
                _ => {}
            }
        }
        for p in cp {
            s13.handle_packet(&p).unwrap();
        }
        let mut sp = Vec::new();
        loop {
            match s13.poll_output(&mut buf) {
                Output::Packet(p) => sp.push(p.to_vec()),
                Output::Connected => s_ok = true,
                Output::Timeout(_) => break,
                _ => {}
            }
        }
        for p in sp {
            c13.handle_packet(&p).unwrap();
        }
        if c_ok && s_ok {
            break;
        }
    }
    assert!(c_ok && s_ok);
    assert_eq!(
        c13.protocol_version(),
        Some(dimpl::ProtocolVersion::DTLS1_3)
    );
    assert_eq!(
        s13.protocol_version(),
        Some(dimpl::ProtocolVersion::DTLS1_3)
    );

    // 6. Opus <=50pps cap (max 1 PT=111 per 20ms frame) + strict Video M=1 causality + Audio SRTCP!
    let mut cli =
        SrtpCloakCipher::new(&key, 0x1122_3344, 0x5566_7788, true, CipherSuite::Aes128Gcm);
    let mut srv = SrtpCloakCipher::new(
        &key,
        0x5566_7788,
        0x1122_3344,
        false,
        CipherSuite::Aes128Gcm,
    );
    cli.set_dual_ssrc(true);
    srv.set_dual_ssrc(true);

    let mut wbuf = [0u8; 2048];
    let mut rbuf = [0u8; 2048];
    let mut audio_cnt = 0usize;
    let mut video_cnt = 0usize;
    let mut prev_marked_video_ts: Option<u32> = None;
    for _ in 0..20 {
        let small = [0x77u8; 80];
        let wn = cli.wrap_into(&small, &mut wbuf).unwrap();
        let pt = wbuf[1] & 0x7F;
        let m = (wbuf[1] & 0x80) != 0;
        let ts = u32::from_be_bytes([wbuf[4], wbuf[5], wbuf[6], wbuf[7]]);
        if pt == RTP_AUDIO_PT {
            audio_cnt += 1;
        } else {
            assert_eq!(pt, RTP_VIDEO_PT);
            video_cnt += 1;
            if let Some(closed_ts) = prev_marked_video_ts {
                assert_ne!(
                    ts, closed_ts,
                    "Video packet after M=1 MUST NEVER reuse closed timestamp!"
                );
            }
            if m {
                prev_marked_video_ts = Some(ts);
            }
        }
        assert_eq!(srv.unwrap_into(&wbuf[..wn], &mut rbuf), Some(80));
    }
    assert!(
        (1..=2).contains(&audio_cnt),
        "Opus cap MUST limit burst to <=1 pkt/20ms (got {})",
        audio_cnt
    );
    assert!(
        video_cnt >= 18,
        "Overflow small ACKs MUST spill onto Video SSRC (got {})",
        video_cnt
    );

    // 7. Audio-only SRTCP reports on Audio SSRC with 0-based index & verifies cleanly on peer
    let mut cli2 =
        SrtpCloakCipher::new(&key, 0x1122_3344, 0x5566_7788, true, CipherSuite::Aes128Gcm);
    let mut srv2 = SrtpCloakCipher::new(
        &key,
        0x5566_7788,
        0x1122_3344,
        false,
        CipherSuite::Aes128Gcm,
    );
    cli2.set_dual_ssrc(true);
    srv2.set_dual_ssrc(true);
    let wn = cli2.wrap_into(&[0x33u8; 64], &mut wbuf).unwrap();
    assert_eq!(wbuf[1] & 0x7F, RTP_AUDIO_PT);
    assert_eq!(srv2.unwrap_into(&wbuf[..wn], &mut rbuf), Some(64));
    let rtcp = cli2.build_srtcp(false, true, false);
    assert_eq!(rtcp[1], 200); // SR on Audio SSRC!
    assert_eq!(
        u32::from_be_bytes([rtcp[4], rtcp[5], rtcp[6], rtcp[7]]),
        cli2.audio_ssrc_tx
    );
    assert_eq!(&rtcp[rtcp.len() - 4..], &0x8000_0000u32.to_be_bytes()); // 0-based SRTCP index!
    assert_eq!(srv2.verify_srtcp(&rtcp), Some(false));
    assert_eq!(srv2.verify_srtcp(&rtcp), None); // replay blocked!
}

#[test]
fn v38_zero_media_srtcp_no_fake_fb_and_lognormal_distributions() {
    let key = [0x99u8; 32];
    let mut cli =
        SrtpCloakCipher::new(&key, 0x1122_3344, 0x5566_7788, true, CipherSuite::Aes128Gcm);
    let mut srv = SrtpCloakCipher::new(
        &key,
        0x5566_7788,
        0x1122_3344,
        false,
        CipherSuite::Aes128Gcm,
    );
    cli.set_dual_ssrc(true);
    srv.set_dual_ssrc(true);

    // 1. Zero-media RR omits fake PT=205/206 feedback while randomizing encrypted SDES (52..=80B, 4B aligned)
    let mut idle_lens = std::collections::HashSet::new();
    for _ in 0..64 {
        let pkt = cli.build_srtcp(false, false, false);
        assert_eq!(pkt[0], 0x80); // RC=0
        assert_eq!(pkt[1], 201); // RR
        assert!(
            (52..=80).contains(&pkt.len()) && pkt.len().is_multiple_of(4),
            "zero-media RR must stay within 52..=80B 4B-aligned SDES range (got {}B)",
            pkt.len()
        );
        idle_lens.insert(pkt.len());
        assert_eq!(srv.verify_srtcp(&pkt), Some(false));
    }
    assert!(
        idle_lens.len() >= 4,
        "zero-media RR lengths must vary to break 52B spike (saw {:?})",
        idle_lens
    );

    // 2. When rx media IS present (has_rx_media=true), FB subpackets (PT=205/206) still attach smoothly (~87.5%)
    let mut fb_seen = 0usize;
    for _ in 0..32 {
        let pkt = cli.build_srtcp(true, false, false);
        assert_eq!(pkt[0], 0x81); // RC=1
        if pkt.len() > 76 {
            fb_seen += 1;
        }
        assert_eq!(srv.verify_srtcp(&pkt), Some(false));
    }
    assert!(
        fb_seen >= 15,
        "active-rx RR should still emit PT=205/206 feedback (got {}/32)",
        fb_seen
    );

    // 3. Log-normal MBB duration breaks rectangular [0.8R, 1.2R] box edges
    let mut below_80 = 0usize;
    let mut above_120 = 0usize;
    for _ in 0..200 {
        let d = lognormal_duration_ms(10_000).as_millis() as u64;
        assert!(
            (3_500..=28_000).contains(&d),
            "lognormal out of bounds: {}ms",
            d
        );
        if d < 8_000 {
            below_80 += 1;
        }
        if d > 12_000 {
            above_120 += 1;
        }
    }
    assert!(
        below_80 >= 10 && above_120 >= 10,
        "lognormal must extend beyond [0.8R, 1.2R] (below={} above={})",
        below_80,
        above_120
    );

    // 4. Random byte budget spans [0.50x, 1.85x] smoothly
    let base = 1200u64 * 1024 * 1024;
    let mut min_b = u64::MAX;
    let mut max_b = 0u64;
    for _ in 0..100 {
        let b = rand_byte_budget(base);
        assert!(
            (600 * 1024 * 1024..=2220 * 1024 * 1024).contains(&b),
            "budget out of range: {}",
            b
        );
        min_b = min_b.min(b);
        max_b = max_b.max(b);
    }
    assert!(
        max_b - min_b > 200 * 1024 * 1024,
        "byte budgets should have meaningful variance"
    );

    // 5. RollingByteWindow accumulates and decays smoothly without cliffs
    let t0 = Instant::now();
    let mut win = RollingByteWindow::new(t0, Duration::from_secs(10));
    win.record(t0, 10_000);
    assert_eq!(win.bytes_in_window(t0), 10_000);
    assert_eq!(win.bytes_in_window(t0 + Duration::from_secs(10)), 10_000);
    let mid = win.bytes_in_window(t0 + Duration::from_secs(15));
    assert!(
        (4_500..=5_500).contains(&mid),
        "half-decayed window should be ~5000 (got {})",
        mid
    );
    assert_eq!(win.bytes_in_window(t0 + Duration::from_secs(21)), 0);
}

#[test]
fn v40_hkdf_stun_per_session_mig_and_control_frames() {
    let psk = b"v040-hkdf-mig-unit-test-psk";
    let global_mi = stun_hmac_key(psk);
    let skey1 = [0x11u8; 32];
    let skey2 = [0x22u8; 32];

    // 1. HKDF per-session ice-pwd-v4 is distinct from global PSK key & distinct per session
    let mig1 = derive_ice_migration_key(&skey1);
    let mig2 = derive_ice_migration_key(&skey2);
    assert_ne!(mig1, global_mi);
    assert_ne!(mig1, mig2);

    // 2. Handover proof binds BOTH old and new session keys (asymmetric & non-forgeable)
    let p12 = compute_handover_proof(&skey1, &skey2);
    let p21 = compute_handover_proof(&skey2, &skey1);
    assert_ne!(p12, p21);

    // 3. Per-session STUN migration request: zero-alloc username peek, exact tie_breaker,
    //    rejected under global PSK key, accepted ONLY under mi_key_mig!
    let ice = SessionIceParams::generate();
    let (mig_pkt, txid) = build_ice_stun_request_with_key(psk, &mig1, &ice, None, true);
    assert_eq!(
        peek_stun_request_username(&mig_pkt),
        Some(ice.username().as_str())
    );
    let bad_global = parse_stun_with_key(&mig_pkt, psk, &global_mi).unwrap();
    assert!(
        !bad_global.authenticated,
        "migration STUN MUST fail global PSK verification!"
    );
    let ok_mig = parse_stun_with_key(&mig_pkt, psk, &mig1).unwrap();
    assert!(ok_mig.authenticated);
    assert!(ok_mig.use_candidate);
    assert_eq!(ok_mig.txid, txid);
    assert_eq!(ok_mig.tie_breaker, Some(ice.tie_breaker));

    // 4. 0xFFFD PathChallenge & 0xFFFC Handover AEAD round-trip + replay rejection across all 3 suites
    for suite in [
        CipherSuite::Aes128Gcm,
        CipherSuite::ChaCha20Poly1305,
        CipherSuite::Blake2b,
    ] {
        let mut cli = SrtpCloakCipher::new(&skey1, 0x1020_3040, 0x5060_7080, true, suite);
        let mut srv = SrtpCloakCipher::new(&skey1, 0x5060_7080, 0x1020_3040, false, suite);
        cli.set_dual_ssrc(true);
        srv.set_dual_ssrc(true);

        let mut wbuf = [0u8; 512];
        let mut rbuf = [0u8; 512];

        let ch = [0x01u8, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 0, 0, 0, 0, 1];
        let wn1 = cli
            .wrap_control_unpadded_into(SRTP_PATH_CHALLENGE_MAGIC, &ch, &mut wbuf)
            .unwrap();
        assert_eq!(wbuf[0], 0x90);
        // P0-4 strict anti-reflection bound: 24B Video RTP+ext + 4B ctrl + 17B challenge + 16B tag = exact 61B
        // (64B STUN Success + 61B SRTP Challenge = 125B <= 1.36x against 92B STUN Request)
        assert_eq!(
            wn1, 61,
            "unpadded 0xFFFD challenge MUST be exact 61B (<= 1.36x total reply)"
        );
        assert_eq!(
            srv.unwrap_into_ex(&wbuf[..wn1], &mut rbuf),
            Some(SrtpFrame::PathChallenge(ch.len()))
        );
        assert_eq!(&rbuf[..ch.len()], &ch);
        assert_eq!(srv.unwrap_into_ex(&wbuf[..wn1], &mut rbuf), None); // replay blocked!

        let ho = [
            0x01u8, 9, b'a', b'b', b'c', b'd', b':', b'e', b'f', b'g', b'h',
        ];
        let wn2 = cli
            .wrap_control_into(SRTP_HANDOVER_MAGIC, &ho, &mut wbuf)
            .unwrap();
        assert!(wbuf[0] == 0x90 || wbuf[0] == 0xB0);
        assert_eq!(
            srv.unwrap_into_ex(&wbuf[..wn2], &mut rbuf),
            Some(SrtpFrame::Handover(ho.len()))
        );
        assert_eq!(&rbuf[..ho.len()], &ho);
        assert_eq!(srv.unwrap_into_ex(&wbuf[..wn2], &mut rbuf), None); // replay blocked!
    }
}

#[test]
fn ipv6_and_ipv4_stun_xor_mapped_roundtrip() {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    let psk = b"stun-dual-stack-xor-mapped-test-psk";
    let txid = make_fresh_stun_txid(psk);

    let peer_v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42)), 40001);
    let resp_v4 = build_stun_success_response(&txid, peer_v4, psk);
    assert_eq!(resp_v4.len(), 64, "IPv4 STUN Success must remain 64B");
    let parsed_v4 = parse_stun(&resp_v4, psk).expect("parse IPv4 STUN Success");
    assert!(parsed_v4.authenticated);
    assert_eq!(parsed_v4.xor_mapped, Some(peer_v4));

    let peer_v6 = SocketAddr::new(
        IpAddr::V6("2001:db8:85a3::8a2e:370:7334".parse::<Ipv6Addr>().unwrap()),
        51234,
    );
    let resp_v6 = build_stun_success_response(&txid, peer_v6, psk);
    assert_eq!(resp_v6.len(), 76, "IPv6 STUN Success must be 76B");
    let parsed_v6 = parse_stun(&resp_v6, psk).expect("parse IPv6 STUN Success");
    assert!(parsed_v6.authenticated);
    assert_eq!(parsed_v6.txid, txid);
    assert_eq!(parsed_v6.xor_mapped, Some(peer_v6));
}

#[test]
fn srtp_settled_loss_accuracy_and_reorder_immunity() {
    let key = [0x4Au8; 32];
    let payload = [0x6Bu8; 400]; // >=400B -> Video SSRC
    let mut wbuf = [0u8; 2048];
    let mut rbuf = [0u8; 2048];

    // 1. 200 sequential packets with 0% loss -> exact 0% settled loss
    {
        let mut tx =
            SrtpCloakCipher::new(&key, 0x1111_2222, 0x3333_4444, true, CipherSuite::Aes128Gcm);
        let mut rx = SrtpCloakCipher::new(
            &key,
            0x3333_4444,
            0x1111_2222,
            false,
            CipherSuite::Aes128Gcm,
        );
        for _ in 0..200 {
            let wn = tx.wrap_into(&payload, &mut wbuf).unwrap();
            assert_eq!(rx.unwrap_into(&wbuf[..wn], &mut rbuf), Some(payload.len()));
        }
        let (exp, got) = rx.rx_settled_stats();
        assert_eq!(exp, 200 - 24);
        assert_eq!(got, exp, "0% sequential stream must report exact 0% loss");
    }

    // 2. Heavy ECMP reordering (blocks of 16 shuffled reverse-order) with 0% true loss -> exact 0% settled loss!
    {
        let mut tx =
            SrtpCloakCipher::new(&key, 0x1111_2222, 0x3333_4444, true, CipherSuite::Aes128Gcm);
        let mut rx = SrtpCloakCipher::new(
            &key,
            0x3333_4444,
            0x1111_2222,
            false,
            CipherSuite::Aes128Gcm,
        );
        let mut packets: Vec<Vec<u8>> = (0..220)
            .map(|_| {
                let wn = tx.wrap_into(&payload, &mut wbuf).unwrap();
                wbuf[..wn].to_vec()
            })
            .collect();
        // Reverse every 16-packet chunk (100% reordered up to depth 15, plus replay duplicates)
        for chunk in packets.chunks_mut(16) {
            chunk.reverse();
        }
        for (idx, pkt) in packets.iter().enumerate() {
            assert_eq!(rx.unwrap_into(pkt, &mut rbuf), Some(payload.len()));
            // Inject duplicate replays to verify they never inflate received count
            if idx.is_multiple_of(7) {
                assert_eq!(rx.unwrap_into(pkt, &mut rbuf), None);
            }
        }
        let (exp, got) = rx.rx_settled_stats();
        assert!(exp >= 180);
        assert_eq!(
            got, exp,
            "heavy ECMP reordering (depth <= 16) with 0% loss MUST report 0% false loss (exp={}, got={})",
            exp, got
        );
    }

    // 3. Deterministic 20% packet loss (drop every 5th packet) -> measured loss ~20%
    {
        let mut tx =
            SrtpCloakCipher::new(&key, 0x1111_2222, 0x3333_4444, true, CipherSuite::Aes128Gcm);
        let mut rx = SrtpCloakCipher::new(
            &key,
            0x3333_4444,
            0x1111_2222,
            false,
            CipherSuite::Aes128Gcm,
        );
        for i in 0..250u32 {
            let wn = tx.wrap_into(&payload, &mut wbuf).unwrap();
            if i % 5 != 2 {
                assert_eq!(rx.unwrap_into(&wbuf[..wn], &mut rbuf), Some(payload.len()));
            }
        }
        let (exp, got) = rx.rx_settled_stats();
        assert!(exp >= 200);
        let loss_pct = (exp - got) as f64 * 100.0 / (exp as f64);
        assert!(
            (18.0..=22.0).contains(&loss_pct),
            "20% true loss should measure ~20% (got {:.2}%, exp={}, got={})",
            loss_pct,
            exp,
            got
        );
    }

    // 4. 16-bit sequence wraparound (0xFFFC -> 0x0080, ROC 0 -> 1) with 0% loss -> exact 0% loss!
    {
        let mut tx =
            SrtpCloakCipher::new(&key, 0x1111_2222, 0x3333_4444, true, CipherSuite::Aes128Gcm);
        let mut rx = SrtpCloakCipher::new(
            &key,
            0x3333_4444,
            0x1111_2222,
            false,
            CipherSuite::Aes128Gcm,
        );
        tx.tx_ext_seq = 0xFFFC;
        for _ in 0..150 {
            let wn = tx.wrap_into(&payload, &mut wbuf).unwrap();
            assert_eq!(rx.unwrap_into(&wbuf[..wn], &mut rbuf), Some(payload.len()));
        }
        assert_eq!(rx.rx_roc, 1);
        let (exp, got) = rx.rx_settled_stats();
        assert_eq!(exp, 150 - 24);
        assert_eq!(got, exp, "ROC wraparound must preserve exact 0% loss");
    }

    // 5. 1-RTT migration epoch reset isolates old blackhole gap AND late old-path drain packets!
    {
        let mut tx =
            SrtpCloakCipher::new(&key, 0x1111_2222, 0x3333_4444, true, CipherSuite::Aes128Gcm);
        let mut rx = SrtpCloakCipher::new(
            &key,
            0x3333_4444,
            0x1111_2222,
            false,
            CipherSuite::Aes128Gcm,
        );
        let mut old_delayed: Vec<Vec<u8>> = Vec::new();
        for i in 0..60 {
            let wn = tx.wrap_into(&payload, &mut wbuf).unwrap();
            if i == 55 || i == 56 {
                // Hold 2 old-path packets to arrive via old_path_drains AFTER migration!
                old_delayed.push(wbuf[..wn].to_vec());
            } else {
                assert_eq!(rx.unwrap_into(&wbuf[..wn], &mut rbuf), Some(payload.len()));
            }
        }
        // Simulate 40 packets completely lost during blackhole on old socket
        for _ in 0..40 {
            let _ = tx.wrap_into(&payload, &mut wbuf).unwrap();
        }
        // 1-RTT migration completes -> reset loss epoch
        rx.reset_rx_loss_epoch();
        assert_eq!(rx.rx_settled_stats(), (0, 0));

        // 80 clean packets arrive on the new migrated socket, interleaved with the 2 late old-path packets
        for i in 0..80 {
            let wn = tx.wrap_into(&payload, &mut wbuf).unwrap();
            assert_eq!(rx.unwrap_into(&wbuf[..wn], &mut rbuf), Some(payload.len()));
            if i == 10 {
                for late in &old_delayed {
                    assert_eq!(rx.unwrap_into(late, &mut rbuf), Some(payload.len()));
                }
            }
        }
        let (exp, got) = rx.rx_settled_stats();
        assert_eq!(exp, 80 - 24);
        assert_eq!(
            got, exp,
            "new migrated lane must report exact 0% loss despite 40-pkt old blackhole + late drain packets (exp={}, got={})",
            exp, got
        );
    }
}

#[test]
fn camouflage_hardening_invariants_stun_srtp_and_bypass() {
    let psk = b"camouflage-hardening-test-psk-2026";

    // 1. Consistent Chrome/libwebrtc 4-char Base64 ICE ufrag matches our BoringSSL GREASE DTLS 1.3 persona
    let mut ufrags = std::collections::HashSet::new();
    for _ in 0..64 {
        let ice = SessionIceParams::generate();
        assert_eq!(ice.ufrag_local.len(), 4);
        assert_eq!(ice.ufrag_remote.len(), 4);
        let (req, _) = build_ice_stun_request(psk, &ice, None, true);
        let parsed = parse_stun(&req, psk).expect("ICE STUN request must verify");
        assert!(parsed.authenticated);
        assert!(parsed.use_candidate);
        assert!(parsed.tie_breaker.is_some());
        ufrags.insert(ice.username());
    }
    assert!(
        ufrags.len() >= 60,
        "ICE STUN ufrags must be fresh random 4:4 Base64 pairs (saw {} unique)",
        ufrags.len()
    );

    // 2. Minimal bypass RFC 5389 STUN omits WebRTC ICE attributes (ICE-CONTROLLING / USE-CANDIDATE / PRIORITY)
    //    while remaining 100% parseable & authenticated by bypass --responder (including v0.6.0)!
    let ice = SessionIceParams::generate();
    let (byp_req, _) = build_bypass_stun_request(psk, &ice, None);
    let parsed_byp = parse_stun(&byp_req, psk).expect("bypass STUN request must verify");
    assert!(parsed_byp.authenticated);
    assert!(
        !parsed_byp.use_candidate,
        "bypass STUN must NOT carry WebRTC USE-CANDIDATE"
    );
    assert!(
        parsed_byp.tie_breaker.is_none(),
        "bypass STUN must NOT carry WebRTC ICE-CONTROLLING"
    );
    assert!(
        byp_req.len() < 84,
        "minimal bypass STUN should omit ICE attrs"
    );

    // 3. High-rate SRTP burst:
    //    (a) Video frames MUST respect hard packet cap (never 400+ pkts in 1 frame!)
    //    (b) Tiny QUIC ACKs spilling past 50pps audio cap onto PT=96 MUST widen smoothly above <89B razor spike
    let key = [0x42u8; 32];
    let mut tx = SrtpCloakCipher::new(&key, 0xAAAA_1111, 0xBBBB_2222, true, CipherSuite::Aes128Gcm);
    let mut rx = SrtpCloakCipher::new(
        &key,
        0xBBBB_2222,
        0xAAAA_1111,
        false,
        CipherSuite::Aes128Gcm,
    );
    tx.set_dual_ssrc(true);
    rx.set_dual_ssrc(true);
    tx.set_wan_mtu(DEFAULT_WAN_MTU);
    rx.set_wan_mtu(DEFAULT_WAN_MTU);

    let mut wbuf = [0u8; 2048];
    let mut rbuf = [0u8; 2048];

    // (a) 250 full-MTU downlink video packets over realistic 300ms (~8 Mbps) -> multiple closed frames with M=1,
    //     PLUS 10,000 packets over 1.000s (~100 Mbps) -> strict 1.00x wall-clock conservation (zero relativistic drift!)
    let big = [0x5Au8; 1120];
    let mut max_same_ts = 0usize;
    let mut cur_ts = 0u32;
    let mut cur_run = 0usize;
    let mut closed_m1 = 0usize;
    let base_now = std::time::Instant::now();
    for i in 0..250 {
        let sim_now = base_now + std::time::Duration::from_micros(i * 1200);
        let payload: &[u8] = if i % 9 == 8 { &big[..720] } else { &big[..] };
        let wn = tx.wrap_into_at(payload, &mut wbuf, sim_now).unwrap();
        assert!(
            wn <= 1200,
            "Proxy/Trunk outer SRTP UDP payload must stay <= 1200B (got {})",
            wn
        );
        let pt = wbuf[1] & 0x7F;
        let m = (wbuf[1] & 0x80) != 0;
        assert_eq!(pt, RTP_VIDEO_PT);
        let ts = u32::from_be_bytes([wbuf[4], wbuf[5], wbuf[6], wbuf[7]]);
        if cur_run == 0 || ts != cur_ts {
            cur_ts = ts;
            cur_run = 1;
        } else {
            cur_run += 1;
        }
        max_same_ts = max_same_ts.max(cur_run);
        if m {
            closed_m1 += 1;
        }
        assert_eq!(rx.unwrap_into(&wbuf[..wn], &mut rbuf), Some(payload.len()));
    }
    assert!(
        max_same_ts <= 60,
        "moderate-rate video stream must cap pkts/frame <= 60 (got {})",
        max_same_ts
    );
    assert!(
        closed_m1 >= 6,
        "300ms video stream must emit multiple M=1 frame boundaries (got {})",
        closed_m1
    );

    // High-BDP 300 Mbps relativistic drift check: 10,000 packets in 1.000s MUST advance RTP_TS by ~90,000 ticks (~1.00x)
    let high_start = base_now + std::time::Duration::from_secs(1);
    let wn0 = tx.wrap_into_at(&big, &mut wbuf, high_start).unwrap();
    let ts_start = u32::from_be_bytes([wbuf[4], wbuf[5], wbuf[6], wbuf[7]]);
    assert_eq!(rx.unwrap_into(&wbuf[..wn0], &mut rbuf), Some(big.len()));
    let mut ts_end = ts_start;
    for j in 1..=10_000u64 {
        let sim_now = high_start + std::time::Duration::from_nanos(j * 100_000); // 10,000 pkts / 1.000s
        let payload: &[u8] = if j % 8 == 0 { &big[..680] } else { &big[..] };
        let wn = tx.wrap_into_at(payload, &mut wbuf, sim_now).unwrap();
        ts_end = u32::from_be_bytes([wbuf[4], wbuf[5], wbuf[6], wbuf[7]]);
        assert_eq!(rx.unwrap_into(&wbuf[..wn], &mut rbuf), Some(payload.len()));
    }
    let delta_ticks = ts_end.wrapping_sub(ts_start);
    assert!(
        (80_000..=100_000).contains(&delta_ticks),
        "High-rate 90kHz RTP clock MUST track real-time 1.00x (~90,000 ticks/s), got {} ticks/s!",
        delta_ticks
    );

    // (b) 100 tiny 45B ACK packets in <1ms -> 1 goes to PT=111, 99 spill to PT=96 and are widened smoothly
    let tiny = [0x40u8; 45];
    let mut v_lens = Vec::new();
    for _ in 0..100 {
        let wn = tx.wrap_into(&tiny, &mut wbuf).unwrap();
        let pt = wbuf[1] & 0x7F;
        if pt == RTP_VIDEO_PT {
            v_lens.push(wn);
        }
        assert_eq!(rx.unwrap_into(&wbuf[..wn], &mut rbuf), Some(tiny.len()));
        assert_eq!(&rbuf[..tiny.len()], &tiny[..]);
    }
    assert!(v_lens.len() >= 95);
    let min_v = *v_lens.iter().min().unwrap();
    let max_v = *v_lens.iter().max().unwrap();
    assert!(
        min_v >= 140 && max_v >= 280,
        "spilled tiny PT=96 packets must widen smoothly instead of <89B spike (min={}, max={})",
        min_v,
        max_v
    );
}

#[test]
fn v70_dtls13_wire_stealth_grease_padding_and_downgrade_rejection() {
    use std::collections::HashSet;

    let cpu = detect_cpu_accel();
    let cli_cfg = build_dimpl_config(CipherPref::Auto, &cpu, true);
    let srv_cfg = build_dimpl_config(CipherPref::Auto, &cpu, false);
    let now = Instant::now();

    let is_grease_u16 = |v: u16| (v & 0x0F0F) == 0x0A0A && ((v >> 8) == (v & 0xFF));

    let parse_client_hello = |rec: &[u8]| -> (Vec<u16>, Vec<(u16, Vec<u8>)>) {
        assert_eq!(rec[0], 22, "expected DTLS Handshake record");
        assert_eq!(rec[13], 1, "expected ClientHello");
        let body = &rec[25..]; // 13B record hdr + 12B hs hdr
        let mut p = 2 + 32; // version + random
        let sid_len = body[p] as usize;
        p += 1 + sid_len;
        let cookie_len = body[p] as usize;
        p += 1 + cookie_len;
        let cs_len = u16::from_be_bytes([body[p], body[p + 1]]) as usize;
        p += 2;
        let mut cs = Vec::new();
        for c in body[p..p + cs_len].as_chunks::<2>().0 {
            cs.push(u16::from_be_bytes([c[0], c[1]]));
        }
        p += cs_len;
        let comp_len = body[p] as usize;
        p += 1 + comp_len;
        let exts_len = u16::from_be_bytes([body[p], body[p + 1]]) as usize;
        p += 2;
        let end = p + exts_len;
        let mut exts = Vec::new();
        while p + 4 <= end {
            let et = u16::from_be_bytes([body[p], body[p + 1]]);
            let el = u16::from_be_bytes([body[p + 2], body[p + 3]]) as usize;
            p += 4;
            exts.push((et, body[p..p + el].to_vec()));
            p += el;
        }
        (cs, exts)
    };

    // 1. Run 10 full DTLS 1.3 handshakes + close_notify:
    //    - 0 HelloRetryRequest (direct 1-RTT ServerHello)
    //    - 0 EXT_PADDING (0x0015)
    //    - Chrome/libwebrtc use_srtp order [0x0007, 0x0008, 0x0001]
    //    - RFC 8701 GREASE in cipher suites, supported_versions, supported_groups, key_share, extensions
    //    - Per-handshake shuffled extension order
    //    - Variable encrypted Server ACK and close_notify lengths (RFC 9147 §4.2 inner padding)
    let mut ext_orders: HashSet<Vec<u16>> = HashSet::new();
    let mut ack_lens: HashSet<usize> = HashSet::new();
    let mut close_lens: HashSet<usize> = HashSet::new();
    let hrr_magic: [u8; 32] = [
        0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8,
        0x91, 0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8,
        0x33, 0x9C,
    ];

    for _ in 0..10 {
        let mut cli = new_dtls_instance(
            DtlsMinVersion::V13Only,
            Arc::clone(&cli_cfg),
            generate_ephemeral_webrtc_cert(),
            now,
        );
        let mut srv = new_dtls_instance(
            DtlsMinVersion::V13Only,
            Arc::clone(&srv_cfg),
            generate_ephemeral_webrtc_cert(),
            now,
        );
        cli.set_active(true);
        let _ = cli.handle_timeout(now);
        let _ = srv.handle_timeout(now);
        let mut buf = vec![0u8; 4096];
        let mut ch_checked = false;
        let (mut c_ok, mut s_ok) = (false, false);

        for _ in 0..12 {
            let mut c_pkts = Vec::new();
            loop {
                match cli.poll_output(&mut buf) {
                    Output::Packet(p) => c_pkts.push(p.to_vec()),
                    Output::Connected => c_ok = true,
                    Output::Timeout(_) => break,
                    _ => {}
                }
            }
            for p in c_pkts {
                if !ch_checked && p[0] == 22 && p.len() > 25 && p[13] == 1 {
                    ch_checked = true;
                    let (cs, exts) = parse_client_hello(&p);
                    assert!(
                        cs.iter().any(|&v| is_grease_u16(v)),
                        "ClientHello cipher suites must contain RFC 8701 GREASE"
                    );
                    assert!(
                        !exts.iter().any(|(t, _)| *t == 0x0015),
                        "ClientHello MUST NOT contain 0x0015 EXT_PADDING zero blob!"
                    );
                    let grease_ext_cnt = exts.iter().filter(|(t, _)| is_grease_u16(*t)).count();
                    assert!(
                        grease_ext_cnt >= 2,
                        "ClientHello must contain >=2 GREASE extensions (got {})",
                        grease_ext_cnt
                    );
                    // R2-P2-2: BoringSSL bookend pinning — GREASE #1 at index 0, GREASE #2 at last index
                    assert!(
                        is_grease_u16(exts[0].0),
                        "ClientHello first extension MUST be GREASE (got 0x{:04x})",
                        exts[0].0
                    );
                    assert!(
                        is_grease_u16(exts.last().unwrap().0),
                        "ClientHello last extension MUST be GREASE (got 0x{:04x})",
                        exts.last().unwrap().0
                    );
                    let use_srtp = exts
                        .iter()
                        .find(|(t, _)| *t == 0x000E)
                        .expect("use_srtp extension missing");
                    assert_eq!(
                        &use_srtp.1[..8],
                        &[0x00, 0x06, 0x00, 0x07, 0x00, 0x08, 0x00, 0x01],
                        "use_srtp must use Chrome/libwebrtc order [0x0007, 0x0008, 0x0001]"
                    );
                    let sv = exts
                        .iter()
                        .find(|(t, _)| *t == 0x002B)
                        .expect("supported_versions missing");
                    assert!(
                        sv.1[1..]
                            .as_chunks::<2>()
                            .0
                            .iter()
                            .any(|c| is_grease_u16(u16::from_be_bytes([c[0], c[1]]))),
                        "supported_versions must include GREASE"
                    );
                    let non_grease_order: Vec<u16> = exts
                        .iter()
                        .map(|(t, _)| *t)
                        .filter(|t| !is_grease_u16(*t))
                        .collect();
                    ext_orders.insert(non_grease_order);
                }
                srv.handle_packet(&p).unwrap();
            }

            let mut s_pkts = Vec::new();
            loop {
                match srv.poll_output(&mut buf) {
                    Output::Packet(p) => s_pkts.push(p.to_vec()),
                    Output::Connected => s_ok = true,
                    Output::Timeout(_) => break,
                    _ => {}
                }
            }
            for p in s_pkts {
                // Verify ServerHello is NOT HelloRetryRequest (0x02 + hrr_magic)
                if p[0] == 22 && p.len() >= 25 + 34 && p[13] == 2 {
                    assert_ne!(
                        &p[27..59],
                        &hrr_magic[..],
                        "Server MUST NOT emit HelloRetryRequest after authenticated ICE STUN!"
                    );
                }
                // After server is Connected, the final server ciphertext record is DTLS 1.3 ACK
                if s_ok && (p[0] & 0xE0) == 0x20 {
                    ack_lens.insert(p.len());
                }
                cli.handle_packet(&p).unwrap();
            }
            if c_ok && s_ok {
                break;
            }
        }
        assert!(c_ok && s_ok && ch_checked);

        // Close and check BoringSSL-aligned L=0 (0x2B) unpadded encrypted close_notify (22B)
        cli.close().unwrap();
        loop {
            match cli.poll_output(&mut buf) {
                Output::Packet(p) => {
                    assert_eq!(
                        p[0], 0x2B,
                        "DTLS 1.3 close_notify must use L=0 unified header 0x2B (got 0x{:02x})",
                        p[0]
                    );
                    assert_eq!(
                        p.len(),
                        22,
                        "BoringSSL-aligned unpadded L=0 DTLS 1.3 close_notify must be 22B (got {}B)",
                        p.len()
                    );
                    close_lens.insert(p.len());
                }
                Output::Timeout(_) => break,
                _ => {}
            }
        }
    }
    assert!(
        ext_orders.len() >= 3,
        "ClientHello extensions must be per-handshake shuffled (unique orders={})",
        ext_orders.len()
    );
    assert!(
        !ack_lens.is_empty() && !ack_lens.contains(&72),
        "DTLS 1.3 Server ACK must use L=0 compact framing (saw {:?})",
        ack_lens
    );
    assert!(
        close_lens.contains(&22),
        "DTLS 1.3 close_notify must use BoringSSL L=0 22B framing (saw {:?})",
        close_lens
    );

    // 2. 1-byte MITM downgrade attack: flipping 0xFE 0xFC -> 0xFE 0xFD inside ClientHello
    //    (a) V13Only server MUST reject the downgraded ClientHello (0 ServerHello emitted)
    let mut cli_mitm = new_dtls_instance(
        DtlsMinVersion::V13Only,
        Arc::clone(&cli_cfg),
        generate_ephemeral_webrtc_cert(),
        now,
    );
    let mut srv_v13 = new_dtls_instance(
        DtlsMinVersion::V13Only,
        Arc::clone(&srv_cfg),
        generate_ephemeral_webrtc_cert(),
        now,
    );
    cli_mitm.set_active(true);
    let _ = cli_mitm.handle_timeout(now);
    let _ = srv_v13.handle_timeout(now);
    let mut buf = vec![0u8; 4096];
    let mut ch = match cli_mitm.poll_output(&mut buf) {
        Output::Packet(p) => p.to_vec(),
        _ => panic!("expected ClientHello"),
    };
    let pos = ch
        .windows(2)
        .position(|w| w == [0xFE, 0xFC])
        .expect("0xFEFC DTLS 1.3 version marker");
    ch[pos + 1] = 0xFD; // 1-byte MITM downgrade!
    assert!(
        srv_v13.handle_packet(&ch).is_err()
            || !matches!(srv_v13.poll_output(&mut buf), Output::Packet(_)),
        "V13Only server MUST reject 1-byte MITM downgraded ClientHello!"
    );

    //    (b) Even in Auto mode, RFC 8446 §4.1.3 DOWNGRD\x01 sentinel MUST abort the downgrade!
    let mut cli_auto = Dtls::new_auto(Arc::clone(&cli_cfg), generate_ephemeral_webrtc_cert(), now);
    let mut srv_auto = Dtls::new_auto(Arc::clone(&srv_cfg), generate_ephemeral_webrtc_cert(), now);
    cli_auto.set_active(true);
    let _ = cli_auto.handle_timeout(now);
    let _ = srv_auto.handle_timeout(now);
    let mut ch_auto = match cli_auto.poll_output(&mut buf) {
        Output::Packet(p) => p.to_vec(),
        _ => panic!("expected Auto ClientHello"),
    };
    // R2-P2-2: Verify Auto HybridClientHello matches BoringSSL GREASE bookends & cipher suite order
    {
        let (cs_auto, exts_auto) = parse_client_hello(&ch_auto);
        assert!(is_grease_u16(cs_auto[0]));
        assert_eq!(
            &cs_auto[1..12],
            &[
                0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8, 0xC013,
                0xC014
            ],
            "Auto HybridClientHello cipher suite order must match BoringSSL Chrome order"
        );
        assert!(is_grease_u16(exts_auto[0].0));
        assert!(is_grease_u16(exts_auto.last().unwrap().0));
    }
    let pos2 = ch_auto
        .windows(2)
        .position(|w| w == [0xFE, 0xFC])
        .expect("0xFEFC marker in Auto ClientHello");
    ch_auto[pos2 + 1] = 0xFD;
    let _ = srv_auto.handle_packet(&ch_auto);
    let mut downgrade_rejected = false;
    for _ in 0..8 {
        let mut sp = Vec::new();
        loop {
            match srv_auto.poll_output(&mut buf) {
                Output::Packet(p) => sp.push(p.to_vec()),
                Output::Timeout(_) => break,
                _ => {}
            }
        }
        for p in sp {
            if cli_auto.handle_packet(&p).is_err() {
                downgrade_rejected = true;
                break;
            }
        }
        if downgrade_rejected {
            break;
        }
        let mut cp = Vec::new();
        loop {
            match cli_auto.poll_output(&mut buf) {
                Output::Packet(p) => cp.push(p.to_vec()),
                Output::Timeout(_) => break,
                _ => {}
            }
        }
        for p in cp {
            let _ = srv_auto.handle_packet(&p);
        }
    }
    assert!(
        downgrade_rejected,
        "Auto client MUST abort on RFC 8446 §4.1.3 DOWNGRD\\x01 downgrade sentinel!"
    );
}

#[test]
fn v70_browser_ufrag_stun_scope_video_clock_and_dynamic_rtp_extensions() {
    // 1. Unified Chrome/libwebrtc persona: 100% 4-char Base64 ufrag matching BoringSSL GREASE DTLS 1.3
    for _ in 0..200 {
        let ice = SessionIceParams::generate();
        assert_eq!(
            ice.ufrag_local.len(),
            4,
            "Chrome ufrag_local must be 4 chars"
        );
        assert_eq!(
            ice.ufrag_remote.len(),
            4,
            "Chrome ufrag_remote must be 4 chars"
        );
        assert_eq!(ice.priority >> 24, 126);
        assert_eq!(ice.priority & 0xFF, 255);
    }

    // 2. Endpoint-scoped STUN HKDF: isolates ports, isolates cloak vs bypass, matches DNAT port tag
    let psk = b"v70-scope-test-psk";
    let k_cloak_a = derive_stun_scope_key_for(psk, 19643, None, false);
    let k_cloak_b = derive_stun_scope_key_for(psk, 19644, None, false);
    let k_bypass_a = derive_stun_scope_key_for(psk, 19643, None, true);
    let k_bypass_dnat = derive_stun_scope_key_for(psk, 19644, Some("443"), true);
    let k_bypass_443 = derive_stun_scope_key_for(psk, 443, None, true);
    assert_ne!(
        k_cloak_a, k_cloak_b,
        "different ports must derive distinct keys"
    );
    assert_ne!(
        k_cloak_a, k_bypass_a,
        "cloak vs bypass must derive distinct keys"
    );
    assert_eq!(
        k_bypass_dnat, k_bypass_443,
        "explicit --stun-scope <PUBLIC_PORT> must match client connecting to <PUBLIC_PORT>"
    );

    // 3. SRTP 30/60 FPS virtual video clock + dynamic 24B/28B RFC 8285 extensions + RFC 3550 P=1 (0xB0)
    let key = [0x3Cu8; 32];
    let mut tx = SrtpCloakCipher::new(&key, 0x1122_3344, 0x5566_7788, true, CipherSuite::Aes128Gcm);
    let mut rx = SrtpCloakCipher::new(
        &key,
        0x5566_7788,
        0x1122_3344,
        false,
        CipherSuite::Aes128Gcm,
    );
    tx.set_dual_ssrc(true);
    rx.set_dual_ssrc(true);
    tx.set_wan_mtu(DEFAULT_WAN_MTU);
    rx.set_wan_mtu(DEFAULT_WAN_MTU);

    let mut wbuf = [0u8; 2048];
    let mut rbuf = [0u8; 2048];
    let mut prev_v_ts: Option<u32> = None;
    let mut saw_p1 = 0usize;
    let mut saw_mid = 0usize;
    let mut saw_video_ext_words = std::collections::HashSet::new();
    let mut saw_audio_ext_words = std::collections::HashSet::new();
    let mut micro_frames = 0usize;
    let mut cur_frame_pkts = 0usize;

    let sim_t0 = Instant::now();
    for i in 0..300usize {
        let payload = if i % 5 == 0 {
            vec![0x11u8; 64]
        } else {
            vec![0x22u8; 1100]
        };
        let sim_now = sim_t0 + Duration::from_micros((i as u64) * 350);
        let wn = tx.wrap_into_at(&payload, &mut wbuf, sim_now).unwrap();
        let b0 = wbuf[0];
        assert!(b0 == 0x90 || b0 == 0xB0);
        if b0 == 0xB0 {
            saw_p1 += 1;
        }
        assert_eq!(&wbuf[12..14], &[0xBE, 0xDE]);
        let ext_words = u16::from_be_bytes([wbuf[14], wbuf[15]]);
        let pt = wbuf[1] & 0x7F;
        let m = (wbuf[1] & 0x80) != 0;
        let ts = u32::from_be_bytes([wbuf[4], wbuf[5], wbuf[6], wbuf[7]]);
        if pt == RTP_VIDEO_PT {
            saw_video_ext_words.insert(ext_words);
            if ext_words == 3 {
                saw_mid += 1;
            }
            if let Some(prev) = prev_v_ts {
                if ts != prev {
                    let dt = ts.wrapping_sub(prev);
                    assert!(
                        dt >= 1320,
                        "Video frame delta MUST stay >= 1320 ticks (<=68 FPS), got {} ticks!",
                        dt
                    );
                    if cur_frame_pkts > 0 && cur_frame_pkts <= 3 {
                        micro_frames += 1;
                    }
                    cur_frame_pkts = 0;
                }
            }
            prev_v_ts = Some(ts);
            cur_frame_pkts += 1;
            if m {
                if cur_frame_pkts <= 3 {
                    micro_frames += 1;
                }
                cur_frame_pkts = 0;
            }
        } else {
            assert_eq!(pt, RTP_AUDIO_PT);
            saw_audio_ext_words.insert(ext_words);
        }
        assert_eq!(rx.unwrap_into(&wbuf[..wn], &mut rbuf), Some(payload.len()));
        assert_eq!(&rbuf[..payload.len()], &payload[..]);
    }
    assert!(
        saw_p1 >= 10,
        "RFC 3550 P=1 (0xB0) must appear on padded SRTP packets (got {})",
        saw_p1
    );
    assert!(
        saw_mid >= 5,
        "Initial video packets should include RFC 8285 MID (28B hdr)"
    );
    assert!(
        saw_video_ext_words.contains(&2) && saw_video_ext_words.contains(&3),
        "Video extensions must vary between 28B (with mid) and 24B (abs-send-time+twcc), saw {:?}",
        saw_video_ext_words
    );
    assert!(
        saw_audio_ext_words.contains(&2) || saw_audio_ext_words.contains(&3),
        "Audio extensions must carry ssrc-audio-level+twcc, saw {:?}",
        saw_audio_ext_words
    );
    assert_eq!(
        micro_frames, 0,
        "Video frame pacing MUST NOT produce <=3-pkt mechanical micro-frames"
    );
}

#[test]
fn r2_dtls13_flight4_corruption_fast_recovery() {
    let cpu = detect_cpu_accel();
    let cli_cfg = build_dimpl_config(CipherPref::Auto, &cpu, true);
    let srv_cfg = build_dimpl_config(CipherPref::Auto, &cpu, false);
    let now = Instant::now();
    let mut buf = vec![0u8; 4096];

    // (a) Corrupting encrypted Finished (byte -10) in coalesced Flight-4 MUST recover on the
    //     very next coalesced Flight-4 retransmission (not drop the whole datagram for 12s!).
    {
        let mut cli = new_dtls_instance(
            DtlsMinVersion::V13Only,
            Arc::clone(&cli_cfg),
            generate_ephemeral_webrtc_cert(),
            now,
        );
        let mut srv = new_dtls_instance(
            DtlsMinVersion::V13Only,
            Arc::clone(&srv_cfg),
            generate_ephemeral_webrtc_cert(),
            now,
        );
        cli.set_active(true);
        let _ = cli.handle_timeout(now);
        let _ = srv.handle_timeout(now);

        let ch = match cli.poll_output(&mut buf) {
            Output::Packet(p) => p.to_vec(),
            _ => panic!("expected ClientHello"),
        };
        srv.handle_packet(&ch).unwrap();

        let mut flight4 = Vec::new();
        loop {
            match srv.poll_output(&mut buf) {
                Output::Packet(p) => flight4.push(p.to_vec()),
                Output::Timeout(_) => break,
                _ => {}
            }
        }
        assert!(!flight4.is_empty());

        // Deliver Flight-4 with byte -10 corrupted (Finished AEAD tag fails)
        let mut bad_f4 = flight4.clone();
        let last = bad_f4.last_mut().unwrap();
        let idx = last.len() - 10;
        last[idx] ^= 0xFF;
        for p in &bad_f4 {
            cli.handle_packet(p).unwrap();
        }
        // Drain client output — should NOT be connected yet
        let mut c_ok = false;
        loop {
            match cli.poll_output(&mut buf) {
                Output::Packet(_) => {}
                Output::Connected => c_ok = true,
                Output::Timeout(_) => break,
                _ => {}
            }
        }
        assert!(!c_ok, "corrupted Finished must not complete handshake");

        // Now force server to retransmit full coalesced Flight-4 cleanly (with new epoch-2 seqs!)
        let t_retx = now + Duration::from_secs(2);
        srv.handle_timeout(t_retx).unwrap();
        let mut retx_f4 = Vec::new();
        loop {
            match srv.poll_output(&mut buf) {
                Output::Packet(p) => retx_f4.push(p.to_vec()),
                Output::Timeout(_) => break,
                _ => {}
            }
        }
        assert!(!retx_f4.is_empty(), "server must retransmit Flight-4");
        for p in &retx_f4 {
            cli.handle_packet(p).unwrap();
        }
        let mut s_ok = false;
        let mut c_pkts = Vec::new();
        loop {
            match cli.poll_output(&mut buf) {
                Output::Packet(p) => c_pkts.push(p.to_vec()),
                Output::Connected => c_ok = true,
                Output::Timeout(_) => break,
                _ => {}
            }
        }
        assert!(
            c_ok,
            "client MUST accept clean Finished from coalesced Flight-4 retransmission immediately!"
        );
        for p in &c_pkts {
            srv.handle_packet(p).unwrap();
        }
        loop {
            match srv.poll_output(&mut buf) {
                Output::Connected => s_ok = true,
                Output::Timeout(_) => break,
                _ => {}
            }
        }
        assert!(s_ok, "server MUST complete handshake after client Flight-5");
    }

    // (b) Corrupting plaintext ServerHello.random (byte 35) poisons handshake traffic keys so
    //     all encrypted Flight-4 records fail AEAD decrypt -> client MUST surface Err immediately
    //     so ClientWorker executes <50ms fast DTLS reset instead of stalling 12s!
    {
        let mut cli = new_dtls_instance(
            DtlsMinVersion::V13Only,
            Arc::clone(&cli_cfg),
            generate_ephemeral_webrtc_cert(),
            now,
        );
        let mut srv = new_dtls_instance(
            DtlsMinVersion::V13Only,
            Arc::clone(&srv_cfg),
            generate_ephemeral_webrtc_cert(),
            now,
        );
        cli.set_active(true);
        let _ = cli.handle_timeout(now);
        let _ = srv.handle_timeout(now);

        let ch = match cli.poll_output(&mut buf) {
            Output::Packet(p) => p.to_vec(),
            _ => panic!("expected ClientHello"),
        };
        srv.handle_packet(&ch).unwrap();

        let mut flight4 = Vec::new();
        loop {
            match srv.poll_output(&mut buf) {
                Output::Packet(p) => flight4.push(p.to_vec()),
                Output::Timeout(_) => break,
                _ => {}
            }
        }
        flight4[0][35] ^= 0xFF; // flip byte inside ServerHello.random
        let mut got_err = false;
        for p in &flight4 {
            if cli.handle_packet(p).is_err() {
                got_err = true;
                break;
            }
        }
        assert!(
            got_err,
            "corrupted ServerHello.random causing all epoch-2 decrypts to fail MUST return Err immediately!"
        );
    }
}

#[test]
fn v081_red_blue_camouflage_invariants() {
    use dimpl::Output;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::time::{Duration, Instant};

    // 1. RT-C01: RelayPassthrough IPv4->IPv6 XOR-MAPPED-ADDRESS rewrite + dual-key client verify
    let psk = b"v081-red-blue-test-psk-0123456789";
    let scope_psk = derive_stun_scope_key_for(psk, 19643, Some("main"), false);
    let relay_mi = stun_hmac_key(&scope_psk);
    let mig_mi = derive_ice_migration_key(&[0xAB; 32]);
    let txid = make_fresh_stun_txid(&scope_psk);
    let hidden_relay_v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77)), 58781);
    let client_outer_v6 = SocketAddr::new(
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x42)),
        51281,
    );
    let upstream_resp = build_stun_success_response_with_key(&txid, hidden_relay_v4, &mig_mi);
    assert_eq!(upstream_resp.len(), 64);
    let rewritten =
        rewrite_stun_success_xor_mapped(&upstream_resp, client_outer_v6, &relay_mi).unwrap();
    assert_eq!(
        rewritten.len(),
        76,
        "IPv6 outer peer must receive 76B family=0x02 STUN reply"
    );
    let verified =
        parse_stun_success_dual_key(&rewritten, &scope_psk, &mig_mi, Some(&relay_mi)).unwrap();
    assert!(verified.authenticated);
    assert_eq!(verified.xor_mapped, Some(client_outer_v6));

    // 2. RT-C03 / RT-C04 / RT-H01 / RT-H02: Trunk (0xFFFB) <=1200B ceiling, ACK widening, P=1=0% on media, M=1 on tails
    let sk = [0x33u8; 32];
    let mut tx = SrtpCloakCipher::new(&sk, 0x1111_2222, 0x3333_4444, false, CipherSuite::Aes128Gcm);
    let mut rx = SrtpCloakCipher::new(&sk, 0x3333_4444, 0x1111_2222, true, CipherSuite::Aes128Gcm);
    tx.set_dual_ssrc(true);
    rx.set_dual_ssrc(true);
    tx.set_wan_mtu(DEFAULT_WAN_MTU);
    rx.set_wan_mtu(DEFAULT_WAN_MTU);

    let mut wbuf = [0u8; 2048];
    let mut rbuf = [0u8; 2048];
    let t0 = Instant::now();

    // 2a. Trunk 45B ACK burst: spilled PT=96 packets must widen >= 175B (fixes RT-C04 dead code)
    let ack45 = [0x99u8; 45];
    let mut trunk_ack_v_lens = Vec::new();
    for i in 0..40u64 {
        let wn = tx
            .wrap_reverse_data_into_at(7, &ack45, &mut wbuf, t0 + Duration::from_micros(i * 100))
            .unwrap();
        let pt = wbuf[1] & 0x7F;
        if pt == RTP_AUDIO_PT {
            assert_eq!(wbuf[0], 0x90, "PT=111 Opus audio MUST NEVER set P=1 (0xB0)");
        } else {
            trunk_ack_v_lens.push(wn);
        }
        match rx.unwrap_into_ex(&wbuf[..wn], &mut rbuf) {
            Some(SrtpFrame::ReverseData {
                flow_id: 7,
                len: 45,
            }) => {}
            other => panic!("unexpected trunk frame: {:?}", other),
        }
    }
    assert!(
        trunk_ack_v_lens.iter().all(|&l| (175..=1200).contains(&l)),
        "Trunk spilled ACKs on PT=96 must widen into BWE range <=1200B: {:?}",
        trunk_ack_v_lens
    );

    // 2b. Trunk 1128B full + 680B tail video bursts: 100% <= 1200B, 0% 0xB0 on slices, >85% M=1 on tails
    let full_q = [0xAAu8; 1128];
    let tail_q = [0xBBu8; 680];
    let mut m1_total = 0usize;
    let mut m1_on_tail = 0usize;
    let mut sim_t = t0 + Duration::from_millis(50);
    for burst in 0..12u64 {
        for p in 0..7usize {
            let is_tail = p == 6;
            let pay: &[u8] = if is_tail { &tail_q } else { &full_q };
            let wn = tx
                .wrap_reverse_data_into_at(9, pay, &mut wbuf, sim_t)
                .unwrap();
            assert!(
                wn <= 1200,
                "Trunk SRTP packet exceeded 1200B ceiling: {}B",
                wn
            );
            assert_eq!(
                wbuf[0], 0x90,
                "Encoded PT=96 video slice must have P=0 (0x90)"
            );
            let m = (wbuf[1] & 0x80) != 0;
            if m {
                m1_total += 1;
                if is_tail {
                    m1_on_tail += 1;
                }
            }
            sim_t += Duration::from_micros(250);
        }
        // Advance 35ms between bursts (~16 Mbps interactive/streaming cadence)
        let _ = burst;
        sim_t += Duration::from_millis(35);
    }
    assert!(
        m1_total >= 10 && m1_on_tail * 100 >= m1_total * 85,
        "M=1 must land on short frame-tail packets (m1_on_tail={}/{})",
        m1_on_tail,
        m1_total
    );

    // 3. RT-H03 / RT-H05 / RT-M01: 8B cert serial, DTLS 1.3 ClientHello 0x002d + ChaCha order, L=0 (0x2B) ACK
    let cert = generate_ephemeral_webrtc_cert();
    assert!(
        cert.certificate
            .windows(2)
            .any(|w| w[0] == 0x02 && w[1] == 0x08),
        "X.509 WebRTC cert serial must be 8 bytes (64-bit)"
    );
    let cpu = detect_cpu_accel();
    let cli_pool = build_dimpl_config_pool_for(
        CipherPref::Fixed(CipherSuite::ChaCha20Poly1305),
        &cpu,
        true,
        DEFAULT_WAN_MTU,
        28,
    );
    let srv_pool = build_dimpl_config_pool_for(
        CipherPref::Fixed(CipherSuite::ChaCha20Poly1305),
        &cpu,
        false,
        DEFAULT_WAN_MTU,
        28,
    );
    let now = Instant::now();
    let mut cli = new_dtls_instance(DtlsMinVersion::V13Only, cli_pool.pick(), cert.clone(), now);
    let mut srv = new_dtls_instance(DtlsMinVersion::V13Only, srv_pool.pick(), cert, now);
    cli.set_active(true);
    let _ = cli.handle_timeout(now);
    let _ = srv.handle_timeout(now);
    let mut dbuf = vec![0u8; 4096];
    let ch = match cli.poll_output(&mut dbuf) {
        Output::Packet(p) => p.to_vec(),
        _ => panic!("expected DTLS 1.3 ClientHello"),
    };
    // Verify extension 0x002d (psk_key_exchange_modes: 00 2d 00 02 01 01) & ChaCha compat order (cc a9 before c0 2b)
    assert!(
        ch.windows(6)
            .any(|w| w == [0x00, 0x2d, 0x00, 0x02, 0x01, 0x01]),
        "DTLS 1.3 ClientHello must advertise psk_key_exchange_modes (0x002d)"
    );
    let pos_cca9 = ch.windows(2).position(|w| w == [0xcc, 0xa9]).unwrap();
    let pos_c02b = ch.windows(2).position(|w| w == [0xc0, 0x2b]).unwrap();
    assert!(
        pos_cca9 < pos_c02b,
        "ChaCha-first ClientHello must place 0xCCA9 ahead of 0xC02B"
    );
    srv.handle_packet(&ch).unwrap();
    let mut s_flight = Vec::new();
    loop {
        match srv.poll_output(&mut dbuf) {
            Output::Packet(p) => s_flight.push(p.to_vec()),
            Output::Timeout(_) => break,
            _ => {}
        }
    }
    for p in &s_flight {
        cli.handle_packet(p).unwrap();
    }
    let mut c_flight = Vec::new();
    loop {
        match cli.poll_output(&mut dbuf) {
            Output::Packet(p) => c_flight.push(p.to_vec()),
            Output::Timeout(_) => break,
            _ => {}
        }
    }
    for p in &c_flight {
        srv.handle_packet(p).unwrap();
    }
    let mut ack_pkts = Vec::new();
    loop {
        match srv.poll_output(&mut dbuf) {
            Output::Packet(p) => ack_pkts.push(p.to_vec()),
            Output::Timeout(_) => break,
            _ => {}
        }
    }
    assert!(!ack_pkts.is_empty());
    assert_eq!(
        ack_pkts[0][0], 0x2B,
        "Post-handshake Epoch 3 ACK must use L=0 unified header 0x2B (got 0x{:02x})",
        ack_pkts[0][0]
    );
    assert!(
        ack_pkts[0].len() <= 80,
        "Unpadded post-handshake ACK must stay compact (got {}B)",
        ack_pkts[0].len()
    );
    assert!(validate_dtls_datagram(&ack_pkts[0], true));
    cli.handle_packet(&ack_pkts[0]).unwrap();
}
