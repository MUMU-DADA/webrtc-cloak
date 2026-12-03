//! 主力 3 节点单干线拓扑受限性能基准与 `100.0` 分标准化跑分引擎（`webrtc-cloak perf`）。
//!
//! 覆盖 5 个标准跑分测试用例（对应 4 大受限场景）：
//! 1. `B1_clean_tcp`：零损回环双跳 TCP 满载（32MiB `101` + 8MiB `104`），测纯流式转发算力、系统调用与稳态分配；
//! 2. `B2_clean_h3_udp`：零损回环 1350B BBR HTTP/3 QUIC-over-SOCKS5-UDP + 40 交互 UDP 探针，测 FEC 稳态开销与 P95 尾延迟；
//! 3. `B3_wan_loss_fec`：跨洋高丢包（120ms RTT + ~15% 随机与 4 包连续尾丢 + 8% 乱序）下 FEC/QUIC 恢复与 `<=1200B` 伪装门禁；
//! 4. `B4_cfs_half_core`：KVM 0.5 vCPU CFS 调度切片抢占（默认 20ms 运行 / 20ms 冻结）抗突发与尾延迟；
//! 5. `B5_tight_sockbuf_256k`：受限内核 Socket 缓冲（默认 256 KiB）无大缓冲兜底下的稳定性与吞吐。

pub mod scoring;
#[cfg(unix)]
mod topology;
#[cfg(unix)]
mod workloads;

/// 需要运行的基准场景过滤器。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PerfScenarioFilter {
    All,
    Clean,
    CleanTcp,
    CleanH3,
    Wan,
    Cfs,
    SockBuf,
}

impl PerfScenarioFilter {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "all" => Ok(Self::All),
            "clean" | "s1" => Ok(Self::Clean),
            "b1" | "s1a" | "tcp" => Ok(Self::CleanTcp),
            "b2" | "s1b" | "h3" | "udp" => Ok(Self::CleanH3),
            "wan" | "loss" | "fec" | "b3" | "s2" => Ok(Self::Wan),
            "cfs" | "cpu" | "b4" | "s3" => Ok(Self::Cfs),
            "sockbuf" | "buf" | "b5" | "s4" => Ok(Self::SockBuf),
            other => Err(format!(
                "unknown --scenario '{}' (expected all, clean, b1, b2, b3/wan, b4/cfs, or b5/sockbuf)",
                other
            )),
        }
    }

    #[cfg(unix)]
    fn includes(self, target: Self) -> bool {
        self == Self::All || self == target
    }

    #[cfg(unix)]
    fn includes_b1(self) -> bool {
        matches!(self, Self::All | Self::Clean | Self::CleanTcp)
    }

    #[cfg(unix)]
    fn includes_b2(self) -> bool {
        matches!(self, Self::All | Self::Clean | Self::CleanH3)
    }
}

/// `webrtc-cloak perf` 运行参数。
#[derive(Debug, Clone)]
pub struct PerfOptions {
    pub scenario: PerfScenarioFilter,
    pub scale: f64,
    pub cfs_period_ms: u64,
    pub cfs_quota_ms: u64,
    pub sockbuf_kib: usize,
    pub baseline_json: Option<String>,
    pub save_json: Option<String>,
    pub compare_json: Option<String>,
    pub json: bool,
}

impl Default for PerfOptions {
    fn default() -> Self {
        Self {
            scenario: PerfScenarioFilter::All,
            scale: 1.0,
            cfs_period_ms: 40,
            cfs_quota_ms: 20,
            sockbuf_kib: 256,
            baseline_json: None,
            save_json: None,
            compare_json: None,
            json: false,
        }
    }
}

fn json_escape_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// 离线瞬间对比任意两份历史 `webrtc-cloak perf --json` 产物（无需重跑集群，支持对比基准 `R0` 或上一轮 `R(n-1)`）。
pub fn run_perf_compare(
    candidate_path: &str,
    baseline_path: Option<&str>,
    json_out: bool,
) -> Result<bool, String> {
    let baseline = match baseline_path {
        Some(path) => scoring::load_baseline_json_file(path)?,
        None => scoring::builtin_v092_baseline(),
    };
    let (cand_ver, cand_all_passed, samples) = scoring::load_samples_json_file(candidate_path)?;
    let scorecard = scoring::score_suite(&samples, &baseline);

    if json_out {
        let mut s = String::with_capacity(2048);
        let dim_lat_json = scorecard
            .tail_latency_score
            .map(|v| format!("{:.2}", v))
            .unwrap_or_else(|| "null".to_string());
        s.push_str(&format!(
            "{{\n  \"candidate\": \"{}\",\n  \"candidate_version\": \"{}\",\n  \"baseline_source\": \"{}\",\n  \"all_passed\": {},\n  \"alloc_scored\": {},\n  \"scenarios\": [\n",
            json_escape_str(candidate_path),
            json_escape_str(&cand_ver),
            json_escape_str(&scorecard.baseline_source),
            cand_all_passed,
            scorecard.alloc_scored,
        ));
        for (i, sc) in scorecard.scenarios.iter().enumerate() {
            let lat_json = sc
                .lat_score
                .map(|v| format!("{:.2}", v))
                .unwrap_or_else(|| "null".to_string());
            let alloc_json = sc
                .alloc_rate_score
                .map(|v| format!("{:.2}", v))
                .unwrap_or_else(|| "null".to_string());
            let peak_json = sc
                .peak_heap_score
                .map(|v| format!("{:.2}", v))
                .unwrap_or_else(|| "null".to_string());
            s.push_str(&format!(
                "    {{\"id\": \"{}\", \"passed\": {}, \"tput\": {:.2}, \"cpu\": {:.2}, \"csw\": {:.2}, \"mem\": {:.2}, \"alloc_rate\": {}, \"peak_heap\": {}, \"lat\": {}, \"scenario_score\": {:.2}}}{}\n",
                json_escape_str(sc.id),
                sc.passed,
                sc.tput_score,
                sc.cpu_score,
                sc.csw_score,
                sc.mem_score,
                alloc_json,
                peak_json,
                lat_json,
                sc.scenario_score,
                if i + 1 < scorecard.scenarios.len() { "," } else { "" }
            ));
        }
        s.push_str(&format!(
            "  ],\n  \"scorecard\": {{\n    \"throughput_score\": {:.2},\n    \"cpu_efficiency_score\": {:.2},\n    \"csw_efficiency_score\": {:.2},\n    \"memory_alloc_score\": {:.2},\n    \"tail_latency_score\": {},\n    \"overall_score\": {:.2}\n  }}\n}}\n",
            scorecard.throughput_score,
            scorecard.cpu_efficiency_score,
            scorecard.csw_efficiency_score,
            scorecard.memory_alloc_score,
            dim_lat_json,
            scorecard.overall_score,
        ));
        print!("{}", s);
        return Ok(cand_all_passed);
    }

    println!("=== WebRTC-Cloak Offline Benchmark Comparison (Baseline = 100.0) ===");
    println!("Candidate: {} (v{})", candidate_path, cand_ver);
    println!(
        "Baseline : {} (mem_mode: {})",
        scorecard.baseline_source,
        if scorecard.alloc_scored {
            "Alloc+PeakHeap"
        } else {
            "RSS-Fallback"
        }
    );
    println!();
    println!(
        "{:<22} {:>16} {:>16} {:>16} {:>14} {:>13}",
        "Case", "Tput-Sum(M)", "CPUms/MiB", "CSW/MiB", "Allocs/MiB", "P95(ms)"
    );
    println!("{}", "-".repeat(102));
    let builtin = scoring::builtin_v092_baseline();
    for s in &samples {
        let base = baseline
            .items
            .get(s.id)
            .or_else(|| builtin.items.get(s.id))
            .expect("canonical benchmark scenario must have baseline");
        let b_tput = base.tcp_main_mbps + base.tcp_edge_mbps + base.h3_udp_mbps;
        let m_tput = s.tcp_main_mbps + s.tcp_edge_mbps + s.h3_udp_mbps;
        let p95_s = if base.probe_p95_ms > 0.0 {
            format!("{:.1}->{:.1}", base.probe_p95_ms, s.probe_p95_ms)
        } else {
            "-".to_string()
        };
        println!(
            "{:<22} {:>16} {:>16} {:>16} {:>14} {:>13}",
            s.id,
            format!("{:.1}->{:.1}", b_tput, m_tput),
            format!(
                "{:.1}->{:.1}",
                base.cpu_ms_per_mib_sum, s.cpu_ms_per_mib_sum
            ),
            format!("{:.0}->{:.0}", base.csw_per_mib_sum, s.csw_per_mib_sum),
            format!(
                "{:.0}->{:.0}",
                base.allocs_per_mib_sum, s.allocs_per_mib_sum
            ),
            p95_s,
        );
    }
    println!();
    println!(
        "{:<22} {:<6} {:>9} {:>9} {:>9} {:>10} {:>10} {:>10}",
        "Case", "State", "Tput", "CPU-Eff", "CSW-Eff", "Mem/Alloc", "Tail-P95", "Score"
    );
    println!("{}", "-".repeat(92));
    for sc in &scorecard.scenarios {
        let lat_s = sc
            .lat_score
            .map(|v| format!("{:.1}", v))
            .unwrap_or_else(|| "-".to_string());
        println!(
            "{:<22} {:<6} {:>9.1} {:>9.1} {:>9.1} {:>10.1} {:>10} {:>10.1}",
            sc.id,
            if sc.passed { "PASS" } else { "FAIL" },
            sc.tput_score,
            sc.cpu_score,
            sc.csw_score,
            sc.mem_score,
            lat_s,
            sc.scenario_score,
        );
    }
    println!("{}", "-".repeat(92));
    let dim_lat_s = scorecard
        .tail_latency_score
        .map(|v| format!("{:.1}", v))
        .unwrap_or_else(|| "-".to_string());
    println!(
        "{:<22} {:<6} {:>9.1} {:>9.1} {:>9.1} {:>10.1} {:>10} {:>10.1}",
        "COMPOSITE (Geomean)",
        if cand_all_passed { "PASS" } else { "FAIL" },
        scorecard.throughput_score,
        scorecard.cpu_efficiency_score,
        scorecard.csw_efficiency_score,
        scorecard.memory_alloc_score,
        dim_lat_s,
        scorecard.overall_score,
    );
    Ok(cand_all_passed)
}

#[cfg(not(unix))]
pub fn run_perf_suite(opts: PerfOptions) -> Result<bool, String> {
    if let Some(ref cand) = opts.compare_json {
        return run_perf_compare(cand, opts.baseline_json.as_deref(), opts.json);
    }
    Err("webrtc-cloak perf requires a Unix platform (Linux/macOS/BSD)".to_string())
}

#[cfg(unix)]
pub fn run_perf_suite(opts: PerfOptions) -> Result<bool, String> {
    if let Some(ref cand) = opts.compare_json {
        return run_perf_compare(cand, opts.baseline_json.as_deref(), opts.json);
    }
    use self::topology::{
        CfsSliceThrottler, LinkImpairmentConfig, MainTopologyCluster, NODE_NAMES,
    };
    use self::workloads::{
        run_h3_and_interactive_udp, run_mixed_load, run_tcp_bulk_pair, warmup_cluster,
        BulkTcpOrigin, H3QuicOrigin, UdpEchoOrigin,
    };
    use crate::alloc_prof::ProcessPerfSnapshot;
    use crate::protocol::detect_cpu_accel;
    use std::time::Duration;

    const MIB: f64 = 1024.0 * 1024.0;

    #[derive(Debug, Clone)]
    struct NodeCostReport {
        node: &'static str,
        payload_mib: f64,
        user_ms: f64,
        sys_ms: f64,
        total_cpu_ms: f64,
        cpu_ms_per_mib: f64,
        equiv_1core_mbps: f64,
        csw_delta: u64,
        csw_per_mib: f64,
        max_rss_kib: u64,
        alloc_tracked: bool,
        alloc_calls_delta: u64,
        allocs_per_mib: f64,
        alloc_kib_per_mib: f64,
        live_heap_kib: f64,
        peak_live_heap_kib: f64,
    }

    #[derive(Debug, Clone)]
    struct ScenarioPerfReport {
        id: &'static str,
        condition: String,
        passed: bool,
        wall_secs: f64,
        tcp_main_mbps: f64,
        tcp_edge_mbps: f64,
        h3_udp_mbps: f64,
        probes_ok: usize,
        probes_total: usize,
        probe_p50_ms: f64,
        probe_p95_ms: f64,
        max_wire_udp: usize,
        bridge_dropped: usize,
        cfs_stalls: usize,
        nodes: Vec<NodeCostReport>,
        note: String,
    }

    fn compute_node_deltas(
        before: &[ProcessPerfSnapshot; 3],
        after: &[ProcessPerfSnapshot; 3],
        payload_bytes_per_node: [usize; 3],
    ) -> Vec<NodeCostReport> {
        let mut out = Vec::with_capacity(3);
        for i in 0..3 {
            let b = before[i];
            let a = after[i];
            let payload_mib = (payload_bytes_per_node[i] as f64) / MIB;
            let user_ms = a.user_us.saturating_sub(b.user_us) as f64 / 1000.0;
            let sys_ms = a.sys_us.saturating_sub(b.sys_us) as f64 / 1000.0;
            let total_cpu_ms = user_ms + sys_ms;
            let cpu_ms_per_mib = if payload_mib > 0.0 {
                total_cpu_ms / payload_mib
            } else {
                0.0
            };
            // 1 MiB = 8.388608 Mbit；单核每秒 1000ms CPU 预算可推算理论单核吞吐上限
            let equiv_1core_mbps = if cpu_ms_per_mib > 0.001 {
                (1000.0 / cpu_ms_per_mib) * (MIB * 8.0 / 1e6)
            } else {
                0.0
            };
            let csw_delta = a
                .nvcsw
                .saturating_sub(b.nvcsw)
                .saturating_add(a.nivcsw.saturating_sub(b.nivcsw));
            let csw_per_mib = if payload_mib > 0.0 {
                csw_delta as f64 / payload_mib
            } else {
                0.0
            };
            let alloc_calls_delta = a
                .alloc
                .alloc_calls
                .saturating_sub(b.alloc.alloc_calls)
                .saturating_add(a.alloc.realloc_calls.saturating_sub(b.alloc.realloc_calls));
            let alloc_bytes_delta = a.alloc.alloc_bytes.saturating_sub(b.alloc.alloc_bytes);
            let allocs_per_mib = if payload_mib > 0.0 {
                alloc_calls_delta as f64 / payload_mib
            } else {
                0.0
            };
            let alloc_kib_per_mib = if payload_mib > 0.0 {
                (alloc_bytes_delta as f64 / 1024.0) / payload_mib
            } else {
                0.0
            };
            out.push(NodeCostReport {
                node: NODE_NAMES[i],
                payload_mib,
                user_ms,
                sys_ms,
                total_cpu_ms,
                cpu_ms_per_mib,
                equiv_1core_mbps,
                csw_delta,
                csw_per_mib,
                max_rss_kib: a.max_rss_kib,
                alloc_tracked: a.alloc.tracked,
                alloc_calls_delta,
                allocs_per_mib,
                alloc_kib_per_mib,
                live_heap_kib: a.alloc.live_bytes as f64 / 1024.0,
                peak_live_heap_kib: a.alloc.peak_live_bytes as f64 / 1024.0,
            });
        }
        out
    }

    fn scaled_bytes(base_mib: f64, scale: f64, min_mib: f64) -> usize {
        let mib = (base_mib * scale).max(min_mib);
        ((mib * MIB) as usize).max(64 * 1024)
    }

    fn json_escape(s: &str) -> String {
        let mut out = String::with_capacity(s.len() + 4);
        for ch in s.chars() {
            match ch {
                '\\' => out.push_str("\\\\"),
                '"' => out.push_str("\\\""),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
                c => out.push(c),
            }
        }
        out
    }

    let baseline = match opts.baseline_json.as_deref() {
        Some(path) => scoring::load_baseline_json_file(path)?,
        None => scoring::builtin_v092_baseline(),
    };

    let scale = opts.scale.clamp(0.1, 8.0);
    let tcp_origin = BulkTcpOrigin::start()?;
    let udp_echo = UdpEchoOrigin::start()?;
    let h3_origin = H3QuicOrigin::start()?;

    let mut reports: Vec<ScenarioPerfReport> = Vec::new();

    // ------------------------------------------------------------------------
    // B1 / B2: 零损回环纯算力与稳态堆分配效率基准（TCP 双通道 & 1350B BBR H3+FEC）
    // ------------------------------------------------------------------------
    if opts.scenario.includes_b1() || opts.scenario.includes_b2() {
        let cluster = MainTopologyCluster::start(None, None)?;
        warmup_cluster(
            cluster.facade_main,
            cluster.facade_edge,
            tcp_origin.addr,
            udp_echo.addr,
        )?;

        if opts.scenario.includes_b1() {
            let main_tcp_bytes = scaled_bytes(32.0, scale, 2.0);
            let edge_tcp_bytes = scaled_bytes(8.0, scale, 1.0);
            let snap0 = cluster.snapshot_nodes(true)?;
            let tcp_res = run_tcp_bulk_pair(
                cluster.facade_main,
                cluster.facade_edge,
                tcp_origin.addr,
                main_tcp_bytes,
                edge_tcp_bytes,
            )?;
            let snap1 = cluster.snapshot_nodes(false)?;
            let nodes_b1 = compute_node_deltas(
                &snap0,
                &snap1,
                [
                    tcp_res.main_bytes + tcp_res.edge_bytes,
                    tcp_res.main_bytes + tcp_res.edge_bytes,
                    tcp_res.main_bytes,
                ],
            );
            let b1_passed = tcp_res.main_bytes == main_tcp_bytes
                && tcp_res.edge_bytes == edge_tcp_bytes
                && nodes_b1.iter().all(|n| n.max_rss_kib > 0);
            reports.push(ScenarioPerfReport {
                id: "B1_clean_tcp",
                condition: format!(
                    "0ms/0%loss | TCP main={:.0}MiB+edge={:.0}MiB",
                    main_tcp_bytes as f64 / MIB,
                    edge_tcp_bytes as f64 / MIB
                ),
                passed: b1_passed,
                wall_secs: tcp_res.wall_secs,
                tcp_main_mbps: tcp_res.main_mbps,
                tcp_edge_mbps: tcp_res.edge_mbps,
                h3_udp_mbps: 0.0,
                probes_ok: 0,
                probes_total: 0,
                probe_p50_ms: 0.0,
                probe_p95_ms: 0.0,
                max_wire_udp: 0,
                bridge_dropped: 0,
                cfs_stalls: 0,
                nodes: nodes_b1,
                note: "direct loopback saturation (no impairment bridge)".to_string(),
            });
        }

        if opts.scenario.includes_b2() {
            let h3_bytes = scaled_bytes(16.0, scale, 2.0);
            let probe_cnt = ((40.0 * scale).round() as usize).clamp(12, 40);
            let snap1_reset = cluster.snapshot_nodes(true)?;
            let h3_res = run_h3_and_interactive_udp(
                cluster.facade_main,
                h3_origin.addr,
                udp_echo.addr,
                h3_bytes,
                probe_cnt,
                25,
                Duration::from_secs(20),
            )?;
            let snap2 = cluster.snapshot_nodes(false)?;
            let nodes_b2 = compute_node_deltas(
                &snap1_reset,
                &snap2,
                [h3_res.h3_bytes, h3_res.h3_bytes, h3_res.h3_bytes],
            );
            let b2_passed = h3_res.h3_bytes == h3_bytes
                && h3_res.probes.delivered == probe_cnt
                && nodes_b2.iter().all(|n| n.max_rss_kib > 0);
            reports.push(ScenarioPerfReport {
                id: "B2_clean_h3_udp",
                condition: format!(
                    "0ms/0%loss | H3-BBR={:.0}MiB+{}udp",
                    h3_bytes as f64 / MIB,
                    probe_cnt
                ),
                passed: b2_passed,
                wall_secs: h3_res.wall_secs,
                tcp_main_mbps: 0.0,
                tcp_edge_mbps: 0.0,
                h3_udp_mbps: h3_res.h3_mbps,
                probes_ok: h3_res.probes.delivered,
                probes_total: h3_res.probes.total,
                probe_p50_ms: h3_res.probes.p50_ms,
                probe_p95_ms: h3_res.probes.p95_ms,
                max_wire_udp: 0,
                bridge_dropped: 0,
                cfs_stalls: 0,
                nodes: nodes_b2,
                note: "1350B BBR QUIC-over-SOCKS5-UDP + 0-RTT Cauchy FEC".to_string(),
            });
        }
    }

    // ------------------------------------------------------------------------
    // S2: 跨洋高丢包 + FEC 恢复放大开销约束（120ms RTT + ~15% 复合丢包 + 8% 乱序）
    // ------------------------------------------------------------------------
    if opts.scenario.includes(PerfScenarioFilter::Wan) {
        let impair = LinkImpairmentConfig {
            one_way_delay_ms: 60,
            jitter_ms: 3,
            down_random_loss_pct: 10,
            down_burst_every: 72,
            down_burst_len: 4,
            up_random_loss_pct: 3,
            reorder_pct: 8,
            reorder_extra_ms: 10,
            seed: 0x5EED_0920_0002,
        };
        let cluster = MainTopologyCluster::start(Some(impair), None)?;
        warmup_cluster(
            cluster.facade_main,
            cluster.facade_edge,
            tcp_origin.addr,
            udp_echo.addr,
        )?;
        if let Some(ref br) = cluster.bridge {
            br.set_loss_active(true);
        }

        let main_tcp_bytes = scaled_bytes(12.0, scale, 2.0);
        let edge_tcp_bytes = scaled_bytes(4.0, scale, 1.0);
        let h3_bytes = scaled_bytes(8.0, scale, 1.5);
        let probe_cnt = ((30.0 * scale).round() as usize).clamp(10, 30);

        let snap0 = cluster.snapshot_nodes(true)?;
        let mix = run_mixed_load(
            cluster.facade_main,
            cluster.facade_edge,
            tcp_origin.addr,
            h3_origin.addr,
            udp_echo.addr,
            main_tcp_bytes,
            edge_tcp_bytes,
            h3_bytes,
            probe_cnt,
            45,
            Duration::from_secs(30),
        )?;
        let snap1 = cluster.snapshot_nodes(false)?;
        let max_wire = cluster
            .bridge
            .as_ref()
            .map(|b| b.max_wire_udp())
            .unwrap_or(0);
        let dropped = cluster
            .bridge
            .as_ref()
            .map(|b| b.dropped_pkts())
            .unwrap_or(0);

        let nodes_s2 = compute_node_deltas(
            &snap0,
            &snap1,
            [
                mix.tcp.main_bytes + mix.tcp.edge_bytes + mix.h3.h3_bytes,
                mix.tcp.main_bytes + mix.tcp.edge_bytes + mix.h3.h3_bytes,
                mix.tcp.main_bytes + mix.h3.h3_bytes,
            ],
        );
        let min_probes = (probe_cnt * 9) / 10;
        let passed = mix.tcp.main_bytes == main_tcp_bytes
            && mix.tcp.edge_bytes == edge_tcp_bytes
            && mix.h3.h3_bytes == h3_bytes
            && mix.h3.probes.delivered >= min_probes
            && max_wire > 0
            && max_wire <= 1200
            && nodes_s2.iter().all(|n| n.max_rss_kib > 0);
        reports.push(ScenarioPerfReport {
            id: "B3_wan_loss_fec",
            condition: "120ms RTT | ~15% loss+4burst | 8% reorder".to_string(),
            passed,
            wall_secs: mix.wall_secs,
            tcp_main_mbps: mix.tcp.main_mbps,
            tcp_edge_mbps: mix.tcp.edge_mbps,
            h3_udp_mbps: mix.h3.h3_mbps,
            probes_ok: mix.h3.probes.delivered,
            probes_total: mix.h3.probes.total,
            probe_p50_ms: mix.h3.probes.p50_ms,
            probe_p95_ms: mix.h3.probes.p95_ms,
            max_wire_udp: max_wire,
            bridge_dropped: dropped,
            cfs_stalls: 0,
            nodes: nodes_s2,
            note: "cross-border SRTP loss + Cauchy FEC + A2-Lite + VIP/DRR".to_string(),
        });
    }

    // ------------------------------------------------------------------------
    // S3: KVM 0.5 vCPU CFS 调度切片抢占约束（SIGSTOP/SIGCONT 占空比）
    // ------------------------------------------------------------------------
    if opts.scenario.includes(PerfScenarioFilter::Cfs) {
        let impair = LinkImpairmentConfig {
            one_way_delay_ms: 10,
            jitter_ms: 1,
            down_random_loss_pct: 0,
            down_burst_every: 0,
            down_burst_len: 0,
            up_random_loss_pct: 0,
            reorder_pct: 0,
            reorder_extra_ms: 0,
            seed: 0x5EED_0920_0003,
        };
        let cluster = MainTopologyCluster::start(Some(impair), None)?;
        warmup_cluster(
            cluster.facade_main,
            cluster.facade_edge,
            tcp_origin.addr,
            udp_echo.addr,
        )?;

        let main_tcp_bytes = scaled_bytes(12.0, scale, 2.0);
        let edge_tcp_bytes = scaled_bytes(4.0, scale, 1.0);
        let h3_bytes = scaled_bytes(8.0, scale, 1.5);
        let probe_cnt = ((30.0 * scale).round() as usize).clamp(10, 30);

        let snap0 = cluster.snapshot_nodes(true)?;
        let throttler =
            CfsSliceThrottler::start(cluster.relay_pids(), opts.cfs_period_ms, opts.cfs_quota_ms)?;
        let mix_res = run_mixed_load(
            cluster.facade_main,
            cluster.facade_edge,
            tcp_origin.addr,
            h3_origin.addr,
            udp_echo.addr,
            main_tcp_bytes,
            edge_tcp_bytes,
            h3_bytes,
            probe_cnt,
            45,
            Duration::from_secs(30),
        );
        // 务必先停限流器并 SIGCONT 恢复全部子节点，再查 ctl.sock RUSAGE
        let stalls = throttler.stop();
        let mix = mix_res?;
        let snap1 = cluster.snapshot_nodes(false)?;
        let max_wire = cluster
            .bridge
            .as_ref()
            .map(|b| b.max_wire_udp())
            .unwrap_or(0);

        let nodes_s3 = compute_node_deltas(
            &snap0,
            &snap1,
            [
                mix.tcp.main_bytes + mix.tcp.edge_bytes + mix.h3.h3_bytes,
                mix.tcp.main_bytes + mix.tcp.edge_bytes + mix.h3.h3_bytes,
                mix.tcp.main_bytes + mix.h3.h3_bytes,
            ],
        );
        let min_probes = (probe_cnt * 9) / 10;
        let passed = mix.tcp.main_bytes == main_tcp_bytes
            && mix.tcp.edge_bytes == edge_tcp_bytes
            && mix.h3.h3_bytes == h3_bytes
            && mix.h3.probes.delivered >= min_probes
            && stalls > 0
            && max_wire <= 1200
            && nodes_s3.iter().all(|n| n.max_rss_kib > 0);
        reports.push(ScenarioPerfReport {
            id: "B4_cfs_half_core",
            condition: format!(
                "20ms RTT | CFS {}ms/{}ms stall on relays",
                opts.cfs_quota_ms, opts.cfs_period_ms
            ),
            passed,
            wall_secs: mix.wall_secs,
            tcp_main_mbps: mix.tcp.main_mbps,
            tcp_edge_mbps: mix.tcp.edge_mbps,
            h3_udp_mbps: mix.h3.h3_mbps,
            probes_ok: mix.h3.probes.delivered,
            probes_total: mix.h3.probes.total,
            probe_p50_ms: mix.h3.probes.p50_ms,
            probe_p95_ms: mix.h3.probes.p95_ms,
            max_wire_udp: max_wire,
            bridge_dropped: 0,
            cfs_stalls: stalls,
            nodes: nodes_s3,
            note: "periodic SIGSTOP/SIGCONT KVM vCPU preemption".to_string(),
        });
    }

    // ------------------------------------------------------------------------
    // S4: 受限内核 Socket 缓冲约束（默认 256 KiB 上限，无 8~16 MiB 缓冲兜底）
    // ------------------------------------------------------------------------
    if opts.scenario.includes(PerfScenarioFilter::SockBuf) {
        let cap_bytes = opts.sockbuf_kib.max(64) * 1024;
        let impair = LinkImpairmentConfig {
            one_way_delay_ms: 20,
            jitter_ms: 2,
            down_random_loss_pct: 0,
            down_burst_every: 0,
            down_burst_len: 0,
            up_random_loss_pct: 0,
            reorder_pct: 0,
            reorder_extra_ms: 0,
            seed: 0x5EED_0920_0004,
        };
        let cluster = MainTopologyCluster::start(Some(impair), Some(cap_bytes))?;
        warmup_cluster(
            cluster.facade_main,
            cluster.facade_edge,
            tcp_origin.addr,
            udp_echo.addr,
        )?;

        let main_tcp_bytes = scaled_bytes(12.0, scale, 2.0);
        let edge_tcp_bytes = scaled_bytes(4.0, scale, 1.0);
        let h3_bytes = scaled_bytes(8.0, scale, 1.5);
        let probe_cnt = ((30.0 * scale).round() as usize).clamp(10, 30);

        let snap0 = cluster.snapshot_nodes(true)?;
        let mix = run_mixed_load(
            cluster.facade_main,
            cluster.facade_edge,
            tcp_origin.addr,
            h3_origin.addr,
            udp_echo.addr,
            main_tcp_bytes,
            edge_tcp_bytes,
            h3_bytes,
            probe_cnt,
            40,
            Duration::from_secs(30),
        )?;
        let snap1 = cluster.snapshot_nodes(false)?;
        let max_wire = cluster
            .bridge
            .as_ref()
            .map(|b| b.max_wire_udp())
            .unwrap_or(0);

        let nodes_s4 = compute_node_deltas(
            &snap0,
            &snap1,
            [
                mix.tcp.main_bytes + mix.tcp.edge_bytes + mix.h3.h3_bytes,
                mix.tcp.main_bytes + mix.tcp.edge_bytes + mix.h3.h3_bytes,
                mix.tcp.main_bytes + mix.h3.h3_bytes,
            ],
        );
        let min_probes = (probe_cnt * 9) / 10;
        let passed = mix.tcp.main_bytes == main_tcp_bytes
            && mix.tcp.edge_bytes == edge_tcp_bytes
            && mix.h3.h3_bytes == h3_bytes
            && mix.h3.probes.delivered >= min_probes
            && max_wire <= 1200
            && nodes_s4.iter().all(|n| n.max_rss_kib > 0);
        reports.push(ScenarioPerfReport {
            id: "B5_tight_sockbuf_256k",
            condition: format!("40ms RTT | sockbuf cap={} KiB", opts.sockbuf_kib.max(64)),
            passed,
            wall_secs: mix.wall_secs,
            tcp_main_mbps: mix.tcp.main_mbps,
            tcp_edge_mbps: mix.tcp.edge_mbps,
            h3_udp_mbps: mix.h3.h3_mbps,
            probes_ok: mix.h3.probes.delivered,
            probes_total: mix.h3.probes.total,
            probe_p50_ms: mix.h3.probes.p50_ms,
            probe_p95_ms: mix.h3.probes.p95_ms,
            max_wire_udp: max_wire,
            bridge_dropped: 0,
            cfs_stalls: 0,
            nodes: nodes_s4,
            note: "un-tuned kernel socket buffer ceiling on all 3 nodes".to_string(),
        });
    }

    let all_passed = !reports.is_empty() && reports.iter().all(|r| r.passed);
    let cpu = detect_cpu_accel();
    let alloc_enabled = reports
        .first()
        .and_then(|r| r.nodes.first())
        .is_some_and(|n| n.alloc_tracked);

    let samples: Vec<scoring::ScenarioSample> = reports
        .iter()
        .map(|r| scoring::ScenarioSample {
            id: r.id,
            passed: r.passed,
            alloc_tracked: r.nodes.first().is_some_and(|n| n.alloc_tracked),
            tcp_main_mbps: r.tcp_main_mbps,
            tcp_edge_mbps: r.tcp_edge_mbps,
            h3_udp_mbps: r.h3_udp_mbps,
            probes_ok: r.probes_ok,
            probes_total: r.probes_total,
            probe_p95_ms: r.probe_p95_ms,
            cpu_ms_per_mib_sum: r.nodes.iter().map(|n| n.cpu_ms_per_mib).sum(),
            csw_per_mib_sum: r.nodes.iter().map(|n| n.csw_per_mib).sum(),
            allocs_per_mib_sum: r.nodes.iter().map(|n| n.allocs_per_mib).sum(),
            peak_heap_kib_sum: r.nodes.iter().map(|n| n.peak_live_heap_kib).sum(),
            rss_kib_sum: r.nodes.iter().map(|n| n.max_rss_kib as f64).sum(),
        })
        .collect();
    let scorecard = scoring::score_suite(&samples, &baseline);

    if opts.json || opts.save_json.is_some() {
        let mut s = String::with_capacity(6144);
        s.push_str("{\n");
        s.push_str(&format!(
            "  \"version\": \"{}\",\n  \"arch\": \"{}\",\n  \"recommended_cipher\": \"{}\",\n  \"alloc_tracked\": {},\n  \"scale\": {:.2},\n  \"all_passed\": {},\n  \"scenarios\": [\n",
            env!("CARGO_PKG_VERSION"),
            json_escape(cpu.arch),
            json_escape(cpu.recommended.name()),
            alloc_enabled,
            scale,
            all_passed,
        ));
        for (si, r) in reports.iter().enumerate() {
            let sc = &scorecard.scenarios[si];
            let lat_json = sc
                .lat_score
                .map(|v| format!("{:.2}", v))
                .unwrap_or_else(|| "null".to_string());
            let alloc_rate_json = sc
                .alloc_rate_score
                .map(|v| format!("{:.2}", v))
                .unwrap_or_else(|| "null".to_string());
            let peak_heap_json = sc
                .peak_heap_score
                .map(|v| format!("{:.2}", v))
                .unwrap_or_else(|| "null".to_string());
            s.push_str("    {\n");
            s.push_str(&format!(
                "      \"id\": \"{}\",\n      \"condition\": \"{}\",\n      \"passed\": {},\n      \"wall_secs\": {:.4},\n      \"tcp_main_mbps\": {:.2},\n      \"tcp_edge_mbps\": {:.2},\n      \"h3_udp_mbps\": {:.2},\n      \"probes_ok\": {},\n      \"probes_total\": {},\n      \"probe_p50_ms\": {:.2},\n      \"probe_p95_ms\": {:.2},\n      \"max_wire_udp\": {},\n      \"bridge_dropped\": {},\n      \"cfs_stalls\": {},\n      \"note\": \"{}\",\n      \"score\": {{\"tput\": {:.2}, \"cpu\": {:.2}, \"csw\": {:.2}, \"mem\": {:.2}, \"alloc_rate\": {}, \"peak_heap\": {}, \"lat\": {}, \"scenario_score\": {:.2}}},\n      \"nodes\": [\n",
                json_escape(r.id),
                json_escape(&r.condition),
                r.passed,
                r.wall_secs,
                r.tcp_main_mbps,
                r.tcp_edge_mbps,
                r.h3_udp_mbps,
                r.probes_ok,
                r.probes_total,
                r.probe_p50_ms,
                r.probe_p95_ms,
                r.max_wire_udp,
                r.bridge_dropped,
                r.cfs_stalls,
                json_escape(&r.note),
                sc.tput_score,
                sc.cpu_score,
                sc.csw_score,
                sc.mem_score,
                alloc_rate_json,
                peak_heap_json,
                lat_json,
                sc.scenario_score,
            ));
            for (ni, n) in r.nodes.iter().enumerate() {
                s.push_str(&format!(
                    "        {{\"node\": \"{}\", \"payload_mib\": {:.2}, \"user_ms\": {:.3}, \"sys_ms\": {:.3}, \"total_cpu_ms\": {:.3}, \"cpu_ms_per_mib\": {:.3}, \"equiv_1core_mbps\": {:.1}, \"csw_delta\": {}, \"csw_per_mib\": {:.1}, \"max_rss_kib\": {}, \"alloc_calls_delta\": {}, \"allocs_per_mib\": {:.1}, \"alloc_kib_per_mib\": {:.1}, \"live_heap_kib\": {:.1}, \"peak_live_heap_kib\": {:.1}}}{}\n",
                    json_escape(n.node),
                    n.payload_mib,
                    n.user_ms,
                    n.sys_ms,
                    n.total_cpu_ms,
                    n.cpu_ms_per_mib,
                    n.equiv_1core_mbps,
                    n.csw_delta,
                    n.csw_per_mib,
                    n.max_rss_kib,
                    n.alloc_calls_delta,
                    n.allocs_per_mib,
                    n.alloc_kib_per_mib,
                    n.live_heap_kib,
                    n.peak_live_heap_kib,
                    if ni + 1 < r.nodes.len() { "," } else { "" }
                ));
            }
            s.push_str(&format!(
                "      ]\n    }}{}\n",
                if si + 1 < reports.len() { "," } else { "" }
            ));
        }
        let dim_lat_json = scorecard
            .tail_latency_score
            .map(|v| format!("{:.2}", v))
            .unwrap_or_else(|| "null".to_string());
        s.push_str(&format!(
            "  ],\n  \"scorecard\": {{\n    \"baseline_source\": \"{}\",\n    \"alloc_scored\": {},\n    \"throughput_score\": {:.2},\n    \"cpu_efficiency_score\": {:.2},\n    \"csw_efficiency_score\": {:.2},\n    \"memory_alloc_score\": {:.2},\n    \"tail_latency_score\": {},\n    \"overall_score\": {:.2}\n  }}\n}}\n",
            json_escape(&scorecard.baseline_source),
            scorecard.alloc_scored,
            scorecard.throughput_score,
            scorecard.cpu_efficiency_score,
            scorecard.csw_efficiency_score,
            scorecard.memory_alloc_score,
            dim_lat_json,
            scorecard.overall_score,
        ));
        if let Some(ref save_path) = opts.save_json {
            let p = std::path::Path::new(save_path);
            if let Some(parent) = p.parent() {
                if !parent.as_os_str().is_empty() {
                    let _ = std::fs::create_dir_all(parent);
                }
            }
            std::fs::write(p, &s)
                .map_err(|e| format!("failed to write --save-json '{}': {}", save_path, e))?;
        }
        if opts.json {
            print!("{}", s);
        }
    }
    if !opts.json {
        println!(
            "=== WebRTC-Cloak v{} Main-Topology Constrained Performance Benchmark ===",
            env!("CARGO_PKG_VERSION")
        );
        println!(
            "Topology : client-ingress (LocalProxyFacade + TrunkIngress[101:A2Lite, 104:Noop]) -> relay-edge (SRTP->PlainMPLS + 104 LocalExit) -> relay-hub (PlainMPLS + 101 A2Lite LocalExit)"
        );
        println!(
            "Host CPU : arch={} cipher={} alloc_profiler={} scale={:.2}",
            cpu.arch,
            cpu.recommended.name(),
            if alloc_enabled {
                "ON (perf-alloc)"
            } else {
                "OFF (build with --features perf-alloc)"
            },
            scale
        );
        println!();
        println!(
            "{:<22} {:<6} {:>8} {:>8} {:>8} {:>9} {:>13} {:>7} {:>6}",
            "Case",
            "State",
            "TCP-101",
            "TCP-104",
            "H3-UDP",
            "UDP-OK",
            "P50/P95(ms)",
            "WireB",
            "Wall"
        );
        println!("{}", "-".repeat(95));
        for r in &reports {
            let udp_ok = if r.probes_total > 0 {
                format!("{}/{}", r.probes_ok, r.probes_total)
            } else {
                "-".to_string()
            };
            let rtt_s = if r.probes_total > 0 {
                format!("{:.1}/{:.1}", r.probe_p50_ms, r.probe_p95_ms)
            } else {
                "-".to_string()
            };
            let wire_s = if r.max_wire_udp > 0 {
                format!("{}", r.max_wire_udp)
            } else {
                "direct".to_string()
            };
            println!(
                "{:<22} {:<6} {:>7.1}M {:>7.1}M {:>7.1}M {:>9} {:>13} {:>7} {:>5.2}s",
                r.id,
                if r.passed { "PASS" } else { "FAIL" },
                r.tcp_main_mbps,
                r.tcp_edge_mbps,
                r.h3_udp_mbps,
                udp_ok,
                rtt_s,
                wire_s,
                r.wall_secs
            );
        }
        println!();
        println!(
            "{:<22} {:<14} {:>6} {:>10} {:>11} {:>8} {:>9} {:>8} {:>11} {:>10} {:>9}",
            "Case",
            "Node",
            "MiB",
            "CPUms/MiB",
            "User/Sys%",
            "1C-Max",
            "CSW/MiB",
            "RSSKiB",
            "Allocs/MiB",
            "AllocKiB/M",
            "PeakHeap"
        );
        println!("{}", "-".repeat(126));
        for r in &reports {
            for n in &r.nodes {
                let user_pct = if n.total_cpu_ms > 0.001 {
                    (n.user_ms / n.total_cpu_ms) * 100.0
                } else {
                    0.0
                };
                let sys_pct = 100.0 - user_pct;
                let allocs_s = if n.alloc_tracked {
                    format!("{:.0}", n.allocs_per_mib)
                } else {
                    "-".to_string()
                };
                let alloc_kib_s = if n.alloc_tracked {
                    format!("{:.0}", n.alloc_kib_per_mib)
                } else {
                    "-".to_string()
                };
                let peak_s = if n.alloc_tracked {
                    format!("{:.0}K", n.peak_live_heap_kib)
                } else {
                    "-".to_string()
                };
                println!(
                    "{:<22} {:<14} {:>6.1} {:>10.2} {:>4.0}%/{:<4.0}% {:>6.0}M {:>9.1} {:>8} {:>11} {:>10} {:>9}",
                    r.id,
                    n.node,
                    n.payload_mib,
                    n.cpu_ms_per_mib,
                    user_pct,
                    sys_pct,
                    n.equiv_1core_mbps,
                    n.csw_per_mib,
                    n.max_rss_kib,
                    allocs_s,
                    alloc_kib_s,
                    peak_s
                );
            }
        }
        println!();
        println!(
            "=== Normalized Scorecard (Baseline = 100.0 | ref: {} | mem_mode: {}) ===",
            scorecard.baseline_source,
            if scorecard.alloc_scored {
                "Alloc+PeakHeap"
            } else {
                "RSS-Fallback"
            }
        );
        println!(
            "{:<22} {:<6} {:>9} {:>9} {:>9} {:>10} {:>10} {:>10}",
            "Case", "State", "Tput", "CPU-Eff", "CSW-Eff", "Mem/Alloc", "Tail-P95", "Score"
        );
        println!("{}", "-".repeat(92));
        for sc in &scorecard.scenarios {
            let lat_s = sc
                .lat_score
                .map(|v| format!("{:.1}", v))
                .unwrap_or_else(|| "-".to_string());
            println!(
                "{:<22} {:<6} {:>9.1} {:>9.1} {:>9.1} {:>10.1} {:>10} {:>10.1}",
                sc.id,
                if sc.passed { "PASS" } else { "FAIL" },
                sc.tput_score,
                sc.cpu_score,
                sc.csw_score,
                sc.mem_score,
                lat_s,
                sc.scenario_score,
            );
        }
        println!("{}", "-".repeat(92));
        let dim_lat_s = scorecard
            .tail_latency_score
            .map(|v| format!("{:.1}", v))
            .unwrap_or_else(|| "-".to_string());
        println!(
            "{:<22} {:<6} {:>9.1} {:>9.1} {:>9.1} {:>10.1} {:>10} {:>10.1}",
            "COMPOSITE (Geomean)",
            if all_passed { "PASS" } else { "FAIL" },
            scorecard.throughput_score,
            scorecard.cpu_efficiency_score,
            scorecard.csw_efficiency_score,
            scorecard.memory_alloc_score,
            dim_lat_s,
            scorecard.overall_score,
        );
        println!();
        println!(
            "Overall: {} ({} cases | Composite Score = {:.1} / 100.0 baseline)",
            if all_passed { "ALL PASSED" } else { "FAILED" },
            reports.len(),
            scorecard.overall_score
        );
    }

    Ok(all_passed)
}
