//! 主力 3 节点单干线拓扑受限性能门禁集成测试（调用 `webrtc-cloak perf --quick --json`）。

use std::process::Command;

#[cfg(all(unix, feature = "embedded-proxy"))]
#[test]
fn main_topology_constrained_perf_smoke_gate() {
    let bin = env!("CARGO_BIN_EXE_webrtc-cloak");
    let out = Command::new(bin)
        .args(["perf", "--quick", "--json"])
        .output()
        .expect("spawn webrtc-cloak perf");

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "webrtc-cloak perf --quick --json failed (status={}):\nSTDOUT:\n{}\nSTDERR:\n{}",
        out.status,
        stdout,
        stderr
    );

    let report: serde_json::Value = serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!(
            "failed to parse perf JSON output: {}\nSTDOUT:\n{}",
            e, stdout
        )
    });
    assert_eq!(
        report["all_passed"].as_bool(),
        Some(true),
        "expected all_passed=true, got report:\n{}",
        stdout
    );

    let scenarios = report["scenarios"]
        .as_array()
        .expect("scenarios must be a JSON array");
    let expected_ids = [
        "B1_clean_tcp",
        "B2_clean_h3_udp",
        "B3_wan_loss_fec",
        "B4_cfs_half_core",
        "B5_tight_sockbuf_256k",
    ];
    assert_eq!(
        scenarios.len(),
        expected_ids.len(),
        "expected {} scenario reports, got {}",
        expected_ids.len(),
        scenarios.len()
    );

    for (sc, expected_id) in scenarios.iter().zip(expected_ids.iter()) {
        assert_eq!(sc["id"].as_str(), Some(*expected_id));
        assert_eq!(
            sc["passed"].as_bool(),
            Some(true),
            "scenario '{}' failed: {}",
            expected_id,
            sc
        );
        if *expected_id == "B3_wan_loss_fec" {
            let max_wire = sc["max_wire_udp"].as_u64().unwrap_or(0);
            assert!(
                max_wire > 0 && max_wire <= 1200,
                "B3_wan_loss_fec max_wire_udp={} must be in 1..=1200",
                max_wire
            );
        }
        let sc_score = sc["score"]["scenario_score"].as_f64().unwrap_or(0.0);
        assert!(
            sc_score > 0.0,
            "scenario '{}' reported invalid score: {}",
            expected_id,
            sc["score"]
        );
        let nodes = sc["nodes"].as_array().expect("nodes must be an array");
        assert_eq!(nodes.len(), 3, "expected 3 nodes in '{}'", expected_id);
        for n in nodes {
            let rss = n["max_rss_kib"].as_u64().unwrap_or(0);
            assert!(
                rss > 0,
                "node '{}' in '{}' reported zero RSS",
                n["node"],
                expected_id
            );
        }
    }

    let overall_score = report["scorecard"]["overall_score"].as_f64().unwrap_or(0.0);
    assert!(
        overall_score > 0.0,
        "expected scorecard.overall_score > 0.0, got:\n{}",
        report["scorecard"]
    );
}

#[cfg(not(feature = "embedded-proxy"))]
#[test]
fn perf_command_exits_2_without_embedded_proxy_feature() {
    let bin = env!("CARGO_BIN_EXE_webrtc-cloak");
    let out = Command::new(bin)
        .args(["perf", "--quick"])
        .output()
        .expect("spawn webrtc-cloak perf");
    assert_eq!(out.status.code(), Some(2));
}
