//! 主力 3 节点拓扑受限性能基准 `100.0` 分标准化评分引擎（`Baseline = 100.0`）。
//!
//! 评分原则（SPECcpu / CoreMark 几何平均体系）：
//! - **基准 = 100.0 分**：任意单指标与基准持平时严格得 `100.0`；优于基准 `> 100.0`（如 2x 性能 = `200.0`），
//!   劣于基准 `< 100.0`（如 0.5x 性能 = `50.0`）；
//! - **硬性门禁一票否决**：任一测试用例未通过功能/完整度/`<=1200B` 伪装门禁时，该用例与总分均直接计 `0.0`；
//! - **零 `serde` 依赖**：内建轻量 `--baseline-json` 解析器，支持加载历史 `webrtc-cloak perf --json`
//!   产物（兼容 `B1..B5` 与旧版 `S1a..S4` 编号）进行跨版本纵向对比。

use std::collections::BTreeMap;

/// 单个测试用例的基准参考值（对应 `100.0` 分锚点）。
#[derive(Debug, Clone)]
pub struct ScenarioBaseline {
    pub id: &'static str,
    pub alloc_tracked: bool,
    pub tcp_main_mbps: f64,
    pub tcp_edge_mbps: f64,
    pub h3_udp_mbps: f64,
    pub probe_p95_ms: f64,
    pub cpu_ms_per_mib_sum: f64,
    pub csw_per_mib_sum: f64,
    pub allocs_per_mib_sum: f64,
    pub peak_heap_kib_sum: f64,
    pub rss_kib_sum: f64,
}

/// 单个测试用例的实测汇总输入（用于与 `ScenarioBaseline` 计算比值分）。
#[derive(Debug, Clone)]
pub struct ScenarioSample {
    pub id: &'static str,
    pub passed: bool,
    pub alloc_tracked: bool,
    pub tcp_main_mbps: f64,
    pub tcp_edge_mbps: f64,
    pub h3_udp_mbps: f64,
    pub probes_ok: usize,
    pub probes_total: usize,
    pub probe_p95_ms: f64,
    pub cpu_ms_per_mib_sum: f64,
    pub csw_per_mib_sum: f64,
    pub allocs_per_mib_sum: f64,
    pub peak_heap_kib_sum: f64,
    pub rss_kib_sum: f64,
}

/// 单个测试用例的 `100.0` 基准多维评分明细。
#[derive(Debug, Clone)]
pub struct ScenarioScore {
    pub id: &'static str,
    pub passed: bool,
    pub tput_score: f64,
    pub cpu_score: f64,
    pub csw_score: f64,
    pub mem_score: f64,
    pub lat_score: Option<f64>,
    pub alloc_rate_score: Option<f64>,
    pub peak_heap_score: Option<f64>,
    pub scenario_score: f64,
}

/// 全套件 5 维度汇总评分卡与综合总分。
#[derive(Debug, Clone)]
pub struct SuiteScorecard {
    pub baseline_source: String,
    pub alloc_scored: bool,
    pub throughput_score: f64,
    pub cpu_efficiency_score: f64,
    pub csw_efficiency_score: f64,
    pub memory_alloc_score: f64,
    pub tail_latency_score: Option<f64>,
    pub overall_score: f64,
    pub scenarios: Vec<ScenarioScore>,
}

/// 基准配置集合（按规范测试编号 `B1..B5` 索引）。
#[derive(Debug, Clone)]
pub struct BaselineSet {
    pub source: String,
    pub items: BTreeMap<&'static str, ScenarioBaseline>,
}

/// 将新旧场景编号归一化为规范的 `B1..B5` 跑分用例编号。
pub fn canonical_scenario_id(raw: &str) -> Option<&'static str> {
    match raw.trim() {
        "B1_clean_tcp" | "S1a_clean_tcp" => Some("B1_clean_tcp"),
        "B2_clean_h3_udp" | "S1b_clean_h3_udp" => Some("B2_clean_h3_udp"),
        "B3_wan_loss_fec" | "S2_wan_loss_fec" => Some("B3_wan_loss_fec"),
        "B4_cfs_half_core" | "S3_cfs_half_core" => Some("B4_cfs_half_core"),
        "B5_tight_sockbuf_256k" | "S4_tight_sockbuf_256k" => Some("B5_tight_sockbuf_256k"),
        _ => None,
    }
}

/// 返回内建的 `v0.9.2`（`aarch64` / `aes-128-gcm` / `scale=1.00`）标准基准锚点。
pub fn builtin_v092_baseline() -> BaselineSet {
    let list = [
        ScenarioBaseline {
            id: "B1_clean_tcp",
            alloc_tracked: true,
            tcp_main_mbps: 722.19,
            tcp_edge_mbps: 372.15,
            h3_udp_mbps: 0.0,
            probe_p95_ms: 0.0,
            cpu_ms_per_mib_sum: 20.331,
            csw_per_mib_sum: 1802.9,
            allocs_per_mib_sum: 5940.7,
            peak_heap_kib_sum: 3192.6,
            rss_kib_sum: 19472.0,
        },
        ScenarioBaseline {
            id: "B2_clean_h3_udp",
            alloc_tracked: true,
            tcp_main_mbps: 0.0,
            tcp_edge_mbps: 0.0,
            h3_udp_mbps: 133.82,
            probe_p95_ms: 1.06,
            cpu_ms_per_mib_sum: 139.868,
            csw_per_mib_sum: 10618.6,
            allocs_per_mib_sum: 68975.5,
            peak_heap_kib_sum: 4160.8,
            rss_kib_sum: 22304.0,
        },
        ScenarioBaseline {
            id: "B3_wan_loss_fec",
            alloc_tracked: true,
            tcp_main_mbps: 52.56,
            tcp_edge_mbps: 45.80,
            h3_udp_mbps: 50.45,
            probe_p95_ms: 132.67,
            cpu_ms_per_mib_sum: 99.021,
            csw_per_mib_sum: 8037.6,
            allocs_per_mib_sum: 45331.6,
            peak_heap_kib_sum: 61108.7,
            rss_kib_sum: 100240.0,
        },
        ScenarioBaseline {
            id: "B4_cfs_half_core",
            alloc_tracked: true,
            tcp_main_mbps: 56.91,
            tcp_edge_mbps: 63.46,
            h3_udp_mbps: 47.27,
            probe_p95_ms: 41.18,
            cpu_ms_per_mib_sum: 77.536,
            csw_per_mib_sum: 5070.6,
            allocs_per_mib_sum: 38294.9,
            peak_heap_kib_sum: 22011.3,
            rss_kib_sum: 53632.0,
        },
        ScenarioBaseline {
            id: "B5_tight_sockbuf_256k",
            alloc_tracked: true,
            tcp_main_mbps: 54.82,
            tcp_edge_mbps: 80.86,
            h3_udp_mbps: 38.28,
            probe_p95_ms: 51.44,
            cpu_ms_per_mib_sum: 123.400,
            csw_per_mib_sum: 10573.0,
            allocs_per_mib_sum: 68834.1,
            peak_heap_kib_sum: 37860.1,
            rss_kib_sum: 69712.0,
        },
    ];
    let mut items = BTreeMap::new();
    for b in list {
        items.insert(b.id, b);
    }
    BaselineSet {
        source: "built-in v0.9.2".to_string(),
        items,
    }
}

/// 从 `webrtc-cloak perf --json` 导出的文件加载自定义基准（缺省场景回退到内建 `v0.9.2` 基准）。
pub fn load_baseline_json_file(path: &str) -> Result<BaselineSet, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("failed to read --baseline-json '{}': {}", path, e))?;
    parse_baseline_json(&text, path)
}

/// 从 `webrtc-cloak perf --json` 导出的文件加载待对比候选样本。
pub fn load_samples_json_file(path: &str) -> Result<(String, bool, Vec<ScenarioSample>), String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("failed to read --compare JSON '{}': {}", path, e))?;
    parse_samples_from_json(&text, path)
}

/// 零 `serde` 依赖解析 `webrtc-cloak perf --json` 文本为 `(version, all_passed, Vec<ScenarioSample>)`。
pub fn parse_samples_from_json(
    text: &str,
    source_label: &str,
) -> Result<(String, bool, Vec<ScenarioSample>), String> {
    let version = extract_json_string(text, "version").unwrap_or_else(|| "unknown".to_string());
    let alloc_tracked = extract_json_bool(text, "alloc_tracked").unwrap_or(false);
    let scenarios_arr = extract_json_bracket_block(text, "\"scenarios\"", b'[', b']')
        .ok_or_else(|| format!("missing \"scenarios\" array in '{}'", source_label))?;

    let mut samples = Vec::new();
    for sc_obj in split_top_level_objects(scenarios_arr) {
        let Some(raw_id) = extract_json_string(sc_obj, "id") else {
            continue;
        };
        let Some(canon_id) = canonical_scenario_id(&raw_id) else {
            continue;
        };
        let passed = extract_json_bool(sc_obj, "passed").unwrap_or(true);
        let tcp_main_mbps = extract_json_f64(sc_obj, "tcp_main_mbps").unwrap_or(0.0);
        let tcp_edge_mbps = extract_json_f64(sc_obj, "tcp_edge_mbps").unwrap_or(0.0);
        let h3_udp_mbps = extract_json_f64(sc_obj, "h3_udp_mbps").unwrap_or(0.0);
        let probe_p95_ms = extract_json_f64(sc_obj, "probe_p95_ms").unwrap_or(0.0);
        let probes_total = extract_json_f64(sc_obj, "probes_total")
            .map(|v| v.max(0.0).round() as usize)
            .unwrap_or(if probe_p95_ms > 0.0 { 30 } else { 0 });
        let probes_ok = extract_json_f64(sc_obj, "probes_ok")
            .map(|v| v.max(0.0).round() as usize)
            .unwrap_or(probes_total);

        let nodes_arr = extract_json_bracket_block(sc_obj, "\"nodes\"", b'[', b']')
            .ok_or_else(|| format!("missing \"nodes\" array in scenario '{}'", raw_id))?;

        let mut cpu_sum = 0.0;
        let mut csw_sum = 0.0;
        let mut allocs_sum = 0.0;
        let mut peak_heap_sum = 0.0;
        let mut rss_sum = 0.0;
        for node_obj in split_top_level_objects(nodes_arr) {
            cpu_sum += extract_json_f64(node_obj, "cpu_ms_per_mib").unwrap_or(0.0);
            csw_sum += extract_json_f64(node_obj, "csw_per_mib").unwrap_or(0.0);
            allocs_sum += extract_json_f64(node_obj, "allocs_per_mib").unwrap_or(0.0);
            peak_heap_sum += extract_json_f64(node_obj, "peak_live_heap_kib").unwrap_or(0.0);
            rss_sum += extract_json_f64(node_obj, "max_rss_kib").unwrap_or(0.0);
        }

        samples.push(ScenarioSample {
            id: canon_id,
            passed,
            alloc_tracked: alloc_tracked && allocs_sum > 0.0 && peak_heap_sum > 0.0,
            tcp_main_mbps,
            tcp_edge_mbps,
            h3_udp_mbps,
            probes_ok,
            probes_total,
            probe_p95_ms,
            cpu_ms_per_mib_sum: cpu_sum,
            csw_per_mib_sum: csw_sum,
            allocs_per_mib_sum: allocs_sum,
            peak_heap_kib_sum: peak_heap_sum,
            rss_kib_sum: rss_sum,
        });
    }

    if samples.is_empty() {
        return Err(format!(
            "no recognized scenarios found in candidate JSON '{}'",
            source_label
        ));
    }
    let all_passed =
        extract_json_bool(text, "all_passed").unwrap_or_else(|| samples.iter().all(|s| s.passed));
    Ok((
        version,
        all_passed && samples.iter().all(|s| s.passed),
        samples,
    ))
}

/// 零 `serde` 依赖解析 `webrtc-cloak perf --json` 文本为 `BaselineSet`。
pub fn parse_baseline_json(text: &str, source_label: &str) -> Result<BaselineSet, String> {
    let mut base = builtin_v092_baseline();
    base.source = source_label.to_string();

    let alloc_tracked = extract_json_bool(text, "alloc_tracked").unwrap_or(false);
    let scenarios_arr = extract_json_bracket_block(text, "\"scenarios\"", b'[', b']')
        .ok_or_else(|| "missing \"scenarios\" array in baseline JSON".to_string())?;

    let mut parsed_count = 0usize;
    for sc_obj in split_top_level_objects(scenarios_arr) {
        let Some(raw_id) = extract_json_string(sc_obj, "id") else {
            continue;
        };
        let Some(canon_id) = canonical_scenario_id(&raw_id) else {
            continue;
        };
        let tcp_main_mbps = extract_json_f64(sc_obj, "tcp_main_mbps").unwrap_or(0.0);
        let tcp_edge_mbps = extract_json_f64(sc_obj, "tcp_edge_mbps").unwrap_or(0.0);
        let h3_udp_mbps = extract_json_f64(sc_obj, "h3_udp_mbps").unwrap_or(0.0);
        let probe_p95_ms = extract_json_f64(sc_obj, "probe_p95_ms").unwrap_or(0.0);

        let nodes_arr = extract_json_bracket_block(sc_obj, "\"nodes\"", b'[', b']')
            .ok_or_else(|| format!("missing \"nodes\" array in scenario '{}'", raw_id))?;

        let mut cpu_sum = 0.0;
        let mut csw_sum = 0.0;
        let mut allocs_sum = 0.0;
        let mut peak_heap_sum = 0.0;
        let mut rss_sum = 0.0;
        for node_obj in split_top_level_objects(nodes_arr) {
            cpu_sum += extract_json_f64(node_obj, "cpu_ms_per_mib").unwrap_or(0.0);
            csw_sum += extract_json_f64(node_obj, "csw_per_mib").unwrap_or(0.0);
            allocs_sum += extract_json_f64(node_obj, "allocs_per_mib").unwrap_or(0.0);
            peak_heap_sum += extract_json_f64(node_obj, "peak_live_heap_kib").unwrap_or(0.0);
            rss_sum += extract_json_f64(node_obj, "max_rss_kib").unwrap_or(0.0);
        }

        base.items.insert(
            canon_id,
            ScenarioBaseline {
                id: canon_id,
                alloc_tracked: alloc_tracked && allocs_sum > 0.0 && peak_heap_sum > 0.0,
                tcp_main_mbps,
                tcp_edge_mbps,
                h3_udp_mbps,
                probe_p95_ms,
                cpu_ms_per_mib_sum: cpu_sum,
                csw_per_mib_sum: csw_sum,
                allocs_per_mib_sum: allocs_sum,
                peak_heap_kib_sum: peak_heap_sum,
                rss_kib_sum: rss_sum,
            },
        );
        parsed_count += 1;
    }

    if parsed_count == 0 {
        return Err(format!(
            "no recognized scenarios found in baseline JSON '{}'",
            source_label
        ));
    }
    Ok(base)
}

#[inline]
fn score_higher_better(measured: f64, baseline: f64) -> f64 {
    if baseline <= 0.0 {
        return 100.0;
    }
    (100.0 * (measured / baseline)).clamp(1.0, 10_000.0)
}

#[inline]
fn score_lower_better(measured: f64, baseline: f64, eps: f64) -> f64 {
    if baseline <= 0.0 {
        return 100.0;
    }
    (100.0 * (baseline / measured.max(eps))).clamp(1.0, 10_000.0)
}

fn weighted_geomean(terms: &[(f64, f64)]) -> f64 {
    let mut w_sum = 0.0;
    let mut log_sum = 0.0;
    for &(score, weight) in terms {
        if weight <= 0.0 {
            continue;
        }
        if score <= 0.0 {
            return 0.0;
        }
        w_sum += weight;
        log_sum += weight * score.ln();
    }
    if w_sum <= 0.0 {
        return 0.0;
    }
    (log_sum / w_sum).exp()
}

fn equal_geomean(values: &[f64]) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    let mut log_sum = 0.0;
    for &v in values {
        if v <= 0.0 {
            return 0.0;
        }
        log_sum += v.ln();
    }
    (log_sum / (values.len() as f64)).exp()
}

/// 计算单个测试用例的 `100.0` 标准化得分。
pub fn score_scenario(sample: &ScenarioSample, base: &ScenarioBaseline) -> ScenarioScore {
    let tput_score = match sample.id {
        "B1_clean_tcp" => weighted_geomean(&[
            (
                score_higher_better(sample.tcp_main_mbps, base.tcp_main_mbps),
                0.57,
            ),
            (
                score_higher_better(sample.tcp_edge_mbps, base.tcp_edge_mbps),
                0.43,
            ),
        ]),
        "B2_clean_h3_udp" => score_higher_better(sample.h3_udp_mbps, base.h3_udp_mbps),
        _ => weighted_geomean(&[
            (
                score_higher_better(sample.tcp_main_mbps, base.tcp_main_mbps),
                0.40,
            ),
            (
                score_higher_better(sample.tcp_edge_mbps, base.tcp_edge_mbps),
                0.25,
            ),
            (
                score_higher_better(sample.h3_udp_mbps, base.h3_udp_mbps),
                0.35,
            ),
        ]),
    };

    let cpu_score = score_lower_better(sample.cpu_ms_per_mib_sum, base.cpu_ms_per_mib_sum, 0.05);
    let csw_score = score_lower_better(sample.csw_per_mib_sum, base.csw_per_mib_sum, 1.0);

    let (mem_score, alloc_rate_score, peak_heap_score) = if sample.alloc_tracked
        && base.alloc_tracked
        && base.allocs_per_mib_sum > 0.0
        && base.peak_heap_kib_sum > 0.0
    {
        let alloc_s = score_lower_better(sample.allocs_per_mib_sum, base.allocs_per_mib_sum, 1.0);
        let peak_s = score_lower_better(sample.peak_heap_kib_sum, base.peak_heap_kib_sum, 64.0);
        let combined = weighted_geomean(&[(alloc_s, 0.60), (peak_s, 0.40)]);
        (combined, Some(alloc_s), Some(peak_s))
    } else {
        let rss_s = score_lower_better(sample.rss_kib_sum, base.rss_kib_sum, 512.0);
        (rss_s, None, None)
    };

    let lat_score = if base.probe_p95_ms > 0.0 && sample.probes_total > 0 {
        let raw_lat = score_lower_better(sample.probe_p95_ms, base.probe_p95_ms, 0.05);
        let delivery_ratio =
            (sample.probes_ok as f64 / sample.probes_total.max(1) as f64).clamp(0.0, 1.0);
        Some((raw_lat * delivery_ratio.powi(4)).clamp(1.0, 10_000.0))
    } else {
        None
    };

    let scenario_score = if !sample.passed {
        0.0
    } else {
        match sample.id {
            "B1_clean_tcp" => weighted_geomean(&[
                (tput_score, 0.35),
                (cpu_score, 0.30),
                (csw_score, 0.15),
                (mem_score, 0.20),
            ]),
            "B2_clean_h3_udp" => weighted_geomean(&[
                (tput_score, 0.30),
                (cpu_score, 0.30),
                (csw_score, 0.15),
                (mem_score, 0.15),
                (lat_score.unwrap_or(100.0), 0.10),
            ]),
            _ => weighted_geomean(&[
                (tput_score, 0.30),
                (cpu_score, 0.25),
                (csw_score, 0.10),
                (mem_score, 0.20),
                (lat_score.unwrap_or(100.0), 0.15),
            ]),
        }
    };

    ScenarioScore {
        id: sample.id,
        passed: sample.passed,
        tput_score,
        cpu_score,
        csw_score,
        mem_score,
        lat_score,
        alloc_rate_score,
        peak_heap_score,
        scenario_score,
    }
}

/// 聚合所有已执行测试用例，生成 5 维度评分与综合总分。
pub fn score_suite(samples: &[ScenarioSample], baseline: &BaselineSet) -> SuiteScorecard {
    let mut scores = Vec::with_capacity(samples.len());
    let mut tputs = Vec::with_capacity(samples.len());
    let mut cpus = Vec::with_capacity(samples.len());
    let mut csws = Vec::with_capacity(samples.len());
    let mut mems = Vec::with_capacity(samples.len());
    let mut lats = Vec::with_capacity(samples.len());
    let mut sc_totals = Vec::with_capacity(samples.len());
    let mut any_failed = false;
    let mut alloc_scored = false;

    let builtin = builtin_v092_baseline();
    for s in samples {
        let base = baseline
            .items
            .get(s.id)
            .or_else(|| builtin.items.get(s.id))
            .expect("canonical benchmark scenario must have baseline");
        let sc = score_scenario(s, base);
        if sc.alloc_rate_score.is_some() {
            alloc_scored = true;
        }
        if !sc.passed {
            any_failed = true;
        }
        tputs.push(sc.tput_score);
        cpus.push(sc.cpu_score);
        csws.push(sc.csw_score);
        mems.push(sc.mem_score);
        if let Some(l) = sc.lat_score {
            lats.push(l);
        }
        sc_totals.push(sc.scenario_score);
        scores.push(sc);
    }

    let overall_score = if any_failed || sc_totals.is_empty() {
        0.0
    } else {
        equal_geomean(&sc_totals)
    };

    SuiteScorecard {
        baseline_source: baseline.source.clone(),
        alloc_scored,
        throughput_score: equal_geomean(&tputs),
        cpu_efficiency_score: equal_geomean(&cpus),
        csw_efficiency_score: equal_geomean(&csws),
        memory_alloc_score: equal_geomean(&mems),
        tail_latency_score: (!lats.is_empty()).then(|| equal_geomean(&lats)),
        overall_score,
        scenarios: scores,
    }
}

// ============================================================================
// 零 serde 依赖的最小 JSON 字段解析辅助函数
// ============================================================================

fn find_json_key_value_start(src: &str, key: &str) -> Option<usize> {
    let needle = format!("\"{}\"", key);
    let bytes = src.as_bytes();
    let mut pos = 0usize;
    while let Some(rel) = src[pos..].find(&needle) {
        let mut idx = pos + rel + needle.len();
        while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
            idx += 1;
        }
        if idx < bytes.len() && bytes[idx] == b':' {
            idx += 1;
            while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
                idx += 1;
            }
            return Some(idx);
        }
        pos = pos + rel + needle.len();
    }
    None
}

fn extract_json_bool(src: &str, key: &str) -> Option<bool> {
    let start = find_json_key_value_start(src, key)?;
    let rest = &src[start..];
    if rest.starts_with("true") {
        Some(true)
    } else if rest.starts_with("false") {
        Some(false)
    } else {
        None
    }
}

fn extract_json_string(src: &str, key: &str) -> Option<String> {
    let start = find_json_key_value_start(src, key)?;
    let bytes = src.as_bytes();
    if bytes.get(start).copied() != Some(b'"') {
        return None;
    }
    let mut out = String::new();
    let mut i = start + 1;
    let mut escaped = false;
    while i < bytes.len() {
        let b = bytes[i];
        if escaped {
            out.push(b as char);
            escaped = false;
        } else if b == b'\\' {
            escaped = true;
        } else if b == b'"' {
            return Some(out);
        } else {
            out.push(b as char);
        }
        i += 1;
    }
    None
}

fn extract_json_f64(src: &str, key: &str) -> Option<f64> {
    let start = find_json_key_value_start(src, key)?;
    let bytes = src.as_bytes();
    let mut end = start;
    while end < bytes.len() {
        let b = bytes[end];
        if b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'+' | b'e' | b'E') {
            end += 1;
        } else {
            break;
        }
    }
    src[start..end].parse::<f64>().ok()
}

fn extract_json_bracket_block<'a>(
    src: &'a str,
    quoted_key: &str,
    open: u8,
    close: u8,
) -> Option<&'a str> {
    let key_pos = src.find(quoted_key)?;
    let bytes = src.as_bytes();
    let mut i = key_pos + quoted_key.len();
    while i < bytes.len() && bytes[i] != open {
        i += 1;
    }
    if i >= bytes.len() {
        return None;
    }
    let content_start = i + 1;
    let mut depth = 0usize;
    let mut in_str = false;
    let mut escaped = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_str = false;
            }
        } else if b == b'"' {
            in_str = true;
        } else if b == open {
            depth += 1;
        } else if b == close {
            depth -= 1;
            if depth == 0 {
                return Some(&src[content_start..i]);
            }
        }
        i += 1;
    }
    None
}

fn split_top_level_objects(arr_inner: &str) -> Vec<&str> {
    let bytes = arr_inner.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    let mut depth = 0usize;
    let mut in_str = false;
    let mut escaped = false;
    let mut obj_start = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_str = false;
            }
        } else if b == b'"' {
            in_str = true;
        } else if b == b'{' {
            if depth == 0 {
                obj_start = i;
            }
            depth += 1;
        } else if b == b'}' && depth > 0 {
            depth -= 1;
            if depth == 0 {
                out.push(&arr_inner[obj_start..=i]);
            }
        }
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_from_baseline(b: &ScenarioBaseline, passed: bool) -> ScenarioSample {
        ScenarioSample {
            id: b.id,
            passed,
            alloc_tracked: b.alloc_tracked,
            tcp_main_mbps: b.tcp_main_mbps,
            tcp_edge_mbps: b.tcp_edge_mbps,
            h3_udp_mbps: b.h3_udp_mbps,
            probes_ok: if b.probe_p95_ms > 0.0 { 30 } else { 0 },
            probes_total: if b.probe_p95_ms > 0.0 { 30 } else { 0 },
            probe_p95_ms: b.probe_p95_ms,
            cpu_ms_per_mib_sum: b.cpu_ms_per_mib_sum,
            csw_per_mib_sum: b.csw_per_mib_sum,
            allocs_per_mib_sum: b.allocs_per_mib_sum,
            peak_heap_kib_sum: b.peak_heap_kib_sum,
            rss_kib_sum: b.rss_kib_sum,
        }
    }

    #[test]
    fn test_baseline_self_scores_exact_100() {
        let base = builtin_v092_baseline();
        let samples: Vec<ScenarioSample> = base
            .items
            .values()
            .map(|b| sample_from_baseline(b, true))
            .collect();
        let card = score_suite(&samples, &base);
        assert!(
            (card.overall_score - 100.0).abs() < 1e-6,
            "expected overall=100.0, got {}",
            card.overall_score
        );
        assert!((card.throughput_score - 100.0).abs() < 1e-6);
        assert!((card.cpu_efficiency_score - 100.0).abs() < 1e-6);
        assert!((card.csw_efficiency_score - 100.0).abs() < 1e-6);
        assert!((card.memory_alloc_score - 100.0).abs() < 1e-6);
        assert!((card.tail_latency_score.unwrap() - 100.0).abs() < 1e-6);
        for sc in &card.scenarios {
            assert!((sc.scenario_score - 100.0).abs() < 1e-6);
        }

        // 2x faster & half cost must score 200.0; half speed & 2x cost must score 50.0
        let b2 = &base.items["B2_clean_h3_udp"];
        let mut better = sample_from_baseline(b2, true);
        better.h3_udp_mbps *= 2.0;
        better.cpu_ms_per_mib_sum *= 0.5;
        better.csw_per_mib_sum *= 0.5;
        better.allocs_per_mib_sum *= 0.5;
        better.peak_heap_kib_sum *= 0.5;
        better.probe_p95_ms *= 0.5;
        let sc_better = score_scenario(&better, b2);
        assert!((sc_better.scenario_score - 200.0).abs() < 1e-5);

        let mut worse = sample_from_baseline(b2, true);
        worse.h3_udp_mbps *= 0.5;
        worse.cpu_ms_per_mib_sum *= 2.0;
        worse.csw_per_mib_sum *= 2.0;
        worse.allocs_per_mib_sum *= 2.0;
        worse.peak_heap_kib_sum *= 2.0;
        worse.probe_p95_ms *= 2.0;
        let sc_worse = score_scenario(&worse, b2);
        assert!((sc_worse.scenario_score - 50.0).abs() < 1e-5);
    }

    #[test]
    fn test_parse_legacy_s1_to_s4_baseline_json_self_scores_100() {
        let json = r#"{
  "version": "0.9.2",
  "alloc_tracked": true,
  "scenarios": [
    {
      "id": "S1a_clean_tcp",
      "tcp_main_mbps": 700.0,
      "tcp_edge_mbps": 350.0,
      "h3_udp_mbps": 0.0,
      "probe_p95_ms": 0.0,
      "nodes": [
        {"node": "client-ingress", "cpu_ms_per_mib": 8.0, "csw_per_mib": 1000.0, "max_rss_kib": 6000, "allocs_per_mib": 4000.0, "peak_live_heap_kib": 1000.0},
        {"node": "relay-edge", "cpu_ms_per_mib": 6.0, "csw_per_mib": 300.0, "max_rss_kib": 6000, "allocs_per_mib": 200.0, "peak_live_heap_kib": 1000.0},
        {"node": "relay-hub", "cpu_ms_per_mib": 6.0, "csw_per_mib": 300.0, "max_rss_kib": 6000, "allocs_per_mib": 800.0, "peak_live_heap_kib": 1000.0}
      ]
    },
    {
      "id": "S1b_clean_h3_udp",
      "tcp_main_mbps": 0.0,
      "tcp_edge_mbps": 0.0,
      "h3_udp_mbps": 140.0,
      "probe_p95_ms": 1.2,
      "nodes": [
        {"node": "client-ingress", "cpu_ms_per_mib": 30.0, "csw_per_mib": 5000.0, "max_rss_kib": 7000, "allocs_per_mib": 40000.0, "peak_live_heap_kib": 1500.0},
        {"node": "relay-edge", "cpu_ms_per_mib": 50.0, "csw_per_mib": 1500.0, "max_rss_kib": 6000, "allocs_per_mib": 20.0, "peak_live_heap_kib": 1000.0},
        {"node": "relay-hub", "cpu_ms_per_mib": 40.0, "csw_per_mib": 3000.0, "max_rss_kib": 7000, "allocs_per_mib": 20000.0, "peak_live_heap_kib": 1500.0}
      ]
    }
  ]
}"#;
        let parsed = parse_baseline_json(json, "test.json").unwrap();
        assert!((parsed.items["B1_clean_tcp"].tcp_main_mbps - 700.0).abs() < 1e-6);
        assert!((parsed.items["B1_clean_tcp"].cpu_ms_per_mib_sum - 20.0).abs() < 1e-6);
        assert!((parsed.items["B2_clean_h3_udp"].h3_udp_mbps - 140.0).abs() < 1e-6);
        assert!((parsed.items["B2_clean_h3_udp"].probe_p95_ms - 1.2).abs() < 1e-6);

        let samples = vec![
            sample_from_baseline(&parsed.items["B1_clean_tcp"], true),
            sample_from_baseline(&parsed.items["B2_clean_h3_udp"], true),
        ];
        let card = score_suite(&samples, &parsed);
        assert!((card.overall_score - 100.0).abs() < 1e-6);
    }

    #[test]
    fn test_parse_samples_and_compare_against_baseline() {
        let base_json = r#"{
  "version": "0.9.2",
  "alloc_tracked": true,
  "all_passed": true,
  "scenarios": [
    {
      "id": "B2_clean_h3_udp",
      "passed": true,
      "tcp_main_mbps": 0.0,
      "tcp_edge_mbps": 0.0,
      "h3_udp_mbps": 140.0,
      "probes_ok": 40,
      "probes_total": 40,
      "probe_p95_ms": 1.2,
      "nodes": [
        {"node": "client-ingress", "cpu_ms_per_mib": 30.0, "csw_per_mib": 5000.0, "max_rss_kib": 7000, "allocs_per_mib": 40000.0, "peak_live_heap_kib": 1500.0},
        {"node": "relay-edge", "cpu_ms_per_mib": 50.0, "csw_per_mib": 1500.0, "max_rss_kib": 6000, "allocs_per_mib": 20.0, "peak_live_heap_kib": 1000.0},
        {"node": "relay-hub", "cpu_ms_per_mib": 40.0, "csw_per_mib": 3000.0, "max_rss_kib": 7000, "allocs_per_mib": 20000.0, "peak_live_heap_kib": 1500.0}
      ]
    }
  ]
}"#;
        let cand_json = r#"{
  "version": "0.9.2-r1",
  "alloc_tracked": true,
  "all_passed": true,
  "scenarios": [
    {
      "id": "B2_clean_h3_udp",
      "passed": true,
      "tcp_main_mbps": 0.0,
      "tcp_edge_mbps": 0.0,
      "h3_udp_mbps": 280.0,
      "probes_ok": 40,
      "probes_total": 40,
      "probe_p95_ms": 0.6,
      "nodes": [
        {"node": "client-ingress", "cpu_ms_per_mib": 15.0, "csw_per_mib": 2500.0, "max_rss_kib": 7000, "allocs_per_mib": 20000.0, "peak_live_heap_kib": 750.0},
        {"node": "relay-edge", "cpu_ms_per_mib": 25.0, "csw_per_mib": 750.0, "max_rss_kib": 6000, "allocs_per_mib": 10.0, "peak_live_heap_kib": 500.0},
        {"node": "relay-hub", "cpu_ms_per_mib": 20.0, "csw_per_mib": 1500.0, "max_rss_kib": 7000, "allocs_per_mib": 10000.0, "peak_live_heap_kib": 750.0}
      ]
    }
  ]
}"#;
        let base = parse_baseline_json(base_json, "base.json").unwrap();
        let (ver, all_ok, samples) = parse_samples_from_json(cand_json, "cand.json").unwrap();
        assert_eq!(ver, "0.9.2-r1");
        assert!(all_ok);
        let card = score_suite(&samples, &base);
        assert!((card.overall_score - 200.0).abs() < 1e-4);
    }

    #[test]
    fn test_failed_scenario_zeros_scenario_and_overall_score() {
        let base = builtin_v092_baseline();
        let samples = vec![
            sample_from_baseline(&base.items["B1_clean_tcp"], true),
            sample_from_baseline(&base.items["B2_clean_h3_udp"], false),
        ];
        let card = score_suite(&samples, &base);
        assert_eq!(card.scenarios[1].scenario_score, 0.0);
        assert_eq!(card.overall_score, 0.0);
    }
}
