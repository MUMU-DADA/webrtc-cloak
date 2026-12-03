#![allow(clippy::needless_range_loop)]
//! 零外部依赖的双条带交织系统型 $GF(2^8)$ Cauchy 前向纠删码（0-RTT UDP FEC）与保序去重引擎。
//!
//! 专为跨洋晚高峰（160–180ms RTT + 15%–25% 随机/路由器连续尾丢 + 10–20ms ECMP 乱序）下的
//! 端到端拥塞控制协议（如 HTTP/3 QUIC `BBR` / `Cubic` 1350B UDP 443）与低延迟小包 UDP 设计：
//! - **外层伪装零弱化**：所有数据分片与冗余校验分片均严格切分封装在 `max_dgram`（默认 `<= 1058B`）之内，
//!   叠加内层 QUIC 与外层 SRTP 后 100% 严守 Chromium `libwebrtc` `kVideoMtu = 1200B` 硬上限；
//! - **0-RTT 纠删恢复 + 丢包自适应 `(K, M)`**：冷启动与高丢包（`>=3.5%`）自动满档 `(K=5, M=8)` 双条带交织，
//!   单波瞬时无感吸收多达 **16 个连续外层丢包**；低损链路稳态自动降档至 `(K=8, M=1)`（仅 12.5% 冗余），
//!   交互式小包 `0.0ms` 立即刷出、高速流式大包采用 `0.75ms` 微聚合防止 `k=1` 过早封口导致 6x 校验放大；
//! - **4-bit Split-Nibble SIMD $GF(2^8)$ + 零分配 Slab/环形池复用**：`aarch64` NEON (`vqtbl1q_u8`) 与
//!   `x86_64` SSSE3 (`_mm_shuffle_epi8`) 每指令并行计算 16 字节，发送端 `64 KiB` `BytesMut` Slab 与接收端
//!   128 槽位图复池将稳态堆分配压至接近 0；
//! - **22ms 轻量保序滑窗 + 4096 包去重位图**：消除外层网络微乱序与双条带恢复时差引发的端到端 `Cubic`/`BBR`
//!   `kPacketThreshold = 3` 假性丢包降窗，并与低速/握手期 `STREAM_CMD_UDP` 可靠流备份共享 `pkt_seq` 去重空间。

use super::proto::TargetAddr;
use bytes::{Bytes, BytesMut};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::time::{Duration, Instant};

/// `CtrlHello` 能力位：启用 0-RTT 双条带交织 Cauchy UDP FEC + `pkt_seq` 保序去重。
pub const CTRL_CAP_UDP_FEC: u8 = 0x02;

/// 内层 QUIC Datagram 承载 FEC 分片的首字节魔数（与旧版 `session_id` 大端高字节 `0x00` 天然正交）。
pub const FEC_DGRAM_MAGIC: u8 = 0xFE;

/// 数据分片头：`[0xFE][block_id: u32 BE][0x00][shard_idx: u8]` = 7B（无需等待整块封口即可 0ms 即发！）。
pub const FEC_DATA_HDR_LEN: usize = 7;
/// 校验分片头：`[0xFE][block_id: u32 BE][0x01][k: u8][m: u8][parity_idx: u8]` = 9B。
pub const FEC_PARITY_HDR_LEN: usize = 9;

const FLAG_DATA_SHARD: u8 = 0x00;
const FLAG_PARITY_SHARD: u8 = 0x01;

/// 数据分片内部逻辑报头长度：`[session_id: u32 BE][pkt_seq: u32 BE][frag_idx: u8][frag_cnt: u8]` = 10B。
const DATA_SHARD_META_LEN: usize = 10;

/// 校验分片内部最大虚拟长度前缀（2B `u16 BE`）。
const PARITY_VLEN_HDR: usize = 2;

/// 最大支持的数据分片数 `K` 与校验分片数 `M`（满足 `X_p in 0..8` 与 `Y_j in 16..24` 严格不相交）。
const MAX_K: usize = 8;
const MAX_M: usize = 8;

/// 高丢包/冷启动默认满块参数：2 条带 × `(K=5, M=8)`，双条带编织单波可瞬时吸收多达 16 个连续丢包。
const FULL_BLOCK_K: usize = 5;
const FULL_BLOCK_M: usize = 8;
const STRIPE_COUNT: usize = 2;

/// 高速流式大包（低丢包 `> 160 pps`）尾块微聚合窗口（`0.75ms`）：数据分片仍 0ms 直发，仅避免 `k=1` 过早封口发冗余校验包。
const BULK_TAIL_HOLD: Duration = Duration::from_micros(750);
/// 高丢包满档（`active_m >= FULL_BLOCK_M`）下的高速流尾块微聚合上限（`0.30ms`）：
/// 既消除 `> 240 pps` 满载大流 `k=1` 校验放大，又将奇偶恢复尾延迟抖动压低至 `0.30ms` 内。
const HIGH_LOSS_BULK_TAIL_HOLD: Duration = Duration::from_micros(300);

/// 发送端 `BytesMut` Slab 分块大小（每次分配 64 KiB，摊薄 55+ 个数据报至 1 次分配）。
const FEC_TX_SLAB_BYTES: usize = 64 * 1024;

/// 接收端 FEC 块环形缓冲槽位数（每连接固定 128 槽，O(1) 定位、零动态淘汰扫描）。
const RX_BLOCK_RING_SIZE: usize = 128;

/// 接收端分片/载荷复池上限。
const MAX_RX_BUF_POOL: usize = 256;
const MAX_POOLED_BUF_CAP: usize = 2048;

/// 单包多分片重组缓存上限与超时。
const MAX_PKT_FRAG_ENTRIES: usize = 4096;
const PKT_FRAG_TTL: Duration = Duration::from_millis(600);

/// 接收端每会话微乱序保序等待上限（22ms：吸收外层乱序 + 双条带尾分片到达时差，且绝不拖慢交互式尾延迟）。
pub const FEC_REORDER_HOLD: Duration = Duration::from_millis(22);

/// 每会话保序缓冲最大暂存包数。
const MAX_ORDER_QUEUE_PKTS: usize = 256;

/// 低速/握手期同步镜像至 `STREAM_CMD_UDP` 可靠流备份的每 100ms 包数上限（32 包 / 100ms = 320 pps）。
const STREAM_MIRROR_PKTS_PER_100MS: u32 = 32;

/// 交互式/低速率即时刷出阈值（16 包 / 100ms = 160 pps，覆盖 DNS、游戏小包、探测与 QUIC 握手）。
const INTERACTIVE_IMMEDIATE_PKTS_PER_100MS: u32 = 16;

/// 高丢包满档（`active_m >= FULL_BLOCK_M`）下保持 `0.0ms` 即发校验的速率上限（`24 包 / 100ms` ≈ `~2.6 Mbps`），
/// 覆盖交互式探测与端到端 `Cubic` 慢启动首轮突发（`cwnd = 10 -> 20`），同时避免大流 `6x` 校验放大。
const HIGH_LOSS_IMMEDIATE_PKTS_PER_100MS: u32 = 24;

/// 编译期生成的 $GF(2^8)$（本原多项式 `0x11d`: $x^8 + x^4 + x^3 + x^2 + 1$）逆元表、标量乘法表与
/// 4-bit Split-Nibble SIMD 查表（`lo`/`hi` 各 16B，精准匹配 NEON `vqtbl1q_u8` 与 SSSE3 `_mm_shuffle_epi8`）。
struct GfTables {
    inv: [u8; 256],
    mul: [[u8; 256]; 256],
    #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
    lo: [[u8; 16]; 256],
    #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
    hi: [[u8; 16]; 256],
}

const fn build_gf_tables() -> GfTables {
    let mut exp = [0u8; 512];
    let mut log = [0u8; 256];
    let mut x: u16 = 1;
    let mut i = 0usize;
    while i < 255 {
        exp[i] = x as u8;
        exp[i + 255] = x as u8;
        log[x as usize] = i as u8;
        x <<= 1;
        if (x & 0x100) != 0 {
            x ^= 0x11d;
        }
        i += 1;
    }
    exp[510] = exp[255];
    exp[511] = exp[256];

    let mut inv = [0u8; 256];
    let mut a = 1usize;
    while a < 256 {
        inv[a] = exp[255 - (log[a] as usize)];
        a += 1;
    }

    let mut mul = [[0u8; 256]; 256];
    let mut r = 1usize;
    while r < 256 {
        let lr = log[r] as usize;
        let mut c = 1usize;
        while c < 256 {
            mul[r][c] = exp[lr + (log[c] as usize)];
            c += 1;
        }
        r += 1;
    }

    #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
    let (lo, hi) = {
        let mut lo = [[0u8; 16]; 256];
        let mut hi = [[0u8; 16]; 256];
        let mut coeff = 0usize;
        while coeff < 256 {
            let mut nib = 0usize;
            while nib < 16 {
                lo[coeff][nib] = mul[coeff][nib];
                hi[coeff][nib] = mul[coeff][nib << 4];
                nib += 1;
            }
            coeff += 1;
        }
        (lo, hi)
    };

    GfTables {
        inv,
        mul,
        #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
        lo,
        #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
        hi,
    }
}

static GF: GfTables = build_gf_tables();

#[inline]
fn gf_mul(a: u8, b: u8) -> u8 {
    GF.mul[a as usize][b as usize]
}

#[inline]
fn gf_inv(a: u8) -> u8 {
    GF.inv[a as usize]
}

/// Cauchy 生成矩阵元素 $C_{p, j} = (p \oplus (16 + j))^{-1}$，其中 $p \in 0..8, j \in 0..8$ 严格不相交。
#[inline]
fn cauchy_coeff(parity_row: usize, data_col: usize) -> u8 {
    debug_assert!(parity_row < MAX_M && data_col < MAX_K);
    gf_inv((parity_row as u8) ^ ((16 + data_col) as u8))
}

#[inline]
fn xor_slice_in_place(dst: &mut [u8], src: &[u8], n: usize) {
    #[cfg(target_arch = "aarch64")]
    {
        use core::arch::aarch64::{veorq_u8, vld1q_u8, vst1q_u8};
        let mut i = 0usize;
        let end = n & !15;
        unsafe {
            while i < end {
                let vd = vld1q_u8(dst.as_ptr().add(i));
                let vs = vld1q_u8(src.as_ptr().add(i));
                vst1q_u8(dst.as_mut_ptr().add(i), veorq_u8(vd, vs));
                i += 16;
            }
        }
        while i < n {
            dst[i] ^= src[i];
            i += 1;
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        use core::arch::x86_64::{__m128i, _mm_loadu_si128, _mm_storeu_si128, _mm_xor_si128};
        let mut i = 0usize;
        let end = n & !15;
        unsafe {
            while i < end {
                let vd = _mm_loadu_si128(dst.as_ptr().add(i) as *const __m128i);
                let vs = _mm_loadu_si128(src.as_ptr().add(i) as *const __m128i);
                _mm_storeu_si128(
                    dst.as_mut_ptr().add(i) as *mut __m128i,
                    _mm_xor_si128(vd, vs),
                );
                i += 16;
            }
        }
        while i < n {
            dst[i] ^= src[i];
            i += 1;
        }
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let mut i = 0usize;
        let end = n & !7;
        while i < end {
            let d = u64::from_ne_bytes([
                dst[i],
                dst[i + 1],
                dst[i + 2],
                dst[i + 3],
                dst[i + 4],
                dst[i + 5],
                dst[i + 6],
                dst[i + 7],
            ]);
            let s = u64::from_ne_bytes([
                src[i],
                src[i + 1],
                src[i + 2],
                src[i + 3],
                src[i + 4],
                src[i + 5],
                src[i + 6],
                src[i + 7],
            ]);
            dst[i..i + 8].copy_from_slice(&(d ^ s).to_ne_bytes());
            i += 8;
        }
        while i < n {
            dst[i] ^= src[i];
            i += 1;
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "ssse3")]
unsafe fn gf_mul_add_ssse3(dst: &mut [u8], src: &[u8], n: usize, coeff: u8) {
    use core::arch::x86_64::{
        __m128i, _mm_and_si128, _mm_loadu_si128, _mm_set1_epi8, _mm_shuffle_epi8, _mm_srli_epi16,
        _mm_storeu_si128, _mm_xor_si128,
    };
    let t_lo = _mm_loadu_si128(GF.lo[coeff as usize].as_ptr() as *const __m128i);
    let t_hi = _mm_loadu_si128(GF.hi[coeff as usize].as_ptr() as *const __m128i);
    let mask = _mm_set1_epi8(0x0f);
    let mut i = 0usize;
    let end = n & !15;
    while i < end {
        let vs = _mm_loadu_si128(src.as_ptr().add(i) as *const __m128i);
        let vd = _mm_loadu_si128(dst.as_ptr().add(i) as *const __m128i);
        let lo_nib = _mm_and_si128(vs, mask);
        let hi_nib = _mm_and_si128(_mm_srli_epi16::<4>(vs), mask);
        let prod = _mm_xor_si128(
            _mm_shuffle_epi8(t_lo, lo_nib),
            _mm_shuffle_epi8(t_hi, hi_nib),
        );
        _mm_storeu_si128(
            dst.as_mut_ptr().add(i) as *mut __m128i,
            _mm_xor_si128(vd, prod),
        );
        i += 16;
    }
    let row = &GF.mul[coeff as usize];
    while i < n {
        dst[i] ^= row[src[i] as usize];
        i += 1;
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "ssse3")]
unsafe fn gf_scale_ssse3(buf: &mut [u8], coeff: u8) {
    use core::arch::x86_64::{
        __m128i, _mm_and_si128, _mm_loadu_si128, _mm_set1_epi8, _mm_shuffle_epi8, _mm_srli_epi16,
        _mm_storeu_si128, _mm_xor_si128,
    };
    let n = buf.len();
    let t_lo = _mm_loadu_si128(GF.lo[coeff as usize].as_ptr() as *const __m128i);
    let t_hi = _mm_loadu_si128(GF.hi[coeff as usize].as_ptr() as *const __m128i);
    let mask = _mm_set1_epi8(0x0f);
    let mut i = 0usize;
    let end = n & !15;
    while i < end {
        let v = _mm_loadu_si128(buf.as_ptr().add(i) as *const __m128i);
        let lo_nib = _mm_and_si128(v, mask);
        let hi_nib = _mm_and_si128(_mm_srli_epi16::<4>(v), mask);
        let prod = _mm_xor_si128(
            _mm_shuffle_epi8(t_lo, lo_nib),
            _mm_shuffle_epi8(t_hi, hi_nib),
        );
        _mm_storeu_si128(buf.as_mut_ptr().add(i) as *mut __m128i, prod);
        i += 16;
    }
    let row = &GF.mul[coeff as usize];
    while i < n {
        buf[i] = row[buf[i] as usize];
        i += 1;
    }
}

#[inline]
fn gf_mul_add_slice(dst: &mut [u8], src: &[u8], coeff: u8) {
    if coeff == 0 || src.is_empty() {
        return;
    }
    let n = dst.len().min(src.len());
    if coeff == 1 {
        xor_slice_in_place(dst, src, n);
        return;
    }
    #[cfg(target_arch = "aarch64")]
    {
        use core::arch::aarch64::{
            vandq_u8, vdupq_n_u8, veorq_u8, vld1q_u8, vqtbl1q_u8, vshrq_n_u8, vst1q_u8,
        };
        let mut i = 0usize;
        let end = n & !15;
        unsafe {
            let t_lo = vld1q_u8(GF.lo[coeff as usize].as_ptr());
            let t_hi = vld1q_u8(GF.hi[coeff as usize].as_ptr());
            let mask = vdupq_n_u8(0x0f);
            while i < end {
                let vs = vld1q_u8(src.as_ptr().add(i));
                let vd = vld1q_u8(dst.as_ptr().add(i));
                let lo_nib = vandq_u8(vs, mask);
                let hi_nib = vshrq_n_u8::<4>(vs);
                let prod = veorq_u8(vqtbl1q_u8(t_lo, lo_nib), vqtbl1q_u8(t_hi, hi_nib));
                vst1q_u8(dst.as_mut_ptr().add(i), veorq_u8(vd, prod));
                i += 16;
            }
        }
        let row = &GF.mul[coeff as usize];
        while i < n {
            dst[i] ^= row[src[i] as usize];
            i += 1;
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        if std::is_x86_feature_detected!("ssse3") {
            unsafe { gf_mul_add_ssse3(dst, src, n, coeff) };
            return;
        }
        let row = &GF.mul[coeff as usize];
        for (d, &s) in dst[..n].iter_mut().zip(src[..n].iter()) {
            *d ^= row[s as usize];
        }
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let row = &GF.mul[coeff as usize];
        for (d, &s) in dst[..n].iter_mut().zip(src[..n].iter()) {
            *d ^= row[s as usize];
        }
    }
}

#[inline]
fn gf_scale_slice(buf: &mut [u8], coeff: u8) {
    if coeff == 1 {
        return;
    }
    if coeff == 0 {
        buf.fill(0);
        return;
    }
    #[cfg(target_arch = "aarch64")]
    {
        use core::arch::aarch64::{
            vandq_u8, vdupq_n_u8, veorq_u8, vld1q_u8, vqtbl1q_u8, vshrq_n_u8, vst1q_u8,
        };
        let n = buf.len();
        let mut i = 0usize;
        let end = n & !15;
        unsafe {
            let t_lo = vld1q_u8(GF.lo[coeff as usize].as_ptr());
            let t_hi = vld1q_u8(GF.hi[coeff as usize].as_ptr());
            let mask = vdupq_n_u8(0x0f);
            while i < end {
                let v = vld1q_u8(buf.as_ptr().add(i));
                let lo_nib = vandq_u8(v, mask);
                let hi_nib = vshrq_n_u8::<4>(v);
                let prod = veorq_u8(vqtbl1q_u8(t_lo, lo_nib), vqtbl1q_u8(t_hi, hi_nib));
                vst1q_u8(buf.as_mut_ptr().add(i), prod);
                i += 16;
            }
        }
        let row = &GF.mul[coeff as usize];
        while i < n {
            buf[i] = row[buf[i] as usize];
            i += 1;
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        if std::is_x86_feature_detected!("ssse3") {
            unsafe { gf_scale_ssse3(buf, coeff) };
            return;
        }
        let row = &GF.mul[coeff as usize];
        for b in buf.iter_mut() {
            *b = row[*b as usize];
        }
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let row = &GF.mul[coeff as usize];
        for b in buf.iter_mut() {
            *b = row[*b as usize];
        }
    }
}

/// 根据内层 QUIC `max_dgram` 计算单分片允许的最大原始数据分片字节数，确保校验分片绝不超限。
#[inline]
pub fn compute_max_fec_data_shard_len(max_dgram: usize) -> usize {
    max_dgram
        .saturating_sub(FEC_PARITY_HDR_LEN + PARITY_VLEN_HDR + 4)
        .clamp(256, 1046)
}

#[inline]
fn adaptive_partial_parity_count(k: usize, active_m: usize) -> usize {
    if k == 0 {
        return 0;
    }
    if active_m >= FULL_BLOCK_M {
        match k {
            1 => 5,
            2 => 5,
            3 => 6,
            4 => 7,
            _ => FULL_BLOCK_M,
        }
    } else if active_m >= 3 {
        k.min(active_m).max(2)
    } else {
        1
    }
}

struct StripeEncoder {
    active_block_id: u32,
    shard_bufs: [Vec<u8>; MAX_K],
    shard_count: usize,
    first_shard_at: Option<Instant>,
    staged_parities: VecDeque<Bytes>,
}

impl Default for StripeEncoder {
    fn default() -> Self {
        Self {
            active_block_id: 0,
            shard_bufs: std::array::from_fn(|_| Vec::new()),
            shard_count: 0,
            first_shard_at: None,
            staged_parities: VecDeque::with_capacity(MAX_M * 2),
        }
    }
}

struct SessionTxState {
    next_pkt_seq: u32,
    window_start: Instant,
    window_pkts: u32,
    prev_window_pkts: u32,
    last_active: Instant,
}

/// 发送端连接级双条带真交织 FEC 编码器（数据分片 0ms 流式直出，校验分片自适应 `(K, M)` + 交替编织出包）。
pub struct UdpFecSender {
    stripes: [StripeEncoder; STRIPE_COUNT],
    cur_stripe: usize,
    next_block_id: u32,
    sessions: HashMap<u32, SessionTxState>,
    tx_slab: BytesMut,
    scratch_env: Vec<u8>,
    active_k: usize,
    active_m: usize,
    last_obs_sent: u64,
    last_obs_lost: u64,
    clean_windows: u8,
    last_window_at: Option<Instant>,
    high_loss_hold_until: Option<Instant>,
    last_batch_had_interactive: bool,
    tail_hold_deadline: Option<Instant>,
}

impl Default for UdpFecSender {
    fn default() -> Self {
        Self::new()
    }
}

impl UdpFecSender {
    pub fn new() -> Self {
        Self {
            stripes: [StripeEncoder::default(), StripeEncoder::default()],
            cur_stripe: 0,
            next_block_id: 1,
            sessions: HashMap::new(),
            tx_slab: BytesMut::with_capacity(FEC_TX_SLAB_BYTES),
            scratch_env: Vec::with_capacity(2048),
            active_k: FULL_BLOCK_K,
            active_m: FULL_BLOCK_M,
            last_obs_sent: 0,
            last_obs_lost: 0,
            clean_windows: 0,
            last_window_at: None,
            high_loss_hold_until: None,
            last_batch_had_interactive: false,
            tail_hold_deadline: None,
        }
    }

    pub fn remove_session(&mut self, session_id: u32) {
        self.sessions.remove(&session_id);
    }

    /// 根据内层 QUIC 真实路径丢包统计与 RTT 动态调整 `(active_k, active_m)`：
    /// - 冷启动前 96 包及高丢包冷却期（`max(8 * rtt, 2s)`）内保持满档 `(K=5, M=8)`；
    /// - 窗口结算必须同时满足 `d_sent >= 64` 且经过至少 `clamp(2 * rtt, 20ms, 800ms)`，彻底消除高 BDP
    ///   长肥管道在 1 个 RTT 内因在途包 ACK 尚未返回（`d_lost == 0`）而误判零丢包降档的缺陷；
    /// - 一旦观测到新丢包立即无延迟上跳。
    pub fn observe_path_stats(
        &mut self,
        sent_pkts: u64,
        lost_pkts: u64,
        rtt: Duration,
        now: Instant,
    ) {
        if sent_pkts < self.last_obs_sent {
            self.active_k = FULL_BLOCK_K;
            self.active_m = FULL_BLOCK_M;
            self.last_obs_sent = sent_pkts;
            self.last_obs_lost = lost_pkts;
            self.clean_windows = 0;
            self.last_window_at = Some(now);
            self.high_loss_hold_until = None;
            return;
        }
        let window_start = *self.last_window_at.get_or_insert(now);
        let hold_dur = rtt
            .saturating_mul(8)
            .clamp(Duration::from_secs(2), Duration::from_secs(10));

        // 丢包立即反应（无需等待窗口期满）
        if lost_pkts > self.last_obs_lost {
            let new_lost = lost_pkts - self.last_obs_lost;
            let new_sent = sent_pkts.saturating_sub(self.last_obs_sent).max(1);
            self.clean_windows = 0;
            if sent_pkts < 96 || new_lost >= 2 || (new_lost * 1000) / new_sent >= 20 {
                self.active_k = FULL_BLOCK_K;
                self.active_m = FULL_BLOCK_M;
                self.high_loss_hold_until = Some(now + hold_dur);
            } else if self.active_m < 3 {
                self.active_k = 6;
                self.active_m = 3;
            }
        }

        let min_window_dur = rtt
            .saturating_mul(2)
            .clamp(Duration::from_millis(20), Duration::from_millis(800));
        if sent_pkts.saturating_sub(self.last_obs_sent) < 64
            || now.saturating_duration_since(window_start) < min_window_dur
        {
            return;
        }

        let d_sent = sent_pkts - self.last_obs_sent;
        let d_lost = lost_pkts.saturating_sub(self.last_obs_lost);
        self.last_obs_sent = sent_pkts;
        self.last_obs_lost = lost_pkts;
        self.last_window_at = Some(now);

        if sent_pkts < 96 {
            self.active_k = FULL_BLOCK_K;
            self.active_m = FULL_BLOCK_M;
            return;
        }
        if d_lost == 0 {
            if self.high_loss_hold_until.is_some_and(|dl| now < dl) {
                self.active_k = FULL_BLOCK_K;
                self.active_m = FULL_BLOCK_M;
                return;
            }
            self.high_loss_hold_until = None;
            self.clean_windows = self.clean_windows.saturating_add(1);
            if self.clean_windows >= 2 {
                self.active_k = 8;
                self.active_m = 1;
            } else {
                self.active_k = 6;
                self.active_m = 3;
            }
        } else {
            self.clean_windows = 0;
            let loss_permille = (d_lost * 1000) / d_sent;
            if loss_permille >= 20 || d_lost >= 2 {
                self.active_k = FULL_BLOCK_K;
                self.active_m = FULL_BLOCK_M;
                self.high_loss_hold_until = Some(now + hold_dur);
            } else {
                self.active_k = 6;
                self.active_m = 3;
            }
        }
    }

    fn alloc_block_id(&mut self) -> u32 {
        let id = self.next_block_id;
        self.next_block_id = self.next_block_id.wrapping_add(1);
        if self.next_block_id == 0 {
            self.next_block_id = 1;
        }
        id
    }

    fn alloc_seq_and_mirror(&mut self, session_id: u32, now: Instant) -> (u32, bool, bool) {
        if self.sessions.len() > 2048 {
            self.sessions.retain(|_, st| {
                now.saturating_duration_since(st.last_active) < Duration::from_secs(120)
            });
        }
        let st = self.sessions.entry(session_id).or_insert(SessionTxState {
            next_pkt_seq: 0,
            window_start: now,
            window_pkts: 0,
            prev_window_pkts: 0,
            last_active: now,
        });
        st.last_active = now;
        let elapsed = now.saturating_duration_since(st.window_start);
        if elapsed >= Duration::from_millis(100) {
            st.prev_window_pkts = if elapsed < Duration::from_millis(250) {
                st.window_pkts
            } else {
                0
            };
            st.window_start = now;
            st.window_pkts = 0;
        }
        st.window_pkts = st.window_pkts.saturating_add(1);
        let seq = st.next_pkt_seq;
        st.next_pkt_seq = st.next_pkt_seq.wrapping_add(1);
        let effective_pkts = st.window_pkts.max(st.prev_window_pkts);
        let immediate_thresh = if self.active_m >= FULL_BLOCK_M {
            HIGH_LOSS_IMMEDIATE_PKTS_PER_100MS
        } else {
            INTERACTIVE_IMMEDIATE_PKTS_PER_100MS
        };
        (
            seq,
            st.window_pkts <= STREAM_MIRROR_PKTS_PER_100MS,
            effective_pkts <= immediate_thresh,
        )
    }

    #[inline]
    fn ensure_tx_slab(&mut self, needed: usize) {
        if self.tx_slab.capacity() < needed {
            self.tx_slab.reserve(FEC_TX_SLAB_BYTES.max(needed));
        }
    }

    /// 将单个逻辑 UDP 数据报切分推入交替条带：数据分片立即流式写入 `out_dgrams`（0ms 延迟），
    /// 满 `active_k` 的条带自动生成 `active_m` 个校验分片并在双条带齐备时交替编织输出。
    pub fn push_udp_packet(
        &mut self,
        session_id: u32,
        addr: &TargetAddr,
        payload: &[u8],
        max_dgram: usize,
        now: Instant,
        out_dgrams: &mut Vec<Bytes>,
    ) -> Option<(u32, bool)> {
        if payload.len() > u16::MAX as usize {
            return None;
        }
        let max_shard_len = compute_max_fec_data_shard_len(max_dgram);
        let max_slice = max_shard_len.saturating_sub(DATA_SHARD_META_LEN).max(128);

        self.scratch_env.clear();
        addr.encode(&mut self.scratch_env);
        self.scratch_env.extend_from_slice(payload);
        let env_len = self.scratch_env.len();

        let frag_cnt = env_len.max(1).div_ceil(max_slice);
        if frag_cnt > 64 {
            return None;
        }

        let (pkt_seq, mirror, is_interactive) = self.alloc_seq_and_mirror(session_id, now);
        if is_interactive {
            self.last_batch_had_interactive = true;
        }
        let target_k = self.active_k.clamp(1, MAX_K);
        let target_m = self.active_m.clamp(1, MAX_M);

        for frag_idx in 0..frag_cnt {
            let start = frag_idx * max_slice;
            let end = ((frag_idx + 1) * max_slice).min(env_len);
            let slice_len = end - start;

            let s_idx = self.cur_stripe;
            self.cur_stripe = (self.cur_stripe + 1) % STRIPE_COUNT;
            if self.stripes[s_idx].shard_count == 0 {
                self.stripes[s_idx].active_block_id = self.alloc_block_id();
                self.stripes[s_idx].first_shard_at = Some(now);
            }
            let block_id = self.stripes[s_idx].active_block_id;
            let shard_idx = self.stripes[s_idx].shard_count;

            // 将逻辑分片写入条带预分配复用缓冲（零堆分配）
            let raw_len = DATA_SHARD_META_LEN + slice_len;
            {
                let raw_buf = &mut self.stripes[s_idx].shard_bufs[shard_idx];
                raw_buf.clear();
                raw_buf.reserve(raw_len);
                raw_buf.extend_from_slice(&session_id.to_be_bytes());
                raw_buf.extend_from_slice(&pkt_seq.to_be_bytes());
                raw_buf.push(frag_idx as u8);
                raw_buf.push(frag_cnt as u8);
                raw_buf.extend_from_slice(&self.scratch_env[start..end]);
            }

            // 立即流式输出数据分片至 64 KiB BytesMut Slab（条带 0 与条带 1 严格逐包交错！）
            let dgram_len = FEC_DATA_HDR_LEN + raw_len;
            self.ensure_tx_slab(dgram_len);
            self.tx_slab.extend_from_slice(&[FEC_DGRAM_MAGIC]);
            self.tx_slab.extend_from_slice(&block_id.to_be_bytes());
            self.tx_slab
                .extend_from_slice(&[FLAG_DATA_SHARD, shard_idx as u8]);
            self.tx_slab
                .extend_from_slice(&self.stripes[s_idx].shard_bufs[shard_idx]);
            out_dgrams.push(self.tx_slab.split().freeze());

            self.stripes[s_idx].shard_count += 1;
            if self.stripes[s_idx].shard_count >= target_k {
                self.stage_stripe_parities(s_idx, target_m);
            }
            // 一旦两条带均有待发校验分片，立即按 S0, S1, S0, S1... 交替编织刷出！
            self.braid_ready_parities(false, out_dgrams);
        }

        Some((pkt_seq, mirror))
    }

    /// 立即封口所有未满条带并交替编织刷出全部校验分片（`0.0ms` 驻留延迟）。
    pub fn flush_pending(&mut self, out_dgrams: &mut Vec<Bytes>) {
        let active_m = self.active_m;
        for s_idx in 0..STRIPE_COUNT {
            let k = self.stripes[s_idx].shard_count;
            if k > 0 {
                let m = adaptive_partial_parity_count(k, active_m);
                self.stage_stripe_parities(s_idx, m);
            }
        }
        self.braid_ready_parities(true, out_dgrams);
        self.tail_hold_deadline = None;
        self.last_batch_had_interactive = false;
    }

    /// 套接字读至 `WouldBlock` 时的智能收尾：
    /// - 交互式/低速/冷启动（`<= 160 pps`）：`0.0ms` 立即刷出全部尾块校验包；
    /// - 高速流式大包（`> 160 pps`，如 H3 QUIC）：数据分片已 0ms 直发，对未满条带保持最多 `0.75ms`
    ///   微聚合窗口，让下一批包填满整块 `(active_k, active_m)`，彻底消除 `k=1` 6x 校验包放大。
    pub fn finish_batch_on_would_block(&mut self, now: Instant, out_dgrams: &mut Vec<Bytes>) {
        self.braid_ready_parities(false, out_dgrams);
        let earliest = self
            .stripes
            .iter()
            .filter(|s| s.shard_count > 0)
            .filter_map(|s| s.first_shard_at)
            .min();
        let Some(first_at) = earliest else {
            self.braid_ready_parities(true, out_dgrams);
            self.tail_hold_deadline = None;
            self.last_batch_had_interactive = false;
            return;
        };
        let hold_dur = if self.active_m >= FULL_BLOCK_M {
            HIGH_LOSS_BULK_TAIL_HOLD
        } else {
            BULK_TAIL_HOLD
        };
        if self.last_batch_had_interactive || now.saturating_duration_since(first_at) >= hold_dur {
            self.flush_pending(out_dgrams);
        } else {
            self.tail_hold_deadline = Some(first_at + hold_dur);
        }
    }

    /// 到期刷出处于 `0.75ms` 微聚合等待中的尾块校验包（由事件循环在 `poll_transmit` 前调用）。
    pub fn flush_expired_tails(&mut self, now: Instant, out_dgrams: &mut Vec<Bytes>) {
        if let Some(dl) = self.tail_hold_deadline {
            if now >= dl {
                self.flush_pending(out_dgrams);
            }
        }
    }

    /// 返回微聚合尾块刷新的精确唤醒时刻，供 `FineTimer` 定时唤醒。
    #[inline]
    pub fn next_flush_deadline(&self) -> Option<Instant> {
        self.tail_hold_deadline
    }

    fn stage_stripe_parities(&mut self, s_idx: usize, m: usize) {
        let k = self.stripes[s_idx].shard_count;
        let block_id = self.stripes[s_idx].active_block_id;
        self.stripes[s_idx].shard_count = 0;
        self.stripes[s_idx].active_block_id = 0;
        self.stripes[s_idx].first_shard_at = None;
        if k == 0 || k > MAX_K {
            return;
        }
        let m = m.clamp(1, MAX_M);
        let max_raw_len = self.stripes[s_idx].shard_bufs[..k]
            .iter()
            .map(Vec::len)
            .max()
            .unwrap_or(0);
        let vlen = PARITY_VLEN_HDR + max_raw_len;
        let total_len = FEC_PARITY_HDR_LEN + vlen;

        for p in 0..m {
            self.ensure_tx_slab(total_len);
            self.tx_slab.resize(total_len, 0);
            self.tx_slab[0] = FEC_DGRAM_MAGIC;
            self.tx_slab[1..5].copy_from_slice(&block_id.to_be_bytes());
            self.tx_slab[5] = FLAG_PARITY_SHARD;
            self.tx_slab[6] = k as u8;
            self.tx_slab[7] = m as u8;
            self.tx_slab[8] = p as u8;
            let parity_buf = &mut self.tx_slab[FEC_PARITY_HDR_LEN..total_len];

            for j in 0..k {
                let raw = &self.stripes[s_idx].shard_bufs[j];
                let coeff = cauchy_coeff(p, j);
                let len_bytes = (raw.len() as u16).to_be_bytes();
                gf_mul_add_slice(&mut parity_buf[..2], &len_bytes, coeff);
                gf_mul_add_slice(&mut parity_buf[2..2 + raw.len()], raw, coeff);
            }
            let frozen = self.tx_slab.split().freeze();
            self.stripes[s_idx].staged_parities.push_back(frozen);
        }
    }

    fn braid_ready_parities(&mut self, force_all: bool, out_dgrams: &mut Vec<Bytes>) {
        while !self.stripes[0].staged_parities.is_empty()
            && !self.stripes[1].staged_parities.is_empty()
        {
            if let Some(p0) = self.stripes[0].staged_parities.pop_front() {
                out_dgrams.push(p0);
            }
            if let Some(p1) = self.stripes[1].staged_parities.pop_front() {
                out_dgrams.push(p1);
            }
        }
        let max_staged = self.active_m.max(1);
        if force_all
            || self.stripes[0].staged_parities.len() > max_staged
            || self.stripes[1].staged_parities.len() > max_staged
        {
            loop {
                let mut any = false;
                for s_idx in 0..STRIPE_COUNT {
                    if let Some(p) = self.stripes[s_idx].staged_parities.pop_front() {
                        out_dgrams.push(p);
                        any = true;
                    }
                }
                if !any {
                    break;
                }
            }
        }
    }
}

struct RxBlockSlot {
    block_id: u32,
    k: u8,
    m: u8,
    completed: bool,
    parity_vlen: usize,
    data_present: u8,
    parity_present: u8,
    data_bufs: [Vec<u8>; MAX_K],
    parity_bufs: [Vec<u8>; MAX_M],
}

impl Default for RxBlockSlot {
    fn default() -> Self {
        Self {
            block_id: 0,
            k: 0,
            m: 0,
            completed: false,
            parity_vlen: 0,
            data_present: 0,
            parity_present: 0,
            data_bufs: std::array::from_fn(|_| Vec::new()),
            parity_bufs: std::array::from_fn(|_| Vec::new()),
        }
    }
}

impl RxBlockSlot {
    #[inline]
    fn has_data(&self, idx: usize) -> bool {
        (self.data_present & (1u8 << idx)) != 0
    }

    #[inline]
    fn has_parity(&self, idx: usize) -> bool {
        (self.parity_present & (1u8 << idx)) != 0
    }

    /// 复用已分配的 `Vec<u8>` 容量，仅清零位图标记（消除每 128 块释放/重分配 16 个分片缓冲）。
    #[inline]
    fn reset(&mut self, block_id: u32) {
        self.block_id = block_id;
        self.k = 0;
        self.m = 0;
        self.completed = false;
        self.parity_vlen = 0;
        self.data_present = 0;
        self.parity_present = 0;
    }
}

struct FragEntry {
    created_at: Instant,
    frag_cnt: u8,
    got_cnt: u8,
    /// 快速路径内联槽位（1350B QUIC 报文固定 2 分片，100% 命中内联零堆分配）。
    inline_parts: [Option<Vec<u8>>; 4],
    overflow_parts: Option<Vec<Option<Vec<u8>>>>,
}

impl FragEntry {
    fn new(created_at: Instant, frag_cnt: u8) -> Self {
        let overflow_parts = if frag_cnt > 4 {
            Some(vec![None; frag_cnt as usize])
        } else {
            None
        };
        Self {
            created_at,
            frag_cnt,
            got_cnt: 0,
            inline_parts: [None, None, None, None],
            overflow_parts,
        }
    }

    #[inline]
    fn part_slot_mut(&mut self, idx: usize) -> &mut Option<Vec<u8>> {
        if let Some(ref mut ov) = self.overflow_parts {
            &mut ov[idx]
        } else {
            &mut self.inline_parts[idx]
        }
    }
}

/// 4096 包滑窗位图去重器（每会话仅 512B 内存，精准过滤 FEC 与 `STREAM_CMD_UDP` 备份双路重包）。
struct PktSeqDedup {
    initialized: bool,
    highest: u32,
    words: [u64; 64],
}

impl Default for PktSeqDedup {
    fn default() -> Self {
        Self {
            initialized: false,
            highest: 0,
            words: [0u64; 64],
        }
    }
}

impl PktSeqDedup {
    fn mark_if_new(&mut self, seq: u32) -> bool {
        if !self.initialized {
            self.initialized = true;
            self.highest = seq;
            self.words = [0u64; 64];
            self.words[0] = 1;
            return true;
        }
        let fwd = seq.wrapping_sub(self.highest);
        if fwd == 0 {
            return false;
        }
        if fwd < 0x8000_0000 {
            if fwd >= 4096 {
                self.words = [0u64; 64];
            } else {
                let word_shift = (fwd / 64) as usize;
                let bit_shift = fwd % 64;
                if word_shift > 0 {
                    for i in (word_shift..64).rev() {
                        self.words[i] = self.words[i - word_shift];
                    }
                    for i in 0..word_shift {
                        self.words[i] = 0;
                    }
                }
                if bit_shift > 0 {
                    for i in (1..64).rev() {
                        self.words[i] =
                            (self.words[i] << bit_shift) | (self.words[i - 1] >> (64 - bit_shift));
                    }
                    self.words[0] <<= bit_shift;
                }
            }
            self.words[0] |= 1;
            self.highest = seq;
            true
        } else {
            let back = self.highest.wrapping_sub(seq);
            if back >= 4096 {
                return false;
            }
            let idx = (back / 64) as usize;
            let mask = 1u64 << (back % 64);
            if (self.words[idx] & mask) != 0 {
                false
            } else {
                self.words[idx] |= mask;
                true
            }
        }
    }
}

struct SessionOrderState {
    dedup: PktSeqDedup,
    next_expected: Option<u32>,
    gap_since: Option<Instant>,
    buffered: BTreeMap<u32, (TargetAddr, Vec<u8>, Instant)>,
    last_active: Instant,
}

impl SessionOrderState {
    fn new(now: Instant) -> Self {
        Self {
            dedup: PktSeqDedup::default(),
            next_expected: None,
            gap_since: None,
            buffered: BTreeMap::new(),
            last_active: now,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliveredUdpPkt {
    pub session_id: u32,
    pub addr: TargetAddr,
    pub payload: Vec<u8>,
}

/// 接收端连接级 FEC 解码 + 分片重组 + `22ms` 保序去重器（带零分配缓冲复池与高斯消元 Scratch）。
pub struct UdpFecReceiver {
    ring: Vec<RxBlockSlot>,
    frags: HashMap<(u32, u32), FragEntry>,
    frag_fifo: VecDeque<(u32, u32, Instant)>,
    sessions: HashMap<u32, SessionOrderState>,
    rhs_scratch: [Vec<u8>; MAX_K],
    piv_scratch: Vec<u8>,
    reasm_scratch: Vec<u8>,
    buf_pool: Vec<Vec<u8>>,
}

impl Default for UdpFecReceiver {
    fn default() -> Self {
        Self::new()
    }
}

impl UdpFecReceiver {
    pub fn new() -> Self {
        let mut ring = Vec::with_capacity(RX_BLOCK_RING_SIZE);
        for _ in 0..RX_BLOCK_RING_SIZE {
            ring.push(RxBlockSlot::default());
        }
        Self {
            ring,
            frags: HashMap::new(),
            frag_fifo: VecDeque::new(),
            sessions: HashMap::new(),
            rhs_scratch: std::array::from_fn(|_| Vec::new()),
            piv_scratch: Vec::with_capacity(1200),
            reasm_scratch: Vec::with_capacity(2048),
            buf_pool: Vec::with_capacity(64),
        }
    }

    #[inline]
    fn take_buf_from(&mut self, src: &[u8]) -> Vec<u8> {
        let mut buf = self
            .buf_pool
            .pop()
            .unwrap_or_else(|| Vec::with_capacity(src.len().max(1536)));
        buf.clear();
        buf.extend_from_slice(src);
        buf
    }

    #[inline]
    fn return_buf(&mut self, mut buf: Vec<u8>) {
        if self.buf_pool.len() < MAX_RX_BUF_POOL && buf.capacity() <= MAX_POOLED_BUF_CAP {
            buf.clear();
            self.buf_pool.push(buf);
        }
    }

    fn recycle_frag_entry(&mut self, entry: FragEntry) {
        if let Some(ov) = entry.overflow_parts {
            for p in ov.into_iter().flatten() {
                self.return_buf(p);
            }
        } else {
            for p in entry.inline_parts.into_iter().flatten() {
                self.return_buf(p);
            }
        }
    }

    /// 消费端发完 `DeliveredUdpPkt` 后归还 `payload` 缓冲至复池，消除接收热路径逐包堆分配。
    pub fn recycle_delivered(&mut self, delivered: &mut Vec<DeliveredUdpPkt>) {
        for d in delivered.drain(..) {
            self.return_buf(d.payload);
        }
    }

    pub fn remove_session(&mut self, session_id: u32) {
        self.sessions.remove(&session_id);
    }

    fn ensure_slot(&mut self, block_id: u32) -> Option<usize> {
        if block_id == 0 {
            return None;
        }
        let slot_idx = (block_id as usize) % RX_BLOCK_RING_SIZE;
        if self.ring[slot_idx].block_id != block_id {
            let diff = block_id.wrapping_sub(self.ring[slot_idx].block_id);
            if self.ring[slot_idx].block_id != 0 && diff >= 0x8000_0000 {
                return None;
            }
            self.ring[slot_idx].reset(block_id);
        }
        Some(slot_idx)
    }

    /// 输入一个以 `FEC_DGRAM_MAGIC` 开头的内层 QUIC Datagram。
    pub fn on_fec_datagram(
        &mut self,
        raw: &[u8],
        now: Instant,
        out_delivered: &mut Vec<DeliveredUdpPkt>,
    ) {
        if raw.len() <= FEC_DATA_HDR_LEN || raw[0] != FEC_DGRAM_MAGIC {
            return;
        }
        let block_id = u32::from_be_bytes([raw[1], raw[2], raw[3], raw[4]]);
        let kind = raw[5];

        match kind {
            FLAG_DATA_SHARD => {
                let shard_idx = raw[6] as usize;
                let body = &raw[FEC_DATA_HDR_LEN..];
                if shard_idx >= MAX_K {
                    return;
                }
                let Some(slot_idx) = self.ensure_slot(block_id) else {
                    return;
                };
                if !self.ring[slot_idx].has_data(shard_idx) {
                    let buf = &mut self.ring[slot_idx].data_bufs[shard_idx];
                    buf.clear();
                    buf.extend_from_slice(body);
                    self.ring[slot_idx].data_present |= 1u8 << shard_idx;
                    self.on_raw_data_shard(body, now, out_delivered);
                }
                self.try_reconstruct_slot(slot_idx, now, out_delivered);
            }
            FLAG_PARITY_SHARD => {
                if raw.len() < FEC_PARITY_HDR_LEN + PARITY_VLEN_HDR {
                    return;
                }
                let k = raw[6] as usize;
                let m = raw[7] as usize;
                let p_idx = raw[8] as usize;
                let body = &raw[FEC_PARITY_HDR_LEN..];
                if k == 0 || k > MAX_K || m == 0 || m > MAX_M || p_idx >= m {
                    return;
                }
                let Some(slot_idx) = self.ensure_slot(block_id) else {
                    return;
                };
                if self.ring[slot_idx].completed {
                    return;
                }
                if self.ring[slot_idx].k == 0 {
                    self.ring[slot_idx].k = k as u8;
                    self.ring[slot_idx].m = m as u8;
                    self.ring[slot_idx].parity_vlen = body.len();
                } else if self.ring[slot_idx].k != k as u8
                    || self.ring[slot_idx].m != m as u8
                    || self.ring[slot_idx].parity_vlen != body.len()
                {
                    return;
                }
                if !self.ring[slot_idx].has_parity(p_idx) {
                    let buf = &mut self.ring[slot_idx].parity_bufs[p_idx];
                    buf.clear();
                    buf.extend_from_slice(body);
                    self.ring[slot_idx].parity_present |= 1u8 << p_idx;
                }
                self.try_reconstruct_slot(slot_idx, now, out_delivered);
            }
            _ => {}
        }
    }

    fn try_reconstruct_slot(
        &mut self,
        slot_idx: usize,
        now: Instant,
        out_delivered: &mut Vec<DeliveredUdpPkt>,
    ) {
        if self.ring[slot_idx].completed || self.ring[slot_idx].k == 0 {
            return;
        }
        let k = self.ring[slot_idx].k as usize;
        let m = self.ring[slot_idx].m as usize;

        let mut missing_data = [0usize; MAX_K];
        let mut n_missing = 0usize;
        for j in 0..k {
            if !self.ring[slot_idx].has_data(j) {
                missing_data[n_missing] = j;
                n_missing += 1;
            }
        }
        if n_missing == 0 {
            self.ring[slot_idx].completed = true;
            return;
        }

        let mut used_parities = [0usize; MAX_K];
        let mut n_par = 0usize;
        for p in 0..m {
            if self.ring[slot_idx].has_parity(p) {
                used_parities[n_par] = p;
                n_par += 1;
                if n_par == n_missing {
                    break;
                }
            }
        }
        if n_par < n_missing {
            return;
        }

        self.ring[slot_idx].completed = true;
        let vlen = self.ring[slot_idx].parity_vlen;
        if vlen < PARITY_VLEN_HDR {
            return;
        }
        let max_raw_len = vlen - PARITY_VLEN_HDR;

        // 借用解耦：以零堆分配方式移出预分配 rhs_scratch，消元并交付后完整归还容量
        let mut rhs = std::mem::replace(&mut self.rhs_scratch, std::array::from_fn(|_| Vec::new()));
        let mut mat = [[0u8; MAX_K]; MAX_K];

        let mut invalid = false;
        {
            let slot = &self.ring[slot_idx];
            for eq in 0..n_missing {
                let p = used_parities[eq];
                let row_rhs = &mut rhs[eq];
                row_rhs.clear();
                row_rhs.extend_from_slice(&slot.parity_bufs[p]);
                for j in 0..k {
                    if slot.has_data(j) {
                        let known_raw = &slot.data_bufs[j];
                        if known_raw.len() > max_raw_len {
                            invalid = true;
                            break;
                        }
                        let coeff = cauchy_coeff(p, j);
                        let len_be = (known_raw.len() as u16).to_be_bytes();
                        gf_mul_add_slice(&mut row_rhs[..2], &len_be, coeff);
                        gf_mul_add_slice(&mut row_rhs[2..2 + known_raw.len()], known_raw, coeff);
                    }
                }
                if invalid {
                    break;
                }
                for col in 0..n_missing {
                    mat[eq][col] = cauchy_coeff(p, missing_data[col]);
                }
            }
        }
        if invalid {
            self.rhs_scratch = rhs;
            return;
        }

        for piv in 0..n_missing {
            let mut swap_r = piv;
            while swap_r < n_missing && mat[swap_r][piv] == 0 {
                swap_r += 1;
            }
            if swap_r == n_missing {
                self.rhs_scratch = rhs;
                return;
            }
            if swap_r != piv {
                mat.swap(piv, swap_r);
                rhs.swap(piv, swap_r);
            }
            let inv_diag = gf_inv(mat[piv][piv]);
            for c in piv..n_missing {
                mat[piv][c] = gf_mul(mat[piv][c], inv_diag);
            }
            gf_scale_slice(&mut rhs[piv], inv_diag);

            self.piv_scratch.clear();
            self.piv_scratch.extend_from_slice(&rhs[piv]);
            for r in 0..n_missing {
                if r != piv && mat[r][piv] != 0 {
                    let factor = mat[r][piv];
                    for c in piv..n_missing {
                        mat[r][c] ^= gf_mul(factor, mat[piv][c]);
                    }
                    gf_mul_add_slice(&mut rhs[r], &self.piv_scratch, factor);
                }
            }
        }

        for eq in 0..n_missing {
            let vbuf = &rhs[eq];
            let raw_len = u16::from_be_bytes([vbuf[0], vbuf[1]]) as usize;
            if raw_len <= max_raw_len {
                self.on_raw_data_shard(&vbuf[2..2 + raw_len], now, out_delivered);
            }
        }
        self.rhs_scratch = rhs;
    }

    fn on_raw_data_shard(
        &mut self,
        shard: &[u8],
        now: Instant,
        out_delivered: &mut Vec<DeliveredUdpPkt>,
    ) {
        if shard.len() < DATA_SHARD_META_LEN {
            return;
        }
        let session_id = u32::from_be_bytes([shard[0], shard[1], shard[2], shard[3]]);
        let pkt_seq = u32::from_be_bytes([shard[4], shard[5], shard[6], shard[7]]);
        let frag_idx = shard[8];
        let frag_cnt = shard[9];
        let slice = &shard[DATA_SHARD_META_LEN..];

        if frag_cnt == 0 || frag_cnt > 64 || frag_idx >= frag_cnt {
            return;
        }

        if frag_cnt == 1 {
            if let Ok(Some((addr, alen))) = TargetAddr::decode(slice) {
                let pay = self.take_buf_from(&slice[alen..]);
                self.accept_logical_pkt(session_id, pkt_seq, addr, pay, now, out_delivered);
            }
            return;
        }

        // O(1) 摊还清理过期分片并归池缓冲
        while let Some(&(old_sid, old_seq, ts)) = self.frag_fifo.front() {
            if self.frags.len() <= MAX_PKT_FRAG_ENTRIES
                && now.saturating_duration_since(ts) <= PKT_FRAG_TTL
            {
                break;
            }
            self.frag_fifo.pop_front();
            if self
                .frags
                .get(&(old_sid, old_seq))
                .is_some_and(|e| e.created_at == ts)
            {
                if let Some(old_entry) = self.frags.remove(&(old_sid, old_seq)) {
                    self.recycle_frag_entry(old_entry);
                }
            }
        }

        let key = (session_id, pkt_seq);
        let needs_store = match self.frags.get(&key) {
            Some(e) if e.frag_cnt != frag_cnt => {
                if let Some(bad) = self.frags.remove(&key) {
                    self.recycle_frag_entry(bad);
                }
                return;
            }
            Some(e) => {
                if let Some(ref ov) = e.overflow_parts {
                    ov[frag_idx as usize].is_none()
                } else {
                    e.inline_parts[frag_idx as usize].is_none()
                }
            }
            None => true,
        };
        let frag_buf = if needs_store {
            Some(self.take_buf_from(slice))
        } else {
            None
        };
        let entry = self.frags.entry(key).or_insert_with(|| {
            self.frag_fifo.push_back((session_id, pkt_seq, now));
            FragEntry::new(now, frag_cnt)
        });
        if let Some(buf) = frag_buf {
            let slot = entry.part_slot_mut(frag_idx as usize);
            if slot.is_none() {
                *slot = Some(buf);
                entry.got_cnt += 1;
            } else {
                self.return_buf(buf);
                return;
            }
        }
        if entry.got_cnt == entry.frag_cnt {
            let mut completed = self.frags.remove(&key).unwrap();
            self.reasm_scratch.clear();
            if let Some(ref mut ov) = completed.overflow_parts {
                for p in ov.iter_mut() {
                    if let Some(v) = p.take() {
                        self.reasm_scratch.extend_from_slice(&v);
                        self.return_buf(v);
                    }
                }
            } else {
                for p in completed.inline_parts.iter_mut() {
                    if let Some(v) = p.take() {
                        self.reasm_scratch.extend_from_slice(&v);
                        self.return_buf(v);
                    }
                }
            }
            let decoded = TargetAddr::decode(&self.reasm_scratch).ok().flatten();
            if let Some((addr, alen)) = decoded {
                let mut pay = self.buf_pool.pop().unwrap_or_else(|| {
                    Vec::with_capacity(self.reasm_scratch.len().saturating_sub(alen).max(1536))
                });
                pay.clear();
                pay.extend_from_slice(&self.reasm_scratch[alen..]);
                self.accept_logical_pkt(session_id, pkt_seq, addr, pay, now, out_delivered);
            }
        }
    }

    /// 统一接收来自 0-RTT FEC 或 `STREAM_CMD_UDP` 兜底流的逻辑包，执行 4096 包去重与 `22ms` 微乱序保序投递。
    pub fn accept_logical_pkt(
        &mut self,
        session_id: u32,
        pkt_seq: u32,
        addr: TargetAddr,
        payload: Vec<u8>,
        now: Instant,
        out_delivered: &mut Vec<DeliveredUdpPkt>,
    ) {
        if self.sessions.len() > 2048 {
            self.sessions.retain(|_, s| {
                now.saturating_duration_since(s.last_active) < Duration::from_secs(120)
            });
        }
        let st = self
            .sessions
            .entry(session_id)
            .or_insert_with(|| SessionOrderState::new(now));
        st.last_active = now;

        // 1) 去重：若另一通道（FEC 或 Stream）已先投递该包，则静默归池忽略
        if !st.dedup.mark_if_new(pkt_seq) {
            self.return_buf(payload);
            return;
        }

        let Some(exp) = st.next_expected else {
            st.next_expected = Some(pkt_seq.wrapping_add(1));
            out_delivered.push(DeliveredUdpPkt {
                session_id,
                addr,
                payload,
            });
            return;
        };

        let diff = pkt_seq.wrapping_sub(exp);
        if diff == 0 {
            // 严格按序命中最常见快路径：0.0ms 立即投递并顺带刷出连续后继
            out_delivered.push(DeliveredUdpPkt {
                session_id,
                addr,
                payload,
            });
            let mut cur = exp.wrapping_add(1);
            while let Some((b_addr, b_pay, _)) = st.buffered.remove(&cur) {
                out_delivered.push(DeliveredUdpPkt {
                    session_id,
                    addr: b_addr,
                    payload: b_pay,
                });
                cur = cur.wrapping_add(1);
            }
            st.next_expected = Some(cur);
            st.gap_since = st.buffered.values().map(|(_, _, t)| *t).min();
        } else if diff < 2048 {
            // 超前到达（等待前序包 FEC 恢复或外层乱序归位）
            st.buffered.insert(pkt_seq, (addr, payload, now));
            if st.gap_since.is_none() {
                st.gap_since = Some(now);
            }
            // 容量保护：若超前缓冲满 256 包，立即推进释放最旧段
            while st.buffered.len() > MAX_ORDER_QUEUE_PKTS {
                Self::advance_to_first_buffered(session_id, st, out_delivered);
            }
        } else {
            // 超过保序窗口后经 STREAM_CMD_UDP 迟到补齐的包：直接补投确保 100% 零丢包
            out_delivered.push(DeliveredUdpPkt {
                session_id,
                addr,
                payload,
            });
        }
    }

    fn advance_to_first_buffered(
        session_id: u32,
        st: &mut SessionOrderState,
        out_delivered: &mut Vec<DeliveredUdpPkt>,
    ) {
        let Some(&first_seq) = st.buffered.keys().next() else {
            st.gap_since = None;
            return;
        };
        let mut cur = first_seq;
        while let Some((b_addr, b_pay, _)) = st.buffered.remove(&cur) {
            out_delivered.push(DeliveredUdpPkt {
                session_id,
                addr: b_addr,
                payload: b_pay,
            });
            cur = cur.wrapping_add(1);
        }
        st.next_expected = Some(cur);
        st.gap_since = st.buffered.values().map(|(_, _, t)| *t).min();
    }

    /// 推进所有已达 `22ms` 保序等待上限的会话，确保交互尾延迟绝不被空洞阻塞。
    pub fn drain_expired_reorders(
        &mut self,
        now: Instant,
        out_delivered: &mut Vec<DeliveredUdpPkt>,
    ) {
        for (&session_id, st) in &mut self.sessions {
            while let Some(since) = st.gap_since {
                if now.saturating_duration_since(since) < FEC_REORDER_HOLD {
                    break;
                }
                Self::advance_to_first_buffered(session_id, st, out_delivered);
            }
        }
    }

    /// 返回最近的 `22ms` 保序刷新截止时刻，供 `mio::Poll` / `FineTimer` 精准唤醒。
    pub fn next_reorder_deadline(&self) -> Option<Instant> {
        self.sessions
            .values()
            .filter_map(|st| st.gap_since.map(|t| t + FEC_REORDER_HOLD))
            .min()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn test_gf_simd_matches_scalar_all_coeffs_and_alignments() {
        let lengths = [0usize, 1, 3, 7, 15, 16, 17, 31, 32, 63, 257, 1058];
        for &len in &lengths {
            let src_raw: Vec<u8> = (0..len + 5).map(|i| ((i * 73 + 19) & 0xFF) as u8).collect();
            let dst_init: Vec<u8> = (0..len + 5).map(|i| ((i * 41 + 97) & 0xFF) as u8).collect();

            for offset in 0..=3usize {
                let src = &src_raw[offset..offset + len];
                for coeff in 0..=255u8 {
                    // 1) gf_mul_add_slice
                    let mut simd_dst = dst_init[offset..offset + len].to_vec();
                    let mut ref_dst = simd_dst.clone();
                    gf_mul_add_slice(&mut simd_dst, src, coeff);
                    let row = &GF.mul[coeff as usize];
                    for (d, &s) in ref_dst.iter_mut().zip(src.iter()) {
                        *d ^= row[s as usize];
                    }
                    assert_eq!(
                        simd_dst, ref_dst,
                        "gf_mul_add_slice mismatch len={} off={} coeff={}",
                        len, offset, coeff
                    );

                    // 2) gf_scale_slice
                    let mut simd_scale = src.to_vec();
                    let mut ref_scale = src.to_vec();
                    gf_scale_slice(&mut simd_scale, coeff);
                    for b in &mut ref_scale {
                        *b = row[*b as usize];
                    }
                    assert_eq!(
                        simd_scale, ref_scale,
                        "gf_scale_slice mismatch len={} off={} coeff={}",
                        len, offset, coeff
                    );
                }
            }
        }
    }

    #[test]
    fn test_cauchy_fec_recovers_arbitrary_losses_and_variable_lengths() {
        let now = Instant::now();
        let mut tx = UdpFecSender::new();
        let mut rx = UdpFecReceiver::new();
        let dst = TargetAddr::V4(Ipv4Addr::new(8, 8, 8, 8), 443);

        // 构造 9 个长度迥异的包（含 1B、52B DNS、1350B QUIC 大包分片）并丢弃连续 12 个外层分片
        let sizes = [1usize, 52, 333, 999, 1350, 777, 64, 1350, 1200];
        let mut dgrams = Vec::new();
        let mut expected = Vec::new();
        for (idx, &sz) in sizes.iter().enumerate() {
            let pay: Vec<u8> = (0..sz)
                .map(|b| ((b * 37 + idx * 13) & 0xFF) as u8)
                .collect();
            expected.push(pay.clone());
            tx.push_udp_packet(7, &dst, &pay, 1081, now, &mut dgrams)
                .unwrap();
        }
        tx.flush_pending(&mut dgrams);

        // 模拟连续 12 个外层报文被路由器尾丢弃黑洞吞噬！
        let mut delivered = Vec::new();
        for (i, dg) in dgrams.iter().enumerate() {
            if (2..14).contains(&i) {
                continue;
            }
            rx.on_fec_datagram(dg, now, &mut delivered);
        }
        rx.drain_expired_reorders(now + Duration::from_millis(25), &mut delivered);

        assert_eq!(
            delivered.len(),
            expected.len(),
            "2-stripe FEC must absorb 12 consecutive dropped outer packets with 0 loss"
        );
        for (got, exp) in delivered.iter().zip(expected.iter()) {
            assert_eq!(got.session_id, 7);
            assert_eq!(got.addr, dst);
            assert_eq!(&got.payload, exp);
        }
    }

    #[test]
    fn test_fec_adaptive_km_clean_to_loss_escalation() {
        let t0 = Instant::now();
        // 1) 高 BDP 跨洋路径（160ms RTT）：1 RTT 内突发 256 包且 ACK 尚未返回（lost=0）时严禁误降档
        let mut tx_wan = UdpFecSender::new();
        tx_wan.observe_path_stats(64, 0, Duration::from_millis(160), t0);
        tx_wan.observe_path_stats(
            128,
            0,
            Duration::from_millis(160),
            t0 + Duration::from_millis(2),
        );
        tx_wan.observe_path_stats(
            256,
            0,
            Duration::from_millis(160),
            t0 + Duration::from_millis(5),
        );
        assert_eq!(
            (tx_wan.active_k, tx_wan.active_m),
            (5, 8),
            "high-BDP in-flight burst before 2*RTT must never falsely downgrade FEC"
        );

        // 2) 低时延洁净链路（1ms RTT，20ms 最小结算窗）：冷启动后连续两个零丢包窗口平滑降至 (8, 1)
        let mut tx = UdpFecSender::new();
        assert_eq!((tx.active_k, tx.active_m), (5, 8));
        let lan_rtt = Duration::from_millis(1);
        tx.observe_path_stats(0, 0, lan_rtt, t0);
        tx.observe_path_stats(64, 0, lan_rtt, t0 + Duration::from_millis(25));
        assert_eq!((tx.active_k, tx.active_m), (5, 8));
        tx.observe_path_stats(128, 0, lan_rtt, t0 + Duration::from_millis(50));
        assert_eq!((tx.active_k, tx.active_m), (6, 3));
        tx.observe_path_stats(192, 0, lan_rtt, t0 + Duration::from_millis(75));
        assert_eq!((tx.active_k, tx.active_m), (8, 1));

        // 3) 一旦出现 3 包突发丢包立即回跳满档 (5, 8)，且在 2s 冷却期内保持锁定不被短时零丢包误降
        let loss_at = t0 + Duration::from_millis(80);
        tx.observe_path_stats(200, 3, lan_rtt, loss_at);
        assert_eq!((tx.active_k, tx.active_m), (5, 8));
        tx.observe_path_stats(280, 3, lan_rtt, loss_at + Duration::from_millis(500));
        assert_eq!(
            (tx.active_k, tx.active_m),
            (5, 8),
            "high-loss cooldown hold must lock (5, 8) for >= 2s"
        );
        // 超过 2s 持续零丢包冷却期后才允许重新试探降档至 (6, 3)
        tx.observe_path_stats(360, 3, lan_rtt, loss_at + Duration::from_millis(2500));
        assert_eq!((tx.active_k, tx.active_m), (6, 3));
        // 再次触发丢包回到满档 (5, 8) 测试高丢包爬坡直刷
        tx.observe_path_stats(370, 6, lan_rtt, loss_at + Duration::from_millis(2510));
        assert_eq!((tx.active_k, tx.active_m), (5, 8));

        // 高丢包满档 (5, 8) 下，前 24 包（交互与 Cubic 慢启动初期）在 WouldBlock 时仍保持 0.0ms 即刷
        let now = Instant::now();
        let dst = TargetAddr::V4(Ipv4Addr::new(1, 1, 1, 1), 443);
        let mut out = Vec::new();
        for _ in 0..24 {
            out.clear();
            tx.push_udp_packet(42, &dst, &[0xABu8; 256], 1058, now, &mut out);
            tx.finish_batch_on_would_block(now, &mut out);
            assert!(
                tx.next_flush_deadline().is_none(),
                "high-loss slow-start ramp-up must flush parities immediately without tail hold"
            );
            assert!(
                out.len() > 1,
                "high-loss slow-start packet must immediately emit parity shards"
            );
        }

        // 单条带满块且另一条带为空时，finish_batch_on_would_block 不得滞留 staged_parities
        let mut tx_single = UdpFecSender::new();
        tx_single.active_k = 1;
        tx_single.active_m = 2;
        out.clear();
        tx_single.push_udp_packet(9, &dst, &[0x55u8; 64], 1058, now, &mut out);
        assert_eq!(
            out.len(),
            1,
            "single full stripe stages parities awaiting peer stripe before WouldBlock"
        );
        tx_single.finish_batch_on_would_block(now, &mut out);
        assert_eq!(
            out.len(),
            3,
            "finish_batch_on_would_block must drain completed single-stripe staged_parities"
        );
        assert!(tx_single.stripes[0].staged_parities.is_empty());
        assert!(tx_single.stripes[1].staged_parities.is_empty());
    }

    #[test]
    fn test_fec_reorder_hold_and_stream_dedup_zero_duplicates() {
        let t0 = Instant::now();
        let mut rx = UdpFecReceiver::new();
        let dst = TargetAddr::V4(Ipv4Addr::new(1, 1, 1, 1), 53);
        let mut out = Vec::new();

        // seq=0 立即 0ms 投递
        rx.accept_logical_pkt(1, 0, dst.clone(), vec![10], t0, &mut out);
        assert_eq!(out.len(), 1);

        // seq=2 先于 seq=1 到达 -> 暂存等待最多 22ms
        rx.accept_logical_pkt(
            1,
            2,
            dst.clone(),
            vec![12],
            t0 + Duration::from_millis(1),
            &mut out,
        );
        assert_eq!(out.len(), 1);

        // 3ms 后 FEC 恢复出 seq=1 -> 立即按严格顺序 [1, 2] 一次性刷出！
        rx.accept_logical_pkt(
            1,
            1,
            dst.clone(),
            vec![11],
            t0 + Duration::from_millis(4),
            &mut out,
        );
        assert_eq!(out.len(), 3);
        assert_eq!(out[1].payload, vec![11]);
        assert_eq!(out[2].payload, vec![12]);

        // 160ms 后 STREAM_CMD_UDP 备份流迟到送来重复的 seq=0, 1, 2 -> 100% 被去重拦截！
        for s in 0..=2 {
            rx.accept_logical_pkt(
                1,
                s,
                dst.clone(),
                vec![99],
                t0 + Duration::from_millis(165),
                &mut out,
            );
        }
        assert_eq!(
            out.len(),
            3,
            "duplicate backup packets must be 100% suppressed"
        );
    }
}
