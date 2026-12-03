//! 零默认开销进程资源与可选堆分配探针（`getrusage` + `--features perf-alloc`）。
//!
//! - 默认发布构建不启用 `perf-alloc`，`#[global_allocator]` 不编译，对生产二进制零运行时开销；
//! - 启用 `--features perf-alloc`（且目标具备 64 位原生原子指令）时，以无锁 `AtomicU64` 精确统计
//!   稳态堆分配次数、累计分配字节、当前活跃字节与峰值活跃堆内存。

#[cfg(all(feature = "perf-alloc", target_has_atomic = "64"))]
use std::alloc::{GlobalAlloc, Layout, System};
#[cfg(all(feature = "perf-alloc", target_has_atomic = "64"))]
use std::sync::atomic::{AtomicU64, Ordering};

/// 单次进程堆分配统计快照。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AllocSnapshot {
    pub tracked: bool,
    pub alloc_calls: u64,
    pub dealloc_calls: u64,
    pub realloc_calls: u64,
    pub alloc_bytes: u64,
    pub live_bytes: u64,
    pub peak_live_bytes: u64,
}

/// 进程级 OS `getrusage(RUSAGE_SELF)` + 可选堆分配统计快照。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProcessPerfSnapshot {
    pub user_us: u64,
    pub sys_us: u64,
    pub max_rss_kib: u64,
    pub nvcsw: u64,
    pub nivcsw: u64,
    pub alloc: AllocSnapshot,
}

#[cfg(all(feature = "perf-alloc", target_has_atomic = "64"))]
mod tracking {
    use super::*;

    static ALLOC_CALLS: AtomicU64 = AtomicU64::new(0);
    static DEALLOC_CALLS: AtomicU64 = AtomicU64::new(0);
    static REALLOC_CALLS: AtomicU64 = AtomicU64::new(0);
    static ALLOC_BYTES: AtomicU64 = AtomicU64::new(0);
    static LIVE_BYTES: AtomicU64 = AtomicU64::new(0);
    static PEAK_LIVE_BYTES: AtomicU64 = AtomicU64::new(0);

    #[inline]
    fn record_live_add(delta: u64) {
        let prev = LIVE_BYTES.fetch_add(delta, Ordering::Relaxed);
        let cur = prev.wrapping_add(delta);
        PEAK_LIVE_BYTES.fetch_max(cur, Ordering::Relaxed);
    }

    #[inline]
    fn record_live_sub(delta: u64) {
        let _ = LIVE_BYTES.try_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
            Some(cur.saturating_sub(delta))
        });
    }

    /// 无锁全局堆分配计数器（仅在 `--features perf-alloc` 且 64 位原子目标上安装）。
    pub struct TrackingAllocator;

    unsafe impl GlobalAlloc for TrackingAllocator {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            let ptr = unsafe { System.alloc(layout) };
            if !ptr.is_null() {
                let sz = layout.size() as u64;
                ALLOC_CALLS.fetch_add(1, Ordering::Relaxed);
                ALLOC_BYTES.fetch_add(sz, Ordering::Relaxed);
                record_live_add(sz);
            }
            ptr
        }

        unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
            let ptr = unsafe { System.alloc_zeroed(layout) };
            if !ptr.is_null() {
                let sz = layout.size() as u64;
                ALLOC_CALLS.fetch_add(1, Ordering::Relaxed);
                ALLOC_BYTES.fetch_add(sz, Ordering::Relaxed);
                record_live_add(sz);
            }
            ptr
        }

        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            unsafe { System.dealloc(ptr, layout) };
            DEALLOC_CALLS.fetch_add(1, Ordering::Relaxed);
            record_live_sub(layout.size() as u64);
        }

        unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
            let new_ptr = unsafe { System.realloc(ptr, layout, new_size) };
            if !new_ptr.is_null() {
                REALLOC_CALLS.fetch_add(1, Ordering::Relaxed);
                let old_sz = layout.size() as u64;
                let new_sz = new_size as u64;
                if new_sz > old_sz {
                    let diff = new_sz - old_sz;
                    ALLOC_BYTES.fetch_add(diff, Ordering::Relaxed);
                    record_live_add(diff);
                } else if old_sz > new_sz {
                    record_live_sub(old_sz - new_sz);
                }
            }
            new_ptr
        }
    }

    pub fn reset_peak_live_bytes() {
        let cur = LIVE_BYTES.load(Ordering::Relaxed);
        PEAK_LIVE_BYTES.store(cur, Ordering::Relaxed);
    }

    pub fn alloc_snapshot() -> AllocSnapshot {
        AllocSnapshot {
            tracked: true,
            alloc_calls: ALLOC_CALLS.load(Ordering::Relaxed),
            dealloc_calls: DEALLOC_CALLS.load(Ordering::Relaxed),
            realloc_calls: REALLOC_CALLS.load(Ordering::Relaxed),
            alloc_bytes: ALLOC_BYTES.load(Ordering::Relaxed),
            live_bytes: LIVE_BYTES.load(Ordering::Relaxed),
            peak_live_bytes: PEAK_LIVE_BYTES.load(Ordering::Relaxed),
        }
    }
}

#[cfg(all(feature = "perf-alloc", target_has_atomic = "64"))]
pub use tracking::{alloc_snapshot, reset_peak_live_bytes, TrackingAllocator};

#[cfg(not(all(feature = "perf-alloc", target_has_atomic = "64")))]
#[cfg_attr(not(unix), allow(dead_code))]
pub fn reset_peak_live_bytes() {}

#[cfg(not(all(feature = "perf-alloc", target_has_atomic = "64")))]
#[cfg_attr(not(unix), allow(dead_code))]
pub fn alloc_snapshot() -> AllocSnapshot {
    AllocSnapshot::default()
}

/// 采集当前进程 `getrusage(RUSAGE_SELF)` 与可选堆分配快照。
#[cfg_attr(not(unix), allow(dead_code))]
pub fn process_rusage_snapshot(reset_alloc_peak: bool) -> ProcessPerfSnapshot {
    if reset_alloc_peak {
        reset_peak_live_bytes();
    }
    let alloc = alloc_snapshot();

    #[cfg(unix)]
    {
        let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut ru) };
        if rc == 0 {
            let user_us = ((ru.ru_utime.tv_sec as i64).max(0) as u64)
                .saturating_mul(1_000_000)
                .saturating_add((ru.ru_utime.tv_usec as i64).max(0) as u64);
            let sys_us = ((ru.ru_stime.tv_sec as i64).max(0) as u64)
                .saturating_mul(1_000_000)
                .saturating_add((ru.ru_stime.tv_usec as i64).max(0) as u64);
            let raw_rss = (ru.ru_maxrss as i64).max(0) as u64;
            #[cfg(target_vendor = "apple")]
            let max_rss_kib = raw_rss / 1024;
            #[cfg(not(target_vendor = "apple"))]
            let max_rss_kib = raw_rss;
            let nvcsw = (ru.ru_nvcsw as i64).max(0) as u64;
            let nivcsw = (ru.ru_nivcsw as i64).max(0) as u64;
            return ProcessPerfSnapshot {
                user_us,
                sys_us,
                max_rss_kib,
                nvcsw,
                nivcsw,
                alloc,
            };
        }
    }

    ProcessPerfSnapshot {
        user_us: 0,
        sys_us: 0,
        max_rss_kib: 0,
        nvcsw: 0,
        nivcsw: 0,
        alloc,
    }
}

impl ProcessPerfSnapshot {
    /// 编码为本地 `ctl.sock` 单行 `OK key=val ...` 响应。
    #[cfg_attr(not(unix), allow(dead_code))]
    pub fn encode_kv_line(&self) -> String {
        format!(
            "OK user_us={} sys_us={} max_rss_kib={} nvcsw={} nivcsw={} alloc_tracked={} alloc_calls={} dealloc_calls={} realloc_calls={} alloc_bytes={} live_bytes={} peak_live_bytes={}\n",
            self.user_us,
            self.sys_us,
            self.max_rss_kib,
            self.nvcsw,
            self.nivcsw,
            u8::from(self.alloc.tracked),
            self.alloc.alloc_calls,
            self.alloc.dealloc_calls,
            self.alloc.realloc_calls,
            self.alloc.alloc_bytes,
            self.alloc.live_bytes,
            self.alloc.peak_live_bytes,
        )
    }

    /// 解析 `ctl.sock` 返回的 `OK user_us=...` 快照行。
    #[cfg_attr(not(all(unix, feature = "embedded-proxy")), allow(dead_code))]
    pub fn parse_kv_line(line: &str) -> Result<Self, String> {
        let trimmed = line.trim();
        let rest = trimmed
            .strip_prefix("OK ")
            .ok_or_else(|| format!("unexpected RUSAGE reply: '{}'", trimmed))?;
        let mut snap = Self::default();
        for tok in rest.split_whitespace() {
            let Some((k, v)) = tok.split_once('=') else {
                continue;
            };
            let val: u64 = v
                .parse()
                .map_err(|_| format!("invalid RUSAGE numeric value '{}' for '{}'", v, k))?;
            match k {
                "user_us" => snap.user_us = val,
                "sys_us" => snap.sys_us = val,
                "max_rss_kib" => snap.max_rss_kib = val,
                "nvcsw" => snap.nvcsw = val,
                "nivcsw" => snap.nivcsw = val,
                "alloc_tracked" => snap.alloc.tracked = val != 0,
                "alloc_calls" => snap.alloc.alloc_calls = val,
                "dealloc_calls" => snap.alloc.dealloc_calls = val,
                "realloc_calls" => snap.alloc.realloc_calls = val,
                "alloc_bytes" => snap.alloc.alloc_bytes = val,
                "live_bytes" => snap.alloc.live_bytes = val,
                "peak_live_bytes" => snap.alloc.peak_live_bytes = val,
                _ => {}
            }
        }
        Ok(snap)
    }
}
