//! L3 声明式受管伴生进程监督器（零 Shell、零任意参数注入）。
//!
//! 用于在内置 `proxy` 与外置 `server/bypass + Hysteria2`（或 `client + hy2_client`）之间
//! 实现 0 断流跨代理栈热切换：
//! - 二进制路径、固定参数与本地探活端口 100% 由节点只读本地配置声明；
//! - 控制面仅允许通过枚举槽位名触发 `prepare_slot` / `commit_slot` / `abort_slot` / `park_all`；
//! - 严禁调用 `/bin/sh -c` 或拼接任何网络传入的参数字符串；
//! - 故障注入防护：伴生进程启动即崩或假死不回包时立即判定 `prepare` 失败并清理子进程，触发 2PC `ABORT`。

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// 单个受管伴生槽位的只读静态声明（源自节点本地只读配置）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompanionSpec {
    pub name: String,
    pub bin: String,
    pub args: Vec<String>,
    /// 可选本地探活地址（例如 `127.0.0.1:29541`）。
    pub probe_addr: Option<SocketAddr>,
    /// 若为 `true`，探活不仅验证 TCP 连通，还验证真实 SOCKS5 握手（`05 01 00 -> 05 00`）。
    pub probe_socks5: bool,
    /// 启动就绪等待超时（毫秒，默认 5000ms）。
    pub startup_timeout_ms: u64,
    /// 切走后保留旧伴生进程供存量连接平滑排空的最长宽限秒数（默认 60s）。
    pub grace_secs: u64,
}

impl CompanionSpec {
    pub fn startup_timeout(&self) -> Duration {
        let ms = if self.startup_timeout_ms == 0 {
            5_000
        } else {
            self.startup_timeout_ms.clamp(200, 30_000)
        };
        Duration::from_millis(ms)
    }

    pub fn grace_duration(&self) -> Duration {
        let secs = if self.grace_secs == 0 {
            60
        } else {
            self.grace_secs.clamp(1, 300)
        };
        Duration::from_secs(secs)
    }
}

struct ManagedChild {
    id: u64,
    spec: CompanionSpec,
    child: Child,
}

impl ManagedChild {
    fn is_exited(&mut self) -> Option<String> {
        match self.child.try_wait() {
            Ok(Some(status)) => Some(format!("exited early with {}", status)),
            Ok(None) => None,
            Err(e) => Some(format!("try_wait error: {}", e)),
        }
    }

    fn terminate(&mut self) {
        #[cfg(unix)]
        {
            let pid = self.child.id() as libc::pid_t;
            if pid > 0 {
                // SAFETY: sending SIGTERM to our direct child process PID.
                unsafe {
                    let _ = libc::kill(pid, libc::SIGTERM);
                }
            }
            let deadline = Instant::now() + Duration::from_millis(500);
            while Instant::now() < deadline {
                if matches!(self.child.try_wait(), Ok(Some(_))) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct DrainingChild {
    managed: ManagedChild,
    deadline: Instant,
}

/// 节点级受管伴生进程监督器（负责预热探活、原子切换、排空回收与防僵尸清理）。
pub struct CompanionSupervisor {
    next_id: u64,
    active: Option<ManagedChild>,
    staged: HashMap<u64, ManagedChild>,
    draining: Vec<DrainingChild>,
}

impl Default for CompanionSupervisor {
    fn default() -> Self {
        Self::new()
    }
}

impl CompanionSupervisor {
    pub fn new() -> Self {
        Self {
            next_id: 1,
            active: None,
            staged: HashMap::new(),
            draining: Vec::new(),
        }
    }

    /// 预热指定伴生槽位：直接 `exec` 静态声明的二进制（零 Shell），验证进程存活且本地探活通过。
    /// 若进程崩溃或探活超时，自动回收子进程并返回错误，确保 2PC 精准 `ABORT`。
    pub fn prepare_slot(&mut self, spec: &CompanionSpec) -> Result<u64, String> {
        if spec.bin.trim().is_empty() {
            return Err(format!("companion '{}': empty binary path", spec.name));
        }
        let child = Command::new(&spec.bin)
            .args(&spec.args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| {
                format!(
                    "companion '{}' spawn '{}' failed: {}",
                    spec.name, spec.bin, e
                )
            })?;

        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        let mut managed = ManagedChild {
            id,
            spec: spec.clone(),
            child,
        };

        let deadline = Instant::now() + spec.startup_timeout();
        if let Some(probe_addr) = spec.probe_addr {
            loop {
                if let Some(reason) = managed.is_exited() {
                    managed.terminate();
                    return Err(format!("companion '{}' {}", spec.name, reason));
                }
                let probe_res = if spec.probe_socks5 {
                    probe_local_socks5(probe_addr, Duration::from_millis(250))
                } else {
                    probe_local_tcp(probe_addr, Duration::from_millis(250))
                };
                if probe_res.is_ok() {
                    break;
                }
                if Instant::now() >= deadline {
                    managed.terminate();
                    return Err(format!(
                        "companion '{}' readiness probe {} timed out ({}ms): {}",
                        spec.name,
                        probe_addr,
                        spec.startup_timeout().as_millis(),
                        probe_res.unwrap_err()
                    ));
                }
                std::thread::sleep(Duration::from_millis(30));
            }
        } else {
            // 无探活端口时短暂观察 120ms，快速捕获启动即崩（如配置语法错）
            let check_until = (Instant::now() + Duration::from_millis(120)).min(deadline);
            while Instant::now() < check_until {
                if let Some(reason) = managed.is_exited() {
                    managed.terminate();
                    return Err(format!("companion '{}' {}", spec.name, reason));
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        }

        self.staged.insert(id, managed);
        Ok(id)
    }

    /// 原子提升预热槽位为活跃伴生进程；原活跃伴生进程移入排空队列，待存量连接排空后再回收。
    pub fn commit_slot(
        &mut self,
        slot_id: u64,
        drain_override: Option<Duration>,
    ) -> Result<(), String> {
        let Some(mut staged) = self.staged.remove(&slot_id) else {
            return Err(format!("companion staged slot {} not found", slot_id));
        };
        if let Some(reason) = staged.is_exited() {
            staged.terminate();
            return Err(format!(
                "companion '{}' died before commit: {}",
                staged.spec.name, reason
            ));
        }
        if let Some(old) = self.active.replace(staged) {
            let grace = drain_override.unwrap_or_else(|| old.spec.grace_duration());
            self.draining.push(DrainingChild {
                managed: old,
                deadline: Instant::now() + grace,
            });
        }
        Ok(())
    }

    /// 切往无需伴生进程的模式（如外置 Hy2 -> 内置 `proxy`）：将原活跃伴生移入排空队列。
    pub fn park_active(&mut self, drain_override: Option<Duration>) {
        if let Some(old) = self.active.take() {
            let grace = drain_override.unwrap_or_else(|| old.spec.grace_duration());
            self.draining.push(DrainingChild {
                managed: old,
                deadline: Instant::now() + grace,
            });
        }
    }

    /// 2PC `ABORT`：立即终止并清理指定预热伴生进程，绝不影响当前活跃伴生进程。
    pub fn abort_slot(&mut self, slot_id: u64) {
        if let Some(mut m) = self.staged.remove(&slot_id) {
            m.terminate();
        }
    }

    /// 清理所有已超时或已自然退出的排空伴生进程；若 `force_all` 为 `true`（如旧连接已归零），立即回收。
    pub fn gc_draining(&mut self, force_all: bool) {
        let now = Instant::now();
        let mut keep = Vec::with_capacity(self.draining.len());
        for mut d in self.draining.drain(..) {
            if force_all || now >= d.deadline || d.managed.is_exited().is_some() {
                d.managed.terminate();
            } else {
                keep.push(d);
            }
        }
        self.draining = keep;
    }

    /// 检查当前活跃伴生进程是否仍在运行。
    pub fn active_status(&mut self) -> Option<(u64, String, bool)> {
        let m = self.active.as_mut()?;
        let alive = m.is_exited().is_none();
        Some((m.id, m.spec.name.clone(), alive))
    }

    #[cfg(test)]
    pub fn draining_count(&self) -> usize {
        self.draining.len()
    }

    pub fn shutdown_all(&mut self) {
        if let Some(mut a) = self.active.take() {
            a.terminate();
        }
        for (_, mut s) in self.staged.drain() {
            s.terminate();
        }
        for mut d in self.draining.drain(..) {
            d.managed.terminate();
        }
    }
}

impl Drop for CompanionSupervisor {
    fn drop(&mut self) {
        self.shutdown_all();
    }
}

/// 验证本地 TCP 监听端口可达。
pub fn probe_local_tcp(addr: SocketAddr, timeout: Duration) -> Result<Duration, String> {
    let t0 = Instant::now();
    let _stream = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|e| format!("tcp connect {}: {}", addr, e))?;
    Ok(t0.elapsed())
}

/// 验证本地 SOCKS5 入口完成标准无认证问候握手（`05 01 00 -> 05 00`）。
pub fn probe_local_socks5(addr: SocketAddr, timeout: Duration) -> Result<Duration, String> {
    let t0 = Instant::now();
    let mut stream = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|e| format!("socks5 connect {}: {}", addr, e))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let _ = stream.set_nodelay(true);
    stream
        .write_all(&[0x05, 0x01, 0x00])
        .map_err(|e| format!("socks5 write greeting: {}", e))?;
    let mut resp = [0u8; 2];
    stream
        .read_exact(&mut resp)
        .map_err(|e| format!("socks5 read greeting: {}", e))?;
    if resp != [0x05, 0x00] {
        return Err(format!(
            "unexpected socks5 greeting reply: {:02x} {:02x}",
            resp[0], resp[1]
        ));
    }
    Ok(t0.elapsed())
}
