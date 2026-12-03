//! 永久锚定本地代理门面（Immutable Local Proxy Facade，默认 `127.0.0.1:19548`）。
//!
//! 设计目标：
//! - **监听套接字终身钉死**：本地透明代理客户端 永远只指向这一个固定本地端口，任意跨节点、
//!   跨协议栈（内置 `proxy --client` <-> `client + hy2_client` <-> `proxy --client --reverse`）
//!   切换均无需重载上层代理客户端；
//! - **连接级平滑排空（0 RST）**：每次切换仅原子翻转新连接指向的 `(gen_id, backend_addr)`；
//!   旧代际上已建立的活跃 TCP 流与 SOCKS5 UDP ASSOCIATE 控制连接继续全双工转发直至自然 EOF
//!   或达到 `drain_timeout` 上限；
//! - **微秒级非阻塞零拷贝开销**：单线程 `mio::Poll` 驱动 + `TCP_NODELAY`，本地回环附加延迟 `<20μs`。

use crate::constants::{
    enable_tcp_keepalive, is_transient_socket_err, set_sock_buffers_clamped,
    PortableAtomicU64 as AtomicU64, SOCK_BUF_4MIB,
};
use mio::net::{TcpListener, TcpStream};
use mio::{Events, Interest, Poll, Token, Waker};
use std::collections::{HashMap, VecDeque};
use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const ACCEPT_TOK: Token = Token(0);
const WAKE_TOK: Token = Token(1);
const CONN_TOK_BASE: usize = 16;
const IO_BUF_CAP: usize = 64 * 1024;
const MAX_PENDING_BUF: usize = 256 * 1024;
const MAX_FACADE_PAIRS: usize = 4096;
const BACKEND_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug)]
enum FacadeCmd {
    SwitchBackend {
        gen_id: u64,
        backend_addr: SocketAddr,
    },
    ForceDropGen {
        gen_id: u64,
    },
    Shutdown,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Side {
    Client,
    Backend,
}

struct BridgePair {
    gen_id: u64,
    client_tok: Token,
    backend_tok: Token,
    client: TcpStream,
    backend: TcpStream,
    client_interest: Option<Interest>,
    backend_interest: Option<Interest>,
    client_read_paused: bool,
    backend_read_paused: bool,
    c2b: VecDeque<u8>,
    b2c: VecDeque<u8>,
    client_eof: bool,
    backend_eof: bool,
    client_write_shut: bool,
    backend_write_shut: bool,
    backend_connected: bool,
    created_at: Instant,
}

/// 对外暴露的线程安全门面控制句柄。
pub struct LocalProxyFacade {
    listen_addr: SocketAddr,
    #[cfg_attr(not(test), allow(dead_code))]
    active_gen: Arc<AtomicU64>,
    gen_counts: Arc<Mutex<HashMap<u64, usize>>>,
    cmd_tx: Sender<FacadeCmd>,
    waker: Arc<Waker>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl LocalProxyFacade {
    /// 启动永久锚定本地代理门面，立即绑定 `listen_addr`（支持 `:0` 自动分配端口用于测试）。
    pub fn start(
        listen_addr: SocketAddr,
        initial_gen: u64,
        initial_backend: Option<SocketAddr>,
    ) -> std::io::Result<Self> {
        let mut listener = TcpListener::bind(listen_addr)?;
        let actual_addr = listener.local_addr()?;
        let poll = Poll::new()?;
        poll.registry()
            .register(&mut listener, ACCEPT_TOK, Interest::READABLE)?;
        let waker = Arc::new(Waker::new(poll.registry(), WAKE_TOK)?);
        let (cmd_tx, cmd_rx) = mpsc::channel();
        let active_gen = Arc::new(AtomicU64::new(initial_gen));
        let gen_counts = Arc::new(Mutex::new(HashMap::new()));
        let stop = Arc::new(AtomicBool::new(false));

        let active_gen_bg = Arc::clone(&active_gen);
        let gen_counts_bg = Arc::clone(&gen_counts);
        let stop_bg = Arc::clone(&stop);

        let handle = thread::Builder::new()
            .name("cloak-facade".to_string())
            .spawn(move || {
                run_facade_loop(
                    poll,
                    listener,
                    initial_gen,
                    initial_backend,
                    cmd_rx,
                    active_gen_bg,
                    gen_counts_bg,
                    stop_bg,
                );
            })?;

        Ok(Self {
            listen_addr: actual_addr,
            active_gen,
            gen_counts,
            cmd_tx,
            waker,
            stop,
            handle: Some(handle),
        })
    }

    #[inline]
    pub fn listen_addr(&self) -> SocketAddr {
        self.listen_addr
    }

    #[inline]
    #[cfg(test)]
    pub fn active_gen(&self) -> u64 {
        self.active_gen.load(Ordering::Acquire)
    }

    /// 原子翻转新连接路由至新代际后端；所有旧代际存量连接继续 0 RST 平滑排空。
    pub fn switch_backend(&self, gen_id: u64, backend_addr: SocketAddr) -> Result<(), String> {
        self.cmd_tx
            .send(FacadeCmd::SwitchBackend {
                gen_id,
                backend_addr,
            })
            .map_err(|_| "local proxy facade stopped".to_string())?;
        let _ = self.waker.wake();
        Ok(())
    }

    /// 当某旧代际达到最长排空宽限（例如 60s）时，强制关闭残留超时连接以释放后端进程。
    pub fn force_drop_gen(&self, gen_id: u64) {
        let _ = self.cmd_tx.send(FacadeCmd::ForceDropGen { gen_id });
        let _ = self.waker.wake();
    }

    /// 查询指定代际当前尚未自然关闭的活跃连接数（归零即表示排空完成）。
    pub fn active_conns_for_gen(&self, gen_id: u64) -> usize {
        self.gen_counts
            .lock()
            .ok()
            .and_then(|m| m.get(&gen_id).copied())
            .unwrap_or(0)
    }

    pub fn total_active_conns(&self) -> usize {
        self.gen_counts
            .lock()
            .ok()
            .map(|m| m.values().sum())
            .unwrap_or(0)
    }

    /// 阻塞等待指定旧代际排空归零，或在超时后返回残留连接数。
    #[cfg(test)]
    pub fn wait_gen_drained(&self, gen_id: u64, timeout: Duration) -> usize {
        let deadline = Instant::now() + timeout;
        loop {
            let rem = self.active_conns_for_gen(gen_id);
            if rem == 0 || Instant::now() >= deadline {
                return rem;
            }
            thread::sleep(Duration::from_millis(25));
        }
    }

    pub fn shutdown(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = self.cmd_tx.send(FacadeCmd::Shutdown);
        let _ = self.waker.wake();
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for LocalProxyFacade {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[allow(clippy::too_many_arguments)]
fn run_facade_loop(
    mut poll: Poll,
    listener: TcpListener,
    initial_gen: u64,
    initial_backend: Option<SocketAddr>,
    cmd_rx: Receiver<FacadeCmd>,
    active_gen: Arc<AtomicU64>,
    gen_counts: Arc<Mutex<HashMap<u64, usize>>>,
    stop: Arc<AtomicBool>,
) {
    let mut cur_gen = initial_gen;
    let mut cur_backend = initial_backend;
    let mut pairs: HashMap<u64, BridgePair> = HashMap::new();
    let mut tok_to_pair: HashMap<Token, (u64, Side)> = HashMap::new();
    let mut next_pair_id: u64 = 1;
    let mut next_tok: usize = CONN_TOK_BASE;
    let mut events = Events::with_capacity(256);
    let mut scratch = vec![0u8; IO_BUF_CAP];
    let mut dirty_pairs: Vec<u64> = Vec::with_capacity(64);
    let mut last_sweep = Instant::now();

    let sync_counts = |pairs: &HashMap<u64, BridgePair>,
                       counts: &Arc<Mutex<HashMap<u64, usize>>>| {
        if let Ok(mut guard) = counts.lock() {
            guard.clear();
            for p in pairs.values() {
                *guard.entry(p.gen_id).or_insert(0) += 1;
            }
        }
    };

    loop {
        if stop.load(Ordering::Acquire) {
            break;
        }
        if let Err(e) = poll.poll(&mut events, Some(Duration::from_millis(200))) {
            if e.kind() == ErrorKind::Interrupted {
                continue;
            }
            break;
        }

        let mut need_cmd_drain = false;
        let mut need_accept = false;
        dirty_pairs.clear();

        for ev in events.iter() {
            match ev.token() {
                ACCEPT_TOK => need_accept = true,
                WAKE_TOK => need_cmd_drain = true,
                tok => {
                    if let Some(&(pid, side)) = tok_to_pair.get(&tok) {
                        if let Some(pair) = pairs.get_mut(&pid) {
                            handle_pair_event(
                                pair,
                                side,
                                ev.is_readable(),
                                ev.is_writable(),
                                &mut scratch,
                            );
                            dirty_pairs.push(pid);
                        }
                    }
                }
            }
        }

        if need_cmd_drain {
            while let Ok(cmd) = cmd_rx.try_recv() {
                match cmd {
                    FacadeCmd::SwitchBackend {
                        gen_id,
                        backend_addr,
                    } => {
                        cur_gen = gen_id;
                        cur_backend = Some(backend_addr);
                        active_gen.store(gen_id, Ordering::Release);
                    }
                    FacadeCmd::ForceDropGen { gen_id } => {
                        let victim_ids: Vec<u64> = pairs
                            .iter()
                            .filter(|(_, p)| p.gen_id == gen_id)
                            .map(|(&id, _)| id)
                            .collect();
                        for pid in victim_ids {
                            remove_pair(&poll, pid, &mut pairs, &mut tok_to_pair);
                        }
                        sync_counts(&pairs, &gen_counts);
                    }
                    FacadeCmd::Shutdown => {
                        stop.store(true, Ordering::Release);
                        break;
                    }
                }
            }
        }
        if stop.load(Ordering::Acquire) {
            break;
        }

        if need_accept {
            let mut accepted_any = false;
            let mut transient_errs = 0u8;
            loop {
                match listener.accept() {
                    Ok((mut client_stream, _)) => {
                        transient_errs = 0;
                        let Some(backend_addr) = cur_backend else {
                            drop(client_stream);
                            continue;
                        };
                        if pairs.len() >= MAX_FACADE_PAIRS {
                            drop(client_stream);
                            continue;
                        }
                        let _ = client_stream.set_nodelay(true);
                        enable_tcp_keepalive(&client_stream);
                        set_sock_buffers_clamped(
                            &socket2::SockRef::from(&client_stream),
                            SOCK_BUF_4MIB,
                        );
                        let Ok(mut backend_stream) = TcpStream::connect(backend_addr) else {
                            drop(client_stream);
                            continue;
                        };
                        let _ = backend_stream.set_nodelay(true);
                        enable_tcp_keepalive(&backend_stream);
                        set_sock_buffers_clamped(
                            &socket2::SockRef::from(&backend_stream),
                            SOCK_BUF_4MIB,
                        );

                        let c_tok = alloc_tok(&mut next_tok, &tok_to_pair);
                        let b_tok = alloc_tok(&mut next_tok, &tok_to_pair);
                        if poll
                            .registry()
                            .register(&mut client_stream, c_tok, Interest::READABLE)
                            .is_err()
                        {
                            continue;
                        }
                        if poll
                            .registry()
                            .register(
                                &mut backend_stream,
                                b_tok,
                                Interest::READABLE | Interest::WRITABLE,
                            )
                            .is_err()
                        {
                            let _ = poll.registry().deregister(&mut client_stream);
                            continue;
                        }

                        let pid = next_pair_id;
                        next_pair_id = next_pair_id.wrapping_add(1).max(1);
                        tok_to_pair.insert(c_tok, (pid, Side::Client));
                        tok_to_pair.insert(b_tok, (pid, Side::Backend));
                        pairs.insert(
                            pid,
                            BridgePair {
                                gen_id: cur_gen,
                                client_tok: c_tok,
                                backend_tok: b_tok,
                                client: client_stream,
                                backend: backend_stream,
                                client_interest: Some(Interest::READABLE),
                                backend_interest: Some(Interest::READABLE | Interest::WRITABLE),
                                client_read_paused: false,
                                backend_read_paused: false,
                                c2b: VecDeque::new(),
                                b2c: VecDeque::new(),
                                client_eof: false,
                                backend_eof: false,
                                client_write_shut: false,
                                backend_write_shut: false,
                                backend_connected: false,
                                created_at: Instant::now(),
                            },
                        );
                        accepted_any = true;
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(e) if is_transient_socket_err(&e) && transient_errs < 64 => {
                        transient_errs += 1;
                        continue;
                    }
                    Err(_) => break,
                }
            }
            if accepted_any {
                sync_counts(&pairs, &gen_counts);
            }
        }

        if !dirty_pairs.is_empty() {
            dirty_pairs.sort_unstable();
            dirty_pairs.dedup();
            let mut removed_any = false;
            for pid in dirty_pairs.drain(..) {
                let should_drop = if let Some(pair) = pairs.get_mut(&pid) {
                    refresh_pair_interests(&poll, pair)
                } else {
                    false
                };
                if should_drop {
                    remove_pair(&poll, pid, &mut pairs, &mut tok_to_pair);
                    removed_any = true;
                }
            }
            if removed_any {
                sync_counts(&pairs, &gen_counts);
            }
        }

        let now = Instant::now();
        if now.duration_since(last_sweep) >= Duration::from_millis(500) {
            last_sweep = now;
            let stale_ids: Vec<u64> = pairs
                .iter()
                .filter(|(_, p)| {
                    !p.backend_connected
                        && now.duration_since(p.created_at) >= BACKEND_CONNECT_TIMEOUT
                })
                .map(|(&pid, _)| pid)
                .collect();
            if !stale_ids.is_empty() {
                for pid in stale_ids {
                    remove_pair(&poll, pid, &mut pairs, &mut tok_to_pair);
                }
                sync_counts(&pairs, &gen_counts);
            }
        }
    }

    let all_ids: Vec<u64> = pairs.keys().copied().collect();
    for pid in all_ids {
        remove_pair(&poll, pid, &mut pairs, &mut tok_to_pair);
    }
    sync_counts(&pairs, &gen_counts);
}

fn alloc_tok(next_tok: &mut usize, map: &HashMap<Token, (u64, Side)>) -> Token {
    loop {
        let id = *next_tok;
        *next_tok = if id >= usize::MAX - 8 {
            CONN_TOK_BASE
        } else {
            id + 1
        };
        let t = Token(id);
        if !map.contains_key(&t) {
            return t;
        }
    }
}

fn remove_pair(
    poll: &Poll,
    pid: u64,
    pairs: &mut HashMap<u64, BridgePair>,
    tok_to_pair: &mut HashMap<Token, (u64, Side)>,
) {
    if let Some(mut p) = pairs.remove(&pid) {
        tok_to_pair.remove(&p.client_tok);
        tok_to_pair.remove(&p.backend_tok);
        let _ = poll.registry().deregister(&mut p.client);
        let _ = poll.registry().deregister(&mut p.backend);
    }
}

fn flush_pending_queue(
    src_q: &mut VecDeque<u8>,
    dst: &mut TcpStream,
    dst_eof: &mut bool,
    fatal: &mut bool,
) {
    while !src_q.is_empty() {
        let (s1, _) = src_q.as_slices();
        if s1.is_empty() {
            src_q.make_contiguous();
            continue;
        }
        match dst.write(s1) {
            Ok(0) => {
                *dst_eof = true;
                src_q.clear();
                break;
            }
            Ok(n) => {
                src_q.drain(..n);
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == ErrorKind::WouldBlock => break,
            Err(_) => {
                *fatal = true;
                break;
            }
        }
    }
}

fn handle_pair_event(
    pair: &mut BridgePair,
    side: Side,
    readable: bool,
    writable: bool,
    scratch: &mut [u8],
) {
    if side == Side::Backend && !pair.backend_connected && (writable || readable) {
        match pair.backend.take_error() {
            Ok(None) => pair.backend_connected = true,
            _ => {
                pair.client_eof = true;
                pair.backend_eof = true;
                pair.c2b.clear();
                pair.b2c.clear();
                return;
            }
        }
    }

    // 0) 优先排空既有积压队列，使直通快路径在队列腾空后立即零拷贝生效
    let mut fatal = false;
    if pair.backend_connected && !pair.c2b.is_empty() {
        flush_pending_queue(
            &mut pair.c2b,
            &mut pair.backend,
            &mut pair.backend_eof,
            &mut fatal,
        );
        if fatal {
            pair.client_eof = true;
            pair.backend_eof = true;
            pair.c2b.clear();
            pair.b2c.clear();
            return;
        }
    }
    if !pair.b2c.is_empty() {
        flush_pending_queue(
            &mut pair.b2c,
            &mut pair.client,
            &mut pair.client_eof,
            &mut fatal,
        );
        if fatal {
            pair.client_eof = true;
            pair.backend_eof = true;
            pair.c2b.clear();
            pair.b2c.clear();
            return;
        }
    }

    // 1) Read from client -> 优先零队列直写 backend（未写完再落盘 c2b；严格读尽直至 WouldBlock 或上限以保 EPOLLET）
    if side == Side::Client && readable && !pair.client_eof {
        if pair.c2b.len() >= MAX_PENDING_BUF {
            pair.client_read_paused = true;
        } else {
            loop {
                let room = MAX_PENDING_BUF.saturating_sub(pair.c2b.len());
                if room == 0 {
                    pair.client_read_paused = true;
                    break;
                }
                let cap = room.min(scratch.len());
                match pair.client.read(&mut scratch[..cap]) {
                    Ok(0) => {
                        pair.client_eof = true;
                        pair.client_read_paused = false;
                        break;
                    }
                    Ok(n) => {
                        if pair.backend_connected && pair.c2b.is_empty() && !pair.backend_eof {
                            let mut written = 0usize;
                            while written < n {
                                match pair.backend.write(&scratch[written..n]) {
                                    Ok(0) => {
                                        pair.backend_eof = true;
                                        written = n;
                                        break;
                                    }
                                    Ok(w) => written += w,
                                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                                    Err(_) => {
                                        pair.client_eof = true;
                                        pair.backend_eof = true;
                                        pair.c2b.clear();
                                        pair.b2c.clear();
                                        return;
                                    }
                                }
                            }
                            if written < n {
                                pair.c2b.extend(&scratch[written..n]);
                            }
                        } else {
                            pair.c2b.extend(&scratch[..n]);
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        pair.client_read_paused = false;
                        break;
                    }
                    Err(_) => {
                        pair.client_eof = true;
                        pair.backend_eof = true;
                        pair.c2b.clear();
                        pair.b2c.clear();
                        return;
                    }
                }
            }
        }
    }

    // 2) Read from backend -> 优先零队列直写 client（未写完再落盘 b2c；严格保 EPOLLET）
    if side == Side::Backend && readable && pair.backend_connected && !pair.backend_eof {
        if pair.b2c.len() >= MAX_PENDING_BUF {
            pair.backend_read_paused = true;
        } else {
            loop {
                let room = MAX_PENDING_BUF.saturating_sub(pair.b2c.len());
                if room == 0 {
                    pair.backend_read_paused = true;
                    break;
                }
                let cap = room.min(scratch.len());
                match pair.backend.read(&mut scratch[..cap]) {
                    Ok(0) => {
                        pair.backend_eof = true;
                        pair.backend_read_paused = false;
                        break;
                    }
                    Ok(n) => {
                        if pair.b2c.is_empty() && !pair.client_eof {
                            let mut written = 0usize;
                            while written < n {
                                match pair.client.write(&scratch[written..n]) {
                                    Ok(0) => {
                                        pair.client_eof = true;
                                        written = n;
                                        break;
                                    }
                                    Ok(w) => written += w,
                                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                                    Err(_) => {
                                        pair.client_eof = true;
                                        pair.backend_eof = true;
                                        pair.c2b.clear();
                                        pair.b2c.clear();
                                        return;
                                    }
                                }
                            }
                            if written < n {
                                pair.b2c.extend(&scratch[written..n]);
                            }
                        } else {
                            pair.b2c.extend(&scratch[..n]);
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        pair.backend_read_paused = false;
                        break;
                    }
                    Err(_) => {
                        pair.client_eof = true;
                        pair.backend_eof = true;
                        pair.c2b.clear();
                        pair.b2c.clear();
                        return;
                    }
                }
            }
        }
    }

    // 3) Propagate clean half-closes once buffers drain
    if pair.client_eof && pair.c2b.is_empty() && !pair.backend_write_shut && pair.backend_connected
    {
        let _ = pair.backend.shutdown(Shutdown::Write);
        pair.backend_write_shut = true;
    }
    if pair.backend_eof && pair.b2c.is_empty() && !pair.client_write_shut {
        let _ = pair.client.shutdown(Shutdown::Write);
        pair.client_write_shut = true;
    }
}

/// 更新一对双向连接的 `mio::Interest`，返回 `true` 表示双方均已优雅结束可移除。
fn refresh_pair_interests(poll: &Poll, pair: &mut BridgePair) -> bool {
    if pair.client_eof && pair.backend_eof && pair.c2b.is_empty() && pair.b2c.is_empty() {
        return true;
    }

    let mut c_int = None;
    if !pair.client_eof && pair.c2b.len() < MAX_PENDING_BUF {
        c_int = Some(Interest::READABLE);
    }
    if !pair.b2c.is_empty() {
        c_int = Some(match c_int {
            Some(i) => i | Interest::WRITABLE,
            None => Interest::WRITABLE,
        });
    }
    if !sync_stream_interest(
        poll,
        &mut pair.client,
        pair.client_tok,
        &mut pair.client_interest,
        c_int,
        &mut pair.client_read_paused,
    ) {
        return true;
    }

    let mut b_int = None;
    if !pair.backend_connected {
        b_int = Some(Interest::READABLE | Interest::WRITABLE);
    } else {
        if !pair.backend_eof && pair.b2c.len() < MAX_PENDING_BUF {
            b_int = Some(Interest::READABLE);
        }
        if !pair.c2b.is_empty() {
            b_int = Some(match b_int {
                Some(i) => i | Interest::WRITABLE,
                None => Interest::WRITABLE,
            });
        }
    }
    !sync_stream_interest(
        poll,
        &mut pair.backend,
        pair.backend_tok,
        &mut pair.backend_interest,
        b_int,
        &mut pair.backend_read_paused,
    )
}

/// 同步单侧 `TcpStream` 的边缘触发监听掩码：
/// - `desired == None` 时注销事件（防止半关闭期 `WRITABLE` 空转）；
/// - `desired == Some(d)` 且从背压暂停恢复可读（`read_paused == true`）或掩码变更时强制执行
///   `register` / `reregister`，确保 Linux `EPOLLET` / macOS `kqueue` 对非空接收缓冲立即重新触发 `READABLE`！
fn sync_stream_interest(
    poll: &Poll,
    stream: &mut TcpStream,
    tok: Token,
    current: &mut Option<Interest>,
    desired: Option<Interest>,
    read_paused: &mut bool,
) -> bool {
    match (*current, desired) {
        (Some(_), None) => {
            if poll.registry().deregister(stream).is_err() {
                return false;
            }
            *current = None;
        }
        (None, Some(d)) => {
            if poll.registry().register(stream, tok, d).is_err() {
                return false;
            }
            *current = Some(d);
            if d.is_readable() {
                *read_paused = false;
            }
        }
        (Some(cur), Some(d)) => {
            let force_rearm = d.is_readable() && *read_paused;
            if cur != d || force_rearm {
                if poll.registry().reregister(stream, tok, d).is_err() {
                    return false;
                }
                *current = Some(d);
                if d.is_readable() {
                    *read_paused = false;
                }
            }
        }
        (None, None) => {}
    }
    true
}
