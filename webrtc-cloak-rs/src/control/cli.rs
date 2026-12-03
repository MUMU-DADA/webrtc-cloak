//! 静态规划节点守护入口（`webrtc-cloak node`）与本机轻量控制工具（`webrtc-cloak ctl`）。
//!
//! - `webrtc-cloak node -c <node.conf> [--ctl-sock <path>]`：
//!   按静态配置文件启动本机代理/干线/中继/出口流水线，支持多通道永久本地门面（0-RST 热切）与外置伴生进程；
//! - `webrtc-cloak ctl <subcommand>`：
//!   - `keygen`：生成节点 ECDSA P-256 密钥对（用于 A2-Lite 端到端真 PFS 双向身份绑定）；
//!   - `status --sock <path>`：查询本机运行中的 `node` 进程通道与门面状态；
//!   - `switch --sock <path> [--channel <id>] --profile <profile_id>`：本机 0-RST 无损热切指定通道 Profile；
//!   - `rollback --sock <path> [--channel <id>]`：本机即时回滚至上一个已确认 Profile。

use super::config::{
    decode_hex_32, encode_hex, format_channel_profile_spec, NodeConfig, DEFAULT_CHANNEL_ID,
};
use super::crypto::{generate_p256_keypair, pubkey_from_privkey};
use crate::node::NodeDaemon;
use crate::protocol::{install_shutdown_handler, is_shutdown_requested};
use pico_args::Arguments;
use std::fs;
#[cfg(unix)]
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::thread;
use std::time::Duration;

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};

fn load_optional_node_privkey(cfg: &NodeConfig) -> Result<Option<[u8; 32]>, String> {
    if let Some(sk) = cfg.security.node_privkey_inline {
        return Ok(Some(sk));
    }
    if let Some(ref path) = cfg.security.node_privkey_file {
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("read node_privkey_file '{}': {}", path, e))?;
        return Ok(Some(decode_hex_32(raw.trim())?));
    }
    Ok(None)
}

/// 运行静态节点守护进程（`webrtc-cloak node -c <node.conf> [--ctl-sock <path>]`）。
pub fn run_node_command(mut args: Arguments) -> Result<(), String> {
    let config_path: String = args
        .value_from_str(["-c", "--config"])
        .map_err(|_| "usage: webrtc-cloak node -c <node.conf> [--ctl-sock <path>]".to_string())?;
    let ctl_sock_override: Option<String> = args
        .opt_value_from_str("--ctl-sock")
        .map_err(|e| format!("invalid --ctl-sock: {}", e))?;

    let mut cfg = NodeConfig::from_file(Path::new(&config_path))?;
    if let Some(s) = ctl_sock_override {
        cfg.ctl_sock = Some(s);
    }
    let ctl_sock_path = cfg.ctl_sock.clone();
    let quiet = cfg.quiet;
    let node_id = cfg.node_id.clone();
    let role_str = cfg.role.as_str();
    let node_sk = load_optional_node_privkey(&cfg)?;
    let pubkey_preview = match node_sk {
        Some(sk) => {
            let pk = pubkey_from_privkey(&sk)?;
            encode_hex(&pk)[..24].to_string()
        }
        None => "none".to_string(),
    };

    let stop = install_shutdown_handler();
    let mut daemon = NodeDaemon::new(cfg)?;
    if let Some(sk) = node_sk {
        daemon.set_node_privkey(sk);
    }
    daemon.start_initial()?;

    let facades = daemon.facade_addrs();
    let facade_desc = if facades.is_empty() {
        "off".to_string()
    } else if facades.len() == 1 && facades[0].0 == DEFAULT_CHANNEL_ID {
        facades[0].1.to_string()
    } else {
        facades
            .iter()
            .map(|(ch, addr)| format!("{}={}", ch, addr))
            .collect::<Vec<_>>()
            .join(",")
    };

    #[cfg(unix)]
    let unix_listener = if let Some(ref spath) = ctl_sock_path {
        let p = Path::new(spath);
        if let Some(parent) = p.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = fs::create_dir_all(parent);
            }
        }
        let _ = fs::remove_file(p);
        let l = UnixListener::bind(p)
            .map_err(|e| format!("bind unix ctl socket '{}': {}", spath, e))?;
        let _ = fs::set_permissions(p, fs::Permissions::from_mode(0o600));
        l.set_nonblocking(true)
            .map_err(|e| format!("set_nonblocking unix ctl socket: {}", e))?;
        Some((l, spath.clone()))
    } else {
        None
    };

    if !quiet {
        println!(
            "[node-rs] started node_id={} role={} facade={} ctl_sock={:?} node_pk={}",
            node_id, role_str, facade_desc, ctl_sock_path, pubkey_preview,
        );
    }

    while !is_shutdown_requested(Some(&stop), quiet) {
        #[cfg(unix)]
        if let Some((ref listener, _)) = unix_listener {
            while let Ok((mut stream, _)) = listener.accept() {
                handle_local_ctl_client(&mut stream, &mut daemon);
            }
        }
        daemon.gc_draining();
        thread::sleep(Duration::from_millis(50));
    }

    daemon.shutdown_all();
    #[cfg(unix)]
    if let Some((_, spath)) = unix_listener {
        let _ = fs::remove_file(spath);
    }
    Ok(())
}

#[cfg(unix)]
fn handle_local_ctl_client(stream: &mut UnixStream, daemon: &mut NodeDaemon) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    let mut line = String::new();
    let Ok(mut reader) = stream.try_clone().map(BufReader::new) else {
        return;
    };
    if reader.read_line(&mut line).is_err() {
        return;
    }
    let parts: Vec<&str> = line.split_whitespace().collect();
    let reply = match parts.as_slice() {
        ["STATUS"] => {
            let st = daemon.status();
            format!(
                "OK node_id={} role={} active={} gen={} draining={} facade={:?} conns={}\n",
                st.node_id,
                st.role.as_str(),
                st.active_profile.as_deref().unwrap_or("none"),
                st.active_gen,
                st.draining_pipelines,
                st.facade_listen,
                st.facade_active_conns,
            )
        }
        ["RUSAGE"] => crate::alloc_prof::process_rusage_snapshot(false).encode_kv_line(),
        ["RUSAGE", "RESET_PEAK"] => {
            crate::alloc_prof::process_rusage_snapshot(true).encode_kv_line()
        }
        ["SWITCH", spec] => match daemon
            .prepare_profile(spec, None)
            .and_then(|_| daemon.commit_staged())
        {
            Ok(gen_id) => format!("OK switched spec={} gen={}\n", spec, gen_id),
            Err(e) => {
                daemon.abort_staged();
                format!("ERR {}\n", e)
            }
        },
        ["ROLLBACK", channel] => match daemon.rollback_channel_last_known_good(channel) {
            Ok(gen_id) => format!("OK rolled_back channel={} gen={}\n", channel, gen_id),
            Err(e) => format!("ERR {}\n", e),
        },
        ["ROLLBACK"] => match daemon.rollback_last_known_good() {
            Ok(gen_id) => format!("OK rolled_back gen={}\n", gen_id),
            Err(e) => format!("ERR {}\n", e),
        },
        _ => "ERR unknown command (expected STATUS | SWITCH <spec> | ROLLBACK [channel])\n"
            .to_string(),
    };
    let _ = stream.write_all(reply.as_bytes());
}

#[cfg(unix)]
fn send_local_ctl_line(sock_path: &str, cmd: &str) -> Result<String, String> {
    let mut stream = UnixStream::connect(sock_path)
        .map_err(|e| format!("connect unix ctl '{}': {}", sock_path, e))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    stream
        .write_all(format!("{}\n", cmd).as_bytes())
        .map_err(|e| format!("write unix ctl: {}", e))?;
    let mut reader = BufReader::new(stream);
    let mut resp = String::new();
    reader
        .read_line(&mut resp)
        .map_err(|e| format!("read unix ctl: {}", e))?;
    let trimmed = resp.trim().to_string();
    if let Some(err) = trimmed.strip_prefix("ERR ") {
        return Err(err.to_string());
    }
    Ok(trimmed)
}

/// 本机轻量控制 CLI（`webrtc-cloak ctl keygen|status|switch|rollback`）。
pub fn run_ctl_command(mut args: Arguments) -> Result<(), String> {
    let sub = args
        .subcommand()
        .map_err(|e| format!("parse ctl subcommand: {}", e))?
        .ok_or_else(|| {
            "usage: webrtc-cloak ctl <keygen|status|switch|rollback> [options]".to_string()
        })?;
    match sub.as_str() {
        "keygen" | "keygen-node" => {
            let (sk, pk) = generate_p256_keypair();
            println!("node_privkey_hex = \"{}\"", encode_hex(&sk));
            println!("pubkey = \"{}\"", encode_hex(&pk));
            Ok(())
        }
        #[cfg(unix)]
        "status" => {
            let sock: String = args
                .value_from_str("--sock")
                .map_err(|_| "usage: webrtc-cloak ctl status --sock <unix_sock>".to_string())?;
            let resp = send_local_ctl_line(&sock, "STATUS")?;
            println!("{}", resp);
            Ok(())
        }
        #[cfg(unix)]
        "switch" => {
            let sock: String = args.value_from_str("--sock").map_err(|_| {
                "usage: webrtc-cloak ctl switch --sock <unix_sock> [--channel <id>] --profile <id>"
                    .to_string()
            })?;
            let profile: String = args
                .value_from_str(["-p", "--profile"])
                .map_err(|_| "missing --profile <profile_id>".to_string())?;
            let channel: Option<String> = args
                .opt_value_from_str(["-c", "--channel"])
                .map_err(|e| format!("invalid --channel: {}", e))?;
            let spec = match channel {
                Some(ch) if !ch.is_empty() => format_channel_profile_spec(&ch, &profile),
                _ => profile,
            };
            let resp = send_local_ctl_line(&sock, &format!("SWITCH {}", spec))?;
            println!("{}", resp);
            Ok(())
        }
        #[cfg(unix)]
        "rollback" => {
            let sock: String = args.value_from_str("--sock").map_err(|_| {
                "usage: webrtc-cloak ctl rollback --sock <unix_sock> [--channel <id>]".to_string()
            })?;
            let channel: Option<String> = args
                .opt_value_from_str(["-c", "--channel"])
                .map_err(|e| format!("invalid --channel: {}", e))?;
            let cmd = match channel {
                Some(ch) if !ch.is_empty() => format!("ROLLBACK {}", ch),
                _ => "ROLLBACK".to_string(),
            };
            let resp = send_local_ctl_line(&sock, &cmd)?;
            println!("{}", resp);
            Ok(())
        }
        other => Err(format!(
            "unknown ctl subcommand '{}' (expected keygen, status, switch, rollback)",
            other
        )),
    }
}
