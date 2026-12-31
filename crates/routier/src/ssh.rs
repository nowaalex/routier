use std::collections::BTreeMap;
use std::io::ErrorKind;
use std::process::Command;
use std::time::Duration;

use routier_core::facts::{HostFacts, ToolObservation};
use routier_core::model::UserConfig;
use routier_core::snapshot::HostSnapshot;
use routier_core::wire::{
    MAX_RPC_RESPONSE_BYTES, PROTOCOL_VERSION, RpcOp, RpcRequest, RpcResponse, RpcToolSpec,
    decode_response,
};

use crate::cache::{
    CachePaths, RemoteHostCache, Unreachable, is_fresh, load_cache, now_unix,
    read_json_best_effort, write_cache_best_effort,
};
use crate::probe::exec::{ExecOutput, supervise};

const RPC_TIMEOUT: Duration = Duration::from_secs(8);
const UNREACHABLE_TTL_SECS: u64 = 60;

type UnreachableCache = BTreeMap<String, Unreachable>;

/// Options for fleet-wide fetching.
#[derive(Debug, Clone, Default)]
pub struct FetchOptions {
    pub fresh: bool,
    pub offline: bool,
    pub tools: Vec<String>,
    pub extra_tools: Vec<RpcToolSpec>,
    pub sysctls: Vec<String>,
    pub env_vars: Vec<String>,
}

/// Resolve the configured host ID that corresponds to the local machine.
pub fn resolve_local_host_key(user: &UserConfig, local_hostname: &str) -> String {
    if user.hosts.contains_key(local_hostname) {
        return local_hostname.to_owned();
    }
    for (id, hc) in &user.hosts {
        if let Some(ssh) = hc.ssh.as_deref() {
            let short = ssh
                .rsplit_once('@')
                .map_or(ssh, |(_, h)| h)
                .split('.')
                .next()
                .unwrap_or(ssh);
            if short == local_hostname {
                return id.as_str().to_owned();
            }
        }
    }
    local_hostname.to_owned()
}

/// Clear a host's negative-cache entry (called after `routier bootstrap` succeeds).
pub fn clear_unreachable(cache: &CachePaths, host: &str) {
    let mut down: UnreachableCache = load_cache(&cache.unreachable(), false);
    if down.remove(host).is_some() {
        write_cache_best_effort(&cache.unreachable(), &down);
    }
}

/// Fetch facts (and optional `has` tool checks) across all configured fleet hosts
/// in parallel via OpenSSH `routier _rpc` (stdin JSON -> `ROUTIER1 ` stdout).
pub fn fetch_fleet(
    user: &UserConfig,
    local_facts: HostFacts,
    local_which: BTreeMap<String, ToolObservation>,
    cache: &CachePaths,
    opts: &FetchOptions,
) -> Vec<HostSnapshot> {
    let local = resolve_local_host_key(user, &local_facts.host);
    let order = configured_host_order(user, &local);
    let now = now_unix();
    let mut down: UnreachableCache = load_cache(&cache.unreachable(), false);
    let snapshot = |host: &str| HostSnapshot {
        host: host.to_owned(),
        config: user.hosts.get(host).cloned().unwrap_or_default(),
        ..HostSnapshot::default()
    };

    let mut fleet: Vec<HostSnapshot> = std::thread::scope(|s| {
        let handles: Vec<_> = (order.iter().filter(|h| **h != local))
            .map(|host| {
                let mut snap = snapshot(host);
                snap.error = if opts.offline {
                    Some("offline mode".to_owned())
                } else if !opts.fresh {
                    down.get(host)
                        .filter(|e| is_fresh(e.at, now, UNREACHABLE_TTL_SECS))
                        .map(|e| format!("{} (cached; pass --fresh to retry)", e.error))
                } else {
                    None
                };
                s.spawn(move || {
                    let skipped = snap.error.is_some();
                    (fetch_remote(snap, cache, opts), skipped)
                })
            })
            .collect();
        let mut changed = false;
        let mut fleet = Vec::new();
        for (snap, skipped) in handles.into_iter().filter_map(|h| h.join().ok()) {
            if let Some(error) = snap.error.clone().filter(|_| !skipped) {
                down.insert(snap.host.clone(), Unreachable { at: now, error });
                changed = true;
            } else if snap.online {
                changed |= down.remove(&snap.host).is_some();
            }
            fleet.push(snap);
        }
        if changed {
            write_cache_best_effort(&cache.unreachable(), &down);
        }
        fleet
    });

    let position = order.iter().position(|h| *h == local).unwrap_or(0);
    let local_snapshot = HostSnapshot {
        is_local: true,
        online: true,
        received_at: Some(now),
        routier_version: Some(env!("CARGO_PKG_VERSION").to_owned()),
        facts: Some(local_facts),
        which: local_which,
        ..snapshot(&local)
    };
    fleet.insert(position.min(fleet.len()), local_snapshot);
    fleet
}

/// Query `snap.host` live, or fall back to its cached facts when it is skipped or fails.
fn fetch_remote(mut snap: HostSnapshot, cache: &CachePaths, opts: &FetchOptions) -> HostSnapshot {
    let path = cache.file("remote", &snap.host);
    if snap.error.is_none() {
        match query_remote_ssh(&snap, opts) {
            Ok(resp) => {
                let received_at = now_unix();
                if let Some(facts) = &resp.facts {
                    let entry = RemoteHostCache {
                        received_at,
                        routier_version: Some(resp.routier_version.clone()),
                        facts: facts.clone(),
                    };
                    write_cache_best_effort(&path, &entry);
                }
                return HostSnapshot {
                    online: true,
                    received_at: Some(received_at),
                    routier_version: Some(resp.routier_version),
                    config_warning: resp.config_warning,
                    facts: resp.facts,
                    which: resp.which,
                    ..snap
                };
            }
            Err(e) => snap.error = Some(e),
        }
    }
    if let Some(cached) = load_remote_cache(cache, &snap.host) {
        snap.received_at = Some(cached.received_at);
        snap.routier_version = cached.routier_version;
        snap.facts = Some(cached.facts);
    }
    snap
}

fn load_remote_cache(cache: &CachePaths, host: &str) -> Option<RemoteHostCache> {
    read_json_best_effort(&cache.file("remote", host)).or_else(|| {
        let legacy = cache.legacy_remote(host)?;
        read_json_best_effort(&legacy)
    })
}

pub fn configured_host_order(user: &UserConfig, local_host: &str) -> Vec<String> {
    let mut order = Vec::new();
    for h in user.fleet.hosts.iter().chain(user.hosts.keys()) {
        let s = h.as_str().to_owned();
        if !order.contains(&s) {
            order.push(s);
        }
    }
    if !order.iter().any(|h| h == local_host) {
        order.insert(0, local_host.to_owned());
    }
    order
}

/// Normalize a remote binary path (stripping leading `~/` so it stays relative to `$HOME`).
pub fn normalize_remote_bin(raw: &str) -> &str {
    raw.strip_prefix("~/").unwrap_or(raw)
}

/// Run `remote_cmd` on `target` over OpenSSH, optionally sharing a mux control socket.
pub fn ssh_exec(
    target: &str,
    remote_cmd: &str,
    input: &[u8],
    timeout: Duration,
    connect_timeout_secs: u64,
    multiplex: bool,
) -> Result<ExecOutput, String> {
    if !is_safe_ssh_target(target) {
        return Err(format!("invalid ssh host target '{target}'"));
    }
    let mut cmd = Command::new("ssh");
    cmd.args([
        "-T",
        "-o",
        "BatchMode=yes",
        "-o",
        &format!("ConnectTimeout={connect_timeout_secs}"),
        "-o",
        "ServerAliveInterval=5",
        "-o",
        "ServerAliveCountMax=2",
    ]);
    #[cfg(unix)]
    if multiplex && let Some(ctl) = short_writable_control_path() {
        cmd.args(["-o", "ControlMaster=auto", "-o", "ControlPersist=60"]);
        cmd.args(["-o", &format!("ControlPath={ctl}")]);
    }
    #[cfg(not(unix))]
    let _ = multiplex;
    cmd.args(["--", target, remote_cmd]);
    supervise(cmd, Some(input), timeout, MAX_RPC_RESPONSE_BYTES).map_err(|e| match e.kind() {
        ErrorKind::TimedOut => "timeout: ssh timed out".to_owned(),
        _ => format!("ssh failed: {e}"),
    })
}

fn query_remote_ssh(snap: &HostSnapshot, opts: &FetchOptions) -> Result<RpcResponse, String> {
    let host = &snap.host;
    let remote_cmd = match snap.config.bin.as_deref() {
        Some(bin) if !is_safe_remote_bin(bin) => {
            return Err(format!("invalid remote binary path '{bin}'"));
        }
        Some(bin) => format!("{} _rpc", normalize_remote_bin(bin)),
        None => "PATH=\"$HOME/.local/bin:$PATH\" routier _rpc".to_owned(),
    };
    let op = if opts.tools.is_empty() {
        RpcOp::Facts
    } else {
        RpcOp::Has
    };
    let req = RpcRequest {
        protocol: PROTOCOL_VERSION,
        id: format!("{host}-{}", now_unix()),
        op,
        fresh: opts.fresh,
        tools: opts.tools.clone(),
        extra_tools: opts.extra_tools.clone(),
        sysctls: opts.sysctls.clone(),
        env_vars: opts.env_vars.clone(),
    };
    let line = serde_json::to_string(&req).map_err(|e| e.to_string())? + "\n";
    let target = snap.config.ssh.as_deref().unwrap_or(host);
    let out = ssh_exec(target, &remote_cmd, line.as_bytes(), RPC_TIMEOUT, 3, true)?;

    let resp = decode_response(&out.stdout, &req.id).map_err(|e| {
        if out.success && out.stderr.trim().is_empty() {
            e.to_string()
        } else {
            summarize_ssh_error(host, &out.stderr)
        }
    })?;
    if resp.ok {
        Ok(resp)
    } else {
        let error = resp.error;
        Err(error.unwrap_or_else(|| "remote rpc returned ok=false".to_owned()))
    }
}

#[cfg(unix)]
fn short_writable_control_path() -> Option<String> {
    let uid = std::env::var("UID")
        .or_else(|_| std::env::var("USER"))
        .unwrap_or_else(|_| "u".to_owned());
    let short: String = uid
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .take(8)
        .collect();
    let dir = std::env::temp_dir().join(format!("rt-s-{short}"));
    std::fs::create_dir_all(&dir).ok()?;
    let path_str = format!("{}/%C", dir.display());
    if path_str.len() > 55 {
        return None;
    }
    let probe = dir.join(".w");
    std::fs::write(&probe, b"").ok()?;
    let _ = std::fs::remove_file(&probe);
    Some(path_str)
}

fn summarize_ssh_error(host: &str, stderr: &str) -> String {
    let lower = stderr.to_ascii_lowercase();
    let first = stderr
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("ssh failed");
    if lower.contains("permission denied") || lower.contains("authentication failed") {
        format!("ssh-auth: {first}")
    } else if lower.contains("not found") || lower.contains("no such file") {
        format!("not-installed: remote routier missing (run `routier bootstrap {host}`)")
    } else if lower.contains("timed out") || lower.contains("could not resolve") {
        format!("timeout: {first}")
    } else if lower.contains("toml parse error") || lower.contains("unknown field") {
        format!(
            "config-error: remote config incompatible — upgrade with `routier bootstrap {host}` ({first})"
        )
    } else {
        first.to_owned()
    }
}

/// Format elapsed seconds concisely (`12s`, `5m`, `3h`, `2d`).
pub fn format_age(ts: u64) -> String {
    let s = now_unix().saturating_sub(ts);
    match s {
        0..=59 => format!("{s}s"),
        60..=3599 => format!("{}m", s / 60),
        3600..=86399 => format!("{}h", s / 3600),
        _ => format!("{}d", s / 86400),
    }
}

/// Load cached peer facts without making any SSH connections.
pub fn load_cached_peers(
    user: &UserConfig,
    local_host: &str,
    cache: &CachePaths,
) -> BTreeMap<String, HostFacts> {
    configured_host_order(user, local_host)
        .into_iter()
        .filter(|h| h != local_host)
        .filter_map(|h| Some((h.clone(), load_remote_cache(cache, &h)?.facts)))
        .collect()
}

/// Allow-list for an OpenSSH destination argument (supports `user@host` and `ssh://user@[::1]:22`).
pub fn is_safe_ssh_target(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with('-')
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-/@:~+%[]".contains(c))
}

/// Allow-list for a remote executable path spliced unquoted into a remote command line.
pub fn is_safe_remote_bin(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with('-')
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-/@:~+%\\".contains(c))
}

/// Allow-list for a remote destination path spliced inside POSIX single quotes `'...'`.
pub fn is_safe_remote_path(s: &str) -> bool {
    !s.is_empty() && !s.starts_with('-') && !s.contains('\'') && !s.chars().any(char::is_control)
}
