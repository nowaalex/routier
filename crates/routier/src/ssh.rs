use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use process_wrap::std::CommandWrap;
#[cfg(windows)]
use process_wrap::std::JobObject;
#[cfg(unix)]
use process_wrap::std::ProcessGroup;

use routier_core::facts::{HostFacts, ToolObservation};
use routier_core::model::{HostConfig, UserConfig};
use routier_core::wire::{
    MAX_RPC_RESPONSE_BYTES, PROTOCOL_VERSION, RpcOp, RpcRequest, RpcResponse, RpcToolSpec,
    decode_response,
};

use crate::cache::{
    CACHE_FORMAT_VERSION, CachePaths, RemoteHostCache, UnreachableCache, UnreachableEntry,
    now_unix, read_json_best_effort, write_cache_best_effort,
};

const SSH_TIMEOUT: Duration = Duration::from_secs(8);
const UNREACHABLE_TTL_SECS: u64 = 60;

/// Result of querying one host (local or remote).
#[derive(Debug, Clone)]
pub struct HostFetchResult {
    pub host: String,
    pub online: bool,
    pub received_at: Option<u64>,
    pub routier_version: Option<String>,
    pub config_warning: Option<String>,
    pub facts: Option<HostFacts>,
    pub which: BTreeMap<String, ToolObservation>,
    pub error: Option<String>,
}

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
    let mut unreach =
        read_json_best_effort::<UnreachableCache>(&cache.unreachable()).unwrap_or_default();
    if unreach.hosts.remove(host).is_some() {
        write_cache_best_effort(&cache.unreachable(), &unreach);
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
) -> Vec<HostFetchResult> {
    let local_name = resolve_local_host_key(user, &local_facts.host);
    let host_order = configured_host_order(user, &local_name);
    let now = now_unix();
    let mut unreach = if opts.fresh {
        UnreachableCache::default()
    } else {
        read_json_best_effort::<UnreachableCache>(&cache.unreachable()).unwrap_or_default()
    };

    let mut map = BTreeMap::from([(
        local_name.clone(),
        HostFetchResult {
            host: local_name.clone(),
            online: true,
            received_at: Some(now),
            routier_version: Some(env!("CARGO_PKG_VERSION").to_owned()),
            config_warning: None,
            facts: Some(local_facts),
            which: local_which,
            error: None,
        },
    )]);

    let remotes: Vec<&String> = host_order.iter().filter(|h| **h != local_name).collect();
    let mut unreach_dirty = false;
    if !remotes.is_empty() {
        let fetched: Vec<(String, HostFetchResult, UnreachUpdate)> = std::thread::scope(|s| {
            let handles: Vec<_> = remotes
                .into_iter()
                .map(|host| {
                    let hcfg = user.hosts.get(host.as_str()).cloned().unwrap_or_default();
                    let down = (!opts.fresh)
                        .then(|| unreach.hosts.get(host))
                        .flatten()
                        .filter(|e| now.saturating_sub(e.at) < UNREACHABLE_TTL_SECS)
                        .cloned();
                    s.spawn(move || fetch_one_remote(host, &hcfg, down, cache, opts))
                })
                .collect();
            handles.into_iter().filter_map(|h| h.join().ok()).collect()
        });
        for (host, res, upd) in fetched {
            map.insert(host.clone(), res);
            match upd {
                UnreachUpdate::Keep => {}
                UnreachUpdate::Clear => {
                    unreach_dirty = true;
                    unreach.hosts.remove(&host);
                }
                UnreachUpdate::Set(e) => {
                    unreach_dirty = true;
                    unreach.hosts.insert(host, e);
                }
            }
        }
    }
    if unreach_dirty {
        write_cache_best_effort(&cache.unreachable(), &unreach);
    }
    host_order
        .into_iter()
        .filter_map(|h| map.remove(&h))
        .collect()
}

enum UnreachUpdate {
    Keep,
    Clear,
    Set(UnreachableEntry),
}

fn fetch_one_remote(
    host: &str,
    hcfg: &HostConfig,
    down: Option<UnreachableEntry>,
    cache: &CachePaths,
    opts: &FetchOptions,
) -> (String, HostFetchResult, UnreachUpdate) {
    if opts.offline {
        return (
            host.to_owned(),
            fallback_cached(host, cache, "offline mode"),
            UnreachUpdate::Keep,
        );
    }
    if let Some(d) = down {
        let reason = if d.error.is_empty() {
            "recently unreachable (cached; pass --fresh to retry)".to_owned()
        } else {
            format!("{} (cached; pass --fresh to retry)", d.error)
        };
        return (
            host.to_owned(),
            fallback_cached(host, cache, &reason),
            UnreachUpdate::Keep,
        );
    }
    match query_remote_ssh(host, hcfg.ssh.as_deref(), hcfg.bin.as_deref(), opts) {
        Ok(resp) => {
            if let Some(ref f) = resp.facts {
                write_cache_best_effort(
                    &cache.remote(host),
                    &RemoteHostCache {
                        format: CACHE_FORMAT_VERSION,
                        received_at: now_unix(),
                        routier_version: Some(resp.routier_version.clone()),
                        facts: f.clone(),
                    },
                );
            }
            (
                host.to_owned(),
                HostFetchResult {
                    host: host.to_owned(),
                    online: true,
                    received_at: Some(now_unix()),
                    routier_version: Some(resp.routier_version),
                    config_warning: resp.config_warning,
                    facts: resp.facts,
                    which: resp.which,
                    error: None,
                },
                UnreachUpdate::Clear,
            )
        }
        Err(err) => (
            host.to_owned(),
            fallback_cached(host, cache, &err),
            UnreachUpdate::Set(UnreachableEntry {
                at: now_unix(),
                error: err,
            }),
        ),
    }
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

fn fallback_cached(host: &str, cache: &CachePaths, err: &str) -> HostFetchResult {
    let valid = read_json_best_effort::<RemoteHostCache>(&cache.remote(host))
        .filter(|c| c.format == CACHE_FORMAT_VERSION);
    HostFetchResult {
        host: host.to_owned(),
        online: false,
        received_at: valid.as_ref().map(|c| c.received_at),
        routier_version: valid.as_ref().and_then(|c| c.routier_version.clone()),
        config_warning: None,
        facts: valid.map(|c| c.facts),
        which: BTreeMap::new(),
        error: Some(err.to_owned()),
    }
}

/// Normalize a remote binary path (stripping leading `~/` so it stays relative to `$HOME`).
pub fn normalize_remote_bin(raw: &str) -> &str {
    raw.strip_prefix("~/").unwrap_or(raw)
}

fn query_remote_ssh(
    host: &str,
    ssh_override: Option<&str>,
    bin_override: Option<&str>,
    opts: &FetchOptions,
) -> Result<RpcResponse, String> {
    let target = ssh_override.unwrap_or(host);
    if !is_safe_remote_target(target) {
        return Err(format!("invalid ssh host target '{target}'"));
    }
    let remote_cmd = match bin_override {
        Some(bin) if !is_safe_remote_target(bin) => {
            return Err(format!("invalid remote binary path '{bin}'"));
        }
        Some(bin) => format!("{} _rpc", normalize_remote_bin(bin)),
        None => "PATH=\"$HOME/.local/bin:$PATH\" routier _rpc".to_owned(),
    };

    let req_id = format!("{host}-{}", now_unix());
    let req = RpcRequest {
        protocol: PROTOCOL_VERSION,
        id: req_id.clone(),
        op: if opts.tools.is_empty() {
            RpcOp::Facts
        } else {
            RpcOp::Has
        },
        fresh: opts.fresh,
        tools: opts.tools.clone(),
        extra_tools: opts.extra_tools.clone(),
        sysctls: opts.sysctls.clone(),
        env_vars: opts.env_vars.clone(),
    };
    let req_line = format!(
        "{}\n",
        serde_json::to_string(&req).map_err(|e| e.to_string())?
    );

    let mut cmd = Command::new("ssh");
    cmd.args(["-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=3"]);
    #[cfg(unix)]
    if let Some(ctl) = short_writable_control_path() {
        cmd.args([
            "-o",
            "ControlMaster=auto",
            "-o",
            "ControlPersist=60",
            "-o",
            &format!("ControlPath={ctl}"),
        ]);
    }
    cmd.args(["--", target, &remote_cmd])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut wrap = CommandWrap::from(cmd);
    #[cfg(unix)]
    wrap.wrap(ProcessGroup::leader());
    #[cfg(windows)]
    wrap.wrap(JobObject);
    let mut child = wrap.spawn().map_err(|e| format!("ssh spawn failed: {e}"))?;

    if let Some(mut stdin) = child.stdin().take() {
        let _ = stdin.write_all(req_line.as_bytes());
    }
    let out_h = std::thread::spawn({
        let p = child.stdout().take();
        move || read_bounded(p, MAX_RPC_RESPONSE_BYTES)
    });
    let err_h = std::thread::spawn({
        let p = child.stderr().take();
        move || read_bounded(p, 16 * 1024)
    });

    let deadline = Instant::now() + SSH_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };
    let (stdout, stderr) = (
        out_h.join().unwrap_or_default(),
        err_h.join().unwrap_or_default(),
    );

    let Some(st) = status else {
        return Err("timeout: ssh timed out".to_owned());
    };
    if !st.success() && !stdout.contains("ROUTIER1 ") {
        return Err(summarize_ssh_error(host, &stderr));
    }
    let resp = decode_response(&stdout, &req_id).map_err(|e| {
        if stderr.trim().is_empty() {
            e.to_string()
        } else {
            summarize_ssh_error(host, &stderr)
        }
    })?;
    if !resp.ok {
        return Err(resp
            .error
            .unwrap_or_else(|| "remote rpc returned ok=false".to_owned()));
    }
    Ok(resp)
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

fn read_bounded<R: Read>(reader: Option<R>, limit: usize) -> String {
    let mut buf = Vec::new();
    if let Some(r) = reader {
        let _ = r.take(limit as u64).read_to_end(&mut buf);
    }
    String::from_utf8_lossy(&buf).into_owned()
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

/// Helper to load cached peer facts without making any SSH connections.
pub fn load_cached_peers(
    user: &UserConfig,
    local_host: &str,
    cache: &CachePaths,
) -> BTreeMap<String, HostFacts> {
    configured_host_order(user, local_host)
        .into_iter()
        .filter(|h| h != local_host)
        .filter_map(|h| {
            read_json_best_effort::<RemoteHostCache>(&cache.remote(&h))
                .filter(|c| c.format == CACHE_FORMAT_VERSION)
                .map(|c| (h, c.facts))
        })
        .collect()
}

/// Check that a path/target has no shell metacharacters.
pub fn is_safe_remote_target(s: &str) -> bool {
    !s.trim().is_empty()
        && !s.starts_with('-')
        && !s.contains(['\n', '\r', ';', '&', '|', '`', '$', '\''])
}
