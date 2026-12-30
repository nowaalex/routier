use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use process_wrap::std::CommandWrap;
#[cfg(windows)]
use process_wrap::std::JobObject;
#[cfg(unix)]
use process_wrap::std::ProcessGroup;

use routier_core::facts::{HostFacts, ToolObservation};
use routier_core::model::UserConfig;
use routier_core::wire::{
    MAX_RPC_RESPONSE_BYTES, PROTOCOL_VERSION, RpcOp, RpcRequest, RpcResponse, decode_response,
};

use crate::cache::{
    CACHE_FORMAT_VERSION, CachePaths, RemoteHostCache, UnreachableCache, now_unix,
    read_json_best_effort, write_cache_best_effort,
};

const SSH_TIMEOUT: Duration = Duration::from_secs(8);
const UNREACHABLE_TTL_SECS: u64 = 60;

/// Result of querying one host (local or remote).
#[derive(Debug, Clone)]
pub struct HostFetchResult {
    pub host: String,
    pub online: bool,
    pub received_at: Option<u64>,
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
    pub sysctls: Vec<String>,
    pub env_vars: Vec<String>,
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
    let host_order = configured_host_order(user, &local_facts.host);
    let now = now_unix();

    let mut unreach = if opts.fresh {
        UnreachableCache::default()
    } else {
        read_json_best_effort::<UnreachableCache>(&cache.unreachable()).unwrap_or_default()
    };

    let results: Mutex<BTreeMap<String, HostFetchResult>> = Mutex::new(BTreeMap::new());
    let unreach_updates: Mutex<Vec<(String, Option<u64>)>> = Mutex::new(Vec::new());

    // Local host is always immediate
    let local_name = local_facts.host.clone();
    results
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(
            local_name.clone(),
            HostFetchResult {
                host: local_name.clone(),
                online: true,
                received_at: Some(now),
                facts: Some(local_facts),
                which: local_which,
                error: None,
            },
        );

    let remotes: Vec<String> = host_order
        .iter()
        .filter(|h| **h != local_name)
        .cloned()
        .collect();

    if !remotes.is_empty() {
        std::thread::scope(|s| {
            for host in &remotes {
                let host = host.clone();
                let hcfg = user.hosts.get(host.as_str()).cloned().unwrap_or_default();
                let recently_down = !opts.fresh
                    && unreach
                        .hosts
                        .get(&host)
                        .is_some_and(|ts| now.saturating_sub(*ts) < UNREACHABLE_TTL_SECS);
                let results_ref = &results;
                let unreach_ref = &unreach_updates;

                s.spawn(move || {
                    let res = if opts.offline || recently_down {
                        fallback_cached(
                            &host,
                            cache,
                            if opts.offline {
                                "offline mode"
                            } else {
                                "recently unreachable (cached)"
                            },
                        )
                    } else {
                        match query_remote_ssh(
                            &host,
                            hcfg.ssh.as_deref(),
                            hcfg.bin.as_deref(),
                            cache,
                            opts,
                        ) {
                            Ok(resp) => {
                                unreach_ref
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                                    .push((host.clone(), None));
                                if let Some(ref f) = resp.facts {
                                    write_cache_best_effort(
                                        &cache.remote(&host),
                                        &RemoteHostCache {
                                            format: CACHE_FORMAT_VERSION,
                                            received_at: now_unix(),
                                            facts: f.clone(),
                                        },
                                    );
                                }
                                HostFetchResult {
                                    host: host.clone(),
                                    online: true,
                                    received_at: Some(now_unix()),
                                    facts: resp.facts,
                                    which: resp.which,
                                    error: None,
                                }
                            }
                            Err(err) => {
                                unreach_ref
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                                    .push((host.clone(), Some(now_unix())));
                                fallback_cached(&host, cache, &err)
                            }
                        }
                    };
                    results_ref
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .insert(host, res);
                });
            }
        });
    }

    let updates = unreach_updates
        .into_inner()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if !updates.is_empty() {
        for (h, ts) in updates {
            match ts {
                Some(t) => {
                    unreach.hosts.insert(h, t);
                }
                None => {
                    unreach.hosts.remove(&h);
                }
            }
        }
        write_cache_best_effort(&cache.unreachable(), &unreach);
    }

    let mut map = results
        .into_inner()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    host_order
        .into_iter()
        .filter_map(|h| map.remove(&h))
        .collect()
}

pub fn configured_host_order(user: &UserConfig, local_host: &str) -> Vec<String> {
    let mut order = Vec::new();
    for h in &user.fleet.hosts {
        let s = h.as_str().to_owned();
        if !order.contains(&s) {
            order.push(s);
        }
    }
    for h in user.hosts.keys() {
        let s = h.as_str().to_owned();
        if !order.contains(&s) {
            order.push(s);
        }
    }
    if order.is_empty() || !order.iter().any(|h| h == local_host) {
        order.insert(0, local_host.to_owned());
    }
    order
}

fn fallback_cached(host: &str, cache: &CachePaths, err: &str) -> HostFetchResult {
    if let Some(cached) = read_json_best_effort::<RemoteHostCache>(&cache.remote(host))
        && cached.format == CACHE_FORMAT_VERSION
    {
        return HostFetchResult {
            host: host.to_owned(),
            online: false,
            received_at: Some(cached.received_at),
            facts: Some(cached.facts),
            which: BTreeMap::new(),
            error: Some(err.to_owned()),
        };
    }
    HostFetchResult {
        host: host.to_owned(),
        online: false,
        received_at: None,
        facts: None,
        which: BTreeMap::new(),
        error: Some(err.to_owned()),
    }
}

fn query_remote_ssh(
    host: &str,
    ssh_override: Option<&str>,
    bin_override: Option<&str>,
    cache: &CachePaths,
    opts: &FetchOptions,
) -> Result<RpcResponse, String> {
    let target = ssh_override.unwrap_or(host);
    if target.trim().is_empty() || target.starts_with('-') {
        return Err(format!("invalid ssh host target '{target}'"));
    }

    let remote_bin = bin_override.unwrap_or("routier");
    if remote_bin.is_empty() || remote_bin.contains(['\n', '\r', ';', '&', '|', '`', '$']) {
        return Err(format!("invalid remote binary path '{remote_bin}'"));
    }

    let req_id = format!("{}-{}", host, now_unix());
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
        sysctls: opts.sysctls.clone(),
        env_vars: opts.env_vars.clone(),
    };
    let req_line = format!(
        "{}\n",
        serde_json::to_string(&req).map_err(|e| e.to_string())?
    );

    let mut cmd = Command::new("ssh");
    cmd.args(["-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=3"]);

    // Enable ControlMaster multiplexing on Unix only (Win32-OpenSSH lacks reliable support).
    #[cfg(unix)]
    {
        let ctl_dir = cache.dir.join("ssh");
        let _ = std::fs::create_dir_all(&ctl_dir);
        let ctl_path = ctl_dir.join("%C");
        cmd.args([
            "-o",
            "ControlMaster=auto",
            "-o",
            "ControlPersist=60",
            "-o",
            &format!("ControlPath={}", ctl_path.display()),
        ]);
    }
    #[cfg(not(unix))]
    let _ = cache;

    cmd.arg("--")
        .arg(target)
        .arg(format!("{remote_bin} _rpc"))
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
        let _ = stdin.flush();
    }

    let stdout_pipe = child.stdout().take();
    let stderr_pipe = child.stderr().take();

    let out_h = std::thread::spawn(move || read_bounded(stdout_pipe, MAX_RPC_RESPONSE_BYTES));
    let err_h = std::thread::spawn(move || read_bounded(stderr_pipe, 16 * 1024));

    let deadline = Instant::now() + SSH_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => {
                let _ = child.kill();
                break None;
            }
        }
    };

    let stdout = out_h.join().unwrap_or_default();
    let stderr = err_h.join().unwrap_or_default();

    let Some(st) = status else {
        return Err("ssh timed out".to_owned());
    };
    if !st.success() && stdout.trim().is_empty() {
        let msg = stderr.lines().next().unwrap_or("ssh failed").trim();
        return Err(msg.to_owned());
    }

    decode_response(&stdout, &req_id).map_err(|e| e.to_string())
}

fn read_bounded<R: Read>(reader: Option<R>, limit: usize) -> String {
    let Some(r) = reader else {
        return String::new();
    };
    let mut buf = Vec::new();
    let _ = r.take(limit as u64).read_to_end(&mut buf);
    String::from_utf8_lossy(&buf).into_owned()
}

/// Format elapsed seconds concisely (`12s`, `5m`, `3h`, `2d`).
pub fn format_age(ts: u64) -> String {
    let s = now_unix().saturating_sub(ts);
    if s < 60 {
        format!("{s}s")
    } else if s < 3600 {
        format!("{}m", s / 60)
    } else if s < 86400 {
        format!("{}h", s / 3600)
    } else {
        format!("{}d", s / 86400)
    }
}

/// Helper to load cached peer facts without making any SSH connections (for `for` peer hints).
pub fn load_cached_peers(
    user: &UserConfig,
    local_host: &str,
    cache: &CachePaths,
) -> BTreeMap<String, HostFacts> {
    let mut peers = BTreeMap::new();
    for h in configured_host_order(user, local_host) {
        if h == local_host {
            continue;
        }
        if let Some(cached) = read_json_best_effort::<RemoteHostCache>(&cache.remote(&h))
            && cached.format == CACHE_FORMAT_VERSION
        {
            peers.insert(h, cached.facts);
        }
    }
    peers
}

/// Check that a path has no shell metacharacters (exported for unit tests).
pub fn is_safe_remote_target(s: &str) -> bool {
    !s.trim().is_empty()
        && !s.starts_with('-')
        && !s.contains(['\n', '\r', ';', '&', '|', '`', '$'])
}

/// Reference unused `Path` check helper for cross-platform path quoting tests.
pub fn _ssh_command_for_test(bin: &Path) -> String {
    format!("{} _rpc", bin.display())
}
