pub mod custom;
pub mod exec;
pub mod hw;
pub mod metadata;
pub mod path_index;

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use sha2::{Digest, Sha256};

use routier_core::builtin_probes::{BuiltinProbeRecipe, ProbeParseOutcome, lookup_builtin_probe};
use routier_core::facts::{
    HostFacts, RepoContext, ToolObservation, ToolStatus, VersionSource, matches_when,
};
use routier_core::merge::{CompiledCatalog, ResolvedTool, ResolvedToolProbe};
use routier_core::model::UserConfig;
use routier_core::wire::RpcToolSpec;

use crate::cache::{
    CACHE_FORMAT_VERSION, CachePaths, CachedVersionEntry, VersionCache, now_unix,
    read_json_best_effort, write_cache_best_effort,
};
use crate::config::expand_tilde;
use crate::probe::custom::{evaluate_custom_probes, read_sysctl};
use crate::probe::exec::run_supervised;
use crate::probe::hw::{collect_hw_and_live, detect_env_tags, hostname, is_wsl, machine_id};
use crate::probe::metadata::MetadataVersions;
use crate::probe::path_index::{DiscoveredBin, PathIndex};

const MAX_PARALLEL_VERSION_WORKERS: usize = 8;
const VERSION_TIMEOUT: Duration = Duration::from_millis(2000);
const VERSION_CACHE_TTL_SECS: u64 = 24 * 3600;

const DEFAULT_NOISE_BINS: &[&str] = &[
    "pn",
    "pnx",
    "pnpx",
    "yarn",
    "yarnpkg",
    "knip-bun",
    "cargo-rm",
    "cargo-set-version",
    "cargo-install-update-config",
    "wasm2es6js",
    "wasm-bindgen-test-runner",
    "analyze-remarks",
];

/// Deterministic one-way digest of an environment variable value so secrets are
/// never stored raw in caches, RPC responses, or JSON reports.
pub fn hash_env_value(val: &str) -> String {
    let digest = Sha256::digest(val.as_bytes());
    let mut out = String::from("sha256:");
    for b in &digest[..8] {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Options controlling local probing.
#[derive(Debug, Clone, Default)]
pub struct ProbeOptions {
    pub fresh: bool,
    pub extra_tools: Vec<RpcToolSpec>,
    pub extra_sysctls: Vec<String>,
    pub extra_env_vars: Vec<String>,
}

enum SubprocProbe {
    Builtin(&'static BuiltinProbeRecipe),
    UserCmd(Vec<String>),
}

impl SubprocProbe {
    fn sig(&self) -> String {
        match self {
            Self::Builtin(r) => format!("b:{}", r.args.join("\x1f")),
            Self::UserCmd(a) => format!("u:{}", a.join("\x1f")),
        }
    }
}

fn obs_from_bin(
    found: &DiscoveredBin,
    status: ToolStatus,
    version: Option<String>,
    version_source: VersionSource,
) -> ToolObservation {
    ToolObservation {
        status,
        version,
        version_source,
        bin_name: Some(found.bin_name.clone()),
        path: Some(found.path.to_string_lossy().into_owned()),
        resolved_path: Some(found.resolved_path.to_string_lossy().into_owned()),
        is_shim: found.is_shim,
    }
}

/// Collect full local `HostFacts`, prioritizing zero-spawn metadata & cache reads.
pub fn collect_local_facts(
    catalog: &CompiledCatalog,
    user: &UserConfig,
    repo: &RepoContext,
    repo_root: Option<&Path>,
    cache: &CachePaths,
    opts: &ProbeOptions,
) -> HostFacts {
    let host = hostname();
    let mid = machine_id(&host);
    let wsl = is_wsl();
    let env_tags = detect_env_tags(wsl);
    let (hw, live) = collect_hw_and_live(cache, &mid, opts.fresh);

    let extra_base = repo_root.unwrap_or_else(|| Path::new("."));
    let extra_dirs: Vec<PathBuf> = user
        .extra_bin_dirs
        .iter()
        .map(|d| expand_tilde(d, extra_base))
        .collect();
    let path_index = PathIndex::build(repo_root, &extra_dirs, wsl);
    let metadata = MetadataVersions::load();

    let ver_cache_path = cache.versions(&mid);
    let mut ver_cache = if opts.fresh {
        VersionCache::default()
    } else {
        read_json_best_effort::<VersionCache>(&ver_cache_path)
            .filter(|c| c.format == CACHE_FORMAT_VERSION)
            .unwrap_or_default()
    };

    let now = now_unix();
    let (mut tools, mut pending, mut seen_bins) = (BTreeMap::new(), Vec::new(), HashSet::new());
    let base_facts = HostFacts {
        host: host.clone(),
        machine_id: mid.clone(),
        os: std::env::consts::OS.to_owned(),
        arch: std::env::consts::ARCH.to_owned(),
        wsl,
        env_tags: env_tags.clone(),
        collected_at: now,
        hw: hw.clone(),
        live: live.clone(),
        ..HostFacts::default()
    };

    for (tool_id, tool) in &catalog.tools {
        if tool
            .when
            .as_ref()
            .is_some_and(|w| !matches_when(w, &base_facts, repo))
        {
            continue;
        }
        let Some(found) = locate_tool(tool, &path_index) else {
            continue;
        };
        seen_bins.insert(found.bin_name.clone());
        seen_bins.extend(tool.bins.iter().cloned());

        let strategy = tool.probe.as_ref().map(|p| match p {
            ResolvedToolProbe::Builtin { id } => SubprocProbe::Builtin(lookup_builtin_probe(*id)),
            ResolvedToolProbe::UserCmd { args } => SubprocProbe::UserCmd(args.clone()),
        });
        if let Some(strategy) = strategy {
            let cmd_sig = strategy.sig();
            let resolved_str = found.resolved_path.to_string_lossy();
            if !opts.fresh
                && !found.is_shim
                && let Some(e) = ver_cache.entries.get(tool_id)
                && e.resolved_path == resolved_str
                && e.size == found.size
                && e.mtime_ns == found.mtime_ns
                && e.is_shim == found.is_shim
                && e.cmd_sig == cmd_sig
                && now.saturating_sub(e.checked_at) < VERSION_CACHE_TTL_SECS
            {
                tools.insert(
                    tool_id.clone(),
                    obs_from_bin(&found, e.status, e.version.clone(), VersionSource::Cache),
                );
                continue;
            }
            if let SubprocProbe::Builtin(recipe) = &strategy
                && !matches!(found.bin_name.as_str(), "sg" | "yq")
                && !found.is_shim
                && let Some(v) = metadata.lookup(&found.bin_name, recipe.pkg_names)
            {
                tools.insert(
                    tool_id.clone(),
                    obs_from_bin(
                        &found,
                        ToolStatus::Present,
                        Some(v),
                        VersionSource::Metadata,
                    ),
                );
                continue;
            }
            if path_index.is_macos_clt_stub(&found) || found.is_batch_wrapper {
                tools.insert(
                    tool_id.clone(),
                    obs_from_bin(&found, ToolStatus::Present, None, VersionSource::None),
                );
            } else {
                pending.push((tool, found, strategy));
            }
        } else {
            let ver = metadata.lookup(&found.bin_name, &[]);
            let src = if ver.is_some() {
                VersionSource::Metadata
            } else {
                VersionSource::None
            };
            tools.insert(
                tool_id.clone(),
                obs_from_bin(&found, ToolStatus::Present, ver, src),
            );
        }
    }

    if !pending.is_empty() {
        for (tool_id, found, cmd_sig, status, version) in run_version_probes_bounded(&pending) {
            ver_cache.entries.insert(
                tool_id.clone(),
                CachedVersionEntry {
                    resolved_path: found.resolved_path.to_string_lossy().into_owned(),
                    size: found.size,
                    mtime_ns: found.mtime_ns,
                    is_shim: found.is_shim,
                    cmd_sig,
                    status,
                    version: version.clone(),
                    checked_at: now,
                },
            );
            tools.insert(
                tool_id,
                obs_from_bin(&found, status, version, VersionSource::Subprocess),
            );
        }
        write_cache_best_effort(&ver_cache_path, &ver_cache);
    }

    for spec in &opts.extra_tools {
        if tools.contains_key(&spec.id) {
            continue;
        }
        let mut names = spec.bins.clone();
        if !names.contains(&spec.id) {
            names.push(spec.id.clone());
        }
        if let Some(found) = path_index.find_any(&names) {
            let ver = metadata.lookup(&found.bin_name, &[]);
            let src = if ver.is_some() {
                VersionSource::Metadata
            } else {
                VersionSource::None
            };
            tools.insert(
                spec.id.clone(),
                obs_from_bin(found, ToolStatus::Present, ver, src),
            );
        }
    }

    let noise: HashSet<&str> = DEFAULT_NOISE_BINS
        .iter()
        .copied()
        .chain(
            user.ignore_extra
                .iter()
                .map(routier_core::types::BinName::as_str),
        )
        .collect();
    let extra_bins: Vec<String> = path_index
        .extra_candidates
        .iter()
        .filter(|b| !seen_bins.contains(*b) && !noise.contains(b.as_str()))
        .cloned()
        .collect();

    let mut sysctl_keys: BTreeSet<String> = opts.extra_sysctls.iter().cloned().collect();
    let mut env_keys: BTreeSet<String> = opts.extra_env_vars.iter().cloned().collect();
    for rule in user.doctor.values() {
        if let Some(k) = rule.fact.strip_prefix("sysctl.") {
            sysctl_keys.insert(k.to_owned());
        } else if let Some(k) = rule.fact.strip_prefix("env.") {
            env_keys.insert(k.to_owned());
        }
    }
    let sysctls = sysctl_keys
        .into_iter()
        .filter_map(|k| read_sysctl(&k).map(|v| (k, v)))
        .collect();
    let env_vars = env_keys
        .into_iter()
        .filter_map(|k| {
            let v = std::env::var(&k).ok()?;
            let t = v.trim();
            (!t.is_empty()).then(|| (k, hash_env_value(t)))
        })
        .collect();

    let mut facts = HostFacts {
        host,
        machine_id: mid.clone(),
        os: std::env::consts::OS.to_owned(),
        arch: std::env::consts::ARCH.to_owned(),
        wsl,
        env_tags,
        collected_at: now,
        hw,
        live,
        tools,
        extra_bins,
        probes: BTreeMap::new(),
        sysctls,
        env_vars,
    };
    facts.probes = evaluate_custom_probes(
        &user.probes,
        &facts,
        repo,
        &path_index,
        cache,
        &mid,
        opts.fresh,
    );
    facts
}

/// Ad-hoc `which`-style check for arbitrary tool names (used by `routier has` and `_rpc`).
pub fn check_specific_tools(
    names: &[String],
    extra_tools: &[RpcToolSpec],
    catalog: &CompiledCatalog,
    local_facts: &HostFacts,
    repo_root: Option<&Path>,
) -> BTreeMap<String, ToolObservation> {
    let mut out = BTreeMap::new();
    let path_index = PathIndex::build(repo_root, &[], is_wsl());

    for raw in names {
        if raw.eq_ignore_ascii_case("routier") {
            let exe = std::env::current_exe()
                .ok()
                .map(|p| p.to_string_lossy().into_owned());
            out.insert(
                raw.clone(),
                ToolObservation {
                    status: ToolStatus::Present,
                    version: Some(env!("CARGO_PKG_VERSION").to_owned()),
                    version_source: VersionSource::Metadata,
                    bin_name: Some("routier".to_owned()),
                    path: exe.clone(),
                    resolved_path: exe,
                    is_shim: false,
                },
            );
            continue;
        }
        let canon = catalog.resolve_tool_id(raw);
        let direct_alias_conflict = if canon != raw
            && let Some(obs) = local_facts.tools.get(canon)
            && obs.bin_name.as_deref() != Some(raw.as_str())
            && let Some(found) = path_index.find_any(std::slice::from_ref(raw))
            && let Some(ResolvedToolProbe::Builtin { id }) =
                catalog.tools.get(canon).and_then(|t| t.probe.as_ref())
        {
            let (st, ver) =
                probe_one_version(found, &SubprocProbe::Builtin(lookup_builtin_probe(*id)));
            Some(obs_from_bin(found, st, ver, VersionSource::Subprocess))
        } else {
            None
        };
        let obs = direct_alias_conflict
            .or_else(|| local_facts.tools.get(canon).cloned())
            .or_else(|| {
                extra_tools
                    .iter()
                    .find(|s| {
                        s.id.eq_ignore_ascii_case(raw)
                            || s.aka.iter().any(|a| a.eq_ignore_ascii_case(raw))
                    })
                    .and_then(|s| local_facts.tools.get(&s.id).cloned())
            })
            .or_else(|| {
                path_index
                    .find_any(&[canon.to_owned(), raw.clone()])
                    .map(|f| obs_from_bin(f, ToolStatus::Present, None, VersionSource::None))
            })
            .unwrap_or(ToolObservation {
                status: ToolStatus::Absent,
                version: None,
                version_source: VersionSource::None,
                bin_name: None,
                path: None,
                resolved_path: None,
                is_shim: false,
            });
        out.insert(raw.clone(), obs);
    }
    out
}

fn locate_tool(tool: &ResolvedTool, path_index: &PathIndex) -> Option<DiscoveredBin> {
    let ov = match std::env::consts::OS {
        "linux" => tool.os.linux.as_ref(),
        "macos" => tool.os.macos.as_ref(),
        "windows" => tool.os.windows.as_ref(),
        _ => None,
    };
    if let Some(ov) = ov {
        if let Some(bins) = &ov.bin {
            let names: Vec<String> = bins.iter().map(|b| b.as_str().to_owned()).collect();
            if let Some(found) = path_index.find_any(&names) {
                return Some(found.clone());
            }
        }
        if let Some(paths) = &ov.path
            && let Some(found) = paths.iter().find_map(|p| path_index.check_explicit_path(p))
        {
            return Some(found);
        }
    }
    path_index.find_any(&tool.bins).cloned()
}

fn run_version_probes_bounded(
    tasks: &[(&ResolvedTool, DiscoveredBin, SubprocProbe)],
) -> Vec<(String, DiscoveredBin, String, ToolStatus, Option<String>)> {
    let next = AtomicUsize::new(0);
    let results = Mutex::new(Vec::with_capacity(tasks.len()));
    std::thread::scope(|s| {
        for _ in 0..MAX_PARALLEL_VERSION_WORKERS.min(tasks.len()) {
            s.spawn(|| {
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    if i >= tasks.len() {
                        break;
                    }
                    let (tool, found, strategy) = &tasks[i];
                    let (status, ver) = probe_one_version(found, strategy);
                    results
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .push((tool.id.clone(), found.clone(), strategy.sig(), status, ver));
                }
            });
        }
    });
    results
        .into_inner()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn probe_one_version(
    found: &DiscoveredBin,
    strategy: &SubprocProbe,
) -> (ToolStatus, Option<String>) {
    match strategy {
        SubprocProbe::Builtin(recipe) => {
            let Some(res) = run_supervised(
                &found.path,
                recipe.args,
                VERSION_TIMEOUT,
                recipe.capture_stderr,
            ) else {
                return (ToolStatus::Failed, None);
            };
            let text = if res.stdout.trim().is_empty() && recipe.capture_stderr {
                &res.stderr
            } else {
                &res.stdout
            };
            match recipe.parse_output(text) {
                ProbeParseOutcome::Verified(ver) => (ToolStatus::Present, ver),
                ProbeParseOutcome::IdentityMismatch => (ToolStatus::Unverified, None),
            }
        }
        SubprocProbe::UserCmd(args) => {
            let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
            let Some(res) = run_supervised(&found.path, &arg_refs, VERSION_TIMEOUT, true) else {
                return (ToolStatus::Failed, None);
            };
            let raw = if res.stdout.trim().is_empty() {
                res.stderr.trim()
            } else {
                res.stdout.trim()
            };
            let first = raw.lines().next().unwrap_or("").trim();
            if first.is_empty() {
                return (ToolStatus::Present, None);
            }
            let cut = first
                .split(" (")
                .next()
                .unwrap_or(first)
                .split(" Copyright")
                .next()
                .unwrap_or(first);
            (ToolStatus::Present, Some(cut.chars().take(40).collect()))
        }
    }
}
