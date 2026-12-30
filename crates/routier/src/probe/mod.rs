pub mod custom;
pub mod exec;
pub mod hw;
pub mod metadata;
pub mod path_index;

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use routier_core::builtin_probes::{BuiltinProbeRecipe, ProbeParseOutcome, lookup_builtin_probe};
use routier_core::facts::{
    HostFacts, RepoContext, ToolObservation, ToolStatus, VersionSource, matches_when,
};
use routier_core::merge::{CompiledCatalog, ResolvedTool, ResolvedToolProbe};
use routier_core::model::UserConfig;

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

/// Options controlling local probing.
#[derive(Debug, Clone, Default)]
pub struct ProbeOptions {
    pub fresh: bool,
    pub extra_sysctls: Vec<String>,
    pub extra_env_vars: Vec<String>,
}

/// Version probe strategy for a single tool queued for subprocess execution.
enum SubprocProbe {
    Builtin(&'static BuiltinProbeRecipe),
    /// Trusted user-config `probe = "cmd:--version"` (never accepted from community packs).
    UserCmd(Vec<String>),
}

/// Collect full local `HostFacts` cleanly, prioritizing zero-spawn metadata reads
/// and cached versions before bounded parallel subprocess fallback.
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
    let (hw_facts, live_facts) = collect_hw_and_live(cache, &mid, opts.fresh);

    let fallback_dir = PathBuf::from(".");
    let extra_base = repo_root.unwrap_or(&fallback_dir);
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
    let mut tools = BTreeMap::new();
    let mut pending_subproc: Vec<(&ResolvedTool, DiscoveredBin, SubprocProbe)> = Vec::new();
    let mut seen_bin_names: HashSet<String> = HashSet::new();

    // Base facts shell for OS/arch predicates during probing
    let base_facts = HostFacts {
        host: host.clone(),
        machine_id: mid.clone(),
        os: std::env::consts::OS.to_owned(),
        arch: std::env::consts::ARCH.to_owned(),
        wsl,
        env_tags: env_tags.clone(),
        collected_at: now,
        hw: hw_facts.clone(),
        live: live_facts.clone(),
        ..HostFacts::default()
    };

    for (tool_id, tool) in &catalog.tools {
        if let Some(when) = &tool.when
            && !matches_when(when, &base_facts, repo)
        {
            continue;
        }
        let Some(found) = locate_tool(tool, &path_index) else {
            continue;
        };

        seen_bin_names.insert(found.bin_name.clone());
        for b in &tool.bins {
            seen_bin_names.insert(b.clone());
        }

        let resolved_str = found.resolved_path.to_string_lossy().into_owned();
        let path_str = found.path.to_string_lossy().into_owned();

        let probe_strategy = tool.probe.as_ref().map(|p| match p {
            ResolvedToolProbe::Builtin { id } => SubprocProbe::Builtin(lookup_builtin_probe(*id)),
            ResolvedToolProbe::UserCmd { args } => SubprocProbe::UserCmd(args.clone()),
        });

        // 1. Check version cache first (only for probed tools)
        if let Some(strategy) = probe_strategy {
            if !opts.fresh
                && let Some(entry) = ver_cache.entries.get(tool_id)
                && entry.resolved_path == resolved_str
                && entry.size == found.size
                && entry.mtime_ns == found.mtime_ns
                && entry.is_shim == found.is_shim
                && now.saturating_sub(entry.checked_at) < VERSION_CACHE_TTL_SECS
            {
                tools.insert(
                    tool_id.clone(),
                    ToolObservation {
                        status: entry.status,
                        version: entry.version.clone(),
                        version_source: VersionSource::Cache,
                        bin_name: Some(found.bin_name.clone()),
                        path: Some(path_str),
                        resolved_path: Some(resolved_str),
                        is_shim: found.is_shim,
                    },
                );
                continue;
            }

            // 2. Try zero-spawn metadata resolution for built-in recipes
            if let SubprocProbe::Builtin(recipe) = &strategy {
                let ambiguous_name = found.bin_name == "sg" || found.bin_name == "yq";
                if !ambiguous_name
                    && !found.is_shim
                    && let Some(meta_ver) = metadata.lookup(&found.bin_name, recipe.pkg_names)
                {
                    tools.insert(
                        tool_id.clone(),
                        ToolObservation {
                            status: ToolStatus::Present,
                            version: Some(meta_ver),
                            version_source: VersionSource::Metadata,
                            bin_name: Some(found.bin_name.clone()),
                            path: Some(path_str),
                            resolved_path: Some(resolved_str),
                            is_shim: found.is_shim,
                        },
                    );
                    continue;
                }
            }

            // 3. Queue bounded subprocess version probe (unless unsafe macOS CLT stub or Windows batch wrapper)
            if path_index.is_macos_clt_stub(&found) || found.is_batch_wrapper {
                tools.insert(
                    tool_id.clone(),
                    ToolObservation {
                        status: ToolStatus::Present,
                        version: None,
                        version_source: VersionSource::None,
                        bin_name: Some(found.bin_name.clone()),
                        path: Some(path_str),
                        resolved_path: Some(resolved_str),
                        is_shim: found.is_shim,
                    },
                );
            } else {
                pending_subproc.push((tool, found, strategy));
            }
        } else {
            // Presence-only tool (also opportunistically attach zero-spawn metadata version!)
            let meta_ver = metadata.lookup(&found.bin_name, &[]);
            let ver_src = if meta_ver.is_some() {
                VersionSource::Metadata
            } else {
                VersionSource::None
            };
            tools.insert(
                tool_id.clone(),
                ToolObservation {
                    status: ToolStatus::Present,
                    version: meta_ver,
                    version_source: ver_src,
                    bin_name: Some(found.bin_name.clone()),
                    path: Some(path_str),
                    resolved_path: Some(resolved_str),
                    is_shim: found.is_shim,
                },
            );
        }
    }

    // Run queued version subprocesses with bounded concurrency via `std::thread::scope`
    let mut cache_dirty = false;
    if !pending_subproc.is_empty() {
        let results = run_version_probes_bounded(&pending_subproc);
        for (tool_id, found, status, version) in results {
            let resolved_str = found.resolved_path.to_string_lossy().into_owned();
            let path_str = found.path.to_string_lossy().into_owned();
            ver_cache.entries.insert(
                tool_id.clone(),
                CachedVersionEntry {
                    resolved_path: resolved_str.clone(),
                    size: found.size,
                    mtime_ns: found.mtime_ns,
                    is_shim: found.is_shim,
                    status,
                    version: version.clone(),
                    checked_at: now,
                },
            );
            cache_dirty = true;
            tools.insert(
                tool_id,
                ToolObservation {
                    status,
                    version,
                    version_source: VersionSource::Subprocess,
                    bin_name: Some(found.bin_name),
                    path: Some(path_str),
                    resolved_path: Some(resolved_str),
                    is_shim: found.is_shim,
                },
            );
        }
    }

    if cache_dirty {
        write_cache_best_effort(&ver_cache_path, &ver_cache);
    }

    // Extra unmanaged bins from user dirs (excluding known catalog tools & noise)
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
        .filter(|b| !seen_bin_names.contains(*b) && !noise.contains(b.as_str()))
        .cloned()
        .collect();

    // Collect sysctl & env facts requested by doctor rules or RPC
    let mut sysctl_keys: BTreeSet<String> = opts.extra_sysctls.iter().cloned().collect();
    let mut env_keys: BTreeSet<String> = opts.extra_env_vars.iter().cloned().collect();
    for rule in user.doctor.values() {
        if let Some(k) = rule.fact.strip_prefix("sysctl.") {
            sysctl_keys.insert(k.to_owned());
        } else if let Some(k) = rule.fact.strip_prefix("env.") {
            env_keys.insert(k.to_owned());
        }
    }

    let mut sysctls = BTreeMap::new();
    for k in sysctl_keys {
        if let Some(v) = read_sysctl(&k) {
            sysctls.insert(k, v);
        }
    }
    let mut env_vars = BTreeMap::new();
    for k in env_keys {
        if let Ok(v) = std::env::var(&k) {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                env_vars.insert(k, trimmed.to_owned());
            }
        }
    }

    let mut facts = HostFacts {
        host,
        machine_id: mid.clone(),
        os: std::env::consts::OS.to_owned(),
        arch: std::env::consts::ARCH.to_owned(),
        wsl,
        env_tags,
        collected_at: now,
        hw: hw_facts,
        live: live_facts,
        tools,
        extra_bins,
        probes: BTreeMap::new(),
        sysctls,
        env_vars,
    };

    // Evaluate trusted local custom probes (e.g. layr, rapl, cargo_cfg, playwright)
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
    catalog: &CompiledCatalog,
    local_facts: &HostFacts,
    repo_root: Option<&Path>,
) -> BTreeMap<String, ToolObservation> {
    let mut out = BTreeMap::new();
    let wsl = is_wsl();
    let path_index = PathIndex::build(repo_root, &[], wsl);

    for raw in names {
        let canon = catalog.resolve_tool_id(raw);
        if let Some(obs) = local_facts.tools.get(canon) {
            out.insert(raw.clone(), obs.clone());
            continue;
        }
        // Check directly in PATH index (never executes unknown binaries!)
        if let Some(found) = path_index.find_any(&[canon.to_owned(), raw.clone()]) {
            out.insert(
                raw.clone(),
                ToolObservation {
                    status: ToolStatus::Present,
                    version: None,
                    version_source: VersionSource::None,
                    bin_name: Some(found.bin_name.clone()),
                    path: Some(found.path.to_string_lossy().into_owned()),
                    resolved_path: Some(found.resolved_path.to_string_lossy().into_owned()),
                    is_shim: found.is_shim,
                },
            );
        } else {
            out.insert(
                raw.clone(),
                ToolObservation {
                    status: ToolStatus::Absent,
                    version: None,
                    version_source: VersionSource::None,
                    bin_name: None,
                    path: None,
                    resolved_path: None,
                    is_shim: false,
                },
            );
        }
    }

    out
}

fn locate_tool(tool: &ResolvedTool, path_index: &PathIndex) -> Option<DiscoveredBin> {
    let os_override = match std::env::consts::OS {
        "linux" => tool.os.linux.as_ref(),
        "macos" => tool.os.macos.as_ref(),
        "windows" => tool.os.windows.as_ref(),
        _ => None,
    };

    if let Some(ov) = os_override {
        if let Some(bins) = &ov.bin {
            let names: Vec<String> = bins.iter().map(|b| b.as_str().to_owned()).collect();
            if let Some(found) = path_index.find_any(&names) {
                return Some(found.clone());
            }
        }
        if let Some(paths) = &ov.path {
            for p in paths {
                if let Some(found) = path_index.check_explicit_path(p) {
                    return Some(found);
                }
            }
        }
    }

    path_index.find_any(&tool.bins).cloned()
}

fn run_version_probes_bounded(
    tasks: &[(&ResolvedTool, DiscoveredBin, SubprocProbe)],
) -> Vec<(String, DiscoveredBin, ToolStatus, Option<String>)> {
    let next_idx = Mutex::new(0usize);
    let results = Mutex::new(Vec::with_capacity(tasks.len()));
    let workers = MAX_PARALLEL_VERSION_WORKERS.min(tasks.len());

    std::thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(|| {
                loop {
                    let idx = {
                        let mut guard = next_idx
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        let i = *guard;
                        if i >= tasks.len() {
                            break;
                        }
                        *guard += 1;
                        i
                    };
                    let (tool, found, strategy) = &tasks[idx];
                    let (status, ver) = probe_one_version(found, strategy);
                    results
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .push((tool.id.clone(), found.clone(), status, ver));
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
