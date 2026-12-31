pub mod custom;
pub mod exec;
pub mod hw;
pub mod metadata;
pub mod path_index;

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use routier_core::builtin_probes::{
    BuiltinProbeRecipe, ProbeParseOutcome, lookup_builtin_probe, short_version,
};
use routier_core::facts::{HostFacts, ToolObservation, ToolStatus, VersionSource, matches_when};
use routier_core::merge::{CompiledCatalog, ResolvedTool, ResolvedToolProbe};
use routier_core::model::UserConfig;
use routier_core::wire::RpcToolSpec;

use crate::cache::{CachedVersion, is_fresh, load_cache, now_unix, write_cache_best_effort};
use crate::config::{LoadedEnv, expand_tilde};
use crate::probe::custom::{evaluate_custom_probes, read_sysctl};
use crate::probe::exec::run_supervised;
use crate::probe::hw::{collect_hw_and_live, detect_env_tags, hostname, is_wsl, machine_id};
use crate::probe::metadata::MetadataVersions;
use crate::probe::path_index::{DiscoveredBin, PathIndex};
use crate::trust::sha256_short;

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
    format!("sha256:{}", sha256_short(val.as_bytes(), 16))
}

/// Options controlling local probing.
#[derive(Debug, Clone, Default)]
pub struct ProbeOptions {
    pub fresh: bool,
    pub extra_tools: Vec<RpcToolSpec>,
    pub extra_sysctls: Vec<String>,
    pub extra_env_vars: Vec<String>,
}

/// How to obtain a tool's version by running it.
enum SubprocProbe<'a> {
    Builtin(&'static BuiltinProbeRecipe),
    UserCmd(&'a [String]),
}

impl<'a> SubprocProbe<'a> {
    fn of(probe: &'a ResolvedToolProbe) -> Self {
        match probe {
            ResolvedToolProbe::Builtin { id } => Self::Builtin(lookup_builtin_probe(*id)),
            ResolvedToolProbe::UserCmd { args } => Self::UserCmd(args),
        }
    }

    fn args(&self) -> Vec<&str> {
        match self {
            Self::Builtin(recipe) => recipe.args.to_vec(),
            Self::UserCmd(args) => args.iter().map(String::as_str).collect(),
        }
    }

    fn sig(&self) -> String {
        match self {
            Self::Builtin(recipe) => format!("b:{}", recipe.id),
            Self::UserCmd(args) => format!("u:{}", args.join("\x1f")),
        }
    }

    fn run(&self, found: &DiscoveredBin) -> ToolObservation {
        if found.is_unsafe_to_run() {
            return observe(found, ToolStatus::Present, None, VersionSource::None);
        }
        let Some(out) = run_supervised(&found.path, &self.args(), VERSION_TIMEOUT) else {
            return observe(found, ToolStatus::Failed, None, VersionSource::Subprocess);
        };
        let text = if !out.stdout.trim().is_empty() {
            out.stdout.as_str()
        } else if out.success {
            out.stderr.as_str()
        } else {
            ""
        };
        let (status, version) = match self {
            Self::UserCmd(_) => {
                let ver = out
                    .success
                    .then(|| short_version(text, &found.bin_name))
                    .flatten();
                (ToolStatus::Present, ver)
            }
            Self::Builtin(recipe) => {
                if !out.success && text.is_empty() {
                    (ToolStatus::Unverified, None)
                } else {
                    match recipe.parse_output(text) {
                        ProbeParseOutcome::Verified(version) => (ToolStatus::Present, version),
                        ProbeParseOutcome::IdentityMismatch => (ToolStatus::Unverified, None),
                    }
                }
            }
        };
        observe(found, status, version, VersionSource::Subprocess)
    }
}

struct PendingProbe<'a> {
    tool_id: &'a str,
    found: DiscoveredBin,
    probe: SubprocProbe<'a>,
    stamp: String,
}

fn observe(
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

/// Present tool with a version from package metadata, if there is one.
fn observe_unprobed(
    found: &DiscoveredBin,
    metadata: &MetadataVersions,
    pkg_names: &[&str],
) -> ToolObservation {
    let version = (!found.is_shim && !found.is_unsafe_to_run())
        .then(|| metadata.lookup(&found.resolved_path, &found.bin_name, pkg_names))
        .flatten();
    let source = if version.is_some() {
        VersionSource::Metadata
    } else {
        VersionSource::None
    };
    observe(found, ToolStatus::Present, version, source)
}

/// Collect full local `HostFacts`, prioritizing zero-spawn metadata & cache reads.
/// Also returns the executable index for follow-up ad-hoc checks.
pub fn collect_local_facts(env: &LoadedEnv, opts: &ProbeOptions) -> (HostFacts, PathIndex) {
    let (user, cache, now) = (&env.user, env.paths.cache(), now_unix());
    let host = hostname();
    let mid = machine_id(&host);
    let wsl = is_wsl();
    let (hw, live) = collect_hw_and_live(&cache, &mid, opts.fresh);
    let mut facts = HostFacts {
        host,
        machine_id: mid,
        os: std::env::consts::OS.to_owned(),
        arch: std::env::consts::ARCH.to_owned(),
        wsl,
        env_tags: detect_env_tags(wsl),
        collected_at: now,
        hw,
        live,
        ..HostFacts::default()
    };

    let repo_root = env.repo_root.as_deref();
    let extra_base = repo_root.unwrap_or_else(|| Path::new("."));
    let extra_dirs = user.extra_bin_dirs.iter();
    let extra_dirs: Vec<PathBuf> = extra_dirs.map(|d| expand_tilde(d, extra_base)).collect();
    let index = PathIndex::build(repo_root, &extra_dirs, wsl);
    let metadata = MetadataVersions::load();

    let versions_path = cache.file("versions", &facts.machine_id);
    let mut versions: BTreeMap<String, CachedVersion> = load_cache(&versions_path, opts.fresh);
    let (mut tools, mut pending, mut seen_bins) = (BTreeMap::new(), Vec::new(), HashSet::new());
    for (tool_id, tool) in &env.catalog.tools {
        if tool
            .when
            .as_ref()
            .is_some_and(|w| !matches_when(w, &facts, &env.repo_ctx))
        {
            continue;
        }
        let Some(found) = locate_tool(tool, &index) else {
            continue;
        };
        seen_bins.insert(found.bin_name.clone());
        seen_bins.extend(tool.bins.iter().cloned());

        let Some(probe) = tool.probe.as_ref().map(SubprocProbe::of) else {
            tools.insert(tool_id.clone(), observe_unprobed(&found, &metadata, &[]));
            continue;
        };
        let stamp = format!("{}|{}|{}", found.stamp(), found.is_shim, probe.sig());
        let obs = if let Some(e) = versions.get(tool_id)
            && !found.is_shim
            && e.stamp == stamp
            && is_fresh(e.checked_at, now, VERSION_CACHE_TTL_SECS)
        {
            observe(&found, e.status, e.version.clone(), VersionSource::Cache)
        } else if found.is_unsafe_to_run() {
            observe(&found, ToolStatus::Present, None, VersionSource::None)
        } else if !opts.fresh
            && let SubprocProbe::Builtin(recipe) = &probe
            && !matches!(found.bin_name.as_str(), "sg" | "yq")
            && let obs = observe_unprobed(&found, &metadata, recipe.pkg_names)
            && obs.version.is_some()
        {
            obs
        } else {
            pending.push(PendingProbe {
                tool_id,
                found,
                probe,
                stamp,
            });
            continue;
        };
        tools.insert(tool_id.clone(), obs);
    }

    let mut cache_dirty = false;
    for (tool_id, stamp, obs) in run_bounded(&pending, |p| {
        (p.tool_id.to_owned(), p.stamp.clone(), p.probe.run(&p.found))
    }) {
        if !obs.is_shim {
            versions.insert(
                tool_id.clone(),
                CachedVersion {
                    stamp,
                    status: obs.status,
                    version: obs.version.clone(),
                    checked_at: now,
                },
            );
            cache_dirty = true;
        }
        tools.insert(tool_id, obs);
    }
    if cache_dirty {
        write_cache_best_effort(&versions_path, &versions);
    }

    for spec in &opts.extra_tools {
        if !tools.contains_key(&spec.id)
            && let Some(found) = index
                .find_any(&spec.bins)
                .or_else(|| index.find_any(&[&*spec.id]))
        {
            tools.insert(spec.id.clone(), observe_unprobed(&found, &metadata, &[]));
        }
    }
    facts.tools = tools;

    let ignored =
        |b: &str| DEFAULT_NOISE_BINS.contains(&b) || user.ignore_extra.iter().any(|i| **i == *b);
    let extra = index.extra_candidates.iter();
    facts.extra_bins = extra
        .filter(|b| !seen_bins.contains(*b) && !ignored(b))
        .cloned()
        .collect();

    let (mut sysctls, mut env_vars) = doctor_keys(user);
    sysctls.extend(opts.extra_sysctls.iter().cloned());
    env_vars.extend(opts.extra_env_vars.iter().cloned());
    facts.sysctls = sysctls
        .into_iter()
        .filter_map(|k| read_sysctl(&k).map(|v| (k, v)))
        .collect();
    facts.env_vars = env_vars
        .into_iter()
        .filter_map(|k| {
            let value = std::env::var(&k).ok()?;
            let value = value.trim();
            (!value.is_empty()).then(|| (k, hash_env_value(value)))
        })
        .collect();
    facts.probes = evaluate_custom_probes(
        &user.probes,
        &facts,
        &env.repo_ctx,
        &index,
        &cache,
        &facts.machine_id,
        opts.fresh,
    );
    (facts, index)
}

/// `sysctl.*` and `env.*` keys referenced by the user's doctor rules.
pub fn doctor_keys(user: &UserConfig) -> (BTreeSet<String>, BTreeSet<String>) {
    let keys = |prefix: &str| {
        let facts = user.doctor.values().map(|r| &r.fact);
        let keys = facts.filter_map(|f| f.strip_prefix(prefix));
        keys.map(str::to_owned).collect()
    };
    (keys("sysctl."), keys("env."))
}

/// Ad-hoc `which`-style check for arbitrary tool names (used by `routier has` and `_rpc`).
pub fn check_specific_tools(
    names: &[String],
    extra_tools: &[RpcToolSpec],
    catalog: &CompiledCatalog,
    local_facts: &HostFacts,
    index: &PathIndex,
) -> BTreeMap<String, ToolObservation> {
    let check = |raw: &String| {
        if raw.eq_ignore_ascii_case("routier") {
            let exe = std::env::current_exe().ok();
            let exe = exe.map(|p| p.to_string_lossy().into_owned());
            return ToolObservation {
                status: ToolStatus::Present,
                version: Some(env!("CARGO_PKG_VERSION").to_owned()),
                version_source: VersionSource::Metadata,
                bin_name: Some("routier".to_owned()),
                path: exe.clone(),
                resolved_path: exe,
                is_shim: false,
            };
        }
        let canon = catalog.resolve_tool_id(raw);
        let known = local_facts.tools.get(canon);
        // `has sg` must judge the `sg` on PATH, not the `ast-grep` its alias resolves to.
        if canon != raw
            && known.is_some_and(|o| o.bin_name.as_ref() != Some(raw))
            && let Some(probe @ ResolvedToolProbe::Builtin { .. }) =
                catalog.tools.get(canon).and_then(|t| t.probe.as_ref())
            && let Some(found) = index.find_any(std::slice::from_ref(raw))
        {
            return SubprocProbe::of(probe).run(&found);
        }
        let is_named = |id: &String| id.eq_ignore_ascii_case(raw);
        let custom = || {
            extra_tools
                .iter()
                .find(|s| is_named(&s.id) || s.aka.iter().any(is_named))
        };
        known
            .or_else(|| local_facts.tools.get(&custom()?.id))
            .cloned()
            .or_else(|| {
                let found = index.find_any(&[canon, raw])?;
                Some(observe(
                    &found,
                    ToolStatus::Present,
                    None,
                    VersionSource::None,
                ))
            })
            .unwrap_or_default()
    };
    names.iter().map(|raw| (raw.clone(), check(raw))).collect()
}

fn locate_tool(tool: &ResolvedTool, index: &PathIndex) -> Option<DiscoveredBin> {
    let locator = match std::env::consts::OS {
        "linux" => tool.os.linux.as_ref(),
        "macos" => tool.os.macos.as_ref(),
        "windows" => tool.os.windows.as_ref(),
        _ => None,
    };
    let paths = || {
        locator?
            .path
            .iter()
            .flatten()
            .find_map(|p| PathIndex::check_explicit_path(p))
    };
    (locator.and_then(|l| index.find_any(l.bin.as_ref()?)))
        .or_else(paths)
        .or_else(|| index.find_any(&tool.bins))
}

/// Dynamically distribute `items` across a bounded worker pool so slow/timing-out probes
/// never stack up behind each other on one worker; output order is unspecified.
fn run_bounded<T: Sync, R: Send>(items: &[T], f: impl Fn(&T) -> R + Sync) -> Vec<R> {
    let workers = MAX_PARALLEL_VERSION_WORKERS.min(items.len());
    let next = AtomicUsize::new(0);
    let (f, next) = (&f, &next);
    std::thread::scope(|s| {
        let handles: Vec<_> = (0..workers)
            .map(|_| {
                s.spawn(move || {
                    let mut out = Vec::new();
                    loop {
                        let i = next.fetch_add(1, Ordering::Relaxed);
                        let Some(item) = items.get(i) else { break };
                        out.push(f(item));
                    }
                    out
                })
            })
            .collect();
        handles
            .into_iter()
            .filter_map(|h| h.join().ok())
            .flatten()
            .collect()
    })
}
