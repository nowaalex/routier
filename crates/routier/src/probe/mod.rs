pub mod custom;
pub mod exec;
pub mod hw;
pub mod metadata;
pub mod path_index;

use std::borrow::Borrow;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use routier_core::builtin_probes::{ProbeParseOutcome, lookup_builtin_probe, short_version};
use routier_core::facts::{
    HostFacts, ToolObservation, ToolStatus, VersionSource, matches_when_env, matches_when_tools,
};
use routier_core::merge::{CompiledCatalog, ResolvedTool, ResolvedToolProbe};
use routier_core::model::UserConfig;
use routier_core::types::FactRef;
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

/// Obtain a tool's version by running it.
fn run_probe(probe: &ResolvedToolProbe, found: &DiscoveredBin) -> ToolObservation {
    if found.is_unsafe_to_run() {
        return observe_present(found);
    }
    let args: Vec<&str> = match probe {
        ResolvedToolProbe::Builtin { id } => lookup_builtin_probe(*id).args.to_vec(),
        ResolvedToolProbe::UserCmd { args } => args.iter().map(String::as_str).collect(),
    };
    let Some(out) = run_supervised(&found.path, &args, VERSION_TIMEOUT) else {
        return observe(found, ToolStatus::Failed, None, VersionSource::Subprocess);
    };
    let text = if !out.stdout.trim().is_empty() {
        out.stdout.as_str()
    } else if out.success {
        out.stderr.as_str()
    } else {
        ""
    };
    let (status, version) = match probe {
        ResolvedToolProbe::UserCmd { .. } => {
            let version = || short_version(text, &found.bin_name);
            (ToolStatus::Present, out.success.then(version).flatten())
        }
        // A failed command without stdout leaves `text` empty, which no recipe accepts.
        ResolvedToolProbe::Builtin { id } => match lookup_builtin_probe(*id).parse_output(text) {
            ProbeParseOutcome::Verified(version) => (ToolStatus::Present, version),
            ProbeParseOutcome::IdentityMismatch => (ToolStatus::Unverified, None),
        },
    };
    observe(found, status, version, VersionSource::Subprocess)
}

struct PendingProbe<'a> {
    tool_id: &'a str,
    found: DiscoveredBin,
    probe: &'a ResolvedToolProbe,
    stamp: String,
}

fn observe_present(found: &DiscoveredBin) -> ToolObservation {
    observe(found, ToolStatus::Present, None, VersionSource::None)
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
fn observe_unprobed<S: AsRef<str>>(
    found: &DiscoveredBin,
    metadata: &MetadataVersions,
    pkg_names: &[S],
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
    let extra_dirs: Vec<PathBuf> = user
        .extra_bin_dirs
        .iter()
        .map(|d| expand_tilde(d, extra_base))
        .collect();
    let index = PathIndex::build(repo_root, &extra_dirs, wsl);
    let metadata = MetadataVersions::load();

    let versions_path = cache.file("versions", &facts.machine_id);
    let mut versions: BTreeMap<String, CachedVersion> = load_cache(&versions_path, opts.fresh);
    // 1. Discover binaries matching static env/repo predicates without spawning subprocesses.
    let mut discovered: BTreeMap<&str, (&ResolvedTool, DiscoveredBin)> = BTreeMap::new();
    for (tool_id, tool) in &env.catalog.tools {
        if tool
            .when
            .as_ref()
            .is_some_and(|w| !matches_when_env(w, &facts, &env.repo_ctx))
        {
            continue;
        }
        if let Some(found) = locate_tool(tool, &index) {
            discovered.insert(tool_id.as_str(), (tool, found));
        }
    }
    // 2. Prune tools whose `when.has` / `when.has_any` cannot be met before running probes.
    prune_unmet_deps(&mut discovered, &env.catalog, BTreeMap::contains_key);

    // 3. Collect versions via metadata/cache/subprocesses only for eligible tools.
    let mut pending = Vec::new();
    for (tool_id, (tool, found)) in discovered {
        let Some(probe) = &tool.probe else {
            facts.tools.insert(
                tool_id.to_owned(),
                observe_unprobed(&found, &metadata, &tool.aka),
            );
            continue;
        };
        let sig = match probe {
            ResolvedToolProbe::Builtin { id } => format!("b:{id}"),
            ResolvedToolProbe::UserCmd { args } => format!("u:{}", args.join("\x1f")),
        };
        let stamp = format!("{}|{}|{sig}", found.stamp(), found.is_shim);
        let obs = if let Some(e) = versions.get(tool_id)
            && !found.is_shim
            && e.stamp == stamp
            && is_fresh(e.checked_at, now, VERSION_CACHE_TTL_SECS)
        {
            observe(&found, e.status, e.version.clone(), VersionSource::Cache)
        } else if found.is_unsafe_to_run() {
            observe_present(&found)
        } else if !opts.fresh
            && let ResolvedToolProbe::Builtin { id } = probe
            && !matches!(found.bin_name.as_str(), "sg" | "yq")
            && let obs = observe_unprobed(&found, &metadata, lookup_builtin_probe(*id).pkg_names)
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
        facts.tools.insert(tool_id.to_owned(), obs);
    }

    let mut cache_dirty = false;
    for (tool_id, stamp, obs) in run_bounded(&pending, |p| {
        (
            p.tool_id.to_owned(),
            p.stamp.clone(),
            run_probe(p.probe, &p.found),
        )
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
        facts.tools.insert(tool_id, obs);
    }
    if cache_dirty {
        write_cache_best_effort(&versions_path, &versions);
    }

    // 4. Re-prune after identity verification (e.g. a dependency turned out `Unverified`).
    prune_unmet_deps(&mut facts.tools, &env.catalog, |m, id| {
        m.get(id).is_some_and(ToolObservation::is_available)
    });

    // 5. Probe caller-requested `extra_tools` after local `when` filtering so peer predicates
    //    never veto tools explicitly requested over RPC.
    for spec in &opts.extra_tools {
        if !facts.tools.contains_key(&spec.id)
            && let Some(found) = index
                .find_any(&spec.bins)
                .or_else(|| index.find_any(&[&*spec.id]))
        {
            facts.tools.insert(
                spec.id.clone(),
                observe_unprobed(&found, &metadata, &spec.aka),
            );
        }
    }

    // 6. Compute `seen_bins` from surviving observations so filtered tools stay eligible for `extra`.
    let seen_bins: HashSet<&str> = facts
        .tools
        .iter()
        .flat_map(|(id, obs)| {
            let bins = env
                .catalog
                .tools
                .get(id.as_str())
                .into_iter()
                .flat_map(|t| &t.bins);
            obs.bin_name
                .as_deref()
                .into_iter()
                .chain(bins.map(String::as_str))
        })
        .collect();

    let ignored =
        |b: &str| DEFAULT_NOISE_BINS.contains(&b) || user.ignore_extra.iter().any(|i| **i == *b);
    facts.extra_bins = index
        .extra_candidates
        .iter()
        .filter(|b| !seen_bins.contains(b.as_str()) && !ignored(b))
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
    let (mut sysctls, mut env_vars) = (BTreeSet::new(), BTreeSet::new());
    for f in user.doctor.values().filter_map(|r| r.fact.parsed()) {
        match f {
            FactRef::Sysctl(k) => {
                sysctls.insert(k.to_owned());
            }
            FactRef::Env(k) => {
                env_vars.insert(k.to_owned());
            }
            _ => {}
        }
    }
    (sysctls, env_vars)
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
            let exe = std::env::current_exe()
                .ok()
                .map(|p| p.to_string_lossy().into_owned());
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
            return run_probe(probe, &found);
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
                // Catalog tools already went through `collect_local_facts` (including `when`).
                (!catalog.tools.contains_key(canon))
                    .then(|| index.find_any(&[canon, raw]))
                    .flatten()
                    .map(|f| observe_present(&f))
            })
            .unwrap_or_default()
    };
    names.iter().map(|raw| (raw.clone(), check(raw))).collect()
}

/// Drop catalog entries whose `when.has` / `when.has_any` cannot be satisfied by `map`.
fn prune_unmet_deps<K: Borrow<str> + Ord + Clone, V>(
    map: &mut BTreeMap<K, V>,
    catalog: &CompiledCatalog,
    present: impl Fn(&BTreeMap<K, V>, &str) -> bool,
) {
    while let Some(key) = map
        .keys()
        .find(|k| {
            catalog
                .tools
                .get((*k).borrow())
                .and_then(|t| t.when.as_ref())
                .is_some_and(|w| !matches_when_tools(w, |t| present(map, t)))
        })
        .cloned()
    {
        map.remove::<str>(key.borrow());
    }
}

fn locate_tool(tool: &ResolvedTool, index: &PathIndex) -> Option<DiscoveredBin> {
    let locator = match std::env::consts::OS {
        "linux" => tool.os.linux.as_ref(),
        "macos" => tool.os.macos.as_ref(),
        "windows" => tool.os.windows.as_ref(),
        _ => None,
    };
    locator
        .and_then(|l| index.find_any(l.bin.as_ref()?))
        .or_else(|| {
            locator?
                .path
                .iter()
                .flatten()
                .find_map(|p| PathIndex::check_explicit_path(p))
        })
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
